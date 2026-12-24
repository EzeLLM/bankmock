// The forwarding proxy: phones point at Oscar (PORTS.oscar, 9080) instead of
// the real bank. Everything except /api/rpc is passed through transparently —
// including /api/hello, which Oscar snoops in passing to learn the bank's live
// BankConfig (he needs cfg.macAlg etc. to open/reseal L4/L5 records faithfully,
// and in real life he'd just watch the wire instead of asking).
//
// TLS note: this whole proxy only works because the phones talk plain HTTP to
// Oscar's listener. Point them at a *real* TLS endpoint (L7, PORTS.oscarTls)
// and this kind of app-layer MITM is exactly what certificate validation is
// supposed to defeat — which is itself the point of the L7 slide [P ch17].
// We deliberately do not implement a TLS-terminating proxy here.

import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { Readable } from 'node:stream';
import { setTimeout as sleep } from 'node:timers/promises';
import { PORTS, type EnvRecord, type Level, type Sts1 } from '@mydos/protocol';
import { handleDh1, handleRecord, handleSts1, isDh1, isMitmRecord, isSts1 } from './dhmitm.ts';
import { runRules, type RuleCtx } from './rules.ts';
import type { OscarState } from './state.ts';
import { rpcToUpstream } from './upstream.ts';

function cors(res: ServerResponse): void {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-MyDos-Level');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
}

function send(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(body));
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const c of req) chunks.push(c as Buffer);
  return Buffer.concat(chunks).toString('utf8');
}

function headerStr(h: string | string[] | undefined): string | undefined {
  return Array.isArray(h) ? h[0] : h;
}

export function startProxy(state: OscarState): { close(): void } {
  const server = createServer((req, res) => void handle(req, res, state));
  server.listen(PORTS.oscar, () => console.log(`  oscar proxy      http://0.0.0.0:${PORTS.oscar}  ->  ${state.upstream}`));
  return { close: () => server.close() };
}

async function handle(req: IncomingMessage, res: ServerResponse, state: OscarState): Promise<void> {
  cors(res);
  if (req.method === 'OPTIONS') {
    res.writeHead(204);
    res.end();
    return;
  }
  const url = new URL(req.url ?? '/', 'http://localhost');
  try {
    if (url.pathname === '/api/hello') return await passthroughHello(res, state);
    if (url.pathname === '/api/events') return await passthroughStream(req, res, state, url);
    if (url.pathname === '/api/rpc' && req.method === 'POST') return await handleRpc(req, res, state);
    return await passthroughGeneric(req, res, state, url);
  } catch (err) {
    send(res, 502, { error: err instanceof Error ? err.message : String(err) });
  }
}

/** Snoop /api/hello: pass it through verbatim, but remember the live BankConfig. */
async function passthroughHello(res: ServerResponse, state: OscarState): Promise<void> {
  const r = await fetch(`${state.upstream}/api/hello`);
  const text = await r.text();
  try {
    const data = JSON.parse(text) as { config?: unknown };
    if (data.config) state.bankConfig = data.config as OscarState['bankConfig'];
  } catch {
    /* not JSON — forward as-is */
  }
  res.writeHead(r.status, { 'Content-Type': r.headers.get('content-type') ?? 'application/json' });
  res.end(text);
}

/** Pipe the bank's SSE panel stream straight through (used by the bank panel itself, not the phones). */
async function passthroughStream(req: IncomingMessage, res: ServerResponse, state: OscarState, url: URL): Promise<void> {
  const r = await fetch(`${state.upstream}${url.pathname}${url.search}`, { headers: { Accept: 'text/event-stream' } });
  res.writeHead(r.status, {
    'Content-Type': r.headers.get('content-type') ?? 'text/event-stream',
    'Cache-Control': 'no-cache, no-transform',
    Connection: 'keep-alive',
  });
  if (!r.body) return void res.end();
  const node = Readable.fromWeb(r.body as never);
  node.pipe(res);
  req.on('close', () => node.destroy());
}

/** Anything else (e.g. /api/enroll, /panel/*, static files) — forward as-is. */
async function passthroughGeneric(req: IncomingMessage, res: ServerResponse, state: OscarState, url: URL): Promise<void> {
  const body = req.method === 'GET' || req.method === 'HEAD' ? undefined : await readBody(req);
  const ct = headerStr(req.headers['content-type']);
  const r = await fetch(`${state.upstream}${url.pathname}${url.search}`, {
    method: req.method,
    headers: ct ? { 'Content-Type': ct } : undefined,
    body,
  });
  const buf = Buffer.from(await r.arrayBuffer());
  res.writeHead(r.status, { 'Content-Type': r.headers.get('content-type') ?? 'application/octet-stream' });
  res.end(buf);
}

function summarize(level: number, env: Record<string, unknown>, notes: string[]): string {
  if (notes.length) return notes[notes.length - 1].slice(0, 180);
  if (typeof env.hs === 'string') return `L${level} handshake ${env.hs}`;
  const msg = env.msg as Record<string, unknown> | undefined;
  if (msg && typeof msg.op === 'string') return `L${level} ${msg.op}`;
  if (typeof env.fmt === 'string') return `L${level} ${env.fmt} (${env.alg})`;
  if (typeof env.alg === 'string') return `L${level} ${env.alg}`;
  if ('error' in env) return `L${level} error`;
  return `L${level} message`;
}

function logEvent(
  state: OscarState,
  direction: 'req' | 'res',
  level: number,
  before: unknown,
  after: unknown,
  fired: string[],
  notes: string[],
): void {
  state.events.emit({
    direction,
    level,
    path: '/api/rpc',
    summary: summarize(level, (after ?? before) as Record<string, unknown>, notes),
    fired,
    before,
    after,
  });
}

async function handleRpc(req: IncomingMessage, res: ServerResponse, state: OscarState): Promise<void> {
  const level = Number(headerStr(req.headers['x-mydos-level']) ?? state.bankConfig.level) as Level;
  const raw = await readBody(req);
  let body: Record<string, unknown>;
  try {
    body = JSON.parse(raw || '{}') as Record<string, unknown>;
  } catch {
    return send(res, 400, { error: 'invalid JSON body' });
  }
  const before = structuredClone(body);

  // ── dh-mitm short-circuit: Oscar runs his own handshake/record round-trip. ──
  if (state.enabled('dh-mitm') && (level === 5 || level === 6)) {
    // L6: Oscar attempts the same trick against STS and is defeated — he can swap
    // his bB into sts2 but cannot re-sign it, so the client's ver_B(yB) fails.
    if (level === 6 && isSts1(body)) {
      try {
        const sts2 = await handleSts1(level, body as unknown as Sts1, state);
        logEvent(state, 'req', level, before, body, ['dh-mitm'], ["intercepted the client's sts1 and forwarded it to the bank"]);
        logEvent(state, 'res', level, { hs: 'sts2 (bank, bB swapped)' }, sts2, ['dh-mitm'], ["swapped bB in sts2 but can't re-sign it — the client's ver_B(yB) will fail [P p.185]"]);
        return send(res, 200, sts2);
      } catch (err) {
        return send(res, 200, { lvl: level, error: { code: 'HANDSHAKE_FAIL', message: err instanceof Error ? err.message : String(err) } });
      }
    }
    if (isDh1(body)) {
      try {
        const dh2 = await handleDh1(level, body, state);
        logEvent(state, 'req', level, before, body, ['dh-mitm'], ["intercepted client's dh1 — started two independent DH legs"]);
        logEvent(state, 'res', level, { hs: 'dh2 (from real bank, discarded)' }, dh2, ['dh-mitm'], ["sent the client a forged dh2 with Oscar's own YB"]);
        return send(res, 200, dh2);
      } catch (err) {
        return send(res, 200, { lvl: 5, error: { code: 'HANDSHAKE_FAIL', message: err instanceof Error ? err.message : String(err) } });
      }
    }
    if (isMitmRecord(body)) {
      try {
        const { envForClient, notes } = await handleRecord(level, body as EnvRecord, state);
        logEvent(state, 'req', level, before, envForClient, ['dh-mitm'], notes);
        return send(res, 200, envForClient);
      } catch (err) {
        return send(res, 200, { lvl: 5, error: { code: 'HANDSHAKE_FAIL', message: err instanceof Error ? err.message : String(err) } });
      }
    }
  }

  // ── generic rule pipeline ──
  const reqCtx: RuleCtx = { direction: 'req', level, env: body, state, notes: [] };
  const firedReq = runRules(reqCtx);

  if (body.__oscarDrop) {
    logEvent(state, 'req', level, before, body, firedReq, reqCtx.notes);
    return send(res, 200, { lvl: level, error: { code: 'BAD_REQUEST', message: 'no response — dropped by Oscar' } });
  }
  const delayMs = body.__oscarDelayMs as number | undefined;
  delete body.__oscarDrop;
  delete body.__oscarDelayMs;
  if (delayMs) await sleep(delayMs);

  logEvent(state, 'req', level, before, body, firedReq, reqCtx.notes);

  const upstreamResp = (await rpcToUpstream(state.upstream, level, body)) as Record<string, unknown>;
  const beforeRes = structuredClone(upstreamResp);
  const resCtx: RuleCtx = { direction: 'res', level, env: upstreamResp, state, notes: [] };
  const firedRes = runRules(resCtx);
  logEvent(state, 'res', level, beforeRes, upstreamResp, firedRes, resCtx.notes);

  send(res, 200, upstreamResp);
}
