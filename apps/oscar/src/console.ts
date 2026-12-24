// Oscar's control API — the "attacker console" backend. Plain node:http, same
// style as the bank's /panel/* API (apps/server/src/http.ts), but on its own
// port (PORTS.oscarConsole, 9090) so it can run even when the proxy is pointed
// at a different upstream. CORS is wide open: this is a classroom tool, not a
// production service.

import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { extname, join, normalize } from 'node:path';
import { fileURLToPath } from 'node:url';
import { analysis, bigToHex, des, DH_GROUPS, fromHex, hexToBig, toHex, vigenerePrintable, type Bytes, type DhGroupId } from '@mydos/cryptolab';
import { APP_KEY_DES, DES_BRUTE_BASE, DES_BRUTE_BITS, PORTS, VIGENERE_KEY } from '@mydos/protocol';
import type { OscarState } from './state.ts';
import { rpcToUpstream } from './upstream.ts';

// Serve Oscar's own web console (apps/web/dist/oscar.html) from this port, so the
// UI is same-origin with the /oscar/* API and needs no cross-origin config.
const WEB_DIST = fileURLToPath(new URL('../../web/dist/', import.meta.url));
const MIME: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.webmanifest': 'application/manifest+json',
};

function serveStatic(path: string, res: ServerResponse): void {
  if (!existsSync(WEB_DIST)) {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end('<!doctype html><title>Oscar</title><p style="font:16px sans-serif;padding:40px">Build the web app first: <code>pnpm --filter @mydos/web build</code></p>');
    return;
  }
  const rel = normalize(path === '/' ? '/oscar.html' : path).replace(/^(\.\.[/\\])+/, '');
  let file = join(WEB_DIST, rel);
  if (!existsSync(file) || statSync(file).isDirectory()) file = join(WEB_DIST, 'oscar.html');
  if (!existsSync(file)) {
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('not found');
    return;
  }
  res.writeHead(200, { 'Content-Type': MIME[extname(file)] ?? 'application/octet-stream' });
  res.end(readFileSync(file));
}

function cors(res: ServerResponse): void {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
}

function send(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(body));
}

async function readJson(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  for await (const c of req) chunks.push(c as Buffer);
  const raw = Buffer.concat(chunks).toString('utf8');
  return raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
}

export function startConsole(state: OscarState): { close(): void } {
  const server = createServer((req, res) => void handle(req, res, state));
  server.listen(PORTS.oscarConsole, () => console.log(`  oscar console    http://0.0.0.0:${PORTS.oscarConsole}`));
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
    switch (url.pathname) {
      case '/oscar/state':
        if (req.method === 'GET') return send(res, 200, getState(state));
        break;
      case '/oscar/rule':
        if (req.method === 'POST') return send(res, 200, await postRule(req, state));
        break;
      case '/oscar/config':
        if (req.method === 'POST') return send(res, 200, await postConfig(req, state));
        break;
      case '/oscar/replay':
        if (req.method === 'POST') return send(res, 200, await postReplay(req, state));
        break;
      case '/oscar/analyze':
        if (req.method === 'POST') return send(res, 200, await postAnalyze(req, state));
        break;
      case '/oscar/events':
        if (req.method === 'GET') return state.events.subscribe(res);
        break;
      case '/oscar/clear':
        if (req.method === 'POST') return send(res, 200, postClear(state));
        break;
      default:
        // Anything that isn't an /oscar/* API route is the web console UI.
        if (req.method === 'GET' && !url.pathname.startsWith('/oscar/')) return serveStatic(url.pathname, res);
        break;
    }
    send(res, 404, { error: `no such route ${req.method} ${url.pathname}` });
  } catch (err) {
    send(res, 400, { error: err instanceof Error ? err.message : String(err) });
  }
}

function getState(state: OscarState) {
  return {
    rules: state.rules.map((r) => ({ id: r.id, label: r.label, ref: r.ref, enabled: r.enabled })),
    log: state.events.log,
    artifacts: state.artifacts,
    config: {
      upstream: state.upstream,
      oscarAccount: state.oscarAccount,
      flip: state.flip,
      flipBlock0: state.flipBlock0,
      modifyAmountTo: state.modifyAmountTo,
      delayMs: state.delayMs,
    },
    bankConfig: state.bankConfig,
  };
}

async function postRule(req: IncomingMessage, state: OscarState) {
  const body = (await readJson(req)) as { id?: string; enabled?: boolean };
  const rule = body.id ? state.rule(body.id) : undefined;
  if (!rule) return { ok: false, error: `unknown rule ${body.id}` };
  rule.enabled = !!body.enabled;
  state.events.emit({ direction: 'info', level: 0, path: '/oscar/rule', summary: `rule ${rule.id} -> ${rule.enabled ? 'ON' : 'off'}`, fired: [], before: null, after: rule });
  return { ok: true, rules: state.rules.map((r) => ({ id: r.id, label: r.label, ref: r.ref, enabled: r.enabled })) };
}

interface ConfigBody {
  upstream?: string;
  oscarAccount?: string;
  flip?: Partial<{ offset: number; known: string; wanted: string }>;
  flipBlock0?: Partial<{ known: string; wanted: string }>;
  modifyAmountTo?: string;
  delayMs?: number;
}

async function postConfig(req: IncomingMessage, state: OscarState) {
  const body = (await readJson(req)) as ConfigBody;
  if (typeof body.upstream === 'string' && body.upstream) state.upstream = body.upstream;
  if (typeof body.oscarAccount === 'string' && body.oscarAccount) state.oscarAccount = body.oscarAccount;
  if (body.flip) state.flip = { ...state.flip, ...body.flip };
  if (body.flipBlock0) state.flipBlock0 = { ...state.flipBlock0, ...body.flipBlock0 };
  if (typeof body.modifyAmountTo === 'string' && body.modifyAmountTo) state.modifyAmountTo = body.modifyAmountTo;
  if (typeof body.delayMs === 'number' && body.delayMs >= 0) state.delayMs = body.delayMs;
  return { ok: true, config: getState(state).config };
}

async function postReplay(req: IncomingMessage, state: OscarState) {
  const body = (await readJson(req)) as { level?: number; body?: unknown };
  if (typeof body.level !== 'number' || body.body === undefined) return { ok: false, error: 'need {level, body}' };
  const response = await rpcToUpstream(state.upstream, body.level, body.body);
  state.events.emit({
    direction: 'info',
    level: body.level,
    path: '/oscar/replay',
    summary: `replayed a captured L${body.level} request`,
    fired: ['replay'],
    before: body.body,
    after: response,
  });
  return { ok: true, response };
}

// ─── Cryptanalysis dispatch [see packages/cryptolab/src/analysis.ts] ──────

type AnalyzeBody =
  | { kind: 'crack-dlp'; group?: DhGroupId; p?: string; g?: string; YA?: string }
  | { kind: 'factor'; n: string }
  | { kind: 'vigenere'; ct?: string; crib?: string }
  | { kind: 'lcg-next'; token: string }
  | { kind: 'des-brute'; nbits?: number };

async function postAnalyze(req: IncomingMessage, state: OscarState) {
  const body = (await readJson(req)) as AnalyzeBody;
  switch (body.kind) {
    case 'crack-dlp':
      return analyzeCrackDlp(body, state);
    case 'factor':
      return analyzeFactor(body);
    case 'vigenere':
      return analyzeVigenere(body, state);
    case 'lcg-next':
      return analyzeLcgNext(body);
    case 'des-brute':
      return analyzeDesBrute(body);
    default:
      return { ok: false, error: `unknown analyze kind ${(body as { kind?: string }).kind}` };
  }
}

/**
 * Known-plaintext DES exhaustive key search [P p.51, C1 s52]. The L2 app key is
 * the real 56-bit DES key MyDos uses, but for a live demo only its lowest `nbits`
 * effective bits are treated as unknown to Oscar; the rest equal DES_BRUTE_BASE.
 * Oscar knows one plaintext block (the fixed bank-name block of every transfer
 * record) and its ciphertext, and searches. We report the measured key rate and
 * extrapolate it to the full 2^56 keyspace — the EFF "DES is dead" number.
 */
function analyzeDesBrute(body: Extract<AnalyzeBody, { kind: 'des-brute' }>) {
  const nbits = Math.max(1, Math.min(28, body.nbits ?? DES_BRUTE_BITS));
  const knownPt: Bytes = fromHex('4d79446f73212121'); // "MyDos!!!" — the record's bank-name block
  const knownCt = des(APP_KEY_DES).encryptBlock(knownPt);
  const r = analysis.desBruteForce(DES_BRUTE_BASE, nbits, knownPt, knownCt);
  // DES ignores the 8 parity bits, so compare the effective key (parity stripped).
  const effective = (b: Bytes) => toHex(b.map((x) => x & 0xfe));
  return {
    ok: r.key !== null,
    nbits,
    keyHex: r.key ? toHex(r.key) : null,
    recoveredAppKey: r.key ? effective(r.key) === effective(APP_KEY_DES) : false,
    tried: r.tried,
    ms: Math.round(r.ms),
    keysPerSec: Math.round(r.perSecond),
    fullDesYears: r.fullDesYears,
    note: `searched 2^${nbits} keys at ~${(r.perSecond / 1e6).toFixed(1)}M keys/s; full 2^56 DES ≈ ${r.fullDesYears.toFixed(1)} yr on one core (EFF's 1998 machine: ~56 h)`,
  };
}

/** Shanks' BSGS, or Pohlig–Hellman when the group's order is smooth [P §8.3]. */
function analyzeCrackDlp(body: Extract<AnalyzeBody, { kind: 'crack-dlp' }>, state: OscarState) {
  const captured = state.artifacts.capturedDh;
  const groupId = body.group ?? (captured?.group as DhGroupId | undefined);
  const group = groupId ? DH_GROUPS[groupId] : undefined;
  const YAHex = body.YA ?? captured?.YA;
  if (!group || !YAHex) return { ok: false, error: 'need a DH group and YA (or a captured DH handshake to use as default)' };
  const g = body.g ? hexToBig(body.g) : group.g;
  const p = body.p ? hexToBig(body.p) : group.p;
  const y = hexToBig(YAHex);
  const t0 = Date.now();
  const x = group.orderFactors ? analysis.pohligHellman(g, y, p, group.order, group.orderFactors) : analysis.bsgs(g, y, p, group.order);
  const ms = Date.now() - t0;
  return {
    ok: x !== null,
    method: group.orderFactors ? 'pohligHellman' : 'bsgs',
    group: group.id,
    x: x !== null ? bigToHex(x) : null,
    ms,
    note: group.orderFactors ? group.note : `|G| ~ 2^${group.p.toString(2).length}; BSGS is O(sqrt(order))`,
  };
}

/** Pollard's rho factoring [C2 s20–24, P §7.6]. */
function analyzeFactor(body: Extract<AnalyzeBody, { kind: 'factor' }>) {
  if (!body.n) return { ok: false, error: 'need n (hex)' };
  const n = hexToBig(body.n);
  const t0 = Date.now();
  const p = analysis.pollardRho(n);
  const ms = Date.now() - t0;
  if (!p) return { ok: false, ms };
  const q = n / p;
  return { ok: true, p: bigToHex(p), q: bigToHex(q), ms };
}

/** Known-plaintext crib attack on L1 Vigenère [C1 s21]. Defaults to the captured ciphertext/the JSON prefix crib. */
function analyzeVigenere(body: Extract<AnalyzeBody, { kind: 'vigenere' }>, state: OscarState) {
  const ct = body.ct ?? state.artifacts.capturedVigenere?.ct;
  if (!ct) return { ok: false, error: 'need ct (or a captured L1 message)' };
  const crib = body.crib ?? '{"op":"';
  const key = analysis.vigenereCrib(ct, crib);
  if (!key) return { ok: false, crib };
  let plaintext: string | undefined;
  try {
    plaintext = vigenerePrintable(ct, key, true);
  } catch {
    /* best-effort */
  }
  return { ok: true, key, usedAppKey: key === VIGENERE_KEY, plaintext };
}

/** An LCG's next output follows deterministically from the last one [P §2.2]. */
function analyzeLcgNext(body: Extract<AnalyzeBody, { kind: 'lcg-next' }>) {
  if (!body.token) return { ok: false, error: 'need token (hex)' };
  return { ok: true, next: analysis.lcgPredictNextToken(body.token) };
}

function postClear(state: OscarState) {
  state.events.clear();
  return { ok: true };
}
