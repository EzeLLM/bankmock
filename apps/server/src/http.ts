// HTTP surface of the bank. Serves the built web app and the JSON API. During
// development the Vite dev server proxies /api and /events here (see apps/web/vite.config.ts).

import { createServer as createHttp, type IncomingMessage, type ServerResponse } from 'node:http';
import { createSecureServer } from 'node:http2';
import { readFileSync, existsSync, statSync, appendFileSync } from 'node:fs';
import { extname, join, normalize } from 'node:path';
import { fileURLToPath } from 'node:url';
import { fromHex, toHex, randomBytes } from '@mydos/cryptolab';
import {
  DEFAULT_CONFIG, LEVELS, type BankConfig, type Cert, type EnrollRequest, type Hello, type Level,
} from '@mydos/protocol';
import { Engine } from './engine.ts';
import { BankState } from './state.ts';
import { KDC_VARIANTS, runKdcExchange, runKdcReplay } from './kdc.ts';

const MIME: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.webmanifest': 'application/manifest+json',
  '.mobileconfig': 'application/x-apple-aspen-config',
};

const WEB_DIST = fileURLToPath(new URL('../../web/dist/', import.meta.url));

function cors(res: ServerResponse): void {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-MyDos-Level');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
}

function send(res: ServerResponse, status: number, body: unknown, type = 'application/json'): void {
  const data = typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body);
  res.writeHead(status, { 'Content-Type': type });
  res.end(data);
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const c of req) chunks.push(c as Buffer);
  return Buffer.concat(chunks).toString('utf8');
}

function hello(st: BankState, tlsPort: number): Hello {
  return {
    bank: 'MyDos',
    slogan: 'Managing the trillions of earth',
    config: st.config,
    caPub: st.ca.pubHex,
    crl: st.crl,
    serverTime: Date.now(),
    tlsPort,
  };
}

export interface ServerOptions {
  httpPort: number;
  tlsPort?: number;
  tls?: { key: Buffer; cert: Buffer };
  keylogPath?: string;
}

export function createBank(st: BankState, engine: Engine, opts: ServerOptions) {
  const handler = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    cors(res);
    const url = new URL(req.url ?? '/', 'http://localhost');
    const path = url.pathname;
    if (req.method === 'OPTIONS') return void res.writeHead(204).end();

    try {
      // ─── Public bank API ───────────────────────────────────────────────
      if (path === '/api/hello') return send(res, 200, hello(st, opts.tlsPort ?? 8443));
      if (path === '/api/events') return st.hub.subscribe(res);

      if (path === '/api/rpc' && req.method === 'POST') {
        const level = Number(req.headers['x-mydos-level'] ?? st.config.level) as Level;
        const body = JSON.parse((await readBody(req)) || '{}');
        const out = engine.handle(level, body);
        return send(res, out.status, out.body);
      }

      // ─── KDC / Needham–Schroeder lab (mirror of the :8090 API, same-origin) ──
      if (path === '/api/kdc/variants') return send(res, 200, { variants: KDC_VARIANTS });
      if (path === '/api/kdc/run' && req.method === 'POST') {
        const b = JSON.parse((await readBody(req)) || '{}');
        return send(res, 200, runKdcExchange(st, b.variant, b.from, b.to, b.note));
      }
      if (path === '/api/kdc/replay' && req.method === 'POST') {
        const b = JSON.parse((await readBody(req)) || '{}');
        return send(res, 200, runKdcReplay(st, b.variant, b.from, b.to));
      }

      if (path === '/api/enroll' && req.method === 'POST') {
        const b = JSON.parse(await readBody(req)) as EnrollRequest & { account: string; kaHex: string };
        const result = engine.enroll(b.deviceId, b.label, b.account, fromHex(b.kaHex || '00'), b.devicePub, b.proof);
        return send(res, 200, { ok: true, ...result });
      }

      // ─── Panel / control API (same process; locked to GET/POST JSON) ────
      if (path.startsWith('/panel/')) return handlePanel(st, engine, path.slice('/panel/'.length), req, res, await maybeBody(req));

      // ─── Static web app ────────────────────────────────────────────────
      if (req.method === 'GET') return serveStatic(path, res);

      send(res, 405, { error: 'method not allowed' });
    } catch (err) {
      send(res, 400, { error: err instanceof Error ? err.message : String(err) });
    }
  };

  const servers: Array<{ close: () => void }> = [];
  const http = createHttp((req, res) => void handler(req, res));
  http.listen(opts.httpPort, () => console.log(`  bank  http://0.0.0.0:${opts.httpPort}`));
  servers.push(http);

  if (opts.tls && opts.tlsPort) {
    const h2 = createSecureServer({ ...opts.tls, allowHTTP1: true, minVersion: 'TLSv1.3' });
    h2.on('request', (req, res) => void handler(req as unknown as IncomingMessage, res as unknown as ServerResponse));
    if (opts.keylogPath) {
      // Wireshark decrypts TLS 1.3 from this NSS key log [P ch17]. The server-level
      // 'keylog' event fires DURING the handshake; listening on 'secureConnection'
      // would attach too late and miss the handshake-traffic secrets.
      h2.on('keylog', (line: Buffer) => appendFileSync(opts.keylogPath!, line));
    }
    h2.listen(opts.tlsPort, () => console.log(`  bank  https://0.0.0.0:${opts.tlsPort} (TLS 1.3)`));
    servers.push(h2);
  }
  return { close: () => servers.forEach((s) => s.close()) };
}

async function maybeBody(req: IncomingMessage): Promise<unknown> {
  if (req.method !== 'POST') return undefined;
  const raw = await readBody(req);
  return raw ? JSON.parse(raw) : {};
}

function handlePanel(st: BankState, engine: Engine, action: string, req: IncomingMessage, res: ServerResponse, body: unknown): void {
  switch (action) {
    case 'state':
      return send(res, 200, panelState(st));
    case 'config': {
      st.config = { ...st.config, ...(body as Partial<BankConfig>) };
      st.hub.emit({ level: st.config.level, kind: 'config', title: `⚙ config updated`, values: configValues(st.config) });
      return send(res, 200, { ok: true, config: st.config });
    }
    case 'level': {
      st.config.level = Number((body as { level: number }).level) as Level;
      st.hub.emit({ level: st.config.level, kind: 'config', title: `⚙ security level → ${LEVELS[st.config.level].title}` });
      return send(res, 200, { ok: true, config: st.config });
    }
    case 'revoke': {
      const serial = (body as { serial: string }).serial;
      if (!st.crl.includes(serial)) st.crl.push(serial);
      st.hub.emit({ level: st.config.level, kind: 'info', title: `⛔ revoked certificate ${serial} (added to CRL)` });
      return send(res, 200, { ok: true, crl: st.crl });
    }
    case 'leak-key': {
      const sid = (body as { sid?: string }).sid ?? [...st.sessions.keys()].at(-1);
      const sess = sid ? st.sessions.get(sid) : undefined;
      if (sess?.keys) {
        st.leaks.oldSessionKey = { sid: sess.sid, keysHex: toHex(sess.keys.kEncC2S) };
        st.hub.emit({ level: st.config.level, kind: 'info', title: `🔓 leaked session key for ${sess.sid} (Denning–Sacco setup)`, values: { kEnc: toHex(sess.keys.kEncC2S) } });
      }
      return send(res, 200, { ok: true, leak: st.leaks.oldSessionKey });
    }
    case 'clear-log':
      st.hub.clear();
      return send(res, 200, { ok: true });
    case 'enroll-code': {
      const account = (body as { account: string }).account;
      if (!st.accounts.has(account)) return send(res, 404, { error: 'unknown account' });
      const ka = randomBytes(16);
      st.pendingEnroll.set(account, ka);
      const kaHex = toHex(ka);
      const pin = String(Math.floor(100000 + Math.random() * 900000));
      st.hub.emit({ level: st.config.level, kind: 'info', title: `🔑 enrollment code issued for ${account} (Ka shown out-of-band)` });
      // The fragment (#…) never leaves the phone, so Ka travels only over the QR/optical channel [KD s6].
      return send(res, 200, { ok: true, account, kaHex, pin, url: `/app.html#enroll=${account}.${kaHex}` });
    }
    case 'reset':
      st.reset();
      return send(res, 200, { ok: true });
    default:
      return send(res, 404, { error: `unknown panel action ${action}` });
  }
}

function configValues(c: BankConfig): Record<string, string> {
  return {
    level: String(c.level), l2: c.l2Cipher, l3: c.l3Mode, mac: c.macAlg, replay: c.replay,
    dh: c.dhGroup, tokens: c.sessionTokens, padding: String(c.padding),
  };
}

function panelState(st: BankState) {
  return {
    config: st.config,
    levels: LEVELS,
    accounts: [...st.accounts.values()].map((a) => ({ id: a.id, name: a.name, number: a.number, device: a.device, color: a.color, balance: a.balance.toString(), passcode: a.passcode })),
    devices: [...st.devices.values()].map((d) => ({ deviceId: d.deviceId, label: d.label, account: d.account, cert: d.cert, enrolledAt: d.enrolledAt })),
    sessions: [...st.sessions.values()].map((s) => ({ sid: s.sid, level: s.level, user: s.user, dev: s.dev, authed: s.authed, hasKeys: !!s.keys })),
    ledger: st.ledger.slice(-40).reverse(),
    crl: st.crl,
    serverCert: st.server.cert,
    caPub: st.ca.pubHex,
    leaks: st.leaks,
  };
}

function serveStatic(path: string, res: ServerResponse): void {
  if (!existsSync(WEB_DIST)) {
    return send(res, 200, devPlaceholder(), 'text/html; charset=utf-8');
  }
  let rel = normalize(path === '/' ? '/app.html' : path).replace(/^(\.\.[/\\])+/, '');
  let file = join(WEB_DIST, rel);
  if (!existsSync(file) || statSync(file).isDirectory()) {
    // SPA fallback to the matching entry page.
    const entry = path.startsWith('/panel') ? 'panel.html' : path.startsWith('/oscar') ? 'oscar.html' : 'app.html';
    file = join(WEB_DIST, entry);
  }
  if (!existsSync(file)) return send(res, 404, 'not found', 'text/plain');
  send(res, 200, readFileSync(file), MIME[extname(file)] ?? 'application/octet-stream');
}

function devPlaceholder(): string {
  return `<!doctype html><meta charset=utf8><title>MyDos</title><body style="font:16px system-ui;max-width:40rem;margin:4rem auto;padding:0 1rem">
  <h1>MyDos Bank — API is up</h1>
  <p>The web app is not built yet. Run <code>pnpm web:dev</code> for the dev server, or <code>pnpm web:build</code> to build it here.</p>
  <p>API: <a href="/api/hello">/api/hello</a></p></body>`;
}

export { DEFAULT_CONFIG, type Cert };
