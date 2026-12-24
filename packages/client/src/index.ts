// MyDosClient — the protocol driver shared by the web app, the Oscar tooling and
// the test harness. It performs the per-level handshake, seals requests, opens
// responses, and verifies everything the way a real client would, exposing each
// check so the UI can show what happened.

import {
  bigToHex, deriveSessionKeys, DH_GROUPS, dhKeygen, ecdsaKeygen, ecdsaSign, fromHex, hexToBig, hmac, modPow, randomBytes,
  sha256, toHex, utf8, type Bytes, type SessionKeys,
} from '@mydos/cryptolab';
import {
  challengeResponse, effectiveLogin, openAead, openL0, openL1, openL2, openL3, openRecord, passcodeKey,
  rsaPubFromHex, sealAead, sealL0, sealL1, sealL2, sealL3, sealRecord, sessionKeysFromDh, stsTranscript, verifyCert,
  verifyWithCert,
  type BankConfig, type Cert, type Check, type Hello, type Level, type Request, type Response,
} from '@mydos/protocol';

export interface Transport {
  /** POST a body to /api/rpc at the given level; returns the parsed response body. */
  rpc(level: Level, body: unknown): Promise<unknown>;
  hello(): Promise<Hello>;
  enroll(body: unknown): Promise<unknown>;
}

export interface DeviceIdentity {
  deviceId: string;
  label: string;
  account?: string;
  kaHex: string;
  ecSecretHex: string;
  ecPublicHex: string;
  cert?: Cert;
}

export interface Storage {
  load(): DeviceIdentity | null;
  save(id: DeviceIdentity): void;
  clear(): void;
}

export class MemoryStorage implements Storage {
  private id: DeviceIdentity | null = null;
  load() {
    return this.id;
  }
  save(id: DeviceIdentity) {
    this.id = id;
  }
  clear() {
    this.id = null;
  }
}

export interface RpcResult {
  resp: Response;
  checks: Check[];
}

export interface ClientOptions {
  transport: Transport;
  storage?: Storage;
  /** device clock offset in ms, for the timestamp-skew demo */
  clockOffsetMs?: number;
  onCheck?: (checks: Check[], ctx: string) => void;
}

const fetchTransport = (baseUrl: string): Transport => ({
  async rpc(level, body) {
    const r = await fetch(`${baseUrl}/api/rpc`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/mydos+json', 'X-MyDos-Level': String(level) },
      body: JSON.stringify(body),
    });
    return r.json();
  },
  async hello() {
    return (await fetch(`${baseUrl}/api/hello`)).json();
  },
  async enroll(body) {
    return (await fetch(`${baseUrl}/api/enroll`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })).json();
  },
});

export class MyDosClient {
  config!: BankConfig;
  hello!: Hello;
  device: DeviceIdentity | null;
  sid?: string;
  keys?: SessionKeys;
  user?: string;
  name?: string;
  seq = 0;
  nextNonce?: string;
  lastCheckList: Check[] = [];
  private opts: ClientOptions;
  private storage: Storage;

  constructor(opts: ClientOptions) {
    this.opts = opts;
    this.storage = opts.storage ?? new MemoryStorage();
    this.device = this.storage.load();
  }

  static withBaseUrl(baseUrl: string, extra: Partial<ClientOptions> = {}): MyDosClient {
    return new MyDosClient({ transport: fetchTransport(baseUrl), ...extra });
  }

  private ts(): number {
    return (this.hello?.serverTime ?? Date.now()) + (Date.now() - this.bootMs) + (this.opts.clockOffsetMs ?? 0);
  }
  private bootMs = Date.now();

  async refresh(): Promise<Hello> {
    this.hello = await this.opts.transport.hello();
    this.config = this.hello.config;
    this.bootMs = Date.now();
    return this.hello;
  }

  get level(): Level {
    return this.config.level;
  }

  // ─── Device identity & enrollment ─────────────────────────────────────────

  /** Generate a fresh device identity (ECDSA keypair + a placeholder Ka). */
  newDevice(label: string): DeviceIdentity {
    const ec = ecdsaKeygen();
    const d: DeviceIdentity = {
      deviceId: 'DEV-' + toHex(randomBytes(4)).toUpperCase(),
      label,
      kaHex: '',
      ecSecretHex: toHex(ec.secretKey),
      ecPublicHex: toHex(ec.publicKey),
    };
    this.device = d;
    this.storage.save(d);
    return d;
  }

  /**
   * Enroll against an account using the out-of-band master key Ka from the panel
   * QR/PIN. The proof = HMAC(Ka, deviceId‖devicePub) stops Oscar swapping the key.
   */
  async enroll(account: string, kaHex: string, label?: string): Promise<{ ok: boolean; name?: string; error?: string }> {
    if (!this.device) this.newDevice(label ?? 'device');
    const d = this.device!;
    d.kaHex = kaHex;
    d.account = account;
    const proof = toHex(hmac(sha256, fromHex(kaHex), utf8(d.deviceId + d.ecPublicHex)));
    const res = (await this.opts.transport.enroll({
      deviceId: d.deviceId,
      label: d.label,
      account,
      kaHex,
      devicePub: d.ecPublicHex,
      proof,
    })) as { ok?: boolean; name?: string; cert?: Cert; error?: string };
    if (res.ok && res.cert) {
      d.cert = res.cert;
      this.storage.save(d);
      return { ok: true, name: res.name };
    }
    return { ok: false, error: res.error ?? 'enrollment failed' };
  }

  // ─── Session establishment (handshake) ────────────────────────────────────

  async ensureSession(): Promise<void> {
    if (this.sid && this.keys && this.level >= 4) return;
    if (this.level < 4) return; // L0–L3 need no handshake
    if (this.level === 4) return this.kexL4();
    if (this.level === 5) return this.handshakeDh();
    return this.handshakeSts();
  }

  private requireDevice(): DeviceIdentity {
    if (!this.device?.account) throw new Error('device is not enrolled');
    return this.device;
  }

  private async kexL4(): Promise<void> {
    const d = this.requireDevice();
    const NA = toHex(randomBytes(3));
    const r2 = (await this.opts.transport.rpc(4, { lvl: 4, hs: 'kex1', dev: d.deviceId, NA })) as { sid: string; NB: string };
    this.sid = r2.sid;
    this.keys = deriveSessionKeys(fromHex(d.kaHex), fromHex(NA + r2.NB), 'L4-master-key');
    this.seq = 0;
  }

  private async handshakeDh(): Promise<void> {
    const group = DH_GROUPS[this.config.dhGroup];
    const kp = dhKeygen(group);
    const NA = toHex(randomBytes(3));
    const r2 = (await this.opts.transport.rpc(5, {
      lvl: 5, hs: 'dh1', group: group.id, p: bigToHex(group.p), g: bigToHex(group.g), YA: bigToHex(kp.y), NA,
    })) as { sid: string; YB: string; NB: string };
    const shared = modPow(hexToBig(r2.YB), kp.x, group.p);
    this.sid = r2.sid;
    this.keys = sessionKeysFromDh(shared, NA, r2.NB, 'L5-anon-DH');
    this.seq = 0;
    this.emit([{ name: 'Anonymous DH key agreement', ok: true, detail: `${group.name}; shared key established`, formula: 'K = YB^XA mod p', ref: '[C2 s28]' },
      { name: 'Server authentication', ok: false, detail: 'none — YB is unsigned, MITM possible', ref: '[C2 s30]' }], 'handshake');
  }

  private async handshakeSts(): Promise<void> {
    const d = this.requireDevice();
    const group = DH_GROUPS[this.config.dhGroup];
    const kp = dhKeygen(group);
    const NA = toHex(randomBytes(3));
    const r2 = (await this.opts.transport.rpc(this.level, {
      lvl: this.level, hs: 'sts1', dev: d.deviceId, group: group.id, p: bigToHex(group.p), g: bigToHex(group.g), bA: bigToHex(kp.y), NA,
    })) as { sid: string; bB: string; NB: string; certB: Cert; yB: string };
    const caPub = rsaPubFromHex(this.hello.caPub);
    const certCheck = verifyCert(caPub, r2.certB, Date.now(), this.hello.crl);
    const yBok = certCheck.ok && verifyWithCert(r2.certB, stsTranscript(r2.bB, bigToHex(kp.y)), fromHex(r2.yB));
    const checks: Check[] = [
      { name: 'ver_CA(cert_B)', ok: certCheck.ok, detail: certCheck.reason ?? `bank cert ${r2.certB.subject}`, ref: '[P §16.3]' },
      { name: 'ver_B(yB) over bB‖bA', ok: yBok, detail: yBok ? 'bank signature valid' : 'bank signature/cert INVALID — possible MITM', ref: '[P p.185]' },
    ];
    this.emit(checks, 'handshake');
    if (!yBok) throw new Error('STS: server authentication failed (' + (certCheck.reason ?? 'bad signature') + ')');
    const shared = modPow(hexToBig(r2.bB), kp.x, group.p);
    this.sid = r2.sid;
    this.keys = sessionKeysFromDh(shared, NA, r2.NB, 'L6-STS');
    this.seq = 0;
    // yA = sigA(bA ‖ bB) with the device's ECDSA key
    const yA = toHex(ecdsaSign(stsTranscript(bigToHex(kp.y), r2.bB), fromHex(d.ecSecretHex)));
    const r4 = (await this.opts.transport.rpc(this.level, { lvl: this.level, hs: 'sts3', sid: this.sid, certA: d.cert, yA })) as { ok?: boolean; error?: { message: string } };
    if (!('ok' in r4) || !r4.ok) throw new Error('STS: ' + (r4.error?.message ?? 'rejected'));
  }

  // ─── Request / response ────────────────────────────────────────────────────

  private emit(checks: Check[], ctx: string): void {
    this.lastCheckList = checks;
    this.opts.onCheck?.(checks, ctx);
  }

  async rpc(req: Request): Promise<RpcResult> {
    await this.ensureSession();
    const env = this.seal(req);
    const body = await this.opts.transport.rpc(this.level, env);
    return this.openResponse(body);
  }

  private seal(req: Request): unknown {
    const lvl = this.level;
    if (lvl === 0) return sealL0(req, this.sid);
    if (lvl === 1) return sealL1(req, this.sid);
    if (lvl === 2) return sealL2(this.config, req, this.sid, this.user ? accountNumberOf(this.user) : '');
    if (lvl === 3) return sealL3(this.config, req, undefined, this.sid);
    if (!this.keys || !this.sid) throw new Error('no session');
    this.seq += 1;
    const nonce = this.config.replay === 'nonce' ? this.nextNonce : undefined;
    if (lvl === 4 || lvl === 5) {
      return sealRecord({ cfg: this.config, keys: this.keys, sender: 'client', lvl, seq: this.seq, ts: this.ts(), dev: this.device?.deviceId, sid: this.sid, nonce }, req);
    }
    return sealAead({ keys: this.keys, sender: 'client', lvl: lvl as 6 | 7, sid: this.sid, seq: this.seq, ts: this.ts(), nonce }, req);
  }

  private openResponse(body: unknown): RpcResult {
    const env = body as { lvl: Level; error?: { code: string; message: string }; checks?: Check[]; next?: string };
    if (env.error) {
      this.emit(env.checks ?? [], 'error');
      return { resp: { ok: false, error: { code: env.error.code as never, message: env.error.message } }, checks: env.checks ?? [] };
    }
    let opened: { msg: Response; checks: Check[] };
    const lvl = env.lvl ?? this.level;
    if (lvl === 0) opened = openL0(body as never) as never;
    else if (lvl === 1) opened = openL1(body as never) as never;
    else if (lvl === 2) opened = openL2(this.config, body as never) as never;
    else if (lvl === 3) opened = openL3(body as never) as never;
    else if (lvl === 4 || lvl === 5) opened = openRecord({ cfg: this.config, keys: this.keys!, sender: 'server' }, body as never) as never;
    else opened = openAead({ cfg: this.config, keys: this.keys!, sender: 'server' }, body as never) as never;
    if (env.next) this.nextNonce = env.next;
    this.emit(opened.checks, 'response');
    return { resp: opened.msg, checks: opened.checks };
  }

  // ─── High-level operations ─────────────────────────────────────────────────

  async login(user: string, passcode: string): Promise<RpcResult> {
    await this.refresh();
    await this.ensureSession();
    const method = effectiveLogin(this.config);
    if (method === 'challenge' && this.level >= 4) {
      const ch = await this.rpc({ op: 'login.challenge', user });
      if (!ch.resp.ok || ch.resp.op !== 'login.challenge') return ch;
      const y = challengeResponse(passcodeKey(user, passcode), ch.resp.x);
      const r = await this.rpc({ op: 'login.response', user, y });
      if (r.resp.ok && r.resp.op === 'login') {
        this.user = r.resp.user;
        this.name = r.resp.name;
      }
      return r;
    }
    const r = await this.rpc({ op: 'login', user, passcode });
    if (r.resp.ok && r.resp.op === 'login') {
      this.sid = r.resp.sid;
      this.user = r.resp.user;
      this.name = r.resp.name;
    }
    return r;
  }

  balance() {
    return this.rpc({ op: 'balance' });
  }
  history() {
    return this.rpc({ op: 'history' });
  }
  directory() {
    return this.rpc({ op: 'directory' });
  }

  async transfer(to: string, amt: string, memo = ''): Promise<RpcResult> {
    let sig: string | undefined;
    let ts: number | undefined;
    // Sign high-value transfers on the device (non-repudiation) at L6/L7.
    if ((this.level === 6 || this.level === 7) && this.device?.cert && this.user) {
      ts = this.ts();
      const myNumber = accountNumberOf(this.user);
      const transcript = sha256(utf8(`MyDos-transfer|${myNumber}|${to}|${amt}|${ts}`));
      sig = toHex(ecdsaSign(transcript, fromHex(this.device.ecSecretHex)));
    }
    return this.rpc({ op: 'transfer', to, amt, memo, ts, sig });
  }

  async logout(): Promise<void> {
    try {
      await this.rpc({ op: 'logout' });
    } catch {
      /* ignore */
    }
    this.sid = undefined;
    this.keys = undefined;
    this.user = undefined;
    this.seq = 0;
  }

  reset(): void {
    this.storage.clear();
    this.device = null;
    this.sid = undefined;
    this.keys = undefined;
  }
}

// Mirror of the account-number mapping (client knows its own number from login/history).
import { ACCOUNTS } from '@mydos/protocol';
function accountNumberOf(id: string): string {
  return ACCOUNTS.find((a) => a.id === id)?.number ?? '';
}

export { fetchTransport };
