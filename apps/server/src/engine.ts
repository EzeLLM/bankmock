// The protocol engine. One entry point, handle(), takes a parsed request body
// (a handshake message or a data envelope) and returns the response body, emitting
// a BankEvent at every crypto and ledger step so the panel can draw the exchange.

import {
  bigToHex, deriveSessionKeys, DH_GROUPS, dhKeygen, dhShared, dhValidatePublic, fromHex, hexToBig, randomBytes, sha256,
  toHex, utf8, type Bytes,
} from '@mydos/cryptolab';
import {
  accountByNumber, BANK, formatAmount, openAead, openL0, openL1, openL2, openL3, openRecord, parseAmount,
  rsaPubFromHex, sealAead, sealL0, sealL1, sealL2, sealL3, sealRecord, sessionKeysFromDh, stsTranscript,
  verifyCert, verifyWithCert, ProtocolError,
  type BankEvent, type Cert, type Check, type Envelope, type Handshake, type Level, type Msg, type Request, type Response,
} from '@mydos/protocol';
import { hmac, rsaSignPkcs1 } from '@mydos/cryptolab';
import { passcodeKey, challengeResponse, verifyChallengeResponse } from './auth.ts';
import { issueDeviceCert } from './pki.ts';
import { BankState, type Account, type Session } from './state.ts';

type Body = Handshake | Envelope | Record<string, unknown>;

const now = () => Date.now();
const nonce24 = () => toHex(randomBytes(3));

/** The bytes a transfer signature covers (device signs; bank verifies) — non-repudiation [C2 s40]. */
export function transferTranscript(from: string, to: string, amt: string, ts: number): Bytes {
  return sha256(utf8(`MyDos-transfer|${from}|${to}|${amt}|${ts}`));
}

export class Engine {
  st: BankState;
  constructor(st: BankState) {
    this.st = st;
  }

  private emit(e: Omit<BankEvent, 'id' | 't'>): void {
    this.st.hub.emit(e);
  }

  get cfg() {
    return this.st.config;
  }

  /** Main dispatch. `fromClient` is always true for the public API; the server seals replies. */
  handle(level: Level, body: Body): { status: number; body: unknown } {
    try {
      if ('hs' in body) return { status: 200, body: this.handshake(body as Handshake) };
      return { status: 200, body: this.data(level, body as Envelope) };
    } catch (err) {
      if (err instanceof ProtocolError) {
        this.emit({ level, kind: 'error', title: `✗ ${err.code}: ${err.message}`, ok: false, checks: err.checks });
        return { status: 200, body: { lvl: level, error: { code: err.code, message: err.message }, checks: err.checks } };
      }
      const message = err instanceof Error ? err.message : String(err);
      this.emit({ level, kind: 'error', title: `✗ ${message}`, ok: false });
      return { status: 200, body: { lvl: level, error: { code: 'BAD_REQUEST', message } } };
    }
  }

  // ─── Handshakes ──────────────────────────────────────────────────────────

  private handshake(hs: Handshake): unknown {
    switch (hs.hs) {
      case 'kex1':
        return this.kex1(hs);
      case 'dh1':
        return this.dh1(hs);
      case 'sts1':
        return this.sts1(hs);
      case 'sts3':
        return this.sts3(hs);
      default:
        throw new ProtocolError('HANDSHAKE_FAIL', `unexpected handshake ${(hs as Handshake).hs}`);
    }
  }

  /** L4: derive session keys from the device master key Ka and both nonces. */
  private kex1(hs: Extract<Handshake, { hs: 'kex1' }>) {
    const dev = this.st.devices.get(hs.dev);
    if (!dev) throw new ProtocolError('NOT_ENROLLED', `device ${hs.dev} is not enrolled`);
    const s = this.st.createSession(4, hs.dev);
    s.user = dev.account;
    s.naHex = hs.NA;
    s.nbHex = nonce24();
    s.keys = deriveSessionKeys(dev.ka, fromHex(hs.NA + s.nbHex), 'L4-master-key');
    this.emit({
      level: 4,
      kind: 'step',
      actor: 'server',
      title: 'L4 key agreement from master key Ka',
      sid: s.sid,
      dev: hs.dev,
      values: { Ka: toHex(dev.ka).slice(0, 16) + '…', NA: hs.NA, NB: s.nbHex },
      formula: 'k_enc,k_mac = HKDF(Ka, NA‖NB)',
      ref: '[KD s4]',
    });
    return { lvl: 4, hs: 'kex2', sid: s.sid, NB: s.nbHex };
  }

  /** L5: anonymous Diffie–Hellman. */
  private dh1(hs: Extract<Handshake, { hs: 'dh1' }>) {
    const group = DH_GROUPS[hs.group];
    if (!group) throw new ProtocolError('HANDSHAKE_FAIL', `unknown group ${hs.group}`);
    const YA = hexToBig(hs.YA);
    dhValidatePublic(group, YA);
    const kp = dhKeygen(group);
    const shared = dhShared(group, kp.x, YA);
    const s = this.st.createSession(5);
    s.dhPriv = kp.x;
    s.naHex = hs.NA;
    s.nbHex = nonce24();
    s.bAHex = hs.YA;
    s.bBHex = bigToHex(kp.y);
    s.keys = sessionKeysFromDh(shared, hs.NA, s.nbHex, 'L5-anon-DH');
    this.emit({
      level: 5,
      kind: 'step',
      actor: 'server',
      title: `L5 anonymous DH · ${group.name}`,
      sid: s.sid,
      values: { 'p (bits)': String(group.p.toString(2).length), YA: short(hs.YA), YB: short(s.bBHex), K: short(bigToHex(shared)) },
      formula: 'K = YA^XB mod p = α^(XA·XB)',
      ref: '[C2 s28]',
    });
    this.emit({
      level: 5,
      kind: 'check',
      actor: 'server',
      title: 'No authentication of YA / YB',
      sid: s.sid,
      ok: false,
      checks: [{ name: 'Entity authentication', ok: false, detail: 'anonymous DH → man-in-the-middle possible', ref: '[C2 s30]' }],
    });
    return { lvl: 5, hs: 'dh2', sid: s.sid, YB: s.bBHex, NB: s.nbHex };
  }

  /** L6/7: Station-to-Station — DH plus mutual certificate-authenticated signatures. */
  private sts1(hs: Extract<Handshake, { hs: 'sts1' }>) {
    const group = DH_GROUPS[hs.group];
    if (!group) throw new ProtocolError('HANDSHAKE_FAIL', `unknown group ${hs.group}`);
    const bA = hexToBig(hs.bA);
    dhValidatePublic(group, bA);
    const kp = dhKeygen(group);
    const shared = dhShared(group, kp.x, bA);
    const s = this.st.createSession(hs.lvl, hs.dev);
    s.dhPriv = kp.x;
    s.naHex = hs.NA;
    s.nbHex = nonce24();
    s.bAHex = hs.bA;
    s.bBHex = bigToHex(kp.y);
    s.keys = sessionKeysFromDh(shared, hs.NA, s.nbHex, 'L6-STS');
    // yB = sigB(bB ‖ bA), the bank's RSA signature over the DH transcript
    const yB = toHex(rsaSignPkcs1(this.st.server.rsaPriv, stsTranscript(s.bBHex, s.bAHex)));
    this.emit({
      level: hs.lvl,
      kind: 'step',
      actor: 'server',
      title: 'L6 Station-to-Station: sign DH transcript',
      sid: s.sid,
      values: { bB: short(s.bBHex), K: short(bigToHex(shared)), certB: this.st.server.cert.subject },
      formula: 'yB = sig_B(bB‖bA);  kAB = bA^XB',
      ref: '[P p.185]',
    });
    return { lvl: hs.lvl, hs: 'sts2', sid: s.sid, bB: s.bBHex, NB: s.nbHex, certB: this.st.server.cert, yB };
  }

  /** L6/7: verify the device's certificate and its signature over the transcript. */
  private sts3(hs: Extract<Handshake, { hs: 'sts3' }>) {
    const s = this.st.sessions.get(hs.sid);
    if (!s || (s.level !== 6 && s.level !== 7)) throw new ProtocolError('HANDSHAKE_FAIL', 'no STS session');
    const certA: Cert = hs.certA;
    const caPub = rsaPubFromHex(this.st.ca.pubHex);
    const certCheck = verifyCert(caPub, certA, now(), this.st.crl);
    const transcript = stsTranscript(s.bAHex!, s.bBHex!); // sigA is over (bA ‖ bB)
    const sigOk = certCheck.ok && verifyWithCert(certA, transcript, fromHex(hs.yA));
    const checks: Check[] = [
      { name: 'ver_CA(cert_A)', ok: certCheck.ok, detail: certCheck.reason ?? `issued to ${certA.subject}`, ref: '[P §16.3]' },
      { name: 'ver_A(yA)', ok: sigOk, detail: sigOk ? 'device signature over bA‖bB valid' : 'signature/cert invalid', formula: 'ver_A(bA‖bB, yA)', ref: '[P p.185]' },
    ];
    if (!sigOk) throw new ProtocolError('CERT_INVALID', certCheck.reason ?? 'STS verification failed', checks);
    s.user = certA.account;
    s.authed = false; // still needs passcode login
    this.emit({ level: s.level, kind: 'check', actor: 'server', title: '✓ STS mutual authentication', sid: s.sid, ok: true, checks });
    return { lvl: s.level, hs: 'sts4', sid: s.sid, ok: true };
  }

  // ─── Data phase ────────────────────────────────────────────────────────────

  private data(level: Level, env: Envelope): unknown {
    const opened = this.open(level, env);
    const s = env.sid ? this.st.sessions.get(env.sid) : undefined;
    this.replayCheck(level, env, s, opened.msg);
    this.emit({
      level,
      kind: 'rx',
      actor: 'client',
      title: `▶ ${describe(opened.msg)}`,
      sid: env.sid,
      dev: 'dev' in env ? (env as { dev?: string }).dev : undefined,
      checks: opened.checks,
      values: wireValues(env),
    });
    const resp = this.dispatch(level, opened.msg as Request, s, env);
    return this.seal(level, resp, s, env);
  }

  private open(level: Level, env: Envelope): { msg: Msg; checks: Check[] } {
    switch (env.lvl) {
      case 0:
        return openL0(env);
      case 1:
        return openL1(env);
      case 2:
        return openL2(this.cfg, env);
      case 3:
        return openL3(env);
      case 4:
      case 5: {
        const s = this.session(env.sid);
        if (!s.keys) throw new ProtocolError('NO_SESSION', 'session has no keys');
        return openRecord({ cfg: this.cfg, keys: s.keys, sender: 'client' }, env);
      }
      case 6:
      case 7: {
        const s = this.session(env.sid);
        if (!s.keys) throw new ProtocolError('NO_SESSION', 'session has no keys');
        return openAead({ cfg: this.cfg, keys: s.keys, sender: 'client' }, env);
      }
      default:
        throw new ProtocolError('LEVEL_MISMATCH', `unsupported level ${(env as Envelope).lvl}`);
    }
  }

  private session(sid?: string): Session {
    const s = sid ? this.st.sessions.get(sid) : undefined;
    if (!s) throw new ProtocolError('NO_SESSION', 'unknown or expired session');
    return s;
  }

  private replayCheck(level: Level, env: Envelope, s: Session | undefined, msg: Msg): void {
    if (level < 4 || !s) return;
    const e = env as { seq?: number; ts?: number; nonce?: string };
    const mode = this.cfg.replay;
    const isTransfer = 'op' in msg && msg.op === 'transfer';
    const fail = (code: 'REPLAY' | 'STALE_TIMESTAMP' | 'BAD_NONCE', detail: string, ref: string): never => {
      throw new ProtocolError(code, detail, [{ name: `Replay defense (${mode})`, ok: false, detail, ref }]);
    };
    if (mode === 'seq') {
      if (typeof e.seq !== 'number' || e.seq <= s.rxSeq) fail('REPLAY', `seq ${e.seq} ≤ last ${s.rxSeq}`, '[KD s29]');
      s.rxSeq = e.seq!;
    } else if (mode === 'timestamp') {
      const skew = Math.abs(now() - (e.ts ?? 0)) / 1000;
      if (skew > this.cfg.tsWindowSec) fail('STALE_TIMESTAMP', `Δt ${skew.toFixed(1)}s > window ${this.cfg.tsWindowSec}s`, '[KD s30, s37]');
    } else if (mode === 'nonce') {
      if (!e.nonce || e.nonce !== s.nextNonce || s.seenNonces.has(e.nonce)) fail('BAD_NONCE', `nonce ${e.nonce} not the expected challenge`, '[KD s31]');
      s.seenNonces.add(e.nonce as string);
    } else if (mode === 'none' && isTransfer) {
      // No defense: a replayed transfer is processed again → double debit (the lesson).
      this.emit({ level, kind: 'check', actor: 'server', title: '⚠ replay defense OFF — duplicates will post twice', sid: s.sid, ok: false });
    }
  }

  // ─── Operations ────────────────────────────────────────────────────────────

  private dispatch(level: Level, req: Request, s: Session | undefined, env: Envelope): Response {
    switch (req.op) {
      case 'login':
        return this.login(level, req, env.sid);
      case 'login.challenge':
        return this.loginChallenge(level, req, s);
      case 'login.response':
        return this.loginResponse(level, req, s);
      case 'directory':
        return { ok: true, op: 'directory', accounts: [...this.st.accounts.values()].map((a) => ({ id: a.id, name: a.name, number: a.number })) };
      case 'balance':
        return this.balance(this.requireUser(s, env));
      case 'history':
        return this.history(this.requireUser(s, env));
      case 'transfer':
        return this.transfer(level, req, this.requireUser(s, env), s);
      case 'logout':
        if (s) this.st.sessions.delete(s.sid);
        return { ok: true, op: 'logout' };
      default:
        throw new ProtocolError('BAD_REQUEST', `unknown op`);
    }
  }

  private requireUser(s: Session | undefined, env: Envelope): Account {
    const uid = s?.user;
    const acc = uid ? this.st.accounts.get(uid) : undefined;
    if (!s || !s.authed || !acc) throw new ProtocolError('NO_SESSION', 'not logged in');
    return acc;
  }

  /** L0–L3 password login: the passcode is in the (visible or weakly encrypted) request. */
  private login(level: Level, req: Extract<Request, { op: 'login' }>, sid?: string): Response {
    const acc = this.st.accounts.get(req.user);
    if (!acc || acc.passcode !== req.passcode) throw new ProtocolError('AUTH_FAILED', 'wrong account or passcode');
    const s = (sid && this.st.sessions.get(sid)) || this.st.createSession(level);
    s.user = acc.id;
    s.authed = true;
    this.emit({
      level,
      kind: 'check',
      actor: 'server',
      title: `✓ password login: ${acc.name}`,
      sid: s.sid,
      ok: true,
      checks: [{ name: 'Password on the wire', ok: false, detail: level === 0 ? 'passcode sent in clear' : 'passcode recoverable from ciphertext', ref: '[P ch18]' }],
    });
    return { ok: true, op: 'login', sid: s.sid, user: acc.id, name: acc.name };
  }

  private loginChallenge(level: Level, req: Extract<Request, { op: 'login.challenge' }>, s: Session | undefined): Response {
    if (!s) throw new ProtocolError('NO_SESSION', 'establish a session first');
    const acc = this.st.accounts.get(req.user);
    if (!acc) throw new ProtocolError('AUTH_FAILED', 'unknown account');
    s.user = acc.id;
    s.challenge = toHex(randomBytes(16));
    this.emit({ level, kind: 'step', actor: 'server', title: `challenge → ${acc.name}`, sid: s.sid, values: { x: s.challenge }, formula: 'Bob: choose random x', ref: '[P ch18]' });
    return { ok: true, op: 'login.challenge', x: s.challenge };
  }

  private loginResponse(level: Level, req: Extract<Request, { op: 'login.response' }>, s: Session | undefined): Response {
    if (!s || !s.challenge || !s.user) throw new ProtocolError('NO_SESSION', 'no challenge outstanding');
    const acc = this.st.accounts.get(s.user)!;
    const ok = verifyChallengeResponse(acc.id, acc.passcode, s.challenge, req.y);
    const checks: Check[] = [{ name: 'Challenge–response f_k(x)', ok, detail: ok ? 'passcode proven, never transmitted' : 'response mismatch', formula: 'y = HMAC(k_passcode, x)', ref: '[P ch18]' }];
    if (!ok) throw new ProtocolError('AUTH_FAILED', 'challenge response invalid', checks);
    s.authed = true;
    s.challenge = undefined;
    this.emit({ level, kind: 'check', actor: 'server', title: `✓ challenge–response login: ${acc.name}`, sid: s.sid, ok: true, checks });
    return { ok: true, op: 'login', sid: s.sid, user: acc.id, name: acc.name };
  }

  private balance(acc: Account): Response {
    return { ok: true, op: 'balance', balance: formatAmount(acc.balance), number: acc.number, name: acc.name };
  }

  private history(acc: Account): Response {
    const items = this.st.ledger.filter((t) => t.from === acc.number || t.to === acc.number).slice(-30).reverse();
    return { ok: true, op: 'history', items };
  }

  private transfer(level: Level, req: Extract<Request, { op: 'transfer' }>, acc: Account, s: Session | undefined): Response {
    const destInfo = accountByNumber(req.to);
    const dest = destInfo ? this.st.accounts.get(destInfo.id) : undefined;
    if (!dest) throw new ProtocolError('UNKNOWN_ACCOUNT', `no account ${req.to}`);
    const cents = parseAmount(req.amt);
    if (cents <= 0n) throw new ProtocolError('BAD_REQUEST', 'amount must be positive');

    const flags: string[] = [];
    let sigValid: boolean | undefined;
    const needSig = (level === 6 || level === 7) && this.cfg.requireSignedTransfers;
    if (needSig || req.sig) {
      const dev = s?.dev ? this.st.devices.get(s.dev) : this.st.deviceByAccount(acc.id);
      const transcript = transferTranscript(acc.number, req.to, req.amt, req.ts ?? 0);
      sigValid = !!(req.sig && dev?.cert && verifyWithCert(dev.cert, transcript, fromHex(req.sig)));
      const check: Check = { name: 'Transfer signature (non-repudiation)', ok: !!sigValid, detail: sigValid ? 'ECDSA by device key verifies' : 'missing or invalid device signature', formula: 'ver_A(H(from‖to‖amt‖ts), sig)', ref: '[C2 s40, s54]' };
      if (needSig && !sigValid) throw new ProtocolError('SIG_INVALID', 'high-value transfer must be signed by the device', [check]);
      this.emit({ level, kind: 'check', actor: 'server', title: sigValid ? '✓ transfer signed by device' : '✗ transfer signature', sid: s?.sid, ok: !!sigValid, checks: [check] });
    }

    if (acc.balance < cents) throw new ProtocolError('INSUFFICIENT_FUNDS', 'insufficient funds');
    acc.balance -= cents;
    dest.balance += cents;

    // Detect an obvious duplicate (same amount+dest within 5s) for the replay-off demo.
    const sig = `${acc.number}>${req.to}:${req.amt}`;
    const dup = this.st.ledger.find((t) => `${t.from}>${t.to}:${t.amount}` === sig && now() - t.ts < 5000);
    if (dup) flags.push('possible replay (duplicate within 5s)');

    const item = {
      id: 'TX-' + toHex(randomBytes(4)).toUpperCase(),
      from: acc.number,
      to: req.to,
      amount: req.amt,
      memo: req.memo ?? '',
      ts: now(),
      level,
      signed: sigValid === true,
      sigValid,
      flags: flags.length ? flags : undefined,
    };
    this.st.ledger.push(item);
    this.emit({
      level,
      kind: 'ledger',
      actor: 'server',
      title: `💸 ${acc.name} → ${dest.name}  ${req.amt} ${BANK.currency}${flags.length ? '  ⚠ ' + flags.join(', ') : ''}`,
      sid: s?.sid,
      ok: !flags.length,
      values: { from: acc.number, to: req.to, amount: req.amt, txId: item.id },
    });
    return { ok: true, op: 'transfer', txId: item.id, balance: formatAmount(acc.balance), amount: req.amt, to: req.to };
  }

  // ─── Sealing responses ───────────────────────────────────────────────────

  private seal(level: Level, msg: Response, s: Session | undefined, reqEnv: Envelope): unknown {
    if (level <= 1) {
      const out = level === 0 ? sealL0(msg, s?.sid) : sealL1(msg, s?.sid);
      this.emitTx(level, msg, s);
      return out;
    }
    if (level === 2) return this.finishTx(sealL2(this.cfg, msg, s?.sid), level, msg, s);
    if (level === 3) return this.finishTx(sealL3(this.cfg, msg, undefined, s?.sid), level, msg, s);
    const sess = s ?? this.session((reqEnv as { sid?: string }).sid);
    if (!sess.keys) throw new ProtocolError('NO_SESSION', 'no session keys to seal with');
    const next = this.cfg.replay === 'nonce' ? nonce24() : undefined;
    if (next) {
      sess.nextNonce = next;
    }
    sess.txSeq += 1;
    if (level === 4 || level === 5) {
      const env = sealRecord({ cfg: this.cfg, keys: sess.keys, sender: 'server', lvl: level, seq: sess.txSeq, ts: now(), dev: sess.dev, sid: sess.sid, next }, msg);
      return this.finishTx(env, level, msg, sess);
    }
    const env = sealAead({ keys: sess.keys, sender: 'server', lvl: level as 6 | 7, sid: sess.sid, seq: sess.txSeq, ts: now(), next }, msg);
    return this.finishTx(env, level, msg, sess);
  }

  private finishTx(env: unknown, level: Level, msg: Response, s: Session | undefined): unknown {
    this.emitTx(level, msg, s);
    return env;
  }

  private emitTx(level: Level, msg: Response, s: Session | undefined): void {
    this.emit({ level, kind: 'tx', actor: 'server', title: `◀ ${describe(msg)}`, sid: s?.sid, ok: !('ok' in msg) || msg.ok !== false });
  }

  // ─── Enrollment ────────────────────────────────────────────────────────────

  enroll(deviceId: string, label: string, account: string, ka: Bytes, devicePubHex: string, proof?: string): { account: string; name: string; cert: Cert } {
    const acc = this.st.accounts.get(account);
    if (!acc) throw new ProtocolError('UNKNOWN_ACCOUNT', 'no such account');
    // If the panel issued a master key out-of-band (QR/PIN), the device must prove it
    // holds that same Ka — so Oscar can't swap his own key in during enrollment [KD s6].
    const expected = this.st.pendingEnroll.get(account);
    if (expected) {
      const wantProof = toHex(hmac(sha256, expected, utf8(deviceId + devicePubHex)));
      if (!proof || proof !== wantProof) throw new ProtocolError('NOT_ENROLLED', 'enrollment proof does not match the issued code');
      ka = expected;
      this.st.pendingEnroll.delete(account);
    }
    const cert = issueDeviceCert(this.st.ca, { subject: `CN=${acc.name} ${label}`, account, devicePubHex });
    this.st.devices.set(deviceId, { deviceId, label, account, ka, devicePubHex, cert, enrolledAt: now() });
    this.emit({ level: this.cfg.level, kind: 'info', actor: 'server', title: `📱 enrolled ${label} → ${acc.name}`, dev: deviceId, values: { cert: cert.serial } });
    return { account, name: acc.name, cert };
  }
}

const short = (hex: string) => (hex && hex.length > 20 ? hex.slice(0, 12) + '…' + hex.slice(-4) : hex);

function describe(m: Msg): string {
  if ('op' in m) {
    if (m.op === 'transfer') return 'op' in m && 'amt' in m ? `transfer ${(m as Request & { op: 'transfer' }).amt} → ${(m as Request & { op: 'transfer' }).to}` : 'transfer';
    return m.op;
  }
  if ('ok' in m && !m.ok) return `error ${m.error.code}`;
  return (m as { op: string }).op ?? 'response';
}

function wireValues(env: Envelope): Record<string, string> {
  const v: Record<string, string> = { lvl: String(env.lvl) };
  const anyEnv = env as unknown as Record<string, string>;
  for (const k of ['alg', 'seq', 'ts', 'iv', 'nonce', 'mac']) if (anyEnv[k] !== undefined) v[k] = String(anyEnv[k]);
  if ('ct' in env) v.ct = short((env as { ct: string }).ct);
  if ('vig' in env) v.vig = short((env as { vig: string }).vig);
  return v;
}

