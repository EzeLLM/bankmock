// Seal/open the data-phase envelopes for every level. Pure functions over keys;
// the handshake state machine lives in session.ts. Both the client and the server
// use these, so a message sealed by one opens with the other, and Oscar can open
// whatever he holds the keys for.

import {
  aes, cbcDecrypt, cbcEncrypt, concat, crc32, ctrXor, des, ecbDecrypt, ecbEncrypt, equalCT, fromHex, fromUtf8, hmac,
  randomBytes, sha256, toHex, tripleDes, u64be, utf8, type Bytes,
} from '@mydos/cryptolab';
import { gcm } from '@noble/ciphers/aes.js';
import { APP_KEY_AES, APP_KEY_DES, VIGENERE_KEY } from './constants.ts';
import { vigenerePrintable } from '@mydos/cryptolab';
import type { SessionKeys } from '@mydos/cryptolab';
import type { BankConfig, Check, EnvAead, EnvL0, EnvL1, EnvL2, EnvL3, EnvRecord, MacAlg, Request, Response } from './types.ts';
import { ProtocolError } from './types.ts';
import { decodeTransferRecord, transferRecord } from './record.ts';

export type Role = 'client' | 'server';
export type Msg = Request | Response;

const json = (m: unknown) => utf8(JSON.stringify(m));
const unjson = (b: Bytes) => JSON.parse(fromUtf8(b));

// ─── L0 plaintext ──────────────────────────────────────────────────────────

export const sealL0 = (msg: Msg, sid?: string): EnvL0 => ({ lvl: 0, sid, msg });
export const openL0 = (env: EnvL0): { msg: Msg; checks: Check[] } => ({
  msg: env.msg,
  checks: [{ name: 'Confidentiality', ok: false, detail: 'none — plaintext on the wire', ref: '[I s18]' }],
});

// ─── L1 Vigenère ─────────────────────────────────────────────────────────

export const sealL1 = (msg: Msg, sid?: string): EnvL1 => ({ lvl: 1, sid, vig: vigenerePrintable(JSON.stringify(msg), VIGENERE_KEY) });
export function openL1(env: EnvL1): { msg: Msg; checks: Check[] } {
  const pt = vigenerePrintable(env.vig, VIGENERE_KEY, true);
  return {
    msg: JSON.parse(pt),
    checks: [{ name: 'Confidentiality', ok: false, detail: `Vigenère, key "${VIGENERE_KEY}" is in the app bundle`, ref: '[C1 s5, s21]' }],
  };
}

// ─── L2 ECB ──────────────────────────────────────────────────────────────

function l2cipher(cfg: BankConfig) {
  return cfg.l2Cipher === 'DES' ? des(APP_KEY_DES) : aes(APP_KEY_AES);
}

export function sealL2(cfg: BankConfig, msg: Msg, sid?: string, fromAcct = ''): EnvL2 {
  const c = l2cipher(cfg);
  const alg = cfg.l2Cipher === 'DES' ? 'DES-ECB' : 'AES-ECB';
  // A transfer is sent as Paar's fixed 5-block record; everything else as ECB-padded JSON.
  if ('op' in msg && msg.op === 'transfer' && 'amt' in msg) {
    const rec = transferRecord(fromAcct, msg.to, msg.amt, c.blockSize);
    return { lvl: 2, sid, alg, fmt: 'record', ct: toHex(ecbEncrypt(c, rec, { noPadding: true })) };
  }
  return { lvl: 2, sid, alg, fmt: 'json', ct: toHex(ecbEncrypt(c, json(msg))) };
}

export function openL2(cfg: BankConfig, env: EnvL2): { msg: Msg; checks: Check[] } {
  const c = l2cipher(cfg);
  const checks: Check[] = [{ name: 'Confidentiality', ok: true, detail: `${env.alg}, global app key`, ref: '[C1 s39]' }];
  if (env.fmt === 'record') {
    const rec = decodeTransferRecord(ecbDecrypt(c, fromHex(env.ct), { noPadding: true }), c.blockSize);
    checks.push({ name: 'ECB block independence', ok: false, detail: 'each field is an independent block — splice-able', ref: '[P p.70]' });
    return { msg: { op: 'transfer', to: rec.recvAcct, amt: rec.amount.replace(/^0+(?=\d)/, ''), memo: '' }, checks };
  }
  return { msg: unjson(ecbDecrypt(c, fromHex(env.ct))), checks };
}

// ─── L3 CBC / CTR, no MAC ────────────────────────────────────────────────

export function sealL3(cfg: BankConfig, msg: Msg, nonceOverride?: Bytes, sid?: string): EnvL3 {
  const c = aes(APP_KEY_AES);
  if (cfg.l3Mode === 'CTR') {
    const nonce = nonceOverride ?? (cfg.ctrNonceReuse ? new Uint8Array(12) : randomBytes(12));
    return { lvl: 3, sid, alg: 'AES-CTR', iv: toHex(nonce), ct: toHex(ctrXor(c, nonce, json(msg))) };
  }
  const iv = randomBytes(16);
  return { lvl: 3, sid, alg: 'AES-CBC', iv: toHex(iv), ct: toHex(cbcEncrypt(c, iv, json(msg))) };
}

export function openL3(env: EnvL3): { msg: Msg; checks: Check[] } {
  const c = aes(APP_KEY_AES);
  const iv = fromHex(env.iv);
  const pt = env.alg === 'AES-CTR' ? ctrXor(c, iv, fromHex(env.ct)) : cbcDecrypt(c, iv, fromHex(env.ct));
  return {
    msg: unjson(pt),
    checks: [
      { name: 'Confidentiality', ok: true, detail: env.alg, ref: '[C1 s40–46]' },
      { name: 'Integrity', ok: false, detail: 'no MAC — ciphertext is malleable', ref: '[C1 s41]' },
    ],
  };
}

// ─── L4 / L5 encrypt-then-MAC record ─────────────────────────────────────

function dirKeys(keys: SessionKeys, sender: Role) {
  return sender === 'client'
    ? { kEnc: keys.kEncC2S, kMac: keys.kMacC2S }
    : { kEnc: keys.kEncS2C, kMac: keys.kMacS2C };
}

function macOver(alg: MacAlg, kMac: Bytes, data: Bytes): Bytes {
  if (alg === 'CRC32') return crc32(data);
  const full = hmac(sha256, kMac, data);
  return alg === 'HMAC-SHA256/16' ? full.slice(0, 2) : full;
}

/** Bytes the MAC covers: lvl ‖ dev ‖ sid ‖ seq ‖ ts ‖ nonce ‖ iv ‖ ct. */
function recordAad(e: Pick<EnvRecord, 'lvl' | 'dev' | 'sid' | 'seq' | 'ts' | 'nonce' | 'iv' | 'ct'>): Bytes {
  return concat(
    new Uint8Array([e.lvl]),
    utf8(`${e.dev ?? ''}|${e.sid ?? ''}|`),
    u64be(e.seq),
    u64be(e.ts),
    utf8(`${e.nonce ?? ''}|`),
    fromHex(e.iv),
    fromHex(e.ct),
  );
}

export interface SealRecordCtx {
  cfg: BankConfig;
  keys: SessionKeys;
  sender: Role;
  lvl: 4 | 5;
  seq: number;
  ts: number;
  dev?: string;
  sid?: string;
  nonce?: string;
  /** one-time nonce handed to the peer for its next message (replay = 'nonce') */
  next?: string;
}

export function sealRecord(ctx: SealRecordCtx, msg: Msg): EnvRecord {
  const { kEnc, kMac } = dirKeys(ctx.keys, ctx.sender);
  const c = aes(kEnc);
  const iv = randomBytes(16);
  const ct = toHex(cbcEncrypt(c, iv, json(msg)));
  const base = { lvl: ctx.lvl, dev: ctx.dev, sid: ctx.sid, seq: ctx.seq, ts: ctx.ts, nonce: ctx.nonce, iv: toHex(iv), ct };
  const mac = toHex(macOver(ctx.cfg.macAlg, kMac, recordAad(base)));
  return { ...base, alg: `AES-CBC+${ctx.cfg.macAlg}`, mac, next: ctx.next };
}

export interface OpenRecordCtx {
  cfg: BankConfig;
  keys: SessionKeys;
  /** role of the SENDER of the envelope being opened */
  sender: Role;
}

export function openRecord(ctx: OpenRecordCtx, env: EnvRecord): { msg: Msg; checks: Check[] } {
  const { kEnc, kMac } = dirKeys(ctx.keys, ctx.sender);
  const expect = macOver(ctx.cfg.macAlg, kMac, recordAad(env));
  const macOk = equalCT(expect, fromHex(env.mac));
  const check: Check = {
    name: 'MAC (encrypt-then-MAC)',
    ok: macOk,
    detail: macOk ? `${ctx.cfg.macAlg} verified` : `${ctx.cfg.macAlg} MISMATCH — message altered or wrong key`,
    formula: 'MAC_k(lvl‖dev‖sid‖seq‖ts‖nonce‖iv‖ct)',
    ref: '[C2 s61]',
  };
  if (!macOk) throw new ProtocolError('MAC_FAIL', 'integrity check failed', [check]);
  const msg = unjson(cbcDecrypt(aes(kEnc), fromHex(env.iv), fromHex(env.ct)));
  return { msg, checks: [{ name: 'Confidentiality', ok: true, detail: 'AES-CBC', ref: '[C1 s40]' }, check] };
}

// ─── L6 / L7 AES-GCM ─────────────────────────────────────────────────────

function aeadAad(e: Pick<EnvAead, 'lvl' | 'sid' | 'seq' | 'ts' | 'nonce'>): Bytes {
  return concat(new Uint8Array([e.lvl]), utf8(`${e.sid}|`), u64be(e.seq), u64be(e.ts), utf8(`${e.nonce ?? ''}`));
}

export interface SealAeadCtx {
  keys: SessionKeys;
  sender: Role;
  lvl: 6 | 7;
  sid: string;
  seq: number;
  ts: number;
  nonce?: string;
  next?: string;
}

export function sealAead(ctx: SealAeadCtx, msg: Msg): EnvAead {
  const { kEnc } = dirKeys(ctx.keys, ctx.sender);
  const iv = randomBytes(12);
  const base = { lvl: ctx.lvl, sid: ctx.sid, seq: ctx.seq, ts: ctx.ts, nonce: ctx.nonce, iv: toHex(iv) };
  const ct = gcm(kEnc, iv, aeadAad(base)).encrypt(json(msg));
  return { ...base, alg: 'AES-128-GCM', ct: toHex(ct), next: ctx.next };
}

export function openAead(ctx: OpenRecordCtx & { keys: SessionKeys }, env: EnvAead): { msg: Msg; checks: Check[] } {
  const { kEnc } = dirKeys(ctx.keys, ctx.sender);
  try {
    const pt = gcm(kEnc, fromHex(env.iv), aeadAad(env)).decrypt(fromHex(env.ct));
    return {
      msg: unjson(pt),
      checks: [{ name: 'Confidentiality + Integrity (AEAD)', ok: true, detail: 'AES-128-GCM', ref: '[P ch17]' }],
    };
  } catch {
    throw new ProtocolError('MAC_FAIL', 'AEAD authentication failed', [{ name: 'AEAD tag', ok: false, detail: 'GCM tag invalid', ref: '[P ch17]' }]);
  }
}
