import type { DhGroupId } from '@mydos/cryptolab';

export type Level = 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7;

export interface LevelInfo {
  level: Level;
  short: string;
  title: string;
  mechanism: string;
  ref: string;
}

export const LEVELS: LevelInfo[] = [
  { level: 0, short: 'Plaintext', title: 'L0 · Plaintext', mechanism: 'HTTP + JSON, passcode in the body', ref: '[I s18–20]' },
  { level: 1, short: 'Vigenère', title: 'L1 · Classical cipher', mechanism: 'Vigenère with the shared key "deceptive"', ref: '[C1 s21]' },
  { level: 2, short: 'ECB', title: 'L2 · Block cipher, ECB', mechanism: 'DES-ECB / AES-ECB with a global app key', ref: '[C1 s39, P p.70]' },
  { level: 3, short: 'CBC/CTR', title: 'L3 · Chaining, no MAC', mechanism: 'AES-CBC / AES-CTR, IV in clear, no integrity', ref: '[C1 s40–46]' },
  { level: 4, short: 'Enc+MAC', title: 'L4 · Encrypt-then-MAC', mechanism: 'Per-device key Ka, AES-CBC + HMAC-SHA256, replay defense', ref: '[C2 s61, KD s29–31]' },
  { level: 5, short: 'Anon DH', title: 'L5 · Anonymous Diffie–Hellman', mechanism: 'DH per session → HKDF → AES-CBC + HMAC', ref: '[C2 s27–30, P §8.4]' },
  { level: 6, short: 'STS', title: 'L6 · Station-to-Station', mechanism: 'DH + certificates + signatures, AES-GCM, signed transfers', ref: '[P p.185, C2 s40]' },
  { level: 7, short: 'TLS 1.3', title: 'L7 · TLS 1.3', mechanism: 'Real TLS 1.3 around L6', ref: '[P ch17]' },
];

export type L2Cipher = 'DES' | 'AES';
export type L3Mode = 'CBC' | 'CTR';
export type MacAlg = 'HMAC-SHA256' | 'HMAC-SHA256/16' | 'CRC32';
export type ReplayDefense = 'none' | 'seq' | 'timestamp' | 'nonce';
export type LoginMethod = 'auto' | 'password' | 'challenge';

/** Everything the presenter can switch in the server panel. The client receives it from /api/hello. */
export interface BankConfig {
  level: Level;
  l2Cipher: L2Cipher;
  l3Mode: L3Mode;
  /** L3 bug: reuse the same CTR nonce for every message [C1 s46]. */
  ctrNonceReuse: boolean;
  macAlg: MacAlg;
  replay: ReplayDefense;
  /** Timestamp acceptance window, seconds. */
  tsWindowSec: number;
  dhGroup: DhGroupId;
  loginMethod: LoginMethod;
  sessionTokens: 'lcg' | 'csprng';
  /** Pad every record to a fixed size so lengths don't reveal the operation [I s26]. */
  padding: boolean;
  requireSignedTransfers: boolean;
}

export const DEFAULT_CONFIG: BankConfig = {
  level: 0,
  l2Cipher: 'DES',
  l3Mode: 'CBC',
  ctrNonceReuse: false,
  macAlg: 'HMAC-SHA256',
  replay: 'seq',
  tsWindowSec: 30,
  dhGroup: 'modp14',
  loginMethod: 'auto',
  sessionTokens: 'csprng',
  padding: false,
  requireSignedTransfers: true,
};

/** Which login method a level uses when loginMethod is 'auto'. */
export function effectiveLogin(cfg: BankConfig): 'password' | 'challenge' {
  if (cfg.loginMethod !== 'auto') return cfg.loginMethod;
  return cfg.level === 4 || cfg.level >= 6 ? 'challenge' : 'password';
}

// ─── Application messages (the plaintext inside every envelope) ───────────

export type Request =
  | { op: 'login'; user: string; passcode: string }
  | { op: 'login.challenge'; user: string }
  | { op: 'login.response'; user: string; y: string }
  | { op: 'balance' }
  | { op: 'history' }
  | { op: 'directory' }
  | { op: 'transfer'; amt: string; to: string; memo: string; ts?: number; sig?: string }
  | { op: 'logout' };

export interface TxItem {
  id: string;
  from: string;
  to: string;
  amount: string;
  memo: string;
  ts: number;
  level: Level;
  signed: boolean;
  sigValid?: boolean;
  /** Set when the server detected this as a duplicate / tampered request but defenses were off. */
  flags?: string[];
}

export type Response =
  | { ok: true; op: 'login'; sid: string; user: string; name: string }
  | { ok: true; op: 'login.challenge'; x: string }
  | { ok: true; op: 'balance'; balance: string; number: string; name: string }
  | { ok: true; op: 'history'; items: TxItem[] }
  | { ok: true; op: 'directory'; accounts: { id: string; name: string; number: string }[] }
  | { ok: true; op: 'transfer'; txId: string; balance: string; amount: string; to: string }
  | { ok: true; op: 'logout' }
  | { ok: false; error: ErrorBody };

export interface ErrorBody {
  code: ErrorCode;
  message: string;
}

export type ErrorCode =
  | 'BAD_REQUEST'
  | 'AUTH_FAILED'
  | 'NO_SESSION'
  | 'MAC_FAIL'
  | 'DECRYPT_FAIL'
  | 'REPLAY'
  | 'STALE_TIMESTAMP'
  | 'BAD_NONCE'
  | 'LEVEL_MISMATCH'
  | 'INSUFFICIENT_FUNDS'
  | 'UNKNOWN_ACCOUNT'
  | 'CERT_INVALID'
  | 'SIG_INVALID'
  | 'NOT_ENROLLED'
  | 'REVOKED'
  | 'HANDSHAKE_FAIL'
  | 'TLS_REQUIRED';

export class ProtocolError extends Error {
  code: ErrorCode;
  checks: Check[];
  constructor(code: ErrorCode, message: string, checks: Check[] = []) {
    super(message);
    this.code = code;
    this.checks = checks;
  }
}

/** One verification step, shown as ✅/❌ in the panel and the client's security sheet. */
export interface Check {
  name: string;
  ok: boolean;
  detail?: string;
  formula?: string;
  ref?: string;
}

// ─── Wire envelopes ───────────────────────────────────────────────────────

/** L0: the message itself. */
export interface EnvL0 {
  lvl: 0;
  sid?: string;
  msg: Request | Response;
}
/** L1: Vigenère ciphertext of the JSON message. */
export interface EnvL1 {
  lvl: 1;
  sid?: string;
  vig: string;
}
/** L2: ECB ciphertext; transfers use the fixed 5-block record of Paar's bank example. */
export interface EnvL2 {
  lvl: 2;
  sid?: string;
  alg: 'DES-ECB' | 'AES-ECB';
  fmt: 'json' | 'record';
  ct: string;
}
/** L3: CBC or CTR with the IV / nonce in clear and no MAC. */
export interface EnvL3 {
  lvl: 3;
  sid?: string;
  alg: 'AES-CBC' | 'AES-CTR';
  iv: string;
  ct: string;
}
/** L4/L5 record: encrypt-then-MAC. mac = MAC(kMac, lvl|dev|sid|seq|ts|nonce|iv|ct). */
export interface EnvRecord {
  lvl: 4 | 5;
  dev?: string;
  sid?: string;
  alg: string;
  seq: number;
  ts: number;
  nonce?: string;
  iv: string;
  ct: string;
  mac: string;
  /** Present on responses: the one-time nonce the client must echo next (replay = 'nonce'). */
  next?: string;
}
/** L6/L7 record: AES-GCM, AAD = lvl|sid|seq|ts|nonce. */
export interface EnvAead {
  lvl: 6 | 7;
  sid: string;
  alg: 'AES-128-GCM';
  seq: number;
  ts: number;
  nonce?: string;
  iv: string;
  ct: string;
  next?: string;
}

// L5 anonymous DH handshake [C2 s28]: YA = α^XA mod q
export interface Dh1 {
  lvl: 5;
  hs: 'dh1';
  group: DhGroupId;
  p: string;
  g: string;
  YA: string;
  NA: string;
}
export interface Dh2 {
  lvl: 5;
  hs: 'dh2';
  sid: string;
  YB: string;
  NB: string;
}

// L6 Station-to-Station [P p.185]
export interface Sts1 {
  lvl: 6 | 7;
  hs: 'sts1';
  dev: string;
  group: DhGroupId;
  p: string;
  g: string;
  bA: string;
  NA: string;
}
export interface Sts2 {
  lvl: 6 | 7;
  hs: 'sts2';
  sid: string;
  bB: string;
  NB: string;
  certB: Cert;
  /** yB = sigB(bB ‖ bA) — RSA PKCS#1 v1.5 / SHA-256 with the bank's key. */
  yB: string;
}
export interface Sts3 {
  lvl: 6 | 7;
  hs: 'sts3';
  sid: string;
  certA: Cert;
  /** yA = sigA(bA ‖ bB) — ECDSA P-256 with the device key. */
  yA: string;
}
export interface Sts4 {
  lvl: 6 | 7;
  hs: 'sts4';
  sid: string;
  ok: true;
}

export type Handshake = Kex1 | Kex2 | Dh1 | Dh2 | Sts1 | Sts2 | Sts3 | Sts4;

export interface ErrorEnvelope {
  lvl: Level;
  error: ErrorBody;
  checks?: Check[];
}

export type Envelope = EnvL0 | EnvL1 | EnvL2 | EnvL3 | EnvRecord | EnvAead;

// ─── Certificates (X.509 fields as listed in [P p.183]) ───────────────────

export interface CertBody {
  version: 3;
  serial: string;
  sigAlg: 'RSA-SHA256';
  issuer: string;
  notBefore: string;
  notAfter: string;
  subject: string;
  /** For devices: the account the device belongs to. */
  account?: string;
  pubAlg: 'ECDSA-P256' | 'RSA';
  /** ECDSA: compressed point hex. RSA: { n, e } hex. */
  pubKey: string | { n: string; e: string };
}
export interface Cert extends CertBody {
  sig: string;
}

// ─── Public bootstrap info (GET /api/hello) ───────────────────────────────

export interface Hello {
  bank: string;
  slogan: string;
  config: BankConfig;
  /** The MyDos Root CA public key — the trust anchor shipped with the app. */
  caPub: { n: string; e: string };
  /** Serial numbers of revoked certificates (a tiny CRL). */
  crl: string[];
  serverTime: number;
  tlsPort: number;
}

// ─── Enrollment ───────────────────────────────────────────────────────────
// The panel shows a QR code with  http://<bank>/#enroll=<deviceId>.<Ka hex>
// The URL fragment never leaves the phone (browsers don't send #…), so Ka only
// travels over the optical channel — "physical delivery" [KD s3, s6].

export interface EnrollRequest {
  deviceId: string;
  label: string;
  /** ECDSA P-256 public key (compressed hex), generated on the device. */
  devicePub: string;
  /** HMAC-SHA256(Ka, deviceId ‖ devicePub): proves the device holds Ka, so Oscar can't swap the key. */
  proof: string;
}
export interface EnrollResponse {
  ok: true;
  account: string;
  name: string;
  cert: Cert;
}

// ─── Live events for the server panel ─────────────────────────────────────

export interface BankEvent {
  id: number;
  t: number;
  level: Level;
  kind: 'rx' | 'tx' | 'step' | 'check' | 'error' | 'ledger' | 'config' | 'info';
  title: string;
  /** Who: 'client', 'server', 'kdc'. */
  actor?: string;
  dev?: string;
  user?: string;
  sid?: string;
  values?: Record<string, string>;
  checks?: Check[];
  formula?: string;
  ref?: string;
  ok?: boolean;
}

// L4 key-exchange handshake (derive session keys from the device master key Ka).
export interface Kex1 {
  lvl: 4;
  hs: 'kex1';
  dev: string;
  NA: string;
}
export interface Kex2 {
  lvl: 4;
  hs: 'kex2';
  sid: string;
  NB: string;
}

// ─── KDC / Needham–Schroeder key distribution [KD s32–38, P p.179] ─────────
// The selectable protocol family and the shapes the KDC HTTP API returns.

export type KdcVariant = 'NS78' | 'Denning' | 'NS87' | 'Neuman-Stubblebine';

/** One AES-128-CBC blob on the KDC wire: E(K, payload) = iv ‖ ct (both hex). */
export interface KdcCipher {
  iv: string;
  ct: string;
}

/** One protocol message in a KDC transcript, rendered as a row in the live trace. */
export interface KdcMessage {
  /** Needham–Schroeder message number (notes' numbering); 0 for the end-to-end note. */
  n: number;
  /** Principal label: 'A' (Alice), 'B' (Bob), 'KDC', or 'Oscar'. */
  from: string;
  to: string;
  /** The notes' notation, e.g. "E(Kb,[Ks‖IDA])". */
  notation: string;
  /** Lecture-notes reference, e.g. "[KD s33]". */
  ref: string;
  /** Actual values (hex, truncated) shown under the message. */
  values: Record<string, string>;
  /** ✅/❌ verification checks attached to this message. */
  checks?: Check[];
}

export interface KdcVariantInfo {
  variant: KdcVariant;
  title: string;
  ref: string;
  summary: string;
  /** True if the variant defeats the Denning–Sacco replay of msg3. */
  resistsReplay: boolean;
}

export interface KdcRunResult {
  ok: boolean;
  variant: KdcVariant;
  /** IDs of the two principals (account ids). */
  from: string;
  to: string;
  /** Fresh session key Ks, hex (AES-128). */
  sessionKey: string;
  note: string;
  /** What Bob decrypted from E(Ks,note) — must equal `note`. */
  noteReceived: string;
  noteOk: boolean;
  /** The E(Ks,N2)/E(Ks,N2-1) key-confirmation handshake completed. */
  nonceHandshakeOk: boolean;
  transcript: KdcMessage[];
  checks: Check[];
}

export interface KdcReplayResult {
  ok: boolean;
  variant: KdcVariant;
  /** Did Bob accept the stale replayed ticket (msg3)? */
  accepted: boolean;
  /** True ⇔ Denning–Sacco replay succeeds against this variant (same as `accepted`). */
  vulnerable: boolean;
  reason: string;
  transcript: KdcMessage[];
  checks: Check[];
}
