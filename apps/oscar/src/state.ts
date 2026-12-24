// Oscar's in-memory state: rule toggles, proxy/attack config, the intercept log,
// and artifacts captured during attacks (cached ECB ciphertext block, MITM
// session key fingerprints, stolen passcodes, captured DH/Vigenère/LCG material
// for the /oscar/analyze cryptanalysis endpoint). Mirrors the bank's
// BankState/EventHub split but scoped to the attacker's own console.

import { toHex, utf8 } from '@mydos/cryptolab';
import { DEFAULT_CONFIG, type BankConfig } from '@mydos/protocol';
import { OscarEventHub } from './events.ts';

// A transfer request always serializes as `{"op":"transfer",...}` (object-literal
// key order in MyDosClient.transfer()/rpc()), so the 16-byte prefix below is a
// *deterministic* known-plaintext block for the no-MAC demos: no need to inspect
// real traffic first. "wanted" keeps the same length (8 bytes, so the string stays
// well-formed) but changes the op name — the no-integrity lesson in one flip.
const KNOWN_OP_PREFIX = '{"op":"transfer"'; // 16 bytes — exactly one AES block
const WANTED_OP_PREFIX = '{"op":"logout  "'; // 16 bytes, op value padded to the same width

export interface FlipConfig {
  /** byte offset into the ciphertext where the flip is applied (ctr-flip). */
  offset: number;
  /** known plaintext bytes at that offset, hex. */
  known: string;
  /** desired plaintext bytes, hex — same length as `known`. */
  wanted: string;
}

export interface MitmArtifact {
  sid: string;
  naHex: string;
  nbHexBank: string;
  nbHexClient: string;
  /** Fingerprint of the client<->Oscar key (kAO) — what the victim thinks is the session key. */
  kAOFingerprint: string;
  /** Fingerprint of the Oscar<->bank key (kBO) — the key the bank actually uses. */
  kBOFingerprint: string;
  group: string;
  capturedClientYA: string;
  capturedClientNA: string;
  redirectedTransfers: number;
}

export interface OscarArtifacts {
  /** Ciphertext hex of block index 3 (receiving-account) from Oscar's own L2 transfer, per alg. */
  ecbBlock3?: { alg: 'DES-ECB' | 'AES-ECB'; blockHex: string; capturedAt: number };
  mitm: Record<string, MitmArtifact>;
  capturedPasscodes: { user: string; passcode: string; sid: string; level: number; t: number }[];
  capturedDh?: { group: string; p: string; g: string; YA: string; NA: string };
  capturedVigenere?: { ct: string; sid?: string };
  capturedLcgToken?: string;
}

export interface Rule {
  id: string;
  label: string;
  ref: string;
  enabled: boolean;
}

export function defaultRules(): Rule[] {
  return [
    { id: 'pass', label: 'Pass-through (observe only)', ref: '[I s18]', enabled: true },
    { id: 'modify-amount', label: 'Modify transfer amount (plaintext/Vigenère tamper)', ref: '[I s18–20, C1 s21]', enabled: false },
    { id: 'ecb-splice', label: 'ECB block splicing — redirect the receiving account', ref: '[P p.70, C1 s39]', enabled: false },
    { id: 'cbc-iv-flip', label: 'CBC IV bit-flip (encryption without integrity)', ref: '[C1 s41]', enabled: false },
    { id: 'ctr-flip', label: 'CTR keystream bit-flip', ref: '[C1 s46]', enabled: false },
    { id: 'dh-mitm', label: 'Anonymous Diffie–Hellman man-in-the-middle', ref: '[P p.180, C2 s30]', enabled: false },
    { id: 'drop', label: 'Drop message', ref: '[availability]', enabled: false },
    { id: 'delay', label: 'Delay message', ref: '[availability]', enabled: false },
  ];
}

export class OscarState {
  upstream: string;
  /** Oscar's own receiving account, used by ecb-splice and dh-mitm transfer redirection. */
  oscarAccount = 'MYD-1004';
  // Defaults flip the "op" field of a transfer request (8 bytes at offset 7 —
  // `{"op":"` is 7 bytes, then the op value starts) from "transfer" to
  // "logout  " — a self-contained demo of CTR malleability that works against
  // any transfer without first inspecting real ciphertext.
  flip: FlipConfig = { offset: 7, known: toHex(utf8('transfer')), wanted: toHex(utf8('logout  ')) };
  /** Full 16-byte known/wanted first-block pair, for the IV-flip (needs a whole AES block). */
  flipBlock0 = { known: toHex(utf8(KNOWN_OP_PREFIX)), wanted: toHex(utf8(WANTED_OP_PREFIX)) };
  /** Fixed amount modify-amount overwrites a transfer with. */
  modifyAmountTo = '999999.99';
  delayMs = 1500;
  /** Live BankConfig, learned by snooping the /api/hello passthrough (Oscar never guesses it). */
  bankConfig: BankConfig = { ...DEFAULT_CONFIG };
  rules: Rule[] = defaultRules();
  artifacts: OscarArtifacts = { mitm: {}, capturedPasscodes: [] };
  events = new OscarEventHub();

  constructor(upstream: string) {
    this.upstream = upstream;
  }

  rule(id: string): Rule | undefined {
    return this.rules.find((r) => r.id === id);
  }
  enabled(id: string): boolean {
    return this.rule(id)?.enabled ?? false;
  }
}
