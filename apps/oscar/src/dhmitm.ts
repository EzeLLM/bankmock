// L5 anonymous Diffie–Hellman man-in-the-middle [P p.180, C2 s30].
//
// Anonymous DH has no entity authentication: YA and YB are never signed or
// certified, so nothing stops a third party from running the exchange twice —
// once as "the bank" towards the client, once as "the client" towards the
// bank — and ending up holding both resulting keys. That's exactly what STS
// (L6, [P p.185]) fixes by having the bank sign (bB‖bA) with a CA-issued cert.
//
//   client <---- kAO ----> Oscar <---- kBO ----> bank
//
// Oscar opens every record with kAO, can read or alter the plaintext, then
// re-seals it with kBO for the bank (and the mirror image for responses).

import { bigToHex, dhKeygen, dhShared, DH_GROUPS, fingerprint, hexToBig, randomBytes, toHex, type SessionKeys } from '@mydos/cryptolab';
import {
  openRecord, sealRecord, sessionKeysFromDh,
  type BankConfig, type Dh1, type Dh2, type EnvRecord, type Level, type Msg, type Sts1, type Sts2,
} from '@mydos/protocol';
import type { OscarState } from './state.ts';
import { rpcToUpstream } from './upstream.ts';

interface MitmSession {
  /** sid the bank issued for the Oscar<->bank leg — also what Oscar tells the client. */
  sid: string;
  kAO: SessionKeys; // client <-> Oscar
  kBO: SessionKeys; // Oscar <-> bank
  groupId: string;
}

// Keyed by sid (one value, reused on both legs — see handleDh1). A real deployment
// would need a TTL/eviction policy; this is a classroom demo process.
const sessions = new Map<string, MitmSession>();

export function isDh1(body: unknown): body is Dh1 {
  return !!body && typeof body === 'object' && (body as { hs?: string }).hs === 'dh1';
}

export function isSts1(body: unknown): body is Sts1 {
  return !!body && typeof body === 'object' && (body as { hs?: string }).hs === 'sts1';
}

/**
 * L6: Oscar tries the *same* man-in-the-middle against Station-to-Station, and
 * is defeated — which is the point of the level [P p.185, C2 s30].
 *
 * He forwards the client's sts1 to the bank and gets back sts2 = {bB, certB, yB},
 * where yB = sig_B(bB‖bA) under the bank's CA-issued key. To sit in the middle he
 * must substitute his own DH value bB′ — but he holds no key the client's CA
 * trusts, so he cannot produce a matching sig_B(bB′‖bA). He leaves certB/yB as the
 * bank signed them and swaps only bB, so the client's ver_B(yB) over (bB′‖bA)
 * fails and the handshake is rejected. (Passing sts2 through untouched instead
 * would authenticate fine but leave Oscar without the session key — no MITM.)
 */
export async function handleSts1(level: Level, sts1: Sts1, state: OscarState): Promise<Sts2> {
  const group = DH_GROUPS[sts1.group];
  if (!group) throw new Error(`unknown DH group ${sts1.group}`);
  const bankResp = (await rpcToUpstream(state.upstream, level, sts1)) as Sts2;
  const kp = dhKeygen(group); // Oscar's own DH value, unsignable by him
  state.artifacts.capturedDh = { group: sts1.group, p: sts1.p, g: sts1.g, YA: sts1.bA, NA: sts1.NA };
  // certB + yB are the bank's, over the bank's real bB; we hand the client our bB.
  return { ...bankResp, bB: bigToHex(kp.y) };
}

export function isMitmRecord(env: unknown): env is EnvRecord {
  return (
    !!env &&
    typeof env === 'object' &&
    (env as { lvl?: number }).lvl === 5 &&
    typeof (env as { sid?: unknown }).sid === 'string' &&
    typeof (env as { ct?: unknown }).ct === 'string' &&
    typeof (env as { mac?: unknown }).mac === 'string'
  );
}

/**
 * Run Oscar's half of the handshake against the real bank (leg 2), and his
 * half against the client (leg 1), then return the dh2 envelope Oscar hands
 * back to the client in place of the bank's real one.
 */
export async function handleDh1(level: Level, dh1: Dh1, state: OscarState): Promise<Dh2> {
  const group = DH_GROUPS[dh1.group];
  if (!group) throw new Error(`unknown DH group ${dh1.group}`);

  // Remember the victim's real public value/nonce — enough for /oscar/analyze crack-dlp.
  state.artifacts.capturedDh = { group: dh1.group, p: dh1.p, g: dh1.g, YA: dh1.YA, NA: dh1.NA };

  // ── Leg "Oscar as the client" towards the real bank ──
  const kpBank = dhKeygen(group);
  const toBank: Dh1 = { lvl: 5, hs: 'dh1', group: dh1.group, p: dh1.p, g: dh1.g, YA: bigToHex(kpBank.y), NA: dh1.NA };
  const bankResp = (await rpcToUpstream(state.upstream, level, toBank)) as Dh2;
  const sharedBO = dhShared(group, kpBank.x, hexToBig(bankResp.YB));
  const kBO = sessionKeysFromDh(sharedBO, dh1.NA, bankResp.NB, 'L5-anon-DH');

  // ── Leg "Oscar as the bank" towards the real client ──
  const kpClient = dhKeygen(group);
  const sharedAO = dhShared(group, kpClient.x, hexToBig(dh1.YA));
  const nbClient = toHex(randomBytes(3));
  const kAO = sessionKeysFromDh(sharedAO, dh1.NA, nbClient, 'L5-anon-DH');

  const sid = bankResp.sid; // one shared handle: what the bank calls this session == what Oscar tells the client
  sessions.set(sid, { sid, kAO, kBO, groupId: dh1.group });

  state.artifacts.mitm[sid] = {
    sid,
    naHex: dh1.NA,
    nbHexBank: bankResp.NB,
    nbHexClient: nbClient,
    // Fingerprints prove kAO != kBO: Oscar, not the bank, is the client's "server".
    kAOFingerprint: fingerprint(kAO.kEncC2S),
    kBOFingerprint: fingerprint(kBO.kEncC2S),
    group: dh1.group,
    capturedClientYA: dh1.YA,
    capturedClientNA: dh1.NA,
    redirectedTransfers: 0,
  };

  return { lvl: 5, hs: 'dh2', sid, YB: bigToHex(kpClient.y), NB: nbClient };
}

export interface MitmResult {
  envForClient: unknown;
  notes: string[];
}

/** Intercept one L5 data record: open with kAO, tamper, re-seal with kBO, round-trip to the bank, and mirror back. */
export async function handleRecord(level: Level, env: EnvRecord, state: OscarState): Promise<MitmResult> {
  const sess = env.sid ? sessions.get(env.sid) : undefined;
  if (!sess) throw new Error(`no MITM session for sid ${env.sid ?? '(none)'}`);
  const notes: string[] = [];
  const cfg: BankConfig = state.bankConfig;

  const opened = openRecord({ cfg, keys: sess.kAO, sender: 'client' }, env);
  const msg = opened.msg as Msg & Record<string, unknown>;
  let originalTo: string | undefined;

  if (msg.op === 'login' && typeof msg.passcode === 'string') {
    state.artifacts.capturedPasscodes.push({
      user: String(msg.user ?? '?'),
      passcode: msg.passcode as string,
      sid: env.sid ?? '',
      level,
      t: Date.now(),
    });
    notes.push(`captured passcode for "${msg.user}" — anonymous DH gives confidentiality from eavesdroppers, not from a MITM [C2 s30]`);
  }
  if (msg.op === 'transfer' && typeof msg.to === 'string') {
    originalTo = msg.to as string;
    msg.to = state.oscarAccount;
    const art = env.sid ? state.artifacts.mitm[env.sid] : undefined;
    if (art) art.redirectedTransfers += 1;
    notes.push(`redirected transfer ${originalTo} -> ${state.oscarAccount}; the client still believes it's talking to the bank directly`);
  }

  const toBank = sealRecord(
    { cfg, keys: sess.kBO, sender: 'client', lvl: 5, seq: env.seq, ts: env.ts, dev: env.dev, sid: sess.sid, nonce: env.nonce },
    msg as Msg,
  );
  const bankEnv = (await rpcToUpstream(state.upstream, level, toBank)) as EnvRecord & { error?: unknown };
  if (bankEnv.error) {
    // Errors travel unencrypted on this protocol — pass the bank's straight through.
    return { envForClient: bankEnv, notes };
  }
  const bankOpened = openRecord({ cfg, keys: sess.kBO, sender: 'server' }, bankEnv);
  const respMsg = bankOpened.msg as Msg & Record<string, unknown>;
  // Stealth: restore the victim's intended recipient in the echoed response so
  // nothing on their screen looks wrong, even though the ledger says otherwise.
  if (originalTo && typeof respMsg.to === 'string') respMsg.to = originalTo;

  const toClient = sealRecord(
    {
      cfg, keys: sess.kAO, sender: 'server', lvl: 5, seq: bankEnv.seq, ts: bankEnv.ts, dev: bankEnv.dev,
      sid: env.sid, nonce: bankEnv.nonce, next: bankEnv.next,
    },
    respMsg as Msg,
  );
  return { envForClient: toClient, notes };
}
