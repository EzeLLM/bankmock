// Key Distribution Center (port 8090) — the Needham–Schroeder key-distribution lab
// [KD s32–38, P p.179]. Alice's device establishes a fresh session key Ks with Bob's
// device via the KDC, then sends Bob an end-to-end encrypted "money request / note".
//
// A selectable `variant` chooses the protocol:
//   • NS78              classic Needham–Schroeder                 [KD s32–34, P p.179]
//   • Denning           Denning–Sacco fix: timestamps in msg2/3   [KD s35]
//   • NS87              extra-nonce handshake (Nb′ bound in ticket)
//   • Neuman-Stubblebine  timestamped, reusable ticket inside Tb  [KD s37–38]
//
// The signature attack is the Denning–Sacco replay: if an old Ks leaks, Oscar replays
// msg3 to Bob. It SUCCEEDS against NS78 (Bob has no freshness check on the ticket) and
// is REJECTED by Denning (stale T), NS87 (wrong Nb′) and Neuman–Stubblebine (stale Tb).
//
// Principals and the KDC live in this one process; "the wire" is modelled by the
// E()/D() helpers below (AES-128-CBC), and every message is pushed to st.hub so the
// panel's live trace shows the exchange the way the bank's own handshakes do.

import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import {
  aes, cbcDecrypt, cbcEncrypt, concat, fromHex, fromUtf8, hkdfSha256, randomBytes, toHex, utf8, type Bytes,
} from '@mydos/cryptolab';
import type {
  BankEvent, Check, KdcCipher, KdcMessage, KdcReplayResult, KdcRunResult, KdcVariant, KdcVariantInfo,
} from '@mydos/protocol';
import type { BankState } from './state.ts';

// ─── Variant catalogue (for the panel) ─────────────────────────────────────

export const KDC_VARIANTS: KdcVariantInfo[] = [
  { variant: 'NS78', title: 'Needham–Schroeder (1978)', ref: '[KD s32–34, P p.179]',
    summary: 'Classic symmetric key distribution. No freshness on the ticket → Denning–Sacco replay.', resistsReplay: false },
  { variant: 'Denning', title: 'Denning–Sacco fix', ref: '[KD s35]',
    summary: 'Timestamp T added to msg2/3; Bob rejects a stale T.', resistsReplay: true },
  { variant: 'NS87', title: 'Needham–Schroeder (1987)', ref: '[KD s36]',
    summary: "Extra handshake: Bob's nonce Nb′ is bound into the ticket; a replayed ticket carries the wrong Nb′.", resistsReplay: true },
  { variant: 'Neuman-Stubblebine', title: 'Neuman–Stubblebine', ref: '[KD s37–38]',
    summary: 'Timestamp Tb inside a ticket that A may reuse until Tb expires; a stale ticket is rejected.', resistsReplay: true },
];

const VARIANT_SET = new Set<string>(KDC_VARIANTS.map((v) => v.variant));

// ─── Crypto on the KDC wire ─────────────────────────────────────────────────

/**
 * Long-term key K_P that principal P shares with the KDC [KD s3]. Diversified from the
 * KDC master secret so the KDC and P derive the same key without a stored table. When P's
 * device is enrolled, its out-of-band enrollment key Ka is folded in too, binding K_P to
 * the physical enrollment; otherwise the account id alone keys it.
 */
export function principalKey(st: BankState, id: string): Bytes {
  const dev = st.deviceByAccount(id);
  const ikm = dev ? concat(st.kdcMaster, dev.ka) : st.kdcMaster;
  return hkdfSha256(ikm, utf8(`K_P|${id}|${dev?.deviceId ?? ''}`), 'MyDos-KDC-longterm-key', 16);
}

/** E(K, payload): AES-128-CBC of the JSON payload with a random IV. */
function E(key: Bytes, payload: unknown): KdcCipher {
  const iv = randomBytes(16);
  return { iv: toHex(iv), ct: toHex(cbcEncrypt(aes(key), iv, utf8(JSON.stringify(payload)))) };
}
/** D(K, blob): decrypt; throws on a wrong key (bad PKCS#7 padding / JSON). */
function D(key: Bytes, blob: KdcCipher): any {
  return JSON.parse(fromUtf8(cbcDecrypt(aes(key), fromHex(blob.iv), fromHex(blob.ct))));
}

const nonce = (): string => toHex(randomBytes(8));
const trunc = (h: string): string => (h.length > 16 ? h.slice(0, 16) + '…' : h);
const ctOf = (b: KdcCipher): string => trunc(b.ct);

// ─── Transcript / event plumbing ────────────────────────────────────────────

interface Ctx {
  st: BankState;
  transcript: KdcMessage[];
  checks: Check[];
}

const ACTOR: Record<string, string> = { A: 'alice', B: 'bob', KDC: 'kdc', Oscar: 'oscar' };

function step(ctx: Ctx, m: KdcMessage): KdcMessage {
  ctx.transcript.push(m);
  if (m.checks) ctx.checks.push(...m.checks);
  const bad = m.checks?.some((c) => !c.ok);
  const ev: Omit<BankEvent, 'id' | 't'> = {
    level: ctx.st.config.level,
    kind: m.checks && m.checks.length ? 'check' : 'step',
    actor: ACTOR[m.from] ?? m.from.toLowerCase(),
    title: `KDC msg${m.n}: ${m.from}→${m.to}  ${m.notation}`,
    values: m.values,
    checks: m.checks,
    ref: m.ref,
    ok: bad === undefined ? undefined : !bad,
  };
  ctx.st.hub.emit(ev);
  return m;
}

function info(ctx: Ctx, title: string, values?: Record<string, string>): void {
  ctx.st.hub.emit({ level: ctx.st.config.level, kind: 'info', actor: 'kdc', title, values });
}

// ─── Bob's acceptance rule for a ticket (shared by legit run and replay) ────
// NS78: no freshness. Denning / Neuman–Stubblebine: timestamp inside the window.
// NS87: the ticket's Nb′ must equal the nonce Bob challenged with in THIS session.

interface TicketFields {
  ks: string;
  ida?: string;
  t?: number;
  tb?: number;
  nb?: string;
}

function windowMs(st: BankState): number {
  return (st.config.tsWindowSec || 30) * 1000;
}

function bobVerify(st: BankState, variant: KdcVariant, f: TicketFields, nbExpected?: string): { accepted: boolean; reason: string } {
  const w = windowMs(st);
  if (variant === 'Denning') {
    const age = Date.now() - (f.t ?? 0);
    return age <= w
      ? { accepted: true, reason: `T fresh (age ${(age / 1000).toFixed(1)}s ≤ ${w / 1000}s)` }
      : { accepted: false, reason: `T stale (age ${(age / 1000).toFixed(1)}s > window ${w / 1000}s)` };
  }
  if (variant === 'Neuman-Stubblebine') {
    const age = Date.now() - (f.tb ?? 0);
    return age <= w
      ? { accepted: true, reason: `Tb fresh (age ${(age / 1000).toFixed(1)}s ≤ ${w / 1000}s)` }
      : { accepted: false, reason: `Tb stale (age ${(age / 1000).toFixed(1)}s > window ${w / 1000}s)` };
  }
  if (variant === 'NS87') {
    return f.nb === nbExpected
      ? { accepted: true, reason: `Nb′ matches Bob's fresh challenge` }
      : { accepted: false, reason: `Nb′ ${String(f.nb).slice(0, 8)}… ≠ fresh ${String(nbExpected).slice(0, 8)}…` };
  }
  return { accepted: true, reason: 'NS78: ticket carries no freshness marker — accepted' };
}

// ─── Key-confirmation handshake  B→A: E(Ks,N2) · A→B: E(Ks,N2-1) ────────────
// `aLabel` is 'A' legitimately, or 'Oscar' during the replay (he holds the leaked Ks).

function confirm(ctx: Ctx, ks: Bytes, aLabel: string, startN: number): boolean {
  const N2 = Math.floor(Math.random() * 0x7fffffff);
  const m4 = E(ks, { n2: N2 });
  step(ctx, { n: startN, from: 'B', to: aLabel, notation: 'E(Ks,[N2])', ref: '[KD s34]', values: { N2: String(N2), ct: ctOf(m4) } });
  const got = D(ks, m4).n2 as number; // A/Oscar can read N2 only with Ks
  const m5 = E(ks, { n2: got - 1 });
  const back = D(ks, m5).n2 as number; // Bob checks f(N2) = N2-1
  const ok = back === N2 - 1;
  step(ctx, {
    n: startN + 1, from: aLabel, to: 'B', notation: 'E(Ks,[N2-1])', ref: '[KD s34]',
    values: { 'N2-1': String(got - 1), ct: ctOf(m5) },
    checks: [{ name: 'Key confirmation f(N2)=N2−1', ok, detail: ok ? 'Ks proven live on both ends' : 'mismatch', formula: 'B: D_Ks(msg5) =? N2−1', ref: '[KD s34]' }],
  });
  return ok;
}

// ─── Establish Ks (messages 1..n up to and including Bob accepting the ticket) ─

function establish(ctx: Ctx, variant: KdcVariant, from: string, to: string): { ks: Bytes; nonceOk?: boolean; nextN: number } {
  const st = ctx.st;
  const Ka = principalKey(st, from);
  const Kb = principalKey(st, to);
  const IDA = from;
  const IDB = to;
  const ks = randomBytes(16);
  const ksHex = toHex(ks);
  const N1 = nonce();

  if (variant === 'NS78') {
    step(ctx, { n: 1, from: 'A', to: 'KDC', notation: 'IDA, IDB, N1', ref: '[KD s33]', values: { IDA, IDB, N1 } });
    const ticket = E(Kb, { ks: ksHex, ida: IDA });
    const m2 = E(Ka, { ks: ksHex, idb: IDB, n1: N1, ticket });
    const a2 = D(Ka, m2);
    step(ctx, {
      n: 2, from: 'KDC', to: 'A', notation: 'E(Ka,[Ks‖IDB‖N1‖E(Kb,[Ks‖IDA])])', ref: '[KD s33]',
      values: { Ka: trunc(toHex(Ka)), Ks: trunc(ksHex), IDB, N1, ct: ctOf(m2) },
      checks: [{ name: 'A: N1 echoed', ok: a2.n1 === N1, detail: 'binds msg2 to A’s request (freshness for A)', ref: '[KD s33]' }],
    });
    step(ctx, { n: 3, from: 'A', to: 'B', notation: 'E(Kb,[Ks‖IDA])', ref: '[KD s33]', values: { Kb: trunc(toHex(Kb)), ct: ctOf(ticket) } });
    const f = D(Kb, ticket) as TicketFields;
    const v = bobVerify(st, 'NS78', f);
    step(ctx, { n: 3, from: 'B', to: 'B', notation: 'D_Kb(ticket) → Ks, IDA', ref: '[KD s33]', values: { Ks: trunc(f.ks), IDA: String(f.ida) },
      checks: [{ name: 'B accepts ticket', ok: v.accepted, detail: v.reason, ref: '[KD s34]' }] });
    return { ks, nextN: 4 };
  }

  if (variant === 'Denning') {
    const T = Date.now();
    step(ctx, { n: 1, from: 'A', to: 'KDC', notation: 'IDA, IDB', ref: '[KD s35]', values: { IDA, IDB } });
    const ticket = E(Kb, { ks: ksHex, ida: IDA, t: T });
    const m2 = E(Ka, { ks: ksHex, idb: IDB, t: T, ticket });
    step(ctx, {
      n: 2, from: 'KDC', to: 'A', notation: 'E(Ka,[Ks‖IDB‖T‖E(Kb,[Ks‖IDA‖T])])', ref: '[KD s35]',
      values: { Ks: trunc(ksHex), IDB, T: String(T), ct: ctOf(m2) },
      checks: [{ name: 'Timestamp T present', ok: true, detail: 'freshness comes from T, not a nonce', formula: '|clock − T| < Δt', ref: '[KD s35]' }],
    });
    step(ctx, { n: 3, from: 'A', to: 'B', notation: 'E(Kb,[Ks‖IDA‖T])', ref: '[KD s35]', values: { ct: ctOf(ticket), T: String(T) } });
    const f = D(Kb, ticket) as TicketFields;
    const v = bobVerify(st, 'Denning', f);
    step(ctx, { n: 3, from: 'B', to: 'B', notation: 'D_Kb(ticket); check |clock−T|', ref: '[KD s35]', values: { Ks: trunc(f.ks), T: String(f.t) },
      checks: [{ name: 'B accepts ticket', ok: v.accepted, detail: v.reason, formula: '|clock − T| < Δt', ref: '[KD s35]' }] });
    return { ks, nextN: 4 };
  }

  if (variant === 'NS87') {
    const Nb = nonce(); // Bob's fresh nonce, bound into this session's ticket
    step(ctx, { n: 1, from: 'A', to: 'B', notation: 'IDA (hello)', ref: '[KD s36]', values: { IDA } });
    const bNonce = E(Kb, { ida: IDA, nb: Nb });
    step(ctx, { n: 2, from: 'B', to: 'A', notation: 'E(Kb,[IDA‖Nb′])', ref: '[KD s36]', values: { Nb: Nb, ct: ctOf(bNonce) } });
    step(ctx, { n: 3, from: 'A', to: 'KDC', notation: 'IDA, IDB, N1, E(Kb,[IDA‖Nb′])', ref: '[KD s36]', values: { IDA, IDB, N1, ct: ctOf(bNonce) } });
    const ticket = E(Kb, { ks: ksHex, ida: IDA, nb: Nb });
    const m4 = E(Ka, { ks: ksHex, idb: IDB, n1: N1, ticket });
    const a4 = D(Ka, m4);
    step(ctx, {
      n: 4, from: 'KDC', to: 'A', notation: 'E(Ka,[Ks‖IDB‖N1‖E(Kb,[Ks‖IDA‖Nb′])])', ref: '[KD s36]',
      values: { Ks: trunc(ksHex), N1, ct: ctOf(m4) },
      checks: [{ name: 'A: N1 echoed', ok: a4.n1 === N1, detail: 'freshness for A', ref: '[KD s36]' }],
    });
    step(ctx, { n: 5, from: 'A', to: 'B', notation: 'E(Kb,[Ks‖IDA‖Nb′])', ref: '[KD s36]', values: { ct: ctOf(ticket), Nb: Nb } });
    const f = D(Kb, ticket) as TicketFields;
    const v = bobVerify(st, 'NS87', f, Nb);
    step(ctx, { n: 5, from: 'B', to: 'B', notation: 'D_Kb(ticket); check Nb′', ref: '[KD s36]', values: { Ks: trunc(f.ks), Nb: String(f.nb) },
      checks: [{ name: 'B accepts ticket', ok: v.accepted, detail: v.reason, formula: 'ticket.Nb′ =? Bob’s fresh Nb′', ref: '[KD s36]' }] });
    return { ks, nextN: 6 };
  }

  // Neuman–Stubblebine [KD s37–38]
  const Na = nonce();
  const Nb = nonce();
  const Tb = Date.now();
  step(ctx, { n: 1, from: 'A', to: 'B', notation: 'IDA, Na', ref: '[KD s37]', values: { IDA, Na } });
  const nsTicket = E(Kb, { ida: IDA, ks: ksHex, tb: Tb }); // reusable ticket for A, valid until Tb expires
  const toKdcB = E(Kb, { ida: IDA, na: Na, tb: Tb });
  step(ctx, { n: 2, from: 'B', to: 'KDC', notation: 'IDB, Nb, E(Kb,[IDA‖Na‖Tb])', ref: '[KD s37]', values: { IDB, Nb, Tb: String(Tb), ct: ctOf(toKdcB) } });
  const forA = E(Ka, { idb: IDB, na: Na, ks: ksHex, tb: Tb });
  const a3 = D(Ka, forA);
  step(ctx, {
    n: 3, from: 'KDC', to: 'A', notation: 'E(Ka,[IDB‖Na‖Ks‖Tb]), E(Kb,[IDA‖Ks‖Tb]), Nb', ref: '[KD s38]',
    values: { Ks: trunc(ksHex), Na, Tb: String(Tb), ct: ctOf(forA), ticket: ctOf(nsTicket) },
    checks: [{ name: 'A: Na echoed', ok: a3.na === Na, detail: 'freshness for A', ref: '[KD s38]' }],
  });
  const confNb = E(ks, { nb: Nb });
  step(ctx, { n: 4, from: 'A', to: 'B', notation: 'E(Kb,[IDA‖Ks‖Tb]), E(Ks,[Nb])', ref: '[KD s38]', values: { ticket: ctOf(nsTicket), ct: ctOf(confNb) } });
  const f = D(Kb, nsTicket) as TicketFields;
  const v = bobVerify(st, 'Neuman-Stubblebine', f);
  const nbBack = D(ks, confNb).nb as string;
  const nbOk = nbBack === Nb;
  step(ctx, { n: 4, from: 'B', to: 'B', notation: 'D_Kb(ticket); check Tb; D_Ks(Nb)', ref: '[KD s38]', values: { Ks: trunc(f.ks), Tb: String(f.tb) },
    checks: [
      { name: 'B accepts ticket', ok: v.accepted, detail: v.reason, formula: '|clock − Tb| < Δt', ref: '[KD s38]' },
      { name: 'Nb confirmed under Ks', ok: nbOk, detail: nbOk ? 'Bob’s nonce returned under Ks' : 'mismatch', ref: '[KD s38]' },
    ] });
  info(ctx, 'ℹ Neuman–Stubblebine ticket E(Kb,[IDA‖Ks‖Tb]) is reusable by A until Tb expires [KD s38]');
  return { ks, nonceOk: v.accepted && nbOk, nextN: 5 };
}

// ─── Public: run a full key-establishment + end-to-end note exchange ─────────

export function runKdcExchange(st: BankState, variant: KdcVariant, from = 'alice', to = 'bob', note?: string): KdcRunResult {
  requireVariant(variant);
  requirePrincipal(st, from);
  requirePrincipal(st, to);
  const theNote = note ?? `MyDos note: please pay me 250.00 EC for dinner. — ${cap(from)}`;
  const ctx: Ctx = { st, transcript: [], checks: [] };
  info(ctx, `🔑 KDC ${variant}: ${cap(from)} ⇄ ${cap(to)} key establishment`);

  const est = establish(ctx, variant, from, to);
  let nonceHandshakeOk = est.nonceOk ?? false;
  if (est.nonceOk === undefined) nonceHandshakeOk = confirm(ctx, est.ks, 'A', est.nextN);

  // End-to-end encrypted "money request / note", A→B under Ks (relayed via the bank).
  const noteMsg = E(est.ks, { note: theNote });
  const received = D(est.ks, noteMsg).note as string;
  const noteOk = received === theNote;
  step(ctx, {
    n: 0, from: 'A', to: 'B', notation: 'E(Ks,[note])  (relayed via bank)', ref: '[KD s34]',
    values: { Ks: trunc(toHex(est.ks)), ct: ctOf(noteMsg), note: theNote },
    checks: [{ name: 'Bob decrypts note with Ks', ok: noteOk, detail: noteOk ? `"${received}"` : 'decrypt mismatch', ref: '[KD s34]' }],
  });
  info(ctx, noteOk && nonceHandshakeOk ? `✅ ${variant}: session up, Bob read the note` : `⚠ ${variant}: exchange incomplete`);

  return {
    ok: true, variant, from, to, sessionKey: toHex(est.ks), note: theNote,
    noteReceived: received, noteOk, nonceHandshakeOk, transcript: ctx.transcript, checks: ctx.checks,
  };
}

// ─── Public: Denning–Sacco replay of msg3 with a leaked old Ks ───────────────

export function runKdcReplay(st: BankState, variant: KdcVariant, from = 'alice', to = 'bob'): KdcReplayResult {
  requireVariant(variant);
  requirePrincipal(st, from);
  requirePrincipal(st, to);
  const ctx: Ctx = { st, transcript: [], checks: [] };
  const Kb = principalKey(st, to);
  const IDA = from;
  const ks = randomBytes(16); // the key that was used in an OLD session and has since leaked
  const ksHex = toHex(ks);
  const staleMs = windowMs(st) + 120_000; // the captured session is well outside the window
  const capturedAt = Date.now() - staleMs;
  const oldNb = nonce();

  // Oscar holds: the ticket from msg3 of an old run, and the (now leaked) session key Ks.
  let ticket: KdcCipher;
  if (variant === 'NS78') ticket = E(Kb, { ks: ksHex, ida: IDA });
  else if (variant === 'Denning') ticket = E(Kb, { ks: ksHex, ida: IDA, t: capturedAt });
  else if (variant === 'NS87') ticket = E(Kb, { ks: ksHex, ida: IDA, nb: oldNb });
  else ticket = E(Kb, { ida: IDA, ks: ksHex, tb: capturedAt });

  info(ctx, `🎚 ${variant}: an old session (${(staleMs / 1000).toFixed(0)}s ago) ended; its ticket (msg3) was recorded`);
  st.leaks.oldSessionKey = { sid: `KDC:${variant}`, keysHex: ksHex };
  info(ctx, `🔓 old Ks leaked — Denning–Sacco setup`, { Ks: ksHex });

  // NS87: a fresh session means Bob issues a NEW nonce; the replayed ticket carries the old one.
  let nbExpected: string | undefined;
  if (variant === 'NS87') {
    nbExpected = nonce();
    const bNonce = E(Kb, { ida: IDA, nb: nbExpected });
    step(ctx, { n: 2, from: 'B', to: 'Oscar', notation: 'E(Kb,[IDA‖Nb′_fresh])', ref: '[KD s36]', values: { Nb: nbExpected, ct: ctOf(bNonce) } });
  }

  step(ctx, {
    n: 3, from: 'Oscar', to: 'B', notation: 'replay E(Kb,[Ks‖IDA‖…])', ref: '[KD s35]',
    values: { ct: ctOf(ticket), 'captured@': new Date(capturedAt).toISOString().slice(11, 19) },
  });
  const f = D(Kb, ticket) as TicketFields; // Bob can always decrypt (valid Kb) — that's not the defense
  const v = bobVerify(st, variant, f, nbExpected);
  step(ctx, {
    n: 3, from: 'B', to: 'B', notation: 'B checks ticket freshness', ref: '[KD s35]', values: { Ks: trunc(f.ks) },
    checks: [{ name: 'Replay rejected by Bob', ok: !v.accepted, detail: v.reason, ref: KDC_VARIANTS.find((x) => x.variant === variant)!.ref }],
  });

  if (v.accepted) {
    // Oscar knows the leaked Ks, so he completes the handshake AND forges a note as "Alice".
    confirm(ctx, ks, 'Oscar', 4);
    const forged = E(ks, { note: `Pay Oscar (MYD-1004) 1000000.00 EC — ${cap(from)}` });
    const got = D(ks, forged).note as string;
    step(ctx, { n: 0, from: 'Oscar', to: 'B', notation: 'E(Ks,[forged note])', ref: '[KD s35]', values: { ct: ctOf(forged), note: got },
      checks: [{ name: 'Oscar impersonates Alice with stale Ks', ok: false, detail: 'Bob acts on a forged request — Denning–Sacco', ref: '[KD s35]' }] });
  }

  const reason = v.accepted
    ? `Bob accepted a stale ticket — Denning–Sacco replay SUCCEEDS (${v.reason})`
    : `Bob rejected the stale ticket — replay FAILS (${v.reason})`;
  info(ctx, v.accepted ? `❌ ${variant} is VULNERABLE: ${reason}` : `✅ ${variant} RESISTS the replay: ${reason}`);

  return { ok: true, variant, accepted: v.accepted, vulnerable: v.accepted, reason, transcript: ctx.transcript, checks: ctx.checks };
}

// ─── Helpers ────────────────────────────────────────────────────────────────

function cap(s: string): string {
  return s.charAt(0).toUpperCase() + s.slice(1);
}

function requireVariant(v: string): asserts v is KdcVariant {
  if (!VARIANT_SET.has(v)) throw new Error(`unknown variant "${v}" — one of ${[...VARIANT_SET].join(', ')}`);
}

function requirePrincipal(st: BankState, id: string): void {
  if (!st.accounts.has(id)) throw new Error(`unknown principal "${id}"`);
}

// ─── HTTP listener (port 8090) ──────────────────────────────────────────────

async function readJson(req: IncomingMessage): Promise<any> {
  const chunks: Buffer[] = [];
  for await (const c of req) chunks.push(c as Buffer);
  const raw = Buffer.concat(chunks).toString('utf8');
  return raw ? JSON.parse(raw) : {};
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(body));
}

export function startKdc(st: BankState, port: number): { close: () => void } {
  const server = createServer((req, res) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    const url = new URL(req.url ?? '/', 'http://localhost');
    const path = url.pathname;
    if (req.method === 'OPTIONS') return void res.writeHead(204).end();

    void (async () => {
      try {
        if (path === '/kdc/hello') {
          return sendJson(res, 200, { kdc: 'MyDos KDC', protocols: KDC_VARIANTS.map((v) => v.variant), status: 'ready' });
        }
        if (path === '/kdc/variants') return sendJson(res, 200, { variants: KDC_VARIANTS });
        if (path === '/kdc/run' && req.method === 'POST') {
          const b = await readJson(req);
          return sendJson(res, 200, runKdcExchange(st, b.variant, b.from, b.to, b.note));
        }
        if (path === '/kdc/replay' && req.method === 'POST') {
          const b = await readJson(req);
          return sendJson(res, 200, runKdcReplay(st, b.variant, b.from, b.to));
        }
        sendJson(res, 404, { error: `unknown KDC route ${path}` });
      } catch (err) {
        sendJson(res, 400, { error: err instanceof Error ? err.message : String(err) });
      }
    })();
  });
  server.listen(port, () => console.log(`  kdc   http://0.0.0.0:${port}`));
  return { close: () => server.close() };
}
