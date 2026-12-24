// The attack rule engine. Each rule mutates the parsed envelope in place when it
// fires; proxy.ts runs the enabled rules once on the way to the bank (req) and
// once on the way back (res). `dh-mitm` is listed here so the console can toggle
// it, but its logic lives entirely in dhmitm.ts and is special-cased in proxy.ts:
// it must run its *own* handshake with the bank instead of simply forwarding a
// modified envelope, which the generic pipeline below can't express.

import { aes, analysis, des, ecbDecrypt, fromHex, toHex, vigenerePrintable } from '@mydos/cryptolab';
import { decodeTransferRecord, VIGENERE_KEY, APP_KEY_AES, APP_KEY_DES, type Level } from '@mydos/protocol';
import type { OscarState } from './state.ts';

export type Direction = 'req' | 'res';

export interface RuleCtx {
  direction: Direction;
  level: Level;
  /** The parsed envelope/body, JSON-shaped. Rules mutate this in place. */
  env: Record<string, unknown>;
  state: OscarState;
  /** Human-readable notes appended by whichever rule fires, shown in the log. */
  notes: string[];
}

export interface RuleImpl {
  id: string;
  /** Cheap shape/level/direction filter — no crypto here. */
  when(ctx: RuleCtx): boolean;
  /** Does the work; returns true iff it actually changed (or meaningfully observed) something. */
  apply(ctx: RuleCtx): boolean;
}

function asMsg(ctx: RuleCtx): Record<string, unknown> | undefined {
  const m = ctx.env.msg;
  return m && typeof m === 'object' ? (m as Record<string, unknown>) : undefined;
}

// ─── pass: no-op, observe only ─────────────────────────────────────────────

const passRule: RuleImpl = {
  id: 'pass',
  when: () => true,
  apply: () => false, // never "fires" a change — it's the absence of tampering
};

// ─── modify-amount [I s18–20, C1 s21]: L0 plaintext / L1 Vigenère transfer amount ──

const modifyAmountRule: RuleImpl = {
  id: 'modify-amount',
  when: (ctx) => ctx.direction === 'req' && (ctx.level === 0 || ctx.level === 1),
  apply(ctx) {
    if (ctx.level === 0) {
      const msg = asMsg(ctx);
      if (!msg || msg.op !== 'transfer' || typeof msg.amt !== 'string') return false;
      const before = msg.amt;
      msg.amt = ctx.state.modifyAmountTo;
      ctx.notes.push(`L0 plaintext: amount ${before} -> ${msg.amt} (edited the JSON body directly)`);
      return true;
    }
    // L1: decrypt Vigenère, edit the JSON, re-encrypt with the same (public) app key.
    const vig = ctx.env.vig;
    if (typeof vig !== 'string') return false;
    let msg: Record<string, unknown>;
    try {
      msg = JSON.parse(vigenerePrintable(vig, VIGENERE_KEY, true));
    } catch {
      return false;
    }
    if (msg.op !== 'transfer' || typeof msg.amt !== 'string') return false;
    const before = msg.amt;
    msg.amt = ctx.state.modifyAmountTo;
    ctx.env.vig = vigenerePrintable(JSON.stringify(msg), VIGENERE_KEY);
    ctx.notes.push(`L1 Vigenère: decrypted with key "${VIGENERE_KEY}", amount ${before} -> ${msg.amt}, re-encrypted`);
    return true;
  },
};

// ─── ecb-splice [P p.70, C1 s39]: block-splice the receiving-account field ─────

function l2Cipher(alg: string) {
  return alg === 'DES-ECB' ? des(APP_KEY_DES) : aes(APP_KEY_AES);
}

const ecbSpliceRule: RuleImpl = {
  id: 'ecb-splice',
  when: (ctx) =>
    ctx.direction === 'req' &&
    ctx.level === 2 &&
    ctx.env.fmt === 'record' &&
    typeof ctx.env.ct === 'string' &&
    (ctx.env.alg === 'DES-ECB' || ctx.env.alg === 'AES-ECB'),
  apply(ctx) {
    const alg = ctx.env.alg as 'DES-ECB' | 'AES-ECB';
    const ct = ctx.env.ct as string;
    const bs = alg === 'DES-ECB' ? 8 : 16;
    const blockStart = 3 * bs * 2; // hex chars: block index 3 = receiving account
    const blockHexLen = bs * 2;
    try {
      const pt = ecbDecrypt(l2Cipher(alg), fromHex(ct), { noPadding: true });
      const rec = decodeTransferRecord(pt, bs);
      const blockHex = ct.slice(blockStart, blockStart + blockHexLen);
      if (rec.recvAcct.trim() === ctx.state.oscarAccount) {
        // This is Oscar's own transfer to himself — capture the ciphertext block,
        // no decryption of future victims needed: ECB blocks are independent.
        ctx.state.artifacts.ecbBlock3 = { alg, blockHex, capturedAt: Date.now() };
        ctx.notes.push(`captured ECB block 3 (${alg}) from Oscar's own self-transfer — cached for splicing`);
        return false; // nothing on the wire changes for Oscar's own transfer
      }
      const cached = ctx.state.artifacts.ecbBlock3;
      if (!cached || cached.alg !== alg) return false; // nothing cached yet for this cipher
      if (cached.blockHex === blockHex) return false; // already pointing at Oscar
      const newCt = ct.slice(0, blockStart) + cached.blockHex + ct.slice(blockStart + blockHexLen);
      ctx.env.ct = newCt;
      ctx.notes.push(`spliced block 3: ${rec.recvAcct.trim()} -> ${ctx.state.oscarAccount} (ECB blocks are independently decryptable, [P p.70])`);
      return true;
    } catch {
      return false; // not decodable as a 5-block record with the known app key
    }
  },
};

// ─── cbc-iv-flip [C1 s41]: flip the IV to corrupt/redirect the first plaintext block ──

const cbcIvFlipRule: RuleImpl = {
  // Fires at L3 (no MAC → lands) and L4 (encrypt-then-MAC → the HMAC over the IV
  // rejects it). Running the SAME flip at both levels is the whole point [C1 s41].
  id: 'cbc-iv-flip',
  when: (ctx) =>
    ctx.direction === 'req' &&
    (ctx.level === 3 || ctx.level === 4) &&
    typeof ctx.env.alg === 'string' &&
    (ctx.env.alg as string).startsWith('AES-CBC') &&
    typeof ctx.env.iv === 'string',
  apply(ctx) {
    const { known, wanted } = ctx.state.flipBlock0;
    if (!known || !wanted) return false;
    const knownB = fromHex(known);
    const wantedB = fromHex(wanted);
    if (knownB.length !== 16 || wantedB.length !== 16) return false; // must be a whole AES block
    const iv = fromHex(ctx.env.iv as string);
    if (iv.length !== 16) return false;
    const newIv = analysis.cbcFlipIv(iv, knownB, wantedB);
    ctx.env.iv = toHex(newIv);
    ctx.notes.push(
      `flipped CBC IV: Y0 = d(C0) ⊕ IV, so IV' = IV ⊕ known ⊕ wanted turns the decrypted first block from the known ` +
        `plaintext into the wanted one. At L3 (no MAC) it lands — honest caveat: if "wanted" isn't valid JSON the bank's ` +
        `JSON.parse fails and it reports BAD_REQUEST, and that blind failure is itself the lesson. At L4 the HMAC covers ` +
        `the IV, so the bank reports MAC_FAIL before ever decrypting: encrypt-then-MAC defeats the exact same flip.`,
    );
    return true;
  },
};

// ─── ctr-flip [C1 s46]: XOR known^wanted straight into the CTR ciphertext ──────

const ctrFlipRule: RuleImpl = {
  id: 'ctr-flip',
  when: (ctx) => ctx.direction === 'req' && ctx.level === 3 && ctx.env.alg === 'AES-CTR' && typeof ctx.env.ct === 'string',
  apply(ctx) {
    const { offset, known, wanted } = ctx.state.flip;
    if (!known || !wanted) return false;
    const knownB = fromHex(known);
    const wantedB = fromHex(wanted);
    if (knownB.length === 0 || knownB.length !== wantedB.length) return false;
    const ct = fromHex(ctx.env.ct as string);
    if (offset < 0 || offset + knownB.length > ct.length) return false;
    const newCt = analysis.streamFlip(ct, offset, knownB, wantedB);
    ctx.env.ct = toHex(newCt);
    ctx.notes.push(`CTR keystream flip at byte ${offset}: Y = X ⊕ ks, so C' = C ⊕ known ⊕ wanted flips exactly those plaintext bits, undetected (no MAC)`);
    return true;
  },
};

// ─── drop / delay: availability attacks, not confidentiality/integrity ────────

const dropRule: RuleImpl = {
  id: 'drop',
  when: (ctx) => ctx.direction === 'req',
  apply(ctx) {
    (ctx.env as Record<string, unknown>).__oscarDrop = true; // proxy.ts checks this flag and never forwards
    ctx.notes.push('message dropped before it reached the bank');
    return true;
  },
};

const delayRule: RuleImpl = {
  id: 'delay',
  when: (ctx) => ctx.direction === 'req',
  apply(ctx) {
    (ctx.env as Record<string, unknown>).__oscarDelayMs = ctx.state.delayMs; // proxy.ts reads and sleeps
    ctx.notes.push(`message delayed ${ctx.state.delayMs} ms before forwarding`);
    return true;
  },
};

export const RULES: RuleImpl[] = [passRule, modifyAmountRule, ecbSpliceRule, cbcIvFlipRule, ctrFlipRule, dropRule, delayRule];

/** Run every enabled, matching rule (except dh-mitm, handled separately) over one envelope. */
export function runRules(ctx: RuleCtx): string[] {
  const fired: string[] = [];
  for (const impl of RULES) {
    if (!ctx.state.enabled(impl.id)) continue;
    if (!impl.when(ctx)) continue;
    if (impl.apply(ctx)) fired.push(impl.id);
  }
  return fired;
}
