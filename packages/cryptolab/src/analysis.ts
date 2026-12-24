// Cryptanalysis used by the class labs. Every routine works only because the
// MyDos demo deliberately chooses weak parameters (small groups, reduced DES keys,
// truncated hashes, textbook RSA). Each one ends with the notes' lesson.

import { bitLength, gcd, isqrt, mod, modInv, modPow } from './bigint.ts';
import { xor, type Bytes } from './bytes.ts';
import { desFastEncrypt } from './des.ts';
import type { HashFn } from './hash.ts';
import { Lcg } from './rng.ts';

// ─── Discrete logarithm [P §8.3] ──────────────────────────────────────────

/**
 * Shanks' baby-step giant-step: find x with g^x ≡ y (mod p), 0 ≤ x < order.
 * Time and memory O(√order) — why |G| must be ≥ 2^160.
 */
export function bsgs(g: bigint, y: bigint, p: bigint, order: bigint, onProgress?: (frac: number) => void): bigint | null {
  const m = isqrt(order - 1n) + 1n;
  const table = new Map<bigint, bigint>();
  let e = 1n;
  for (let j = 0n; j < m; j++) {
    if (!table.has(e)) table.set(e, j);
    e = (e * g) % p;
    if (onProgress && (j & 0xffffn) === 0n) onProgress(Number(j) / Number(2n * m));
  }
  const factor = modPow(g, order - m, p); // g^(−m)
  let gamma = mod(y, p);
  for (let i = 0n; i < m; i++) {
    const j = table.get(gamma);
    if (j !== undefined) return i * m + j;
    gamma = (gamma * factor) % p;
    if (onProgress && (i & 0xffffn) === 0n) onProgress(0.5 + Number(i) / Number(2n * m));
  }
  return null;
}

/** Chinese remainder theorem for pairwise-coprime moduli. */
export function crt(residues: bigint[], moduli: bigint[]): bigint {
  const M = moduli.reduce((a, b) => a * b, 1n);
  let x = 0n;
  residues.forEach((r, i) => {
    const Mi = M / moduli[i];
    x += r * Mi * modInv(Mi, moduli[i]);
  });
  return mod(x, M);
}

/**
 * Pohlig–Hellman for a group whose order has only small prime factors (each to
 * power 1): solve the DLP in every subgroup of prime order q with BSGS, then
 * combine with the CRT. Cost ≈ Σ √q instead of √order.
 */
export function pohligHellman(g: bigint, y: bigint, p: bigint, order: bigint, factors: bigint[]): bigint | null {
  const residues: bigint[] = [];
  for (const q of factors) {
    const e = order / q;
    const gq = modPow(g, e, p);
    const yq = modPow(y, e, p);
    const xq = bsgs(gq, yq, p, q);
    if (xq === null) return null;
    residues.push(xq);
  }
  return crt(residues, factors);
}

// ─── Factoring [C2 s20–24, P §7.6] ────────────────────────────────────────

/** Pollard's rho (Brent variant). Practical for moduli up to ~100–128 bits with small factors. */
export function pollardRho(n: bigint, maxIter = 50_000_000): bigint | null {
  if (n % 2n === 0n) return 2n;
  for (let c = 1n; c < 20n; c++) {
    const f = (x: bigint) => (x * x + c) % n;
    let y = 2n;
    let r = 1;
    let q = 1n;
    let g = 1n;
    let x = y;
    let ys = y;
    let iters = 0;
    do {
      x = y;
      for (let i = 0; i < r; i++) y = f(y);
      let k = 0;
      do {
        ys = y;
        for (let i = 0; i < Math.min(128, r - k); i++) {
          y = f(y);
          q = (q * (x > y ? x - y : y - x)) % n;
        }
        g = gcd(q, n);
        k += 128;
        iters += 128;
      } while (k < r && g === 1n);
      r *= 2;
    } while (g === 1n && iters < maxIter);
    if (g === n) {
      do {
        ys = f(ys);
        g = gcd(x > ys ? x - ys : ys - x, n);
      } while (g === 1n);
    }
    if (g !== n && g !== 1n) return g;
  }
  return null;
}

// ─── Classical: Vigenère over printable ASCII [C1 s21, P §1.2] ────────────

const LO = 0x20;
const N = 95;

/**
 * Known-plaintext ("crib") attack: every MyDos L1 message starts with the same
 * JSON prefix, so ciphertext − plaintext reveals the key stream; the shortest
 * period that repeats consistently is the key.
 */
export function vigenereCrib(ciphertext: string, crib: string): string | null {
  const ks = [...crib].map((ch, i) => (ciphertext.charCodeAt(i) - ch.charCodeAt(0) + N) % N);
  for (let period = 1; period <= ks.length / 2; period++) {
    let ok = true;
    for (let i = period; i < ks.length; i++) if (ks[i] !== ks[i - period]) ok = false;
    if (ok) return ks.slice(0, period).map((v) => String.fromCharCode(v + LO)).join('');
  }
  return null;
}

/** Index of coincidence for each candidate period — the statistical way to find the key length. */
export function vigenereKeyLengthScores(ciphertext: string, maxPeriod = 16): { period: number; ic: number }[] {
  const out: { period: number; ic: number }[] = [];
  for (let period = 1; period <= maxPeriod; period++) {
    let total = 0;
    for (let s = 0; s < period; s++) {
      const counts = new Map<number, number>();
      let n = 0;
      for (let i = s; i < ciphertext.length; i += period) {
        counts.set(ciphertext.charCodeAt(i), (counts.get(ciphertext.charCodeAt(i)) ?? 0) + 1);
        n++;
      }
      let ic = 0;
      for (const c of counts.values()) ic += c * (c - 1);
      total += n > 1 ? ic / (n * (n - 1)) : 0;
    }
    out.push({ period, ic: total / period });
  }
  return out;
}

/**
 * Frequency analysis per key position, given the expected character
 * distribution of the plaintext (e.g. learned from a JSON sample).
 */
export function vigenereFrequencyAttack(ciphertext: string, period: number, sample: string): string {
  const expected = new Float64Array(N);
  for (const ch of sample) {
    const c = ch.charCodeAt(0) - LO;
    if (c >= 0 && c < N) expected[c]++;
  }
  const tot = expected.reduce((a, b) => a + b, 0) || 1;
  for (let i = 0; i < N; i++) expected[i] = expected[i] / tot + 1e-4;
  let key = '';
  for (let s = 0; s < period; s++) {
    const col: number[] = [];
    for (let i = s; i < ciphertext.length; i += period) col.push(ciphertext.charCodeAt(i) - LO);
    let best = 0;
    let bestScore = -Infinity;
    for (let shift = 0; shift < N; shift++) {
      let score = 0;
      for (const c of col) score += Math.log(expected[(c - shift + N) % N]);
      if (score > bestScore) {
        bestScore = score;
        best = shift;
      }
    }
    key += String.fromCharCode(best + LO);
  }
  return key;
}

// ─── DES exhaustive key search with a reduced keyspace [P p.51] ───────────

/** Bit positions (0 = MSB of byte 0) of the 56 effective DES key bits, lowest-order first. Parity bits (LSB of each byte) are skipped. */
const EFFECTIVE_BITS: number[] = (() => {
  const out: number[] = [];
  for (let byte = 7; byte >= 0; byte--) for (let bit = 6; bit >= 0; bit--) out.push(byte * 8 + (7 - bit));
  return out;
})();

/** Put `index` into the lowest `nbits` effective key bits of `base`. */
export function desKeyWithIndex(base: Bytes, index: number, nbits: number): Bytes {
  const k = base.slice();
  for (let i = 0; i < nbits; i++) {
    const pos = EFFECTIVE_BITS[i];
    const byte = pos >> 3;
    const mask = 0x80 >> (pos & 7);
    if ((index >>> i) & 1) k[byte] |= mask;
    else k[byte] &= ~mask;
  }
  return k;
}

export interface BruteForceResult {
  key: Bytes | null;
  tried: number;
  ms: number;
  perSecond: number;
  /** Extrapolated time for the full 2^56 DES keyspace on this machine, in years. */
  fullDesYears: number;
}

/**
 * Known-plaintext exhaustive search over 2^nbits keys: the attacker knows one
 * plaintext block (e.g. the fixed bank-name block of a transfer record) and its ciphertext.
 */
export function desBruteForce(base: Bytes, nbits: number, knownPt: Bytes, knownCt: Bytes, onProgress?: (tried: number) => void): BruteForceResult {
  const dv = (b: Bytes) => new DataView(b.buffer, b.byteOffset, 8);
  const phi = dv(knownPt).getUint32(0);
  const plo = dv(knownPt).getUint32(4);
  const chi = dv(knownCt).getUint32(0);
  const clo = dv(knownCt).getUint32(4);
  const t0 = performance.now();
  const total = 2 ** nbits;
  let found: Bytes | null = null;
  let i = 0;
  for (; i < total; i++) {
    const k = desKeyWithIndex(base, i, nbits);
    const kv = dv(k);
    const [h, l] = desFastEncrypt(kv.getUint32(0), kv.getUint32(4), phi, plo);
    if (h === chi && l === clo) {
      found = k;
      i++;
      break;
    }
    if (onProgress && (i & 0xffff) === 0) onProgress(i);
  }
  const ms = performance.now() - t0;
  const perSecond = i / (ms / 1000 || 1e-3);
  return { key: found, tried: i, ms, perSecond, fullDesYears: 2 ** 56 / perSecond / 3.156e7 };
}

// ─── Malleability helpers (encryption without a MAC) [C1 s41, s46] ────────

/**
 * CBC: the first plaintext block is X0 = d(Y0) ⊕ IV. Replacing IV by
 * IV ⊕ known ⊕ wanted turns the decrypted block into `wanted` — no key needed.
 */
export function cbcFlipIv(iv: Bytes, knownBlock0: Bytes, wantedBlock0: Bytes): Bytes {
  return xor(iv, xor(knownBlock0, wantedBlock0));
}

/** CTR / stream ciphers: Y = X ⊕ keystream, so flipping ciphertext bits flips the same plaintext bits. */
export function streamFlip(ct: Bytes, offset: number, known: Bytes, wanted: Bytes): Bytes {
  const out = ct.slice();
  for (let i = 0; i < known.length; i++) out[offset + i] ^= known[i] ^ wanted[i];
  return out;
}

// ─── Birthday attack [C2 s43, P §13.3] ────────────────────────────────────

/**
 * Generate variants of a harmless and a fraudulent message (spaces, synonyms,
 * punctuation) until one of each has the same (weak) hash. With an n-bit hash
 * this takes about 2^(n/2) variants per set.
 */
export function birthdayCollision(
  hash: HashFn,
  harmless: (i: number) => string,
  fraudulent: (i: number) => string,
  limit = 1 << 22,
): { harmless: string; fraudulent: string; tries: number; digestHex: string } | null {
  const seenA = new Map<string, number>();
  const seenB = new Map<string, number>();
  const enc = new TextEncoder();
  const hex = (b: Bytes) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
  for (let i = 0; i < limit; i++) {
    const a = harmless(i);
    const ha = hex(hash(enc.encode(a)));
    const jb = seenB.get(ha);
    if (jb !== undefined) return { harmless: a, fraudulent: fraudulent(jb), tries: 2 * i, digestHex: ha };
    seenA.set(ha, i);
    const b = fraudulent(i);
    const hb = hex(hash(enc.encode(b)));
    const ja = seenA.get(hb);
    if (ja !== undefined) return { harmless: harmless(ja), fraudulent: b, tries: 2 * i + 1, digestHex: hb };
    seenB.set(hb, i);
  }
  return null;
}

/** Variant generator: each bit of i toggles one cosmetic choice (2^k variants from k choices). */
export function messageVariants(choices: [string, string][]): (i: number) => string {
  return (i) => choices.map(([a, b], k) => ((i >>> k) & 1 ? b : a)).join('');
}

// ─── Weak RNG [P §2.2] ────────────────────────────────────────────────────

/** An LCG's next output follows from the current one: z(i+1) = a·z(i) + b mod m. */
export function lcgPredictNextToken(observedToken: string): string {
  const last = BigInt('0x' + observedToken.slice(-8));
  const g = new Lcg(0);
  g.state = last;
  return g.token();
}

// ─── Textbook RSA [C2 s17, P §11.3] ───────────────────────────────────────

/** Multiplicative malleability: c' = c·s^e mod n decrypts to m·s mod n. */
export function rsaMalleate(c: bigint, s: bigint, e: bigint, n: bigint): bigint {
  return (c * modPow(s, e, n)) % n;
}

/** Existential forgery: pick a signature y, compute the "message" x = y^e mod n; (x, y) verifies. */
export function rsaExistentialForgery(e: bigint, n: bigint, y: bigint): { x: bigint; y: bigint } {
  return { x: modPow(y, e, n), y };
}

export const keyspaceBits = (n: bigint) => bitLength(n);
