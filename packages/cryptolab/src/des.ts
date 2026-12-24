// DES, written from FIPS 46-3 the way Paar ch3 describes it:
// IP → 16 Feistel rounds (Li = Ri−1, Ri = Li−1 ⊕ f(Ri−1, ki)) → IP⁻¹,
// f = P(S(E(R) ⊕ k)), key schedule PC-1 → rotations (1 in rounds 1,2,9,16; else 2) → PC-2.
// Decryption is the same network with the subkeys reversed.
// Bits are numbered 1..64 from the most significant bit, as in the standard.

import type { BlockCipher } from './modes.ts';
import type { Bytes } from './bytes.ts';

const IP = [58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7];
const FP = [40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27, 34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25];
const E = [32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1];
const P = [16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25];
const PC1 = [57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4];
const PC2 = [14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32];
const SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];

// S-boxes: 4 rows × 16 columns. Row = outer bits (b1 b6), column = inner bits (b2..b5).
const S: number[][] = [
  [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8, 4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
  [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5, 0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
  [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1, 13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
  [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9, 10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
  [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6, 4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
  [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8, 9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
  [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6, 1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
  [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2, 7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
];

/** Apply a 1-indexed permutation table to an `inBits`-wide value. */
function permute(v: bigint, table: number[], inBits: number): bigint {
  let out = 0n;
  for (const pos of table) out = (out << 1n) | ((v >> BigInt(inBits - pos)) & 1n);
  return out;
}

const rotl28 = (v: bigint, n: number): bigint => ((v << BigInt(n)) | (v >> BigInt(28 - n))) & 0xfffffffn;

/** S-box lookup exactly as in the worked example S1(100101) = 8: row = b1b6, column = b2b3b4b5. */
export function sbox(i: number, six: number): number {
  const row = ((six >> 4) & 2) | (six & 1);
  const col = (six >> 1) & 15;
  return S[i][row * 16 + col];
}

/** The round function f(R, k) = P(S1..S8(E(R) ⊕ k)). */
function f(r: bigint, k: bigint): bigint {
  const x = permute(r, E, 32) ^ k; // 48 bits
  let out = 0n;
  for (let i = 0; i < 8; i++) {
    const six = Number((x >> BigInt(42 - 6 * i)) & 0x3fn);
    out = (out << 4n) | BigInt(sbox(i, six));
  }
  return permute(out, P, 32);
}

/** Key schedule: 16 × 48-bit round keys. The 8 parity bits are dropped by PC-1. */
export function desSubkeys(key: Bytes): bigint[] {
  if (key.length !== 8) throw new Error('DES key must be 8 bytes');
  let k = 0n;
  for (const b of key) k = (k << 8n) | BigInt(b);
  const cd = permute(k, PC1, 64);
  let c = cd >> 28n;
  let d = cd & 0xfffffffn;
  const keys: bigint[] = [];
  for (const s of SHIFTS) {
    c = rotl28(c, s);
    d = rotl28(d, s);
    keys.push(permute((c << 28n) | d, PC2, 56));
  }
  return keys;
}

function desBlock(block: Bytes, subkeys: bigint[]): Bytes {
  let v = 0n;
  for (const b of block) v = (v << 8n) | BigInt(b);
  v = permute(v, IP, 64);
  let l = v >> 32n;
  let r = v & 0xffffffffn;
  for (const k of subkeys) [l, r] = [r, l ^ f(r, k)];
  // Final swap (R16 L16), then IP⁻¹.
  v = permute((r << 32n) | l, FP, 64);
  const out = new Uint8Array(8);
  for (let i = 7; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

export function des(key: Bytes): BlockCipher {
  const ks = desSubkeys(key);
  const rev = [...ks].reverse();
  return {
    name: 'DES',
    blockSize: 8,
    encryptBlock: (b) => desBlock(b, ks),
    decryptBlock: (b) => desBlock(b, rev),
  };
}

/**
 * 3DES-EDE: Y = E_k3(D_k2(E_k1(X))) [C1 s53–54]. With k1 = k2 it collapses to
 * single DES under k3 — the reason the middle stage is a decryption.
 * Accepts 16 bytes (two-key, k3 = k1) or 24 bytes (three-key).
 */
export function tripleDes(key: Bytes): BlockCipher {
  if (key.length !== 16 && key.length !== 24) throw new Error('3DES key must be 16 or 24 bytes');
  const k1 = des(key.slice(0, 8));
  const k2 = des(key.slice(8, 16));
  const k3 = key.length === 24 ? des(key.slice(16, 24)) : k1;
  return {
    name: key.length === 24 ? '3DES-EDE3' : '3DES-EDE2',
    blockSize: 8,
    encryptBlock: (b) => k3.encryptBlock(k2.decryptBlock(k1.encryptBlock(b))),
    decryptBlock: (b) => k1.decryptBlock(k2.encryptBlock(k3.decryptBlock(b))),
  };
}

// ---------------------------------------------------------------------------
// Fast path for the brute-force lab only: the same algorithm on 32-bit numbers
// with the S-boxes and P merged into lookup tables ("SP boxes"). Built from the
// readable tables above and tested against desBlock().

const bit32 = (x: number, b: number) => (x >>> (32 - b)) & 1; // b = 1..32 from the MSB

const SP: Uint32Array[] = S.map((_, i) => {
  const t = new Uint32Array(64);
  for (let v = 0; v < 64; v++) {
    const sOut = sbox(i, v) << (28 - 4 * i);
    let out = 0;
    for (let k = 0; k < 32; k++) out = (out << 1) | bit32(sOut, P[k]);
    t[v] = out >>> 0;
  }
  return t;
});

function perm64(hi: number, lo: number, table: number[]): [number, number] {
  let h = 0;
  let l = 0;
  for (let k = 0; k < 64; k++) {
    const pos = table[k];
    const b = pos <= 32 ? bit32(hi, pos) : bit32(lo, pos - 32);
    if (k < 32) h = (h << 1) | b;
    else l = (l << 1) | b;
  }
  return [h >>> 0, l >>> 0];
}

/** Round keys as 16 × 8 six-bit chunks. */
function fastSubkeys(khi: number, klo: number): Uint8Array {
  const cd = new Uint8Array(57); // 1-indexed bits of C‖D
  for (let k = 0; k < 56; k++) {
    const pos = PC1[k];
    cd[k + 1] = pos <= 32 ? bit32(khi, pos) : bit32(klo, pos - 32);
  }
  const out = new Uint8Array(128);
  const c = cd.slice(1, 29);
  const d = cd.slice(29, 57);
  for (let r = 0; r < 16; r++) {
    for (let s = 0; s < SHIFTS[r]; s++) {
      const c0 = c[0];
      const d0 = d[0];
      c.copyWithin(0, 1);
      d.copyWithin(0, 1);
      c[27] = c0;
      d[27] = d0;
    }
    for (let j = 0; j < 8; j++) {
      let v = 0;
      for (let b = 0; b < 6; b++) {
        const pos = PC2[6 * j + b];
        v = (v << 1) | (pos <= 28 ? c[pos - 1] : d[pos - 29]);
      }
      out[r * 8 + j] = v;
    }
  }
  return out;
}

const rotr = (x: number, s: number) => ((x >>> s) | (x << (32 - s))) >>> 0;

/** Encrypt one block given the key as two 32-bit halves. Returns [hi, lo]. */
export function desFastEncrypt(khi: number, klo: number, phi: number, plo: number): [number, number] {
  const sk = fastSubkeys(khi, klo);
  let [l, r] = perm64(phi, plo, IP);
  for (let round = 0; round < 16; round++) {
    let f = 0;
    for (let j = 0; j < 8; j++) {
      const six = (rotr(r, (27 - 4 * j + 32) % 32) & 0x3f) ^ sk[round * 8 + j];
      f |= SP[j][six];
    }
    [l, r] = [r, (l ^ f) >>> 0];
  }
  return perm64(r, l, FP);
}
