// Number theory for public-key crypto, written the way the notes present it
// [P ch6–7]: Euclid / extended Euclid, square-and-multiply, Miller–Rabin.

import { randomBytes, type Bytes } from './bytes.ts';

export function mod(a: bigint, m: bigint): bigint {
  const r = a % m;
  return r < 0n ? r + m : r;
}

export function gcd(a: bigint, b: bigint): bigint {
  a = a < 0n ? -a : a;
  b = b < 0n ? -b : b;
  while (b) [a, b] = [b, a % b];
  return a;
}

/** Extended Euclid: returns [g, s, t] with s·a + t·b = g = gcd(a, b). */
export function egcd(a: bigint, b: bigint): [bigint, bigint, bigint] {
  let [r0, r1, s0, s1, t0, t1] = [a, b, 1n, 0n, 0n, 1n];
  while (r1 !== 0n) {
    const q = r0 / r1;
    [r0, r1] = [r1, r0 - q * r1];
    [s0, s1] = [s1, s0 - q * s1];
    [t0, t1] = [t1, t0 - q * t1];
  }
  return [r0, s0, t0];
}

export function modInv(a: bigint, m: bigint): bigint {
  const [g, s] = egcd(mod(a, m), m);
  if (g !== 1n) throw new Error(`no inverse: gcd(${a}, ${m}) = ${g}`);
  return mod(s, m);
}

export interface SqMulStep {
  bit: 0 | 1;
  op: 'SQ' | 'SQ+MUL';
  value: bigint;
}

/**
 * Square-and-multiply, left to right [P p.103]: for each exponent bit, square;
 * if the bit is 1, also multiply by the base. Optionally records every step so
 * the panel can show e.g. x^13 = x^1101₂.
 */
export function modPow(base: bigint, exp: bigint, m: bigint, trace?: SqMulStep[]): bigint {
  if (m === 1n) return 0n;
  if (exp < 0n) return modPow(modInv(base, m), -exp, m, trace);
  base = mod(base, m);
  if (exp === 0n) return 1n;
  const bits = exp.toString(2);
  let r = base;
  trace?.push({ bit: 1, op: 'SQ+MUL', value: r });
  for (let i = 1; i < bits.length; i++) {
    r = (r * r) % m;
    if (bits[i] === '1') {
      r = (r * base) % m;
      trace?.push({ bit: 1, op: 'SQ+MUL', value: r });
    } else trace?.push({ bit: 0, op: 'SQ', value: r });
  }
  return r;
}

export function bitLength(n: bigint): number {
  return n === 0n ? 0 : n.toString(2).length;
}

export function bytesToBig(b: Bytes): bigint {
  let n = 0n;
  for (const x of b) n = (n << 8n) | BigInt(x);
  return n;
}

export function bigToBytes(n: bigint, len?: number): Bytes {
  let hex = n.toString(16);
  if (hex.length % 2) hex = '0' + hex;
  const raw = new Uint8Array(hex.length / 2);
  for (let i = 0; i < raw.length; i++) raw[i] = parseInt(hex.slice(2 * i, 2 * i + 2), 16);
  if (len === undefined || len === raw.length) return raw;
  if (raw.length > len) throw new Error('integer too large for length');
  const out = new Uint8Array(len);
  out.set(raw, len - raw.length);
  return out;
}

export const bigToHex = (n: bigint): string => n.toString(16);
export const hexToBig = (h: string): bigint => BigInt('0x' + (h || '0'));

/** Uniform random integer in [lo, hi] from the CSPRNG (rejection sampling). */
export function randomBigInt(lo: bigint, hi: bigint): bigint {
  const range = hi - lo + 1n;
  if (range <= 0n) throw new Error('empty range');
  const bits = bitLength(range - 1n) || 1;
  const nbytes = Math.ceil(bits / 8);
  const mask = (1n << BigInt(bits)) - 1n;
  for (;;) {
    const r = bytesToBig(randomBytes(nbytes)) & mask;
    if (r < range) return lo + r;
  }
}

const SMALL_PRIMES = [2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n, 41n, 43n, 47n, 53n, 59n, 61n, 67n, 71n, 73n, 79n, 83n, 89n, 97n];

/** Miller–Rabin probabilistic primality test [P p.101]. */
export function isProbablePrime(n: bigint, rounds = 32): boolean {
  if (n < 2n) return false;
  for (const p of SMALL_PRIMES) {
    if (n === p) return true;
    if (n % p === 0n) return false;
  }
  let d = n - 1n;
  let s = 0;
  while ((d & 1n) === 0n) {
    d >>= 1n;
    s++;
  }
  outer: for (let i = 0; i < rounds; i++) {
    const a = randomBigInt(2n, n - 2n);
    let x = modPow(a, d, n);
    if (x === 1n || x === n - 1n) continue;
    for (let r = 1; r < s; r++) {
      x = (x * x) % n;
      if (x === n - 1n) continue outer;
    }
    return false;
  }
  return true;
}

/** Random prime with exactly `bits` bits (top bit set). */
export function randomPrime(bits: number): bigint {
  if (bits < 2) throw new Error('bits too small');
  for (;;) {
    let c = randomBigInt(1n << BigInt(bits - 1), (1n << BigInt(bits)) - 1n);
    c |= 1n;
    if (isProbablePrime(c)) return c;
  }
}

/** Integer square root (floor). */
export function isqrt(n: bigint): bigint {
  if (n < 0n) throw new Error('negative');
  if (n < 2n) return n;
  let x = 1n << BigInt(Math.ceil(bitLength(n) / 2));
  for (;;) {
    const y = (x + n / x) >> 1n;
    if (y >= x) return x;
    x = y;
  }
}

/** Trial-division factorisation of small numbers, e.g. p−1 for Pohlig–Hellman. */
export function factorSmall(n: bigint, limit = 1_000_000n): Map<bigint, number> {
  const f = new Map<bigint, number>();
  for (let p = 2n; p * p <= n && p <= limit; p += p === 2n ? 1n : 2n) {
    while (n % p === 0n) {
      f.set(p, (f.get(p) ?? 0) + 1);
      n /= p;
    }
  }
  if (n > 1n) f.set(n, (f.get(n) ?? 0) + 1);
  return f;
}
