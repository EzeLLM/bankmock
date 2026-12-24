// Diffie–Hellman key exchange [C2 s27–31, P §8.4].
// Stallings notation:  YA = α^XA mod q,   K = (YB)^XA mod q
// Paar notation:       bA = α^aA mod p,   kAB = bB^aA = α^(aA·aB) mod p
// Several groups are offered so the class can see why size and structure matter [P p.119].

import { bitLength, modPow, randomBigInt } from './bigint.ts';

export interface DhGroup {
  id: DhGroupId;
  name: string;
  p: bigint;
  g: bigint;
  /** Order of g (when known). Exponents are drawn from [2, order−1]. */
  order: bigint;
  /** Prime factors of the order, when it is deliberately smooth. */
  orderFactors?: bigint[];
  note: string;
  ref: string;
}

export type DhGroupId = 'toy11' | 'toy19' | 'weak40' | 'smooth119' | 'modp14';

// RFC 3526 group 14: 2048-bit MODP group, generator 2.
const MODP14 = BigInt(
  '0x' +
    'FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD' +
    'EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED' +
    'EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F' +
    '83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B' +
    'E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA0510' +
    '15728E5A8AACAA68FFFFFFFFFFFFFFFF',
);

export const DH_GROUPS: Record<DhGroupId, DhGroup> = {
  toy11: {
    id: 'toy11',
    name: 'Toy Z11* (α = 2)',
    p: 11n,
    g: 2n,
    order: 10n,
    note: "Paar's classroom group: α = 2 is primitive in Z11*. Only 10 possible keys.",
    ref: '[P §8.2]',
  },
  toy19: {
    id: 'toy19',
    name: 'Toy q = 19 (α = 10)',
    p: 19n,
    g: 10n,
    order: 18n,
    note: 'Slide example: α = 10 is a primitive root of q = 19.',
    ref: '[C2 s27 notes]',
  },
  weak40: {
    id: 'weak40',
    name: 'Weak 40-bit safe prime',
    p: 0x98907c7c8bn,
    g: 3n,
    order: 0x4c483e3e45n,
    note: 'Group order ≈ 2^39. Baby-step giant-step needs ≈ 2^20 steps: seconds on a laptop.',
    ref: '[P p.119] Shanks: O(√|G|) → need |G| ≥ 2^160',
  },
  smooth119: {
    id: 'smooth119',
    name: '119-bit prime with smooth p−1',
    p: 0x631ec1c45646e608815b5c8b47eb37n,
    g: 13n,
    order: 0x631ec1c45646e608815b5c8b47eb36n,
    orderFactors: [2n, 653357n, 712169n, 764059n, 828787n, 885239n, 986569n],
    note: 'p−1 = 2·653357·712169·764059·828787·885239·986569. BSGS on the whole group needs 2^59 steps, but Pohlig–Hellman splits it into ~20-bit problems.',
    ref: '[P p.119] Pohlig–Hellman: largest prime factor of p−1 must be ≥ 2^160',
  },
  modp14: {
    id: 'modp14',
    name: 'RFC 3526 group 14 (2048-bit)',
    p: MODP14,
    g: 2n,
    order: (MODP14 - 1n) / 2n,
    note: 'Real-world size: "p ≥ 1024 bits, 2048 for long-term" [P p.121]. Used by IKE/SSH.',
    ref: '[P p.121]',
  },
};

export interface DhKeyPair {
  /** Private exponent XA (aA). */
  x: bigint;
  /** Public value YA = α^XA mod q (bA). */
  y: bigint;
}

export function dhKeygen(group: DhGroup): DhKeyPair {
  // For the 2048-bit group, a 256-bit exponent is standard practice (and fast in JS).
  const hi = group.id === 'modp14' ? (1n << 256n) : group.order - 1n;
  for (;;) {
    const x = randomBigInt(2n, hi);
    const y = modPow(group.g, x, group.p);
    // In tiny groups some exponents give y = p−1 (= −1), which the peer would reject.
    if (y > 1n && y < group.p - 1n) return { x, y };
  }
}

/** Reject degenerate public values (0, 1, p−1, ≥ p) that would force a known key. */
export function dhValidatePublic(group: DhGroup, y: bigint): void {
  if (y <= 1n || y >= group.p - 1n) throw new Error('invalid DH public value');
}

/** K = (YB)^XA mod q */
export function dhShared(group: DhGroup, x: bigint, otherY: bigint): bigint {
  dhValidatePublic(group, otherY);
  return modPow(otherY, x, group.p);
}

export function groupBits(group: DhGroup): number {
  return bitLength(group.p);
}
