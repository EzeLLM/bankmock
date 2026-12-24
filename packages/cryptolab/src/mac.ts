// Message authentication codes [C2 s46–63, P ch14].
// HMAC (RFC 2104):  HMAC_K(M) = H[(K+ ⊕ opad) ‖ H[(K+ ⊕ ipad) ‖ M]]
//   ipad = 0x36 repeated, opad = 0x5C repeated, K+ = K padded with zeros ON THE RIGHT
//   to the hash block length (the notes give opad as 0x5A and say "left" — both are typos).
// "Is MAC a signature? No, because the receiver can also generate it." [C2 s54]

import { concat, equalCT, xor, type Bytes } from './bytes.ts';
import type { HashFn } from './hash.ts';
import type { BlockCipher } from './modes.ts';
import { cbcEncrypt } from './modes.ts';

export const IPAD = 0x36;
export const OPAD = 0x5c;

export function hmac(hash: HashFn, key: Bytes, msg: Bytes): Bytes {
  let k = key.length > hash.blockLen ? hash(key) : key;
  const kPlus = new Uint8Array(hash.blockLen);
  kPlus.set(k);
  const inner = hash(concat(xor(kPlus, new Uint8Array(hash.blockLen).fill(IPAD)), msg));
  return hash(concat(xor(kPlus, new Uint8Array(hash.blockLen).fill(OPAD)), inner));
}

export function hmacVerify(hash: HashFn, key: Bytes, msg: Bytes, tag: Bytes): boolean {
  const full = hmac(hash, key, msg);
  return equalCT(full.slice(0, tag.length), tag) && tag.length > 0;
}

/** CBC-MAC [P p.169]: CBC-encrypt with IV = 0 and keep only the last block (ANSI X9.17 / FIPS 113 DAA). */
export function cbcMac(cipher: BlockCipher, msg: Bytes): Bytes {
  const ct = cbcEncrypt(cipher, new Uint8Array(cipher.blockSize), msg);
  return ct.slice(ct.length - cipher.blockSize);
}

/** Naive keyed hash H(K ‖ M) (Tsudik 1992) — the construction HMAC replaced [C2 s60]. */
export function secretPrefixMac(hash: HashFn, key: Bytes, msg: Bytes): Bytes {
  return hash(concat(key, msg));
}
