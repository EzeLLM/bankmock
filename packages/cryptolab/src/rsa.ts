// RSA [C2 s12–25, P ch7].
// Stallings: PU = {e, n}, PR = {d, n}, C = M^e mod n, M = C^d mod n
// Paar:      kpub = (n, b), kpr = a, y = x^b mod n, x = y^a mod n
// "Textbook" functions apply the bare formula (and are malleable / forgeable);
// the PKCS#1 v1.5 functions add the "formatting rules" the notes call for [P p.142].

import { bigToBytes, bitLength, bytesToBig, gcd, modInv, modPow, randomPrime } from './bigint.ts';
import { concat, equalCT, fromHex, randomBytes, type Bytes } from './bytes.ts';
import { sha256 } from './hash.ts';

export interface RsaPublicKey {
  n: bigint;
  e: bigint;
}
export interface RsaPrivateKey extends RsaPublicKey {
  d: bigint;
  p?: bigint;
  q?: bigint;
}

/** Key generation in pure JS. Fine up to ~1024 bits for demos; the server uses node:crypto for 2048. */
export function rsaKeygen(bits: number, e = 65537n): RsaPrivateKey {
  for (;;) {
    const p = randomPrime(Math.ceil(bits / 2));
    const q = randomPrime(Math.floor(bits / 2));
    if (p === q) continue;
    const n = p * q;
    if (bitLength(n) !== bits) continue;
    const phi = (p - 1n) * (q - 1n);
    if (gcd(e, phi) !== 1n) continue;
    return { n, e, d: modInv(e, phi), p, q };
  }
}

/** Build a key from p, q, e as in the notes' worked examples. */
export function rsaFromPrimes(p: bigint, q: bigint, e: bigint): RsaPrivateKey {
  const phi = (p - 1n) * (q - 1n);
  return { n: p * q, e, d: modInv(e, phi), p, q };
}

export const rsaTextbookEncrypt = (pub: RsaPublicKey, m: bigint): bigint => {
  if (m < 0n || m >= pub.n) throw new Error('message must satisfy 0 ≤ M < n');
  return modPow(m, pub.e, pub.n);
};
export const rsaTextbookDecrypt = (priv: RsaPrivateKey, c: bigint): bigint => modPow(c, priv.d, priv.n);
/** Textbook signature s = M^d mod n — no hash, no formatting. */
export const rsaTextbookSign = (priv: RsaPrivateKey, m: bigint): bigint => modPow(m, priv.d, priv.n);
export const rsaTextbookVerify = (pub: RsaPublicKey, m: bigint, s: bigint): boolean => modPow(s, pub.e, pub.n) === m;

const byteLen = (n: bigint) => Math.ceil(bitLength(n) / 8);

// DER DigestInfo prefix for SHA-256 (RFC 8017 §9.2).
const SHA256_DIGEST_INFO = fromHex('3031300d060960864801650304020105000420');

/** RSASSA-PKCS1-v1_5 with SHA-256: s = (00 01 FF…FF 00 ‖ DigestInfo ‖ H(M))^d mod n — i.e. E[PRa, H(M)] with formatting. */
export function rsaSignPkcs1(priv: RsaPrivateKey, msg: Bytes): Bytes {
  const k = byteLen(priv.n);
  const t = concat(SHA256_DIGEST_INFO, sha256(msg));
  if (k < t.length + 11) throw new Error('modulus too short');
  const em = concat(new Uint8Array([0, 1]), new Uint8Array(k - t.length - 3).fill(0xff), new Uint8Array([0]), t);
  return bigToBytes(modPow(bytesToBig(em), priv.d, priv.n), k);
}

export function rsaVerifyPkcs1(pub: RsaPublicKey, msg: Bytes, sig: Bytes): boolean {
  const k = byteLen(pub.n);
  if (sig.length !== k) return false;
  const s = bytesToBig(sig);
  if (s >= pub.n) return false;
  const em = bigToBytes(modPow(s, pub.e, pub.n), k);
  const t = concat(SHA256_DIGEST_INFO, sha256(msg));
  const expect = concat(new Uint8Array([0, 1]), new Uint8Array(k - t.length - 3).fill(0xff), new Uint8Array([0]), t);
  return equalCT(em, expect);
}

/** RSAES-PKCS1-v1_5 encryption: random non-zero padding makes it non-deterministic and blocks c·2^e tricks on the plaintext structure. */
export function rsaEncryptPkcs1(pub: RsaPublicKey, msg: Bytes): Bytes {
  const k = byteLen(pub.n);
  if (msg.length > k - 11) throw new Error('message too long');
  const ps = randomBytes(k - msg.length - 3).map((b) => b || 1);
  const em = concat(new Uint8Array([0, 2]), ps, new Uint8Array([0]), msg);
  return bigToBytes(modPow(bytesToBig(em), pub.e, pub.n), k);
}

export function rsaDecryptPkcs1(priv: RsaPrivateKey, ct: Bytes): Bytes {
  const k = byteLen(priv.n);
  const em = bigToBytes(modPow(bytesToBig(ct), priv.d, priv.n), k);
  if (em[0] !== 0 || em[1] !== 2) throw new Error('decryption error');
  const sep = em.indexOf(0, 2);
  if (sep < 10) throw new Error('decryption error');
  return em.slice(sep + 1);
}
