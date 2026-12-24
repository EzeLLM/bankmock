// Key derivation. One shared secret (from DH or a master key) is expanded into
// separate keys for encryption and for MAC, in each direction — the "master key →
// session keys" hierarchy of [KD s4, s26].

import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 as nobleSha256 } from '@noble/hashes/sha2.js';
import { scrypt } from '@noble/hashes/scrypt.js';
import { pbkdf2 } from '@noble/hashes/pbkdf2.js';
import { utf8, type Bytes } from './bytes.ts';

export function hkdfSha256(ikm: Bytes, salt: Bytes, info: string, length: number): Bytes {
  return hkdf(nobleSha256, ikm, salt, utf8(info), length);
}

export interface SessionKeys {
  /** client → server encryption key */
  kEncC2S: Bytes;
  /** server → client encryption key */
  kEncS2C: Bytes;
  kMacC2S: Bytes;
  kMacS2C: Bytes;
}

/** Expand a master secret into four direction-specific keys (encryption 16 B, MAC 32 B). */
export function deriveSessionKeys(master: Bytes, salt: Bytes, label: string, encLen = 16): SessionKeys {
  const okm = hkdfSha256(master, salt, `MyDos v1 ${label}`, 2 * encLen + 64);
  return {
    kEncC2S: okm.slice(0, encLen),
    kEncS2C: okm.slice(encLen, 2 * encLen),
    kMacC2S: okm.slice(2 * encLen, 2 * encLen + 32),
    kMacS2C: okm.slice(2 * encLen + 32, 2 * encLen + 64),
  };
}

/** Slow, salted password hash for storage (the "good" option in the password-DB lab). */
export function scryptHash(password: string, salt: Bytes): Bytes {
  return scrypt(utf8(password), salt, { N: 1 << 14, r: 8, p: 1, dkLen: 32 });
}

export function pbkdf2Sha256(password: string, salt: Bytes, iterations: number, dkLen = 32): Bytes {
  return pbkdf2(nobleSha256, utf8(password), salt, { c: iterations, dkLen });
}
