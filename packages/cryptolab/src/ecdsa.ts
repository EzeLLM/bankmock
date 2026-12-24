// ECDSA over NIST P-256 for device keys — what a phone's secure element uses in
// real banking apps. The DSA approach of [C2 s40]; ECC itself is "not in the scope
// of this course" [C2 s44], so the curve arithmetic comes from @noble/curves.

import { p256 } from '@noble/curves/nist.js';
import type { Bytes } from './bytes.ts';

export interface EcKeyPair {
  secretKey: Bytes;
  publicKey: Bytes;
}

export function ecdsaKeygen(): EcKeyPair {
  const secretKey = p256.utils.randomSecretKey();
  return { secretKey, publicKey: p256.getPublicKey(secretKey, true) };
}

/** Signs SHA-256(msg). Signature is 64 bytes (r ‖ s). */
export const ecdsaSign = (msg: Bytes, secretKey: Bytes): Bytes => p256.sign(msg, secretKey);

export function ecdsaVerify(sig: Bytes, msg: Bytes, publicKey: Bytes): boolean {
  try {
    return p256.verify(sig, msg, publicKey);
  } catch {
    return false;
  }
}
