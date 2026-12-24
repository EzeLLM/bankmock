// Challenge–response identification [P ch18]: y = f_k(x), the shared secret k
// derived from the passcode. The passcode never crosses the wire — "Alice proves
// her identity without revealing it" — unlike the L0–L3 password login.

import { hmac, sha256, utf8, toHex, fromHex, equalCT, type Bytes } from '@mydos/cryptolab';

export function passcodeKey(user: string, passcode: string): Bytes {
  return sha256(utf8(`MyDos-auth|${user}|${passcode}`));
}

/** f_k(x) = HMAC-SHA256(k, x), truncated to 16 bytes for a readable wire value. */
export function challengeResponse(key: Bytes, challengeHex: string): string {
  return toHex(hmac(sha256, key, fromHex(challengeHex)).slice(0, 16));
}

export function verifyChallengeResponse(user: string, passcode: string, challengeHex: string, responseHex: string): boolean {
  const expect = challengeResponse(passcodeKey(user, passcode), challengeHex);
  return responseHex.length > 0 && equalCT(fromHex(expect), fromHex(responseHex || '00'));
}
