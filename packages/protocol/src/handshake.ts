// Shared key-derivation for the DH (L5) and STS (L6/7) handshakes, so the client
// and the server derive identical session keys from the same transcript.
// The DH shared secret K = α^(aA·aB) mod q is run through HKDF together with both
// nonces [KD s4: "master key → session key"].

import { bigToBytes, deriveSessionKeys, fromHex, utf8, type Bytes, type SessionKeys } from '@mydos/cryptolab';

/** HKDF salt = NA ‖ NB ensures the key is fresh even if the DH secret repeats. */
export function sessionKeysFromDh(sharedSecret: bigint, naHex: string, nbHex: string, label: string): SessionKeys {
  const ikm = bigToBytes(sharedSecret);
  const salt = concatHex(naHex, nbHex);
  return deriveSessionKeys(ikm, salt, label);
}

function concatHex(a: string, b: string): Bytes {
  const x = fromHex(a);
  const y = fromHex(b);
  const out = new Uint8Array(x.length + y.length);
  out.set(x);
  out.set(y, x.length);
  return out;
}

/** 24-bit nonce as hex (short enough to read in Wireshark, long enough to be unique per handshake). */
export { randomBytes } from '@mydos/cryptolab';
