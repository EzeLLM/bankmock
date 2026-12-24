// AES block primitive (FIPS 197) from the audited @noble/ciphers library.
// We use only the raw block function and write the modes ourselves (modes.ts),
// so the class sees ECB/CBC/CTR implemented exactly as on the slides.

import { unsafe } from '@noble/ciphers/aes.js';
import type { BlockCipher } from './modes.ts';
import type { Bytes } from './bytes.ts';

export function aes(key: Bytes): BlockCipher {
  if (![16, 24, 32].includes(key.length)) throw new Error('AES key must be 16, 24 or 32 bytes');
  const xk = unsafe.expandKeyLE(key);
  const xkd = unsafe.expandKeyDecLE(key);
  return {
    name: `AES-${key.length * 8}`,
    blockSize: 16,
    encryptBlock: (b) => unsafe.encryptBlock(xk, b.slice()),
    decryptBlock: (b) => unsafe.decryptBlock(xkd, b.slice()),
  };
}
