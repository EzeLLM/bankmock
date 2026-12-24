// Hash functions [C2 s32–38, P ch13] and, for contrast, a CRC that is NOT a
// cryptographic hash [P ch12]: "Oscar can easily alter the message and the check bits".

import { sha256 as nobleSha256 } from '@noble/hashes/sha2.js';
import { sha1 as nobleSha1, md5 as nobleMd5 } from '@noble/hashes/legacy.js';
import type { Bytes } from './bytes.ts';

export interface HashFn {
  name: string;
  /** Internal block length in bytes (needed by HMAC). */
  blockLen: number;
  outputLen: number;
  (msg: Bytes): Bytes;
}

function wrap(name: string, f: (m: Bytes) => Bytes, blockLen: number, outputLen: number): HashFn {
  const h = ((m: Bytes) => f(m)) as HashFn;
  Object.defineProperties(h, {
    name: { value: name },
    blockLen: { value: blockLen },
    outputLen: { value: outputLen },
  });
  return h;
}

export const sha256 = wrap('SHA-256', nobleSha256, 64, 32);
export const sha1 = wrap('SHA-1', nobleSha1, 64, 20);
export const md5 = wrap('MD5', nobleMd5, 64, 16);

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

/** CRC-32 (IEEE 802.3). Linear and keyless: detects noise, not attackers. */
export function crc32(data: Bytes): Bytes {
  let c = 0xffffffff;
  for (const b of data) c = CRC_TABLE[(c ^ b) & 0xff] ^ (c >>> 8);
  c = (c ^ 0xffffffff) >>> 0;
  return new Uint8Array([c >>> 24, (c >>> 16) & 0xff, (c >>> 8) & 0xff, c & 0xff]);
}

/** SHA-256 truncated to `bits` bits — a deliberately weak hash for the birthday-attack lab. */
export function truncatedSha256(bits: number): HashFn {
  const bytes = Math.ceil(bits / 8);
  return wrap(`SHA-256/${bits}`, (m) => {
    const h = nobleSha256(m).slice(0, bytes);
    if (bits % 8) h[bytes - 1] &= 0xff << (8 - (bits % 8));
    return h;
  }, 64, bytes);
}
