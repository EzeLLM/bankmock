// Modes of operation [C1 s38–47, P ch5], over any block cipher (DES or AES).
//   ECB:  Yi = e_k(Xi)
//   CBC:  Y0 = e_k(X0 ⊕ IV),  Yi = e_k(Xi ⊕ Yi−1);   Xi = e_k⁻¹(Yi) ⊕ Yi−1
//   CTR:  Yi = Xi ⊕ e_k(nonce ‖ counter_i)
// ECB and CBC use PKCS#7 padding; CTR is a stream mode and needs none.

import { concat, xor, type Bytes } from './bytes.ts';

export interface BlockCipher {
  name: string;
  blockSize: number;
  encryptBlock(block: Bytes): Bytes;
  decryptBlock(block: Bytes): Bytes;
}

export function pad(data: Bytes, bs: number): Bytes {
  const n = bs - (data.length % bs);
  return concat(data, new Uint8Array(n).fill(n));
}

export function unpad(data: Bytes, bs: number): Bytes {
  const n = data[data.length - 1];
  if (n < 1 || n > bs || n > data.length) throw new Error('bad padding');
  for (let i = data.length - n; i < data.length; i++) if (data[i] !== n) throw new Error('bad padding');
  return data.slice(0, data.length - n);
}

function blocks(data: Bytes, bs: number): Bytes[] {
  if (data.length % bs) throw new Error(`length ${data.length} is not a multiple of block size ${bs}`);
  const out: Bytes[] = [];
  for (let i = 0; i < data.length; i += bs) out.push(data.slice(i, i + bs));
  return out;
}

export interface ModeOpts {
  /** Disable PKCS#7 (the caller guarantees whole blocks, e.g. the fixed transfer record). */
  noPadding?: boolean;
}

export function ecbEncrypt(c: BlockCipher, pt: Bytes, o: ModeOpts = {}): Bytes {
  const data = o.noPadding ? pt : pad(pt, c.blockSize);
  return concat(...blocks(data, c.blockSize).map((b) => c.encryptBlock(b)));
}

export function ecbDecrypt(c: BlockCipher, ct: Bytes, o: ModeOpts = {}): Bytes {
  const pt = concat(...blocks(ct, c.blockSize).map((b) => c.decryptBlock(b)));
  return o.noPadding ? pt : unpad(pt, c.blockSize);
}

export function cbcEncrypt(c: BlockCipher, iv: Bytes, pt: Bytes, o: ModeOpts = {}): Bytes {
  if (iv.length !== c.blockSize) throw new Error('IV must be one block');
  const data = o.noPadding ? pt : pad(pt, c.blockSize);
  let prev = iv;
  const out: Bytes[] = [];
  for (const x of blocks(data, c.blockSize)) {
    prev = c.encryptBlock(xor(x, prev));
    out.push(prev);
  }
  return concat(...out);
}

export function cbcDecrypt(c: BlockCipher, iv: Bytes, ct: Bytes, o: ModeOpts = {}): Bytes {
  if (iv.length !== c.blockSize) throw new Error('IV must be one block');
  let prev = iv;
  const out: Bytes[] = [];
  for (const y of blocks(ct, c.blockSize)) {
    out.push(xor(c.decryptBlock(y), prev));
    prev = y;
  }
  const pt = concat(...out);
  return o.noPadding ? pt : unpad(pt, c.blockSize);
}

/** Counter block i = nonce ‖ big-endian counter, filling one block. */
function counterBlock(nonce: Bytes, i: number, bs: number): Bytes {
  const b = new Uint8Array(bs);
  b.set(nonce.slice(0, bs));
  let v = i;
  for (let k = bs - 1; k >= nonce.length && v > 0; k--) {
    b[k] = v & 0xff;
    v = Math.floor(v / 256);
  }
  return b;
}

/** CTR is its own inverse: the same call encrypts and decrypts. Nonce is shorter than a block (e.g. 12 of 16 bytes). */
export function ctrXor(c: BlockCipher, nonce: Bytes, data: Bytes): Bytes {
  if (nonce.length >= c.blockSize) throw new Error('CTR nonce must leave room for the counter');
  const out = new Uint8Array(data.length);
  for (let i = 0; i * c.blockSize < data.length; i++) {
    const ks = c.encryptBlock(counterBlock(nonce, i, c.blockSize));
    for (let j = 0; j < c.blockSize && i * c.blockSize + j < data.length; j++) {
      out[i * c.blockSize + j] = data[i * c.blockSize + j] ^ ks[j];
    }
  }
  return out;
}
