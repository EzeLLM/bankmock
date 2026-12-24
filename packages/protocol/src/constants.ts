import { analysis, fromHex, type Bytes } from '@mydos/cryptolab';

export const BANK = {
  name: 'MyDos',
  slogan: 'Managing the trillions of earth',
  currency: 'EC',
  currencyName: 'Earth Credits',
  bankCode: 'MYDOS-TR',
} as const;

export const PORTS = {
  bank: 8080,
  bankTls: 8443,
  kdc: 8090,
  panel: 3000,
  oscar: 9080,
  oscarTls: 9443,
  oscarConsole: 9090,
} as const;

/** Content type of every MyDos request/response body; the Wireshark dissector registers on it. */
export const MEDIA_TYPE = 'application/mydos+json';

export interface AccountInfo {
  id: string;
  name: string;
  /** Exactly 8 characters so it fills one DES block in the L2 transfer record. */
  number: string;
  device: string;
  color: string;
}

export const ACCOUNTS: AccountInfo[] = [
  { id: 'alice', name: 'Alice', number: 'MYD-1001', device: 'iPhone', color: '#4f8cff' },
  { id: 'bob', name: 'Bob', number: 'MYD-1002', device: 'iPad', color: '#2fbf8f' },
  { id: 'carol', name: 'Carol', number: 'MYD-1003', device: 'Mac', color: '#f0a13a' },
  { id: 'oscar', name: 'Oscar', number: 'MYD-1004', device: 'Attacker laptop', color: '#e5484d' },
];

export const accountById = (id: string) => ACCOUNTS.find((a) => a.id === id);
export const accountByNumber = (n: string) => ACCOUNTS.find((a) => a.number === n);

// ─── "App keys" baked into the client bundle (L1–L3) ─────────────────────
// Every installed copy of the app shares these. That is the anti-pattern the
// Kerckhoffs slide warns about [C1 s5]: the key is only as secret as the app
// download. Anyone can read it in the JavaScript sources.

/** L1 Vigenère key — the slide's own example key [C1 s21]. */
export const VIGENERE_KEY = 'deceptive';

/**
 * L2 DES key. For the brute-force lab only the lowest DES_BRUTE_BITS effective
 * key bits are "unknown" to Oscar; the rest equal DES_BRUTE_BASE. A full 56-bit
 * search is the same loop, 2^(56−bits) times longer.
 */
export const DES_BRUTE_BASE: Bytes = fromHex('4d79446f73212121'); // "MyDos!!!"
export const DES_BRUTE_BITS = 20;
export const APP_KEY_DES: Bytes = analysis.desKeyWithIndex(DES_BRUTE_BASE, 0x5a3c7, DES_BRUTE_BITS);

/** L2/L3 AES-128 app key. */
export const APP_KEY_AES: Bytes = fromHex('6d79646f732d6170702d6b65792d3031'); // "mydos-app-key-01"
