// Random number generators [P §2.2]: a PRNG such as an LCG is fine for simulations,
// but "for stream ciphers only cryptographically secure generators are useful" —
// the same holds for session tokens and nonces.

import { randomBytes, toHex } from './bytes.ts';

/** Linear congruential generator z(i+1) = a·z(i) + b mod m (glibc constants). Predictable. */
export class Lcg {
  static readonly A = 1103515245n;
  static readonly B = 12345n;
  static readonly M = 1n << 31n;
  state: bigint;
  constructor(seed: number | bigint) {
    this.state = BigInt(seed) % Lcg.M;
  }
  next(): bigint {
    this.state = (Lcg.A * this.state + Lcg.B) % Lcg.M;
    return this.state;
  }
  /** A 4-output session token, hex. */
  token(): string {
    return [0, 1, 2, 3].map(() => this.next().toString(16).padStart(8, '0')).join('');
  }
}

export function secureToken(bytes = 16): string {
  return toHex(randomBytes(bytes));
}
