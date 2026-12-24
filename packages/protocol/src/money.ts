// Amounts are BigInt cents. Balances run into the trillions of Earth Credits.

export function parseAmount(s: string): bigint {
  const m = /^\s*0*(\d{1,16})(?:\.(\d{1,2}))?\s*$/.exec(s);
  if (!m) throw new Error(`bad amount: ${s}`);
  return BigInt(m[1]) * 100n + BigInt((m[2] ?? '0').padEnd(2, '0'));
}

export function formatAmount(cents: bigint, opts: { grouping?: boolean } = {}): string {
  const neg = cents < 0n;
  const v = neg ? -cents : cents;
  let whole = (v / 100n).toString();
  if (opts.grouping !== false) whole = whole.replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  return `${neg ? '-' : ''}${whole}.${(v % 100n).toString().padStart(2, '0')}`;
}

/**
 * Fixed-width amount for the encrypted transfer record, sized to one cipher
 * block (`width` chars, e.g. "0000000000500.00" for a 16-byte AES block or
 * "00500.00" for an 8-byte DES block). Fixed width keeps the record layout
 * predictable — which is exactly what makes the bit-flipping demos work.
 */
export function padAmount(cents: bigint, width = 16): string {
  const frac = (cents % 100n).toString().padStart(2, '0');
  const intWidth = width - 3; // leave room for '.' and 2 fraction digits
  const whole = (cents / 100n).toString();
  if (whole.length > intWidth) throw new Error(`amount too large for a ${width}-char field`);
  return `${whole.padStart(intWidth, '0')}.${frac}`;
}

/** Compact "4.20 T" style for big balances. */
export function humanAmount(cents: bigint): string {
  const v = Number(cents) / 100;
  const units: [number, string][] = [[1e12, 'T'], [1e9, 'B'], [1e6, 'M']];
  for (const [u, s] of units) if (Math.abs(v) >= u) return `${(v / u).toFixed(2)} ${s}`;
  return formatAmount(cents);
}
