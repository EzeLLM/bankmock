// Classical ciphers [C1 s17–23, P §1.4]. "Now, only has a theoretical value!" —
// used in MyDos only for the L1 lesson: a big keyspace is not security.

/** Shift cipher over A–Z: e_k(x) = x + k mod 26. Caesar is k = 3. Paar: k = 17, ATTACK → RKKRTB. */
export function shiftCipher(text: string, k: number): string {
  return text.replace(/[A-Z]/g, (c) => String.fromCharCode(((c.charCodeAt(0) - 65 + k + 26 * 10) % 26) + 65));
}

/** Classic Vigenère over a–z (key "deceptive": wearediscoveredsaveyourself → ZICVTWQNGRZGVTWAVZHCQYGLMGJ). */
export function vigenereAlpha(text: string, key: string, decrypt = false): string {
  const k = key.toLowerCase().split('').map((c) => c.charCodeAt(0) - 97);
  let i = 0;
  return text.toLowerCase().replace(/[a-z]/g, (c) => {
    const shift = decrypt ? 26 - k[i++ % k.length] : k[i++ % k.length];
    return String.fromCharCode(((c.charCodeAt(0) - 97 + shift) % 26) + 97);
  });
}

// MyDos L1 variant: Vigenère over the 95 printable ASCII characters (0x20–0x7E),
// so a whole JSON message can be enciphered. Same idea, bigger alphabet.
const LO = 0x20;
const N = 95;

export function vigenerePrintable(text: string, key: string, decrypt = false): string {
  const k = [...key].map((c) => c.charCodeAt(0) - LO);
  let i = 0;
  let out = '';
  for (const ch of text) {
    const c = ch.charCodeAt(0);
    if (c < LO || c >= LO + N) {
      out += ch;
      continue;
    }
    const s = k[i++ % k.length];
    out += String.fromCharCode(((c - LO + (decrypt ? N - s : s)) % N) + LO);
  }
  return out;
}
