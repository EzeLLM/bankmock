// The fixed-field transfer record from Paar's ECB bank example [P p.70]:
//   block 1: Sending Bank      block 2: Sending Account
//   block 3: Receiving Bank    block 4: Receiving Account    block 5: Amount
// Each field is exactly one cipher block (padded with spaces), so a block of
// ciphertext corresponds to a field — which is what lets Oscar splice block 4.

import { chunks, fromUtf8, utf8, type Bytes } from '@mydos/cryptolab';
import { BANK } from './constants.ts';
import { padAmount, parseAmount } from './money.ts';

export interface TransferRecord {
  sendBank: string;
  sendAcct: string;
  recvBank: string;
  recvAcct: string;
  amount: string;
}

export const RECORD_FIELDS = ['Sending Bank', 'Sending Account', 'Receiving Bank', 'Receiving Account', 'Amount'] as const;

function field(s: string, bs: number): Bytes {
  const b = utf8(s);
  if (b.length > bs) throw new Error(`field "${s}" exceeds one ${bs}-byte block`);
  const out = new Uint8Array(bs).fill(0x20); // space padding, so blocks stay human-readable in Wireshark
  out.set(b);
  return out;
}

export function encodeTransferRecord(r: TransferRecord, blockSize: number): Bytes {
  const bs = blockSize;
  const out = new Uint8Array(5 * bs);
  out.set(field(r.sendBank, bs), 0 * bs);
  out.set(field(r.sendAcct, bs), 1 * bs);
  out.set(field(r.recvBank, bs), 2 * bs);
  out.set(field(r.recvAcct, bs), 3 * bs);
  out.set(field(r.amount, bs), 4 * bs);
  return out;
}

export function decodeTransferRecord(data: Bytes, blockSize: number): TransferRecord {
  const b = chunks(data, blockSize).map((c: Bytes) => fromUtf8(c).replace(/\x00+$/g, '').trimEnd());
  if (b.length !== 5) throw new Error('transfer record must be 5 blocks');
  return { sendBank: b[0], sendAcct: b[1], recvBank: b[2], recvAcct: b[3], amount: b[4] };
}

/** Build the record for "send `amount` from `from` to `to`". Amount uses the fixed 16-char layout. */
export function transferRecord(fromAcctNo: string, toAcctNo: string, amountStr: string, blockSize: number): Bytes {
  const amt = padAmount(parseAmount(amountStr), blockSize);
  return encodeTransferRecord(
    { sendBank: BANK.bankCode, sendAcct: fromAcctNo, recvBank: BANK.bankCode, recvAcct: toAcctNo, amount: amt },
    blockSize,
  );
}

/** Byte offset of the amount field within a record, for the stream/CTR flip demo. */
export function amountOffset(blockSize: number): number {
  return 4 * blockSize;
}
