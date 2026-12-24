// In-memory bank state. Deliberately not persisted: every run starts fresh, which
// is what you want when re-running the demo in front of a class. (The plan's
// optional SQLite store was dropped for exactly that reason — reliability over
// persistence for a live presentation.)

import { randomBytes, toHex, type Bytes, type SessionKeys } from '@mydos/cryptolab';
import {
  ACCOUNTS, DEFAULT_CONFIG, parseAmount, type BankConfig, type Cert, type Level, type Role, type TxItem,
} from '@mydos/protocol';
import { EventHub } from './events.ts';
import { makeCa, makeServerIdentity, type Ca, type ServerIdentity } from './pki.ts';

export interface Account {
  id: string;
  name: string;
  number: string;
  device: string;
  color: string;
  balance: bigint; // cents
  /** 6-digit passcode (the "something known" factor). */
  passcode: string;
}

export interface Device {
  deviceId: string;
  label: string;
  account: string;
  /** master key Ka shared out-of-band at enrollment [KD s3] (L4 + KDC). */
  ka: Bytes;
  devicePubHex: string; // ECDSA P-256
  cert?: Cert;
  enrolledAt: number;
}

export interface Session {
  sid: string;
  level: Level;
  dev?: string;
  user?: string; // account id, once logged in
  authed: boolean;
  keys?: SessionKeys;
  /** DH/STS private exponent while a handshake is in progress. */
  dhPriv?: bigint;
  naHex?: string;
  nbHex?: string;
  bAHex?: string;
  bBHex?: string;
  /** challenge issued for challenge–response login. */
  challenge?: string;
  // replay defense bookkeeping
  rxSeq: number;
  txSeq: number;
  seenNonces: Set<string>;
  /** next one-time nonce the client must present (replay = 'nonce'). */
  nextNonce?: string;
  lastTs: number;
  createdAt: number;
}

export class BankState {
  config: BankConfig = { ...DEFAULT_CONFIG };
  accounts = new Map<string, Account>();
  devices = new Map<string, Device>();
  sessions = new Map<string, Session>();
  ledger: TxItem[] = [];
  crl: string[] = [];
  ca: Ca;
  server: ServerIdentity;
  hub = new EventHub();
  /** Pending enrollments: account → the master key Ka the panel issued out-of-band. */
  pendingEnroll = new Map<string, Bytes>();
  /** Latched facts for attack demos (e.g. a leaked old session key). */
  leaks: { oldSessionKey?: { sid: string; keysHex: string } } = {};
  /**
   * KDC master secret [KD s3]. Each principal P shares a long-term key K_P with the KDC;
   * we diversify it deterministically from this secret (see kdc.ts `principalKey`), so the
   * KDC and P hold the same K_P without a per-principal table. Random per run.
   */
  kdcMaster: Bytes = randomBytes(16);

  constructor() {
    this.ca = makeCa();
    this.server = makeServerIdentity(this.ca);
    const passcodes: Record<string, string> = { alice: '424242', bob: '131313', carol: '900900', oscar: '000001' };
    const balances: Record<string, string> = {
      alice: '4200000000000.00', // 4.2 trillion EC
      bob: '1337000000000.00',
      carol: '9000000000000.00',
      oscar: '500.00',
    };
    for (const a of ACCOUNTS) {
      this.accounts.set(a.id, {
        ...a,
        balance: parseAmount(balances[a.id] ?? '0'),
        passcode: passcodes[a.id] ?? '000000',
      });
    }
  }

  newSid(): string {
    return 'S-' + toHex(randomBytes(6)).toUpperCase();
  }

  createSession(level: Level, dev?: string): Session {
    const s: Session = {
      sid: this.newSid(),
      level,
      dev,
      authed: false,
      rxSeq: 0,
      txSeq: 0,
      seenNonces: new Set(),
      lastTs: 0,
      createdAt: Date.now(),
    };
    this.sessions.set(s.sid, s);
    return s;
  }

  deviceByAccount(account: string): Device | undefined {
    for (const d of this.devices.values()) if (d.account === account) return d;
    return undefined;
  }

  reset(): void {
    const fresh = new BankState();
    this.config = fresh.config;
    this.accounts = fresh.accounts;
    this.devices.clear();
    this.sessions.clear();
    this.ledger = [];
    this.crl = [];
    this.ca = fresh.ca;
    this.server = fresh.server;
    this.kdcMaster = fresh.kdcMaster;
    this.leaks = {};
    this.hub.emit({ level: this.config.level, kind: 'info', title: 'Bank state reset' });
  }
}

export const senderRole = (fromClient: boolean): Role => (fromClient ? 'client' : 'server');
