// MyDos bank server entry point.
//   node apps/server/src/main.ts
// Env: MYDOS_HTTP_PORT, MYDOS_TLS_PORT, MYDOS_TLS_KEY, MYDOS_TLS_CERT, SSLKEYLOGFILE
// TLS (L7) is enabled only when a key and certificate are provided (see scripts/gen-pki.sh).

import { existsSync, readFileSync } from 'node:fs';
import { PORTS } from '@mydos/protocol';
import { createBank } from './http.ts';
import { Engine } from './engine.ts';
import { BankState } from './state.ts';
import { startKdc } from './kdc.ts';

const env = process.env;
const st = new BankState();
const engine = new Engine(st);

const tlsKey = env.MYDOS_TLS_KEY;
const tlsCert = env.MYDOS_TLS_CERT;
const tls = tlsKey && tlsCert && existsSync(tlsKey) && existsSync(tlsCert)
  ? { key: readFileSync(tlsKey), cert: readFileSync(tlsCert) }
  : undefined;

console.log(`\n  ${'MyDos Bank'} — Managing the trillions of earth\n`);

createBank(st, engine, {
  httpPort: Number(env.MYDOS_HTTP_PORT ?? PORTS.bank),
  tlsPort: tls ? Number(env.MYDOS_TLS_PORT ?? PORTS.bankTls) : undefined,
  tls,
  keylogPath: env.SSLKEYLOGFILE,
});

startKdc(st, Number(env.MYDOS_KDC_PORT ?? PORTS.kdc));

if (!tls) console.log('  (TLS/L7 disabled — set MYDOS_TLS_KEY and MYDOS_TLS_CERT, or run scripts/gen-pki.sh)');
console.log('');
