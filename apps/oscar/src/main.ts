// Oscar — the man-in-the-middle proxy for the MyDos Bank crypto class demo.
//   node apps/oscar/src/main.ts
// Env: MYDOS_UPSTREAM (default http://127.0.0.1:8080)
//
// Point the phones at Oscar's proxy port instead of the bank, then drive the
// attacks from the console API (or its web UI) on the console port. See
// state.ts for the rule list and apps/oscar/src/*.ts for how each one works.

import { PORTS } from '@mydos/protocol';
import { startConsole } from './console.ts';
import { startProxy } from './proxy.ts';
import { OscarState } from './state.ts';

const upstream = process.env.MYDOS_UPSTREAM ?? 'http://127.0.0.1:8080';
const state = new OscarState(upstream);

console.log(`\n  Oscar — the man in the middle\n`);

startProxy(state);
startConsole(state);

console.log(`\n  phones  -> http://0.0.0.0:${PORTS.oscar}  (point them here instead of the bank)`);
console.log(`  console -> http://0.0.0.0:${PORTS.oscarConsole}`);
console.log(`  upstream (real bank) -> ${upstream}`);
console.log(`\n  (TLS/L7, port ${PORTS.oscarTls}, is intentionally not proxied — real TLS defeats an app-layer MITM; that's the L7 lesson.)\n`);
