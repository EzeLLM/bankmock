// Drive one scripted banking session per security level against a RUNNING bank,
// so there is real traffic on the wire for Wireshark / tshark to capture.
//
//   node scripts/capture-drive.ts [--base http://127.0.0.1:8080] [--levels 0,1,2,3,4,5,6]
//
// It talks to the bank over plain HTTP on loopback (no Oscar), switching the
// panel level between runs and performing enroll → login → balance → transfer at
// each one. scripts/verify-capture.sh runs this between starting and stopping a
// capture, then checks the dissector output. scripts/ is not a workspace package,
// so @mydos/* is imported by path (same as the attack matrix).

import { type BankConfig, type Level } from '../packages/protocol/src/index.ts';
import { MyDosClient } from '../packages/client/src/index.ts';
import { toHex, randomBytes } from '../packages/cryptolab/src/index.ts';

function arg(name: string, def: string): string {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : def;
}

const BASE = arg('base', process.env.MYDOS_BASE ?? 'http://127.0.0.1:8080');
const LEVELS = arg('levels', process.env.LEVELS ?? '0,1,2,3,4,5,6')
  .split(/[, ]+/)
  .filter(Boolean)
  .map((n) => Number(n) as Level);

const PASS: Record<string, string> = { alice: '424242', bob: '131313', carol: '900900', oscar: '000001' };
const NUM: Record<string, string> = { alice: 'MYD-1001', bob: 'MYD-1002', carol: 'MYD-1003', oscar: 'MYD-1004' };

const post = (path: string, body: unknown) =>
  fetch(BASE + path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }).then((r) => r.json());
const setLevel = (level: Level) => post('/panel/level', { level });
const setConfig = (patch: Partial<BankConfig>) => post('/panel/config', patch);

async function driveLevel(level: Level): Promise<void> {
  await setLevel(level);
  // A smooth-group / weak DH would make L5 noisier to crack; keep the demo on modp14.
  if (level >= 5) await setConfig({ dhGroup: 'modp14' });
  await new Promise((r) => setTimeout(r, 120));

  const c = MyDosClient.withBaseUrl(BASE);
  const user = 'alice';
  if (level >= 4) {
    c.newDevice('iPhone');
    const er = await c.enroll(user, toHex(randomBytes(16)), 'iPhone');
    if (!er.ok) throw new Error(`enroll: ${er.error}`);
  }
  const lg = await c.login(user, PASS[user]);
  if (!lg.resp.ok) throw new Error(`login: ${JSON.stringify(lg.resp)}`);
  const bal = await c.balance();
  if (!bal.resp.ok) throw new Error('balance failed');
  // A transfer where the two bank-code blocks repeat makes the L2 ECB leak visible.
  const tr = await c.transfer(NUM.bob, '500.00', 'capture demo');
  const txId = tr.resp.ok && tr.resp.op === 'transfer' ? tr.resp.txId : `FAIL(${tr.resp.ok ? '?' : tr.resp.error.code})`;
  await c.logout();
  console.log(`  L${level}  login+balance+transfer ok  tx=${txId}`);
}

async function main(): Promise<void> {
  // Confirm the bank is reachable before we try to capture nothing.
  try {
    await fetch(BASE + '/api/hello').then((r) => r.json());
  } catch {
    console.error(`cannot reach the bank at ${BASE} — start it first (node apps/server/src/main.ts)`);
    process.exit(2);
  }
  console.log(`driving levels ${LEVELS.join(',')} against ${BASE}`);
  for (const l of LEVELS) {
    try {
      await driveLevel(l);
    } catch (e) {
      console.error(`  L${l}  ERROR: ${(e as Error).message}`);
      process.exitCode = 1;
    }
  }
  // Leave the panel on L0 so the next capture starts from a clean plaintext baseline.
  await setLevel(0 as Level).catch(() => {});
}

await main();
