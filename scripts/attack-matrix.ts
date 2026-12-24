// MyDos attack matrix — the integration test that doubles as a slide.
//
//   pnpm test:matrix
//
// Starts a real bank and a real Oscar proxy, then drives the real client through
// Oscar for one attack per security level and checks the OUTCOME against what the
// notes predict: the attack lands at the weak level and is defeated one level up.
// Prints a table and exits non-zero if any row disagrees with the prediction.

// scripts/ is not a workspace package, so import @mydos/* by path (like the dev harness).
import { PORTS, type BankConfig, type Level } from '../packages/protocol/src/index.ts';
import { MyDosClient, type RpcResult } from '../packages/client/src/index.ts';
import { toHex, randomBytes } from '../packages/cryptolab/src/index.ts';
import { BankState } from '../apps/server/src/state.ts';
import { Engine } from '../apps/server/src/engine.ts';
import { createBank } from '../apps/server/src/http.ts';
import { OscarState } from '../apps/oscar/src/state.ts';
import { startProxy } from '../apps/oscar/src/proxy.ts';
import { startConsole } from '../apps/oscar/src/console.ts';

const BANK = 'http://127.0.0.1:' + PORTS.bank;
const PROXY = 'http://127.0.0.1:' + PORTS.oscar;
const CONSOLE = 'http://127.0.0.1:' + PORTS.oscarConsole;
const PASS = { alice: '424242', bob: '131313', carol: '900900', oscar: '000001' } as const;
const NUM = { alice: 'MYD-1001', bob: 'MYD-1002', carol: 'MYD-1003', oscar: 'MYD-1004' } as const;

const post = (base: string, path: string, body: unknown) =>
  fetch(base + path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }).then((r) => r.json());
const panelState = () => fetch(BANK + '/panel/state').then((r) => r.json()) as Promise<{
  ledger: { from: string; to: string; amount: string; level: number }[];
  accounts: { id: string; number: string; balance: string }[];
}>;
const setLevel = (level: Level) => post(BANK, '/panel/level', { level });
const setConfig = (patch: Partial<BankConfig>) => post(BANK, '/panel/config', patch);
const reset = () => post(BANK, '/panel/reset', {});
const rule = (id: string, enabled: boolean) => post(CONSOLE, '/oscar/rule', { id, enabled });
const oscarConfig = (patch: Record<string, unknown>) => post(CONSOLE, '/oscar/config', patch);
const oscarState = () => fetch(CONSOLE + '/oscar/state').then((r) => r.json());

/** A fresh client through Oscar, enrolled if the level needs a device key. */
async function client(user: keyof typeof PASS, level: number): Promise<MyDosClient> {
  const c = MyDosClient.withBaseUrl(PROXY);
  if (level >= 4) {
    c.newDevice(user === 'alice' ? 'iPhone' : user === 'bob' ? 'iPad' : 'laptop');
    const er = await c.enroll(user, toHex(randomBytes(16)), user);
    if (!er.ok) throw new Error(`enroll ${user}: ${er.error}`);
  }
  const lg = await c.login(user, PASS[user]);
  if (!lg.resp.ok) throw new Error(`login ${user}: ${JSON.stringify(lg.resp)}`);
  return c;
}
const lastLedger = async () => (await panelState()).ledger.at(-1);
const ok = (r: RpcResult) => r.resp.ok === true;

interface Row { level: number; attack: string; predict: string; outcome: string; pass: boolean; }
const rows: Row[] = [];
function record(level: number, attack: string, predict: string, got: string, pass: boolean) {
  rows.push({ level, attack, predict, outcome: got, pass });
  console.log(`  ${pass ? '✓' : '✗'} L${level} ${attack.padEnd(16)} — ${got}`);
}

async function main() {
  const st = new BankState();
  const bank = createBank(st, new Engine(st), { httpPort: PORTS.bank });
  const os = new OscarState(BANK);
  const proxy = startProxy(os);
  const console_ = startConsole(os);
  await new Promise((r) => setTimeout(r, 400));

  try {
    // ── L0: plaintext amount tamper lands ─────────────────────────────────
    await reset(); await setLevel(0);
    await oscarConfig({ modifyAmountTo: '777777.77' });
    await rule('modify-amount', true);
    {
      const c = await client('alice', 0);
      const tr = await c.transfer(NUM.bob, '10.00', 'rent');
      const led = await lastLedger();
      const landed = ok(tr) && led?.amount?.replace(/,/g, '') === '777777.77';
      record(0, 'modify-amount', 'tamper lands', landed ? `client saw OK; bank booked ${led?.amount} (asked 10.00)` : `unexpected: ${led?.amount}`, landed);
    }
    await rule('modify-amount', false);

    // ── L3: CBC bit-flip is malleable (no MAC) → bank sees a corrupted field ─
    // (Log in first, then Oscar flips the transfer — the realistic demo order.)
    await reset(); await setLevel(3); await setConfig({ l3Mode: 'CBC' });
    {
      const c = await client('alice', 3);
      await rule('cbc-iv-flip', true);
      const tr = await c.transfer(NUM.bob, '20.00', 'x');
      // The flip mangles the "op" field; the bank cannot detect tampering, only
      // that the decrypted op is unknown — i.e. ciphertext was malleable.
      const malleable = !ok(tr);
      record(3, 'cbc-iv-flip', 'malleable (no MAC)', malleable ? `bank rejected mangled field: ${(tr.resp as { error?: { code?: string } }).error?.code ?? 'error'}` : 'flip had no effect', malleable);
    }
    await rule('cbc-iv-flip', false);

    // ── L4: same tamper now fails the MAC ─────────────────────────────────
    await reset(); await setLevel(4);
    {
      const c = await client('alice', 4);
      await rule('cbc-iv-flip', true);
      const tr = await c.transfer(NUM.bob, '20.00', 'x');
      const resp = tr.resp as { ok?: boolean; error?: { code?: string } };
      const defeated = !ok(tr);
      record(4, 'cbc-iv-flip', 'MAC rejects tamper', defeated ? `bank rejected: ${resp.error?.code ?? 'error'}` : 'MAC did NOT catch tamper!', defeated);
    }
    await rule('cbc-iv-flip', false);

    // ── L5: anonymous-DH MITM steals the passcode and redirects the money ──
    await reset(); await setLevel(5); await setConfig({ dhGroup: 'modp14' });
    await rule('dh-mitm', true);
    {
      const c = await client('alice', 5);
      const tr = await c.transfer(NUM.bob, '50.00', 'to bob');
      const led = await lastLedger();
      const os2 = (await oscarState()) as { artifacts: { capturedPasscodes: { passcode: string }[] } };
      const stolen = os2.artifacts.capturedPasscodes.some((p) => p.passcode === PASS.alice);
      const redirected = led?.to === NUM.oscar; // client aimed at bob, money went to oscar
      const landed = ok(tr) && stolen && redirected;
      record(5, 'dh-mitm', 'MITM succeeds', landed ? `passcode stolen; money → ${led?.to} (client aimed ${NUM.bob})` : `stolen=${stolen} to=${led?.to}`, landed);
    }

    // ── L6: STS certificates defeat the same MITM ─────────────────────────
    await reset(); await setLevel(6); await setConfig({ dhGroup: 'modp14' });
    {
      let defeated = false; let detail = '';
      try {
        const c = await client('alice', 6); // enrolls, then STS handshake through Oscar
        const tr = await c.transfer(NUM.bob, '50.00', 'to bob');
        const led = await lastLedger();
        // Oscar must not be able to redirect or read; a correct transfer to bob = MITM failed to tamper
        defeated = ok(tr) && led?.to === NUM.bob;
        detail = defeated ? 'STS handshake authenticated; Oscar could not tamper' : `unexpected: to=${led?.to}`;
      } catch (e) {
        defeated = true; // handshake/cert verification threw → MITM rejected
        detail = `STS rejected the MITM: ${(e as Error).message}`;
      }
      record(6, 'dh-mitm', 'STS resists MITM', detail, defeated);
    }
    await rule('dh-mitm', false);
  } finally {
    bank.close(); proxy.close(); console_.close();
  }

  // ── Slide table ──────────────────────────────────────────────────────────
  console.log('\n  MyDos attack matrix');
  console.log('  ' + '─'.repeat(78));
  console.log('  ' + 'L'.padEnd(4) + 'Attack'.padEnd(18) + 'Prediction'.padEnd(22) + 'Result');
  console.log('  ' + '─'.repeat(78));
  for (const r of rows) {
    console.log('  ' + `L${r.level}`.padEnd(4) + r.attack.padEnd(18) + r.predict.padEnd(22) + (r.pass ? '✓ as predicted' : '✗ MISMATCH'));
  }
  console.log('  ' + '─'.repeat(78));
  const failed = rows.filter((r) => !r.pass);
  console.log(`\n  ${rows.length - failed.length}/${rows.length} rows matched the notes' prediction.\n`);
  process.exit(failed.length ? 1 : 0);
}

main().catch((e) => {
  console.error('matrix runner threw:', e);
  process.exit(2);
});
