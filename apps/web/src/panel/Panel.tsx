import { useEffect, useMemo, useRef, useState } from 'react';
import QRCode from 'qrcode';
import { DH_GROUPS, type DhGroup, type DhGroupId } from '@mydos/cryptolab';
import {
  ACCOUNTS, LEVELS, formatAmount, type BankConfig, type BankEvent, type Cert, type Level,
} from '@mydos/protocol';
import { api, useEventStream } from '../shared/api.ts';
import { CheckRow, Logo, Pill } from '../shared/ui.tsx';

interface PanelState {
  config: BankConfig;
  accounts: { id: string; name: string; number: string; device: string; color: string; balance: string; passcode: string }[];
  devices: { deviceId: string; label: string; account: string; cert?: Cert; enrolledAt: number }[];
  sessions: { sid: string; level: Level; user?: string; dev?: string; authed: boolean; hasKeys: boolean }[];
  ledger: { id: string; from: string; to: string; amount: string; ts: number; level: Level; signed: boolean; flags?: string[] }[];
  crl: string[];
  serverCert: Cert;
  leaks: { oldSessionKey?: { sid: string; keysHex: string } };
}

const tone = (l: Level) => (l <= 1 ? '#ff5c6c' : l <= 3 ? '#ffb02e' : l === 4 ? '#f0c05a' : l === 5 ? '#5b9dff' : '#2fe29a');
const acctName = (num: string) => ACCOUNTS.find((a) => a.number === num)?.name ?? num;

export default function Panel() {
  const [st, setSt] = useState<PanelState | null>(null);
  const events = useEventStream('/api/events', 400);

  const refresh = () => api.panelState<PanelState>().then(setSt).catch(() => {});
  useEffect(() => {
    refresh();
    const id = setInterval(refresh, 1500);
    return () => clearInterval(id);
  }, []);

  if (!st) return <div style={{ padding: 40 }}>Connecting to MyDos server…</div>;
  const cfg = st.config;

  const set = async (patch: Partial<BankConfig>) => {
    await api.setConfig(patch);
    refresh();
  };

  return (
    <div className="panel">
      {/* ─── Left: controls ─── */}
      <div className="col">
        <div className="phead">
          <Logo size={30} />
          <div>
            <b>MyDos Control</b>
            <div className="muted">Managing the trillions of earth</div>
          </div>
        </div>
        <div className="quicklinks">
          <a href="/app.html" target="_blank" rel="noreferrer">Client ↗</a>
          <a href="/labs.html" target="_blank" rel="noreferrer">Labs ↗</a>
          <a href={`${location.protocol}//${location.hostname}:9090/`} target="_blank" rel="noreferrer">Oscar ↗</a>
        </div>

        <h2>Security level</h2>
        <div className="levels">
          {LEVELS.map((l) => (
            <button
              key={l.level}
              className={`lvl ${cfg.level === l.level ? 'active' : ''}`}
              onClick={async () => {
                await api.setLevel(l.level);
                refresh();
              }}
            >
              <div className="lt">
                <span>{l.title}</span>
                <span className="acct-dot" style={{ background: tone(l.level) }} />
              </div>
              <div className="lm">{l.mechanism}</div>
              <div className="lr">{l.ref}</div>
            </button>
          ))}
        </div>

        <h2>Parameters</h2>
        <div className="toggle-group">
          <Seg label="L2 cipher" value={cfg.l2Cipher} opts={['DES', 'AES']} onPick={(v) => set({ l2Cipher: v as BankConfig['l2Cipher'] })} />
          <Seg label="L3 mode" value={cfg.l3Mode} opts={['CBC', 'CTR']} onPick={(v) => set({ l3Mode: v as BankConfig['l3Mode'] })} />
          <Toggle label="CTR nonce reuse" on={cfg.ctrNonceReuse} onToggle={() => set({ ctrNonceReuse: !cfg.ctrNonceReuse })} />
          <Select label="MAC" value={cfg.macAlg} opts={['HMAC-SHA256', 'HMAC-SHA256/16', 'CRC32']} onPick={(v) => set({ macAlg: v as BankConfig['macAlg'] })} />
          <Select label="Replay defense" value={cfg.replay} opts={['none', 'seq', 'timestamp', 'nonce']} onPick={(v) => set({ replay: v as BankConfig['replay'] })} />
          {cfg.replay === 'timestamp' && (
            <div className="ctl">
              <span>TS window (s)</span>
              <input type="number" value={cfg.tsWindowSec} min={1} max={600} onChange={(e) => set({ tsWindowSec: Number(e.target.value) })} />
            </div>
          )}
          <Select label="DH group" value={cfg.dhGroup} opts={Object.keys(DH_GROUPS)} labels={Object.fromEntries(Object.values(DH_GROUPS).map((g: DhGroup) => [g.id, g.name]))} onPick={(v) => set({ dhGroup: v as DhGroupId })} />
          <Select label="Login" value={cfg.loginMethod} opts={['auto', 'password', 'challenge']} onPick={(v) => set({ loginMethod: v as BankConfig['loginMethod'] })} />
          <Select label="Session tokens" value={cfg.sessionTokens} opts={['csprng', 'lcg']} onPick={(v) => set({ sessionTokens: v as BankConfig['sessionTokens'] })} />
          <Toggle label="Traffic padding" on={cfg.padding} onToggle={() => set({ padding: !cfg.padding })} />
          <Toggle label="Require signed transfers" on={cfg.requireSignedTransfers} onToggle={() => set({ requireSignedTransfers: !cfg.requireSignedTransfers })} />
        </div>

        <h2>Enrollment</h2>
        <Enrollment onIssued={refresh} />

        <h2>Demo controls</h2>
        <div className="toggle-group">
          <button className="btn-sm warn" onClick={async () => { await api.panel('leak-key'); refresh(); }}>
            🔓 Leak latest session key (Denning–Sacco)
          </button>
          <button className="btn-sm" onClick={() => api.panel('clear-log')}>
            Clear event log
          </button>
          <button className="btn-sm danger" onClick={async () => { if (confirm('Reset all balances, devices and sessions?')) { await api.panel('reset'); refresh(); } }}>
            Reset bank state
          </button>
        </div>
      </div>

      {/* ─── Middle: state ─── */}
      <div className="col main">
        <div className="main-head">
          <h1>{LEVELS[cfg.level].title}</h1>
          <Pill tone={cfg.level <= 1 ? 'bad' : cfg.level <= 3 ? 'warn' : cfg.level === 5 ? 'info' : 'good'}>{LEVELS[cfg.level].mechanism}</Pill>
        </div>

        <div className="statline">
          <div className="stat">
            <div className="v">{st.sessions.length}</div>
            <div className="k">Sessions</div>
          </div>
          <div className="stat">
            <div className="v">{st.devices.length}</div>
            <div className="k">Enrolled devices</div>
          </div>
          <div className="stat">
            <div className="v">{st.ledger.length}</div>
            <div className="k">Transactions</div>
          </div>
          <div className="stat">
            <div className="v">{st.crl.length}</div>
            <div className="k">Revoked certs</div>
          </div>
        </div>

        <div className="card">
          <h3>Accounts</h3>
          <table className="tbl">
            <thead>
              <tr>
                <th>Account</th>
                <th>Number</th>
                <th>Device</th>
                <th>Passcode</th>
                <th style={{ textAlign: 'right' }}>Balance (EC)</th>
              </tr>
            </thead>
            <tbody>
              {st.accounts.map((a) => (
                <tr key={a.id}>
                  <td>
                    <span className="acct-dot" style={{ background: a.color }} />
                    {a.name}
                  </td>
                  <td className="mono">{a.number}</td>
                  <td>{a.device}</td>
                  <td className="mono">{a.passcode}</td>
                  <td style={{ textAlign: 'right', fontWeight: 700 }}>{formatAmount(BigInt(a.balance))}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <ServicesMatrix cfg={cfg} />

        <div className="card">
          <h3>Devices &amp; certificates</h3>
          {st.devices.length === 0 ? (
            <p className="hint">No devices enrolled yet. Issue an enrollment code and set up a phone.</p>
          ) : (
            <table className="tbl">
              <thead>
                <tr>
                  <th>Device</th>
                  <th>Account</th>
                  <th>Cert serial</th>
                  <th>Status</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {st.devices.map((d) => {
                  const revoked = d.cert && st.crl.includes(d.cert.serial);
                  return (
                    <tr key={d.deviceId}>
                      <td>{d.label}</td>
                      <td>{acctName(ACCOUNTS.find((a) => a.id === d.account)?.number ?? '')}</td>
                      <td className="mono">{d.cert?.serial ?? '—'}</td>
                      <td>{revoked ? <Pill tone="bad">revoked</Pill> : <Pill tone="good">valid</Pill>}</td>
                      <td style={{ textAlign: 'right' }}>
                        {d.cert && !revoked && (
                          <button className="btn-sm danger" onClick={async () => { await api.panel('revoke', { serial: d.cert!.serial }); refresh(); }}>
                            Revoke
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>

        <div className="card">
          <h3>Ledger</h3>
          {st.ledger.length === 0 ? (
            <p className="hint">No transactions yet.</p>
          ) : (
            <table className="tbl">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>From → To</th>
                  <th>Amount</th>
                  <th>L</th>
                  <th>Flags</th>
                </tr>
              </thead>
              <tbody>
                {st.ledger.map((t) => (
                  <tr key={t.id}>
                    <td className="mono">{new Date(t.ts).toLocaleTimeString()}</td>
                    <td>
                      {acctName(t.from)} → {acctName(t.to)}
                    </td>
                    <td style={{ fontWeight: 700 }}>{t.amount}</td>
                    <td>
                      L{t.level}
                      {t.signed ? ' ✍' : ''}
                    </td>
                    <td>{t.flags?.length ? <Pill tone="warn">{t.flags.join(', ')}</Pill> : ''}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>

      {/* ─── Right: live sequence ─── */}
      <div className="col rail">
        <div className="rail-head">
          <h3>Live protocol trace</h3>
          <button className="btn-sm" onClick={() => api.panel('clear-log')}>
            Clear
          </button>
        </div>
        <EventRail events={events} />
      </div>
    </div>
  );
}

function Toggle({ label, on, onToggle }: { label: string; on: boolean; onToggle: () => void }) {
  return (
    <div className="ctl">
      <span>{label}</span>
      <button className={`switch ${on ? 'on' : ''}`} onClick={onToggle} style={{ width: 42, height: 24 }} />
    </div>
  );
}
function Seg({ label, value, opts, onPick }: { label: string; value: string; opts: string[]; onPick: (v: string) => void }) {
  return (
    <div className="ctl">
      <span>{label}</span>
      <span className="seg">
        {opts.map((o) => (
          <button key={o} className={value === o ? 'on' : ''} onClick={() => onPick(o)}>
            {o}
          </button>
        ))}
      </span>
    </div>
  );
}
function Select({ label, value, opts, labels, onPick }: { label: string; value: string; opts: string[]; labels?: Record<string, string>; onPick: (v: string) => void }) {
  return (
    <div className="ctl">
      <span>{label}</span>
      <select value={value} onChange={(e) => onPick(e.target.value)}>
        {opts.map((o) => (
          <option key={o} value={o}>
            {labels?.[o] ?? o}
          </option>
        ))}
      </select>
    </div>
  );
}

function Enrollment({ onIssued }: { onIssued: () => void }) {
  const [acct, setAcct] = useState('alice');
  const [code, setCode] = useState<{ url: string; pin: string; kaHex: string } | null>(null);
  const [qr, setQr] = useState('');
  async function issue() {
    const r = (await api.panel('enroll-code', { account: acct })) as { url: string; pin: string; kaHex: string };
    setCode(r);
    const full = `${location.origin}${r.url}`;
    setQr(await QRCode.toDataURL(full, { margin: 1, width: 180, color: { dark: '#0b1020', light: '#ffffff' } }));
    onIssued();
  }
  return (
    <div className="toggle-group">
      <div className="ctl">
        <span>Account</span>
        <select value={acct} onChange={(e) => setAcct(e.target.value)}>
          {ACCOUNTS.map((a) => (
            <option key={a.id} value={a.id}>
              {a.name} ({a.device})
            </option>
          ))}
        </select>
      </div>
      <button className="btn-sm" onClick={issue}>
        Issue enrollment code (out-of-band)
      </button>
      {code && (
        <div style={{ textAlign: 'center' }}>
          {qr && <img className="qr" src={qr} alt="enrollment QR" />}
          <div className="hint">Scan on the device, or open the URL. PIN {code.pin}.</div>
          <div className="hint mono" style={{ wordBreak: 'break-all' }}>
            Ka = {code.kaHex.slice(0, 20)}…
          </div>
        </div>
      )}
    </div>
  );
}

/* Paar's services × mechanisms table [P p.174], lit for the current config. */
function ServicesMatrix({ cfg }: { cfg: BankConfig }) {
  const L = cfg.level;
  const conf = L >= 2;
  const integrity = L >= 4;
  const freshness = L >= 4 && cfg.replay !== 'none';
  const entityAuth = L >= 6 || (L === 4); // L5 anon DH has none
  const nonRep = (L === 6 || L === 7) && cfg.requireSignedTransfers;
  const rows: [string, boolean, string][] = [
    ['Confidentiality', conf, L === 1 ? 'Vigenère — breakable' : L === 0 ? '—' : 'encrypted'],
    ['Integrity', integrity, integrity ? (cfg.macAlg === 'CRC32' ? 'CRC only — forgeable' : 'MAC/AEAD') : 'no MAC'],
    ['Entity authentication', entityAuth, L === 5 ? 'anonymous DH — none' : entityAuth ? 'certs / master key' : 'password only'],
    ['Freshness (anti-replay)', freshness, freshness ? cfg.replay : 'off'],
    ['Non-repudiation', nonRep, nonRep ? 'device signature' : 'MAC ≠ signature'],
  ];
  return (
    <div className="card">
      <h3>
        Security services <span className="ev-ref">[P p.174]</span>
      </h3>
      <table className="tbl matrix">
        <tbody>
          {rows.map(([name, on, note]) => (
            <tr key={name}>
              <td>{name}</td>
              <td className={on ? 'cell-on' : 'cell-off'} style={{ width: 40 }}>
                {on ? '✓' : '✗'}
              </td>
              <td style={{ color: 'var(--ink-3)', fontSize: 12 }}>{note}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function EventRail({ events }: { events: BankEvent[] }) {
  const ref = useRef<HTMLDivElement>(null);
  const [stick, setStick] = useState(true);
  useEffect(() => {
    if (stick && ref.current) ref.current.scrollTop = ref.current.scrollHeight;
  }, [events, stick]);
  const shown = useMemo(() => events.slice(-160), [events]);
  return (
    <div
      className="rail-body"
      ref={ref}
      onScroll={(e) => {
        const el = e.currentTarget;
        setStick(el.scrollHeight - el.scrollTop - el.clientHeight < 60);
      }}
    >
      {shown.map((e) => (
        <div key={e.id} className={`ev ${e.kind} ${e.ok === false ? 'bad' : e.ok ? 'ok' : ''}`}>
          <div className="ev-title">{e.title}</div>
          <div className="ev-meta">
            {e.actor && <span>{e.actor}</span>}
            {e.sid && <span className="mono">{e.sid}</span>}
            {e.ref && <span className="ev-ref">{e.ref}</span>}
            <span>{new Date(e.t).toLocaleTimeString()}</span>
          </div>
          {e.formula && <div className="ev-formula">{e.formula}</div>}
          {e.values && Object.keys(e.values).length > 0 && (
            <div className="ev-vals">
              {Object.entries(e.values).map(([k, v]) => (
                <div key={k}>
                  <span style={{ color: 'var(--ink-3)' }}>{k}</span> = {v}
                </div>
              ))}
            </div>
          )}
          {e.checks && e.checks.length > 0 && (
            <div className="ev-checks">
              {e.checks.map((c, i) => (
                <CheckRow key={i} c={c} />
              ))}
            </div>
          )}
        </div>
      ))}
    </div>
  );
}
