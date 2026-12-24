import { useEffect, useMemo, useState } from 'react';
import { MyDosClient } from '@mydos/client';
import { ACCOUNTS, LEVELS, type Check, type Level, type TxItem } from '@mydos/protocol';
import { browserStorage } from '../shared/api.ts';
import { CheckRow, Logo, Sheet, Spinner } from '../shared/ui.tsx';

type Screen = 'loading' | 'setup' | 'lock' | 'home' | 'send' | 'settings' | 'detail';

const color = (id: string) => ACCOUNTS.find((a) => a.id === id)?.color ?? '#0a7d5a';
const initials = (name: string) => name.slice(0, 1).toUpperCase();
/** Status-light colour for the security badge, tuned for a light background. */
const levelTone = (l: Level) => (l <= 1 ? '#c32c3c' : l <= 3 ? '#b26a00' : l === 4 ? '#8a6d00' : l === 5 ? '#2563c9' : '#0a7d5a');
const last4 = (n: string) => n.replace(/\D/g, '').slice(-4) || n.slice(-4);

export default function App() {
  const client = useMemo(() => new MyDosClient({ transport: fetchTransport(), storage: browserStorage(), clockOffsetMs: 0 }), []);
  const [screen, setScreen] = useState<Screen>('loading');
  const [level, setLevel] = useState<Level>(0);
  const [account, setAccount] = useState<string | null>(null);
  const [name, setName] = useState('');
  const [balance, setBalance] = useState('—');
  const [acctNo, setAcctNo] = useState('');
  const [history, setHistory] = useState<TxItem[]>([]);
  const [checks, setChecks] = useState<Check[]>([]);
  const [showSec, setShowSec] = useState(false);
  const [toast, setToast] = useState<string | null>(null);
  const [route, setRoute] = useState<'direct' | 'oscar'>('direct');
  const [clockOffset, setClockOffset] = useState(0);
  const [detailTx, setDetailTx] = useState<TxItem | null>(null);

  const say = (m: string) => {
    setToast(m);
    setTimeout(() => setToast(null), 2600);
  };

  // Poll /api/hello so the security badge follows the presenter's level changes.
  useEffect(() => {
    let alive = true;
    const tick = async () => {
      try {
        const h = await client.refresh();
        if (!alive) return;
        if (h.tlsPort) sessionStorage.setItem('mydos.tlsPort', String(h.tlsPort));
        setLevel(h.config.level);
      } catch {
        /* server down */
      }
    };
    tick();
    const id = setInterval(tick, 2000);
    return () => {
      alive = false;
      clearInterval(id);
    };
  }, [client]);

  // Boot: handle a scanned enrollment QR (#enroll=acct.ka), else decide setup vs lock.
  useEffect(() => {
    (async () => {
      await client.refresh().catch(() => {});
      const frag = location.hash.match(/enroll=([a-z]+)\.([0-9a-f]+)/i);
      if (frag) {
        const [, acct, ka] = frag;
        client.newDevice(deviceLabel());
        const r = await client.enroll(acct, ka, deviceLabel());
        location.hash = '';
        if (r.ok) {
          setAccount(acct);
          setScreen('lock');
          say(`Enrolled as ${r.name}`);
          return;
        }
      }
      const dev = client.device;
      if (dev?.account) {
        setAccount(dev.account);
        setScreen('lock');
      } else setScreen('setup');
    })();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const onChecks = (c: Check[]) => setChecks((prev) => dedupeChecks([...prev, ...c]));
  // keep the client's onCheck / clock offset wired to React state
  useEffect(() => {
    (client as unknown as { opts: { onCheck?: (c: Check[]) => void } }).opts.onCheck = onChecks;
    (client as unknown as { opts: { clockOffsetMs?: number } }).opts.clockOffsetMs = clockOffset;
  }, [client, clockOffset]);

  async function refreshHome() {
    const [b, h] = await Promise.all([client.balance(), client.history()]);
    if (b.resp.ok && b.resp.op === 'balance') {
      setBalance(b.resp.balance);
      setAcctNo(b.resp.number);
      setName(b.resp.name);
    }
    if (h.resp.ok && h.resp.op === 'history') setHistory(h.resp.items);
  }

  async function doLogin(passcode: string): Promise<boolean> {
    if (!account) return false;
    setChecks([]);
    try {
      const r = await client.login(account, passcode);
      if (r.resp.ok && r.resp.op === 'login') {
        setName(r.resp.name);
        await refreshHome();
        setScreen('home');
        return true;
      }
      say(r.resp.ok ? 'Login step failed' : `Login failed: ${r.resp.error.message}`);
      return false;
    } catch (e) {
      say(`Error: ${(e as Error).message}`);
      return false;
    }
  }

  const showBar = screen === 'home';

  return (
    <div className="app-shell">
      <div className="device">
        {showBar && <AppBar level={level} tone={levelTone(level)} onBadge={() => setShowSec(true)} />}

        {screen === 'loading' && <Loading />}
        {screen === 'setup' && <Setup client={client} onDone={(a) => { setAccount(a); setScreen('lock'); }} say={say} />}
        {screen === 'lock' && account && (
          <Lock
            name={ACCOUNTS.find((a) => a.id === account)?.name ?? account}
            accountId={account}
            onSubmit={doLogin}
            onSwitch={() => { client.reset(); setScreen('setup'); }}
          />
        )}
        {screen === 'home' && (
          <Home
            name={name}
            balance={balance}
            acctNo={acctNo}
            history={history}
            onSend={() => setScreen('send')}
            onRefresh={refreshHome}
            onOpenTx={(t) => { setDetailTx(t); setScreen('detail'); }}
            say={say}
          />
        )}
        {screen === 'send' && (
          <Send client={client} say={say} onBack={() => setScreen('home')} onDone={() => { refreshHome(); setScreen('home'); }} />
        )}
        {screen === 'detail' && detailTx && (
          <Detail t={detailTx} me={acctNo} level={level} onBack={() => setScreen('home')} say={say} />
        )}
        {screen === 'settings' && (
          <Settings
            route={route}
            setRoute={setRoute}
            clockOffset={clockOffset}
            setClockOffset={setClockOffset}
            device={client.device}
            onSecurity={() => setShowSec(true)}
            onReset={() => { client.reset(); localStorage.clear(); location.reload(); }}
            onBack={() => setScreen('home')}
            say={say}
          />
        )}

        {showBar && (
          <TabBar
            onHome={refreshHome}
            onPayments={() => setScreen('send')}
            onCards={() => say('Cards — not part of this demo')}
            onSettings={() => setScreen('settings')}
          />
        )}

        {showSec && <SecuritySheet client={client} level={level} checks={checks} onClose={() => setShowSec(false)} />}
        {toast && <div className="toast fade-up">{toast}</div>}
      </div>
    </div>
  );
}

/* ─── Transport that follows the Settings route (direct vs "Oscar's Wi-Fi") ─── */
function fetchTransport() {
  // At L7 the API call goes over real TLS 1.3 (https://host:8443); Oscar can't
  // proxy that, so the TLS origin wins over the route — that's the L7 lesson.
  const base = (level: Level) => {
    if (level === 7) return tlsBase();
    return sessionStorage.getItem('mydos.route') === 'oscar' ? oscarBase() : '';
  };
  const rpc = async (level: Level, body: unknown) =>
    (await fetch(`${base(level)}/api/rpc`, { method: 'POST', headers: { 'Content-Type': 'application/mydos+json', 'X-MyDos-Level': String(level) }, body: JSON.stringify(body) })).json();
  return {
    rpc,
    hello: async () => (await fetch(`/api/hello`)).json(),
    enroll: async (body: unknown) => (await fetch(`/api/enroll`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })).json(),
  };
}
function oscarBase() {
  // Oscar proxy runs on :9080 of the same host (the Mac) in the demo.
  return `${location.protocol}//${location.hostname}:9080`;
}
function tlsBase() {
  // The bank's TLS 1.3 listener. The MyDos Root CA must be trusted on the device.
  const port = Number(sessionStorage.getItem('mydos.tlsPort') ?? '8443');
  return `https://${location.hostname}:${port}`;
}
function deviceLabel() {
  const ua = navigator.userAgent;
  if (/iPad/.test(ua)) return 'iPad';
  if (/iPhone/.test(ua)) return 'iPhone';
  if (/Mac/.test(ua)) return 'Mac';
  return 'Browser';
}

function dedupeChecks(cs: Check[]): Check[] {
  const seen = new Set<string>();
  const out: Check[] = [];
  for (const c of [...cs].reverse()) {
    const k = c.name + c.detail;
    if (!seen.has(k)) {
      seen.add(k);
      out.unshift(c);
    }
  }
  return out.slice(-12);
}

/* ─── Date helpers (group transactions like a real bank) ─── */
function dayKey(ts: number): string {
  const d = new Date(ts);
  const today = new Date();
  const y = new Date(today);
  y.setDate(today.getDate() - 1);
  const same = (a: Date, b: Date) => a.toDateString() === b.toDateString();
  if (same(d, today)) return 'Today';
  if (same(d, y)) return 'Yesterday';
  return d.toLocaleDateString(undefined, { day: 'numeric', month: 'long' });
}
const timeStr = (ts: number) => new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

/* ─── Top app bar: brand + security lock ─── */
function AppBar({ level, tone, onBadge }: { level: Level; tone: string; onBadge: () => void }) {
  return (
    <div className="appbar">
      <div className="brandline">
        <Logo size={26} />
        MyDos
      </div>
      <button className="seclock" onClick={onBadge} title="Session security">
        <span className="dot" style={{ background: tone }} />
        Secured · L{level}
      </button>
    </div>
  );
}

function Loading() {
  return (
    <div className="screen" style={{ placeItems: 'center', justifyContent: 'center', display: 'grid' }}>
      <div style={{ textAlign: 'center', display: 'grid', gap: 14, placeItems: 'center' }}>
        <Logo size={56} />
        <div style={{ fontWeight: 750, fontSize: 19 }}>MyDos</div>
        <div className="muted">Managing the trillions of earth</div>
        <Spinner />
      </div>
    </div>
  );
}

/* ─── Welcome / register this device (enrollment) ─── */
function Setup({ client, onDone, say }: { client: MyDosClient; onDone: (a: string) => void; say: (m: string) => void }) {
  const [busy, setBusy] = useState('');
  async function enroll(acct: string) {
    setBusy(acct);
    try {
      // Demo convenience: ask the panel for the out-of-band code, then enroll with it.
      // (In the live demo you instead scan the QR the panel shows — same result.)
      const code = (await (await fetch('/panel/enroll-code', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ account: acct }) })).json()) as { kaHex: string };
      client.newDevice(deviceLabel());
      const r = await client.enroll(acct, code.kaHex, deviceLabel());
      if (r.ok) {
        say(`This ${deviceLabel()} is now ${r.name}'s device`);
        onDone(acct);
      } else say(r.error ?? 'Enrollment failed');
    } catch (e) {
      say(`Error: ${(e as Error).message}`);
    } finally {
      setBusy('');
    }
  }
  return (
    <div className="screen">
      <div className="welcome">
        <Logo size={56} />
        <h1>Welcome to MyDos</h1>
        <div className="slogan">Managing the trillions of earth</div>
        <p className="sub">Register this device to your account. A device key is generated here and certified by the MyDos CA.</p>
      </div>
      <div className="custlist">
        {ACCOUNTS.map((a) => (
          <button key={a.id} className="custrow" disabled={!!busy} onClick={() => enroll(a.id)}>
            <span className="av" style={{ background: a.color + '22', color: a.color }}>
              {busy === a.id ? <Spinner size={16} /> : initials(a.name)}
            </span>
            <span className="who">
              <b>{a.name}</b>
              <span>{a.device} · •••• {last4(a.number)}</span>
            </span>
            <span className="chev">›</span>
          </button>
        ))}
      </div>
      <p className="welcome-foot">For the real out-of-band flow, scan the enrollment QR shown in the server panel.</p>
    </div>
  );
}

/* ─── Lock / passcode ─── */
function Lock({ name, accountId, onSubmit, onSwitch }: { name: string; accountId: string; onSubmit: (p: string) => Promise<boolean>; onSwitch: () => void }) {
  const [code, setCode] = useState('');
  const [err, setErr] = useState(false);
  const [busy, setBusy] = useState(false);
  const number = ACCOUNTS.find((a) => a.id === accountId)?.number ?? '';
  const push = async (d: string) => {
    if (busy) return;
    setErr(false);
    const next = (code + d).slice(0, 6);
    setCode(next);
    if (next.length === 6) {
      setBusy(true);
      const ok = await onSubmit(next);
      if (!ok) {
        setErr(true);
        setTimeout(() => setCode(''), 400);
      }
      setBusy(false);
    }
  };
  const hint: Record<string, string> = { alice: '424242', bob: '131313', carol: '900900', oscar: '000001' };
  return (
    <div className="screen lock">
      <div className="lock-top">
        <span className="av-lg" style={{ background: color(accountId) + '22', color: color(accountId) }}>{initials(name)}</span>
        <div className="lock-hi">Hi, {name}</div>
        <div className="lock-sub">•••• {last4(number)}</div>
        <div className={`dots ${err ? 'err' : ''}`}>
          {[0, 1, 2, 3, 4, 5].map((i) => (
            <span key={i} className={`d ${i < code.length ? 'on' : ''}`} />
          ))}
        </div>
        <div className="muted">Enter your 6-digit passcode</div>
      </div>
      <div className="keypad">
        {['1', '2', '3', '4', '5', '6', '7', '8', '9'].map((n) => (
          <button key={n} className="key" onClick={() => push(n)}>{n}</button>
        ))}
        <button className="key ghost" onClick={() => setCode('')}>Clear</button>
        <button className="key" onClick={() => push('0')}>0</button>
        <button className="key ghost" onClick={() => setCode((c) => c.slice(0, -1))}>⌫</button>
      </div>
      <div className="lock-help">
        <span>Demo passcode <b>{hint[accountId] ?? '——'}</b></span>
        <span className="switch-link" onClick={onSwitch} style={{ cursor: 'pointer' }}>Not you? Switch account</span>
      </div>
    </div>
  );
}

/* ─── Home / dashboard ─── */
function Home({ name, balance, acctNo, history, onSend, onRefresh, onOpenTx, say }: {
  name: string; balance: string; acctNo: string; history: TxItem[];
  onSend: () => void; onRefresh: () => void; onOpenTx: (t: TxItem) => void; say: (m: string) => void;
}) {
  const [hide, setHide] = useState(false);
  useEffect(() => {
    onRefresh();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const hour = new Date().getHours();
  const greet = hour < 12 ? 'Good morning' : hour < 18 ? 'Good afternoon' : 'Good evening';

  // Group transactions by day for the bank-style list.
  const groups: { label: string; items: TxItem[] }[] = [];
  for (const t of history) {
    const label = dayKey(t.ts);
    const g = groups.find((x) => x.label === label);
    if (g) g.items.push(t);
    else groups.push({ label, items: [t] });
  }

  return (
    <div className="screen fade-up">
      <div className="greeting">
        <b>{greet}, {name}</b>
        <div className="date">{new Date().toLocaleDateString(undefined, { weekday: 'long', day: 'numeric', month: 'long' })}</div>
      </div>

      <div className="card">
        <div className="card-head">
          <span>Current account</span>
          <button className="card-eye" onClick={() => setHide((h) => !h)}>{hide ? 'show' : 'hide'}</button>
        </div>
        <div className="balance">{hide ? '••••••••' : <><span className="cur">EC</span>{balance}</>}</div>
        <div className="card-no">•••• •••• {last4(acctNo)}</div>
        <div className="card-foot">
          <span>MyDos Bank</span>
          <span className="card-chip" />
        </div>
      </div>

      <div className="quick">
        <button className="qbtn" onClick={onSend}><span className="qic">↑</span>Send</button>
        <button className="qbtn" onClick={() => say('Request — see the KDC lab (secure messaging)')}><span className="qic">↓</span>Request</button>
        <button className="qbtn" onClick={onRefresh}><span className="qic">⟳</span>Refresh</button>
      </div>

      <div className="section-h">
        <h4>Transactions</h4>
        {history.length > 0 && <a onClick={onRefresh}>Refresh</a>}
      </div>

      {history.length === 0 ? (
        <div className="empty">No transactions yet.<br />Tap Send to move money.</div>
      ) : (
        groups.map((g) => (
          <div key={g.label}>
            <div className="txgroup">{g.label}</div>
            <div className="txlist">
              {g.items.map((t) => <TxRow key={t.id} t={t} me={acctNo} onClick={() => onOpenTx(t)} />)}
            </div>
          </div>
        ))
      )}
    </div>
  );
}

function TxRow({ t, me, onClick }: { t: TxItem; me: string; onClick: () => void }) {
  const incoming = t.to === me;
  const other = incoming ? t.from : t.to;
  const peer = ACCOUNTS.find((a) => a.number === other);
  const c = peer?.color ?? '#0a7d5a';
  return (
    <button className="tx" onClick={onClick}>
      <span className="av" style={{ background: c + '22', color: c }}>{peer ? initials(peer.name) : '?'}</span>
      <div className="who">
        <b>{incoming ? peer?.name ?? other : peer?.name ?? other}</b>
        <span>
          {timeStr(t.ts)}
          {t.signed ? <> · <span className="sig">✓ signed</span></> : ''}
        </span>
        {t.flags?.length ? <div className="flag">⚠ {t.flags.join(', ')}</div> : null}
      </div>
      <div className={`amt ${incoming ? 'pos' : ''}`}>{incoming ? '+' : '−'}{t.amount}</div>
    </button>
  );
}

/* ─── Bottom tab bar ─── */
function TabBar({ onHome, onPayments, onCards, onSettings }: { onHome: () => void; onPayments: () => void; onCards: () => void; onSettings: () => void }) {
  return (
    <nav className="tabbar">
      <button className="tab active" onClick={onHome}><span className="ti">⌂</span>Home</button>
      <button className="tab" onClick={onPayments}><span className="ti">⇄</span>Payments</button>
      <button className="tab" onClick={onCards}><span className="ti">▭</span>Cards</button>
      <button className="tab" onClick={onSettings}><span className="ti">⚙</span>Settings</button>
    </nav>
  );
}

/* ─── Send flow ─── */
function Send({ client, onBack, onDone, say }: { client: MyDosClient; onBack: () => void; onDone: () => void; say: (m: string) => void }) {
  const [step, setStep] = useState<'who' | 'amount' | 'review' | 'result'>('who');
  const [to, setTo] = useState<{ number: string; name: string; color: string } | null>(null);
  const [amt, setAmt] = useState('');
  const [memo, setMemo] = useState('');
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<{ ok: boolean; msg: string; sub: string } | null>(null);
  const me = client.user;
  const recips = ACCOUNTS.filter((a) => a.id !== me);

  const pushDigit = (d: string) => {
    setAmt((a) => {
      if (d === '.' && a.includes('.')) return a;
      if (a.includes('.') && a.split('.')[1]?.length >= 2) return a;
      if (a === '0' && d !== '.') return d;
      return (a + d).slice(0, 18);
    });
  };

  async function submit() {
    if (!to) return;
    setBusy(true);
    try {
      const r = await client.transfer(to.number, amt || '0', memo);
      if (r.resp.ok && r.resp.op === 'transfer') {
        setResult({ ok: true, msg: `Sent EC ${amt}`, sub: `to ${to.name} · ${r.resp.txId}` });
      } else {
        setResult({ ok: false, msg: 'Transfer failed', sub: r.resp.ok ? '' : r.resp.error.message });
      }
      setStep('result');
    } catch (e) {
      setResult({ ok: false, msg: 'Transfer failed', sub: (e as Error).message });
      setStep('result');
    } finally {
      setBusy(false);
    }
  }

  if (step === 'who')
    return (
      <div className="screen fade-up">
        <div className="topbar">
          <button className="back" onClick={onBack}>‹</button>
          <h3>Send money</h3>
        </div>
        <p className="muted" style={{ margin: '0 2px 12px' }}>Choose a payee</p>
        {recips.map((a) => (
          <button key={a.id} className="recip" onClick={() => { setTo({ number: a.number, name: a.name, color: a.color }); setStep('amount'); }}>
            <span className="av" style={{ background: a.color + '22', color: a.color }}>{initials(a.name)}</span>
            <div className="who">
              <b>{a.name}</b>
              <span>•••• {last4(a.number)}</span>
            </div>
          </button>
        ))}
      </div>
    );

  if (step === 'amount')
    return (
      <div className="screen fade-up">
        <div className="topbar">
          <button className="back" onClick={() => setStep('who')}>‹</button>
          <h3>Enter amount</h3>
        </div>
        <div className="amount-entry">
          <div><span className="amt-cur">EC</span><span className="amt-big">{amt || '0'}</span></div>
          <div className="amt-sub">to {to?.name} · •••• {last4(to?.number ?? '')}</div>
        </div>
        <div className="field">
          <input placeholder="Reference (optional)" value={memo} onChange={(e) => setMemo(e.target.value)} />
        </div>
        <div className="keypad" style={{ margin: '10px auto' }}>
          {['1', '2', '3', '4', '5', '6', '7', '8', '9', '.', '0'].map((n) => (
            <button key={n} className="key" onClick={() => pushDigit(n)}>{n}</button>
          ))}
          <button className="key" onClick={() => setAmt((a) => a.slice(0, -1))}>⌫</button>
        </div>
        <div className="btn-row">
          <button className="btn" disabled={!amt || Number(amt) <= 0} onClick={() => setStep('review')}>Review</button>
        </div>
      </div>
    );

  if (step === 'review')
    return (
      <div className="screen fade-up">
        <div className="topbar">
          <button className="back" onClick={() => setStep('amount')}>‹</button>
          <h3>Review transfer</h3>
        </div>
        <div className="amount-entry">
          <div><span className="amt-cur">EC</span><span className="amt-big">{amt}</span></div>
        </div>
        <div className="summary">
          <div className="sum-row"><span className="k">To</span><span className="v">{to?.name}<br /><span className="mono muted">•••• {last4(to?.number ?? '')}</span></span></div>
          <div className="sum-row"><span className="k">From</span><span className="v">{client.name}</span></div>
          <div className="sum-row"><span className="k">Reference</span><span className="v">{memo || '—'}</span></div>
          <div className="sum-row"><span className="k">When</span><span className="v">Now</span></div>
        </div>
        <div className="secnote">
          <span className="dot" style={{ width: 8, height: 8, borderRadius: '50%', background: '#0a7d5a', display: 'inline-block' }} />
          <span>Secured with <b>{LEVELS[client.level].short}</b>{client.level >= 6 ? ' · signed on this device' : ''}</span>
        </div>
        <div className="btn-row">
          <button className="btn" disabled={busy} onClick={submit}>{busy ? <Spinner /> : `Send EC ${amt}`}</button>
          <button className="btn ghost" onClick={onBack}>Cancel</button>
        </div>
      </div>
    );

  return (
    <div className="screen">
      <div className={`result ${result?.ok ? 'ok' : 'fail'}`}>
        <div className="mark">{result?.ok ? '✓' : '✕'}</div>
        <h2>{result?.msg}</h2>
        <p>{result?.sub}</p>
        <div style={{ width: '100%', maxWidth: 300, marginTop: 10, display: 'grid', gap: 10 }}>
          <button className="btn" onClick={onDone}>Done</button>
        </div>
      </div>
    </div>
  );
}

/* ─── Transaction detail ─── */
function Detail({ t, me, level, onBack, say }: { t: TxItem; me: string; level: Level; onBack: () => void; say: (m: string) => void }) {
  const incoming = t.to === me;
  const other = incoming ? t.from : t.to;
  const peer = ACCOUNTS.find((a) => a.number === other);
  const copy = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      say('Copied');
    } catch {
      say(text);
    }
  };
  return (
    <div className="screen fade-up">
      <div className="topbar">
        <button className="back" onClick={onBack}>‹</button>
        <h3>Transaction</h3>
      </div>
      <div className="detail-head">
        <span className="av-lg" style={{ background: (peer?.color ?? '#0a7d5a') + '22', color: peer?.color ?? '#0a7d5a' }}>{peer ? initials(peer.name) : '?'}</span>
        <div style={{ fontWeight: 650 }}>{incoming ? `From ${peer?.name ?? other}` : `To ${peer?.name ?? other}`}</div>
        <div className={`d-amt ${incoming ? 'pos' : ''}`}>{incoming ? '+' : '−'}EC {t.amount}</div>
        <span className="status-pill">✓ Completed</span>
      </div>
      <div className="detail-rows">
        <div className="drow"><span className="k">Date</span><span className="v">{new Date(t.ts).toLocaleString([], { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' })}</span></div>
        <div className="drow"><span className="k">{incoming ? 'From' : 'To'}</span><span className="v">{peer?.name ?? other}<br /><span className="mono muted">{other}</span></span></div>
        <div className="drow"><span className="k">Reference</span><span className="v">{t.memo || '—'}</span></div>
        <div className="drow"><span className="k">Security</span><span className="v">{LEVELS[t.level]?.short ?? `L${t.level}`}</span></div>
        <div className="drow"><span className="k">Signature</span><span className="v">{t.signed ? (t.sigValid === false ? '✕ invalid' : '✓ device-signed') : 'not signed'}</span></div>
        {t.flags?.length ? <div className="drow"><span className="k">Flags</span><span className="v" style={{ color: 'var(--warn)' }}>{t.flags.join(', ')}</span></div> : null}
        <div className="drow"><span className="k">Transaction ID</span><span className="v mono copy">{t.id}<button onClick={() => copy(t.id)}>Copy</button></span></div>
      </div>
      <p className="muted" style={{ marginTop: 14, lineHeight: 1.5 }}>
        {level >= 6
          ? 'This transfer was signed on the device with its private key — the bank can prove who authorised it (non-repudiation).'
          : 'At this security level the transfer is not signed by the device. Switch to L6 in the panel to add a device signature.'}
      </p>
    </div>
  );
}

/* ─── Settings ─── */
function Settings({ route, setRoute, clockOffset, setClockOffset, device, onSecurity, onReset, onBack, say }: {
  route: 'direct' | 'oscar'; setRoute: (r: 'direct' | 'oscar') => void; clockOffset: number; setClockOffset: (n: number) => void;
  device: MyDosClient['device']; onSecurity: () => void; onReset: () => void; onBack: () => void; say: (m: string) => void;
}) {
  useEffect(() => {
    sessionStorage.setItem('mydos.route', route);
  }, [route]);
  return (
    <div className="screen fade-up">
      <div className="topbar">
        <button className="back" onClick={onBack}>‹</button>
        <h3>Settings</h3>
      </div>

      <div className="set-section">Account</div>
      <div className="setlist">
        <button className="setrow" onClick={onSecurity} style={{ width: '100%' }}>
          <div>
            <div>Session security</div>
            <div className="sublabel">Keys, certificate and verification checks</div>
          </div>
          <span className="chev" style={{ color: 'var(--ink-3)', fontSize: 20 }}>›</span>
        </button>
        <div className="setrow block">
          <div>Device certificate</div>
          {device?.cert ? (
            <div className="certbox">{device.cert.subject}<br />serial {device.cert.serial} · {device.cert.pubAlg}</div>
          ) : (
            <div className="sublabel">not enrolled</div>
          )}
        </div>
      </div>

      <div className="set-section">Demo controls</div>
      <div className="setlist">
        <div className="setrow">
          <div>
            <div>Network route</div>
            <div className="sublabel">{route === 'oscar' ? "via Oscar's free Wi-Fi (MITM proxy)" : 'direct to the bank'}</div>
          </div>
          <button className={`switch ${route === 'oscar' ? 'on' : ''}`} onClick={() => { setRoute(route === 'oscar' ? 'direct' : 'oscar'); say(route === 'oscar' ? 'Back to direct route' : "Routing through Oscar's Wi-Fi"); }} />
        </div>
        <div className="setrow block">
          <div style={{ display: 'flex', justifyContent: 'space-between' }}>
            <div>Device clock offset</div>
            <div className="mono">{clockOffset >= 0 ? '+' : ''}{clockOffset}s</div>
          </div>
          <input className="slider" type="range" min={-120} max={120} step={5} value={clockOffset} onChange={(e) => setClockOffset(Number(e.target.value))} />
          <div className="sublabel">Skew the clock to break the timestamp replay defence [KD s37].</div>
        </div>
      </div>

      <div className="btn-row">
        <button className="btn danger" onClick={onReset}>Reset this device</button>
      </div>
    </div>
  );
}

/* ─── Security sheet ─── */
function SecuritySheet({ client, level, checks, onClose }: { client: MyDosClient; level: Level; checks: Check[]; onClose: () => void }) {
  const keys = client.keys;
  const fp = (b?: Uint8Array) => (b ? Array.from(b.slice(0, 6), (x) => x.toString(16).padStart(2, '0')).join('').toUpperCase().match(/.{4}/g)!.join('·') : '—');
  return (
    <Sheet title={`Session security · ${LEVELS[level].short}`} onClose={onClose}>
      <div className="kv"><span className="k">Level</span><span className="v">{LEVELS[level].title}</span></div>
      <div className="kv"><span className="k">Mechanism</span><span className="v">{LEVELS[level].mechanism}</span></div>
      <div className="kv"><span className="k">Notes</span><span className="v mono">{LEVELS[level].ref}</span></div>
      {client.sid && <div className="kv"><span className="k">Session</span><span className="v mono">{client.sid}</span></div>}
      {keys && (
        <>
          <div className="kv"><span className="k">Key fingerprint (c→s)</span><span className="v mono">{fp(keys.kEncC2S)}</span></div>
          <div className="kv"><span className="k">MAC key fp</span><span className="v mono">{fp(keys.kMacC2S)}</span></div>
        </>
      )}
      {client.device?.cert && <div className="kv"><span className="k">Device cert</span><span className="v mono">{client.device.cert.serial}</span></div>}
      <h4 style={{ margin: '16px 0 4px', fontSize: 14 }}>Last verification</h4>
      {checks.length === 0 ? <div className="muted">Do something to see checks.</div> : checks.map((c, i) => <CheckRow key={i} c={c} />)}
      <p className="muted" style={{ marginTop: 14 }}>
        Compare this key fingerprint on two devices — if Oscar is in the middle, they won't match.
      </p>
    </Sheet>
  );
}
