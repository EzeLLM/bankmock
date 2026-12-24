import { useEffect, useMemo, useRef, useState } from 'react';
import type { BankConfig } from '@mydos/protocol';
import { oscarApi } from '../shared/api.ts';
import { Pill } from '../shared/ui.tsx';

/* ─── Oscar's wire shapes (mirror apps/oscar/src) ─── */
interface Rule {
  id: string;
  label: string;
  ref: string;
  enabled: boolean;
}
interface OscarEvent {
  id: number;
  t: number;
  direction: 'req' | 'res' | 'info';
  level: number;
  path: string;
  summary: string;
  fired: string[];
  before: unknown;
  after: unknown;
}
interface Artifacts {
  ecbBlock3?: { alg: string; blockHex: string; capturedAt: number };
  mitm: Record<string, {
    sid: string; group: string; kAOFingerprint: string; kBOFingerprint: string;
    capturedClientNA: string; redirectedTransfers: number;
  }>;
  capturedPasscodes: { user: string; passcode: string; sid: string; level: number; t: number }[];
  capturedDh?: { group: string; p: string; g: string; YA: string; NA: string };
  capturedVigenere?: { ct: string; sid?: string };
  capturedLcgToken?: string;
}
interface OscarState {
  rules: Rule[];
  log: OscarEvent[];
  artifacts: Artifacts;
  config: {
    upstream: string; oscarAccount: string;
    flip: { offset: number; known: string; wanted: string };
    flipBlock0: { known: string; wanted: string };
    modifyAmountTo: string; delayMs: number;
  };
  bankConfig: BankConfig;
}

const short = (s?: string, n = 10) => (s && s.length > n ? s.slice(0, n) + '…' : s ?? '—');

/** Oscar's own SSE stream (OscarEvent, not BankEvent). */
function useOscarEvents(max = 200): OscarEvent[] {
  const [ev, setEv] = useState<OscarEvent[]>([]);
  useEffect(() => {
    const base = (import.meta as { env?: Record<string, string> }).env?.VITE_OSCAR ?? '';
    const es = new EventSource(`${base}/oscar/events`);
    es.onmessage = (m) => {
      try {
        const e = JSON.parse(m.data) as OscarEvent;
        setEv((p) => (p.length > max ? [...p.slice(-max + 1), e] : [...p, e]));
      } catch { /* ignore */ }
    };
    return () => es.close();
  }, [max]);
  return ev;
}

export default function Oscar() {
  const [st, setSt] = useState<OscarState | null>(null);
  const live = useOscarEvents();
  const refresh = () => oscarApi.state<OscarState>().then(setSt).catch(() => {});
  useEffect(() => {
    refresh();
    const id = setInterval(refresh, 2000);
    return () => clearInterval(id);
  }, []);

  // Merge polled log (history) with live SSE, de-duped by id, newest last.
  const events = useMemo(() => {
    const map = new Map<number, OscarEvent>();
    for (const e of st?.log ?? []) map.set(e.id, e);
    for (const e of live) map.set(e.id, e);
    return [...map.values()].sort((a, b) => a.id - b.id);
  }, [st?.log, live]);

  if (!st) return <div style={{ padding: 40 }}>Connecting to Oscar's proxy…</div>;

  const toggle = async (r: Rule) => {
    await oscarApi.post('rule', { id: r.id, enabled: !r.enabled });
    refresh();
  };

  return (
    <div className="oscar">
      {/* ─── Left: attacks ─── */}
      <div className="col">
        <div className="ohead">
          <div className="mask">🎭</div>
          <div>
            <b>Oscar's Console</b>
            <div className="muted">man-in-the-middle · "free Wi-Fi"</div>
          </div>
        </div>

        <div className="target">
          <div className="row"><span>Upstream bank</span><span className="mono">{st.config.upstream}</span></div>
          <div className="row"><span>Bank level</span><span>L{st.bankConfig.level}</span></div>
          <div className="row"><span>Oscar's account</span><span className="mono">{st.config.oscarAccount}</span></div>
        </div>

        <h2>Attacks</h2>
        {st.rules.map((r) => (
          <button key={r.id} className={`rule ${r.enabled ? 'on' : ''}`} onClick={() => toggle(r)}>
            <div className="body">
              <div className="label">{r.label}</div>
              <div className="ref">{r.ref}</div>
            </div>
            <span className={`switch ${r.enabled ? 'on' : ''}`} />
          </button>
        ))}

        <h2>Attack parameters</h2>
        <Config cfg={st.config} onSave={refresh} />

        <h2>Log</h2>
        <button className="btn-sm" onClick={async () => { await oscarApi.post('clear'); refresh(); }}>
          Clear intercept log
        </button>
      </div>

      {/* ─── Middle: intercept log ─── */}
      <div className="col main">
        <div className="main-head">
          <h1>Intercept log</h1>
          <Pill tone="bad">{st.rules.filter((r) => r.enabled).length} active</Pill>
          <span className="hint" style={{ marginLeft: 'auto' }}>{events.length} messages</span>
        </div>
        <p className="hint">Every request and response relayed to the bank. Rows an attack rewrote are marked, with before → after.</p>
        <LogView events={events} />
      </div>

      {/* ─── Right: loot + workbench ─── */}
      <div className="col">
        <h2>Loot</h2>
        <Loot a={st.artifacts} />

        <h2>Cryptanalysis workbench</h2>
        <Workbench artifacts={st.artifacts} bankConfig={st.bankConfig} />

        <h2>Replay</h2>
        <Replay level={st.bankConfig.level} />
      </div>
    </div>
  );
}

function Config({ cfg, onSave }: { cfg: OscarState['config']; onSave: () => void }) {
  const [amt, setAmt] = useState(cfg.modifyAmountTo);
  const [delay, setDelay] = useState(String(cfg.delayMs));
  const [acct, setAcct] = useState(cfg.oscarAccount);
  const save = async (patch: Record<string, unknown>) => {
    await oscarApi.post('config', patch);
    onSave();
  };
  return (
    <div>
      <div className="ctl">
        <span>Amount →</span>
        <input className="mono" value={amt} onChange={(e) => setAmt(e.target.value)} onBlur={() => save({ modifyAmountTo: amt })} />
      </div>
      <div className="ctl">
        <span>Redirect to</span>
        <input className="mono" value={acct} onChange={(e) => setAcct(e.target.value)} onBlur={() => save({ oscarAccount: acct })} />
      </div>
      <div className="ctl">
        <span>Delay (ms)</span>
        <input className="mono" type="number" value={delay} onChange={(e) => setDelay(e.target.value)} onBlur={() => save({ delayMs: Number(delay) })} />
      </div>
    </div>
  );
}

function LogView({ events }: { events: OscarEvent[] }) {
  const ref = useRef<HTMLDivElement>(null);
  const [stick, setStick] = useState(true);
  useEffect(() => {
    if (stick && ref.current) ref.current.scrollTop = ref.current.scrollHeight;
  }, [events, stick]);
  return (
    <div
      className="log"
      ref={ref}
      style={{ overflowY: 'auto', maxHeight: 'calc(100dvh - 150px)' }}
      onScroll={(e) => {
        const el = e.currentTarget;
        setStick(el.scrollHeight - el.scrollTop - el.clientHeight < 80);
      }}
    >
      {events.map((e) => {
        const fired = e.fired && e.fired.length > 0;
        return (
          <div key={e.id} className={`ie ${fired ? 'fired' : e.direction}`}>
            <div className="top">
              <span className="dir">{e.direction}</span>
              <span className="path">{e.path}</span>
              <span>L{e.level}</span>
              <span className="t">{new Date(e.t).toLocaleTimeString()}</span>
            </div>
            <div className="summary">{e.summary}</div>
            {fired && (
              <div className="tags">
                {e.fired.map((f) => (
                  <span key={f} className="tag">{f}</span>
                ))}
              </div>
            )}
            {fired && (e.before !== undefined || e.after !== undefined) && (
              <div className="diff">
                <div className="before">
                  <div className="lab">before</div>
                  <pre>{fmt(e.before)}</pre>
                </div>
                <div className="after">
                  <div className="lab">after (tampered)</div>
                  <pre>{fmt(e.after)}</pre>
                </div>
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
}
function fmt(v: unknown): string {
  if (v == null) return '—';
  if (typeof v === 'string') return v;
  try { return JSON.stringify(v, null, 1); } catch { return String(v); }
}

function Loot({ a }: { a: Artifacts }) {
  const pins = a.capturedPasscodes ?? [];
  const mitm = Object.values(a.mitm ?? {});
  const nothing = !pins.length && !mitm.length && !a.ecbBlock3 && !a.capturedDh && !a.capturedVigenere && !a.capturedLcgToken;
  return (
    <div className="card loot">
      {nothing && <div className="empty">No loot yet. Enable an attack and drive the phone.</div>}
      {pins.map((p, i) => (
        <div key={i}>
          <span className="k">passcode </span>
          <span className="steal">{p.passcode}</span>
          <span className="k"> ({p.user}, L{p.level})</span>
        </div>
      ))}
      {mitm.map((m) => (
        <div key={m.sid} style={{ marginTop: 6 }}>
          <div><span className="k">MITM </span><span className="v">{m.sid}</span> <span className="k">({m.group})</span></div>
          <div><span className="k">kAO </span><span className="v">{short(m.kAOFingerprint, 14)}</span></div>
          <div><span className="k">kBO </span><span className="steal">{short(m.kBOFingerprint, 14)}</span> <span className="k">← keys differ</span></div>
          {m.redirectedTransfers > 0 && <div><span className="steal">↳ {m.redirectedTransfers} transfer(s) redirected</span></div>}
        </div>
      ))}
      {a.ecbBlock3 && (
        <div style={{ marginTop: 6 }}>
          <span className="k">ECB block ({a.ecbBlock3.alg}) </span>
          <span className="v">{short(a.ecbBlock3.blockHex, 18)}</span>
        </div>
      )}
      {a.capturedDh && (
        <div style={{ marginTop: 6 }}>
          <span className="k">DH {a.capturedDh.group}: YA=</span>
          <span className="v">{short(a.capturedDh.YA, 14)}</span>
        </div>
      )}
      {a.capturedVigenere && (
        <div style={{ marginTop: 6 }}><span className="k">Vigenère ct </span><span className="v">{short(a.capturedVigenere.ct, 18)}</span></div>
      )}
      {a.capturedLcgToken && (
        <div style={{ marginTop: 6 }}><span className="k">LCG token </span><span className="v">{short(a.capturedLcgToken, 16)}</span></div>
      )}
    </div>
  );
}

function Workbench({ artifacts, bankConfig }: { artifacts: Artifacts; bankConfig: BankConfig }) {
  const [out, setOut] = useState<Record<string, string>>({});
  const run = async (kind: string, body: Record<string, unknown> = {}) => {
    setOut((o) => ({ ...o, [kind]: 'running…' }));
    try {
      const r = (await oscarApi.post('analyze', { kind, ...body })) as Record<string, unknown>;
      setOut((o) => ({ ...o, [kind]: JSON.stringify(r, null, 1) }));
    } catch (e) {
      setOut((o) => ({ ...o, [kind]: 'error: ' + String(e) }));
    }
  };
  return (
    <div className="card">
      <button className="btn-sm go" onClick={() => run('crack-dlp')}>
        Crack DH discrete log (BSGS / Pohlig–Hellman)
      </button>
      {out['crack-dlp'] && <div className="result ok">{out['crack-dlp']}</div>}

      <button className="btn-sm go" style={{ marginTop: 10 }} onClick={() => run('des-brute')}>
        Brute-force the DES key (known plaintext)
      </button>
      {out['des-brute'] && <div className="result ok">{out['des-brute']}</div>}

      <button className="btn-sm go" style={{ marginTop: 10 }} onClick={() => run('vigenere')}>
        Break Vigenère (crib + app key)
      </button>
      {out['vigenere'] && <div className="result ok">{out['vigenere']}</div>}

      {artifacts.capturedLcgToken && (
        <>
          <button className="btn-sm go" style={{ marginTop: 10 }} onClick={() => run('lcg-next', { token: artifacts.capturedLcgToken })}>
            Predict next LCG session token
          </button>
          {out['lcg-next'] && <div className="result ok">{out['lcg-next']}</div>}
        </>
      )}

      <FactorTool onRun={(n) => run('factor', { n })} out={out['factor']} />
      <p className="hint" style={{ marginTop: 8 }}>
        Targets default to the last captured handshake (L{bankConfig.level}).
      </p>
    </div>
  );
}
function FactorTool({ onRun, out }: { onRun: (n: string) => void; out?: string }) {
  const [n, setN] = useState('');
  return (
    <div style={{ marginTop: 10 }}>
      <div className="ctl" style={{ padding: 0 }}>
        <span>Factor n (hex)</span>
        <input className="mono" value={n} onChange={(e) => setN(e.target.value)} placeholder="RSA modulus" />
      </div>
      <button className="btn-sm go" style={{ marginTop: 6 }} disabled={!n} onClick={() => onRun(n)}>
        Pollard-ρ factor
      </button>
      {out && <div className="result ok">{out}</div>}
    </div>
  );
}

function Replay({ level }: { level: number }) {
  const [body, setBody] = useState('');
  const [lvl, setLvl] = useState(level);
  const [out, setOut] = useState('');
  useEffect(() => setLvl(level), [level]);
  const send = async () => {
    setOut('sending…');
    try {
      const parsed = JSON.parse(body);
      const r = await oscarApi.post('replay', { level: lvl, body: parsed });
      setOut(JSON.stringify(r, null, 1));
    } catch (e) {
      setOut('error: ' + String(e));
    }
  };
  return (
    <div className="card">
      <p className="hint">Paste a request copied from Wireshark and resend it — the replay-defence demo.</p>
      <div className="ctl" style={{ padding: '4px 0' }}>
        <span>Level</span>
        <input className="mono" type="number" min={0} max={7} value={lvl} onChange={(e) => setLvl(Number(e.target.value))} />
      </div>
      <textarea value={body} onChange={(e) => setBody(e.target.value)} placeholder='{"lvl":4,"ct":"…","mac":"…",…}' />
      <button className="btn-sm go" style={{ marginTop: 8 }} disabled={!body} onClick={send}>
        Replay to bank
      </button>
      {out && <div className="result">{out}</div>}
    </div>
  );
}
