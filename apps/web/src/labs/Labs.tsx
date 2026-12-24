import { useEffect, useState } from 'react';
import {
  aes, des, tripleDes, Lcg, secureToken,
  modPow, rsaKeygen, rsaFromPrimes, rsaTextbookEncrypt, rsaTextbookDecrypt, rsaTextbookSign, rsaTextbookVerify,
  rsaVerifyPkcs1, truncatedSha256, md5, scryptHash,
  toHex, fromHex, randomBytes, bytesToBig, bigToBytes, type SqMulStep,
  analysis,
} from '@mydos/cryptolab';
import { Logo } from '../shared/ui.tsx';

/* A lab is a titled section with a run button and a result area. */
type RunState<T> = { status: 'idle' | 'running' | 'done'; result?: T };
function useRun<T>() {
  const [s, setS] = useState<RunState<T>>({ status: 'idle' });
  const run = (fn: () => T) => {
    setS({ status: 'running' });
    // let the "running…" paint before a synchronous compute
    setTimeout(() => setS({ status: 'done', result: fn() }), 20);
  };
  return [s, run] as const;
}

const LABS = [
  { id: 'kdc', title: 'KDC · Needham–Schroeder', ref: '[KD s32–38]' },
  { id: 'rsa', title: 'RSA', ref: '[C2 s17, P §11]' },
  { id: 'birthday', title: 'Birthday attack', ref: '[C2 s43, P §11.4]' },
  { id: 'passwords', title: 'Password storage', ref: '[P §12]' },
  { id: 'rng', title: 'Weak RNG (LCG)', ref: '[P §2.2]' },
  { id: 'traffic', title: 'Traffic analysis', ref: '[I s18, s26]' },
  { id: 'workbench', title: 'Workbench', ref: '[C1 s52, P §5.3]' },
] as const;
type LabId = (typeof LABS)[number]['id'];

export default function Labs() {
  const [tab, setTab] = useState<LabId>('kdc');
  return (
    <div className="labs">
      <nav className="nav">
        <div className="brand">
          <Logo size={28} />
          <div>
            <b>MyDos Labs</b>
            <div className="muted">crypto, from the notes</div>
          </div>
        </div>
        {LABS.map((l) => (
          <button key={l.id} className={tab === l.id ? 'on' : ''} onClick={() => setTab(l.id)}>
            {l.title}
            <span className="r">{l.ref}</span>
          </button>
        ))}
      </nav>
      <div className="content">
        {tab === 'kdc' && <KdcLab />}
        {tab === 'rsa' && <RsaLab />}
        {tab === 'birthday' && <BirthdayLab />}
        {tab === 'passwords' && <PasswordLab />}
        {tab === 'rng' && <RngLab />}
        {tab === 'traffic' && <TrafficLab />}
        {tab === 'workbench' && <Workbench />}
      </div>
    </div>
  );
}

/* ─────────────── KDC / Needham–Schroeder (server-driven) ─────────────── */
interface KdcCheck { name: string; ok: boolean; detail?: string; ref?: string }
interface KdcMsg { n: number; from: string; to: string; notation: string; ref?: string; values?: Record<string, string>; checks?: KdcCheck[] }
interface KdcVariantInfo { variant: string; title: string; ref: string; summary?: string; resistsReplay: boolean }
interface KdcRun { ok: boolean; variant: string; from: string; to: string; sessionKey: string; note: string; noteReceived: string; noteOk: boolean; nonceHandshakeOk: boolean; transcript: KdcMsg[] }
interface KdcReplay { ok: boolean; variant: string; accepted: boolean; vulnerable: boolean; reason: string; transcript: KdcMsg[] }

function KdcLab() {
  const [variants, setVariants] = useState<KdcVariantInfo[]>([]);
  const [variant, setVariant] = useState('NS78');
  const [run, setRun] = useState<KdcRun | null>(null);
  const [replay, setReplay] = useState<KdcReplay | null>(null);
  const [busy, setBusy] = useState('');

  useEffect(() => {
    fetch('/api/kdc/variants').then((r) => r.json()).then((d: { variants: KdcVariantInfo[] }) => setVariants(d.variants)).catch(() => {});
  }, []);

  const info = variants.find((v) => v.variant === variant);
  const doRun = async () => {
    setBusy('run'); setReplay(null);
    try { setRun(await (await fetch('/api/kdc/run', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ variant }) })).json()); }
    finally { setBusy(''); }
  };
  const doReplay = async () => {
    setBusy('replay');
    try { setReplay(await (await fetch('/api/kdc/replay', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ variant }) })).json()); }
    finally { setBusy(''); }
  };

  return (
    <>
      <h1>KDC · Needham–Schroeder key distribution</h1>
      <p className="sub">Alice's iPhone and Bob's iPad have no shared key. Each shares a long-term key only with the trusted KDC, which mints a fresh session key K<sub>s</sub> so Alice can send Bob an end-to-end encrypted note — relayed through the bank. Then the classic flaw: if an old K<sub>s</sub> leaks, Oscar replays message 3 (Denning–Sacco).</p>
      <div className="ref">[KD s32–38, P p.179] — needs a running bank server</div>

      <div className="lab-card">
        <h3>Choose a protocol</h3>
        <label>variant
          <select value={variant} onChange={(e) => { setVariant(e.target.value); setRun(null); setReplay(null); }}>
            {variants.map((v) => <option key={v.variant} value={v.variant}>{v.title}</option>)}
          </select>
        </label>
        {info && <p>{info.summary ?? ''} <span className="mono" style={{ color: info.resistsReplay ? 'var(--green-400)' : 'var(--red)' }}>{info.resistsReplay ? 'resists replay' : 'vulnerable to replay'}</span></p>}
        <button className="btn" disabled={!!busy} onClick={doRun}>{busy === 'run' ? 'running…' : 'Run key establishment + note'}</button>
        <button className="btn ghost" disabled={!!busy} onClick={doReplay}>{busy === 'replay' ? 'replaying…' : 'Run Denning–Sacco replay'}</button>
        {variants.length === 0 && <div className="out"><span className="bad">Can't reach the KDC. Start the bank (pnpm server) and open this page from it (http://&lt;host&gt;:8080/labs.html).</span></div>}
      </div>

      {run && (
        <div className="lab-card">
          <h3>{run.variant} — transcript</h3>
          <KdcTranscript rows={run.transcript} />
          <table className="kv" style={{ marginTop: 10 }}><tbody>
            <tr><td>session key Ks</td><td className="hl">{run.sessionKey}</td></tr>
            <tr><td>nonce handshake</td><td className={run.nonceHandshakeOk ? 'good' : 'bad'}>{run.nonceHandshakeOk ? '✓ mutual key confirmation' : '✗'}</td></tr>
            <tr><td>Bob decrypts the note</td><td className={run.noteOk ? 'good' : 'bad'}>{run.noteOk ? '✓ "' + run.noteReceived + '"' : '✗'}</td></tr>
          </tbody></table>
        </div>
      )}

      {replay && (
        <div className="lab-card">
          <h3>Denning–Sacco replay on {replay.variant}</h3>
          <div className="out" style={{ marginTop: 0 }}>
            <span className={replay.vulnerable ? 'bad' : 'good'}>{replay.vulnerable ? '✗ VULNERABLE — Bob accepted the stale ticket' : '✓ RESISTS — Bob rejected the replay'}</span>
            <div className="k" style={{ marginTop: 6 }}>{replay.reason}</div>
          </div>
          <KdcTranscript rows={replay.transcript} />
        </div>
      )}
    </>
  );
}
function KdcTranscript({ rows }: { rows: KdcMsg[] }) {
  return (
    <div className="tracebox" style={{ maxHeight: 360 }}>
      {rows.map((m, i) => (
        <div key={i} style={{ padding: '6px 0', borderBottom: '1px solid var(--line-soft)' }}>
          <div>
            <span className="hl">{m.n ? `msg ${m.n}` : 'note'}</span>{' '}
            <span className="k">{m.from}→{m.to}</span>{'  '}
            <span className="mono">{m.notation}</span>{' '}
            {m.ref && <span className="k">{m.ref}</span>}
          </div>
          {m.values && <div className="k mono" style={{ fontSize: 11 }}>{Object.entries(m.values).map(([k, v]) => `${k}=${v}`).join('  ')}</div>}
          {m.checks?.map((c, j) => (
            <div key={j} className={c.ok ? 'good' : 'bad'} style={{ fontSize: 11 }}>{c.ok ? '✓' : '✗'} {c.name}{c.detail ? ` — ${c.detail}` : ''}</div>
          ))}
        </div>
      ))}
    </div>
  );
}

/* ─────────────────────────── RSA ─────────────────────────── */
function RsaLab() {
  const [ex, setEx] = useState('3,11,3,4');
  const [exOut, runEx] = useRun<{ n: bigint; phi: bigint; d: bigint; c: bigint; m2: bigint; trace: SqMulStep[] }>();
  const [mal, runMal] = useRun<{ m: bigint; c: bigint; cPrime: bigint; mPrime: bigint; n: bigint }>();
  const [forge, runForge] = useRun<{ x: bigint; y: bigint; textbookOk: boolean; pkcs1Ok: boolean }>();
  const [factor, runFactor] = useRun<{ n: bigint; p: bigint | null; q: bigint | null; ms: number; bits: number }>();

  return (
    <>
      <h1>RSA</h1>
      <p className="sub">Textbook RSA exactly as in the notes, then why "textbook" is not enough: malleability and existential forgery, and how a small modulus factors.</p>
      <div className="ref">[C2 s17–20, P §11.3–11.5]</div>

      <div className="lab-card">
        <h3>Textbook encrypt / decrypt with a square-and-multiply trace</h3>
        <p>Enter <span className="mono">p, q, e, m</span> (small, like the lecture's 3, 11, 3, 4 or 17, 11, 7, 88). We build the key, encrypt m, and show every square-and-multiply step of m<sup>e</sup> mod n.</p>
        <label>p,q,e,m <input type="text" value={ex} onChange={(e) => setEx(e.target.value)} style={{ width: 160 }} /></label>
        <button className="btn" onClick={() => runEx(() => {
          const [p, q, e, m] = ex.split(',').map((x) => BigInt(x.trim()));
          const priv = rsaFromPrimes(p, q, e);
          const trace: SqMulStep[] = [];
          const c = modPow(m, e, priv.n, trace);
          const m2 = rsaTextbookDecrypt(priv, c);
          return { n: priv.n, phi: (p - 1n) * (q - 1n), d: priv.d, c, m2, trace };
        })}>Run</button>
        {exOut.status !== 'idle' && (
          <div className="out">
            {exOut.status === 'running' ? 'computing…' : exOut.result && (() => {
              const r = exOut.result;
              const [p, q, e, m] = ex.split(',').map((x) => BigInt(x.trim()));
              return (
                <>
                  <table className="kv"><tbody>
                    <tr><td>n = p·q</td><td>{String(r.n)}</td></tr>
                    <tr><td>φ(n) = (p-1)(q-1)</td><td>{String(r.phi)}</td></tr>
                    <tr><td>public (e, n)</td><td>({String(e)}, {String(r.n)})</td></tr>
                    <tr><td>private d = e⁻¹ mod φ</td><td className="hl">{String(r.d)}</td></tr>
                    <tr><td>c = m^e mod n</td><td className="hl">{String(m)}^{String(e)} mod {String(r.n)} = {String(r.c)}</td></tr>
                    <tr><td>decrypt c^d mod n</td><td className={r.m2 === m ? 'good' : 'bad'}>{String(r.m2)} {r.m2 === m ? '✓ = m' : '✗'}</td></tr>
                  </tbody></table>
                  <div className="k" style={{ marginTop: 10 }}>square-and-multiply of m^e mod n (MSB→LSB):</div>
                  <div className="tracebox">
                    {r.trace.map((s, i) => (
                      <div key={i}>bit {s.bit} · {s.op === 'SQ+MUL' ? 'square then multiply' : 'square'} → {String(s.value)}</div>
                    ))}
                  </div>
                </>
              );
            })()}
          </div>
        )}
      </div>

      <div className="lab-card">
        <h3>Malleability — double the amount without the key</h3>
        <p>Textbook RSA is multiplicatively homomorphic: c·s<sup>e</sup> decrypts to m·s. Oscar doubles an encrypted "100 EC" to "200 EC" knowing only the public key.</p>
        <button className="btn" onClick={() => runMal(() => {
          const priv = rsaFromPrimes(10007n, 10009n, 65537n);
          const m = 100n;
          const c = rsaTextbookEncrypt(priv, m);
          const cPrime = analysis.rsaMalleate(c, 2n, priv.e, priv.n); // ×2
          const mPrime = rsaTextbookDecrypt(priv, cPrime);
          return { m, c, cPrime, mPrime, n: priv.n };
        })}>Run the ×2 attack</button>
        {mal.status !== 'idle' && (
          <div className="out">{mal.status === 'running' ? 'computing…' : mal.result && (
            <table className="kv"><tbody>
              <tr><td>honest m</td><td>{String(mal.result.m)} EC</td></tr>
              <tr><td>c = E(m)</td><td>{String(mal.result.c)}</td></tr>
              <tr><td>c' = c·2^e mod n</td><td className="hl">{String(mal.result.cPrime)}</td></tr>
              <tr><td>bank decrypts c'</td><td className="bad">{String(mal.result.mPrime)} EC ← doubled, no key needed</td></tr>
              <tr><td>fix</td><td className="good">structured padding (PKCS#1 / OAEP) breaks the homomorphism</td></tr>
            </tbody></table>
          )}</div>
        )}
      </div>

      <div className="lab-card">
        <h3>Existential forgery (and the formatting fix)</h3>
        <p>Pick any signature y first, then x = y<sup>e</sup> mod n is a "message" whose signature is y. Textbook verify accepts it; PKCS#1 verify rejects it because x isn't a valid padded hash.</p>
        <button className="btn" onClick={() => runForge(() => {
          // A realistic 512-bit key: PKCS#1 needs room for a padded SHA-256 digest.
          const priv = rsaKeygen(512);
          const nBytes = Math.ceil(priv.n.toString(2).length / 8);
          const y = (bytesToBig(randomBytes(nBytes)) % (priv.n - 2n)) + 1n;
          const { x } = analysis.rsaExistentialForgery(priv.e, priv.n, y);
          const textbookOk = rsaTextbookVerify(priv, x, y);
          // Treat x as the "message": PKCS#1 verify of (x-bytes, y-bytes) must reject the forgery.
          const pkcs1Ok = rsaVerifyPkcs1(priv, bigToBytes(x, nBytes), bigToBytes(y, nBytes));
          return { x, y, textbookOk, pkcs1Ok };
        })}>Forge a signature</button>
        {forge.status !== 'idle' && (
          <div className="out">{forge.status === 'running' ? 'computing…' : forge.result && (
            <table className="kv"><tbody>
              <tr><td>chosen y (signature)</td><td>{String(forge.result.y)}</td></tr>
              <tr><td>x = y^e mod n (message)</td><td>{String(forge.result.x)}</td></tr>
              <tr><td>textbook verify(x, y)</td><td className={forge.result.textbookOk ? 'bad' : 'good'}>{forge.result.textbookOk ? 'ACCEPTS ✗ (forged!)' : 'rejects'}</td></tr>
              <tr><td>PKCS#1 verify(x, y)</td><td className={forge.result.pkcs1Ok ? 'bad' : 'good'}>{forge.result.pkcs1Ok ? 'accepts' : 'rejects ✓ (formatting defeats the forgery)'}</td></tr>
            </tbody></table>
          )}</div>
        )}
      </div>

      <div className="lab-card">
        <h3>Factor a weak modulus (Pollard-ρ)</h3>
        <p>RSA rests on factoring being hard — but only for big n. A 64-bit modulus falls in milliseconds.</p>
        <button className="btn" onClick={() => runFactor(() => {
          // two ~32-bit primes → ~64-bit n
          const a = BigInt('0x' + toHex(randomBytes(4))) | 1n;
          const p = nextPrime(a), q = nextPrime(a ^ 0x9e3779b1n | 1n);
          const n = p * q;
          const t0 = performance.now();
          const f = analysis.pollardRho(n);
          return { n, p: f, q: f ? n / f : null, ms: performance.now() - t0, bits: n.toString(2).length };
        })}>Factor a 64-bit n</button>
        {factor.status !== 'idle' && (
          <div className="out">{factor.status === 'running' ? 'factoring…' : factor.result && (
            <table className="kv"><tbody>
              <tr><td>n ({factor.result.bits} bits)</td><td>{String(factor.result.n)}</td></tr>
              <tr><td>p</td><td className="hl">{String(factor.result.p)}</td></tr>
              <tr><td>q</td><td className="hl">{String(factor.result.q)}</td></tr>
              <tr><td>time</td><td className="good">{factor.result.ms.toFixed(1)} ms — a 2048-bit n would take longer than the age of the universe</td></tr>
            </tbody></table>
          )}</div>
        )}
      </div>
    </>
  );
}

/* ───────────────────────── Birthday ───────────────────────── */
function BirthdayLab() {
  const [bits, setBits] = useState(32);
  const [st, run] = useRun<{ harmless: string; fraudulent: string; digestHex: string; tries: number; ms: number; bits: number } | null>();
  // cosmetic whitespace suffix encodes i in space/tab, so variants stay readable
  const suffix = (i: number) => { let s = ''; for (let k = 0; k < 20; k++) s += (i >> k) & 1 ? '\t' : ' '; return s; };
  return (
    <>
      <h1>Birthday attack on a short hash</h1>
      <p className="sub">Alice is willing to sign "Pay Alice 10 EC". Oscar prepares 2<sup>n/2</sup> cosmetic variants of that and of "Pay Oscar 10,000,000 EC" until two collide under an n-bit hash — then gets Alice to sign the harmless one and swaps in the fraudulent one with the same hash.</p>
      <div className="ref">[C2 s43–45, P §11.4] — work is ~2^(n/2), not 2^n</div>
      <div className="lab-card">
        <h3>Find a collision</h3>
        <label>hash size
          <select value={bits} onChange={(e) => setBits(Number(e.target.value))}>
            <option value={24}>24-bit (fast)</option>
            <option value={32}>32-bit</option>
            <option value={40}>40-bit (slower)</option>
          </select>
        </label>
        <button className="btn" onClick={() => run(() => {
          const h = truncatedSha256(bits);
          const t0 = performance.now();
          const r = analysis.birthdayCollision(h, (i) => 'Pay Alice 10 EC' + suffix(i), (i) => 'Pay Oscar 10,000,000 EC' + suffix(i), 1 << 22);
          return r ? { ...r, ms: performance.now() - t0, bits } : null;
        })}>Collide</button>
        {st.status !== 'idle' && (
          <div className="out">{st.status === 'running' ? 'searching…' : st.result ? (
            <>
              <div><span className="k">tries:</span> <span className="hl">{st.result.tries.toLocaleString()}</span> <span className="k">(~2^{(Math.log2(st.result.tries)).toFixed(1)}, expected ~2^{st.result.bits / 2})</span> · {st.result.ms.toFixed(0)} ms</div>
              <div style={{ marginTop: 8 }}><span className="k">both hash to</span> <span className="hl">{st.result.digestHex}</span></div>
              <div className="good" style={{ marginTop: 8 }}>harmless  : "Pay Alice 10 EC"{visibleWs(st.result.harmless)}</div>
              <div className="bad">fraudulent: "Pay Oscar 10,000,000 EC"{visibleWs(st.result.fraudulent)}</div>
              <div className="k" style={{ marginTop: 8 }}>Alice signs the first; the signature is equally valid on the second. Full SHA-256 (2^128 work) makes this infeasible.</div>
            </>
          ) : <span className="bad">no collision within the limit — raise the hash size cautiously</span>}</div>
        )}
      </div>
    </>
  );
}
const visibleWs = (s: string) => ' [+' + (s.length - s.trimEnd().length) + ' trailing ws]';

/* ──────────────────────── Passwords ──────────────────────── */
function PasswordLab() {
  const [st, run] = useRun<{ rows: { user: string; scheme: string; stored: string; cracked: string | null; ms: number }[] }>();
  const DICT = ['123456', 'password', 'qwerty', 'letmein', 'trustno1', 'hunter2', 'dragon', 'monkey', 'master', 'sunshine', 'mydos2024', 'trillions'];
  const USERS: { user: string; pw: string }[] = [
    { user: 'alice', pw: 'hunter2' },
    { user: 'bob', pw: 'trillions' },
    { user: 'carol', pw: 'Zx9#qL7!vP2@' }, // not in the dictionary
  ];
  return (
    <>
      <h1>Password storage &amp; dictionary cracking</h1>
      <p className="sub">The same three passwords stored three ways. A leaked database is cracked against a small dictionary — instantly for plaintext and unsalted MD5, and far too slowly for salted scrypt.</p>
      <div className="ref">[P §12] — salt + a slow KDF is the point</div>
      <div className="lab-card">
        <h3>Leak the DB, then crack it</h3>
        <button className="btn" onClick={() => run(() => {
          const rows: { user: string; scheme: string; stored: string; cracked: string | null; ms: number }[] = [];
          const enc = (s: string) => new TextEncoder().encode(s);
          for (const u of USERS) {
            // plaintext
            rows.push({ user: u.user, scheme: 'plaintext', stored: u.pw, cracked: u.pw, ms: 0 });
            // unsalted MD5
            const md = toHex(md5(enc(u.pw)));
            let t0 = performance.now();
            let hit: string | null = null;
            for (const w of DICT) if (toHex(md5(enc(w))) === md) { hit = w; break; }
            rows.push({ user: u.user, scheme: 'unsalted MD5', stored: md.slice(0, 24) + '…', cracked: hit, ms: performance.now() - t0 });
            // salted scrypt
            const salt = randomBytes(16);
            const sc = toHex(scryptHash(u.pw, salt));
            t0 = performance.now();
            hit = null;
            for (const w of DICT) if (toHex(scryptHash(w, salt)) === sc) { hit = w; break; }
            rows.push({ user: u.user, scheme: 'salted scrypt', stored: sc.slice(0, 24) + '…', cracked: hit, ms: performance.now() - t0 });
          }
          return { rows };
        })}>Run the crack</button>
        {st.status !== 'idle' && (
          <div className="out">{st.status === 'running' ? 'hashing…' : st.result && (
            <table className="kv"><tbody>
              <tr><td>user</td><td>scheme</td><td>stored</td><td>cracked</td><td>time</td></tr>
              {st.result.rows.map((r, i) => (
                <tr key={i}>
                  <td>{r.user}</td><td>{r.scheme}</td><td>{r.stored}</td>
                  <td className={r.cracked ? 'bad' : 'good'}>{r.cracked ?? 'not in dict ✓'}</td>
                  <td className="k">{r.ms.toFixed(1)} ms{r.scheme === 'salted scrypt' ? ' /word' : ''}</td>
                </tr>
              ))}
            </tbody></table>
          )}</div>
        )}
      </div>
    </>
  );
}

/* ─────────────────────────── RNG ─────────────────────────── */
function RngLab() {
  const [st, run] = useRun<{ lcg: string[]; predicted: string; actual: string; match: boolean; secure: string[] }>();
  return (
    <>
      <h1>Weak session tokens (LCG vs CSPRNG)</h1>
      <p className="sub">A linear congruential generator is fast and looks random, but every output follows from the last. Observe one session token and you can compute the next — hijacking the next session. A CSPRNG gives nothing away.</p>
      <div className="ref">[P §2.2.1] — z(i+1) = a·z(i) + b mod m</div>
      <div className="lab-card">
        <h3>Predict the next token</h3>
        <button className="btn" onClick={() => run(() => {
          const g = new Lcg(Date.now() & 0xffff);
          const lcg = [g.token(), g.token(), g.token()];
          const observed = lcg[lcg.length - 1];
          const predicted = analysis.lcgPredictNextToken(observed);
          const actual = g.token();
          const secure = [secureToken(16), secureToken(16)];
          return { lcg, predicted, actual, match: predicted === actual, secure };
        })}>Observe &amp; predict</button>
        {st.status !== 'idle' && (
          <div className="out">{st.status === 'running' ? '…' : st.result && (
            <>
              <div className="k">observed LCG tokens:</div>
              {st.result.lcg.map((t, i) => <div key={i} className="mono">{t}</div>)}
              <div style={{ marginTop: 10 }}><span className="k">predicted next:</span> <span className="hl">{st.result.predicted}</span></div>
              <div><span className="k">actual next&nbsp;&nbsp;&nbsp;:</span> <span className="mono">{st.result.actual}</span></div>
              <div className={st.result.match ? 'good' : 'bad'}>{st.result.match ? '✓ exact match — the next session is predictable' : 'mismatch'}</div>
              <div className="k" style={{ marginTop: 10 }}>CSPRNG tokens (no predictable relation):</div>
              {st.result.secure.map((t, i) => <div key={i} className="mono good">{t}</div>)}
            </>
          )}</div>
        )}
      </div>
    </>
  );
}

/* ─────────────────────── Traffic analysis ─────────────────── */
function TrafficLab() {
  const [pad, setPad] = useState(false);
  const [st, run] = useRun<{ rows: { op: string; bytes: number }[]; padded: boolean }>();
  const ops: { op: string; json: string }[] = [
    { op: 'login', json: '{"op":"login","user":"alice","passcode":"424242"}' },
    { op: 'balance', json: '{"op":"balance"}' },
    { op: 'history', json: '{"op":"history"}' },
    { op: 'transfer', json: '{"op":"transfer","to":"MYD-1002","amt":"500.00","memo":"rent"}' },
  ];
  return (
    <>
      <h1>Traffic analysis — length leaks the operation</h1>
      <p className="sub">Even fully encrypted, a message's <em>length</em> betrays what it is: a balance check is short, a transfer is long. Padding every message to a fixed size hides the operation.</p>
      <div className="ref">[I s18, s26] — confidentiality ≠ hiding metadata</div>
      <div className="lab-card">
        <h3>Ciphertext length per operation</h3>
        <label><input type="checkbox" checked={pad} onChange={(e) => setPad(e.target.checked)} /> pad to a fixed 256-byte envelope</label>
        <button className="btn" onClick={() => run(() => {
          const k = aes(randomBytes(16));
          const enc = new TextEncoder();
          const rows = ops.map(({ op, json }) => {
            let data = enc.encode(json);
            if (pad) { const p = new Uint8Array(256); p.set(data.subarray(0, 256)); data = p; }
            // AES-CBC with PKCS#7 → ciphertext length
            const padded = pkcs7(data, 16);
            let ct = 0; for (let i = 0; i < padded.length; i += 16) { k.encryptBlock(padded.subarray(i, i + 16)); ct += 16; }
            return { op, bytes: ct };
          });
          return { rows, padded: pad };
        })}>Measure</button>
        {st.status !== 'idle' && (
          <div className="out">{st.status === 'running' ? '…' : st.result && (() => {
            const max = Math.max(...st.result.rows.map((r) => r.bytes));
            return (
              <>
                {st.result.rows.map((r) => (
                  <div className="barrow" key={r.op}>
                    <span>{r.op}</span>
                    <span className="bar" style={{ width: `${(r.bytes / max) * 100}%` }} />
                    <span className="mono">{r.bytes} B</span>
                  </div>
                ))}
                <div className={st.result.padded ? 'good' : 'bad'} style={{ marginTop: 8 }}>
                  {st.result.padded ? '✓ all equal — the operation is hidden' : 'lengths differ — an eavesdropper reads the operation from the size alone'}
                </div>
              </>
            );
          })()}</div>
        )}
      </div>
    </>
  );
}

/* ─────────────────────────── Workbench ─────────────────────────── */
function Workbench() {
  const [mitm, runMitm] = useRun<{ bits: number; k1: string; k2: string; found1: string | null; found2: string | null; work: number; brute: number; ms: number }>();
  const [tdes, runTdes] = useRun<{ single: string; triple: string; equal: boolean }>();
  const [bench, runBench] = useRun<{ aesOps: number; rsaOps: number; ratio: number }>();
  return (
    <>
      <h1>Workbench</h1>
      <p className="sub">Three classic results you can run live.</p>
      <div className="ref">[P §5.3.1 meet-in-the-middle · C1 s52 3DES · P §6.3 speed]</div>

      <div className="lab-card">
        <h3>Meet-in-the-middle on double encryption</h3>
        <p>Double-DES looks like 2× the key bits, but a known-plaintext meet-in-the-middle attack needs only ~2·2<sup>k</sup> work, not 2<sup>2k</sup>. (Here each key has {16} unknown bits, for a quick demo.)</p>
        <button className="btn" onClick={() => runMitm(() => {
          const bits = 16;
          const base = fromHex('4d79446f73212121');
          const k1 = analysis.desKeyWithIndex(base, 0x1a2b & ((1 << bits) - 1), bits);
          const k2 = analysis.desKeyWithIndex(base, 0x3c4d & ((1 << bits) - 1), bits);
          const pt = fromHex('0011223344556677');
          const mid = des(k1).encryptBlock(pt);
          const ct = des(k2).encryptBlock(mid);
          const t0 = performance.now();
          // forward table: E_k1(pt) -> k1 index
          const table = new Map<string, number>();
          for (let i = 0; i < (1 << bits); i++) table.set(toHex(des(analysis.desKeyWithIndex(base, i, bits)).encryptBlock(pt)), i);
          // backward: D_k2(ct) lookup
          let f1: number | null = null, f2: number | null = null;
          for (let j = 0; j < (1 << bits); j++) {
            const guess = toHex(des(analysis.desKeyWithIndex(base, j, bits)).decryptBlock(ct));
            const hit = table.get(guess);
            if (hit !== undefined) { f1 = hit; f2 = j; break; }
          }
          return {
            bits, k1: toHex(k1), k2: toHex(k2),
            found1: f1 !== null ? toHex(analysis.desKeyWithIndex(base, f1, bits)) : null,
            found2: f2 !== null ? toHex(analysis.desKeyWithIndex(base, f2, bits)) : null,
            work: 2 ** bits + ((f2 ?? 0) + 1), brute: 2 ** (2 * bits), ms: performance.now() - t0,
          };
        })}>Run the attack</button>
        {mitm.status !== 'idle' && (
          <div className="out">{mitm.status === 'running' ? 'building table…' : mitm.result && (
            <table className="kv"><tbody>
              <tr><td>real k1 / k2</td><td className="mono">{mitm.result.k1} / {mitm.result.k2}</td></tr>
              <tr><td>recovered</td><td className="hl">{mitm.result.found1} / {mitm.result.found2}</td></tr>
              <tr><td>work done</td><td className="good">≈ {mitm.result.work.toLocaleString()} ops (2·2^{mitm.result.bits}) vs brute force 2^{2 * mitm.result.bits} = {mitm.result.brute.toLocaleString()}</td></tr>
              <tr><td>time</td><td>{mitm.result.ms.toFixed(0)} ms</td></tr>
            </tbody></table>
          )}</div>
        )}
      </div>

      <div className="lab-card">
        <h3>3DES with K1 = K2 = K3 collapses to single DES</h3>
        <p>EDE means E<sub>k3</sub>(D<sub>k2</sub>(E<sub>k1</sub>(x))). Set all three equal and the inner D cancels the inner E, leaving one DES — which is why 2-key 3DES exists.</p>
        <button className="btn" onClick={() => runTdes(() => {
          const k = fromHex('0123456789abcdef');
          const pt = fromHex('4d79446f73212121');
          const single = toHex(des(k).encryptBlock(pt));
          const triple = toHex(tripleDes(new Uint8Array([...k, ...k, ...k])).encryptBlock(pt));
          return { single, triple, equal: single === triple };
        })}>Compare</button>
        {tdes.status !== 'idle' && (
          <div className="out">{tdes.status === 'running' ? '…' : tdes.result && (
            <table className="kv"><tbody>
              <tr><td>DES_k(x)</td><td className="mono">{tdes.result.single}</td></tr>
              <tr><td>3DES_{'{'}k,k,k{'}'}(x)</td><td className="mono">{tdes.result.triple}</td></tr>
              <tr><td>equal?</td><td className={tdes.result.equal ? 'good' : 'bad'}>{tdes.result.equal ? '✓ identical' : '✗'}</td></tr>
            </tbody></table>
          )}</div>
        )}
      </div>

      <div className="lab-card">
        <h3>Symmetric vs. public-key speed</h3>
        <p>Why real systems use RSA/DH only to set up an AES key: the symmetric cipher is orders of magnitude faster per operation.</p>
        <button className="btn" onClick={() => runBench(() => {
          const k = aes(randomBytes(16));
          const blk = randomBytes(16);
          let t0 = performance.now(); let aesN = 0;
          while (performance.now() - t0 < 300) { for (let i = 0; i < 2000; i++) k.encryptBlock(blk); aesN += 2000; }
          const aesOps = aesN / ((performance.now() - t0) / 1000);
          const priv = rsaFromPrimes(nextPrime(BigInt('0x' + toHex(randomBytes(128)))), nextPrime(BigInt('0x' + toHex(randomBytes(128)))), 65537n);
          const m = bytesToBig(randomBytes(200)) % priv.n;
          t0 = performance.now(); let rsaN = 0;
          while (performance.now() - t0 < 400) { rsaTextbookSign(priv, m); rsaN++; }
          const rsaOps = rsaN / ((performance.now() - t0) / 1000);
          return { aesOps, rsaOps, ratio: aesOps / rsaOps };
        })}>Benchmark (≈1 s)</button>
        {bench.status !== 'idle' && (
          <div className="out">{bench.status === 'running' ? 'benchmarking…' : bench.result && (
            <>
              <div className="barrow"><span>AES-128 block</span><span className="bar" /><span className="mono good">{Math.round(bench.result.aesOps).toLocaleString()}/s</span></div>
              <div className="barrow"><span>RSA-2048 sign</span><span className="bar slow" style={{ width: `${Math.max(2, (bench.result.rsaOps / bench.result.aesOps) * 100)}%` }} /><span className="mono">{Math.round(bench.result.rsaOps).toLocaleString()}/s</span></div>
              <div className="hl" style={{ marginTop: 8 }}>symmetric is ≈ {Math.round(bench.result.ratio).toLocaleString()}× faster per op → use PK only to exchange a key</div>
            </>
          )}</div>
        )}
      </div>
    </>
  );
}

/* ─── small helpers (browser, no deps) ─── */
function pkcs7(data: Uint8Array, bs: number): Uint8Array {
  const padLen = bs - (data.length % bs); // 1..bs, always adds a full block when aligned
  const out = new Uint8Array(data.length + padLen);
  out.set(data);
  out.fill(padLen, data.length);
  return out;
}
function nextPrime(n: bigint): bigint {
  let c = n | 1n;
  while (!isProbablePrime(c)) c += 2n;
  return c;
}
function isProbablePrime(n: bigint): boolean {
  if (n < 2n) return false;
  for (const p of [2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n]) {
    if (n % p === 0n) return n === p;
  }
  let d = n - 1n, r = 0n;
  while (d % 2n === 0n) { d /= 2n; r++; }
  for (const a of [2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n]) {
    let x = modPow(a, d, n);
    if (x === 1n || x === n - 1n) continue;
    let ok = false;
    for (let i = 0n; i < r - 1n; i++) { x = (x * x) % n; if (x === n - 1n) { ok = true; break; } }
    if (!ok) return false;
  }
  return true;
}
