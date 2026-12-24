# MyDos Bank — "Managing the trillions of earth"

## Context
Homework for BBM 456 Cryptography (Hacettepe). Build a mock bank: a backend, a mobile client, and a server panel. Run it on a home LAN:
- **Mac**: server, panels, Wireshark, and its own account (browser).
- **iPhone, iPad**: one client account each.

Capture the traffic in Wireshark and present it to the class. The goal is to show the course's techniques working on real traffic, using the notes' own notation (Stallings slides + Paar notes). Then attack each technique live, to show its pros and cons and the fix the notes give.

Decisions already made:
- Client is a **web app**, served by the bank and added to the Home Screen on iOS.
- The **Mac** hosts everything.
- All UI and docs are in **English**.

Wireshark itself only observes traffic. Changing packets in flight is done by **Oscar**, the attacker in Paar's notes: a MITM proxy with a console. Wireshark then shows the altered packets and the server's reaction.

Lecture index: `[I]` intro.ppt, `[C1]` crypto1.ppt, `[C2]` crypto2.ppt, `[KD]` key-dist-auth.ppt, `[P]` Paar pdf. `sN` is a slide number, `p.N` a page.

## Architecture
A pnpm monorepo in `/home/ezel/dev/bankmock`, all TypeScript.
- The server runs on Node ≥22.18 with native type-stripping, so it needs no build step.
- The web app uses Vite + React.

On this Linux box I develop and test. On the Mac, a setup script installs and runs it.

```
packages/cryptolab/    pure TS, runs in browser + Node (readable "textbook" code, the class sees it)
  bigint.ts            modPow (square-and-multiply with step trace), egcd, modInv, Miller–Rabin, CSPRNG bigint
  dh.ts                finite-field DH; groups: toy (Z11 α=2, q=19 α=10), weak-40bit, smooth-p (Pohlig–Hellman), RFC3526 modp14
  des.ts, modes.ts     DES from scratch (FIPS test vectors), 3DES-EDE; ECB/CBC/CTR (+CFB/OFB) over any block cipher
  rsa.ts               textbook RSA (notes' examples), PKCS#1-style formatting/PSS for real signing
  hash.ts, mac.ts      SHA-256/SHA-1/MD5 (@noble/hashes), CRC32, truncated hash; own HMAC (RFC 2104, ipad 0x36/opad 0x5C)
  classical.ts, rng.ts Vigenère/shift/affine; LCG (weak) vs CSPRNG; hkdf.ts; ecdsa via @noble/curves; AES core via @noble/ciphers
  attacks/             freq-analysis+crib, des-bruteforce(reduced keyspace), ecb-splice, cbc-iv-flip, ctr-flip, ctr-reuse-xor,
                       bsgs, pohlig-hellman, pollard-rho-factor, rsa-malleate, rsa-existential-forgery, birthday, lcg-predict,
                       mitm-double-encryption, dict-crack
packages/protocol/     MyDos wire format, one codec plus state machine per security level. The client app,
                       server, Oscar and the test harness all use it, so the behaviour is the same everywhere.
apps/server/           node:http/https, node:sqlite (mydos.db), SSE live feed
  levels/L0..L7.ts     decode → verify → handle → encode, emitting a structured event at every crypto step
  ca.ts kdc.ts auth.ts ledger.ts events.ts
apps/web/              Vite multi-page: app.html (bank client), panel.html (server panel), oscar.html (attacker console)
apps/oscar/            MITM reverse proxy (HTTP 9080, TLS 9443) + rule engine + replay/forge tools + workbench API
wireshark/             mydos.lua dissector, Wireshark profile "MyDos" (colorfilters, dfilter_buttons, TLS keylog pref)
scripts/               setup-mac.sh, gen-pki.sh (OpenSSL), start.sh, capture.sh
docs/                  RUNBOOK.md, CONCEPT_MAP.md, PROTOCOL.md, SETUP.md
```

**Ports on the Mac**

| Port | Service |
|---|---|
| 8080 | Bank: app + API, HTTP |
| 8443 | Bank API over TLS 1.3 |
| 8090 | KDC |
| 3000 | Server panel (localhost) |
| 9080 / 9443 | Oscar proxy |
| 9090 | Oscar console (localhost) |

**Capture:** Wireshark on `en0` + `lo0`, because Oscar→server and the Mac's own client both go over loopback.

**Wire format**
- Requests are HTTP `POST /api/rpc` with `Content-Type: application/mydos+json` and an `X-MyDos-Level` header.
- Binary fields are hex, so the class can see block boundaries: 16 hex chars per DES block, 32 per AES block.
- Server push uses SSE and carries only a "refresh" hint.

**Crypto in Safari:** the app is loaded over plain `http://<mac-ip>:8080`, which is not a secure context, so `crypto.subtle` is unavailable. All crypto is therefore pure JS: our own code plus the audited `@noble/*` libraries. `crypto.getRandomValues` still works.

**L7 (TLS):** the app keeps its HTTP origin, so the device keeps the same storage and enrollment. Only the API base switches to `https://<mac>:8443`, allowed by CORS. The trust anchor is the "MyDos Root CA" profile installed on iOS and macOS. Node's `--tls-keylog` writes the key log Wireshark uses to decrypt.

**Accounts**
- Alice (iPhone), Bob (iPad), Carol (Mac).
- Oscar also has an ordinary customer account, which the ECB attack needs.
- Balances are in the trillions of "Earth Credits" (EC), stored as BigInt cents.

**Enrollment**
- The panel shows a QR code or PIN. That is the out-of-band "PIN entry" trust root from [KD s6].
- The device generates a P-256 key pair and receives a master key `Ka` for L4 and the KDC.
- Later it receives a device certificate from the MyDos CA.

## Security-level ladder (core of the demo)
The presenter switches levels in the server panel. The same app actions (log in, balance, send money) run at every level. Each level adds one mechanism and fixes the previous level's attack.

| L | Mechanism (notes) | Live attack by Oscar | Outcome / fix |
|---|---|---|---|
| 0 | Plain HTTP + JSON, passcode in body | Sniff with Follow HTTP Stream; change the amount in flight; LCG session token predicted | Everything visible or changeable [I s18–20] |
| 1 | Vigenère with a shared key "deceptive" [C1 s21] | Known-plaintext crib (`{"op":"`) + frequency analysis recovers the key from the capture; the key is also visible in the JS bundle (Kerckhoffs) | Large keyspace ≠ security [P p.7–10] |
| 2 | DES-ECB or AES-ECB, global app key, Paar's 5-block transfer record | **ECB splice**: Oscar sends himself 1 EC, copies his "receiver account" block into Alice's transfer [P p.70]. **DES brute force** with 2^24 unknown key bits, extrapolated to 2^56 (EFF 56 h) [P p.51] | Needs chaining **and** a MAC |
| 3 | AES-CBC / AES-CTR, IV sent in clear, no MAC | **CBC IV bit-flip** changes the receiver/amount ("let's see on board" [C1 s41]); CTR bit-flip; CTR counter reuse → P1⊕P2 [C1 s46] | Encryption ≠ integrity |
| 4 | Per-device `Ka`, HKDF → kEnc/kMac, encrypt-then-HMAC-SHA256 over iv‖ct‖seq‖ts; challenge–response login `y=f_kAB(x)` [P ch18]; replay defense selectable: none / seq / timestamp / nonce [KD s29–31] | Tamper → MAC FAIL. Replay with defense off → double debit; with each defense on → rejected. Clock-skew slider breaks timestamps. MAC swapped for CRC32 → forgery accepted [P ch12]. HMAC truncated to 16 bits → brute-forced | Pre-shared keys don't scale: n² problem [P p.178] |
| 5 | Anonymous DH (`YA=α^XA mod q`) per session → HKDF key hierarchy [KD s4]; group selectable (toy / 40-bit / smooth p−1 / modp14). Key-exchange alternatives: Merkle temp-key and RSA envelope | **Passive**: BSGS or Pohlig–Hellman on captured (p, α, YA, YB) → decrypt the whole session [P p.119]. **Active**: Paar's α^o MITM [P p.180] steals the passcode and changes the receiver; client and server key fingerprints differ. Merkle PUc substitution [KD s23] | "Anonymous DH → MITM" [C2 s30] |
| 6 | **Station-to-Station** [P p.185]: server cert (RSA-2048, MyDos CA, X.509 fields [P p.183]) + device certs (ECDSA P-256); `yB=sigB(bB,bA)`, `yA=sigA(bA,bB)`; AES-GCM records + seq; transfers signed `E[PRa,H(M)]` [C2 s40] | MITM → "verB(yB) false"; Oscar's self-signed cert rejected; **CA-key replacement** on a "compromised" client succeeds (Fig 16.6); revoke the iPad → CRL; expired cert; dispute: the server can forge an HMAC but not a signature [C2 s54] | Authenticated key agreement |
| 7 | Real TLS 1.3 + L6 inside | Oscar's TLS MITM fails (untrusted cert); Wireshark sees only TLS until given the keylog; map ClientHello.random / cert / ECDHE / records onto Paar ch17 SSL | "Notes vs. today" slide |

**Labs (side features, same app/panel)**
- **KDC / Needham–Schroeder** [KD s32–38, P p.179]
  - Alice's iPhone sends Bob's iPad an E2E-encrypted "money request / note". The key `Ks` comes from the KDC (port 8090), and messages go through the server's relay.
  - The protocol is selectable: NS78, Denning timestamps, NS87, Neuman–Stubblebine (with ticket reuse inside `Tb`).
  - Attack: the panel leaks an old `Ks`, and Oscar runs the **Denning–Sacco replay** of message 3.
- **RSA lab**
  - The notes' examples (3·11, b=3, x=4→31; 17·11, e=7, d=23, 88→11) shown with a square-and-multiply trace.
  - A weak 128-bit modulus factored by Pollard-ρ.
  - **Textbook-RSA malleability**: c·2^e doubles the amount.
  - Existential forgery [P p.142], fixed by formatting.
  - Digital envelope [C2 s65].
- **Birthday attack** [C2 s43, P p.160]: variants of "Pay Alice 10 EC" and "Pay Oscar 10,000,000 EC" collide under a 32-bit truncated hash in about 2^16 tries. Alice signs the harmless one and Oscar swaps in the other. SHA-256 makes it infeasible.
- **Password DB leak**: plain vs. unsalted MD5 vs. salted scrypt, dictionary cracked live. Plus an offline brute-force of a 6-digit passcode from a captured challenge–response.
- **Traffic analysis** [I s18, s26]: packet lengths reveal the operation even when encrypted; a padding toggle hides it.
- **Workbench** (no network): meet-in-the-middle on a toy double cipher [P p.76]; 3DES with K1=K2 equals single DES [C1 s52]; LFSR known-plaintext; a per-device benchmark showing "symmetric ≈1000× faster" [P p.82].

## Components
- **Client app** (`apps/web/app`). A Mobbin-informed neobank UI with a navy/earth-green brand and the slogan.
  - Screens: enroll (scan the panel's QR, key-generation progress) → 6-digit passcode (Starling/Revolut style) → home (balance in trillions, Send / Request / Statement, recent transactions; Wise/N26 style) → send flow (recipient → amount keypad → review → result; Mercury/Fidelity style) → transaction detail (hash and signature) → requests (KDC lab) → settings.
  - Settings: route Direct / "Oscar's Free Wi-Fi", clock-offset slider, device certificate, reset.
  - A tappable **security badge** ("L5 · Anonymous DH · AES-CBC+HMAC") opens a sheet with the session's DH values, key fingerprint, cipher, MAC and certificate chain. This is how the class compares fingerprints during a MITM.
  - Clear error states, e.g. "Integrity check failed: message altered in transit".
- **Server panel** (`apps/web/panel`). A dark theme that reads on a projector.
  - Level selector plus defense toggles: MAC type, replay mode and window, DH group, key exchange, cipher/mode, padding, password storage, RNG.
  - A **live sequence diagram** per session (client ↔ server ↔ KDC). Each step shows its values, formulas (`K = YB^XA mod q`), ✅/❌ verification results, and a notes reference chip ("[KD s33] msg 3").
  - Accounts and ledger with a signature badge; devices, certificates, revoke/CRL; KDC console.
  - Paar's services × mechanisms table [P p.174], lit up for the current level.
- **Oscar console** (`apps/web/oscar` + `apps/oscar`).
  - Proxy log with **hold & edit** (Burp-style) and auto-rules: modify field, ECB splice, IV/CTR flip, DH MITM, cert substitution, drop, delay.
  - **Replay** pane: paste a request copied from Wireshark and resend it.
  - **Attack cards**, one per row above. Each card has its lecture reference, a Run button and the expected outcome.
  - A cryptanalysis workbench that takes values pasted from Wireshark (crack DLP, factor n, brute-force DES, frequency-analyse).
- **Wireshark** (`wireshark/mydos.lua`).
  - Registered on media type `application/mydos+json`. It calls the json dissector, then adds a "MyDos" tree: level, operation, seq, ts with skew, nonce, IV, ciphertext split into labelled blocks, MAC, DH params with the bit size of p, certificate fields, and NS message number in the notes' notation (`E(Kb,[Ks||IDA])`).
  - Expert-info warnings: plaintext passcode, repeated ECB block, anonymous DH, weak group, MAC failure echoed by the server.
  - The profile adds filter buttons (L0…L7, KDC, Oscar, TLS) and colour rules.

## Phases (build order; each phase ends demo-able)
1. **Core**: monorepo; cryptolab core; protocol L0, L2–L5; server; full client banking flow; panel (live diagram, levels, toggles, accounts); Oscar proxy with modify/replay/ECB splice/IV-CTR flip/DH MITM/weak-DH crack; Lua dissector v1; attack-matrix test; RUNBOOK v1.
2. **PKI & real world**: MyDos CA (`gen-pki.sh` + in-app certs), L6 STS + transaction signatures + CRL; L7 TLS + iOS `.mobileconfig` + keylog; L1 Vigenère + Kerckhoffs; DES brute force; Wireshark profile; `setup-mac.sh`.
3. **Labs**: KDC/NS family + Denning–Sacco; RSA lab; birthday; password DB; LCG; traffic analysis; workbench; CONCEPT_MAP.md (lecture slide → code file → demo → Wireshark filter); final RUNBOOK.

Implementation order:
1. Freeze `docs/PROTOCOL.md` and `packages/protocol` types first.
2. Then build cryptolab, server, web UI, Oscar and Wireshark in parallel, using agents where they are independent.

## Verification
- **cryptolab unit tests** (`node --test`):
  - DES FIPS vector (K=133457799BBCDFF1, P=0123456789ABCDEF → 85E813540F0AB405).
  - HMAC against RFC 4231.
  - AES against NIST vectors.
  - The notes' RSA/DH/ECC numeric examples.
  - Our DH group 14 against `node:crypto` `getDiffieHellman('modp14')`.
  - BSGS solves a 40-bit DLP; Pohlig–Hellman on smooth p; Pollard-ρ factors a 64-bit n; the birthday attack finds a 32-bit collision.
- **Attack-matrix integration test** (`pnpm test:matrix`): a headless client and Oscar run every attack at every level against a real server. The test asserts the expected outcome, e.g. the CBC flip is accepted at L3 and rejected at L4, and MITM succeeds at L5 and fails at L6. It prints a table, which can double as a slide.
- **Wireshark**: capture the matrix run with tshark, from apt or a Docker image on Linux. Then check that `tshark -X lua_script:wireshark/mydos.lua -Y mydos -V` shows the expected fields and expert warnings, and that the L7 capture decrypts with the keylog.
- **UI**: Playwright WebKit with iPhone and iPad emulation runs the enroll → passcode → send flow at L0, L5 and L6, with screenshots. Panel and Oscar pages are rendered and checked too.
- **On the Mac**: `scripts/setup-mac.sh` (brew node/pnpm/wireshark, PKI with the LAN IP and `.local` SAN, Wireshark profile) → `start.sh`. Then a RUNBOOK pre-flight checklist on the real iPhone and iPad (CA trust, Home Screen install, enrollment, one transfer per level).
