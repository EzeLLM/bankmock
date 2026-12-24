# MyDos Bank — Runbook

*Managing the trillions of earth.* A cryptography-class demo: a mock bank, a
phone client, a presenter's panel, and Oscar the man-in-the-middle. You switch
the security level live, run the same banking actions at each level, and watch
Oscar's attack land — then switch up one level and watch the fix defeat it, with
Wireshark showing the packets throughout. Plus a set of side **labs** for the
concepts that aren't part of the banking flow (RSA, birthday, passwords, KDC…).

## 0. What runs where

| Port | Service | URL |
|---|---|---|
| 8080 | Bank: API + web client + panel + labs | `http://<host>:8080/app.html`, `/panel.html`, `/labs.html` |
| 8443 | Bank over TLS 1.3 (L7) | `https://<host>:8443` |
| 8090 | KDC (Needham–Schroeder lab) | `http://<host>:8090/kdc/*` |
| 9080 | Oscar's proxy (point phones here to attack) | `http://<host>:9080/app.html` |
| 9090 | Oscar's console + its web UI | `http://<host>:9090/` |

Accounts (passcodes are shown on the panel): Alice `MYD-1001` / iPhone,
Bob `MYD-1002` / iPad, Carol `MYD-1003` / Mac, Oscar `MYD-1004` / attacker.

## 1. Prerequisites

- Node ≥ 22.18 (uses native TypeScript type-stripping; no build step for the server).
- pnpm. `pnpm install` once at the repo root.

**On the Mac**, `bash scripts/setup-mac.sh` does all of this: installs Homebrew,
Node, pnpm and Wireshark, builds the web app, generates the PKI for your LAN, and
installs the Wireshark dissector + MyDos profile. Then `bash scripts/start.sh`
starts the bank (with TLS), the KDC and Oscar together.

## 2. Build the web app, start the servers (manual / Linux)

```sh
pnpm install
pnpm web:build          # builds apps/web/dist (served by the bank and Oscar)
bash scripts/gen-pki.sh # optional: MyDos CA + TLS cert for L7 (and the iOS profile)
bash scripts/start.sh   # bank (+TLS +KDC) and Oscar, together

# or run them separately:
pnpm server             # bank + KDC  (:8080, :8090)
pnpm oscar              # Oscar proxy + console  (:9080, :9090)
```

For live UI work use `pnpm web:dev` (Vite on :5173, proxied to the API) instead
of `web:build`.

## 3. The demo (level ladder)

Open the **panel** (`:8080/panel.html`) on the projector and the **phone client**
on each device. To attack, point the phone at **Oscar** (`:9080/app.html`) instead
of the bank; open **Oscar's console** (`:9090`) beside the panel.

At each level: set the level on the panel, do *login → check balance → send money*
on the phone, then run the attack from Oscar's console.

| L | Mechanism | Attack to run | What the class sees |
|---|---|---|---|
| 0 | Plaintext | **Modify transfer amount** | The passcode is visible in Wireshark; Oscar rewrites the amount; the before/after shows in his log. |
| 1 | Vigenère | **Break Vigenère** (workbench) | The key `deceptive` falls out of a known-plaintext crib — and it's in the app bundle anyway (Kerckhoffs). |
| 2 | ECB | **ECB block splice** | Oscar copies his own account block into a victim's transfer; identical blocks are visible in Wireshark. |
| 3 | CBC/CTR, no MAC | **CBC IV bit-flip** | The flip corrupts the transfer; the bank can't tell it was tampered (malleable). |
| 4 | Encrypt-then-MAC | **CBC IV bit-flip** (same attack) | Now the bank reports `MAC_FAIL` — the HMAC over the IV catches it. |
| 5 | Anonymous DH | **Anonymous-DH MITM** | Oscar runs two DH legs, reads the "secure" session, steals the passcode and redirects the money. Client and server key fingerprints differ (check the phone's security sheet). |
| 6 | Station-to-Station | **Anonymous-DH MITM** (same attack) | Oscar swaps his own DH value into the handshake, but can't re-sign it with a CA-trusted key — the phone's `ver_B(yB)` fails and login is **rejected**. STS defeats the exact attack that worked at L5. |
| 7 | TLS 1.3 | *(route can't help Oscar)* | Real TLS wraps L6. Oscar's app-layer MITM can't touch it; Wireshark sees only TLS until you give it the key log (`tls-keylog.txt`), then it decrypts. |

The **panel** lights Paar's services × mechanisms table for the current level and
streams the live protocol trace with lecture references.

## 3a. The labs (`/labs.html`)

The side demos for concepts outside the banking flow. Open `http://<host>:8080/labs.html`:

- **KDC · Needham–Schroeder** — run the key-establishment + encrypted-note exchange
  for NS78 / Denning / NS87 / Neuman–Stubblebine, then the **Denning–Sacco replay**:
  it succeeds against NS78 and is rejected by the fixed variants. (Needs the bank
  running; the panel's live trace mirrors the KDC messages.)
- **RSA** — textbook encrypt/decrypt with a square-and-multiply trace, the ×2
  malleability attack, existential forgery (and the PKCS#1 fix), and factoring a
  weak modulus with Pollard-ρ.
- **Birthday attack** — collide two messages under a short hash in ~2^(n/2) tries.
- **Password storage** — plaintext vs unsalted MD5 vs salted scrypt, dictionary-cracked.
- **Weak RNG (LCG)** — predict the next session token from one observed token.
- **Traffic analysis** — message length leaks the operation; a padding toggle hides it.
- **Workbench** — meet-in-the-middle on double encryption, 3DES K1=K2=K3 collapsing
  to single DES, and a symmetric-vs-public-key speed benchmark.

Oscar's console also carries a cryptanalysis workbench (crack DLP, break Vigenère,
factor n, brute-force DES, predict LCG) that works on values captured live.

## 4. Capturing with Wireshark

See `wireshark/README.md`. In short:

```sh
# one-off, no install:
tshark -X lua_script:wireshark/mydos.lua -r capture.pcapng -Y mydos -V
```

Install `wireshark/mydos.lua` as a personal Lua plugin and the
`wireshark/profile/MyDos` profile for the colour rules and the L0–L7 filter
buttons. Capture **both** `lo0` and `en0` on the Mac — Oscar↔bank and the Mac's
own browser use loopback.

Useful display filters: `mydos.passcode`, `mydos.level==5`,
`mydos.dh.pbits < 512`, `mydos.error.code`, `mydos.op=="transfer"`.

**One-command check** that a capture actually shows each level's crypto:

```sh
bash scripts/verify-capture.sh          # starts the bank, captures loopback,
                                        # drives a session per level, then checks
                                        # the dissector output (needs capture
                                        # permission — ChmodBPF ships with Wireshark)
bash scripts/verify-capture.sh --pcap mycapture.pcapng   # re-check an existing file
LEVELS=0,5,6 bash scripts/verify-capture.sh              # a subset of levels
```

It asserts the expected field/expert-info markers per level (passcode in clear at
L0, ECB block-repeat at L2, no-MAC at L3, MAC+seq at L4, DH params + anonymous-DH
warning at L5, certificate + STS signature at L6) and exits non-zero if any is
missing — so you can confirm the capture is demo-ready before class.

## 5. Verify everything works

```sh
pnpm typecheck        # whole monorepo
pnpm test             # 27 crypto + protocol unit tests (DES/AES/HMAC/RSA/DH vectors, attacks)
pnpm test:matrix      # starts a real bank + Oscar, runs one attack per level, prints the slide table
```

`pnpm test:matrix` prints the attack matrix and exits non-zero if any level
behaves differently from what the notes predict.

## 6. Panel controls (quick reference)

- **Security level** — the L0–L7 ladder.
- **Parameters** — L2 cipher (DES/AES), L3 mode (CBC/CTR), MAC algorithm
  (HMAC / truncated / CRC32), replay defence (none/seq/timestamp/nonce), DH group
  (toy / weak-40 / smooth / modp14), login method, session-token RNG, padding,
  require-signed-transfers.
- **Enrollment** — issue an out-of-band QR/PIN to set up a device (the trust root).
- **Demo controls** — leak the latest session key (for the Denning–Sacco replay),
  clear the log, reset the bank.

## 7. Troubleshooting

- **Phone shows balance 0.00 / blank** — the web app wasn't rebuilt: `pnpm web:build`.
- **Oscar console is blank** — same; the console serves `apps/web/dist`.
- **Attack "does nothing"** — the rule may be gated to a level (e.g. ECB splice is
  L2 only, IV flip is L3/L4). Check the level matches the attack.
- **`MAC_FAIL` at a level you didn't expect** — Oscar tampered and the MAC caught
  it; that's the L4+ lesson, not a bug.
- **Ports busy** — a previous `pnpm server`/`oscar` is still running; stop it.
