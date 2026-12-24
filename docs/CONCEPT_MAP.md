# MyDos Concept Map

Every course concept → where it lives in the code → how to show it live → the
Wireshark filter that proves it. Lecture refs: `[I]` intro, `[C1]`/`[C2]` crypto,
`[KD]` key-distribution/auth, `[P]` Paar. Ports: bank 8080 (TLS 8443), KDC 8090,
Oscar proxy 9080 / console 9090. Pages: `/app.html` (client), `/panel.html`
(presenter), `:9090/` (Oscar), `/labs.html` (side labs).

## The security-level ladder (the main demo)

| Concept (notes) | Code | Demo | Wireshark |
|---|---|---|---|
| **Everything in cleartext** [I s18–20] | `protocol/codec.ts` `sealL0` | L0: log in, send money | `mydos.passcode` lights up red; Follow HTTP Stream |
| **Classical cipher, Kerckhoffs** [C1 s21, P §1.4] | `cryptolab/classical.ts`; key `deceptive` in the bundle | L1; Oscar console → *Break Vigenère* | `mydos.vig`; `mydos.level==1` |
| **DES/AES in ECB; block independence** [C1 s39, P p.70] | `cryptolab/des.ts`,`aes.ts`,`modes.ts`; record `protocol/record.ts` | L2; Oscar → *ECB splice* | `mydos.level==2`; dissector marks `<-- repeats block N` |
| **DES is too small / brute force** [P §5.2] | `cryptolab/analysis.ts` `desBruteForce`, `desFastEncrypt` | Oscar → *Brute-force the DES key*; Labs → Workbench | — (offline) |
| **Encryption ≠ integrity (CBC/CTR malleable)** [C1 s41, s46] | `cryptolab/analysis.ts` `cbcFlipIv`,`streamFlip` | L3; Oscar → *CBC IV bit-flip*, *CTR flip* | `mydos.level==3 && !mydos.mac` |
| **Encrypt-then-MAC, HMAC** [C2 s61, P §12] | `cryptolab/mac.ts` `hmac`; `protocol/codec.ts` `sealRecord` | L4; repeat the L3 flip → `MAC_FAIL` | `mydos.mac`; `mydos.error.code=="MAC_FAIL"` |
| **CRC is not a MAC** [P §5.1] | `config.macAlg = CRC32` | L4 with CRC32 → forgery theme | dissector flags CRC32 as forgeable |
| **Replay & freshness** [KD s29–31] | `server/engine.ts` `replayCheck`; `config.replay` | Oscar → *Replay*; toggle none/seq/timestamp/nonce | `mydos.seq`, `mydos.ts` (skew), `mydos.nonce` |
| **Diffie–Hellman key exchange** [KD s4, P §8] | `cryptolab/dh.ts`; `protocol/handshake.ts` | L5 handshake | `mydos.hs=="dh1"`; `mydos.dh.p`, `mydos.dh.YA` |
| **DLP attacks (BSGS, Pohlig–Hellman)** [P §8.3] | `cryptolab/analysis.ts` `bsgs`,`pohligHellman` | Oscar → *Crack DH discrete log*; weak group | `mydos.dh.pbits < 512` (flagged) |
| **Anonymous DH → MITM** [C2 s30, P p.180] | `oscar/dhmitm.ts` | L5; Oscar → *Anonymous-DH MITM* (steals passcode, redirects money) | compare client vs server key fingerprint on the app badge |
| **Station-to-Station, certificates** [P p.183–185, C2 s40] | `protocol/pki.ts`; `server/pki.ts`; STS in `client`/`engine` | L6; repeat the MITM → defeated | `mydos.hs=="sts2"`; `mydos.cert.subject` |
| **Digital signatures, non-repudiation** [C2 s40] | `cryptolab/ecdsa.ts`; client signs transfers at L6/7 | L6 signed transfer; panel non-repudiation row | `mydos.sig` |
| **Real TLS 1.3** [P ch17] | `server/http.ts` (http2 + keylog); `scripts/gen-pki.sh` | L7; Oscar's app-layer MITM can't touch it | only `tls.*` until the key log decrypts it |

## The labs (`/labs.html`) and KDC

| Concept | Code | Demo | Wireshark |
|---|---|---|---|
| **KDC / Needham–Schroeder** [KD s32–34, P p.179] | `server/kdc.ts`; `protocol/types.ts` KDC types | Labs → KDC → *Run key establishment*; variants NS78/Denning/NS87/Neuman–Stubblebine | `mydos.level` on `/api/kdc/*`; panel trace shows `E(Kb,[Ks‖IDA])` |
| **Denning–Sacco replay & the timestamp fix** [KD s35] | `server/kdc.ts` `runKdcReplay` | Labs → KDC → *Denning–Sacco replay*: succeeds on NS78, rejected by the rest | — |
| **RSA: textbook, square-and-multiply** [C2 s17, P §11.3] | `cryptolab/rsa.ts`, `bigint.ts` `modPow` trace | Labs → RSA → textbook example | — |
| **RSA malleability / existential forgery** [P §11.5] | `cryptolab/analysis.ts` `rsaMalleate`,`rsaExistentialForgery` | Labs → RSA → ×2 attack, forge a signature (PKCS#1 fixes it) | — |
| **Factoring a weak modulus (Pollard-ρ)** [C2 s20] | `cryptolab/analysis.ts` `pollardRho` | Labs → RSA → factor a 64-bit n | — |
| **Birthday attack on short hashes** [C2 s43, P §11.4] | `cryptolab/analysis.ts` `birthdayCollision` | Labs → Birthday attack | — |
| **Password storage (plain/MD5/scrypt), dictionary crack** [P §12] | `cryptolab/hash.ts`,`kdf.ts` | Labs → Password storage | — |
| **Weak RNG (LCG) predicts the next token** [P §2.2] | `cryptolab/rng.ts`; `analysis.lcgPredictNextToken` | Labs → Weak RNG; `config.sessionTokens=lcg` | — |
| **Traffic analysis; padding** [I s18, s26] | Labs → Traffic analysis; `config.padding` | packet length reveals the operation | packet lengths in the list; `mydos.op` |
| **Meet-in-the-middle; 2-key 3DES** [P §5.3.1, C1 s52] | `cryptolab/des.ts` `tripleDes` | Labs → Workbench | — |
| **Symmetric ≈ 1000× faster than PK** [P §6.3] | Labs → Workbench benchmark | — | — |

## Verification that doubles as slides
- `pnpm test` — 27 unit tests against FIPS/RFC/NIST and the notes' own numeric examples.
- `pnpm test:matrix` — one attack per level against a live bank + Oscar; prints the
  attack matrix (tamper lands at L0, malleable at L3, `MAC_FAIL` at L4, MITM at L5,
  STS resists at L6).
