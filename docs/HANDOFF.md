# Handoff (2026-12-25)

Read `PLAN.md` (original design), `RUNBOOK.md` (how to run), `CONCEPT_MAP.md`.
The plan is the original design; where it differs from the code, the code wins.

## Set up on a new machine
- macOS: `bash scripts/setup-mac.sh`, then `bash scripts/start.sh`.
- Linux: `pnpm install && pnpm web:build && bash scripts/gen-pki.sh`, then `bash scripts/start.sh`.
  `pki/` and the TLS key log are not in git; `gen-pki.sh` creates a new CA, so devices must trust the new profile.

## State
- Phases 1-3 of the plan are built. `pnpm typecheck`, `pnpm test` (27/27) and `pnpm test:matrix` (5/5) passed on Linux.
- Simulated iPhone/iPad (Chromium) enrolled and logged in over a LAN address.
- Not tried: real iPhone/iPad, Safari, macOS, live packet capture.

## Watch out
- `scripts/capture.sh` uses the Mac interface names (`en0`, `lo0`).
- On a Linux host, a firewall may block ports 8080, 8443 and 9080 from phones.
- The panel has no password and shows account passcodes: use a trusted network.

## Decisions
- Client is a web app (Add to Home Screen), not native.
- For the presentation the Mac runs server, panels, Oscar and Wireshark.
- One `POST /api/rpc` envelope (not REST) so every crypto field is visible in Wireshark.
- The grade is the class demo: visibility of each concept matters more than production polish.
