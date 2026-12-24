#!/usr/bin/env bash
# MyDos Bank — start the bank (with TLS if the PKI exists), the KDC, and Oscar.
#
#   bash scripts/start.sh
#
# Ctrl-C stops everything. Run scripts/setup-mac.sh once first.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

# Rebuild the web app if it is missing (served by the bank and by Oscar).
[[ -f apps/web/dist/app.html ]] || pnpm web:build

TLS_ENV=()
if [[ -f pki/out/server.key && -f pki/out/server.crt ]]; then
  TLS_ENV=(MYDOS_TLS_KEY="$ROOT/pki/out/server.key" MYDOS_TLS_CERT="$ROOT/pki/out/server.crt" SSLKEYLOGFILE="$ROOT/tls-keylog.txt")
  : > "$ROOT/tls-keylog.txt"   # fresh key log each run
  echo "  L7 TLS enabled; key log -> $ROOT/tls-keylog.txt"
else
  echo "  L7 TLS disabled (run scripts/gen-pki.sh to enable it)"
fi

pids=()
cleanup() { echo; echo "  stopping…"; for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup INT TERM EXIT

env "${TLS_ENV[@]}" node apps/server/src/main.ts & pids+=($!)
sleep 1
node apps/oscar/src/main.ts & pids+=($!)

cat <<EOF

  MyDos is running. Open on the LAN:
    client  http://$(ipconfig getifaddr en0 2>/dev/null || hostname):8080/app.html
    panel   http://$(ipconfig getifaddr en0 2>/dev/null || hostname):8080/panel.html
    oscar   http://$(ipconfig getifaddr en0 2>/dev/null || hostname):9090/
  Press Ctrl-C to stop.
EOF
wait
