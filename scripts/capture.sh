#!/usr/bin/env bash
# MyDos Bank — capture the demo traffic to a pcapng you can open in Wireshark.
#
#   bash scripts/capture.sh [outfile.pcapng]
#
# Captures en0 (the LAN) AND lo0 (loopback) — Oscar<->bank and the Mac's own
# browser both use loopback, so lo0 is required. Stop with Ctrl-C.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:-$ROOT/captures/mydos-$(date +%Y%m%d-%H%M%S).pcapng}"
mkdir -p "$(dirname "$OUT")"

# Only MyDos ports, to keep the capture readable.
FILTER='tcp port 8080 or tcp port 8443 or tcp port 9080 or tcp port 9090 or tcp port 8090'

echo "  capturing en0 + lo0 -> $OUT"
echo "  filter: $FILTER"
echo "  (Ctrl-C to stop, then open in Wireshark with the MyDos profile.)"

if command -v dumpcap >/dev/null 2>&1; then
  exec dumpcap -i en0 -i lo0 -f "$FILTER" -w "$OUT"
elif [[ -x /Applications/Wireshark.app/Contents/MacOS/dumpcap ]]; then
  exec /Applications/Wireshark.app/Contents/MacOS/dumpcap -i en0 -i lo0 -f "$FILTER" -w "$OUT"
else
  echo "  dumpcap not found; falling back to tcpdump (needs sudo)"
  exec sudo tcpdump -i en0 -i lo0 -w "$OUT" "$FILTER"
fi
