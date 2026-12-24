#!/usr/bin/env bash
# verify-capture.sh — prove that a real MyDos capture shows the crypto the class
# needs to see. It drives one session per level, captures loopback traffic, runs
# the MyDos dissector over it, and checks that each level's expected fields and
# expert warnings are present. Run it on the Mac after scripts/setup-mac.sh.
#
#   bash scripts/verify-capture.sh                 # full: start bank, capture, drive, check
#   bash scripts/verify-capture.sh --pcap FILE     # only re-check an existing capture
#   LEVELS=0,4,5,6 bash scripts/verify-capture.sh  # a subset of levels
#
# Env: TSHARK (tshark binary, default `tshark`), DUMPCAP (default `dumpcap`),
#      MYDOS_BASE (default http://127.0.0.1:8080), IFACE (capture interface).
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

TSHARK="${TSHARK:-tshark}"
DUMPCAP="${DUMPCAP:-dumpcap}"
DISSECTOR="$ROOT/wireshark/mydos.lua"
BASE="${MYDOS_BASE:-http://127.0.0.1:8080}"
PORT="${BASE##*:}"
LEVELS="${LEVELS:-0,1,2,3,4,5,6}"
PCAP=""
GREEN=$'\033[32m'; RED=$'\033[31m'; DIM=$'\033[2m'; OFF=$'\033[0m'

while [[ $# -gt 0 ]]; do
  case "$1" in
    --pcap) PCAP="$2"; shift 2 ;;
    *) echo "unknown arg: $1"; exit 2 ;;
  esac
done

have() { command -v "$1" >/dev/null 2>&1; }
run_tshark() { "$TSHARK" -r "$1" -X lua_script:"$DISSECTOR" -d "tcp.port==${PORT},http" -O mydos -V 2>/dev/null; }

# Default capture interface: loopback (traffic to the bank on the Mac goes there).
default_iface() {
  case "$(uname -s)" in
    Darwin) echo "lo0" ;;
    *)      echo "lo" ;;
  esac
}
IFACE="${IFACE:-$(default_iface)}"

# ── The checks: "level|grep pattern|human label" ──────────────────────────────
# A pattern only has to appear somewhere in the dissected capture; we filter the
# list to the levels that were actually driven.
CHECKS=(
  "0|Passcode (PLAINTEXT)|L0 passcode visible in cleartext"
  "0|Warning/Security): passcode|L0 expert: cleartext credential"
  "1|Vigenere ciphertext|L1 Vigenere ciphertext present"
  "2|ECB|L2 ECB block cipher"
  "2|repeats block|L2 expert: ECB block-repeat leak"
  "3|Encryption without a MAC|L3 expert: no MAC (malleable)"
  "4|MAC tag|L4 encrypt-then-MAC tag present"
  "4|Sequence number|L4 replay-defence sequence number"
  "5|DH prime size|L5 Diffie-Hellman parameters"
  "5|Anonymous Diffie-Hellman|L5 expert: anonymous DH (MITM)"
  "6|Certificate subject|L6 certificate on the wire"
  "6|yB = sigB|L6 Station-to-Station signature"
)

assert_capture() {
  local pcap="$1"
  if [[ ! -s "$pcap" ]]; then echo "${RED}capture file is empty: $pcap${OFF}"; return 1; fi
  if ! have "$TSHARK" && [[ ! -x "$TSHARK" ]]; then
    echo "${RED}tshark not found (set TSHARK=...)${OFF}"; return 1
  fi
  local out; out="$(run_tshark "$pcap")"
  if [[ -z "$out" ]]; then
    echo "${RED}the dissector produced no 'mydos' output — is $DISSECTOR loadable and is this a MyDos capture?${OFF}"
    return 1
  fi
  local fails=0 total=0
  echo "  frames with MyDos: $(echo "$out" | grep -c 'Security level')"
  for row in "${CHECKS[@]}"; do
    IFS='|' read -r lvl pat label <<<"$row"
    case ",$LEVELS," in *",$lvl,"*) ;; *) continue ;; esac   # skip levels not driven
    total=$((total+1))
    if grep -qF "$pat" <<<"$out"; then
      printf '  %s✓%s %s\n' "$GREEN" "$OFF" "$label"
    else
      printf '  %s✗%s %s %s(expected: %s)%s\n' "$RED" "$OFF" "$label" "$DIM" "$pat" "$OFF"
      fails=$((fails+1))
    fi
  done
  echo
  if [[ $fails -eq 0 ]]; then
    echo "${GREEN}capture check PASSED${OFF} ($total/$total markers found)"
    return 0
  fi
  echo "${RED}capture check FAILED${OFF} ($((total-fails))/$total markers found)"
  return 1
}

# ── Mode 1: just re-check an existing pcap ────────────────────────────────────
if [[ -n "$PCAP" ]]; then
  echo "Checking existing capture: $PCAP"
  assert_capture "$PCAP"; exit $?
fi

# ── Mode 2: full orchestration (start bank → capture → drive → check) ─────────
if ! have "$TSHARK" && [[ ! -x "$TSHARK" ]]; then
  echo "${RED}tshark not found.${OFF} Install Wireshark (brew install --cask wireshark) or run scripts/setup-mac.sh."
  exit 1
fi

pids=(); tmp="$(mktemp -d)"; CAP="$tmp/mydos-check.pcapng"
started_bank=""
cleanup() {
  [[ -n "${cap_pid:-}" ]] && kill "$cap_pid" 2>/dev/null
  [[ -n "$started_bank" ]] && kill "$started_bank" 2>/dev/null
  rm -rf "$tmp"
}
trap cleanup EXIT INT TERM

# Start the bank if it is not already answering.
if ! curl -fsS "$BASE/api/hello" >/dev/null 2>&1; then
  echo "Starting the bank on :$PORT …"
  node apps/server/src/main.ts >"$tmp/bank.log" 2>&1 &
  started_bank=$!
  for _ in $(seq 1 40); do curl -fsS "$BASE/api/hello" >/dev/null 2>&1 && break; sleep 0.25; done
  if ! curl -fsS "$BASE/api/hello" >/dev/null 2>&1; then
    echo "${RED}bank did not come up — see $tmp/bank.log${OFF}"; cat "$tmp/bank.log"; exit 1
  fi
fi

# Start the capture (prefer dumpcap; fall back to tshark -w).
echo "Capturing $IFACE  (tcp port $PORT)  →  $CAP"
if have "$DUMPCAP"; then
  "$DUMPCAP" -i "$IFACE" -f "tcp port $PORT" -w "$CAP" >"$tmp/cap.log" 2>&1 &
else
  "$TSHARK" -i "$IFACE" -f "tcp port $PORT" -w "$CAP" >"$tmp/cap.log" 2>&1 &
fi
cap_pid=$!
sleep 1.2
if ! kill -0 "$cap_pid" 2>/dev/null; then
  echo "${RED}capture failed to start${OFF} — see $tmp/cap.log"
  echo "${DIM}On macOS you need capture permission: install ChmodBPF (ships with Wireshark) or run with sudo.${OFF}"
  cat "$tmp/cap.log"; exit 1
fi

# Generate the traffic.
echo "Driving a session per level …"
LEVELS="$LEVELS" MYDOS_BASE="$BASE" node scripts/capture-drive.ts --base "$BASE" --levels "$LEVELS"

sleep 0.6
kill "$cap_pid" 2>/dev/null; wait "$cap_pid" 2>/dev/null; cap_pid=""
echo
echo "Checking the capture with the MyDos dissector …"
assert_capture "$CAP"
