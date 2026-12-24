#!/usr/bin/env bash
# MyDos Bank — one-time setup on the Mac that hosts the demo.
#
#   bash scripts/setup-mac.sh
#
# Installs the toolchain (Homebrew, Node, pnpm, Wireshark), builds the web app,
# generates the PKI for your LAN, and installs the Wireshark dissector + profile.
# Idempotent: safe to run again. It never starts servers — use scripts/start.sh.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
say() { printf '\n\033[1;32m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*"; }

[[ "$(uname -s)" == "Darwin" ]] || warn "This script targets macOS; on Linux install node/pnpm/wireshark yourself and skip to the build step."

# ── 1. Homebrew ───────────────────────────────────────────────────────────────
if ! command -v brew >/dev/null 2>&1; then
  say "Installing Homebrew"
  /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
  eval "$([[ -x /opt/homebrew/bin/brew ]] && /opt/homebrew/bin/brew shellenv || /usr/local/bin/brew shellenv)"
fi

# ── 2. Node ≥ 22.18 (native TypeScript type-stripping) and pnpm ────────────────
need_node() {
  command -v node >/dev/null 2>&1 || return 0
  node -e 'const [a,b]=process.versions.node.split(".").map(Number); process.exit(a>22||(a===22&&b>=18)?0:1)' || return 0
  return 1
}
if need_node; then say "Installing Node"; brew install node; fi
if ! command -v pnpm >/dev/null 2>&1; then
  say "Installing pnpm"
  command -v corepack >/dev/null 2>&1 && corepack enable && corepack prepare pnpm@latest --activate || brew install pnpm
fi
say "Node $(node -v) · pnpm $(pnpm -v)"

# ── 3. Wireshark (GUI + tshark + the capture helper ChmodBPF) ──────────────────
if ! command -v tshark >/dev/null 2>&1 && [[ ! -d /Applications/Wireshark.app ]]; then
  say "Installing Wireshark"
  brew install --cask wireshark
  warn "Wireshark may prompt to install ChmodBPF so you can capture without sudo — allow it."
fi

# ── 4. Dependencies + web build ───────────────────────────────────────────────
say "Installing dependencies"
pnpm install
say "Building the web app (client + panel + oscar)"
pnpm web:build

# ── 5. PKI for this LAN ───────────────────────────────────────────────────────
say "Generating the MyDos PKI for this machine"
bash scripts/gen-pki.sh

# ── 6. Install the Wireshark dissector + MyDos profile ────────────────────────
say "Installing the Wireshark dissector and profile"
PLUGINS="$HOME/.local/lib/wireshark/plugins"
PROFILES="$HOME/.config/wireshark/profiles"
mkdir -p "$PLUGINS" "$PROFILES"
cp wireshark/mydos.lua "$PLUGINS/"
cp -R wireshark/profile/MyDos "$PROFILES/"
# Point the profile's TLS key-log at this repo's keylog file.
KEYLOG="$ROOT/tls-keylog.txt"
if [[ -f "$PROFILES/MyDos/preferences" ]]; then
  sed -i '' -E "s#^tls.keylog_file:.*#tls.keylog_file: $KEYLOG#" "$PROFILES/MyDos/preferences" 2>/dev/null \
    || sed -i -E "s#^tls.keylog_file:.*#tls.keylog_file: $KEYLOG#" "$PROFILES/MyDos/preferences"
fi
say "Dissector -> $PLUGINS/mydos.lua ; profile -> $PROFILES/MyDos (TLS keylog set to $KEYLOG)"

LAN_IP="$(ipconfig getifaddr en0 2>/dev/null || ipconfig getifaddr en1 2>/dev/null || echo '<your-LAN-IP>')"
cat <<EOF

$(say "Setup complete")
  Start the demo:        bash scripts/start.sh
  On the phones open:    http://$LAN_IP:8080/app.html   (Add to Home Screen)
  Presenter panel:       http://$LAN_IP:8080/panel.html
  Oscar's console:       http://$LAN_IP:9090/

  For L7 (real TLS), AirDrop pki/out/MyDos-CA.mobileconfig to the phones and trust
  the MyDos Root CA (Settings > General > About > Certificate Trust Settings).
  In Wireshark, pick the "MyDos" profile (bottom-right) and capture en0 + lo0.
EOF
