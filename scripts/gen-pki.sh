#!/usr/bin/env bash
# MyDos PKI generator — the "MyDos Root CA" and a TLS server certificate for L7.
#
#   scripts/gen-pki.sh [LAN_IP] [HOSTNAME]
#
# With no arguments it auto-detects the LAN IP and host name. The server cert's
# SubjectAltNames cover the LAN IP, 127.0.0.1, localhost, <host>.local and
# mydos.local, so the same cert works from the Mac's browser and the phones.
#
# Outputs (git-ignored) into pki/out/:
#   ca.crt / ca.key        the MyDos Root CA         [P p.183 X.509]
#   server.crt / server.key  the bank's TLS identity, signed by the CA
#   MyDos-CA.mobileconfig   iOS/macOS profile that trusts the CA
#
# Start the bank over TLS with:
#   MYDOS_TLS_KEY=pki/out/server.key MYDOS_TLS_CERT=pki/out/server.crt \
#     SSLKEYLOGFILE=tls-keylog.txt pnpm server
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/pki/out"
mkdir -p "$OUT"

# ── Detect host facts ─────────────────────────────────────────────────────────
detect_ip() {
  if command -v ipconfig >/dev/null 2>&1; then
    ipconfig getifaddr en0 2>/dev/null || ipconfig getifaddr en1 2>/dev/null || true
  fi
  if command -v ip >/dev/null 2>&1; then
    ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}'
  fi
}
LAN_IP="${1:-$(detect_ip)}"
LAN_IP="${LAN_IP:-127.0.0.1}"
HOST="${2:-$(hostname -s 2>/dev/null || hostname 2>/dev/null || echo mydos)}"
DAYS=825   # Apple caps leaf certs at 825 days

echo "  MyDos PKI"
echo "    LAN IP : $LAN_IP"
echo "    host   : $HOST.local"
echo "    out    : $OUT"
echo

# ── 1. Root CA (RSA-2048) ─────────────────────────────────────────────────────
if [[ -f "$OUT/ca.key" && -f "$OUT/ca.crt" ]]; then
  echo "  [skip] CA already exists (delete pki/out/ca.* to regenerate)"
else
  openssl genrsa -out "$OUT/ca.key" 2048 2>/dev/null
  openssl req -x509 -new -nodes -key "$OUT/ca.key" -sha256 -days 3650 \
    -subj "/C=TR/O=MyDos Bank/OU=MyDos Root CA/CN=MyDos Root CA" \
    -out "$OUT/ca.crt"
  echo "  [ok] MyDos Root CA  ->  pki/out/ca.crt"
fi

# ── 2. Server key + CSR + cert signed by the CA ───────────────────────────────
SANCFG="$(mktemp)"
cat > "$SANCFG" <<EOF
[req]
distinguished_name = dn
req_extensions = v3_req
prompt = no
[dn]
C = TR
O = MyDos Bank
CN = $HOST.local
[v3_req]
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt
[alt]
DNS.1 = $HOST.local
DNS.2 = mydos.local
DNS.3 = localhost
IP.1 = $LAN_IP
IP.2 = 127.0.0.1
EOF

openssl genrsa -out "$OUT/server.key" 2048 2>/dev/null
openssl req -new -key "$OUT/server.key" -out "$OUT/server.csr" -config "$SANCFG"
openssl x509 -req -in "$OUT/server.csr" -CA "$OUT/ca.crt" -CAkey "$OUT/ca.key" \
  -CAcreateserial -days "$DAYS" -sha256 \
  -extensions v3_req -extfile "$SANCFG" -out "$OUT/server.crt" 2>/dev/null
rm -f "$SANCFG" "$OUT/server.csr"
echo "  [ok] TLS server cert  ->  pki/out/server.crt  (SAN: $HOST.local, mydos.local, $LAN_IP, 127.0.0.1)"

# ── 3. iOS/macOS .mobileconfig that trusts the CA ─────────────────────────────
CA_B64="$(openssl x509 -in "$OUT/ca.crt" -outform DER | base64 | tr -d '\n')"
UUID1="$(uuidgen 2>/dev/null || cat /proc/sys/kernel/random/uuid)"
UUID2="$(uuidgen 2>/dev/null || cat /proc/sys/kernel/random/uuid)"
cat > "$OUT/MyDos-CA.mobileconfig" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadCertificateFileName</key><string>MyDos-Root-CA.cer</string>
      <key>PayloadContent</key>
      <data>$CA_B64</data>
      <key>PayloadDescription</key><string>Adds the MyDos Root CA so this device trusts the MyDos Bank TLS server.</string>
      <key>PayloadDisplayName</key><string>MyDos Root CA</string>
      <key>PayloadIdentifier</key><string>app.mydos.ca.$UUID1</string>
      <key>PayloadType</key><string>com.apple.security.root</string>
      <key>PayloadUUID</key><string>$UUID1</string>
      <key>PayloadVersion</key><integer>1</integer>
    </dict>
  </array>
  <key>PayloadDisplayName</key><string>MyDos Bank — Root CA</string>
  <key>PayloadDescription</key><string>Trust the MyDos Root CA for the cryptography class demo. Remove it after class.</string>
  <key>PayloadIdentifier</key><string>app.mydos.profile.$UUID2</string>
  <key>PayloadType</key><string>Configuration</string>
  <key>PayloadUUID</key><string>$UUID2</string>
  <key>PayloadVersion</key><integer>1</integer>
</dict>
</plist>
EOF
echo "  [ok] iOS profile      ->  pki/out/MyDos-CA.mobileconfig"
echo
echo "  Next:"
echo "    1. AirDrop pki/out/MyDos-CA.mobileconfig to the iPhone/iPad; install it,"
echo "       then Settings > General > About > Certificate Trust Settings > enable MyDos Root CA."
echo "       On the Mac: open it, then Keychain Access > trust MyDos Root CA > Always Trust."
echo "    2. Start the bank over TLS:"
echo "       MYDOS_TLS_KEY=pki/out/server.key MYDOS_TLS_CERT=pki/out/server.crt \\"
echo "         SSLKEYLOGFILE=tls-keylog.txt pnpm server"
echo "    3. In Wireshark, set the MyDos profile's TLS key-log to \$PWD/tls-keylog.txt."
