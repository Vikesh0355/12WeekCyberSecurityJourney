#!/usr/bin/env bash
# Week 9 lab: start a local TLS 1.2 server.
# Reuses the Week 8 lab leaf, leaf key, and intermediate.
# The leaf private key stays in src/Week8/lab/. Do not copy it into notes.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
CERTS="$ROOT/../Week8/lab"
PORT="${1:-4433}"

need() {
  if [[ ! -f "$1" ]]; then
    echo "Missing $1"
    echo "Run the Week 8 generate lab first."
    exit 1
  fi
}

need "$CERTS/leaf.crt"
need "$CERTS/leaf.key"
need "$CERTS/intermediate.crt"

echo "Week 9 TLS 1.2 server"
echo "Listen        : 127.0.0.1:$PORT"
echo "Certificate   : Week 8 leaf www.week8.lab"
echo "Chain         : leaf, then intermediate"
echo "Force         : TLS 1.2"
echo "Cipher        : ECDHE-RSA-AES128-GCM-SHA256"
echo
echo "Leave this terminal running. Connect from another terminal with"
echo "  ./02_tls12_handshake.sh"
echo "Stop the server with Ctrl+C."
echo

exec openssl s_server -accept "$PORT" -tls1_2 \
  -cert "$CERTS/leaf.crt" \
  -key "$CERTS/leaf.key" \
  -cert_chain "$CERTS/intermediate.crt" \
  -cipher 'ECDHE-RSA-AES128-GCM-SHA256'
