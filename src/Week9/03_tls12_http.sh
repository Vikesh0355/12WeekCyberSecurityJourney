#!/usr/bin/env bash
# Week 9 lab: after the TLS 1.2 handshake, send a short HTTP request.
# The readable GET is Application Data. On the TLS path it is protected.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
CERTS="$ROOT/../Week8/lab"
PORT="${1:-4433}"
OUT="${ROOT}/lab"
mkdir -p "$OUT"
chmod 700 "$OUT"

need() {
  if [[ ! -f "$1" ]]; then
    echo "Missing $1"
    echo "Run the Week 8 generate lab first."
    exit 1
  fi
}

need "$CERTS/root.crt"

echo "Week 9 TLS 1.2 message exchange"
echo "Connect       : 127.0.0.1:$PORT"
echo "Request       : GET /week9-step4 HTTP/1.1"
echo

RAW="$OUT/http_raw.txt"

if ! printf 'GET /week9-step4 HTTP/1.1\r\nHost: www.week8.lab\r\nConnection: close\r\n\r\n' \
| openssl s_client -connect "127.0.0.1:$PORT" \
  -servername www.week8.lab \
  -tls1_2 \
  -cipher 'ECDHE-RSA-AES128-GCM-SHA256' \
  -CAfile "$CERTS/root.crt" \
  -msg >"$RAW" 2>&1; then
  echo "HTTP lab command failed. Start ./01_tls12_server.sh first."
  tail -20 "$RAW" || true
  exit 1
fi

echo "========== handshake, then application data =========="
grep -E 'Handshake \[length|ChangeCipherSpec|Verification:|Protocol  :|Cipher    :|^DONE|RecordHeader|ApplicationData|Alert' "$RAW" | tail -40 || true
echo
echo "========== encryption check =========="
if grep -q 'GET /week9-step4' "$RAW"; then
  echo "NOTE: the client dump printed the readable GET line."
else
  echo "Readable GET is not in the TLS client dump."
fi
if grep -q '47 45 54' "$RAW"; then
  echo "NOTE: GET hex 47 45 54 appeared in the client dump."
else
  echo "GET hex 47 45 54 is not in the TLS client dump."
fi
echo

if ! grep -q '17 03 03' "$RAW"; then
  echo "Application Data record type 17 was not seen."
  exit 1
fi

echo "Look for record type 17 after the handshake. That is Application Data."
echo "Saved local dump: lab/http_raw.txt"
