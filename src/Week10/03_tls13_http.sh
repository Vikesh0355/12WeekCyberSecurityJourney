#!/usr/bin/env bash
# Week 10 lab: after the TLS 1.3 handshake, send a short HTTP request.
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

echo "Week 10 TLS 1.3 message exchange"
echo "Connect       : 127.0.0.1:$PORT"
echo "Request       : GET /week10-step4 HTTP/1.1"
echo

RAW="$OUT/http_raw.txt"

if ! printf 'GET /week10-step4 HTTP/1.1\r\nHost: www.week8.lab\r\nConnection: close\r\n\r\n' \
| openssl s_client -connect "127.0.0.1:$PORT" \
  -servername www.week8.lab \
  -tls1_3 \
  -ciphersuites 'TLS_AES_128_GCM_SHA256' \
  -CAfile "$CERTS/root.crt" \
  -msg >"$RAW" 2>&1; then
  echo "HTTP lab command failed. Start ./01_tls13_server.sh first."
  tail -20 "$RAW" || true
  exit 1
fi

echo "========== handshake, then application data =========="
grep -E 'Handshake \[length|ChangeCipherSpec|New Session Ticket|Verification:|Protocol  :|Cipher    :|New, TLSv1.3|^DONE|RecordHeader|ApplicationData|Alert' "$RAW" | tail -50 || true
echo
echo "========== encryption check =========="
if grep -q 'GET /week10-step4' "$RAW"; then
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
  echo "Encrypted TLS record type 17 was not seen."
  exit 1
fi

echo "TLS 1.3 uses outer record type 17 for encrypted handshake records and later HTTP."
echo "Look for record type 17, and confirm the readable GET is not in the dump."
echo "Saved local dump: lab/http_raw.txt"
