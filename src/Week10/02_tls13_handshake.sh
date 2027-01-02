#!/usr/bin/env bash
# Week 10 lab: connect to the local TLS 1.3 server and print handshake names.
# Session secrets are stripped from the printed summary.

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

echo "Week 10 TLS 1.3 handshake"
echo "Connect       : 127.0.0.1:$PORT"
echo "Server name   : www.week8.lab"
echo "Trust anchor  : Week 8 lab root"
echo "Force         : TLS 1.3"
echo

RAW="$OUT/handshake_raw.txt"
SUMMARY="$OUT/handshake_summary.txt"

if ! openssl s_client -connect "127.0.0.1:$PORT" \
  -servername www.week8.lab \
  -tls1_3 \
  -ciphersuites 'TLS_AES_128_GCM_SHA256' \
  -CAfile "$CERTS/root.crt" \
  -msg -state </dev/null >"$RAW" 2>&1; then
  echo "Handshake command failed. Start ./01_tls13_server.sh first."
  echo "Client output:"
  tail -20 "$RAW" || true
  exit 1
fi

# Keep the study dump, but strip session secrets from the saved summary.
grep -E 'Handshake \[length|ChangeCipherSpec|New Session Ticket|Protocol  :|Cipher    :|New, TLSv1.3|Verification:|Verify return code|Server Temp Key|Certificate chain|^ [0-9] s:|^   i:|subject=|issuer=' "$RAW" \
  | grep -v -E 'Master-Key|Session-ID|Resumption PSK|TLS session ticket|PSK identity' >"$SUMMARY" || true

echo "========== handshake messages =========="
grep -E 'Handshake \[length|ChangeCipherSpec|New Session Ticket' "$RAW" || true
echo
echo "========== result =========="
grep -E 'Protocol  :|Cipher    :|New, TLSv1.3|Verification:|Verify return code|Server Temp Key|subject=|issuer=' "$RAW" || true
echo

if ! grep -Eq 'Protocol  : TLSv1.3|New, TLSv1.3' "$RAW"; then
  echo "Handshake did not complete as TLS 1.3. Start ./01_tls13_server.sh first."
  exit 1
fi
if ! grep -Eq 'Cipher    : TLS_AES_128_GCM_SHA256|Cipher is TLS_AES_128_GCM_SHA256' "$RAW"; then
  echo "Expected cipher TLS_AES_128_GCM_SHA256 was not negotiated."
  exit 1
fi
if ! grep -q 'Verification: OK' "$RAW"; then
  echo "Certificate verification failed."
  exit 1
fi
if ! grep -q 'EncryptedExtensions' "$RAW"; then
  echo "EncryptedExtensions was not seen."
  exit 1
fi
if ! grep -q 'CertificateVerify' "$RAW"; then
  echo "CertificateVerify was not seen."
  exit 1
fi

echo "Saved filtered summary: lab/handshake_summary.txt"
echo "Full client dump stays local in lab/ and is not for git."
echo "Look for ClientHello through Finished, then Verification: OK."
