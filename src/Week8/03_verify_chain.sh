#!/usr/bin/env bash
# Week 8 lab: verify the certificate chain.
# Uses the lab root as the trust anchor, the same way a browser uses a
# root from its trust store. This script only reads certificates.
# It does not print private keys.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
LAB="$ROOT/lab"

need() {
  if [[ ! -f "$1" ]]; then
    echo "Missing $1"
    echo "Run ./01_generate_certs.sh first."
    exit 1
  fi
}

need "$LAB/root.crt"
need "$LAB/intermediate.crt"
need "$LAB/leaf.crt"

echo "Week 8 verify certificate chain"
echo "Lab directory : $LAB"
echo
echo "Trust anchor  : lab/root.crt"
echo "Untrusted CA  : lab/intermediate.crt"
echo "Leaf          : lab/leaf.crt"
echo

echo "========== names must line up =========="
leaf_issuer="$(openssl x509 -in "$LAB/leaf.crt" -noout -issuer)"
int_subject="$(openssl x509 -in "$LAB/intermediate.crt" -noout -subject)"
int_issuer="$(openssl x509 -in "$LAB/intermediate.crt" -noout -issuer)"
root_subject="$(openssl x509 -in "$LAB/root.crt" -noout -subject)"

echo "leaf issuer          : ${leaf_issuer#issuer=}"
echo "intermediate subject : ${int_subject#subject=}"
echo "intermediate issuer  : ${int_issuer#issuer=}"
echo "root subject         : ${root_subject#subject=}"
echo

if [[ "${leaf_issuer#issuer=}" != "${int_subject#subject=}" ]]; then
  echo "FAIL: leaf issuer does not match intermediate subject"
  exit 1
fi
if [[ "${int_issuer#issuer=}" != "${root_subject#subject=}" ]]; then
  echo "FAIL: intermediate issuer does not match root subject"
  exit 1
fi
echo "Name check: leaf issuer matches intermediate, intermediate issuer matches root"
echo

echo "========== openssl verify =========="
echo "The lab root is the trust anchor."
echo "The intermediate is supplied as an untrusted CA, because a client"
echo "does not keep the intermediate in the trust store."
echo
openssl verify -CAfile "$LAB/root.crt" -untrusted "$LAB/intermediate.crt" "$LAB/leaf.crt"
echo

echo "========== hostname check =========="
echo "A TLS client also checks that the leaf name matches the website name."
openssl verify -CAfile "$LAB/root.crt" -untrusted "$LAB/intermediate.crt" \
  -verify_hostname www.week8.lab "$LAB/leaf.crt"
echo

echo "========== reject case: missing intermediate =========="
echo "Without the intermediate, the client cannot build the chain."
if openssl verify -CAfile "$LAB/root.crt" "$LAB/leaf.crt"; then
  echo "FAIL: verify succeeded even without the intermediate"
  exit 1
else
  echo "Expected fail: leaf does not chain to the root without the intermediate"
fi
echo

echo "========== reject case: wrong hostname =========="
if openssl verify -CAfile "$LAB/root.crt" -untrusted "$LAB/intermediate.crt" \
  -verify_hostname wrong.week8.lab "$LAB/leaf.crt"; then
  echo "FAIL: verify succeeded for the wrong hostname"
  exit 1
else
  echo "Expected fail: leaf SAN does not include wrong.week8.lab"
fi
echo

echo "Chain verify done."
echo "Look for:"
echo "  lab/leaf.crt: OK"
echo "  www.week8.lab hostname check: OK"
echo "Week 8 hands-on is complete: generate, inspect, and verify."
