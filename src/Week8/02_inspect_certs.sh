#!/usr/bin/env bash
# Week 8 lab: inspect the certificates created by 01_generate_certs.sh.
# This script only reads files. It does not print private keys.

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
need "$LAB/root.key"
need "$LAB/intermediate.key"
need "$LAB/leaf.key"
need "$LAB/intermediate.csr"
need "$LAB/leaf.csr"
need "$LAB/fullchain.crt"

echo "Week 8 inspect certificates"
echo "Lab directory : $LAB"
echo

echo "========== files =========="
ls -l "$LAB"
echo

inspect_cert() {
  local title="$1"
  local file="$2"
  echo "========== $title =========="
  echo "file: $file"
  openssl x509 -in "$file" -noout -subject -issuer -dates -serial
  echo "signature algorithm:"
  openssl x509 -in "$file" -noout -text | awk '/Signature Algorithm:/ {print; exit}'
  echo "public key:"
  openssl x509 -in "$file" -noout -text | awk '/Public Key Algorithm:/ {print} /Public-Key:/ {print}'
  echo "basic constraints / key usage / SAN, if present:"
  openssl x509 -in "$file" -noout -ext basicConstraints,keyUsage,extendedKeyUsage,subjectAltName || true
  echo
}

inspect_csr() {
  local title="$1"
  local file="$2"
  echo "========== $title =========="
  echo "file: $file"
  openssl req -in "$file" -noout -subject -verify
  echo
}

match_key() {
  local title="$1"
  local cert="$2"
  local key="$3"
  local cert_pub
  local key_pub
  cert_pub="$(mktemp)"
  key_pub="$(mktemp)"
  openssl x509 -in "$cert" -noout -pubkey > "$cert_pub"
  openssl pkey -in "$key" -pubout > "$key_pub"
  if cmp -s "$cert_pub" "$key_pub"; then
    echo "$title : certificate public key matches the private key file"
  else
    echo "$title : MISMATCH between certificate and private key"
    rm -f "$cert_pub" "$key_pub"
    exit 1
  fi
  rm -f "$cert_pub" "$key_pub"
}

echo "========== private key checks =========="
echo "These checks confirm each key file is usable."
echo "They do not print the private key."
openssl pkey -in "$LAB/root.key" -check -noout
openssl pkey -in "$LAB/intermediate.key" -check -noout
openssl pkey -in "$LAB/leaf.key" -check -noout
echo

inspect_csr "intermediate CSR" "$LAB/intermediate.csr"
inspect_csr "leaf CSR" "$LAB/leaf.csr"

inspect_cert "root CA certificate" "$LAB/root.crt"
inspect_cert "intermediate CA certificate" "$LAB/intermediate.crt"
inspect_cert "leaf certificate" "$LAB/leaf.crt"

echo "========== public key match =========="
match_key "root" "$LAB/root.crt" "$LAB/root.key"
match_key "intermediate" "$LAB/intermediate.crt" "$LAB/intermediate.key"
match_key "leaf" "$LAB/leaf.crt" "$LAB/leaf.key"
echo

echo "========== names that should line up =========="
root_subject="$(openssl x509 -in "$LAB/root.crt" -noout -subject)"
root_issuer="$(openssl x509 -in "$LAB/root.crt" -noout -issuer)"
int_subject="$(openssl x509 -in "$LAB/intermediate.crt" -noout -subject)"
int_issuer="$(openssl x509 -in "$LAB/intermediate.crt" -noout -issuer)"
leaf_subject="$(openssl x509 -in "$LAB/leaf.crt" -noout -subject)"
leaf_issuer="$(openssl x509 -in "$LAB/leaf.crt" -noout -issuer)"

echo "root         $root_subject"
echo "root         $root_issuer"
echo "intermediate $int_subject"
echo "intermediate $int_issuer"
echo "leaf         $leaf_subject"
echo "leaf         $leaf_issuer"
echo

if [[ "$root_subject" == "${root_issuer/issuer=/subject=}" ]]; then
  echo "root check         : self-signed, subject matches issuer"
else
  echo "root check         : subject and issuer differ"
  exit 1
fi

if [[ "${int_issuer#issuer=}" == "${root_subject#subject=}" ]]; then
  echo "intermediate check : issuer matches root subject"
else
  echo "intermediate check : issuer does not match root subject"
  exit 1
fi

if [[ "${leaf_issuer#issuer=}" == "${int_subject#subject=}" ]]; then
  echo "leaf check         : issuer matches intermediate subject"
else
  echo "leaf check         : issuer does not match intermediate subject"
  exit 1
fi

echo
echo "========== fullchain.crt =========="
echo "A server would send this file: leaf first, then intermediate."
openssl crl2pkcs7 -nocrl -certfile "$LAB/fullchain.crt" | openssl pkcs7 -print_certs -noout
echo

echo "Inspect done."
echo "Look for:"
echo "  root         CA:TRUE, subject = issuer"
echo "  intermediate CA:TRUE, issuer = Week8 Lab Root CA"
echo "  leaf         CA:FALSE, SAN includes www.week8.lab"
echo "Next Week 8 step: verify the certificate chain."
