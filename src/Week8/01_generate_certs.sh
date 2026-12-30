#!/usr/bin/env bash
# Week 8 lab: generate a small private PKI.
# Creates a root CA, an intermediate CA, and a leaf certificate
# for www.week8.lab. This is a lab CA, not a public internet CA.
#
# Private keys stay in lab/*.key. Do not copy them into notes or git.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
LAB="$ROOT/lab"
CONF="$ROOT/conf"

mkdir -p "$LAB"
chmod 700 "$LAB"

echo "Week 8 generate certificates"
echo "Lab directory : $LAB"
echo

echo "1. Generate the lab root CA"
echo "   The root is self-signed. Subject and issuer will be the same CA."
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$LAB/root.key" \
  -out "$LAB/root.crt" \
  -days 3650 \
  -sha256 \
  -config "$CONF/root.cnf"
chmod 600 "$LAB/root.key"
echo "   wrote lab/root.key   (private, keep secret)"
echo "   wrote lab/root.crt   (public certificate)"
echo

echo "2. Generate the intermediate CA key and CSR"
echo "   The CSR carries the intermediate public key and name."
echo "   The intermediate private key signs the CSR."
openssl genrsa -out "$LAB/intermediate.key" 2048
chmod 600 "$LAB/intermediate.key"
openssl req -new \
  -key "$LAB/intermediate.key" \
  -out "$LAB/intermediate.csr" \
  -config "$CONF/intermediate_req.cnf"
echo "   wrote lab/intermediate.key"
echo "   wrote lab/intermediate.csr"
echo

echo "3. Root CA signs the intermediate CSR"
echo "   The root private key signs. The result is a CA:TRUE certificate."
openssl x509 -req \
  -in "$LAB/intermediate.csr" \
  -CA "$LAB/root.crt" \
  -CAkey "$LAB/root.key" \
  -CAcreateserial \
  -out "$LAB/intermediate.crt" \
  -days 1825 \
  -sha256 \
  -extfile "$CONF/intermediate_ext.cnf" \
  -extensions v3_intermediate
echo "   wrote lab/intermediate.crt"
echo

echo "4. Generate the website key and CSR"
echo "   This key pair belongs to the lab website, not to a CA."
openssl genrsa -out "$LAB/leaf.key" 2048
chmod 600 "$LAB/leaf.key"
openssl req -new \
  -key "$LAB/leaf.key" \
  -out "$LAB/leaf.csr" \
  -config "$CONF/leaf_req.cnf"
echo "   wrote lab/leaf.key"
echo "   wrote lab/leaf.csr"
echo

echo "5. Intermediate CA signs the website CSR"
echo "   The leaf certificate has CA:FALSE and SAN DNS:www.week8.lab."
openssl x509 -req \
  -in "$LAB/leaf.csr" \
  -CA "$LAB/intermediate.crt" \
  -CAkey "$LAB/intermediate.key" \
  -CAcreateserial \
  -out "$LAB/leaf.crt" \
  -days 365 \
  -sha256 \
  -extfile "$CONF/leaf_ext.cnf" \
  -extensions v3_leaf
echo "   wrote lab/leaf.crt"
echo

echo "6. Build the chain file a server would send"
echo "   fullchain.crt = leaf certificate + intermediate certificate"
echo "   The root is not required in this file. The client already trusts it."
cat "$LAB/leaf.crt" "$LAB/intermediate.crt" > "$LAB/fullchain.crt"
echo "   wrote lab/fullchain.crt"
echo

echo "Generate done."
echo "Next: ./02_inspect_certs.sh"
echo "Keep lab/*.key secret. Certificates and CSRs are public."
