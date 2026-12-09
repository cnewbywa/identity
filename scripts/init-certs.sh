#!/usr/bin/env bash
# Creates .certs for local HTTPS when missing or about to expire.
# usage: init-certs.sh   (the folder is gitignored)
#
# One certificate for every name below localtest.me, so that Keycloak and every app can use it: the
# apps read it from this folder.
#
# The certificate authority signs one certificate and its key is then thrown away, and it may only
# name localtest.me: trusting ca.crt on your machine therefore can not be used against other sites.
set -euo pipefail

dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
certs="$dir/.certs"

# The containers read the certificates only when they start. Compose recreates the ones labelled with
# CERT_ID when it changes, so a renewal reaches them on the next "up".
record_id() {
  local id
  id=$(openssl x509 -noout -fingerprint -sha256 -in "$certs/server.crt" | cut -d= -f2 | tr -d ':')
  (umask 077 && touch "$dir/.env")
  # No "sed -i": GNU and BSD (macOS) take it differently.
  # The copy holds the same secrets, so it is just as private.
  (umask 077 && { grep -v '^CERT_ID=' "$dir/.env" >"$dir/.env.new" || [[ $? -eq 1 ]]; }) # 1: empty
  cat "$dir/.env.new" >"$dir/.env" && rm "$dir/.env.new"
  [[ ! -s $dir/.env || -z $(tail -c1 "$dir/.env") ]] || echo >> "$dir/.env"
  echo "CERT_ID=$id" >> "$dir/.env"
}

# Kept while everything is there and valid for another 30 days.
if [[ -s $certs/server.key && -s $certs/truststore.p12 ]] &&
  openssl x509 -checkend 2592000 -noout -in "$certs/server.crt" >/dev/null 2>&1; then
  record_id
  exit 0
fi

# Signing with "req -CA" and "pkcs12 -jdktrust" arrived in OpenSSL 3.2.
version=$(openssl version 2>/dev/null || true)
if [[ ! $version =~ ^OpenSSL\ ([0-9]+)\.([0-9]+) ]] ||
  ((BASH_REMATCH[1] < 3 || (BASH_REMATCH[1] == 3 && BASH_REMATCH[2] < 2))); then
  echo "init-certs.sh needs OpenSSL 3.2 or newer, found: ${version:-none}" >&2
  exit 1
fi

# Git Bash on Windows would otherwise rewrite the subjects below as if they were paths.
export MSYS2_ARG_CONV_EXCL='/CN='

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -days 825 \
  -subj "/CN=Unnamed local development CA" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
  -addext "keyUsage=critical,keyCertSign" \
  -addext "nameConstraints=critical,permitted;DNS:localtest.me" \
  -keyout "$work/ca.key" -out "$work/ca.crt"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -days 825 \
  -subj "/CN=localtest.me" \
  -addext "basicConstraints=critical,CA:FALSE" \
  -addext "keyUsage=critical,digitalSignature" \
  -addext "extendedKeyUsage=serverAuth" \
  -addext "subjectAltName=DNS:*.localtest.me" \
  -CA "$work/ca.crt" -CAkey "$work/ca.key" \
  -keyout "$work/server.key" -out "$work/server.crt"
# For the Java services. It holds only the public certificate, so the password protects nothing.
openssl pkcs12 -export -nokeys -in "$work/ca.crt" -jdktrust anyExtendedKeyUsage \
  -passout pass:changeit -out "$work/truststore.p12"

mkdir -p "$certs"
chmod 700 "$certs" # the files are readable by the containers, the folder only by you
for file in ca.crt server.crt server.key truststore.p12; do
  install -m 644 "$work/$file" "$certs/$file"
done
record_id
echo "New local certificates in .certs. Browsers need to trust .certs/ca.crt (see README.md)."
