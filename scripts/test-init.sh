#!/usr/bin/env bash
# Tests init-env.sh and init-certs.sh on a throwaway copy of the repository layout.
set -uo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
failures=0

check() { # <description> <command...>
  local what=$1
  shift
  if "$@"; then echo "ok   $what"; else
    echo "FAIL $what"
    failures=$((failures + 1))
  fi
}
once() { [[ $(grep -c "^$1=." "$env") -eq 1 ]]; }

mkdir -p "$tmp/scripts"
cp "$root/scripts/init-env.sh" "$root/scripts/init-certs.sh" "$tmp/scripts/"
env="$tmp/.env"
certs="$tmp/.certs"

check "a first run" "$tmp/scripts/init-env.sh"
check "makes a secret" once POSTGRES_PASSWORD
check "records the certificate" once CERT_ID
check "the server certificate is signed by the local authority" \
  openssl verify -CAfile "$certs/ca.crt" "$certs/server.crt"
check "the certificate covers every name below localtest.me" \
  grep -q 'DNS:\*.localtest.me' <(openssl x509 -noout -ext subjectAltName -in "$certs/server.crt")
check "the authority is named as intended" \
  grep -q "Unnamed local development CA" <(openssl x509 -noout -subject -in "$certs/ca.crt")
check "there is a truststore" [ -s "$certs/truststore.p12" ]

first=$(<"$env")
check "a second run" "$tmp/scripts/init-env.sh"
check "changes nothing" [ "$(sort "$env")" = "$(sort <<<"$first")" ]

# An empty value counts as missing, and a last line without a newline stays a line of its own.
printf 'POSTGRES_PASSWORD=\nOWN=kept' >"$env"
check "a run over an edited file" "$tmp/scripts/init-env.sh"
check "fills the empty secret" once POSTGRES_PASSWORD
check "keeps what was there" grep -qx 'OWN=kept' "$env"
check "leaves nothing temporary" [ ! -e "$env.new" ]

[[ $failures -eq 0 ]] || { echo "$failures failed" >&2; exit 1; }
