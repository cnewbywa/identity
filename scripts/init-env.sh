#!/usr/bin/env bash
# Creates .env with random local-only secrets when it does not exist, then the local certificates.
# usage: init-env.sh   (the file is gitignored; existing values are kept)
set -euo pipefail

dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
file="$dir/.env"

secret() { head -c 24 /dev/urandom | base64 | tr -d '/+=\n' | head -c 32; }

# No "sed -i": GNU and BSD (macOS) take it differently.
drop_line() { # <pattern>
  grep -v "$1" "$file" >"$file.new" || [[ $? -eq 1 ]] # 1: no line is left
  cat "$file.new" >"$file" && rm "$file.new"
}

umask 077
touch "$file"
chmod 600 "$file"
[[ ! -s $file || -z $(tail -c1 "$file") ]] || echo >> "$file" # end the last line
for name in POSTGRES_PASSWORD KEYCLOAK_DB_PASSWORD KEYCLOAK_ADMIN_PASSWORD BFF_CLIENT_SECRET; do
  drop_line "^$name=$" # an empty value counts as missing
  grep -q "^$name=." "$file" || echo "$name=$(secret)" >> "$file"
done

"$(dirname "${BASH_SOURCE[0]}")/init-certs.sh"
