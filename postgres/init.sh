#!/usr/bin/env bash
# Runs once on an empty data directory: one database and login role per component.
set -euo pipefail

create() { # <name> <password>
  psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres \
    -v name="$1" -v pass="$2" <<'SQL'
SELECT format('CREATE ROLE %I LOGIN PASSWORD %L', :'name', :'pass') \gexec
SELECT format('CREATE DATABASE %I OWNER %I', :'name', :'name') \gexec
SQL
}

create keycloak "$KEYCLOAK_DB_PASSWORD"
