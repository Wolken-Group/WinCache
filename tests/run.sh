#!/usr/bin/env bash
# Integrationstests. Voraussetzung: PostgreSQL (>= 14) mit einem Benutzer, der Datenbanken anlegen darf, und psql.
# Verbindung: WINCACHE_TEST_PG (Standard postgresql://wincache:testpw@127.0.0.1:5432/postgres).
# Jede Testinstanz bekommt eine eigene Datenbank, die am Ende wieder gelöscht wird.
# Programm: WINCACHE_BIN (Standard target/release/wincache). Es werden nur die selbst gestarteten Prozesse beendet.
set -euo pipefail
cd "$(dirname "$0")/.."

if [ -z "${WINCACHE_BIN:-}" ]; then
  cargo build --release
  export WINCACHE_BIN="$PWD/target/release/wincache"
fi

python3 -I tests/test_cache.py
python3 -I tests/test_auth.py
python3 -I tests/test_https.py
python3 -I tests/test_update.py
python3 -I tests/test_supervise.py
python3 -I tests/test_disk.py
python3 -I tests/test_robust.py
bash tests/test_sign_script.sh
