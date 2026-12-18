#!/usr/bin/env bash
# Integrationstests: baut das Projekt, startet Test-Ursprung (:9000) und Cache (:18080 / Admin :18081),
# führt tests/test_cache.py aus und danach tests/test_update.py (eigener GitHub-Mock auf :9100).
# Nur die selbst gestarteten Prozesse werden beendet.
set -euo pipefail
cd "$(dirname "$0")/.."

cargo build --release

TMP="$(mktemp -d)"
python3 tests/mock_origin.py 9000 &
MOCK=$!
./target/release/wincache \
  --listen 127.0.0.1:18080 --admin-listen 127.0.0.1:18081 \
  --data-dir "$TMP/data" --cache-dir "$TMP/cache" --upstream-base http://127.0.0.1:9000 \
  --slice-kb 1024 --admin-token secret --evict-grace-secs 0 --sweep-secs 3600 --update-check-hours 0 &
CACHE=$!
trap 'kill "$MOCK" "$CACHE" 2>/dev/null || true; rm -rf "$TMP"' EXIT

sleep 1.5
python3 -I tests/test_cache.py
python3 -I tests/test_update.py ./target/release/wincache
