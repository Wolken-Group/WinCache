#!/usr/bin/env bash
# Prüft packaging/sign-release.sh: ohne Schlüssel kein Fehler und keine Signatur, mit Schlüssel gültige Ed25519-Signatur,
# kaputter Schlüssel -> Fehler.
set -euo pipefail
cd "$(dirname "$0")/.."
t="$(mktemp -d)"; trap 'rm -rf "$t"' EXIT
mkdir "$t/dist"; printf 'abc  wincache_1_amd64.deb\n' > "$t/dist/SHA256SUMS"

env -u UPDATE_SIGNING_KEY bash packaging/sign-release.sh "$t/dist" >/dev/null
[ ! -e "$t/dist/SHA256SUMS.sig" ] || { echo "FAIL: Signatur ohne Schlüssel"; exit 1; }
echo "PASS ohne Schlüssel: keine Signatur, kein Fehler"

openssl genpkey -algorithm ed25519 -out "$t/k.pem"
openssl pkey -in "$t/k.pem" -pubout -out "$t/p.pem"
UPDATE_SIGNING_KEY="$(cat "$t/k.pem")" bash packaging/sign-release.sh "$t/dist" >/dev/null
base64 -d "$t/dist/SHA256SUMS.sig" > "$t/sig"
openssl pkeyutl -verify -pubin -inkey "$t/p.pem" -rawin -in "$t/dist/SHA256SUMS" -sigfile "$t/sig" >/dev/null
echo "PASS Signatur ist gültig"

printf 'x\n' >> "$t/dist/SHA256SUMS"
if openssl pkeyutl -verify -pubin -inkey "$t/p.pem" -rawin -in "$t/dist/SHA256SUMS" -sigfile "$t/sig" >/dev/null 2>&1; then
  echo "FAIL: geänderte Datei besteht die Prüfung"; exit 1
fi
echo "PASS geänderte SHA256SUMS bestehen die Prüfung nicht"

if UPDATE_SIGNING_KEY="kein schlüssel" bash packaging/sign-release.sh "$t/dist" >/dev/null 2>&1; then
  echo "FAIL: kaputter Schlüssel akzeptiert"; exit 1
fi
echo "PASS kaputter Schlüssel führt zum Fehler"
echo "alle Prüfungen bestanden"
