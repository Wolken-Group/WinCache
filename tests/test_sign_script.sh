#!/usr/bin/env bash
# Prüft packaging/sign-release.sh: ohne Schlüssel kein Fehler und keine Signatur, mit Schlüssel (Ed25519, RSA, ECDSA) gültige Signatur,
# kaputter Schlüssel -> Fehler.
set -euo pipefail
cd "$(dirname "$0")/.."
t="$(mktemp -d)"; trap 'rm -rf "$t"' EXIT
mkdir "$t/dist"; printf 'abc  wincache_1_amd64.deb\n' > "$t/dist/SHA256SUMS"

env -u UPDATE_SIGNING_KEY bash packaging/sign-release.sh "$t/dist" >/dev/null
[ ! -e "$t/dist/SHA256SUMS.sig" ] || { echo "FAIL: Signatur ohne Schlüssel"; exit 1; }
echo "PASS ohne Schlüssel: keine Signatur, kein Fehler"

for gen in "ed25519" "RSA -pkeyopt rsa_keygen_bits:2048" "EC -pkeyopt ec_paramgen_curve:P-256" "EC -pkeyopt ec_paramgen_curve:P-384"; do
  rm -f "$t/dist/SHA256SUMS.sig"
  # shellcheck disable=SC2086
  openssl genpkey -algorithm $gen -out "$t/k.pem" 2>/dev/null
  UPDATE_SIGNING_KEY="$(cat "$t/k.pem")" bash packaging/sign-release.sh "$t/dist" >/dev/null
  [ -s "$t/dist/SHA256SUMS.sig" ] || { echo "FAIL: keine Signatur für $gen"; exit 1; }
  echo "PASS Signatur erzeugt und geprüft ($gen)"
done
openssl pkey -in "$t/k.pem" -pubout -out "$t/p.pem"
base64 -d "$t/dist/SHA256SUMS.sig" > "$t/sig"
openssl dgst -sha384 -verify "$t/p.pem" -signature "$t/sig" "$t/dist/SHA256SUMS" >/dev/null
echo "PASS Signatur ist gültig (unabhängig geprüft)"

printf 'x\n' >> "$t/dist/SHA256SUMS"
if openssl dgst -sha384 -verify "$t/p.pem" -signature "$t/sig" "$t/dist/SHA256SUMS" >/dev/null 2>&1; then
  echo "FAIL: geänderte Datei besteht die Prüfung"; exit 1
fi
echo "PASS geänderte SHA256SUMS bestehen die Prüfung nicht"

if UPDATE_SIGNING_KEY="kein schlüssel" bash packaging/sign-release.sh "$t/dist" >/dev/null 2>&1; then
  echo "FAIL: kaputter Schlüssel akzeptiert"; exit 1
fi
echo "PASS kaputter Schlüssel führt zum Fehler"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:1024 -out "$t/small.pem" 2>/dev/null
if UPDATE_SIGNING_KEY="$(cat "$t/small.pem")" bash packaging/sign-release.sh "$t/dist" >/dev/null 2>&1; then
  echo "FAIL: zu kleiner RSA-Schlüssel akzeptiert"; exit 1
fi
echo "PASS zu kleiner RSA-Schlüssel führt zum Fehler"
echo "alle Prüfungen bestanden"
