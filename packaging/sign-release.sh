#!/usr/bin/env bash
# Signiert dist/SHA256SUMS mit einem privaten Schlüssel beliebiger gängiger Art (optional):
# Ed25519, RSA (ab 2048 Bit, PKCS#1 v1.5 mit SHA-256) oder ECDSA P-256 (SHA-256) / P-384 (SHA-384).
# Das Verfahren folgt dem Schlüssel; WinCache leitet es aus dem hinterlegten öffentlichen Schlüssel ab.
#
# Der private Schlüssel (PEM, "BEGIN PRIVATE KEY") steht in der Umgebungsvariable UPDATE_SIGNING_KEY
# (im Build als Repository-Secret gleichen Namens). Ohne Schlüssel wird nichts signiert und das Skript
# endet erfolgreich – der Build bricht nie wegen eines fehlenden Secrets.
#
# Ergebnis: <Verzeichnis>/SHA256SUMS.sig (Base64). Der passende öffentliche Schlüssel wird im
# Web-Interface von WinCache hinterlegt (Update-Einstellungen); danach installiert WinCache nur noch
# Updates mit gültiger Signatur.
#
# Schlüsselpaar erzeugen (Beispiele; privat als Secret hinterlegen, öffentlich ins Web-Interface):
#   openssl genpkey -algorithm ed25519 -out update-signing.pem
#   openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out update-signing.pem
#   openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out update-signing.pem
#   openssl pkey -in update-signing.pem -pubout
#
# Aufruf: packaging/sign-release.sh [Verzeichnis, Standard: dist]
set -euo pipefail

dir="${1:-dist}"
sums="$dir/SHA256SUMS"

if [ -z "${UPDATE_SIGNING_KEY:-}" ]; then
  echo "Kein UPDATE_SIGNING_KEY gesetzt – Release wird nicht signiert."
  exit 0
fi
[ -f "$sums" ] || { echo "$sums fehlt" >&2; exit 1; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
umask 077
printf '%s\n' "$UPDATE_SIGNING_KEY" > "$work/key.pem"

if ! openssl pkey -in "$work/key.pem" -noout 2>/dev/null; then
  echo "UPDATE_SIGNING_KEY ist kein gültiger privater Schlüssel (PEM) – es wird nicht signiert." >&2
  exit 1
fi
info="$(openssl pkey -in "$work/key.pem" -noout -text 2>/dev/null | tr '\n' ' ')"
openssl pkey -in "$work/key.pem" -pubout -out "$work/pub.pem"
case "$info" in
  ED25519*)
    kind="Ed25519"
    openssl pkeyutl -sign -inkey "$work/key.pem" -rawin -in "$sums" -out "$work/sig"
    openssl pkeyutl -verify -pubin -inkey "$work/pub.pem" -rawin -in "$sums" -sigfile "$work/sig" >/dev/null ;;
  *"ASN1 OID: secp384r1"*)
    kind="ECDSA P-384"
    openssl dgst -sha384 -sign "$work/key.pem" -out "$work/sig" "$sums"
    openssl dgst -sha384 -verify "$work/pub.pem" -signature "$work/sig" "$sums" >/dev/null ;;
  *"ASN1 OID: prime256v1"*)
    kind="ECDSA P-256"
    openssl dgst -sha256 -sign "$work/key.pem" -out "$work/sig" "$sums"
    openssl dgst -sha256 -verify "$work/pub.pem" -signature "$work/sig" "$sums" >/dev/null ;;
  *"modulus:"*)
    kind="RSA"
    bits="$(printf '%s' "$info" | sed -n 's/.*(\([0-9]*\) bit.*/\1/p')"
    if [ "${bits:-0}" -lt 2048 ]; then echo "RSA-Schlüssel zu klein (mindestens 2048 Bit)" >&2; exit 1; fi
    openssl dgst -sha256 -sign "$work/key.pem" -out "$work/sig" "$sums"
    openssl dgst -sha256 -verify "$work/pub.pem" -signature "$work/sig" "$sums" >/dev/null ;;
  *)
    echo "Nicht unterstützte Schlüsselart (unterstützt: Ed25519, RSA, ECDSA P-256/P-384)" >&2
    exit 1 ;;
esac
base64 -w0 "$work/sig" > "$dir/SHA256SUMS.sig"
echo >> "$dir/SHA256SUMS.sig"
echo "SHA256SUMS signiert ($kind). Öffentlicher Schlüssel:"
cat "$work/pub.pem"
