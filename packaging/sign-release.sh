#!/usr/bin/env bash
# Signiert dist/SHA256SUMS mit einem Ed25519-Schlüssel (optional).
#
# Der private Schlüssel (PEM, "BEGIN PRIVATE KEY") steht in der Umgebungsvariable UPDATE_SIGNING_KEY
# (im Build als Repository-Secret gleichen Namens). Ohne Schlüssel wird nichts signiert und das Skript
# endet erfolgreich – der Build bricht nie wegen eines fehlenden Secrets.
#
# Ergebnis: <Verzeichnis>/SHA256SUMS.sig (Base64). Der passende öffentliche Schlüssel wird im
# Web-Interface von WinCache hinterlegt (Update-Einstellungen); danach installiert WinCache nur noch
# Updates mit gültiger Signatur.
#
# Schlüsselpaar erzeugen:
#   openssl genpkey -algorithm ed25519 -out update-signing.pem     (privat; als Secret hinterlegen)
#   openssl pkey -in update-signing.pem -pubout                    (öffentlich; ins Web-Interface)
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
openssl pkeyutl -sign -inkey "$work/key.pem" -rawin -in "$sums" -out "$work/sig"
base64 -w0 "$work/sig" > "$dir/SHA256SUMS.sig"
echo >> "$dir/SHA256SUMS.sig"

# Gegenprobe mit dem abgeleiteten öffentlichen Schlüssel
openssl pkey -in "$work/key.pem" -pubout -out "$work/pub.pem"
openssl pkeyutl -verify -pubin -inkey "$work/pub.pem" -rawin -in "$sums" -sigfile "$work/sig" >/dev/null
echo "SHA256SUMS signiert (Ed25519). Öffentlicher Schlüssel:"
cat "$work/pub.pem"
