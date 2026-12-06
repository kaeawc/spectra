#!/bin/sh
# Regenerates the throwaway TLS fixtures the Postgres connector tests use (pg_tls tests). The keys
# protect nothing: they sign certificates for 127.0.0.1 that only an in-process fake server
# presents. Valid for 100 years so the tests never expire.
set -eu
cd "$(dirname "$0")"
w=$(mktemp -d)
trap 'rm -rf "$w"' EXIT
ec() { openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$1" -out "$2" -subj "$3" 2>/dev/null; }
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$w/ca.key" -out ca.pem -days 36500 \
  -subj "/CN=spectra test ca" -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign 2>/dev/null
leaf() { # name san
  ec "$1.key.pem" "$w/$1.csr" "/CN=$1"
  printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' "$2" >"$w/$1.ext"
  openssl x509 -req -in "$w/$1.csr" -CA ca.pem -CAkey "$w/ca.key" -CAcreateserial -out "$1.pem" -days 36500 -extfile "$w/$1.ext" 2>/dev/null
}
leaf server "DNS:localhost,IP:127.0.0.1"
leaf other "DNS:other.example"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout selfsigned.key.pem -out selfsigned.pem -days 36500 \
  -subj "/CN=localhost" -addext subjectAltName=DNS:localhost,IP:127.0.0.1 2>/dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout selfother.key.pem -out selfother.pem -days 36500 \
  -subj "/CN=other.example" -addext subjectAltName=DNS:other.example 2>/dev/null
# Self-signed certificates with an ExtendedKeyUsage, for the pinned-leaf usage check (the
# certificate itself is the root, so only the PEM is kept).
for eku in clientAuth serverAuth; do
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$w/self$eku.key" -out "self$eku.pem" -days 36500 \
    -subj "/CN=localhost" -addext subjectAltName=DNS:localhost,IP:127.0.0.1 -addext extendedKeyUsage=$eku 2>/dev/null
done
