#!/bin/sh
# Regenerates the throwaway TLS fixtures the MongoDB client tests use (tlsCAFile, client
# certificates, MONGODB-X509). The keys protect nothing: a test CA, a server certificate for
# 127.0.0.1 that only an in-process fake server presents, and a client certificate it asks for.
# Valid for 100 years so the tests never expire.
set -eu
cd "$(dirname "$0")"
w=$(mktemp -d)
trap 'rm -rf "$w"' EXIT
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$w/ca.key" -out ca.pem -days 36500 \
  -subj "/CN=spectra mongo test ca" -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign 2>/dev/null
leaf() { # name subject ext
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$w/$1.key" -out "$w/$1.csr" -subj "$2" 2>/dev/null
  printf '%s\nbasicConstraints=CA:FALSE\n' "$3" >"$w/$1.ext"
  openssl x509 -req -in "$w/$1.csr" -CA ca.pem -CAkey "$w/ca.key" -CAserial "$w/ca.srl" -CAcreateserial -out "$w/$1.crt" -days 36500 -extfile "$w/$1.ext" 2>/dev/null
  openssl pkcs8 -topk8 -nocrypt -in "$w/$1.key" -out "$w/$1.p8" 2>/dev/null
}
leaf server "/CN=localhost" "subjectAltName=DNS:localhost,IP:127.0.0.1
extendedKeyUsage=serverAuth"
leaf client "/CN=spectra/OU=ops/O=spectra test" "extendedKeyUsage=clientAuth"
cp "$w/server.crt" server.pem
cp "$w/server.p8" server.key.pem
# tlsCertificateKeyFile: the certificate followed by its key, as mongod's docs show it.
cat "$w/client.crt" "$w/client.p8" >client.pem
