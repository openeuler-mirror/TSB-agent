#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$1"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=test-ca -keyout ca.key -out ca.pem
for role in server client; do
    openssl req -new -newkey rsa:2048 -nodes -subj /CN=localhost -keyout "$role.key" -out "$role.csr"
    printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth,clientAuth\n' \
        "${2:-IP:127.0.0.1,DNS:localhost}" > extensions
    openssl x509 -req -in "$role.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -days 1 -extfile extensions -out "$role.pem"
done
