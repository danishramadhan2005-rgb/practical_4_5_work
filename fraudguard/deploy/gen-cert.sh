#!/bin/sh
# Самоподписанный сертификат для localhost (только для учебного стенда)
set -e
mkdir -p "$(dirname "$0")/nginx/certs"
cd "$(dirname "$0")/nginx/certs"
openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -keyout server.key -out server.crt
echo "Сертификат создан: $(pwd)/server.crt"
