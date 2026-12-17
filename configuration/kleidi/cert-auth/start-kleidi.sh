#!/usr/bin/env bash
# Example script to run Kleidi with Vault mTLS cert auth in a standalone non-root container (UID/GID 65532).
# Before starting, configure auth/cert in Vault and ensure /etc/kleidi/tls/* are readable by UID/GID 65532.
set -euo pipefail

docker run -d --restart always \
  --net=host --name kleidi \
  --user 65532:65532 \
  -v /etc/kleidi/vault-config-cert.json:/etc/kleidi/config.json:ro \
  -v /var/run/kleidi/:/var/run/kleidi/:rw \
  -v /etc/kleidi/tls/ca.crt:/etc/ssl/certs/vault-cert.pem:ro \
  -v /etc/kleidi/tls/client.crt:/etc/ssl/certs/clientcert-intermediate.pem:ro \
  -v /etc/kleidi/tls/client.key:/etc/ssl/certs/clientkey-intermediate.pem:ro \
  --env-file /etc/kleidi/kleidi.env \
  ghcr.io/beezy-dev/kleidi-kms-plugin:pure-latest \
  -provider=hvault -mode=standalone -configfile=/etc/kleidi/config.json -listen=unix:///var/run/kleidi/kms.socket -socket-mode=0600
