#!/usr/bin/env bash
# Выпуск сертификата Let's Encrypt на один hostname через HTTP-01.
# Предусловия: A-запись hosto.sytes.net указывает на этот сервер, порт 80 открыт,
# nginx уже поднят с конфигом из deploy/nginx.conf (с заменённым hostname).
set -euo pipefail

HOST="${1:-hosto.sytes.net}"
EMAIL="${2:-admin@example.com}"

mkdir -p /var/www/certbot
certbot certonly --webroot -w /var/www/certbot \
  -d "$HOST" --email "$EMAIL" --agree-tos --non-interactive

echo "Certificate issued for $HOST"
echo "Renewal is handled by the certbot systemd timer; nginx reload:"
echo "  systemctl reload nginx"
