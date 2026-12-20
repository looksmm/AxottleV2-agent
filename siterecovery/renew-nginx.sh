#!/bin/sh
# Certbot deploy hook for certificates used by a managed SelfSteal vhost.
set -eu
case ${RENEWED_LINEAGE:-} in /etc/letsencrypt/live/*) ;; *) exit 0 ;; esac
domain=${RENEWED_LINEAGE##*/}
case $domain in ''|*[!a-z0-9.-]*) exit 0 ;; esac
conf=/etc/nginx/conf.d/axottle-decoy-domain-$(printf '%s' "$domain" | tr . -).conf
[ -f "$conf" ] || exit 0
grep -Fqx "    ssl_certificate $RENEWED_LINEAGE/fullchain.pem;" "$conf" || exit 0
systemctl is-active --quiet nginx.service || exit 0
nginx -t && systemctl reload nginx.service
