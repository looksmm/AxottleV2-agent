#!/bin/sh
set -eu
[ "$(id -u)" = 0 ]
command -v python3 >/dev/null
command -v systemctl >/dev/null
lib=/usr/local/lib/axottle-site-recovery
install -d -o root -g root -m 755 "$lib"
install -o root -g root -m 644 "$(dirname "$0")/recover.py" "$lib/recover.py.new"
mv -f "$lib/recover.py.new" "$lib/recover.py"
hooks=/etc/letsencrypt/renewal-hooks/deploy
[ -d "$hooks" ] || install -d -o root -g root -m 755 "$hooks"
install -o root -g root -m 755 "$(dirname "$0")/renew-nginx.sh" "$hooks/axottle-selfsteal-nginx.new"
mv -f "$hooks/axottle-selfsteal-nginx.new" "$hooks/axottle-selfsteal-nginx"
cat >/etc/systemd/system/axottle-site-recovery.service <<'UNIT'
[Unit]
Description=Restore read access to published Axottle SelfSteal sites
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I /usr/local/lib/axottle-site-recovery/recover.py
StateDirectory=axottle-site-recovery
StateDirectoryMode=0700
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=-/var/lib/axottle
PrivateTmp=yes
RestrictAddressFamilies=AF_UNIX
TimeoutStartSec=30
UNIT
cat >/etc/systemd/system/axottle-site-recovery.timer <<'UNIT'
[Unit]
Description=Check published Axottle SelfSteal sites
[Timer]
OnBootSec=15s
OnUnitInactiveSec=25s
AccuracySec=3s
[Install]
WantedBy=timers.target
UNIT
systemctl daemon-reload
systemctl enable --now axottle-site-recovery.timer
systemctl start axottle-site-recovery.service
