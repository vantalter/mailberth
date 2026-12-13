#!/bin/sh
# Linux ACME deploy hook. Run as root with trusted fullchain and key paths.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
umask 077
[ "$#" = 2 ] && [ "$(id -u)" = 0 ] || exit 2
case "$1" in /*) ;; *) exit 2 ;; esac
case "$2" in /*) ;; *) exit 2 ;; esac
cd /etc/minimaild/tls
exec 9>.renew.lock
flock -n 9
old=$(readlink current || true)
[ -n "$old" ] || [ ! -e current ] || exit 1
dir=$(mktemp -d version.XXXXXXXX)
install -m 0600 -o minimaild -g minimaild -- "$1" "$dir/fullchain.pem"
install -m 0600 -o minimaild -g minimaild -- "$2" "$dir/privkey.pem"
chgrp minimaild "$dir"
chmod 0750 "$dir"
link=".current-$$"
ln -s -- "$dir" "$link"
mv -Tf -- "$link" current
if runuser -u minimaild -- /usr/local/bin/minimaild check-config &&
    systemctl reload minimaild.service
then
    exit 0
fi
# Keep previous versions private for operator inspection and rollback.
if [ -n "$old" ]; then
    ln -s -- "$old" "$link"
    mv -Tf -- "$link" current
    systemctl reload minimaild.service || echo "Check active certificate immediately" >&2
else
    rm -- current
fi
exit 1
