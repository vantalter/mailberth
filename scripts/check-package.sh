#!/bin/sh
# Linux native smoke test. No root, system service, DNS or provider required.
set -eu
umask 077
dist=$(cd "${1:-local/dist}" && pwd)
target=$(rustc -vV | sed -n 's/^host: //p')
work=$(mktemp -d)
pid=
cleanup() {
    if [ -n "$pid" ]; then
        kill -TERM "$pid" 2>/dev/null || true
        wait "$pid" || true
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT
cd "$dist"
sha256sum -c minimaild-*-"$target".sha256
tar -xzf minimaild-*-"$target".tar.gz -C "$work"
cd "$work/minimaild"
sed "s|/usr/local/bin/minimaild|$PWD/minimaild|g" deploy/minimaild.service > "$work/minimaild.service"
systemd-analyze verify "$work/minimaild.service"
sh -n deploy/renew-tls.sh
sed -e "s|/var/lib/minimaild|$work/data|" -e "s|/run/minimaild/admin.sock|$work/run/admin.sock|" config/example.toml > "$work/config.toml"
port=$(python3 -c 'import socket
with socket.socket() as s:
    s.bind(("127.0.0.1",0))
    print(s.getsockname()[1])')
cat >> "$work/config.toml" <<CONFIG
[imap]
listen = ["127.0.0.1:$port"]
[tls]
cert_file = "$work/cert.pem"
key_file = "$work/key.pem"
CONFIG
new_pair() {
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=mail.example.test \
        -addext subjectAltName=DNS:mail.example.test -keyout "$work/key.pem" \
        -out "$work/cert.pem" 2>"$work/generate.log"
}
run_cli() {
    ./minimaild --config "$work/config.toml" "$@"
}
new_pair
run_cli init
run_cli check-config
./minimaild --config "$work/config.toml" serve &
pid=$!
for i in $(seq 1 100); do
    if run_cli status --json > "$work/status" 2>/dev/null; then break; fi
    sleep 0.1
done
run_cli doctor --listeners
run_cli status --json
cp "$work/cert.pem" "$work/old.pem"
new_pair
mv "$work/cert.pem" "$work/next.pem"
cp "$work/old.pem" "$work/cert.pem"
if run_cli reload-tls; then exit 1; fi
check_identity() {
    python3 - "$port" "$1" <<'PY'
import socket, ssl, sys
context = ssl.create_default_context(cafile=sys.argv[2])
with socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=5) as conn:
    with context.wrap_socket(conn, server_hostname="mail.example.test") as secure:
        assert secure.recv(64).startswith(b"* OK")
PY
}
check_identity "$work/old.pem"
mv "$work/next.pem" "$work/cert.pem"
run_cli reload-tls
check_identity "$work/cert.pem"
kill -HUP "$pid"
run_cli backup create --output "$work/snapshot"
run_cli backup verify "$work/snapshot"
kill -TERM "$pid"
wait "$pid"
pid=
test ! -e "$work/run/admin.sock"
run_cli restore --input "$work/snapshot" --offline --confirm
run_cli doctor
