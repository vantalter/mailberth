# Operations

Use a disposable local development directory. Do not change DNS or firewall
rules. No instance or provider account has been verified.

Before a pilot, check inbound TCP 25 from a controlled external network.
[Oracle's egress restriction](https://docs.oracle.com/en-us/iaas/releasenotes/changes/f7e95770-9844-43db-916c-6ccbaf2cfe24/index.htm)
does not establish ingress reachability. From the VPS check the configured
relay certificate chain and hostname, TLS negotiation and authorized login
without sending. Record date, endpoints, result and redacted diagnostics.

[Brevo's settings](https://developers.brevo.com/docs/smtp-integration) specify
encrypted port 465. Require implicit TLS there or independently verify
mandatory STARTTLS before selecting another port. Refuse downgrade.
[Brevo's use cases](https://help.brevo.com/hc/en-us/articles/7924148470546-How-can-I-send-transactional-emails-with-Brevo)
cover transactional sending via clients. Obtain account-specific approval
for intended correspondence, verify domains and check actual plan limits.
Keep MX unchanged until all gates pass.

## Local administration

Use the [README setup](../README.md#local-preview) with a short path, a
private directory on a durable local filesystem and a dedicated unprivileged
account. Protect the config and all parent directories from other writers.
The example defaults to private administration. Unknown keys, queue
settings and relay credentials are rejected. A relay
profile only reserves a routing name. Use absolute paths, numeric byte
counts and DNS hostnames. Restart after changes. Initialization refuses
to overwrite an existing database. Run check-config after initialization.

On a host with permission to bind a Unix socket, continue in the same shell.

```sh
minimail_local() {
    target/debug/minimaild --config "$work/config.toml" "$@"
}
target/debug/minimaild --config "$work/config.toml" serve &
admin_pid=$!
# On a fresh directory, wait briefly for the admin socket.
for attempt in 1 2 3 4 5; do
    if test -S "$work/admin.sock"; then break; fi
    sleep 1
done
minimail_local domain add example.test --relay lab
minimail_local user add support@example.test
minimail_local alias add privacy@example.test support@example.test
minimail_local user list
minimail_local backup create --output "$work/snapshot.sqlite3"
minimail_local backup verify "$work/snapshot.sqlite3"
kill -TERM "$admin_pid"
wait "$admin_pid" || true
```

Use the terminal password prompt or pass one UTF-8 line via
`--password-stdin` from a private source. Avoid passwords in arguments.
Local parts allow letters, digits, underscores and hyphens in nonempty
dot-separated segments. They are case-insensitive. Aliases point directly
to logins and receive only unless created with `--allow-send`. Resetting
a password or disabling a user increments the auth generation. No
re-enable or deletion operation is exposed in this preview.

The daemon accepts one local request at a time. Run the CLI under the same
UID. It checks socket ownership and mode, plus peer credentials on Linux.
If startup fails, check permissions, the instance lock, SQLite integrity
and domain mappings. Never remove lock files, database journals or WAL
by hand. Stop the owner before offline operations. On restart only an owned
private socket with a refused connection can be unlinked. An interrupted
admin command may have committed. Inspect state before retrying.

## Backup and offline restore

Create a fresh file in a separate private directory. Keep enough free disk
for a full snapshot, the WAL and staging. The [SQLite backup API](https://www.sqlite.org/backup.html)
runs in 128-page steps with a five-minute copy deadline. A valid snapshot
needs both the database and its .sha256 sidecar. Discard an incomplete pair
after investigating storage errors. Protect both files together. SHA-256
detects accidental modification and provides no source authentication.
Only restore trusted snapshots. They contain password hashes and message
content. Save config separately and encrypt off-host copies. Plan daily
backups, seven daily and four weekly copies, and routine isolated drills.
Scheduling, retention and encryption are operator responsibilities.

After stopping the service, restore only if rollback is intended.

```sh
minimail_local restore --input "$work/snapshot.sqlite3" --offline --confirm
minimail_local check-config
```

Restore checks the digest, schema, account usage, foreign keys and every
payload hash. It stages on the target filesystem, checkpoints the old
database, retains it in a before-restore directory and replaces the live
pathname atomically. Unexpected sidecars or a damaged existing schema
can prevent replacement. In that case keep the original intact and use
a fresh isolated directory. Verify account and message counts before
resuming. Changes after the snapshot, including password resets and
disables, are rolled back. Reapply them before granting access. UIDVALIDITY
changes for every restored folder. A fresh host lacks any high-water mark
newer than the backup, so reset client caches on migration. Downtime lasts
through copy and verification. The recovery point is the last good snapshot.
No queue exists yet. M3 must introduce a new migration and hold restored jobs.

Exit codes are 0 for success, 1 for internal or integrity failure, 2 for
invalid arguments or settings, 3 for missing or disabled resources, 4 for
conflict and 5 for temporary storage or I/O failure.

## Inbound SMTP lab

Keep MX records unchanged. Provision the synthetic accounts first. On a
host with permission to bind both sockets, use the README's disposable
configuration. For a plaintext loopback test append these lines to it.

```toml
[smtp.inbound]
listen = ["127.0.0.1:2525"]
starttls = false
```

For STARTTLS set `starttls = true` and add the example's `[tls]` section
with absolute paths to a matching certificate chain and private key.
Use regular files, protect the key with mode 0600, and include the server
hostname in the leaf's subject alternative names. The loader checks dates,
the leaf name and key pairing. Clients must verify trust independently.
A non-loopback bind requires offering STARTTLS. SMTP remains opportunistic.

Run `minimail_local check-config` then `minimail_local serve` in the foreground.
Check-config validates settings and files without opening ports. A failed
bind aborts startup. Restart after certificate changes. The service may
consult the system DNS resolver for mail authentication. The automated
tests instead use offline records or an unavailable verifier.

Use `cargo test --locked --lib smtp::` to exercise isolated sessions and
`cargo test --locked --lib tcp_listener_round_trip -- --ignored` for a
disposable TCP listener. No test needs external SMTP or provider credentials.
On storage errors the sender should retry. Check the disk floor, quota,
database health, active recipient identities and worker saturation. A lost
reply after commit can cause duplicate mail on retry.
