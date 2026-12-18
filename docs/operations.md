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

See the [Linux rehearsal and pilot runbook](deployment.md) for systemd,
renewal, alert response, upgrades and recovery exercises.

## Homebrew service

Follow the [Homebrew setup](../README.md#homebrew) first. Installation
leaves initialization and startup to the operator. To build the latest
`main` instead of the pinned preview, use
`brew install --HEAD vantalter/mailberth/mailberth-cli` at the install step.

After `mailberth doctor` succeeds, run the service under the same account
that initialized the store. Use one instance per database.

```sh
brew services start mailberth-cli
mailberth status --json
brew services stop mailberth-cli
```

Startup is asynchronous. If the socket is unavailable, check
`brew services info mailberth-cli` and `$(brew --prefix)/var/log/mailberth.log`.
The socket lives at `$(brew --prefix)/var/mailberth/run/admin.sock`.
Use the same account for all CLI commands. Avoid `sudo`. Use high loopback
ports for protocol tests. Restart with `brew services restart mailberth-cli`
after editing configuration. A CLI `--config` override affects only that
invocation.

Keep a verified backup outside the data directory before upgrades.
Homebrew preserves existing config files and may install a new example
with a `.default` suffix. Stop the service before uninstalling.
Configuration and mail under the Homebrew prefix persist after uninstall.

## Local administration

Use the [README setup](../README.md#local-preview) with a short path, a
private directory on a durable local filesystem and a dedicated unprivileged
account. Protect the config and all parent directories from other writers.
The example defaults to private administration. Unknown keys are rejected. A relay
profile without credentials reserves a routing name for local use. Use absolute paths, numeric byte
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

Create a fresh file in a separate private directory outside `data_dir`;
`backup create` refuses an output directory inside it. Keep enough free disk
for a full snapshot, the WAL and staging. When the output shares the data
filesystem, `backup create` fails with a space error rather than consume
`min_free_disk_bytes`. The [SQLite backup API](https://www.sqlite.org/backup.html)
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
Restore places unfinished jobs on hold. Follow the reconciliation steps below.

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
bind aborts startup. Run `reload-tls` after certificate changes. The service may
consult the system DNS resolver for mail authentication. The automated
tests instead use offline records or an unavailable verifier.

Use `cargo test --locked --lib smtp::` to exercise isolated sessions and
`cargo test --locked --lib tcp_listener_round_trip -- --ignored` for a
disposable TCP listener. No test needs external SMTP or provider credentials.
On storage errors the sender should retry. Check the disk floor, quota,
database health, active recipient identities and worker saturation. A lost
reply after commit can cause duplicate mail on retry.

## Submission and relay lab

Back up before upgrading. On first exclusive open, M3 validates schema v1
and migrates to v2 in one transaction. The old binary cannot open v2.
Rollback requires restoring the pre-upgrade snapshot with the old binary
and reconciling subsequent work. Keep listeners private throughout.

1. In a private copy of [the example](../config/example.toml), enable
   `[smtp.submission]` and `[tls]`. Prefer implicit TLS on 465. Use 587
   with mandatory STARTTLS for compatibility. For an unprivileged test
   process choose loopback ports 1465 and 1587. Use a lab certificate for
   the configured hostname and protect the key with mode 0600.
2. Provision the account domain with `--relay lab`. Authenticate with the
   primary login. A send alias requires `--allow-send`. Local submission
   works without upstream credentials. Remote submission needs an active
   profile on the envelope sender's domain.
3. For an isolated fake peer, set its hostname, port and TLS mode in
   `[relay.lab]`. Use `implicit` or `starttls-required`. Port 25 is refused.
   An explicit `ca_file` replaces bundled roots for this profile. Peer
   hostname verification stays enabled. Each credential file must be an
   owned private regular file with a single UTF-8 value of 1–256 bytes.
   A trailing newline is allowed. Setting both paths activates the
   background worker on restart, even with submission listeners off.
4. Run `minimail_local doctor` before startup. It checks configuration,
   file permissions, space, certificate, credentials and database health.
   With the daemon running, `doctor --listeners` tests local TCP connections.
   `doctor --domain example.test` explicitly queries DNS for MX and hostname
   A/AAAA records. `doctor --relay lab` explicitly tests TLS and login
   without sending MAIL. Use these options only with approved test peers
   and an isolated resolver. External reachability, provider policies,
   domain verification and SPF, DKIM and DMARC publication need separate
   review. Reload server certificates with `reload-tls`. Restart after relay credential changes.

## Queue operations

Run these commands over the private admin socket. Queue output contains
addresses and message identifiers. Restrict access to operators.

```sh
minimail_local status --json
minimail_local queue list --state deferred
minimail_local queue inspect 42
minimail_local queue retry 42
```

Queue IDs identify individual recipients. List returns up to 100 records,
with `--after ID` for pagination. Queue timestamps use Unix milliseconds.
Status reports ages in seconds, certificate and backup times in Unix
seconds, and Linux RSS when available. The local backup marker records
the last completed snapshot on this host. Check backup copies separately.
Review low free space, an increasing WAL, repeated authentication failures,
a certificate within 14 days of expiry, old backups and pending work older
than one hour. Check the filesystem, backup schedule and provider limits
before forcing retries. A 4xx reply or early disconnect schedules another
attempt. Manual retry expedites only deferred work within the same budget.

* For `paused`, verify the endpoint, TLS chain, login and account limits.
  Only authentication failures, certificate or name verification failures,
  and a missing or permanently refused STARTTLS pause a profile. Network
  errors during the TLS handshake and a 4xx STARTTLS reply are retried.
  Correct the files, restart if needed, then run `queue resume lab`.
* For `uncertain` or restored `held` recipients, check provider logs by
  time, recipient and Message-ID. Reconcile usage after restore before
  resuming paused profiles. Resuming leaves the individual holds intact.
  Use `queue resolve-uncertain 42 --discard --confirm` to close without
  sending. Only use `queue resolve-uncertain 42 --retry` after assessing
  duplicate risk and before the original expiry. After expiry, close the
  hold and coordinate any fresh submission with the sender.
* A permanent failure, expiry or uncertain result records a local INBOX
  notice. Check `pending_notices`, disk space, account access and quota if
  notices stall. Free space or restore access and let maintenance retry.
  No external failure message is generated. `accepted_by_relay` records
  the provider's synchronous acceptance. Later bounces and final delivery
  remain outside the server's knowledge.

## Native IMAP lab

Use a disposable copy of the M3 data and an isolated test hostname.
Take and verify a backup before the first M4 start. Exclusive open applies
schema v3, including subscriptions, mailbox counts, recent cursors and
per-membership timezone offsets. The M3 executable cannot read schema v3.
For rollback keep the M3 binary and pre-upgrade snapshot together.
Preserve the upgraded database separately and reconcile later changes
before any rollback. Existing mailboxes above 10,000 memberships need
operator review before testing this preview.

Enable the following sections in the private configuration. If the
submission listener already has a TLS section, reuse it. The certificate
must cover the configured hostname and use an isolated trusted lab CA.

```toml
[imap]
listen = ["127.0.0.1:1993"]

[tls]
cert_file = "/etc/minimaild/tls/current/fullchain.pem"
key_file = "/etc/minimaild/tls/current/privkey.pem"
```

Use port 993 for the standard implicit TLS service and a higher port
such as 1993 for an unprivileged lab process. Keep cleartext port 143
closed. Provision the account with the private CLI, run
`minimail_local doctor`, then `minimail_local serve`. From a second
terminal with the same configuration, check `doctor --listeners` and
`status --json`. The live session count is under `sessions.imap`.
Local listener checks only establish TCP reachability.

Connect using the configured hostname, TLS from connection start, the
primary account address and its password. Use synthetic messages.
Check folder discovery and copy a message to Sent with a client APPEND.
Use a second client to verify flag changes, delete, expunge and reconnect.
If a session receives BYE after credential revocation, selection loss or
a failed IDLE refresh, reconnect and compare UIDVALIDITY before using
cached UIDs. A changed UIDVALIDITY requires a fresh mailbox sync.

Run `cargo test --locked --lib imap::` for isolated protocol tests and
`scripts/imap-baseline.sh` for the release test process baseline.
Use the [client verification checklist](imap.md#client-evidence) before
making any interoperability claims.
