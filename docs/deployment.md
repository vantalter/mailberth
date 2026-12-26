# M5 Linux rehearsal and pilot plan

Use a disposable, isolated host with synthetic mail. The
[release checklist](release-gates.md) is open. No automated installation,
public binding, DNS editing or pilot mail is part of this preview.

## Release pull requests

[Release Please](../.github/workflows/release-please.yml) checks pushes to
`main` and supports manual runs on that branch. In the repository's
Actions settings, allow GitHub Actions to create pull requests. The job
uses the built-in token. Approve any pending CI runs on the release PR
and review their results before merging.

The [manifest](../.release-please-manifest.json) starts at `0.0.0` because
there is no published tag. The development crate stays at `0.1.0-dev`
until the first release PR. A qualifying [commit](../CONTRIBUTING.md#commit-messages)
opens or updates a PR for the next alpha. A manual run with only
maintenance changes can finish without opening a PR.

1. Review the proposed changes to Cargo.toml, Cargo.lock, the manifest,
   changelog, README and archive example. For the first release only,
   remove the one-time `release-as` line from
   [the config](../release-please-config.json) in the final PR before
   merging. This lets the next proposal advance from `0.1.0-alpha.1`
   to `0.1.0-alpha.2`.
2. Merge after review. The workflow skips tag and GitHub Release creation.
   Keep `publish = false` in Cargo.toml. Run the Linux checks below
   against the exact merge commit before distributing artifacts.
3. When approved for publication, create a GitHub prerelease manually
   with the matching tag (first `v0.1.0-alpha.1`) on that merge commit.
   Verify the tag, then replace the merged PR's `autorelease: pending`
   label with `autorelease: tagged`. A merged pending PR blocks new
   proposals. Leave it pending while publication is on hold.

Stay on the alpha series until a reviewed configuration change. The
[release gates](release-gates.md) still apply before v1.

The [Homebrew formula](../Formula/mailberth-cli.rb) pins a source commit
for the initial preview. After publishing a new version, update the
formula in a separate PR. Set `version` to the released Cargo version
and `revision` to the full commit ID from `git rev-parse 'vX.Y.Z^{commit}'`,
substituting the actual tag. The [Homebrew check](../.github/workflows/homebrew.yml)
installs the proposed formula on macOS and runs its isolated CLI test.

## Build and verify

Use the pinned Rust toolchain, a native C/C++ toolchain, CMake and Python
3.11+. From a Linux checkout run the following as an unprivileged user.

```sh
target=$(rustc -vV | sed -n 's/^host: //p')
cargo test --locked -- --include-ignored
scripts/m5-checks.sh
python3 scripts/package.py "$target"
scripts/check-package.sh
```

The [release workflow](../.github/workflows/hardening.yml) runs the native
build and smoke tests on a schedule and by manual dispatch. Artifact
uploads default to off. Only select the upload option after reviewing
redistribution terms and the contents of the archive. Anyone signed in
with [read access](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/download-workflow-artifacts)
can download the resulting files.

The last step needs systemd-analyze, OpenSSL and Python with ssl. It
extracts the archive, checks the unit against the temporary binary, uses
loopback IMAPS, rejects a mismatched pair, rotates a synthetic identity,
stops with TERM and restores a snapshot. It cannot verify the running
systemd sandbox. Repeat on x86_64 and aarch64. Record kernel, OS, CPU,
storage, artifact digest, SBOM, audit database revision and tool versions.

For a trusted local build, enter its output directory and use the exact
target and version. For downloaded files authenticate the checksum list
through a separate trusted channel before extraction. This preview is
unsigned. Extract into an empty directory as a regular user.

```sh
cd local/dist
base="minimaild-0.1.0-alpha.1-$target" # x-release-please-version
sha256sum -c "$base.sha256" &&
stage=$(mktemp -d) &&
tar -xzf "$base.tar.gz" -C "$stage" &&
cd "$stage/minimaild"
```

## Fresh private host

Use a dedicated account. Check that the paths and account are unused first.
The sample disables every mail listener and all provider credentials.
On a fresh Linux lab installation run from the extracted directory.

```sh
sudo useradd --system --user-group --home-dir /var/lib/minimaild --shell /usr/sbin/nologin minimaild
sudo install -m 0755 minimaild /usr/local/bin/minimaild
sudo install -d -m 0750 -o root -g minimaild /etc/minimaild /etc/minimaild/tls /etc/minimaild/secrets
sudo install -o root -g minimaild -m 0640 config/example.toml /etc/minimaild/config.toml
sudo install -d -o minimaild -g minimaild -m 0700 /var/lib/minimaild /run/minimaild /var/backups/minimaild
sudo install -m 0644 deploy/minimaild.service /etc/systemd/system/minimaild.service
sudo systemd-analyze verify /etc/systemd/system/minimaild.service
sudo systemctl daemon-reload
sudo -u minimaild /usr/local/bin/minimaild init
sudo -u minimaild /usr/local/bin/minimaild check-config
sudo systemctl start minimaild.service
sudo -u minimaild /usr/local/bin/minimaild status --json
sudo -u minimaild /usr/local/bin/minimaild doctor
```

Use the same service UID for all CLI commands below. Ensure persistent
storage, accurate time, a working resolver, and a private backup path
outside the data directory. The [unit](../deploy/minimaild.service) grants
only low-port binding. Restrict reads of secrets and writes to the
service's state. Test SQLite WAL, temporary files, DNS, certificate reads,
signals and restart under the actual unit. Inspect journal output and
`systemd-analyze security minimaild.service`. Enable boot startup only
after confirming the rehearsal. Keep admin access on the private socket.

## Certificates

Provision an external ACME client with a trusted validation method.
For an isolated lab use a private test CA and hostname. Stage the first
fullchain and private key under /etc/minimaild/tls/initial, a root-owned
0750 directory with group minimaild. Install both regular files as
minimaild with mode 0600. In that root-controlled tls directory create a
relative symlink named current pointing to initial. The final files must
be regular files. Update the hostname and enable only the required
loopback listeners and TLS section. Run check-config, restart, then run
doctor --listeners and verify the served chain and hostname from a client.

Install [renew-tls.sh](../deploy/renew-tls.sh) root-owned, mode 0700, in a
root-controlled path. Run it as root after successful renewal with two
trusted absolute arguments, fullchain first and private key second. It
uses Linux flock, GNU mv, runuser and systemctl. It stages a private
version, switches current, checks the files as the service user and waits
for the private reload command. Failure restores the previous pointer.
Confirm the observed leaf fingerprint, trust path and live expiry on
every listener. Inspect the pointer after any interrupted deployment.
Retain a rollback copy and securely retire old versions after verification.
SIGHUP also reloads, with results in the journal. See the
[reload and stop contract](adr/0008-shutdown-and-reload.md).

## Upgrades and recovery

1. Record binary digest, configuration, schema, user and message counts,
   current UIDVALIDITY, queue IDs and provider outcomes. Stop new test
   traffic. Create a fresh backup and verify it using the current binary.
   Preserve an encrypted off-host copy, secrets and the old binary and unit.
2. Rehearse against a disposable copy. Stop the service, confirm clean
   exit and keep the old state intact. Stage the verified executable next
   to the installed binary and rename atomically. Install any reviewed unit
   changes and reload systemd. Validate configuration. M4 and M5 use schema
   3. Exclusive startup verifies migration history and applies older
   supported schemas transactionally. Never run init on an existing store.
3. Start privately. Run doctor, status, listener and TLS checks. Compare
   counts, flags, queued states and UIDs. Exercise synthetic receipt,
   IMAP retrieval, submission to the fake peer and restart. Check WAL,
   errors and outstanding relay ambiguity before readmitting clients.
4. For rollback stop writes. Use the previous binary on current data only
   after confirming schema and config compatibility on a copy. Otherwise
   preserve the failed state and restore the matching snapshot offline.
   Mail, password changes and queue changes after that point need manual
   reconciliation. Reapply disables and rotate compromised credentials
   before reconnecting clients. Never unconditionally resend queued jobs.

For a recovery drill use a new isolated host or separate empty data and
runtime directories, disabled listeners and no active provider credentials.
Keep the configured relay names. Follow the [restore procedure](operations.md#backup-and-offline-restore).
Compare counts, checksums and flags, confirm new UIDVALIDITY and force
client resynchronization. Verify that unfinished jobs are held across
restart. Reconcile each against the relay record before resolution.
Record elapsed downtime and the newest recovered delivery timestamp.
A local backup marker does not verify off-host retention.

### Maildir export

Stop the daemon first. The output parent must already be private, owned
by the service UID and outside the data directory. Use a new destination.

```sh
minimaild export maildir --user a@one.test --dry-run
minimaild export maildir --user a@one.test --output /var/backups/minimaild/export-a
```

The dry run checks every payload. Compare both summaries. INBOX is the
root. The final manifest.jsonl maps numeric folder directories to names,
records UID metadata, internal dates, zones, checksums and custom keywords.
Standard flags are in cur filenames. Treat missing manifests as incomplete.
Keep the source until the destination independently verifies every file.
Import and UID continuity across servers are outside the preview. Block
migration of existing mail until an import and final synchronization
have been rehearsed.

## Monitoring and host acceptance

Capture private, bounded journal logs with rotation. Use an independent
monitor to check process exits, systemd restart counts and cgroup events
even while the service is down. On cgroup v2 run
`sudo -u minimaild sh deploy/sample-service.sh` from an accessible directory
at baseline and during each workload. Track deltas and high-water marks
by process ID. Preserve sanitized measurements with the build digest.
Run daily doctor and backup verification checks separately.

| Observation | Operator response |
|---|---|
| Disk floor or growing WAL | Reduce intake, check filesystem, readers and snapshot progress, add space. Preserve journals. |
| Integrity error or repeated startup failure | Stop traffic, preserve the database and sidecars, validate storage, recover into a fresh directory. |
| Stale backup at 26 hours | Verify job status, free space, sidecar, encryption and remote restore before clearing. |
| Ten authentication failures since prior check | Review access controls and client configuration. Revoke affected accounts if needed. Keep logs private. |
| Relay paused, held, uncertain, outstanding notices or an hour of backlog | Follow [queue recovery](operations.md#queue-operations) and compare provider records. |
| Earliest certificate expiry within 14 days, urgent at seven | Check the external renewal process, reload and retest each listener. |
| OOM event, restarts or task/FD growth | Suspend pilot traffic, preserve counters and logs, check queue recovery and reduce concurrency before repeating. |

On a 1 GiB Oracle test host, measure 24 hours idle, then 10 domains,
20 accounts and 50 identities. Exercise 20 active IMAP clients across
several test IPs, 10,000 memberships per account, paired 15 MiB messages,
slow readers, saturated auth, backup during traffic, low disk, memory
pressure and a 24-hour relay outage. Use disposable storage and a fake
relay. Record p50/p95 latency, process RSS/PSS, cgroup peaks and events,
CPU, disk/WAL, FDs and message counts before and after restart. Target
50 MiB idle, 150 MiB normal RSS, under two seconds to IDLE notification
and no lost acknowledgements. Keep 220/320 MiB high/max provisional
until measured. Reject any unexplained loss, cross-account access,
unbounded growth or normal-load OOM.

## One-domain pilot gate

Obtain explicit approval for the host, disposable domain, external
test senders and recipients, relay account, dates and rollback owner.
Use a separate test subdomain first. Check provider permission and plan
limits. Confirm external inbound 25 and TLS services 465, 587 and 993,
outbound relay and DNS, both host and cloud rules, A/AAAA, MX, SPF,
DKIM and DMARC alignment. Advertise IPv6 only after testing it.
Keep the prior mail service, snapshots, DNS values and reconciliation
access. Lower TTL in advance. No MX change until the rehearsal passes.

Manually configure Apple Mail on macOS and iOS and Thunderbird with the
full primary login and local password, IMAPS 993 and TLS submission 465
or mandatory STARTTLS 587. Require trusted certificates. Test primary and
authorized alias, Bcc privacy, reply headers, external delivery, unread
counts, drafts, single Sent copy, Junk, Trash, Archive, expunge, nested
attachments, partial fetch and search. Check simultaneous changes,
network loss, reconnect, restart, password reset, provider outage and
restore. Record client versions, dates and redacted results.

Once authorized, change only the agreed low-risk domain. Compare receipt
on both systems through propagation, monitor independent inbound and
outbound probes and reconcile every test message. Restore old DNS and
suspend traffic on receipt failure, unexpected relay outcomes, isolation
errors, lost mail or resource-limit violations. Preserve mail on both
sides through sender retry windows. Record findings, acceptance owner,
limitations and sign-off before considering v1.
