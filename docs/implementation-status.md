# Implementation status

## M0 feasibility — local evidence, deployment gates open

Pinned toolchain, locked package, dual license, five ADRs, CI skeleton,
[dependency results](dependencies.md) and [release microbenchmarks](resource-budget.md).
On macOS arm64, CLI help/version, formatting, strict Clippy, three isolated
tests and both release probes passed. The mail-send DATA helper changed
wire bytes. Keep it out of runtime. No DNS changes or mail sent.

No target VPS or approved relay was supplied. Inbound 25, relay TLS/login,
provider permission, Linux runs, full dependency audit and remote CI remain
unverified. See [operations](operations.md) and [gates](release-gates.md).
Next is M1 local configuration, admin, storage, crash tests and restore.

## M1 local core — implemented, listener verification open

Strict M1 TOML subset, safe initialization, schema v1 and migration
checksum, instance locking, local admin commands, account and alias ACLs,
Argon2id, six folders, staged atomic local delivery, quotas, snapshot
verification and offline restore. No mail listeners or remote queue.
The CLI uses same-UID socket administration. Shared operator groups,
network worker pools and queue tables are deferred.

On macOS arm64, cargo fmt, strict all-target Clippy and the locked test
suite passed with 15 tests and one explicitly excluded listener test.
The sandbox denied filesystem Unix socket bind. A real connected Unix
socket pair exercised the request and response code. CI runs the named
socket test with --include-ignored. Linux x86_64 musl cross-build passed.
Native Linux, ARM Linux and remote CI have not run.

| Evidence | Result |
|---|---|
| src/storage/tests.rs | SIGKILL before commit left zero deliveries. SIGKILL after commit preserved both memberships and one 3 MiB payload. Competing quota requests yielded exactly one success. UID exhaustion, unknown recipients and simulated SQLITE_FULL rolled back. |
| Backup tests | Online snapshot with live writer, repeated offline restore, retained originals, UIDVALIDITY rotation and corrupt input rejection passed. |
| Account tests | Distinct salts, login-only authentication, sender ACLs, revocation, domain normalization and alias deduplication passed. |
| tests/admin.rs and src/admin.rs | Offline CLI and connected socket protocol passed. Named socket bind and endpoint permissions remain unverified here. |

These tests simulate process death and SQLite page exhaustion. Power loss,
real filesystem exhaustion, heavy concurrent traffic and provider behavior
remain untested. M2 is inbound SMTP with bounded framing, STARTTLS reset,
recipient validation, trace and authentication policy, then end-to-end
durability and open-relay tests on isolated peers only.
