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

## M2 inbound SMTP — implemented for isolated testing

Opt-in inbound listener, strict bounded framing, SMTP session transitions,
STARTTLS, recipient routing, original-stream authentication and atomic
delivery are in place. See [protocol support](protocol-support.md),
[lab setup](operations.md#inbound-smtp-lab) and [limits](resource-budget.md).

Local macOS arm64 evidence from src/smtp/tests.rs includes a verified
STARTTLS upgrade with state reset, external recipient denial, multi-account
and alias delivery, folded trace stripping, raw octet and dot preservation,
size and quota rejection, low disk simulation and an injected SQLite
failure. A child was killed after its client observed 250. Reopening the
database recovered two memberships and the original 150 kB body across
chunk boundaries. Synthetic DNS and a fresh Ed25519 signature exercised
SPF, DKIM and DMARC, including a changed body and HELO fallback.

The locked suite passed 25 tests. The sandbox denied both TCP and named
Unix socket binds. Two listener tests remain unverified locally and run
under CI with --include-ignored. Connected Unix socket pairs ran locally.
Formatting, strict Clippy and a Linux x86_64 musl cross-build passed.
Remote CI, native Linux, live DNS, public reachability and provider trials
are unverified. No live mail sent. No public deployment approval.

## M3 authenticated submission and relay — isolated developer preview

Submission supports implicit TLS and mandatory STARTTLS, PLAIN and LOGIN,
account and send-alias authorization, Bcc removal and atomic local plus
remote acceptance. Schema v2 adds a persistent recipient queue, budget
reservations, fenced leases, a pre-terminator barrier, local notices and
restore holds. The relay worker connects only to configured profiles.
See [operations](operations.md#submission-and-relay-lab) for setup,
doctor, status, queue inspection and manual resolution.

Local macOS arm64 evidence from the locked suite and isolated lab follows.

| Check | Result |
|---|---|
| Submission transcripts | Verified TLS, fresh EHLO, login and throttling, alias ACLs, invalid author and date rejection, folded Bcc removal, quota rollback and revoked sessions |
| Fake relay | Both TLS modes, missing upgrade, untrusted certificate, failed login, mixed 250/450/550 RCPT, multi-chunk dot transparency, final 2xx/4xx/5xx and lost final reply |
| SQLite restart and recovery | SIGKILL before the barrier returned work to pending. SIGKILL after the barrier held it uncertain. Tests covered stale tokens, persisted budgets, capacity, blocked and idempotent notices, expiry, garbage collection, v1 upgrade and restored holds. |
| Tooling | 36 default tests passed. Formatting, strict Clippy and an x86_64 Linux musl cross-build passed. Local CLI doctor ran on a disposable database. |

The two opt-in tests for TCP and named Unix socket listeners hit sandbox
permission errors when explicitly run. CI must still exercise those binds.
Connected Unix socket pairs exercised the TLS protocols here. No real
provider login, live mail, public DNS validation, native Linux run or
remote CI. Real client interoperability and load testing remain open.
Public release gates remain open.

## M4 native IMAP — experimental preview, client gates open

Opt-in implicit TLS, shared authentication, typed IMAP commands,
synchronizing APPEND, hierarchy and subscriptions, UID-based selected
views, FETCH, SEARCH, flags, COPY, MOVE, expunge and IDLE are in place.
See the [protocol and client matrix](imap.md), [lab setup](operations.md#native-imap-lab),
[snapshot design](adr/0007-imap-snapshots.md) and [memory baseline](resource-budget.md#m4-imap-preview).

The locked default suite passed 50 tests on macOS arm64. Three listener
tests remain excluded from that run. The IMAPS loopback test was also
run explicitly and hit a sandbox bind permission error. Connected Unix
socket pairs exercised verified TLS, including two simultaneous clients
and Python imaplib. A populated M3 upgrade preserved UIDVALIDITY, UIDs,
raw content and subscriptions. A failed second membership insert rolled
back COPY and MOVE. Expunging a shared message preserved its active relay
reference. Formatting, strict all-target Clippy and an x86_64 Linux musl
cross-build passed.

Apple Mail on macOS and iOS, Thunderbird, independent conformance testing,
real TCP listener validation, native Linux runs and sustained load remain
unverified. No live mail or public DNS changes. Keep the listener disabled
outside isolated tests. M5 production work remains gated by client evidence
and the [release checklist](release-gates.md).

## M5 hardening preview — release blocked

Local shutdown and TLS renewal paths, fixed-field telemetry, offline
Maildir export, load and recovery tests, a systemd sample and preview
packaging are implemented. See [M5 evidence](m5-evidence.md),
[Linux rehearsal](deployment.md) and [the release decision](release-gates.md).
The database stays at schema 3. No Oracle deployment, live test message,
DNS change, public upload or pilot was performed. M5 remains open.
