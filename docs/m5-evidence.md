# M5 local verification · 2026-12-13

**Decision — keep v1 blocked.** The host was Darwin 27.2.0 on arm64 with
rustc 1.100.1. Dependencies came from the local Cargo cache. All fixtures
were synthetic. No mail was sent externally. This record summarizes local
runs, with commands to reproduce them from a checkout.

| Check | Observed result |
|---|---|
| `cargo fmt --check` | Passed |
| `cargo clippy --offline --locked --all-features --all-targets -- -D warnings` | Passed |
| `cargo test --offline --locked` | 60 library, one CLI and three feasibility tests passed. Zero failures. |
| Listener tests | All three attempted separately with `--no-fail-fast -- --ignored`. The sandbox denied both loopback TCP binds and the named Unix socket bind. CI runs `cargo test --locked -- --include-ignored`. |
| `CARGO_NET_OFFLINE=true scripts/m5-checks.sh` | Nine tests passed across load, mutation, recovery and three SIGKILL scenarios. |
| Linux x86_64 musl | Cross-built locked release, static PIE ELF. Verified tarball and SBOM digests. No Linux execution here. |
| Linux aarch64 | GNU target dependency check passed. No Linux Rust standard library for ARM installed. No ARM binary or execution here. |
| Native service and CLI | Local offline doctor, private socket pairs, TLS and stop notifications passed. Named socket, systemd unit, live ACME, network and signal integration remain unverified. |

## Load and recovery

One release-mode sample, using Unix socket pairs and the real TLS and IMAP
session implementation. This bypasses TCP admission. The large mailbox
uses 10,000 memberships sharing one body. Distinct MIME bodies remain unmeasured.
Times include test client work.

| Scenario | Result |
|---|---|
| Delivery through last of 20 IDLE notifications, including commit | 2.705 ms |
| Reconnect and SELECT, timed from SELECT | 3.740 ms |
| UID SEARCH ALL, 20 samples, nearest-rank p50 / p95 | 0.413 / 0.488 ms |
| Two APPENDs with concurrent backup and verification, 1 KiB each | 38.653 ms |
| Same workload, 100 KiB each | 36.729 ms |
| Same workload, 15 MiB each | 234.841 ms |
| Combined load peak process RSS / CPU / wall | 55.95 MiB / 0.785 s / 0.845 s |
| Mutation, recovery, SIGKILL process peaks | 11.06, 31.62, 33.06 MiB |

The first 20-client run returned BYE to a client when the writer queue
filled. [Bounded refresh admission](adr/0008-shutdown-and-reload.md)
resolved the observed failure in repeated runs. The short tests cannot
establish a production throughput or memory guarantee.

[Storage regressions](../src/storage/tests.rs) kill children before and
after local and mixed commits. Before commit there were zero mixed rows.
After commit there was one message, membership, submission and queued
recipient with intact bytes. The relay kill test separates leased work
from the irreversible handoff marker. Additional tests exercise SQLite
page exhaustion, a competing write lock, quota races, disk reserve, and
a paused relay with timestamps advanced by 24 hours. This last case is
a simulation. Physical power loss and a day of real traffic remain open.

The recovery drill saved and verified a live snapshot, expunged a message,
recorded simulated relay acceptance, collected its body, then restored the
snapshot offline. The previous state remained readable. The restored
folder had new UIDVALIDITY, intact bytes and flags, and a held recipient
that could not be claimed. Dry run and Maildir totals matched. Export
preserved five flags and a keyword in the manifest, refused replacement
and failed against a symlink destination. Rehearse encrypted off-host
restoration and measure downtime separately.

## Security review

Local code and regression review covered the following areas.

* Routing and authentication tests cover two domains, alias send permission,
  spoofed sender rejection, TLS-only client authentication, local recipient
  checks, per-account IMAP isolation, revocation and queue fencing. Fake
  relay tests reject downgrade and untrusted certificates. No direct MX
  sender was added. Production end-to-end exposure remains untested.
* Reviewed private admin frames, ownership checks, final-component symlinks,
  file size limits and lock files. New event fields carry static states,
  numeric IDs, sizes and durations. Keep admin output private. The Linux
  peer credential boundary and journald retention still need host tests.
* Invalid TLS replacement preserved the live identity. A matching new pair
  changed subsequent handshakes while an established session stayed usable.
  Verify the public CA chain independently and test renewal under systemd.
* Four deterministic mutation tests ran 4,096 iterations each plus seeds.
  Inputs cover SMTP commands, AUTH decoding, header rewriting, DATA
  framing, relay replies, IMAP literals/sets/sections and nested MIME.
  No assertion failures or panics in this sample.
* 2026-12-24: coverage-guided fuzzing with cargo-fuzz 0.13.2 on nightly,
  arm64 macOS. The [fuzz targets](../fuzz) cover SMTP command lines, AUTH
  PLAIN decoding, From validation and submission header rewriting. Each
  target ran 120 seconds from synthetic seeds, about 380,000 to 400,000
  inputs each, with no crashes. DATA framing, relay replies and IMAP input
  are not yet fuzz targets. Longer runs, extended corpus review and
  independent conformance are outstanding.
* Target-filtered Cargo license policy accepted 208 dependencies on x86_64
  Linux musl and GNU, 207 on aarch64 GNU. The packaged crates for
  asn1-rs-impl 0.2.0, imap-codec 1.0.0 and imap-types 1.0.0 declare MIT OR
  Apache-2.0 and lack top-level license files. Verify upstream notices,
  SQLite, both AWS-LC inputs and all redistribution obligations before
  release. The generated SBOM is a build inventory.
* cargo-audit 0.23.0 installed locally. Fetching the advisory database
  failed at DNS resolution and no cached database was available. There is
  no clean audit result. The [release workflow](../.github/workflows/hardening.yml)
  requires an online audit and runs native package checks on schedule or
  manual dispatch. No remote workflow result is claimed.
* 2026-12-24: cargo-audit 0.23.0 with `--deny warnings` passed against a
  freshly fetched advisory database of 1,691 advisories, scanning 278 crates.
  The one ignored advisory, RUSTSEC-2026-0543 (chrono unmaintained), is
  explained in [`.cargo/audit.toml`](../.cargo/audit.toml).

Production sign-off requires the [open gates](release-gates.md) and an
approved [host and pilot record](deployment.md#one-domain-pilot-gate).
