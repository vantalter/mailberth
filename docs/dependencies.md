# Dependency decisions

Versions and licenses below come from the resolved local package manifests.
Cargo.lock records checksums. The initial macOS metadata scan found permissive
expressions. Full target-specific notices, advisory and license review remain
release gates. Keep parser probes out of normal dependencies.

| Package | License | Decision and observation |
|---|---|---|
| clap 4.6.10 | MIT OR Apache-2.0 | CLI derive |
| smtp-proto 0.2.5 | MIT OR Apache-2.0 | Request::parse consumes one command. Recheck strict framing and extension policy before M2. Limited upstream usage docs. |
| imap-codec and imap-types 1.0.0 | MIT OR Apache-2.0 | CommandCodec signals LiteralFound and leaves the next command intact. M4 uses the stable parser with separate literal limits. |
| mail-send 0.7.0 | MIT OR Apache-2.0 | rcpt_to exposes negative replies. data combines writes and final read and adds CRLF before the terminator even for CRLF-terminated bytes. Reject this helper for raw handoff. |
| lettre 0.11.26 | MIT | Source review only. SmtpConnection::send aggregates partial acceptance. message_iter combines terminator and read. Evaluate a small explicit client for M3. |
| rusqlite 0.44.0 | MIT | Bundled SQLite, chunk rows and online backup. [Active release history](https://github.com/rusqlite/rusqlite/releases). |
| rustls 0.23.49 | Apache-2.0 OR ISC OR MIT | Explicit AWS-LC, lab only. Monitor [upstream security releases](https://github.com/rustls/rustls/releases). |
| rcgen 0.14.12 | MIT OR Apache-2.0 | Ephemeral test certificates only |
| tokio 1.54.2 | MIT | Duplex test peer |
| tempfile 3.27.0 | MIT OR Apache-2.0 | Disposable storage |

Recheck maintenance and advisories before promoting any spike to runtime.
No server sources were imported. Preserve attribution for redistributed
packages including bundled native code.

## M1 runtime additions

The macOS metadata check covered 164 packages including development
dependencies. Direct manifests use MIT OR Apache-2.0 for argon2 0.6.0,
idna 1.1.0, serde 1.0.230, serde_json 1.0.157, sha2 0.11.3, thiserror
2.0.21, toml 1.2.3 and zeroize 1.9.2. rustix 1.1.6 offers MIT and
Apache-2.0 options. rpassword 7.5.5 is Apache-2.0. rusqlite and tempfile
move into runtime. SQLite is embedded. Review the complete redistributable
license set on each target before release. Cargo audit and cargo deny have
not run in this environment.

## M2 runtime changes

The macOS package metadata scan covered 220 resolved packages including
tests. smtp-proto 0.2.5 assists path validation. Tokio 1.54.2, rustls
0.23.49 and tokio-rustls 0.26.6 now run inbound sessions. x509-parser
0.18.1 checks certificate validity. mail-auth 0.17.1 supplies streaming
DKIM, SPF and DMARC through Hickory 0.26.4. chrono 0.4.46 and getrandom
0.4.4 supply trace dates and random IDs. New direct dependencies offer
MIT or Apache-2.0 choices. The offline test uses base64 0.22.1 to encode
an ephemeral DKIM public key. No fake resolver feature is compiled into
production. The lockfile includes two aws-lc-sys versions from the TLS
and authentication dependency trees. Review footprint and both native
libraries during the release audit.

## M3 runtime changes

The dedicated Tokio and rustls client exposes each recipient reply and
keeps the final dot separate from the payload writer. The mail-send spike
remains test-only. Direct dependencies from the local locked manifests
include base64 0.22.1 (MIT OR Apache-2.0) for SMTP AUTH, mail-parser 1.0.4
(Apache-2.0 OR MIT) for mailbox cross-checks and webpki-roots 1.0.12
(CDLA-Permissive-2.0) for the default relay trust store.

## M4 native IMAP

The runtime now uses the locked imap-codec 1.0.0 with default quirks off.
Its typed command tree supplies the rev1 grammar and bounded recursive
SEARCH parsing. Small adapters handle NAMESPACE and UID EXPUNGE.
The server owns TLS, command deadlines, literal admission, mailbox
semantics and response serialization. mail-parser 1.0.4 supplies parsed
address fields, MIME children and raw octet slices. Rust and Python
standard library clients exercise the same TLS entry point.

## M5 build and release checks

Tokio signal support adds signal-hook-registry 1.4.9 (MIT OR Apache-2.0).
The [packager](../scripts/package.py) checks every SPDX identifier in the
target Cargo graph against a small allowlist. It includes build inputs
and skips dev-only edges. The graph may contain optional feature inputs.
It checks declared expressions, without making a legal determination.
Crate digests come from Cargo.lock. The bundled SQLite component identifies
the amalgamation by source digest. The binary carries its own digest.
See the [CycloneDX format](https://cyclonedx.org/specification/overview/)
and [SQLite provenance](https://sqlite.org/copyright.html).

The package includes upstream license and notice files found at the crate
root or in named license directories. Confirm source attribution, native
components and the three missing notices in the [review](m5-evidence.md)
before distribution. The audit uses [RustSec](https://rustsec.org/) via
cargo-audit 0.23.0 as a separate build tool. Run `cargo audit --deny warnings`
with a fresh database. Review every warning, document fixes and rerun.

`.cargo/audit.toml` lists the advisories accepted after review:

| Advisory | Crate | Reason | Remove when |
| --- | --- | --- | --- |
| [RUSTSEC-2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543) | chrono 0.4.46 (unmaintained) | Informational only. Required by imap-codec and imap-types 1.0 and 2.0 alphas, whose public API uses chrono types. | imap-types releases without chrono, or the IMAP codec is replaced. |
