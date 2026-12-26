# Changelog

## 0.1.0-alpha.1 (2026-12-26)


### Bug Fixes

* rename Homebrew formula to mailberth-cli ([#2](https://github.com/vantalter/mailberth/issues/2)) ([4070cbb](https://github.com/vantalter/mailberth/commit/4070cbb1fd759815d38ef12d719a63c792d39c74))
* stop relaying and release queue for disabled accounts ([#3](https://github.com/vantalter/mailberth/issues/3)) ([172aa19](https://github.com/vantalter/mailberth/commit/172aa190ce438f427a917e52968fe4f3065a9915))

## M5 development baseline

Version 0.1.0-dev targets isolated evaluation. No production release or
supported public deployment. M4 databases keep schema 3. See the
[upgrade and rollback procedure](docs/deployment.md#upgrades-and-recovery).

* SIGTERM and SIGINT drain sessions and pending writes. SIGHUP and the
  private reload-tls command replace the server certificate for new sessions.
* A bounded wait for IMAP refreshes prevents an IDLE fan-out from
  immediately disconnecting clients when the writer queue fills.
* Private offline Maildir export, structured diagnostics and health alerts.
* New systemd samples, Linux archive and dependency inventory tooling,
  crash recovery, parser mutation and concurrent load tests.

[SMTP and relay limits](docs/protocol-support.md) and the
[IMAP and client matrix](docs/imap.md) define the tested scope. Apple Mail,
Thunderbird, independent conformance and live provider delivery remain open.
Incoming port 25 and permission to send correspondence through the chosen
relay must be verified per deployment. No direct MX sending. Provider
acceptance does not establish final delivery. One host, no high availability,
antivirus, end-to-end encryption, or integrated ACME. Mail and password
hashes need filesystem and backup protection. Native import is unavailable.
See [release gates](docs/release-gates.md) and [security reporting](SECURITY.md).
