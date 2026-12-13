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
