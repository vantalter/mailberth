## 21. Definition of done — native v1

**Blocked at M5.** Checked items have local evidence within the
[documented test model](m5-evidence.md). Each remaining gate needs a
dated record for the release candidate. See [deployment and pilot
acceptance](deployment.md) and the [client matrix](imap.md).

- [ ] One executable runs as non-root Linux service with embedded database; x86_64/aarch64 artifacts tested.
- [x] Multiple domains, accounts, aliases, exact sender authorization and local routing work.
- [ ] External SMTP receive, IMAPS 993, submission 465/587 and verified TLS relay work end to end.
- [ ] No direct-to-MX delivery, no open relay, no cleartext client auth, no cross-account access.
- [x] Durable acceptance and queue transitions verified with crash and disk-full tests; no acknowledged loss in tested fault model.
- [ ] All advertised IMAP commands/extensions pass conformance/interop; Apple Mail macOS and iOS two-device scenarios pass; document actual versions.
- [x] Backups and isolated restore verified, UIDVALIDITY behavior and restored queue hold tested.
- [ ] Measured normal memory budget on intended 1 GiB VPS, bounded degradation on load; publish actual results and limitations.
- [ ] Security/dependency/license reviews and fuzz results recorded; no unresolved critical/high issues without explicit release blocker resolution.
- [ ] External port 25 and relay permissions verified on real deployment, DNS migration and one-domain pilot successful.
- [ ] CLI doctor/status, operational docs, queue failure/uncertainty recovery and certificate renewal tested.
- [x] Release notes state provider restrictions, lack of HA/antivirus/E2E, and exact supported client/protocol matrix.

The [preview notes](../CHANGELOG.md) list protocol, client and hosting
limits. Keep the security gate open pending a fresh advisory scan,
third-party notice review, external assessment and host testing. Keep the
transport and isolation gates open for real listener tests on Linux.
Record pilot scope, explicit approvals and rollback results before v1.
