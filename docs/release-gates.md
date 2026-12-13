## 21. Definition of done — native v1

The release is not ready until each required gate is verified. Keep this checklist in the repository and attach evidence (test log / benchmark / manual test record) rather than only checking boxes.

- [ ] One executable runs as non-root Linux service with embedded database; x86_64/aarch64 artifacts tested.
- [ ] Multiple domains, accounts, aliases, exact sender authorization and local routing work.
- [ ] External SMTP receive, IMAPS 993, submission 465/587 and verified TLS relay work end to end.
- [ ] No direct-to-MX delivery, no open relay, no cleartext client auth, no cross-account access.
- [ ] Durable acceptance and queue transitions verified with crash and disk-full tests; no acknowledged loss in tested fault model.
- [ ] All advertised IMAP commands/extensions pass conformance/interop; Apple Mail macOS and iOS two-device scenarios pass; document actual versions.
- [ ] Backups and isolated restore verified, UIDVALIDITY behavior and restored queue hold tested.
- [ ] Measured normal memory budget on intended 1 GiB VPS, bounded degradation on load; publish actual results and limitations.
- [ ] Security/dependency/license reviews and fuzz results recorded; no unresolved critical/high issues without explicit release blocker resolution.
- [ ] External port 25 and relay permissions verified on real deployment, DNS migration and one-domain pilot successful.
- [ ] CLI doctor/status, operational docs, queue failure/uncertainty recovery and certificate renewal tested.
- [ ] Release notes state provider restrictions, lack of HA/antivirus/E2E, and exact supported client/protocol matrix.

