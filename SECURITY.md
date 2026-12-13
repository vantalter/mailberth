# Security policy

minimaild is experimental. No version is supported for production.
Keep it isolated and use synthetic data. The current development branch
is the focus for fixes. No response or backport schedule is guaranteed.

## Report a vulnerability privately

On GitHub, open **Security → Report a vulnerability** if available.
Use the private form, including for suspected data loss, cross-account
access, unintended relay, credential exposure or TLS failures.

If the form is unavailable, request a private contact from a maintainer.
A public request should say only “Please provide a private security
contact.” Keep all details out of public issues, pull requests, forks
and CI logs until a coordinated disclosure is agreed.

Include the affected commit, OS, impact, expected behavior and a minimal
reproducer using synthetic data on a system you control. Remove names,
addresses, IPs, message bodies, authentication exchanges, password
hashes, private keys and provider credentials. Never upload real mail,
database or backup files. If a credential was exposed, revoke or rotate
it immediately.

## Review before release

See the [M5 review](docs/m5-evidence.md#security-review) and
[threat model](docs/threat-model.md). Recheck the locked dependencies
against a current RustSec database. Missing advisory data, incomplete
license review and unresolved high or critical findings block a
production release.
