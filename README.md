# minimaild

Experimental Rust mail server for multiple domains on one small Linux host.
Inbound SMTP, authenticated submission, relay delivery and experimental
native IMAP over implicit TLS are opt-in.
**Use synthetic test mail only. Keep this preview off the public internet.**

Run `cargo run --locked -- --help`, `cargo test --locked` and
`scripts/baseline.sh`. Install rustup, a C toolchain and CMake for development.
The independent IMAP test needs Python 3 with ssl and imaplib. Use only synthetic .test addresses, disposable databases
and isolated fake peers. Never contact real mail services in automated tests.

See [implementation status](docs/implementation-status.md),
[operations](docs/operations.md) and [release gates](docs/release-gates.md).
Licensed under MIT OR Apache-2.0.

## Local preview

Use a disposable directory and run from the project root. The example uses
synthetic names. No external relay credentials are needed.

```sh
cargo build --locked
work=$(mktemp -d)
sed -e "s|/var/lib/minimaild|$work/data|" \
    -e "s|/run/minimaild/admin.sock|$work/admin.sock|" \
    config/example.toml > "$work/config.toml"
target/debug/minimaild --config "$work/config.toml" init
target/debug/minimaild --config "$work/config.toml" check-config
```

On a host that permits filesystem Unix sockets, run the admin service and
provision accounts as described in [operations](docs/operations.md).
The example leaves all network listeners off. See the
[inbound](docs/operations.md#inbound-smtp-lab),
[submission](docs/operations.md#submission-and-relay-lab) and
[IMAP](docs/operations.md#native-imap-lab) lab instructions.
Run `cargo test --locked -- --include-ignored` on a host
that permits Unix and loopback TCP binds for all three listener tests. See the
[protocol matrix](docs/protocol-support.md) for current limitations.

## M5 hardening preview

[Local results and limitations](docs/m5-evidence.md) cover the shutdown,
TLS, load and recovery work. Run `scripts/m5-checks.sh` for the extended
synthetic workload. See the [Linux runbook](docs/deployment.md) for
packaging, systemd, Maildir export, upgrades and the pending pilot.
The [release checklist](docs/release-gates.md) still blocks v1.
