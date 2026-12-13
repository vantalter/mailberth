# minimaild

Experimental Rust mail server for multiple domains on one small Linux host.
External delivery will require an authenticated TLS relay. **No public mail
listeners. Keep real mail and credentials out of this preview.**

Run `cargo run --locked -- --help`, `cargo test --locked` and
`scripts/baseline.sh`. Install rustup, a C toolchain and CMake for the
development builds. Use only synthetic .test addresses, disposable databases
and isolated fake peers. Never send mail in automated tests.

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
Local message acceptance is a Rust library primitive. No SMTP delivery
command is available. Run `cargo test --locked -- --include-ignored` on
that host to include the listener integration test.
