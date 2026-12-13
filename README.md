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
