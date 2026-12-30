<h1 align="center">
  <img src="docs/assets/mailberth.png" alt="Mailberth" width="360">
</h1>

Mailberth is a Rust mail server for multiple domains on one small Linux
host. It runs as a single binary, `minimaild`, and stores mailboxes and
the outbound queue in SQLite. Local mail stays on the host. External
delivery goes through a configured SMTP relay.

It never delivers directly to recipients' MX servers. There is no spam or
virus filtering, no high availability and no end-to-end encryption.

**Preview · 0.1.0-alpha.1** <!-- x-release-please-version -->
Use synthetic mail in an isolated lab. Keep this build off the public internet.
Native Linux validation, client interoperability, an external security
review and a one-domain pilot remain open [release gates](docs/release-gates.md).

## Homebrew

The [Mailberth CLI formula](Formula/mailberth-cli.rb) builds the preview
from a pinned Git commit, to try Mailberth and administer it from macOS or
Linux. It installs `minimaild` under the name `mailberth`, with a private
configuration that has all mail listeners disabled. Production hosting
targets Linux with systemd.

```sh
brew tap vantalter/mailberth https://github.com/vantalter/mailberth.git
brew install vantalter/mailberth/mailberth-cli
mailberth init
mailberth doctor
```

Run `init` once per database, as the user that will run the service.
For a Homebrew install that is your regular user. The Homebrew build
reads `$(brew --prefix)/etc/mailberth/config.toml` and keeps its data
in `$(brew --prefix)/var/mailberth`. Run `mailberth serve` in the
foreground or use [Homebrew services](docs/operations.md#homebrew-service).

## Local preview

Build on Linux or macOS with rustup, a C/C++ toolchain and CMake. The
repository [pins Rust 1.100.1](rust-toolchain.toml). Run these commands
from the repository root as a regular user. The [example configuration](config/example.toml)
reserves 512 MiB of free disk space and disables all mail listeners and
upstream delivery.

```sh
cargo build --locked
work=$(mktemp -d)
sed -e "s|/var/lib/minimaild|$work/data|" \
    -e "s|/run/minimaild/admin.sock|$work/admin.sock|" \
    config/example.toml > "$work/config.toml"
target/debug/minimaild --config "$work/config.toml" init
target/debug/minimaild --config "$work/config.toml" check-config
target/debug/minimaild --config "$work/config.toml" doctor
```

This creates `$work/data/mail.sqlite3` and checks it without starting the
daemon or contacting a relay. Run `init` only once per database. To try
account creation and backups, keep the same shell open and follow
[local administration](docs/operations.md#local-administration).
Administration commands such as `domain`, `user` and `queue` talk to the
running daemon over a private Unix socket, so run them as the daemon's user.

## Try the mail protocols

| Lab | What to test |
| --- | --- |
| [Inbound SMTP](docs/operations.md#inbound-smtp-lab) | Receive mail for local accounts and aliases. Test STARTTLS and durable delivery. |
| [Submission and relay](docs/operations.md#submission-and-relay-lab) | Authenticate over implicit TLS or STARTTLS, send from an authorized identity and inspect the queue against a fake relay. |
| [Native IMAP](docs/operations.md#native-imap-lab) | Connect over implicit TLS and test folders, flags, search and IDLE with two clients. |

See [SMTP support](docs/protocol-support.md) and the [IMAP client matrix](docs/imap.md)
for protocol limits. Apple Mail and Thunderbird interoperability is unverified.

## Development checks

The independent IMAP test needs Python 3 with `ssl` and `imaplib`. Use
disposable databases, synthetic `.test` addresses and isolated fake peers.

| Command | Coverage |
| --- | --- |
| `cargo test --locked` | Default suite, including crash recovery and parser mutation tests |
| `cargo test --locked -- --include-ignored` | Full suite on hosts that allow loopback TCP and filesystem Unix socket binds |
| `scripts/baseline.sh` | SQLite, TLS and password hashing benchmarks |
| `scripts/m5-checks.sh` | Release-mode load, parser mutation, restore and process-kill tests |

Coverage-guided fuzzing of client input needs a nightly toolchain and
`cargo-fuzz`. The targets are `smtp_command`, `auth_plain`,
`submission_headers` and `author`. Each starts from the synthetic inputs
in `fuzz/seeds`:

```sh
cd fuzz
t=smtp_command
mkdir -p "corpus/$t"
cargo fuzz run -O "$t" "corpus/$t" "seeds/$t" -- -max_total_time=120
```

## Operations and release status

- [Release Please](docs/deployment.md#release-pull-requests) prepares version and changelog PRs. Publication is manual.
- [Operations](docs/operations.md) covers backups, offline restore and queue recovery.
- [Linux deployment](docs/deployment.md) covers packaging, systemd, certificate renewal, Maildir export, upgrades and rollback.
- [Verification evidence](docs/m5-evidence.md) records local results and outstanding checks. See the [changelog](CHANGELOG.md) and [implementation history](docs/implementation-status.md) for earlier development history.
- [Security reporting](SECURITY.md) explains how to report issues privately.

## Contributing and licensing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the development workflow,
synthetic test requirements and how to submit a change. Please follow
the [code of conduct](CODE_OF_CONDUCT.md).

You may use this project's code under either the [MIT](LICENSE-MIT) or
[Apache-2.0](LICENSE-APACHE) license. Third-party dependencies have their
own [license terms](docs/dependencies.md).
