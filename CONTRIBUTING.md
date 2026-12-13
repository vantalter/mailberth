# Contributing to minimaild

The server is an experimental M5 preview. Bug reports with a small
synthetic reproducer, interoperability results, documentation fixes and
tests for mail durability are particularly useful. See the
[release gates](docs/release-gates.md) for open work.

Read the [code of conduct](CODE_OF_CONDUCT.md). For a suspected security
problem, use [private reporting](SECURITY.md). Keep security details out
of issues, pull requests and public CI logs.

## Reproduce a problem

1. Follow the [local preview](README.md#local-preview) with an empty
   disposable directory. Use synthetic accounts on `.test` domains,
   generated lab certificates and a fake relay.
2. Record the commit, OS, CPU architecture, Rust version and relevant
   client version. Include the smallest sequence that shows the
   difference between the expected and observed results.
3. Write a synthetic transcript by hand if needed. Never attach a real
   mailbox, configuration, database, backup, packet capture or raw log.
   Remove addresses, IPs, credentials, headers and message content.
   Encoded AUTH data can contain passwords.

## Submit a change

Fork the repository and create a topic branch. Keep one change per
pull request and add a regression test for each bug fix. Explain changes
to wire behavior, storage compatibility, resource limits or recovery.
For a design change, discuss the tradeoffs first and update the relevant
[decision record](docs/adr) and protocol documentation.

Use the pinned toolchain and the prerequisites in the README. Run from
the repository root.

```sh
cargo fmt --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked
```

On a host allowing local TCP and filesystem Unix sockets, also run
`cargo test --locked -- --include-ignored`. For changes to parsing,
storage or concurrency, run `scripts/m5-checks.sh`. Describe any tests
you could not run. Keep tests local and independent of real providers,
production ports and external credentials.

Before submitting, inspect `git diff --cached` and your commit metadata.
Keep operator files under the ignored `local/` directory. Update
`Cargo.lock` when dependencies change and explain the license and
runtime impact of new dependencies.

## Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/) for commits
on main. For a squash merge, use the same format for the PR title.

- `feat: support a new mailbox search filter` describes a feature.
- `fix: release an idle connection on shutdown` describes a fix.
- `docs:` and `chore:` changes alone do not start a release PR.

Mark breaking changes with `!` after the type or scope and explain the
migration in the commit body. Leave the package version and generated
changelog entries to [Release Please](docs/deployment.md#release-pull-requests).

## Licensing

By submitting a contribution for inclusion, you agree to make it
available under both the [MIT](LICENSE-MIT) and
[Apache-2.0](LICENSE-APACHE) licenses so recipients may choose either.
Only contribute material you have permission to license. Identify any
third-party material, its origin, terms and required attribution.
