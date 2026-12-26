# Contributing to Clathrate

Start with the [architecture](docs/architecture.md) and
[workspace reference](docs/reference.md). Report suspected vulnerabilities
[privately](SECURITY.md), not in issues or pull requests.

## Licensing contributions

Contributors retain copyright in their own work. Under section 5 of the
[Apache License 2.0](LICENSE), contributions intentionally submitted for
inclusion are licensed under those terms unless explicitly stated otherwise
or governed by a separate agreement. Submit only material you have permission
to contribute. Flag any different terms before submitting.

Keep existing copyright notices. For new source files, use an
`SPDX-FileCopyrightText` line with the actual holder and year and an
`SPDX-License-Identifier: Apache-2.0` line for original Apache-licensed work.
Do not assign another contributor's work to mutedloop. Identify imported
material, its source revision, modifications and applicable terms in
[third-party notices](THIRD_PARTY_NOTICES.md).

## Local checks

Use Rust 1.87+ with rustfmt and Clippy, Python 3.11+ with OpenSSL, and a
C11/C++20 compiler. The browser WASM runner self-test invoked by Unix workspace
tests also requires Node.js 20+ to exercise the JavaScript stack parser.
Run from the repository root:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo test --workspace --locked --release
cargo +1.87.0 check --workspace --all-targets --all-features --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --locked --no-deps
```

For documentation on Linux or macOS, run `bash tools/check_examples.sh`
and the [package checks](docs/assurance/README.md#verify-this-checkout).
Keep scratch programs and build output under `target/`, as in the quick start.

## Where changes belong

- Put the shortest working example in the [README](README.md). Put decisions
  and failure handling in the [integration guide](docs/guides.md).
- Document behavior changes with tests and state which platforms ran them.
  Keep the [C header](clathrate-ffi/include/clathrate.h) and ABI tests aligned.
- Do not edit an old report to make a new result look historical. A change
  to the verified implementation requires new evidence and a new baseline.

## Refresh documentation checksums

Review the file list first, including untracked files. Keep private logs,
entropy captures, credentials and machine-specific paths outside the repository.
After reviewing documentation changes, run:

```sh
python3 -BOO tools/s8_audit_verifier.py --refresh-public-inventory
```

This checks links, claims, dependencies, crate packaging rules (`publish = false`
while experimental) and pinned files before replacing the public inventory.
`.github/` workflow and template files are validated without hashing them into
`docs/assurance/current.sha256`, so Dependabot `github-actions` pull requests
pass CI automatically. By contrast, `Cargo.lock` updates intentionally fail
closed until a maintainer reviews the updated crate against the
[dependency and license policy](docs/dependency-policy.md)
(`python3 -BOO tools/dependency_policy_audit.py --with-cargo-deny`), refreshes
the SBOM in [docs/AUDIT_PACKAGE_S8.md](docs/AUDIT_PACKAGE_S8.md) and updates the
lockfile pin in `tools/s8_audit_verifier.py` and
`tools/dependency_policy_audit.py`. It cannot approve changes to the
implementation, including edits to Rustdoc inside pinned source files. Never
regenerate the historical S8 manifest to suppress a check failure.

## Publication checklist for maintainers

1. Review the [security policy](SECURITY.md) and confirm who handles reports.
2. When the upstream repository is public, enable [GitHub private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/working-with-repository-security-advisories/configuring-private-vulnerability-reporting-for-a-repository).
3. Before announcing the release, use a signed-in account without write
   access to confirm **Security → Report a vulnerability** opens a private
   form. If unavailable, establish and document a monitored private contact
   before inviting reports. Do not submit a real finding to test the form.
4. Check the actual distribution for the [license](LICENSE), [project notice](NOTICE)
   and [third-party notices](THIRD_PARTY_NOTICES.md). All workspace crates set
   `publish = false` while experimental; before any future `crates.io` release,
   copy standalone license and notice files into each crate directory and review
   obligations for linked or bundled dependencies separately.
