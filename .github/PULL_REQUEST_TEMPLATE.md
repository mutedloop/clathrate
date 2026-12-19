## Summary

<!-- Describe what changed and why. Do not submit security vulnerabilities in public pull requests; see SECURITY.md. -->

## Checklist

- [ ] Read [CONTRIBUTING.md](../CONTRIBUTING.md) and [SECURITY.md](../SECURITY.md); no secrets, real seeds, or machine-specific paths included.
- [ ] Passed `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets --locked -- -D warnings`.
- [ ] Passed `cargo test --workspace --locked`, `cargo test --workspace --locked --release`, and `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --locked --no-deps`.
- [ ] If documentation or examples changed: ran `bash tools/check_examples.sh` and `python3 -BOO tools/s8_audit_verifier.py --refresh-public-inventory`.
- [ ] Passed `python3 -BOO tools/s8_audit_verifier.py --self-test` without modifying historical S1–S8 reports to mask new changes.
