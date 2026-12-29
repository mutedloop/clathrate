# Assurance and test evidence

[Documentation](../README.md) / Assurance

**The local campaign is complete. Production qualification is not.**
The reports below describe the original 0.1.0 workspace on macOS ARM64.
They retain their original paths so citations and report digests remain valid.
For current usage advice, read the [security limits](../security.md).

## Start with a question

| Question | Evidence |
| --- | --- |
| What changed after the frozen S8 baseline? | [Post-S8 assurance status report](POST_S8_ASSURANCE_STATUS.md) |
| Which claims are supported, qualified or withdrawn? | [Claims register](../SECURITY_CLAIMS_REGISTER.md) |
| What changes are proposed for jitter credit and strict hybrid policy? | [Draft policy for review](ENTROPY_POLICY_PROPOSAL.md) |
| What prevents production release? | [Five release gates](../AUDIT_PACKAGE_S8.md#1-executive-release-blockers--disposition-summary) and [post-S8 gate reconciliation](POST_S8_ASSURANCE_STATUS.md#3-release-gate-reconciliation-rb-01rb-05) |
| Which standards and dependencies apply? | [Standards, dependency inventory and review questions](../AUDIT_PACKAGE_S8.md) |
| What was run, and in what order? | [Historical tracker](../ASSURANCE_ROADMAP.md#progress-log) |

## Campaign by topic

| Stage | Read this for | Important boundary |
| --- | --- | --- |
| [S1: Baseline](../ASSURANCE_ROADMAP.md#s1-verification-baseline) | Build and C ABI checks | One development host |
| [S2: Conformance](../CONFORMANCE_S2_REPORT.md) | Vectors and comparison methods | Reference independence varies |
| [S3: Mathematics](../MATH_VERIFICATION_S3_REPORT.md) | Exhaustive, bounded and sampled checks | Not a complete formal proof |
| [S4: Entropy](../ENTROPY_ASSESSMENT_S4_REPORT.md) | Source measurements and rejected results | Physical credit not established |
| [S5: Implementation](../IMPLEMENTATION_ASSURANCE_S5_REPORT.md) | Lifecycle, memory, ABI and targets | Cross-builds are not runtime tests |
| [S6: Statistics](../STATISTICAL_REGRESSION_S6_REPORT.md) | Batteries, anomalies and follow-ups | No proof of unpredictability |
| [S7: Performance](../PERFORMANCE_BASELINE_S7_REPORT.md) | Timings and resource use | Host and workload specific |
| [S8: Audit package](../AUDIT_PACKAGE_S8.md) | Review scope and evidence inventory | Not an independent audit |
| [Post-S8 status](POST_S8_ASSURANCE_STATUS.md) | `#4`–`#7` CI, differential fuzz, Timecop, asm & QEMU updates | Frozen S8 claims dispositions remain unchanged |

## Verify this checkout

Run from the repository root with Cargo and Python 3.11 or later:

```sh
python3 -BOO tools/s8_audit_verifier.py
python3 -BOO tools/s8_audit_verifier.py --self-test
```

The [original file list](S8.sha256) identifies the historical 50-file snapshot.
The [current checksums](current.sha256) cover the public tree except the checksum
file itself. The verifier compares unchanged implementation files with S8.
Files with revised Rustdoc, C comments or package descriptions have separate
fixed hashes. A [public checksum refresh](../../CONTRIBUTING.md#refresh-documentation-checksums)
cannot change those pins. The verifier checks the exact new SPDX headers
before comparing the remaining bytes with the pre-attribution source pins.
The public inventory hashes whole files, including headers. The
[project notice](../../NOTICE) and [third-party notices](../../THIRD_PARTY_NOTICES.md)
are pinned separately. The verifier also validates local links, claims,
report hashes and Cargo metadata. A checksum detects drift; it does not
authenticate the publisher.

## Reproduce the historical sign-off

The original Markdown counts, paths, timing and clone identifiers in the
reports belong to the frozen snapshot, **not** to this documentation revision.
The public tracker redacts one previous checkout path. Raw measurements and
session logs are private and are not needed for the public checks above.

If you have the original evidence directory, set `EVIDENCE` to its absolute
path. To verify the current checkout against the original bundles:

```sh
python3 -BOO tools/s8_audit_verifier.py --verify-session-bundles "$EVIDENCE"
```

For the original byte-for-byte check, run the original verifier from
`$EVIDENCE/s8_frozen_source` with `--verify-session-bundles "$EVIDENCE"`.
Do not overwrite previous evidence when repeating a campaign.
