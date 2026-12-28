# Dependency advisory and license policy

[Documentation](README.md) / Dependency & license policy

Clathrate enforces automated supply-chain, vulnerability-advisory, and SPDX
license checks across both Cargo workspaces alongside the frozen S8
[dependency inventory (`SBOM`)](AUDIT_PACKAGE_S8.md#4-dependency--license-inventory-sbom),
[Dependabot](../.github/dependabot.yml), and [`s8_audit_verifier.py`](../tools/s8_audit_verifier.py).

## 1. Audited lockfiles and immutability invariant

Every pull request, `main` push, daily scheduled run (`06:17 UTC` in
[`dependency-audit.yml`](../.github/workflows/dependency-audit.yml), enforced as
the 12th required branch-protection check on `main`), and manual
`workflow_dispatch` executes [`dependency_policy_audit.py`](../tools/dependency_policy_audit.py)
with SHA-256-pinned [`cargo-deny` `0.22.3`](https://github.com/EmbarkStudios/cargo-deny/releases/tag/0.22.3)
(verifying both the release `.tar.gz` SHA-256 on download and the cached
`cargo-deny` executable SHA-256 before every invocation) against:

1. **Root workspace** ([`Cargo.toml`](../Cargo.toml) / [`Cargo.lock`](../Cargo.lock),
   `67` packages across `--all-features`, SHA-256
   `ed20676df8a7ebea0bfe78d5a5d1ff48ef7a2da6b179aad8657425c5f8ca88de`).
   The S8 verifier applies two exact deltas to the frozen inventory before
   checking the live dependency graph:
   - Unix runtime dependency `libc` moved from `0.2.191` to `0.2.192`
     (`MIT OR Apache-2.0`, crates.io SHA-256
     `8cccbe505377e09edd634cc071be482879f2a2c6e8503a71693da34dba924308`).
   - `clathrate-rng 0.1.0` was added as a workspace crate (`Apache-2.0`).
     It depends on `clathrate-sys` and introduces no external dependency.
2. **Isolated differential fuzzing workspace** ([`fuzz/Cargo.toml`](../fuzz/Cargo.toml) /
   [`fuzz/Cargo.lock`](../fuzz/Cargo.lock), `13` packages across `--all-features`,
   SHA-256 `e7aa1c4c5a7c390ac3c99029b9ec40c103c0eaf9d24a65536f1a686a2b7809a1`).

The optional [API benchmark](../tools/randomness-bench/Cargo.toml) and
[browser quickstart](../examples/browser-wasm/Cargo.toml) are unpublished,
isolated consumer workspaces. Their lockfiles are pinned by the public
inventory verifier but are not covered by the root/fuzz dependency audit.
Neither adds dependencies to any distributed Clathrate crate.

All Cargo and `cargo-deny` invocations pass `--locked`, and both
[`dependency_policy_audit.py`](../tools/dependency_policy_audit.py) and
[`dependency-audit.yml`](../.github/workflows/dependency-audit.yml) hash `Cargo.lock`
and `fuzz/Cargo.lock` before and after checking to guarantee lockfiles are never
modified during audits (`LOCKFILE_MODIFIED_DURING_CHECK`).

### Allowed package sources and version constraints

- **Registry**: external Rust crates must resolve exclusively from `crates.io`
  (`registry+https://github.com/rust-lang/crates.io-index`) with a recorded
  64-hex SHA-256 checksum (`unknown-registry = "deny"`, `unknown-git = "deny"`,
  `allow-git = []`).
- **Wildcards and yanked versions**: wildcard version requirements (`*`) and
  yanked `crates.io` releases are denied (`wildcards = "deny"`, `yanked = "deny"`).
- **Advisories**: RustSec vulnerability, unsoundness (`unsound = "all"`), and
  unmaintained (`unmaintained = "all"`) advisories fail closed across both
  lockfiles.

## 2. Permitted SPDX licenses

Global permitted SPDX license identifiers in [`deny.toml`](../deny.toml) (`[licenses].allow`):

| SPDX Identifier | Role in Current Dependency Graph |
| --- | --- |
| `Apache-2.0` | Clathrate workspace license (`LICENSE`) and permissive Rust ecosystem crates |
| `MIT` | Permissive Rust ecosystem crates |
| `Unicode-3.0` | Conjunctive requirement on `unicode-ident` (`(MIT OR Apache-2.0) AND Unicode-3.0`) in root `Cargo.lock` |
| `NCSA` | Conjunctive requirement on `libfuzzer-sys` (`(MIT OR Apache-2.0) AND NCSA`) in isolated `fuzz/Cargo.lock` |

### Disjunctive (`OR`) vs conjunctive (`AND`) evaluation

SPDX expressions are evaluated structurally (`WITH` > `AND` > `OR`, with Cargo's
legacy `MIT/Apache-2.0` slash syntax normalized to `MIT OR Apache-2.0`):

- **Disjunctive `OR` expressions** — such as `BSD-2-Clause OR Apache-2.0 OR MIT`
  (`zerocopy`), `Unlicense OR MIT` (`memchr`, `aho-corasick`, `walkdir`), and
  `MIT OR Apache-2.0 OR LGPL-2.1-or-later` (`r-efi`) — are accepted strictly
  under their `Apache-2.0` or `MIT` option **without** accepting `LGPL-2.1-or-later`
  or adding unused global allowances.
- **Copyleft, weak-copyleft, and missing SPDX expressions** — including standalone
  or conjunctive `GPL-*`, `LGPL-*`, `AGPL-*`, `MPL-*`, unapproved `WITH`
  exceptions, and crates omitting machine-readable `license` metadata — fail
  closed (`DISALLOWED_SPDX_LICENSE` / `MISSING_SPDX_LICENSE`).

## 3. Third-party notices and pinned `leancrypto` C sources

### Attribution files

- [`NOTICE`](../NOTICE) covers original Clathrate project work (`Apache-2.0`).
- [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) records third-party test
  vectors and redistribution guidance; both files are SHA-256-pinned in
  `NOTICE_PINS` inside [`s8_audit_verifier.py`](../tools/s8_audit_verifier.py) so
  attribution changes cannot land silently.
- All root workspace crates and `clathrate-fuzz` currently set `publish = false` while
  experimental. Before distributing compiled binaries, vendored archives, or
  individual crates, verify exact component notice obligations per
  [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md#dependencies-and-redistribution).

### Treatment of separately pinned `smuellerdd/leancrypto` C sources

Stephan Müller's [`smuellerdd/leancrypto`](https://github.com/smuellerdd/leancrypto)
is **not** a Cargo crate and therefore does not appear in `Cargo.lock` or
`fuzz/Cargo.lock`:

1. **License elections (`BSD-3-Clause` and `BSD-2-Clause`)**:
   - `89` of the `91` pinned C/header/template files carry no separate per-file
     SPDX tag and fall under the upstream repository's dual `GPL-2.0` /
     `BSD-3-Clause` license (`LICENSE` and `LICENSE.bsd`); Clathrate elects
     **`BSD-3-Clause`**, reproduced in
     [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md#leancrypto-test-vectors).
   - `2` files — `hash/src/hash.c` and `hash/src/hash_alg_status.c` — carry
     explicit `SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause` headers;
     Clathrate elects **`BSD-2-Clause`**, reproduced in
     [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md#leancrypto-differential-harness-c-sources).
2. **Runtime isolation boundary**:
   - The runtime workspace crates compile and link
     **zero** `leancrypto` C code (`clathrate-core/src/lib.rs` embeds only three
     expected-output test-vector arrays `EXP1`, `EXP83`, `EXP84` inside
     `#[cfg(test)]` under `SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause`).
   - Compiled `leancrypto` C sources exist solely inside the out-of-workspace
     [`fuzz/`](../fuzz/README.md) differential and `libFuzzer` harness
     (`publish = false`).
3. **Integrity and provenance enforcement**:
   - [`fuzz/build.rs`](../fuzz/build.rs) pins commit
     `ae226383c45583ce0718c584a3cba69340ac4aad`, tarball SHA-256
     `a311ef4dc7a3dc38312804f9b20b068b1cdf53981930ce75dc58299a5c489f8d`, and all
     `91` transitive C source, header, and `.in` template SHA-256 digests before
     staging into `OUT_DIR`.
   - [`dependency_policy_audit.py`](../tools/dependency_policy_audit.py)
     cross-checks `fuzz/build.rs` against
     [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md), verifies all `91`
     file SHA-256 digests and per-file `SPDX-License-Identifier:` headers
     whenever an extracted `leancrypto` tree is present (`LEANCRYPTO_SRC_DIR` or
     `target/leancrypto-cache/`), and confirms that no runtime workspace
     crate introduces a `build.rs` or `leancrypto`
     dependency. Because RustSec does not track C repositories, maintainers
     review upstream `smuellerdd/leancrypto` advisories manually whenever
     rotating the pinned commit.

## 4. Failure reporting and time-bounded exception process

### Actionable failure output

When a check fails locally or in GitHub Actions,
[`dependency_policy_audit.py`](../tools/dependency_policy_audit.py) prints a
structured diagnostic block to `stderr` (and emits a GitHub Actions `::error`
annotation plus Markdown job summary):

```text
[POLICY FAILURE] <CATEGORY>
  Workspace  : root | fuzz | repository
  Subject    : <crate@version | RUSTSEC-YYYY-NNNN | file>
  Detail     : <advisory title/URL, rejected SPDX expression, or expired exception metadata>
  Remediation: <concrete upgrade, replacement, or exception instructions>
```

### Documented exception process (owner, rationale, and <= 90-day expiry)

Upgrading or replacing an affected dependency is always preferred. When an
advisory affects only an unreachable code path (for example a dev-only benchmark
dependency with no upstream release yet), a maintainer may register a temporary
exception **only** by updating **both** [`deny.toml`](../deny.toml) and
[`tools/dependency_exceptions.toml`](../tools/dependency_exceptions.toml) in
1-to-1 correspondence:

1. Open or identify a tracking issue in `mutedloop/clathrate` (`#<number>`).
2. Add the narrowest matching rule to [`deny.toml`](../deny.toml):
   - Advisory: `ignore = [{ id = "RUSTSEC-YYYY-NNNN", reason = "owner=@mutedloop | expires=YYYY-MM-DD | issue=#NN | ..." }]`
   - Yanked crate: `ignore = [{ crate = "name@X.Y.Z", reason = "owner=@mutedloop | expires=YYYY-MM-DD | issue=#NN | ..." }]`
   - Crate license: `exceptions = [{ crate = "name@X.Y.Z", allow = ["SPDX-ID"] }]`
3. Add the matching `[[exceptions]]` table to
   [`tools/dependency_exceptions.toml`](../tools/dependency_exceptions.toml):
   ```toml
   [[exceptions]]
   id = "RUSTSEC-YYYY-NNNN"
   kind = "advisory"               # "advisory" | "yanked" | "license"
   workspaces = ["root"]           # Subset of ["root", "fuzz"]
   owner = "@mutedloop"            # Accountable maintainer GitHub handle
   expires = "YYYY-MM-DD"          # UTC date; must be <= 90 days from audit date
   tracking_issue = "#26"          # Tracking issue for removal
   rationale = "Explain why the vulnerable path is unreachable and what blocks immediate upgrade."
   ```
4. Update the reviewed SHA-256 pins for `deny.toml` and
   `tools/dependency_exceptions.toml` in `DOCUMENTED_SOURCE_PINS` inside
   [`s8_audit_verifier.py`](../tools/s8_audit_verifier.py).

`dependency_policy_audit.py` renders a **workspace-isolated** effective
`deny.toml` for each Cargo workspace (`root` vs `fuzz`) before invoking
`cargo-deny`, so an exception scoped to `workspaces = ["root"]` never suppresses
advisory, yanked-crate, or license violations in `fuzz` (or vice versa). It
fails closed if:
- an entry appears in `deny.toml` without a matching record in `tools/dependency_exceptions.toml` (`UNRECORDED_DENY_EXCEPTION`), appears more than once (`DUPLICATE_DENY_EXCEPTION`), or exists only in the ledger (`ORPHAN_EXCEPTION_RECORD`);
- `owner`, `tracking_issue`, or a `>= 20`-character `rationale` is missing;
- `expires` is in the past (`EXPIRED_EXCEPTION`, caught automatically by the daily `06:17 UTC` workflow) or more than `90` days in the future (`EXCESSIVE_EXCEPTION_EXPIRY`);
- the excepted advisory or `crate@version` is no longer encountered in its declared workspace (`STALE_OR_UNMATCHED_EXCEPTION` / `STALE_LICENSE_EXCEPTION`); or
- `cargo-deny --format json` emits malformed output, log errors, or omits a summary record for any requested check (`advisories`, `bans`, `licenses`, `sources`).

## 5. Run locally

```sh
# Static policy/exception audit, Cargo metadata SPDX check (offline when local Cargo cache is populated),
# leancrypto C provenance, and 27 synthetic pass/failure fixtures:
python3 -BOO tools/dependency_policy_audit.py
python3 -BOO tools/dependency_policy_audit.py --self-test

# Full live RustSec + cargo-deny 0.22.3 scan (SHA-256-verifying archive & cached binary under target/) + 30 fixtures:
python3 -BOO tools/dependency_policy_audit.py --with-cargo-deny --self-test
python3 -BOO tools/dependency_policy_audit.py --with-cargo-deny --json-out target/dependency-audit/summary.json
```
