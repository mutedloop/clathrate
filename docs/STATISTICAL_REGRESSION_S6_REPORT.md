# Sprint 6 statistical regression & empirical uniformity report

This report documents the Sprint 6 (`S6`) statistical regression protocol, `S6-V1`–`S6-V6`
audit remediations, versioned upstream test batteries, negative-control qualification,
per-variant execution results (`campaign_v3` under `PREDEFINED_PROTOCOL_V2.json`), complete
anomaly and follow-up traces, and deferred extended soak schedule for
[`clathrate-core`](../clathrate-core/src/lib.rs) on Apple M3 Pro (`Mac15,6`,
`aarch64-apple-darwin`, macOS `27.2.1`).

No production source files, C headers, or dependency manifests ([`Cargo.toml`](../Cargo.toml),
[`Cargo.lock`](../Cargo.lock)) were modified in Sprint 6. Reproducible public-seed stream
generation, unified verification, and negative regression tests reside in:
* [`clathrate-core/tests/statistical_regression_streams.rs`](../clathrate-core/tests/statistical_regression_streams.rs) (`4` `#![forbid(unsafe_code)]` tests + deterministic file/FIFO stream emitter supporting `v2` default and `v1` historical replay)
* [`tools/s6_statistical_runner.py`](../tools/s6_statistical_runner.py) (`PYTHONOPTIMIZE=2`-safe campaign runner, unified 43-run + follow-up inventory/numerical verifier, `--self-test` negative regression suite, and `--extended` soak runner)

> **Critical Evidentiary & Cryptographic Boundaries**:
> 1. **Statistical results do not prove unpredictability**: Passing `PractRand`, `TestU01`,
>    and `NIST SP 800-22` tests empirical bit/word distribution uniformity on deterministic
>    public seeds only. Classical 32/64-bit LFSRs and unkeyed hashes can pass statistical
>    suites while being completely predictable. These results do **not** establish
>    cryptographic security, quantum resistance, state-compromise recovery, or physical
>    entropy quality (`ENT-01` and `COND-02` from [Sprint 4](./ENTROPY_ASSESSMENT_S4_REPORT.md)
>    remain unresolved).
> 2. **Strict variant separation**: `Xdrbg256` (`SHAKE256`, FIPS 202 XOF) and `Xdrbg512`
>    (`SHAKE512`, non-FIPS `leancrypto` XOF) are tested and reported as independent
>    constructions; results on one variant do not qualify the other.

---

## 1. Pre-Registered Protocol (`S6-v2.0`), Provenance & Controls

### 1.1 Protocol Registration & Remediation of `S6-V1`–`S6-V6`

* **Historical `S6-v1.0` (`PREDEFINED_PROTOCOL.json`, SHA-256 `8649445f8a06b7abc9c11c431f1fb7bd6a5d477ec3fe1c073bb3c178d13fb33a`)**:
  Preserved intact alongside `campaign_v1/` and `campaign_v2/`. Independent audit identified
  six assurance/protocol defects (`S6-V1`–`S6-V6`): glob-based partial-campaign acceptance
  (`S6-V1`), KDF prose omitting the implemented domain/length/epoch framing (`S6-V2`),
  execution-vs-replay follow-up divergence (`S6-V3`), non-exhaustive structural/numerical log
  parsing (`S6-V4`), artifact-count/prefix-stage wording (`S6-V5`), and a single `600 s`
  budget lacking primary-vs-follow-up separation (`S6-V6`).
* **Authoritative `S6-v2.0` (`PREDEFINED_PROTOCOL_V2.json`, SHA-256 `67f9e5672230e189d814fe3a4d0c53a9dcbba4b574667ae86376a47c406456a0`)**:
  Registered and SHA-256-pinned **prior to generating any `v2` stream or executing `campaign_v3`**,
  using a disjoint seed domain (`CLATHRATE-S6-KDF-v2:`) and labels (`CLATHRATE-S6-PUBLIC-SEED-v2:...`)
  so `campaign_v3` evaluates previously unseen streams under exact byte-level KDF framing,
  separate primary (`660 s`) and total (`960 s`) wall-clock budgets, and a single shared
  evaluation/inventory verifier (`verify_existing_campaign`).

### 1.2 Versioned Upstream Tooling & Control Qualification

All three upstream suites were compiled from **unmodified** C/C++ archives on
`aarch64-apple-darwin` (`Apple clang 21.0.0`, `-ffp-contract=off`):

| Suite & Version | Canonical Source & Archive `SHA-256` | Local Binary & Build Notes | Control Qualification (`ChaCha20` Positive / `neg_lcg16` Negative) |
| --- | --- | --- | --- |
| **PractRand `0.94`** | `PractRand_0.94.zip` (`3e6e52d8ddfc1060d0de7a354f6bc813f8717987786b43e441c901fa64236849`) | `RNG_test` (`f6f8f821...155a`), `-std=c++14 -O3 -ffp-contract=off -lpthread`, little-endian 64-bit config | `ChaCha20` `1 GiB`: `0` anomalies (`192` tests); `neg_lcg16`: **`51` `FAIL`s at `1 MiB`** (`p = 3e-1662 .. 0`) |
| **TestU01 `1.2.3`** | `TestU01.zip` (`bc1d1dd2aea7ed3b3d28eaad2c8ee55913f11ce67aec8fe4f643c1c0d2ed1cac`) | Static `libtestu01.a` (`--build=arm-apple-darwin --disable-shared --enable-static`) + C11 `testu01_stdin_runner` (`35f39dfd...062e`, source `aaa76092...3e36`) reading LE `uint32_t` words and aborting (`exit 2`) on premature EOF | Short EOF: `exit 2`; `ChaCha20`: `15/15` `SmallCrush`, `39/39` `Rabbit`, `17/17` `Alphabit` passed; `neg_lcg16`: **`14/15` `SmallCrush`, `33/39` `Rabbit`, `17/17` `Alphabit` hard fails (`p < 1e-6`)** |
| **NIST SP 800-22 rev1a (`sts-2.1.2`)** | `sts-2_1_2.zip` (`0238d2f1d26e120e3cc748ed2d4c674cdc636de37fc4027c76cc2a394fff9157`) | `sts_assess` (`81a050fb...0490`), `-O2 -ffp-contract=off` (`assess.c` returns `1` on normal completion; `188` ordered subtest rows across `15` test families at $\alpha = 0.01$) | `ChaCha20` (`100 x 10^6` b): passed; `neg_lcg16` (`100 x 10^6` b, SHA-256 `114e672e...2451`): **`160/188` rows flagged (`P_T = 0.000000` across `8` families, `0/100` Rank & FFT)** |

### 1.3 Registered `S6-v2.0` Public-Seed KDF & FIFO Purity Verification

No live OS or hardware entropy is used. Under `S6-v2.0`, every candidate stream derives seed
bytes by concatenating 64-byte `SHA3-512` blocks (`idx = 0, 1, ...`) and truncating to target
seed length (`48` B init / `32` B reseed for `Xdrbg256`; `96` B init / `64` B reseed for `Xdrbg512`):

```math
\text{block}_{\text{idx}} = \text{SHA3-512}\big(\texttt{"CLATHRATE-S6-KDF-v2:"} \;\Vert\; \text{le64}(\lvert\text{label}\rvert) \;\Vert\; \text{label} \;\Vert\; \text{le64}(\text{epoch}) \;\Vert\; \text{le32}(\text{idx})\big)
```

where `label = "CLATHRATE-S6-PUBLIC-SEED-v2:{variant}:{mode}:{rep}"`, `epoch = 0` at
`instantiate`, and `epoch = 1, 2, ...` on every `1,024`th `generate` call in
`boundary_alpha_reseed`. `--self-test` cross-verifies `derive_public_seed` + the first `344`-byte
`Xdrbg256` squeeze directly against Python `hashlib.sha3_512` + `hashlib.shake_256`.

1. **`bulk_4096` (`rep0`, `rep1`, `rep2`)**: Continuous `generate(&mut buf[..4096], &[])` calls
   (`12` fast-key-erasure sub-chunks/call on `Xdrbg256`, `14` sub-chunks/call on `Xdrbg512`).
2. **`boundary_alpha_reseed` (`rep0`)**: Cycles request sizes
   `[1, 31, 64, 135, 136, 137, 303, 304, 305, 343, 344, 345, 700]` bytes across sponge rate
   (`72` / `136` B) and `MAX_CHUNK` (`304` / `344` B) boundaries with cycling `alpha` lengths
   `0..=84` B and deterministic `reseed` every `1,024` calls.

To prevent `libtest` `stdout` banners from contaminating piped streams, `s6_reproducible_stream_emitter`
writes exclusively to `File::create_new` (`CLATHRATE_S6_OUT_FILE`) or an `is_fifo()`-verified
named pipe (`CLATHRATE_S6_OUT_FIFO`). Exact `65,536`-byte file-vs-FIFO `SHA-256` equality was
verified across all `9` `S6-v2.0` streams in `campaign_v3`:

| Stream Key (`variant:mode:rep`, `S6-v2.0`) | First `65,536`-Byte Prefix `SHA-256` |
| --- | --- |
| `neg_lcg16:control:ctrl0` | `d656225faa00723e62660d9ecae097d3489ee525dbc397f3a414a54e60755132` |
| `xdrbg256:bulk_4096:rep0` | `a34f5487c059571ed35a46f2743e633b584fd5f3bd93c92cb24b56a7e0e67804` |
| `xdrbg256:bulk_4096:rep1` | `70a20893b8ac47ae13f4bf750f28ce8b66c4373c78290601a58cec5585bc051d` |
| `xdrbg256:bulk_4096:rep2` | `fff0154f2a7f4a1df7f7c5ebffda637600227112a1235f684ac5bfa336580292` |
| `xdrbg256:boundary_alpha_reseed:rep0` | `93ecfdf6639b533f925e9e8c4e61c5da60b18499dcfc99c9d5022e55b817c376` |
| `xdrbg512:bulk_4096:rep0` | `d3df3d956b678eb8b09ddffb26de32add2bcb364293ab76213295226cc7fa816` |
| `xdrbg512:bulk_4096:rep1` | `19f92481f398474c0dc432cc63eda2c8a706b02ffedf99e7e6f1ecfd239d09d3` |
| `xdrbg512:bulk_4096:rep2` | `d5f61003c9bc60ea3cff67115197940add8d1ffa6ac7c9aec6edcf42a2176e00` |
| `xdrbg512:boundary_alpha_reseed:rep0` | `6289cae89d42ae7cc0e08f97b58d0f41ccb40c5fb5dfc7cf8124f7d008127a96` |

### 1.4 Unified Stopping Policy, Parser Invariants & Campaign History

Both `run_standard_campaign` and `--verify-existing` enforce the **same** `verify_existing_campaign`
gate (`27` negative/positive regression cases in `--self-test` run automatically during `cargo test`):
* **Complete inventory & recursive type-strict JSON/JSONL reconciliation (`S6-V1`, `R1`, `R5`)**:
  Requires exact root and subdirectory inventories (`43` primary runs = `5` `neg_lcg16` controls + `38`
  candidate runs, exact `(followup_rep3, followup_rep4)` pairs for every triggered primary run, zero
  unexpected or orphan files), unique run identity keys, recursive type-strict `runs.jsonl == records + followups`
  equality (`bool`/`int`/`float` never conflated), and field-for-field reconciliation of every
  `campaign_summary.json` / `runs.jsonl` entry against the re-parsed raw battery logs.
* **Finite 1-tier 2-seed confirmation stopping rule (`S6-V3`)**: Non-recursive. Only primary
  candidate runs trigger follow-ups; both `followup_rep3` and `followup_rep4` must satisfy all
  per-run hard-fail and count-ceiling bounds (`< 3` `suspicious`+ in PractRand, `< 3` outliers in
  TestU01, `<= 4` flagged rows in NIST STS) and have **zero subtest overlap** with the triggering
  primary run (nor any $P_T < 0.0001$ row if the primary triggered on $P_T < 0.0001$).
* **Strict structural, unambiguous sample-size, subtest-name & numerical validation (`S6-V4`, `R2`, `R4`)**:
  Contiguous `2^20..2^max` PractRand checkpoints with test-count footers and case-insensitive
  `suspicious`/`VERY SUSPICIOUS` parsing; single unambiguous TestU01 summary/generator/statistic/`MACHINE_PVAL_SUMMARY`
  headers, single unambiguous `Number of bits:` headers (`33554432` on `Rabbit`, `67108864` on `Alphabit`,
  and absent on word-stream crush batteries), minimum word floors, contiguous `0..ntests-1` `PVAL_ENTRY`
  indices, and exact ordered canonical TestU01 subtest names; non-empty authentic `sts_assess` `stdout`
  execution logs plus exact `188`-row ordered NIST STS family list, sample counts (`m = 100`, shared
  cycle count $J \in [50, 100]$), independent `min_pass = floor((0.99 - 3*sqrt(0.99*0.01/den))*den)`,
  and analytic $Q(9/2, \chi^2/2)$ matching printed `P-VALUE` within `1.5e-6`.
* **Independent hardcoded protocol budgets & elapsed-time arithmetic (`S6-V6`, `R3`, `R6`)**: Enforces
  the hardcoded `660.0 s` primary and `960.0 s` total budget constants (rejecting tampered limits in
  `campaign_summary.json`), positive finite per-run durations, critical-path timing bounds (including
  sequential follow-up duration sums on legacy `v1`), and
  `|(primary_elapsed_s + followup_elapsed_s) - total_elapsed_s| <= 0.05 s`.
* **Complete Chronological Campaign Log (all preserved in `files/s6_audit_bundle/`)**:
  1. **`campaign_v1` (`4` files, aborted in negative-control stage)**: Completed the `64 KiB`
     FIFO/file prefix check (`stream_prefixes_sha256.json`), `neg_lcg16` `practrand`, and `neg_lcg16`
     `smallcrush`, then aborted (`exit 2`) on `neg_lcg16` `rabbit` at `16 MiB` (`bbattery_Rabbit(2^25)`
     consumes `~23.94M` words = `~91.3 MiB`). **Zero `clathrate` battery runs executed.**
  2. **`campaign_v2` (`57` files, historical `S6-v1.0` run, replayable via `--protocol v1`)**:
     Completed `43` primary runs (`556.66 s`) + `2` sequential NIST STS follow-ups = `750.36 s`
     total (`0` PractRand `FAIL`/`suspicious`+, `0` TestU01 outliers, `0` reproduced STS rows),
     superseded due to `S6-V2` KDF prose mismatch and `S6-V6` single-budget overrun (`750.36 s > 600 s`).
  3. **`campaign_v3` (`75` files, authoritative `S6-v2.0` run, verified with `--enforce-budget`)**:
     Completed all `43` primary runs in **`553.46 s <= 660 s`** (`within_primary_budget: true`)
     plus `14` triggered follow-up runs (`7` confirmation pairs) in `221.49 s`, totaling
     **`774.95 s <= 960 s`** (`within_total_budget: true`).

---

## 2. Variant A Results — `Xdrbg256` (`SHAKE256`, `campaign_v3` / `S6-v2.0`)

### 2.1 `Xdrbg256` PractRand `0.94` (`28 GiB` Total Across `4` Streams)

| Stream | Final Checkpoint (`stdin64 -multithreaded`) | Checkpoints | Wall Time | `FAIL` | `suspicious`+ | Informational `unusual` Notes (`1 MiB .. Final`) |
| --- | :---: | :---: | :---: | :---: | :---: | --- |
| `bulk_rep0` | `16 GiB` (`2^34` B) | `15 / 15` | `64.73 s` | `0` | `0` | **`0` anomalies across all `15` checkpoints (`1 MiB .. 16 GiB`)** |
| `bulk_rep1` | `4 GiB` (`2^32` B) | `13 / 13` | `17.65 s` | `0` | `0` | **`0` anomalies across all `13` checkpoints (`1 MiB .. 4 GiB`)** |
| `bulk_rep2` | `4 GiB` (`2^32` B) | `13 / 13` | `17.64 s` | `0` | `0` | **`0` anomalies across all `13` checkpoints (`1 MiB .. 4 GiB`)** |
| `boundary_alpha_reseed_rep0` | `4 GiB` (`2^32` B) | `13 / 13` | `22.14 s` | `0` | `0` | `@ 2 GiB`: `Gap-16:A R=+5.7 p=4.1e-4 unusual`; **`0` anomalies at `4 GiB`** |

### 2.2 `Xdrbg256` TestU01 `1.2.3` (`12` Primary + `2` Follow-Up Runs = `362` P-Values)

| Stream / Run | `SmallCrush` (`15` p-values) | `Rabbit` (`2^25` b, `39` p-values) | `Alphabit` (`2^26` b, `17` p-values) | Outliers $\notin [0.001, 0.999]$ & Follow-Up Resolution |
| --- | --- | --- | --- | --- |
| `bulk_rep0` | `[0.020896, 0.972710]` (`226,807,482` w, `7.51 s`) | `[0.076668, 0.993657]` (`7.12 s`) | `[0.092696, 0.967562]` (`1.20 s`) | `0 / 71` — **PASS (`3/3`)** |
| `bulk_rep1` | `[0.001810, 0.885557]` (`226,964,723` w, `7.53 s`) | `[0.000582, 0.931791]` (`7.15 s`) | `[0.013948, 0.918358]` (`1.20 s`) | `Rabbit` `idx=11` (`HammingWeight`, `p = 0.000582`) triggered `followup_rep3` (`idx=11`: **`p = 0.601512`**, `1` unrelated `idx=0` `p = 0.000184`) & `followup_rep4` (`idx=11`: **`p = 0.992785`**, `0` outliers) — **RESOLVED (`0/2` reproduced)** |
| `bulk_rep2` | `[0.030179, 0.951443]` (`226,865,107` w, `7.50 s`) | `[0.024539, 0.956882]` (`7.17 s`) | `[0.003124, 0.942984]` (`1.10 s`) | `0 / 71` — **PASS (`3/3`)** |
| `boundary_alpha_reseed_rep0` | `[0.140205, 0.985569]` (`226,774,397` w, `9.09 s`) | `[0.015570, 0.957174]` (`6.18 s`) | `[0.011916, 0.882280]` (`1.24 s`) | `0 / 71` — **PASS (`3/3`)** |

### 2.3 `Xdrbg256` NIST SP 800-22 rev1a (`STS 2.1.2`, `3` Primary + `4` Follow-Up Runs = `700,000,000` Bits)

| Run Type & Stream | `12.5 MB` Input `SHA-256` | Flagged Rows (`188` Total) | Triggered Subtest Trace & 1-Tier Confirmation Disposition |
| --- | --- | :---: | --- |
| **Primary**: `bulk_rep0` | `c17331e0cede2c77e8987b10e4fefd3df0147d1f1e8fc8a5a802092f213af46d` | **`0 / 188`** | `0` proportion or $P_T$ flags — **PASS** |
| **Primary**: `bulk_rep1` | `33f8cb7d460705c35197a0d0ecb8328c6d9127b20d9e5df2f119442c7fffcada` | **`2 / 188`** | Row `7` (`Rank`, `95/100 *`, $P_T = 0.983453$) & Row `69` (`NonOverlappingTemplate`, `95/100 *`, $P_T = 0.474986$) -> triggered 2 follow-ups below |
| ↳ `bulk_rep1` `followup_rep3` | `10e649fb5c32fd7947b07db0fc6b3681eae374b6556204ff7433a4cdb9698eee` | **`0 / 188`** | **Row `7`: `98/100` ($P_T = 0.350485$); Row `69`: `98/100` ($P_T = 0.739918$)** — **PASS** |
| ↳ `bulk_rep1` `followup_rep4` | `1134a4028fbc4b582db943976d1f154c47eca915c4376420ae034149cb488426` | **`0 / 188`** | **Row `7`: `99/100` ($P_T = 0.191687$); Row `69`: `100/100` ($P_T = 0.455937$)** — **PASS** |
| **Primary**: `boundary_alpha_reseed_rep0` | `973038301a36ce7cc3374b91ffed62c366ec11bda92a4dbc3d68a6b087bb924c` | **`1 / 188`** | Row `174` (`RandomExcursionsVariant`, `58/59`, printed $P_T = 0.000097 \text{ *}$ due to `sts-2.1.2` integer truncation `59 // 10 = 5` inflating $\chi^2 = 33.80$; exact continuous $\chi^2 = 27.271 \implies P_T = 0.001261 > 10^{-4}$) -> still honored and followed up below |
| ↳ `boundary` `followup_rep3` | `da8728e53b7f38c9cdf1cb7365240bb0adf86a9317ebb83d6d593e7f8ff47d8a` | `2 / 188` (Rows `33, 40`: `95/100 *`, `0` $P_T$ fails) | **Row `174`: `63/64`, $P_T = 0.110952$** (`0` $P_T < 0.0001$ anywhere) — **RESOLVED** |
| ↳ `boundary` `followup_rep4` | `e1545ee3f148f8398bde7ea51ec1765e5ed33648b533cf9abf40990e775bab44` | **`0 / 188`** | **Row `174`: `60/63`, $P_T = 0.452799$** — **RESOLVED (`0/2` reproduced)** |

---

## 3. Variant B Results — `Xdrbg512` (`SHAKE512`, Non-FIPS Track, `campaign_v3` / `S6-v2.0`)

### 3.1 `Xdrbg512` PractRand `0.94` (`28 GiB` Total Across `4` Streams)

| Stream | Final Checkpoint (`stdin64 -multithreaded`) | Checkpoints | Wall Time | `FAIL` | `suspicious`+ | Informational `unusual` Notes (`1 MiB .. Final`) |
| --- | :---: | :---: | :---: | :---: | :---: | --- |
| `bulk_rep0` | `16 GiB` (`2^34` B) | `15 / 15` | `110.10 s` | `0` | `0` | `@ 1 MiB`: `[Low1/64]DC6-9x1Bytes-1 R=-5.2 p=1-1.7e-3 unusual`; **`0` anomalies from `2 MiB .. 16 GiB`** |
| `bulk_rep1` | `4 GiB` (`2^32` B) | `13 / 13` | `29.05 s` | `0` | `0` | `@ 1 MiB`: `[Low16/64]DC6-9x1Bytes-1 R=-5.4 p=1-1.6e-3 unusual`; `@ 4 GiB`: `[Low16/64]DC6-9x1Bytes-1 R=-4.4 p=1-4.2e-3 unusual` |
| `bulk_rep2` | `4 GiB` (`2^32` B) | `13 / 13` | `28.84 s` | `0` | `0` | `@ 8 MiB`: `BCFN(2+0,13-5,T) R=-6.6 p=1-4.2e-4 unusual`; **`0` anomalies from `16 MiB .. 4 GiB`** |
| `boundary_alpha_reseed_rep0` | `4 GiB` (`2^32` B) | `13 / 13` | `40.99 s` | `0` | `0` | **`0` anomalies across all `13` checkpoints (`1 MiB .. 4 GiB`)** |

### 3.2 `Xdrbg512` TestU01 `1.2.3` (`12` Primary + `4` Follow-Up Runs = `396` P-Values)

| Stream / Run | `SmallCrush` (`15` p-values) | `Rabbit` (`2^25` b, `39` p-values) | `Alphabit` (`2^26` b, `17` p-values) | Outliers $\notin [0.001, 0.999]$ & Follow-Up Resolution |
| --- | --- | --- | --- | --- |
| `bulk_rep0` | `[0.042774, 0.963601]` (`226,960,016` w, `9.86 s`) | `[0.024933, 0.980356]` (`7.15 s`) | `[0.000948, 0.930078]` (`1.26 s`) | `Alphabit` `idx=15` (`RandomWalk1 R (L = 320)`, `p = 0.000948`) -> `followup_rep3` (**`p = 0.986474`**, `0` outliers) & `followup_rep4` (**`p = 0.540553`**, `0` outliers) — **RESOLVED (`0/2` reproduced)** |
| `bulk_rep1` | `[0.094036, 0.886141]` (`226,924,907` w, `9.80 s`) | `[0.000734, 0.952570]` (`7.09 s`) | `[0.005155, 0.975771]` (`1.29 s`) | `Rabbit` `idx=14` (`HammingCorr, L = 128`, `p = 0.000734`) -> `followup_rep3` (**`p = 0.303271`**, `0` outliers) & `followup_rep4` (**`p = 0.737846`**, `2` unrelated `idx=0, 32`) — **RESOLVED (`0/2` reproduced)** |
| `bulk_rep2` | `[0.078279, 0.864565]` (`226,929,020` w, `9.49 s`) | `[0.013834, 0.879732]` (`6.79 s`) | `[0.032570, 0.973252]` (`1.30 s`) | `0 / 71` — **PASS (`3/3`)** |
| `boundary_alpha_reseed_rep0` | `[0.200796, 0.920344]` (`226,943,628` w, `11.63 s`) | `[0.013755, 0.975492]` (`6.04 s`) | `[0.005664, 0.841110]` (`1.48 s`) | `0 / 71` — **PASS (`3/3`)** |

### 3.3 `Xdrbg512` NIST SP 800-22 rev1a (`STS 2.1.2`, `3` Primary + `4` Follow-Up Runs = `700,000,000` Bits)

| Run Type & Stream | `12.5 MB` Input `SHA-256` | Uniformity / Flagged (`188` Total) | Triggered Subtest Trace & 1-Tier Confirmation Disposition |
| --- | --- | :---: | --- |
| **Primary**: `bulk_rep0` | `0bb7e191cd9d6f081e28d18bd99405aa9dbd9546ea3194dbf6ccacc59f2142ae` | **`1 / 188`** | Row `158` (`Universal`, `95/100 *`, $P_T = 0.045675$) -> triggered 2 follow-ups below |
| ↳ `bulk_rep0` `followup_rep3` | `84ecb0d4c0c3f2226b3e5803992d37adb6291e2dbc68990bd0d104dd1ef5a9c3` | `2 / 188` (Rows `16, 25`: `95/100 *`) | **Row `158`: `100/100` ($P_T = 0.699313$)** — **RESOLVED** |
| ↳ `bulk_rep0` `followup_rep4` | `a4f4d1589fb42861ff2ba2338455c27f6b9b0c71a07a8378cfd7e15e8cfdba85` | `2 / 188` (Rows `74, 130`: `95/100 *`) | **Row `158`: `99/100` ($P_T = 0.595549$)** — **RESOLVED (`0/2` reproduced)** |
| **Primary**: `bulk_rep1` | `843a90b3f44544707e27e914e4d2b1369a7c47fc5ed057ca3a7a6d5fb9b4d883` | **`0 / 188`** | `0` proportion or $P_T$ flags — **PASS** |
| **Primary**: `boundary_alpha_reseed_rep0` | `ae0374f048f4021af88e94c5860ea03dae376671f600921eb62c8681707230a1` | **`2 / 188`** | Rows `69, 131` (`NonOverlappingTemplate`, `94/100 *`, $P_T = 0.851383, 0.334538$) -> triggered 2 follow-ups below |
| ↳ `boundary` `followup_rep3` | `73323464009cb6288880ae4989f9a90a91e764c6dfb102028587c046f138a3f7` | **`0 / 188`** | **Row `69`: `97/100` ($P_T = 0.401199$); Row `131`: `100/100` ($P_T = 0.319084$)** — **PASS** |
| ↳ `boundary` `followup_rep4` | `373b7f4622b73f25ca02f4ab828e555482c15bbfa05e220e408acda4831fa0c9` | **`0 / 188`** | **Row `69`: `97/100` ($P_T = 0.236810$); Row `131`: `100/100` ($P_T = 0.249284$)** — **PASS (`0/2` reproduced)** |

---

## 4. Deferred Extended Soak Batteries (Reported Separately)

The multi-hour single-threaded batteries below were **not** executed in the interactive Sprint 6
session and remain scheduled for dedicated soak / CI runners via [`tools/s6_statistical_runner.py`](../tools/s6_statistical_runner.py):

| Deferred Battery | Data Volume & Estimated Single-Stream Runtime on `Mac15,6` | Ready-to-Run Command (`tools/s6_statistical_runner.py`) | Status |
| --- | --- | --- | :---: |
| **TestU01 `Crush`** (`96` tests, `144` p-values) | `~2^35` `u32` words (`~137 GiB`), `~25–35 min` / stream (`~4.5 hr` for 8 streams) | `python3 -OO tools/s6_statistical_runner.py --extended crush --variant xdrbg256 --rep rep0 <tools> <out>` | **Deferred** |
| **TestU01 `BigCrush`** (`106` tests, `160` p-values) | `~2^38` `u32` words (`~1 TiB`), `~4–6 hr` / stream (`~40 hr` for 8 streams) | `python3 -OO tools/s6_statistical_runner.py --extended bigcrush --variant xdrbg256 --rep rep0 <tools> <out>` | **Deferred** |
| **PractRand `>= 256 GiB – 1 TiB` soak** | `256 GiB` (`~16–28 min` / stream) to `1 TiB` (`~65–110 min` / stream) | `python3 -OO tools/s6_statistical_runner.py --extended practrand-256g --variant xdrbg256 --rep rep0 <tools> <out>` | **Deferred** |
| **NIST STS `m = 1,000 x 1,000,000` bits** | `125 MB` (`10^9` bits), `~16 min` / stream | `python3 -OO tools/s6_statistical_runner.py --extended sts-1000 --variant xdrbg256 --rep rep0 <tools> <out>` | **Deferred** |

---

## 5. Reproducibility & Preserved Audit Bundle (`315` Verified Files)

Session `files/s6_audit_bundle/SHA256SUMS.txt` (SHA-256
`5b988e4def06df788c37116d724d3a8210680e0973121fc44d69fb7cd91223e5`) pins all **`315`**
preserved bundle files (`4` protocol & checksum files, `166` `tools/` binaries/templates/headers,
`9` `logs/tool_qualification/` files, `4` aborted `campaign_v1/` files, `57` historical
`campaign_v2/` files, and `75` authoritative `campaign_v3/` files):

```sh
# 1. Fast Rust stream, KDF/SHAKE256, and 27 negative/positive verifier regression tests
PYTHONOPTIMIZE=2 cargo test --locked -p clathrate-core --test statistical_regression_streams
cargo test --locked --release -p clathrate-core --test statistical_regression_streams

# 2. Audit authoritative S6-v2.0 campaign_v3 (complete 43-primary + 14-followup inventory,
#    9 FIFO/file prefixes, 15 NIST STS 12.5 MB SHA-256s, numerical thresholds & budgets):
python3 -OO tools/s6_statistical_runner.py --verify-existing --protocol v2 --enforce-budget \
  /path/to/s6_audit_bundle/tools /path/to/s6_audit_bundle/campaign_v3

# 3. Audit preserved historical S6-v1.0 campaign_v2 (43 primary + 2 followups, untouched):
python3 -OO tools/s6_statistical_runner.py --verify-existing --protocol v1 \
  /path/to/s6_audit_bundle/tools /path/to/s6_audit_bundle/campaign_v2

# 4. Execute a fresh end-to-end S6-v2.0 campaign into a new private directory:
umask 077
python3 -OO tools/s6_statistical_runner.py --protocol v2 --enforce-budget \
  /path/to/s6_audit_bundle/tools /path/to/s6_audit_bundle/campaign_fresh
```
