# Sprint 3 mathematical correctness & invariant verification report

This report records the Sprint 3 (`S3`) mathematical verification scope, method taxonomy,
domain bounds, rounding/overflow proofs, state-machine invariants, and audit findings for
[`clathrate-core`](../clathrate-core/src/lib.rs) and the dyadic floating-point helpers in
[`clathrate-sys`](../clathrate-sys/src/engine.rs).

Production behavior and dependencies are unchanged. The S3 re-audit added only
`#[cfg(test)]` instrumentation and unit tests to the library. Verification covers:
* [`clathrate-core/src/health.rs`](../clathrate-core/src/health.rs) (`2` S3 unit tests)
* [`clathrate-core/tests/math_verification.rs`](../clathrate-core/tests/math_verification.rs) (`7` test functions)
* [`clathrate-sys/tests/dyadic_float_verification.rs`](../clathrate-sys/tests/dyadic_float_verification.rs) (`1` test function)

---

## 1. Verification Taxonomy & Local Tooling Evaluation

### 1.1 Classification by Verification Method

Per the Sprint 3 exit criteria in [`ASSURANCE_ROADMAP.md`](./ASSURANCE_ROADMAP.md), every check
is classified strictly as **Exhaustive**, **Bounded**, or **Sampled (Deterministic Seeded
Property)** with explicit domains and preconditions:

| Check / Target | Test Function | Classification | Exact Domain Exercised | Preconditions & Scope Limits |
| --- | --- | :---: | --- | --- |
| `xdrbg_encode_tag` valid bijection | `xdrbg_tag_encoding_exhaustive_bijection_and_precondition_bounds` | **Exhaustive** | `{0, 1, 2} x {0..=84}` (`255/255` pairs -> `0..=254`) | Assumes XDRBG domain `0..=2`; see Finding **S3-F1** for `domain >= 3` |
| Suffix-framed `M \|\| alpha \|\| tag` parseability | `xdrbg_tag_encoding_exhaustive_bijection_and_precondition_bounds` | **Bounded Exhaustive** | All `(domain, msg_len, alpha_len)` splits for colliding body lengths `0..=92` B | Algebraic Euclidean proof covers arbitrary `\|M\|` when `domain <= 2` |
| `xdrbg_encode_tag` overlong `alpha` rejection | `xdrbg_tag_encoding_exhaustive_bijection_and_precondition_bounds` | **Bounded Exhaustive** | All `u8` (`0..=255`) $\times$ `85..=65,535` (`16,755,456` pairs) + `65,536`, `1<<20`, `usize::MAX-1`, `usize::MAX` | Covers full `u16` length lattice plus architectural `usize` ceiling |
| Unsigned Lemire bounded integer sampling | `lemire_unbiased_sampling_exhaustive_reduced_width_and_boundary_contracts` | **Exhaustive (reduced width) + Bounded (32/64-bit)** | `w = 8` (`254 x 256 = 65,024` pairs) & `w = 12` (`4,094 x 4,096 = 16,769,024` pairs); direct `u32`/`u64` boundaries (`0, 1, 2, 3, 2^(w-1)+1, MAX`) | Exact `count[r] == 2^w / s` proven exhaustively at `w in {8, 12}` and algebraically for `w in {32, 64}` |
| Fisher-Yates `RbgRngExt::try_shuffle` | `lemire_unbiased_sampling_exhaustive_reduced_width_and_boundary_contracts` | **Exhaustive at `n = 4`** | `n in {0, 1}` (`0` draws) and all `4 x 3 x 2 = 24` index tuples at `n = 4` -> `24/24` permutations | Proves exact bijection for `n = 4` given unbiased `try_uniform_usize` |
| IEEE-754 dyadic `ClathrateRng::f32_01` | `dyadic_ieee754_f32_exhaustive_and_f64_binade_grid_verification` | **Exhaustive (`24`-bit significand)** | All `2^24 = 16,777,216` distinct `word >> 8` values + periodic/endpoint low-8-bit masks | Exercises production `u32_to_f32_01` directly via `ClathrateRng` |
| IEEE-754 dyadic `ClathrateRng::f64_01` | `dyadic_ieee754_f32_exhaustive_and_f64_binade_grid_verification` | **Bounded + Sampled** | Endpoints (`0`, `2^-53`, `1 - 2^-53`), all `53` binades `(2^b - 1, 2^b, 2^b + 1)`, + `65,536` LCG interior draws | Full `2^53` space is intractable by brute force; binades cover every IEEE-754 exponent transition |
| SP 800-90B `compute_rct_cutoff` | `sp800_90b_rct_exhaustive_grid_and_pure_rust_exact_rational_apt` | **Exhaustive** | `alpha_exp in 1..=64` $\times$ `h_mbit in 1..=64,000` (`4,096,000` pairs) | Covers 100% of `HealthConfig::build` non-zero `h_mbit` & `alpha_exp` inputs |
| `pow2_neg_q38` & APT recurrence | `production_q38_against_decimal`, `production_apt_recurrence_and_anchor_threshold` | **Exhaustive within stated domains** | `24,000` Q38 values; `65,000` configured `(W,h)` curves at `e=20` | Recurrence precedes exponent-dependent tail selection; anchor boundary checked separately at `H=4` |
| SP 800-90B `compute_apt_cutoff` | `sp800_90b_rct_exhaustive_grid_and_pure_rust_exact_rational_apt` + `external_arbitrary_precision_python_health_cutoff_exhaustive_sweep` | **Bounded** | Pure-Rust `BigUint` dyadic grid (`484` curves + `H = 25..=64`); `180,000` selected `(W, e, h_mbit)` points vs 160-digit Python `Decimal` | Both external checks require `python3` unless explicitly skipped; see §3.2 for regimes and **S3-F2** |
| `XdrbgCore` lifecycle, reseed limits & zeroization | `xdrbg_state_machine_reseed_bounds_atomicity_and_zeroization_model_check` | **Bounded + Sampled Property** | Deterministic boundary scenarios + `2,000` seeded (`SplitMix64`) 16-step traces across `Xdrbg256` & `Xdrbg512` | Lock-stepped against `RefXdrbgStateModel` |
| `Sp90bHealthMonitor` & `HealthConfig` | `sp800_90b_health_monitor_state_machine_and_latch_permanence_model_check` | **Bounded + Sampled Property** | Config boundary lattice + all `4` `HealthFailureReason` permanence scenarios + `2,000` seeded 160-sample traces | Lock-stepped against `RefHealthAutomaton`; see Finding **S3-F3** |
| `EntropyAccumulator` framing, accounting & restarts | `entropy_accumulator_injectivity_accounting_quorum_and_restart_invariants` | **Bounded + Sampled Property** | `2,000` adversarial fuzzed transcripts via left-inverse parser + quorum, `0`-credit, unaligned read, and mid-collection restart checks | Injectivity holds under bounded field widths (`<= u32::MAX`); see Finding **S3-F4** |

### 1.2 Evaluation of External Formal Verification Tools (`Kani`, `Lean`/`Verus`, `TLA+`)

On the Sprint 1–3 local MacBook baseline (`aarch64-apple-darwin`, `rustc 1.100.1`, frozen
`Cargo.lock` without network package installation):
* **Host availability**: `cargo-kani`, `cbmc`, `z3`, `lean`/`lake`, `verus`, `creusot`, and
  `tlc` are **not installed** locally (`miri` is registered as a `rustup` subcommand stub and
  is scheduled for evaluation in Sprint 5).
* **Technical trade-off assessment**:
  1. **Finite-domain arithmetic (`xdrbg_encode_tag`, `compute_rct_cutoff`, `pow2_neg_q38`, `compute_apt_cutoff`, `f32_01`)**:
     Direct execution covers all `255` valid tags, `4,096,000` RCT pairs, `24,000` uncapped
     Q38 points and `16,777,216` `f32` significands. APT cutoff comparisons are bounded,
     not a proof for every supported configuration.
  2. **Where `Kani` is justified in CI / external qualification**: Bounded symbolic harnesses
     for slice/pointer index safety in `KeccakSponge`, `MonitoredSource::pull_and_validate_once`,
     and `SecurePageBox` (`clathrate-sys`, Sprint 5).
  3. **Where `Lean 4` / `Verus` is justified**: Mechanizing the arbitrary-width ($w \in \lbrace 32, 64 \rbrace$)
     Euclidean number-theory step of Lemire's bijection (`w = 8, 12` are exhaustively checked
     here) and the `w_j <= W_PEAK` unimodal induction for arbitrary $W$.
  4. **Where `TLA+` / `Loom` is justified**: Multi-threaded shard acquisition, fork-epoch
     races, and concurrent reseed interleavings in `clathrate-sys` (`GlobalClathrateRbg`),
     evaluated in Sprint 5.

---

## 2. Tag Encoding, Unbiased Integer Sampling & Dyadic Floats

### 2.1 `xdrbg_encode_tag` Bijection & Public Precondition (`Finding S3-F1`)

* **Verified XDRBG specification domain (`domain in {0, 1, 2}`, `alpha_len in 0..=84`)**:
  Exhaustively maps all `255` pairs onto `0..=254` without collision (`0xFF` unused), with
  exact inverse `(tag / 85, usize::from(tag % 85))`. Every suffix-terminated byte string
  `M || alpha || [encode(d, |alpha|)]` uniquely determines `(d, alpha, M)` even when `M` and
  `alpha` consist of identical repeated bytes across equal total lengths (`0..=92` B).
* **Overlong `alpha` rejection**: Returns `Err(XdrbgError::AlphaTooLong)` across all
  `16,755,456` pairs in `(0u8..=255) x (85..=65,535)` and upper `usize` boundaries (`usize::MAX`).
* **Finding S3-F1 (Out-of-Spec `domain >= 3` Precondition on Public `xdrbg_encode_tag`)**:
  `clathrate_core::xdrbg_encode_tag(domain: u8, alpha_len: usize)` is `pub const fn` and takes
  a raw `u8` domain rather than an enum restricted to `{0, 1, 2}`. While internal `XdrbgCore`
  callers exclusively pass private constants `0`, `1`, and `2`, calling `xdrbg_encode_tag(3, 0)`
  externally returns `Ok(255)`, and calling `xdrbg_encode_tag(3, 1)` (`3 * 85 + 1 = 256`)
  panics on `u8` overflow in `debug` builds and wraps modulo `256` to `Ok(0)` in `release`
  builds. External callers must uphold `domain <= 2`; tightening the signature or adding an
  explicit `domain > 2` guard is logged as a post-freeze API hardening candidate.

### 2.2 Lemire Unbiased Bounded Sampling & Fisher-Yates Shuffle (`RNG-01`)

* **Exhaustive reduced-width zero-bias verification (`w = 8` and `w = 12`)**:
  Across all `254` bounds (`w = 8`, `65,024` pairs) and all `4,094` bounds (`w = 12`,
  `16,769,024` pairs), unsigned `threshold = upper_bound.wrapping_neg() % upper_bound` accepts
  exactly `q * s = (2^w / s) * s` inputs and maps **exact multiplicity `q`** to every output
  residue `r in 0..s` (`0` modulo bias). Worst-case rejection occurs at `s = 2^(w-1) + 1` with
  `t = 2^(w-1) - 1 < 2^(w-1)` (`< 50%` single-draw rejection probability, expected draws `< 2`).
* **Production `sample_uniform_u32` and `sample_uniform_u64` contracts**:
  * `upper_bound in {0, 1}` returns `Ok(0)` while invoking `next_word` **0 times**.
  * Verified exact rejection/acceptance thresholds at `u32::MAX` / `u64::MAX` (`t = 1`: `x = 0`
    rejected, `x = 1 -> 0`, `x = MAX -> MAX - 1`), worst-case bounds `(1 << 31) + 1` and
    `(1 << 63) + 1` (`t = s - 2`), and mid-loop `Err` propagation.
* **Fisher-Yates `try_shuffle`**: Exhaustively verified at `n = 4` (`24` deterministic index
  tuples bijectively produce all `4! = 24` permutations) and `n in {0, 1}` (`0` bytes drawn).

### 2.3 Exact Dyadic IEEE-754 Floating-Point Grid (`ClathrateRng::f32_01` & `f64_01`)

Tested directly against production `clathrate-sys` functions via `ClathrateRng`:
* **`f32_01` (exhaustive across all `16,777,216` 24-bit significands)**:
  Every output satisfies `0.0 <= u < 1.0`, `u(k) < u(k + 1)` strictly (`16,777,216` distinct
  floats), `(u * 2^24).to_bits() == (k as f32).to_bits()` (zero mantissa rounding), low 8 bits
  are ignored, and `u32::MAX` maps to `0x3F7F_FFFF` (`1.0 - 2^-24`, `next_up() == 1.0`).
* **`f64_01` (endpoints, all `53` dyadic binades, and `65,536` interior draws)**:
  `0 -> 0.0`, `1 << 11 -> 2^-53` (`0x3CA0_0000_0000_0000`), `u64::MAX -> 1.0 - 2^-53`
  (`0x3FEF_FFFF_FFFF_FFFF`, `next_up() == 1.0`), exact `(u * 2^53) as u64 == k`, and low-11-bit
  invariance across every exponent transition `b in 0..53`.

---

## 3. SP 800-90B Health Cutoffs, Rounding & `u128` Non-Overflow Bounds

### 3.1 Repetition Count Test (`compute_rct_cutoff`)

Exhaustively verified across all `4,096,000` pairs `(alpha_exp, h_mbit) in (1..=64) x (1..=64,000)`:
$$C_{\text{RCT}} = 1 + \left\lceil \frac{1000 \cdot e}{h_{\text{mbit}}} \right\rceil \ge 2$$
satisfies exact integer optimality $(C_{\text{RCT}} - 1) \cdot h_{\text{mbit}} \ge 1000 e > (C_{\text{RCT}} - 2) \cdot h_{\text{mbit}}$ with zero rounding error.

### 3.2 Fixed-Point Constants & `compute_apt_cutoff` Precision (`HLTH-01` & `Finding S3-F2`)

1. **`LN2_Q64` accuracy**:
   `ln2_q64() = 12,786,308,645,202,655,651` vs $\ln(2) \cdot 2^{64} = 12,786,308,645,202,655,659.78863\dots$
   (`-8.78863` ULPs at $2^{-64}$, relative error $6.87 \times 10^{-19}$).
2. **`pow2_neg_q38` faithful nearest-integer rounding (`1..=24,000` mbit)**:
   Across **all `24,000` millibit values `1..=24,000`**, maximum absolute error against exact
   $2^{38} \cdot 2^{-h_{\text{mbit}}/1000}$ is **`0.49998824` ULP** (attained at `h_mbit = 18,377`:
   `807,443` vs `807,442.500012`). Because the worst-case error is strictly `< 0.5` ULP,
   `pow2_neg_q38` equals the **exact nearest integer** in Q38 for 100% of `1..=24,000`.
3. **Bounded `180,000`-point comparison (`160` decimal digits / `~530` bits)**:
   The eight Python regimes cover `180,000 / ((1,000 + 64,000) * 64) = 4.33%` of distinct
   positive `(W, h_mbit, e)` triples reachable through `HealthConfig::build`. Zero credit
   maps to `250` mbit. Both standard exponents (`20`, `50`) span both full entropy ranges;
   the remaining comparisons use `1` and `64` only. The reference uses monotone quantile
   runs and the same `[2,W]` clamp, not an unclamped quantile or a false-alarm bound.
   * `W = 1024` (`SampleAlphabet::Binary`), `alpha_exp in {1, 20, 50, 64}`, `h_mbit in 1..=1,000`:
     **`0` discrepancies out of `4,000` points** (also cross-checked at `H = 1` by pure-Rust
     `BigUint` rational math).
   * `W = 512` (`SampleAlphabet::NonBinary`), `alpha_exp in {1, 64}`, `h_mbit in 1..=24,000`:
     **`0` discrepancies out of `48,000` points** (cross-checked on `W in {2, 3, 16, 64, 512}`
     for integer `H = 1..=24` by pure-Rust `BigUint` rational math).
   * `W = 512`, `alpha_exp = 20` (standard intermittent threshold), `h_mbit in 1..=64,000`:
     **`0` discrepancies out of `64,000` points** across all `U8`, `U16`, `U32`, and `U64` widths.
   * `W = 512`, `alpha_exp = 50` (standard permanent threshold), `h_mbit in 1..=24,802`:
     **`0` discrepancies out of `24,802` points** (covering 100% of `U8` `<= 8,000`, `U16`
     `<= 16,000`, and all built-in `clathrate-sys` sources: `CpuJitterSource = 500`,
     `CpuHwRngSource = 4,000`, `OsEntropySource = 7,500`).
4. **Finding S3-F2 (`pow2_neg_q38` `24,000`-mbit Cap Plateau on High-Rate `U32`/`U64` Custom Sources)**:
   Because `pow2_neg_q38` clamps `h_mbit` at `24_000` (`H = 24.0` bits/sample), custom
   `SampleWidth::U32` or `SampleWidth::U64` sources configured with `h_mbit >= 24,803` exhibit a
   conservative permanent-APT plateau at `alpha_exp = 50`:
   * For `h_mbit in 24,803..=33,498` (`8,696` points), exact `1 + CRITBINOM(512, 2^-H, 1 - 2^-50)`
     is `3`, whereas `compute_apt_cutoff` returns `4`.
   * For `h_mbit in 33,499..=64,000` (`30,502` points), exact cutoff is `2`, whereas
     `compute_apt_cutoff` returns `4`.
   * Impact: Built-in sources (`<= 7,500` mbit) are completely unaffected. For custom `U32`/`U64`
     sources with `H >= 24.803` bits/sample, `apt_intermittent_cutoff` (`e = 20`) is already
     exact `2` (so any second match in a 512-sample window immediately triggers
     an APT fault), and `rct_permanent_cutoff` is `2..=4`; only
     single-window permanent APT quarantine requires `4` matches instead of `2..=3`.
5. **Alignment with NIST SP 800-90B §4.4.2 Footnote 10 (`W` vs `W - 1` Trials)**:
   `compute_apt_cutoff` implements NIST SP 800-90B §4.4.2 Footnote 10 (`1 + CRITBINOM(W, 2^-H, 1 - alpha)`),
   reproducing NIST Table 2 (`410, 311, 177, 62, 25, 13` at `W = 512, alpha = 2^-20`). In
   `AdaptiveProportionTest::observe`, sample `0` sets `anchor` (`matches = 1`) and `W - 1`
   subsequent samples are compared against `anchor`. For IID symbols with probabilities
   $p_a$, the APT-only probability of reaching cutoff $C$ in a fresh window is
   $\sum_a p_a \Pr[\mathrm{Binom}(W-1,p_a)\ge C-1]$. The unclamped reference quantile
   bounds $\Pr[\mathrm{Binom}(W,p)\ge C]$, **not** the tail starting at $C-1$.
   Stochastic dominance at a common threshold cannot bridge that difference.

   **V1 regression:** For IID uniform 16-symbol input, `W=512`, `e=20`, `C=62`, the
   512-trial tail at 62 is `6.472196530e-7`, but the 511-trial tail at 61 is
   `1.271388367e-6`, about `1.3331` times the nominal `2^-20`. Exact integer sums
   check both tail crossings; the production APT test trips on the 61st post-anchor
   match at the last position. This is not a measured hardware rate or a combined
   RCT/APT quarantine probability. No threshold was changed. Assess availability
   separately before deployment; do not treat the nominal exponent as a guarantee.

### 3.3 Algebraic & Exhaustive `u128` Non-Overflow Proof

* **Mode-peak unimodality (`w_j <= W_PEAK = 2^78`)**:
  With `mode = floor(((W + 1) * p_q38) / P_ONE)` and `P_ONE = p_q38 + q_q38 = 2^38`:
  * Downward (`1 <= j <= mode`): `j * P_ONE <= (W + 1) * p_q38 => j * q_q38 <= (W - j + 1) * p_q38 = den`,
    so `num + den/2 <= w_j * den + floor(den/2) < (w_j + 1) * den => w_{j-1} <= w_j <= 2^78`.
  * Upward (`mode <= j < W`): `(W + 1) * p_q38 < (j + 1) * P_ONE => (W - j) * p_q38 < (j + 1) * q_q38 = den`,
    so `w_{j+1} <= w_j <= 2^78`.
* **Tight AM-GM `u128` headroom**:
  Because `j <= (W + 1) p` on the downward sweep (`j(1 - p) <= (W + 1)/4`) and `(W - j) p <= (W + 1) p(1 - p) <= (W + 1)/4`
  on the upward sweep, every numerator satisfies `num + den/2 <= ((W + 1)/4) * 2^(78 + 38) + den/2`.
  Test-only assertions in both production loops check non-increasing weights away from
  the mode and `num + den/2 < 2^125` across all `65,000` configured curves. The separate
  checked-arithmetic model measures the following peaks (not production telemetry):
  * Peak `weights[j]` = `302,231,454,903,657,293,676,544` (`2^78`, exact equality, never exceeded).
  * Peak `num + den / 2` = `21,287,609,132,822,449,443,125,808,211,921,209,712` (`2^124.001353`
    at `W = 1024, h_mbit = 993, j = 514`), leaving **`3.9986` bits (`15.98x`) of `u128` headroom**
    below `u128::MAX` (`2^128 - 1`).

---

## 4. State-Machine, Framing Injectivity & Error-Handling Invariants

### 4.1 `XdrbgCore` State Machine (`DRBG-04`)

Verified across deterministic boundary tests and `2,000` seeded 16-step property traces on
`Xdrbg256` and `Xdrbg512`:
1. **Unseeded guard & zeroization**: `reseed`, `reseed_unchecked`, and `generate` fail with
   `Err(XdrbgError::NotInstantiated)` prior to seeding; `generate` zeroizes `dest` even when
   `alpha.len() > 84` while unseeded.
2. **Error atomicity**: Any failed `instantiate`, `reseed`, or `generate` (`SeedTooShort`,
   `AlphaTooLong`, `ReseedRequired`) leaves internal state `v` and counters `(calls_since_seed, bytes_since_seed)`
   bit-for-bit unchanged, and failed `generate` always zeroizes `dest`.
3. **Reseed call/byte boundaries & `0`-byte ratcheting**:
   * `calls_since_seed >= max_calls_between_reseeds` rejects once `max_calls` calls have
     completed (`max_calls = 0` rejects every `generate`).
   * `bytes_since_seed.saturating_add(dest.len() as u64) > max_bytes_between_reseeds` permits
     exact cumulative byte equality `== max_bytes`, rejects any `>= 1`-byte request past
     `max_bytes`, prevents `u64` wraparound via `saturating_add`, and intentionally allows
     `0`-byte `generate(&mut [], alpha)` state ratchets while `calls_since_seed < max_calls`.
4. **`Zeroize` & `Debug`**: `zeroize()` clears `v`, `seeded`, and counters back to unseeded
   state; `Debug` formats `v` as `"<redacted>"`.

### 4.2 `Sp90bHealthMonitor` Automaton (`HLTH-01` & `Finding S3-F3`)

Verified across `HealthConfig::build` boundary lattices, all `4` quarantine failure reasons,
and `2,000` seeded 160-sample traces:
1. **`HealthConfig::build` domain guards**: Rejects `h_mbit > width.max_entropy_mbit()`,
   `Binary` with `h_mbit > 1,000`, invalid `alpha` orderings (`0`, `intermittent > permanent`,
   `> 64`), and `startup_samples < 1,024`; maps `h_mbit == 0` to `effective_h = 250` mbit so
   zero-credit auxiliary sources remain continuously health-checked.
2. **Quarantine latch permanence**: All four `HealthFailureReason` states (`StartupFailed`,
   `RctPermanent`, `AptPermanent`, `RetryLimitExceeded`) are strictly absorbing—zeroizing `rct`
   and `apt` accumulators on entry and rejecting all subsequent samples with the original reason.
3. **Finding S3-F3 (`intermittent_strikes` Scoped to Active `Recovering` Episode)**:
   In `Sp90bHealthMonitor::observe_sample` ([`health.rs:566-612`](../clathrate-core/src/health.rs)),
   `intermittent_strikes` is stored inside `HealthState::Recovering { consecutive_ok, intermittent_strikes }`.
   Repeated intermittent faults *before* completing `startup_samples` (`1,024`) consecutive
   clean samples increment `intermittent_strikes` up to `max_intermittent_strikes + 1`
   (`Quarantined(RetryLimitExceeded)`), while `OngoingStuckRun` resets `consecutive_ok = 0`
   without double-counting a single stuck run. Once `1,024` consecutive clean samples succeed,
   state returns to `HealthState::Healthy` and the strike count resets to `0` (bounding failed
   recovery attempts per episode rather than cumulative lifetime intermittent events).

### 4.3 `EntropyAccumulator` Framing, Accounting & Zeroization (`COND-01` & `Finding S3-F4`)

1. **Canonical transcript injectivity**:
   An explicit left-inverse parser `parse_conditioner_preimage` recovered 100% of `2,000`
   randomized multi-source transcripts containing embedded `0xA5` frame markers, `0x50`/`0x4E`
   kind tags, NUL bytes, and embedded `CLATHRATE-SP800-90B-SHA3-512-CONDITIONER-v1:` headers,
   and checked boundary shifts where a nonempty first payload was present. These are model
   round trips. Another `2,000` seeded cases compare production `collect_conditioned_seed`
   with the parsed model, checking credit and every output chunk (`1..=16` sources,
   one round, five static IDs, `1..=64` raw bytes per source, `1..=200` output bytes).
   Both paths use the same SHA3 primitive; this checks framing, not hash independence.
   The length-prefixed format is uniquely decodable
   unconditionally under bounded field widths (`source_id.len() <= u32::MAX`,
   `raw_bytes.len() <= u32::MAX`, `frames_absorbed < u64::MAX`, and
   `conditioned_out.len() <= (u32::MAX as usize) * 64`; in `collect_conditioned_seed`,
   `raw_bytes.len() <= 64` and `frames_absorbed <= 65,536`).
2. **Accounting, `0`-credit mixing, `+64-bit` margin & mid-collection restarts**:
   * Enforces `+64-bit` conditioning margins (`384,000` / `320,000` mbit for `Xdrbg256`;
     `768,000` / `576,000` mbit for `Xdrbg512`).
   * Pulls `0`-mbit auxiliary sources once in `round == 0` (binding their bytes into the
     transcript) and skips them in `round > 0` so collection terminates cleanly.
   * If a contributing source faults mid-collection, `'restart` discards and zeroizes the
     partial `EntropyAccumulator`, forces `ensure_healthy()` recovery across non-quarantined
     sources, and restarts seed collection cleanly (`<= 4` restarts).
3. **Finding S3-F4 (Caller Buffer Zeroization Scope in `MonitoredSource::pull_healthy_batch` vs Higher Layers)**:
   * `XdrbgCore::generate` and `EntropyAccumulator::collect_conditioned_seed` zeroize caller
     output buffers unconditionally on **every** error path (`TooManySources`, `InvalidConfig`,
     `QuorumNotMet`, `PhysicalSourceRequired`, `InsufficientEntropy`).
   * In `MonitoredSource::pull_healthy_batch(dest)` ([`health.rs:727-735`](../clathrate-core/src/health.rs)),
     when the monitor is already `Healthy`, any `SourceReadError`, `UnalignedSampleRead`, or
     mid-batch health fault inside `pull_and_validate_once(dest)` zeroizes `dest` (`0` partial
     raw source bytes can leak). However, when `!is_healthy()` (`Startup`, `Recovering`, or
     `Quarantined`), `self.ensure_healthy()?` fails using its internal `discard_buf` and returns
     early before touching `dest` (leaving caller's pre-existing bytes in `dest`, with zero
     source bytes ever written to `dest`). Direct callers of `SeedSource::pull_healthy_batch`
     should not assume `dest` is wiped on pre-health errors unless they zeroize `dest` or use
     `EntropyAccumulator::collect_conditioned_seed`.

---

## 5. Reproducible Verification Commands

```sh
# Standard workspace verification (runs pure-Rust + fail-closed Python 160-digit checks)
cargo test --locked -p clathrate-core --lib --test math_verification
cargo test --locked --release -p clathrate-core --lib --test math_verification
cargo test --locked -p clathrate-sys --test dyadic_float_verification
cargo test --locked --release -p clathrate-sys --test dyadic_float_verification

# Verify Python optimization (-OO) does not disable any external oracle check
PYTHONOPTIMIZE=2 cargo test --locked --release -p clathrate-core --lib --test math_verification

# Offline opt-out (prints explicit skip notice on stderr; does not count as S3 cutoff evidence)
CLATHRATE_SKIP_EXTERNAL_PYTHON_MATH=1 cargo test --locked -p clathrate-core --lib --test math_verification -- --nocapture
```
