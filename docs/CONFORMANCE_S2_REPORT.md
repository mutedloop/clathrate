# Sprint 2 cryptographic conformance report

This report records the Sprint 2 test-vector provenance, reference classification,
boundary-length conformance results, and open interoperability/review questions for
[`clathrate-core`](../clathrate-core/src/lib.rs).

---

## 1. Pinned Known-Answer Test (KAT) & Reference Provenance

### 1.1 Upstream Artifact Checksums & Commit Identifiers

| Source Artifact | Upstream Location / Commit | Size (Bytes) | SHA-256 Digest | Usage in S2 |
| --- | --- | ---: | --- | --- |
| Kelsey, Lucks, Müller (ToSC 2024(1), pp. 5–34) PDF | `https://tosc.iacr.org/index.php/ToSC/en/article/download/11399/10897` | `808,238` | `0d4d0e498480d229cd6785c285b6552bf3cb1e8646346f34ecfdcb73d4782056` | Normative specification (`Algorithm 2`, `§7.5 maxout`, `Appendix B.2 encode`) |
| NIST CSRC `SHA3-512_Msg0.pdf` | `csrc.nist.gov/.../examples/SHA3-512_Msg0.pdf` | — | `6d0a6fecea7babaffe9f3b09058fdb1590576e52b9dbfe0a637705db6f7de248` | Official `0`-bit `SHA3-512` example vector |
| NIST CSRC `SHA3-512_1600.pdf` | `csrc.nist.gov/.../examples/SHA3-512_1600.pdf` | — | `2f5f6ca71c3bd7bf3e99d142f7c4035b1e3fea95d7fc7e7a79a38ce995388211` | Official `1600`-bit (`[0xA3; 200]`) `SHA3-512` example vector |
| NIST CSRC `SHAKE256_Msg0.pdf` | `csrc.nist.gov/.../examples/SHAKE256_Msg0.pdf` | — | `d736c1a93eb6440e1e6b640402e31ea5258281b2b9237f84ea0ba4186518fc59` | Official `0`-bit -> `4096`-bit (`512 B`) `SHAKE256` example vector |
| NIST CSRC `SHAKE256_Msg1600.pdf` | `csrc.nist.gov/.../examples/SHAKE256_Msg1600.pdf` | — | `f4226f5c72914e5d2b331812c5973d8d685c8af1ccb97c2a3a2fd1c02fd173d1` | Official `1600`-bit (`[0xA3; 200]`) `SHAKE256` example vector |
| NIST CAVS 19.0 `sha-3bytetestvectors.zip` | `csrc.nist.gov/.../sha3/sha-3bytetestvectors.zip` | `2,801,880` | `cd07701af2e47f5cc889d642528b4bf11f8b6eb55797c7307a96828ed8d8fc8c` | Official CAVP archive (`SHA3_512ShortMsg.rsp`: `f73a39d8...86d5b6`; `SHA3_512LongMsg.rsp`: `142aab2f...80d20e`) |
| NIST CAVS 19.0 `shakebytetestvectors.zip` | `csrc.nist.gov/.../sha3/shakebytetestvectors.zip` | `2,116,268` | `debfebc3157b3ceea002b84ca38476420389a3bf7e97dc5f53ea4689a16de4c7` | Official CAVP archive (`SHAKE256ShortMsg.rsp`: `a21dd918...99d64f5`; `SHAKE256LongMsg.rsp`: `f7881838...e6985f`; `SHAKE256VariableOut.rsp`: `90fb7233...eb52ca`) |
| `smuellerdd/leancrypto` `drng/tests/xdrbg256_tester.c` | Commit `ae226383c45583ce0718c584a3cba69340ac4aad` | `9,929` | `67ab5b5d38d8b23086b9e0079d7d394c21184285c07d566be3cde45b4b36b21b` | Embedded `XDRBG-256` KATs (`EXP1`, `EXP83`, `EXP84`) & wrapper inspection |
| `smuellerdd/leancrypto` `drng/tests/xdrbg512_tester.c` | Commit `ae226383c45583ce0718c584a3cba69340ac4aad` | `9,821` | `323b9f73ab245ee2de275cbf45a23810db6405ea87a8785fcee5249e4fe8c67a` | Embedded `XDRBG-512` KATs (`EXP1`, `EXP83`, `EXP84`) & wrapper inspection |
| `smuellerdd/leancrypto` `drng/src/xdrbg.c` | Commit `ae226383c45583ce0718c584a3cba69340ac4aad` | `8,770` | `3519491dd61f0178dc3e340de5e530ecae33e1632dee9b29ce06ee98afb8d924` | Source inspection (`lc_xdrbg_drng_generate` / `lc_xdrbg_drng_seed_nocheck`) |
| `smuellerdd/leancrypto` `drng/api/lc_xdrbg.h` | Commit `ae226383c45583ce0718c584a3cba69340ac4aad` | `10,314` | `bba86692d649ebdad2e5f2a9a5370a1337d947ed4d129a75854df17d81b47c28` | Source inspection (`LC_XDRBG256_DRNG_MAX_CHUNK = 344`, `LC_XDRBG512_DRNG_MAX_CHUNK = 304`) |
| `Oryx-Embedded/CycloneCRYPTO` `rng/xdrbg.c` (v2.6.8) | Commit `0c016628f1e273815b88e7064c8cc9fce706161f` | `11,528` | `d46a045d358134ca0ecde7e83e8da0b31d8b05bb36e32107f17ed1fd385490ec` | Source inspection (`xdrbgSeedEx`, `xdrbgReseedEx`, `xdrbgGenerateEx`) |

### 1.2 Test-by-Test Vector Inventory

| Test Function | Location | Provenance Class | Exact Vectors Exercised |
| --- | --- | --- | --- |
| `official_nist_fips202_csrc_and_cavp_vectors` | [`cryptographic_conformance.rs`](../clathrate-core/tests/cryptographic_conformance.rs) | **Official NIST CSRC PDFs + CAVS 19.0 `.rsp`** | CSRC `Msg0` & `1600`-bit (`SHA3-512`, `SHAKE256` 4096-bit prefix/tail); CAVS 19.0 `SHA3-512` `Len = 8, 568, 576, 1160` bits (`1, 71, 72, 145 B`); CAVS 19.0 `SHAKE256` `Len = 8, 1080, 1088, 1096` bits (`1, 135, 136, 137 B`) and `VariableOut` `COUNT = 0, 665, 670, 675, 1240` (`2, 135, 136, 137, 250 B`) |
| `fips180_4_canonical_messages_under_fips202_cross_check` & unit `fips202_*_kats` | [`cryptographic_conformance.rs`](../clathrate-core/tests/cryptographic_conformance.rs), [`lib.rs`](../clathrate-core/src/lib.rs) | **Cross-standard canonical strings (OpenSSL-verified)** | Canonical FIPS 180-4 test strings (`"abc"`, `448`-bit, `896`-bit) plus split vs one-shot `72 B` `[0x5A; 72]` rate-boundary check |
| `leancrypto_xdrbg256_kats` & `leancrypto_xdrbg512_kats` | [`lib.rs`](../clathrate-core/src/lib.rs) | **Published upstream `leancrypto` KATs** | `SEED = 00..08` (`9 B`): `generate(345 B, "")` (`EXP1`), `generate(9 B, EXP1[..83])` (`EXP83`), `generate(9 B, EXP1[..84])` (`EXP84`) |

---

## 2. Reference Classification & Independence Boundaries

Sprint 2 distinguishes between **external third-party execution**, **published upstream KATs**,
**in-repo specification modeling**, and **static source inspection**:

| Evidence Source | Executed Dynamically? | Third-Party Independent? | Scope & Limitations |
| --- | :---: | :---: | --- |
| **OpenSSL 4.1.1 (`1 Dec 2026`) via Python 3.15.3 `_hashlib`** | **Yes (fail-closed)** | **Yes** | Separate C/ARMv8-SHA3 codebase. Covers `Sha3_512`, `Shake256`, `Xdrbg256` (init, empty ratchet, multi-chunk generate, full reseed matrix), and `EntropyAccumulator`. Test **panics and fails** if `python3` or `_hashlib` is unavailable unless `CLATHRATE_SKIP_EXTERNAL_OPENSSL=1` is explicitly set. Does **not** cover non-FIPS `SHAKE512` / `Xdrbg512`. |
| **Published NIST CSRC / CAVS 19.0 & `leancrypto` KATs** | **Yes** | **Yes** | Covers `Sha3_512` & `Shake256` (NIST) and `Xdrbg256` & `Xdrbg512` (`leancrypto` `EXP1`, `EXP83`, `EXP84`). Upstream `leancrypto` KATs do not include `reseed` or non-empty `alpha` with `> MAX_CHUNK` outputs. |
| **In-Repo 3D Bit-Cube FIPS 202 §3.2 + ToSC 2024 Spec Model** (`RefXdrbg` / `keccak_p_1600_24_bits`) | **Yes** | **No (internal model)** | Authored in-repo within [`cryptographic_conformance.rs`](../clathrate-core/tests/cryptographic_conformance.rs). Uses `[[[bool; 64]; 5]; 5]` bit arrays, dynamic `(x, y)` `rho`/`pi`, Algorithm 5 LFSR, and bit-level `pad10*1` rather than `u64` lanes or byte-padding masks. Useful for catching representation, endianness, cursor, and boundary bugs, including `Shake512`/`Xdrbg512`, **not** a substitute for independent third-party cryptanalysis or external library execution. |
| **`leancrypto` & `CycloneCRYPTO` C Source Inspection** | **No (inspected only)** | **Yes (upstream C)** | Inspected at pinned commits above to compare parameter choices, `\|alpha\| > 84` handling, and multi-chunk `generate` loops. Neither C library was compiled or linked in the local Sprint 2 test runner. |

---

## 3. Verified Boundary & Lifecycle Matrix (`debug` and `release`)

The [test suite](../clathrate-core/tests/cryptographic_conformance.rs) iterates directly
over sponge, streaming and conditioner cases. For each reseed matrix, it records
actual `(seed length, alpha length)` pairs after the probes pass, rejects duplicates,
and checks both the exact Cartesian product and its expected size. OpenSSL supplies
the independent SHA3-512 and SHAKE256 primitives; the Python transcript logic is
local, not a third-party XDRBG implementation. Both constructors must report
`_hashlib` even under optimized Python. Explicit skips do not count as evidence.

1. **Sponge Rate & Squeeze Boundaries (`bit_level_fips202_spec_model_matches_all_three_sponges_at_boundaries`)**:
   * **Input lengths (`20` values)**: `0, 1, 2, 3, 71, 72, 73` (`r = 72 B` for `SHA3-512` & `SHAKE512`), `135, 136, 137` (`r = 136 B` for `SHAKE256`), `143, 144, 145` (`2 * 72 B`), `200`, `215, 216, 217` (`3 * 72 B`), `271, 272, 273` (`2 * 136 B`).
   * **Squeeze lengths (`22` values)**: `0, 1, 32, 64, 71, 72, 73, 128, 135, 136, 137, 271, 272, 273, 303, 304, 305, 343, 344, 345, 408, 432`.
2. **Incremental Streaming Invariance (`incremental_absorb_and_squeeze_chunking_invariance`)**:
   * Step sizes `1, 7, 13, 71, 72, 73, 135, 136, 137` bytes (plus interspersed empty `&[]` calls) across `350 B` inputs and `450 B` XOF outputs.
3. **`Xdrbg256` Full Lifecycle & Cartesian Reseed Matrix (`xdrbg256_full_lifecycle_and_boundary_conformance` + `external_openssl_hashlib_differential_conformance`)**:
   * **Tag encoding**: Exhaustive `{0, 1, 2} x {0..=84}` bijection check + rejection at `85, 86, 128, 255, 1024`.
   * **`instantiate` seed lengths (`9` values)**: `48, 64, 71, 72, 73, 135, 136, 137, 200` B.
   * **`alpha` lengths (`13` values)**: `0, 1, 7, 16, 39, 51, 52, 53, 70, 71, 72, 83, 84` B.
   * **Cartesian `reseed` matrix (`11 x 13 = 143` pairs in spec model; `11 x 8 = 88` pairs in OpenSSL differential)**:
     * Both matrices use seed lengths `32, 64, 70, 71, 72, 73, 135, 136, 137, 207, 208` B.
     * The internal model uses all 13 alpha lengths above, covering `64 + |seed| + |alpha| + 1 in {135, 136, 137, 271, 272, 273}`. Each pair is followed by `0, 72, 344, 345` B `generate` probes.
     * The OpenSSL-backed transcript uses alpha lengths `0, 1, 7, 39, 52, 71, 83, 84` B and one `345` B `generate` probe per pair.
   * **`generate` output lengths (`22` values)**: `0, 1, 32, 64, 71, 72, 73, 135, 136, 137, 207, 208, 209, 343, 344, 345, 687, 688, 689, 1031, 1032, 1033` B.
4. **`Xdrbg512` Full Lifecycle & Cartesian Reseed Matrix (`xdrbg512_full_lifecycle_and_boundary_conformance`)**:
   * **`instantiate` seed lengths (`8` values)**: `96, 128, 143, 144, 145, 215, 216, 217` B.
   * **`alpha` lengths (`11` values)**: `0, 1, 14, 15, 16, 22, 23, 24, 43, 83, 84` B.
   * **Cartesian `reseed` matrix (`10 x 11 = 110` pairs)**:
     * `reseed` seed lengths (`10` values): `64, 72, 86, 87, 88, 89, 144, 158, 159, 160` B — hitting exact sponge-rate boundaries `128 + |seed| + |alpha| + 1 in {215, 216, 217, 287, 288, 289}`, each followed by `0, 16, 304, 305` B `generate` probes.
   * **`generate` output lengths (`26` values)**: `0, 1, 15, 16, 17, 71, 72, 73, 87, 88, 89, 159, 160, 161, 231, 232, 233, 303, 304, 305, 607, 608, 609, 911, 912, 913` B.
5. **Counter-Mode `SHA3-512` Conditioner (`external_openssl_hashlib_differential_conformance`)**:
   * Verified byte-for-byte against OpenSSL `hashlib.sha3_512` across `63, 64, 65, 127, 128, 129` output bytes (1, 2, and 3 counter blocks).

---

## 4. Documented Interoperability Observations & Open Review Questions

1. **`|alpha| > 84` Handling (Strict Error vs Outer-Wrapper Truncation)**:
   * `clathrate` returns `Err(XdrbgError::AlphaTooLong)` when `|alpha| > 84` (matching ToSC 2024 Appendix B.2's `<= 84`-byte domain constraint and inspected `CycloneCRYPTO` `rng/xdrbg.c:364`, whereas `leancrypto`'s outer `lc_rng_generate` wrapper truncates `85`-byte test inputs to `84` bytes in `xdrbg256_tester.c:171-180` while its inner `lc_xdrbg_drng_encode` returns `-EINVAL`).
2. **Multi-Chunk `generate` Convention When `|dest| > MAX_CHUNK` AND `|alpha| > 0` (Open Audit Item)**:
   * In ToSC 2024 Algorithm 2 & Section 7.5, a single `GENERATE(V', l, alpha)` call is bounded by `l <= maxout` (`344 B` for `XDRBG-256`, `304 B` for `XDRBG-512`), and Section 7.5 states that generating `X > maxout` bits requires `ceil(X / maxout)` calls to `generate` without prescribing how a multi-chunk wrapper API should pass caller-supplied `alpha` across sub-calls.
   * **Measured in `xdrbg_multichunk_alpha_semantics_explicitly_characterized`**:
     * `clathrate` ([`lib.rs:530-534`](../clathrate-core/src/lib.rs)) absorbs `alpha` on chunk `0` and `&[]` (`tag = 170`) on continuation chunks `i >= 1` (equivalent to calling `generate(chunk_0, alpha)` followed by `generate(chunk_i, b"")`).
     * By contrast, source inspection of `leancrypto` (`drng/src/xdrbg.c:188`) and `CycloneCRYPTO` (`rng/xdrbg.c:403`) shows their multi-chunk loops pass `(alpha, alphalen)` on every sub-chunk (equivalent to calling `generate(chunk_i, alpha)` repeatedly).
   * Consequently, for `|dest| > MAX_CHUNK` **and** `|alpha| > 0`, chunk `0` (`[..MAX_CHUNK]`) matches the repeated-`alpha` model, while continuation chunks (`[MAX_CHUNK..]`) intentionally follow different call decompositions. Note that neither C library has been executed directly in this suite; whether `clathrate` should retain chunk-0-only `alpha`, switch to repeated `alpha` for C-library byte parity, or expose an explicit single-chunk API is recorded as an **open design/interoperability question for external cryptographic review**.
3. **Lack of External Third-Party Differential Execution for `SHAKE512` / `Xdrbg512`**:
   * Because OpenSSL `4.1.1` and NIST CAVP do not implement non-FIPS `SHAKE512`, `Shake512` and `Xdrbg512` currently rely on published `leancrypto` self-test vectors (`EXP1` 345 B, `EXP83`, `EXP84`) plus the in-repo 3D bit-cube specification model. Direct C compilation and differential fuzzing against `leancrypto` (`lc_shake512` / `lc_xdrbg512_drng`) remains an explicit external-tooling follow-up.

