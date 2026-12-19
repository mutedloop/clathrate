# SPDX-FileCopyrightText: 2026 mutedloop
# SPDX-License-Identifier: Apache-2.0

"""Execute or verify the Sprint 7 (S7) reproducible performance & footprint baseline (Python 3.10+).

Capabilities:
  1. Standard campaign (`python3 -BOO tools/s7_perf_runner.py <output_dir>`):
     - Captures host hardware, OS, compiler, and `Cargo.lock` provenance.
     - Executes `3` independent full Criterion runs (`criterion_run1..3`, `--noplot --save-baseline`,
       NEVER `--quick`) across all `96` registered benchmarks (`288` full statistical series).
     - Executes the `#![forbid(unsafe_code)]` runtime struct/alignment/vault-page footprint exporter.
     - Measures `#![no_std]` `clathrate-core` object code, `clathrate-ffi` `staticlib`/`cdylib`
       (`--release` default vs LTO+`opt-level="z"`+`strip`), dead-stripped C11 consumer binary deltas,
       Mach kernel `MACH_TASK_BASIC_INFO` `resident_size` deltas across `64` live handles, and C11 ABI
       call latencies across `3` repeated OS processes.
     - Aggregates within-run 95% bootstrap CIs and 3-run median/min/max/CoV% into `perf_summary.json`
       and runs the unified fail-closed verifier before returning.
  2. Replay/audit mode (`--verify-existing <campaign_dir>`):
     - Enforces exact root and subdirectory file inventories (rejecting missing or orphan files).
     - Verifies all `96 x 3 = 288` Criterion `sample.json`, `estimates.json`, `benchmark.json`, and
       `tukey.json` artifacts (`new/` == `s7_run{k}/` byte-for-byte, `sample_size >= 30` rejecting
       2-sample `--quick` spoofing, exact analytic `mean`/`median`/`std_dev`/`slope` agreement with
       `sample.json`, valid 95% CI ordering, and exact throughput conversion).
     - Enforces recursive type-strict JSON equality (`bool` != `int` != `float`) between
       `perf_summary.json` and re-parsed raw Criterion & footprint artifacts.
  3. Automated regression suite (`--self-test`):
     - Runs `24` synthetic negative & positive tamper checks (`--quick` spoofing, missing benchmark,
       missing run, orphan file, `new/` vs baseline divergence, `sample.json` vs `estimates.json` /
       `tukey.json` mismatch, malformed JSON, inverted CI bounds, `slope` confidence level tampering,
       `Cargo.lock` SHA-256 mismatch, tail-truncated or `: Analyzing`-only stdout logs, per-run
       elapsed-time underflow & timeout ceiling overflow, `bool`/`int` aliasing, tampered 3-run
       median/throughput, and co-tampered Mach RSS / locked vaults / C11 iterations / min-max /
       consumer size deltas).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import shutil
import statistics
import subprocess
import tempfile
import time
from pathlib import Path


RUN_IDS: tuple[str, str, str] = ("s7_run1", "s7_run2", "s7_run3")
STD_SAMPLES: int = 60
SLOW_SAMPLES: int = 30
STD_WARMUP_SECONDS: float = 0.50
RUN_SUBPROCESS_TIMEOUT_S: float = 1800.0

C_ABI_TRIALS: int = 3
C_ABI_ITERS: int = 200_000


def _build_expected_benchmarks() -> dict[str, tuple[int, int | None]]:
    spec: dict[str, tuple[int, int | None]] = {
        "primitive_sponges_64k/Sha3_512_absorb_64k": (STD_SAMPLES, 65_536),
        "primitive_sponges_64k/Shake256_squeeze_64k": (STD_SAMPLES, 65_536),
        "primitive_sponges_64k/Shake512_squeeze_64k": (STD_SAMPLES, 65_536),
    }
    for sz in (1, 32, 64, 96, 344, 4_096):
        for fn in (
            "Xdrbg256_core",
            "Xdrbg512_core",
            "ClathrateRbg256_vaulted",
            "ClathrateRbg512_vaulted",
            "GlobalClathrateRbg_sharded",
            "OS_fill_entropy_syscall",
        ):
            spec[f"pqc_seed_and_bulk_generation/{fn}/{sz}"] = (STD_SAMPLES, sz)

    spec.update(
        {
            "bulk_64k_and_1mib/Xdrbg256_core_64KiB": (STD_SAMPLES, 65_536),
            "bulk_64k_and_1mib/Xdrbg512_core_64KiB": (STD_SAMPLES, 65_536),
            "bulk_64k_and_1mib/ClathrateRbg256_steady_no_autoreseed_1MiB": (STD_SAMPLES, 1_048_576),
            "bulk_64k_and_1mib/ClathrateRbg256_default_64MiB_policy_1MiB": (STD_SAMPLES, 1_048_576),
            "bulk_64k_and_1mib/ClathrateRbg512_steady_no_autoreseed_1MiB": (STD_SAMPLES, 1_048_576),
            "bulk_64k_and_1mib/OS_fill_entropy_syscall_1MiB": (STD_SAMPLES, 1_048_576),
            "lifecycle_init_reseed_pr/core_Xdrbg256_instantiate_48b": (STD_SAMPLES, None),
            "lifecycle_init_reseed_pr/core_Xdrbg512_instantiate_96b": (STD_SAMPLES, None),
            "lifecycle_init_reseed_pr/core_Xdrbg256_reseed_32b": (STD_SAMPLES, None),
            "lifecycle_init_reseed_pr/core_Xdrbg512_reseed_64b": (STD_SAMPLES, None),
            "lifecycle_init_reseed_pr/vault_ClathrateRbg256_new_lazy": (STD_SAMPLES, None),
            "lifecycle_init_reseed_pr/warm_reseed_ClathrateRbg256_default": (STD_SAMPLES, None),
            "lifecycle_init_reseed_pr/warm_reseed_ClathrateRbg256_strict_hybrid": (STD_SAMPLES, None),
            "lifecycle_init_reseed_pr/warm_reseed_ClathrateRbg512_default": (STD_SAMPLES, None),
            "lifecycle_init_reseed_pr/warm_reseed_GlobalClathrateRbg_4shards": (STD_SAMPLES, None),
            "lifecycle_init_reseed_pr/pr_generate_ClathrateRbg256_64b": (STD_SAMPLES, None),
            "lifecycle_init_reseed_pr/pr_generate_ClathrateRbg512_64b": (STD_SAMPLES, None),
            "lifecycle_init_reseed_pr/pr_fill_GlobalClathrateRbg_64b": (STD_SAMPLES, None),
            "lifecycle_init_reseed_pr/raw_CpuJitterSource_pull_64b_8words": (STD_SAMPLES, None),
            "lifecycle_init_reseed_pr/cold_init_ClathrateRbg256_default": (SLOW_SAMPLES, None),
            "lifecycle_init_reseed_pr/cold_init_ClathrateRbg256_strict_hybrid": (SLOW_SAMPLES, None),
            "lifecycle_init_reseed_pr/cold_init_ClathrateRbg512_default": (SLOW_SAMPLES, None),
            "health_and_conditioning/cutoff_calc_HealthConfig_os_u8_7500mbit": (STD_SAMPLES, None),
            "health_and_conditioning/cutoff_calc_HealthConfig_jitter_u64_500mbit": (STD_SAMPLES, None),
            "health_and_conditioning/cutoff_calc_HealthConfig_binary_1000mbit": (STD_SAMPLES, None),
            "health_and_conditioning/online_Sp90bHealthMonitor_64x_u8": (STD_SAMPLES, 64),
            "health_and_conditioning/online_Sp90bHealthMonitor_8x_u64": (STD_SAMPLES, 64),
            "health_and_conditioning_ops/startup_gate_MonitoredSource_1024_u8_inmem": (STD_SAMPLES, None),
            "health_and_conditioning_ops/conditioner_xdrbg256_reseed_2sources": (STD_SAMPLES, None),
            "health_and_conditioning_ops/conditioner_xdrbg512_reseed_2sources": (STD_SAMPLES, None),
            "multithreaded_8t_ml_kem_64b/single_mutex_ClathrateRbg256": (STD_SAMPLES, 8 * 256 * 64),
            "multithreaded_8t_ml_kem_64b/4_shard_GlobalClathrateRbg": (STD_SAMPLES, 8 * 256 * 64),
            "multithreaded_8t_ml_kem_64b/OS_fill_entropy_syscall": (STD_SAMPLES, 8 * 256 * 64),
            "typed_rng_helpers/GlobalClathrateRng_u64": (STD_SAMPLES, None),
            "typed_rng_helpers/GlobalClathrateRng_uniform_u64": (STD_SAMPLES, None),
            "typed_rng_helpers/GlobalClathrateRng_uniform_u64_worst_threshold": (STD_SAMPLES, None),
            "typed_rng_helpers/GlobalClathrateRng_f64_01": (STD_SAMPLES, None),
        }
    )
    for t in (1, 2, 4, 8, 12):
        for fn in (
            "per_thread_ClathrateRbg256",
            "global_4shard_GlobalClathrateRbg",
            "single_mutex_ClathrateRbg256",
            "os_getentropy_syscall",
        ):
            spec[f"thread_scaling_persistent_64b/{fn}/{t}"] = (STD_SAMPLES, t * 256 * 64)
    return spec


EXPECTED_BENCHMARKS: dict[str, tuple[int, int | None]] = _build_expected_benchmarks()

CONCURRENCY_BENCHMARKS: dict[str, tuple[int, int | None]] = {
    k: v
    for k, v in EXPECTED_BENCHMARKS.items()
    if k.startswith(("multithreaded_8t_ml_kem_64b/", "thread_scaling_persistent_64b/"))
}

EXPECTED_LAYOUT_TYPES: set[str] = {
    "Sha3_512",
    "Shake256",
    "Shake512",
    "Xdrbg256",
    "Xdrbg512",
    "RepetitionCountTest",
    "AdaptiveProportionTest",
    "HealthConfig",
    "Sp90bHealthMonitor",
    "EntropyAccumulator",
    "OsEntropySource",
    "CpuJitterSource_handle",
    "CpuHwRngSource",
    "MonitoredSource_OsEntropySource",
    "MonitoredSource_CpuJitterSource_handle",
    "VaultedDrbg_Xdrbg256",
    "VaultedDrbg_Xdrbg512",
    "SecurePageBox_VaultedDrbg_Xdrbg256_handle",
    "ClathrateRbg256_handle",
    "ClathrateRbg512_handle",
    "GlobalClathrateRbg_zst",
    "GlobalClathrateRng_zst",
}


def _load_json_strict(path: Path) -> object:
    try:
        return json.loads(path.read_text())
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"malformed JSON in {path}: {exc}") from exc


def _validate_finite_any(val: object, path: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise RuntimeError(f"{path} must be int/float, got {val!r}")
    f = float(val)
    if not math.isfinite(f):
        raise RuntimeError(f"{path} must be finite, got {val!r}")
    return f


def _validate_finite_num(val: object, path: str, *, allow_zero: bool = False) -> float:
    f = _validate_finite_any(val, path)
    if allow_zero:
        if f < 0.0:
            raise RuntimeError(f"{path} must be >= 0, got {f}")
    elif f <= 0.0:
        raise RuntimeError(f"{path} must be > 0, got {f}")
    return f


def _criterion_tukey_fences(ratios: list[float]) -> list[float]:
    s = sorted(ratios)

    def _pct(p: float) -> float:
        k = (len(s) - 1) * p
        f = int(k)
        c = min(f + 1, len(s) - 1)
        return s[f] + (k - f) * (s[c] - s[f])

    q1 = _pct(0.25)
    q3 = _pct(0.75)
    iqr = q3 - q1
    return [q1 - 3.0 * iqr, q1 - 1.5 * iqr, q3 + 1.5 * iqr, q3 + 3.0 * iqr]


def _assert_json_type_strict_equal(
    actual: object,
    expected: object,
    path: str,
    *,
    float_rel_tol: float = 1e-12,
    float_abs_tol: float = 1e-12,
) -> None:
    """Recursive JSON equality check that never conflates `bool`, `int`, and `float` (`True != 1 != 1.0`)."""
    if isinstance(expected, bool) or isinstance(actual, bool):
        if type(actual) is not bool or type(expected) is not bool or actual is not expected:
            raise RuntimeError(f"strict boolean/type mismatch at {path}: {actual!r} != {expected!r}")
        return
    if isinstance(expected, float):
        if type(actual) is not float:
            raise RuntimeError(f"strict float type mismatch at {path}: {type(actual).__name__} ({actual!r})")
        if not math.isclose(actual, expected, rel_tol=float_rel_tol, abs_tol=float_abs_tol):
            raise RuntimeError(f"float value mismatch at {path}: {actual!r} != {expected!r}")
        return
    if isinstance(expected, int):
        if type(actual) is not int or actual != expected:
            raise RuntimeError(f"strict int mismatch at {path}: {actual!r} != {expected!r}")
        return
    if type(actual) is not type(expected):
        raise RuntimeError(
            f"strict type mismatch at {path}: {type(actual).__name__} ({actual!r}) != "
            f"{type(expected).__name__} ({expected!r})"
        )
    if isinstance(expected, dict):
        if not isinstance(actual, dict):
            raise RuntimeError(f"expected dict at {path}")
        if set(actual.keys()) != set(expected.keys()):
            missing = sorted(set(expected.keys()) - set(actual.keys()))
            extra = sorted(set(actual.keys()) - set(expected.keys()))
            raise RuntimeError(f"JSON key-set mismatch at {path}: missing={missing}, extra={extra}")
        for k, exp_v in expected.items():
            _assert_json_type_strict_equal(
                actual[k], exp_v, f"{path}.{k}", float_rel_tol=float_rel_tol, float_abs_tol=float_abs_tol
            )
        return
    if isinstance(expected, list):
        if not isinstance(actual, list):
            raise RuntimeError(f"expected list at {path}")
        if len(actual) != len(expected):
            raise RuntimeError(f"JSON list length mismatch at {path}: {len(actual)} != {len(expected)}")
        for idx, (act_v, exp_v) in enumerate(zip(actual, expected)):
            _assert_json_type_strict_equal(
                act_v, exp_v, f"{path}[{idx}]", float_rel_tol=float_rel_tol, float_abs_tol=float_abs_tol
            )
        return
    if actual != expected:
        raise RuntimeError(f"strict value mismatch at {path}: {actual!r} != {expected!r}")


def _throughput_mib_s(nbytes: int, ns: float) -> float:
    return (float(nbytes) * 1_000_000_000.0) / (ns * 1_048_576.0)


def parse_and_verify_criterion_benchmark(
    crit_home: Path,
    baseline_name: str,
    bench_id: str,
    expected_samples: int,
    expected_bytes: int | None,
) -> tuple[dict[str, object], float]:
    bench_root = crit_home / bench_id
    new_dir = bench_root / "new"
    base_dir = bench_root / baseline_name
    req_json_names = ("benchmark.json", "sample.json", "estimates.json", "tukey.json")

    for sub in (new_dir, base_dir):
        if not sub.is_dir():
            raise RuntimeError(f"missing Criterion directory {sub}")
        actual_names = {p.name for p in sub.iterdir()}
        if actual_names != set(req_json_names):
            raise RuntimeError(f"unexpected files in {sub}: {sorted(actual_names)}")

    # Verify untouched Criterion baseline copy (`new/` must match `<baseline_name>/` byte-for-byte)
    for jname in req_json_names:
        if (new_dir / jname).read_bytes() != (base_dir / jname).read_bytes():
            raise RuntimeError(f"Criterion new/ vs {baseline_name}/ mismatch for {bench_id}/{jname}")

    bmeta = _load_json_strict(base_dir / "benchmark.json")
    if not isinstance(bmeta, dict):
        raise RuntimeError(f"benchmark.json must be object in {bench_id}")
    if bmeta.get("full_id") != bench_id or bmeta.get("directory_name") != bench_id:
        raise RuntimeError(f"benchmark.json ID mismatch in {bench_id}: {bmeta}")
    expected_thrpt = {"Bytes": expected_bytes} if expected_bytes is not None else None
    if bmeta.get("throughput") != expected_thrpt:
        raise RuntimeError(
            f"benchmark.json throughput mismatch in {bench_id}: "
            f"expected {expected_thrpt}, got {bmeta.get('throughput')}"
        )

    sample = _load_json_strict(base_dir / "sample.json")
    if not isinstance(sample, dict):
        raise RuntimeError(f"sample.json must be object in {bench_id}")
    mode = sample.get("sampling_mode")
    if mode not in ("Linear", "Flat"):
        raise RuntimeError(f"invalid sampling_mode in {bench_id}: {mode!r}")
    iters = sample.get("iters")
    times = sample.get("times")
    if not isinstance(iters, list) or not isinstance(times, list):
        raise RuntimeError(f"sample.json iters/times must be lists in {bench_id}")
    if len(iters) != expected_samples or len(times) != expected_samples:
        raise RuntimeError(
            f"sample_size mismatch in {bench_id} (--quick spoofing or truncated run): "
            f"expected {expected_samples} samples, got iters={len(iters)}, times={len(times)}"
        )

    ratios: list[float] = []
    for idx, (it_raw, tm_raw) in enumerate(zip(iters, times)):
        it_f = _validate_finite_num(it_raw, f"{bench_id}.iters[{idx}]")
        tm_f = _validate_finite_num(tm_raw, f"{bench_id}.times[{idx}]")
        if it_f != math.floor(it_f):
            raise RuntimeError(f"non-integer iteration count at {bench_id}.iters[{idx}]: {it_raw!r}")
        ratios.append(tm_f / it_f)

    tuk = _load_json_strict(base_dir / "tukey.json")
    if not isinstance(tuk, list) or len(tuk) != 4:
        raise RuntimeError(f"invalid tukey.json structure in {bench_id}: expected 4 fences, got {tuk!r}")
    tuk_f = [_validate_finite_any(x, f"{bench_id}.tukey[{i}]") for i, x in enumerate(tuk)]
    if not (tuk_f[0] <= tuk_f[1] + 1e-9 and tuk_f[1] <= tuk_f[2] + 1e-9 and tuk_f[2] <= tuk_f[3] + 1e-9):
        raise RuntimeError(f"non-monotonic tukey.json fences in {bench_id}: {tuk_f}")
    exp_tuk = _criterion_tukey_fences(ratios)
    for idx, (act_t, exp_t) in enumerate(zip(tuk_f, exp_tuk)):
        if not math.isclose(act_t, exp_t, rel_tol=1e-8, abs_tol=1e-6):
            raise RuntimeError(
                f"forged/mismatched tukey.json fence[{idx}] in {bench_id}: got {act_t}, expected {exp_t}"
            )

    est = _load_json_strict(base_dir / "estimates.json")
    if not isinstance(est, dict):
        raise RuntimeError(f"estimates.json must be object in {bench_id}")

    for stat_key, allow_zero in (
        ("mean", False),
        ("median", False),
        ("std_dev", True),
        ("median_abs_dev", True),
    ):
        if stat_key not in est or not isinstance(est[stat_key], dict):
            raise RuntimeError(f"missing {stat_key} in {bench_id}/estimates.json")
        blk = est[stat_key]
        pt = _validate_finite_num(blk.get("point_estimate"), f"{bench_id}.{stat_key}.point_estimate", allow_zero=allow_zero)
        _validate_finite_num(blk.get("standard_error"), f"{bench_id}.{stat_key}.standard_error", allow_zero=True)
        ci = blk.get("confidence_interval")
        if not isinstance(ci, dict):
            raise RuntimeError(f"missing confidence_interval in {bench_id}.{stat_key}")
        cl = _validate_finite_num(ci.get("confidence_level"), f"{bench_id}.{stat_key}.cl")
        if not math.isclose(cl, 0.95, rel_tol=0.0, abs_tol=1e-9):
            raise RuntimeError(f"unexpected confidence_level {cl} in {bench_id}.{stat_key}")
        lo = _validate_finite_num(ci.get("lower_bound"), f"{bench_id}.{stat_key}.lo", allow_zero=allow_zero)
        hi = _validate_finite_num(ci.get("upper_bound"), f"{bench_id}.{stat_key}.hi", allow_zero=allow_zero)
        if not (lo <= pt + 1e-9 and pt <= hi + 1e-9 and lo <= hi):
            raise RuntimeError(
                f"inverted CI bounds in {bench_id}.{stat_key}: [{lo}, {pt}, {hi}]"
            )

    # Analytically recompute mean, median, std_dev (and OLS slope for Linear mode) from sample.json
    calc_mean = statistics.fmean(ratios)
    calc_med = statistics.median(ratios)
    calc_std = statistics.stdev(ratios)
    if not math.isclose(calc_mean, float(est["mean"]["point_estimate"]), rel_tol=1e-8, abs_tol=1e-6):
        raise RuntimeError(
            f"forged/mismatched mean in {bench_id}: sample={calc_mean} vs estimates={est['mean']['point_estimate']}"
        )
    if not math.isclose(calc_med, float(est["median"]["point_estimate"]), rel_tol=1e-8, abs_tol=1e-6):
        raise RuntimeError(
            f"forged/mismatched median in {bench_id}: sample={calc_med} vs estimates={est['median']['point_estimate']}"
        )
    if not math.isclose(calc_std, float(est["std_dev"]["point_estimate"]), rel_tol=1e-8, abs_tol=1e-6):
        raise RuntimeError(
            f"forged/mismatched std_dev in {bench_id}: sample={calc_std} vs estimates={est['std_dev']['point_estimate']}"
        )

    if mode == "Linear":
        if "slope" not in est or not isinstance(est["slope"], dict):
            raise RuntimeError(f"missing slope block for Linear benchmark {bench_id}")
        sblk = est["slope"]
        spt = _validate_finite_num(sblk.get("point_estimate"), f"{bench_id}.slope.point_estimate")
        _validate_finite_num(sblk.get("standard_error"), f"{bench_id}.slope.standard_error", allow_zero=True)
        sci = sblk.get("confidence_interval")
        if not isinstance(sci, dict):
            raise RuntimeError(f"missing slope CI in {bench_id}")
        scl = _validate_finite_num(sci.get("confidence_level"), f"{bench_id}.slope.cl")
        if not math.isclose(scl, 0.95, rel_tol=0.0, abs_tol=1e-9):
            raise RuntimeError(f"unexpected confidence_level {scl} in {bench_id}.slope")
        slo = _validate_finite_num(sci.get("lower_bound"), f"{bench_id}.slope.lo")
        shi = _validate_finite_num(sci.get("upper_bound"), f"{bench_id}.slope.hi")
        if not (slo <= spt + 1e-9 and spt <= shi + 1e-9 and slo <= shi):
            raise RuntimeError(f"inverted slope CI bounds in {bench_id}: [{slo}, {spt}, {shi}]")
        ols_slope = sum(float(i) * float(t) for i, t in zip(iters, times)) / sum(float(i) ** 2 for i in iters)
        if not math.isclose(ols_slope, spt, rel_tol=1e-8, abs_tol=1e-6):
            raise RuntimeError(f"forged/mismatched OLS slope in {bench_id}: sample={ols_slope} vs estimates={spt}")
        primary_ns, ci_lo_ns, ci_hi_ns = spt, slo, shi
    else:
        primary_ns = float(est["mean"]["point_estimate"])
        ci_lo_ns = float(est["mean"]["confidence_interval"]["lower_bound"])
        ci_hi_ns = float(est["mean"]["confidence_interval"]["upper_bound"])

    rec: dict[str, object] = {
        "sampling_mode": mode,
        "sample_count": len(iters),
        "total_iterations": int(sum(int(i) for i in iters)),
        "point_ns": round(primary_ns, 4),
        "ci95_low_ns": round(ci_lo_ns, 4),
        "ci95_high_ns": round(ci_hi_ns, 4),
        "mean_ns": round(calc_mean, 4),
        "median_ns": round(calc_med, 4),
        "std_dev_ns": round(calc_std, 4),
    }
    if expected_bytes is not None:
        rec["throughput_bytes"] = expected_bytes
        rec["point_mib_s"] = round(_throughput_mib_s(expected_bytes, primary_ns), 4)
        rec["ci95_low_mib_s"] = round(_throughput_mib_s(expected_bytes, ci_hi_ns), 4)
        rec["ci95_high_mib_s"] = round(_throughput_mib_s(expected_bytes, ci_lo_ns), 4)
    raw_sample_seconds = sum(float(t) for t in times) / 1e9
    return rec, raw_sample_seconds


def parse_and_verify_criterion_tree(
    crit_home: Path,
    baseline_name: str,
    expected_benchmarks: dict[str, tuple[int, int | None]] = EXPECTED_BENCHMARKS,
) -> tuple[dict[str, dict], float]:
    if not crit_home.is_dir():
        raise RuntimeError(f"missing Criterion run directory: {crit_home}")

    expected_rel_files: set[str] = set()
    for bench_id in expected_benchmarks:
        for sub in ("new", baseline_name):
            for jname in ("benchmark.json", "sample.json", "estimates.json", "tukey.json"):
                expected_rel_files.add(f"{bench_id}/{sub}/{jname}")

    actual_rel_files = {
        p.relative_to(crit_home).as_posix() for p in crit_home.rglob("*") if p.is_file()
    }
    if actual_rel_files != expected_rel_files:
        missing = sorted(expected_rel_files - actual_rel_files)[:10]
        extra = sorted(actual_rel_files - expected_rel_files)[:10]
        raise RuntimeError(
            f"Criterion file inventory mismatch in {crit_home.name}: "
            f"missing({len(expected_rel_files - actual_rel_files)})={missing}, "
            f"unexpected({len(actual_rel_files - expected_rel_files)})={extra}"
        )

    out: dict[str, dict] = {}
    run_sample_seconds = 0.0
    for bench_id in sorted(expected_benchmarks):
        exp_samples, exp_bytes = expected_benchmarks[bench_id]
        rec, b_sec = parse_and_verify_criterion_benchmark(
            crit_home, baseline_name, bench_id, exp_samples, exp_bytes
        )
        out[bench_id] = rec
        run_sample_seconds += b_sec
    return out, run_sample_seconds


def compute_aggregated_benchmarks(
    by_run: dict[str, dict[str, dict]],
    expected_benchmarks: dict[str, tuple[int, int | None]] = EXPECTED_BENCHMARKS,
) -> dict[str, dict]:
    agg: dict[str, dict] = {}
    for bench_id in sorted(expected_benchmarks):
        _, exp_bytes = expected_benchmarks[bench_id]
        pts = [float(by_run[r][bench_id]["point_ns"]) for r in RUN_IDS]
        med_ns = statistics.median(pts)
        min_ns = min(pts)
        max_ns = max(pts)
        mean_3 = statistics.fmean(pts)
        stdev_3 = statistics.stdev(pts)
        cov_pct = (stdev_3 / mean_3) * 100.0 if mean_3 > 0.0 else 0.0

        entry: dict[str, object] = {
            "runs_point_ns": [round(x, 4) for x in pts],
            "median_of_runs_ns": round(med_ns, 4),
            "min_of_runs_ns": round(min_ns, 4),
            "max_of_runs_ns": round(max_ns, 4),
            "inter_run_std_dev_ns": round(stdev_3, 4),
            "inter_run_cov_pct": round(cov_pct, 4),
            "per_run": {r: by_run[r][bench_id] for r in RUN_IDS},
        }
        if exp_bytes is not None:
            entry["throughput_bytes"] = exp_bytes
            entry["median_of_runs_mib_s"] = round(_throughput_mib_s(exp_bytes, med_ns), 4)
            entry["min_of_runs_mib_s"] = round(_throughput_mib_s(exp_bytes, max_ns), 4)
            entry["max_of_runs_mib_s"] = round(_throughput_mib_s(exp_bytes, min_ns), 4)
        agg[bench_id] = entry
    return agg


def verify_runtime_footprint_json(data: object) -> dict:
    if not isinstance(data, dict):
        raise RuntimeError("runtime_struct_vault_footprint.json must be a JSON object")
    req_top = {
        "arch",
        "os",
        "jitter_available",
        "hw_rng_available",
        "jitter_scratch_heap_bytes_per_instance",
        "global_pool_shards",
        "vault_256_protection",
        "vault_512_protection",
        "multi_32_live_vaults",
        "type_layouts",
    }
    if set(data.keys()) != req_top:
        raise RuntimeError(f"runtime footprint keys mismatch: {sorted(data.keys())}")
    if not isinstance(data["jitter_available"], bool) or not isinstance(data["hw_rng_available"], bool):
        raise RuntimeError("jitter_available/hw_rng_available must be booleans")
    exp_jitter_heap = 4096 if data["jitter_available"] else 0
    if (
        type(data.get("jitter_scratch_heap_bytes_per_instance")) is not int
        or data["jitter_scratch_heap_bytes_per_instance"] != exp_jitter_heap
    ):
        raise RuntimeError(
            f"unexpected jitter_scratch_heap_bytes_per_instance: "
            f"{data.get('jitter_scratch_heap_bytes_per_instance')!r} (expected {exp_jitter_heap})"
        )
    if type(data["global_pool_shards"]) is not int or data["global_pool_shards"] != 4:
        raise RuntimeError(f"unexpected global_pool_shards: {data['global_pool_shards']!r}")

    for vkey in ("vault_256_protection", "vault_512_protection"):
        v = data[vkey]
        if not isinstance(v, dict):
            raise RuntimeError(f"{vkey} must be dict")
        ps = v.get("page_size")
        ab = v.get("allocated_bytes")
        if type(ps) is not int or ps < 4096 or (ps & (ps - 1)) != 0 or ab != ps:
            raise RuntimeError(f"invalid page protection in {vkey}: {v}")
        for bfield in ("memory_locked", "wipe_on_fork", "excluded_from_dumps"):
            if not isinstance(v.get(bfield), bool):
                raise RuntimeError(f"{vkey}.{bfield} must be bool")

    m32 = data["multi_32_live_vaults"]
    if not isinstance(m32, dict) or set(m32.keys()) != {
        "instances",
        "total_page_allocated_bytes",
        "locked_instances",
    }:
        raise RuntimeError(f"invalid multi_32_live_vaults keys: {m32}")
    if type(m32["instances"]) is not int or m32["instances"] != 32:
        raise RuntimeError(f"invalid multi_32_live_vaults.instances: {m32}")
    if (
        type(m32["total_page_allocated_bytes"]) is not int
        or m32["total_page_allocated_bytes"] != 32 * data["vault_256_protection"]["page_size"]
    ):
        raise RuntimeError(f"non-linear 32-vault page sum: {m32}")
    locked_n = m32["locked_instances"]
    if type(locked_n) is not int or not (0 <= locked_n <= m32["instances"]):
        raise RuntimeError(
            f"invalid locked_instances count {locked_n!r} in multi_32_live_vaults (must be int in 0..={m32['instances']})"
        )
    if not data["vault_256_protection"]["memory_locked"] and locked_n != 0:
        raise RuntimeError(f"locked_instances={locked_n} contradicts vault_256_protection.memory_locked=False")

    layouts = data["type_layouts"]
    if not isinstance(layouts, dict) or set(layouts.keys()) != EXPECTED_LAYOUT_TYPES:
        raise RuntimeError("type_layouts keys mismatch")
    for tname, info in layouts.items():
        if not isinstance(info, dict) or set(info.keys()) != {"size_bytes", "align_bytes"}:
            raise RuntimeError(f"malformed layout for {tname}: {info}")
        sz, al = info["size_bytes"], info["align_bytes"]
        if type(sz) is not int or type(al) is not int or sz < 0 or al < 1 or (al & (al - 1)) != 0:
            raise RuntimeError(f"invalid size/align for {tname}: {info}")
    if layouts["GlobalClathrateRbg_zst"]["size_bytes"] != 0:
        raise RuntimeError("GlobalClathrateRbg must be zero-sized")
    return data


def verify_binary_and_c_abi_json(data: object) -> dict:
    if not isinstance(data, dict):
        raise RuntimeError("binary_and_c_abi_footprint.json must be a JSON object")
    req_top = {
        "core_no_std_rlib_and_objects",
        "ffi_release_default",
        "ffi_release_minsize_lto",
        "c11_dead_stripped_consumers",
        "mach_rss_64_live_handles_trials",
        "c11_abi_call_latency_ns",
    }
    if set(data.keys()) != req_top:
        raise RuntimeError(f"binary_and_c_abi_footprint.json keys mismatch: {sorted(data.keys())}")

    core_blk = data["core_no_std_rlib_and_objects"]
    if not isinstance(core_blk, dict) or set(core_blk.keys()) != {"release_opt3", "release_optz_panic_abort"}:
        raise RuntimeError(f"invalid core_no_std_rlib_and_objects: {core_blk}")
    for ck in ("release_opt3", "release_optz_panic_abort"):
        csub = core_blk[ck]
        if not isinstance(csub, dict) or set(csub.keys()) != {
            "rlib_bytes",
            "object_files_bytes",
            "text_section_bytes",
            "rodata_const_bytes",
        }:
            raise RuntimeError(f"invalid {ck} block: {csub}")
        for fld in ("rlib_bytes", "object_files_bytes", "text_section_bytes", "rodata_const_bytes"):
            val = csub.get(fld)
            if type(val) is not int or val <= 0:
                raise RuntimeError(f"invalid core_no_std_rlib_and_objects.{ck}.{fld}: {val!r}")
        if not (
            csub["rlib_bytes"]
            > csub["object_files_bytes"]
            >= csub["text_section_bytes"] + csub["rodata_const_bytes"]
        ):
            raise RuntimeError(f"inconsistent core_no_std size hierarchy in {ck}: {csub}")

    for prof in ("ffi_release_default", "ffi_release_minsize_lto"):
        blk = data[prof]
        if not isinstance(blk, dict) or set(blk.keys()) != {
            "staticlib_bytes",
            "dylib_bytes",
            "dylib_stripped_bytes",
            "dylib_text_section_bytes",
            "dylib_rodata_const_bytes",
            "dylib_data_segments_bytes",
        }:
            raise RuntimeError(f"{prof} keys mismatch: {blk}")
        for k in (
            "staticlib_bytes",
            "dylib_bytes",
            "dylib_stripped_bytes",
            "dylib_text_section_bytes",
            "dylib_rodata_const_bytes",
            "dylib_data_segments_bytes",
        ):
            val = blk.get(k)
            if type(val) is not int or val <= 0:
                raise RuntimeError(f"invalid {prof}.{k}: {val!r}")
        if prof == "ffi_release_default" and blk["dylib_bytes"] < blk["dylib_stripped_bytes"]:
            raise RuntimeError(f"unstripped dylib smaller than stripped in {prof}: {blk}")
        if not (
            min(blk["dylib_bytes"], blk["dylib_stripped_bytes"])
            > blk["dylib_text_section_bytes"] + blk["dylib_rodata_const_bytes"]
        ):
            raise RuntimeError(f"inconsistent dylib size hierarchy in {prof}: {blk}")

    cons = data["c11_dead_stripped_consumers"]
    req_cons = {"empty_main", "global_fill_only", "full_handles_256_and_512"}
    if not isinstance(cons, dict) or set(cons.keys()) != req_cons:
        raise RuntimeError(f"invalid c11_dead_stripped_consumers: {cons}")
    req_cfields = {
        "unstripped_bytes",
        "stripped_bytes",
        "stripped_delta_vs_empty_bytes",
        "text_section_bytes",
        "text_delta_vs_empty_bytes",
    }
    for cname, cblk in cons.items():
        if not isinstance(cblk, dict) or set(cblk.keys()) != req_cfields:
            raise RuntimeError(f"malformed consumer entry {cname}: {cblk}")
        for cf in req_cfields:
            if type(cblk[cf]) is not int or cblk[cf] < 0:
                raise RuntimeError(f"invalid int field {cname}.{cf}: {cblk[cf]!r}")
        if not (cblk["unstripped_bytes"] >= cblk["stripped_bytes"] > cblk["text_section_bytes"] > 0):
            raise RuntimeError(f"inconsistent consumer binary sizes in {cname}: {cblk}")

    empty_c = cons["empty_main"]
    for cname, cblk in cons.items():
        exp_sdelta = cblk["stripped_bytes"] - empty_c["stripped_bytes"]
        exp_tdelta = cblk["text_section_bytes"] - empty_c["text_section_bytes"]
        if cblk["stripped_delta_vs_empty_bytes"] != exp_sdelta:
            raise RuntimeError(
                f"inconsistent stripped_delta_vs_empty_bytes on {cname}: "
                f"got {cblk['stripped_delta_vs_empty_bytes']}, expected {exp_sdelta}"
            )
        if cblk["text_delta_vs_empty_bytes"] != exp_tdelta:
            raise RuntimeError(
                f"inconsistent text_delta_vs_empty_bytes on {cname}: "
                f"got {cblk['text_delta_vs_empty_bytes']}, expected {exp_tdelta}"
            )

    base_txt = empty_c["text_section_bytes"]
    fill_txt = cons["global_fill_only"]["text_section_bytes"]
    full_txt = cons["full_handles_256_and_512"]["text_section_bytes"]
    if not (0 < base_txt < fill_txt <= full_txt):
        raise RuntimeError(f"implausible C11 __text progression: {base_txt}, {fill_txt}, {full_txt}")

    rss_trials = data["mach_rss_64_live_handles_trials"]
    if not isinstance(rss_trials, list) or len(rss_trials) != C_ABI_TRIALS:
        raise RuntimeError(f"expected {C_ABI_TRIALS} Mach RSS trials, got {rss_trials!r}")
    req_rss_keys = {
        "rss_before_bytes",
        "rss_after_bytes",
        "delta_bytes_64_handles",
        "per_handle_rss_bytes",
    }
    for tr in rss_trials:
        if not isinstance(tr, dict) or set(tr.keys()) != req_rss_keys:
            raise RuntimeError(f"malformed RSS trial keys: {tr}")
        for rk in req_rss_keys:
            if type(tr[rk]) is not int or tr[rk] <= 0:
                raise RuntimeError(f"invalid int in RSS trial {rk}: {tr}")
        exp_delta = tr["rss_after_bytes"] - tr["rss_before_bytes"]
        if tr["delta_bytes_64_handles"] != exp_delta:
            raise RuntimeError(
                f"inconsistent delta_bytes_64_handles in RSS trial: got {tr['delta_bytes_64_handles']}, expected {exp_delta}"
            )
        if tr["delta_bytes_64_handles"] < 64 * 4096:
            raise RuntimeError(f"implausibly small 64-handle RSS delta: {tr}")
        exp_per_handle = tr["delta_bytes_64_handles"] // 64
        if tr["per_handle_rss_bytes"] != exp_per_handle:
            raise RuntimeError(
                f"inconsistent per_handle_rss_bytes in RSS trial: got {tr['per_handle_rss_bytes']}, expected {exp_per_handle}"
            )

    c_lat = data["c11_abi_call_latency_ns"]
    req_ops = {
        "clathrate_fill_32b",
        "clathrate_fill_64b",
        "clathrate_generate_handle256_64b",
        "clathrate_generate_handle512_64b",
        "clathrate_oqs_randombytes_64b",
    }
    if not isinstance(c_lat, dict) or set(c_lat.keys()) != req_ops:
        raise RuntimeError(f"c11_abi_call_latency_ns keys mismatch: {c_lat}")
    req_lat_keys = {"iterations_per_trial", "trials_ns", "median_ns", "min_ns", "max_ns"}
    for op, oblk in c_lat.items():
        if not isinstance(oblk, dict) or set(oblk.keys()) != req_lat_keys:
            raise RuntimeError(f"malformed C11 latency block for {op}: {oblk}")
        if type(oblk["iterations_per_trial"]) is not int or oblk["iterations_per_trial"] != C_ABI_ITERS:
            raise RuntimeError(
                f"unexpected iterations_per_trial on {op}: got {oblk['iterations_per_trial']!r}, expected {C_ABI_ITERS}"
            )
        trials = oblk.get("trials_ns")
        if not isinstance(trials, list) or len(trials) != C_ABI_TRIALS:
            raise RuntimeError(f"expected {C_ABI_TRIALS} trials for {op}")
        t_vals = [_validate_finite_num(x, f"{op}.trials_ns") for x in trials]
        exp_min = round(min(t_vals), 4)
        exp_med = round(statistics.median(t_vals), 4)
        exp_max = round(max(t_vals), 4)
        act_min = _validate_finite_num(oblk["min_ns"], f"{op}.min_ns")
        act_med = _validate_finite_num(oblk["median_ns"], f"{op}.median_ns")
        act_max = _validate_finite_num(oblk["max_ns"], f"{op}.max_ns")
        if not (act_min <= act_med <= act_max):
            raise RuntimeError(f"inverted min/median/max on {op}: {oblk}")
        if not math.isclose(act_min, exp_min, rel_tol=1e-9, abs_tol=1e-4):
            raise RuntimeError(f"mismatched min_ns on {op}: {oblk} vs {exp_min}")
        if not math.isclose(act_med, exp_med, rel_tol=1e-9, abs_tol=1e-4):
            raise RuntimeError(f"mismatched median_ns on {op}: {oblk} vs {exp_med}")
        if not math.isclose(act_max, exp_max, rel_tol=1e-9, abs_tol=1e-4):
            raise RuntimeError(f"mismatched max_ns on {op}: {oblk} vs {exp_max}")
    return data


def _parse_macos_size_m(output: str) -> dict[str, int]:
    text_sec = 0
    const_sec = 0
    data_seg = 0
    cur_seg = ""
    for ln in output.splitlines():
        sm = re.match(r"^Segment\s*(\S*):\s+(\d+)", ln)
        if sm:
            cur_seg = sm.group(1)
            if cur_seg in ("__DATA", "__DATA_CONST"):
                data_seg += int(sm.group(2))
            continue
        reloc_m = re.match(r"^\s*Section\s+\((\S+),\s*(\S+)\):\s+(\d+)", ln)
        if reloc_m:
            seg_name, sname, sbytes = reloc_m.group(1), reloc_m.group(2), int(reloc_m.group(3))
            if seg_name == "__TEXT" and sname == "__text":
                text_sec += sbytes
            elif seg_name == "__TEXT" and sname == "__const":
                const_sec += sbytes
            elif seg_name in ("__DATA", "__DATA_CONST"):
                data_seg += sbytes
            continue
        sec_m = re.match(r"^\s*Section\s+(\S+):\s+(\d+)", ln)
        if sec_m:
            sname, sbytes = sec_m.group(1), int(sec_m.group(2))
            if cur_seg == "__TEXT" and sname == "__text":
                text_sec += sbytes
            elif cur_seg == "__TEXT" and sname == "__const":
                const_sec += sbytes
    return {
        "text_section_bytes": text_sec,
        "rodata_const_bytes": const_sec,
        "data_segments_bytes": data_seg,
    }


def _measure_core_rlib_objects(rlib_path: Path) -> dict[str, int]:
    with tempfile.TemporaryDirectory() as td:
        subprocess.run(["ar", "-x", str(rlib_path)], cwd=td, check=True)
        objs = sorted(Path(td).glob("*.o"))
        if not objs:
            raise RuntimeError(f"no .o members found in {rlib_path}")
        total_obj = sum(o.stat().st_size for o in objs)
        text_b = 0
        const_b = 0
        for o in objs:
            sz_out = subprocess.check_output(["size", "-m", str(o)], text=True)
            parsed = _parse_macos_size_m(sz_out)
            text_b += parsed["text_section_bytes"]
            const_b += parsed["rodata_const_bytes"]
    return {
        "rlib_bytes": rlib_path.stat().st_size,
        "object_files_bytes": total_obj,
        "text_section_bytes": text_b,
        "rodata_const_bytes": const_b,
    }


C11_PROBE_SRC = r"""
#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>
#include "clathrate.h"

static uint64_t current_rss_bytes(void) {
    struct mach_task_basic_info info;
    mach_msg_type_number_t count = MACH_TASK_BASIC_INFO_COUNT;
    if (task_info(mach_task_self(), MACH_TASK_BASIC_INFO, (task_info_t)&info, &count) != KERN_SUCCESS) {
        return 0;
    }
    return (uint64_t)info.resident_size;
}

static uint64_t mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    return ((uint64_t)ts.tv_sec * 1000000000ULL) + (uint64_t)ts.tv_nsec;
}

int main(void) {
    uint8_t buf[64];
    /* Warm up global pool and allocator before RSS snapshot */
    if (clathrate_fill(buf, 32) != CLATHRATE_OK) return 2;
    ClathrateHandle *warm = NULL;
    if (clathrate_new(CLATHRATE_STRENGTH_256, CLATHRATE_LOCK_BEST_EFFORT, CLATHRATE_FLAG_NONE, &warm) != CLATHRATE_OK) return 3;
    clathrate_free(warm);

    uint64_t rss_before = current_rss_bytes();
    ClathrateHandle *hs[64];
    for (int i = 0; i < 64; ++i) {
        if (clathrate_new(CLATHRATE_STRENGTH_256, CLATHRATE_LOCK_BEST_EFFORT, CLATHRATE_FLAG_NONE, &hs[i]) != CLATHRATE_OK) return 4;
        if (clathrate_generate(hs[i], buf, 32, NULL, 0) != CLATHRATE_OK) return 5;
    }
    uint64_t rss_after = current_rss_bytes();

    ClathrateHandle *h256 = hs[0];
    ClathrateHandle *h512 = NULL;
    if (clathrate_new(CLATHRATE_STRENGTH_512, CLATHRATE_LOCK_BEST_EFFORT, CLATHRATE_FLAG_NONE, &h512) != CLATHRATE_OK) return 6;

    const int N = 200000;
    volatile uint8_t sink = 0;

    uint64_t t0 = mono_ns();
    for (int i = 0; i < N; ++i) {
        if (clathrate_fill(buf, 32) != CLATHRATE_OK) return 7;
        sink ^= buf[0];
    }
    double fill32_ns = (double)(mono_ns() - t0) / (double)N;

    t0 = mono_ns();
    for (int i = 0; i < N; ++i) {
        if (clathrate_fill(buf, 64) != CLATHRATE_OK) return 8;
        sink ^= buf[0];
    }
    double fill64_ns = (double)(mono_ns() - t0) / (double)N;

    t0 = mono_ns();
    for (int i = 0; i < N; ++i) {
        if (clathrate_generate(h256, buf, 64, NULL, 0) != CLATHRATE_OK) return 9;
        sink ^= buf[0];
    }
    double h256_64_ns = (double)(mono_ns() - t0) / (double)N;

    t0 = mono_ns();
    for (int i = 0; i < N; ++i) {
        if (clathrate_generate(h512, buf, 64, NULL, 0) != CLATHRATE_OK) return 10;
        sink ^= buf[0];
    }
    double h512_64_ns = (double)(mono_ns() - t0) / (double)N;

    t0 = mono_ns();
    for (int i = 0; i < N; ++i) {
        clathrate_oqs_randombytes(buf, 64);
        sink ^= buf[0];
    }
    double oqs_64_ns = (double)(mono_ns() - t0) / (double)N;

    clathrate_free(h512);
    for (int i = 0; i < 64; ++i) clathrate_free(hs[i]);

    if (sink == 0xFF) fprintf(stderr, "sink=%u\n", (unsigned)sink);
    printf("{\"rss_before\": %llu, \"rss_after\": %llu, \"delta_bytes_64_handles\": %llu, "
           "\"per_handle_rss_bytes\": %llu, \"fill32_ns\": %.4f, \"fill64_ns\": %.4f, "
           "\"h256_64_ns\": %.4f, \"h512_64_ns\": %.4f, \"oqs_64_ns\": %.4f}\n",
           (unsigned long long)rss_before,
           (unsigned long long)rss_after,
           (unsigned long long)(rss_after - rss_before),
           (unsigned long long)((rss_after - rss_before) / 64),
           fill32_ns, fill64_ns, h256_64_ns, h512_64_ns, oqs_64_ns);
    return 0;
}
"""


def run_footprint_and_c_abi_measurements(repo_root: Path, footprint_dir: Path) -> tuple[dict, dict]:
    footprint_dir.mkdir(mode=0o700)

    # 1. Execute `#![forbid(unsafe_code)]` Rust struct/vault footprint exporter
    out_json = footprint_dir / "runtime_struct_vault_footprint.json"
    msg_out = subprocess.check_output(
        [
            "cargo",
            "test",
            "--locked",
            "--release",
            "-p",
            "clathrate-sys",
            "--test",
            "performance_and_footprint",
            "--no-run",
            "--message-format=json",
        ],
        cwd=repo_root,
        text=True,
    )
    ft_exe: Path | None = None
    for ln in msg_out.splitlines():
        obj = json.loads(ln)
        if obj.get("executable") and obj.get("target", {}).get("name") == "performance_and_footprint":
            ft_exe = Path(obj["executable"])
            break
    if ft_exe is None:
        raise RuntimeError("failed to resolve performance_and_footprint test binary")

    env = {k: v for k, v in os.environ.items() if not k.startswith("CLATHRATE_S7_")}
    env.update(CLATHRATE_S7_EMIT_FOOTPRINT="1", CLATHRATE_S7_OUT_JSON=str(out_json))
    subprocess.run(
        [str(ft_exe), "--exact", "s7_footprint_exporter_and_fail_closed_options"],
        env=env,
        check=True,
        stdout=subprocess.DEVNULL,
    )
    runtime_data = verify_runtime_footprint_json(json.loads(out_json.read_text()))

    # 2. Measure `#![no_std]` `clathrate-core` + `clathrate-ffi` staticlib/dylib + C11 consumers
    with tempfile.TemporaryDirectory() as td_s:
        td = Path(td_s)
        t_def = td / "target_def"
        t_min = td / "target_min"

        def _build_and_collect_filenames(pkg: str, target_dir: Path, extra_args: list[str]) -> list[Path]:
            out = subprocess.check_output(
                [
                    "cargo",
                    "build",
                    "--locked",
                    "-p",
                    pkg,
                    "--release",
                    "--target-dir",
                    str(target_dir),
                    "--message-format=json",
                    *extra_args,
                ],
                cwd=repo_root,
                text=True,
            )
            found: list[Path] = []
            expected_target = pkg.replace("-", "_") if pkg == "clathrate-core" else "clathrate"
            for ln in out.splitlines():
                msg = json.loads(ln)
                if msg.get("reason") == "compiler-artifact" and msg.get("target", {}).get("name") == expected_target:
                    found.extend(Path(f) for f in msg.get("filenames", []))
            if not found:
                raise RuntimeError(f"failed to locate compiler artifacts for {pkg} in {target_dir}")
            return found

        core_min_cfg = [
            "--config", 'profile.release.opt-level="z"',
            "--config", "profile.release.codegen-units=1",
            "--config", 'profile.release.panic="abort"',
        ]
        min_cfg = [
            *core_min_cfg,
            "--config", 'profile.release.lto="fat"',
            "--config", 'profile.release.strip="symbols"',
        ]

        core_def_files = _build_and_collect_filenames("clathrate-core", t_def, ["--no-default-features"])
        ffi_def_files = _build_and_collect_filenames("clathrate-ffi", t_def, [])
        core_min_files = _build_and_collect_filenames(
            "clathrate-core", t_min, ["--no-default-features", *core_min_cfg]
        )
        ffi_min_files = _build_and_collect_filenames("clathrate-ffi", t_min, min_cfg)

        core_def_rlib = next((p for p in core_def_files if p.suffix == ".rlib"), None)
        core_min_rlib = next((p for p in core_min_files if p.suffix == ".rlib"), None)
        if core_def_rlib is None or core_min_rlib is None:
            raise RuntimeError("missing .rlib artifact for clathrate-core")
        core_stats = {
            "release_opt3": _measure_core_rlib_objects(core_def_rlib),
            "release_optz_panic_abort": _measure_core_rlib_objects(core_min_rlib),
        }

        def measure_ffi_artifacts(files: list[Path], tag: str) -> tuple[dict[str, int], Path]:
            a_path = next((p for p in files if p.suffix == ".a"), None)
            d_path = next((p for p in files if p.suffix == ".dylib"), None)
            if a_path is None or d_path is None:
                raise RuntimeError(f"missing .a/.dylib artifacts for clathrate-ffi ({tag}): {files}")
            d_strip = td / f"stripped_{tag}.dylib"
            shutil.copy2(d_path, d_strip)
            subprocess.run(["strip", "-x", str(d_strip)], check=True)
            sec = _parse_macos_size_m(subprocess.check_output(["size", "-m", str(d_path)], text=True))
            return (
                {
                    "staticlib_bytes": a_path.stat().st_size,
                    "dylib_bytes": d_path.stat().st_size,
                    "dylib_stripped_bytes": d_strip.stat().st_size,
                    "dylib_text_section_bytes": sec["text_section_bytes"],
                    "dylib_rodata_const_bytes": sec["rodata_const_bytes"],
                    "dylib_data_segments_bytes": sec["data_segments_bytes"],
                },
                a_path,
            )

        ffi_def, static_a = measure_ffi_artifacts(ffi_def_files, "def")
        ffi_min, _ = measure_ffi_artifacts(ffi_min_files, "min")

        inc_dir = repo_root / "clathrate-ffi/include"

        c_empty = "int main(void) { return 0; }\n"
        c_fill = (
            '#include "clathrate.h"\n'
            "int main(void) { uint8_t b[64]; return clathrate_fill(b, sizeof(b)) == CLATHRATE_OK ? 0 : 1; }\n"
        )
        c_full = (
            '#include "clathrate.h"\n'
            "int main(void) {\n"
            "  ClathrateHandle *h2 = 0, *h5 = 0; uint8_t b[64];\n"
            "  if (clathrate_new(CLATHRATE_STRENGTH_256, 0, 0, &h2) != 0) return 1;\n"
            "  if (clathrate_new(CLATHRATE_STRENGTH_512, 0, 0, &h5) != 0) return 2;\n"
            "  if (clathrate_generate(h2, b, 64, 0, 0) != 0) return 3;\n"
            "  if (clathrate_generate_pr(h5, b, 64, 0, 0) != 0) return 4;\n"
            "  clathrate_oqs_randombytes(b, 64);\n"
            "  clathrate_free(h5); clathrate_free(h2); return (int)(b[0] & 0);\n"
            "}\n"
        )

        consumers: dict[str, dict[str, int]] = {}
        empty_stripped_sz = 0
        empty_text_sz = 0
        for cname, csrc, link_lib in (
            ("empty_main", c_empty, False),
            ("global_fill_only", c_fill, True),
            ("full_handles_256_and_512", c_full, True),
        ):
            cf = td / f"{cname}.c"
            bf = td / cname
            bsf = td / f"{cname}.stripped"
            cf.write_text(csrc)
            cmd = ["clang", "-std=c11", "-O3", "-Wall", "-Wextra", "-Werror", "-I", str(inc_dir), str(cf)]
            if link_lib:
                cmd.append(str(static_a))
            cmd.extend(["-Wl,-dead_strip", "-o", str(bf)])
            subprocess.run(cmd, check=True)
            shutil.copy2(bf, bsf)
            subprocess.run(["strip", str(bsf)], check=True)
            sec = _parse_macos_size_m(subprocess.check_output(["size", "-m", str(bf)], text=True))
            if cname == "empty_main":
                empty_stripped_sz = bsf.stat().st_size
                empty_text_sz = sec["text_section_bytes"]
            consumers[cname] = {
                "unstripped_bytes": bf.stat().st_size,
                "stripped_bytes": bsf.stat().st_size,
                "stripped_delta_vs_empty_bytes": bsf.stat().st_size - empty_stripped_sz,
                "text_section_bytes": sec["text_section_bytes"],
                "text_delta_vs_empty_bytes": sec["text_section_bytes"] - empty_text_sz,
            }

        # Compile and run 3 independent OS-process C11 RSS + ABI latency trials
        probe_c = td / "c11_probe.c"
        probe_bin = td / "c11_probe"
        probe_c.write_text(C11_PROBE_SRC)
        subprocess.run(
            [
                "clang", "-std=c11", "-O3", "-Wall", "-Wextra", "-Werror",
                "-I", str(inc_dir), str(probe_c), str(static_a), "-Wl,-dead_strip", "-o", str(probe_bin),
            ],
            check=True,
        )

        rss_trials: list[dict[str, int]] = []
        op_map = {
            "clathrate_fill_32b": "fill32_ns",
            "clathrate_fill_64b": "fill64_ns",
            "clathrate_generate_handle256_64b": "h256_64_ns",
            "clathrate_generate_handle512_64b": "h512_64_ns",
            "clathrate_oqs_randombytes_64b": "oqs_64_ns",
        }
        lat_lists: dict[str, list[float]] = {k: [] for k in op_map}
        for _ in range(C_ABI_TRIALS):
            p_out = json.loads(subprocess.check_output([str(probe_bin)], text=True).strip())
            rss_trials.append(
                {
                    "rss_before_bytes": int(p_out["rss_before"]),
                    "rss_after_bytes": int(p_out["rss_after"]),
                    "delta_bytes_64_handles": int(p_out["delta_bytes_64_handles"]),
                    "per_handle_rss_bytes": int(p_out["per_handle_rss_bytes"]),
                }
            )
            for pub_k, raw_k in op_map.items():
                lat_lists[pub_k].append(round(float(p_out[raw_k]), 4))

        c_lat_summary: dict[str, dict] = {}
        for pub_k, vals in lat_lists.items():
            c_lat_summary[pub_k] = {
                "iterations_per_trial": C_ABI_ITERS,
                "trials_ns": vals,
                "median_ns": round(statistics.median(vals), 4),
                "min_ns": round(min(vals), 4),
                "max_ns": round(max(vals), 4),
            }

    bin_data = verify_binary_and_c_abi_json(
        {
            "core_no_std_rlib_and_objects": core_stats,
            "ffi_release_default": ffi_def,
            "ffi_release_minsize_lto": ffi_min,
            "c11_dead_stripped_consumers": consumers,
            "mach_rss_64_live_handles_trials": rss_trials,
            "c11_abi_call_latency_ns": c_lat_summary,
        }
    )
    bin_json = footprint_dir / "binary_and_c_abi_footprint.json"
    with bin_json.open("x") as bf:
        bf.write(json.dumps(bin_data, indent=2) + "\n")

    return runtime_data, bin_data


def _verify_criterion_stdout_log(
    log_text: str,
    log_name: str,
    expected_benchmarks: dict[str, tuple[int, int | None]],
) -> None:
    analyzing_ids = re.findall(r"^Benchmarking (\S+): Analyzing$", log_text, re.M)
    if len(analyzing_ids) != len(expected_benchmarks) or set(analyzing_ids) != set(expected_benchmarks.keys()):
        missing = sorted(set(expected_benchmarks.keys()) - set(analyzing_ids))[:10]
        extra = sorted(set(analyzing_ids) - set(expected_benchmarks.keys()))[:10]
        raise RuntimeError(
            f"truncated/incomplete Criterion stdout log {log_name}: "
            f"expected {len(expected_benchmarks)} ': Analyzing' completions, "
            f"found {len(analyzing_ids)} (missing={missing}, unexpected={extra})"
        )
    if len(set(analyzing_ids)) != len(analyzing_ids):
        raise RuntimeError(f"duplicate ': Analyzing' benchmark lines in {log_name}")

    for bid in sorted(expected_benchmarks):
        exp_samples, exp_bytes = expected_benchmarks[bid]
        block_re = (
            rf"^Benchmarking {re.escape(bid)}\n"
            rf"Benchmarking {re.escape(bid)}: Warming up for 500\.00 ms\n"
            rf"(?:\n?Warning: [^\n]+\n)?"
            rf"Benchmarking {re.escape(bid)}: Collecting {exp_samples} samples in estimated "
            rf"[0-9.]+ m?s \([0-9.]+[kMGT]? iterations\)\n"
            rf"Benchmarking {re.escape(bid)}: Analyzing\n"
            rf"{re.escape(bid)}\s*\n?\s*time:\s+\[[0-9.]+ [^\]]+\]\n"
        )
        matches = list(re.finditer(block_re, log_text, re.M))
        if len(matches) != 1:
            raise RuntimeError(
                f"truncated/incomplete Criterion stdout block for {bid} in {log_name} "
                f"(expected Warmup + Collecting {exp_samples} samples + Analyzing + time[], got {len(matches)} matches)"
            )
        tail = log_text[matches[0].end() : matches[0].end() + 240]
        if exp_bytes is not None:
            if not re.match(r"^\s*thrpt:\s+\[[0-9.]+ [^\]]+\]", tail):
                raise RuntimeError(
                    f"missing Criterion thrpt: line after {bid} in {log_name}"
                )
        elif tail.lstrip().startswith("thrpt:"):
            raise RuntimeError(f"unexpected thrpt: line for non-throughput benchmark {bid} in {log_name}")


def verify_existing_campaign(campaign_dir: Path, repo_root: Path | None = None) -> dict:
    if not campaign_dir.is_dir():
        raise RuntimeError(f"campaign directory does not exist: {campaign_dir}")
    if repo_root is None:
        repo_root = Path(__file__).resolve().parent.parent
    expected_lock_sha = hashlib.sha256((repo_root / "Cargo.lock").read_bytes()).hexdigest()

    summary_path = campaign_dir / "perf_summary.json"
    if not summary_path.is_file():
        raise RuntimeError(f"missing perf_summary.json in {campaign_dir}")
    summary = _load_json_strict(summary_path)
    if not isinstance(summary, dict):
        raise RuntimeError("perf_summary.json must be a JSON object")

    proto = summary.get("protocol_version")
    if proto == "S7-v1.0":
        is_concurrency_supplement = False
        expected_benchmarks = EXPECTED_BENCHMARKS
        expected_root = {
            "criterion_s7_run1",
            "criterion_s7_run2",
            "criterion_s7_run3",
            "logs",
            "footprint",
            "perf_summary.json",
        }
        expected_sum_keys = {
            "protocol_version",
            "cargo_lock_sha256",
            "benchmark_count",
            "repeated_full_runs",
            "quick_mode_used",
            "run_elapsed_seconds",
            "total_elapsed_seconds",
            "runtime_footprint",
            "binary_and_c_abi_footprint",
            "benchmarks",
        }
    elif proto == "S7-concurrency-default-reseed-v1.0":
        is_concurrency_supplement = True
        expected_benchmarks = CONCURRENCY_BENCHMARKS
        expected_root = {
            "criterion_s7_run1",
            "criterion_s7_run2",
            "criterion_s7_run3",
            "logs",
            "perf_summary.json",
        }
        expected_sum_keys = {
            "protocol_version",
            "reseed_policy",
            "cargo_lock_sha256",
            "benchmark_count",
            "repeated_full_runs",
            "quick_mode_used",
            "run_elapsed_seconds",
            "total_elapsed_seconds",
            "benchmarks",
        }
        if summary.get("reseed_policy") != "ClathrateRbgConfig::default() (64 MiB / 1048576 calls)":
            raise RuntimeError(f"unexpected reseed_policy: {summary.get('reseed_policy')!r}")
    else:
        raise RuntimeError(f"unexpected protocol_version: {proto!r}")

    actual_root = {p.name for p in campaign_dir.iterdir()}
    if actual_root != expected_root:
        raise RuntimeError(
            f"campaign root inventory mismatch in {campaign_dir}: "
            f"missing={sorted(expected_root - actual_root)}, "
            f"unexpected={sorted(actual_root - expected_root)}"
        )

    expected_logs = {f"{r}_stdout.txt" for r in RUN_IDS}
    actual_logs = {p.name for p in (campaign_dir / "logs").iterdir()}
    if actual_logs != expected_logs:
        raise RuntimeError(f"logs/ inventory mismatch: expected {sorted(expected_logs)}, got {sorted(actual_logs)}")
    for lfile in sorted(expected_logs):
        ltxt = (campaign_dir / "logs" / lfile).read_text()
        _verify_criterion_stdout_log(ltxt, lfile, expected_benchmarks)

    runtime_fp = None
    binary_fp = None
    if not is_concurrency_supplement:
        expected_fp_files = {"runtime_struct_vault_footprint.json", "binary_and_c_abi_footprint.json"}
        actual_fp_files = {p.name for p in (campaign_dir / "footprint").iterdir()}
        if actual_fp_files != expected_fp_files:
            raise RuntimeError(f"footprint/ inventory mismatch: {sorted(actual_fp_files)}")

        runtime_fp = verify_runtime_footprint_json(
            _load_json_strict(campaign_dir / "footprint/runtime_struct_vault_footprint.json")
        )
        binary_fp = verify_binary_and_c_abi_json(
            _load_json_strict(campaign_dir / "footprint/binary_and_c_abi_footprint.json")
        )

    by_run: dict[str, dict[str, dict]] = {}
    run_sample_secs: dict[str, float] = {}
    for run_id in RUN_IDS:
        by_run[run_id], run_sample_secs[run_id] = parse_and_verify_criterion_tree(
            campaign_dir / f"criterion_{run_id}", run_id, expected_benchmarks
        )

    expected_agg = compute_aggregated_benchmarks(by_run, expected_benchmarks)

    if set(summary.keys()) != expected_sum_keys:
        raise RuntimeError(f"perf_summary.json top-level keys mismatch: {sorted(summary.keys())}")
    if summary["quick_mode_used"] is not False:
        raise RuntimeError("quick_mode_used must be strictly False for published S7 campaigns")
    if type(summary["benchmark_count"]) is not int or summary["benchmark_count"] != len(expected_benchmarks):
        raise RuntimeError(f"benchmark_count mismatch: {summary['benchmark_count']!r}")
    if summary["repeated_full_runs"] != list(RUN_IDS):
        raise RuntimeError(f"repeated_full_runs mismatch: {summary['repeated_full_runs']!r}")
    if (
        not isinstance(summary["cargo_lock_sha256"], str)
        or not re.fullmatch(r"[0-9a-f]{64}", summary["cargo_lock_sha256"])
    ):
        raise RuntimeError("invalid cargo_lock_sha256 format in perf_summary.json")
    if summary["cargo_lock_sha256"] != expected_lock_sha:
        raise RuntimeError(
            f"cargo_lock_sha256 mismatch in perf_summary.json: "
            f"recorded {summary['cargo_lock_sha256']} != live Cargo.lock {expected_lock_sha}"
        )

    run_el = summary["run_elapsed_seconds"]
    if not isinstance(run_el, dict) or set(run_el.keys()) != set(RUN_IDS):
        raise RuntimeError("run_elapsed_seconds keys mismatch")
    sum_runs = 0.0
    warmup_floor_s = STD_WARMUP_SECONDS * float(len(expected_benchmarks))
    for r in RUN_IDS:
        el_s = _validate_finite_num(run_el[r], f"run_elapsed_seconds.{r}")
        min_run_floor_s = run_sample_secs[r] + warmup_floor_s
        max_run_ceil_s = min(RUN_SUBPROCESS_TIMEOUT_S, 4.0 * min_run_floor_s + 60.0)
        if el_s + 0.05 < min_run_floor_s:
            raise RuntimeError(
                f"implausible run_elapsed_seconds.{r} ({el_s:.2f}s) < "
                f"sample+warmup floor ({min_run_floor_s:.2f}s)"
            )
        if el_s > max_run_ceil_s + 0.05:
            raise RuntimeError(
                f"implausible run_elapsed_seconds.{r} ({el_s:.2f}s) > "
                f"runner timeout/plausibility ceiling ({max_run_ceil_s:.2f}s)"
            )
        sum_runs += el_s
    tot_el = _validate_finite_num(summary["total_elapsed_seconds"], "total_elapsed_seconds")
    if tot_el + 0.10 < sum_runs:
        raise RuntimeError(f"total_elapsed_seconds ({tot_el:.2f}s) < sum of Criterion runs ({sum_runs:.2f}s)")
    if tot_el > sum_runs + 600.0:
        raise RuntimeError(
            f"implausible total_elapsed_seconds ({tot_el:.2f}s) > sum of Criterion runs + 600s ({sum_runs + 600.0:.2f}s)"
        )

    if not is_concurrency_supplement:
        assert runtime_fp is not None and binary_fp is not None
        _assert_json_type_strict_equal(summary["runtime_footprint"], runtime_fp, "runtime_footprint")
        _assert_json_type_strict_equal(
            summary["binary_and_c_abi_footprint"], binary_fp, "binary_and_c_abi_footprint"
        )
    _assert_json_type_strict_equal(
        summary["benchmarks"], expected_agg, "benchmarks", float_rel_tol=1e-9, float_abs_tol=1e-6
    )

    print(
        f"Verified S7 campaign {campaign_dir.name} ({proto}): "
        f"3/3 full Criterion runs x {len(expected_benchmarks)} benchmarks "
        f"({3 * len(expected_benchmarks)} series) OK"
    )
    return summary


def run_standard_campaign(repo_root: Path, out_dir: Path) -> None:
    out_dir.mkdir(mode=0o700)
    (out_dir / "logs").mkdir()

    t_all0 = time.monotonic()
    lock_sha = hashlib.sha256((repo_root / "Cargo.lock").read_bytes()).hexdigest()

    # Pre-compile bench binary once before timing the 3 repeated measurement runs
    subprocess.run(
        ["cargo", "bench", "--locked", "-p", "clathrate-sys", "--bench", "rbg_vs_os", "--no-run"],
        cwd=repo_root,
        check=True,
    )

    run_elapsed: dict[str, float] = {}
    by_run: dict[str, dict[str, dict]] = {}
    for run_id in RUN_IDS:
        crit_home = out_dir / f"criterion_{run_id}"
        crit_home.mkdir(mode=0o700)
        log_path = out_dir / "logs" / f"{run_id}_stdout.txt"
        env = dict(os.environ, CRITERION_HOME=str(crit_home))
        t0 = time.monotonic()
        with log_path.open("xb") as lf:
            subprocess.run(
                [
                    "cargo",
                    "bench",
                    "--locked",
                    "-p",
                    "clathrate-sys",
                    "--bench",
                    "rbg_vs_os",
                    "--",
                    "--noplot",
                    "--color",
                    "never",
                    "--save-baseline",
                    run_id,
                ],
                cwd=repo_root,
                env=env,
                stdout=lf,
                stderr=subprocess.STDOUT,
                check=True,
                timeout=int(RUN_SUBPROCESS_TIMEOUT_S),
            )
        run_elapsed[run_id] = round(time.monotonic() - t0, 2)
        by_run[run_id], _ = parse_and_verify_criterion_tree(crit_home, run_id)

    runtime_fp, binary_fp = run_footprint_and_c_abi_measurements(repo_root, out_dir / "footprint")
    agg = compute_aggregated_benchmarks(by_run)
    total_elapsed = round(time.monotonic() - t_all0, 2)

    summary = {
        "protocol_version": "S7-v1.0",
        "cargo_lock_sha256": lock_sha,
        "benchmark_count": len(EXPECTED_BENCHMARKS),
        "repeated_full_runs": list(RUN_IDS),
        "quick_mode_used": False,
        "run_elapsed_seconds": run_elapsed,
        "total_elapsed_seconds": total_elapsed,
        "runtime_footprint": runtime_fp,
        "binary_and_c_abi_footprint": binary_fp,
        "benchmarks": agg,
    }
    with (out_dir / "perf_summary.json").open("x") as sf:
        sf.write(json.dumps(summary, indent=2) + "\n")

    verify_existing_campaign(out_dir, repo_root=repo_root)


def run_concurrency_default_reseed_campaign(repo_root: Path, out_dir: Path) -> None:
    out_dir.mkdir(mode=0o700)
    (out_dir / "logs").mkdir()

    t_all0 = time.monotonic()
    lock_sha = hashlib.sha256((repo_root / "Cargo.lock").read_bytes()).hexdigest()

    subprocess.run(
        ["cargo", "bench", "--locked", "-p", "clathrate-sys", "--bench", "rbg_vs_os", "--no-run"],
        cwd=repo_root,
        check=True,
    )

    run_elapsed: dict[str, float] = {}
    by_run: dict[str, dict[str, dict]] = {}
    filter_re = r"^(multithreaded_8t_ml_kem_64b|thread_scaling_persistent_64b)/"
    for run_id in RUN_IDS:
        crit_home = out_dir / f"criterion_{run_id}"
        crit_home.mkdir(mode=0o700)
        log_path = out_dir / "logs" / f"{run_id}_stdout.txt"
        env = dict(os.environ, CRITERION_HOME=str(crit_home))
        t0 = time.monotonic()
        with log_path.open("xb") as lf:
            subprocess.run(
                [
                    "cargo",
                    "bench",
                    "--locked",
                    "-p",
                    "clathrate-sys",
                    "--bench",
                    "rbg_vs_os",
                    "--",
                    filter_re,
                    "--noplot",
                    "--color",
                    "never",
                    "--save-baseline",
                    run_id,
                ],
                cwd=repo_root,
                env=env,
                stdout=lf,
                stderr=subprocess.STDOUT,
                check=True,
                timeout=int(RUN_SUBPROCESS_TIMEOUT_S),
            )
        run_elapsed[run_id] = round(time.monotonic() - t0, 2)
        by_run[run_id], _ = parse_and_verify_criterion_tree(
            crit_home, run_id, CONCURRENCY_BENCHMARKS
        )

    agg = compute_aggregated_benchmarks(by_run, CONCURRENCY_BENCHMARKS)
    total_elapsed = round(time.monotonic() - t_all0, 2)

    summary = {
        "protocol_version": "S7-concurrency-default-reseed-v1.0",
        "reseed_policy": "ClathrateRbgConfig::default() (64 MiB / 1048576 calls)",
        "cargo_lock_sha256": lock_sha,
        "benchmark_count": len(CONCURRENCY_BENCHMARKS),
        "repeated_full_runs": list(RUN_IDS),
        "quick_mode_used": False,
        "run_elapsed_seconds": run_elapsed,
        "total_elapsed_seconds": total_elapsed,
        "benchmarks": agg,
    }
    with (out_dir / "perf_summary.json").open("x") as sf:
        sf.write(json.dumps(summary, indent=2) + "\n")

    verify_existing_campaign(out_dir, repo_root=repo_root)


# ----------------------------------------------------------------------
# Automated Negative & Positive Verifier Regression Suite (--self-test)
# ----------------------------------------------------------------------


def _write_synth_criterion_bench(
    crit_home: Path,
    baseline_name: str,
    bench_id: str,
    ns_per_iter: float,
    n_samples: int,
    thrpt_bytes: int | None,
) -> None:
    parts = bench_id.split("/")
    group_id = parts[0]
    function_id = parts[1]
    value_str = parts[2] if len(parts) == 3 else None
    bmeta = {
        "group_id": group_id,
        "function_id": function_id,
        "value_str": value_str,
        "throughput": {"Bytes": thrpt_bytes} if thrpt_bytes is not None else None,
        "full_id": bench_id,
        "directory_name": bench_id,
        "title": bench_id,
    }
    iters = [float((k + 1) * 100) for k in range(n_samples)]
    times = [it * ns_per_iter * (1.0 + 0.001 * ((k % 5) - 2)) for k, it in enumerate(iters)]
    ratios = [t / i for i, t in zip(iters, times)]
    mean_v = statistics.fmean(ratios)
    med_v = statistics.median(ratios)
    std_v = statistics.stdev(ratios)
    slp_v = sum(i * t for i, t in zip(iters, times)) / sum(i * i for i in iters)

    def _stat_blk(pt: float, half: float, lo_floor: float = 0.0) -> dict:
        return {
            "confidence_interval": {
                "confidence_level": 0.95,
                "lower_bound": max(lo_floor, pt - half),
                "upper_bound": pt + half,
            },
            "point_estimate": pt,
            "standard_error": max(1e-9, half / 1.96),
        }

    est = {
        "mean": _stat_blk(mean_v, 0.5, 1e-9),
        "median": _stat_blk(med_v, 0.5, 1e-9),
        "std_dev": _stat_blk(std_v, 0.2, 0.0),
        "median_abs_dev": _stat_blk(std_v, 0.2, 0.0),
        "slope": _stat_blk(slp_v, 0.5, 1e-9),
    }
    sample = {"sampling_mode": "Linear", "iters": iters, "times": times}
    tukey = _criterion_tukey_fences(ratios)

    for sub_name in ("new", baseline_name):
        sub = crit_home / bench_id / sub_name
        sub.mkdir(parents=True, exist_ok=True)
        (sub / "benchmark.json").write_text(json.dumps(bmeta))
        (sub / "sample.json").write_text(json.dumps(sample))
        (sub / "estimates.json").write_text(json.dumps(est))
        (sub / "tukey.json").write_text(json.dumps(tukey))


def _populate_synth_s7_campaign(root: Path, lock_sha: str) -> None:
    (root / "logs").mkdir(parents=True)
    (root / "footprint").mkdir()

    by_run: dict[str, dict[str, dict]] = {}
    for r_idx, run_id in enumerate(RUN_IDS):
        ch = root / f"criterion_{run_id}"
        ch.mkdir()
        log_lines: list[str] = []
        for b_idx, (bench_id, (nsamp, tbytes)) in enumerate(sorted(EXPECTED_BENCHMARKS.items())):
            ns = 1_500.0 + float(b_idx) + float(r_idx) * 1.5
            _write_synth_criterion_bench(ch, run_id, bench_id, ns, nsamp, tbytes)
            tot_it = sum((k + 1) * 100 for k in range(nsamp))
            log_lines.append(f"Benchmarking {bench_id}")
            log_lines.append(f"Benchmarking {bench_id}: Warming up for 500.00 ms")
            log_lines.append(
                f"Benchmarking {bench_id}: Collecting {nsamp} samples in estimated 1.5000 s ({tot_it} iterations)"
            )
            log_lines.append(f"Benchmarking {bench_id}: Analyzing")
            log_lines.append(f"{bench_id}")
            log_lines.append(f"                        time:   [{ns - 0.5:.4f} ns {ns:.4f} ns {ns + 0.5:.4f} ns]")
            if tbytes is not None:
                mib_s = _throughput_mib_s(tbytes, ns)
                log_lines.append(
                    f"                        thrpt:  [{mib_s - 0.1:.4f} MiB/s {mib_s:.4f} MiB/s {mib_s + 0.1:.4f} MiB/s]"
                )
        by_run[run_id], _ = parse_and_verify_criterion_tree(ch, run_id)
        (root / "logs" / f"{run_id}_stdout.txt").write_text("\n".join(log_lines) + "\n")

    runtime_fp = {
        "arch": "aarch64",
        "os": "macos",
        "jitter_available": True,
        "hw_rng_available": False,
        "jitter_scratch_heap_bytes_per_instance": 4096,
        "global_pool_shards": 4,
        "vault_256_protection": {
            "page_size": 16384,
            "allocated_bytes": 16384,
            "memory_locked": True,
            "wipe_on_fork": False,
            "excluded_from_dumps": False,
        },
        "vault_512_protection": {
            "page_size": 16384,
            "allocated_bytes": 16384,
            "memory_locked": True,
            "wipe_on_fork": False,
            "excluded_from_dumps": False,
        },
        "multi_32_live_vaults": {
            "instances": 32,
            "total_page_allocated_bytes": 32 * 16384,
            "locked_instances": 32,
        },
        "type_layouts": {
            t: {"size_bytes": 0 if t.endswith("_zst") else 128, "align_bytes": 1 if t.endswith("_zst") else 8}
            for t in sorted(EXPECTED_LAYOUT_TYPES)
        },
    }
    (root / "footprint/runtime_struct_vault_footprint.json").write_text(json.dumps(runtime_fp, indent=2) + "\n")

    binary_fp = {
        "core_no_std_rlib_and_objects": {
            "release_opt3": {"rlib_bytes": 50000, "object_files_bytes": 24000, "text_section_bytes": 12000, "rodata_const_bytes": 600},
            "release_optz_panic_abort": {"rlib_bytes": 40000, "object_files_bytes": 18000, "text_section_bytes": 9000, "rodata_const_bytes": 600},
        },
        "ffi_release_default": {
            "staticlib_bytes": 3000000,
            "dylib_bytes": 524288,
            "dylib_stripped_bytes": 400000,
            "dylib_text_section_bytes": 278440,
            "dylib_rodata_const_bytes": 12224,
            "dylib_data_segments_bytes": 32768,
        },
        "ffi_release_minsize_lto": {
            "staticlib_bytes": 900000,
            "dylib_bytes": 200000,
            "dylib_stripped_bytes": 200000,
            "dylib_text_section_bytes": 90000,
            "dylib_rodata_const_bytes": 6000,
            "dylib_data_segments_bytes": 32768,
        },
        "c11_dead_stripped_consumers": {
            "empty_main": {"unstripped_bytes": 33000, "stripped_bytes": 33000, "stripped_delta_vs_empty_bytes": 0, "text_section_bytes": 500, "text_delta_vs_empty_bytes": 0},
            "global_fill_only": {"unstripped_bytes": 350000, "stripped_bytes": 290000, "stripped_delta_vs_empty_bytes": 257000, "text_section_bytes": 210000, "text_delta_vs_empty_bytes": 209500},
            "full_handles_256_and_512": {"unstripped_bytes": 390000, "stripped_bytes": 320000, "stripped_delta_vs_empty_bytes": 287000, "text_section_bytes": 240000, "text_delta_vs_empty_bytes": 239500},
        },
        "mach_rss_64_live_handles_trials": [
            {"rss_before_bytes": 1800000, "rss_after_bytes": 3200000, "delta_bytes_64_handles": 1400000, "per_handle_rss_bytes": 21875}
            for _ in range(C_ABI_TRIALS)
        ],
        "c11_abi_call_latency_ns": {
            op: {"iterations_per_trial": C_ABI_ITERS, "trials_ns": [330.0, 331.0, 332.0], "median_ns": 331.0, "min_ns": 330.0, "max_ns": 332.0}
            for op in (
                "clathrate_fill_32b",
                "clathrate_fill_64b",
                "clathrate_generate_handle256_64b",
                "clathrate_generate_handle512_64b",
                "clathrate_oqs_randombytes_64b",
            )
        },
    }
    (root / "footprint/binary_and_c_abi_footprint.json").write_text(json.dumps(binary_fp, indent=2) + "\n")

    summary = {
        "protocol_version": "S7-v1.0",
        "cargo_lock_sha256": lock_sha,
        "benchmark_count": len(EXPECTED_BENCHMARKS),
        "repeated_full_runs": list(RUN_IDS),
        "quick_mode_used": False,
        "run_elapsed_seconds": {"s7_run1": 100.0, "s7_run2": 101.0, "s7_run3": 102.0},
        "total_elapsed_seconds": 320.0,
        "runtime_footprint": runtime_fp,
        "binary_and_c_abi_footprint": binary_fp,
        "benchmarks": compute_aggregated_benchmarks(by_run),
    }
    (root / "perf_summary.json").write_text(json.dumps(summary, indent=2) + "\n")


def _expect_raises(fn, substr: str) -> None:
    try:
        fn()
    except RuntimeError as exc:
        if substr not in str(exc):
            raise RuntimeError(f"expected error containing {substr!r}, got: {exc}") from exc
        return
    raise RuntimeError(f"expected RuntimeError({substr!r}), but call succeeded")


def run_self_tests() -> None:
    if len(EXPECTED_BENCHMARKS) != 96:
        raise RuntimeError(f"expected 96 registered benchmarks, got {len(EXPECTED_BENCHMARKS)}")
    if len(CONCURRENCY_BENCHMARKS) != 23:
        raise RuntimeError(f"expected 23 concurrency benchmarks, got {len(CONCURRENCY_BENCHMARKS)}")

    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        synth_repo = base / "synth_repo"
        synth_repo.mkdir()
        lock_bytes = b"# synthetic Cargo.lock for S7 self-test\nversion = 4\n"
        (synth_repo / "Cargo.lock").write_bytes(lock_bytes)
        lock_sha = hashlib.sha256(lock_bytes).hexdigest()

        ok_dir = base / "ok"
        _populate_synth_s7_campaign(ok_dir, lock_sha)
        verify_existing_campaign(ok_dir, repo_root=synth_repo)

        # 1. Spoofed 2-sample `--quick` run must be rejected fail-closed
        quick_spoof = base / "quick_spoof"
        shutil.copytree(ok_dir, quick_spoof)
        _write_synth_criterion_bench(
            quick_spoof / "criterion_s7_run2",
            "s7_run2",
            "typed_rng_helpers/GlobalClathrateRng_u64",
            320.0,
            2,
            None,
        )
        _expect_raises(lambda: verify_existing_campaign(quick_spoof, repo_root=synth_repo), "--quick spoofing")

        # 2. Missing 1 of 96 benchmarks must be rejected
        miss_b = base / "miss_b"
        shutil.copytree(ok_dir, miss_b)
        shutil.rmtree(miss_b / "criterion_s7_run3/primitive_sponges_64k/Shake512_squeeze_64k")
        _expect_raises(
            lambda: verify_existing_campaign(miss_b, repo_root=synth_repo),
            "Criterion file inventory mismatch",
        )

        # 3. Orphan file in Criterion tree must be rejected
        orphan = base / "orphan"
        shutil.copytree(ok_dir, orphan)
        (orphan / "criterion_s7_run1/extra.json").write_text("{}")
        _expect_raises(
            lambda: verify_existing_campaign(orphan, repo_root=synth_repo),
            "Criterion file inventory mismatch",
        )

        # 4. `new/` vs `<baseline>/` divergence must be rejected
        new_div = base / "new_div"
        shutil.copytree(ok_dir, new_div)
        nf = new_div / "criterion_s7_run1/typed_rng_helpers/GlobalClathrateRng_u64/new/tukey.json"
        nf.write_text("[1,2,3,4]")
        _expect_raises(
            lambda: verify_existing_campaign(new_div, repo_root=synth_repo),
            "new/ vs s7_run1/ mismatch",
        )

        # 5. Forged `estimates.json` disagreeing with `sample.json` must be rejected
        forged_est = base / "forged_est"
        shutil.copytree(ok_dir, forged_est)
        for sub in ("new", "s7_run1"):
            ef = forged_est / f"criterion_s7_run1/typed_rng_helpers/GlobalClathrateRng_u64/{sub}/estimates.json"
            ed = json.loads(ef.read_text())
            ed["slope"]["point_estimate"] = 100.0
            ed["slope"]["confidence_interval"]["lower_bound"] = 99.0
            ed["slope"]["confidence_interval"]["upper_bound"] = 101.0
            ef.write_text(json.dumps(ed))
        _expect_raises(
            lambda: verify_existing_campaign(forged_est, repo_root=synth_repo),
            "forged/mismatched OLS slope",
        )

        # 6. Inverted 95% CI bounds must be rejected
        inv_ci = base / "inv_ci"
        shutil.copytree(ok_dir, inv_ci)
        for sub in ("new", "s7_run1"):
            ef = inv_ci / f"criterion_s7_run1/typed_rng_helpers/GlobalClathrateRng_u64/{sub}/estimates.json"
            ed = json.loads(ef.read_text())
            ed["mean"]["confidence_interval"]["lower_bound"] = 9999.0
            ef.write_text(json.dumps(ed))
        _expect_raises(
            lambda: verify_existing_campaign(inv_ci, repo_root=synth_repo),
            "inverted CI bounds",
        )

        # 7. Type-strict `bool` vs `int` substitution (`quick_mode_used = 0` or `memory_locked = 1`)
        bool_int = base / "bool_int"
        shutil.copytree(ok_dir, bool_int)
        sd = json.loads((bool_int / "perf_summary.json").read_text())
        sd["quick_mode_used"] = 0
        (bool_int / "perf_summary.json").write_text(json.dumps(sd))
        _expect_raises(
            lambda: verify_existing_campaign(bool_int, repo_root=synth_repo),
            "quick_mode_used must be strictly False",
        )

        bool_fp = base / "bool_fp"
        shutil.copytree(ok_dir, bool_fp)
        sd = json.loads((bool_fp / "perf_summary.json").read_text())
        sd["runtime_footprint"]["vault_256_protection"]["memory_locked"] = 1
        (bool_fp / "perf_summary.json").write_text(json.dumps(sd))
        _expect_raises(
            lambda: verify_existing_campaign(bool_fp, repo_root=synth_repo),
            "strict boolean/type mismatch",
        )

        # 8. Tampered 3-run median or throughput in `perf_summary.json` must be rejected
        tamp_med = base / "tamp_med"
        shutil.copytree(ok_dir, tamp_med)
        sd = json.loads((tamp_med / "perf_summary.json").read_text())
        sd["benchmarks"]["pqc_seed_and_bulk_generation/ClathrateRbg256_vaulted/64"]["median_of_runs_ns"] = 123.0
        (tamp_med / "perf_summary.json").write_text(json.dumps(sd))
        _expect_raises(
            lambda: verify_existing_campaign(tamp_med, repo_root=synth_repo),
            "float value mismatch",
        )

        # 9. Inconsistent total_elapsed_seconds < sum(run_elapsed_seconds) must be rejected
        bad_time = base / "bad_time"
        shutil.copytree(ok_dir, bad_time)
        sd = json.loads((bad_time / "perf_summary.json").read_text())
        sd["total_elapsed_seconds"] = 5.0
        (bad_time / "perf_summary.json").write_text(json.dumps(sd))
        _expect_raises(
            lambda: verify_existing_campaign(bad_time, repo_root=synth_repo),
            "total_elapsed_seconds",
        )

        # 10. Empty stdout log must be rejected
        bad_log = base / "bad_log"
        shutil.copytree(ok_dir, bad_log)
        (bad_log / "logs/s7_run2_stdout.txt").write_text("")
        _expect_raises(
            lambda: verify_existing_campaign(bad_log, repo_root=synth_repo),
            "truncated/incomplete Criterion stdout log",
        )

        # 11. S7-V1a: Forged `cargo_lock_sha256 = "0"*64` disagreeing with live Cargo.lock
        bad_lock = base / "bad_lock"
        shutil.copytree(ok_dir, bad_lock)
        sd = json.loads((bad_lock / "perf_summary.json").read_text())
        sd["cargo_lock_sha256"] = "0" * 64
        (bad_lock / "perf_summary.json").write_text(json.dumps(sd))
        _expect_raises(
            lambda: verify_existing_campaign(bad_lock, repo_root=synth_repo),
            "cargo_lock_sha256 mismatch",
        )

        # 12. S7-V1b: Tail-truncated stdout log keeping only final 1,500 chars must be rejected
        tail_log = base / "tail_log"
        shutil.copytree(ok_dir, tail_log)
        lp = tail_log / "logs/s7_run1_stdout.txt"
        lp.write_text(lp.read_text()[-1_500:])
        _expect_raises(
            lambda: verify_existing_campaign(tail_log, repo_root=synth_repo),
            "truncated/incomplete Criterion stdout log",
        )

        # 13. S7-V1c: Implausible per-run elapsed time (`s7_run1 = 0.01s < sample.json duration`)
        low_run_time = base / "low_run_time"
        shutil.copytree(ok_dir, low_run_time)
        sd = json.loads((low_run_time / "perf_summary.json").read_text())
        sd["run_elapsed_seconds"]["s7_run1"] = 0.01
        (low_run_time / "perf_summary.json").write_text(json.dumps(sd))
        _expect_raises(
            lambda: verify_existing_campaign(low_run_time, repo_root=synth_repo),
            "implausible run_elapsed_seconds.s7_run1",
        )

        # 14. S7-V1d: Tampered `slope.confidence_interval.confidence_level = 0.5` in Linear series
        bad_slp_cl = base / "bad_slp_cl"
        shutil.copytree(ok_dir, bad_slp_cl)
        for sub in ("new", "s7_run1"):
            ef = bad_slp_cl / f"criterion_s7_run1/typed_rng_helpers/GlobalClathrateRng_u64/{sub}/estimates.json"
            ed = json.loads(ef.read_text())
            ed["slope"]["confidence_interval"]["confidence_level"] = 0.5
            ef.write_text(json.dumps(ed))
        _expect_raises(
            lambda: verify_existing_campaign(bad_slp_cl, repo_root=synth_repo),
            "unexpected confidence_level 0.5",
        )

        # 15. S7-V2a: Co-tampered `per_handle_rss_bytes = 1` in both footprint JSON & perf_summary.json
        bad_rss = base / "bad_rss"
        shutil.copytree(ok_dir, bad_rss)
        bf_p = bad_rss / "footprint/binary_and_c_abi_footprint.json"
        bfd = json.loads(bf_p.read_text())
        bfd["mach_rss_64_live_handles_trials"][0]["per_handle_rss_bytes"] = 1
        bf_p.write_text(json.dumps(bfd))
        sd = json.loads((bad_rss / "perf_summary.json").read_text())
        sd["binary_and_c_abi_footprint"] = bfd
        (bad_rss / "perf_summary.json").write_text(json.dumps(sd))
        _expect_raises(
            lambda: verify_existing_campaign(bad_rss, repo_root=synth_repo),
            "inconsistent per_handle_rss_bytes",
        )

        # 16. S7-V2b: Co-tampered `locked_instances = 999` (> 32) in both runtime JSON & perf_summary.json
        bad_lck = base / "bad_lck"
        shutil.copytree(ok_dir, bad_lck)
        rf_p = bad_lck / "footprint/runtime_struct_vault_footprint.json"
        rfd = json.loads(rf_p.read_text())
        rfd["multi_32_live_vaults"]["locked_instances"] = 999
        rf_p.write_text(json.dumps(rfd))
        sd = json.loads((bad_lck / "perf_summary.json").read_text())
        sd["runtime_footprint"] = rfd
        (bad_lck / "perf_summary.json").write_text(json.dumps(sd))
        _expect_raises(
            lambda: verify_existing_campaign(bad_lck, repo_root=synth_repo),
            "invalid locked_instances count",
        )

        # 17. S7-V2c: Co-tampered `iterations_per_trial = 1` and `min_ns = 999999`
        bad_iters = base / "bad_iters"
        shutil.copytree(ok_dir, bad_iters)
        bf_p = bad_iters / "footprint/binary_and_c_abi_footprint.json"
        bfd = json.loads(bf_p.read_text())
        bfd["c11_abi_call_latency_ns"]["clathrate_fill_32b"]["iterations_per_trial"] = 1
        bf_p.write_text(json.dumps(bfd))
        sd = json.loads((bad_iters / "perf_summary.json").read_text())
        sd["binary_and_c_abi_footprint"] = bfd
        (bad_iters / "perf_summary.json").write_text(json.dumps(sd))
        _expect_raises(
            lambda: verify_existing_campaign(bad_iters, repo_root=synth_repo),
            "unexpected iterations_per_trial",
        )

        bad_minmax = base / "bad_minmax"
        shutil.copytree(ok_dir, bad_minmax)
        bf_p = bad_minmax / "footprint/binary_and_c_abi_footprint.json"
        bfd = json.loads(bf_p.read_text())
        bfd["c11_abi_call_latency_ns"]["clathrate_fill_32b"]["min_ns"] = 999999.0
        bf_p.write_text(json.dumps(bfd))
        sd = json.loads((bad_minmax / "perf_summary.json").read_text())
        sd["binary_and_c_abi_footprint"] = bfd
        (bad_minmax / "perf_summary.json").write_text(json.dumps(sd))
        _expect_raises(
            lambda: verify_existing_campaign(bad_minmax, repo_root=synth_repo),
            "inverted min/median/max",
        )

        # 18. S7-V2d: Co-tampered C11 consumer `stripped_delta_vs_empty_bytes = 999`
        bad_cdelta = base / "bad_cdelta"
        shutil.copytree(ok_dir, bad_cdelta)
        bf_p = bad_cdelta / "footprint/binary_and_c_abi_footprint.json"
        bfd = json.loads(bf_p.read_text())
        bfd["c11_dead_stripped_consumers"]["global_fill_only"]["stripped_delta_vs_empty_bytes"] = 999
        bf_p.write_text(json.dumps(bfd))
        sd = json.loads((bad_cdelta / "perf_summary.json").read_text())
        sd["binary_and_c_abi_footprint"] = bfd
        (bad_cdelta / "perf_summary.json").write_text(json.dumps(sd))
        _expect_raises(
            lambda: verify_existing_campaign(bad_cdelta, repo_root=synth_repo),
            "inconsistent stripped_delta_vs_empty_bytes",
        )

        # 19. S7-R1: Stdout log stripped down to only `: Analyzing` lines must be rejected
        only_analyzing = base / "only_analyzing"
        shutil.copytree(ok_dir, only_analyzing)
        lp = only_analyzing / "logs/s7_run1_stdout.txt"
        lp.write_text(
            "\n".join(x for x in lp.read_text().splitlines() if x.endswith(": Analyzing")) + "\n"
        )
        _expect_raises(
            lambda: verify_existing_campaign(only_analyzing, repo_root=synth_repo),
            "truncated/incomplete Criterion stdout block",
        )

        # 20. S7-R2: Fabricated 2,000 s per-run elapsed time exceeding 1,800 s timeout ceiling
        high_run_time = base / "high_run_time"
        shutil.copytree(ok_dir, high_run_time)
        sd = json.loads((high_run_time / "perf_summary.json").read_text())
        sd["run_elapsed_seconds"]["s7_run1"] = 2_000.0
        sd["total_elapsed_seconds"] = 2_210.0
        (high_run_time / "perf_summary.json").write_text(json.dumps(sd))
        _expect_raises(
            lambda: verify_existing_campaign(high_run_time, repo_root=synth_repo),
            "runner timeout/plausibility ceiling",
        )

        # 21. S7-R3: Co-tampered invalid or forged `tukey.json` in both `new/` and `<baseline>/`
        bad_tukey_json = base / "bad_tukey_json"
        shutil.copytree(ok_dir, bad_tukey_json)
        for sub in ("new", "s7_run1"):
            tf = bad_tukey_json / f"criterion_s7_run1/typed_rng_helpers/GlobalClathrateRng_u64/{sub}/tukey.json"
            tf.write_text("not JSON")
        _expect_raises(
            lambda: verify_existing_campaign(bad_tukey_json, repo_root=synth_repo),
            "malformed JSON",
        )

        forged_tukey = base / "forged_tukey"
        shutil.copytree(ok_dir, forged_tukey)
        for sub in ("new", "s7_run1"):
            tf = forged_tukey / f"criterion_s7_run1/typed_rng_helpers/GlobalClathrateRng_u64/{sub}/tukey.json"
            tf.write_text("[0.0, 0.0, 999999.0, 999999.0]")
        _expect_raises(
            lambda: verify_existing_campaign(forged_tukey, repo_root=synth_repo),
            "forged/mismatched tukey.json fence",
        )

    print("S7 perf runner self-test passed: 96-bench spec + 24 negative/positive verifier regressions OK")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output_dir", nargs="?", type=Path, help="fresh campaign directory (or existing with --verify-existing)")
    parser.add_argument("--verify-existing", action="store_true", help="audit an existing S7 campaign directory")
    parser.add_argument(
        "--concurrency-default-reseed",
        action="store_true",
        help="execute 3 full Criterion runs of multithreaded_8t_ml_kem_64b and thread_scaling_persistent_64b with ClathrateRbgConfig::default()",
    )
    parser.add_argument("--self-test", action="store_true", help="run automated negative/positive verifier regressions")
    args = parser.parse_args()

    if args.self_test:
        run_self_tests()
        return

    if args.output_dir is None:
        parser.error("output_dir is required unless --self-test is specified")

    repo_root = Path(__file__).resolve().parent.parent
    if args.verify_existing:
        verify_existing_campaign(args.output_dir.resolve(), repo_root=repo_root)
    elif args.concurrency_default_reseed:
        run_concurrency_default_reseed_campaign(repo_root, args.output_dir.resolve())
    else:
        run_standard_campaign(repo_root, args.output_dir.resolve())


if __name__ == "__main__":
    main()
