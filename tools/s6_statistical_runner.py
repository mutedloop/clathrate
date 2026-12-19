# SPDX-FileCopyrightText: 2026 mutedloop
# SPDX-License-Identifier: Apache-2.0

"""Execute or replay the Sprint 6 (S6) statistical regression battery (Python 3.10+).

Pre-registered protocol `S6-v2.0` (`PREDEFINED_PROTOCOL_V2.json`):
  - PractRand 0.94 (`RNG_test stdin64 -tlmin 1M -tlmax <size> -multithreaded`)
  - TestU01 1.2.3 (`SmallCrush`, `Rabbit` 2^25 bits, `Alphabit` 2^26 bits via `testu01_stdin_runner`)
  - NIST SP 800-22 rev1a (`sts-2.1.2` `sts_assess`: m = 100 x n = 1,000,000 bits, alpha = 0.01)

Also supports:
  - `--verify-existing [--protocol {v2,v1}] [--enforce-budget]`: complete 43-run + follow-up inventory,
    FIFO/file prefix, NIST STS 12.5 MB SHA-256, structural, and numerical threshold audit.
  - `--self-test [--emitter-bin <path>]`: automated KDF/SHAKE256 + negative/positive verifier regressions.
  - `--extended {crush,bigcrush,practrand-256g,sts-1000}`: scheduled deferred soak batteries.

Evaluates `xdrbg256` (`SHAKE256`) and `xdrbg512` (`SHAKE512`, non-FIPS) independently using
exclusively deterministic public ASCII test seeds (`clathrate-core` `statistical_regression_streams`).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import math
import os
import re
import shutil
import struct
import subprocess
import tempfile
import time
from pathlib import Path


PRIMARY_BUDGET_SECONDS: float = 660.0
TOTAL_BUDGET_SECONDS: float = 960.0

STREAMS_PER_VARIANT: list[tuple[str, str, str]] = [
    ("bulk_rep0", "bulk_4096", "rep0"),
    ("bulk_rep1", "bulk_4096", "rep1"),
    ("bulk_rep2", "bulk_4096", "rep2"),
    ("boundary_alpha_reseed_rep0", "boundary_alpha_reseed", "rep0"),
]

STS_STREAMS_PER_VARIANT: list[tuple[str, str, str]] = [
    ("bulk_rep0", "bulk_4096", "rep0"),
    ("bulk_rep1", "bulk_4096", "rep1"),
    ("boundary_alpha_reseed_rep0", "boundary_alpha_reseed", "rep0"),
]

FOLLOWUP_REPS: tuple[str, str] = ("followup_rep3", "followup_rep4")

TESTU01_TITLES: dict[str, str] = {
    "smallcrush": "SmallCrush",
    "crush": "Crush",
    "bigcrush": "BigCrush",
    "rabbit": "Rabbit",
    "alphabit": "Alphabit",
}

MIN_WORDS_BY_BATTERY: dict[str, int] = {
    "smallcrush": 200_000_000,
    "rabbit": 20_000_000,
    "alphabit": 2_000_000,
    "crush": 30_000_000_000,
    "bigcrush": 200_000_000_000,
}

EXPECTED_BITS_BY_BATTERY: dict[str, int] = {
    "rabbit": 33_554_432,
    "alphabit": 67_108_864,
}

EXPECTED_TESTU01_SUBTEST_NAMES: dict[str, list[str]] = {
    "smallcrush": [
        "BirthdaySpacings",
        "Collision",
        "Gap",
        "SimpPoker",
        "CouponCollector",
        "MaxOft",
        "MaxOft AD",
        "WeightDistrib",
        "MatrixRank",
        "HammingIndep",
        "RandomWalk1 H",
        "RandomWalk1 M",
        "RandomWalk1 J",
        "RandomWalk1 R",
        "RandomWalk1 C",
    ],
    "rabbit": [
        "MultinomialBitsOver",
        "ClosePairsBitMatch, t = 2",
        "ClosePairsBitMatch, t = 4",
        "AppearanceSpacings",
        "LinearComp",
        "LinearComp",
        "LempelZiv",
        "Fourier1",
        "Fourier3",
        "LongestHeadRun",
        "PeriodsInStrings",
        "HammingWeight",
        "HammingCorr, L = 32",
        "HammingCorr, L = 64",
        "HammingCorr, L = 128",
        "HammingIndep, L = 16",
        "HammingIndep, L = 32",
        "HammingIndep, L = 64",
        "AutoCor",
        "AutoCor",
        "Run of bits",
        "Run of bits",
        "MatrixRank, 32 x 32",
        "MatrixRank, 320 x 320",
        "RandomWalk1 H",
        "RandomWalk1 M",
        "RandomWalk1 J",
        "RandomWalk1 R",
        "RandomWalk1 C",
        "RandomWalk1 H (L = 1024)",
        "RandomWalk1 M (L = 1024)",
        "RandomWalk1 J (L = 1024)",
        "RandomWalk1 R (L = 1024)",
        "RandomWalk1 C (L = 1024)",
        "RandomWalk1 H (L = 10016)",
        "RandomWalk1 M (L = 10016)",
        "RandomWalk1 J (L = 10016)",
        "RandomWalk1 R (L = 10016)",
        "RandomWalk1 C (L = 10016)",
    ],
    "alphabit": [
        "MultinomialBitsOver, L = 2",
        "MultinomialBitsOver, L = 4",
        "MultinomialBitsOver, L = 8",
        "MultinomialBitsOver, L = 16",
        "HammingIndep, L = 16",
        "HammingIndep, L = 32",
        "HammingCorr, L = 32",
        "RandomWalk1 H (L = 64)",
        "RandomWalk1 M (L = 64)",
        "RandomWalk1 J (L = 64)",
        "RandomWalk1 R (L = 64)",
        "RandomWalk1 C (L = 64)",
        "RandomWalk1 H (L = 320)",
        "RandomWalk1 M (L = 320)",
        "RandomWalk1 J (L = 320)",
        "RandomWalk1 R (L = 320)",
        "RandomWalk1 C (L = 320)",
    ],
}

EXPECTED_STS_FAMILIES: list[str] = (
    ["Frequency", "BlockFrequency"]
    + ["CumulativeSums"] * 2
    + ["Runs", "LongestRun", "Rank", "FFT"]
    + ["NonOverlappingTemplate"] * 148
    + ["OverlappingTemplate", "Universal", "ApproximateEntropy"]
    + ["RandomExcursions"] * 8
    + ["RandomExcursionsVariant"] * 18
    + ["Serial"] * 2
    + ["LinearComplexity"]
)


def derive_public_seed_py(protocol: str, label: str, epoch: int, nbytes: int) -> bytes:
    """Reference implementation of the exact S6 public-seed KDF in Python stdlib."""
    if protocol == "v2":
        domain = b"CLATHRATE-S6-KDF-v2:"
    elif protocol == "v1":
        domain = b"CLATHRATE-S6-KDF-v1:"
    else:
        raise ValueError(f"unsupported seed protocol: {protocol!r}")
    lbl_b = label.encode("ascii")
    out = bytearray()
    idx = 0
    while len(out) < nbytes:
        h = hashlib.sha3_512()
        h.update(domain)
        h.update(struct.pack("<Q", len(lbl_b)))
        h.update(lbl_b)
        h.update(struct.pack("<Q", epoch))
        h.update(struct.pack("<I", idx))
        out.extend(h.digest())
        idx += 1
    return bytes(out[:nbytes])


def canonical_seed_label_py(protocol: str, variant: str, mode: str, rep: str) -> str:
    prefix = "CLATHRATE-S6-PUBLIC-SEED-v2" if protocol == "v2" else "CLATHRATE-S6-PUBLIC-SEED-v1"
    return f"{prefix}:{variant}:{mode}:{rep}"


def igamc_half9(x: float) -> float:
    """Exact analytic regularized upper incomplete gamma Q(9/2, x) for 9-dof chi-square."""
    if x <= 0.0:
        return 1.0
    s = math.sqrt(x)
    poly = 2.0 + x * ((4.0 / 3.0) + x * ((8.0 / 15.0) + x * (16.0 / 105.0)))
    val = math.erfc(s) + math.exp(-x) * (s / math.sqrt(math.pi)) * poly
    return max(0.0, min(1.0, val))


def resolve_emitter_binary(repo_root: Path) -> Path:
    cmd = [
        "cargo",
        "test",
        "--locked",
        "--release",
        "-p",
        "clathrate-core",
        "--test",
        "statistical_regression_streams",
        "--no-run",
        "--message-format=json",
    ]
    out = subprocess.check_output(cmd, cwd=repo_root, text=True)
    for line in out.splitlines():
        msg = json.loads(line)
        exe = msg.get("executable")
        if exe and msg.get("target", {}).get("name") == "statistical_regression_streams":
            return Path(exe)
    raise RuntimeError("failed to locate release statistical_regression_streams executable")


def emit_file(
    emitter_bin: Path,
    variant: str,
    mode: str,
    rep: str,
    nbytes: int,
    dest: Path,
    *,
    protocol: str = "v2",
) -> str:
    env = {k: v for k, v in os.environ.items() if not k.startswith("CLATHRATE_S6_")}
    env.update(
        CLATHRATE_S6_EMIT_STREAM="1",
        CLATHRATE_S6_PROTOCOL=protocol,
        CLATHRATE_S6_VARIANT=variant,
        CLATHRATE_S6_MODE=mode,
        CLATHRATE_S6_REP=rep,
        CLATHRATE_S6_BYTES=str(nbytes),
        CLATHRATE_S6_ALLOW_EPIPE="0",
        CLATHRATE_S6_OUT_FILE=str(dest),
    )
    res = subprocess.run(
        [str(emitter_bin), "--exact", "s6_reproducible_stream_emitter"],
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
    )
    if res.returncode != 0:
        raise RuntimeError(f"emitter file write failed ({res.returncode}): {res.stdout}\n{res.stderr}")
    data = dest.read_bytes()
    if len(data) != nbytes:
        raise RuntimeError(f"expected {nbytes} bytes in {dest}, got {len(data)}")
    return hashlib.sha256(data).hexdigest()


def verify_kdf_and_xdrbg256_prefix_against_emitter(emitter_bin: Path, protocol: str = "v2") -> None:
    """Cross-verify registered KDF + ToSC 2024 XDRBG-256 (OpenSSL SHAKE256) against Rust emitter."""
    label = canonical_seed_label_py(protocol, "xdrbg256", "bulk_4096", "rep0")
    seed_48 = derive_public_seed_py(protocol, label, 0, 48)
    pers = b"clathrate-s6-xdrbg256-bulk"
    v0 = hashlib.shake_256(seed_48 + pers + bytes([85 * 0 + len(pers)])).digest(64)
    first_squeeze = hashlib.shake_256(v0 + bytes([85 * 2 + 0])).digest(64 + 344)
    expected_chunk0 = first_squeeze[64:408]

    with tempfile.TemporaryDirectory() as td:
        f_out = Path(td) / "kdf_check.bin"
        emit_file(emitter_bin, "xdrbg256", "bulk_4096", "rep0", 344, f_out, protocol=protocol)
        actual = f_out.read_bytes()
    if actual != expected_chunk0:
        raise RuntimeError(
            f"KDF / XDRBG-256 mismatch for protocol={protocol}: "
            f"expected {expected_chunk0[:16].hex()}, got {actual[:16].hex()}"
        )


def verify_fifo_matches_file_prefixes(emitter_bin: Path, *, protocol: str = "v2") -> dict[str, str]:
    """Verify zero libtest banner bytes leak over FIFO and record 64 KiB stream SHA-256s."""
    verify_kdf_and_xdrbg256_prefix_against_emitter(emitter_bin, protocol=protocol)
    prefixes: dict[str, str] = {}
    cases = [("neg_lcg16", "control", "ctrl0")]
    for variant in ("xdrbg256", "xdrbg512"):
        for _, mode, rep in STREAMS_PER_VARIANT:
            cases.append((variant, mode, rep))

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        for variant, mode, rep in cases:
            key = f"{variant}:{mode}:{rep}"
            f_path = tmp / f"{variant}_{mode}_{rep}.bin"
            fifo_path = tmp / f"{variant}_{mode}_{rep}.fifo"
            file_sha = emit_file(emitter_bin, variant, mode, rep, 65_536, f_path, protocol=protocol)
            os.mkfifo(fifo_path, 0o600)

            env = {k: v for k, v in os.environ.items() if not k.startswith("CLATHRATE_S6_")}
            env.update(
                CLATHRATE_S6_EMIT_STREAM="1",
                CLATHRATE_S6_PROTOCOL=protocol,
                CLATHRATE_S6_VARIANT=variant,
                CLATHRATE_S6_MODE=mode,
                CLATHRATE_S6_REP=rep,
                CLATHRATE_S6_BYTES="65536",
                CLATHRATE_S6_ALLOW_EPIPE="0",
                CLATHRATE_S6_OUT_FIFO=str(fifo_path),
            )
            prod = subprocess.Popen(
                [str(emitter_bin), "--exact", "s6_reproducible_stream_emitter"],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            fifo_bytes = fifo_path.read_bytes()
            prod_out, _ = prod.communicate(timeout=30)
            if prod.returncode != 0:
                raise RuntimeError(f"FIFO emitter failed for {key}: {prod_out}")
            fifo_sha = hashlib.sha256(fifo_bytes).hexdigest()
            if fifo_sha != file_sha or len(fifo_bytes) != 65_536:
                raise RuntimeError(f"FIFO/file mismatch on {key}: {fifo_sha} vs {file_sha}")
            prefixes[key] = file_sha
    return prefixes


def run_fifo_consumer(
    emitter_bin: Path,
    variant: str,
    mode: str,
    rep: str,
    emit_bytes: int,
    consumer_cmd: list[str],
    log_path: Path,
    timeout_s: int = 1800,
    *,
    protocol: str = "v2",
) -> tuple[int, float, str]:
    with tempfile.TemporaryDirectory() as td:
        fifo_path = Path(td) / "stream.fifo"
        os.mkfifo(fifo_path, 0o600)

        env = {k: v for k, v in os.environ.items() if not k.startswith("CLATHRATE_S6_")}
        env.update(
            CLATHRATE_S6_EMIT_STREAM="1",
            CLATHRATE_S6_PROTOCOL=protocol,
            CLATHRATE_S6_VARIANT=variant,
            CLATHRATE_S6_MODE=mode,
            CLATHRATE_S6_REP=rep,
            CLATHRATE_S6_BYTES=str(emit_bytes),
            CLATHRATE_S6_ALLOW_EPIPE="1",
            CLATHRATE_S6_OUT_FIFO=str(fifo_path),
        )
        t0 = time.monotonic()
        prod = subprocess.Popen(
            [str(emitter_bin), "--exact", "s6_reproducible_stream_emitter"],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            with fifo_path.open("rb") as fifo_in, log_path.open("xb") as log_out:
                cons = subprocess.run(
                    consumer_cmd,
                    stdin=fifo_in,
                    stdout=log_out,
                    stderr=subprocess.STDOUT,
                    timeout=timeout_s,
                )
            prod_out, _ = prod.communicate(timeout=30)
        finally:
            if prod.poll() is None:
                prod.kill()
                prod.wait()
        elapsed = time.monotonic() - t0
        if prod.returncode != 0:
            raise RuntimeError(f"producer failed ({prod.returncode}) for {log_path.name}:\n{prod_out}")
        text = log_path.read_text(errors="replace")
        return cons.returncode, elapsed, text


_PRACTRAND_RESULT_RE = re.compile(
    r"^\s*(?P<name>\S.*?)\s+R[=<>]\s*(?P<r>[+-]?\d+(?:\.\d+)?)\s+"
    r"p\s*~?=\s*(?P<p>(?:1-)?[0-9.eE+-]+)\s+"
    r"(?P<verdict>unusual|mildly suspicious|suspicious|very suspicious|VERY SUSPICIOUS|FAIL(?:\s+!+)?)\s*$"
)


def _practrand_tail_distance(p_tok: str) -> float:
    if p_tok.startswith("1-"):
        val = float(p_tok[2:])
    else:
        val = float(p_tok)
    if not (0.0 <= val <= 1.0) or math.isnan(val):
        raise RuntimeError(f"invalid PractRand p token: {p_tok!r}")
    return min(val, 1.0 - val) if not p_tok.startswith("1-") else val


def parse_practrand_log(
    text: str,
    expected_max_exp: int | None,
    *,
    is_neg_control: bool = False,
) -> dict:
    if "RNG_test using PractRand version 0.94" not in text or "RNG = RNG_stdin64" not in text:
        raise RuntimeError("missing PractRand 0.94 RNG_stdin64 header")

    parts = text.split("rng=RNG_stdin64, seed=unknown")
    blocks = parts[1:]
    if not blocks:
        raise RuntimeError("PractRand log contains zero checkpoint blocks")

    exps_seen: list[int] = []
    lengths_seen: list[str] = []
    anomalies: list[str] = []
    suspicious_plus: list[str] = []
    suspicious_test_names: list[str] = []
    hard_fails: list[str] = []

    for blk in blocks:
        lines = [ln.rstrip("\r") for ln in blk.splitlines() if ln.strip()]
        if not lines:
            raise RuntimeError("empty PractRand checkpoint block")
        lm = re.match(r"^length=\s*(.+\(2\^(\d+)\s+bytes\),\s*time=\s*[0-9.]+\s+seconds)\s*$", lines[0])
        if not lm:
            raise RuntimeError(f"malformed PractRand checkpoint length header: {lines[0]!r}")
        lengths_seen.append(lm.group(1))
        exp = int(lm.group(2))
        exps_seen.append(exp)

        saw_footer = False
        for ln in lines[1:]:
            s = ln.strip()
            if s.startswith("Test Name") and "Evaluation" in s:
                continue
            fm_clean = re.match(r"^no anomalies in (\d+) test result\(s\)$", s)
            if fm_clean:
                if int(fm_clean.group(1)) < 90:
                    raise RuntimeError(f"unexpectedly low PractRand test count: {s!r}")
                saw_footer = True
                continue
            fm_tail = re.match(r"^\.\.\.and (\d+) test result\(s\) without anomalies$", s)
            if fm_tail:
                min_rem = 0 if is_neg_control else 1
                if int(fm_tail.group(1)) < min_rem:
                    raise RuntimeError(f"invalid PractRand anomaly footer: {s!r}")
                saw_footer = True
                continue
            rm = _PRACTRAND_RESULT_RE.match(ln)
            if not rm:
                raise RuntimeError(f"unrecognized line inside PractRand checkpoint block: {ln!r}")
            tname = rm.group("name").strip()
            ptok = rm.group("p")
            verdict = rm.group("verdict").strip()
            verdict_lower = verdict.lower()
            tail_d = _practrand_tail_distance(ptok)
            if tail_d < 1e-16 and not verdict.startswith("FAIL"):
                raise RuntimeError(f"inconsistent PractRand verdict for extreme p={ptok}: {s!r}")
            if tail_d < 1e-6 and verdict_lower == "unusual":
                raise RuntimeError(f"inconsistent PractRand 'unusual' verdict for p={ptok}: {s!r}")

            anomalies.append(s)
            if verdict.startswith("FAIL"):
                hard_fails.append(s)
            elif "suspicious" in verdict_lower:
                suspicious_plus.append(s)
                suspicious_test_names.append(tname)

        if not saw_footer:
            raise RuntimeError(f"truncated PractRand checkpoint at 2^{exp} bytes (missing summary footer)")

    if not is_neg_control:
        if expected_max_exp is None:
            raise ValueError("expected_max_exp required for non-control PractRand parse")
        expected_exps = list(range(20, expected_max_exp + 1))
        if exps_seen != expected_exps:
            raise RuntimeError(
                f"PractRand checkpoint sequence mismatch: expected 2^20..2^{expected_max_exp} "
                f"({expected_exps}), got {exps_seen}"
            )
    elif expected_max_exp is not None and exps_seen[-1] > expected_max_exp:
        raise RuntimeError(f"negative control exceeded expected max exponent {expected_max_exp}: {exps_seen}")

    dedup_susp_names = sorted(set(suspicious_test_names))
    is_hard_fail = bool(hard_fails) or (not is_neg_control and len(suspicious_plus) >= 3)
    return {
        "final_length": lengths_seen[-1],
        "checkpoints_verified": len(exps_seen),
        "anomalies": anomalies,
        "suspicious_or_worse": suspicious_plus,
        "suspicious_test_names": dedup_susp_names,
        "hard_fails": hard_fails,
        "hard_fail": is_hard_fail,
    }


def parse_testu01_log(
    text: str,
    expected_battery: str,
    expected_gen: str,
    expected_ntests: int,
    *,
    is_neg_control: bool = False,
) -> dict:
    title = TESTU01_TITLES.get(expected_battery)
    if title is None:
        raise ValueError(f"unknown TestU01 battery: {expected_battery!r}")

    summary_titles = re.findall(r"^\s*=========\s*Summary results of\s+(.+?)\s*=========\s*$", text, re.M)
    if summary_titles != [title]:
        raise RuntimeError(
            f"expected exactly one TestU01 Summary header for {title} ({expected_gen}), got {summary_titles}"
        )

    summary_block = text.split(f"Summary results of {title}")[-1]
    if "Version:          TestU01 1.2.3" not in summary_block:
        raise RuntimeError(f"missing TestU01 1.2.3 summary version header for {expected_gen}")

    gen_headers = re.findall(r"^\s*Generator:\s*(.+?)\s*$", text, re.M)
    if gen_headers != [expected_gen]:
        raise RuntimeError(
            f"expected single unambiguous TestU01 Generator header [{expected_gen!r}], got {gen_headers}"
        )

    stat_headers = re.findall(r"^\s*Number of statistics:\s*(.+?)\s*$", text, re.M)
    if stat_headers != [str(expected_ntests)]:
        raise RuntimeError(
            f"expected single unambiguous TestU01 Number of statistics header [{str(expected_ntests)!r}], "
            f"got {stat_headers}"
        )

    bit_headers = re.findall(r"^\s*Number of bits:\s*(.+?)\s*$", text, re.M)
    raw_bit_mentions = text.count("Number of bits:")
    if expected_battery in EXPECTED_BITS_BY_BATTERY:
        expected_bits = EXPECTED_BITS_BY_BATTERY[expected_battery]
        if raw_bit_mentions != 1 or bit_headers != [str(expected_bits)]:
            raise RuntimeError(
                f"expected single unambiguous TestU01 Number of bits header [{str(expected_bits)!r}] "
                f"for {expected_battery}, got headers={bit_headers} (count={raw_bit_mentions})"
            )
    elif raw_bit_mentions != 0 or bit_headers:
        raise RuntimeError(
            f"unexpected 'Number of bits:' header in word-stream battery {expected_battery}: {bit_headers}"
        )

    summary_matches = list(
        re.finditer(
            r"^=== MACHINE_PVAL_SUMMARY battery=(\S+) gen=(\S+) ntests=(\d+) words_consumed=(\d+) ===$",
            text,
            re.M,
        )
    )
    if len(summary_matches) != 1 or text.count("MACHINE_PVAL_SUMMARY") != 1:
        raise RuntimeError(
            f"expected exactly one MACHINE_PVAL_SUMMARY line in TestU01 log, got {len(summary_matches)}"
        )
    m = summary_matches[0]
    bat, gen, ntests_s, words_s = m.groups()
    ntests = int(ntests_s)
    words_consumed = int(words_s)
    if bat != expected_battery:
        raise RuntimeError(f"TestU01 battery mismatch: expected {expected_battery!r}, got {bat!r}")
    if gen != expected_gen:
        raise RuntimeError(f"TestU01 generator mismatch: expected {expected_gen!r}, got {gen!r}")
    if ntests != expected_ntests:
        raise RuntimeError(f"expected ntests={expected_ntests}, got {ntests}")
    min_words = MIN_WORDS_BY_BATTERY[expected_battery]
    if words_consumed < min_words:
        raise RuntimeError(
            f"TestU01 {expected_battery} consumed too few words ({words_consumed} < {min_words})"
        )

    raw_pval_lines = [ln for ln in text.splitlines() if ln.startswith("PVAL_ENTRY")]
    entries: list[tuple[int, float, str]] = []
    outliers_1e3: list[dict] = []
    hard_fails_1e6: list[dict] = []
    entry_re = re.compile(r"^PVAL_ENTRY idx=(\d+) p=([0-9.eE+-]+) name=(.+)$")
    for raw_ln in raw_pval_lines:
        em = entry_re.match(raw_ln)
        if not em:
            raise RuntimeError(f"malformed PVAL_ENTRY line: {raw_ln!r}")
        idx = int(em.group(1))
        pval = float(em.group(2))
        name = em.group(3).strip()
        if not name or not math.isfinite(pval) or not (0.0 <= pval <= 1.0):
            raise RuntimeError(f"invalid TestU01 p-value entry at idx={idx}: {raw_ln!r}")
        entries.append((idx, pval, name))
        if pval < 1e-6 or pval > 1.0 - 1e-6:
            hard_fails_1e6.append({"idx": idx, "p": pval, "name": name})
        elif pval < 1e-3 or pval > 1.0 - 1e-3:
            outliers_1e3.append({"idx": idx, "p": pval, "name": name})

    indices = [idx for idx, _, _ in entries]
    if indices != list(range(expected_ntests)):
        raise RuntimeError(
            f"TestU01 PVAL_ENTRY indices must be contiguous 0..{expected_ntests - 1}, got {indices}"
        )
    expected_names = EXPECTED_TESTU01_SUBTEST_NAMES.get(expected_battery)
    if expected_names is not None:
        actual_names = [name for _, _, name in entries]
        if actual_names != expected_names:
            raise RuntimeError(
                f"TestU01 {expected_battery} ordered subtest names mismatch in {expected_gen}: "
                f"got {actual_names}"
            )

    all_passed_banner = "All tests were passed" in text
    has_any_outlier = bool(outliers_1e3 or hard_fails_1e6)
    if all_passed_banner and has_any_outlier:
        raise RuntimeError("contradictory TestU01 log: 'All tests were passed' present alongside p outside [0.001, 0.999]")
    if not all_passed_banner and not has_any_outlier:
        raise RuntimeError("contradictory TestU01 log: 'All tests were passed' missing despite all p in [0.001, 0.999]")

    pvals = [p for _, p, _ in entries]
    is_hard_fail = bool(hard_fails_1e6) or (not is_neg_control and len(outliers_1e3) >= 3)
    return {
        "ntests": ntests,
        "words_consumed": words_consumed,
        "min_p": min(pvals),
        "max_p": max(pvals),
        "all_passed_banner": all_passed_banner,
        "outliers_outside_1e3": outliers_1e3,
        "hard_fails_outside_1e6": hard_fails_1e6,
        "hard_fail": is_hard_fail,
    }


def validate_sts_stdout_text(stdout_text: str, source_name: str) -> None:
    if len(stdout_text) < 500:
        raise RuntimeError(f"truncated/empty NIST STS stdout evidence in {source_name} ({len(stdout_text)} B)")
    for marker in (
        "G E N E R A T O R    S E L E C T I O N",
        "User Prescribed Input File:",
        "S T A T I S T I C A L   T E S T S",
        "Statistical Testing In Progress",
        "Statistical Testing Complete!!!!!!!!!!!!",
    ):
        if marker not in stdout_text:
            raise RuntimeError(f"missing required NIST STS stdout marker {marker!r} in {source_name}")
    for bad in ("ERROR", "Insufficient", "unable to open"):
        if bad in stdout_text:
            raise RuntimeError(f"error indicator {bad!r} present in NIST STS stdout {source_name}")


def parse_sts_input_header(
    report_text: str,
    source_name: str,
    *,
    expected_m: int = 100,
    expected_n: int = 1_000_000,
) -> tuple[str, int]:
    hm = re.match(
        r"^# input_sha256: ([a-f0-9]{64}) \((\d+) bytes = (\d+) x (\d+) bits\)\r?$",
        report_text.splitlines()[0] if report_text else "",
    )
    if not hm:
        raise RuntimeError(f"missing/malformed # input_sha256 header in {source_name}")
    recorded_sha = hm.group(1)
    nbytes, seq_m, seq_n = int(hm.group(2)), int(hm.group(3)), int(hm.group(4))
    expected_bytes = (expected_m * expected_n) // 8
    if seq_m != expected_m or seq_n != expected_n or nbytes != expected_bytes:
        raise RuntimeError(
            f"NIST STS sample-size header mismatch in {source_name}: "
            f"got ({nbytes} B = {seq_m} x {seq_n} b), expected ({expected_bytes} B = {expected_m} x {expected_n} b)"
        )
    return recorded_sha, nbytes


def run_nist_sts(
    emitter_bin: Path,
    sts_bin: Path,
    sts_skel: Path,
    variant: str,
    mode: str,
    rep: str,
    sequences_m: int,
    seq_bits_n: int,
    report_dest: Path,
    stdout_dest: Path,
    *,
    protocol: str = "v2",
) -> dict:
    nbytes = (sequences_m * seq_bits_n) // 8
    with tempfile.TemporaryDirectory() as wd_s:
        wd = Path(wd_s)
        shutil.copytree(sts_skel / "templates", wd / "templates")
        shutil.copytree(sts_skel / "experiments", wd / "experiments")
        bin_path = wd / "input.bin"
        input_sha256 = emit_file(emitter_bin, variant, mode, rep, nbytes, bin_path, protocol=protocol)

        stdin_payload = f"0\ninput.bin\n1\n0\n{sequences_m}\n1\n"
        t0 = time.monotonic()
        res = subprocess.run(
            [str(sts_bin), str(seq_bits_n)],
            cwd=wd,
            input=stdin_payload,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=1800,
        )
        elapsed = time.monotonic() - t0
        # NIST STS 2.1.2 assess.c ends `main()` with `return 1;` on normal completion.
        if res.returncode != 1:
            raise RuntimeError(f"unexpected sts_assess exit code {res.returncode}:\n{res.stdout[-500:]}")
        validate_sts_stdout_text(res.stdout, stdout_dest.name)

        stdout_dest.write_text(res.stdout)
        final_report = (wd / "experiments/AlgorithmTesting/finalAnalysisReport.txt").read_text()
        with report_dest.open("x") as rf:
            rf.write(f"# input_sha256: {input_sha256} ({nbytes} bytes = {sequences_m} x {seq_bits_n} bits)\n")
            rf.write(final_report)

    return parse_sts_report_text(
        final_report,
        report_dest.name,
        expected_sequences_m=sequences_m,
        is_neg_control=(variant == "neg_lcg16"),
        elapsed_s=round(elapsed, 2),
        nbytes=nbytes,
        input_sha256=input_sha256,
    )


_STS_ROW_RE = re.compile(
    r"^\s*((?:\d+\s+){10})([0-9.]+|\-+)\s+(\*|\s)\s*(\d+/\d+|\-+)\s+(\*|\s)\s*([A-Za-z]+)\s*$"
)


def parse_sts_report_text(
    final_report: str,
    source_name: str,
    *,
    expected_sequences_m: int = 100,
    is_neg_control: bool = False,
    elapsed_s: float = 0.0,
    nbytes: int = 0,
    input_sha256: str = "",
) -> dict:
    lines = final_report.splitlines()
    # Locate table header and footer to ensure zero corrupted/skipped lines inside the 188-row table
    hdr_idx: int | None = None
    ftr_idx: int | None = None
    for idx, ln in enumerate(lines):
        if "C1  C2  C3  C4  C5  C6  C7  C8  C9 C10" in ln and "STATISTICAL TEST" in ln:
            hdr_idx = idx
        elif hdr_idx is not None and ln.strip().startswith("- - - -"):
            ftr_idx = idx
            break
    if hdr_idx is None or ftr_idx is None or hdr_idx + 2 >= ftr_idx:
        raise RuntimeError(f"missing/malformed NIST STS results table framing in {source_name}")

    table_lines = [
        ln for ln in lines[hdr_idx + 2 : ftr_idx] if ln.strip() and not set(ln.strip()) <= {"-"}
    ]
    if len(table_lines) != len(EXPECTED_STS_FAMILIES):
        raise RuntimeError(
            f"expected {len(EXPECTED_STS_FAMILIES)} table rows in {source_name}, found {len(table_lines)}"
        )

    flagged_rows: list[str] = []
    flagged_row_indices: list[int] = []
    pt_fail_row_indices: list[int] = []
    pt_fail_families: set[str] = set()
    severe_prop_drops: list[str] = []
    excursion_den: int | None = None
    degenerate_excursion = False

    for zero_idx, ln in enumerate(table_lines):
        m = _STS_ROW_RE.match(ln)
        if not m:
            raise RuntimeError(f"malformed NIST STS row {zero_idx + 1} in {source_name}: {ln!r}")
        bins_s, pt_s, pt_star_raw, prop_s, prop_star_raw, fam = m.groups()
        expected_fam = EXPECTED_STS_FAMILIES[zero_idx]
        if fam != expected_fam:
            raise RuntimeError(
                f"NIST STS family order mismatch at row {zero_idx + 1} in {source_name}: "
                f"expected {expected_fam!r}, got {fam!r}"
            )

        bins = [int(x) for x in bins_s.split()]
        pt_star = pt_star_raw.strip() == "*"
        prop_star = prop_star_raw.strip() == "*"
        row_idx = zero_idx + 1
        is_excursion = fam in ("RandomExcursions", "RandomExcursionsVariant")

        if is_excursion and set(prop_s) == {"-"}:
            if sum(bins) != 0 or set(pt_s) != {"-"}:
                raise RuntimeError(f"inconsistent degenerate excursion row {row_idx} in {source_name}: {ln!r}")
            degenerate_excursion = True
            if not is_neg_control:
                flagged_rows.append(ln.strip())
                flagged_row_indices.append(row_idx)
            continue

        if "/" not in prop_s or set(pt_s) == {"-"}:
            raise RuntimeError(f"missing numerical proportion/p-value at row {row_idx} in {source_name}: {ln!r}")

        num, den = map(int, prop_s.split("/"))
        if den <= 0 or not (0 <= num <= den):
            raise RuntimeError(f"invalid proportion {prop_s!r} at row {row_idx} in {source_name}")
        if sum(bins) != den:
            raise RuntimeError(
                f"histogram bin sum mismatch at row {row_idx} in {source_name}: sum(C1..C10)={sum(bins)} != {den}"
            )

        if not is_excursion:
            if den != expected_sequences_m:
                raise RuntimeError(
                    f"unexpected sample count at row {row_idx} ({fam}) in {source_name}: "
                    f"expected {expected_sequences_m}, got {den}"
                )
        else:
            if den > expected_sequences_m:
                raise RuntimeError(f"excursion cycle count {den} > {expected_sequences_m} in {source_name}")
            if excursion_den is None:
                excursion_den = den
            elif den != excursion_den:
                raise RuntimeError(
                    f"inconsistent RandomExcursions cycle count in {source_name}: {den} != {excursion_den}"
                )
            if not is_neg_control and expected_sequences_m >= 100 and den < 50:
                degenerate_excursion = True

        # Independent numerical proportion threshold (SP 800-22 §4.2.1 / assess.c)
        min_pass = int((0.99 - 3.0 * math.sqrt(0.99 * 0.01 / den)) * den)
        num_prop_fail = num < min_pass
        if prop_star != num_prop_fail:
            raise RuntimeError(
                f"printed proportion '*' flag mismatch at row {row_idx} in {source_name}: "
                f"{num}/{den} (min_pass={min_pass}) vs star={prop_star}"
            )

        # Independent numerical uniformity P_T recomputation (STS integer-bin & exact continuous chi2)
        printed_pt = float(pt_s)
        if not (0.0 <= printed_pt <= 1.0):
            raise RuntimeError(f"invalid NIST STS P-VALUE {pt_s!r} at row {row_idx} in {source_name}")
        if den >= 10:
            exp_sts = float(den // 10)
            chi2_sts = sum((c - exp_sts) ** 2 / exp_sts for c in bins)
            sts_pt = igamc_half9(chi2_sts / 2.0)
            if abs(sts_pt - printed_pt) > 1.5e-6:
                raise RuntimeError(
                    f"forged/corrupted NIST STS P-VALUE at row {row_idx} in {source_name}: "
                    f"printed {printed_pt:.6f} vs recomputed {sts_pt:.6f}"
                )
            exp_true = den / 10.0
            chi2_true = sum((c - exp_true) ** 2 / exp_true for c in bins)
            true_pt = igamc_half9(chi2_true / 2.0)
        else:
            sts_pt = printed_pt
            true_pt = printed_pt

        printed_pt_fail = printed_pt < 0.0001
        if pt_star != printed_pt_fail:
            raise RuntimeError(
                f"printed P-VALUE '*' flag mismatch at row {row_idx} in {source_name}: "
                f"pt={pt_s} vs star={pt_star}"
            )

        num_pt_fail = (sts_pt < 0.0001) or (true_pt < 0.0001)
        if num_pt_fail:
            pt_fail_row_indices.append(row_idx)
            pt_fail_families.add(fam)

        if not is_excursion and num < min_pass - 3:
            severe_prop_drops.append(ln.strip())
        elif is_excursion and not is_neg_control and num < min_pass - 3:
            severe_prop_drops.append(ln.strip())

        if num_prop_fail or num_pt_fail:
            flagged_rows.append(ln.strip())
            flagged_row_indices.append(row_idx)

    is_hard_fail = (
        len(pt_fail_families) >= 2
        or len(severe_prop_drops) > 0
        or (not is_neg_control and degenerate_excursion)
        or (not is_neg_control and len(flagged_row_indices) > 4)
    )

    return {
        "elapsed_s": elapsed_s,
        "input_bytes": nbytes,
        "input_sha256": input_sha256,
        "rows_parsed": len(table_lines),
        "flagged_count": len(flagged_rows),
        "flagged_row_indices": flagged_row_indices,
        "pt_fail_row_indices": pt_fail_row_indices,
        "flagged_rows": flagged_rows,
        "hard_fail": is_hard_fail,
    }


def _validate_finite_seconds(val: object, field_name: str, *, allow_zero: bool = False) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise RuntimeError(f"{field_name} must be a finite number, got {val!r}")
    fval = float(val)
    if not math.isfinite(fval):
        raise RuntimeError(f"{field_name} must be finite, got {val!r}")
    if allow_zero:
        if fval < 0.0:
            raise RuntimeError(f"{field_name} must be >= 0, got {fval}")
    elif fval <= 0.0:
        raise RuntimeError(f"{field_name} must be > 0, got {fval}")
    return fval


def _extract_record_key(rec: object, *, is_followup: bool) -> tuple[str, ...]:
    if not isinstance(rec, dict):
        raise RuntimeError(f"campaign record must be a JSON object, got {type(rec).__name__}")
    bat = rec.get("battery")
    if not isinstance(bat, str) or not bat:
        raise RuntimeError(f"campaign record missing valid 'battery' string: {rec!r}")
    if is_followup:
        if "target" in rec or "stream_id" in rec:
            raise RuntimeError(f"follow-up record contains unexpected primary key(s): {rec!r}")
        var = rec.get("variant")
        trig = rec.get("trigger_stream")
        frep = rec.get("followup_rep")
        if not (isinstance(var, str) and isinstance(trig, str) and isinstance(frep, str)):
            raise RuntimeError(f"follow-up record missing variant/trigger_stream/followup_rep: {rec!r}")
        return ("followup", bat, var, trig, frep)

    if "is_followup" in rec or "trigger_stream" in rec or "followup_rep" in rec:
        raise RuntimeError(f"primary record contains unexpected follow-up key(s): {rec!r}")
    if "target" in rec:
        if "variant" in rec or "stream_id" in rec:
            raise RuntimeError(f"negative-control record contains variant/stream_id: {rec!r}")
        tgt = rec.get("target")
        if not isinstance(tgt, str) or not tgt:
            raise RuntimeError(f"negative-control record missing 'target': {rec!r}")
        return ("neg", bat, tgt)

    var = rec.get("variant")
    sid = rec.get("stream_id")
    if not (isinstance(var, str) and isinstance(sid, str)):
        raise RuntimeError(f"primary candidate record missing variant/stream_id: {rec!r}")
    return ("primary", bat, var, sid)


def _project_expected_record_for_protocol(expected_no_elapsed: dict, protocol: str) -> dict:
    if protocol == "v2":
        return dict(expected_no_elapsed)
    # Historical S6-v1.0 (`campaign_v2`) schema projection
    proj = dict(expected_no_elapsed)
    for v2_only in ("checkpoints_verified", "suspicious_test_names", "flagged_row_indices", "pt_fail_row_indices"):
        proj.pop(v2_only, None)
    if proj.get("battery") != "nist_sts":
        proj.pop("hard_fail", None)
    if proj.get("battery") == "practrand" and proj.get("target") == "neg_lcg16":
        proj["anomalies"] = [ln for ln in proj["anomalies"] if "VERY SUSPICIOUS" not in ln]
        proj["suspicious_or_worse"] = [ln for ln in proj["suspicious_or_worse"] if "VERY SUSPICIOUS" not in ln]
    return proj


def _assert_json_type_strict_equal(
    actual: object,
    expected: object,
    path: str,
    *,
    float_abs_tol: float = 0.0,
) -> None:
    """Recursive JSON equality check that never conflates `bool`, `int`, and `float` (`True != 1 != 1.0`)."""
    if isinstance(expected, bool) or isinstance(actual, bool):
        if type(actual) is not bool or type(expected) is not bool or actual is not expected:
            raise RuntimeError(f"strict boolean/type mismatch at {path}: {actual!r} != {expected!r}")
        return
    if isinstance(expected, float):
        if not isinstance(actual, (int, float)):
            raise RuntimeError(f"expected float at {path}, got {actual!r}")
        if float_abs_tol == 0.0:
            if type(actual) is not float or actual != expected:
                raise RuntimeError(f"strict float mismatch at {path}: {actual!r} != {expected!r}")
        elif not math.isclose(float(actual), expected, rel_tol=0.0, abs_tol=float_abs_tol):
            raise RuntimeError(f"record float mismatch at {path}: {actual!r} != {expected!r}")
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
            raise RuntimeError(f"expected dict at {path}, got {type(actual).__name__}")
        if set(actual.keys()) != set(expected.keys()):
            missing = sorted(set(expected.keys()) - set(actual.keys()))
            extra = sorted(set(actual.keys()) - set(expected.keys()))
            raise RuntimeError(f"JSON key-set mismatch at {path}: missing={missing}, extra={extra}")
        for k, exp_v in expected.items():
            _assert_json_type_strict_equal(actual[k], exp_v, f"{path}.{k}", float_abs_tol=float_abs_tol)
        return
    if isinstance(expected, list):
        if not isinstance(actual, list):
            raise RuntimeError(f"expected list at {path}, got {type(actual).__name__}")
        if len(actual) != len(expected):
            raise RuntimeError(f"JSON list length mismatch at {path}: {len(actual)} != {len(expected)}")
        for idx, (act_v, exp_v) in enumerate(zip(actual, expected)):
            _assert_json_type_strict_equal(act_v, exp_v, f"{path}[{idx}]", float_abs_tol=float_abs_tol)
        return
    if actual != expected:
        raise RuntimeError(f"strict value mismatch at {path}: {actual!r} != {expected!r}")


def _assert_record_matches_raw_log(
    key: tuple[str, ...],
    actual_rec: dict,
    expected_no_elapsed: dict,
    protocol: str,
) -> float:
    elapsed = _validate_finite_seconds(actual_rec.get("elapsed_s"), f"{key}.elapsed_s", allow_zero=False)
    expected_cmp = _project_expected_record_for_protocol(expected_no_elapsed, protocol)
    actual_cmp = {k: v for k, v in actual_rec.items() if k != "elapsed_s"}

    if set(actual_cmp.keys()) != set(expected_cmp.keys()):
        missing = sorted(set(expected_cmp.keys()) - set(actual_cmp.keys()))
        extra = sorted(set(actual_cmp.keys()) - set(expected_cmp.keys()))
        raise RuntimeError(f"record key-set mismatch for {key}: missing={missing}, extra={extra}")

    for field, exp_val in expected_cmp.items():
        _assert_json_type_strict_equal(
            actual_cmp[field],
            exp_val,
            f"{key}.{field}",
            float_abs_tol=1e-15,
        )

    return elapsed


def verify_existing_campaign(
    repo_root: Path,
    campaign_dir: Path,
    *,
    protocol: str = "v2",
    emitter_bin: Path | None = None,
    verify_live_streams: bool = True,
    enforce_budget: bool = False,
) -> dict:
    """Shared complete-inventory, raw-log record reconciliation & budget verifier."""
    if protocol not in ("v2", "v1"):
        raise ValueError(f"unsupported protocol: {protocol!r}")
    if not campaign_dir.is_dir():
        raise RuntimeError(f"campaign directory does not exist: {campaign_dir}")

    for sub in ("practrand", "testu01", "sts"):
        if not (campaign_dir / sub).is_dir():
            raise RuntimeError(f"missing required campaign subdirectory: {campaign_dir / sub}")

    expected_root_entries = {
        "practrand",
        "testu01",
        "sts",
        "stream_prefixes_sha256.json",
        "campaign_summary.json",
        "runs.jsonl",
    }
    actual_root_entries = {p.name for p in campaign_dir.iterdir()}
    if actual_root_entries != expected_root_entries:
        raise RuntimeError(
            f"campaign root inventory mismatch in {campaign_dir}: "
            f"missing={sorted(expected_root_entries - actual_root_entries)}, "
            f"unexpected={sorted(actual_root_entries - expected_root_entries)}"
        )

    prefix_file = campaign_dir / "stream_prefixes_sha256.json"
    recorded_prefixes = json.loads(prefix_file.read_text())
    expected_prefix_keys = {"neg_lcg16:control:ctrl0"} | {
        f"{v}:{mode}:{rep}" for v in ("xdrbg256", "xdrbg512") for _, mode, rep in STREAMS_PER_VARIANT
    }
    if not isinstance(recorded_prefixes, dict) or set(recorded_prefixes.keys()) != expected_prefix_keys:
        raise RuntimeError(
            f"stream_prefixes_sha256.json key mismatch: expected {sorted(expected_prefix_keys)}"
        )
    for pk, pv in recorded_prefixes.items():
        if not isinstance(pv, str) or not re.fullmatch(r"[0-9a-f]{64}", pv):
            raise RuntimeError(f"invalid SHA-256 digest for {pk} in stream_prefixes_sha256.json: {pv!r}")

    if verify_live_streams:
        if emitter_bin is None:
            emitter_bin = resolve_emitter_binary(repo_root)
        live_prefixes = verify_fifo_matches_file_prefixes(emitter_bin, protocol=protocol)
        if live_prefixes != recorded_prefixes:
            raise RuntimeError("stream_prefixes_sha256.json mismatch against live clathrate-core output")

    expected_practrand_files: set[str] = {"neg_lcg16__ctrl0__16M.txt"}
    expected_testu01_files: set[str] = {
        "neg_lcg16__ctrl0__smallcrush.txt",
        "neg_lcg16__ctrl0__rabbit.txt",
        "neg_lcg16__ctrl0__alphabit.txt",
    }
    expected_sts_files: set[str] = {
        "neg_lcg16__ctrl0__finalAnalysisReport.txt",
        "neg_lcg16__ctrl0__stdout.txt",
    }
    sts_stream_specs: list[tuple[str, str, str, str, str, int]] = []
    expected_primary_by_key: dict[tuple[str, ...], dict] = {}
    expected_followup_by_key: dict[tuple[str, ...], dict] = {}

    # 1. Verify negative controls (all 5 mandatory negative-control runs must exist and hard-fail)
    pr_neg_path = campaign_dir / "practrand/neg_lcg16__ctrl0__16M.txt"
    if not pr_neg_path.is_file():
        raise RuntimeError("missing negative-control PractRand log neg_lcg16__ctrl0__16M.txt")
    pr_neg = parse_practrand_log(pr_neg_path.read_text(), 24, is_neg_control=True)
    if not pr_neg["hard_fail"]:
        raise RuntimeError("neg_lcg16 did not hard-fail PractRand")
    expected_primary_by_key[("neg", "practrand", "neg_lcg16")] = {
        "battery": "practrand",
        "target": "neg_lcg16",
        "rc": 0,
        **pr_neg,
    }

    for bat, ntests in (("smallcrush", 15), ("rabbit", 39), ("alphabit", 17)):
        tu_neg_path = campaign_dir / f"testu01/neg_lcg16__ctrl0__{bat}.txt"
        if not tu_neg_path.is_file():
            raise RuntimeError(f"missing negative-control TestU01 log {tu_neg_path.name}")
        tu_neg = parse_testu01_log(tu_neg_path.read_text(), bat, "neg_lcg16", ntests, is_neg_control=True)
        if not tu_neg["hard_fails_outside_1e6"]:
            raise RuntimeError(f"neg_lcg16 did not hard-fail TestU01 {bat}")
        expected_primary_by_key[("neg", f"testu01_{bat}", "neg_lcg16")] = {
            "battery": f"testu01_{bat}",
            "target": "neg_lcg16",
            **tu_neg,
        }

    sts_neg_path = campaign_dir / "sts/neg_lcg16__ctrl0__finalAnalysisReport.txt"
    sts_neg_out = campaign_dir / "sts/neg_lcg16__ctrl0__stdout.txt"
    if not sts_neg_path.is_file() or not sts_neg_out.is_file():
        raise RuntimeError("missing negative-control NIST STS report/stdout")
    validate_sts_stdout_text(sts_neg_out.read_text(), sts_neg_out.name)
    sts_neg_txt = sts_neg_path.read_text()
    neg_sha, neg_nbytes = parse_sts_input_header(sts_neg_txt, sts_neg_path.name)
    sts_stream_specs.append((sts_neg_path.name, "neg_lcg16", "control", "ctrl0", neg_sha, neg_nbytes))
    sts_neg = parse_sts_report_text(
        sts_neg_txt,
        sts_neg_path.name,
        expected_sequences_m=100,
        is_neg_control=True,
        nbytes=neg_nbytes,
        input_sha256=neg_sha,
    )
    if not sts_neg["hard_fail"]:
        raise RuntimeError("neg_lcg16 did not hard-fail NIST STS")
    sts_neg_no_el = {k: v for k, v in sts_neg.items() if k != "elapsed_s"}
    expected_primary_by_key[("neg", "nist_sts", "neg_lcg16")] = {
        "battery": "nist_sts",
        "target": "neg_lcg16",
        **sts_neg_no_el,
    }

    # 2. Verify all 8 mandatory primary PractRand runs + exact follow-up policy
    for variant in ("xdrbg256", "xdrbg512"):
        for stream_id, _, _ in STREAMS_PER_VARIANT:
            tlmax, max_exp = ("16G", 34) if stream_id == "bulk_rep0" else ("4G", 32)
            fname = f"{variant}__{stream_id}__{tlmax}.txt"
            expected_practrand_files.add(fname)
            fpath = campaign_dir / "practrand" / fname
            if not fpath.is_file():
                raise RuntimeError(f"missing mandatory PractRand primary log: {fname}")
            parsed = parse_practrand_log(fpath.read_text(), max_exp)
            if parsed["hard_fail"]:
                raise RuntimeError(f"PractRand hard fail in {fname}: {parsed}")
            expected_primary_by_key[("primary", "practrand", variant, stream_id)] = {
                "battery": "practrand",
                "variant": variant,
                "stream_id": stream_id,
                "tlmax": tlmax,
                **parsed,
            }
            if parsed["suspicious_or_worse"]:
                orig_names = set(parsed["suspicious_test_names"])
                for f_rep in FOLLOWUP_REPS:
                    ffname = f"{variant}__{stream_id}__{f_rep}__{tlmax}.txt"
                    expected_practrand_files.add(ffname)
                    ffpath = campaign_dir / "practrand" / ffname
                    if not ffpath.is_file():
                        raise RuntimeError(f"missing required PractRand follow-up log: {ffname}")
                    fp = parse_practrand_log(ffpath.read_text(), max_exp)
                    overlap = orig_names & set(fp["suspicious_test_names"])
                    if fp["hard_fail"] or overlap:
                        raise RuntimeError(
                            f"PractRand follow-up {ffname} failed or reproduced {sorted(overlap)}: {fp}"
                        )
                    expected_followup_by_key[("followup", "practrand", variant, stream_id, f_rep)] = {
                        "battery": "practrand",
                        "variant": variant,
                        "trigger_stream": stream_id,
                        "followup_rep": f_rep,
                        "tlmax": tlmax,
                        **fp,
                    }

    # 3. Verify all 24 mandatory primary TestU01 runs + exact follow-up policy
    for variant in ("xdrbg256", "xdrbg512"):
        for stream_id, _, _ in STREAMS_PER_VARIANT:
            for bat, ntests in (("smallcrush", 15), ("rabbit", 39), ("alphabit", 17)):
                fname = f"{variant}__{stream_id}__{bat}.txt"
                expected_testu01_files.add(fname)
                fpath = campaign_dir / "testu01" / fname
                if not fpath.is_file():
                    raise RuntimeError(f"missing mandatory TestU01 primary log: {fname}")
                expected_gen = f"{variant}_{stream_id}"
                parsed = parse_testu01_log(fpath.read_text(), bat, expected_gen, ntests)
                if parsed["hard_fail"]:
                    raise RuntimeError(f"TestU01 hard fail in {fname}: {parsed}")
                expected_primary_by_key[("primary", f"testu01_{bat}", variant, stream_id)] = {
                    "battery": f"testu01_{bat}",
                    "variant": variant,
                    "stream_id": stream_id,
                    **parsed,
                }
                if parsed["outliers_outside_1e3"]:
                    orig_idxs = {e["idx"] for e in parsed["outliers_outside_1e3"]}
                    for f_rep in FOLLOWUP_REPS:
                        ffname = f"{variant}__{stream_id}__{f_rep}__{bat}.txt"
                        expected_testu01_files.add(ffname)
                        ffpath = campaign_dir / "testu01" / ffname
                        if not ffpath.is_file():
                            raise RuntimeError(f"missing required TestU01 follow-up log: {ffname}")
                        f_gen = f"{variant}_{stream_id}_{f_rep}"
                        fp = parse_testu01_log(ffpath.read_text(), bat, f_gen, ntests)
                        f_bad = {e["idx"] for e in fp["outliers_outside_1e3"]} | {
                            e["idx"] for e in fp["hard_fails_outside_1e6"]
                        }
                        if fp["hard_fail"] or (orig_idxs & f_bad):
                            raise RuntimeError(
                                f"TestU01 follow-up {ffname} failed or reproduced idx {sorted(orig_idxs & f_bad)}"
                            )
                        expected_followup_by_key[("followup", f"testu01_{bat}", variant, stream_id, f_rep)] = {
                            "battery": f"testu01_{bat}",
                            "variant": variant,
                            "trigger_stream": stream_id,
                            "followup_rep": f_rep,
                            **fp,
                        }

    # 4. Verify all 6 mandatory primary NIST STS runs + stdout evidence + 1-tier stopping rule
    for variant in ("xdrbg256", "xdrbg512"):
        for stream_id, mode, rep in STS_STREAMS_PER_VARIANT:
            rfname = f"{variant}__{stream_id}__finalAnalysisReport.txt"
            sfname = f"{variant}__{stream_id}__stdout.txt"
            expected_sts_files.add(rfname)
            expected_sts_files.add(sfname)
            rfpath = campaign_dir / "sts" / rfname
            sfpath = campaign_dir / "sts" / sfname
            if not rfpath.is_file() or not sfpath.is_file():
                raise RuntimeError(f"missing mandatory NIST STS primary report/stdout: {rfname}")
            validate_sts_stdout_text(sfpath.read_text(), sfname)
            rtxt = rfpath.read_text()
            rsha, rnbytes = parse_sts_input_header(rtxt, rfname)
            sts_stream_specs.append((rfname, variant, mode, rep, rsha, rnbytes))
            parsed = parse_sts_report_text(
                rtxt, rfname, expected_sequences_m=100, nbytes=rnbytes, input_sha256=rsha
            )
            if parsed["hard_fail"]:
                raise RuntimeError(f"NIST STS hard fail in {rfname}: {parsed}")
            parsed_no_el = {k: v for k, v in parsed.items() if k != "elapsed_s"}
            expected_primary_by_key[("primary", "nist_sts", variant, stream_id)] = {
                "battery": "nist_sts",
                "variant": variant,
                "stream_id": stream_id,
                **parsed_no_el,
            }
            if parsed["flagged_count"] > 0:
                orig_rows = set(parsed["flagged_row_indices"])
                orig_had_pt_fail = bool(parsed["pt_fail_row_indices"])
                for f_rep in FOLLOWUP_REPS:
                    frfname = f"{variant}__{stream_id}__{f_rep}__finalAnalysisReport.txt"
                    fsfname = f"{variant}__{stream_id}__{f_rep}__stdout.txt"
                    expected_sts_files.add(frfname)
                    expected_sts_files.add(fsfname)
                    frpath = campaign_dir / "sts" / frfname
                    fspath = campaign_dir / "sts" / fsfname
                    if not frpath.is_file() or not fspath.is_file():
                        raise RuntimeError(f"missing required NIST STS follow-up report/stdout: {frfname}")
                    validate_sts_stdout_text(fspath.read_text(), fsfname)
                    ftxt = frpath.read_text()
                    fsha, fnbytes = parse_sts_input_header(ftxt, frfname)
                    sts_stream_specs.append((frfname, variant, mode, f_rep, fsha, fnbytes))
                    fp = parse_sts_report_text(
                        ftxt, frfname, expected_sequences_m=100, nbytes=fnbytes, input_sha256=fsha
                    )
                    overlap = orig_rows & set(fp["flagged_row_indices"])
                    if fp["hard_fail"] or overlap or (orig_had_pt_fail and fp["pt_fail_row_indices"]):
                        raise RuntimeError(
                            f"NIST STS follow-up {frfname} failed or reproduced flagged row(s) {sorted(overlap)}"
                        )
                    fp_no_el = {k: v for k, v in fp.items() if k != "elapsed_s"}
                    expected_followup_by_key[("followup", "nist_sts", variant, stream_id, f_rep)] = {
                        "battery": "nist_sts",
                        "variant": variant,
                        "trigger_stream": stream_id,
                        "followup_rep": f_rep,
                        **fp_no_el,
                    }

    expected_followup_runs = len(expected_followup_by_key)

    # 5. Enforce exact directory file inventories (reject any unexpected/orphan files too)
    actual_pr = {p.name for p in (campaign_dir / "practrand").iterdir()}
    actual_tu = {p.name for p in (campaign_dir / "testu01").iterdir()}
    actual_sts = {p.name for p in (campaign_dir / "sts").iterdir()}
    if actual_pr != expected_practrand_files:
        raise RuntimeError(
            f"PractRand file inventory mismatch: missing={sorted(expected_practrand_files - actual_pr)}, "
            f"unexpected={sorted(actual_pr - expected_practrand_files)}"
        )
    if actual_tu != expected_testu01_files:
        raise RuntimeError(
            f"TestU01 file inventory mismatch: missing={sorted(expected_testu01_files - actual_tu)}, "
            f"unexpected={sorted(actual_tu - expected_testu01_files)}"
        )
    if actual_sts != expected_sts_files:
        raise RuntimeError(
            f"NIST STS file inventory mismatch: missing={sorted(expected_sts_files - actual_sts)}, "
            f"unexpected={sorted(actual_sts - expected_sts_files)}"
        )

    # 6. Re-verify every NIST STS 12.5 MB input SHA-256 header against live clathrate-core
    if verify_live_streams:
        if emitter_bin is None:
            emitter_bin = resolve_emitter_binary(repo_root)
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            for idx, (rfname, variant, mode, rep, recorded_sha, nbytes) in enumerate(sts_stream_specs):
                out_bin = tmp / f"check_{idx}.bin"
                actual_sha = emit_file(emitter_bin, variant, mode, rep, nbytes, out_bin, protocol=protocol)
                out_bin.unlink()
                if actual_sha != recorded_sha:
                    raise RuntimeError(
                        f"NIST STS input SHA-256 mismatch on {rfname}: {actual_sha} != {recorded_sha}"
                    )

    # 7. Reconcile campaign_summary.json and runs.jsonl record-for-record against raw logs (R1)
    summary = json.loads((campaign_dir / "campaign_summary.json").read_text())
    if not isinstance(summary, dict):
        raise RuntimeError("campaign_summary.json must be a JSON object")

    raw_jsonl_lines = (campaign_dir / "runs.jsonl").read_text().splitlines()
    if not raw_jsonl_lines or any(not ln.strip() for ln in raw_jsonl_lines):
        raise RuntimeError("runs.jsonl must contain non-empty JSON lines without blank gaps")
    jsonl_records = [json.loads(ln) for ln in raw_jsonl_lines]

    records = summary.get("records")
    followups = summary.get("followups")
    if not isinstance(records, list) or not isinstance(followups, list):
        raise RuntimeError("campaign_summary.json 'records' and 'followups' must be lists")
    if summary.get("primary_runs_count") != 43 or len(records) != 43:
        raise RuntimeError(f"expected 43 primary runs in campaign_summary.json, got {summary.get('primary_runs_count')}")
    if summary.get("followup_runs_count") != expected_followup_runs or len(followups) != expected_followup_runs:
        raise RuntimeError(
            f"follow-up count mismatch in campaign_summary.json: "
            f"expected {expected_followup_runs}, got {summary.get('followup_runs_count')}"
        )

    seen_primary_keys: set[tuple[str, ...]] = set()
    for rec in records:
        key = _extract_record_key(rec, is_followup=False)
        if key in seen_primary_keys:
            raise RuntimeError(f"duplicate primary record key in campaign_summary.json: {key}")
        if key not in expected_primary_by_key:
            raise RuntimeError(f"unexpected primary record key in campaign_summary.json: {key}")
        seen_primary_keys.add(key)
        _assert_record_matches_raw_log(key, rec, expected_primary_by_key[key], protocol)

    if seen_primary_keys != set(expected_primary_by_key.keys()):
        raise RuntimeError(
            f"missing primary record keys in campaign_summary.json: "
            f"{sorted(set(expected_primary_by_key.keys()) - seen_primary_keys)}"
        )

    seen_followup_keys: set[tuple[str, ...]] = set()
    for frec in followups:
        fkey = _extract_record_key(frec, is_followup=True)
        if fkey in seen_followup_keys:
            raise RuntimeError(f"duplicate follow-up record key in campaign_summary.json: {fkey}")
        if fkey not in expected_followup_by_key:
            raise RuntimeError(f"unexpected follow-up record key in campaign_summary.json: {fkey}")
        seen_followup_keys.add(fkey)
        _assert_record_matches_raw_log(fkey, frec, expected_followup_by_key[fkey], protocol)

    if seen_followup_keys != set(expected_followup_by_key.keys()):
        raise RuntimeError(
            f"missing follow-up record keys in campaign_summary.json: "
            f"{sorted(set(expected_followup_by_key.keys()) - seen_followup_keys)}"
        )

    expected_jsonl = records + [{"is_followup": True, **f} for f in followups]
    try:
        _assert_json_type_strict_equal(jsonl_records, expected_jsonl, "runs.jsonl", float_abs_tol=0.0)
    except RuntimeError as exc:
        raise RuntimeError(
            f"runs.jsonl records do not strictly match campaign_summary.json records + followups: {exc}"
        ) from exc

    # 8. Enforce hardcoded protocol budget constants & elapsed-time arithmetic consistency (R3)
    seq_prim_sum = sum(
        float(r["elapsed_s"]) for r in records if r.get("target") == "neg_lcg16" or r["battery"] == "practrand"
    )
    tu01_prim = [float(r["elapsed_s"]) for r in records if "variant" in r and r["battery"].startswith("testu01_")]
    sts_prim = [float(r["elapsed_s"]) for r in records if "variant" in r and r["battery"] == "nist_sts"]
    prim_critical_floor = (
        seq_prim_sum + max(max(tu01_prim), sum(tu01_prim) / 8.0) + max(max(sts_prim), sum(sts_prim) / 6.0)
    )
    prim_serial_ceil = sum(float(r["elapsed_s"]) for r in records) + 60.0

    if protocol == "v2":
        expected_summary_keys = {
            "protocol_version",
            "seed_protocol",
            "primary_elapsed_s",
            "primary_budget_s",
            "within_primary_budget",
            "followup_elapsed_s",
            "total_elapsed_s",
            "total_budget_s",
            "within_total_budget",
            "primary_runs_count",
            "followup_runs_count",
            "records",
            "followups",
        }
        if set(summary.keys()) != expected_summary_keys:
            raise RuntimeError(
                f"campaign_summary.json top-level keys mismatch: got {sorted(summary.keys())}"
            )
        if summary.get("protocol_version") != "S6-v2.0" or summary.get("seed_protocol") != "v2":
            raise RuntimeError("campaign_summary.json missing S6-v2.0 / seed_protocol='v2' metadata")

        rec_prim_bud = _validate_finite_seconds(summary.get("primary_budget_s"), "primary_budget_s")
        rec_tot_bud = _validate_finite_seconds(summary.get("total_budget_s"), "total_budget_s")
        if rec_prim_bud != PRIMARY_BUDGET_SECONDS or rec_tot_bud != TOTAL_BUDGET_SECONDS:
            raise RuntimeError(
                f"tampered budget limits in campaign_summary.json: got ({rec_prim_bud}, {rec_tot_bud}), "
                f"registered constants are ({PRIMARY_BUDGET_SECONDS}, {TOTAL_BUDGET_SECONDS})"
            )

        prim_el = _validate_finite_seconds(summary.get("primary_elapsed_s"), "primary_elapsed_s")
        fup_el = _validate_finite_seconds(
            summary.get("followup_elapsed_s"),
            "followup_elapsed_s",
            allow_zero=(expected_followup_runs == 0),
        )
        tot_el = _validate_finite_seconds(summary.get("total_elapsed_s"), "total_elapsed_s")

        if abs((prim_el + fup_el) - tot_el) > 0.05:
            raise RuntimeError(
                f"inconsistent elapsed-time arithmetic: primary ({prim_el:.2f}s) + "
                f"followup ({fup_el:.2f}s) != total ({tot_el:.2f}s)"
            )
        if not (prim_critical_floor - 0.10 <= prim_el <= prim_serial_ceil):
            raise RuntimeError(
                f"implausible primary_elapsed_s={prim_el:.2f}s outside "
                f"[{prim_critical_floor - 0.10:.2f}s, {prim_serial_ceil:.2f}s]"
            )
        if expected_followup_runs == 0:
            if fup_el > 1.0:
                raise RuntimeError(f"unexpected followup_elapsed_s={fup_el:.2f}s when followup_runs_count=0")
        else:
            seq_fup = sum(float(f["elapsed_s"]) for f in followups if f["battery"] != "nist_sts")
            sts_fup = [float(f["elapsed_s"]) for f in followups if f["battery"] == "nist_sts"]
            fup_floor = seq_fup + (max(max(sts_fup), sum(sts_fup) / 4.0) if sts_fup else 0.0)
            fup_ceil = sum(float(f["elapsed_s"]) for f in followups) + 30.0
            if not (fup_floor - 0.10 <= fup_el <= fup_ceil):
                raise RuntimeError(
                    f"implausible followup_elapsed_s={fup_el:.2f}s outside [{fup_floor - 0.10:.2f}s, {fup_ceil:.2f}s]"
                )

        if summary.get("within_primary_budget") is not (prim_el <= PRIMARY_BUDGET_SECONDS):
            raise RuntimeError("inconsistent within_primary_budget boolean in campaign_summary.json")
        if summary.get("within_total_budget") is not (tot_el <= TOTAL_BUDGET_SECONDS):
            raise RuntimeError("inconsistent within_total_budget boolean in campaign_summary.json")
        if enforce_budget and (prim_el > PRIMARY_BUDGET_SECONDS or tot_el > TOTAL_BUDGET_SECONDS):
            raise RuntimeError(
                f"campaign exceeded registered wall-clock budget: primary={prim_el:.2f}s/{PRIMARY_BUDGET_SECONDS:.0f}s, "
                f"total={tot_el:.2f}s/{TOTAL_BUDGET_SECONDS:.0f}s"
            )
    else:
        expected_v1_keys = {
            "total_elapsed_s",
            "within_600s_budget",
            "primary_runs_count",
            "followup_runs_count",
            "records",
            "followups",
        }
        if set(summary.keys()) != expected_v1_keys:
            raise RuntimeError(f"legacy v1 campaign_summary.json keys mismatch: {sorted(summary.keys())}")
        tot_el = _validate_finite_seconds(summary.get("total_elapsed_s"), "total_elapsed_s")
        # In S6-v1.0 (`campaign_v2`), all triggered follow-ups executed sequentially after primary completion.
        fup_sum = sum(float(f["elapsed_s"]) for f in followups)
        v1_floor = prim_critical_floor + fup_sum
        v1_ceil = prim_serial_ceil + fup_sum + 30.0
        if not (v1_floor - 0.10 <= tot_el <= v1_ceil):
            raise RuntimeError(
                f"implausible legacy v1 total_elapsed_s={tot_el:.2f}s outside "
                f"[{v1_floor - 0.10:.2f}s, {v1_ceil:.2f}s]"
            )
        if summary.get("within_600s_budget") is not (tot_el <= 600.0):
            raise RuntimeError("inconsistent within_600s_budget boolean in legacy v1 campaign_summary.json")
        if enforce_budget and tot_el > 600.0:
            raise RuntimeError(f"legacy v1 campaign exceeded 600s budget: {tot_el:.2f}s")

    result = {
        "campaign": campaign_dir.name,
        "protocol": protocol,
        "prefixes_verified": len(recorded_prefixes),
        "primary_runs_verified": 43,
        "followup_runs_verified": expected_followup_runs,
        "sts_reports_verified": len(sts_stream_specs),
    }
    if verify_live_streams:
        print(
            f"Verified existing S6 campaign {campaign_dir.name} (protocol={protocol}): "
            f"9/9 FIFO/file prefixes + 43/43 primary runs + {expected_followup_runs} follow-ups + "
            f"{len(sts_stream_specs)} NIST STS 12.5 MB SHA-256s OK"
        )
    return result


def run_standard_campaign(
    repo_root: Path,
    tools_dir: Path,
    out_dir: Path,
    *,
    protocol: str = "v2",
    enforce_budget: bool = False,
) -> None:
    if protocol != "v2":
        raise ValueError("new standard campaigns must use protocol='v2' (PREDEFINED_PROTOCOL_V2.json)")
    out_dir.mkdir(mode=0o700)
    (out_dir / "practrand").mkdir()
    (out_dir / "testu01").mkdir()
    (out_dir / "sts").mkdir()

    rng_test = tools_dir / "RNG_test"
    tu01_bin = tools_dir / "testu01_stdin_runner"
    sts_bin = tools_dir / "sts_assess"
    sts_skel = tools_dir / "sts_skel"
    for req in (rng_test, tu01_bin, sts_bin, sts_skel):
        if not req.exists():
            raise FileNotFoundError(f"missing required tool artifact: {req}")

    emitter_bin = resolve_emitter_binary(repo_root)
    t_campaign0 = time.monotonic()
    prefix_hashes = verify_fifo_matches_file_prefixes(emitter_bin, protocol=protocol)
    (out_dir / "stream_prefixes_sha256.json").write_text(json.dumps(prefix_hashes, indent=2) + "\n")

    records: list[dict] = []
    followups: list[dict] = []
    followup_elapsed_total = 0.0

    # ------------------------------------------------------------------
    # 1. Negative Controls (`neg_lcg16` MUST hard-fail all 5 runs)
    # ------------------------------------------------------------------
    rc, dt, txt = run_fifo_consumer(
        emitter_bin,
        "neg_lcg16",
        "control",
        "ctrl0",
        32 * 1024 * 1024,
        [str(rng_test), "stdin64", "-tlmin", "1M", "-tlmax", "16M"],
        out_dir / "practrand/neg_lcg16__ctrl0__16M.txt",
        protocol=protocol,
    )
    pr_neg = parse_practrand_log(txt, 24, is_neg_control=True)
    if not pr_neg["hard_fail"]:
        raise RuntimeError("PractRand failed to reject negative control neg_lcg16")
    records.append({"battery": "practrand", "target": "neg_lcg16", "rc": rc, "elapsed_s": round(dt, 2), **pr_neg})

    for bat, ntests, emit_b, extra in [
        ("smallcrush", 15, 1536 * 1024 * 1024, []),
        ("rabbit", 39, 256 * 1024 * 1024, ["33554432"]),
        ("alphabit", 17, 256 * 1024 * 1024, ["67108864"]),
    ]:
        rc, dt, txt = run_fifo_consumer(
            emitter_bin,
            "neg_lcg16",
            "control",
            "ctrl0",
            emit_b,
            [str(tu01_bin), bat, "neg_lcg16", *extra],
            out_dir / f"testu01/neg_lcg16__ctrl0__{bat}.txt",
            protocol=protocol,
        )
        if rc != 0:
            raise RuntimeError(f"TestU01 {bat} neg_lcg16 runner exited {rc}")
        tu_neg = parse_testu01_log(txt, bat, "neg_lcg16", ntests, is_neg_control=True)
        if not tu_neg["hard_fails_outside_1e6"]:
            raise RuntimeError(f"TestU01 {bat} failed to reject negative control neg_lcg16")
        records.append({"battery": f"testu01_{bat}", "target": "neg_lcg16", "elapsed_s": round(dt, 2), **tu_neg})

    sts_neg = run_nist_sts(
        emitter_bin,
        sts_bin,
        sts_skel,
        "neg_lcg16",
        "control",
        "ctrl0",
        100,
        1_000_000,
        out_dir / "sts/neg_lcg16__ctrl0__finalAnalysisReport.txt",
        out_dir / "sts/neg_lcg16__ctrl0__stdout.txt",
        protocol=protocol,
    )
    if not sts_neg["hard_fail"]:
        raise RuntimeError("NIST STS failed to reject negative control neg_lcg16")
    records.append({"battery": "nist_sts", "target": "neg_lcg16", **sts_neg})

    # ------------------------------------------------------------------
    # 2. PractRand 0.94 across Xdrbg256 and Xdrbg512 (28 GiB per variant)
    # ------------------------------------------------------------------
    pr_followup_queue: list[tuple[str, str, str, str, int, int, set[str]]] = []
    for variant in ("xdrbg256", "xdrbg512"):
        for stream_id, mode, rep in STREAMS_PER_VARIANT:
            if stream_id == "bulk_rep0":
                tlmax, max_exp, emit_b = "16G", 34, (16 * 1024 + 64) * 1024 * 1024
            else:
                tlmax, max_exp, emit_b = "4G", 32, (4 * 1024 + 64) * 1024 * 1024
            log_file = out_dir / f"practrand/{variant}__{stream_id}__{tlmax}.txt"
            rc, dt, txt = run_fifo_consumer(
                emitter_bin,
                variant,
                mode,
                rep,
                emit_b,
                [str(rng_test), "stdin64", "-tlmin", "1M", "-tlmax", tlmax, "-multithreaded"],
                log_file,
                protocol=protocol,
            )
            if rc != 0:
                raise RuntimeError(f"PractRand exited {rc} on {log_file.name}")
            parsed = parse_practrand_log(txt, max_exp)
            records.append(
                {
                    "battery": "practrand",
                    "variant": variant,
                    "stream_id": stream_id,
                    "tlmax": tlmax,
                    "elapsed_s": round(dt, 2),
                    **parsed,
                }
            )
            if parsed["hard_fail"]:
                raise RuntimeError(f"PractRand HARD FAIL on {variant}/{stream_id}: {parsed}")
            if parsed["suspicious_or_worse"]:
                pr_followup_queue.append(
                    (variant, stream_id, mode, tlmax, max_exp, emit_b, set(parsed["suspicious_test_names"]))
                )

    # ------------------------------------------------------------------
    # 3. TestU01 1.2.3 SmallCrush, Rabbit & Alphabit (parallel across cores)
    # ------------------------------------------------------------------
    tu01_jobs = []
    for variant in ("xdrbg256", "xdrbg512"):
        for stream_id, mode, rep in STREAMS_PER_VARIANT:
            tu01_jobs.append((variant, stream_id, mode, rep, "smallcrush", 15, 1536 * 1024 * 1024, []))
            tu01_jobs.append((variant, stream_id, mode, rep, "rabbit", 39, 256 * 1024 * 1024, ["33554432"]))
            tu01_jobs.append((variant, stream_id, mode, rep, "alphabit", 17, 256 * 1024 * 1024, ["67108864"]))

    def exec_tu01(job: tuple) -> dict:
        variant, stream_id, mode, rep, bat, ntests, emit_b, extra = job
        log_f = out_dir / f"testu01/{variant}__{stream_id}__{bat}.txt"
        gen_name = f"{variant}_{stream_id}"
        rc, dt, txt = run_fifo_consumer(
            emitter_bin,
            variant,
            mode,
            rep,
            emit_b,
            [str(tu01_bin), bat, gen_name, *extra],
            log_f,
            protocol=protocol,
        )
        if rc != 0:
            raise RuntimeError(f"TestU01 {bat} exited {rc} on {variant}/{stream_id}")
        parsed = parse_testu01_log(txt, bat, gen_name, ntests)
        return {
            "battery": f"testu01_{bat}",
            "variant": variant,
            "stream_id": stream_id,
            "mode": mode,
            "elapsed_s": round(dt, 2),
            **parsed,
            "_extra": extra,
            "_emit_b": emit_b,
            "_ntests": ntests,
            "_bat": bat,
        }

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        tu01_results = list(ex.map(exec_tu01, tu01_jobs))

    tu01_followup_queue: list[tuple[str, str, str, str, int, int, list[str], set[int]]] = []
    for res in tu01_results:
        extra = res.pop("_extra")
        emit_b = res.pop("_emit_b")
        ntests = res.pop("_ntests")
        bat = res.pop("_bat")
        mode = res.pop("mode")
        records.append(res)
        if res["hard_fail"]:
            raise RuntimeError(f"TestU01 {bat} HARD FAIL: {res}")
        if res["outliers_outside_1e3"]:
            orig_idxs = {entry["idx"] for entry in res["outliers_outside_1e3"]}
            tu01_followup_queue.append((res["variant"], res["stream_id"], mode, bat, ntests, emit_b, extra, orig_idxs))

    # ------------------------------------------------------------------
    # 4. NIST SP 800-22 rev1a STS 2.1.2 (100 x 1,000,000 bits, 6 runs in parallel)
    # ------------------------------------------------------------------
    sts_jobs = [
        (variant, stream_id, mode, rep)
        for variant in ("xdrbg256", "xdrbg512")
        for stream_id, mode, rep in STS_STREAMS_PER_VARIANT
    ]

    def exec_sts(job: tuple[str, str, str, str]) -> dict:
        variant, stream_id, mode, rep = job
        rep_f = out_dir / f"sts/{variant}__{stream_id}__finalAnalysisReport.txt"
        out_f = out_dir / f"sts/{variant}__{stream_id}__stdout.txt"
        parsed = run_nist_sts(
            emitter_bin, sts_bin, sts_skel, variant, mode, rep, 100, 1_000_000, rep_f, out_f, protocol=protocol
        )
        return {"battery": "nist_sts", "variant": variant, "stream_id": stream_id, "_mode": mode, **parsed}

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        sts_results = list(ex.map(exec_sts, sts_jobs))

    sts_followup_queue: list[tuple[str, str, str]] = []
    for sres in sts_results:
        mode = sres.pop("_mode")
        records.append(sres)
        if sres["hard_fail"]:
            raise RuntimeError(f"NIST STS HARD FAIL on {sres['variant']}/{sres['stream_id']}: {sres}")
        if sres["flagged_count"] > 0:
            sts_followup_queue.append((sres["variant"], sres["stream_id"], mode))

    primary_elapsed = round(time.monotonic() - t_campaign0, 2)

    # ------------------------------------------------------------------
    # 5. Execute any triggered 1-tier 2-seed confirmation follow-up pairs
    # ------------------------------------------------------------------
    t_follow0 = time.monotonic()

    for variant, stream_id, mode, tlmax, max_exp, emit_b, _ in pr_followup_queue:
        for f_rep in FOLLOWUP_REPS:
            f_log = out_dir / f"practrand/{variant}__{stream_id}__{f_rep}__{tlmax}.txt"
            frc, fdt, ftxt = run_fifo_consumer(
                emitter_bin,
                variant,
                mode,
                f_rep,
                emit_b,
                [str(rng_test), "stdin64", "-tlmin", "1M", "-tlmax", tlmax, "-multithreaded"],
                f_log,
                protocol=protocol,
            )
            if frc != 0:
                raise RuntimeError(f"PractRand follow-up exited {frc}")
            fp = parse_practrand_log(ftxt, max_exp)
            followups.append(
                {
                    "battery": "practrand",
                    "variant": variant,
                    "trigger_stream": stream_id,
                    "followup_rep": f_rep,
                    "tlmax": tlmax,
                    "elapsed_s": round(fdt, 2),
                    **fp,
                }
            )

    for variant, stream_id, mode, bat, ntests, emit_b, extra, _ in tu01_followup_queue:
        for f_rep in FOLLOWUP_REPS:
            f_log = out_dir / f"testu01/{variant}__{stream_id}__{f_rep}__{bat}.txt"
            f_gen = f"{variant}_{stream_id}_{f_rep}"
            frc, fdt, ftxt = run_fifo_consumer(
                emitter_bin,
                variant,
                mode,
                f_rep,
                emit_b,
                [str(tu01_bin), bat, f_gen, *extra],
                f_log,
                protocol=protocol,
            )
            if frc != 0:
                raise RuntimeError(f"TestU01 follow-up exited {frc}")
            fp = parse_testu01_log(ftxt, bat, f_gen, ntests)
            followups.append(
                {
                    "battery": f"testu01_{bat}",
                    "variant": variant,
                    "trigger_stream": stream_id,
                    "followup_rep": f_rep,
                    "elapsed_s": round(fdt, 2),
                    **fp,
                }
            )

    if sts_followup_queue:
        sts_f_jobs = [
            (variant, stream_id, mode, f_rep)
            for variant, stream_id, mode in sts_followup_queue
            for f_rep in FOLLOWUP_REPS
        ]

        def exec_sts_followup(fjob: tuple[str, str, str, str]) -> dict:
            variant, stream_id, mode, f_rep = fjob
            rep_f = out_dir / f"sts/{variant}__{stream_id}__{f_rep}__finalAnalysisReport.txt"
            out_f = out_dir / f"sts/{variant}__{stream_id}__{f_rep}__stdout.txt"
            fp = run_nist_sts(
                emitter_bin, sts_bin, sts_skel, variant, mode, f_rep, 100, 1_000_000, rep_f, out_f, protocol=protocol
            )
            return {
                "battery": "nist_sts",
                "variant": variant,
                "trigger_stream": stream_id,
                "followup_rep": f_rep,
                **fp,
            }

        with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, len(sts_f_jobs))) as ex:
            followups.extend(ex.map(exec_sts_followup, sts_f_jobs))

    followup_elapsed_total = round(time.monotonic() - t_follow0, 2)
    total_elapsed = round(time.monotonic() - t_campaign0, 2)

    with (out_dir / "runs.jsonl").open("x") as jf:
        for r in records:
            jf.write(json.dumps(r) + "\n")
        for f in followups:
            jf.write(json.dumps({"is_followup": True, **f}) + "\n")

    summary = {
        "protocol_version": "S6-v2.0",
        "seed_protocol": protocol,
        "primary_elapsed_s": primary_elapsed,
        "primary_budget_s": PRIMARY_BUDGET_SECONDS,
        "within_primary_budget": primary_elapsed <= PRIMARY_BUDGET_SECONDS,
        "followup_elapsed_s": followup_elapsed_total,
        "total_elapsed_s": total_elapsed,
        "total_budget_s": TOTAL_BUDGET_SECONDS,
        "within_total_budget": total_elapsed <= TOTAL_BUDGET_SECONDS,
        "primary_runs_count": len(records),
        "followup_runs_count": len(followups),
        "records": records,
        "followups": followups,
    }
    (out_dir / "campaign_summary.json").write_text(json.dumps(summary, indent=2) + "\n")

    # Enforce the exact same unified verifier gate before declaring execution successful!
    verify_existing_campaign(
        repo_root,
        out_dir,
        protocol=protocol,
        emitter_bin=emitter_bin,
        verify_live_streams=True,
        enforce_budget=enforce_budget,
    )
    print(
        f"S6 campaign completed: primary={primary_elapsed:.2f}s/{PRIMARY_BUDGET_SECONDS:.0f}s "
        f"(within_primary={primary_elapsed <= PRIMARY_BUDGET_SECONDS}), "
        f"total={total_elapsed:.2f}s/{TOTAL_BUDGET_SECONDS:.0f}s "
        f"(within_total={total_elapsed <= TOTAL_BUDGET_SECONDS}, "
        f"primary_runs={len(records)}, followups={len(followups)})"
    )


def run_extended(
    repo_root: Path,
    tools_dir: Path,
    out_dir: Path,
    kind: str,
    variant: str,
    rep: str,
    *,
    protocol: str = "v2",
) -> None:
    out_dir.mkdir(mode=0o700)
    emitter_bin = resolve_emitter_binary(repo_root)
    gen_name = f"{variant}_{rep}"
    if kind == "crush":
        rc, dt, txt = run_fifo_consumer(
            emitter_bin,
            variant,
            "bulk_4096",
            rep,
            200 * 1024 * 1024 * 1024,
            [str(tools_dir / "testu01_stdin_runner"), "crush", gen_name],
            out_dir / f"{variant}__{rep}__crush.txt",
            timeout_s=7200,
            protocol=protocol,
        )
        if rc != 0:
            raise RuntimeError(f"Crush exited {rc}")
        print(json.dumps({"elapsed_s": round(dt, 2), **parse_testu01_log(txt, "crush", gen_name, 144)}, indent=2))
    elif kind == "bigcrush":
        rc, dt, txt = run_fifo_consumer(
            emitter_bin,
            variant,
            "bulk_4096",
            rep,
            1536 * 1024 * 1024 * 1024,
            [str(tools_dir / "testu01_stdin_runner"), "bigcrush", gen_name],
            out_dir / f"{variant}__{rep}__bigcrush.txt",
            timeout_s=43200,
            protocol=protocol,
        )
        if rc != 0:
            raise RuntimeError(f"BigCrush exited {rc}")
        print(json.dumps({"elapsed_s": round(dt, 2), **parse_testu01_log(txt, "bigcrush", gen_name, 160)}, indent=2))
    elif kind == "practrand-256g":
        rc, dt, txt = run_fifo_consumer(
            emitter_bin,
            variant,
            "bulk_4096",
            rep,
            257 * 1024 * 1024 * 1024,
            [str(tools_dir / "RNG_test"), "stdin64", "-tlmin", "1M", "-tlmax", "256G", "-multithreaded"],
            out_dir / f"{variant}__{rep}__practrand_256G.txt",
            timeout_s=7200,
            protocol=protocol,
        )
        if rc != 0:
            raise RuntimeError(f"PractRand 256G exited {rc}")
        print(json.dumps({"elapsed_s": round(dt, 2), **parse_practrand_log(txt, 38)}, indent=2))
    elif kind == "sts-1000":
        res = run_nist_sts(
            emitter_bin,
            tools_dir / "sts_assess",
            tools_dir / "sts_skel",
            variant,
            "bulk_4096",
            rep,
            1_000,
            1_000_000,
            out_dir / f"{variant}__{rep}__sts1000_finalAnalysisReport.txt",
            out_dir / f"{variant}__{rep}__sts1000_stdout.txt",
            protocol=protocol,
        )
        print(json.dumps(res, indent=2))
    else:
        raise ValueError(f"unknown extended battery: {kind}")


# ----------------------------------------------------------------------
# Automated Self-Test & Negative Verifier Regression Suite (S6-V1..V6)
# ----------------------------------------------------------------------


def _synth_practrand_log(max_exp: int, *, inject_at_exp: int | None = None, inject_line: str = "") -> str:
    out = [
        "RNG_test using PractRand version 0.94",
        "RNG = RNG_stdin64, seed = unknown",
        "test set = core, folding = standard (64 bit)",
        "",
    ]
    for exp in range(20, max_exp + 1):
        out.append("rng=RNG_stdin64, seed=unknown")
        out.append(f"length= {1 << (exp - 20)} units (2^{exp} bytes), time= 0.1 seconds")
        if inject_at_exp == exp and inject_line:
            out.append("  Test Name                         Raw       Processed     Evaluation")
            out.append(f"  {inject_line}")
            out.append("  ...and 150 test result(s) without anomalies")
        else:
            out.append("  no anomalies in 150 test result(s)")
        out.append("")
    return "\n".join(out)


def _synth_testu01_log(
    bat: str,
    gen: str,
    ntests: int,
    *,
    override_pvals: dict[int, float] | None = None,
) -> str:
    title = TESTU01_TITLES[bat]
    p_map = {i: 0.5 for i in range(ntests)}
    if override_pvals:
        p_map.update(override_pvals)
    has_out = any(p < 1e-3 or p > 1.0 - 1e-3 for p in p_map.values())
    banner = (
        " The following tests gave p-values outside [0.001, 0.9990]:"
        if has_out
        else " All tests were passed"
    )
    words = MIN_WORDS_BY_BATTERY[bat] + 12345
    lines = [
        f"========= Summary results of {title} =========",
        " Version:          TestU01 1.2.3",
        f" Generator:        {gen}",
    ]
    if bat in EXPECTED_BITS_BY_BATTERY:
        lines.append(f" Number of bits:   {EXPECTED_BITS_BY_BATTERY[bat]}")
    lines.extend(
        [
            f" Number of statistics:  {ntests}",
            banner,
            f"=== MACHINE_PVAL_SUMMARY battery={bat} gen={gen} ntests={ntests} words_consumed={words} ===",
        ]
    )
    canon_names = EXPECTED_TESTU01_SUBTEST_NAMES[bat]
    for i in range(ntests):
        lines.append(f"PVAL_ENTRY idx={i} p={p_map[i]:.17g} name={canon_names[i]}")
    return "\n".join(lines) + "\n"


def _synth_sts_stdout() -> str:
    return (
        "           G E N E R A T O R    S E L E C T I O N \n"
        "           ______________________________________\n"
        "    [0] Input File                 [1] Linear Congruential\n"
        "   Enter Choice: \n"
        "\t\tUser Prescribed Input File: input.bin\n"
        "                S T A T I S T I C A L   T E S T S\n"
        "                _________________________________\n"
        + ("    [x] Parameter summary line padding for STS 2.1.2 execution log...\n" * 8)
        + "     Statistical Testing In Progress.........\n"
        + "     Statistical Testing Complete!!!!!!!!!!!!\n"
    )


def _synth_sts_report(
    *,
    m: int = 100,
    excursion_j: int = 67,
    flag_rows_prop: dict[int, int] | None = None,
    hard_fail_neg: bool = False,
) -> str:
    flag_rows_prop = flag_rows_prop or {}
    lines = [
        "# input_sha256: " + ("0" * 64) + f" ({m * 125_000} bytes = {m} x 1000000 bits)",
        "------------------------------------------------------------------------------",
        " C1  C2  C3  C4  C5  C6  C7  C8  C9 C10  P-VALUE  PROPORTION  STATISTICAL TEST",
        "------------------------------------------------------------------------------",
    ]
    for zero_idx, fam in enumerate(EXPECTED_STS_FAMILIES):
        row_idx = zero_idx + 1
        is_exc = fam in ("RandomExcursions", "RandomExcursionsVariant")
        den = excursion_j if is_exc else m
        min_pass = int((0.99 - 3.0 * math.sqrt(0.99 * 0.01 / den)) * den)
        if hard_fail_neg and not is_exc:
            bins = [den, 0, 0, 0, 0, 0, 0, 0, 0, 0]
            num = 0
        else:
            q, r = divmod(den, 10)
            bins = [q + (1 if i < r else 0) for i in range(10)]
            num = flag_rows_prop.get(row_idx, den)
        exp_sts = float(den // 10)
        chi2_sts = sum((c - exp_sts) ** 2 / exp_sts for c in bins)
        pt = igamc_half9(chi2_sts / 2.0)
        pt_star = "*" if pt < 0.0001 else " "
        prop_star = "*" if num < min_pass else " "
        bins_str = "".join(f"{c:3d} " for c in bins).rstrip()
        lines.append(f"{bins_str}  {pt:0.6f} {pt_star}  {num}/{den}  {prop_star}  {fam}")
    lines.append("- - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - -")
    return "\n".join(lines) + "\n"


def _rebuild_synthetic_summary_and_jsonl(
    root: Path,
    *,
    primary_elapsed_s: float = 250.0,
    followup_elapsed_s: float | None = None,
) -> None:
    records: list[dict] = []
    followups: list[dict] = []

    pr_neg = parse_practrand_log((root / "practrand/neg_lcg16__ctrl0__16M.txt").read_text(), 24, is_neg_control=True)
    records.append({"battery": "practrand", "target": "neg_lcg16", "rc": 0, "elapsed_s": 1.0, **pr_neg})
    for bat, ntests in (("smallcrush", 15), ("rabbit", 39), ("alphabit", 17)):
        tu_neg = parse_testu01_log(
            (root / f"testu01/neg_lcg16__ctrl0__{bat}.txt").read_text(), bat, "neg_lcg16", ntests, is_neg_control=True
        )
        records.append({"battery": f"testu01_{bat}", "target": "neg_lcg16", "elapsed_s": 2.0, **tu_neg})
    s_neg_txt = (root / "sts/neg_lcg16__ctrl0__finalAnalysisReport.txt").read_text()
    nsha, nnbytes = parse_sts_input_header(s_neg_txt, "neg_lcg16__ctrl0__finalAnalysisReport.txt")
    sts_neg = parse_sts_report_text(
        s_neg_txt,
        "neg_lcg16__ctrl0__finalAnalysisReport.txt",
        expected_sequences_m=100,
        is_neg_control=True,
        elapsed_s=15.0,
        nbytes=nnbytes,
        input_sha256=nsha,
    )
    records.append({"battery": "nist_sts", "target": "neg_lcg16", **sts_neg})

    for v in ("xdrbg256", "xdrbg512"):
        for stream_id, _, _ in STREAMS_PER_VARIANT:
            tlmax, max_exp = ("16G", 34) if stream_id == "bulk_rep0" else ("4G", 32)
            pr_p = parse_practrand_log((root / f"practrand/{v}__{stream_id}__{tlmax}.txt").read_text(), max_exp)
            records.append({"battery": "practrand", "variant": v, "stream_id": stream_id, "tlmax": tlmax, "elapsed_s": 15.0, **pr_p})
            if pr_p["suspicious_or_worse"]:
                for f_rep in FOLLOWUP_REPS:
                    fp = parse_practrand_log((root / f"practrand/{v}__{stream_id}__{f_rep}__{tlmax}.txt").read_text(), max_exp)
                    followups.append(
                        {"battery": "practrand", "variant": v, "trigger_stream": stream_id, "followup_rep": f_rep, "tlmax": tlmax, "elapsed_s": 15.0, **fp}
                    )

    for v in ("xdrbg256", "xdrbg512"):
        for stream_id, _, _ in STREAMS_PER_VARIANT:
            for bat, ntests in (("smallcrush", 15), ("rabbit", 39), ("alphabit", 17)):
                tu_p = parse_testu01_log(
                    (root / f"testu01/{v}__{stream_id}__{bat}.txt").read_text(), bat, f"{v}_{stream_id}", ntests
                )
                records.append({"battery": f"testu01_{bat}", "variant": v, "stream_id": stream_id, "elapsed_s": 5.0, **tu_p})
                if tu_p["outliers_outside_1e3"]:
                    for f_rep in FOLLOWUP_REPS:
                        fp = parse_testu01_log(
                            (root / f"testu01/{v}__{stream_id}__{f_rep}__{bat}.txt").read_text(),
                            bat,
                            f"{v}_{stream_id}_{f_rep}",
                            ntests,
                        )
                        followups.append(
                            {"battery": f"testu01_{bat}", "variant": v, "trigger_stream": stream_id, "followup_rep": f_rep, "elapsed_s": 5.0, **fp}
                        )

    for v in ("xdrbg256", "xdrbg512"):
        for stream_id, _, _ in STS_STREAMS_PER_VARIANT:
            rfname = f"{v}__{stream_id}__finalAnalysisReport.txt"
            stxt = (root / "sts" / rfname).read_text()
            rsha, rnbytes = parse_sts_input_header(stxt, rfname)
            sts_p = parse_sts_report_text(
                stxt, rfname, expected_sequences_m=100, elapsed_s=20.0, nbytes=rnbytes, input_sha256=rsha
            )
            records.append({"battery": "nist_sts", "variant": v, "stream_id": stream_id, **sts_p})
            if sts_p["flagged_count"] > 0:
                for f_rep in FOLLOWUP_REPS:
                    frfname = f"{v}__{stream_id}__{f_rep}__finalAnalysisReport.txt"
                    ftxt = (root / "sts" / frfname).read_text()
                    fsha, fnbytes = parse_sts_input_header(ftxt, frfname)
                    fp = parse_sts_report_text(
                        ftxt, frfname, expected_sequences_m=100, elapsed_s=20.0, nbytes=fnbytes, input_sha256=fsha
                    )
                    followups.append(
                        {"battery": "nist_sts", "variant": v, "trigger_stream": stream_id, "followup_rep": f_rep, **fp}
                    )

    if followup_elapsed_s is None:
        followup_elapsed_s = 0.0 if not followups else round(sum(f["elapsed_s"] for f in followups), 2)
    total_elapsed_s = round(primary_elapsed_s + followup_elapsed_s, 2)

    (root / "runs.jsonl").write_text(
        "".join(json.dumps(r) + "\n" for r in records)
        + "".join(json.dumps({"is_followup": True, **f}) + "\n" for f in followups)
    )
    summary = {
        "protocol_version": "S6-v2.0",
        "seed_protocol": "v2",
        "primary_elapsed_s": primary_elapsed_s,
        "primary_budget_s": PRIMARY_BUDGET_SECONDS,
        "within_primary_budget": primary_elapsed_s <= PRIMARY_BUDGET_SECONDS,
        "followup_elapsed_s": followup_elapsed_s,
        "total_elapsed_s": total_elapsed_s,
        "total_budget_s": TOTAL_BUDGET_SECONDS,
        "within_total_budget": total_elapsed_s <= TOTAL_BUDGET_SECONDS,
        "primary_runs_count": len(records),
        "followup_runs_count": len(followups),
        "records": records,
        "followups": followups,
    }
    (root / "campaign_summary.json").write_text(json.dumps(summary, indent=2) + "\n")


def _populate_valid_synthetic_campaign(root: Path) -> None:
    (root / "practrand").mkdir(parents=True)
    (root / "testu01").mkdir()
    (root / "sts").mkdir()
    prefixes = {"neg_lcg16:control:ctrl0": "a" * 64}
    for v in ("xdrbg256", "xdrbg512"):
        for _, mode, rep in STREAMS_PER_VARIANT:
            prefixes[f"{v}:{mode}:{rep}"] = "b" * 64
    (root / "stream_prefixes_sha256.json").write_text(json.dumps(prefixes, indent=2) + "\n")

    (root / "practrand/neg_lcg16__ctrl0__16M.txt").write_text(
        _synth_practrand_log(20, inject_at_exp=20, inject_line="Gap-16:A R=+88592 p = 0 FAIL !!!!!!!!")
    )
    for bat, ntests in (("smallcrush", 15), ("rabbit", 39), ("alphabit", 17)):
        (root / f"testu01/neg_lcg16__ctrl0__{bat}.txt").write_text(
            _synth_testu01_log(bat, "neg_lcg16", ntests, override_pvals={0: 0.0})
        )
    (root / "sts/neg_lcg16__ctrl0__finalAnalysisReport.txt").write_text(_synth_sts_report(hard_fail_neg=True))
    (root / "sts/neg_lcg16__ctrl0__stdout.txt").write_text(_synth_sts_stdout())

    for v in ("xdrbg256", "xdrbg512"):
        for stream_id, _, _ in STREAMS_PER_VARIANT:
            tlmax, max_exp = ("16G", 34) if stream_id == "bulk_rep0" else ("4G", 32)
            (root / f"practrand/{v}__{stream_id}__{tlmax}.txt").write_text(_synth_practrand_log(max_exp))
            for bat, ntests in (("smallcrush", 15), ("rabbit", 39), ("alphabit", 17)):
                (root / f"testu01/{v}__{stream_id}__{bat}.txt").write_text(
                    _synth_testu01_log(bat, f"{v}_{stream_id}", ntests)
                )
        for stream_id, _, _ in STS_STREAMS_PER_VARIANT:
            (root / f"sts/{v}__{stream_id}__finalAnalysisReport.txt").write_text(_synth_sts_report())
            (root / f"sts/{v}__{stream_id}__stdout.txt").write_text(_synth_sts_stdout())

    _rebuild_synthetic_summary_and_jsonl(root)


def _must_replace(src: str, old: str, new: str) -> str:
    if old not in src:
        raise RuntimeError(f"_must_replace failed to locate substring {old!r}")
    return src.replace(old, new, 1)


def _expect_raises(fn, substr: str) -> None:
    try:
        fn()
    except RuntimeError as exc:
        if substr not in str(exc):
            raise RuntimeError(f"expected error containing {substr!r}, got: {exc}") from exc
        return
    raise RuntimeError(f"expected RuntimeError({substr!r}), but call succeeded")


def run_self_tests(repo_root: Path, emitter_bin: Path | None) -> None:
    if emitter_bin is None:
        emitter_bin = resolve_emitter_binary(repo_root)

    # 1. S6-V2: Verify both v2 and v1 KDFs + OpenSSL SHAKE256 XDRBG-256 against compiled Rust emitter
    verify_kdf_and_xdrbg256_prefix_against_emitter(emitter_bin, protocol="v2")
    verify_kdf_and_xdrbg256_prefix_against_emitter(emitter_bin, protocol="v1")
    if derive_public_seed_py("v2", canonical_seed_label_py("v2", "xdrbg256", "bulk_4096", "rep0"), 0, 48) == (
        derive_public_seed_py("v1", canonical_seed_label_py("v1", "xdrbg256", "bulk_4096", "rep0"), 0, 48)
    ):
        raise RuntimeError("v2 and v1 KDF outputs collided")

    with tempfile.TemporaryDirectory() as td:
        base = Path(td)

        # Baseline complete 43-run campaign must pass
        ok_dir = base / "ok"
        _populate_valid_synthetic_campaign(ok_dir)
        verify_existing_campaign(repo_root, ok_dir, verify_live_streams=False, enforce_budget=True)

        # 2. S6-V1 negative tests: partial campaign, missing control, missing primary, orphan file
        partial = base / "partial_v1_exploit"
        (partial / "sts").mkdir(parents=True)
        shutil.copy(ok_dir / "stream_prefixes_sha256.json", partial)
        shutil.copy(ok_dir / "sts/xdrbg512__bulk_rep0__finalAnalysisReport.txt", partial / "sts")
        _expect_raises(
            lambda: verify_existing_campaign(repo_root, partial, verify_live_streams=False),
            "missing required campaign subdirectory",
        )

        miss_ctrl = base / "miss_ctrl"
        shutil.copytree(ok_dir, miss_ctrl)
        (miss_ctrl / "testu01/neg_lcg16__ctrl0__smallcrush.txt").unlink()
        _expect_raises(
            lambda: verify_existing_campaign(repo_root, miss_ctrl, verify_live_streams=False),
            "missing negative-control TestU01 log",
        )

        miss1 = base / "miss1"
        shutil.copytree(ok_dir, miss1)
        (miss1 / "testu01/xdrbg512__boundary_alpha_reseed_rep0__alphabit.txt").unlink()
        _expect_raises(
            lambda: verify_existing_campaign(repo_root, miss1, verify_live_streams=False),
            "missing mandatory TestU01 primary log",
        )

        orphan = base / "orphan"
        shutil.copytree(ok_dir, orphan)
        (orphan / "practrand/extra_untracked.txt").write_text(_synth_practrand_log(32))
        _expect_raises(
            lambda: verify_existing_campaign(repo_root, orphan, verify_live_streams=False),
            "PractRand file inventory mismatch",
        )

        # 3. S6-V3 positive & negative tests: PractRand suspicious + 2 follow-ups (unified policy)
        pr_fup = base / "pr_fup"
        shutil.copytree(ok_dir, pr_fup)
        (pr_fup / "practrand/xdrbg256__bulk_rep1__4G.txt").write_text(
            _synth_practrand_log(32, inject_at_exp=25, inject_line="BCFN(2+0,13-2,T) R= +14.2 p = 2.0e-6 suspicious")
        )
        _expect_raises(
            lambda: verify_existing_campaign(repo_root, pr_fup, verify_live_streams=False),
            "missing required PractRand follow-up log",
        )
        for f_rep in FOLLOWUP_REPS:
            (pr_fup / f"practrand/xdrbg256__bulk_rep1__{f_rep}__4G.txt").write_text(_synth_practrand_log(32))
        _rebuild_synthetic_summary_and_jsonl(pr_fup)
        verify_existing_campaign(repo_root, pr_fup, verify_live_streams=False, enforce_budget=True)

        (pr_fup / "practrand/xdrbg256__bulk_rep1__followup_rep4__4G.txt").write_text(
            _synth_practrand_log(32, inject_at_exp=30, inject_line="BCFN(2+0,13-2,T) R= +13.9 p = 3.1e-6 suspicious")
        )
        _expect_raises(
            lambda: verify_existing_campaign(repo_root, pr_fup, verify_live_streams=False),
            "PractRand follow-up",
        )

        # 4. S6-V3 STS 1-tier stopping rule (positive non-overlapping + negative reproducing & >4 rows)
        sts_fup = base / "sts_fup"
        shutil.copytree(ok_dir, sts_fup)
        (sts_fup / "sts/xdrbg256__bulk_rep1__finalAnalysisReport.txt").write_text(
            _synth_sts_report(flag_rows_prop={94: 95})
        )
        (sts_fup / "sts/xdrbg256__bulk_rep1__followup_rep3__finalAnalysisReport.txt").write_text(
            _synth_sts_report(flag_rows_prop={145: 95})
        )
        (sts_fup / "sts/xdrbg256__bulk_rep1__followup_rep3__stdout.txt").write_text(_synth_sts_stdout())
        (sts_fup / "sts/xdrbg256__bulk_rep1__followup_rep4__finalAnalysisReport.txt").write_text(_synth_sts_report())
        (sts_fup / "sts/xdrbg256__bulk_rep1__followup_rep4__stdout.txt").write_text(_synth_sts_stdout())
        _rebuild_synthetic_summary_and_jsonl(sts_fup)
        verify_existing_campaign(repo_root, sts_fup, verify_live_streams=False, enforce_budget=True)

        (sts_fup / "sts/xdrbg256__bulk_rep1__followup_rep4__finalAnalysisReport.txt").write_text(
            _synth_sts_report(flag_rows_prop={94: 95})
        )
        _expect_raises(
            lambda: verify_existing_campaign(repo_root, sts_fup, verify_live_streams=False),
            "reproduced flagged row(s) [94]",
        )
        (sts_fup / "sts/xdrbg256__bulk_rep1__followup_rep4__finalAnalysisReport.txt").write_text(
            _synth_sts_report(flag_rows_prop={10: 95, 11: 95, 12: 95, 13: 95, 14: 95})
        )
        _expect_raises(
            lambda: verify_existing_campaign(repo_root, sts_fup, verify_live_streams=False),
            "NIST STS follow-up",
        )

        # 5. R1 negative tests: empty run records, tampered summary field, and jsonl mismatch
        empty_recs = base / "empty_recs"
        shutil.copytree(ok_dir, empty_recs)
        er_json = json.loads((empty_recs / "campaign_summary.json").read_text())
        er_json["records"] = [{}] * 43
        (empty_recs / "campaign_summary.json").write_text(json.dumps(er_json))
        (empty_recs / "runs.jsonl").write_text("{}\n" * 43)
        _expect_raises(
            lambda: verify_existing_campaign(repo_root, empty_recs, verify_live_streams=False),
            "missing valid 'battery' string",
        )

        tampered_rec = base / "tampered_rec"
        shutil.copytree(ok_dir, tampered_rec)
        tr_json = json.loads((tampered_rec / "campaign_summary.json").read_text())
        for rec in tr_json["records"]:
            if rec.get("battery") == "testu01_smallcrush" and rec.get("variant") == "xdrbg256":
                rec["min_p"] = 0.123456
                break
        (tampered_rec / "campaign_summary.json").write_text(json.dumps(tr_json))
        (tampered_rec / "runs.jsonl").write_text("".join(json.dumps(r) + "\n" for r in tr_json["records"]))
        _expect_raises(
            lambda: verify_existing_campaign(repo_root, tampered_rec, verify_live_streams=False),
            "record float mismatch",
        )

        jsonl_div = base / "jsonl_div"
        shutil.copytree(ok_dir, jsonl_div)
        jl_lines = (jsonl_div / "runs.jsonl").read_text().splitlines()
        first_obj = json.loads(jl_lines[0])
        first_obj["elapsed_s"] = 9.99
        jl_lines[0] = json.dumps(first_obj)
        (jsonl_div / "runs.jsonl").write_text("\n".join(jl_lines) + "\n")
        _expect_raises(
            lambda: verify_existing_campaign(repo_root, jsonl_div, verify_live_streams=False),
            "runs.jsonl records do not strictly match",
        )

        # R5 negative test: `"is_followup": 1` vs `"is_followup": true` (and `true` vs `1` in ints)
        bool_alias = base / "bool_alias"
        shutil.copytree(sts_fup, bool_alias)
        (bool_alias / "sts/xdrbg256__bulk_rep1__followup_rep4__finalAnalysisReport.txt").write_text(_synth_sts_report())
        _rebuild_synthetic_summary_and_jsonl(bool_alias)
        verify_existing_campaign(repo_root, bool_alias, verify_live_streams=False, enforce_budget=True)
        (bool_alias / "runs.jsonl").write_text(
            _must_replace((bool_alias / "runs.jsonl").read_text(), '"is_followup": true', '"is_followup": 1')
        )
        _expect_raises(
            lambda: verify_existing_campaign(repo_root, bool_alias, verify_live_streams=False),
            "strict boolean/type mismatch",
        )

        # 6. R2 & R4 negative tests: wrong/contradictory Rabbit bit counts, wrong subtest name, empty STS stdout
        wrong_bits = base / "wrong_bits"
        shutil.copytree(ok_dir, wrong_bits)
        rb_file = wrong_bits / "testu01/xdrbg256__bulk_rep0__rabbit.txt"
        rb_file.write_text(_must_replace(rb_file.read_text(), "Number of bits:   33554432", "Number of bits:   128"))
        _expect_raises(
            lambda: verify_existing_campaign(repo_root, wrong_bits, verify_live_streams=False),
            "Number of bits header",
        )

        double_bits = base / "double_bits"
        shutil.copytree(ok_dir, double_bits)
        db_file = double_bits / "testu01/xdrbg256__bulk_rep0__rabbit.txt"
        db_file.write_text(
            _must_replace(
                db_file.read_text(),
                "Number of bits:   33554432",
                "Number of bits:   128\n Number of bits:   33554432",
            )
        )
        _expect_raises(
            lambda: verify_existing_campaign(repo_root, double_bits, verify_live_streams=False),
            "single unambiguous TestU01 Number of bits header",
        )

        tu_fup_badname = base / "tu_fup_badname"
        shutil.copytree(ok_dir, tu_fup_badname)
        (tu_fup_badname / "testu01/xdrbg256__bulk_rep1__rabbit.txt").write_text(
            _synth_testu01_log("rabbit", "xdrbg256_bulk_rep1", 39, override_pvals={11: 0.0005})
        )
        for f_rep in FOLLOWUP_REPS:
            (tu_fup_badname / f"testu01/xdrbg256__bulk_rep1__{f_rep}__rabbit.txt").write_text(
                _synth_testu01_log("rabbit", f"xdrbg256_bulk_rep1_{f_rep}", 39)
            )
        _rebuild_synthetic_summary_and_jsonl(tu_fup_badname)
        verify_existing_campaign(repo_root, tu_fup_badname, verify_live_streams=False, enforce_budget=True)
        f4_rab = tu_fup_badname / "testu01/xdrbg256__bulk_rep1__followup_rep4__rabbit.txt"
        f4_rab.write_text(_must_replace(f4_rab.read_text(), "name=HammingWeight", "name=Unrelated"))
        _expect_raises(
            lambda: verify_existing_campaign(repo_root, tu_fup_badname, verify_live_streams=False),
            "ordered subtest names mismatch",
        )

        empty_sts_out = base / "empty_sts_out"
        shutil.copytree(ok_dir, empty_sts_out)
        (empty_sts_out / "sts/xdrbg256__bulk_rep0__stdout.txt").write_text("")
        _expect_raises(
            lambda: verify_existing_campaign(repo_root, empty_sts_out, verify_live_streams=False),
            "truncated/empty NIST STS stdout evidence",
        )

        # 7. R3 negative tests: tampered budget limits, inconsistent elapsed arithmetic, genuine budget overrun
        changed_limits = base / "changed_limits"
        shutil.copytree(ok_dir, changed_limits)
        cl_json = json.loads((changed_limits / "campaign_summary.json").read_text())
        cl_json.update(primary_elapsed_s=700.0, total_elapsed_s=1000.0, followup_elapsed_s=300.0, primary_budget_s=800.0, total_budget_s=1200.0)
        (changed_limits / "campaign_summary.json").write_text(json.dumps(cl_json))
        _expect_raises(
            lambda: verify_existing_campaign(repo_root, changed_limits, verify_live_streams=False, enforce_budget=True),
            "tampered budget limits",
        )

        inconsistent_times = base / "inconsistent_times"
        shutil.copytree(ok_dir, inconsistent_times)
        it_json = json.loads((inconsistent_times / "campaign_summary.json").read_text())
        it_json["total_elapsed_s"] = 1.0
        (inconsistent_times / "campaign_summary.json").write_text(json.dumps(it_json))
        _expect_raises(
            lambda: verify_existing_campaign(repo_root, inconsistent_times, verify_live_streams=False, enforce_budget=True),
            "inconsistent elapsed-time arithmetic",
        )

        over_bud = base / "over_bud"
        shutil.copytree(ok_dir, over_bud)
        for rec in (ob_json := json.loads((over_bud / "campaign_summary.json").read_text()))["records"]:
            if rec.get("battery") == "practrand" and rec.get("variant") == "xdrbg256":
                rec["elapsed_s"] = 120.0
        (over_bud / "runs.jsonl").write_text("".join(json.dumps(r) + "\n" for r in ob_json["records"]))
        ob_json["primary_elapsed_s"] = 700.0
        ob_json["total_elapsed_s"] = 700.0
        ob_json["within_primary_budget"] = False
        (over_bud / "campaign_summary.json").write_text(json.dumps(ob_json))
        _expect_raises(
            lambda: verify_existing_campaign(repo_root, over_bud, verify_live_streams=False, enforce_budget=True),
            "exceeded registered wall-clock budget",
        )

        # R6 negative test: historical v1 campaign timing floor must include sequential follow-up durations
        v1_fup = base / "v1_fup"
        shutil.copytree(bool_alias, v1_fup)
        # Restore valid v1 schema on v1_fup (critical primary floor ~168s + 2 x 20s follow-ups = 208s floor)
        v2_sum = json.loads((v1_fup / "campaign_summary.json").read_text())
        v1_recs = [_project_expected_record_for_protocol(r, "v1") for r in v2_sum["records"]]
        v1_fups = [_project_expected_record_for_protocol(f, "v1") for f in v2_sum["followups"]]
        for r in v1_recs:
            if r.get("battery") == "practrand" and "variant" in r:
                r["elapsed_s"] = 50.0  # raises primary floor to > 420s + 40s follow-ups > 460s
        for f in v1_fups:
            f["elapsed_s"] = 100.0  # 200s sequential follow-up floor -> v1_floor > 620s!
        v1_jsonl = "".join(json.dumps(r) + "\n" for r in v1_recs) + "".join(
            json.dumps({"is_followup": True, **f}) + "\n" for f in v1_fups
        )
        (v1_fup / "runs.jsonl").write_text(v1_jsonl)
        # Valid v1 total_elapsed_s = 680.0 (within [v1_floor, v1_ceil], > 600s) passes without --enforce-budget
        v1_sum_ok = {
            "total_elapsed_s": 680.0,
            "within_600s_budget": False,
            "primary_runs_count": 43,
            "followup_runs_count": 2,
            "records": v1_recs,
            "followups": v1_fups,
        }
        (v1_fup / "campaign_summary.json").write_text(json.dumps(v1_sum_ok))
        verify_existing_campaign(repo_root, v1_fup, protocol="v1", verify_live_streams=False, enforce_budget=False)
        # Tampering total_elapsed_s down to 580s (below primary + sequential follow-ups) must fail closed!
        v1_sum_bad = dict(v1_sum_ok, total_elapsed_s=580.0, within_600s_budget=True)
        (v1_fup / "campaign_summary.json").write_text(json.dumps(v1_sum_bad))
        _expect_raises(
            lambda: verify_existing_campaign(repo_root, v1_fup, protocol="v1", verify_live_streams=False, enforce_budget=True),
            "implausible legacy v1 total_elapsed_s",
        )

        # 8. S6-V4 direct parser negative tests
        bad_tu_dup = _must_replace(
            _synth_testu01_log("smallcrush", "xdrbg256_bulk_rep0", 15),
            "idx=14 ",
            "idx=13 ",
        )
        _expect_raises(
            lambda: parse_testu01_log(bad_tu_dup, "smallcrush", "xdrbg256_bulk_rep0", 15),
            "contiguous 0..14",
        )
        _expect_raises(
            lambda: parse_testu01_log(
                _synth_testu01_log("smallcrush", "wrong_gen", 15), "smallcrush", "xdrbg256_bulk_rep0", 15
            ),
            "Generator header",
        )
        bad_tu_words = _must_replace(
            _synth_testu01_log("smallcrush", "xdrbg256_bulk_rep0", 15),
            f"words_consumed={MIN_WORDS_BY_BATTERY['smallcrush'] + 12345}",
            "words_consumed=999",
        )
        _expect_raises(
            lambda: parse_testu01_log(bad_tu_words, "smallcrush", "xdrbg256_bulk_rep0", 15),
            "consumed too few words",
        )
        bad_pr_gap = "\n".join(
            ln for ln in _synth_practrand_log(24).splitlines() if "2^22 bytes" not in ln
        )
        _expect_raises(lambda: parse_practrand_log(bad_pr_gap, 24), "PractRand")
        upper_susp = parse_practrand_log(
            _synth_practrand_log(20, inject_at_exp=20, inject_line="FPF-14+6/16:(4,14-7) R= -11.3 p =1-1.6e-12 VERY SUSPICIOUS"),
            20,
        )
        if upper_susp["suspicious_test_names"] != ["FPF-14+6/16:(4,14-7)"]:
            raise RuntimeError(f"failed to classify uppercase VERY SUSPICIOUS: {upper_susp}")

        good_sts = _synth_sts_report()
        bad_sts_fam = _must_replace(good_sts, "LinearComplexity", "Frequency")
        _expect_raises(
            lambda: parse_sts_report_text(bad_sts_fam, "bad_fam"),
            "family order mismatch",
        )
        bad_sts_m = _must_replace(
            good_sts,
            " 10  10  10  10  10  10  10  10  10  10  1.000000    100/100     Frequency",
            " 10  10  10  10  10  10  10  10  10   9  0.999999    99/99     Frequency",
        )
        _expect_raises(
            lambda: parse_sts_report_text(bad_sts_m, "bad_m", expected_sequences_m=100),
            "unexpected sample count",
        )
        bad_sts_star = _must_replace(
            _synth_sts_report(flag_rows_prop={1: 95}),
            "95/100  *",
            "95/100   ",
        )
        _expect_raises(
            lambda: parse_sts_report_text(bad_sts_star, "bad_star", expected_sequences_m=100),
            "printed proportion '*' flag mismatch",
        )
        bad_sts_forged_pt = _must_replace(
            good_sts,
            "1.000000    100/100     Frequency",
            "0.250000    100/100     Frequency",
        )
        _expect_raises(
            lambda: parse_sts_report_text(bad_sts_forged_pt, "forged_pt", expected_sequences_m=100),
            "forged/corrupted NIST STS P-VALUE",
        )

    print("S6 runner self-test passed: KDF v1/v2 + SHAKE256 + 27 negative/positive verifier regressions OK")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tools_dir", nargs="?", type=Path, help="directory containing RNG_test, testu01_stdin_runner, sts_assess, sts_skel")
    parser.add_argument("output_dir", nargs="?", type=Path, help="fresh output directory (or existing campaign dir with --verify-existing)")
    parser.add_argument(
        "--verify-existing",
        action="store_true",
        help="re-derive public streams and audit an existing campaign directory without overwriting it",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="run KDF/SHAKE256 cross-checks and synthetic negative/positive verifier regressions",
    )
    parser.add_argument(
        "--emitter-bin",
        type=Path,
        help="optional pre-built statistical_regression_streams binary path (avoids nested cargo invocations)",
    )
    parser.add_argument(
        "--protocol",
        choices=["v2", "v1"],
        default="v2",
        help="seed protocol version ('v2' default per PREDEFINED_PROTOCOL_V2.json; 'v1' for historical campaign_v2)",
    )
    parser.add_argument(
        "--enforce-budget",
        action="store_true",
        help="fail closed if recorded wall-clock elapsed time exceeded the registered budget",
    )
    parser.add_argument(
        "--extended",
        choices=["crush", "bigcrush", "practrand-256g", "sts-1000"],
        help="run a scheduled extended soak battery instead of the standard S6 suite",
    )
    parser.add_argument("--variant", choices=["xdrbg256", "xdrbg512"], default="xdrbg256")
    parser.add_argument("--rep", default="rep0")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    if args.self_test:
        run_self_tests(repo_root, args.emitter_bin.resolve() if args.emitter_bin else None)
        return

    if args.tools_dir is None or args.output_dir is None:
        parser.error("tools_dir and output_dir are required unless --self-test is specified")

    if args.verify_existing:
        verify_existing_campaign(
            repo_root,
            args.output_dir.resolve(),
            protocol=args.protocol,
            emitter_bin=args.emitter_bin.resolve() if args.emitter_bin else None,
            enforce_budget=args.enforce_budget,
        )
    elif args.extended:
        run_extended(
            repo_root,
            args.tools_dir.resolve(),
            args.output_dir.resolve(),
            args.extended,
            args.variant,
            args.rep,
            protocol=args.protocol,
        )
    else:
        run_standard_campaign(
            repo_root,
            args.tools_dir.resolve(),
            args.output_dir.resolve(),
            protocol=args.protocol,
            enforce_budget=args.enforce_budget,
        )


if __name__ == "__main__":
    main()
