# SPDX-FileCopyrightText: 2026 mutedloop
# SPDX-License-Identifier: Apache-2.0

"""Build and execute locked `wasm32-wasip2` integration tests in pinned Wasmtime (`#21` / `RB-04`).

Capabilities:
  1. Live WASI Preview 2 Runtime Suite (`python3 -BOO tools/wasi_preview2_runner.py --run`):
     - Bootstraps and SHA-256-verifies the official `bytecodealliance/wasmtime` `v52.0.1` release
       archive on download, canonicalizes any `--wasmtime-bin` override to an absolute filesystem
       path with a required SHA-256 pin, and re-hashes that canonical executable path immediately
       before every subprocess invocation.
     - Snapshots `Cargo.lock` before and after `--locked` builds to guarantee lockfile immutability,
       and enforces zero guest-output echoing in failure diagnostics so neither hex nor decimal byte
       arrays can leak into CI logs.
     - Compiles `clathrate-ffi --test wasi_preview2_runtime --target wasm32-wasip2` across all four
       `(debug | release) x (default rand-core | --no-default-features)` configurations, executes
       each `.wasm` component in Wasmtime, and fails closed on traps, non-zero exits, `0 passed` /
       filtered / ignored tests, missing `CLATHRATE_WASI_P2_PROBE` records, or secret output.
     - Runs a live negative trap probe (`CLATHRATE_WASI_TRAP_PROBE=abort_oqs_null`) against the
       compiled WASI component, requiring the pre-call probe marker, an exact numbered
       `clathrate_oqs_randombytes` -> `abort` Wasm backtrace, and an exact
       `wasm trap: wasm 'unreachable' instruction executed` trap line.
  2. Deterministic Verifier Self-Tests (`python3 -BOO tools/wasi_preview2_runner.py --self-test`):
     - Exercises 18 positive and negative fixtures covering trap rejection, zero-echo failure
       diagnostics (both hex and Rust decimal byte arrays), exact trap-cause and backtrace-frame
       matching, missing execution (`0` tests / missing probe marker / filtered tests), config
       attribution mismatches, canonical absolute `wasmtime` path resolution, mandatory SHA-256
       pinning, per-invocation executable re-hashing, archive traversal guards, and output path
       confinement.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from typing import Any, Callable
import urllib.request
import zipfile


PINNED_WASMTIME_VERSION = "v52.0.1"
PINNED_WASMTIME_CLI_PREFIX = "wasmtime 52.0.1"
TARGET_TRIPLE = "wasm32-wasip2"
TEST_PACKAGE = "clathrate-ffi"
TEST_TARGET_NAME = "wasi_preview2_runtime"
PROBE_MARKER = "CLATHRATE_WASI_P2_PROBE "
TRAP_PROBE_ENTER_LINE = "CLATHRATE_WASI_TRAP_PROBE_ENTER abort_oqs_null"
TRAP_PROBE_RETURNED_MARKER = "CLATHRATE_WASI_TRAP_PROBE_RETURNED"
EXPECTED_BYTE_LENGTHS = [0, 1, 32, 256, 4096]
EXPECTED_PROBE_KEYS = frozenset(
    {
        "schema_version",
        "issue",
        "target",
        "profile",
        "rand_core_enabled",
        "pointer_width_bits",
        "strict_lock_rejected",
        "hw_rng_available",
        "jitter_timer_available",
        "byte_lengths_verified",
        "status",
    }
)

# Official `bytecodealliance/wasmtime` v52.0.1 assets:
# (archive_name, archive_sha256, relative_executable_path, executable_sha256)
PINNED_WASMTIME_ARCHIVES: dict[tuple[str, str], tuple[str, str, str, str]] = {
    ("Linux", "x86_64"): (
        "wasmtime-v52.0.1-x86_64-linux.tar.xz",
        "d9ba28a44c5eef07c6ca9290264433087895a601aef48ba7ea37d92922fdca9b",
        "wasmtime-v52.0.1-x86_64-linux/wasmtime",
        "7faa47e52e2d9e97b2856e7246e49256a7e683a9f633f82a56041329207b9750",
    ),
    ("Linux", "aarch64"): (
        "wasmtime-v52.0.1-aarch64-linux.tar.xz",
        "58149ae79333e859908004dfeeac34648bf47b69a82e255a7971693365f829ca",
        "wasmtime-v52.0.1-aarch64-linux/wasmtime",
        "55d3171db82e1ebe4d0d4c6a7c95e0c9097fede6e91ee6ac401b5557929eddf9",
    ),
    ("Darwin", "arm64"): (
        "wasmtime-v52.0.1-aarch64-macos.tar.xz",
        "3b4db97627b6f58737f9fda994a861a49a38044382eaf357625233361fa57ef3",
        "wasmtime-v52.0.1-aarch64-macos/wasmtime",
        "15e9eb1cb99c0bda1cf8dae1460600ce768851fb2edb2177ef2d9bff7816311d",
    ),
    ("Darwin", "x86_64"): (
        "wasmtime-v52.0.1-x86_64-macos.tar.xz",
        "cbd8df41601b1a0dd9cd38909b53e70fb00b4fcacbd93bb1308d4f00643dac1f",
        "wasmtime-v52.0.1-x86_64-macos/wasmtime",
        "4fff47c1af5bb3de05ef4ead1e177b16a873671ef5aca5390dda1eef3f888c5a",
    ),
    ("Windows", "x86_64"): (
        "wasmtime-v52.0.1-x86_64-windows.zip",
        "7dd398f6c5347d5f0b421fb13c3805ee0e1c08198d2fc499cdcedb539bb986c6",
        "wasmtime-v52.0.1-x86_64-windows/wasmtime.exe",
        "3c117c3fa005bd5406b858203dcb7cd3efe0a6d793d586eb9598bd2072eafd83",
    ),
    ("Windows", "arm64"): (
        "wasmtime-v52.0.1-aarch64-windows.zip",
        "2a31607a3a91fb50c6a3d33b1a0307d1c1a4dee03ecc6f943914e08db0d05c0e",
        "wasmtime-v52.0.1-aarch64-windows/wasmtime.exe",
        "1332289afd9cd82917d009960a774a6e6c38687394515cbca574b815864d8dd1",
    ),
}

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
RAW_HEX_SECRET_RE = re.compile(r"[0-9a-fA-F]{32,}")
BYTE_ARRAY_SECRET_RE = re.compile(
    r"\[\s*(?:0x[0-9a-fA-F]+|\d+)(?:\s*,\s*(?:0x[0-9a-fA-F]+|\d+)){7,}\s*\]"
)
WASM_TRAP_CAUSE_RE = re.compile(
    r"^\s*(?:\d+:\s*)?wasm trap:\s*(?P<cause>[A-Za-z0-9 `_-]{1,80})\s*$"
)
WASM_UNREACHABLE_TRAP_LINE_RE = re.compile(
    r"^\s*(?:\d+:\s*)?wasm trap:\s+wasm `unreachable` instruction executed\s*$"
)
WASM_BACKTRACE_FRAME_RE = re.compile(
    r"^\s*(?P<idx>\d+):\s+0x[0-9a-fA-F]+\s+-\s+\S+!(?P<sym>\S+)\s*$"
)
LIBTEST_SUMMARY_RE = re.compile(
    r"^test result: (?P<result>ok|FAILED)\. "
    r"(?P<passed>\d+) passed; (?P<failed>\d+) failed; "
    r"(?P<ignored>\d+) ignored; (?P<measured>\d+) measured; "
    r"(?P<filtered>\d+) filtered out",
    re.MULTILINE,
)


class WasiRunnerError(RuntimeError):
    """Raised on any WASI Preview 2 build, runtime trap, missing execution, or pin failure."""

    def __init__(self, category: str, detail: str) -> None:
        super().__init__(f"[{category}] {detail}")
        self.category = category
        self.detail = detail


def _fail(category: str, detail: str) -> None:
    raise WasiRunnerError(category, detail)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    return _sha256_bytes(path.read_bytes())


def _redact_diagnostic(text: str, *, max_chars: int = 240) -> str:
    redacted = RAW_HEX_SECRET_RE.sub("[REDACTED_HEX]", text.strip())
    redacted = BYTE_ARRAY_SECRET_RE.sub("[REDACTED_ARRAY]", redacted)
    if len(redacted) > max_chars:
        return redacted[:max_chars] + "...[truncated]"
    return redacted


def _summarize_guest_failure(*, returncode: int, stdout: str, stderr: str) -> str:
    """Return zero-echo structural metadata without including arbitrary guest stdout/stderr."""
    trap_causes: list[str] = []
    for raw_ln in stderr.splitlines():
        m_trap = WASM_TRAP_CAUSE_RE.match(raw_ln)
        if m_trap is not None:
            trap_causes.append(_redact_diagnostic(m_trap.group("cause"), max_chars=80))
    lower_combined = f"{stdout}\n{stderr}".lower()
    panicked = (
        "panicked" in lower_combined
        or "rust_begin_unwind" in lower_combined
        or "entered unreachable code" in lower_combined
    )
    return (
        f"returncode={returncode}, trap_causes={trap_causes!r}, panicked={panicked}, "
        f"stdout_lines={len(stdout.splitlines())}, stderr_lines={len(stderr.splitlines())}"
    )


def _normalize_host_key(sys_name: str, machine: str) -> tuple[str, str]:
    mach_lower = machine.lower()
    if sys_name == "Linux":
        if mach_lower in ("x86_64", "amd64"):
            return ("Linux", "x86_64")
        if mach_lower in ("aarch64", "arm64"):
            return ("Linux", "aarch64")
    elif sys_name == "Darwin":
        if mach_lower in ("arm64", "aarch64"):
            return ("Darwin", "arm64")
        if mach_lower in ("x86_64", "amd64"):
            return ("Darwin", "x86_64")
    elif sys_name == "Windows":
        if mach_lower in ("amd64", "x86_64"):
            return ("Windows", "x86_64")
        if mach_lower in ("arm64", "aarch64"):
            return ("Windows", "arm64")
    return (sys_name, machine)


def extract_archive_safely(archive_path: Path, dest_dir: Path) -> None:
    dest_resolved = dest_dir.resolve()
    name = archive_path.name
    if name.endswith(".tar.xz"):
        with tarfile.open(archive_path, "r:xz") as tf:
            for member in tf.getmembers():
                member_path = Path(member.name)
                if member_path.is_absolute() or ".." in member_path.parts:
                    _fail("UNSAFE_ARCHIVE_MEMBER", f"Refusing traversal member {member.name!r}.")
                member_dest = (dest_dir / member.name).resolve()
                if not member_dest.is_relative_to(dest_resolved) or member.issym() or member.islnk():
                    _fail(
                        "UNSAFE_ARCHIVE_MEMBER",
                        f"Refusing archive member {member.name!r} escaping cache or using links.",
                    )
            if "filter" in tarfile.TarFile.extractall.__code__.co_varnames:
                tf.extractall(dest_dir, filter="data")
            else:
                tf.extractall(dest_dir)
    elif name.endswith(".zip"):
        with zipfile.ZipFile(archive_path, "r") as zf:
            for info in zf.infolist():
                member_path = Path(info.filename)
                if member_path.is_absolute() or ".." in member_path.parts:
                    _fail("UNSAFE_ARCHIVE_MEMBER", f"Refusing traversal member {info.filename!r}.")
                mode_hi = (info.external_attr >> 16) & 0o170000
                if mode_hi == 0o120000:
                    _fail("UNSAFE_ARCHIVE_MEMBER", f"Refusing zip symlink member {info.filename!r}.")
                member_dest = (dest_dir / info.filename).resolve()
                if not member_dest.is_relative_to(dest_resolved):
                    _fail(
                        "UNSAFE_ARCHIVE_MEMBER",
                        f"Refusing zip member {info.filename!r} escaping cache directory.",
                    )
            zf.extractall(dest_dir)
    else:
        _fail("UNSUPPORTED_ARCHIVE_FORMAT", f"Unsupported archive format: {name!r}.")


def ensure_pinned_wasmtime(
    repo_root: Path,
    explicit_bin: Path | None = None,
    *,
    expected_explicit_sha256: str | None = None,
) -> tuple[Path, str, bool]:
    """Return `(canonical_wasmtime_path, verified_exe_sha256, is_pinned_default)`."""
    host_key = _normalize_host_key(platform.system(), platform.machine())
    cache_root = (repo_root / "target" / "wasmtime-bin").resolve()

    if explicit_bin is not None:
        resolved_bin = explicit_bin.expanduser().resolve(strict=False)
        if not resolved_bin.is_absolute() or not resolved_bin.is_file():
            _fail("MISSING_WASMTIME_BINARY", f"Specified --wasmtime-bin does not exist: {resolved_bin}")
        req_sha = expected_explicit_sha256 or os.environ.get("CLATHRATE_WASMTIME_SHA256")
        if req_sha is None and resolved_bin.is_relative_to(cache_root) and host_key in PINNED_WASMTIME_ARCHIVES:
            req_sha = PINNED_WASMTIME_ARCHIVES[host_key][3]
        if req_sha is None:
            _fail(
                "MISSING_WASMTIME_SHA256_PIN",
                "Passing --wasmtime-bin outside target/wasmtime-bin requires --wasmtime-sha256 "
                "(or CLATHRATE_WASMTIME_SHA256) so unverified executables cannot run.",
            )
        if not HEX64_RE.fullmatch(req_sha):
            _fail(
                "INVALID_WASMTIME_SHA256_PIN",
                f"Expected 64 lowercase hex chars for wasmtime SHA-256, got {_redact_diagnostic(req_sha)!r}.",
            )
        actual_sha = _sha256_file(resolved_bin)
        if actual_sha != req_sha:
            _fail(
                "WASMTIME_BINARY_SHA256_MISMATCH",
                f"Executable SHA-256 mismatch for {resolved_bin}: expected {req_sha}, got {actual_sha}.",
            )
        is_pinned = host_key in PINNED_WASMTIME_ARCHIVES and actual_sha == PINNED_WASMTIME_ARCHIVES[host_key][3]
        return (resolved_bin, req_sha, is_pinned)

    if host_key not in PINNED_WASMTIME_ARCHIVES:
        _fail(
            "UNSUPPORTED_WASMTIME_HOST",
            f"No pinned Wasmtime {PINNED_WASMTIME_VERSION} archive registered for host {host_key}. "
            "Pass --wasmtime-bin (and --wasmtime-sha256) explicitly.",
        )

    archive_name, expected_arc_sha, rel_exe, expected_exe_sha = PINNED_WASMTIME_ARCHIVES[host_key]
    cache_dir = (repo_root / "target" / "wasmtime-bin" / PINNED_WASMTIME_VERSION).resolve(strict=False)
    bin_path = (cache_dir / rel_exe).resolve(strict=False)

    if not bin_path.is_file():
        cache_dir.mkdir(parents=True, exist_ok=True)
        archive_path = cache_dir / archive_name
        url = (
            f"https://github.com/bytecodealliance/wasmtime/releases/download/"
            f"{PINNED_WASMTIME_VERSION}/{archive_name}"
        )
        try:
            with urllib.request.urlopen(url, timeout=90) as resp:
                payload = resp.read()
        except Exception as exc:
            _fail("WASMTIME_DOWNLOAD_FAILED", f"Failed to download {url}: {exc}")

        actual_arc_sha = _sha256_bytes(payload)
        if actual_arc_sha != expected_arc_sha:
            _fail(
                "WASMTIME_ARCHIVE_SHA256_MISMATCH",
                f"Archive SHA-256 mismatch for {archive_name}: expected {expected_arc_sha}, got {actual_arc_sha}.",
            )
        archive_path.write_bytes(payload)
        extract_archive_safely(archive_path, cache_dir)
        bin_path = (cache_dir / rel_exe).resolve(strict=False)
        if os.name != "nt" and bin_path.is_file():
            bin_path.chmod(0o755)

    if not bin_path.is_absolute() or not bin_path.is_file():
        _fail("MISSING_WASMTIME_BINARY", f"Extracted Wasmtime executable missing at {bin_path}.")

    actual_exe_sha = _sha256_file(bin_path)
    if actual_exe_sha != expected_exe_sha:
        _fail(
            "WASMTIME_BINARY_SHA256_MISMATCH",
            f"Cached Wasmtime SHA-256 mismatch before invocation: expected {expected_exe_sha}, got {actual_exe_sha}.",
        )
    return (bin_path, expected_exe_sha, True)


def run_verified_wasmtime(
    wasmtime_bin: Path,
    expected_exe_sha256: str,
    args: list[str],
    *,
    cwd: Path,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Resolve `wasmtime_bin` to an absolute canonical path and re-verify SHA-256 before spawning."""
    resolved_bin = wasmtime_bin.expanduser().resolve(strict=False)
    if not resolved_bin.is_absolute() or not resolved_bin.is_file():
        _fail("MISSING_WASMTIME_BINARY", f"Wasmtime executable disappeared before invocation: {resolved_bin}")
    actual_sha = _sha256_file(resolved_bin)
    if actual_sha != expected_exe_sha256:
        _fail(
            "WASMTIME_BINARY_SHA256_MISMATCH",
            f"Wasmtime executable SHA-256 changed before invocation: expected {expected_exe_sha256}, got {actual_sha}.",
        )
    return subprocess.run([str(resolved_bin), *args], cwd=cwd, env=env, capture_output=True, text=True)


def resolve_confined_json_out(repo_root: Path, raw_path: str) -> Path:
    trimmed = raw_path.strip()
    if not trimmed:
        _fail("UNSAFE_JSON_OUT_PATH", "--json-out path must not be empty.")
    cand = Path(trimmed)
    if ".." in cand.parts:
        _fail("UNSAFE_JSON_OUT_PATH", "--json-out must not contain '..' parent traversal components.")
    joined = cand if cand.is_absolute() else (repo_root / cand)
    parent_resolved = joined.parent.resolve() if joined.parent.exists() else joined.resolve().parent
    target_root = (repo_root / "target").resolve()
    tmp_root = Path(tempfile.gettempdir()).resolve()
    if not (parent_resolved.is_relative_to(target_root) or parent_resolved.is_relative_to(tmp_root)):
        _fail(
            "UNSAFE_JSON_OUT_PATH",
            f"--json-out must reside under {target_root} or system temp ({tmp_root}); got {joined}.",
        )
    return joined


def parse_cargo_test_wasm_artifact(jsonl_stdout: str) -> Path:
    candidates: list[Path] = []
    for raw_line in jsonl_stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            _fail("INVALID_CARGO_JSON_MESSAGE", f"Malformed cargo --message-format=json line: {exc}")
        if msg.get("reason") != "compiler-artifact":
            continue
        tgt = msg.get("target") or {}
        profile = msg.get("profile") or {}
        exe = msg.get("executable")
        if tgt.get("name") == TEST_TARGET_NAME and profile.get("test") is True and isinstance(exe, str) and exe:
            candidates.append(Path(exe))

    if len(candidates) != 1:
        _fail(
            "MISSING_WASI_TEST_ARTIFACT",
            f"Expected exactly 1 compiled {TEST_TARGET_NAME}.wasm artifact, found {len(candidates)}: {candidates}",
        )
    wasm_path = candidates[0]
    if wasm_path.suffix != ".wasm" or not wasm_path.is_file():
        _fail("MISSING_WASI_TEST_ARTIFACT", f"Compiled WASI test artifact missing or not .wasm: {wasm_path}")
    return wasm_path


def validate_wasi_execution_output(
    *,
    returncode: int,
    stdout: str,
    stderr: str,
    expected_profile: str,
    expected_rand_core: bool,
) -> dict[str, Any]:
    combined = f"{stdout}\n{stderr}"
    lower_combined = combined.lower()
    if returncode != 0 or "wasm trap:" in lower_combined or "unreachable" in lower_combined:
        _fail(
            "WASI_RUNTIME_TRAP_OR_NONZERO_EXIT",
            f"Wasmtime execution failed ({_summarize_guest_failure(returncode=returncode, stdout=stdout, stderr=stderr)}).",
        )

    # Reject accidental raw hex dumps (>=32 hex chars) or numeric byte arrays (>=8 elements)
    # in guest stdout/stderr without echoing the leaked value.
    non_probe_text = "\n".join(
        ln for ln in combined.splitlines() if not ln.startswith(PROBE_MARKER)
    )
    hex_match = RAW_HEX_SECRET_RE.search(combined)
    if hex_match is not None:
        _fail(
            "SECRET_MATERIAL_LEAK_DETECTED",
            f"Unexpected >=32-hex substring in WASI test output (len={len(hex_match.group(0))}).",
        )
    arr_match = BYTE_ARRAY_SECRET_RE.search(non_probe_text)
    if arr_match is not None:
        _fail(
            "SECRET_MATERIAL_LEAK_DETECTED",
            f"Unexpected numeric byte-array literal in WASI test output (len={len(arr_match.group(0))}).",
        )

    m_summary = LIBTEST_SUMMARY_RE.search(stdout)
    if m_summary is None:
        _fail(
            "MISSING_WASI_EXECUTION_EVIDENCE",
            "Missing Rust libtest summary line (`test result: ok. ...`) in WASI stdout.",
        )
    if (
        m_summary.group("result") != "ok"
        or int(m_summary.group("passed")) != 1
        or int(m_summary.group("failed")) != 0
        or int(m_summary.group("ignored")) != 0
        or int(m_summary.group("filtered")) != 0
    ):
        _fail(
            "MISSING_WASI_EXECUTION_EVIDENCE",
            f"Unexpected libtest counts (must run 1 test with 0 ignored/filtered/failed): {m_summary.group(0)!r}",
        )

    probe_lines = [ln for ln in stdout.splitlines() if ln.startswith(PROBE_MARKER)]
    if len(probe_lines) != 1:
        _fail(
            "MISSING_WASI_EXECUTION_EVIDENCE",
            f"Expected exactly 1 {PROBE_MARKER.strip()} record on stdout, found {len(probe_lines)}.",
        )

    raw_json = probe_lines[0][len(PROBE_MARKER) :].strip()
    try:
        record = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        _fail("INVALID_WASI_PROBE_JSON", f"Malformed JSON in {PROBE_MARKER.strip()} (pos={exc.pos}).")

    if not isinstance(record, dict) or set(record.keys()) != EXPECTED_PROBE_KEYS:
        _fail(
            "INVALID_WASI_PROBE_SCHEMA",
            f"Probe keys do not match expected schema ({len(record) if isinstance(record, dict) else 0} keys).",
        )

    if (
        record.get("schema_version") != 1
        or record.get("issue") != 21
        or record.get("target") != TARGET_TRIPLE
        or record.get("pointer_width_bits") != 32
        or record.get("strict_lock_rejected") is not True
        or record.get("hw_rng_available") is not False
        or type(record.get("jitter_timer_available")) is not bool
        or record.get("byte_lengths_verified") != EXPECTED_BYTE_LENGTHS
        or record.get("status") != "PASS"
    ):
        _fail(
            "INVALID_WASI_PROBE_VALUES",
            "Probe invariant check failed on schema_version/target/pointer_width/flags/byte_lengths/status.",
        )

    if record.get("profile") != expected_profile or record.get("rand_core_enabled") is not expected_rand_core:
        got_profile = record.get("profile") if record.get("profile") in ("debug", "release") else "<invalid>"
        got_rc = record.get("rand_core_enabled") if isinstance(record.get("rand_core_enabled"), bool) else "<invalid>"
        _fail(
            "PROBE_ATTRIBUTED_CONFIG_MISMATCH",
            f"Expected profile={expected_profile!r}, rand_core_enabled={expected_rand_core!r}, "
            f"got profile={got_profile!r}, rand_core_enabled={got_rc!r}.",
        )

    return record


def validate_negative_trap_probe(*, returncode: int, stdout: str, stderr: str) -> None:
    combined = f"{stdout}\n{stderr}"
    lower_combined = combined.lower()
    stdout_lines = [ln.strip() for ln in stdout.splitlines()]
    meta = _summarize_guest_failure(returncode=returncode, stdout=stdout, stderr=stderr)

    if TRAP_PROBE_RETURNED_MARKER in combined:
        _fail(
            "TRAP_PROBE_DID_NOT_TRAP",
            "`clathrate_oqs_randombytes(NULL, 16)` returned to caller instead of aborting.",
        )
    if returncode == 0:
        _fail(
            "TRAP_PROBE_DID_NOT_TRAP",
            "Deliberate `CLATHRATE_WASI_TRAP_PROBE=abort_oqs_null` exited with 0 instead of trapping.",
        )
    if TRAP_PROBE_ENTER_LINE not in stdout_lines:
        _fail(
            "TRAP_PROBE_DID_NOT_TRAP",
            f"Process exited before entering abort_oqs_null probe ({meta}).",
        )
    if (
        "panicked" in lower_combined
        or "rust_begin_unwind" in lower_combined
        or "entered unreachable code" in lower_combined
    ):
        _fail(
            "TRAP_PROBE_DID_NOT_TRAP",
            f"Probe trapped via Rust panic rather than `clathrate_oqs_randombytes` abort ({meta}).",
        )

    trap_lines = [ln for ln in stderr.splitlines() if "wasm trap:" in ln.lower()]
    if not trap_lines or not all(WASM_UNREACHABLE_TRAP_LINE_RE.match(ln) is not None for ln in trap_lines):
        _fail(
            "TRAP_PROBE_DID_NOT_TRAP",
            f"Expected exact 'wasm trap: wasm `unreachable` instruction executed' cause line ({meta}).",
        )

    frames: list[tuple[int, str]] = []
    for raw_ln in stderr.splitlines():
        m_frame = WASM_BACKTRACE_FRAME_RE.match(raw_ln)
        if m_frame is not None:
            frames.append((int(m_frame.group("idx")), m_frame.group("sym")))

    if any(
        tok in sym
        for _, sym in frames
        for tok in ("panicking", "rust_begin_unwind", "panic_fmt")
    ):
        _fail(
            "TRAP_PROBE_DID_NOT_TRAP",
            f"Backtrace contained Rust panic frames instead of direct abort ({meta}).",
        )

    oqs_indices = [idx for idx, sym in frames if sym == "clathrate_oqs_randombytes"]
    if not oqs_indices:
        _fail(
            "TRAP_PROBE_DID_NOT_TRAP",
            f"Backtrace lacked numbered `clathrate_oqs_randombytes` frame ({meta}).",
        )
    oqs_idx = min(oqs_indices)
    has_inner_abort = any(
        idx < oqs_idx
        and (sym == "abort" or sym.endswith("::abort") or "::abort_internal" in sym)
        for idx, sym in frames
    )
    if not has_inner_abort:
        _fail(
            "TRAP_PROBE_DID_NOT_TRAP",
            f"Backtrace lacked inner `abort` frame called by `clathrate_oqs_randombytes` ({meta}).",
        )


def build_wasi_test_component(
    repo_root: Path,
    *,
    cargo_bin: str,
    release: bool,
    rand_core_enabled: bool,
) -> Path:
    cmd = [
        cargo_bin,
        "test",
        "--locked",
        "--no-run",
        "--message-format=json",
        "-p",
        TEST_PACKAGE,
        "--test",
        TEST_TARGET_NAME,
        "--target",
        TARGET_TRIPLE,
    ]
    if release:
        cmd.append("--release")
    if not rand_core_enabled:
        cmd.append("--no-default-features")

    res = subprocess.run(cmd, cwd=repo_root, capture_output=True, text=True)
    if res.returncode != 0:
        rendered_diags: list[str] = []
        for raw_ln in res.stdout.splitlines():
            try:
                obj = json.loads(raw_ln)
            except json.JSONDecodeError:
                continue
            if obj.get("reason") == "compiler-message":
                msg_obj = obj.get("message") or {}
                if msg_obj.get("level") == "error" and isinstance(msg_obj.get("rendered"), str):
                    rendered_diags.append(msg_obj["rendered"].rstrip())
        diag_tail = ("\n" + "\n".join(rendered_diags)) if rendered_diags else ""
        _fail(
            "WASI_CARGO_BUILD_FAILED",
            f"`{' '.join(cmd)}` failed ({res.returncode}):\n{res.stderr.strip()}{diag_tail}",
        )
    return parse_cargo_test_wasm_artifact(res.stdout)


def run_live_wasi_suite(
    repo_root: Path,
    *,
    explicit_wasmtime_bin: Path | None = None,
    explicit_wasmtime_sha256: str | None = None,
    json_out: Path | None = None,
) -> dict[str, Any]:
    lock_path = repo_root / "Cargo.lock"
    if not lock_path.is_file():
        _fail("MISSING_LOCKFILE", f"Missing {lock_path}")
    lock_before = _sha256_file(lock_path)

    cargo_bin = shutil.which("cargo")
    if cargo_bin is None:
        _fail("MISSING_CARGO_BINARY", "`cargo` executable not found in PATH.")

    out_path = resolve_confined_json_out(repo_root, str(json_out)) if json_out is not None else None

    wasmtime_bin, wasmtime_sha256, is_pinned = ensure_pinned_wasmtime(
        repo_root,
        explicit_wasmtime_bin,
        expected_explicit_sha256=explicit_wasmtime_sha256,
    )

    ver_res = run_verified_wasmtime(
        wasmtime_bin,
        wasmtime_sha256,
        ["--version"],
        cwd=repo_root,
    )
    if ver_res.returncode != 0:
        _fail(
            "WASMTIME_VERSION_FAILED",
            f"`wasmtime --version` failed: {_redact_diagnostic(ver_res.stderr)}",
        )
    wasmtime_version_line = ver_res.stdout.strip()
    if is_pinned and not wasmtime_version_line.startswith(PINNED_WASMTIME_CLI_PREFIX):
        _fail(
            "WASMTIME_VERSION_MISMATCH",
            f"Expected `{PINNED_WASMTIME_CLI_PREFIX}...`, got {_redact_diagnostic(wasmtime_version_line)!r}.",
        )

    matrix: list[tuple[bool, bool]] = [
        (False, True),
        (False, False),
        (True, True),
        (True, False),
    ]
    leg_summaries: list[dict[str, Any]] = []
    release_default_wasm: Path | None = None

    for is_release, rand_core_on in matrix:
        profile_label = "release" if is_release else "debug"
        wasm_path = build_wasi_test_component(
            repo_root,
            cargo_bin=cargo_bin,
            release=is_release,
            rand_core_enabled=rand_core_on,
        )
        if is_release and rand_core_on:
            release_default_wasm = wasm_path

        env = dict(os.environ)
        env.pop("CLATHRATE_WASI_TRAP_PROBE", None)
        run_res = run_verified_wasmtime(
            wasmtime_bin,
            wasmtime_sha256,
            ["run", "--", str(wasm_path), "--test-threads=1", "--nocapture"],
            cwd=repo_root,
            env=env,
        )
        probe = validate_wasi_execution_output(
            returncode=run_res.returncode,
            stdout=run_res.stdout,
            stderr=run_res.stderr,
            expected_profile=profile_label,
            expected_rand_core=rand_core_on,
        )
        leg_summaries.append(
            {
                "profile": profile_label,
                "rand_core_enabled": rand_core_on,
                "wasm_sha256": _sha256_file(wasm_path),
                "probe": probe,
            }
        )

    if release_default_wasm is None:
        _fail("MISSING_WASI_TEST_ARTIFACT", "Missing release WASI component for negative trap check.")

    # Verify live WebAssembly `unreachable` trap detection on `clathrate_oqs_randombytes(NULL, 16)`.
    trap_res = run_verified_wasmtime(
        wasmtime_bin,
        wasmtime_sha256,
        [
            "run",
            "--env",
            "CLATHRATE_WASI_TRAP_PROBE=abort_oqs_null",
            "--",
            str(release_default_wasm),
            "--test-threads=1",
            "--nocapture",
        ],
        cwd=repo_root,
    )
    validate_negative_trap_probe(
        returncode=trap_res.returncode,
        stdout=trap_res.stdout,
        stderr=trap_res.stderr,
    )

    lock_after = _sha256_file(lock_path)
    if lock_after != lock_before:
        _fail(
            "LOCKFILE_MODIFIED_DURING_CHECK",
            f"Cargo.lock mutated during WASI check ({lock_before} -> {lock_after}).",
        )

    summary: dict[str, Any] = {
        "schema_version": 1,
        "issue": 21,
        "target": TARGET_TRIPLE,
        "wasmtime_version": wasmtime_version_line,
        "wasmtime_executable_sha256": wasmtime_sha256,
        "cargo_lock_sha256": lock_after,
        "legs": leg_summaries,
        "negative_trap_probe": {
            "mode": "abort_oqs_null",
            "exit_code": trap_res.returncode,
            "trapped_as_expected": True,
        },
        "status": "PASS",
    }

    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    return summary


def _expect_category(fn: Callable[[], object], expected_category: str) -> None:
    try:
        fn()
    except WasiRunnerError as exc:
        if exc.category != expected_category:
            raise RuntimeError(
                f"expected WasiRunnerError({expected_category!r}), got {exc.category!r}: {exc.detail}"
            ) from exc
        return
    raise RuntimeError(f"expected WasiRunnerError({expected_category!r}), but call succeeded")


def run_self_tests(repo_root: Path) -> int:
    valid_probe = {
        "schema_version": 1,
        "issue": 21,
        "target": "wasm32-wasip2",
        "profile": "release",
        "rand_core_enabled": True,
        "pointer_width_bits": 32,
        "strict_lock_rejected": True,
        "hw_rng_available": False,
        "jitter_timer_available": True,
        "byte_lengths_verified": [0, 1, 32, 256, 4096],
        "status": "PASS",
    }
    valid_stdout = (
        "\nrunning 1 test\n"
        f"CLATHRATE_WASI_P2_PROBE {json.dumps(valid_probe, separators=(',', ':'))}\n"
        "test wasi_p2::wasi_preview2_public_api_and_error_contracts ... ok\n\n"
        "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.04s\n\n"
    )

    cases = 0

    # 1. Valid execution output passes.
    parsed = validate_wasi_execution_output(
        returncode=0,
        stdout=valid_stdout,
        stderr="",
        expected_profile="release",
        expected_rand_core=True,
    )
    if parsed["status"] != "PASS":
        raise RuntimeError("valid fixture did not return PASS")
    cases += 1

    # 2. Non-zero exit code fails closed.
    _expect_category(
        lambda: validate_wasi_execution_output(
            returncode=134,
            stdout=valid_stdout,
            stderr="Error: wasm trap: wasm `unreachable` instruction executed",
            expected_profile="release",
            expected_rand_core=True,
        ),
        "WASI_RUNTIME_TRAP_OR_NONZERO_EXIT",
    )
    cases += 1

    # 3. Trap message even with zero exit code fails closed.
    _expect_category(
        lambda: validate_wasi_execution_output(
            returncode=0,
            stdout=valid_stdout,
            stderr="wasm trap: unreachable",
            expected_profile="release",
            expected_rand_core=True,
        ),
        "WASI_RUNTIME_TRAP_OR_NONZERO_EXIT",
    )
    cases += 1

    # 4. `0 passed` (compiled-out #[cfg] footgun) fails closed as missing execution.
    zero_tests_stdout = (
        "\nrunning 0 tests\n\n"
        "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
    )
    _expect_category(
        lambda: validate_wasi_execution_output(
            returncode=0,
            stdout=zero_tests_stdout,
            stderr="",
            expected_profile="release",
            expected_rand_core=True,
        ),
        "MISSING_WASI_EXECUTION_EVIDENCE",
    )
    cases += 1

    # 5. Missing CLATHRATE_WASI_P2_PROBE line fails closed even if 1 test passed.
    no_probe_stdout = (
        "\nrunning 1 test\n"
        "test wasi_p2::wasi_preview2_public_api_and_error_contracts ... ok\n\n"
        "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"
    )
    _expect_category(
        lambda: validate_wasi_execution_output(
            returncode=0,
            stdout=no_probe_stdout,
            stderr="",
            expected_profile="release",
            expected_rand_core=True,
        ),
        "MISSING_WASI_EXECUTION_EVIDENCE",
    )
    cases += 1

    # 6. Ignored or filtered tests fail closed.
    filtered_stdout = valid_stdout.replace("0 filtered out", "1 filtered out")
    _expect_category(
        lambda: validate_wasi_execution_output(
            returncode=0,
            stdout=filtered_stdout,
            stderr="",
            expected_profile="release",
            expected_rand_core=True,
        ),
        "MISSING_WASI_EXECUTION_EVIDENCE",
    )
    cases += 1

    # 7. Profile or feature mismatch between build leg and probe record fails closed.
    _expect_category(
        lambda: validate_wasi_execution_output(
            returncode=0,
            stdout=valid_stdout,
            stderr="",
            expected_profile="debug",
            expected_rand_core=True,
        ),
        "PROBE_ATTRIBUTED_CONFIG_MISMATCH",
    )
    cases += 1

    # 8. Accidental raw secret hex or numeric byte-array output fails closed without echoing it.
    secret_marker = "ab" * 16
    decimal_array_marker = str(list(range(32)))
    for leaked_fragment in ("raw_bytes=" + secret_marker, "arr=" + decimal_array_marker):
        try:
            validate_wasi_execution_output(
                returncode=0,
                stdout=valid_stdout + leaked_fragment + "\n",
                stderr="",
                expected_profile="release",
                expected_rand_core=True,
            )
            raise RuntimeError("expected SECRET_MATERIAL_LEAK_DETECTED")
        except WasiRunnerError as exc:
            if (
                exc.category != "SECRET_MATERIAL_LEAK_DETECTED"
                or secret_marker in str(exc)
                or decimal_array_marker in str(exc)
            ):
                raise RuntimeError(f"secret leak check failed or echoed secret: {exc}") from exc
    cases += 1

    # 9. Zero-echo failure diagnostics never include hex secrets OR Rust decimal byte arrays.
    try:
        validate_wasi_execution_output(
            returncode=134,
            stdout=f"dump={secret_marker}",
            stderr=f"assertion failed: left: {decimal_array_marker}\nwasm trap: wasm `unreachable` instruction executed\n",
            expected_profile="release",
            expected_rand_core=True,
        )
        raise RuntimeError("expected WASI_RUNTIME_TRAP_OR_NONZERO_EXIT")
    except WasiRunnerError as exc:
        if (
            exc.category != "WASI_RUNTIME_TRAP_OR_NONZERO_EXIT"
            or secret_marker in str(exc)
            or decimal_array_marker in str(exc)
        ):
            raise RuntimeError(f"failure diagnostic leaked guest material: {exc}") from exc
    cases += 1

    # 10. Negative trap probe requires exact `wasm unreachable` trap line + numbered
    #     `clathrate_oqs_randombytes` -> `abort` backtrace frames; rejects memory-access traps,
    #     filename spoofing, returned callbacks, Rust panics, and CLI errors without echoing output.
    valid_trap_stdout = f"\nrunning 1 test\ntest x ...\n{TRAP_PROBE_ENTER_LINE}\n"
    valid_trap_stderr = (
        "Error: failed to run main module\n"
        "    0: 0x5fb79 - mod.wasm!abort\n"
        "    1: 0x5afb8 - mod.wasm!std[5bf1cd5bae6c12]::sys::pal::wasi::abort_internal\n"
        "    2: 0x431f4 - mod.wasm!clathrate_oqs_randombytes\n"
        "    3: wasm trap: wasm `unreachable` instruction executed\n"
    )
    validate_negative_trap_probe(
        returncode=134,
        stdout=valid_trap_stdout,
        stderr=valid_trap_stderr,
    )
    for bad_rc, bad_out, bad_err in (
        (0, valid_trap_stdout, ""),
        (134, f"{valid_trap_stdout}{TRAP_PROBE_RETURNED_MARKER} abort_oqs_null\n", valid_trap_stderr),
        (
            134,
            valid_trap_stdout,
            "panicked at tests/wasi.rs:10: internal error: entered unreachable code\n" + valid_trap_stderr,
        ),
        (134, "running 1 test\n", valid_trap_stderr),
        (134, valid_trap_stdout, "wasm trap: wasm `unreachable` instruction executed\n"),
        # Unrelated memory trap with `unreachable` in module filename and symbol substring:
        (
            134,
            valid_trap_stdout,
            "module unreachable.wasm!clathrate_oqs_randombytes\nwasm trap: out of bounds memory access\n",
        ),
        # Numbered frames present, but wrong trap kind (`out of bounds memory access`):
        (
            134,
            valid_trap_stdout,
            valid_trap_stderr.replace(
                "wasm `unreachable` instruction executed",
                "out of bounds memory access",
            ),
        ),
        # Trap directly inside `clathrate_oqs_randombytes` without calling `abort`:
        (
            134,
            valid_trap_stdout,
            "    0: 0x431f4 - mod.wasm!clathrate_oqs_randombytes\n"
            "    1: wasm trap: wasm `unreachable` instruction executed\n",
        ),
    ):
        _expect_category(
            lambda rc=bad_rc, out=bad_out, err=bad_err: validate_negative_trap_probe(
                returncode=rc, stdout=out, stderr=err
            ),
            "TRAP_PROBE_DID_NOT_TRAP",
        )
    try:
        validate_negative_trap_probe(
            returncode=2,
            stdout=decimal_array_marker,
            stderr=f"bad cli flag {secret_marker}",
        )
        raise RuntimeError("expected TRAP_PROBE_DID_NOT_TRAP")
    except WasiRunnerError as exc:
        if (
            exc.category != "TRAP_PROBE_DID_NOT_TRAP"
            or secret_marker in str(exc)
            or decimal_array_marker in str(exc)
        ):
            raise RuntimeError(f"trap probe failure echoed unredacted output: {exc}") from exc
    cases += 1

    with tempfile.TemporaryDirectory() as tmp:
        from unittest.mock import patch

        tmp_dir = Path(tmp)

        # 11. Explicit --wasmtime-bin requires a SHA-256 pin, resolves to an absolute canonical path,
        #     and rejects tampered binaries.
        fake_bin = tmp_dir / "wasmtime-fake"
        fake_bin.write_bytes(b"#!/bin/sh\necho 'wasmtime 52.0.1'\n")
        if os.name != "nt":
            fake_bin.chmod(0o755)
        good_sha = _sha256_file(fake_bin)
        saved_env_sha = os.environ.pop("CLATHRATE_WASMTIME_SHA256", None)
        try:
            _expect_category(
                lambda: ensure_pinned_wasmtime(repo_root, fake_bin, expected_explicit_sha256=None),
                "MISSING_WASMTIME_SHA256_PIN",
            )
        finally:
            if saved_env_sha is not None:
                os.environ["CLATHRATE_WASMTIME_SHA256"] = saved_env_sha
        rel_to_cwd = Path(os.path.relpath(fake_bin, Path.cwd()))
        resolved_bin, resolved_sha, _ = ensure_pinned_wasmtime(
            repo_root,
            rel_to_cwd,
            expected_explicit_sha256=good_sha,
        )
        if not resolved_bin.is_absolute() or resolved_bin != fake_bin.resolve() or resolved_sha != good_sha:
            raise RuntimeError(f"expected canonical absolute path, got {resolved_bin!r}")
        _expect_category(
            lambda: ensure_pinned_wasmtime(
                repo_root,
                fake_bin,
                expected_explicit_sha256="0" * 64,
            ),
            "WASMTIME_BINARY_SHA256_MISMATCH",
        )
        cases += 1

        # 12. run_verified_wasmtime always spawns an absolute canonical argv[0] (never bare PATH lookup).
        with patch.object(subprocess, "run") as mock_run:
            mock_run.return_value = subprocess.CompletedProcess(
                args=[str(fake_bin.resolve()), "--version"],
                returncode=0,
                stdout="wasmtime 52.0.1\n",
                stderr="",
            )
            run_verified_wasmtime(rel_to_cwd, good_sha, ["--version"], cwd=repo_root)
            spawned_argv0 = mock_run.call_args.args[0][0]
            if not os.path.isabs(spawned_argv0) or Path(spawned_argv0) != fake_bin.resolve():
                raise RuntimeError(f"expected absolute canonical argv[0], got {spawned_argv0!r}")
        cases += 1

        # 13. Per-invocation SHA-256 verification catches post-check binary tampering before spawn.
        mut_bin = tmp_dir / "wasmtime-mut"
        mut_bin.write_bytes(b"initial-verified-payload\n")
        mut_sha = _sha256_file(mut_bin)
        mut_bin.write_bytes(b"tampered-after-initial-check\n")
        _expect_category(
            lambda: run_verified_wasmtime(mut_bin, mut_sha, ["--version"], cwd=tmp_dir),
            "WASMTIME_BINARY_SHA256_MISMATCH",
        )
        cases += 1

        # 14. _redact_diagnostic redacts both hex tokens and numeric byte-array literals.
        red_sample = _redact_diagnostic(f"hex={secret_marker} arr={decimal_array_marker}")
        if secret_marker in red_sample or decimal_array_marker in red_sample:
            raise RuntimeError(f"_redact_diagnostic leaked secret: {red_sample!r}")
        cases += 1

        # 15. Archive traversal (`../escape`) is rejected before extraction.
        bad_tar = tmp_dir / "bad.tar.xz"
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:xz") as tf:
            ti = tarfile.TarInfo("../escape")
            payload = b"bad"
            ti.size = len(payload)
            tf.addfile(ti, io.BytesIO(payload))
        bad_tar.write_bytes(buf.getvalue())
        _expect_category(
            lambda: extract_archive_safely(bad_tar, tmp_dir / "out"),
            "UNSAFE_ARCHIVE_MEMBER",
        )
        cases += 1

        # 16. Archive symlink member is rejected before extraction.
        sym_tar = tmp_dir / "sym.tar.xz"
        buf_sym = io.BytesIO()
        with tarfile.open(fileobj=buf_sym, mode="w:xz") as tf:
            ti = tarfile.TarInfo("wasmtime-v52.0.1/link")
            ti.type = tarfile.SYMTYPE
            ti.linkname = "/etc/passwd"
            tf.addfile(ti)
        sym_tar.write_bytes(buf_sym.getvalue())
        _expect_category(
            lambda: extract_archive_safely(sym_tar, tmp_dir / "out_sym"),
            "UNSAFE_ARCHIVE_MEMBER",
        )
        cases += 1

        # 17. Cargo JSONL artifact parser requires a single existing `.wasm` test binary.
        fake_wasm = tmp_dir / "wasi_preview2_runtime-1234.wasm"
        fake_wasm.write_bytes(b"\x00asm\x01\x00\x00\x00")
        good_jsonl = json.dumps(
            {
                "reason": "compiler-artifact",
                "target": {"name": TEST_TARGET_NAME},
                "profile": {"test": True},
                "executable": str(fake_wasm),
            }
        )
        if parse_cargo_test_wasm_artifact(good_jsonl) != fake_wasm:
            raise RuntimeError("failed to resolve valid .wasm artifact")
        _expect_category(
            lambda: parse_cargo_test_wasm_artifact(""),
            "MISSING_WASI_TEST_ARTIFACT",
        )
        cases += 1

        # 18. Output path confinement allows `target/` or temp and rejects tracked repo dirs.
        ok_out = resolve_confined_json_out(repo_root, "target/wasi-preview2/summary.json")
        if not ok_out.resolve().parent.is_relative_to((repo_root / "target").resolve()):
            raise RuntimeError("expected target/ path confinement")
        _expect_category(
            lambda: resolve_confined_json_out(repo_root, "docs/rogue_summary.json"),
            "UNSAFE_JSON_OUT_PATH",
        )
        _expect_category(
            lambda: resolve_confined_json_out(repo_root, "target/../README.md"),
            "UNSAFE_JSON_OUT_PATH",
        )
        cases += 1

    return cases


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--run",
        action="store_true",
        help="Build and execute all 4 locked wasm32-wasip2 test configurations + trap check in Wasmtime.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run offline deterministic positive/negative verifier regressions.",
    )
    parser.add_argument(
        "--wasmtime-bin",
        type=Path,
        default=None,
        help=f"Optional path to a pre-installed Wasmtime executable (defaults to pinned {PINNED_WASMTIME_VERSION}).",
    )
    parser.add_argument(
        "--wasmtime-sha256",
        type=str,
        default=None,
        help="Required 64-hex SHA-256 digest when --wasmtime-bin is outside target/wasmtime-bin.",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Optional JSON summary output path (must reside under target/ or system temp).",
    )
    args = parser.parse_args(argv)

    if not args.run and not args.self_test:
        parser.error("specify --run and/or --self-test")

    repo_root = Path(__file__).resolve().parent.parent

    if args.self_test:
        n_cases = run_self_tests(repo_root)
        print(
            f"wasi_preview2_runner self-test passed: {n_cases} positive/negative trap, "
            "execution-evidence, secret-redaction, archive & SHA-256 regressions OK"
        )

    if args.run:
        summary = run_live_wasi_suite(
            repo_root,
            explicit_wasmtime_bin=args.wasmtime_bin,
            explicit_wasmtime_sha256=args.wasmtime_sha256,
            json_out=args.json_out,
        )
        print(
            f"Verified WASI Preview 2 runtime ({summary['target']}, {summary['wasmtime_version']}, "
            f"legs={len(summary['legs'])}, trap_probe=PASS) OK"
        )

    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except WasiRunnerError as err:
        print(f"error: {err}", file=sys.stderr)
        raise SystemExit(1) from err
