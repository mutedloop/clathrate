# SPDX-FileCopyrightText: 2026 mutedloop
# SPDX-License-Identifier: Apache-2.0

"""Native `RDSEED` (`x86_64`) and `FEAT_RNG` / `RNDRRS` (`ARM64`) compatibility runner & verifier (`#24`).

Scope boundary:
  - Functional instruction, health-monitor, and buffer-zeroization compatibility only (`ENT-03` / `RB-04`).
  - Does NOT qualify physical noise entropy or infer/increase `CpuHwRngSource` min-entropy credit
    (fixed at `4,000` millibits per 64-bit word).
  - Enforces strict zero-secret / zero-raw-hex logging and path sanitization across probe stdout,
    per-host JSON reports, and cross-platform Markdown summaries.
"""

from __future__ import annotations

import argparse
import contextlib
import datetime
import io
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any


PROBE_MARKER = "CLATHRATE_HW_RNG_PROBE "
EXPECTED_ASSURANCE_SCOPE = "functional_compatibility_only_not_entropy_qualification"
EXPECTED_DEFAULT_MBIT = 4000
VALID_CLASSIFICATIONS = frozenset(
    {"PASS", "UNSUPPORTED", "INCONCLUSIVE", "SKIPPED", "FAIL", "RUNNER_ALLOCATION_FAILURE"}
)
VALID_PROBE_CLASSIFICATIONS = frozenset({"PASS", "UNSUPPORTED", "INCONCLUSIVE", "SKIPPED", "FAIL"})
VALID_REQUESTED_INSTRUCTIONS = frozenset({"auto", "RDSEED", "RNDRRS"})
VALID_ARCH_INSTRUCTIONS = frozenset({"RDSEED", "RNDRRS", "NONE"})
VALID_16B_OUTCOMES = frozenset(
    {
        "ok_16",
        "underflow_zeroized",
        "error_not_zeroized",
        "unexpected_ok",
        "invalid_len",
        "skipped",
    }
)
VALID_15B_OUTCOMES = frozenset(
    {
        "ok_8_trailing_preserved",
        "underflow_zeroized",
        "error_not_zeroized",
        "trailing_bytes_clobbered",
        "unexpected_ok",
        "invalid_len",
        "skipped",
    }
)
VALID_MON_OUTCOMES = frozenset(
    {
        "healthy",
        "transient_underflow_unquarantined",
        "unavailable_unquarantined",
        "unexpected_healthy",
        "unexpected_error_or_quarantine",
        "health_quarantined_or_unexpected_error",
        "invalid_state_after_ok",
        "monitor_construct_failed",
        "skipped",
    }
)
EXPECTED_PROBE_KEYS = frozenset(
    {
        "schema_version",
        "issue",
        "assurance_scope",
        "entropy_credit_inferred",
        "configured_min_entropy_mbit_per_sample",
        "arch",
        "requested_instruction",
        "arch_instruction",
        "feature_flag_name",
        "feature_advertised",
        "build_profile",
        "probe_is_available",
        "bounded_attempts",
        "read_8b_ok",
        "read_8b_underflow_err",
        "read_16b_outcome",
        "read_15b_unaligned_outcome",
        "monitored_startup_outcome",
        "default_rbg_quorum_ok",
        "contract_checks_passed",
        "contract_violations",
        "classification",
        "compatibility_evidence",
    }
)
EXPECTED_HOST_REPORT_KEYS = frozenset(
    {
        "schema_version",
        "issue",
        "target_id",
        "assurance_scope",
        "entropy_credit_inferred",
        "configured_min_entropy_mbit_per_sample",
        "git_commit",
        "timestamp_utc",
        "github_run_url",
        "os",
        "cpu",
        "toolchain",
        "profile_results",
        "classification",
        "compatibility_evidence",
    }
)
EXPECTED_OS_KEYS = frozenset({"system", "kernel_release", "summary", "page_size_bytes"})
EXPECTED_CPU_KEYS = frozenset(
    {
        "arch",
        "model_summary",
        "requested_instruction",
        "arch_instruction",
        "feature_flag_name",
        "feature_advertised",
        "os_cpu_flag_source",
        "os_cpu_flag_observed",
    }
)
EXPECTED_TOOLCHAIN_KEYS = frozenset(
    {"rustc_version", "cargo_version", "llvm_version", "target_triple"}
)

GIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
RAW_HEX_TOKEN_RE = re.compile(r"\b(?:0x[0-9a-fA-F]{6,}|[0-9a-fA-F]{16,})\b")
LOCAL_USER_PATH_RE = re.compile(
    r"(?:/Users/[^\s\"'`]+|/home/[^\s\"'`]+|[A-Za-z]:(?:\\\\|\\|/)Users(?:\\\\|\\|/)[^\s\"'`]+)"
)
FORBIDDEN_KEY_SUBSTRINGS = ("seed", "raw_byte", "sample_hex", "output_hex", "secret", "digest_hex")


class CompatibilityRunnerError(RuntimeError):
    """Raised when a probe output, schema invariant, or secret-redaction check fails."""


def resolve_safe_output_path(raw_path: Path, repo_root: Path) -> Path:
    for part in raw_path.parts:
        if part == "..":
            raise CompatibilityRunnerError(
                f"output path must not contain '..' parent traversal components: {raw_path.name!r}"
            )
    resolved = (raw_path if raw_path.is_absolute() else (Path.cwd() / raw_path)).resolve()
    canon_repo = repo_root.resolve()
    canon_target = (canon_repo / "target").resolve()
    if resolved == canon_repo or resolved == canon_target or (
        resolved.is_relative_to(canon_repo) and not resolved.is_relative_to(canon_target)
    ):
        raise CompatibilityRunnerError(
            f"output path inside repository must reside under target/: {raw_path.name!r}"
        )
    return resolved


def sanitize_metadata_text(raw: str) -> str:
    cleaned = " ".join(raw.replace("\r", " ").replace("\n", " ").split())
    cleaned = LOCAL_USER_PATH_RE.sub("<redacted-path>", cleaned)
    cleaned = RAW_HEX_TOKEN_RE.sub("<redacted-hex>", cleaned)
    return cleaned[:200] if cleaned else "unknown"


def detect_git_commit(repo_root: Path) -> str:
    env_sha = os.environ.get("GITHUB_SHA", "").strip().lower()
    if GIT_SHA_RE.fullmatch(env_sha):
        return env_sha
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "HEAD"],
            cwd=repo_root,
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip().lower()
        if GIT_SHA_RE.fullmatch(out):
            return out
    except (OSError, subprocess.CalledProcessError):
        pass
    return "0" * 40


def detect_os_metadata() -> dict[str, Any]:
    sys_name = platform.system() or "unknown"
    release = platform.release() or "unknown"
    page_size: int | None = None
    if hasattr(os, "sysconf"):
        try:
            ps = os.sysconf("SC_PAGE_SIZE")
            if isinstance(ps, int) and ps > 0:
                page_size = ps
        except (OSError, ValueError):
            page_size = None

    distro = ""
    if sys_name == "Linux":
        os_rel = Path("/etc/os-release")
        if os_rel.is_file():
            try:
                for ln in os_rel.read_text(encoding="utf-8", errors="replace").splitlines():
                    if ln.startswith("PRETTY_NAME="):
                        distro = ln.split("=", 1)[1].strip().strip('"')
                        break
            except OSError:
                distro = ""
    elif sys_name == "Darwin":
        try:
            prod = subprocess.check_output(["sw_vers", "-productName"], text=True).strip()
            ver = subprocess.check_output(["sw_vers", "-productVersion"], text=True).strip()
            distro = f"{prod} {ver}".strip()
        except (OSError, subprocess.CalledProcessError):
            distro = "macOS"
    elif sys_name == "Windows":
        distro = f"Windows {platform.version()}"

    summary = f"{distro} ({sys_name} {release})".strip() if distro else f"{sys_name} {release}"
    return {
        "system": sanitize_metadata_text(sys_name),
        "kernel_release": sanitize_metadata_text(release),
        "summary": sanitize_metadata_text(summary),
        "page_size_bytes": page_size,
    }


def detect_os_cpu_metadata() -> dict[str, Any]:
    sys_name = platform.system()
    machine = platform.machine() or "unknown"
    model = "unknown"
    flag_source = "unavailable"
    flag_observed: bool | None = None

    if sys_name == "Linux":
        cpuinfo = Path("/proc/cpuinfo")
        if cpuinfo.is_file():
            try:
                txt = cpuinfo.read_text(encoding="utf-8", errors="replace")
                impl = ""
                part = ""
                for ln in txt.splitlines():
                    if ":" not in ln:
                        continue
                    k, v = [p.strip() for p in ln.split(":", 1)]
                    kl = k.lower()
                    if kl in {"model name", "hardware", "cpu model"} and model == "unknown" and v:
                        model = v
                    elif kl == "cpu implementer" and not impl:
                        impl = v
                    elif kl == "cpu part" and not part:
                        part = v
                    elif kl == "flags" and flag_observed is None:
                        toks = set(v.lower().split())
                        flag_source = "/proc/cpuinfo:flags"
                        flag_observed = "rdseed" in toks
                    elif kl == "features" and flag_observed is None:
                        toks = set(v.lower().split())
                        flag_source = "/proc/cpuinfo:Features"
                        flag_observed = "rng" in toks
                if model == "unknown" and (impl or part):
                    # Normalize short ARM implementer/part IDs without >=16-hex triggers
                    model = f"ARM implementer={impl or '?'} part={part or '?'}"
            except OSError:
                pass
    elif sys_name == "Darwin":
        try:
            brand = subprocess.check_output(
                ["sysctl", "-n", "machdep.cpu.brand_string"],
                text=True,
                stderr=subprocess.DEVNULL,
            ).strip()
            if brand:
                model = brand
        except (OSError, subprocess.CalledProcessError):
            pass
        if machine in {"arm64", "aarch64"}:
            try:
                val = subprocess.check_output(
                    ["sysctl", "-n", "hw.optional.arm.FEAT_RNG"],
                    text=True,
                    stderr=subprocess.DEVNULL,
                ).strip()
                flag_source = "sysctl:hw.optional.arm.FEAT_RNG"
                flag_observed = val == "1"
            except (OSError, subprocess.CalledProcessError):
                flag_source = "sysctl:hw.optional.arm.FEAT_RNG"
                flag_observed = False
        elif machine in {"x86_64", "AMD64"}:
            try:
                leaf7 = subprocess.check_output(
                    ["sysctl", "-n", "machdep.cpu.leaf7_features"],
                    text=True,
                    stderr=subprocess.DEVNULL,
                ).strip()
                flag_source = "sysctl:machdep.cpu.leaf7_features"
                flag_observed = "RDSEED" in set(leaf7.upper().split())
            except (OSError, subprocess.CalledProcessError):
                pass
    elif sys_name == "Windows":
        ident = os.environ.get("PROCESSOR_IDENTIFIER", "").strip()
        if ident:
            model = ident

    return {
        "host_machine": sanitize_metadata_text(machine),
        "model_summary": sanitize_metadata_text(model),
        "os_cpu_flag_source": sanitize_metadata_text(flag_source),
        "os_cpu_flag_observed": flag_observed,
    }


def detect_rust_toolchain(repo_root: Path) -> dict[str, str]:
    rustc_vv = subprocess.check_output(["rustc", "-vV"], cwd=repo_root, text=True)
    rustc_ver = "unknown"
    host_triple = "unknown"
    llvm_ver = "unknown"
    for idx, ln in enumerate(rustc_vv.splitlines()):
        if idx == 0:
            # Strip `(commit-hash date)` so rustc version metadata has no commit hex noise
            rustc_ver = ln.split("(")[0].strip()
        elif ln.startswith("host:"):
            host_triple = ln.split(":", 1)[1].strip()
        elif ln.startswith("LLVM version:"):
            llvm_ver = ln.split(":", 1)[1].strip()
    cargo_raw = subprocess.check_output(["cargo", "-V"], cwd=repo_root, text=True).strip()
    cargo_ver = cargo_raw.split("(")[0].strip()
    return {
        "rustc_version": sanitize_metadata_text(rustc_ver),
        "cargo_version": sanitize_metadata_text(cargo_ver),
        "llvm_version": sanitize_metadata_text(llvm_ver),
        "target_triple": sanitize_metadata_text(host_triple),
    }


def detect_github_run_url() -> str | None:
    run_id = os.environ.get("GITHUB_RUN_ID", "").strip()
    repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    server = os.environ.get("GITHUB_SERVER_URL", "https://github.com").strip().rstrip("/")
    if run_id and repo and run_id.isdigit():
        return f"{server}/{repo}/actions/runs/{run_id}"
    return None


def audit_no_raw_random_material(
    text: str,
    *,
    allowed_git_commit: str | None = None,
    context: str,
) -> None:
    if LOCAL_USER_PATH_RE.search(text):
        raise CompatibilityRunnerError(
            f"[SECRET_OR_PATH_POLICY] local user filesystem path (<redacted>) detected in {context}"
        )
    scrubbed = text
    if allowed_git_commit and GIT_SHA_RE.fullmatch(allowed_git_commit):
        scrubbed = scrubbed.replace(allowed_git_commit, "<git-commit>")
    m = RAW_HEX_TOKEN_RE.search(scrubbed)
    if m is not None:
        raise CompatibilityRunnerError(
            f"[SECRET_OR_RAW_HEX_LEAK] prohibited hex/raw-value token (<redacted len={len(m.group(0))}>) detected in {context}"
        )


def _audit_json_keys_recursive(obj: Any, *, context: str) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise CompatibilityRunnerError(f"non-string JSON key in {context}")
            kl = k.lower()
            if kl != "requested_instruction" and kl != "arch_instruction":
                for bad in FORBIDDEN_KEY_SUBSTRINGS:
                    if bad in kl:
                        raise CompatibilityRunnerError(
                            f"[SECRET_OR_RAW_HEX_LEAK] forbidden key {k!r} in {context}"
                        )
            _audit_json_keys_recursive(v, context=f"{context}.{k}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _audit_json_keys_recursive(item, context=f"{context}[{idx}]")


def parse_probe_stdout(raw_stdout: str) -> dict[str, Any]:
    probe_lines: list[str] = []
    for raw_ln in raw_stdout.splitlines():
        ln = raw_ln.strip()
        if not ln:
            continue
        if ln.startswith(PROBE_MARKER):
            probe_lines.append(ln[len(PROBE_MARKER) :])
            continue
        if (
            ln.startswith("running 1 test")
            or ln.startswith("test live_host_hw_rng_compatibility_probe ...")
            or ln.startswith("test result:")
        ):
            continue
        audit_no_raw_random_material(ln, context="probe stdout line")

    if len(probe_lines) != 1:
        raise CompatibilityRunnerError(
            f"expected exactly 1 `{PROBE_MARKER.strip()}` JSON line in test output, observed {len(probe_lines)}"
        )

    raw_json = probe_lines[0]
    audit_no_raw_random_material(raw_json, context="CLATHRATE_HW_RNG_PROBE payload")
    try:
        payload = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        raise CompatibilityRunnerError(f"malformed CLATHRATE_HW_RNG_PROBE JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise CompatibilityRunnerError("CLATHRATE_HW_RNG_PROBE payload must be a JSON object")
    validate_probe_payload(payload)
    return payload


def _require_bool(obj: dict[str, Any], key: str) -> bool:
    val = obj.get(key)
    if type(val) is not bool:
        raise CompatibilityRunnerError(f"field `{key}` must be a boolean, got {val!r}")
    return val


def _require_nonneg_int(obj: dict[str, Any], key: str) -> int:
    val = obj.get(key)
    if type(val) is not int or val < 0:
        raise CompatibilityRunnerError(f"field `{key}` must be a non-negative integer, got {val!r}")
    return val


def _require_nonempty_str(obj: dict[str, Any], key: str) -> str:
    val = obj.get(key)
    if not isinstance(val, str) or not val.strip():
        raise CompatibilityRunnerError(f"field `{key}` must be a non-empty string, got {val!r}")
    return val


def validate_probe_payload(payload: dict[str, Any]) -> None:
    _audit_json_keys_recursive(payload, context="probe")
    audit_no_raw_random_material(
        json.dumps(payload, sort_keys=True),
        context="probe payload",
    )
    if set(payload.keys()) != EXPECTED_PROBE_KEYS:
        unknown = sorted(set(payload.keys()) - EXPECTED_PROBE_KEYS)
        missing = sorted(EXPECTED_PROBE_KEYS - set(payload.keys()))
        raise CompatibilityRunnerError(
            f"unexpected probe schema keys (unknown={unknown}, missing={missing})"
        )

    if payload.get("schema_version") != 1 or type(payload.get("schema_version")) is not int:
        raise CompatibilityRunnerError(f"unexpected probe schema_version: {payload.get('schema_version')!r}")
    if payload.get("issue") != "#24":
        raise CompatibilityRunnerError(f"unexpected probe issue tag: {payload.get('issue')!r}")
    if payload.get("assurance_scope") != EXPECTED_ASSURANCE_SCOPE:
        raise CompatibilityRunnerError(
            f"unexpected assurance_scope: {payload.get('assurance_scope')!r}"
        )

    credit_inferred = _require_bool(payload, "entropy_credit_inferred")
    if credit_inferred:
        raise CompatibilityRunnerError(
            "entropy_credit_inferred must be False: functional compatibility never infers physical entropy credit"
        )

    mbit = _require_nonneg_int(payload, "configured_min_entropy_mbit_per_sample")
    if mbit != EXPECTED_DEFAULT_MBIT:
        raise CompatibilityRunnerError(
            f"configured_min_entropy_mbit_per_sample must remain {EXPECTED_DEFAULT_MBIT}, got {mbit}"
        )

    arch = _require_nonempty_str(payload, "arch")
    req_instr = _require_nonempty_str(payload, "requested_instruction")
    arch_instr = _require_nonempty_str(payload, "arch_instruction")
    flag_name = _require_nonempty_str(payload, "feature_flag_name")
    feature_adv = _require_bool(payload, "feature_advertised")
    profile = _require_nonempty_str(payload, "build_profile")
    probe_ok = _require_bool(payload, "probe_is_available")
    attempts = _require_nonneg_int(payload, "bounded_attempts")
    ok_8b = _require_nonneg_int(payload, "read_8b_ok")
    err_8b = _require_nonneg_int(payload, "read_8b_underflow_err")
    out_16b = _require_nonempty_str(payload, "read_16b_outcome")
    out_15b = _require_nonempty_str(payload, "read_15b_unaligned_outcome")
    out_mon = _require_nonempty_str(payload, "monitored_startup_outcome")
    quorum_ok = _require_bool(payload, "default_rbg_quorum_ok")
    contracts_ok = _require_bool(payload, "contract_checks_passed")
    classification = _require_nonempty_str(payload, "classification")
    compat_ev = _require_bool(payload, "compatibility_evidence")

    violations = payload.get("contract_violations")
    if not isinstance(violations, list) or not all(isinstance(v, str) and v for v in violations):
        raise CompatibilityRunnerError("invalid contract_violations list")

    if req_instr not in VALID_REQUESTED_INSTRUCTIONS:
        raise CompatibilityRunnerError(f"invalid requested_instruction: {req_instr!r}")
    if arch_instr not in VALID_ARCH_INSTRUCTIONS:
        raise CompatibilityRunnerError(f"invalid arch_instruction: {arch_instr!r}")
    if profile not in {"debug", "release"}:
        raise CompatibilityRunnerError(f"invalid build_profile: {profile!r}")
    if attempts < 1 or attempts > 256:
        raise CompatibilityRunnerError(f"bounded_attempts out of range 1..=256: {attempts}")
    if classification not in VALID_PROBE_CLASSIFICATIONS:
        raise CompatibilityRunnerError(f"invalid probe classification: {classification!r}")
    if out_16b not in VALID_16B_OUTCOMES:
        raise CompatibilityRunnerError(f"invalid read_16b_outcome: {out_16b!r}")
    if out_15b not in VALID_15B_OUTCOMES:
        raise CompatibilityRunnerError(f"invalid read_15b_unaligned_outcome: {out_15b!r}")
    if out_mon not in VALID_MON_OUTCOMES:
        raise CompatibilityRunnerError(f"invalid monitored_startup_outcome: {out_mon!r}")

    if arch in {"x86_64", "x86"}:
        if arch_instr != "RDSEED" or flag_name != "x86.rdseed":
            raise CompatibilityRunnerError(
                f"arch {arch} must map to RDSEED / x86.rdseed, got {arch_instr} / {flag_name}"
            )
    elif arch == "aarch64":
        if arch_instr != "RNDRRS" or flag_name != "aarch64.rand":
            raise CompatibilityRunnerError(
                f"arch aarch64 must map to RNDRRS / aarch64.rand, got {arch_instr} / {flag_name}"
            )
    else:
        if arch_instr != "NONE" or flag_name != "none" or feature_adv:
            raise CompatibilityRunnerError(
                f"non-HW arch {arch} must map to NONE / none / feature_advertised=False"
            )

    if contracts_ok != (len(violations) == 0):
        raise CompatibilityRunnerError(
            "contract_checks_passed disagrees with contract_violations emptiness"
        )
    if compat_ev != (classification == "PASS"):
        raise CompatibilityRunnerError(
            f"compatibility_evidence={compat_ev} disagrees with classification={classification}"
        )

    arch_matches = (
        (req_instr == "auto" and arch_instr != "NONE")
        or (req_instr == "RDSEED" and arch_instr == "RDSEED")
        or (req_instr == "RNDRRS" and arch_instr == "RNDRRS")
    )
    any_positive_read = (
        probe_ok
        or ok_8b > 0
        or out_16b == "ok_16"
        or out_15b == "ok_8_trailing_preserved"
        or out_mon == "healthy"
    )

    if classification == "PASS":
        if (
            not arch_matches
            or not feature_adv
            or not contracts_ok
            or not quorum_ok
            or not any_positive_read
            or out_16b not in {"ok_16", "underflow_zeroized"}
            or out_15b not in {"ok_8_trailing_preserved", "underflow_zeroized"}
            or out_mon not in {"healthy", "transient_underflow_unquarantined"}
        ):
            raise CompatibilityRunnerError(
                "PASS requires matching requested/arch instruction, feature_advertised=True, "
                "contracts_ok=True, quorum_ok=True, clean 16B/15B/monitor outcomes, and >=1 positive read"
            )
        if ok_8b + err_8b != attempts:
            raise CompatibilityRunnerError(
                f"PASS read_8b_ok ({ok_8b}) + read_8b_underflow_err ({err_8b}) != bounded_attempts ({attempts})"
            )
    elif classification == "UNSUPPORTED":
        if (
            not arch_matches
            or feature_adv
            or probe_ok
            or ok_8b != 0
            or ok_8b + err_8b != attempts
            or out_16b != "underflow_zeroized"
            or out_15b != "underflow_zeroized"
            or out_mon != "unavailable_unquarantined"
            or not contracts_ok
            or not quorum_ok
        ):
            raise CompatibilityRunnerError("inconsistent UNSUPPORTED probe payload")
    elif classification == "INCONCLUSIVE":
        if (
            not arch_matches
            or not feature_adv
            or any_positive_read
            or ok_8b + err_8b != attempts
            or out_16b != "underflow_zeroized"
            or out_15b != "underflow_zeroized"
            or out_mon != "transient_underflow_unquarantined"
            or not contracts_ok
            or not quorum_ok
        ):
            raise CompatibilityRunnerError("inconsistent INCONCLUSIVE probe payload")
    elif classification == "SKIPPED":
        if (
            arch_matches
            or probe_ok
            or quorum_ok
            or ok_8b != 0
            or err_8b != 0
            or out_16b != "skipped"
            or out_15b != "skipped"
            or out_mon != "skipped"
            or not contracts_ok
        ):
            raise CompatibilityRunnerError("inconsistent SKIPPED probe payload")
    elif classification == "FAIL":
        if contracts_ok:
            raise CompatibilityRunnerError("FAIL classification requires contract_checks_passed=False")


def combine_profile_classifications(profiles: list[dict[str, Any]]) -> str:
    if not profiles:
        raise CompatibilityRunnerError("cannot combine empty profile list")
    classes = [p["classification"] for p in profiles]
    if "FAIL" in classes:
        return "FAIL"
    if all(c == "SKIPPED" for c in classes):
        return "SKIPPED"
    if all(c == "UNSUPPORTED" for c in classes):
        return "UNSUPPORTED"
    if "PASS" in classes and all(c in {"PASS", "INCONCLUSIVE"} for c in classes):
        return "PASS"
    if all(c == "INCONCLUSIVE" for c in classes):
        return "INCONCLUSIVE"
    raise CompatibilityRunnerError(f"conflicting profile classifications across runs: {classes!r}")


def _validate_platform_and_target_coherence(
    *,
    target_id: str,
    os_system: str,
    cpu_arch: str,
    cpu_instr: str,
    target_triple: str,
) -> None:
    if cpu_arch == "x86_64":
        arch_triple_ok = target_triple.startswith("x86_64-") and cpu_instr == "RDSEED"
    elif cpu_arch == "x86":
        arch_triple_ok = target_triple.startswith(("i686-", "i586-", "x86-")) and cpu_instr == "RDSEED"
    elif cpu_arch == "aarch64":
        arch_triple_ok = target_triple.startswith("aarch64-") and cpu_instr == "RNDRRS"
    elif cpu_arch == "wasm32":
        arch_triple_ok = target_triple.startswith("wasm32-") and cpu_instr == "NONE"
    else:
        arch_triple_ok = False
    if not arch_triple_ok:
        raise CompatibilityRunnerError(
            f"host report `cpu` ({cpu_arch!r}/{cpu_instr!r}) disagrees with `toolchain.target_triple` ({target_triple!r})"
        )

    if cpu_arch != "wasm32":
        if os_system == "Linux":
            os_triple_ok = "-linux" in target_triple or "-android" in target_triple
        elif os_system == "Darwin":
            os_triple_ok = "-apple-darwin" in target_triple
        elif os_system == "Windows":
            os_triple_ok = "-windows" in target_triple
        else:
            raise CompatibilityRunnerError(
                f"unsupported host report `os.system` {os_system!r} for toolchain {target_triple!r}"
            )
        if not os_triple_ok:
            raise CompatibilityRunnerError(
                f"host report `os.system` ({os_system!r}) disagrees with `toolchain.target_triple` ({target_triple!r})"
            )

    tid_low = target_id.lower()
    tid_words = set(re.split(r"[^a-z0-9]+", tid_low))
    mismatch = False
    if "linux" in tid_words and os_system != "Linux":
        mismatch = True
    if ("macos" in tid_words or "darwin" in tid_words) and os_system != "Darwin":
        mismatch = True
    if ("windows" in tid_words or "msvc" in tid_words) and os_system != "Windows":
        mismatch = True
    if ("x86_64" in tid_low or "amd64" in tid_words) and (
        cpu_arch != "x86_64" or cpu_instr != "RDSEED"
    ):
        mismatch = True
    if ("arm64" in tid_words or "aarch64" in tid_words) and (
        cpu_arch != "aarch64" or cpu_instr != "RNDRRS"
    ):
        mismatch = True
    if ("wasm32" in tid_words or "wasi" in tid_words) and (
        cpu_arch != "wasm32" or cpu_instr != "NONE"
    ):
        mismatch = True
    if mismatch:
        raise CompatibilityRunnerError(
            f"host report target_id {target_id!r} disagrees with "
            f"os={os_system!r}, arch={cpu_arch!r}, instruction={cpu_instr!r}, toolchain={target_triple!r}"
        )


def validate_host_report(
    report: dict[str, Any],
    *,
    allow_synthesized_missing: bool = False,
) -> None:
    _audit_json_keys_recursive(report, context="host_report")
    if set(report.keys()) != EXPECTED_HOST_REPORT_KEYS:
        unknown = sorted(set(report.keys()) - EXPECTED_HOST_REPORT_KEYS)
        missing = sorted(EXPECTED_HOST_REPORT_KEYS - set(report.keys()))
        raise CompatibilityRunnerError(
            f"unexpected host report schema keys (unknown={unknown}, missing={missing})"
        )
    git_commit = _require_nonempty_str(report, "git_commit")
    if not GIT_SHA_RE.fullmatch(git_commit):
        raise CompatibilityRunnerError(f"invalid 40-hex git_commit: {git_commit!r}")

    serialized = json.dumps(report, sort_keys=True)
    audit_no_raw_random_material(
        serialized,
        allowed_git_commit=git_commit,
        context="serialized host report",
    )

    if report.get("schema_version") != 1 or type(report.get("schema_version")) is not int:
        raise CompatibilityRunnerError("invalid host report schema_version")
    if report.get("issue") != "#24":
        raise CompatibilityRunnerError("invalid host report issue")
    if report.get("assurance_scope") != EXPECTED_ASSURANCE_SCOPE:
        raise CompatibilityRunnerError("invalid host report assurance_scope")
    if _require_bool(report, "entropy_credit_inferred"):
        raise CompatibilityRunnerError("host report must have entropy_credit_inferred=False")
    if _require_nonneg_int(report, "configured_min_entropy_mbit_per_sample") != EXPECTED_DEFAULT_MBIT:
        raise CompatibilityRunnerError("unexpected configured_min_entropy_mbit_per_sample")

    target_id = _require_nonempty_str(report, "target_id")
    _require_nonempty_str(report, "timestamp_utc")
    run_url = report.get("github_run_url")
    if run_url is not None and (
        not isinstance(run_url, str)
        or not run_url.startswith(("https://", "http://"))
        or "/actions/runs/" not in run_url
    ):
        raise CompatibilityRunnerError(f"invalid github_run_url: {run_url!r}")

    os_meta = report.get("os")
    if not isinstance(os_meta, dict) or set(os_meta.keys()) != EXPECTED_OS_KEYS:
        raise CompatibilityRunnerError(f"invalid host report `os` object: {os_meta!r}")
    os_system = _require_nonempty_str(os_meta, "system")
    _require_nonempty_str(os_meta, "kernel_release")
    _require_nonempty_str(os_meta, "summary")
    ps = os_meta.get("page_size_bytes")
    if ps is not None and (type(ps) is not int or ps <= 0):
        raise CompatibilityRunnerError(f"invalid os.page_size_bytes: {ps!r}")

    cpu_meta = report.get("cpu")
    if not isinstance(cpu_meta, dict) or set(cpu_meta.keys()) != EXPECTED_CPU_KEYS:
        raise CompatibilityRunnerError(f"invalid host report `cpu` object: {cpu_meta!r}")
    cpu_arch = _require_nonempty_str(cpu_meta, "arch")
    _require_nonempty_str(cpu_meta, "model_summary")
    cpu_req = _require_nonempty_str(cpu_meta, "requested_instruction")
    cpu_instr = _require_nonempty_str(cpu_meta, "arch_instruction")
    cpu_flag_name = _require_nonempty_str(cpu_meta, "feature_flag_name")
    cpu_adv = _require_bool(cpu_meta, "feature_advertised")
    _require_nonempty_str(cpu_meta, "os_cpu_flag_source")
    os_flag_obs = cpu_meta.get("os_cpu_flag_observed")
    if os_flag_obs is not None and type(os_flag_obs) is not bool:
        raise CompatibilityRunnerError(f"invalid cpu.os_cpu_flag_observed: {os_flag_obs!r}")
    if cpu_req not in VALID_REQUESTED_INSTRUCTIONS:
        raise CompatibilityRunnerError(f"invalid cpu.requested_instruction: {cpu_req!r}")
    if cpu_instr not in VALID_ARCH_INSTRUCTIONS:
        raise CompatibilityRunnerError(f"invalid cpu.arch_instruction: {cpu_instr!r}")

    tc_meta = report.get("toolchain")
    if not isinstance(tc_meta, dict) or set(tc_meta.keys()) != EXPECTED_TOOLCHAIN_KEYS:
        raise CompatibilityRunnerError(f"invalid host report `toolchain` object: {tc_meta!r}")
    for tc_key in EXPECTED_TOOLCHAIN_KEYS:
        _require_nonempty_str(tc_meta, tc_key)
    target_triple = tc_meta["target_triple"]

    classification = _require_nonempty_str(report, "classification")
    if classification not in VALID_CLASSIFICATIONS:
        raise CompatibilityRunnerError(f"invalid host report classification: {classification!r}")
    compat_ev = _require_bool(report, "compatibility_evidence")
    if compat_ev != (classification == "PASS"):
        raise CompatibilityRunnerError("host report compatibility_evidence mismatch")

    profiles = report.get("profile_results")
    if allow_synthesized_missing:
        if (
            classification not in {"RUNNER_ALLOCATION_FAILURE", "FAIL"}
            or compat_ev
            or profiles != []
            or os_system not in {"unallocated", "missing_report"}
            or cpu_arch != "unknown"
            or cpu_instr != "NONE"
            or target_triple != "n/a"
        ):
            raise CompatibilityRunnerError("invalid synthesized missing/unallocated host report")
        return

    if classification not in VALID_PROBE_CLASSIFICATIONS:
        raise CompatibilityRunnerError(
            f"per-host report file cannot declare synthesized classification {classification!r}"
        )

    _validate_platform_and_target_coherence(
        target_id=target_id,
        os_system=os_system,
        cpu_arch=cpu_arch,
        cpu_instr=cpu_instr,
        target_triple=target_triple,
    )

    if not isinstance(profiles, list) or not profiles:
        raise CompatibilityRunnerError("host report must contain non-empty profile_results")
    seen_build_profiles: set[str] = set()
    for p in profiles:
        if not isinstance(p, dict):
            raise CompatibilityRunnerError("profile entry must be a dict")
        validate_probe_payload(p)
        bprof = p["build_profile"]
        if bprof in seen_build_profiles:
            raise CompatibilityRunnerError(f"duplicate build_profile {bprof!r} in profile_results")
        seen_build_profiles.add(bprof)
        if (
            p["arch"] != cpu_arch
            or p["requested_instruction"] != cpu_req
            or p["arch_instruction"] != cpu_instr
            or p["feature_flag_name"] != cpu_flag_name
            or p["feature_advertised"] != cpu_adv
        ):
            raise CompatibilityRunnerError(
                "host report `cpu` metadata disagrees with `profile_results` capability fields"
            )

    expected_combined = combine_profile_classifications(profiles)
    if classification != expected_combined:
        raise CompatibilityRunnerError(
            f"host report classification {classification!r} != combined {expected_combined!r}"
        )


def render_host_markdown(report: dict[str, Any]) -> str:
    validate_host_report(report)
    os_meta = report["os"]
    cpu_meta = report["cpu"]
    tc_meta = report["toolchain"]
    cls = report["classification"]
    ev_str = "Yes (functional instruction execution)" if report["compatibility_evidence"] else "No"

    lines = [
        f"### Hardware TRNG Compatibility Report — `{report['target_id']}` (`{cls}`)",
        "",
        "| Field | Observed Value |",
        "| --- | --- |",
        f"| Classification | **`{cls}`** |",
        f"| Positive compatibility evidence | `{ev_str}` |",
        f"| Entropy credit inferred | `false` (`CpuHwRngSource` fixed at `{report['configured_min_entropy_mbit_per_sample']}` mbit/`u64`; not entropy qualification) |",
        f"| Commit / Timestamp (UTC) | `{report['git_commit'][:12]}` (`{report['timestamp_utc']}`) |",
        f"| OS / Kernel | `{os_meta['summary']}` (page size: `{os_meta['page_size_bytes'] or 'unknown'}` B) |",
        f"| CPU / Feature | `{cpu_meta['arch']}` — `{cpu_meta['model_summary']}` (`{cpu_meta['feature_flag_name']}={cpu_meta['feature_advertised']}`, OS flag `{cpu_meta['os_cpu_flag_source']}={cpu_meta['os_cpu_flag_observed']}`) |",
        f"| Toolchain | `{tc_meta['target_triple']}` (`{tc_meta['rustc_version']}`, LLVM `{tc_meta['llvm_version']}`) |",
        f"| Requested / Arch instruction | `{cpu_meta['requested_instruction']}` / `{cpu_meta['arch_instruction']}` |",
    ]
    if report.get("github_run_url"):
        lines.append(f"| GitHub Actions run | {report['github_run_url']} |")

    lines.extend(
        [
            "",
            "| Profile | Classification | `is_available()` | `8 B` Sweep (`ok` / `err`) | `16 B` Read | `15 B` Unaligned | `MonitoredSource` Startup | Quorum OK |",
            "| --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for p in report["profile_results"]:
        quorum_cell = "skipped" if p["classification"] == "SKIPPED" else str(p["default_rbg_quorum_ok"]).lower()
        lines.append(
            f"| `{p['build_profile']}` | `{p['classification']}` | `{str(p['probe_is_available']).lower()}` | "
            f"`{p['read_8b_ok']} / {p['read_8b_underflow_err']}` (of `{p['bounded_attempts']}`) | "
            f"`{p['read_16b_outcome']}` | `{p['read_15b_unaligned_outcome']}` | "
            f"`{p['monitored_startup_outcome']}` | `{quorum_cell}` |"
        )
    lines.append("")
    md = "\n".join(lines)
    audit_no_raw_random_material(
        md,
        allowed_git_commit=report["git_commit"],
        context="rendered host Markdown",
    )
    return md


def run_host_probe(
    repo_root: Path,
    *,
    target_id: str,
    expected_instruction: str,
    attempts: int,
    profiles: tuple[str, ...],
) -> dict[str, Any]:
    if expected_instruction not in VALID_REQUESTED_INSTRUCTIONS:
        raise CompatibilityRunnerError(
            f"expected_instruction must be one of {sorted(VALID_REQUESTED_INSTRUCTIONS)}, got {expected_instruction!r}"
        )
    if attempts < 1 or attempts > 256:
        raise CompatibilityRunnerError(f"attempts must be in 1..=256, got {attempts}")
    if not profiles or not all(p in {"debug", "release"} for p in profiles):
        raise CompatibilityRunnerError(f"invalid profiles tuple: {profiles!r}")

    git_commit = detect_git_commit(repo_root)
    os_meta = detect_os_metadata()
    os_cpu = detect_os_cpu_metadata()
    tc_meta = detect_rust_toolchain(repo_root)
    run_url = detect_github_run_url()

    profile_results: list[dict[str, Any]] = []
    for prof in profiles:
        cmd = [
            "cargo",
            "test",
            "--locked",
            "-p",
            "clathrate-sys",
            "--test",
            "hardware_rng_compatibility",
        ]
        if prof == "release":
            cmd.append("--release")
        cmd.extend(["--", "--exact", "live_host_hw_rng_compatibility_probe", "--nocapture"])

        env = os.environ.copy()
        env["CLATHRATE_HW_RNG_RUN_LIVE"] = "1"
        env["CLATHRATE_HW_RNG_EXPECTED_INSTRUCTION"] = expected_instruction
        env["CLATHRATE_HW_RNG_ATTEMPTS"] = str(attempts)
        env["CLATHRATE_HW_RNG_EMIT_STDOUT"] = "1"
        env["CLATHRATE_HW_RNG_REQUIRE_PASS"] = "0"
        env.pop("CLATHRATE_HW_RNG_REPORT_PATH", None)

        proc = subprocess.run(cmd, cwd=repo_root, env=env, capture_output=True, text=True)
        if PROBE_MARKER not in proc.stdout and proc.returncode != 0:
            tail = sanitize_metadata_text(" | ".join(proc.stderr.splitlines()[-8:]))
            raise CompatibilityRunnerError(
                f"cargo test ({prof}) exited {proc.returncode} before emitting probe report: {tail}"
            )
        parsed = parse_probe_stdout(proc.stdout)
        if parsed["build_profile"] != prof:
            raise CompatibilityRunnerError(
                f"expected build_profile={prof!r}, got {parsed['build_profile']!r}"
            )
        if proc.returncode != 0 and parsed["classification"] != "FAIL":
            raise CompatibilityRunnerError(
                f"cargo test exited {proc.returncode} despite classification={parsed['classification']!r}"
            )
        profile_results.append(parsed)

    first = profile_results[0]
    combined = combine_profile_classifications(profile_results)
    timestamp_utc = (
        datetime.datetime.now(datetime.timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )

    report: dict[str, Any] = {
        "schema_version": 1,
        "issue": "#24",
        "target_id": sanitize_metadata_text(target_id),
        "assurance_scope": EXPECTED_ASSURANCE_SCOPE,
        "entropy_credit_inferred": False,
        "configured_min_entropy_mbit_per_sample": EXPECTED_DEFAULT_MBIT,
        "git_commit": git_commit,
        "timestamp_utc": timestamp_utc,
        "github_run_url": run_url,
        "os": os_meta,
        "cpu": {
            "arch": first["arch"],
            "model_summary": os_cpu["model_summary"],
            "requested_instruction": first["requested_instruction"],
            "arch_instruction": first["arch_instruction"],
            "feature_flag_name": first["feature_flag_name"],
            "feature_advertised": first["feature_advertised"],
            "os_cpu_flag_source": os_cpu["os_cpu_flag_source"],
            "os_cpu_flag_observed": os_cpu["os_cpu_flag_observed"],
        },
        "toolchain": tc_meta,
        "profile_results": profile_results,
        "classification": combined,
        "compatibility_evidence": combined == "PASS",
    }
    validate_host_report(report)
    return report


def summarize_matrix_reports(
    reports_dir: Path,
    *,
    expected_targets: list[str],
    jobs_payload: dict[str, Any] | None = None,
    git_commit: str | None = None,
    github_run_url: str | None = None,
) -> tuple[dict[str, Any], str]:
    loaded: dict[str, dict[str, Any]] = {}
    if reports_dir.is_dir():
        for path in sorted(reports_dir.rglob("*.json")):
            if path.name == "matrix-summary.json":
                continue
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise CompatibilityRunnerError(
                    f"malformed report JSON in {path.name}: {exc}"
                ) from exc
            if not isinstance(data, dict):
                raise CompatibilityRunnerError(f"non-object report file: {path.name}")
            validate_host_report(data)
            tid = data["target_id"]
            if expected_targets and tid not in expected_targets:
                raise CompatibilityRunnerError(
                    f"unexpected target_id {tid!r} not in expected_targets {expected_targets!r}"
                )
            if tid in loaded:
                raise CompatibilityRunnerError(f"duplicate target_id {tid!r} in {reports_dir}")
            loaded[tid] = data

    jobs_by_target: dict[str, dict[str, Any]] = {}
    if jobs_payload is not None and isinstance(jobs_payload.get("jobs"), list):
        for job in jobs_payload["jobs"]:
            if not isinstance(job, dict):
                continue
            jname = str(job.get("name") or "")
            for tid in expected_targets:
                if f"[{tid}]" in jname or f"({tid})" in jname:
                    jobs_by_target[tid] = job

    ordered_targets = list(dict.fromkeys(list(expected_targets) + sorted(loaded.keys())))
    if not ordered_targets:
        raise CompatibilityRunnerError(
            "cannot summarize empty hardware compatibility matrix (no expected_targets and no host reports found)"
        )

    loaded_commits = {r["git_commit"] for r in loaded.values()}
    if len(loaded_commits) > 1:
        raise CompatibilityRunnerError(
            "host reports in matrix directory disagree on `git_commit` (cross-commit evidence mixing rejected)"
        )
    if git_commit is not None:
        if not GIT_SHA_RE.fullmatch(git_commit):
            raise CompatibilityRunnerError(f"invalid matrix git_commit: {git_commit!r}")
        if loaded_commits and loaded_commits != {git_commit}:
            raise CompatibilityRunnerError(
                "loaded host report `git_commit` disagrees with requested matrix `git_commit`"
            )
    resolved_commit = git_commit or next(iter(loaded_commits), "0" * 40)

    loaded_urls = {r.get("github_run_url") for r in loaded.values()}
    if len(loaded_urls) > 1:
        raise CompatibilityRunnerError(
            f"host reports in matrix directory disagree on `github_run_url`: {sorted(str(u) for u in loaded_urls)}"
        )
    if github_run_url is not None:
        if (
            not isinstance(github_run_url, str)
            or not github_run_url.startswith(("https://", "http://"))
            or "/actions/runs/" not in github_run_url
        ):
            raise CompatibilityRunnerError(f"invalid matrix github_run_url: {github_run_url!r}")
        if loaded_urls and loaded_urls != {github_run_url}:
            raise CompatibilityRunnerError(
                f"loaded host report `github_run_url` ({next(iter(loaded_urls))!r}) "
                f"disagrees with matrix `github_run_url` ({github_run_url!r})"
            )
    resolved_url = github_run_url if github_run_url is not None else next(iter(loaded_urls), None)

    entries: list[dict[str, Any]] = []
    for tid in ordered_targets:
        if tid in loaded:
            entries.append(loaded[tid])
            continue
        job = jobs_by_target.get(tid)
        runner_id = job.get("runner_id") if isinstance(job, dict) else None
        steps = job.get("steps") if isinstance(job, dict) else None
        conclusion = str(job.get("conclusion") or "") if isinstance(job, dict) else ""
        unallocated = (
            job is not None
            and conclusion in {"cancelled", "skipped", "abandoned"}
            and (runner_id in {None, 0})
            and (not isinstance(steps, list) or len(steps) == 0)
        )
        cls = "RUNNER_ALLOCATION_FAILURE" if unallocated else "FAIL"
        entries.append(
            {
                "schema_version": 1,
                "issue": "#24",
                "target_id": tid,
                "assurance_scope": EXPECTED_ASSURANCE_SCOPE,
                "entropy_credit_inferred": False,
                "configured_min_entropy_mbit_per_sample": EXPECTED_DEFAULT_MBIT,
                "git_commit": resolved_commit,
                "timestamp_utc": datetime.datetime.now(datetime.timezone.utc)
                .replace(microsecond=0)
                .isoformat()
                .replace("+00:00", "Z"),
                "github_run_url": resolved_url,
                "os": {
                    "system": "unallocated" if unallocated else "missing_report",
                    "kernel_release": "n/a",
                    "summary": "Runner not allocated (pool queue timeout)"
                    if unallocated
                    else "Missing target compatibility report",
                    "page_size_bytes": None,
                },
                "cpu": {
                    "arch": "unknown",
                    "model_summary": "n/a",
                    "requested_instruction": "auto",
                    "arch_instruction": "NONE",
                    "feature_flag_name": "none",
                    "feature_advertised": False,
                    "os_cpu_flag_source": "unavailable",
                    "os_cpu_flag_observed": None,
                },
                "toolchain": {
                    "rustc_version": "n/a",
                    "cargo_version": "n/a",
                    "llvm_version": "n/a",
                    "target_triple": "n/a",
                },
                "profile_results": [],
                "classification": cls,
                "compatibility_evidence": False,
            }
        )
        validate_host_report(entries[-1], allow_synthesized_missing=True)

    rdseed_passed = any(
        e["classification"] == "PASS"
        and e["cpu"]["arch"] == "x86_64"
        and e["cpu"]["arch_instruction"] == "RDSEED"
        for e in entries
    )
    rndrrs_passed = any(
        e["classification"] == "PASS"
        and e["cpu"]["arch"] == "aarch64"
        and e["cpu"]["arch_instruction"] == "RNDRRS"
        for e in entries
    )

    missing_hardware: list[dict[str, str]] = []
    if not rdseed_passed:
        missing_hardware.append(
            {
                "capability": "x86_64 RDSEED",
                "status": "unverified_in_run",
                "reason": "No x86_64 host in this run advertised and completed a positive RDSEED read.",
            }
        )
    if not rndrrs_passed:
        missing_hardware.append(
            {
                "capability": "ARM64 FEAT_RNG / RNDRRS",
                "status": "unverified_in_run",
                "reason": "Allocated ARM64 host(s) lacked FEAT_RNG (`rng`), depleted transiently, or were not allocated.",
            }
        )
    if not any(
        e["classification"] == "PASS" and e["os"]["system"] == "Darwin" and e["cpu"]["arch"] == "aarch64"
        for e in entries
    ):
        missing_hardware.append(
            {
                "capability": "macOS Apple Silicon FEAT_RNG / RNDRRS",
                "status": "unverified_in_run",
                "reason": "Apple Silicon FEAT_RNG hardware compatibility not positively exercised in this run.",
            }
        )
    missing_hardware.append(
        {
            "capability": "Bare-metal Cortex-M4F TRNG integration",
            "status": "out_of_scope_open_gate",
            "reason": "clathrate-core is cross-compiled for thumbv7em-none-eabihf; MCU TRNG integration remains open under RB-04.",
        }
    )

    any_fail = any(e["classification"] == "FAIL" for e in entries)
    matrix_summary: dict[str, Any] = {
        "schema_version": 1,
        "issue": "#24",
        "assurance_scope": EXPECTED_ASSURANCE_SCOPE,
        "entropy_credit_inferred": False,
        "configured_min_entropy_mbit_per_sample": EXPECTED_DEFAULT_MBIT,
        "git_commit": resolved_commit,
        "github_run_url": resolved_url,
        "overall_contract_status": "FAIL" if any_fail else "OK",
        "rdseed_positive_evidence": rdseed_passed,
        "rndrrs_positive_evidence": rndrrs_passed,
        "targets": entries,
        "missing_or_unverified_hardware": missing_hardware,
    }

    audit_no_raw_random_material(
        json.dumps(matrix_summary, sort_keys=True),
        allowed_git_commit=resolved_commit,
        context="matrix summary JSON",
    )

    md_lines = [
        "## Native `RDSEED` & `RNDRRS` Hardware Compatibility Matrix (`#24` / `ENT-03` / `RB-04`)",
        "",
        "> **Assurance boundary**: Functional CPU instruction, buffer-zeroization, and SP 800-90B",
        "> health-monitor compatibility only. Successful reads do **not** establish physical noise",
        "> qualification or infer/increase entropy credit (`CpuHwRngSource` remains fixed at",
        f"> `{EXPECTED_DEFAULT_MBIT}` mbit/`u64`; `ENT-03` and `RB-04` remain open).",
        "",
        f"- **Commit**: `{resolved_commit[:12]}`",
    ]
    if resolved_url:
        md_lines.append(f"- **GitHub Actions run**: {resolved_url}")
    md_lines.extend(
        [
            f"- **Positive `x86_64 RDSEED` execution in this run**: `{'yes' if rdseed_passed else 'no'}`",
            f"- **Positive `ARM64 FEAT_RNG / RNDRRS` execution in this run**: `{'yes' if rndrrs_passed else 'no'}`",
            "",
            "### Per-Host Compatibility Outcomes",
            "",
            "| Target | OS / Kernel | CPU & Feature | Toolchain | Instruction | Release `8 B` (`ok`/`err`) | Classification | Compatibility Evidence |",
            "| --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for e in entries:
        rel_prof = next(
            (p for p in e["profile_results"] if p["build_profile"] == "release"),
            e["profile_results"][0] if e["profile_results"] else None,
        )
        sweep_cell = (
            f"`{rel_prof['read_8b_ok']}/{rel_prof['read_8b_underflow_err']}`"
            if rel_prof is not None
            else "`n/a`"
        )
        md_lines.append(
            f"| `{e['target_id']}` | `{e['os']['summary']}` | "
            f"`{e['cpu']['arch']}` (`{e['cpu']['feature_flag_name']}={e['cpu']['feature_advertised']}`) | "
            f"`{e['toolchain']['target_triple']}` (`{e['toolchain']['rustc_version']}`) | "
            f"`{e['cpu']['arch_instruction']}` | {sweep_cell} | **`{e['classification']}`** | "
            f"`{'yes' if e['compatibility_evidence'] else 'no'}` |"
        )

    md_lines.extend(
        [
            "",
            "### Missing or Unverified Hardware Tracker",
            "",
            "| Hardware Capability | Status | Detail |",
            "| --- | --- | --- |",
        ]
    )
    for gap in missing_hardware:
        md_lines.append(f"| `{gap['capability']}` | `{gap['status']}` | {gap['reason']} |")
    md_lines.append("")

    md_text = "\n".join(md_lines)
    audit_no_raw_random_material(
        md_text,
        allowed_git_commit=resolved_commit,
        context="matrix summary Markdown",
    )
    return matrix_summary, md_text


def _synthetic_probe(
    *,
    arch: str = "x86_64",
    req: str = "RDSEED",
    arch_instr: str = "RDSEED",
    flag_name: str = "x86.rdseed",
    adv: bool = True,
    profile: str = "release",
    probe_ok: bool = True,
    attempts: int = 16,
    ok_8b: int = 16,
    err_8b: int = 0,
    out_16b: str = "ok_16",
    out_15b: str = "ok_8_trailing_preserved",
    out_mon: str = "healthy",
    quorum_ok: bool = True,
    violations: list[str] | None = None,
    classification: str = "PASS",
) -> dict[str, Any]:
    v = list(violations or [])
    return {
        "schema_version": 1,
        "issue": "#24",
        "assurance_scope": EXPECTED_ASSURANCE_SCOPE,
        "entropy_credit_inferred": False,
        "configured_min_entropy_mbit_per_sample": EXPECTED_DEFAULT_MBIT,
        "arch": arch,
        "requested_instruction": req,
        "arch_instruction": arch_instr,
        "feature_flag_name": flag_name,
        "feature_advertised": adv,
        "build_profile": profile,
        "probe_is_available": probe_ok,
        "bounded_attempts": attempts,
        "read_8b_ok": ok_8b,
        "read_8b_underflow_err": err_8b,
        "read_16b_outcome": out_16b,
        "read_15b_unaligned_outcome": out_15b,
        "monitored_startup_outcome": out_mon,
        "default_rbg_quorum_ok": quorum_ok,
        "contract_checks_passed": len(v) == 0,
        "contract_violations": v,
        "classification": classification,
        "compatibility_evidence": classification == "PASS",
    }


def _expect_runner_error(fn: Any, substr: str, label: str) -> None:
    try:
        fn()
    except CompatibilityRunnerError as exc:
        if substr not in str(exc):
            raise RuntimeError(
                f"self-test {label!r} raised CompatibilityRunnerError without {substr!r}: {exc}"
            ) from exc
        return
    raise RuntimeError(f"self-test {label!r} unexpectedly succeeded (expected {substr!r})")


@contextlib.contextmanager
def _isolated_github_env() -> Any:
    keys = (
        "GITHUB_STEP_SUMMARY",
        "GITHUB_SHA",
        "GITHUB_RUN_ID",
        "GITHUB_REPOSITORY",
        "GITHUB_SERVER_URL",
    )
    saved = {k: os.environ.get(k) for k in keys}
    try:
        for k in keys:
            os.environ.pop(k, None)
        yield
    finally:
        for k, val in saved.items():
            if val is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = val


def run_self_tests(*, _depth: int = 0) -> int:
    with _isolated_github_env():
        return _run_self_tests_inner(_depth=_depth)


def _run_self_tests_inner(*, _depth: int = 0) -> int:
    checks = 0
    syn_sha = "a9ba42d832a81238511266c1474cf6813e48d7ef"

    # 1. Valid PASS (RDSEED & RNDRRS), UNSUPPORTED, INCONCLUSIVE, SKIPPED, and FAIL payloads
    p_rdseed = _synthetic_probe()
    validate_probe_payload(p_rdseed)
    p_rndrrs = _synthetic_probe(
        arch="aarch64",
        req="RNDRRS",
        arch_instr="RNDRRS",
        flag_name="aarch64.rand",
        probe_ok=True,
        ok_8b=4,
        err_8b=12,
        out_16b="underflow_zeroized",
        out_15b="underflow_zeroized",
        out_mon="transient_underflow_unquarantined",
        classification="PASS",
    )
    validate_probe_payload(p_rndrrs)
    p_unsup = _synthetic_probe(
        arch="aarch64",
        req="auto",
        arch_instr="RNDRRS",
        flag_name="aarch64.rand",
        adv=False,
        probe_ok=False,
        ok_8b=0,
        err_8b=16,
        out_16b="underflow_zeroized",
        out_15b="underflow_zeroized",
        out_mon="unavailable_unquarantined",
        classification="UNSUPPORTED",
    )
    validate_probe_payload(p_unsup)
    p_inconc = _synthetic_probe(
        probe_ok=False,
        ok_8b=0,
        err_8b=16,
        out_16b="underflow_zeroized",
        out_15b="underflow_zeroized",
        out_mon="transient_underflow_unquarantined",
        classification="INCONCLUSIVE",
    )
    validate_probe_payload(p_inconc)
    p_skip = _synthetic_probe(
        arch="x86_64",
        req="RNDRRS",
        arch_instr="RDSEED",
        probe_ok=False,
        ok_8b=0,
        err_8b=0,
        out_16b="skipped",
        out_15b="skipped",
        out_mon="skipped",
        quorum_ok=False,
        classification="SKIPPED",
    )
    validate_probe_payload(p_skip)
    p_fail = _synthetic_probe(
        probe_ok=False,
        ok_8b=0,
        err_8b=16,
        out_16b="error_not_zeroized",
        violations=["read_16b_error_buffer_not_zeroized"],
        classification="FAIL",
    )
    validate_probe_payload(p_fail)
    checks += 1

    # 2. Reject entropy credit inference or altered configured mbit
    bad_credit = dict(p_rdseed, entropy_credit_inferred=True)
    _expect_runner_error(
        lambda: validate_probe_payload(bad_credit),
        "entropy_credit_inferred must be False",
        "reject_entropy_credit_inference",
    )
    bad_mbit = dict(p_rdseed, configured_min_entropy_mbit_per_sample=8000)
    _expect_runner_error(
        lambda: validate_probe_payload(bad_mbit),
        "configured_min_entropy_mbit_per_sample",
        "reject_modified_mbit",
    )
    checks += 1

    # 3. Reject PASS without positive reads, without advertised CPU feature, or with contradictory outcomes
    for bad_pass_label, bad_pass_payload in (
        (
            "reject_pass_without_reads",
            dict(p_inconc, classification="PASS", compatibility_evidence=True),
        ),
        ("reject_pass_without_feature", dict(p_rdseed, feature_advertised=False)),
        ("reject_pass_mismatched_requested_instr", _synthetic_probe(req="RNDRRS")),
        ("reject_pass_clobbered_tail", _synthetic_probe(out_15b="trailing_bytes_clobbered")),
        (
            "reject_pass_quarantined_monitor",
            _synthetic_probe(out_mon="health_quarantined_or_unexpected_error"),
        ),
        ("reject_pass_error_16b_outcome", _synthetic_probe(out_16b="error_not_zeroized")),
    ):
        _expect_runner_error(
            lambda bp=bad_pass_payload: validate_probe_payload(bp),
            "PASS requires",
            bad_pass_label,
        )
    checks += 1

    # 4. Reject raw hex seed/random byte leaks and local user paths WITHOUT echoing secret substrings
    raw_hex_stdout = (
        "running 1 test\n"
        "leaked word 0xdeadbeefcafebabe\n"
        + PROBE_MARKER
        + json.dumps(p_rdseed)
        + "\n"
    )
    try:
        parse_probe_stdout(raw_hex_stdout)
    except CompatibilityRunnerError as exc:
        err_txt = str(exc)
        if "SECRET_OR_RAW_HEX_LEAK" not in err_txt:
            raise RuntimeError(f"expected SECRET_OR_RAW_HEX_LEAK, got {err_txt!r}") from exc
        if "deadbeef" in err_txt.lower() or "cafebabe" in err_txt.lower():
            raise RuntimeError(f"diagnostic leaked raw hex substring: {err_txt!r}") from exc
    else:
        raise RuntimeError("expected parse_probe_stdout to reject leaked hex line")

    try:
        audit_no_raw_random_material("0x12345678", context="synthetic")
    except CompatibilityRunnerError as exc:
        if "123456" in str(exc) or "0x1234" in str(exc):
            raise RuntimeError(f"diagnostic echoed synthetic hex prefix: {exc!r}") from exc
    else:
        raise RuntimeError("expected audit_no_raw_random_material to reject 0x12345678")

    forbidden_field_payload = dict(p_rdseed, raw_bytes_count=8)
    _expect_runner_error(
        lambda: validate_probe_payload(forbidden_field_payload),
        "SECRET_OR_RAW_HEX_LEAK",
        "reject_forbidden_key",
    )
    for bad_path in (
        "/Users/alice/secret/report.json",
        "/home/bob/secret/report.json",
        r"C:\Users\alice\secret\report.json",
        "C:\\\\Users\\\\alice\\\\secret\\\\report.json",
        "C:/Users/alice/secret/report.json",
    ):
        try:
            audit_no_raw_random_material(bad_path, context="test path")
        except CompatibilityRunnerError as exc:
            err_txt = str(exc)
            if "SECRET_OR_PATH_POLICY" not in err_txt or "alice" in err_txt or "bob" in err_txt:
                raise RuntimeError(f"path diagnostic leaked username or missed code: {err_txt!r}") from exc
        else:
            raise RuntimeError(f"expected path rejection for {bad_path!r}")
    checks += 1

    # 5. Profile combination rules (PASS + INCONCLUSIVE -> PASS; any FAIL -> FAIL; conflicting -> error)
    p_dbg_inconc = dict(p_inconc, build_profile="debug")
    if combine_profile_classifications([p_dbg_inconc, p_rdseed]) != "PASS":
        raise RuntimeError("expected PASS + INCONCLUSIVE across profiles to combine as PASS")
    if combine_profile_classifications([p_rdseed, p_fail]) != "FAIL":
        raise RuntimeError("expected any FAIL profile to combine as FAIL")
    _expect_runner_error(
        lambda: combine_profile_classifications([p_rdseed, p_unsup]),
        "conflicting profile classifications",
        "reject_pass_plus_unsupported",
    )
    checks += 1

    # 6. Matrix aggregation: tracks PASS, UNSUPPORTED, RUNNER_ALLOCATION_FAILURE, and missing hardware
    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        rep_x86 = {
            "schema_version": 1,
            "issue": "#24",
            "target_id": "linux-x86_64",
            "assurance_scope": EXPECTED_ASSURANCE_SCOPE,
            "entropy_credit_inferred": False,
            "configured_min_entropy_mbit_per_sample": EXPECTED_DEFAULT_MBIT,
            "git_commit": syn_sha,
            "timestamp_utc": "2026-12-23T02:00:00Z",
            "github_run_url": "https://github.com/mutedloop/clathrate/actions/runs/12345",
            "os": {
                "system": "Linux",
                "kernel_release": "6.8.0-azure",
                "summary": "Ubuntu 24.04 LTS (Linux 6.8.0-azure)",
                "page_size_bytes": 4096,
            },
            "cpu": {
                "arch": "x86_64",
                "model_summary": "AMD EPYC 7763 64-Core Processor",
                "requested_instruction": "RDSEED",
                "arch_instruction": "RDSEED",
                "feature_flag_name": "x86.rdseed",
                "feature_advertised": True,
                "os_cpu_flag_source": "/proc/cpuinfo:flags",
                "os_cpu_flag_observed": True,
            },
            "toolchain": {
                "rustc_version": "rustc 1.92.0",
                "cargo_version": "cargo 1.92.0",
                "llvm_version": "23.0.0",
                "target_triple": "x86_64-unknown-linux-gnu",
            },
            "profile_results": [dict(p_rdseed, build_profile="debug"), p_rdseed],
            "classification": "PASS",
            "compatibility_evidence": True,
        }
        rep_arm_unsup = {
            "schema_version": 1,
            "issue": "#24",
            "target_id": "linux-arm64",
            "assurance_scope": EXPECTED_ASSURANCE_SCOPE,
            "entropy_credit_inferred": False,
            "configured_min_entropy_mbit_per_sample": EXPECTED_DEFAULT_MBIT,
            "git_commit": syn_sha,
            "timestamp_utc": "2026-12-23T02:00:05Z",
            "github_run_url": "https://github.com/mutedloop/clathrate/actions/runs/12345",
            "os": {
                "system": "Linux",
                "kernel_release": "7.0.0-azure",
                "summary": "Ubuntu 24.04 LTS (Linux 7.0.0-azure)",
                "page_size_bytes": 4096,
            },
            "cpu": {
                "arch": "aarch64",
                "model_summary": "ARM implementer=0x41 part=0xd49",
                "requested_instruction": "RNDRRS",
                "arch_instruction": "RNDRRS",
                "feature_flag_name": "aarch64.rand",
                "feature_advertised": False,
                "os_cpu_flag_source": "/proc/cpuinfo:Features",
                "os_cpu_flag_observed": False,
            },
            "toolchain": {
                "rustc_version": "rustc 1.92.0",
                "cargo_version": "cargo 1.92.0",
                "llvm_version": "23.0.0",
                "target_triple": "aarch64-unknown-linux-gnu",
            },
            "profile_results": [dict(p_unsup, requested_instruction="RNDRRS")],
            "classification": "UNSUPPORTED",
            "compatibility_evidence": False,
        }
        (tdir / "linux-x86_64.json").write_text(json.dumps(rep_x86), encoding="utf-8")
        (tdir / "linux-arm64.json").write_text(json.dumps(rep_arm_unsup), encoding="utf-8")
        render_host_markdown(rep_x86)
        render_host_markdown(rep_arm_unsup)

        jobs_api = {
            "jobs": [
                {
                    "name": "Hardware Compatibility [macos-arm64]",
                    "conclusion": "cancelled",
                    "runner_id": 0,
                    "steps": [],
                }
            ]
        }
        mat_sum, mat_md = summarize_matrix_reports(
            tdir,
            expected_targets=["linux-x86_64", "linux-arm64", "macos-arm64"],
            jobs_payload=jobs_api,
            git_commit=syn_sha,
        )
        if (
            mat_sum["overall_contract_status"] != "OK"
            or not mat_sum["rdseed_positive_evidence"]
            or mat_sum["rndrrs_positive_evidence"]
        ):
            raise RuntimeError(f"unexpected matrix summary flags: {mat_sum!r}")
        by_tid = {t["target_id"]: t["classification"] for t in mat_sum["targets"]}
        if by_tid != {
            "linux-x86_64": "PASS",
            "linux-arm64": "UNSUPPORTED",
            "macos-arm64": "RUNNER_ALLOCATION_FAILURE",
        }:
            raise RuntimeError(f"unexpected per-target matrix classifications: {by_tid!r}")
        gap_caps = {g["capability"] for g in mat_sum["missing_or_unverified_hardware"]}
        if "ARM64 FEAT_RNG / RNDRRS" not in gap_caps or "x86_64 RDSEED" in gap_caps:
            raise RuntimeError(f"unexpected missing hardware tracker: {gap_caps!r}")
        if "RUNNER_ALLOCATION_FAILURE" not in mat_md or "ARM64 FEAT_RNG / RNDRRS" not in mat_md:
            raise RuntimeError("matrix Markdown missing expected status rows")

        # Unexplained missing artifact after an allocated runner fails closed as FAIL
        jobs_crashed = {
            "jobs": [
                {
                    "name": "Hardware Compatibility [windows-x86_64]",
                    "conclusion": "failure",
                    "runner_id": 42,
                    "steps": [{"name": "Run probe", "conclusion": "failure"}],
                }
            ]
        }
        crash_sum, _ = summarize_matrix_reports(
            tdir,
            expected_targets=["linux-x86_64", "linux-arm64", "windows-x86_64"],
            jobs_payload=jobs_crashed,
            git_commit=syn_sha,
        )
        if crash_sum["overall_contract_status"] != "FAIL":
            raise RuntimeError("expected missing report from allocated failed runner to mark overall_contract_status=FAIL")

        # Abandoned unallocated runner job is also classified as RUNNER_ALLOCATION_FAILURE
        abandoned_sum, _ = summarize_matrix_reports(
            tdir,
            expected_targets=["linux-x86_64", "linux-arm64", "macos-x86_64"],
            jobs_payload={
                "jobs": [
                    {
                        "name": "Hardware Compatibility [macos-x86_64]",
                        "conclusion": "abandoned",
                        "runner_id": None,
                        "steps": [],
                    }
                ]
            },
            git_commit=syn_sha,
        )
        ab_by_tid = {t["target_id"]: t["classification"] for t in abandoned_sum["targets"]}
        if ab_by_tid["macos-x86_64"] != "RUNNER_ALLOCATION_FAILURE":
            raise RuntimeError(f"expected RUNNER_ALLOCATION_FAILURE for abandoned job, got {ab_by_tid!r}")

        # Prefix target IDs (`linux-arm64` vs `linux-arm64-16k`) do not cross-contaminate job matching
        prefix_sum, _ = summarize_matrix_reports(
            tdir,
            expected_targets=["linux-x86_64", "linux-arm64", "linux-arm64-new", "linux-arm64-new-16k"],
            jobs_payload={
                "jobs": [
                    {
                        "name": "Hardware Compatibility [linux-arm64-new-16k]",
                        "conclusion": "cancelled",
                        "runner_id": 0,
                        "steps": [],
                    },
                    {
                        "name": "Hardware Compatibility [linux-arm64-new]",
                        "conclusion": "failure",
                        "runner_id": 99,
                        "steps": [{"name": "Run probe", "conclusion": "failure"}],
                    },
                ]
            },
            git_commit=syn_sha,
        )
        pref_by_tid = {t["target_id"]: t["classification"] for t in prefix_sum["targets"]}
        if (
            pref_by_tid["linux-arm64-new"] != "FAIL"
            or pref_by_tid["linux-arm64-new-16k"] != "RUNNER_ALLOCATION_FAILURE"
        ):
            raise RuntimeError(f"prefix job-name collision detected: {pref_by_tid!r}")

        # Duplicate target_id report files and truncated JSON files fail closed with CompatibilityRunnerError
        (tdir / "dup-x86.json").write_text(json.dumps(rep_x86), encoding="utf-8")
        _expect_runner_error(
            lambda: summarize_matrix_reports(
                tdir,
                expected_targets=["linux-x86_64", "linux-arm64"],
                git_commit=syn_sha,
            ),
            "duplicate target_id",
            "reject_duplicate_target_id",
        )
        (tdir / "dup-x86.json").unlink()
        (tdir / "truncated.json").write_text("{not-valid-json", encoding="utf-8")
        _expect_runner_error(
            lambda: summarize_matrix_reports(
                tdir,
                expected_targets=["linux-x86_64", "linux-arm64"],
                git_commit=syn_sha,
            ),
            "malformed report JSON",
            "reject_truncated_report_json",
        )
        (tdir / "truncated.json").unlink()

        # Tampered nested `os` / `cpu` / `toolchain` schemas or `cpu` vs `profile_results` mismatches fail closed
        bad_os_rep = dict(rep_x86, os="not-a-dict")
        _expect_runner_error(
            lambda: validate_host_report(bad_os_rep),
            "invalid host report `os` object",
            "reject_non_dict_os",
        )
        mismatched_cpu_rep = dict(
            rep_x86,
            cpu=dict(rep_x86["cpu"], feature_advertised=False),
        )
        _expect_runner_error(
            lambda: validate_host_report(mismatched_cpu_rep),
            "disagrees with `profile_results`",
            "reject_cpu_vs_profile_mismatch",
        )
        dup_prof_rep = dict(rep_x86, profile_results=[p_rdseed, p_rdseed])
        _expect_runner_error(
            lambda: validate_host_report(dup_prof_rep),
            "duplicate build_profile",
            "reject_duplicate_build_profile",
        )

        # Empty matrix and unexpected unrequested target_id both fail closed
        empty_dir = tdir / "empty_matrix"
        empty_dir.mkdir()
        _expect_runner_error(
            lambda: summarize_matrix_reports(empty_dir, expected_targets=[], git_commit=syn_sha),
            "cannot summarize empty hardware compatibility matrix",
            "reject_empty_matrix",
        )
        _expect_runner_error(
            lambda: summarize_matrix_reports(tdir, expected_targets=["linux-x86_64"], git_commit=syn_sha),
            "unexpected target_id 'linux-arm64'",
            "reject_unrequested_target_report",
        )

        # FAIL host report in `--run` still writes report.json and summary.md before returning exit code 1,
        # and `--self-test` NEVER contaminates a caller's `GITHUB_STEP_SUMMARY` file.
        fail_host_rep = dict(
            rep_x86,
            profile_results=[p_fail],
            classification="FAIL",
            compatibility_evidence=False,
        )
        out_json = tdir / "fail_out" / "report.json"
        out_md = tdir / "fail_out" / "summary.md"
        isolated_step_md = tdir / "fail_out" / "isolated_step_summary.md"
        orig_run_host = globals()["run_host_probe"]
        globals()["run_host_probe"] = lambda *_a, **_kw: fail_host_rep
        os.environ["GITHUB_STEP_SUMMARY"] = str(isolated_step_md)
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                rc = main(
                    [
                        "--run",
                        "--target-id",
                        "linux-x86_64",
                        "--json-out",
                        str(out_json),
                        "--markdown-out",
                        str(out_md),
                    ]
                )
        finally:
            os.environ.pop("GITHUB_STEP_SUMMARY", None)
            globals()["run_host_probe"] = orig_run_host
        if rc != 1 or not out_json.is_file() or not out_md.is_file() or not isolated_step_md.is_file():
            raise RuntimeError(f"expected FAIL --run to write artifacts/step-summary and exit 1 (rc={rc})")
        saved_fail = json.loads(out_json.read_text(encoding="utf-8"))
        out_json.unlink()
        if saved_fail["classification"] != "FAIL" or saved_fail["profile_results"][0]["contract_violations"] != [
            "read_16b_error_buffer_not_zeroized"
        ]:
            raise RuntimeError(f"unexpected saved FAIL report: {saved_fail!r}")

        if _depth == 0:
            caller_summary_sentinel = tdir / "caller_github_step_summary.md"
            os.environ["GITHUB_STEP_SUMMARY"] = str(caller_summary_sentinel)
            orig_selftest = globals()["run_self_tests"]
            globals()["run_self_tests"] = lambda: orig_selftest(_depth=1)
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    st_rc = main(["--self-test"])
            finally:
                globals()["run_self_tests"] = orig_selftest
                os.environ.pop("GITHUB_STEP_SUMMARY", None)
            if st_rc != 0 or caller_summary_sentinel.exists():
                raise RuntimeError(
                    "expected `--self-test` to leave caller GITHUB_STEP_SUMMARY completely untouched"
                )

        # Reject target_id / OS / CPU / toolchain misattribution (e.g. RDSEED report assigned to linux-arm64
        # or paired with an aarch64-apple-darwin toolchain or Darwin OS)
        for mis_label, mis_rep, expected_err in (
            (
                "rdseed_under_linux_arm64_target_id",
                dict(rep_x86, target_id="linux-arm64"),
                "disagrees with",
            ),
            (
                "x86_cpu_with_arm64_toolchain",
                dict(
                    rep_x86,
                    target_id="local-host",
                    toolchain=dict(rep_x86["toolchain"], target_triple="aarch64-apple-darwin"),
                ),
                "disagrees with `toolchain.target_triple`",
            ),
            (
                "linux_os_with_darwin_toolchain",
                dict(
                    rep_x86,
                    target_id="local-host",
                    toolchain=dict(rep_x86["toolchain"], target_triple="x86_64-apple-darwin"),
                ),
                "disagrees with `toolchain.target_triple`",
            ),
            (
                "darwin_os_under_linux_x86_64_target_id",
                dict(
                    rep_x86,
                    os=dict(rep_x86["os"], system="Darwin"),
                    toolchain=dict(rep_x86["toolchain"], target_triple="x86_64-apple-darwin"),
                ),
                "target_id 'linux-x86_64' disagrees with",
            ),
            (
                "forged_runner_allocation_failure_on_disk",
                dict(
                    rep_x86,
                    profile_results=[],
                    classification="RUNNER_ALLOCATION_FAILURE",
                    compatibility_evidence=False,
                ),
                "cannot declare synthesized classification",
            ),
        ):
            _expect_runner_error(
                lambda mr=mis_rep: validate_host_report(mr),
                expected_err,
                mis_label,
            )

        # Reject cross-run `github_run_url` or cross-commit `git_commit` mixing in `summarize_matrix_reports`
        _expect_runner_error(
            lambda: summarize_matrix_reports(
                tdir,
                expected_targets=["linux-x86_64", "linux-arm64"],
                git_commit=syn_sha,
                github_run_url="https://github.com/mutedloop/clathrate/actions/runs/99999",
            ),
            "disagrees with matrix `github_run_url`",
            "reject_cross_run_url_attribution",
        )
        _expect_runner_error(
            lambda: summarize_matrix_reports(
                tdir,
                expected_targets=["linux-x86_64", "linux-arm64"],
                git_commit="b" * 40,
            ),
            "disagrees with requested matrix `git_commit`",
            "reject_cross_commit_attribution",
        )

        # 32-bit `x86` (`i686`) RDSEED PASS must NOT satisfy 64-bit `x86_64 RDSEED` matrix evidence
        i686_dir = tdir / "i686_only"
        i686_dir.mkdir()
        p_i686 = _synthetic_probe(arch="x86")
        rep_i686 = dict(
            rep_x86,
            target_id="local-host",
            cpu=dict(rep_x86["cpu"], arch="x86"),
            toolchain=dict(rep_x86["toolchain"], target_triple="i686-unknown-linux-gnu"),
            profile_results=[p_i686],
        )
        (i686_dir / "i686.json").write_text(json.dumps(rep_i686), encoding="utf-8")
        i686_sum, i686_md = summarize_matrix_reports(
            i686_dir,
            expected_targets=["local-host"],
            git_commit=syn_sha,
            github_run_url="https://github.com/mutedloop/clathrate/actions/runs/12345",
        )
        if i686_sum["rdseed_positive_evidence"] or "Positive `x86_64 RDSEED` execution in this run**: `yes`" in i686_md:
            raise RuntimeError(f"32-bit x86 RDSEED was wrongly credited as x86_64 RDSEED: {i686_sum!r}")
    checks += 1

    # 7. Reject invalid SKIPPED (matching arch or quorum_ok=True), invalid UNSUPPORTED, and unknown keys
    bad_skip = dict(p_skip, requested_instruction="RDSEED")
    _expect_runner_error(
        lambda: validate_probe_payload(bad_skip),
        "inconsistent SKIPPED",
        "reject_matching_arch_skipped",
    )
    bad_skip_quorum = dict(p_skip, default_rbg_quorum_ok=True)
    _expect_runner_error(
        lambda: validate_probe_payload(bad_skip_quorum),
        "inconsistent SKIPPED",
        "reject_skipped_with_quorum_true",
    )
    bad_unsup = dict(p_unsup, read_8b_ok=1, read_8b_underflow_err=15)
    _expect_runner_error(
        lambda: validate_probe_payload(bad_unsup),
        "inconsistent UNSUPPORTED",
        "reject_unsupported_with_positive_read",
    )
    extra_key_probe = dict(p_rdseed, unexpected_extra_field=1)
    _expect_runner_error(
        lambda: validate_probe_payload(extra_key_probe),
        "unexpected probe schema keys",
        "reject_unknown_probe_key",
    )
    checks += 1

    # 8. Reject output paths inside tracked workspace directories or using `..` traversal
    fake_repo = Path(__file__).resolve().parent.parent
    for unsafe_out in (
        fake_repo / "docs" / "forbidden.json",
        Path("target/../docs/forbidden.json"),
        fake_repo / "target",
    ):
        _expect_runner_error(
            lambda p=unsafe_out: resolve_safe_output_path(p, fake_repo),
            "output path",
            f"reject_unsafe_output_path_{unsafe_out.name}",
        )
    safe_target_out = resolve_safe_output_path(fake_repo / "target" / "hw-rng" / "ok.json", fake_repo)
    if not safe_target_out.as_posix().endswith("/target/hw-rng/ok.json"):
        raise RuntimeError(f"unexpected resolved safe output path: {safe_target_out}")
    checks += 1

    return checks


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run and verify Clathrate RDSEED/RNDRRS hardware compatibility checks (#24)."
    )
    parser.add_argument("--self-test", action="store_true", help="Run deterministic offline verifier self-tests.")
    parser.add_argument("--run", action="store_true", help="Execute live host compatibility probe via Cargo.")
    parser.add_argument(
        "--summarize-dir",
        type=Path,
        default=None,
        help="Aggregate per-host JSON compatibility reports in directory into a matrix summary.",
    )
    parser.add_argument("--target-id", type=str, default="local-host", help="Identifier for current host target.")
    parser.add_argument(
        "--expected-instruction",
        type=str,
        default="auto",
        choices=("auto", "RDSEED", "RNDRRS"),
        help="Expected hardware TRNG instruction for this target.",
    )
    parser.add_argument("--attempts", type=int, default=32, help="Bounded 8-byte read sweep count (1..=256).")
    parser.add_argument(
        "--profiles",
        type=str,
        default="debug,release",
        help="Comma-separated Cargo profiles to exercise (debug, release).",
    )
    parser.add_argument(
        "--expected-targets",
        type=str,
        default="",
        help="Comma-separated matrix target IDs expected in --summarize-dir.",
    )
    parser.add_argument(
        "--jobs-json",
        type=Path,
        default=None,
        help="Optional GitHub Actions run jobs JSON file for runner-allocation classification.",
    )
    parser.add_argument("--json-out", type=Path, default=None, help="Output JSON report path.")
    parser.add_argument("--markdown-out", type=Path, default=None, help="Output Markdown summary path.")
    parser.add_argument(
        "--require-pass",
        action="store_true",
        help="Exit non-zero unless positive hardware instruction execution (PASS) was observed.",
    )
    args = parser.parse_args(argv)

    repo_root = Path(__file__).resolve().parent.parent

    try:
        if args.self_test:
            count = run_self_tests()
            print(
                f"hw_rng_compat_runner self-test passed: {count} positive/negative classification, "
                "zero-secret, entropy-credit & matrix-tracker regressions OK"
            )
            return 0

        safe_json_out = (
            resolve_safe_output_path(args.json_out, repo_root)
            if args.json_out is not None
            else None
        )
        safe_md_out = (
            resolve_safe_output_path(args.markdown_out, repo_root)
            if args.markdown_out is not None
            else None
        )

        if args.summarize_dir is not None:
            expected_targets = [t.strip() for t in args.expected_targets.split(",") if t.strip()]
            jobs_payload = None
            if args.jobs_json is not None and args.jobs_json.is_file():
                try:
                    jobs_payload = json.loads(args.jobs_json.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError) as exc:
                    raise CompatibilityRunnerError(
                        f"malformed jobs JSON in {args.jobs_json.name}: {exc}"
                    ) from exc
            mat_sum, mat_md = summarize_matrix_reports(
                args.summarize_dir,
                expected_targets=expected_targets,
                jobs_payload=jobs_payload,
                git_commit=detect_git_commit(repo_root),
                github_run_url=detect_github_run_url(),
            )
            if safe_json_out is not None:
                safe_json_out.parent.mkdir(parents=True, exist_ok=True)
                safe_json_out.write_text(json.dumps(mat_sum, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            if safe_md_out is not None:
                safe_md_out.parent.mkdir(parents=True, exist_ok=True)
                safe_md_out.write_text(mat_md, encoding="utf-8")
            step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
            if step_summary:
                with Path(step_summary).open("a", encoding="utf-8") as fh:
                    fh.write(mat_md + "\n")
            print(
                f"Summarized {len(mat_sum['targets'])} hardware compatibility target(s): "
                f"overall={mat_sum['overall_contract_status']}, "
                f"rdseed_pass={mat_sum['rdseed_positive_evidence']}, "
                f"rndrrs_pass={mat_sum['rndrrs_positive_evidence']}"
            )
            if mat_sum["overall_contract_status"] != "OK":
                return 1
            if args.require_pass and not (
                mat_sum["rdseed_positive_evidence"] and mat_sum["rndrrs_positive_evidence"]
            ):
                return 1
            return 0

        if args.run:
            profs = tuple(p.strip() for p in args.profiles.split(",") if p.strip())
            report = run_host_probe(
                repo_root,
                target_id=args.target_id,
                expected_instruction=args.expected_instruction,
                attempts=args.attempts,
                profiles=profs,
            )
            md = render_host_markdown(report)
            if safe_json_out is not None:
                safe_json_out.parent.mkdir(parents=True, exist_ok=True)
                safe_json_out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            if safe_md_out is not None:
                safe_md_out.parent.mkdir(parents=True, exist_ok=True)
                safe_md_out.write_text(md, encoding="utf-8")
            step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
            if step_summary:
                with Path(step_summary).open("a", encoding="utf-8") as fh:
                    fh.write(md + "\n")
            print(
                f"Hardware TRNG compatibility [{report['target_id']}]: "
                f"classification={report['classification']} "
                f"arch={report['cpu']['arch']} "
                f"instruction={report['cpu']['arch_instruction']} "
                f"advertised={report['cpu']['feature_advertised']} "
                f"evidence={report['compatibility_evidence']}"
            )
            if report["classification"] == "FAIL":
                return 1
            if args.require_pass and report["classification"] != "PASS":
                return 1
            return 0

        parser.error("specify --self-test, --run, or --summarize-dir")
    except CompatibilityRunnerError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
