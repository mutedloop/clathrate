# SPDX-FileCopyrightText: 2026 mutedloop
# SPDX-License-Identifier: Apache-2.0

"""Verify the Sprint 8 (S8) audit package, claims register, SBOM, links, and session bundles (Python 3.11+).

Capabilities:
  1. Repository Audit Package Verification (`python3 -BOO tools/s8_audit_verifier.py`):
     - Verifies the current `Cargo.lock` separately from the historical S8 lockfile.
     - Checks the public inventory independently of the pinned historical S8 manifest.
       Source files with reviewed documentation edits have separate fixed pins.
     - Verifies the 6-column S8 Claims Register (`PRIM-01`..`ABI-01`, `18` claims): exact column schema,
       unique expected claim IDs, per-claim approved disposition prefixes/values across all `18` claims
       (forbidding promotions such as `SIDE-01` -> `Supported` and forbidding `not a release blocker`),
       and non-empty code/evidence links.
     - Verifies the 5-row Executive Release Blockers Matrix (`RB-01`..`RB-05`), the 7-row Standards
       Mapping Matrix (`FIPS 202`, `SP 800-90A Rev. 1`, `SP 800-90B`, `SP 800-90C`, `ToSC 2024`,
       `ISO/IEC 18031:2025`, `BSI AIS 20/31` with non-empty cells and evidence links), row-by-row
       `S1`–`S8` snapshot & report SHA-256 bindings in Section 3.1 (including `SECURITY_CLAIMS_REGISTER.md`),
       and pins `AUDIT_PACKAGE_S8.md`'s live SHA-256 inside the final `S8` entry of `ASSURANCE_ROADMAP.md`.
     - Verifies the frozen `66`-package SBOM plus reviewed deltas against `Cargo.lock` AND fail-closed `cargo metadata`
       (`normal` + `build` non-dev dependency graph across default and `--all-features`, enforcing
       exact `3 + 6 + 11 + 46 = 66` role classifications and SPDX license expressions).
     - Verifies every local Markdown file link (including `[`code`](target)` labels) and `#heading`
       anchor across the current repository Markdown files.
  2. Session Evidence Bundle Verification (`--verify-session-bundles <session_files_dir>`):
     - Enforces complete file inventories, bundle-confined path resolution, row-by-row Section 3.2
       digest/commit/duration bindings, step-by-step log reconciliation, mandatory `s4`..`s8_final_signoff`
       historical verification, and mandatory `s8_final_signoff_v2` (`50/50`-file repository SHA-256
       manifest reconciled across files, summary, and log + ordered 4-step `exit=0` log verification).
  3. Automated Negative & Positive Verifier Regressions (`--self-test`):
     - Runs the historical regressions plus public inventory checks covering manifests, per-claim dispositions (`SIDE-01`),
       swapped report SHA-256s, deleted `S8` roadmap closeouts, unrecorded doc edits, tampered Git
       commit hashes, final sign-off step exit/truncation/manifest-hash tampering (`S8-R4`), deleted
       blocker tables, blank standards rows, SBOM roles/licenses/checksums, missing `cargo` fail-closed
       behavior, code-label links, `#heading` anchors, and bundle escapes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path


S8_CARGO_LOCK_SHA256: str = (
    "4946b2d0c6a9442b4346f944fa6aa7adc1e63f46ac2429bb4a36ca78cc24b238"
)
EXPECTED_CARGO_LOCK_SHA256 = "ed20676df8a7ebea0bfe78d5a5d1ff48ef7a2da6b179aad8657425c5f8ca88de"
S8_LIBC_CHECKSUM = "65cd87c9a6d60536580b316ad985726104730a5151c99845f2490428ef91240a"

TRACKER_DOCS: set[str] = {
    "docs/ASSURANCE_ROADMAP.md",
    "docs/SECURITY_CLAIMS_REGISTER.md",
    "docs/CONFORMANCE_S2_REPORT.md",
    "docs/MATH_VERIFICATION_S3_REPORT.md",
    "docs/ENTROPY_ASSESSMENT_S4_REPORT.md",
    "docs/IMPLEMENTATION_ASSURANCE_S5_REPORT.md",
    "docs/STATISTICAL_REGRESSION_S6_REPORT.md",
    "docs/PERFORMANCE_BASELINE_S7_REPORT.md",
    "docs/AUDIT_PACKAGE_S8.md",
}

EXPECTED_SPRINT_REPORTS: tuple[str, ...] = (
    "docs/CONFORMANCE_S2_REPORT.md",
    "docs/MATH_VERIFICATION_S3_REPORT.md",
    "docs/ENTROPY_ASSESSMENT_S4_REPORT.md",
    "docs/IMPLEMENTATION_ASSURANCE_S5_REPORT.md",
    "docs/STATISTICAL_REGRESSION_S6_REPORT.md",
    "docs/PERFORMANCE_BASELINE_S7_REPORT.md",
)

EXPECTED_CLAIM_IDS: tuple[str, ...] = (
    "PRIM-01",
    "PRIM-02",
    "DRBG-01",
    "DRBG-02",
    "DRBG-03",
    "DRBG-04",
    "DRBG-05",
    "COND-01",
    "COND-02",
    "HLTH-01",
    "ENT-01",
    "ENT-02",
    "ENT-03",
    "VAULT-01",
    "VAULT-02",
    "SIDE-01",
    "RNG-01",
    "ABI-01",
)

EXPECTED_ROW_REPORTS: dict[str, tuple[str, ...]] = {
    "S1": ("docs/SECURITY_CLAIMS_REGISTER.md",),
    "S2": ("docs/CONFORMANCE_S2_REPORT.md",),
    "S3": ("docs/MATH_VERIFICATION_S3_REPORT.md",),
    "S4": ("docs/ENTROPY_ASSESSMENT_S4_REPORT.md",),
    "S5": ("docs/IMPLEMENTATION_ASSURANCE_S5_REPORT.md",),
    "S6": ("docs/STATISTICAL_REGRESSION_S6_REPORT.md",),
    "S7": ("docs/PERFORMANCE_BASELINE_S7_REPORT.md",),
    "S8": ("docs/AUDIT_PACKAGE_S8.md", "docs/SECURITY_CLAIMS_REGISTER.md"),
}

EXPECTED_CLAIM_DISPOSITIONS: dict[str, str] = {
    "PRIM-01": "Supported (scoped)",
    "PRIM-02": "Qualified (",
    "DRBG-01": "Qualified (",
    "DRBG-02": "Qualified (",
    "DRBG-03": "Pending external review (",
    "DRBG-04": "Supported (scoped",
    "DRBG-05": "Qualified (",
    "COND-01": "Qualified (",
    "COND-02": "Withdrawn (release blocker",
    "HLTH-01": "Qualified (",
    "ENT-01": "Unverified (release blocker",
    "ENT-02": "Qualified (",
    "ENT-03": "Pending external review (",
    "VAULT-01": "Qualified (",
    "VAULT-02": "Unverified (release blocker",
    "SIDE-01": "Pending external review (",
    "RNG-01": "Supported (scoped)",
    "ABI-01": "Qualified (",
}

EXPECTED_RELEASE_BLOCKER_IDS: tuple[str, ...] = (
    "RB-01 (`ENT-01`)",
    "RB-02 (`COND-02`)",
    "RB-03 (`VAULT-02`)",
    "RB-04 (Multi-OS & Silicon Execution)",
    "RB-05 (External Crypto & Side-Channel Audit)",
)

REQUIRED_STANDARD_KEYS: tuple[str, ...] = (
    "NIST FIPS 202",
    "NIST SP 800-90A Rev. 1",
    "NIST SP 800-90B",
    "NIST SP 800-90C",
    "IACR ToSC 2024(1)",
    "ISO/IEC 18031:2025",
    "BSI AIS 20 / AIS 31",
)

S8_MANIFEST = "docs/assurance/S8.sha256"
PUBLIC_MANIFEST = "docs/assurance/current.sha256"
S8_MANIFEST_SHA256 = "cb9349e5c08faef3a165039902318833dc786083c98f8633e3291b96d1031b17"
PUBLIC_REVISIONS = {
    ".github/workflows/ci.yml", "README.md", "SECURITY.md",
    "clathrate-core/README.md", "clathrate-ffi/README.md", "clathrate-sys/README.md",
    "docs/ASSURANCE_ROADMAP.md", "docs/PROOFS_AND_MATH.md", "tools/s8_audit_verifier.py",
}
# Exact reviewed revisions (doc clarifications, MSRV 1.87, packaging metadata & Windows CI portability).
DOCUMENTED_SOURCE_PINS = {
    "book.toml": "f6ecb11639fb2558f734564878f46c56430670fcc3c2a814f44b153248b928b6",
    "Cargo.lock": EXPECTED_CARGO_LOCK_SHA256,
    "Cargo.toml": "a0f82f6984b3267e3411f47521a264a1327660741a5410cdf4d44464276a17a0",
    "clathrate-core/Cargo.toml": "976f267dfdb8860f9151da5ae2d25d86e7fbf995389eaeaa918e94aa8612bf7b",
    "clathrate-core/src/health.rs": "0f272a4e68522f438177f80bd0cc523d847dac527c5146cdd80e3722e555c6bc",
    "clathrate-core/src/lib.rs": "f40eee5cf2bc2a219fdffeacc0e2a525cec099f6e91cf1465487e702658a8e4b",
    "clathrate-core/tests/cryptographic_conformance.rs": "f8b79290136d2a65b340aef39e2e83fa6d8b8da210481690a118ae54ad5352da",
    "clathrate-core/tests/math_verification.rs": "41a222fd51e15024d41d84a23363b894f74d05881f2199516011f9808f559cbc",
    "clathrate-core/tests/statistical_regression_streams.rs": "e78498db2dd1396e8d434d761e0d7b43aac8841ca5e20c99116fe1e95a48ef51",
    "clathrate-ffi/Cargo.toml": "b9c0cf4712afec064155f2142b8c59cfcbf691fdab6beb941b3130a04e0a942b",
    "clathrate-ffi/CMakeLists.txt": "e4f1b557be8087761bd80c6d4cc17c3d69eb54cf74aa7b4d718675173f03d3e1",
    "clathrate-ffi/cmake/ClathrateConfig.cmake.in": "207733f0ce6e081621a0a73beb8f5cf1af547ce26fc1efeaeff99176c314175d",
    "clathrate-ffi/examples/cmake/CMakeLists.txt": "8d32a764ea675c634726f1a87fefb931972d529386dcf6dcea9a0165103f1969",
    "clathrate-ffi/examples/cmake/main.cpp": "941d53469059b55e431e5f04e1a5b7ec7968cda426ef40d10f48f29c763da61b",
    "clathrate-ffi/examples/cmake/main.c": "9044aa42dde5aed8801d90c9a27acef98b365d168b2c1619c7d668dd52b3364e",
    "clathrate-ffi/include/clathrate.h": "6b65104d1215e1da9c7bd2fc020d93a3c638bba6240093105e250cd3c5fa9193",
    "clathrate-ffi/tests/browser_wasm_runtime.rs": "120bebd962f817c4584ce77924376fc0b699bf3b7bb828e6b00d91205b35cc1d",
    "clathrate-ffi/tests/c_abi_smoke.rs": "9bc6db924ecfa378b72880796383a5de4c1257798fb22df90102dd2bb99ef193",
    "clathrate-ffi/tests/ffi_lifecycle_and_cpp_abi.rs": "91c776e553c030d4bd6353e3f04e370a43e439e6774a0ef99892502a5e766dc7",
    "clathrate-ffi/tests/valgrind_timecop.c": "fb5dd25704963ac113d5c936c5d3f80a423d4267f36aaeeca6b7fcb80f801cf2",
    "clathrate-ffi/tests/valgrind_timecop_conditioning.rs": "24e9ed9afa1107e6d9af3ca0fefaa545c7777e1204ad0754ef78aa017ac335c7",
    "clathrate-ffi/tests/wasi_preview2_runtime.rs": "864cbfb19682f40e85c80f18b3c23d5396f44bd63cd0ecee8228f848e2c847e0",
    "clathrate-rng/Cargo.toml": "dc9333f8a2c2ee82383fbe9ee236381fb0c0284e61a3c7866acfb828fec10499",
    "clathrate-rng/examples/isolated.rs": "953ea121293a0ed18fd3957434f219826bc87fab779162618742f647280a989d",
    "clathrate-rng/examples/quickstart.rs": "bd4114b71ad036829d5d684df6518eff3176feb95ac984da11b5693b5f587c7a",
    "clathrate-rng/src/lib.rs": "6bc337d43c1dd5b070d40231adda1293e9b3e2da652d8666f76fa12b4b595752",
    "clathrate-sys/Cargo.toml": "6dfa9eb2bf9221f63dc8ef056133b5d54b25723ca7c37469ac24c2738a0c40f9",
    "clathrate-sys/tests/linux_page_protection.rs": "d78bef1e11cc154ab46c11ae68f818d7e7f3924d0d920d951fdbe9061054d7c4",
    "clathrate-sys/benches/rbg_vs_os.rs": "8e7f1e7dd82e3877fcd207a8fa4228f55efb6b77915121549453ead839e06114",
    "clathrate-sys/src/engine.rs": "d4b6397837a07594eacd4e8b25f7e4f9a4d7dbc20ff4387d5b77d4c703435c77",
    "clathrate-sys/src/lib.rs": "bc1c8a0b260c652fddd5a9c7bd6e0da2627ca9d0ecdf734213448f0de1b3dd43",
    "clathrate-sys/src/platform.rs": "977f7f9826e5a8928ac2687f8c7f866dce6d2e7d3858a5319def4782fcbcafd0",
    "clathrate-sys/tests/entropy_source_model.rs": "be59281b959e0200f4aa00e791e03e9ddebc581d4aa09d468282d221ce049f68",
    "clathrate-sys/tests/hardware_rng_compatibility.rs": "a7bbb03aab3ebfcc22f5bf155be4a828dcec92cf8c8ce54dac3078a3740959c7",
    "clathrate-sys/tests/vmgenid_snapshot_probe.rs": "5b137c67eedc53ef4a79bc0fbe185c2874a3ac7e7e22e22b076b958a54b076e2",
    "deny.toml": "3c5b0eefd791177224269a4ea6cbf552075a9c9dd145b9f9194a80b75834232f",
    "examples/browser-wasm/Cargo.lock": "7eacc5787b462993865ba6dc128f5511cccfa77fac7f2361dd611eaca8d91957",
    "examples/browser-wasm/Cargo.toml": "1bc6ef08455a7d73decb8f7fb120353e320ee0a85d4af41e397e576999272b77",
    "examples/browser-wasm/index.html": "61c163be5a96379b8eaafde7f428b327218446c1756556bc300a60bf4b6bde85",
    "examples/browser-wasm/src/lib.rs": "4f25c1b0501ce549911179fd25bd436972fb584ae39ef9a94365dbb5b476060c",
    "docs/AUDIT_PACKAGE_S8.md": "36d897da7ded4b0738051b86c815696a1c46777d6b1a818b04145a10d7c937cf",
    "docs/CONFORMANCE_S2_REPORT.md": "e3d4b434e74fb20234baf099951671199dc93ecc7f5fd3e3df8ec790a91dad09",
    "docs/ENTROPY_ASSESSMENT_S4_REPORT.md": "b8e3f252a7346919b8139322dc20223693746ba6f2ea898fb811265d5be560a2",
    "docs/MATH_VERIFICATION_S3_REPORT.md": "497f18f11bf8a6fc03042e3d0b20716e9e0cdd3a62c2ffe7ccea733a2f465b07",
    "docs/STATISTICAL_REGRESSION_S6_REPORT.md": "8f8ab59f370b8389b3ee9eecea701092ec40bf594099f6c84bd1161554520990",
    "fuzz/.gitignore": "21304d2b6a51ad716ebfcf0def767875b3b8b49ccb1d6a53a3a3eb90e954042c",
    "fuzz/Cargo.lock": "e7aa1c4c5a7c390ac3c99029b9ec40c103c0eaf9d24a65536f1a686a2b7809a1",
    "fuzz/Cargo.toml": "f654966ed4e229260081539b484c3fcfaa55675a93cc145a1fe0efd30b680a23",
    "fuzz/build.rs": "0c8ea506f152c210854454ccbf07b6432688f8f74ed33e0f94f308e4c3970cad",
    "fuzz/c_shim/lc_diff_shim.c": "1bd9184764dd93aba40752c827e2f8efe45f9739a32d03893f922f2e07330eed",
    "fuzz/c_shim/lc_diff_shim.h": "28d914baaa9c78148f2ff6a1d96ae612d338719b3416ab84389442d303823d91",
    "fuzz/fuzz_targets/sponges_chunked.rs": "2c8bb2f4f92866a41ff48456cbca046e9083fc22d0bf3a2ca3db4bb2c8456472",
    "fuzz/fuzz_targets/xdrbg_multichunk_alpha.rs": "a43e10fc518c50b588e280fbbdd28bf9a09088cc3af2ab5cca3db29cca63d60c",
    "fuzz/fuzz_targets/xdrbg_single_chunk.rs": "5752e0251f051e955b2b90748506324e620182820613acf93c857d168e5c6d87",
    "fuzz/src/lib.rs": "f2e247dac85038036c464ac893b2464498614cf931c7b81fc3b2f668bfcda97f",
    "fuzz/tests/differential_conformance.rs": "ce5541c2c182e5e444f8e39b0e459f6a02febe3f7e132033026e20ddc90b671b",
    "tools/browser_wasm_runner.py": "53916b31da35dde1846f0360605db2f0df724fead3f09ee466441fa4ff1ccc82",
    "tools/dependency_exceptions.toml": "bf7d864a241f23c8a211ce8ac7c2f211f9346303736f5158b87380437d5f9704",
    "tools/dependency_policy_audit.py": "0e9a4ed9dae5bd81feef581efc43f2810d8793ef375e26955df96e34e667d6de",
    "tools/hw_rng_compat_runner.py": "0932932171611d17badf561f7387922063e8bed03fd65f46119c20472ea24ee4",
    "tools/keccak_asm_audit.py": "ed75a03946e1d64d27feafb97ea2978754af5530eb500c0c317e0db2d522163d",
    "tools/qemu_vmgenid_runner.py": "410aa2a6b6a443cab5e81a208292a76cdc1ebd71c85c660787d9b02332e3dc80",
    "tools/randomness-bench/Cargo.lock": "389bc6f8726602a5237b764f5bb0b63adc71a00f13d27dae7becd5e545e588d2",
    "tools/randomness-bench/Cargo.toml": "f002de96fa1d63be3fa86062465687670a5ab80e0e6e91144e14faeae323522b",
    "tools/randomness-bench/src/main.rs": "c6ebe779cfe1e26c07a6c6956305d4046e775499af31ac2d11fab468615528a7",
    "tools/release_preflight.sh": "2839369d9240230ffb30d537986e2ec0387063f5303b0b324238697aa885e2ed",
    "tools/reproducible_c_package.sh": "4aed9ec3d313fa226bda049635165263f7aae55c40157f060fc91ee0b0817614",
    "tools/wasi_preview2_runner.py": "c92334bd9058a809625a915c280ac1bb90004d3481ecb163ab7087abb9f778bc",
}
NOTICE_PINS = {
    "NOTICE": "030d689b4f4c8bbe7f8680dff1313c14485e0e45dd6c0d34f5cae290337d365b",
    "THIRD_PARTY_NOTICES.md": "290fc1dcdd67a332dc5812a3bdf88edd7f31f166c202a1e708e1d0acef2a9c40",
}
S8_SELFTEST_COUNT = 32
SELFTEST_COUNT = S8_SELFTEST_COUNT + 11
FINAL_SIGNOFF_STEPS: tuple[str, str, str, str] = (
    "s8_verifier_check",
    "s8_verifier_selftest",
    "cargo_fmt_check",
    "cargo_doc_strict",
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    return _sha256_bytes(path.read_bytes())


def _collect_workspace_files(repo_root: Path) -> list[str]:
    if (repo_root / ".git").exists():
        raw = subprocess.check_output(
            ["git", "ls-files", "--cached", "--others", "--exclude-standard"],
            cwd=repo_root,
            text=True,
        ).splitlines()
        return sorted(f for f in raw if f not in TRACKER_DOCS)

    # Support verification inside an exported clean tarball / directory without `.git`
    out: list[str] = []
    for p in repo_root.rglob("*"):
        if not p.is_file():
            continue
        rel = p.relative_to(repo_root).as_posix()
        if (
            rel.startswith(("target/", ".git/", "fuzz/target/", "fuzz/corpus/", "fuzz/artifacts/"))
            or "/__pycache__/" in f"/{rel}"
            or rel.endswith(".pyc")
            or rel.endswith(".DS_Store")
            or rel in TRACKER_DOCS
        ):
            continue
        out.append(rel)
    return sorted(out)


def _s8_snapshot(repo_root: Path) -> str:
    path = repo_root / S8_MANIFEST
    if _sha256_file(path) != S8_MANIFEST_SHA256:
        raise RuntimeError("historical S8 manifest SHA-256 mismatch")
    return path.read_text()


def _source_before_attribution(name: str, data: bytes) -> bytes:
    """Remove only the exact new SPDX prefix; preserve existing C license lines."""
    shebang = b"#!/usr/bin/env bash\n" if name.endswith(".sh") else b""
    if name.endswith((".c", ".h")):
        prefix = b"/* SPDX-FileCopyrightText: 2026 mutedloop */\n"
    elif name.endswith((".py", ".sh")):
        prefix = shebang + b"# SPDX-FileCopyrightText: 2026 mutedloop\n# SPDX-License-Identifier: Apache-2.0\n\n"
    elif name.endswith(".rs"):
        prefix = b"// SPDX-FileCopyrightText: 2026 mutedloop\n"
        if name == "clathrate-core/src/lib.rs":
            prefix += (
                b"// SPDX-FileCopyrightText: 2023-2026 Stephan Mueller\n"
                b"// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause\n"
                b"// BSD-3-Clause applies to the leancrypto test vectors; see THIRD_PARTY_NOTICES.md.\n"
            )
        else:
            prefix += b"// SPDX-License-Identifier: Apache-2.0\n"
            if name == "clathrate-core/tests/cryptographic_conformance.rs":
                prefix += b"// For NIST test data provenance, see THIRD_PARTY_NOTICES.md.\n"
        prefix += b"\n"
    else:
        return data
    if not data.startswith(prefix):
        raise RuntimeError(f"missing or modified SPDX header: {name}")
    return shebang + data[len(prefix):]


def _is_allowed_github_automation(name: str) -> bool:
    return (
        bool(re.fullmatch(r"\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml", name))
        or bool(re.fullmatch(r"\.github/ISSUE_TEMPLATE/[A-Za-z0-9_.-]+\.(?:ya?ml|md)", name))
        or name in {".github/dependabot.yml", ".github/PULL_REQUEST_TEMPLATE.md"}
    )


def _verify_public_inventory(repo_root: Path, snapshot: str, *, refresh: bool = False) -> None:
    files = sorted(set(_collect_workspace_files(repo_root)) | TRACKER_DOCS)
    original = {
        name: digest for digest, name in (line.split("  ", 1) for line in snapshot.splitlines())
    }
    current: dict[str, str] = {}
    seen_files: set[str] = set()
    for name in files:
        if name == PUBLIC_MANIFEST:
            continue
        if name.startswith(".github/"):
            if not _is_allowed_github_automation(name):
                raise RuntimeError(f"unexpected non-documentation file: {name}")
            seen_files.add(name)
            continue
        if (
            name not in original
            and not name.endswith(".md")
            and name not in DOCUMENTED_SOURCE_PINS
            and name not in {S8_MANIFEST, "tools/check_examples.sh", "NOTICE"}
        ):
            raise RuntimeError(f"unexpected non-documentation file: {name}")
        data = (repo_root / name).read_bytes()
        current[name] = _sha256_bytes(data)
        seen_files.add(name)
        body = _source_before_attribution(name, data)
        if (name in original or name in DOCUMENTED_SOURCE_PINS) and name not in PUBLIC_REVISIONS:
            if _sha256_bytes(body) != DOCUMENTED_SOURCE_PINS.get(name, original.get(name, "")):
                raise RuntimeError(f"historical S8 file mismatch: {name}")
    missing = (original.keys() | DOCUMENTED_SOURCE_PINS.keys()) - seen_files
    if missing:
        raise RuntimeError(f"missing pinned files: {sorted(missing)}")
    for name, digest in NOTICE_PINS.items():
        if current.get(name) != digest:
            raise RuntimeError(f"missing or modified attribution: {name}")
    expected = "".join(f"{digest}  {name}\n" for name, digest in current.items()).encode()
    manifest = repo_root / PUBLIC_MANIFEST
    if refresh:
        with tempfile.TemporaryDirectory(dir=manifest.parent) as tmp:
            candidate = Path(tmp) / manifest.name
            candidate.write_bytes(expected)
            candidate.replace(manifest)
    if not manifest.is_file() or manifest.read_bytes() != expected:
        raise RuntimeError("public inventory SHA-256 mismatch")


def _split_md_row(line: str) -> list[str]:
    # Split Markdown table row on unescaped `|` (`\|` inside math/regex stays intact)
    s = line.strip()
    if not (s.startswith("|") and s.endswith("|")):
        raise RuntimeError(f"not a Markdown table row: {line!r}")
    inner = s[1:-1]
    cells = re.split(r"(?<!\\)\|", inner)
    return [c.strip() for c in cells]


def _extract_table_after_heading(md_text: str, heading_substr: str) -> tuple[list[str], list[list[str]]]:
    lines = md_text.splitlines()
    start_idx = -1
    for idx, ln in enumerate(lines):
        if ln.startswith("#") and heading_substr in ln:
            start_idx = idx + 1
            break
    if start_idx < 0:
        raise RuntimeError(f"missing Markdown heading containing {heading_substr!r}")

    tbl_lines: list[str] = []
    in_tbl = False
    for ln in lines[start_idx:]:
        if ln.startswith("#") and in_tbl:
            break
        if ln.strip().startswith("|") and ln.strip().endswith("|"):
            in_tbl = True
            tbl_lines.append(ln)
        elif in_tbl:
            break

    if len(tbl_lines) < 3:
        raise RuntimeError(f"missing Markdown table under heading {heading_substr!r}")

    header = _split_md_row(tbl_lines[0])
    rows = [_split_md_row(r) for r in tbl_lines[2:]]
    for r in rows:
        if len(r) != len(header):
            raise RuntimeError(
                f"column count mismatch under {heading_substr!r}: expected {len(header)} ({header}), got {len(r)} ({r})"
            )
    return header, rows


def _gfm_heading_slugs(md_text: str) -> set[str]:
    slugs: set[str] = set()
    counts: dict[str, int] = {}
    in_fence = False
    for ln in md_text.splitlines():
        if ln.strip().startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        m = re.match(r"^#{1,6}\s+(.+?)\s*$", ln)
        if not m:
            continue
        raw = m.group(1)
        # Strip inline Markdown links `[text](url)` -> `text` and backticks/emphasis
        raw = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", raw)
        raw = raw.replace("`", "").replace("*", "").replace("_", "")
        slug = raw.lower()
        slug = re.sub(r"[^\w\s-]", "", slug)
        slug = re.sub(r"\s", "-", slug)
        idx = counts.get(slug, 0)
        counts[slug] = idx + 1
        slugs.add(slug if idx == 0 else f"{slug}-{idx}")
    return slugs


def _iter_markdown_link_targets(line: str) -> list[str]:
    """Extract inline Markdown `[label](target)` targets on `line` without skipping `[`code`](target)` labels.

    Skips standalone inline code spans (`` `...` ``) and inline math (`$...$`) outside `[...]`,
    while permitting backtick code spans inside `[...]` link labels.
    """
    targets: list[str] = []
    n = len(line)
    i = 0
    while i < n:
        ch = line[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "`":
            ticks = 1
            while i + ticks < n and line[i + ticks] == "`":
                ticks += 1
            end_ticks = line.find("`" * ticks, i + ticks)
            i = (end_ticks + ticks) if end_ticks != -1 else n
            continue
        if ch == "$":
            j = i + 1
            while j < n:
                if line[j] == "\\":
                    j += 2
                    continue
                if line[j] == "$":
                    j += 1
                    break
                j += 1
            i = j
            continue
        if ch == "!" and i + 1 < n and line[i + 1] == "[":
            i += 2
            continue
        if ch == "[":
            j = i + 1
            depth = 1
            while j < n and depth > 0:
                c2 = line[j]
                if c2 == "\\":
                    j += 2
                    continue
                if c2 == "`":
                    ticks = 1
                    while j + ticks < n and line[j + ticks] == "`":
                        ticks += 1
                    end_ticks = line.find("`" * ticks, j + ticks)
                    j = (end_ticks + ticks) if end_ticks != -1 else n
                    continue
                if c2 == "[":
                    depth += 1
                elif c2 == "]":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            if depth == 0 and j > i + 1 and j + 1 < n and line[j + 1] == "(":
                k = j + 2
                if k < n and line[k] == "<":
                    close_angle = line.find(">)", k + 1)
                    if close_angle != -1:
                        targets.append(line[k + 1 : close_angle].strip())
                        i = close_angle + 2
                        continue
                pdepth = 1
                while k < n and pdepth > 0:
                    c3 = line[k]
                    if c3 == "\\":
                        k += 2
                        continue
                    if c3 == "(":
                        pdepth += 1
                    elif c3 == ")":
                        pdepth -= 1
                        if pdepth == 0:
                            break
                    k += 1
                if pdepth == 0:
                    raw_target = line[j + 2 : k].strip()
                    if raw_target:
                        targets.append(raw_target)
                    i = k + 1
                    continue
        i += 1
    return targets


def verify_all_markdown_links(repo_root: Path) -> int:
    all_repo_rels = set(_collect_workspace_files(repo_root)) | TRACKER_DOCS
    md_rels = sorted(r for r in all_repo_rels if r.endswith(".md"))
    md_files = [repo_root / r for r in md_rels]
    for mf in md_files:
        if not mf.is_file():
            raise RuntimeError(f"missing expected Markdown file: {mf}")

    slug_cache: dict[Path, set[str]] = {
        mf.resolve(): _gfm_heading_slugs(mf.read_text()) for mf in md_files
    }

    checked_links = 0
    for mf in md_files:
        in_fence = False
        in_math_block = False
        for lineno, ln in enumerate(mf.read_text().splitlines(), 1):
            if ln.strip().startswith("```"):
                in_fence = not in_fence
                continue
            if ln.strip() == "$$":
                in_math_block = not in_math_block
                continue
            if in_fence or in_math_block:
                continue
            for target in _iter_markdown_link_targets(ln):
                if target.startswith(("http://", "https://", "mailto:")):
                    continue
                if "#" in target:
                    file_part, anchor = target.split("#", 1)
                else:
                    file_part, anchor = target, ""

                file_part_clean = re.sub(r":\d+(?:-\d+)?$", "", file_part)
                target_path = (mf.parent / file_part_clean).resolve() if file_part_clean else mf.resolve()
                if not target_path.exists():
                    raise RuntimeError(
                        f"broken Markdown file link in {mf.relative_to(repo_root)}:{lineno}: "
                        f"{target!r} -> {target_path} does not exist"
                    )
                if anchor:
                    if target_path not in slug_cache:
                        slug_cache[target_path] = _gfm_heading_slugs(target_path.read_text())
                    if anchor not in slug_cache[target_path]:
                        raise RuntimeError(
                            f"broken Markdown heading anchor in {mf.relative_to(repo_root)}:{lineno}: "
                            f"#{anchor} not in {sorted(slug_cache[target_path])[:12]}"
                        )
                checked_links += 1
    return checked_links


def verify_claims_register(repo_root: Path, expected_manifest: str, expected_composite: str) -> None:
    reg_path = repo_root / "docs/SECURITY_CLAIMS_REGISTER.md"
    reg_txt = reg_path.read_text()

    if expected_composite not in reg_txt:
        raise RuntimeError(
            f"composite workspace SHA-256 {expected_composite} missing/mismatched in SECURITY_CLAIMS_REGISTER.md"
        )
    if expected_manifest.strip() not in reg_txt:
        raise RuntimeError("41-file workspace SHA-256 manifest block mismatch in SECURITY_CLAIMS_REGISTER.md")

    header, rows = _extract_table_after_heading(reg_txt, "## 3. Complete Security Claims Register")
    expected_hdr = [
        "Claim ID",
        "Variant/platform",
        "Requirement and assumptions",
        "Code",
        "Evidence and limits",
        "Disposition",
    ]
    if header != expected_hdr:
        raise RuntimeError(f"S8 claims register header mismatch: got {header}, expected {expected_hdr}")

    seen_ids = [r[0].replace("*", "").strip() for r in rows]
    if tuple(seen_ids) != EXPECTED_CLAIM_IDS:
        raise RuntimeError(
            f"claims register ID list mismatch: got {seen_ids}, expected {list(EXPECTED_CLAIM_IDS)}"
        )

    for row in rows:
        cid = row[0].replace("*", "").strip()
        disp = row[5].replace("*", "").strip()

        if "not a release blocker" in disp.lower():
            raise RuntimeError(f"negated 'not a release blocker' disposition forbidden on {cid}: {disp!r}")

        req_disp = EXPECTED_CLAIM_DISPOSITIONS[cid]
        if req_disp.endswith(")"):
            if disp != req_disp:
                raise RuntimeError(
                    f"claim disposition mismatch on {cid}: expected exact {req_disp!r}, got {disp!r}"
                )
        else:
            if not (disp.startswith(req_disp) and disp.endswith(")")):
                raise RuntimeError(
                    f"claim disposition mismatch on {cid}: expected prefix {req_disp!r}, got {disp!r}"
                )

        if len(row[1]) < 8 or len(row[2]) < 30 or len(row[4]) < 40:
            raise RuntimeError(f"insufficient/blank column content in claim {cid}: {row}")
        if not _iter_markdown_link_targets(row[3]):
            raise RuntimeError(f"claim {cid} Code column must contain at least one Markdown link: {row[3]!r}")
        if not _iter_markdown_link_targets(row[4]):
            raise RuntimeError(f"claim {cid} Evidence column must contain at least one Markdown link: {row[4]!r}")


def _extract_roadmap_snapshots(roadmap_text: str) -> tuple[set[str], dict[str, str], str]:
    """Extract all 64-hex workspace snapshots, final signed-off snapshot for S1..S8, and final S8 log block."""
    all_snapshots: set[str] = set()
    final_by_sprint: dict[str, str] = {}
    entries: list[tuple[str, str]] = []
    cur_header = ""
    cur_lines: list[str] = []
    for ln in roadmap_text.splitlines():
        if ln.startswith("- **2026-"):
            if cur_header:
                entries.append((cur_header, "\n".join(cur_lines)))
            cur_header = ln
            cur_lines = [ln]
        elif cur_header:
            cur_lines.append(ln)
    if cur_header:
        entries.append((cur_header, "\n".join(cur_lines)))

    last_s8_block = ""
    for hdr, blk in entries:
        parts = hdr.split("|")
        if len(parts) < 3:
            continue
        sprint_field = parts[1].strip()
        m = re.search(r"(?:Snapshot|Workspace snapshot manifest SHA-256)\s+`([0-9a-f]{64})`", hdr)
        if not m:
            continue
        snap = m.group(1)
        all_snapshots.add(snap)
        is_audit_only = any(w in sprint_field.lower() for w in ("validation audit", "re-validation audit"))
        if is_audit_only:
            continue
        for sp_id in re.findall(r"\bS([1-8])\b", sprint_field):
            final_by_sprint[f"S{sp_id}"] = snap
            if sp_id == "8":
                last_s8_block = blk
    return all_snapshots, final_by_sprint, last_s8_block


def verify_crate_packaging(repo_root: Path) -> None:
    """Verify workspace package metadata (`repository`, `rust_version`, `publish = false`) and warning-free `cargo package --list`."""
    cargo_bin = shutil.which("cargo")
    if cargo_bin is None:
        raise RuntimeError("cargo binary not found in PATH (required for crate packaging verification)")

    meta_cmd = [cargo_bin, "metadata", "--offline", "--no-deps", "--locked", "--format-version", "1"]
    res_meta = subprocess.run(meta_cmd, cwd=repo_root, capture_output=True, text=True)
    if res_meta.returncode != 0:
        res_meta = subprocess.run(
            [cargo_bin, "metadata", "--no-deps", "--locked", "--format-version", "1"],
            cwd=repo_root,
            capture_output=True,
            text=True,
        )
        if res_meta.returncode != 0:
            raise RuntimeError(f"cargo metadata --no-deps failed ({res_meta.returncode}): {res_meta.stderr.strip()}")
    meta = json.loads(res_meta.stdout)
    pkgs_by_name = {str(p["name"]): p for p in meta.get("packages", [])}

    expected_crates = ("clathrate-core", "clathrate-sys", "clathrate-ffi", "clathrate-rng")
    extra_package_files = {
        "clathrate-ffi": ("include/clathrate.h", "cbindgen.toml"),
        "clathrate-rng": ("examples/quickstart.rs", "examples/isolated.rs"),
    }
    for cname in expected_crates:
        if cname not in pkgs_by_name:
            raise RuntimeError(f"missing workspace crate {cname} in cargo metadata")
        pkg = pkgs_by_name[cname]
        if pkg.get("publish") != []:
            raise RuntimeError(
                f"workspace crate {cname} must set publish = false while experimental (got publish={pkg.get('publish')!r})"
            )
        if pkg.get("repository") != "https://github.com/mutedloop/clathrate":
            raise RuntimeError(
                f"workspace crate {cname} missing expected repository URL (got {pkg.get('repository')!r})"
            )
        if pkg.get("rust_version") != "1.87":
            raise RuntimeError(
                f"workspace crate {cname} MSRV mismatch: expected '1.87', got {pkg.get('rust_version')!r}"
            )

        pkg_cmd = [cargo_bin, "package", "--locked", "--offline", "--allow-dirty", "--list", "-p", cname]
        res_pkg = subprocess.run(pkg_cmd, cwd=repo_root, capture_output=True, text=True)
        if res_pkg.returncode != 0:
            res_pkg = subprocess.run(
                [cargo_bin, "package", "--locked", "--allow-dirty", "--list", "-p", cname],
                cwd=repo_root,
                capture_output=True,
                text=True,
            )
            if res_pkg.returncode != 0:
                raise RuntimeError(f"cargo package --list -p {cname} failed: {res_pkg.stderr.strip()}")
        if "warning:" in res_pkg.stderr.lower():
            raise RuntimeError(f"cargo package --list -p {cname} emitted warning: {res_pkg.stderr.strip()}")
        listed = set(res_pkg.stdout.splitlines())
        for req_entry in ("Cargo.toml", "README.md", *extra_package_files.get(cname, ())):
            if req_entry not in listed:
                raise RuntimeError(f"cargo package --list -p {cname} missing {req_entry!r}: {sorted(listed)}")


def compute_cargo_sbom_graph(repo_root: Path) -> tuple[dict[tuple[str, str], str], dict[tuple[str, str], str]]:
    """Query `cargo metadata` (default and `--all-features`) to compute exact non-dev roles (`normal` + `build`) and SPDX licenses."""
    cargo_bin = shutil.which("cargo")
    if cargo_bin is None:
        raise RuntimeError(
            "cargo binary not found in PATH (required for fail-closed SBOM role & license verification; "
            "set CLATHRATE_SKIP_CARGO_METADATA_S8=1 only in explicitly non-Rust offline environments)"
        )

    def _run_meta(extra_args: list[str]) -> dict:
        cmd = [cargo_bin, "metadata", "--offline", "--locked", "--format-version", "1", *extra_args]
        res = subprocess.run(cmd, cwd=repo_root, capture_output=True, text=True)
        if res.returncode != 0:
            # Retry without --offline only if local cache was unpopulated
            cmd_online = [cargo_bin, "metadata", "--locked", "--format-version", "1", *extra_args]
            res = subprocess.run(cmd_online, cwd=repo_root, capture_output=True, text=True)
            if res.returncode != 0:
                raise RuntimeError(f"cargo metadata failed ({res.returncode}): {res.stderr.strip()}")
        return json.loads(res.stdout)

    meta_def = _run_meta([])
    meta_all = _run_meta(["--all-features"])

    def _non_dev_reachable(meta: dict) -> tuple[set[tuple[str, str]], set[tuple[str, str]]]:
        pby = {p["id"]: p for p in meta["packages"]}
        nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
        ws_set = {(str(pby[i]["name"]), str(pby[i]["version"])) for i in meta["workspace_members"]}
        seen: set[str] = set()
        todo = list(meta["workspace_members"])
        while todo:
            cur = todo.pop()
            if cur in seen:
                continue
            seen.add(cur)
            for dep in nodes[cur]["deps"]:
                if any(dk.get("kind") != "dev" for dk in dep["dep_kinds"]):
                    todo.append(dep["pkg"])
        reach_nv = {(str(pby[i]["name"]), str(pby[i]["version"])) for i in seen}
        return ws_set, reach_nv

    ws_nv, def_non_dev = _non_dev_reachable(meta_def)
    _, all_non_dev = _non_dev_reachable(meta_all)

    roles: dict[tuple[str, str], str] = {}
    licenses: dict[tuple[str, str], str] = {}
    for p in meta_all["packages"]:
        nv = (str(p["name"]), str(p["version"]))
        licenses[nv] = str(p.get("license") or "")
        if nv in ws_nv:
            roles[nv] = "workspace"
        elif nv in def_non_dev:
            roles[nv] = "runtime (default/target)"
        elif nv in all_non_dev:
            roles[nv] = "runtime (opt wasm-js / build)"
        else:
            roles[nv] = "dev-only (criterion)"
    return roles, licenses


def verify_audit_package_doc(
    repo_root: Path,
    expected_composite: str,
    *,
    precomputed_sbom_graph: tuple[dict[tuple[str, str], str], dict[tuple[str, str], str]] | None = None,
) -> None:
    pkg_path = repo_root / "docs/AUDIT_PACKAGE_S8.md"
    if not pkg_path.is_file():
        raise RuntimeError(f"missing {pkg_path}")
    pkg_txt = pkg_path.read_text()

    if expected_composite not in pkg_txt:
        raise RuntimeError(
            f"live composite workspace SHA-256 {expected_composite} missing/mismatched in docs/AUDIT_PACKAGE_S8.md"
        )
    if S8_CARGO_LOCK_SHA256 not in pkg_txt:
        raise RuntimeError("Cargo.lock SHA-256 missing in docs/AUDIT_PACKAGE_S8.md")

    # 1. Executive Release Blockers Matrix (`RB-01`..`RB-05`)
    rb_hdr, rb_rows = _extract_table_after_heading(
        pkg_txt, "## 1. Executive Release Blockers & Disposition Summary"
    )
    expected_rb_hdr = [
        "Blocker / Gate ID",
        "Affected Claim(s) & Scope",
        "Root Technical Finding",
        "Required Remediation / Gate Before Claiming in Production",
    ]
    if rb_hdr != expected_rb_hdr:
        raise RuntimeError(f"Release Blockers table header mismatch: got {rb_hdr}, expected {expected_rb_hdr}")
    actual_rb_ids = tuple(r[0].replace("*", "").strip() for r in rb_rows)
    if actual_rb_ids != EXPECTED_RELEASE_BLOCKER_IDS:
        raise RuntimeError(
            f"Release Blockers IDs mismatch: got {actual_rb_ids}, expected {EXPECTED_RELEASE_BLOCKER_IDS}"
        )
    for r in rb_rows:
        for cell in r[1:]:
            if len(cell) < 30:
                raise RuntimeError(f"empty/insufficient cell in release blocker {r[0]}: {cell!r}")
        if not r[0].replace("*", "").startswith("RB-05") and not _iter_markdown_link_targets(r[2]):
            raise RuntimeError(f"release blocker {r[0]} Root Technical Finding must link a sprint report")

    # 2. Standards Mapping Matrix (`7` ordered rows, non-empty substantive cells & evidence links)
    std_hdr, std_rows = _extract_table_after_heading(pkg_txt, "## 2. Standards & Specification Mapping")
    expected_std_hdr = [
        "Standard & Exact Edition",
        "Normative Scope",
        "`clathrate` Component(s)",
        "Primitive Conformance vs Construction / Module Status",
        "Verified Local Evidence (`S1`–`S7`)",
        "Documented Gaps & Non-Compliance Boundaries",
    ]
    if std_hdr != expected_std_hdr:
        raise RuntimeError(f"Standards table header mismatch: got {std_hdr}, expected {expected_std_hdr}")
    if len(std_rows) != len(REQUIRED_STANDARD_KEYS):
        raise RuntimeError(f"expected {len(REQUIRED_STANDARD_KEYS)} standards rows, got {len(std_rows)}")
    for idx, (req_std, srow) in enumerate(zip(REQUIRED_STANDARD_KEYS, std_rows)):
        if req_std not in srow[0]:
            raise RuntimeError(
                f"standards row {idx} mismatch: expected {req_std!r} in {srow[0]!r}"
            )
        for c_idx, cell in enumerate(srow):
            if len(cell.strip()) < 30:
                raise RuntimeError(
                    f"empty/insufficient standards cell at ({req_std}, col={c_idx}): {cell!r}"
                )
        if not _iter_markdown_link_targets(srow[4]):
            raise RuntimeError(
                f"standards row {req_std!r} Verified Local Evidence must link at least one sprint report"
            )

    # 3. Row-by-row S1-S8 Snapshot Provenance & Report SHA-256 Binding
    road_txt = (repo_root / "docs/ASSURANCE_ROADMAP.md").read_text()
    road_all_snaps, road_final_by_sprint, _ = _extract_roadmap_snapshots(road_txt)
    ev_hdr, ev_rows = _extract_table_after_heading(
        pkg_txt, "### 3.1 Repository Reports & Verification Harnesses"
    )
    if len(ev_hdr) != 5 or len(ev_rows) != 8:
        raise RuntimeError(f"expected 8 rows (S1..S8) in Section 3.1 evidence table, got {len(ev_rows)}")
    for idx, erow in enumerate(ev_rows, 1):
        sp_name = f"S{idx}"
        if erow[0].replace("*", "").strip("` ") != sp_name:
            raise RuntimeError(f"expected {sp_name} in Section 3.1 row {idx}, got {erow[0]!r}")
        snap_cell = erow[1]
        if "..." in snap_cell or "…" in snap_cell:
            raise RuntimeError(f"abbreviated/truncated snapshot forbidden in {sp_name}: {snap_cell!r}")
        backtick_tokens = re.findall(r"`([^`]+)`", snap_cell)
        if not backtick_tokens:
            raise RuntimeError(f"missing 64-hex snapshot token in Section 3.1 row {sp_name}: {snap_cell!r}")
        for tok in backtick_tokens:
            if not re.fullmatch(r"[0-9a-f]{64}", tok):
                raise RuntimeError(
                    f"invalid non-64-hex snapshot token in Section 3.1 row {sp_name}: {tok!r}"
                )
            if tok not in road_all_snaps:
                raise RuntimeError(
                    f"snapshot {tok} in Section 3.1 row {sp_name} does not appear in ASSURANCE_ROADMAP.md"
                )
        primary_snap = backtick_tokens[0]
        exp_final = road_final_by_sprint.get(sp_name)
        if primary_snap != exp_final:
            raise RuntimeError(
                f"Section 3.1 {sp_name} final snapshot {primary_snap} != roadmap final {exp_final}"
            )
        if sp_name == "S8" and primary_snap != expected_composite:
            raise RuntimeError(
                f"Section 3.1 S8 snapshot {primary_snap} != live composite {expected_composite}"
            )

        # Bind each sprint row explicitly to its designated report link(s) AND live report SHA-256(s)
        rep_cell = erow[2]
        expected_rep_rels = EXPECTED_ROW_REPORTS[sp_name]
        expected_row_shas: list[str] = []
        for rep_rel in expected_rep_rels:
            rep_name = Path(rep_rel).name
            if f"./{rep_name}" not in rep_cell:
                raise RuntimeError(
                    f"Section 3.1 row {sp_name} missing link ./{rep_name} in report cell: {rep_cell!r}"
                )
            if rep_rel != "docs/AUDIT_PACKAGE_S8.md":
                expected_row_shas.append(_sha256_file(repo_root / rep_rel))
        actual_row_shas = re.findall(r"`([0-9a-f]{64})`", rep_cell)
        if actual_row_shas != expected_row_shas:
            raise RuntimeError(
                f"report SHA-256 mismatch in Section 3.1 row {sp_name}: "
                f"got {actual_row_shas}, expected {expected_row_shas}"
            )

    # 5. Frozen 66-package SBOM plus reviewed current workspace deltas
    lock_data = tomllib.loads((repo_root / "Cargo.lock").read_text())
    lock_pkgs = lock_data.get("package", [])
    sbom_hdr, sbom_rows = _extract_table_after_heading(
        pkg_txt, "### 4.2 Complete `Cargo.lock` Dependency & License Inventory"
    )
    expected_sbom_hdr = [
        "Crate",
        "Version",
        "Scope / Role",
        "SPDX License Expression",
        "`crates.io` SHA-256 (`Cargo.lock`)",
    ]
    if sbom_hdr != expected_sbom_hdr:
        raise RuntimeError(f"SBOM header mismatch: got {sbom_hdr}, expected {expected_sbom_hdr}")
    sbom_rows.append(["clathrate-rng", "0.1.0", "workspace", "Apache-2.0", "workspace"])
    if len(sbom_rows) != len(lock_pkgs):
        raise RuntimeError(f"SBOM row count mismatch: table={len(sbom_rows)} vs Cargo.lock={len(lock_pkgs)}")

    expected_by_nv: dict[tuple[str, str], str] = {}
    for lp in lock_pkgs:
        nv = (str(lp["name"]), str(lp["version"]))
        expected_by_nv[nv] = str(lp.get("checksum", "workspace"))

    skip_env = os.environ.get("CLATHRATE_SKIP_CARGO_METADATA_S8", "0")
    if skip_env not in ("0", "1"):
        raise RuntimeError(f"CLATHRATE_SKIP_CARGO_METADATA_S8 must be 0 or 1, got {skip_env!r}")

    meta_roles: dict[tuple[str, str], str] | None = None
    meta_lic_by_nv: dict[tuple[str, str], str] | None = None
    if precomputed_sbom_graph is not None:
        meta_roles, meta_lic_by_nv = precomputed_sbom_graph
    elif skip_env == "1":
        print(
            "WARNING: EXPLICITLY SKIPPED cargo metadata SBOM verification because CLATHRATE_SKIP_CARGO_METADATA_S8=1",
            file=sys.stderr,
        )
    else:
        meta_roles, meta_lic_by_nv = compute_cargo_sbom_graph(repo_root)
        verify_crate_packaging(repo_root)

    allowed_roles = {
        "workspace",
        "runtime (default/target)",
        "runtime (opt wasm-js / build)",
        "dev-only (criterion)",
    }
    seen_sbom: set[tuple[str, str]] = set()
    for r in sbom_rows:
        cname = r[0].strip("` ")
        cver = r[1].strip("` ")
        crole = r[2].strip("` ")
        clic = r[3].strip("` ")
        ccksum = r[4].strip("` ")
        # Apply PR #41 only to the exact frozen S8 entry; still check role and license below.
        if cname == "libc":
            if (cver, ccksum) != ("0.2.191", S8_LIBC_CHECKSUM):
                raise RuntimeError("historical S8 libc version or checksum mismatch")
            cver = "0.2.192"
            ccksum = "8cccbe505377e09edd634cc071be482879f2a2c6e8503a71693da34dba924308"
        nv = (cname, cver)
        if nv not in expected_by_nv:
            raise RuntimeError(f"SBOM lists unknown crate/version {nv} not in Cargo.lock")
        if nv in seen_sbom:
            raise RuntimeError(f"duplicate SBOM entry for {nv}")
        seen_sbom.add(nv)
        if expected_by_nv[nv] != ccksum:
            raise RuntimeError(
                f"SBOM checksum mismatch on {cname} {cver}: got {ccksum!r}, expected {expected_by_nv[nv]!r}"
            )
        if crole not in allowed_roles:
            raise RuntimeError(f"unexpected SBOM role {crole!r} on {cname}")
        if not clic or ("GPL" in clic and "MIT" not in clic and "Apache-2.0" not in clic):
            raise RuntimeError(f"unapproved/copyleft-only license on {cname}: {clic!r}")
        if meta_roles is not None and meta_roles.get(nv) != crole:
            raise RuntimeError(
                f"SBOM role mismatch vs Cargo dependency graph on {cname} {cver}: "
                f"got {crole!r}, expected {meta_roles.get(nv)!r}"
            )
        if meta_lic_by_nv is not None and meta_lic_by_nv.get(nv) != clic:
            raise RuntimeError(
                f"SBOM license mismatch vs cargo metadata on {cname} {cver}: "
                f"got {clic!r}, expected {meta_lic_by_nv.get(nv)!r}"
            )

    if seen_sbom != set(expected_by_nv.keys()):
        raise RuntimeError(f"missing crates in SBOM: {sorted(set(expected_by_nv.keys()) - seen_sbom)}")


def _resolve_confined_bundle_path(bundle_root: Path, sums_dir: Path, raw_target: str) -> Path:
    """Resolve a manifest entry strictly inside `bundle_root`, mapping historical `/.../sN_audit_bundle/...` paths locally."""
    if not raw_target or "\x00" in raw_target:
        raise RuntimeError(f"invalid manifest target path: {raw_target!r}")
    b_root = bundle_root.resolve()
    raw_p = Path(raw_target)
    if raw_p.is_absolute():
        marker = f"/{bundle_root.name}/"
        if marker not in raw_target:
            raise RuntimeError(
                f"absolute manifest path {raw_target!r} does not belong to bundle {bundle_root.name!r}"
            )
        rel_inside = raw_target.rsplit(marker, 1)[1]
        rel_p = Path(rel_inside)
        if ".." in rel_p.parts:
            raise RuntimeError(f"parent traversal forbidden in manifest path: {raw_target!r}")
        cand = (b_root / rel_p).resolve()
    else:
        if ".." in raw_p.parts:
            raise RuntimeError(f"parent traversal forbidden in manifest path: {raw_target!r}")
        cand = (sums_dir.resolve() / raw_p).resolve()

    if not cand.is_relative_to(b_root):
        raise RuntimeError(f"manifest path {raw_target!r} escapes bundle root {b_root}")
    if not cand.is_file():
        raise RuntimeError(f"missing bundle artifact inside {bundle_root.name}: {cand}")
    return cand


def _verify_sha256sums_file(
    bundle_root: Path,
    sums_path: Path,
) -> tuple[str, set[str]]:
    if not sums_path.is_file():
        raise RuntimeError(f"missing {sums_path}")
    b_root = bundle_root.resolve()
    raw = sums_path.read_bytes()
    manifest_sha = _sha256_bytes(raw)
    lines = raw.decode("utf-8").splitlines()
    if not lines:
        raise RuntimeError(f"empty {sums_path}")
    verified_rels: set[str] = set()
    for ln in lines:
        parts = ln.split("  ", 1)
        if len(parts) != 2 or not re.fullmatch(r"[0-9a-f]{64}", parts[0]):
            raise RuntimeError(f"malformed checksum line in {sums_path}: {ln!r}")
        exp_h, target_str = parts
        target_p = _resolve_confined_bundle_path(bundle_root, sums_path.parent, target_str)
        act_h = _sha256_file(target_p)
        if act_h != exp_h:
            raise RuntimeError(
                f"SHA-256 mismatch in {sums_path} for {target_str}: got {act_h}, expected {exp_h}"
            )
        verified_rels.add(target_p.relative_to(b_root).as_posix())
    return manifest_sha, verified_rels


def _collect_bundle_rel_files(bundle_root: Path) -> set[str]:
    if not bundle_root.is_dir():
        raise RuntimeError(f"missing required session bundle directory: {bundle_root}")
    b_root = bundle_root.resolve()
    out: set[str] = set()
    for p in b_root.rglob("*"):
        if p.is_symlink():
            resolved = p.resolve()
            if not resolved.is_relative_to(b_root):
                raise RuntimeError(f"symlink {p} escapes bundle root {b_root}")
        if p.is_file():
            out.add(p.relative_to(b_root).as_posix())
    return out


def _verify_s8_v2_commit_and_row_provenance(
    s8_v2_sum: dict,
    s8_v2_log: str,
    s8_v2_sha: str,
    row_by_bundle: dict[str, list[str]],
    road_txt: str,
    road_all_snaps: set[str],
) -> None:
    commit_sha1 = str(s8_v2_sum.get("cloned_head_commit_sha1", ""))
    v2_comp = str(s8_v2_sum.get("workspace_41_composite_sha256", ""))
    if (
        s8_v2_sum.get("git_clone_used") is not True
        or s8_v2_sum.get("git_status_clean_after_build") is not True
        or s8_v2_sum.get("cargo_lock_sha256") != S8_CARGO_LOCK_SHA256
        or not re.fullmatch(r"[0-9a-f]{40}", commit_sha1)
        or v2_comp not in road_all_snaps
    ):
        raise RuntimeError(f"invalid s8_audit_bundle_v2 Git-clone summary metadata: {s8_v2_sum}")
    m_log_commit = re.search(r"^cloned_head_commit_sha1:\s+([0-9a-f]{40})$", s8_v2_log, re.M)
    if m_log_commit is None or m_log_commit.group(1) != commit_sha1:
        raise RuntimeError(
            f"commit SHA-1 mismatch between git_clone_repro.log and git_clone_summary.json: {commit_sha1}"
        )
    step_by_name = {st["step"]: st for st in s8_v2_sum["steps"]}
    if (
        step_by_name.get("cargo_test_debug_opt2", {}).get("passed_tests_total") != 65
        or step_by_name.get("cargo_test_release", {}).get("passed_tests_total") != 65
        or step_by_name.get("cargo_test_no_default_features", {}).get("passed_tests_total") != 63
        or step_by_name.get("cargo_bench_smoke_96", {}).get("bench_smoke_success_count") != 96
    ):
        raise RuntimeError(f"s8_audit_bundle_v2 step counts failed verification: {s8_v2_sum['steps']}")

    v2_row = row_by_bundle["s8_audit_bundle_v2/"]
    if "`3`" not in v2_row[1]:
        raise RuntimeError("s8_v2 file count (`3`) missing in Section 3.2 row s8_audit_bundle_v2/")
    if s8_v2_sha not in v2_row[2]:
        raise RuntimeError(f"s8_bundle_v2 SHA-256 ({s8_v2_sha}) missing in Section 3.2 row s8_audit_bundle_v2/")
    if f"`{commit_sha1}`" not in v2_row[3]:
        raise RuntimeError(
            f"documented s8_audit_bundle_v2 Git commit SHA-1 (`{commit_sha1}`) missing/mismatched in Section 3.2 row s8_audit_bundle_v2/"
        )
    if f"{s8_v2_sum['total_elapsed_seconds']} s" not in v2_row[3]:
        raise RuntimeError("s8_bundle_v2 elapsed seconds missing/mismatched in Section 3.2 row s8_audit_bundle_v2/")
    if commit_sha1[:12] not in road_txt:
        raise RuntimeError(
            f"s8_audit_bundle_v2 commit {commit_sha1[:12]} missing from docs/ASSURANCE_ROADMAP.md"
        )


def _verify_final_signoff_bundle(
    fin_dir: Path,
    *,
    label: str,
    expected_live_50_text: str | None,
    expected_composite: str,
    expected_n_links: int,
    expected_selftest_count: int,
    require_summary_steps: bool,
) -> str:
    fin_actual = _collect_bundle_rel_files(fin_dir)
    fin_sha, fin_rels = _verify_sha256sums_file(fin_dir, fin_dir / "SHA256SUMS.txt")
    expected_fin_rels = {
        "REPO_50_FILES_SHA256SUMS.txt",
        "final_git_clone_verify.log",
        "final_git_clone_summary.json",
    }
    if fin_rels != expected_fin_rels or fin_actual != (expected_fin_rels | {"SHA256SUMS.txt"}):
        raise RuntimeError(f"{label} inventory mismatch: {sorted(fin_actual)}")

    actual_50_text = (fin_dir / "REPO_50_FILES_SHA256SUMS.txt").read_text()
    m50_lines = actual_50_text.splitlines()
    if len(m50_lines) != 50 or any(not re.match(r"^[0-9a-f]{64}  \S+$", ln) for ln in m50_lines):
        raise RuntimeError(f"malformed REPO_50_FILES_SHA256SUMS.txt in {label} (expected 50 SHA-256 lines)")
    if expected_live_50_text is not None and actual_50_text != expected_live_50_text:
        raise RuntimeError(
            f"finalized 50-file repository manifest mismatch vs {label}/REPO_50_FILES_SHA256SUMS.txt "
            "(audit documentation edited without regenerating final sign-off)"
        )
    computed_50_sha = _sha256_bytes(actual_50_text.encode("utf-8"))

    fin_sum = json.loads((fin_dir / "final_git_clone_summary.json").read_text())
    if not isinstance(fin_sum, dict):
        raise RuntimeError(f"{label}/final_git_clone_summary.json must be a JSON object")
    fin_log = (fin_dir / "final_git_clone_verify.log").read_text()

    fin_commit = str(fin_sum.get("cloned_head_commit_sha1", ""))
    log_commits = re.findall(r"^cloned_head_commit_sha1:\s+([0-9a-f]{40})$", fin_log, re.M)
    log_m50_shas = re.findall(r"^repo_50_manifest_sha256:\s+([0-9a-f]{64})$", fin_log, re.M)
    if len(log_commits) != 1 or not re.fullmatch(r"[0-9a-f]{40}", fin_commit) or log_commits[0] != fin_commit:
        raise RuntimeError(
            f"commit SHA-1 mismatch between {label} summary ({fin_commit!r}) and log ({log_commits!r})"
        )
    if (
        len(log_m50_shas) != 1
        or fin_sum.get("repo_50_manifest_sha256") != computed_50_sha
        or log_m50_shas[0] != computed_50_sha
    ):
        raise RuntimeError(
            f"repo_50_manifest_sha256 3-way mismatch in {label}: "
            f"files={computed_50_sha}, summary={fin_sum.get('repo_50_manifest_sha256')!r}, log={log_m50_shas!r}"
        )
    if (
        fin_sum.get("git_clone_used") is not True
        or fin_sum.get("git_status_clean_after_verify") is not True
        or fin_sum.get("exported_repo_files") != 50
        or fin_sum.get("workspace_41_composite_sha256") != expected_composite
        or fin_sum.get("verified_markdown_links") != expected_n_links
    ):
        raise RuntimeError(f"{label} summary metadata mismatch: {fin_sum}")

    # Reconcile all 4 verification steps in exact order, enforcing exit=0 and authentic step outputs
    blocks = fin_log.split("=== STEP: ")
    if len(blocks) != len(FINAL_SIGNOFF_STEPS) + 1:
        raise RuntimeError(
            f"{label} step count mismatch in final_git_clone_verify.log: "
            f"expected {len(FINAL_SIGNOFF_STEPS)} ordered steps {list(FINAL_SIGNOFF_STEPS)}, found {len(blocks) - 1}"
        )

    sum_steps = fin_sum.get("steps")
    if require_summary_steps:
        if not isinstance(sum_steps, list) or len(sum_steps) != len(FINAL_SIGNOFF_STEPS):
            raise RuntimeError(f"{label} summary missing 4-entry steps list: {sum_steps!r}")

    for idx, exp_step in enumerate(FINAL_SIGNOFF_STEPS):
        blk = blocks[idx + 1]
        m_hdr = re.match(rf"^{re.escape(exp_step)} \(exit=(\d+), elapsed=([0-9.]+)s\) ===\n", blk)
        if m_hdr is None:
            raise RuntimeError(
                f"{label} step {idx + 1} header mismatch: expected {exp_step!r}, got {blk[:80]!r}"
            )
        exit_code = int(m_hdr.group(1))
        elapsed_s = float(m_hdr.group(2))
        if exit_code != 0:
            raise RuntimeError(
                f"{label} step {exp_step!r} recorded non-zero exit={exit_code} in final_git_clone_verify.log"
            )
        if require_summary_steps:
            assert isinstance(sum_steps, list)
            st_entry = sum_steps[idx]
            if (
                not isinstance(st_entry, dict)
                or st_entry.get("step") != exp_step
                or st_entry.get("exit_code") != 0
                or f"{float(st_entry.get('elapsed_seconds', -1.0)):.2f}" != f"{elapsed_s:.2f}"
            ):
                raise RuntimeError(
                    f"{label} summary/log mismatch at step {exp_step!r}: {st_entry!r}"
                )

        if exp_step == "s8_verifier_check":
            exp_line = (
                f"Verified S8 audit package: 41 workspace files ({expected_composite[:16]}...), "
                f"18 claims, 66 SBOM crates, {expected_n_links} Markdown links/anchors "
                "across 15 .md files OK"
            )
            if exp_line not in blk:
                raise RuntimeError(f"{label} s8_verifier_check output mismatch: missing {exp_line!r}")
        elif exp_step == "s8_verifier_selftest":
            exp_self = (
                f"S8 audit verifier self-test passed: {expected_selftest_count} "
                f"negative/positive package, SBOM, link & bundle regressions OK"
            )
            if exp_self not in blk:
                raise RuntimeError(f"{label} s8_verifier_selftest output mismatch: missing {exp_self!r}")
        elif exp_step == "cargo_doc_strict":
            for req_doc_marker in (
                "Documenting clathrate-core",
                "Documenting clathrate-sys",
                "Documenting clathrate-ffi",
                "Generated ",
            ):
                if req_doc_marker not in blk:
                    raise RuntimeError(
                        f"{label} cargo_doc_strict output missing {req_doc_marker!r}"
                    )
    return fin_sha


def _reconcile_repro_log_and_summary(log_text: str, summary: dict, label: str) -> None:
    blocks = log_text.split("=== STEP: ")
    steps = summary.get("steps")
    if not isinstance(steps, list) or len(steps) != 10 or len(blocks) != 11:
        raise RuntimeError(f"step count mismatch in {label}: summary={len(steps) if isinstance(steps, list) else steps!r}, log_blocks={len(blocks)-1}")
    for st_obj, blk in zip(steps, blocks[1:]):
        sname = st_obj.get("step")
        rc = st_obj.get("exit_code")
        el = st_obj.get("elapsed_seconds")
        exp_prefix = f"{sname} (exit=0, elapsed={el:.2f}s) ==="
        if rc != 0 or not blk.startswith(exp_prefix):
            raise RuntimeError(f"log/summary step header mismatch in {label} on {sname}: {blk[:80]!r}")
        if "passed_tests_total" in st_obj:
            obs_passed = sum(int(x) for x in re.findall(r"test result: ok\. (\d+) passed; 0 failed", blk))
            if obs_passed != st_obj["passed_tests_total"]:
                raise RuntimeError(
                    f"passed_tests_total mismatch in {label}.{sname}: log={obs_passed} != summary={st_obj['passed_tests_total']}"
                )
        if "bench_smoke_success_count" in st_obj:
            obs_smoke = blk.count("Success")
            if obs_smoke != st_obj["bench_smoke_success_count"] or obs_smoke != 96:
                raise RuntimeError(f"bench smoke count mismatch in {label}.{sname}: {obs_smoke}")


def verify_session_bundles(
    repo_root: Path,
    session_files_dir: Path,
    expected_composite: str,
    snapshot: str,
) -> dict[str, str]:
    pkg_txt = (repo_root / "docs/AUDIT_PACKAGE_S8.md").read_text()
    road_txt = (repo_root / "docs/ASSURANCE_ROADMAP.md").read_text()

    b_hdr, b_rows = _extract_table_after_heading(
        pkg_txt, "### 3.2 Preserved Local Session Evidence Bundles"
    )
    if len(b_hdr) != 4 or len(b_rows) != 7:
        raise RuntimeError(f"expected 7 bundle rows in Section 3.2, got {len(b_rows)}")
    row_by_bundle = {r[0].replace("*", "").strip("` "): r for r in b_rows}
    expected_bundle_keys = (
        "s4_audit_bundle/",
        "s5_audit_bundle/",
        "s6_audit_bundle/",
        "s7_audit_bundle/",
        "s8_audit_bundle/",
        "s8_audit_bundle_v2/",
        "s8_final_signoff/",
    )
    if tuple(r[0].replace("*", "").strip("` ") for r in b_rows) != expected_bundle_keys:
        raise RuntimeError(f"Section 3.2 bundle row order mismatch: {list(row_by_bundle.keys())}")

    def _require_in_bundle_row(bkey: str, col_idx: int, token: str, desc: str) -> None:
        if token not in row_by_bundle[bkey][col_idx]:
            raise RuntimeError(
                f"{desc} ({token}) missing/mismatched in Section 3.2 row {bkey} col {col_idx}"
            )

    verified: dict[str, str] = {}

    # 1. S4 bundle: complete 221-file inventory, confined tools/SHA256SUMS, all 63 .bin SHA-256s, logs & replay_r3
    s4 = session_files_dir / "s4_audit_bundle"
    s4_actual = _collect_bundle_rel_files(s4)
    if len(s4_actual) != 221:
        raise RuntimeError(f"s4_audit_bundle incomplete/modified: expected 221 files, found {len(s4_actual)}")
    _require_in_bundle_row("s4_audit_bundle/", 1, "`221`", "s4 file count")
    s4_tools_sha, s4_tool_rels = _verify_sha256sums_file(s4, s4 / "tools/SHA256SUMS.txt")
    if len(s4_tool_rels) != 5:
        raise RuntimeError(f"expected 5 S4 tool binaries, got {len(s4_tool_rels)}")
    verified["s4_tools"] = s4_tools_sha
    _require_in_bundle_row("s4_audit_bundle/", 2, s4_tools_sha, "s4_tools SHA-256")

    expected_bin_counts = {"release_default": 25, "release_bg_hint": 25, "debug_default": 13}
    for sub, exp_cnt in expected_bin_counts.items():
        cs_path = s4 / "captures" / sub / "capture_summary.json"
        if not cs_path.is_file():
            raise RuntimeError(f"missing {cs_path}")
        cs_sha = _sha256_file(cs_path)
        verified[f"s4_{sub}"] = cs_sha
        _require_in_bundle_row("s4_audit_bundle/", 2, cs_sha, f"s4_{sub} SHA-256")
        cs_data = json.loads(cs_path.read_text())
        sha_map = cs_data.get("sha256")
        if not isinstance(sha_map, dict) or len(sha_map) != exp_cnt:
            raise RuntimeError(f"expected {exp_cnt} .bin hashes in {cs_path}, got {len(sha_map) if isinstance(sha_map, dict) else sha_map!r}")
        for bname, exp_bh in sha_map.items():
            bp = _resolve_confined_bundle_path(s4, cs_path.parent, bname)
            act_bh = _sha256_file(bp)
            if act_bh != exp_bh:
                raise RuntimeError(f"S4 raw capture SHA-256 mismatch on {sub}/{bname}: {act_bh} != {exp_bh}")

    r3_jsonl = s4 / "replay_r3/runs.jsonl"
    if not r3_jsonl.is_file():
        raise RuntimeError(f"missing {r3_jsonl}")
    r3_records = [json.loads(x) for x in r3_jsonl.read_text().splitlines() if x.strip()]
    if len(r3_records) != 73:
        raise RuntimeError(f"expected 73 JSONL records in {r3_jsonl}, got {len(r3_records)}")
    s4_logs_n = sum(1 for r in s4_actual if r.startswith("logs/"))
    s4_r3_n = sum(1 for r in s4_actual if r.startswith("replay_r3/"))
    if s4_logs_n != 75 or s4_r3_n != 74:
        raise RuntimeError(f"unexpected S4 logs/replay counts: logs={s4_logs_n}, replay_r3={s4_r3_n}")
    r3_sha = _sha256_file(r3_jsonl)
    verified["s4_replay_r3"] = r3_sha
    _require_in_bundle_row("s4_audit_bundle/", 2, r3_sha, "s4_replay_r3 SHA-256")

    s4_tree_manifest = "\n".join(
        f"{_sha256_file(s4 / rel)}  {rel}" for rel in sorted(s4_actual)
    ) + "\n"
    s4_tree_sha = _sha256_bytes(s4_tree_manifest.encode("utf-8"))
    verified["s4_tree_221"] = s4_tree_sha
    _require_in_bundle_row("s4_audit_bundle/", 2, s4_tree_sha, "s4_tree_221 SHA-256")

    # 2. S5 bundle: exact 8 files (2 manifests + 3 original + 3 reaudit logs)
    s5 = session_files_dir / "s5_audit_bundle"
    s5_actual = _collect_bundle_rel_files(s5)
    s5_orig_sha, s5_orig_rels = _verify_sha256sums_file(s5, s5 / "SHA256SUMS.txt")
    s5_reaudit_sha, s5_reaudit_rels = _verify_sha256sums_file(s5, s5 / "REAUDIT_SHA256SUMS.txt")
    expected_s5_all = s5_orig_rels | s5_reaudit_rels | {"SHA256SUMS.txt", "REAUDIT_SHA256SUMS.txt"}
    if len(s5_orig_rels) != 3 or len(s5_reaudit_rels) != 3 or s5_actual != expected_s5_all:
        raise RuntimeError(f"s5_audit_bundle file inventory mismatch: {sorted(s5_actual)}")
    _require_in_bundle_row("s5_audit_bundle/", 1, "`8`", "s5 file count")
    _require_in_bundle_row("s5_audit_bundle/", 2, s5_orig_sha, "s5_orig SHA-256")
    _require_in_bundle_row("s5_audit_bundle/", 2, s5_reaudit_sha, "s5_reaudit SHA-256")
    verified["s5_orig"] = s5_orig_sha
    verified["s5_reaudit"] = s5_reaudit_sha

    # 3. S6 bundle: exact 316 files (SHA256SUMS.txt + 315 manifest-verified files)
    s6 = session_files_dir / "s6_audit_bundle"
    s6_actual = _collect_bundle_rel_files(s6)
    s6_sha, s6_rels = _verify_sha256sums_file(s6, s6 / "SHA256SUMS.txt")
    if len(s6_rels) != 315 or s6_actual != (s6_rels | {"SHA256SUMS.txt"}):
        raise RuntimeError(f"s6_audit_bundle inventory mismatch: actual={len(s6_actual)}, manifest={len(s6_rels)}")
    _require_in_bundle_row("s6_audit_bundle/", 1, "`316`", "s6 file count")
    _require_in_bundle_row("s6_audit_bundle/", 2, s6_sha, "s6_bundle SHA-256")
    verified["s6_bundle"] = s6_sha

    # 4. S7 bundle: exact 5,177 files (SHA256SUMS.txt + 5,176 manifest-verified files)
    s7 = session_files_dir / "s7_audit_bundle"
    s7_actual = _collect_bundle_rel_files(s7)
    s7_sha, s7_rels = _verify_sha256sums_file(s7, s7 / "SHA256SUMS.txt")
    if len(s7_rels) != 5176 or s7_actual != (s7_rels | {"SHA256SUMS.txt"}):
        raise RuntimeError(f"s7_audit_bundle inventory mismatch: actual={len(s7_actual)}, manifest={len(s7_rels)}")
    _require_in_bundle_row("s7_audit_bundle/", 1, "`5,177`", "s7 file count")
    _require_in_bundle_row("s7_audit_bundle/", 2, s7_sha, "s7_bundle SHA-256")
    verified["s7_bundle"] = s7_sha

    # 5. S8 historical export bundle (MANDATORY, preserved untouched: 3 files, 211.83s)
    s8_v1 = session_files_dir / "s8_audit_bundle"
    s8_v1_actual = _collect_bundle_rel_files(s8_v1)
    s8_v1_sha, s8_v1_rels = _verify_sha256sums_file(s8_v1, s8_v1 / "SHA256SUMS.txt")
    if s8_v1_rels != {"clean_checkout_repro.log", "clean_checkout_summary.json"} or s8_v1_actual != (
        s8_v1_rels | {"SHA256SUMS.txt"}
    ):
        raise RuntimeError(f"s8_audit_bundle inventory mismatch: {sorted(s8_v1_actual)}")
    s8_v1_sum = json.loads((s8_v1 / "clean_checkout_summary.json").read_text())
    s8_v1_log = (s8_v1 / "clean_checkout_repro.log").read_text()
    _reconcile_repro_log_and_summary(s8_v1_log, s8_v1_sum, "s8_audit_bundle")
    if s8_v1_sum.get("total_elapsed_seconds") != 211.83:
        raise RuntimeError(f"unexpected s8_audit_bundle summary metadata: {s8_v1_sum}")
    _require_in_bundle_row("s8_audit_bundle/", 1, "`3`", "s8_v1 file count")
    _require_in_bundle_row("s8_audit_bundle/", 2, s8_v1_sha, "s8_bundle_v1 SHA-256")
    _require_in_bundle_row("s8_audit_bundle/", 3, "211.83 s", "s8_bundle_v1 elapsed seconds")
    verified["s8_bundle_v1"] = s8_v1_sha

    # 6. S8 fresh Git-clone reproduction bundle (MANDATORY: 3 files, commit/log/row provenance reconciled)
    s8_v2 = session_files_dir / "s8_audit_bundle_v2"
    s8_v2_actual = _collect_bundle_rel_files(s8_v2)
    s8_v2_sha, s8_v2_rels = _verify_sha256sums_file(s8_v2, s8_v2 / "SHA256SUMS.txt")
    if s8_v2_rels != {"git_clone_repro.log", "git_clone_summary.json"} or s8_v2_actual != (
        s8_v2_rels | {"SHA256SUMS.txt"}
    ):
        raise RuntimeError(f"s8_audit_bundle_v2 inventory mismatch: {sorted(s8_v2_actual)}")
    s8_v2_sum = json.loads((s8_v2 / "git_clone_summary.json").read_text())
    s8_v2_log = (s8_v2 / "git_clone_repro.log").read_text()
    _reconcile_repro_log_and_summary(s8_v2_log, s8_v2_sum, "s8_audit_bundle_v2")

    road_all_snaps, _, _ = _extract_roadmap_snapshots(road_txt)
    _verify_s8_v2_commit_and_row_provenance(
        s8_v2_sum, s8_v2_log, s8_v2_sha, row_by_bundle, road_txt, road_all_snaps
    )
    verified["s8_bundle_v2"] = s8_v2_sha

    # 7. Preserved historical `s8_final_signoff` (v1, 29 self-tests, 337 links) — untouched
    s8_fin_v1 = session_files_dir / "s8_final_signoff"
    s8_fin_v1_sha = _verify_final_signoff_bundle(
        s8_fin_v1,
        label="s8_final_signoff",
        expected_live_50_text=None,
        expected_composite="82f92f1f14c9e251b169f24c28db2b424654818c10cf57f227f7d1bca5566e29",
        expected_n_links=337,
        expected_selftest_count=29,
        require_summary_steps=False,
    )
    _require_in_bundle_row("s8_final_signoff/", 1, "`4`", "s8_final_signoff file count")
    _require_in_bundle_row("s8_final_signoff/", 2, s8_fin_v1_sha, "s8_final_signoff SHA-256")
    _require_in_bundle_row(
        "s8_final_signoff/", 3, "`87c9a6470c785751cfa0eecc7c38a504ccf58f39`", "s8_final_signoff Git commit"
    )
    verified["s8_final_signoff_v1"] = s8_fin_v1_sha

    # The signed-off log predates the public documentation revision.
    s8_fin_v2 = session_files_dir / "s8_final_signoff_v2"
    s8_fin_v2_sha = _verify_final_signoff_bundle(
        s8_fin_v2,
        label="s8_final_signoff_v2",
        expected_live_50_text=snapshot,
        expected_composite=expected_composite,
        expected_n_links=340,
        expected_selftest_count=S8_SELFTEST_COUNT,
        require_summary_steps=True,
    )
    verified["s8_final_signoff_v2"] = s8_fin_v2_sha
    return verified


def _verify_finalized_audit_pkg_pin_in_roadmap(repo_root: Path) -> None:
    road_txt = (repo_root / "docs/ASSURANCE_ROADMAP.md").read_text()
    _, _, last_s8_block = _extract_roadmap_snapshots(road_txt)
    live_pkg_sha = _sha256_file(repo_root / "docs/AUDIT_PACKAGE_S8.md")
    if live_pkg_sha not in last_s8_block:
        raise RuntimeError(
            f"finalized docs/AUDIT_PACKAGE_S8.md SHA-256 ({live_pkg_sha}) is not pinned in the final S8 entry of docs/ASSURANCE_ROADMAP.md"
        )


def verify_repository_package(
    repo_root: Path,
    *,
    session_files_dir: Path | None = None,
    refresh_public_inventory: bool = False,
    precomputed_sbom_graph: tuple[dict[tuple[str, str], str], dict[tuple[str, str], str]] | None = None,
) -> None:
    lock_sha = _sha256_file(repo_root / "Cargo.lock")
    if lock_sha != EXPECTED_CARGO_LOCK_SHA256:
        raise RuntimeError(
            f"Cargo.lock SHA-256 mismatch: got {lock_sha}, expected {EXPECTED_CARGO_LOCK_SHA256}"
        )

    snapshot = _s8_snapshot(repo_root)
    manifest_text = "".join(
        line for line in snapshot.splitlines(keepends=True)
        if line.rstrip().split("  ", 1)[1] not in TRACKER_DOCS
    )
    composite = _sha256_bytes(manifest_text.encode())
    verify_claims_register(repo_root, manifest_text, composite)
    n_links = verify_all_markdown_links(repo_root)
    verify_audit_package_doc(
        repo_root, composite, precomputed_sbom_graph=precomputed_sbom_graph
    )

    _verify_finalized_audit_pkg_pin_in_roadmap(repo_root)
    bundle_msg = ""
    if session_files_dir is not None:
        bmap = verify_session_bundles(repo_root, session_files_dir, composite, snapshot)
        bundle_msg = f", {len(bmap)} session bundle digests (incl. 50-file sign-off)"

    _verify_public_inventory(repo_root, snapshot, refresh=refresh_public_inventory)
    print(
        f"Verified public inventory and S8 baseline ({composite[:16]}...), "
        f"{len(EXPECTED_CLAIM_IDS)} claims, 67 current SBOM crates, {n_links} Markdown links/anchors "
        f"across current documentation{bundle_msg} OK"
    )


# ----------------------------------------------------------------------
# Automated Negative & Positive Verifier Regression Suite (--self-test)
# ----------------------------------------------------------------------


def _copy_repo_without_target(src_repo: Path, dst_repo: Path) -> None:
    dst_repo.mkdir(parents=True)
    all_rels = set(_collect_workspace_files(src_repo)) | TRACKER_DOCS
    for rel in sorted(all_rels):
        sp = src_repo / rel
        dp = dst_repo / rel
        dp.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(sp, dp)


def _expect_raises(fn, substr: str) -> None:
    try:
        fn()
    except RuntimeError as exc:
        if substr not in str(exc):
            raise RuntimeError(f"expected error containing {substr!r}, got: {exc}") from exc
        return
    raise RuntimeError(f"expected RuntimeError({substr!r}), but call succeeded")


def run_self_tests(real_repo: Path) -> None:
    # Compute live Cargo SBOM dependency graph & verify crate packaging once, then reuse graph across mutations
    sbom_graph = compute_cargo_sbom_graph(real_repo)
    verify_crate_packaging(real_repo)

    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        ok_repo = base / "ok_repo"
        _copy_repo_without_target(real_repo, ok_repo)
        verify_repository_package(ok_repo, precomputed_sbom_graph=sbom_graph)

        # 1. Tampered Cargo.lock must fail closed
        c1 = base / "c1"
        shutil.copytree(ok_repo, c1)
        (c1 / "Cargo.lock").write_text((c1 / "Cargo.lock").read_text() + "\n")
        _expect_raises(
            lambda: verify_repository_package(c1, precomputed_sbom_graph=sbom_graph),
            "Cargo.lock SHA-256 mismatch",
        )

        # 2. Public documentation edits must be recorded independently of S8.
        c2 = base / "c2"
        shutil.copytree(ok_repo, c2)
        (c2 / "SECURITY.md").write_text((c2 / "SECURITY.md").read_text() + "\n<!-- drift -->\n")
        _expect_raises(
            lambda: verify_repository_package(c2, precomputed_sbom_graph=sbom_graph),
            "public inventory SHA-256 mismatch",
        )

        # 3. Extra unexpected non-tracker file in workspace must fail closed
        c3 = base / "c3"
        shutil.copytree(ok_repo, c3)
        (c3 / "tools/rogue.py").write_text("x = 1\n")
        _expect_raises(
            lambda: verify_repository_package(c3, precomputed_sbom_graph=sbom_graph),
            "unexpected non-documentation file",
        )

        # 4. Missing claim row in SECURITY_CLAIMS_REGISTER.md must fail closed
        c4 = base / "c4"
        shutil.copytree(ok_repo, c4)
        reg = c4 / "docs/SECURITY_CLAIMS_REGISTER.md"
        reg.write_text(
            "\n".join(ln for ln in reg.read_text().splitlines() if "**SIDE-01**" not in ln) + "\n"
        )
        _expect_raises(
            lambda: verify_repository_package(c4, precomputed_sbom_graph=sbom_graph),
            "claims register ID list mismatch",
        )

        # 5. Invalid disposition category on a claim must fail closed
        c5 = base / "c5"
        shutil.copytree(ok_repo, c5)
        reg = c5 / "docs/SECURITY_CLAIMS_REGISTER.md"
        reg.write_text(reg.read_text().replace("**Supported (scoped)**", "**Totally Proven**", 1))
        _expect_raises(
            lambda: verify_repository_package(c5, precomputed_sbom_graph=sbom_graph),
            "claim disposition mismatch on PRIM-01",
        )

        # 6. Removing `release blocker` from COND-02 must fail closed
        c6 = base / "c6"
        shutil.copytree(ok_repo, c6)
        reg = c6 / "docs/SECURITY_CLAIMS_REGISTER.md"
        reg.write_text(
            reg.read_text().replace(
                "**Withdrawn (release blocker for compromised-OS hybrid claims)**",
                "**Qualified (minor caveat)**",
            )
        )
        _expect_raises(
            lambda: verify_repository_package(c6, precomputed_sbom_graph=sbom_graph),
            "claim disposition mismatch on COND-02",
        )

        # 7. S8-V2a: Downgrading COND-02 to `Qualified (not a release blocker)` must fail closed
        c6b = base / "c6b"
        shutil.copytree(ok_repo, c6b)
        reg = c6b / "docs/SECURITY_CLAIMS_REGISTER.md"
        reg.write_text(
            reg.read_text().replace(
                "**Withdrawn (release blocker for compromised-OS hybrid claims)**",
                "**Qualified (not a release blocker)**",
            )
        )
        _expect_raises(
            lambda: verify_repository_package(c6b, precomputed_sbom_graph=sbom_graph),
            "negated 'not a release blocker' disposition forbidden",
        )

        # 8. S8-V2b: Removing the 5-row RB-01..RB-05 release-blocker table must fail closed
        c6c = base / "c6c"
        shutil.copytree(ok_repo, c6c)
        pkg = c6c / "docs/AUDIT_PACKAGE_S8.md"
        pkg.write_text(re.sub(r"^\| \*\*RB-.*\n", "", pkg.read_text(), flags=re.M))
        _expect_raises(
            lambda: verify_repository_package(c6c, precomputed_sbom_graph=sbom_graph),
            "missing Markdown table under heading '## 1. Executive Release Blockers",
        )

        # 9. Missing required standard in Section 2 mapping must fail closed
        c7 = base / "c7"
        shutil.copytree(ok_repo, c7)
        pkg = c7 / "docs/AUDIT_PACKAGE_S8.md"
        pkg.write_text(pkg.read_text().replace("ISO/IEC 18031:2025", "OTHER-STD"))
        _expect_raises(
            lambda: verify_repository_package(c7, precomputed_sbom_graph=sbom_graph),
            "expected 'ISO/IEC 18031:2025'",
        )

        # 10. S8-V2c: Replacing NIST FIPS 202 mapping with blank cells (`| NIST FIPS 202 | | | | | |`) must fail closed
        c7b = base / "c7b"
        shutil.copytree(ok_repo, c7b)
        pkg = c7b / "docs/AUDIT_PACKAGE_S8.md"
        pkg.write_text(
            re.sub(r"^\| \*\*NIST FIPS 202.*$", "| NIST FIPS 202 | | | | | |", pkg.read_text(), flags=re.M)
        )
        _expect_raises(
            lambda: verify_repository_package(c7b, precomputed_sbom_graph=sbom_graph),
            "empty/insufficient standards cell",
        )

        # 11. S8-V3: Invalid/abbreviated or roadmap-mismatched historical snapshot in Section 3.1 must fail closed
        c7c = base / "c7c"
        shutil.copytree(ok_repo, c7c)
        pkg = c7c / "docs/AUDIT_PACKAGE_S8.md"
        pkg.write_text(
            pkg.read_text().replace(
                "005bc23651fc14ecde406e45c3fcb66f087dbf8aa762470b701fd5bcaa916db2",
                "f" * 64,
                1,
            )
        )
        _expect_raises(
            lambda: verify_repository_package(c7c, precomputed_sbom_graph=sbom_graph),
            "does not appear in ASSURANCE_ROADMAP.md",
        )

        # 12. Tampered S2-S7 sprint report without updating AUDIT_PACKAGE_S8.md digest must fail closed
        c8 = base / "c8"
        shutil.copytree(ok_repo, c8)
        s2p = c8 / "docs/CONFORMANCE_S2_REPORT.md"
        s2p.write_text(s2p.read_text() + "\n<!-- unrecorded edit -->\n")
        _expect_raises(
            lambda: verify_repository_package(c8, precomputed_sbom_graph=sbom_graph),
            "report SHA-256 mismatch in Section 3.1 row S2",
        )

        # 13. Tampered SBOM crates.io checksum in AUDIT_PACKAGE_S8.md must fail closed
        c9 = base / "c9"
        shutil.copytree(ok_repo, c9)
        pkg = c9 / "docs/AUDIT_PACKAGE_S8.md"
        lock_z = [
            p["checksum"]
            for p in tomllib.loads((ok_repo / "Cargo.lock").read_text())["package"]
            if p["name"] == "zeroize"
        ][0]
        pkg.write_text((ok_repo / "docs/AUDIT_PACKAGE_S8.md").read_text().replace(lock_z, "0" * 64))
        _expect_raises(
            lambda: verify_repository_package(c9, precomputed_sbom_graph=sbom_graph),
            "SBOM checksum mismatch on zeroize",
        )
        pkg.write_text((ok_repo / "docs/AUDIT_PACKAGE_S8.md").read_text().replace(S8_LIBC_CHECKSUM, "0" * 64))
        _expect_raises(
            lambda: verify_repository_package(c9, precomputed_sbom_graph=sbom_graph),
            "historical S8 libc version or checksum mismatch",
        )

        # 14. S8-V4a: Misclassified SBOM dependency role (`zeroize` -> `dev-only (criterion)`) must fail closed
        c9b = base / "c9b"
        shutil.copytree(ok_repo, c9b)
        pkg = c9b / "docs/AUDIT_PACKAGE_S8.md"
        pkg.write_text(
            pkg.read_text().replace(
                "| `zeroize` | `1.9.2` | `runtime (default/target)` |",
                "| `zeroize` | `1.9.2` | `dev-only (criterion)` |",
            )
        )
        _expect_raises(
            lambda: verify_repository_package(c9b, precomputed_sbom_graph=sbom_graph),
            "SBOM role mismatch vs Cargo dependency graph on zeroize",
        )

        # 15. S8-V4b: Missing `cargo` binary in PATH without explicit opt-out must fail closed
        old_path = os.environ.get("PATH", "")
        old_skip = os.environ.pop("CLATHRATE_SKIP_CARGO_METADATA_S8", None)
        try:
            os.environ["PATH"] = "/nonexistent"
            _expect_raises(
                lambda: verify_repository_package(ok_repo, precomputed_sbom_graph=None),
                "cargo binary not found in PATH",
            )
        finally:
            os.environ["PATH"] = old_path
            if old_skip is not None:
                os.environ["CLATHRATE_SKIP_CARGO_METADATA_S8"] = old_skip

        # 16. Copyleft-only GPL license injected into SBOM must fail closed
        c10 = base / "c10"
        shutil.copytree(ok_repo, c10)
        pkg = c10 / "docs/AUDIT_PACKAGE_S8.md"
        pkg.write_text(
            pkg.read_text().replace(
                "| `zeroize` | `1.9.2` | `runtime (default/target)` | `Apache-2.0 OR MIT` |",
                "| `zeroize` | `1.9.2` | `runtime (default/target)` | `GPL-3.0-only` |",
            )
        )
        _expect_raises(
            lambda: verify_repository_package(c10, precomputed_sbom_graph=sbom_graph),
            "unapproved/copyleft-only license on zeroize",
        )

        # 17. Broken plain Markdown file link must fail closed
        c11 = base / "c11"
        shutil.copytree(ok_repo, c11)
        pkg = c11 / "docs/AUDIT_PACKAGE_S8.md"
        pkg.write_text(pkg.read_text() + "\nSee [missing](./DOES_NOT_EXIST.md).\n")
        _expect_raises(
            lambda: verify_repository_package(c11, precomputed_sbom_graph=sbom_graph),
            "broken Markdown file link",
        )

        # 18. S8-V6: Broken backtick code-label Markdown link (`[`wrong.md`](./absent.md)`) must fail closed
        c11b = base / "c11b"
        shutil.copytree(ok_repo, c11b)
        pkg = c11b / "docs/AUDIT_PACKAGE_S8.md"
        pkg.write_text(pkg.read_text() + "\n[`wrong.md`](./absent.md)\n")
        _expect_raises(
            lambda: verify_repository_package(c11b, precomputed_sbom_graph=sbom_graph),
            "broken Markdown file link",
        )

        # 19. Broken Markdown `#heading` anchor must fail closed
        c12 = base / "c12"
        shutil.copytree(ok_repo, c12)
        pkg = c12 / "docs/AUDIT_PACKAGE_S8.md"
        pkg.write_text(pkg.read_text() + "\nSee [bad anchor](./SECURITY_CLAIMS_REGISTER.md#nonexistent-section-xyz).\n")
        _expect_raises(
            lambda: verify_repository_package(c12, precomputed_sbom_graph=sbom_graph),
            "broken Markdown heading anchor",
        )

        # 20. Missing SBOM row (65 vs 66 Cargo.lock crates) must fail closed
        c13 = base / "c13"
        shutil.copytree(ok_repo, c13)
        pkg = c13 / "docs/AUDIT_PACKAGE_S8.md"
        pkg.write_text(
            "\n".join(ln for ln in pkg.read_text().splitlines() if "| `zmij` |" not in ln) + "\n"
        )
        _expect_raises(
            lambda: verify_repository_package(c13, precomputed_sbom_graph=sbom_graph),
            "SBOM row count mismatch",
        )

        # 21. Corrupted session bundle SHA256SUMS entry must fail closed
        sb = base / "synth_bundles/s5_audit_bundle"
        sb.mkdir(parents=True)
        (sb / "foo.log").write_text("actual")
        (sb / "SHA256SUMS.txt").write_text("0" * 64 + "  foo.log\n")
        _expect_raises(
            lambda: _verify_sha256sums_file(sb, sb / "SHA256SUMS.txt"),
            "SHA-256 mismatch in",
        )

        # 22. S8-V1a: Historical absolute path in SHA256SUMS must resolve strictly inside target bundle, never host path
        outside_file = base / "host_outside.bin"
        outside_file.write_bytes(b"secret_host_bytes")
        outside_h = _sha256_file(outside_file)
        sb_esc = base / "synth_esc/s4_audit_bundle"
        (sb_esc / "tools").mkdir(parents=True)
        (sb_esc / "tools/SHA256SUMS.txt").write_text(f"{outside_h}  {outside_file}\n")
        _expect_raises(
            lambda: _verify_sha256sums_file(sb_esc, sb_esc / "tools/SHA256SUMS.txt"),
            "does not belong to bundle",
        )

        # Even when path contains `/s4_audit_bundle/tools/ea_iid`, if `ea_iid` is absent locally it must fail closed
        (sb_esc / "tools/SHA256SUMS.txt").write_text(
            f"{outside_h}  /some/historical/path/s4_audit_bundle/tools/ea_iid\n"
        )
        _expect_raises(
            lambda: _verify_sha256sums_file(sb_esc, sb_esc / "tools/SHA256SUMS.txt"),
            "missing bundle artifact inside s4_audit_bundle",
        )

        # 23. S8-V1b: Incomplete S4 bundle (summaries only, missing .bin/logs) must fail closed
        inc_sess = base / "inc_sess"
        (inc_sess / "s4_audit_bundle/tools").mkdir(parents=True)
        (inc_sess / "s4_audit_bundle/tools/SHA256SUMS.txt").write_text("0" * 64 + "  ea_iid\n")
        _expect_raises(
            lambda: verify_session_bundles(ok_repo, inc_sess, "0" * 64, _s8_snapshot(ok_repo)),
            "s4_audit_bundle incomplete/modified: expected 221 files",
        )

        # 24. S8-V1c: Missing mandatory S8 reproduction bundle directory must fail closed
        _expect_raises(
            lambda: _collect_bundle_rel_files(base / "missing_s8_audit_bundle_v2"),
            "missing required session bundle directory",
        )

        # 25. S8-R1: Promoting SIDE-01 from `Pending external review` to `Supported (scoped)` must fail closed
        r1 = base / "r1"
        shutil.copytree(ok_repo, r1)
        reg = r1 / "docs/SECURITY_CLAIMS_REGISTER.md"
        reg.write_text(
            reg.read_text().replace(
                "**Pending external review (Linux CI run + conditioner taint + asm audit needed)**",
                "**Supported (scoped)**",
            )
        )
        _expect_raises(
            lambda: verify_repository_package(r1, precomputed_sbom_graph=sbom_graph),
            "claim disposition mismatch on SIDE-01",
        )

        # 26. S8-R2a: Swapping S2 and S3 report SHA-256 digests in Section 3.1 must fail closed
        r2a = base / "r2a"
        shutil.copytree(ok_repo, r2a)
        pkg = r2a / "docs/AUDIT_PACKAGE_S8.md"
        d2 = _sha256_file(r2a / "docs/CONFORMANCE_S2_REPORT.md")
        d3 = _sha256_file(r2a / "docs/MATH_VERIFICATION_S3_REPORT.md")
        pkg.write_text(pkg.read_text().replace(d2, "__SWAP__").replace(d3, d2).replace("__SWAP__", d3))
        _expect_raises(
            lambda: verify_repository_package(r2a, precomputed_sbom_graph=sbom_graph),
            "report SHA-256 mismatch in Section 3.1 row S2",
        )

        # 27. S8-R2b: Removing final S8 closeout entry from ASSURANCE_ROADMAP.md must fail closed
        r2b = base / "r2b"
        shutil.copytree(ok_repo, r2b)
        road = r2b / "docs/ASSURANCE_ROADMAP.md"
        road_lines = road.read_text().splitlines()
        last_s8_idx = max(i for i, ln in enumerate(road_lines) if ln.startswith("- **2026-") and "S8" in ln.split("|")[1])
        road.write_text("\n".join(road_lines[:last_s8_idx]) + "\n")
        _expect_raises(
            lambda: verify_repository_package(r2b, precomputed_sbom_graph=sbom_graph),
            "in Section 3.1 row S8 does not appear in ASSURANCE_ROADMAP.md",
        )

        # 28. S8-R3a: Unrecorded prose edit in finalized AUDIT_PACKAGE_S8.md must fail closed via roadmap SHA-256 pin
        r3a = base / "r3a"
        shutil.copytree(ok_repo, r3a)
        pkg = r3a / "docs/AUDIT_PACKAGE_S8.md"
        pkg.write_text(pkg.read_text() + "\n<!-- unrecorded prose change -->\n")
        _expect_raises(
            lambda: verify_repository_package(r3a, precomputed_sbom_graph=sbom_graph),
            "finalized docs/AUDIT_PACKAGE_S8.md SHA-256",
        )

        # 29. S8-R3b: Replacing documented Git commit SHA-1 with '0'*40 or mismatching log/summary must fail closed
        road_txt_ok = (ok_repo / "docs/ASSURANCE_ROADMAP.md").read_text()
        road_snaps_ok, _, _ = _extract_roadmap_snapshots(road_txt_ok)
        pkg_txt_ok = (ok_repo / "docs/AUDIT_PACKAGE_S8.md").read_text()
        _, b_rows_ok = _extract_table_after_heading(pkg_txt_ok, "### 3.2 Preserved Local Session Evidence Bundles")
        row_map_ok = {r[0].replace("*", "").strip("` "): r for r in b_rows_ok}
        synth_steps = [
            {"step": "s8_verifier_check", "exit_code": 0, "elapsed_seconds": 0.1},
            {"step": "s8_verifier_selftest", "exit_code": 0, "elapsed_seconds": 0.1},
            {"step": "cargo_fmt_check", "exit_code": 0, "elapsed_seconds": 0.1},
            {"step": "cargo_clippy_all_targets", "exit_code": 0, "elapsed_seconds": 0.1},
            {"step": "cargo_doc_strict", "exit_code": 0, "elapsed_seconds": 0.1},
            {"step": "cargo_test_debug_opt2", "exit_code": 0, "elapsed_seconds": 0.1, "passed_tests_total": 65},
            {"step": "cargo_test_release", "exit_code": 0, "elapsed_seconds": 0.1, "passed_tests_total": 65},
            {"step": "cargo_test_no_default_features", "exit_code": 0, "elapsed_seconds": 0.1, "passed_tests_total": 63},
            {"step": "cargo_bench_smoke_96", "exit_code": 0, "elapsed_seconds": 0.1, "bench_smoke_success_count": 96},
            {"step": "cargo_build_ffi_release", "exit_code": 0, "elapsed_seconds": 0.1},
        ]
        real_commit = "ebda1399e6d4992a457eeabbd61005883340c44c"
        real_v2_sha = "17d3790708e11933c12af043cc8f69b0e7f7fff920016cf5747ebc572c1cbaf5"
        synth_sum = {
            "git_clone_used": True,
            "git_status_clean_after_build": True,
            "workspace_41_composite_sha256": "10a57529bdfd16dcac71da7cf65ca3aa5394468604e21811c966db475d6aefab",
            "cargo_lock_sha256": S8_CARGO_LOCK_SHA256,
            "cloned_head_commit_sha1": real_commit,
            "total_elapsed_seconds": 208.17,
            "steps": synth_steps,
        }
        synth_log = f"cloned_head_commit_sha1: {real_commit}\n"
        tampered_row_map = dict(row_map_ok)
        tampered_row_map["s8_audit_bundle_v2/"] = [
            c.replace(real_commit, "0" * 40) for c in row_map_ok["s8_audit_bundle_v2/"]
        ]
        _expect_raises(
            lambda: _verify_s8_v2_commit_and_row_provenance(
                synth_sum, synth_log, real_v2_sha, tampered_row_map, road_txt_ok, road_snaps_ok
            ),
            "documented s8_audit_bundle_v2 Git commit SHA-1",
        )
        _expect_raises(
            lambda: _verify_s8_v2_commit_and_row_provenance(
                synth_sum, "cloned_head_commit_sha1: " + ("a" * 40) + "\n", real_v2_sha, row_map_ok, road_txt_ok, road_snaps_ok
            ),
            "commit SHA-1 mismatch between git_clone_repro.log",
        )

        # Build a valid synthetic `s8_final_signoff_v2` directory and exercise all 3 S8-R4 negative cases
        synth_fin_ok = base / "synth_fin_ok"
        synth_fin_ok.mkdir()
        m50_txt = _s8_snapshot(ok_repo)
        m50_sha = _sha256_bytes(m50_txt.encode("utf-8"))
        ok_comp = "747352ee3390bc15a7aa1d4f4643a46cdf0e36cba2351548932f7028c36c659b"
        ok_links = 340
        fin_commit_ok = "c" * 40
        fin_log_ok = (
            f"=== FINALIZED 50-FILE GIT CLONE PROVENANCE ===\n"
            f"cloned_head_commit_sha1: {fin_commit_ok}\n"
            f"repo_50_manifest_sha256: {m50_sha}\n\n"
            f"=== STEP: s8_verifier_check (exit=0, elapsed=0.40s) ===\n"
            f"Verified S8 audit package: 41 workspace files ({ok_comp[:16]}...), "
            f"18 claims, 66 SBOM crates, {ok_links} Markdown links/anchors across 15 .md files OK\n\n"
            f"=== STEP: s8_verifier_selftest (exit=0, elapsed=1.00s) ===\n"
            f"S8 audit verifier self-test passed: {SELFTEST_COUNT} negative/positive package, SBOM, link & bundle regressions OK\n\n"
            f"=== STEP: cargo_fmt_check (exit=0, elapsed=0.10s) ===\n\n"
            f"=== STEP: cargo_doc_strict (exit=0, elapsed=1.20s) ===\n"
            f" Documenting clathrate-core v0.1.0\n"
            f" Documenting clathrate-sys v0.1.0\n"
            f" Documenting clathrate-ffi v0.1.0\n"
            f"   Generated target/doc/clathrate_core/index.html\n"
        )
        fin_sum_ok = {
            "sprint": "S8-final-signoff-v2",
            "git_clone_used": True,
            "git_status_clean_after_verify": True,
            "cloned_head_commit_sha1": fin_commit_ok,
            "exported_repo_files": 50,
            "workspace_41_composite_sha256": ok_comp,
            "repo_50_manifest_sha256": m50_sha,
            "verified_markdown_links": ok_links,
            "elapsed_seconds": 2.70,
            "steps": [
                {"step": "s8_verifier_check", "exit_code": 0, "elapsed_seconds": 0.40},
                {"step": "s8_verifier_selftest", "exit_code": 0, "elapsed_seconds": 1.00},
                {"step": "cargo_fmt_check", "exit_code": 0, "elapsed_seconds": 0.10},
                {"step": "cargo_doc_strict", "exit_code": 0, "elapsed_seconds": 1.20},
            ],
        }

        def _write_synth_fin(dst: Path, log_s: str, sum_d: dict) -> None:
            dst.mkdir(parents=True, exist_ok=True)
            (dst / "REPO_50_FILES_SHA256SUMS.txt").write_text(m50_txt)
            (dst / "final_git_clone_verify.log").write_text(log_s)
            (dst / "final_git_clone_summary.json").write_text(json.dumps(sum_d, indent=2) + "\n")
            sums_s = "\n".join(
                f"{_sha256_file(dst / fn)}  {fn}"
                for fn in ("REPO_50_FILES_SHA256SUMS.txt", "final_git_clone_summary.json", "final_git_clone_verify.log")
            ) + "\n"
            (dst / "SHA256SUMS.txt").write_text(sums_s)

        _write_synth_fin(synth_fin_ok, fin_log_ok, fin_sum_ok)
        _verify_final_signoff_bundle(
            synth_fin_ok,
            label="synth_fin_ok",
            expected_live_50_text=m50_txt,
            expected_composite=ok_comp,
            expected_n_links=ok_links,
            expected_selftest_count=SELFTEST_COUNT,
            require_summary_steps=True,
        )

        # 30. S8-R4a: Rustdoc exit status changed to failure (`cargo_doc_strict (exit=1`) must fail closed
        r4a = base / "r4a"
        _write_synth_fin(
            r4a,
            fin_log_ok.replace("cargo_doc_strict (exit=0", "cargo_doc_strict (exit=1"),
            fin_sum_ok,
        )
        _expect_raises(
            lambda: _verify_final_signoff_bundle(
                r4a,
                label="r4a",
                expected_live_50_text=m50_txt,
                expected_composite=ok_comp,
                expected_n_links=ok_links,
                expected_selftest_count=SELFTEST_COUNT,
                require_summary_steps=True,
            ),
            "recorded non-zero exit=1",
        )

        # 31. S8-R4b: Three of four verification steps removed from final_git_clone_verify.log must fail closed
        r4b = base / "r4b"
        _write_synth_fin(
            r4b,
            fin_log_ok.split("=== STEP: s8_verifier_selftest")[0],
            fin_sum_ok,
        )
        _expect_raises(
            lambda: _verify_final_signoff_bundle(
                r4b,
                label="r4b",
                expected_live_50_text=m50_txt,
                expected_composite=ok_comp,
                expected_n_links=ok_links,
                expected_selftest_count=SELFTEST_COUNT,
                require_summary_steps=True,
            ),
            "step count mismatch in final_git_clone_verify.log",
        )

        # 32. S8-R4c: Repository manifest digest in log replaced with zeros must fail closed
        r4c = base / "r4c"
        _write_synth_fin(
            r4c,
            re.sub(r"repo_50_manifest_sha256: [0-9a-f]{64}", "repo_50_manifest_sha256: " + ("0" * 64), fin_log_ok),
            fin_sum_ok,
        )
        _expect_raises(
            lambda: _verify_final_signoff_bundle(
                r4c,
                label="r4c",
                expected_live_50_text=m50_txt,
                expected_composite=ok_comp,
                expected_n_links=ok_links,
                expected_selftest_count=SELFTEST_COUNT,
                require_summary_steps=True,
            ),
            "repo_50_manifest_sha256 3-way mismatch",
        )

        # 33. The historical manifest is pinned independently of the public inventory.
        revised = base / "revised"
        shutil.copytree(ok_repo, revised)
        (revised / S8_MANIFEST).write_text(m50_txt + "\n")
        _expect_raises(
            lambda: verify_repository_package(revised, precomputed_sbom_graph=sbom_graph),
            "historical S8 manifest SHA-256 mismatch",
        )

        # 34. Refreshing the public checksum cannot approve a changed implementation.
        drift = base / "drift"
        shutil.copytree(ok_repo, drift)
        source = drift / "clathrate-core/src/lib.rs"
        old_digest = _sha256_file(source)
        source.write_bytes(source.read_bytes() + b"\n")
        inventory = drift / PUBLIC_MANIFEST
        inventory.write_text(inventory.read_text().replace(old_digest, _sha256_file(source)))
        _expect_raises(
            lambda: verify_repository_package(drift, precomputed_sbom_graph=sbom_graph),
            "historical S8 file mismatch: clathrate-core/src/lib.rs",
        )

        # 35. A failed refresh must leave the existing inventory intact.
        before = inventory.read_bytes()
        _expect_raises(
            lambda: _verify_public_inventory(drift, m50_txt, refresh=True),
            "historical S8 file mismatch: clathrate-core/src/lib.rs",
        )
        if inventory.read_bytes() != before:
            raise RuntimeError("rejected refresh modified the public inventory")

        # 36. A documentation edit can be refreshed without changing the S8 pin.
        _verify_public_inventory(c2, m50_txt, refresh=True)
        _verify_public_inventory(c2, _s8_snapshot(c2))

        # Public checksum refresh must not silently approve lost attribution.
        notices = base / "notices"
        shutil.copytree(ok_repo, notices)
        (notices / "THIRD_PARTY_NOTICES.md").write_text("Truncated\n")
        _expect_raises(
            lambda: _verify_public_inventory(notices, m50_txt, refresh=True),
            "missing or modified attribution: THIRD_PARTY_NOTICES.md",
        )
        shutil.copy2(ok_repo / "THIRD_PARTY_NOTICES.md", notices)
        header = notices / "clathrate-core/src/lib.rs"
        header.write_bytes(header.read_bytes().replace(b"2026 mutedloop", b"2026 unknown", 1))
        _expect_raises(
            lambda: _verify_public_inventory(notices, m50_txt, refresh=True),
            "missing or modified SPDX header: clathrate-core/src/lib.rs",
        )

        # 39. Dependabot workflow updates inside `.github/workflows/*.yml` must pass without inventory refresh.
        dep_pr = base / "dep_pr"
        shutil.copytree(ok_repo, dep_pr)
        ci_wf = dep_pr / ".github/workflows/ci.yml"
        ci_wf.write_text(ci_wf.read_text() + "\n# simulated Dependabot action bump\n")
        verify_repository_package(dep_pr, precomputed_sbom_graph=sbom_graph)

        # 40. Unapproved files inside `.github/` must still fail closed.
        bad_gh = base / "bad_gh"
        shutil.copytree(ok_repo, bad_gh)
        (bad_gh / ".github/rogue.py").write_text("x = 1\n")
        _expect_raises(
            lambda: verify_repository_package(bad_gh, precomputed_sbom_graph=sbom_graph),
            "unexpected non-documentation file: .github/rogue.py",
        )

        # 41. Removing `publish = false` from a workspace crate must fail closed in crate packaging check.
        unpub = base / "unpub"
        shutil.copytree(ok_repo, unpub)
        core_toml = unpub / "clathrate-core/Cargo.toml"
        core_toml.write_text(core_toml.read_text().replace("publish = false\n", ""))
        _expect_raises(
            lambda: verify_crate_packaging(unpub),
            "workspace crate clathrate-core must set publish = false",
        )

        # 42. Tampering with a pinned post-S8 tool/test file must fail closed even on public inventory refresh.
        pin_drift = base / "pin_drift"
        shutil.copytree(ok_repo, pin_drift)
        asm_tool = pin_drift / "tools/keccak_asm_audit.py"
        asm_tool.write_text(asm_tool.read_text() + "\n# unreviewed edit\n")
        _expect_raises(
            lambda: _verify_public_inventory(pin_drift, m50_txt, refresh=True),
            "historical S8 file mismatch: tools/keccak_asm_audit.py",
        )

        # 43. A refresh must not silently drop a required post-S8 tool.
        asm_tool.unlink()
        _expect_raises(
            lambda: _verify_public_inventory(pin_drift, m50_txt, refresh=True),
            "missing pinned files: ['tools/keccak_asm_audit.py']",
        )

    print(
        f"S8 audit verifier self-test passed: {SELFTEST_COUNT} negative/positive package, SBOM, link & bundle regressions OK"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="path to repository root or exported clean checkout",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--verify-session-bundles",
        type=Path,
        default=None,
        help="optional path to session `files/` directory containing s4..s8 audit bundles",
    )
    mode.add_argument(
        "--self-test",
        action="store_true",
        help="run automated negative/positive S8 audit package verifier regressions",
    )
    mode.add_argument(
        "--refresh-public-inventory",
        action="store_true",
        help="validate reviewed documentation changes and update only the public checksums",
    )
    args = parser.parse_args()
    if args.refresh_public_inventory and os.environ.get("CLATHRATE_SKIP_CARGO_METADATA_S8") == "1":
        parser.error("public inventory refresh requires Cargo metadata verification")

    repo_root = args.repo_root.resolve()
    if args.self_test:
        run_self_tests(repo_root)
        return

    verify_repository_package(
        repo_root,
        refresh_public_inventory=args.refresh_public_inventory,
        session_files_dir=args.verify_session_bundles.resolve()
        if args.verify_session_bundles is not None
        else None,
    )


if __name__ == "__main__":
    main()
