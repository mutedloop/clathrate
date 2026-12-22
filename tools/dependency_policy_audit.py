# SPDX-FileCopyrightText: 2026 mutedloop
# SPDX-License-Identifier: Apache-2.0

"""Audit root and fuzz Cargo lockfiles, SPDX licenses, RustSec advisories, exceptions, and pinned C sources.

Capabilities:
  1. Static Policy, SPDX, Source, Exception & `leancrypto` Audit (`python3 -BOO tools/dependency_policy_audit.py`):
     - Snapshots `Cargo.lock` and `fuzz/Cargo.lock` SHA-256 digests before and after execution to guarantee
       checks never mutate lockfiles.
     - Validates `deny.toml` and `tools/dependency_exceptions.toml` schema, 90-day maximum exception horizon,
       non-expiry (`as_of <= expires`), `@owner`, `#issue`, substantive rationale, and strict 1-to-1 bijection
       between `deny.toml` (`[advisories].ignore`, `[licenses].exceptions`) and `tools/dependency_exceptions.toml`.
     - Verifies every external package in `Cargo.lock` (`66` packages) and `fuzz/Cargo.lock` (`13` packages)
       originates from `crates.io` with a 64-hex SHA-256 checksum and satisfies `deny.toml`'s SPDX policy under
       boolean `AND`/`OR`/`WITH` evaluation (`cargo metadata --locked --all-features`).
     - Cross-checks the separately pinned `smuellerdd/leancrypto` C sources in `fuzz/build.rs` (`91` SHA-256
       digests + archive SHA-256 + commit) against `THIRD_PARTY_NOTICES.md` (`BSD-3-Clause` election) and
       confirms runtime workspace crates (`clathrate-core`, `clathrate-sys`, `clathrate-ffi`) compile zero
       `leancrypto` C code.
  2. Live RustSec Advisory, Yanked, Ban & Source Scan (`--with-cargo-deny` / `--bootstrap-cargo-deny`):
     - Bootstraps or verifies the SHA-256-pinned `EmbarkStudios/cargo-deny` `0.22.3` release binary under
       `target/cargo-deny-bin/` and runs `cargo-deny --locked --all-features --format json check` across both
       `Cargo.toml` and `fuzz/Cargo.toml`, emitting actionable remediation reports and enforcing per-workspace
       stale-exception detection (`advisory-not-detected`, `license-exception-not-encountered`).
  3. Synthetic Pass & Failure Regression Suite (`--self-test`):
     - Exercises 17 deterministic positive and negative fixtures under `python3 -BOO` (19 when end-to-end
       `cargo-deny --offline` synthetic crate fixtures are enabled via `--with-cargo-deny` or
       `--cargo-deny-bin`).
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import datetime
import hashlib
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
import tomllib
from typing import Callable
import urllib.request


EXPECTED_ROOT_LOCK_SHA256 = "4946b2d0c6a9442b4346f944fa6aa7adc1e63f46ac2429bb4a36ca78cc24b238"
EXPECTED_FUZZ_LOCK_SHA256 = "e7aa1c4c5a7c390ac3c99029b9ec40c103c0eaf9d24a65536f1a686a2b7809a1"
CRATES_IO_SOURCE = "registry+https://github.com/rust-lang/crates.io-index"

EXPECTED_LEANCRYPTO_COMMIT = "ae226383c45583ce0718c584a3cba69340ac4aad"
EXPECTED_LEANCRYPTO_TARBALL_SHA256 = (
    "a311ef4dc7a3dc38312804f9b20b068b1cdf53981930ce75dc58299a5c489f8d"
)
EXPECTED_LEANCRYPTO_FILE_COUNT = 91

PINNED_CARGO_DENY_VERSION = "0.22.3"
PINNED_CARGO_DENY_ARCHIVES: dict[tuple[str, str], tuple[str, str, str]] = {
    ("Linux", "x86_64"): (
        "cargo-deny-0.22.3-x86_64-unknown-linux-musl.tar.gz",
        "f035cdae94653ba549241b4ef9e442b35649e9f7f5c1ee462381571763a9ff8c",
        "cargo-deny-0.22.3-x86_64-unknown-linux-musl/cargo-deny",
    ),
    ("Linux", "aarch64"): (
        "cargo-deny-0.22.3-aarch64-unknown-linux-musl.tar.gz",
        "7058ed596d0c395c793f8b9da2a5f9c1701bcf80988bead0e3774b30fc15b68d",
        "cargo-deny-0.22.3-aarch64-unknown-linux-musl/cargo-deny",
    ),
    ("Darwin", "arm64"): (
        "cargo-deny-0.22.3-aarch64-apple-darwin.tar.gz",
        "be9bf38764d7b87998a27cd1897e507161bd6ac18fca12609cb292b6853ba4c9",
        "cargo-deny-0.22.3-aarch64-apple-darwin/cargo-deny",
    ),
    ("Windows", "AMD64"): (
        "cargo-deny-0.22.3-x86_64-pc-windows-msvc.tar.gz",
        "244ce1116e926a0c16dec32fffcaac92f6580c14768c8609c3be6861291d724c",
        "cargo-deny-0.22.3-x86_64-pc-windows-msvc/cargo-deny.exe",
    ),
}

CRATE_VERSION_SPEC_RE = re.compile(
    r"^[A-Za-z0-9_-]+@[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$"
)
RUSTSEC_ID_RE = re.compile(r"^RUSTSEC-[0-9]{4}-[0-9]{4}$")
OWNER_RE = re.compile(r"^@[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
TRACKING_ISSUE_RE = re.compile(
    r"^(?:#[1-9][0-9]*|https://github\.com/mutedloop/clathrate/issues/[1-9][0-9]*)$"
)
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
SPDX_ATOM_RE = re.compile(r"^[A-Za-z0-9.-]+\+?$")


class PolicyAuditError(RuntimeError):
    """Raised on any dependency, license, advisory, exception, or provenance violation."""


@dataclass(frozen=True)
class PolicyException:
    exc_id: str
    kind: str  # "advisory" | "yanked" | "license"
    workspaces: tuple[str, ...]
    allow_licenses: tuple[str, ...]
    owner: str
    expires: datetime.date
    tracking_issue: str
    rationale: str


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    return _sha256_bytes(path.read_bytes())


def format_policy_failure(
    *,
    category: str,
    workspace: str,
    subject: str,
    detail: str,
    remediation: str,
) -> str:
    return (
        f"[POLICY FAILURE] {category}\n"
        f"  Workspace  : {workspace}\n"
        f"  Subject    : {subject}\n"
        f"  Detail     : {detail}\n"
        f"  Remediation: {remediation}"
    )


def _fail(
    *,
    category: str,
    workspace: str,
    subject: str,
    detail: str,
    remediation: str,
) -> None:
    raise PolicyAuditError(
        format_policy_failure(
            category=category,
            workspace=workspace,
            subject=subject,
            detail=detail,
            remediation=remediation,
        )
    )


# ---------------------------------------------------------------------------
# SPDX Boolean Expression Parser & Evaluator
# ---------------------------------------------------------------------------


def _tokenize_spdx(expr: str) -> list[str]:
    stripped = expr.strip()
    if not stripped:
        raise ValueError("empty SPDX license expression")
    # Cargo legacy slash syntax (`MIT/Apache-2.0`, `Unlicense/MIT`) has no spaces and uses `/`.
    if "/" in stripped and " " not in stripped and "(" not in stripped and ")" not in stripped:
        parts = [p for p in stripped.split("/") if p]
        if len(parts) < 2:
            raise ValueError(f"malformed legacy slash license expression: {expr!r}")
        stripped = " OR ".join(parts)

    tokens: list[str] = []
    i = 0
    n = len(stripped)
    while i < n:
        ch = stripped[i]
        if ch.isspace():
            i += 1
            continue
        if ch in ("(", ")"):
            tokens.append(ch)
            i += 1
            continue
        j = i
        while j < n and not stripped[j].isspace() and stripped[j] not in ("(", ")"):
            j += 1
        tokens.append(stripped[i:j])
        i = j
    return tokens


def evaluate_spdx_expression(expr: str, allowed_licenses: set[str]) -> bool:
    """Parse an SPDX license expression (`WITH` > `AND` > `OR`) and evaluate against `allowed_licenses`."""
    tokens = _tokenize_spdx(expr)
    pos = 0

    def peek() -> str | None:
        return tokens[pos] if pos < len(tokens) else None

    def consume() -> str:
        nonlocal pos
        if pos >= len(tokens):
            raise ValueError(f"unexpected end of SPDX expression: {expr!r}")
        tok = tokens[pos]
        pos += 1
        return tok

    def parse_or() -> bool:
        left = parse_and()
        while peek() == "OR":
            consume()
            right = parse_and()
            left = left or right
        return left

    def parse_and() -> bool:
        left = parse_primary()
        while peek() == "AND":
            consume()
            right = parse_primary()
            left = left and right
        return left

    def parse_primary() -> bool:
        tok = consume()
        if tok == "(":
            val = parse_or()
            if peek() != ")":
                raise ValueError(f"unbalanced '(' in SPDX expression: {expr!r}")
            consume()
            return val
        if tok in {"AND", "OR", "WITH", ")"}:
            raise ValueError(f"unexpected operator/delimiter {tok!r} in SPDX expression: {expr!r}")
        if not SPDX_ATOM_RE.fullmatch(tok):
            raise ValueError(f"invalid SPDX identifier token {tok!r} in {expr!r}")
        if peek() == "WITH":
            consume()
            exc_tok = consume()
            if exc_tok in {"AND", "OR", "WITH", "(", ")"} or not SPDX_ATOM_RE.fullmatch(exc_tok):
                raise ValueError(f"invalid SPDX exception {exc_tok!r} after WITH in {expr!r}")
            compound = f"{tok} WITH {exc_tok}"
            return compound in allowed_licenses
        return tok in allowed_licenses

    result = parse_or()
    if pos != len(tokens):
        raise ValueError(f"trailing token {tokens[pos]!r} in SPDX expression: {expr!r}")
    return result


# ---------------------------------------------------------------------------
# Policy & Time-Bounded Exception Validation
# ---------------------------------------------------------------------------


def load_and_validate_policy(
    deny_toml_path: Path,
    exceptions_toml_path: Path,
    *,
    as_of: datetime.date,
) -> tuple[dict, set[str], list[PolicyException]]:
    if not deny_toml_path.is_file():
        _fail(
            category="MISSING_POLICY_CONFIG",
            workspace="repository",
            subject=str(deny_toml_path),
            detail="Missing root cargo-deny configuration file.",
            remediation="Restore deny.toml at the repository root.",
        )
    if not exceptions_toml_path.is_file():
        _fail(
            category="MISSING_EXCEPTIONS_LEDGER",
            workspace="repository",
            subject=str(exceptions_toml_path),
            detail="Missing structured exception ledger.",
            remediation="Restore tools/dependency_exceptions.toml.",
        )

    try:
        deny_cfg = tomllib.loads(deny_toml_path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        _fail(
            category="MALFORMED_DENY_TOML",
            workspace="repository",
            subject=deny_toml_path.name,
            detail=f"Failed to parse TOML: {exc}",
            remediation="Fix TOML syntax in deny.toml.",
        )

    try:
        exc_cfg = tomllib.loads(exceptions_toml_path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        _fail(
            category="MALFORMED_EXCEPTIONS_TOML",
            workspace="repository",
            subject=exceptions_toml_path.name,
            detail=f"Failed to parse TOML: {exc}",
            remediation="Fix TOML syntax in tools/dependency_exceptions.toml.",
        )

    # Validate core `deny.toml` guardrails so weakening edits fail closed.
    sources_cfg = deny_cfg.get("sources") or {}
    if (
        sources_cfg.get("unknown-registry") != "deny"
        or sources_cfg.get("unknown-git") != "deny"
        or sources_cfg.get("allow-registry") != ["https://github.com/rust-lang/crates.io-index"]
        or (sources_cfg.get("allow-git") or []) != []
    ):
        _fail(
            category="WEAKENED_SOURCE_POLICY",
            workspace="repository",
            subject=deny_toml_path.name,
            detail="deny.toml [sources] must deny unknown registries/git and allow only crates.io.",
            remediation="Keep unknown-registry='deny', unknown-git='deny', allow-git=[] in deny.toml.",
        )

    adv_cfg = deny_cfg.get("advisories") or {}
    if adv_cfg.get("yanked") != "deny" or adv_cfg.get("unsound") != "all":
        _fail(
            category="WEAKENED_ADVISORY_POLICY",
            workspace="repository",
            subject=deny_toml_path.name,
            detail="deny.toml [advisories] must keep yanked='deny' and unsound='all'.",
            remediation="Restore yanked='deny' and unsound='all' in deny.toml.",
        )

    bans_cfg = deny_cfg.get("bans") or {}
    if bans_cfg.get("wildcards") != "deny" or (bans_cfg.get("allow") or []) != []:
        _fail(
            category="WEAKENED_BANS_POLICY",
            workspace="repository",
            subject=deny_toml_path.name,
            detail="deny.toml [bans] must deny wildcard version specs and keep allow=[] empty.",
            remediation="Restore wildcards='deny' and allow=[] in deny.toml.",
        )

    lic_cfg = deny_cfg.get("licenses") or {}
    raw_allow = lic_cfg.get("allow")
    if not isinstance(raw_allow, list) or not raw_allow or not all(isinstance(x, str) for x in raw_allow):
        _fail(
            category="INVALID_LICENSE_ALLOWLIST",
            workspace="repository",
            subject=deny_toml_path.name,
            detail="deny.toml [licenses].allow must be a non-empty list of SPDX license identifiers.",
            remediation="Specify permitted SPDX identifiers in [licenses].allow.",
        )
    allowed_licenses = set(raw_allow)
    for forbidden_tok in ("GPL", "LGPL", "AGPL", "MPL"):
        if any(forbidden_tok in lic for lic in allowed_licenses):
            _fail(
                category="COPYLEFT_IN_GLOBAL_ALLOWLIST",
                workspace="repository",
                subject=deny_toml_path.name,
                detail=f"Copyleft/weak-copyleft license disallowed in global [licenses].allow: {sorted(allowed_licenses)}",
                remediation="Keep global [licenses].allow strictly permissive; use time-bounded crate exceptions if needed.",
            )

    # Validate `tools/dependency_exceptions.toml` schema & dates.
    allowed_top_keys = {"schema_version", "max_expiry_days", "exceptions"}
    if set(exc_cfg.keys()) != allowed_top_keys or exc_cfg.get("schema_version") != 1:
        _fail(
            category="INVALID_EXCEPTIONS_SCHEMA",
            workspace="repository",
            subject=exceptions_toml_path.name,
            detail=f"Expected top-level keys {sorted(allowed_top_keys)} with schema_version = 1.",
            remediation="Follow the schema documented in tools/dependency_exceptions.toml and docs/dependency-policy.md.",
        )

    max_days = exc_cfg.get("max_expiry_days")
    if type(max_days) is not int or not (1 <= max_days <= 90):
        _fail(
            category="INVALID_EXPIRY_HORIZON_CONFIG",
            workspace="repository",
            subject=exceptions_toml_path.name,
            detail=f"max_expiry_days must be an integer in 1..=90 (got {max_days!r}).",
            remediation="Set max_expiry_days = 90 (or stricter <= 90) in tools/dependency_exceptions.toml.",
        )

    raw_exceptions = exc_cfg.get("exceptions")
    if not isinstance(raw_exceptions, list):
        _fail(
            category="INVALID_EXCEPTIONS_LIST",
            workspace="repository",
            subject=exceptions_toml_path.name,
            detail="`exceptions` must be a TOML array of tables.",
            remediation="Use `exceptions = []` or `[[exceptions]]` tables.",
        )

    parsed_exceptions: list[PolicyException] = []
    ledger_by_key: dict[tuple[str, str], PolicyException] = {}
    required_entry_keys = {"id", "kind", "workspaces", "owner", "expires", "tracking_issue", "rationale"}

    for idx, entry in enumerate(raw_exceptions):
        if not isinstance(entry, dict):
            _fail(
                category="INVALID_EXCEPTION_ENTRY",
                workspace="repository",
                subject=f"{exceptions_toml_path.name}[{idx}]",
                detail="Each exception entry must be a TOML table.",
                remediation="Define exception fields id, kind, workspaces, owner, expires, tracking_issue, rationale.",
            )
        extra_keys = set(entry.keys()) - (required_entry_keys | {"allow_licenses"})
        missing_keys = required_entry_keys - set(entry.keys())
        if missing_keys or extra_keys:
            _fail(
                category="INVALID_EXCEPTION_KEYS",
                workspace="repository",
                subject=f"{exceptions_toml_path.name}[{idx}]",
                detail=f"Missing keys={sorted(missing_keys)}, unexpected keys={sorted(extra_keys)}.",
                remediation="Provide exact required fields per docs/dependency-policy.md.",
            )

        exc_id = entry["id"]
        kind = entry["kind"]
        workspaces = entry["workspaces"]
        owner = entry["owner"]
        expires_raw = entry["expires"]
        tracking_issue = entry["tracking_issue"]
        rationale = entry["rationale"]

        if kind not in {"advisory", "yanked", "license"}:
            _fail(
                category="INVALID_EXCEPTION_KIND",
                workspace="repository",
                subject=str(exc_id),
                detail=f"Unsupported exception kind {kind!r}; expected 'advisory', 'yanked', or 'license'.",
                remediation="Set kind to 'advisory', 'yanked', or 'license'.",
            )
        if not isinstance(exc_id, str) or not exc_id:
            _fail(
                category="INVALID_EXCEPTION_ID",
                workspace="repository",
                subject=f"{exceptions_toml_path.name}[{idx}]",
                detail="Exception `id` must be a non-empty string.",
                remediation="Use RUSTSEC-YYYY-NNNN for advisories or crate@X.Y.Z for yanked/license exceptions.",
            )
        if kind == "advisory" and not RUSTSEC_ID_RE.fullmatch(exc_id):
            _fail(
                category="INVALID_ADVISORY_ID",
                workspace="repository",
                subject=exc_id,
                detail=f"Advisory exception id {exc_id!r} must match RUSTSEC-YYYY-NNNN.",
                remediation="Use the exact RustSec identifier (e.g. RUSTSEC-2026-0001).",
            )
        if kind in {"yanked", "license"} and not CRATE_VERSION_SPEC_RE.fullmatch(exc_id):
            _fail(
                category="UNPINNED_CRATE_EXCEPTION",
                workspace="repository",
                subject=exc_id,
                detail=f"{kind} exception {exc_id!r} must pin an exact `crate@X.Y.Z` version.",
                remediation="Pin the exact version `name@major.minor.patch` so upgrades re-trigger review.",
            )

        if (
            not isinstance(workspaces, list)
            or not workspaces
            or not all(isinstance(w, str) and w in {"root", "fuzz"} for w in workspaces)
            or len(set(workspaces)) != len(workspaces)
        ):
            _fail(
                category="INVALID_EXCEPTION_WORKSPACES",
                workspace="repository",
                subject=exc_id,
                detail=f"`workspaces` must be a non-empty unique subset of ['root', 'fuzz'] (got {workspaces!r}).",
                remediation="Specify workspaces = ['root'], ['fuzz'], or ['root', 'fuzz'].",
            )

        allow_lics: tuple[str, ...] = ()
        if kind == "license":
            raw_al = entry.get("allow_licenses")
            if (
                not isinstance(raw_al, list)
                or not raw_al
                or not all(isinstance(s, str) and SPDX_ATOM_RE.fullmatch(s) for s in raw_al)
            ):
                _fail(
                    category="INVALID_LICENSE_EXCEPTION_ALLOW",
                    workspace="repository",
                    subject=exc_id,
                    detail="License exceptions must specify non-empty `allow_licenses = ['SPDX-ID']`.",
                    remediation="List the exact SPDX license identifiers permitted for this crate@version.",
                )
            allow_lics = tuple(raw_al)
        elif entry.get("allow_licenses") not in (None, []):
            _fail(
                category="UNEXPECTED_ALLOW_LICENSES",
                workspace="repository",
                subject=exc_id,
                detail=f"`allow_licenses` is only valid when kind == 'license' (got kind={kind!r}).",
                remediation="Remove allow_licenses or change kind to 'license'.",
            )

        if not isinstance(owner, str) or not OWNER_RE.fullmatch(owner):
            _fail(
                category="INVALID_EXCEPTION_OWNER",
                workspace="repository",
                subject=exc_id,
                detail=f"Exception owner {owner!r} must be a GitHub handle starting with '@' (e.g. '@mutedloop').",
                remediation="Assign a maintainer GitHub handle in `owner`.",
            )

        if not isinstance(tracking_issue, str) or not TRACKING_ISSUE_RE.fullmatch(tracking_issue):
            _fail(
                category="INVALID_EXCEPTION_TRACKING_ISSUE",
                workspace="repository",
                subject=exc_id,
                detail=f"Exception tracking_issue {tracking_issue!r} must be `#<number>` or a mutedloop/clathrate issue URL.",
                remediation="Open or link a tracking issue for removing the exception.",
            )

        if not isinstance(rationale, str) or len(rationale.strip()) < 20:
            _fail(
                category="INSUFFICIENT_EXCEPTION_RATIONALE",
                workspace="repository",
                subject=exc_id,
                detail=f"Exception rationale must be >= 20 characters explaining technical impact (got {rationale!r}).",
                remediation="Document reachability, mitigation, and why immediate upgrade is blocked.",
            )

        if not isinstance(expires_raw, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", expires_raw):
            _fail(
                category="INVALID_EXCEPTION_EXPIRY_FORMAT",
                workspace="repository",
                subject=exc_id,
                detail=f"Exception `expires` must be an ISO-8601 date string YYYY-MM-DD (got {expires_raw!r}).",
                remediation="Set expires = 'YYYY-MM-DD' within 90 days.",
            )
        try:
            expires_date = datetime.date.fromisoformat(expires_raw)
        except ValueError as exc:
            _fail(
                category="INVALID_EXCEPTION_EXPIRY_DATE",
                workspace="repository",
                subject=exc_id,
                detail=f"Invalid calendar date in expires={expires_raw!r}: {exc}",
                remediation="Set a valid calendar date YYYY-MM-DD.",
            )

        if expires_date < as_of:
            _fail(
                category="EXPIRED_EXCEPTION",
                workspace=",".join(workspaces),
                subject=f"{exc_id} (owner {owner}, issue {tracking_issue})",
                detail=f"Temporary {kind} exception expired on {expires_date.isoformat()} (audit date {as_of.isoformat()}).",
                remediation=(
                    f"Upgrade/replace the affected dependency and remove {exc_id} from deny.toml and "
                    f"tools/dependency_exceptions.toml, or re-review under {tracking_issue}."
                ),
            )

        horizon_limit = as_of + datetime.timedelta(days=max_days)
        if expires_date > horizon_limit:
            _fail(
                category="EXCESSIVE_EXCEPTION_EXPIRY",
                workspace=",".join(workspaces),
                subject=exc_id,
                detail=(
                    f"Exception expiry {expires_date.isoformat()} exceeds the {max_days}-day maximum window "
                    f"(latest allowed from {as_of.isoformat()} is {horizon_limit.isoformat()})."
                ),
            remediation=f"Set `expires` on or before {horizon_limit.isoformat()} so exceptions undergo periodic review.",
            )

        rec = PolicyException(
            exc_id=exc_id,
            kind=kind,
            workspaces=tuple(workspaces),
            allow_licenses=allow_lics,
            owner=owner,
            expires=expires_date,
            tracking_issue=tracking_issue,
            rationale=rationale.strip(),
        )
        key = (kind, exc_id)
        if key in ledger_by_key:
            _fail(
                category="DUPLICATE_EXCEPTION_RECORD",
                workspace="repository",
                subject=exc_id,
                detail=f"Duplicate exception entry {key} in {exceptions_toml_path.name}.",
                remediation="Keep at most one record per (kind, id).",
            )
        ledger_by_key[key] = rec
        parsed_exceptions.append(rec)

    # Enforce strict 1-to-1 bijection between `deny.toml` and `tools/dependency_exceptions.toml`.
    deny_keys: dict[tuple[str, str], tuple[str, ...]] = {}

    for raw_ign in adv_cfg.get("ignore") or []:
        if not isinstance(raw_ign, dict) or not isinstance(raw_ign.get("reason"), str) or not raw_ign["reason"].strip():
            _fail(
                category="UNSTRUCTURED_DENY_IGNORE",
                workspace="repository",
                subject=deny_toml_path.name,
                detail=f"[advisories].ignore entry {raw_ign!r} must be an inline table with a non-empty `reason`.",
                remediation="Use `{ id = 'RUSTSEC-...', reason = 'owner=@... | expires=YYYY-MM-DD | ...' }` and record in tools/dependency_exceptions.toml.",
            )
        if "id" in raw_ign and isinstance(raw_ign["id"], str):
            d_key = ("advisory", raw_ign["id"])
        elif "crate" in raw_ign and isinstance(raw_ign["crate"], str):
            d_key = ("yanked", raw_ign["crate"])
        else:
            _fail(
                category="UNSTRUCTURED_DENY_IGNORE",
                workspace="repository",
                subject=deny_toml_path.name,
                detail=f"Unsupported [advisories].ignore entry {raw_ign!r}.",
                remediation="Specify `id = 'RUSTSEC-...'` or `crate = 'name@X.Y.Z'` with `reason`.",
            )
        deny_keys[d_key] = ()

    for raw_lexc in lic_cfg.get("exceptions") or []:
        if (
            not isinstance(raw_lexc, dict)
            or not isinstance(raw_lexc.get("crate"), str)
            or not isinstance(raw_lexc.get("allow"), list)
            or not raw_lexc["allow"]
        ):
            _fail(
                category="UNSTRUCTURED_DENY_LICENSE_EXCEPTION",
                workspace="repository",
                subject=deny_toml_path.name,
                detail=f"[licenses].exceptions entry {raw_lexc!r} must define `crate = 'name@X.Y.Z'` and non-empty `allow`.",
                remediation="Pin `crate = 'name@X.Y.Z'` in deny.toml and add a matching record in tools/dependency_exceptions.toml.",
            )
        d_key = ("license", raw_lexc["crate"])
        deny_keys[d_key] = tuple(str(x) for x in raw_lexc["allow"])

    missing_in_ledger = sorted(set(deny_keys.keys()) - set(ledger_by_key.keys()))
    if missing_in_ledger:
        _fail(
            category="UNRECORDED_DENY_EXCEPTION",
            workspace="repository",
            subject=str(missing_in_ledger[0]),
            detail=(
                f"deny.toml contains exception(s) {missing_in_ledger} with no matching owner/expiry record "
                f"in {exceptions_toml_path.name}."
            ),
            remediation="Add a matching [[exceptions]] entry with owner, expires, tracking_issue, and rationale in tools/dependency_exceptions.toml.",
        )

    orphan_in_ledger = sorted(set(ledger_by_key.keys()) - set(deny_keys.keys()))
    if orphan_in_ledger:
        _fail(
            category="ORPHAN_EXCEPTION_RECORD",
            workspace="repository",
            subject=str(orphan_in_ledger[0]),
            detail=(
                f"{exceptions_toml_path.name} contains exception(s) {orphan_in_ledger} not present in deny.toml."
            ),
            remediation="Remove stale records from tools/dependency_exceptions.toml or add the matching entry to deny.toml.",
        )

    for key, deny_allow in deny_keys.items():
        if key[0] == "license" and tuple(sorted(deny_allow)) != tuple(sorted(ledger_by_key[key].allow_licenses)):
            _fail(
                category="MISMATCHED_LICENSE_EXCEPTION_ALLOW",
                workspace="repository",
                subject=key[1],
                detail=(
                    f"deny.toml allow={list(deny_allow)} does not match "
                    f"tools/dependency_exceptions.toml allow_licenses={list(ledger_by_key[key].allow_licenses)}."
                ),
                remediation="Keep `allow` in deny.toml identical to `allow_licenses` in tools/dependency_exceptions.toml.",
            )

    return deny_cfg, allowed_licenses, parsed_exceptions


# ---------------------------------------------------------------------------
# Lockfile Source, Cargo Metadata License & Pinned `leancrypto` C Verification
# ---------------------------------------------------------------------------


def verify_lockfile_sources(
    lockfile_path: Path,
    *,
    workspace_label: str,
    workspace_crate_names: set[str],
) -> int:
    if not lockfile_path.is_file():
        _fail(
            category="MISSING_LOCKFILE",
            workspace=workspace_label,
            subject=str(lockfile_path),
            detail="Expected Cargo.lock file is missing.",
            remediation="Restore the committed lockfile.",
        )
    data = tomllib.loads(lockfile_path.read_text(encoding="utf-8"))
    packages = data.get("package") or []
    if not packages:
        _fail(
            category="EMPTY_LOCKFILE",
            workspace=workspace_label,
            subject=str(lockfile_path),
            detail="Lockfile contains zero [[package]] entries.",
            remediation="Restore valid Cargo.lock contents.",
        )

    for pkg in packages:
        name = str(pkg.get("name") or "")
        version = str(pkg.get("version") or "")
        spec = f"{name}@{version}"
        source = pkg.get("source")
        checksum = pkg.get("checksum")
        if source is None:
            if name not in workspace_crate_names:
                _fail(
                    category="UNEXPECTED_PATH_DEPENDENCY",
                    workspace=workspace_label,
                    subject=spec,
                    detail=f"Package {spec} has no registry source in {lockfile_path.name} and is not an approved local workspace crate.",
                    remediation="Depend only on crates.io releases with SHA-256 checksums or approved workspace crates.",
                )
            continue
        if source != CRATES_IO_SOURCE:
            _fail(
                category="UNTRUSTED_PACKAGE_SOURCE",
                workspace=workspace_label,
                subject=spec,
                detail=f"Package {spec} uses disallowed source {source!r} (only {CRATES_IO_SOURCE!r} is permitted).",
                remediation="Replace git/alternate-registry dependencies with reviewed crates.io releases.",
            )
        if not isinstance(checksum, str) or not HEX64_RE.fullmatch(checksum):
            _fail(
                category="MISSING_PACKAGE_CHECKSUM",
                workspace=workspace_label,
                subject=spec,
                detail=f"External crates.io package {spec} is missing a 64-hex SHA-256 checksum ({checksum!r}).",
                remediation="Regenerate or restore valid Cargo.lock SHA-256 checksums.",
            )
    return len(packages)


def verify_packages_spdx(
    packages: list[dict],
    *,
    workspace_label: str,
    allowed_licenses: set[str],
    exceptions: list[PolicyException],
) -> None:
    exc_allow_by_spec: dict[str, set[str]] = {}
    for exc in exceptions:
        if exc.kind == "license" and workspace_label in exc.workspaces:
            exc_allow_by_spec[exc.exc_id] = set(exc.allow_licenses)

    seen_specs: set[str] = set()
    for pkg in packages:
        name = str(pkg.get("name") or "")
        version = str(pkg.get("version") or "")
        spec = f"{name}@{version}"
        seen_specs.add(spec)
        lic_expr = str(pkg.get("license") or "").strip()
        if not lic_expr:
            _fail(
                category="MISSING_SPDX_LICENSE",
                workspace=workspace_label,
                subject=spec,
                detail=f"Package {spec} does not declare a machine-readable `license` SPDX expression (license_file={pkg.get('license_file')!r}).",
                remediation=(
                    "Prefer dependencies declaring standard SPDX `license` metadata, or add a reviewed clarification "
                    "and time-bounded exception per docs/dependency-policy.md."
                ),
            )
        effective_allow = allowed_licenses | exc_allow_by_spec.get(spec, set())
        try:
            ok = evaluate_spdx_expression(lic_expr, effective_allow)
        except ValueError as exc:
            _fail(
                category="INVALID_SPDX_EXPRESSION",
                workspace=workspace_label,
                subject=spec,
                detail=f"Malformed SPDX expression {lic_expr!r}: {exc}",
                remediation="Replace dependency or clarify its SPDX expression in deny.toml.",
            )
        if not ok:
            _fail(
                category="DISALLOWED_SPDX_LICENSE",
                workspace=workspace_label,
                subject=spec,
                detail=(
                    f"License expression {lic_expr!r} is not satisfied by permitted SPDX set "
                    f"{sorted(effective_allow)}."
                ),
                remediation=(
                    f"Remove or replace {spec}, or—if strictly temporary and non-copyleft-contaminating—record "
                    "a time-bounded exception (with owner, <=90-day expiry, tracking issue, and rationale) in "
                    "deny.toml and tools/dependency_exceptions.toml."
                ),
            )

    # Reject stale per-workspace license exceptions whose crate@version is no longer in that workspace.
    for spec in sorted(exc_allow_by_spec):
        if spec not in seen_specs:
            _fail(
                category="STALE_LICENSE_EXCEPTION",
                workspace=workspace_label,
                subject=spec,
                detail=f"License exception {spec} is scoped to workspace {workspace_label!r}, but {spec} is not in its crate graph.",
                remediation=f"Remove stale {spec} from deny.toml and tools/dependency_exceptions.toml.",
            )


def _cargo_metadata_packages(repo_root: Path, manifest_rel: str) -> list[dict]:
    cargo_bin = shutil.which("cargo")
    if cargo_bin is None:
        _fail(
            category="MISSING_CARGO_BINARY",
            workspace=manifest_rel,
            subject="cargo",
            detail="`cargo` executable not found in PATH.",
            remediation="Install stable Rust/Cargo before running dependency policy checks.",
        )
    base_cmd = [
        cargo_bin,
        "metadata",
        "--locked",
        "--all-features",
        "--format-version",
        "1",
        "--manifest-path",
        str(repo_root / manifest_rel),
    ]
    res = subprocess.run([*base_cmd, "--offline"], cwd=repo_root, capture_output=True, text=True)
    if res.returncode != 0:
        res = subprocess.run(base_cmd, cwd=repo_root, capture_output=True, text=True)
        if res.returncode != 0:
            _fail(
                category="CARGO_METADATA_FAILED",
                workspace=manifest_rel,
                subject=manifest_rel,
                detail=res.stderr.strip() or f"cargo metadata exited with {res.returncode}",
                remediation="Ensure lockfile matches Cargo.toml without modifying Cargo.lock (`--locked`).",
            )
    return json.loads(res.stdout).get("packages") or []


def verify_leancrypto_c_provenance(repo_root: Path) -> None:
    """Verify separately pinned non-Cargo `smuellerdd/leancrypto` C sources and BSD-3-Clause notice."""
    build_rs = repo_root / "fuzz/build.rs"
    notices_md = repo_root / "THIRD_PARTY_NOTICES.md"
    if not build_rs.is_file() or not notices_md.is_file():
        _fail(
            category="MISSING_THIRD_PARTY_PROVENANCE_FILE",
            workspace="fuzz",
            subject="fuzz/build.rs / THIRD_PARTY_NOTICES.md",
            detail="Missing fuzz/build.rs or THIRD_PARTY_NOTICES.md.",
            remediation="Restore fuzz/build.rs and THIRD_PARTY_NOTICES.md.",
        )

    build_txt = build_rs.read_text(encoding="utf-8")
    notices_txt = notices_md.read_text(encoding="utf-8")

    m_commit = re.search(r'const\s+LEANCRYPTO_COMMIT:\s*&str\s*=\s*"([0-9a-f]{40})";', build_txt)
    m_tar = re.search(
        r'const\s+LEANCRYPTO_TARBALL_SHA256:\s*&str\s*=\s*\n?\s*"([0-9a-f]{64})";',
        build_txt,
    )
    if not m_commit or m_commit.group(1) != EXPECTED_LEANCRYPTO_COMMIT:
        _fail(
            category="LEANCRYPTO_COMMIT_PIN_MISMATCH",
            workspace="fuzz",
            subject="fuzz/build.rs",
            detail=(
                f"Expected LEANCRYPTO_COMMIT={EXPECTED_LEANCRYPTO_COMMIT!r}, "
                f"got {m_commit.group(1) if m_commit else None!r}."
            ),
            remediation="Review any leancrypto revision change, update THIRD_PARTY_NOTICES.md, and update pinned digests.",
        )
    if not m_tar or m_tar.group(1) != EXPECTED_LEANCRYPTO_TARBALL_SHA256:
        _fail(
            category="LEANCRYPTO_ARCHIVE_SHA256_MISMATCH",
            workspace="fuzz",
            subject="fuzz/build.rs",
            detail="LEANCRYPTO_TARBALL_SHA256 missing or modified without policy update.",
            remediation="Verify upstream tarball SHA-256 and update pins together.",
        )

    pairs = re.findall(r'\(\s*"([^"]+)"\s*,\s*"([0-9a-f]{64})"\s*,?\s*\)', build_txt)
    rel_paths = [p for p, _ in pairs]
    if len(pairs) != EXPECTED_LEANCRYPTO_FILE_COUNT or len(set(rel_paths)) != EXPECTED_LEANCRYPTO_FILE_COUNT:
        _fail(
            category="LEANCRYPTO_FILE_DIGEST_COUNT_MISMATCH",
            workspace="fuzz",
            subject="fuzz/build.rs",
            detail=(
                f"Expected {EXPECTED_LEANCRYPTO_FILE_COUNT} unique SHA-256-pinned C/header/template files "
                f"in PINNED_SOURCE_DIGESTS, found {len(pairs)} ({len(set(rel_paths))} unique)."
            ),
            remediation="Pin the exact transitive C/header closure in fuzz/build.rs by SHA-256.",
        )

    if (
        EXPECTED_LEANCRYPTO_COMMIT not in notices_txt
        or "LICENSE.bsd" not in notices_txt
        or "Copyright (C) 2023 - 2026, Stephan Mueller" not in notices_txt
        or "Redistributions of source code must retain the above copyright" not in notices_txt
    ):
        _fail(
            category="THIRD_PARTY_NOTICES_DRIFT",
            workspace="repository",
            subject="THIRD_PARTY_NOTICES.md",
            detail=(
                "THIRD_PARTY_NOTICES.md must cite the exact pinned leancrypto commit "
                f"{EXPECTED_LEANCRYPTO_COMMIT} and reproduce its elected BSD-3-Clause notice."
            ),
            remediation="Synchronize THIRD_PARTY_NOTICES.md with fuzz/build.rs under BSD-3-Clause terms.",
        )

    # Confirm runtime workspace crates never compile C sources via build.rs or link leancrypto.
    for runtime_crate in ("clathrate-core", "clathrate-sys", "clathrate-ffi"):
        cand_build = repo_root / runtime_crate / "build.rs"
        cand_toml = (repo_root / runtime_crate / "Cargo.toml").read_text(encoding="utf-8")
        if cand_build.exists() or "leancrypto" in cand_toml.lower():
            _fail(
                category="LEANCRYPTO_RUNTIME_BOUNDARY_VIOLATION",
                workspace="root",
                subject=runtime_crate,
                detail=f"Runtime crate {runtime_crate} must not link C leancrypto or introduce an unreviewed build.rs.",
                remediation="Keep C leancrypto strictly isolated to the out-of-workspace fuzz/ differential harness.",
            )


# ---------------------------------------------------------------------------
# Pinned `cargo-deny` Bootstrap & JSON Diagnostic Execution
# ---------------------------------------------------------------------------


def ensure_pinned_cargo_deny(repo_root: Path, explicit_bin: Path | None = None) -> Path:
    if explicit_bin is not None:
        if not explicit_bin.is_file():
            _fail(
                category="MISSING_CARGO_DENY_BINARY",
                workspace="repository",
                subject=str(explicit_bin),
                detail="Specified --cargo-deny-bin path does not exist.",
                remediation="Pass a valid cargo-deny 0.22.3 binary path or use --bootstrap-cargo-deny.",
            )
        bin_path = explicit_bin
    else:
        host_key = (platform.system(), platform.machine())
        if host_key not in PINNED_CARGO_DENY_ARCHIVES:
            _fail(
                category="UNSUPPORTED_CARGO_DENY_BOOTSTRAP_HOST",
                workspace="repository",
                subject=f"{host_key[0]}/{host_key[1]}",
                detail=f"No pinned prebuilt cargo-deny {PINNED_CARGO_DENY_VERSION} archive registered for {host_key}.",
                remediation=(
                    f"Install cargo-deny {PINNED_CARGO_DENY_VERSION} (`cargo install --locked cargo-deny "
                    f"--version {PINNED_CARGO_DENY_VERSION}`) and pass `--cargo-deny-bin`."
                ),
            )
        archive_name, expected_sha256, rel_exe = PINNED_CARGO_DENY_ARCHIVES[host_key]
        cache_dir = repo_root / "target" / "cargo-deny-bin" / PINNED_CARGO_DENY_VERSION
        bin_path = cache_dir / rel_exe
        if not bin_path.is_file():
            cache_dir.mkdir(parents=True, exist_ok=True)
            archive_path = cache_dir / archive_name
            url = (
                f"https://github.com/EmbarkStudios/cargo-deny/releases/download/"
                f"{PINNED_CARGO_DENY_VERSION}/{archive_name}"
            )
            try:
                with urllib.request.urlopen(url, timeout=60) as resp:
                    payload = resp.read()
            except Exception as exc:
                _fail(
                    category="CARGO_DENY_DOWNLOAD_FAILED",
                    workspace="repository",
                    subject=url,
                    detail=f"Failed to download pinned cargo-deny archive: {exc}",
                    remediation="Check network access to github.com or supply pre-installed --cargo-deny-bin.",
                )
            actual_sha = _sha256_bytes(payload)
            if actual_sha != expected_sha256:
                _fail(
                    category="CARGO_DENY_SHA256_MISMATCH",
                    workspace="repository",
                    subject=archive_name,
                    detail=f"SHA-256 mismatch: expected {expected_sha256}, got {actual_sha}.",
                    remediation="Abort immediately; do not execute unverified supply-chain binaries.",
                )
            archive_path.write_bytes(payload)
            dest_resolved = cache_dir.resolve()
            with tarfile.open(archive_path, "r:gz") as tf:
                for member in tf.getmembers():
                    member_dest = (cache_dir / member.name).resolve()
                    if not member_dest.is_relative_to(dest_resolved) or member.issym() or member.islnk():
                        _fail(
                            category="UNSAFE_ARCHIVE_MEMBER",
                            workspace="repository",
                            subject=member.name,
                            detail="Refusing to extract archive member escaping cache directory or using links.",
                            remediation="Inspect archive integrity.",
                        )
                if "filter" in tarfile.TarFile.extractall.__code__.co_varnames:
                    tf.extractall(cache_dir, filter="data")
                else:
                    tf.extractall(cache_dir)

    ver_res = subprocess.run([str(bin_path), "--version"], capture_output=True, text=True)
    ver_out = ver_res.stdout.strip()
    expected_prefix = f"cargo-deny {PINNED_CARGO_DENY_VERSION}"
    if ver_res.returncode != 0 or not (ver_out == expected_prefix or ver_out.startswith(f"{expected_prefix} ")):
        _fail(
            category="CARGO_DENY_VERSION_MISMATCH",
            workspace="repository",
            subject=str(bin_path),
            detail=f"Expected `{expected_prefix}`, got `{ver_out or ver_res.stderr.strip()}`.",
            remediation=f"Use exact pinned cargo-deny {PINNED_CARGO_DENY_VERSION}.",
        )
    return bin_path


def parse_cargo_deny_json_lines(
    raw_lines: str,
    *,
    workspace_label: str,
    exceptions: list[PolicyException],
) -> tuple[list[str], set[tuple[str, str]]]:
    """Parse `cargo-deny --format json` output into actionable failure messages and unmatched exception keys."""
    failures: list[str] = []
    unmatched_keys: set[tuple[str, str]] = set()
    allowed_other_ws: set[tuple[str, str]] = {
        (exc.kind, exc.exc_id) for exc in exceptions if workspace_label not in exc.workspaces
    }

    for raw_ln in raw_lines.splitlines():
        ln = raw_ln.strip()
        if not ln.startswith("{"):
            continue
        try:
            obj = json.loads(ln)
        except json.JSONDecodeError:
            continue
        if obj.get("type") != "diagnostic":
            continue
        fields = obj.get("fields") or {}
        severity = str(fields.get("severity") or "")
        code = str(fields.get("code") or "cargo-deny")
        message = str(fields.get("message") or "policy violation")
        labels = fields.get("labels") or []
        spans = [str(lb.get("span") or "") for lb in labels if lb.get("span")]
        subject = spans[0] if spans else workspace_label

        if code in {"advisory-not-detected", "yanked-not-detected", "license-exception-not-encountered"}:
            candidate_kinds = (
                ("license",) if code == "license-exception-not-encountered" else ("advisory", "yanked")
            )
            for ck in candidate_kinds:
                unmatched_keys.add((ck, subject))
            if any((ck, subject) in allowed_other_ws for ck in candidate_kinds):
                continue
            failures.append(
                format_policy_failure(
                    category="STALE_OR_UNMATCHED_EXCEPTION",
                    workspace=workspace_label,
                    subject=subject,
                    detail=f"{code}: {message} (exception did not match any dependency in {workspace_label}).",
                    remediation="Remove the obsolete exception from deny.toml and tools/dependency_exceptions.toml, or narrow `workspaces`.",
                )
            )
            continue

        if severity in {"error", "warning"}:
            advisory = fields.get("advisory") or {}
            adv_id = advisory.get("id")
            adv_url = advisory.get("url")
            adv_title = advisory.get("title")
            extra_notes = "; ".join(str(n) for n in (fields.get("notes") or [])[:3])
            if adv_id:
                subject = f"{subject} ({adv_id})"
                detail = f"{adv_title or message}"
                if adv_url:
                    detail += f" [{adv_url}]"
            else:
                detail = f"[{code}] {message}"
            if extra_notes:
                detail += f" ({extra_notes})"

            failures.append(
                format_policy_failure(
                    category=f"CARGO_DENY_{code.upper().replace('-', '_')}",
                    workspace=workspace_label,
                    subject=subject,
                    detail=detail,
                    remediation=(
                        "Upgrade/replace the affected crate in the target workspace, or—if no upstream fix exists "
                        "yet—record a reviewed <=90-day exception (with @owner, expires, tracking_issue, and "
                        "rationale) in deny.toml and tools/dependency_exceptions.toml."
                    ),
                )
            )

    return failures, unmatched_keys


def run_cargo_deny_workspace(
    cargo_deny_bin: Path,
    *,
    repo_root: Path,
    deny_toml_path: Path,
    manifest_rel: str,
    workspace_label: str,
    exceptions: list[PolicyException],
    offline: bool = False,
    checks: tuple[str, ...] = ("advisories", "bans", "licenses", "sources"),
) -> dict[str, object]:
    cmd = [
        str(cargo_deny_bin),
        "--locked",
        "--all-features",
        "--format",
        "json",
        "--config",
        str(deny_toml_path),
        "--manifest-path",
        str(repo_root / manifest_rel),
    ]
    if offline:
        cmd.append("--offline")
    cmd.extend(["check", "-A", "license-not-encountered", *checks])

    res = subprocess.run(cmd, cwd=repo_root, capture_output=True, text=True)
    combined = "\n".join(part for part in (res.stdout, res.stderr) if part)
    failures, unmatched = parse_cargo_deny_json_lines(
        combined,
        workspace_label=workspace_label,
        exceptions=exceptions,
    )
    if failures:
        raise PolicyAuditError("\n\n".join(failures))
    if res.returncode != 0:
        _fail(
            category="CARGO_DENY_EXECUTION_ERROR",
            workspace=workspace_label,
            subject=manifest_rel,
            detail=combined.strip() or f"cargo-deny exited with status {res.returncode}",
            remediation="Inspect cargo-deny configuration, RustSec advisory DB connectivity, and lockfile state.",
        )
    return {
        "workspace": workspace_label,
        "manifest": manifest_rel,
        "unmatched_other_workspace_exceptions": len(unmatched),
    }


# ---------------------------------------------------------------------------
# Top-Level Repository Audit Entrypoint
# ---------------------------------------------------------------------------


def audit_repository(
    repo_root: Path,
    *,
    as_of: datetime.date,
    with_cargo_deny: bool = False,
    cargo_deny_bin: Path | None = None,
    cargo_deny_offline: bool = False,
    enforce_pinned_lock_hashes: bool = True,
    mid_audit_hook: Callable[[], None] | None = None,
) -> dict[str, object]:
    root_lock = repo_root / "Cargo.lock"
    fuzz_lock = repo_root / "fuzz/Cargo.lock"
    if not root_lock.is_file() or not fuzz_lock.is_file():
        _fail(
            category="MISSING_LOCKFILE",
            workspace="repository",
            subject="Cargo.lock / fuzz/Cargo.lock",
            detail="Both root Cargo.lock and fuzz/Cargo.lock must exist.",
            remediation="Restore committed lockfiles.",
        )

    before_root_bytes = root_lock.read_bytes()
    before_fuzz_bytes = fuzz_lock.read_bytes()
    before_root_sha = _sha256_bytes(before_root_bytes)
    before_fuzz_sha = _sha256_bytes(before_fuzz_bytes)

    if enforce_pinned_lock_hashes:
        if before_root_sha != EXPECTED_ROOT_LOCK_SHA256:
            _fail(
                category="ROOT_LOCKFILE_PIN_MISMATCH",
                workspace="root",
                subject="Cargo.lock",
                detail=f"Expected SHA-256 {EXPECTED_ROOT_LOCK_SHA256}, got {before_root_sha}.",
                remediation="Review dependency changes, update AUDIT_PACKAGE_S8.md SBOM, and update pinned lockfile hashes.",
            )
        if before_fuzz_sha != EXPECTED_FUZZ_LOCK_SHA256:
            _fail(
                category="FUZZ_LOCKFILE_PIN_MISMATCH",
                workspace="fuzz",
                subject="fuzz/Cargo.lock",
                detail=f"Expected SHA-256 {EXPECTED_FUZZ_LOCK_SHA256}, got {before_fuzz_sha}.",
                remediation="Review fuzz dependency changes and update pinned lockfile hashes in s8_audit_verifier.py and dependency_policy_audit.py.",
            )

    deny_toml = repo_root / "deny.toml"
    exceptions_toml = repo_root / "tools/dependency_exceptions.toml"
    _, allowed_licenses, exceptions = load_and_validate_policy(deny_toml, exceptions_toml, as_of=as_of)

    root_count = verify_lockfile_sources(
        root_lock,
        workspace_label="root",
        workspace_crate_names={"clathrate-core", "clathrate-sys", "clathrate-ffi"},
    )
    fuzz_count = verify_lockfile_sources(
        fuzz_lock,
        workspace_label="fuzz",
        workspace_crate_names={"clathrate-core", "clathrate-fuzz"},
    )

    root_pkgs = _cargo_metadata_packages(repo_root, "Cargo.toml")
    fuzz_pkgs = _cargo_metadata_packages(repo_root, "fuzz/Cargo.toml")
    verify_packages_spdx(
        root_pkgs,
        workspace_label="root",
        allowed_licenses=allowed_licenses,
        exceptions=exceptions,
    )
    verify_packages_spdx(
        fuzz_pkgs,
        workspace_label="fuzz",
        allowed_licenses=allowed_licenses,
        exceptions=exceptions,
    )

    verify_leancrypto_c_provenance(repo_root)

    cargo_deny_summary: list[dict[str, object]] = []
    if with_cargo_deny or cargo_deny_bin is not None:
        resolved_bin = ensure_pinned_cargo_deny(repo_root, cargo_deny_bin)
        cargo_deny_summary.append(
            run_cargo_deny_workspace(
                resolved_bin,
                repo_root=repo_root,
                deny_toml_path=deny_toml,
                manifest_rel="Cargo.toml",
                workspace_label="root",
                exceptions=exceptions,
                offline=cargo_deny_offline,
            )
        )
        cargo_deny_summary.append(
            run_cargo_deny_workspace(
                resolved_bin,
                repo_root=repo_root,
                deny_toml_path=deny_toml,
                manifest_rel="fuzz/Cargo.toml",
                workspace_label="fuzz",
                exceptions=exceptions,
                offline=cargo_deny_offline,
            )
        )

    if mid_audit_hook is not None:
        mid_audit_hook()

    after_root_bytes = root_lock.read_bytes()
    after_fuzz_bytes = fuzz_lock.read_bytes()
    if after_root_bytes != before_root_bytes or after_fuzz_bytes != before_fuzz_bytes:
        # Restore original bytes if a synthetic test hook mutated a temp copy, then fail closed.
        _fail(
            category="LOCKFILE_MODIFIED_DURING_CHECK",
            workspace="repository",
            subject="Cargo.lock / fuzz/Cargo.lock",
            detail="One or more Cargo.lock files changed during dependency policy checking.",
            remediation="Run all dependency checks strictly with `--locked` and never mutate lockfiles in audit jobs.",
        )

    return {
        "as_of": as_of.isoformat(),
        "root_lock_sha256": before_root_sha,
        "fuzz_lock_sha256": before_fuzz_sha,
        "root_packages": root_count,
        "fuzz_packages": fuzz_count,
        "allowed_spdx_licenses": sorted(allowed_licenses),
        "active_exceptions": len(exceptions),
        "leancrypto_commit": EXPECTED_LEANCRYPTO_COMMIT,
        "leancrypto_pinned_files": EXPECTED_LEANCRYPTO_FILE_COUNT,
        "cargo_deny_checked": bool(cargo_deny_summary),
        "cargo_deny_version": PINNED_CARGO_DENY_VERSION if cargo_deny_summary else None,
    }


# ---------------------------------------------------------------------------
# Synthetic Pass & Failure Self-Test Suite (`python3 -BOO`)
# ---------------------------------------------------------------------------


def _expect_policy_error(fn: Callable[[], object], expected_substr: str, label: str) -> None:
    try:
        fn()
    except PolicyAuditError as exc:
        msg = str(exc)
        if expected_substr not in msg or "Remediation:" not in msg:
            raise RuntimeError(
                f"self-test {label!r} raised PolicyAuditError without expected {expected_substr!r} "
                f"or Remediation line:\n{msg}"
            ) from exc
        return
    raise RuntimeError(f"self-test {label!r} unexpectedly succeeded (expected {expected_substr!r})")


def run_self_tests(repo_root: Path, cargo_deny_bin: Path | None = None) -> int:
    fixed_date = datetime.date(2026, 12, 22)
    checks_run = 0

    # 1. Live repository static policy, SPDX, lockfile & leancrypto C provenance pass
    summary = audit_repository(repo_root, as_of=fixed_date, with_cargo_deny=False)
    if summary["root_packages"] != 66 or summary["fuzz_packages"] != 13:
        raise RuntimeError(f"unexpected package counts in live baseline: {summary}")
    checks_run += 1

    # 2. SPDX boolean parser/evaluator positive & negative expressions (disjunctive vs conjunctive vs WITH)
    base_allow = {"Apache-2.0", "MIT", "Unicode-3.0", "NCSA"}
    for good_expr in (
        "MIT OR Apache-2.0",
        "MIT/Apache-2.0",
        "Unlicense/MIT",
        "(MIT OR Apache-2.0) AND Unicode-3.0",
        "(MIT OR Apache-2.0) AND NCSA",
        "BSD-2-Clause OR Apache-2.0 OR MIT",
        "MIT OR Apache-2.0 OR LGPL-2.1-or-later",
    ):
        if not evaluate_spdx_expression(good_expr, base_allow):
            raise RuntimeError(f"expected SPDX expression {good_expr!r} to be accepted")
    for bad_expr in (
        "GPL-3.0-only",
        "LGPL-2.1-or-later",
        "MPL-2.0",
        "(MIT OR Apache-2.0) AND GPL-2.0-only",
        "Apache-2.0 WITH LLVM-exception",
    ):
        if evaluate_spdx_expression(bad_expr, base_allow):
            raise RuntimeError(f"expected SPDX expression {bad_expr!r} to be rejected")
    checks_run += 1

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        base_deny_txt = (repo_root / "deny.toml").read_text(encoding="utf-8")

        def _write_pair(deny_extra: str, exc_body: str) -> tuple[Path, Path]:
            d_p = tmp_dir / "deny.toml"
            e_p = tmp_dir / "dependency_exceptions.toml"
            d_p.write_text(deny_extra, encoding="utf-8")
            e_p.write_text(exc_body, encoding="utf-8")
            return d_p, e_p

        # 3. Disallowed copyleft license (`GPL-3.0-only`) on synthetic crate fails with actionable report
        _expect_policy_error(
            lambda: verify_packages_spdx(
                [{"name": "synthetic-copyleft", "version": "0.3.1", "license": "GPL-3.0-only"}],
                workspace_label="root",
                allowed_licenses=base_allow,
                exceptions=[],
            ),
            "DISALLOWED_SPDX_LICENSE",
            "reject_gpl_crate",
        )
        checks_run += 1

        # 4. Missing machine-readable SPDX license fails closed
        _expect_policy_error(
            lambda: verify_packages_spdx(
                [{"name": "synthetic-unlicensed", "version": "0.1.0", "license": None, "license_file": "LICENSE"}],
                workspace_label="fuzz",
                allowed_licenses=base_allow,
                exceptions=[],
            ),
            "MISSING_SPDX_LICENSE",
            "reject_missing_spdx",
        )
        checks_run += 1

        # 5. Valid time-bounded license exception passes before expiry and satisfies verify_packages_spdx
        valid_deny = base_deny_txt.replace(
            "exceptions = []",
            'exceptions = [{ crate = "synthetic-mpl@1.2.0", allow = ["MPL-2.0"] }]',
        )
        valid_exc = (
            "schema_version = 1\n"
            "max_expiry_days = 90\n"
            "[[exceptions]]\n"
            'id = "synthetic-mpl@1.2.0"\n'
            'kind = "license"\n'
            'workspaces = ["root"]\n'
            'allow_licenses = ["MPL-2.0"]\n'
            'owner = "@mutedloop"\n'
            'expires = "2027-02-01"\n'
            'tracking_issue = "#26"\n'
            'rationale = "Temporary synthetic MPL-2.0 fixture while migration PR is prepared."\n'
        )
        d_path, e_path = _write_pair(valid_deny, valid_exc)
        _, allow_set, parsed_excs = load_and_validate_policy(d_path, e_path, as_of=fixed_date)
        verify_packages_spdx(
            [{"name": "synthetic-mpl", "version": "1.2.0", "license": "MPL-2.0"}],
            workspace_label="root",
            allowed_licenses=allow_set,
            exceptions=parsed_excs,
        )
        checks_run += 1

        # 6. Expired exception (`as_of > expires`) fails closed with EXPIRED_EXCEPTION
        _expect_policy_error(
            lambda: load_and_validate_policy(d_path, e_path, as_of=datetime.date(2027, 2, 2)),
            "EXPIRED_EXCEPTION",
            "reject_expired_exception",
        )
        checks_run += 1

        # 7. Excessive expiry horizon (`> 90 days`) fails closed
        far_exc = valid_exc.replace('expires = "2027-02-01"', 'expires = "2027-06-01"')
        _, e_far = _write_pair(valid_deny, far_exc)
        _expect_policy_error(
            lambda: load_and_validate_policy(d_path, e_far, as_of=fixed_date),
            "EXCESSIVE_EXCEPTION_EXPIRY",
            "reject_excessive_horizon",
        )
        checks_run += 1

        # 8. Missing/invalid `@owner` fails closed
        bad_owner_exc = valid_exc.replace('owner = "@mutedloop"', 'owner = "unassigned"')
        _, e_owner = _write_pair(valid_deny, bad_owner_exc)
        _expect_policy_error(
            lambda: load_and_validate_policy(d_path, e_owner, as_of=fixed_date),
            "INVALID_EXCEPTION_OWNER",
            "reject_missing_owner_at_prefix",
        )
        checks_run += 1

        # 9. Insufficient rationale fails closed
        short_rat_exc = valid_exc.replace(
            'rationale = "Temporary synthetic MPL-2.0 fixture while migration PR is prepared."',
            'rationale = "too short"',
        )
        _, e_rat = _write_pair(valid_deny, short_rat_exc)
        _expect_policy_error(
            lambda: load_and_validate_policy(d_path, e_rat, as_of=fixed_date),
            "INSUFFICIENT_EXCEPTION_RATIONALE",
            "reject_short_rationale",
        )
        checks_run += 1

        # 10. Unrecorded ignore in `deny.toml` (missing from `dependency_exceptions.toml`) fails closed
        unrecorded_deny = base_deny_txt.replace(
            "ignore = []",
            'ignore = [{ id = "RUSTSEC-2026-0001", reason = "owner=@mutedloop | expires=2027-01-15" }]',
        )
        d_unrec, e_empty = _write_pair(
            unrecorded_deny,
            "schema_version = 1\nmax_expiry_days = 90\nexceptions = []\n",
        )
        _expect_policy_error(
            lambda: load_and_validate_policy(d_unrec, e_empty, as_of=fixed_date),
            "UNRECORDED_DENY_EXCEPTION",
            "reject_unrecorded_deny_ignore",
        )
        checks_run += 1

        # 11. Orphan record in `dependency_exceptions.toml` (missing from `deny.toml`) fails closed
        d_clean, e_orphan = _write_pair(base_deny_txt, valid_exc)
        _expect_policy_error(
            lambda: load_and_validate_policy(d_clean, e_orphan, as_of=fixed_date),
            "ORPHAN_EXCEPTION_RECORD",
            "reject_orphan_ledger_exception",
        )
        checks_run += 1

        # 12. Stale workspace license exception (crate not in workspace graph) fails closed
        _expect_policy_error(
            lambda: verify_packages_spdx(
                [{"name": "other-crate", "version": "0.1.0", "license": "MIT"}],
                workspace_label="root",
                allowed_licenses=allow_set,
                exceptions=parsed_excs,
            ),
            "STALE_LICENSE_EXCEPTION",
            "reject_stale_license_exception",
        )
        checks_run += 1

        # 13. Untrusted git source in synthetic Cargo.lock fails closed
        bad_lock = tmp_dir / "Cargo.lock"
        bad_lock.write_text(
            'version = 4\n[[package]]\nname = "forked-dep"\nversion = "0.1.0"\n'
            'source = "git+https://github.com/example/forked-dep#0123456789abcdef"\n',
            encoding="utf-8",
        )
        _expect_policy_error(
            lambda: verify_lockfile_sources(bad_lock, workspace_label="root", workspace_crate_names=set()),
            "UNTRUSTED_PACKAGE_SOURCE",
            "reject_git_lockfile_source",
        )
        checks_run += 1

        # 14. Synthetic `cargo-deny --format json` RustSec advisory diagnostic formats actionable report
        synthetic_adv_json = json.dumps(
            {
                "type": "diagnostic",
                "fields": {
                    "severity": "error",
                    "code": "vulnerability",
                    "message": "Unsoundness in synthetic crate",
                    "advisory": {
                        "id": "RUSTSEC-2026-9999",
                        "title": "Buffer overflow in synthetic-crate",
                        "url": "https://rustsec.org/advisories/RUSTSEC-2026-9999",
                    },
                    "labels": [{"span": "synthetic-crate 0.4.2", "message": "security vulnerability detected"}],
                },
            }
        )
        adv_failures, _ = parse_cargo_deny_json_lines(
            synthetic_adv_json,
            workspace_label="fuzz",
            exceptions=[],
        )
        if (
            len(adv_failures) != 1
            or "RUSTSEC-2026-9999" not in adv_failures[0]
            or "Workspace  : fuzz" not in adv_failures[0]
            or "Remediation:" not in adv_failures[0]
        ):
            raise RuntimeError(f"unexpected formatted advisory failure: {adv_failures!r}")
        checks_run += 1

        # 15. Workspace-scoped unmatched exception passes on non-targeted workspace and fails on targeted workspace
        fuzz_only_exc = PolicyException(
            exc_id="libfuzzer-sys@0.4.13",
            kind="yanked",
            workspaces=("fuzz",),
            allow_licenses=(),
            owner="@mutedloop",
            expires=datetime.date(2027, 1, 15),
            tracking_issue="#26",
            rationale="Synthetic fuzz-only yanked crate exception scope test.",
        )
        unmatched_yank_json = json.dumps(
            {
                "type": "diagnostic",
                "fields": {
                    "severity": "warning",
                    "code": "yanked-not-detected",
                    "message": "yanked crate was not encountered",
                    "labels": [{"span": "libfuzzer-sys@0.4.13", "message": "not encountered"}],
                },
            }
        )
        root_f, _ = parse_cargo_deny_json_lines(
            unmatched_yank_json,
            workspace_label="root",
            exceptions=[fuzz_only_exc],
        )
        fuzz_f, _ = parse_cargo_deny_json_lines(
            unmatched_yank_json,
            workspace_label="fuzz",
            exceptions=[fuzz_only_exc],
        )
        if root_f or len(fuzz_f) != 1 or "STALE_OR_UNMATCHED_EXCEPTION" not in fuzz_f[0]:
            raise RuntimeError(f"unexpected workspace-scoped unmatched behavior: root={root_f!r}, fuzz={fuzz_f!r}")
        checks_run += 1

        # 15. `leancrypto` C commit drift between `fuzz/build.rs` and `THIRD_PARTY_NOTICES.md` fails closed
        fake_repo = tmp_dir / "fake_repo"
        (fake_repo / "fuzz").mkdir(parents=True)
        for cname in ("clathrate-core", "clathrate-sys", "clathrate-ffi"):
            (fake_repo / cname).mkdir(parents=True)
            shutil.copy2(repo_root / cname / "Cargo.toml", fake_repo / cname / "Cargo.toml")
        shutil.copy2(repo_root / "fuzz/build.rs", fake_repo / "fuzz/build.rs")
        (fake_repo / "THIRD_PARTY_NOTICES.md").write_text(
            (repo_root / "THIRD_PARTY_NOTICES.md")
            .read_text(encoding="utf-8")
            .replace(EXPECTED_LEANCRYPTO_COMMIT, "0" * 40),
            encoding="utf-8",
        )
        _expect_policy_error(
            lambda: verify_leancrypto_c_provenance(fake_repo),
            "THIRD_PARTY_NOTICES_DRIFT",
            "reject_leancrypto_notice_drift",
        )
        checks_run += 1

        # 16. Lockfile mutation during audit fails closed (`LOCKFILE_MODIFIED_DURING_CHECK`)
        mut_repo = tmp_dir / "mut_repo"
        mut_repo.mkdir()
        shutil.copy2(repo_root / "Cargo.toml", mut_repo / "Cargo.toml")
        shutil.copy2(repo_root / "Cargo.lock", mut_repo / "Cargo.lock")
        shutil.copy2(repo_root / "deny.toml", mut_repo / "deny.toml")
        shutil.copy2(repo_root / "THIRD_PARTY_NOTICES.md", mut_repo / "THIRD_PARTY_NOTICES.md")
        (mut_repo / "tools").mkdir()
        shutil.copy2(repo_root / "tools/dependency_exceptions.toml", mut_repo / "tools/dependency_exceptions.toml")
        for sub in ("clathrate-core", "clathrate-sys", "clathrate-ffi", "fuzz"):
            shutil.copytree(
                repo_root / sub,
                mut_repo / sub,
                ignore=shutil.ignore_patterns("target", "corpus", "artifacts"),
            )

        def _touch_lockfile() -> None:
            with (mut_repo / "Cargo.lock").open("ab") as fh:
                fh.write(b"\n")

        _expect_policy_error(
            lambda: audit_repository(
                mut_repo,
                as_of=fixed_date,
                with_cargo_deny=False,
                mid_audit_hook=_touch_lockfile,
            ),
            "LOCKFILE_MODIFIED_DURING_CHECK",
            "reject_lockfile_mutation",
        )
        checks_run += 1

        # Optional 17 & 18: End-to-end `cargo-deny --offline` synthetic Cargo fixture pass & fail
        if cargo_deny_bin is not None:
            syn_ws = tmp_dir / "syn_cargo_ws"
            (syn_ws / "src").mkdir(parents=True)
            (syn_ws / "src/lib.rs").write_text("pub fn ok() -> u8 { 1 }\n", encoding="utf-8")
            (syn_ws / "Cargo.toml").write_text(
                '[package]\nname = "syn-fixture"\nversion = "0.1.0"\nedition = "2024"\n'
                'license = "GPL-3.0-only"\npublish = false\n\n[workspace]\n',
                encoding="utf-8",
            )
            subprocess.run(
                ["cargo", "generate-lockfile", "--manifest-path", str(syn_ws / "Cargo.toml")],
                check=True,
                capture_output=True,
            )
            # 18. End-to-end `cargo-deny --offline` rejects GPL-3.0-only crate without pre-cloned advisory DB
            _expect_policy_error(
                lambda: run_cargo_deny_workspace(
                    cargo_deny_bin,
                    repo_root=syn_ws,
                    deny_toml_path=repo_root / "deny.toml",
                    manifest_rel="Cargo.toml",
                    workspace_label="root",
                    exceptions=[],
                    offline=True,
                    checks=("bans", "licenses", "sources"),
                ),
                "CARGO_DENY_",
                "cargo_deny_e2e_reject_gpl",
            )
            checks_run += 1

            # 19. End-to-end `cargo-deny --offline` accepts `syn-fixture@0.1.0` when paired with matching exception
            syn_deny = tmp_dir / "syn_exc_deny.toml"
            syn_deny.write_text(
                base_deny_txt.replace(
                    "exceptions = []",
                    'exceptions = [{ crate = "syn-fixture@0.1.0", allow = ["GPL-3.0-only"] }]',
                ),
                encoding="utf-8",
            )
            syn_exc_obj = PolicyException(
                exc_id="syn-fixture@0.1.0",
                kind="license",
                workspaces=("root",),
                allow_licenses=("GPL-3.0-only",),
                owner="@mutedloop",
                expires=datetime.date(2027, 1, 15),
                tracking_issue="#26",
                rationale="Synthetic end-to-end cargo-deny exception pass check.",
            )
            run_cargo_deny_workspace(
                cargo_deny_bin,
                repo_root=syn_ws,
                deny_toml_path=syn_deny,
                manifest_rel="Cargo.toml",
                workspace_label="root",
                exceptions=[syn_exc_obj],
                offline=True,
                checks=("bans", "licenses", "sources"),
            )
            checks_run += 1

    return checks_run


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit Clathrate root & fuzz lockfiles, SPDX licenses, advisories, exceptions, and C pins."
    )
    parser.add_argument(
        "--with-cargo-deny",
        action="store_true",
        help="Run pinned cargo-deny 0.22.3 advisory, ban, license, and source checks (bootstrapping into target/ if needed).",
    )
    parser.add_argument(
        "--cargo-deny-bin",
        type=Path,
        default=None,
        help="Explicit path to pinned cargo-deny 0.22.3 binary.",
    )
    parser.add_argument(
        "--cargo-deny-offline",
        action="store_true",
        help="Run cargo-deny in --offline mode.",
    )
    parser.add_argument(
        "--as-of",
        type=str,
        default=None,
        help="UTC reference date YYYY-MM-DD for exception expiry validation (defaults to current UTC date).",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Optional path (under target/) to write JSON audit summary.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run deterministic synthetic pass and failure regression fixtures.",
    )
    args = parser.parse_args(argv)

    repo_root = Path(__file__).resolve().parent.parent
    as_of = (
        datetime.date.fromisoformat(args.as_of)
        if args.as_of is not None
        else datetime.datetime.now(datetime.timezone.utc).date()
    )

    try:
        resolved_deny: Path | None = None
        if args.with_cargo_deny or args.cargo_deny_bin is not None:
            resolved_deny = ensure_pinned_cargo_deny(repo_root, args.cargo_deny_bin)

        if args.self_test:
            count = run_self_tests(repo_root, cargo_deny_bin=resolved_deny)
            print(
                f"dependency_policy_audit self-test passed: {count} positive/negative SPDX, "
                "exception-expiry, lockfile, leancrypto & cargo-deny regressions OK"
            )
            return 0

        summary = audit_repository(
            repo_root,
            as_of=as_of,
            with_cargo_deny=args.with_cargo_deny,
            cargo_deny_bin=resolved_deny,
            cargo_deny_offline=args.cargo_deny_offline,
        )
    except PolicyAuditError as exc:
        msg = str(exc)
        print(msg, file=sys.stderr)
        if os.environ.get("GITHUB_ACTIONS") == "true":
            first_line = msg.splitlines()[0] if msg else "Dependency policy check failed"
            print(f"::error title=Dependency & License Policy Failure::{first_line}")
            step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
            if step_summary:
                with Path(step_summary).open("a", encoding="utf-8") as fh:
                    fh.write("### Dependency & License Policy Failure\n\n```text\n" + msg + "\n```\n")
        return 1

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        with Path(step_summary).open("a", encoding="utf-8") as fh:
            fh.write(
                "### Dependency & License Policy Audit Passed\n\n"
                f"- **Root workspace (`Cargo.lock`)**: `{summary['root_packages']}` packages verified (`{summary['root_lock_sha256'][:16]}...`)\n"
                f"- **Isolated fuzz workspace (`fuzz/Cargo.lock`)**: `{summary['fuzz_packages']}` packages verified (`{summary['fuzz_lock_sha256'][:16]}...`)\n"
                f"- **Permitted SPDX set**: `{', '.join(summary['allowed_spdx_licenses'])}`\n"
                f"- **Active temporary exceptions**: `{summary['active_exceptions']}` (as of `{summary['as_of']}`)\n"
                f"- **Pinned `leancrypto` C provenance**: `{summary['leancrypto_commit'][:12]}` (`{summary['leancrypto_pinned_files']}` SHA-256-pinned files, `BSD-3-Clause`)\n"
                f"- **Live `cargo-deny` scan**: `{summary['cargo_deny_version'] or 'static-only'}`\n"
            )

    print(
        f"Verified dependency & license policy (root={summary['root_packages']} crates, "
        f"fuzz={summary['fuzz_packages']} crates, exceptions={summary['active_exceptions']}, "
        f"leancrypto={summary['leancrypto_pinned_files']} pinned C files, "
        f"cargo_deny={summary['cargo_deny_version'] or 'skipped'}) OK"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
