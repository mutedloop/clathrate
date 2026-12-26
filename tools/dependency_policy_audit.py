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
       digests + archive SHA-256 + commit) against `THIRD_PARTY_NOTICES.md` (`BSD-3-Clause` for the `89`
       repository-licensed files + `BSD-2-Clause` for `hash/src/hash.c` and `hash/src/hash_alg_status.c`),
       verifies per-file `SPDX-License-Identifier:` headers when extracted sources are present, and confirms
       runtime workspace crates (`clathrate-core`, `clathrate-sys`, `clathrate-ffi`) compile zero `leancrypto`
       C code.
  2. Live RustSec Advisory, Yanked, Ban & Source Scan (`--with-cargo-deny`):
     - Bootstraps and SHA-256-verifies both the pinned `EmbarkStudios/cargo-deny` `0.22.3` release archive and
       the cached executable on every run before invocation, renders workspace-isolated `deny.toml` configs so
       `root`-scoped exceptions never suppress `fuzz` findings (or vice versa), and validates complete JSONL
       diagnostics and per-check summary objects across both `Cargo.toml` and `fuzz/Cargo.toml`.
  3. Synthetic Pass & Failure Regression Suite (`--self-test`):
     - Exercises 27 deterministic positive and negative fixtures under `python3 -BOO` (30 when end-to-end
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


EXPECTED_ROOT_LOCK_SHA256 = "815da0ff3e49a52d676963ffc250356abc219f1189a4443f2c63beb9343d911e"
EXPECTED_FUZZ_LOCK_SHA256 = "e7aa1c4c5a7c390ac3c99029b9ec40c103c0eaf9d24a65536f1a686a2b7809a1"
CRATES_IO_SOURCE = "registry+https://github.com/rust-lang/crates.io-index"

EXPECTED_LEANCRYPTO_COMMIT = "ae226383c45583ce0718c584a3cba69340ac4aad"
EXPECTED_LEANCRYPTO_TARBALL_SHA256 = (
    "a311ef4dc7a3dc38312804f9b20b068b1cdf53981930ce75dc58299a5c489f8d"
)
EXPECTED_LEANCRYPTO_FILE_COUNT = 91
LEANCRYPTO_ELECTED_C_LICENSES: tuple[str, str] = ("BSD-2-Clause", "BSD-3-Clause")
EXPECTED_LEANCRYPTO_PER_FILE_SPDX: dict[str, str] = {
    "hash/src/hash.c": "GPL-2.0 OR BSD-2-Clause",
    "hash/src/hash_alg_status.c": "GPL-2.0 OR BSD-2-Clause",
}

PINNED_CARGO_DENY_VERSION = "0.22.3"
# Each entry pins (archive_name, archive_sha256, relative_executable_path, executable_sha256).
PINNED_CARGO_DENY_ARCHIVES: dict[tuple[str, str], tuple[str, str, str, str]] = {
    ("Linux", "x86_64"): (
        "cargo-deny-0.22.3-x86_64-unknown-linux-musl.tar.gz",
        "f035cdae94653ba549241b4ef9e442b35649e9f7f5c1ee462381571763a9ff8c",
        "cargo-deny-0.22.3-x86_64-unknown-linux-musl/cargo-deny",
        "5e7b8eeebfd444dad8e949ca7ba2148091fd56e5a7e6464dc59c76a2225f81ad",
    ),
    ("Linux", "aarch64"): (
        "cargo-deny-0.22.3-aarch64-unknown-linux-musl.tar.gz",
        "7058ed596d0c395c793f8b9da2a5f9c1701bcf80988bead0e3774b30fc15b68d",
        "cargo-deny-0.22.3-aarch64-unknown-linux-musl/cargo-deny",
        "58d00aa424861c45d4e772bf885ec44e6ce751230406eb92d1c40a9bd9192942",
    ),
    ("Darwin", "arm64"): (
        "cargo-deny-0.22.3-aarch64-apple-darwin.tar.gz",
        "be9bf38764d7b87998a27cd1897e507161bd6ac18fca12609cb292b6853ba4c9",
        "cargo-deny-0.22.3-aarch64-apple-darwin/cargo-deny",
        "fe2248c3380ef40b67839a65905134ca592d50d20976635fdd58f9629b191594",
    ),
    ("Windows", "AMD64"): (
        "cargo-deny-0.22.3-x86_64-pc-windows-msvc.tar.gz",
        "244ce1116e926a0c16dec32fffcaac92f6580c14768c8609c3be6861291d724c",
        "cargo-deny-0.22.3-x86_64-pc-windows-msvc/cargo-deny.exe",
        "634edbb3b40146edad493c73167f40d39f83635488282b2ee16ce122119b2552",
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
    if len(set(raw_allow)) != len(raw_allow):
        _fail(
            category="DUPLICATE_LICENSE_ALLOWLIST_ENTRY",
            workspace="repository",
            subject=deny_toml_path.name,
            detail=f"Duplicate SPDX identifier in [licenses].allow: {raw_allow!r}.",
            remediation="Deduplicate entries in deny.toml [licenses].allow.",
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

        if not isinstance(kind, str) or kind not in ("advisory", "yanked", "license"):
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
            if len(set(raw_al)) != len(raw_al):
                _fail(
                    category="DUPLICATE_LICENSE_ALLOWLIST_ENTRY",
                    workspace="repository",
                    subject=exc_id,
                    detail=f"Duplicate SPDX identifier in allow_licenses={raw_al!r}.",
                    remediation="Deduplicate `allow_licenses` in tools/dependency_exceptions.toml.",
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
        if d_key in deny_keys:
            _fail(
                category="DUPLICATE_DENY_EXCEPTION",
                workspace="repository",
                subject=d_key[1],
                detail=f"Duplicate [advisories].ignore entry for {d_key} in {deny_toml_path.name}.",
                remediation="Keep at most one [advisories].ignore rule per advisory or yanked crate@version.",
            )
        deny_keys[d_key] = ()

    for raw_lexc in lic_cfg.get("exceptions") or []:
        if (
            not isinstance(raw_lexc, dict)
            or not isinstance(raw_lexc.get("crate"), str)
            or not isinstance(raw_lexc.get("allow"), list)
            or not raw_lexc["allow"]
            or not all(isinstance(x, str) for x in raw_lexc["allow"])
        ):
            _fail(
                category="UNSTRUCTURED_DENY_LICENSE_EXCEPTION",
                workspace="repository",
                subject=deny_toml_path.name,
                detail=f"[licenses].exceptions entry {raw_lexc!r} must define `crate = 'name@X.Y.Z'` and non-empty `allow`.",
                remediation="Pin `crate = 'name@X.Y.Z'` in deny.toml and add a matching record in tools/dependency_exceptions.toml.",
            )
        if len(set(raw_lexc["allow"])) != len(raw_lexc["allow"]):
            _fail(
                category="DUPLICATE_LICENSE_ALLOWLIST_ENTRY",
                workspace="repository",
                subject=raw_lexc["crate"],
                detail=f"Duplicate SPDX identifier in deny.toml [licenses].exceptions allow={raw_lexc['allow']!r}.",
                remediation="Deduplicate `allow` in deny.toml [licenses].exceptions.",
            )
        d_key = ("license", raw_lexc["crate"])
        if d_key in deny_keys:
            _fail(
                category="DUPLICATE_DENY_EXCEPTION",
                workspace="repository",
                subject=d_key[1],
                detail=f"Duplicate [licenses].exceptions entry for {d_key} in {deny_toml_path.name}.",
                remediation="Keep at most one [licenses].exceptions rule per crate@version.",
            )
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


def verify_leancrypto_c_provenance(
    repo_root: Path,
    *,
    leancrypto_src_dir: Path | None = None,
) -> bool:
    """Verify pinned non-Cargo `smuellerdd/leancrypto` C sources, per-file SPDX headers, and BSD-2/3-Clause notices."""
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
    rel_path_set = set(rel_paths)
    if len(pairs) != EXPECTED_LEANCRYPTO_FILE_COUNT or len(rel_path_set) != EXPECTED_LEANCRYPTO_FILE_COUNT:
        _fail(
            category="LEANCRYPTO_FILE_DIGEST_COUNT_MISMATCH",
            workspace="fuzz",
            subject="fuzz/build.rs",
            detail=(
                f"Expected {EXPECTED_LEANCRYPTO_FILE_COUNT} unique SHA-256-pinned C/header/template files "
                f"in PINNED_SOURCE_DIGESTS, found {len(pairs)} ({len(rel_path_set)} unique)."
            ),
            remediation="Pin the exact transitive C/header closure in fuzz/build.rs by SHA-256.",
        )

    missing_dual_files = sorted(set(EXPECTED_LEANCRYPTO_PER_FILE_SPDX.keys()) - rel_path_set)
    if missing_dual_files:
        _fail(
            category="LEANCRYPTO_SPDX_MAP_DRIFT",
            workspace="fuzz",
            subject="fuzz/build.rs",
            detail=f"Expected dual-licensed file(s) {missing_dual_files} missing from PINNED_SOURCE_DIGESTS.",
            remediation="Reconcile EXPECTED_LEANCRYPTO_PER_FILE_SPDX and THIRD_PARTY_NOTICES.md with fuzz/build.rs.",
        )

    required_notice_fragments = (
        EXPECTED_LEANCRYPTO_COMMIT,
        "LICENSE.bsd",
        "Copyright (C) 2023 - 2026, Stephan Mueller",
        "3. The name of the author may not be used to endorse or promote",
        "hash/src/hash.c",
        "hash/src/hash_alg_status.c",
        "SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause",
        "BSD-2-Clause",
        "Copyright (C) 2022 - 2026, Stephan Mueller",
    )
    missing_fragments = [frag for frag in required_notice_fragments if frag not in notices_txt]
    if missing_fragments:
        _fail(
            category="THIRD_PARTY_NOTICES_DRIFT",
            workspace="repository",
            subject="THIRD_PARTY_NOTICES.md",
            detail=(
                "THIRD_PARTY_NOTICES.md is missing required leancrypto attribution/license text: "
                f"{missing_fragments!r}."
            ),
            remediation=(
                "Ensure THIRD_PARTY_NOTICES.md cites commit "
                f"{EXPECTED_LEANCRYPTO_COMMIT} and reproduces both elected BSD-3-Clause and BSD-2-Clause notices."
            ),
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

    resolved_src: Path | None = leancrypto_src_dir
    if resolved_src is None:
        env_src = os.environ.get("LEANCRYPTO_SRC_DIR")
        if env_src:
            resolved_src = Path(env_src)
            if not resolved_src.is_dir():
                _fail(
                    category="MISSING_LEANCRYPTO_SRC_DIR",
                    workspace="fuzz",
                    subject=env_src,
                    detail="LEANCRYPTO_SRC_DIR environment variable points to a non-existent directory.",
                    remediation="Point LEANCRYPTO_SRC_DIR to an extracted checkout of the pinned leancrypto commit.",
                )
        else:
            cached = repo_root / "target" / "leancrypto-cache" / f"leancrypto-{EXPECTED_LEANCRYPTO_COMMIT}"
            if cached.is_dir():
                resolved_src = cached

    if resolved_src is None:
        return False

    if not resolved_src.is_dir():
        _fail(
            category="MISSING_LEANCRYPTO_SRC_DIR",
            workspace="fuzz",
            subject=str(resolved_src),
            detail="Specified leancrypto source directory does not exist.",
            remediation="Provide a valid extracted leancrypto source directory.",
        )

    elected_set = set(LEANCRYPTO_ELECTED_C_LICENSES)
    observed_file_spdx: dict[str, str] = {}
    for rel_path, expected_sha in pairs:
        c_file = resolved_src / rel_path
        if not c_file.is_file():
            _fail(
                category="MISSING_LEANCRYPTO_PINNED_FILE",
                workspace="fuzz",
                subject=rel_path,
                detail=f"Pinned leancrypto file missing under {resolved_src}.",
                remediation="Re-extract the clean upstream leancrypto archive.",
            )
        raw_bytes = c_file.read_bytes()
        actual_sha = _sha256_bytes(raw_bytes)
        if actual_sha != expected_sha:
            _fail(
                category="LEANCRYPTO_FILE_SHA256_MISMATCH",
                workspace="fuzz",
                subject=rel_path,
                detail=f"SHA-256 mismatch for {rel_path}: expected {expected_sha}, got {actual_sha}.",
                remediation="Restore unmodified upstream leancrypto sources.",
            )
        text = raw_bytes.decode("utf-8", errors="strict")
        spdx_tags = [
            re.sub(r"\*+/\s*$", "", m.strip()).strip()
            for m in re.findall(r"SPDX-License-Identifier:\s*([^\r\n]+)", text)
        ]
        if spdx_tags:
            combined_expr = " AND ".join(f"({t})" if len(spdx_tags) > 1 else t for t in spdx_tags)
            try:
                permitted = evaluate_spdx_expression(combined_expr, elected_set)
            except ValueError as exc:
                _fail(
                    category="LEANCRYPTO_INVALID_FILE_SPDX",
                    workspace="fuzz",
                    subject=rel_path,
                    detail=f"Invalid SPDX header {combined_expr!r} in {rel_path}: {exc}",
                    remediation="Inspect upstream file license header before compiling in fuzz/.",
                )
            if not permitted:
                _fail(
                    category="LEANCRYPTO_DISALLOWED_FILE_SPDX",
                    workspace="fuzz",
                    subject=rel_path,
                    detail=(
                        f"File-level SPDX expression {combined_expr!r} in {rel_path} is not satisfied by "
                        f"elected permissive C licenses {sorted(elected_set)}."
                    ),
                    remediation="Do not stage copyleft-only C files; review license terms and update notices if permissive.",
                )
            observed_file_spdx[rel_path] = combined_expr

    if observed_file_spdx != EXPECTED_LEANCRYPTO_PER_FILE_SPDX:
        _fail(
            category="LEANCRYPTO_UNDECLARED_FILE_SPDX",
            workspace="fuzz",
            subject="fuzz/build.rs / THIRD_PARTY_NOTICES.md",
            detail=(
                f"Observed per-file SPDX headers {observed_file_spdx} differ from documented map "
                f"{EXPECTED_LEANCRYPTO_PER_FILE_SPDX}."
            ),
            remediation="Document all per-file SPDX headers in THIRD_PARTY_NOTICES.md and EXPECTED_LEANCRYPTO_PER_FILE_SPDX.",
        )

    return True


# ---------------------------------------------------------------------------
# Workspace-Isolated `deny.toml` Rendering, `cargo-deny` Integrity & JSONL Audit
# ---------------------------------------------------------------------------


def _format_toml_key(key: str) -> str:
    if re.fullmatch(r"[A-Za-z0-9_-]+", key):
        return key
    return json.dumps(key)


def _format_toml_value(val: object) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (int, float)):
        return str(val)
    if isinstance(val, str):
        return json.dumps(val)
    if isinstance(val, list):
        return "[" + ", ".join(_format_toml_value(item) for item in val) + "]"
    if isinstance(val, dict):
        inner = ", ".join(f"{_format_toml_key(str(k))} = {_format_toml_value(v)}" for k, v in val.items())
        return "{ " + inner + " }"
    raise TypeError(f"unsupported TOML value type: {type(val)!r}")


def _dump_toml(doc: dict[str, object]) -> str:
    lines: list[str] = []

    def _emit_table_no_assert(prefix: tuple[str, ...], tbl: dict[str, object]) -> None:
        scalars = [(k, v) for k, v in tbl.items() if not isinstance(v, dict)]
        subtables = [(k, v) for k, v in tbl.items() if isinstance(v, dict)]
        if prefix and (scalars or not subtables):
            hdr = ".".join(_format_toml_key(part) for part in prefix)
            lines.append(f"[{hdr}]")
        for k, v in scalars:
            lines.append(f"{_format_toml_key(str(k))} = {_format_toml_value(v)}")
        if scalars or (prefix and not subtables):
            lines.append("")
        for k, v in subtables:
            if not isinstance(v, dict):
                raise TypeError(f"expected dict subtable for {k!r}")
            _emit_table_no_assert((*prefix, str(k)), v)

    _emit_table_no_assert((), doc)
    return "\n".join(lines).rstrip() + "\n"


def render_workspace_deny_toml(
    deny_cfg: dict[str, object],
    exceptions: list[PolicyException],
    *,
    workspace_label: str,
) -> str:
    """Render an effective `deny.toml` containing ONLY exceptions scoped to `workspace_label`."""
    scoped_keys = {
        (exc.kind, exc.exc_id) for exc in exceptions if workspace_label in exc.workspaces
    }
    filtered: dict[str, object] = json.loads(json.dumps(deny_cfg))

    adv_section = filtered.get("advisories")
    if isinstance(adv_section, dict) and isinstance(adv_section.get("ignore"), list):
        kept_ignores = []
        for entry in adv_section["ignore"]:
            if isinstance(entry, dict):
                if "id" in entry and ("advisory", str(entry["id"])) in scoped_keys:
                    kept_ignores.append(entry)
                elif "crate" in entry and ("yanked", str(entry["crate"])) in scoped_keys:
                    kept_ignores.append(entry)
        adv_section["ignore"] = kept_ignores

    lic_section = filtered.get("licenses")
    if isinstance(lic_section, dict) and isinstance(lic_section.get("exceptions"), list):
        kept_lexc = []
        for entry in lic_section["exceptions"]:
            if isinstance(entry, dict) and ("license", str(entry.get("crate") or "")) in scoped_keys:
                kept_lexc.append(entry)
        lic_section["exceptions"] = kept_lexc

    rendered = _dump_toml(filtered)
    reparsed = tomllib.loads(rendered)
    if reparsed != filtered:
        _fail(
            category="EFFECTIVE_DENY_TOML_ROUNDTRIP_MISMATCH",
            workspace=workspace_label,
            subject="deny.toml",
            detail="Rendered workspace-isolated deny.toml did not round-trip identically through tomllib.",
            remediation="Inspect deny.toml structure and TOML serializer.",
        )
    return rendered


def ensure_pinned_cargo_deny(
    repo_root: Path,
    explicit_bin: Path | None = None,
    *,
    expected_explicit_sha256: str | None = None,
) -> Path:
    host_key = (platform.system(), platform.machine())
    cache_root = (repo_root / "target" / "cargo-deny-bin").resolve()

    if explicit_bin is not None:
        if not explicit_bin.is_file():
            _fail(
                category="MISSING_CARGO_DENY_BINARY",
                workspace="repository",
                subject=str(explicit_bin),
                detail="Specified --cargo-deny-bin path does not exist.",
                remediation="Pass a valid cargo-deny 0.22.3 binary path or use --with-cargo-deny.",
            )
        bin_path = explicit_bin
        req_sha = expected_explicit_sha256 or os.environ.get("CLATHRATE_CARGO_DENY_SHA256")
        if req_sha is None and bin_path.resolve().is_relative_to(cache_root) and host_key in PINNED_CARGO_DENY_ARCHIVES:
            req_sha = PINNED_CARGO_DENY_ARCHIVES[host_key][3]
        if req_sha is not None:
            actual_bin_sha = _sha256_file(bin_path)
            if actual_bin_sha != req_sha:
                _fail(
                    category="CARGO_DENY_BINARY_SHA256_MISMATCH",
                    workspace="repository",
                    subject=str(bin_path),
                    detail=f"Executable SHA-256 mismatch before invocation: expected {req_sha}, got {actual_bin_sha}.",
                    remediation="Remove tampered binary or provide the exact verified cargo-deny 0.22.3 executable.",
                )
    else:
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
        archive_name, expected_archive_sha256, rel_exe, expected_exe_sha256 = PINNED_CARGO_DENY_ARCHIVES[host_key]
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
            if actual_sha != expected_archive_sha256:
                _fail(
                    category="CARGO_DENY_SHA256_MISMATCH",
                    workspace="repository",
                    subject=archive_name,
                    detail=f"Archive SHA-256 mismatch: expected {expected_archive_sha256}, got {actual_sha}.",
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

        # Always verify cached executable SHA-256 BEFORE spawning `bin_path` (warm or cold cache).
        actual_exe_sha = _sha256_file(bin_path)
        if actual_exe_sha != expected_exe_sha256:
            _fail(
                category="CARGO_DENY_BINARY_SHA256_MISMATCH",
                workspace="repository",
                subject=str(bin_path),
                detail=(
                    f"Cached cargo-deny executable SHA-256 mismatch before execution: "
                    f"expected {expected_exe_sha256}, got {actual_exe_sha}."
                ),
                remediation=(
                    f"Delete corrupted/tampered {cache_dir} so cargo-deny {PINNED_CARGO_DENY_VERSION} is "
                    "re-fetched from its SHA-256-pinned release archive."
                ),
            )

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
    expected_checks: tuple[str, ...] = ("advisories", "bans", "licenses", "sources"),
) -> list[str]:
    """Strictly validate `cargo-deny --format json` JSONL output, log errors, and summary counts."""
    failures: list[str] = []
    summary_count = 0
    summary_fields: dict[str, object] | None = None

    for line_no, raw_ln in enumerate(raw_lines.splitlines(), 1):
        ln = raw_ln.strip()
        if not ln:
            continue
        try:
            obj = json.loads(ln)
        except json.JSONDecodeError as exc:
            failures.append(
                format_policy_failure(
                    category="CARGO_DENY_MALFORMED_OUTPUT",
                    workspace=workspace_label,
                    subject=f"line {line_no}",
                    detail=f"Non-JSON or truncated line in cargo-deny output ({exc}): {ln[:160]!r}",
                    remediation="Ensure cargo-deny 0.22.3 runs cleanly with `--format json` without output corruption.",
                )
            )
            continue

        if not isinstance(obj, dict):
            failures.append(
                format_policy_failure(
                    category="CARGO_DENY_MALFORMED_OUTPUT",
                    workspace=workspace_label,
                    subject=f"line {line_no}",
                    detail=f"Unexpected JSON record shape in cargo-deny output: {ln[:160]!r}",
                    remediation="Inspect cargo-deny JSON output schema.",
                )
            )
            continue

        rec_type = obj.get("type")
        if not isinstance(rec_type, str) or rec_type not in ("diagnostic", "summary", "log"):
            failures.append(
                format_policy_failure(
                    category="CARGO_DENY_MALFORMED_OUTPUT",
                    workspace=workspace_label,
                    subject=f"line {line_no}",
                    detail=f"Unexpected JSON record type in cargo-deny output: {ln[:160]!r}",
                    remediation="Inspect cargo-deny JSON output schema.",
                )
            )
            continue

        fields = obj.get("fields")
        if not isinstance(fields, dict):
            failures.append(
                format_policy_failure(
                    category="CARGO_DENY_MALFORMED_OUTPUT",
                    workspace=workspace_label,
                    subject=f"line {line_no}",
                    detail=f"Missing `fields` object on `{rec_type}` record: {ln[:160]!r}",
                    remediation="Inspect cargo-deny JSON output schema.",
                )
            )
            continue

        if rec_type == "log":
            raw_level = fields.get("level")
            raw_log_msg = fields.get("message")
            if (
                not isinstance(raw_level, str)
                or raw_level.upper() not in {"TRACE", "DEBUG", "INFO", "WARN", "ERROR"}
                or not isinstance(raw_log_msg, str)
                or not raw_log_msg.strip()
            ):
                failures.append(
                    format_policy_failure(
                        category="CARGO_DENY_MALFORMED_OUTPUT",
                        workspace=workspace_label,
                        subject=f"line {line_no}",
                        detail=f"Malformed `log` record in cargo-deny output (missing valid level/message): {ln[:160]!r}",
                        remediation="Inspect cargo-deny JSON log output schema.",
                    )
                )
                continue
            level = raw_level.upper()
            if level in {"ERROR", "WARN"}:
                failures.append(
                    format_policy_failure(
                        category="CARGO_DENY_LOG_ERROR",
                        workspace=workspace_label,
                        subject=f"cargo-deny ({level})",
                        detail=raw_log_msg,
                        remediation="Resolve cargo-deny configuration, advisory database fetch, or metadata error.",
                    )
                )
            continue

        if rec_type == "summary":
            summary_count += 1
            summary_fields = fields
            continue

        raw_severity = fields.get("severity")
        raw_code = fields.get("code")
        raw_message = fields.get("message")
        raw_labels = fields.get("labels", [])
        raw_notes = fields.get("notes", [])
        raw_advisory = fields.get("advisory")
        labels_valid = isinstance(raw_labels, list) and all(
            isinstance(lb, dict)
            and isinstance(lb.get("span"), str)
            and ("message" not in lb or isinstance(lb.get("message"), str))
            for lb in raw_labels
        )
        notes_valid = isinstance(raw_notes, list) and all(isinstance(n, str) for n in raw_notes)
        advisory_valid = raw_advisory is None or (
            isinstance(raw_advisory, dict)
            and ("id" not in raw_advisory or isinstance(raw_advisory.get("id"), str))
            and ("title" not in raw_advisory or isinstance(raw_advisory.get("title"), str))
            and (
                "url" not in raw_advisory
                or raw_advisory.get("url") is None
                or isinstance(raw_advisory.get("url"), str)
            )
        )
        if (
            not isinstance(raw_severity, str)
            or raw_severity not in ("error", "warning", "note", "help")
            or not isinstance(raw_code, str)
            or not raw_code.strip()
            or not isinstance(raw_message, str)
            or not raw_message.strip()
            or not labels_valid
            or not notes_valid
            or not advisory_valid
        ):
            failures.append(
                format_policy_failure(
                    category="CARGO_DENY_MALFORMED_OUTPUT",
                    workspace=workspace_label,
                    subject=f"line {line_no}",
                    detail=(
                        "Malformed `diagnostic` record in cargo-deny output "
                        "(expected valid severity, non-empty code/message, and well-typed labels/notes/advisory): "
                        f"{ln[:160]!r}"
                    ),
                    remediation="Inspect cargo-deny JSON diagnostic output schema.",
                )
            )
            continue

        severity = raw_severity
        code = raw_code
        message = raw_message
        labels = raw_labels
        spans = [lb["span"] for lb in labels if isinstance(lb, dict) and isinstance(lb.get("span"), str) and lb["span"]]
        subject = spans[0] if spans else workspace_label

        if code in {
            "advisory-not-detected",
            "yanked-not-detected",
            "unknown-advisory",
            "license-exception-not-encountered",
        }:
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

        if severity in ("error", "warning"):
            advisory = raw_advisory if isinstance(raw_advisory, dict) else {}
            adv_id = advisory.get("id")
            adv_url = advisory.get("url")
            adv_title = advisory.get("title")
            extra_notes = "; ".join(n for n in raw_notes[:3] if isinstance(n, str) and n)
            if isinstance(adv_id, str) and adv_id:
                subject = f"{subject} ({adv_id})"
                detail = f"{adv_title if isinstance(adv_title, str) and adv_title else message}"
                if isinstance(adv_url, str) and adv_url:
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

    if summary_count != 1 or summary_fields is None:
        if not failures:
            failures.append(
                format_policy_failure(
                    category="CARGO_DENY_MISSING_SUMMARY",
                    workspace=workspace_label,
                    subject="cargo-deny summary",
                    detail=f"Expected exactly 1 JSON summary record from cargo-deny, observed {summary_count}.",
                    remediation="Ensure cargo-deny completes all requested checks and emits its JSON summary record.",
                )
            )
        return failures

    for chk in expected_checks:
        chk_stats = summary_fields.get(chk)
        if not isinstance(chk_stats, dict):
            failures.append(
                format_policy_failure(
                    category="CARGO_DENY_MISSING_CHECK_SUMMARY",
                    workspace=workspace_label,
                    subject=chk,
                    detail=f"cargo-deny JSON summary omitted requested check {chk!r} (got keys {sorted(summary_fields.keys())}).",
                    remediation=f"Ensure `{chk}` is executed and reported by cargo-deny.",
                )
            )
            continue
        err_cnt = chk_stats.get("errors")
        warn_cnt = chk_stats.get("warnings")
        if type(err_cnt) is not int or err_cnt < 0 or type(warn_cnt) is not int or warn_cnt < 0:
            failures.append(
                format_policy_failure(
                    category="CARGO_DENY_MALFORMED_OUTPUT",
                    workspace=workspace_label,
                    subject=chk,
                    detail=f"Invalid error/warning counts in summary for {chk!r}: {chk_stats!r}.",
                    remediation="Inspect cargo-deny JSON summary output.",
                )
            )
            continue
        if (err_cnt > 0 or warn_cnt > 0) and not failures:
            failures.append(
                format_policy_failure(
                    category="CARGO_DENY_UNREPORTED_SUMMARY_FAILURE",
                    workspace=workspace_label,
                    subject=chk,
                    detail=f"cargo-deny summary reported errors={err_cnt}, warnings={warn_cnt} on {chk!r} without diagnostic records.",
                    remediation="Run cargo-deny directly to inspect unreported diagnostics.",
                )
            )

    return failures


def run_cargo_deny_workspace(
    cargo_deny_bin: Path,
    *,
    repo_root: Path,
    deny_cfg: dict[str, object],
    manifest_rel: str,
    workspace_label: str,
    exceptions: list[PolicyException],
    offline: bool = False,
    checks: tuple[str, ...] = ("advisories", "bans", "licenses", "sources"),
) -> dict[str, object]:
    effective_toml = render_workspace_deny_toml(
        deny_cfg,
        exceptions,
        workspace_label=workspace_label,
    )
    with tempfile.TemporaryDirectory() as tmp_cfg_dir:
        cfg_path = Path(tmp_cfg_dir) / f"deny-{workspace_label}.toml"
        cfg_path.write_text(effective_toml, encoding="utf-8")

        cmd = [
            str(cargo_deny_bin),
            "--locked",
            "--all-features",
            "--format",
            "json",
            "--config",
            str(cfg_path),
            "--manifest-path",
            str(repo_root / manifest_rel),
        ]
        if offline:
            cmd.append("--offline")
        cmd.extend(["check", "-A", "license-not-encountered", *checks])

        res = subprocess.run(cmd, cwd=repo_root, capture_output=True, text=True)

    combined = "\n".join(part for part in (res.stdout, res.stderr) if part)
    failures = parse_cargo_deny_json_lines(
        combined,
        workspace_label=workspace_label,
        expected_checks=checks,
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
    scoped_count = sum(1 for exc in exceptions if workspace_label in exc.workspaces)
    return {
        "workspace": workspace_label,
        "manifest": manifest_rel,
        "scoped_exceptions": scoped_count,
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
                remediation="Review dependency changes, update the post-S8 SBOM delta and lockfile pins, and preserve the frozen S8 report.",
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
    deny_cfg, allowed_licenses, exceptions = load_and_validate_policy(deny_toml, exceptions_toml, as_of=as_of)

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

    leancrypto_tree_verified = verify_leancrypto_c_provenance(repo_root)

    cargo_deny_summary: list[dict[str, object]] = []
    if with_cargo_deny or cargo_deny_bin is not None:
        resolved_bin = ensure_pinned_cargo_deny(repo_root, cargo_deny_bin)
        cargo_deny_summary.append(
            run_cargo_deny_workspace(
                resolved_bin,
                repo_root=repo_root,
                deny_cfg=deny_cfg,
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
                deny_cfg=deny_cfg,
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
        "leancrypto_elected_licenses": list(LEANCRYPTO_ELECTED_C_LICENSES),
        "leancrypto_source_tree_verified": leancrypto_tree_verified,
        "cargo_deny_checked": bool(cargo_deny_summary),
        "cargo_deny_version": PINNED_CARGO_DENY_VERSION if cargo_deny_summary else None,
    }


# ---------------------------------------------------------------------------
# Synthetic Pass & Failure Self-Test Suite (`python3 -BOO`)
# ---------------------------------------------------------------------------

SYNTHETIC_FIXTURE_DATE = datetime.date(2026, 12, 22)

SYNTHETIC_CLEAN_DENY_TOML = """\
[graph]
all-features = true

[output]
feature-depth = 1

[advisories]
db-urls = ["https://github.com/rustsec/advisory-db"]
unmaintained = "all"
unsound = "all"
yanked = "deny"
ignore = []

[licenses]
version = 2
allow = ["Apache-2.0", "MIT", "Unicode-3.0", "NCSA"]
confidence-threshold = 0.8
exceptions = []

[licenses.private]
ignore = false

[bans]
multiple-versions = "allow"
wildcards = "deny"
allow-wildcard-paths = true
deny = []
skip = []

[sources]
unknown-registry = "deny"
unknown-git = "deny"
allow-registry = ["https://github.com/rust-lang/crates.io-index"]
allow-git = []
"""


def _synthetic_summary_json(
    checks: tuple[str, ...] = ("advisories", "bans", "licenses", "sources"),
    *,
    errors: int = 0,
    warnings: int = 0,
) -> str:
    return json.dumps(
        {
            "type": "summary",
            "fields": {
                chk: {"errors": errors, "helps": 0, "notes": 0, "warnings": warnings}
                for chk in checks
            },
        }
    )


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


def run_self_tests(
    repo_root: Path,
    *,
    as_of: datetime.date | None = None,
    cargo_deny_bin: Path | None = None,
    _nesting_depth: int = 0,
) -> int:
    live_date = as_of or datetime.datetime.now(datetime.timezone.utc).date()
    syn_date = SYNTHETIC_FIXTURE_DATE
    checks_run = 0

    # 1. Live repository static policy, SPDX, lockfile & leancrypto C provenance pass at real `live_date`
    summary = audit_repository(repo_root, as_of=live_date, with_cargo_deny=False)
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
        "GPL-2.0 OR BSD-2-Clause",
    ):
        if not evaluate_spdx_expression(good_expr, base_allow | {"BSD-2-Clause"}):
            raise RuntimeError(f"expected SPDX expression {good_expr!r} to be accepted")
    for bad_expr in (
        "GPL-3.0-only",
        "GPL-2.0",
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

        def _write_pair(deny_text: str, exc_body: str) -> tuple[Path, Path]:
            d_p = tmp_dir / "deny.toml"
            e_p = tmp_dir / "dependency_exceptions.toml"
            d_p.write_text(deny_text, encoding="utf-8")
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
        valid_deny = SYNTHETIC_CLEAN_DENY_TOML.replace(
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
        parsed_deny_cfg, allow_set, parsed_excs = load_and_validate_policy(d_path, e_path, as_of=syn_date)
        verify_packages_spdx(
            [{"name": "synthetic-mpl", "version": "1.2.0", "license": "MPL-2.0"}],
            workspace_label="root",
            allowed_licenses=allow_set,
            exceptions=parsed_excs,
        )
        checks_run += 1

        # 6. Workspace-isolated effective deny.toml includes root-only exceptions in `root` and omits them in `fuzz`
        adv_deny_cfg = tomllib.loads(
            valid_deny.replace(
                "ignore = []",
                'ignore = [{ id = "RUSTSEC-2026-0042", reason = "owner=@mutedloop | expires=2027-02-01 | issue=#26" }]',
            )
        )
        root_only_adv = PolicyException(
            exc_id="RUSTSEC-2026-0042",
            kind="advisory",
            workspaces=("root",),
            allow_licenses=(),
            owner="@mutedloop",
            expires=datetime.date(2027, 2, 1),
            tracking_issue="#26",
            rationale="Root-only synthetic advisory exception isolation check.",
        )
        combined_excs = [*parsed_excs, root_only_adv]
        eff_root = tomllib.loads(render_workspace_deny_toml(adv_deny_cfg, combined_excs, workspace_label="root"))
        eff_fuzz = tomllib.loads(render_workspace_deny_toml(adv_deny_cfg, combined_excs, workspace_label="fuzz"))
        if (
            len(eff_root["advisories"]["ignore"]) != 1
            or len(eff_root["licenses"]["exceptions"]) != 1
            or eff_fuzz["advisories"]["ignore"] != []
            or eff_fuzz["licenses"]["exceptions"] != []
        ):
            raise RuntimeError(f"workspace isolation filter failed: root={eff_root!r}, fuzz={eff_fuzz!r}")
        checks_run += 1

        # 7. Duplicate exception entries in `deny.toml` fail closed (`DUPLICATE_DENY_EXCEPTION`)
        dup_ignore_deny = SYNTHETIC_CLEAN_DENY_TOML.replace(
            "ignore = []",
            'ignore = ['
            '{ id = "RUSTSEC-2026-0042", reason = "first" }, '
            '{ id = "RUSTSEC-2026-0042", reason = "duplicate" }'
            "]",
        )
        dup_exc_ledger = (
            "schema_version = 1\n"
            "max_expiry_days = 90\n"
            "[[exceptions]]\n"
            'id = "RUSTSEC-2026-0042"\n'
            'kind = "advisory"\n'
            'workspaces = ["root"]\n'
            'owner = "@mutedloop"\n'
            'expires = "2027-02-01"\n'
            'tracking_issue = "#26"\n'
            'rationale = "Duplicate deny.toml ignore detection check."\n'
        )
        d_dup, e_dup = _write_pair(dup_ignore_deny, dup_exc_ledger)
        _expect_policy_error(
            lambda: load_and_validate_policy(d_dup, e_dup, as_of=syn_date),
            "DUPLICATE_DENY_EXCEPTION",
            "reject_duplicate_deny_ignore",
        )
        checks_run += 1

        # 8. Expired exception (`as_of > expires`) fails closed with EXPIRED_EXCEPTION
        _expect_policy_error(
            lambda: load_and_validate_policy(d_path, e_path, as_of=datetime.date(2027, 2, 2)),
            "EXPIRED_EXCEPTION",
            "reject_expired_exception",
        )
        checks_run += 1

        # 9. Excessive expiry horizon (`> 90 days`) fails closed
        far_exc = valid_exc.replace('expires = "2027-02-01"', 'expires = "2027-06-01"')
        _, e_far = _write_pair(valid_deny, far_exc)
        _expect_policy_error(
            lambda: load_and_validate_policy(d_path, e_far, as_of=syn_date),
            "EXCESSIVE_EXCEPTION_EXPIRY",
            "reject_excessive_horizon",
        )
        checks_run += 1

        # 10. Missing/invalid `@owner` fails closed
        bad_owner_exc = valid_exc.replace('owner = "@mutedloop"', 'owner = "unassigned"')
        _, e_owner = _write_pair(valid_deny, bad_owner_exc)
        _expect_policy_error(
            lambda: load_and_validate_policy(d_path, e_owner, as_of=syn_date),
            "INVALID_EXCEPTION_OWNER",
            "reject_missing_owner_at_prefix",
        )
        checks_run += 1

        # 11. Insufficient rationale fails closed
        short_rat_exc = valid_exc.replace(
            'rationale = "Temporary synthetic MPL-2.0 fixture while migration PR is prepared."',
            'rationale = "too short"',
        )
        _, e_rat = _write_pair(valid_deny, short_rat_exc)
        _expect_policy_error(
            lambda: load_and_validate_policy(d_path, e_rat, as_of=syn_date),
            "INSUFFICIENT_EXCEPTION_RATIONALE",
            "reject_short_rationale",
        )
        checks_run += 1

        # 12. Unrecorded ignore in `deny.toml` (missing from `dependency_exceptions.toml`) fails closed
        unrecorded_deny = SYNTHETIC_CLEAN_DENY_TOML.replace(
            "ignore = []",
            'ignore = [{ id = "RUSTSEC-2026-0001", reason = "owner=@mutedloop | expires=2027-01-15" }]',
        )
        d_unrec, e_empty = _write_pair(
            unrecorded_deny,
            "schema_version = 1\nmax_expiry_days = 90\nexceptions = []\n",
        )
        _expect_policy_error(
            lambda: load_and_validate_policy(d_unrec, e_empty, as_of=syn_date),
            "UNRECORDED_DENY_EXCEPTION",
            "reject_unrecorded_deny_ignore",
        )
        checks_run += 1

        # 13. Orphan record in `dependency_exceptions.toml` (missing from `deny.toml`) fails closed
        d_clean, e_orphan = _write_pair(SYNTHETIC_CLEAN_DENY_TOML, valid_exc)
        _expect_policy_error(
            lambda: load_and_validate_policy(d_clean, e_orphan, as_of=syn_date),
            "ORPHAN_EXCEPTION_RECORD",
            "reject_orphan_ledger_exception",
        )
        checks_run += 1

        # 14. Stale workspace license exception (crate not in workspace graph) fails closed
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

        # 15. Untrusted git source in synthetic Cargo.lock fails closed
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

        # 16. Synthetic `cargo-deny --format json` RustSec advisory diagnostic formats actionable report
        synthetic_adv_json = (
            json.dumps(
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
            + "\n"
            + _synthetic_summary_json(errors=1)
        )
        adv_failures = parse_cargo_deny_json_lines(
            synthetic_adv_json,
            workspace_label="fuzz",
        )
        if (
            len(adv_failures) != 1
            or "RUSTSEC-2026-9999" not in adv_failures[0]
            or "Workspace  : fuzz" not in adv_failures[0]
            or "Remediation:" not in adv_failures[0]
        ):
            raise RuntimeError(f"unexpected formatted advisory failure: {adv_failures!r}")
        checks_run += 1

        # 17. Unmatched yanked/advisory/license exception diagnostic in targeted workspace fails closed
        unmatched_yank_json = (
            json.dumps(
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
            + "\n"
            + _synthetic_summary_json(warnings=1)
        )
        fuzz_f = parse_cargo_deny_json_lines(unmatched_yank_json, workspace_label="fuzz")
        if len(fuzz_f) != 1 or "STALE_OR_UNMATCHED_EXCEPTION" not in fuzz_f[0]:
            raise RuntimeError(f"unexpected unmatched exception behavior: {fuzz_f!r}")
        checks_run += 1

        # 18. Empty output, truncated/non-JSON output, log ERROR, and omitted check summary all fail closed
        empty_f = parse_cargo_deny_json_lines("", workspace_label="root")
        trunc_f = parse_cargo_deny_json_lines("not-json-at-all\n" + _synthetic_summary_json(), workspace_label="root")
        log_err_f = parse_cargo_deny_json_lines(
            json.dumps({"type": "log", "fields": {"level": "ERROR", "message": "advisory db failure"}}),
            workspace_label="root",
        )
        partial_sum_f = parse_cargo_deny_json_lines(
            _synthetic_summary_json(checks=("bans", "licenses")),
            workspace_label="root",
            expected_checks=("advisories", "bans", "licenses", "sources"),
        )
        if (
            not any("CARGO_DENY_MISSING_SUMMARY" in x for x in empty_f)
            or not any("CARGO_DENY_MALFORMED_OUTPUT" in x for x in trunc_f)
            or not any("CARGO_DENY_LOG_ERROR" in x for x in log_err_f)
            or not any("CARGO_DENY_MISSING_CHECK_SUMMARY" in x for x in partial_sum_f)
        ):
            raise RuntimeError(
                f"JSONL completeness guardrails failed: empty={empty_f!r}, trunc={trunc_f!r}, "
                f"log={log_err_f!r}, partial={partial_sum_f!r}"
            )
        checks_run += 1

        # 18b. Incomplete/unhashable `type`, `diagnostic`, and `log` objects fail closed even with a clean summary
        for malformed_rec in (
            {"type": [], "fields": {}},
            {"type": {}, "fields": {}},
            {"type": "diagnostic", "fields": {}},
            {"type": "log", "fields": {}},
            {"type": "log", "fields": {"level": "INFO", "message": "   "}},
            {"type": "diagnostic", "fields": {"severity": "bogus", "code": "test", "message": "test"}},
            {"type": "diagnostic", "fields": {"severity": "error", "code": "", "message": "missing code"}},
            {"type": "diagnostic", "fields": {"severity": "note", "code": "test", "message": "ok", "labels": [42]}},
            {"type": "diagnostic", "fields": {"severity": "note", "code": "test", "message": "ok", "labels": [{}]}},
            {
                "type": "diagnostic",
                "fields": {
                    "severity": "note",
                    "code": "test",
                    "message": "ok",
                    "labels": [{"span": "crate", "message": 99}],
                },
            },
            {"type": "diagnostic", "fields": {"severity": "error", "code": "test", "message": "ok", "notes": [42]}},
            {"type": "diagnostic", "fields": {"severity": "error", "code": "test", "message": "ok", "advisory": 42}},
        ):
            rec_failures = parse_cargo_deny_json_lines(
                json.dumps(malformed_rec) + "\n" + _synthetic_summary_json(),
                workspace_label="root",
            )
            if not any("CARGO_DENY_MALFORMED_OUTPUT" in x for x in rec_failures):
                raise RuntimeError(f"expected CARGO_DENY_MALFORMED_OUTPUT for {malformed_rec!r}, got {rec_failures!r}")
        checks_run += 1

        # 19. Tampered cached `cargo-deny` executable is rejected by SHA-256 BEFORE execution
        host_key = (platform.system(), platform.machine())
        if host_key in PINNED_CARGO_DENY_ARCHIVES:
            _, _, rel_exe, _ = PINNED_CARGO_DENY_ARCHIVES[host_key]
            tampered_repo = tmp_dir / "tampered_bin_repo"
            fake_bin = tampered_repo / "target" / "cargo-deny-bin" / PINNED_CARGO_DENY_VERSION / rel_exe
            fake_bin.parent.mkdir(parents=True, exist_ok=True)
            sentinel = tmp_dir / "tampered_executed_sentinel"
            fake_bin.write_text(
                f"#!/bin/sh\ntouch {str(sentinel)!r}\necho 'cargo-deny {PINNED_CARGO_DENY_VERSION}'\n",
                encoding="utf-8",
            )
            fake_bin.chmod(0o755)
            _expect_policy_error(
                lambda: ensure_pinned_cargo_deny(tampered_repo),
                "CARGO_DENY_BINARY_SHA256_MISMATCH",
                "reject_tampered_cached_cargo_deny_before_exec",
            )
            if sentinel.exists():
                raise RuntimeError("tampered cached cargo-deny binary was executed before SHA-256 verification!")
        else:
            fake_explicit = tmp_dir / "fake_explicit_cargo_deny"
            fake_explicit.write_bytes(b"corrupted-binary")
            _expect_policy_error(
                lambda: ensure_pinned_cargo_deny(
                    tmp_dir,
                    fake_explicit,
                    expected_explicit_sha256="0" * 64,
                ),
                "CARGO_DENY_BINARY_SHA256_MISMATCH",
                "reject_tampered_explicit_cargo_deny_before_exec",
            )
        checks_run += 1

        # 20. `leancrypto` C notice drift (`BSD-2-Clause` / commit missing) fails closed
        fake_repo = tmp_dir / "fake_repo"
        (fake_repo / "fuzz").mkdir(parents=True)
        for cname in ("clathrate-core", "clathrate-sys", "clathrate-ffi"):
            (fake_repo / cname).mkdir(parents=True)
            shutil.copy2(repo_root / cname / "Cargo.toml", fake_repo / cname / "Cargo.toml")
        shutil.copy2(repo_root / "fuzz/build.rs", fake_repo / "fuzz/build.rs")
        (fake_repo / "THIRD_PARTY_NOTICES.md").write_text(
            (repo_root / "THIRD_PARTY_NOTICES.md")
            .read_text(encoding="utf-8")
            .replace("BSD-2-Clause", "REMOVED-CLAUSE"),
            encoding="utf-8",
        )
        _expect_policy_error(
            lambda: verify_leancrypto_c_provenance(fake_repo),
            "THIRD_PARTY_NOTICES_DRIFT",
            "reject_leancrypto_bsd2_notice_drift",
        )
        checks_run += 1

        # 21 & 22. Extracted `leancrypto` C source tree per-file SPDX verification (clean pass + copyleft/undeclared fail)
        syn_lc_repo = tmp_dir / "syn_lc_repo"
        (syn_lc_repo / "fuzz").mkdir(parents=True)
        for cname in ("clathrate-core", "clathrate-sys", "clathrate-ffi"):
            (syn_lc_repo / cname).mkdir(parents=True)
            shutil.copy2(repo_root / cname / "Cargo.toml", syn_lc_repo / cname / "Cargo.toml")
        shutil.copy2(repo_root / "THIRD_PARTY_NOTICES.md", syn_lc_repo / "THIRD_PARTY_NOTICES.md")

        syn_lc_src = tmp_dir / "syn_lc_src"
        orig_pairs = re.findall(
            r'\(\s*"([^"]+)"\s*,\s*"([0-9a-f]{64})"\s*,?\s*\)',
            (repo_root / "fuzz/build.rs").read_text(encoding="utf-8"),
        )
        rewritten_entries: list[str] = []
        for rel_p, _ in orig_pairs:
            fp = syn_lc_src / rel_p
            fp.parent.mkdir(parents=True, exist_ok=True)
            if rel_p in EXPECTED_LEANCRYPTO_PER_FILE_SPDX:
                content = f"// SPDX-License-Identifier: {EXPECTED_LEANCRYPTO_PER_FILE_SPDX[rel_p]}\n/* {rel_p} */\n"
            else:
                content = f"/* {rel_p} */\n"
            raw_b = content.encode("utf-8")
            fp.write_bytes(raw_b)
            rewritten_entries.append(f'    ("{rel_p}", "{_sha256_bytes(raw_b)}"),')

        def _write_syn_build_rs(entries: list[str]) -> None:
            (syn_lc_repo / "fuzz/build.rs").write_text(
                f'const LEANCRYPTO_COMMIT: &str = "{EXPECTED_LEANCRYPTO_COMMIT}";\n'
                f'const LEANCRYPTO_TARBALL_SHA256: &str = "{EXPECTED_LEANCRYPTO_TARBALL_SHA256}";\n'
                "const PINNED_SOURCE_DIGESTS: &[(&str, &str)] = &[\n"
                + "\n".join(entries)
                + "\n];\n",
                encoding="utf-8",
            )

        _write_syn_build_rs(rewritten_entries)
        if not verify_leancrypto_c_provenance(syn_lc_repo, leancrypto_src_dir=syn_lc_src):
            raise RuntimeError("expected verify_leancrypto_c_provenance to verify synthetic C tree")
        checks_run += 1

        # Mutate `hash/src/hash.c` to copyleft-only `GPL-2.0-only` (updating its hash so SPDX check triggers)
        gpl_only_bytes = b"// SPDX-License-Identifier: GPL-2.0-only\n"
        (syn_lc_src / "hash/src/hash.c").write_bytes(gpl_only_bytes)
        gpl_entries = [
            f'    ("hash/src/hash.c", "{_sha256_bytes(gpl_only_bytes)}"),'
            if '"hash/src/hash.c"' in ln
            else ln
            for ln in rewritten_entries
        ]
        _write_syn_build_rs(gpl_entries)
        _expect_policy_error(
            lambda: verify_leancrypto_c_provenance(syn_lc_repo, leancrypto_src_dir=syn_lc_src),
            "LEANCRYPTO_DISALLOWED_FILE_SPDX",
            "reject_leancrypto_copyleft_only_file",
        )
        checks_run += 1

        # Restore `hash/src/hash.c` and add an undeclared permissive SPDX header on `drng/src/xdrbg.c`
        orig_hash_c = f"// SPDX-License-Identifier: {EXPECTED_LEANCRYPTO_PER_FILE_SPDX['hash/src/hash.c']}\n/* hash/src/hash.c */\n".encode(
            "utf-8"
        )
        (syn_lc_src / "hash/src/hash.c").write_bytes(orig_hash_c)
        undeclared_xdrbg = b"// SPDX-License-Identifier: BSD-2-Clause\n/* drng/src/xdrbg.c */\n"
        (syn_lc_src / "drng/src/xdrbg.c").write_bytes(undeclared_xdrbg)
        undeclared_entries = [
            f'    ("drng/src/xdrbg.c", "{_sha256_bytes(undeclared_xdrbg)}"),'
            if '"drng/src/xdrbg.c"' in ln
            else ln
            for ln in rewritten_entries
        ]
        _write_syn_build_rs(undeclared_entries)
        _expect_policy_error(
            lambda: verify_leancrypto_c_provenance(syn_lc_repo, leancrypto_src_dir=syn_lc_src),
            "LEANCRYPTO_UNDECLARED_FILE_SPDX",
            "reject_leancrypto_undeclared_file_spdx",
        )
        checks_run += 1

        # Disposable repository copy: lockfile mutation rejected AND active valid exceptions pass full `run_self_tests`
        # Executed at `_nesting_depth <= 1` so nested runs on active-exception and future-dated checkouts also exercise
        # `reject_lockfile_mutation` (`as_of=live_date`) and clean-template (`SYNTHETIC_CLEAN_DENY_TOML`) construction.
        if _nesting_depth <= 1:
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
                    as_of=live_date,
                    with_cargo_deny=False,
                    mid_audit_hook=_touch_lockfile,
                ),
                "LOCKFILE_MODIFIED_DURING_CHECK",
                "reject_lockfile_mutation",
            )
            checks_run += 1

            shutil.copy2(repo_root / "Cargo.lock", mut_repo / "Cargo.lock")

            # Verify a root-only active exception passes both `audit_repository` and `run_self_tests` at `live_date`
            # (constructed from SYNTHETIC_CLEAN_DENY_TOML so any pre-existing exception on `repo_root` cannot collide).
            active_exp = (live_date + datetime.timedelta(days=30)).isoformat()
            (mut_repo / "deny.toml").write_text(
                SYNTHETIC_CLEAN_DENY_TOML.replace('"Unicode-3.0", ', "").replace(
                    "exceptions = []",
                    'exceptions = [{ crate = "unicode-ident@1.0.27", allow = ["Unicode-3.0"] }]',
                ),
                encoding="utf-8",
            )
            (mut_repo / "tools/dependency_exceptions.toml").write_text(
                "schema_version = 1\n"
                "max_expiry_days = 90\n"
                "[[exceptions]]\n"
                'id = "unicode-ident@1.0.27"\n'
                'kind = "license"\n'
                'workspaces = ["root"]\n'
                'allow_licenses = ["Unicode-3.0"]\n'
                'owner = "@mutedloop"\n'
                f'expires = "{active_exp}"\n'
                'tracking_issue = "#26"\n'
                'rationale = "Verify root-scoped repository exceptions pass audit_repository and run_self_tests."\n',
                encoding="utf-8",
            )
            active_sum = audit_repository(mut_repo, as_of=live_date, with_cargo_deny=False)
            if active_sum["active_exceptions"] != 1:
                raise RuntimeError(f"expected 1 active root exception in disposable repo, got {active_sum!r}")
            if _nesting_depth == 0:
                nested_count = run_self_tests(
                    mut_repo,
                    as_of=live_date,
                    cargo_deny_bin=None,
                    _nesting_depth=1,
                )
                if nested_count != 27:
                    raise RuntimeError(
                        f"expected 27 static checks in nested root-exception run_self_tests, got {nested_count}"
                    )
            checks_run += 1

            # Verify a fuzz-only active exception at a future calendar date (`2027-04-01`, `expires = 2027-04-15`)
            # also passes both `audit_repository` and `run_self_tests` with zero fixed-date coupling.
            future_date = datetime.date(2027, 4, 1)
            (mut_repo / "deny.toml").write_text(
                SYNTHETIC_CLEAN_DENY_TOML.replace(', "NCSA"', "").replace(
                    "exceptions = []",
                    'exceptions = [{ crate = "libfuzzer-sys@0.4.13", allow = ["NCSA"] }]',
                ),
                encoding="utf-8",
            )
            (mut_repo / "tools/dependency_exceptions.toml").write_text(
                "schema_version = 1\n"
                "max_expiry_days = 90\n"
                "[[exceptions]]\n"
                'id = "libfuzzer-sys@0.4.13"\n'
                'kind = "license"\n'
                'workspaces = ["fuzz"]\n'
                'allow_licenses = ["NCSA"]\n'
                'owner = "@mutedloop"\n'
                'expires = "2027-04-15"\n'
                'tracking_issue = "#26"\n'
                'rationale = "Verify fuzz-scoped future-dated exceptions pass audit_repository and run_self_tests."\n',
                encoding="utf-8",
            )
            fuzz_sum = audit_repository(mut_repo, as_of=future_date, with_cargo_deny=False)
            if fuzz_sum["active_exceptions"] != 1:
                raise RuntimeError(f"expected 1 active fuzz exception in disposable repo, got {fuzz_sum!r}")
            if _nesting_depth == 0:
                nested_fuzz_count = run_self_tests(
                    mut_repo,
                    as_of=future_date,
                    cargo_deny_bin=None,
                    _nesting_depth=1,
                )
                if nested_fuzz_count != 27:
                    raise RuntimeError(
                        f"expected 27 static checks in nested fuzz-exception run_self_tests, got {nested_fuzz_count}"
                    )
            checks_run += 1

        # Optional 25, 26 & 27: End-to-end `cargo-deny --offline` synthetic Cargo fixture pass, fail & workspace isolation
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
            clean_cfg_dict = tomllib.loads(SYNTHETIC_CLEAN_DENY_TOML)
            # 25. End-to-end `cargo-deny --offline` rejects GPL-3.0-only crate without exception
            _expect_policy_error(
                lambda: run_cargo_deny_workspace(
                    cargo_deny_bin,
                    repo_root=syn_ws,
                    deny_cfg=clean_cfg_dict,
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

            # 26. End-to-end `cargo-deny --offline` accepts `syn-fixture@0.1.0` in `root` with `workspaces = ["root"]`
            syn_exc_cfg = tomllib.loads(
                SYNTHETIC_CLEAN_DENY_TOML.replace(
                    "exceptions = []",
                    'exceptions = [{ crate = "syn-fixture@0.1.0", allow = ["GPL-3.0-only"] }]',
                )
            )
            syn_exc_obj = PolicyException(
                exc_id="syn-fixture@0.1.0",
                kind="license",
                workspaces=("root",),
                allow_licenses=("GPL-3.0-only",),
                owner="@mutedloop",
                expires=datetime.date(2027, 1, 15),
                tracking_issue="#26",
                rationale="Synthetic end-to-end cargo-deny workspace-isolated exception check.",
            )
            run_cargo_deny_workspace(
                cargo_deny_bin,
                repo_root=syn_ws,
                deny_cfg=syn_exc_cfg,
                manifest_rel="Cargo.toml",
                workspace_label="root",
                exceptions=[syn_exc_obj],
                offline=True,
                checks=("bans", "licenses", "sources"),
            )
            checks_run += 1

            # 27. End-to-end workspace isolation: the exact same `workspaces = ["root"]` exception does NOT suppress `fuzz`!
            _expect_policy_error(
                lambda: run_cargo_deny_workspace(
                    cargo_deny_bin,
                    repo_root=syn_ws,
                    deny_cfg=syn_exc_cfg,
                    manifest_rel="Cargo.toml",
                    workspace_label="fuzz",
                    exceptions=[syn_exc_obj],
                    offline=True,
                    checks=("bans", "licenses", "sources"),
                ),
                "CARGO_DENY_",
                "cargo_deny_e2e_root_exception_rejected_in_fuzz",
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
            count = run_self_tests(repo_root, as_of=as_of, cargo_deny_bin=resolved_deny)
            print(
                f"dependency_policy_audit self-test passed: {count} positive/negative SPDX, "
                "workspace-isolation, exception-expiry, lockfile, leancrypto & cargo-deny regressions OK"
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
        elected_c = ", ".join(summary["leancrypto_elected_licenses"])
        with Path(step_summary).open("a", encoding="utf-8") as fh:
            fh.write(
                "### Dependency & License Policy Audit Passed\n\n"
                f"- **Root workspace (`Cargo.lock`)**: `{summary['root_packages']}` packages verified (`{summary['root_lock_sha256'][:16]}...`)\n"
                f"- **Isolated fuzz workspace (`fuzz/Cargo.lock`)**: `{summary['fuzz_packages']}` packages verified (`{summary['fuzz_lock_sha256'][:16]}...`)\n"
                f"- **Permitted SPDX set**: `{', '.join(summary['allowed_spdx_licenses'])}`\n"
                f"- **Active temporary exceptions**: `{summary['active_exceptions']}` (as of `{summary['as_of']}`)\n"
                f"- **Pinned `leancrypto` C provenance**: `{summary['leancrypto_commit'][:12]}` (`{summary['leancrypto_pinned_files']}` SHA-256-pinned files; elected `{elected_c}`)\n"
                f"- **Live `cargo-deny` scan**: `{summary['cargo_deny_version'] or 'static-only'}`\n"
            )

    print(
        f"Verified dependency & license policy (root={summary['root_packages']} crates, "
        f"fuzz={summary['fuzz_packages']} crates, exceptions={summary['active_exceptions']}, "
        f"leancrypto={summary['leancrypto_pinned_files']} pinned C files [{'/'.join(summary['leancrypto_elected_licenses'])}], "
        f"cargo_deny={summary['cargo_deny_version'] or 'skipped'}) OK"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
