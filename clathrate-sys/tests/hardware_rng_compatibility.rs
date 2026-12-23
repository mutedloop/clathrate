// SPDX-FileCopyrightText: 2026 mutedloop
// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

//! Opt-in native `RDSEED` (`x86`/`x86_64`) and `FEAT_RNG` / `RNDRRS` (`aarch64`) hardware
//! compatibility test suite (`#24` / `ENT-03` / `RB-04`).
//!
//! Scope boundary:
//! - Exercises functional CPU capability detection, bounded hardware reads, transient reseed
//!   underflow handling, destination-buffer zeroization on error, unaligned-tail preservation on
//!   partial aligned reads, `MonitoredSource` startup behavior, and default `ClathrateRbg256`
//!   quorum independence.
//! - Functional compatibility does **not** qualify physical noise entropy or increase
//!   `CpuHwRngSource::DEFAULT_MIN_ENTROPY_MBIT` (`4,000` millibits / `u64`).
//! - Never formats, logs, or serializes raw random bytes, seed words, or sample digests—even on
//!   contract failure.

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Write as _};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::Duration;

use clathrate_core::SeedSource;
use clathrate_core::health::{
    EntropySource, HealthError, HealthState, MonitoredSource, SampleAlphabet, SampleWidth,
    SourceKind, SourceReadError,
};
use clathrate_sys::{ClathrateRbg256, ClathrateRbgConfig, CpuHwRngSource};
use zeroize::Zeroize;

const PROBE_MARKER: &str = "CLATHRATE_HW_RNG_PROBE ";
const DEFAULT_ATTEMPTS: u32 = 32;
const MAX_ATTEMPTS: u32 = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RequestedInstruction {
    Auto,
    Rdseed,
    Rndrrs,
}

impl RequestedInstruction {
    fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Rdseed => "RDSEED",
            Self::Rndrrs => "RNDRRS",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Classification {
    Pass,
    Unsupported,
    Inconclusive,
    Skipped,
    Fail,
}

impl Classification {
    fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Unsupported => "UNSUPPORTED",
            Self::Inconclusive => "INCONCLUSIVE",
            Self::Skipped => "SKIPPED",
            Self::Fail => "FAIL",
        }
    }

    fn is_positive_compatibility_evidence(self) -> bool {
        matches!(self, Self::Pass)
    }
}

#[derive(Clone, Copy, Debug)]
struct ArchCapability {
    arch: &'static str,
    arch_instruction: &'static str,
    feature_flag_name: &'static str,
    feature_advertised: bool,
}

#[derive(Clone, Debug)]
struct ProbeReport {
    arch: &'static str,
    requested_instruction: RequestedInstruction,
    arch_instruction: &'static str,
    feature_flag_name: &'static str,
    feature_advertised: bool,
    build_profile: &'static str,
    configured_min_entropy_mbit_per_sample: u32,
    probe_is_available: bool,
    bounded_attempts: u32,
    read_8b_ok: u32,
    read_8b_underflow_err: u32,
    read_16b_outcome: &'static str,
    read_15b_unaligned_outcome: &'static str,
    monitored_startup_outcome: &'static str,
    default_rbg_quorum_ok: bool,
    contract_violations: Vec<String>,
    classification: Classification,
}

impl ProbeReport {
    fn to_json_line(&self) -> String {
        let mut out = String::with_capacity(768);
        out.push('{');
        push_json_kv_u32(&mut out, "schema_version", 1, true);
        push_json_kv_str(&mut out, "issue", "#24", false);
        push_json_kv_str(
            &mut out,
            "assurance_scope",
            "functional_compatibility_only_not_entropy_qualification",
            false,
        );
        push_json_kv_bool(&mut out, "entropy_credit_inferred", false, false);
        push_json_kv_u32(
            &mut out,
            "configured_min_entropy_mbit_per_sample",
            self.configured_min_entropy_mbit_per_sample,
            false,
        );
        push_json_kv_str(&mut out, "arch", self.arch, false);
        push_json_kv_str(
            &mut out,
            "requested_instruction",
            self.requested_instruction.as_str(),
            false,
        );
        push_json_kv_str(&mut out, "arch_instruction", self.arch_instruction, false);
        push_json_kv_str(&mut out, "feature_flag_name", self.feature_flag_name, false);
        push_json_kv_bool(
            &mut out,
            "feature_advertised",
            self.feature_advertised,
            false,
        );
        push_json_kv_str(&mut out, "build_profile", self.build_profile, false);
        push_json_kv_bool(
            &mut out,
            "probe_is_available",
            self.probe_is_available,
            false,
        );
        push_json_kv_u32(&mut out, "bounded_attempts", self.bounded_attempts, false);
        push_json_kv_u32(&mut out, "read_8b_ok", self.read_8b_ok, false);
        push_json_kv_u32(
            &mut out,
            "read_8b_underflow_err",
            self.read_8b_underflow_err,
            false,
        );
        push_json_kv_str(&mut out, "read_16b_outcome", self.read_16b_outcome, false);
        push_json_kv_str(
            &mut out,
            "read_15b_unaligned_outcome",
            self.read_15b_unaligned_outcome,
            false,
        );
        push_json_kv_str(
            &mut out,
            "monitored_startup_outcome",
            self.monitored_startup_outcome,
            false,
        );
        push_json_kv_bool(
            &mut out,
            "default_rbg_quorum_ok",
            self.default_rbg_quorum_ok,
            false,
        );
        push_json_kv_bool(
            &mut out,
            "contract_checks_passed",
            self.contract_violations.is_empty(),
            false,
        );
        out.push_str(",\"contract_violations\":[");
        for (idx, item) in self.contract_violations.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            push_json_escaped_str(&mut out, item);
        }
        out.push(']');
        push_json_kv_str(
            &mut out,
            "classification",
            self.classification.as_str(),
            false,
        );
        push_json_kv_bool(
            &mut out,
            "compatibility_evidence",
            self.classification.is_positive_compatibility_evidence(),
            false,
        );
        out.push('}');
        out
    }
}

fn push_json_escaped_str(out: &mut String, val: &str) {
    out.push('"');
    for ch in val.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_json_kv_str(out: &mut String, key: &str, val: &str, first: bool) {
    if !first {
        out.push(',');
    }
    push_json_escaped_str(out, key);
    out.push(':');
    push_json_escaped_str(out, val);
}

fn push_json_kv_u32(out: &mut String, key: &str, val: u32, first: bool) {
    if !first {
        out.push(',');
    }
    push_json_escaped_str(out, key);
    let _ = write!(out, ":{val}");
}

fn push_json_kv_bool(out: &mut String, key: &str, val: bool, first: bool) {
    if !first {
        out.push(',');
    }
    push_json_escaped_str(out, key);
    out.push_str(if val { ":true" } else { ":false" });
}

fn detect_host_capability() -> ArchCapability {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        ArchCapability {
            arch: env::consts::ARCH,
            arch_instruction: "RDSEED",
            feature_flag_name: "x86.rdseed",
            feature_advertised: std::arch::is_x86_feature_detected!("rdseed"),
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        ArchCapability {
            arch: env::consts::ARCH,
            arch_instruction: "RNDRRS",
            feature_flag_name: "aarch64.rand",
            feature_advertised: std::arch::is_aarch64_feature_detected!("rand"),
        }
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    {
        ArchCapability {
            arch: env::consts::ARCH,
            arch_instruction: "NONE",
            feature_flag_name: "none",
            feature_advertised: false,
        }
    }
}

fn current_build_profile() -> &'static str {
    if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    }
}

fn parse_requested_instruction() -> RequestedInstruction {
    match env::var("CLATHRATE_HW_RNG_EXPECTED_INSTRUCTION").as_deref() {
        Err(env::VarError::NotPresent) | Ok("") | Ok("auto") | Ok("AUTO") => {
            RequestedInstruction::Auto
        }
        Ok("RDSEED") | Ok("rdseed") => RequestedInstruction::Rdseed,
        Ok("RNDRRS") | Ok("rndrrs") => RequestedInstruction::Rndrrs,
        other => panic!(
            "CLATHRATE_HW_RNG_EXPECTED_INSTRUCTION must be auto, RDSEED, or RNDRRS (got {other:?})"
        ),
    }
}

fn parse_bounded_attempts() -> u32 {
    match env::var("CLATHRATE_HW_RNG_ATTEMPTS") {
        Err(env::VarError::NotPresent) => DEFAULT_ATTEMPTS,
        Err(env::VarError::NotUnicode(_)) => {
            panic!("CLATHRATE_HW_RNG_ATTEMPTS must be valid UTF-8")
        }
        Ok(raw) if raw.trim().is_empty() => DEFAULT_ATTEMPTS,
        Ok(raw) => match raw.trim().parse::<u32>() {
            Ok(n) if (1..=MAX_ATTEMPTS).contains(&n) => n,
            _ => panic!(
                "CLATHRATE_HW_RNG_ATTEMPTS must be an integer in 1..={MAX_ATTEMPTS} (got {raw:?})"
            ),
        },
    }
}

fn parse_bool_env(name: &str) -> bool {
    match env::var(name).as_deref() {
        Err(env::VarError::NotPresent) | Ok("") | Ok("0") => false,
        Ok("1") => true,
        other => panic!("{name} must be 0 or 1 (got {other:?})"),
    }
}

fn resolve_safe_report_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    assert!(
        !trimmed.is_empty(),
        "CLATHRATE_HW_RNG_REPORT_PATH must not be empty when set"
    );
    let candidate = PathBuf::from(trimmed);
    assert!(
        !candidate
            .components()
            .any(|c| matches!(c, Component::ParentDir)),
        "CLATHRATE_HW_RNG_REPORT_PATH must not contain '..' parent traversal components"
    );

    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root");
    let raw_joined = if candidate.is_absolute() {
        candidate
    } else {
        workspace_root.join(candidate)
    };

    let mut normalized = PathBuf::new();
    for comp in raw_joined.components() {
        if !matches!(comp, Component::CurDir) {
            normalized.push(comp.as_os_str());
        }
    }

    // Canonicalize the deepest existing ancestor so symlinks into tracked workspace dirs are caught.
    let canon_ws =
        fs::canonicalize(workspace_root).unwrap_or_else(|_| workspace_root.to_path_buf());
    let mut existing_anc = normalized.as_path();
    let mut trailing_parts: Vec<std::ffi::OsString> = Vec::new();
    while !existing_anc.exists() {
        if let Some(name) = existing_anc.file_name() {
            trailing_parts.push(name.to_os_string());
        }
        match existing_anc.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => existing_anc = parent,
            _ => break,
        }
    }
    let mut effective =
        fs::canonicalize(existing_anc).unwrap_or_else(|_| existing_anc.to_path_buf());
    for part in trailing_parts.iter().rev() {
        effective.push(part);
    }

    for ws_base in [workspace_root, canon_ws.as_path()] {
        for path_view in [normalized.as_path(), effective.as_path()] {
            if let Ok(rel) = path_view.strip_prefix(ws_base) {
                let first = rel
                    .components()
                    .next()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .unwrap_or_default();
                assert!(
                    first == "target" && rel.components().count() >= 2,
                    "CLATHRATE_HW_RNG_REPORT_PATH inside workspace must reside under target/ (got {})",
                    rel.display()
                );
            }
        }
    }
    normalized
}

fn verify_live_default_rbg_quorum() -> bool {
    let Ok(mut rbg) = ClathrateRbg256::new(ClathrateRbgConfig::default()) else {
        return false;
    };
    let mut out = [0u8; 32];
    let ok = rbg
        .generate(&mut out, b"clathrate-24-hw-compat-default-quorum")
        .is_ok();
    out.zeroize();
    ok
}

#[allow(clippy::too_many_arguments)]
fn evaluate_compatibility<S, FNew, FAvail, FBackoff, FQuorum>(
    cap: ArchCapability,
    requested: RequestedInstruction,
    bounded_attempts: u32,
    mut make_source: FNew,
    mut probe_available: FAvail,
    mut on_underflow_backoff: FBackoff,
    mut verify_quorum: FQuorum,
) -> ProbeReport
where
    S: EntropySource,
    FNew: FnMut() -> S,
    FAvail: FnMut() -> bool,
    FBackoff: FnMut(u32),
    FQuorum: FnMut() -> bool,
{
    let mut src = make_source();
    let expected_id = src.id();
    let configured_mbit = src.min_entropy_mbit_per_sample();
    let mut violations: Vec<String> = Vec::new();

    if src.kind() != SourceKind::Physical {
        violations.push("descriptor_kind_not_physical".to_string());
    }
    if src.alphabet() != SampleAlphabet::NonBinary {
        violations.push("descriptor_alphabet_not_nonbinary".to_string());
    }
    if src.sample_width() != SampleWidth::U64 {
        violations.push("descriptor_width_not_u64".to_string());
    }
    if configured_mbit != CpuHwRngSource::DEFAULT_MIN_ENTROPY_MBIT {
        violations.push(format!(
            "unexpected_default_min_entropy_mbit_{configured_mbit}"
        ));
    }
    if CpuHwRngSource::with_min_entropy_mbit(2_000).min_entropy_mbit_per_sample() != 2_000 {
        violations.push("custom_min_entropy_mbit_override_failed".to_string());
    }

    // Sub-word (< 8 B) boundary rejection must hold on every architecture and host.
    if src.pull_raw_bytes(&mut []) != Err(SourceReadError) {
        violations.push("empty_buffer_did_not_fail_closed".to_string());
    }
    let mut subword = [0xBBu8; 7];
    if src.pull_raw_bytes(&mut subword) != Err(SourceReadError) {
        violations.push("subword_7b_buffer_did_not_fail_closed".to_string());
    }
    subword.zeroize();

    let arch_matches_request = match requested {
        RequestedInstruction::Auto => cap.arch_instruction != "NONE",
        RequestedInstruction::Rdseed => cap.arch_instruction == "RDSEED",
        RequestedInstruction::Rndrrs => cap.arch_instruction == "RNDRRS",
    };

    if !arch_matches_request {
        // Short-circuit before invoking `probe_available()` or `verify_quorum()` so skipped
        // targets never touch live hardware TRNG instructions or instantiate `ClathrateRbg256`.
        let classification = if violations.is_empty() {
            Classification::Skipped
        } else {
            Classification::Fail
        };
        return ProbeReport {
            arch: cap.arch,
            requested_instruction: requested,
            arch_instruction: cap.arch_instruction,
            feature_flag_name: cap.feature_flag_name,
            feature_advertised: cap.feature_advertised,
            build_profile: current_build_profile(),
            configured_min_entropy_mbit_per_sample: configured_mbit,
            probe_is_available: false,
            bounded_attempts,
            read_8b_ok: 0,
            read_8b_underflow_err: 0,
            read_16b_outcome: "skipped",
            read_15b_unaligned_outcome: "skipped",
            monitored_startup_outcome: "skipped",
            default_rbg_quorum_ok: false,
            contract_violations: violations,
            classification,
        };
    }

    let default_rbg_quorum_ok = verify_quorum();
    let probe_ok = probe_available();
    let mut read_8b_ok = 0u32;
    let mut read_8b_underflow_err = 0u32;
    let read_16b_outcome: &'static str;
    let read_15b_unaligned_outcome: &'static str;
    let monitored_startup_outcome: &'static str;

    if !cap.feature_advertised {
        if probe_ok {
            violations.push("is_available_true_without_advertised_cpu_feature".to_string());
        }

        for _ in 0..bounded_attempts {
            let mut buf8 = [0x5Au8; 8];
            match src.pull_raw_bytes(&mut buf8) {
                Err(SourceReadError) => {
                    read_8b_underflow_err += 1;
                    if !buf8.iter().all(|&b| b == 0) {
                        violations.push("unsupported_8b_error_buffer_not_zeroized".to_string());
                    }
                }
                Ok(n) => {
                    read_8b_ok += 1;
                    violations.push(format!("unsupported_8b_unexpected_ok_{n}"));
                }
            }
            buf8.zeroize();
        }

        let mut buf16 = [0x5Au8; 16];
        match src.pull_raw_bytes(&mut buf16) {
            Err(SourceReadError) => {
                if buf16.iter().all(|&b| b == 0) {
                    read_16b_outcome = "underflow_zeroized";
                } else {
                    read_16b_outcome = "error_not_zeroized";
                    violations.push("unsupported_16b_error_buffer_not_zeroized".to_string());
                }
            }
            Ok(_) => {
                read_16b_outcome = "unexpected_ok";
                violations.push("unsupported_16b_unexpected_ok".to_string());
            }
        }
        buf16.zeroize();

        let mut buf15 = [0xA5u8; 15];
        match src.pull_raw_bytes(&mut buf15) {
            Err(SourceReadError) => {
                if buf15.iter().all(|&b| b == 0) {
                    read_15b_unaligned_outcome = "underflow_zeroized";
                } else {
                    read_15b_unaligned_outcome = "error_not_zeroized";
                    violations.push("unsupported_15b_error_buffer_not_zeroized".to_string());
                }
            }
            Ok(_) => {
                read_15b_unaligned_outcome = "unexpected_ok";
                violations.push("unsupported_15b_unexpected_ok".to_string());
            }
        }
        buf15.zeroize();

        match MonitoredSource::with_standard_health(make_source()) {
            Ok(mut mon) => match mon.ensure_healthy() {
                Err(HealthError::SourceReadFailed { source_id })
                    if source_id == expected_id
                        && !matches!(mon.state(), HealthState::Quarantined(_)) =>
                {
                    monitored_startup_outcome = "unavailable_unquarantined";
                }
                Ok(()) => {
                    monitored_startup_outcome = "unexpected_healthy";
                    violations.push("unsupported_monitored_startup_unexpected_ok".to_string());
                }
                _ => {
                    monitored_startup_outcome = "unexpected_error_or_quarantine";
                    violations.push("unsupported_monitored_startup_unexpected_outcome".to_string());
                }
            },
            Err(_) => {
                monitored_startup_outcome = "monitor_construct_failed";
                violations.push("monitored_source_construct_failed".to_string());
            }
        }

        if !default_rbg_quorum_ok {
            violations.push("default_rbg_quorum_failed".to_string());
        }

        let classification = if violations.is_empty() {
            Classification::Unsupported
        } else {
            Classification::Fail
        };

        return ProbeReport {
            arch: cap.arch,
            requested_instruction: requested,
            arch_instruction: cap.arch_instruction,
            feature_flag_name: cap.feature_flag_name,
            feature_advertised: cap.feature_advertised,
            build_profile: current_build_profile(),
            configured_min_entropy_mbit_per_sample: configured_mbit,
            probe_is_available: probe_ok,
            bounded_attempts,
            read_8b_ok,
            read_8b_underflow_err,
            read_16b_outcome,
            read_15b_unaligned_outcome,
            monitored_startup_outcome,
            default_rbg_quorum_ok,
            contract_violations: violations,
            classification,
        };
    }

    // CPU feature is advertised: exercise bounded single-word sweep, multi-word read,
    // unaligned tail preservation, and SP 800-90B monitored startup without assuming
    // `probe_ok` guarantees subsequent reads or transient depletion implies permanent absence.
    for attempt_idx in 0..bounded_attempts {
        let mut buf8 = [0x5Au8; 8];
        match src.pull_raw_bytes(&mut buf8) {
            Ok(8) => {
                read_8b_ok += 1;
            }
            Ok(other_len) => {
                violations.push(format!("read_8b_unexpected_len_{other_len}"));
            }
            Err(SourceReadError) => {
                read_8b_underflow_err += 1;
                if !buf8.iter().all(|&b| b == 0) {
                    violations.push("read_8b_error_buffer_not_zeroized".to_string());
                }
                on_underflow_backoff(attempt_idx);
            }
        }
        buf8.zeroize();
    }

    let mut buf16 = [0x5Au8; 16];
    match src.pull_raw_bytes(&mut buf16) {
        Ok(16) => {
            read_16b_outcome = "ok_16";
        }
        Ok(other_len) => {
            read_16b_outcome = "invalid_len";
            violations.push(format!("read_16b_unexpected_len_{other_len}"));
        }
        Err(SourceReadError) => {
            if buf16.iter().all(|&b| b == 0) {
                read_16b_outcome = "underflow_zeroized";
            } else {
                read_16b_outcome = "error_not_zeroized";
                violations.push("read_16b_error_buffer_not_zeroized".to_string());
            }
        }
    }
    buf16.zeroize();

    let mut buf15 = [0xA5u8; 15];
    match src.pull_raw_bytes(&mut buf15) {
        Ok(8) => {
            if buf15[8..].iter().all(|&b| b == 0xA5) {
                read_15b_unaligned_outcome = "ok_8_trailing_preserved";
            } else {
                read_15b_unaligned_outcome = "trailing_bytes_clobbered";
                violations.push("read_15b_trailing_unaligned_bytes_modified".to_string());
            }
        }
        Ok(other_len) => {
            read_15b_unaligned_outcome = "invalid_len";
            violations.push(format!("read_15b_unexpected_len_{other_len}"));
        }
        Err(SourceReadError) => {
            if buf15.iter().all(|&b| b == 0) {
                read_15b_unaligned_outcome = "underflow_zeroized";
            } else {
                read_15b_unaligned_outcome = "error_not_zeroized";
                violations.push("read_15b_error_buffer_not_zeroized".to_string());
            }
        }
    }
    buf15.zeroize();

    match MonitoredSource::with_standard_health(make_source()) {
        Ok(mut mon) => match mon.ensure_healthy() {
            Ok(()) => {
                if mon.state() == HealthState::Healthy {
                    monitored_startup_outcome = "healthy";
                } else {
                    monitored_startup_outcome = "invalid_state_after_ok";
                    violations.push("monitored_startup_ok_without_healthy_state".to_string());
                }
            }
            Err(HealthError::SourceReadFailed { source_id })
                if source_id == expected_id
                    && !matches!(mon.state(), HealthState::Quarantined(_)) =>
            {
                monitored_startup_outcome = "transient_underflow_unquarantined";
            }
            Err(_) => {
                monitored_startup_outcome = "health_quarantined_or_unexpected_error";
                violations.push("monitored_startup_quarantined_or_unexpected_error".to_string());
            }
        },
        Err(_) => {
            monitored_startup_outcome = "monitor_construct_failed";
            violations.push("monitored_source_construct_failed".to_string());
        }
    }

    if !default_rbg_quorum_ok {
        violations.push("default_rbg_quorum_failed".to_string());
    }

    let any_positive_read = probe_ok
        || read_8b_ok > 0
        || read_16b_outcome == "ok_16"
        || read_15b_unaligned_outcome == "ok_8_trailing_preserved"
        || monitored_startup_outcome == "healthy";

    let classification = if !violations.is_empty() {
        Classification::Fail
    } else if any_positive_read {
        Classification::Pass
    } else {
        Classification::Inconclusive
    };

    ProbeReport {
        arch: cap.arch,
        requested_instruction: requested,
        arch_instruction: cap.arch_instruction,
        feature_flag_name: cap.feature_flag_name,
        feature_advertised: cap.feature_advertised,
        build_profile: current_build_profile(),
        configured_min_entropy_mbit_per_sample: configured_mbit,
        probe_is_available: probe_ok,
        bounded_attempts,
        read_8b_ok,
        read_8b_underflow_err,
        read_16b_outcome,
        read_15b_unaligned_outcome,
        monitored_startup_outcome,
        default_rbg_quorum_ok,
        contract_violations: violations,
        classification,
    }
}

#[derive(Clone)]
struct MockHwRngSource {
    words_remaining: usize,
    skip_initial_errors: usize,
    errors_emitted: usize,
    state: u64,
    stuck_constant: bool,
    forget_error_zeroize: bool,
    clobber_unaligned_tail: bool,
    wrong_ok_len: Option<usize>,
    panic_on_word_read: bool,
}

impl Default for MockHwRngSource {
    fn default() -> Self {
        Self {
            words_remaining: usize::MAX,
            skip_initial_errors: 0,
            errors_emitted: 0,
            state: 0x243F_6A88_85A3_08D3,
            stuck_constant: false,
            forget_error_zeroize: false,
            clobber_unaligned_tail: false,
            wrong_ok_len: None,
            panic_on_word_read: false,
        }
    }
}

impl EntropySource for MockHwRngSource {
    fn id(&self) -> &'static str {
        "cpu-hw-rng"
    }

    fn kind(&self) -> SourceKind {
        SourceKind::Physical
    }

    fn alphabet(&self) -> SampleAlphabet {
        SampleAlphabet::NonBinary
    }

    fn sample_width(&self) -> SampleWidth {
        SampleWidth::U64
    }

    fn min_entropy_mbit_per_sample(&self) -> u32 {
        CpuHwRngSource::DEFAULT_MIN_ENTROPY_MBIT
    }

    fn pull_raw_bytes(&mut self, dest: &mut [u8]) -> Result<usize, SourceReadError> {
        let aligned = (dest.len() / 8) * 8;
        if aligned == 0 {
            return Err(SourceReadError);
        }
        assert!(
            !self.panic_on_word_read,
            "SKIPPED path must never execute >=8-byte hardware word reads"
        );
        if let Some(bad_len) = self.wrong_ok_len {
            return Ok(bad_len);
        }
        if self.errors_emitted < self.skip_initial_errors {
            self.errors_emitted += 1;
            if !self.forget_error_zeroize {
                dest.zeroize();
            }
            return Err(SourceReadError);
        }
        for chunk in dest[..aligned].chunks_exact_mut(8) {
            if self.words_remaining == 0 {
                if !self.forget_error_zeroize {
                    dest.zeroize();
                }
                return Err(SourceReadError);
            }
            self.words_remaining -= 1;
            if !self.stuck_constant {
                self.state = self
                    .state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
            }
            chunk.copy_from_slice(&self.state.to_le_bytes());
        }
        if self.clobber_unaligned_tail && dest.len() > aligned {
            dest[aligned] = 0x00;
        }
        Ok(aligned)
    }
}

#[test]
fn deterministic_classification_and_contract_matrix() {
    let x86_adv = ArchCapability {
        arch: "x86_64",
        arch_instruction: "RDSEED",
        feature_flag_name: "x86.rdseed",
        feature_advertised: true,
    };
    let arm_adv = ArchCapability {
        arch: "aarch64",
        arch_instruction: "RNDRRS",
        feature_flag_name: "aarch64.rand",
        feature_advertised: true,
    };
    let arm_unadv = ArchCapability {
        arch: "aarch64",
        arch_instruction: "RNDRRS",
        feature_flag_name: "aarch64.rand",
        feature_advertised: false,
    };
    let wasm_none = ArchCapability {
        arch: "wasm32",
        arch_instruction: "NONE",
        feature_flag_name: "none",
        feature_advertised: false,
    };

    // 1. PASS on healthy x86_64 RDSEED and ARM64 RNDRRS models.
    for (cap, req) in [
        (x86_adv, RequestedInstruction::Rdseed),
        (arm_adv, RequestedInstruction::Rndrrs),
        (arm_adv, RequestedInstruction::Auto),
    ] {
        let rep = evaluate_compatibility(
            cap,
            req,
            16,
            MockHwRngSource::default,
            || true,
            |_| {},
            || true,
        );
        assert_eq!(rep.classification, Classification::Pass);
        assert!(rep.classification.is_positive_compatibility_evidence());
        assert_eq!(rep.read_8b_ok, 16);
        assert_eq!(rep.read_8b_underflow_err, 0);
        assert_eq!(rep.read_16b_outcome, "ok_16");
        assert_eq!(rep.read_15b_unaligned_outcome, "ok_8_trailing_preserved");
        assert_eq!(rep.monitored_startup_outcome, "healthy");
        assert!(rep.contract_violations.is_empty());
        let json = rep.to_json_line();
        assert!(json.contains("\"entropy_credit_inferred\":false"));
        assert!(json.contains("\"classification\":\"PASS\""));
    }

    // 2. PASS when initial probe underflows transiently (`probe_is_available == false`),
    //    then later bounded sweep reads succeed.
    let rep_recover = evaluate_compatibility(
        arm_adv,
        RequestedInstruction::Rndrrs,
        16,
        || MockHwRngSource {
            skip_initial_errors: 3,
            ..MockHwRngSource::default()
        },
        || false,
        |_| {},
        || true,
    );
    assert_eq!(rep_recover.classification, Classification::Pass);
    assert!(!rep_recover.probe_is_available);
    assert_eq!(rep_recover.read_8b_ok, 13);
    assert_eq!(rep_recover.read_8b_underflow_err, 3);

    // 3. PASS when initial probe succeeds (`#33` pattern) and subsequent multi-word bursts
    //    transiently underflow while zeroizing caller buffers cleanly.
    let rep_burst_deplete = evaluate_compatibility(
        arm_adv,
        RequestedInstruction::Rndrrs,
        16,
        || MockHwRngSource {
            words_remaining: 2,
            ..MockHwRngSource::default()
        },
        || true,
        |_| {},
        || true,
    );
    assert_eq!(rep_burst_deplete.classification, Classification::Pass);
    assert_eq!(rep_burst_deplete.read_8b_ok, 2);
    assert_eq!(rep_burst_deplete.read_8b_underflow_err, 14);
    assert_eq!(rep_burst_deplete.read_16b_outcome, "underflow_zeroized");
    assert_eq!(
        rep_burst_deplete.read_15b_unaligned_outcome,
        "underflow_zeroized"
    );
    assert_eq!(
        rep_burst_deplete.monitored_startup_outcome,
        "transient_underflow_unquarantined"
    );

    // 4. INCONCLUSIVE when CPU feature is advertised and all contracts pass, but zero reads
    //    succeed across probe, bounded sweep, 16B, 15B, and monitored startup.
    let rep_inconc = evaluate_compatibility(
        x86_adv,
        RequestedInstruction::Rdseed,
        16,
        || MockHwRngSource {
            words_remaining: 0,
            ..MockHwRngSource::default()
        },
        || false,
        |_| {},
        || true,
    );
    assert_eq!(rep_inconc.classification, Classification::Inconclusive);
    assert!(
        !rep_inconc
            .classification
            .is_positive_compatibility_evidence()
    );
    assert_eq!(rep_inconc.read_8b_ok, 0);
    assert_eq!(rep_inconc.read_8b_underflow_err, 16);
    assert!(rep_inconc.contract_violations.is_empty());

    // 5. UNSUPPORTED when CPU feature is unadvertised and negative-path contracts hold.
    let rep_unsup = evaluate_compatibility(
        arm_unadv,
        RequestedInstruction::Auto,
        8,
        || MockHwRngSource {
            words_remaining: 0,
            ..MockHwRngSource::default()
        },
        || false,
        |_| {},
        || true,
    );
    assert_eq!(rep_unsup.classification, Classification::Unsupported);
    assert!(
        !rep_unsup
            .classification
            .is_positive_compatibility_evidence()
    );
    assert_eq!(
        rep_unsup.monitored_startup_outcome,
        "unavailable_unquarantined"
    );
    assert!(rep_unsup.contract_violations.is_empty());

    // 6. SKIPPED when requested instruction targets a different architecture or non-HW arch:
    //    must NEVER invoke `probe_available`, `verify_quorum`, or >=8-byte word reads.
    for (cap, req) in [
        (x86_adv, RequestedInstruction::Rndrrs),
        (arm_adv, RequestedInstruction::Rdseed),
        (wasm_none, RequestedInstruction::Auto),
    ] {
        let rep_skip = evaluate_compatibility(
            cap,
            req,
            8,
            || MockHwRngSource {
                panic_on_word_read: true,
                ..MockHwRngSource::default()
            },
            || panic!("probe_available must not be invoked on SKIPPED"),
            |_| panic!("backoff must not be invoked on SKIPPED"),
            || panic!("verify_quorum must not be invoked on SKIPPED"),
        );
        assert_eq!(rep_skip.classification, Classification::Skipped);
        assert!(!rep_skip.classification.is_positive_compatibility_evidence());
        assert!(!rep_skip.default_rbg_quorum_ok);
        assert_eq!(rep_skip.read_16b_outcome, "skipped");
    }

    // 7. FAIL on contract violations: unzeroized error buffer, clobbered unaligned tail,
    //    probe_available=true without advertised CPU feature, wrong return length, or stuck RCT quarantine.
    let rep_no_zero = evaluate_compatibility(
        x86_adv,
        RequestedInstruction::Rdseed,
        4,
        || MockHwRngSource {
            words_remaining: 0,
            forget_error_zeroize: true,
            ..MockHwRngSource::default()
        },
        || false,
        |_| {},
        || true,
    );
    assert_eq!(rep_no_zero.classification, Classification::Fail);
    assert!(
        rep_no_zero
            .contract_violations
            .iter()
            .any(|v| v == "read_8b_error_buffer_not_zeroized")
    );

    let rep_tail = evaluate_compatibility(
        x86_adv,
        RequestedInstruction::Rdseed,
        4,
        || MockHwRngSource {
            clobber_unaligned_tail: true,
            ..MockHwRngSource::default()
        },
        || true,
        |_| {},
        || true,
    );
    assert_eq!(rep_tail.classification, Classification::Fail);
    assert!(
        rep_tail
            .contract_violations
            .iter()
            .any(|v| v == "read_15b_trailing_unaligned_bytes_modified")
    );

    let rep_spurious_avail = evaluate_compatibility(
        arm_unadv,
        RequestedInstruction::Rndrrs,
        4,
        || MockHwRngSource {
            words_remaining: 0,
            ..MockHwRngSource::default()
        },
        || true,
        |_| {},
        || true,
    );
    assert_eq!(rep_spurious_avail.classification, Classification::Fail);
    assert!(
        rep_spurious_avail
            .contract_violations
            .iter()
            .any(|v| v == "is_available_true_without_advertised_cpu_feature")
    );

    let rep_bad_len = evaluate_compatibility(
        x86_adv,
        RequestedInstruction::Rdseed,
        4,
        || MockHwRngSource {
            wrong_ok_len: Some(4),
            ..MockHwRngSource::default()
        },
        || true,
        |_| {},
        || true,
    );
    assert_eq!(rep_bad_len.classification, Classification::Fail);

    let rep_stuck = evaluate_compatibility(
        arm_adv,
        RequestedInstruction::Rndrrs,
        4,
        || MockHwRngSource {
            stuck_constant: true,
            ..MockHwRngSource::default()
        },
        || true,
        |_| {},
        || true,
    );
    assert_eq!(rep_stuck.classification, Classification::Fail);
    assert_eq!(
        rep_stuck.monitored_startup_outcome,
        "health_quarantined_or_unexpected_error"
    );
}

#[test]
fn live_host_hw_rng_compatibility_probe() {
    let run_live = parse_bool_env("CLATHRATE_HW_RNG_RUN_LIVE");
    let requested = parse_requested_instruction();
    let bounded_attempts = parse_bounded_attempts();
    let require_pass = parse_bool_env("CLATHRATE_HW_RNG_REQUIRE_PASS");
    let emit_stdout = parse_bool_env("CLATHRATE_HW_RNG_EMIT_STDOUT");
    let report_path = env::var("CLATHRATE_HW_RNG_REPORT_PATH")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(|raw| resolve_safe_report_path(&raw));

    let cap = detect_host_capability();
    if !run_live {
        assert!(
            !require_pass && !emit_stdout && report_path.is_none(),
            "set CLATHRATE_HW_RNG_RUN_LIVE=1 when requesting live probe assertions or report emission"
        );
        // Keep live hardware instruction sweeps strictly opt-in outside ordinary workspace `cargo test`.
        let src = CpuHwRngSource::new();
        assert_eq!(src.id(), "cpu-hw-rng");
        assert_eq!(src.kind(), SourceKind::Physical);
        assert_eq!(src.alphabet(), SampleAlphabet::NonBinary);
        assert_eq!(src.sample_width(), SampleWidth::U64);
        assert_eq!(
            src.min_entropy_mbit_per_sample(),
            CpuHwRngSource::DEFAULT_MIN_ENTROPY_MBIT
        );
        if cfg!(any(target_arch = "x86", target_arch = "x86_64")) {
            assert_eq!(cap.arch_instruction, "RDSEED");
        } else if cfg!(target_arch = "aarch64") {
            assert_eq!(cap.arch_instruction, "RNDRRS");
        } else {
            assert_eq!(cap.arch_instruction, "NONE");
            assert!(!cap.feature_advertised);
        }
        return;
    }

    let report = evaluate_compatibility(
        cap,
        requested,
        bounded_attempts,
        CpuHwRngSource::new,
        CpuHwRngSource::is_available,
        |attempt_idx| {
            if attempt_idx % 4 == 3 {
                thread::sleep(Duration::from_millis(1));
            } else {
                thread::yield_now();
            }
        },
        verify_live_default_rbg_quorum,
    );

    let json_line = report.to_json_line();
    if let Some(path) = &report_path {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create target report directory");
        }
        fs::write(path, format!("{json_line}\n")).expect("write hardware RNG compatibility report");
    }
    if emit_stdout || report_path.is_some() {
        println!("{PROBE_MARKER}{json_line}");
        let _ = io::stdout().flush();
    }

    assert_ne!(
        report.classification,
        Classification::Fail,
        "CpuHwRngSource contract violation on {} ({}): {:?}",
        report.arch,
        report.arch_instruction,
        report.contract_violations
    );

    if require_pass {
        assert_eq!(
            report.classification,
            Classification::Pass,
            "CLATHRATE_HW_RNG_REQUIRE_PASS=1 required PASS, observed {} (arch={}, advertised={}, ok_8b={}/{})",
            report.classification.as_str(),
            report.arch,
            report.feature_advertised,
            report.read_8b_ok,
            report.bounded_attempts
        );
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn env_validation_and_stdout_report_fail_closed() {
    let exe = env::current_exe().expect("current test binary");

    for (key, bad_val) in [
        ("CLATHRATE_HW_RNG_RUN_LIVE", "invalid"),
        ("CLATHRATE_HW_RNG_EXPECTED_INSTRUCTION", "BOGUS"),
        ("CLATHRATE_HW_RNG_ATTEMPTS", "0"),
        ("CLATHRATE_HW_RNG_ATTEMPTS", "9999"),
        ("CLATHRATE_HW_RNG_REQUIRE_PASS", "maybe"),
        ("CLATHRATE_HW_RNG_REPORT_PATH", "docs/forbidden_report.json"),
        (
            "CLATHRATE_HW_RNG_REPORT_PATH",
            "./docs/forbidden_report.json",
        ),
        (
            "CLATHRATE_HW_RNG_REPORT_PATH",
            "target/../docs/forbidden_report.json",
        ),
    ] {
        let out = Command::new(&exe)
            .args([
                "--exact",
                "live_host_hw_rng_compatibility_probe",
                "--nocapture",
            ])
            .env_remove("CLATHRATE_HW_RNG_RUN_LIVE")
            .env_remove("CLATHRATE_HW_RNG_EXPECTED_INSTRUCTION")
            .env_remove("CLATHRATE_HW_RNG_ATTEMPTS")
            .env_remove("CLATHRATE_HW_RNG_REQUIRE_PASS")
            .env_remove("CLATHRATE_HW_RNG_REPORT_PATH")
            .env_remove("CLATHRATE_HW_RNG_EMIT_STDOUT")
            .env(key, bad_val)
            .output()
            .expect("spawn subprocess with invalid env");
        assert!(
            !out.status.success(),
            "invalid {key}={bad_val:?} must fail closed"
        );
    }

    // Requesting live assertions/stdout without `CLATHRATE_HW_RNG_RUN_LIVE=1` must fail closed.
    let missing_opt_in = Command::new(&exe)
        .args([
            "--exact",
            "live_host_hw_rng_compatibility_probe",
            "--nocapture",
        ])
        .env_remove("CLATHRATE_HW_RNG_RUN_LIVE")
        .env("CLATHRATE_HW_RNG_EMIT_STDOUT", "1")
        .output()
        .expect("spawn missing-opt-in subprocess");
    assert!(
        !missing_opt_in.status.success(),
        "CLATHRATE_HW_RNG_EMIT_STDOUT=1 without CLATHRATE_HW_RNG_RUN_LIVE=1 must fail closed"
    );

    // Verify `CLATHRATE_HW_RNG_RUN_LIVE=1` + `CLATHRATE_HW_RNG_EMIT_STDOUT=1` emits exactly one
    // `CLATHRATE_HW_RNG_PROBE {...}` line and that cross-arch `SKIPPED` works deterministically.
    let skip_instr = if cfg!(any(target_arch = "x86", target_arch = "x86_64")) {
        "RNDRRS"
    } else {
        "RDSEED"
    };
    let ok_out = Command::new(&exe)
        .args([
            "--exact",
            "live_host_hw_rng_compatibility_probe",
            "--nocapture",
        ])
        .env("CLATHRATE_HW_RNG_RUN_LIVE", "1")
        .env("CLATHRATE_HW_RNG_EXPECTED_INSTRUCTION", skip_instr)
        .env("CLATHRATE_HW_RNG_ATTEMPTS", "8")
        .env("CLATHRATE_HW_RNG_EMIT_STDOUT", "1")
        .env_remove("CLATHRATE_HW_RNG_REQUIRE_PASS")
        .env_remove("CLATHRATE_HW_RNG_REPORT_PATH")
        .output()
        .expect("spawn skipped-instruction subprocess");
    assert!(
        ok_out.status.success(),
        "cross-arch skipped probe failed: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&ok_out.stdout);
    let marker_lines: Vec<&str> = stdout
        .lines()
        .filter(|l| l.starts_with(PROBE_MARKER))
        .collect();
    assert_eq!(marker_lines.len(), 1);
    assert!(marker_lines[0].contains("\"classification\":\"SKIPPED\""));
    assert!(marker_lines[0].contains("\"compatibility_evidence\":false"));

    // Verify `CLATHRATE_HW_RNG_REQUIRE_PASS=1` fails closed when classification != PASS.
    let req_fail = Command::new(&exe)
        .args([
            "--exact",
            "live_host_hw_rng_compatibility_probe",
            "--nocapture",
        ])
        .env("CLATHRATE_HW_RNG_RUN_LIVE", "1")
        .env("CLATHRATE_HW_RNG_EXPECTED_INSTRUCTION", skip_instr)
        .env("CLATHRATE_HW_RNG_REQUIRE_PASS", "1")
        .env_remove("CLATHRATE_HW_RNG_REPORT_PATH")
        .output()
        .expect("spawn require-pass subprocess");
    assert!(
        !req_fail.status.success(),
        "CLATHRATE_HW_RNG_REQUIRE_PASS=1 must fail when classification is SKIPPED"
    );
}

#[cfg(all(unix, not(miri)))]
#[test]
fn hw_rng_compat_runner_verifier_regressions() {
    if env::var("CLATHRATE_SKIP_EXTERNAL_PYTHON_HWRNG").as_deref() == Ok("1") {
        eprintln!(
            "EXPLICITLY SKIPPED hw_rng_compat_runner_verifier_regressions \
             because CLATHRATE_SKIP_EXTERNAL_PYTHON_HWRNG=1 was set"
        );
        return;
    }

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root");
    let runner_py = repo_root.join("tools").join("hw_rng_compat_runner.py");
    let out = Command::new("python3")
        .args([
            "-BOO",
            runner_py.to_str().expect("runner path"),
            "--self-test",
        ])
        .output()
        .unwrap_or_else(|e| {
            panic!(
                "failed to invoke `python3 -BOO` for hardware RNG compatibility runner self-tests \
                 (install python3 or set CLATHRATE_SKIP_EXTERNAL_PYTHON_HWRNG=1): {e}"
            )
        });
    assert!(
        out.status.success(),
        "hw_rng_compat_runner.py --self-test failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
