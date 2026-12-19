// SPDX-FileCopyrightText: 2026 mutedloop
// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

//! Sprint 7 (`S7`) In-Process Type Layout, Vault Page Allocation & Verifier Self-Test Suite.
//!
//! - Measures exact `core::mem::size_of` / `align_of` across `clathrate-core` and `clathrate-sys`.
//! - Measures live OS page allocation (`PageProtectionStatus`) across single and multi-instance
//!   `ClathrateRbg256` / `ClathrateRbg512` engines.
//! - Exports deterministic JSON via `File::create_new` when `CLATHRATE_S7_EMIT_FOOTPRINT=1` and
//!   `CLATHRATE_S7_OUT_JSON=<path>` are set (failing closed on invalid options or existing paths).
//! - Runs `python3 -BOO tools/s7_perf_runner.py --self-test` during `cargo test` unless
//!   `CLATHRATE_SKIP_EXTERNAL_PYTHON_S7=1` is explicitly set.

use std::env;
use std::fs::File;
use std::io::Write;
use std::mem::{align_of, size_of};
use std::process::Command;

use clathrate_core::{
    AdaptiveProportionTest, EntropyAccumulator, HealthConfig, MonitoredSource, RepetitionCountTest,
    Sha3_512, Shake256, Shake512, Sp90bHealthMonitor, Xdrbg256, Xdrbg512,
};
use clathrate_sys::{
    ClathrateRbg256, ClathrateRbg512, ClathrateRbgConfig, CpuHwRngSource, CpuJitterSource,
    GlobalClathrateRbg, GlobalClathrateRng, OsEntropySource, SecurePageBox, VaultedDrbg,
};

const JITTER_SCRATCH_HEAP_BYTES: usize = 512 * size_of::<u64>();
const GLOBAL_POOL_SHARD_COUNT: usize = 4;

fn parse_bool_flag(name: &str) -> bool {
    match env::var(name).as_deref() {
        Err(env::VarError::NotPresent) | Ok("0") => false,
        Ok("1") => true,
        other => panic!("{name} must be 0 or 1 (got {other:?})"),
    }
}

fn collect_type_layouts() -> Vec<(&'static str, usize, usize)> {
    vec![
        ("Sha3_512", size_of::<Sha3_512>(), align_of::<Sha3_512>()),
        ("Shake256", size_of::<Shake256>(), align_of::<Shake256>()),
        ("Shake512", size_of::<Shake512>(), align_of::<Shake512>()),
        ("Xdrbg256", size_of::<Xdrbg256>(), align_of::<Xdrbg256>()),
        ("Xdrbg512", size_of::<Xdrbg512>(), align_of::<Xdrbg512>()),
        (
            "RepetitionCountTest",
            size_of::<RepetitionCountTest>(),
            align_of::<RepetitionCountTest>(),
        ),
        (
            "AdaptiveProportionTest",
            size_of::<AdaptiveProportionTest>(),
            align_of::<AdaptiveProportionTest>(),
        ),
        (
            "HealthConfig",
            size_of::<HealthConfig>(),
            align_of::<HealthConfig>(),
        ),
        (
            "Sp90bHealthMonitor",
            size_of::<Sp90bHealthMonitor>(),
            align_of::<Sp90bHealthMonitor>(),
        ),
        (
            "EntropyAccumulator",
            size_of::<EntropyAccumulator>(),
            align_of::<EntropyAccumulator>(),
        ),
        (
            "OsEntropySource",
            size_of::<OsEntropySource>(),
            align_of::<OsEntropySource>(),
        ),
        (
            "CpuJitterSource_handle",
            size_of::<CpuJitterSource>(),
            align_of::<CpuJitterSource>(),
        ),
        (
            "CpuHwRngSource",
            size_of::<CpuHwRngSource>(),
            align_of::<CpuHwRngSource>(),
        ),
        (
            "MonitoredSource_OsEntropySource",
            size_of::<MonitoredSource<OsEntropySource>>(),
            align_of::<MonitoredSource<OsEntropySource>>(),
        ),
        (
            "MonitoredSource_CpuJitterSource_handle",
            size_of::<MonitoredSource<CpuJitterSource>>(),
            align_of::<MonitoredSource<CpuJitterSource>>(),
        ),
        (
            "VaultedDrbg_Xdrbg256",
            size_of::<VaultedDrbg<Xdrbg256>>(),
            align_of::<VaultedDrbg<Xdrbg256>>(),
        ),
        (
            "VaultedDrbg_Xdrbg512",
            size_of::<VaultedDrbg<Xdrbg512>>(),
            align_of::<VaultedDrbg<Xdrbg512>>(),
        ),
        (
            "SecurePageBox_VaultedDrbg_Xdrbg256_handle",
            size_of::<SecurePageBox<VaultedDrbg<Xdrbg256>>>(),
            align_of::<SecurePageBox<VaultedDrbg<Xdrbg256>>>(),
        ),
        (
            "ClathrateRbg256_handle",
            size_of::<ClathrateRbg256>(),
            align_of::<ClathrateRbg256>(),
        ),
        (
            "ClathrateRbg512_handle",
            size_of::<ClathrateRbg512>(),
            align_of::<ClathrateRbg512>(),
        ),
        (
            "GlobalClathrateRbg_zst",
            size_of::<GlobalClathrateRbg>(),
            align_of::<GlobalClathrateRbg>(),
        ),
        (
            "GlobalClathrateRng_zst",
            size_of::<GlobalClathrateRng>(),
            align_of::<GlobalClathrateRng>(),
        ),
    ]
}

fn render_footprint_json() -> String {
    let layouts = collect_type_layouts();

    let rbg256 = ClathrateRbg256::new_lazy(ClathrateRbgConfig::default()).expect("lazy 256");
    let rbg512 = ClathrateRbg512::new_lazy(ClathrateRbgConfig::default()).expect("lazy 512");
    let st256 = rbg256.protection_status();
    let st512 = rbg512.protection_status();
    let jitter_avail = CpuJitterSource::is_available();
    let hw_avail = CpuHwRngSource::is_available();

    // Hold 32 live lazy vaults simultaneously to verify linear OS page scaling
    const MULTI_COUNT: usize = 32;
    let multi: Vec<ClathrateRbg256> = (0..MULTI_COUNT)
        .map(|_| ClathrateRbg256::new_lazy(ClathrateRbgConfig::default()).expect("multi lazy 256"))
        .collect();
    let multi_alloc_sum: usize = multi
        .iter()
        .map(|r| r.protection_status().allocated_bytes)
        .sum();
    let multi_locked_count: usize = multi
        .iter()
        .filter(|r| r.protection_status().memory_locked)
        .count();

    let mut out = String::from("{\n");
    out.push_str(&format!("  \"arch\": {:?},\n", env::consts::ARCH));
    out.push_str(&format!("  \"os\": {:?},\n", env::consts::OS));
    out.push_str(&format!("  \"jitter_available\": {jitter_avail},\n"));
    out.push_str(&format!("  \"hw_rng_available\": {hw_avail},\n"));
    out.push_str(&format!(
        "  \"jitter_scratch_heap_bytes_per_instance\": {},\n",
        if jitter_avail {
            JITTER_SCRATCH_HEAP_BYTES
        } else {
            0
        }
    ));
    out.push_str(&format!(
        "  \"global_pool_shards\": {GLOBAL_POOL_SHARD_COUNT},\n"
    ));
    out.push_str("  \"vault_256_protection\": {\n");
    out.push_str(&format!("    \"page_size\": {},\n", st256.page_size));
    out.push_str(&format!(
        "    \"allocated_bytes\": {},\n",
        st256.allocated_bytes
    ));
    out.push_str(&format!(
        "    \"memory_locked\": {},\n",
        st256.memory_locked
    ));
    out.push_str(&format!("    \"wipe_on_fork\": {},\n", st256.wipe_on_fork));
    out.push_str(&format!(
        "    \"excluded_from_dumps\": {}\n",
        st256.excluded_from_dumps
    ));
    out.push_str("  },\n");
    out.push_str("  \"vault_512_protection\": {\n");
    out.push_str(&format!("    \"page_size\": {},\n", st512.page_size));
    out.push_str(&format!(
        "    \"allocated_bytes\": {},\n",
        st512.allocated_bytes
    ));
    out.push_str(&format!(
        "    \"memory_locked\": {},\n",
        st512.memory_locked
    ));
    out.push_str(&format!("    \"wipe_on_fork\": {},\n", st512.wipe_on_fork));
    out.push_str(&format!(
        "    \"excluded_from_dumps\": {}\n",
        st512.excluded_from_dumps
    ));
    out.push_str("  },\n");
    out.push_str("  \"multi_32_live_vaults\": {\n");
    out.push_str(&format!("    \"instances\": {MULTI_COUNT},\n"));
    out.push_str(&format!(
        "    \"total_page_allocated_bytes\": {multi_alloc_sum},\n"
    ));
    out.push_str(&format!("    \"locked_instances\": {multi_locked_count}\n"));
    out.push_str("  },\n");
    out.push_str("  \"type_layouts\": {\n");
    for (idx, (name, sz, al)) in layouts.iter().enumerate() {
        let comma = if idx + 1 == layouts.len() { "" } else { "," };
        out.push_str(&format!(
            "    \"{name}\": {{\"size_bytes\": {sz}, \"align_bytes\": {al}}}{comma}\n"
        ));
    }
    out.push_str("  }\n}\n");
    drop(multi);
    out
}

#[test]
fn runtime_type_layouts_and_vault_page_invariants() {
    assert_eq!(size_of::<GlobalClathrateRbg>(), 0);
    assert_eq!(size_of::<GlobalClathrateRng>(), 0);
    assert!(
        size_of::<Xdrbg256>() <= 128,
        "Xdrbg256 stack layout unexpectedly large"
    );
    assert!(
        size_of::<Xdrbg512>() <= 192,
        "Xdrbg512 stack layout unexpectedly large"
    );

    let rbg256 = ClathrateRbg256::new_lazy(ClathrateRbgConfig::default()).unwrap();
    let st = rbg256.protection_status();
    assert!(st.page_size.is_power_of_two() && st.page_size >= 4096);
    assert_eq!(st.allocated_bytes, st.page_size);
    assert!(size_of::<VaultedDrbg<Xdrbg256>>() < st.page_size);
    assert!(size_of::<VaultedDrbg<Xdrbg512>>() < st.page_size);

    let json = render_footprint_json();
    assert!(json.contains("\"Xdrbg256\""));
    assert!(json.contains("\"VaultedDrbg_Xdrbg512\""));
}

#[test]
fn s7_footprint_exporter_and_fail_closed_options() {
    if parse_bool_flag("CLATHRATE_S7_EMIT_FOOTPRINT") {
        let out_path = env::var_os("CLATHRATE_S7_OUT_JSON")
            .expect("CLATHRATE_S7_OUT_JSON required when CLATHRATE_S7_EMIT_FOOTPRINT=1");
        assert!(
            !out_path.is_empty(),
            "CLATHRATE_S7_OUT_JSON must not be empty"
        );
        let mut f = File::create_new(&out_path)
            .unwrap_or_else(|e| panic!("failed to create new S7 JSON {:?}: {e}", out_path));
        let payload = render_footprint_json();
        f.write_all(payload.as_bytes())
            .expect("write S7 footprint JSON");
        f.flush().expect("flush S7 footprint JSON");
        return;
    }

    // Verify invalid options and existing output files fail closed in subprocesses
    let exe = env::current_exe().expect("current test binary");
    for (k, v) in [
        ("CLATHRATE_S7_EMIT_FOOTPRINT", "maybe"),
        ("CLATHRATE_S7_OUT_JSON", exe.to_str().expect("exe str")),
        ("CLATHRATE_S7_OUT_JSON", ""),
    ] {
        let mut cmd = Command::new(&exe);
        cmd.args([
            "--exact",
            "s7_footprint_exporter_and_fail_closed_options",
            "--nocapture",
        ])
        .env("CLATHRATE_S7_EMIT_FOOTPRINT", "1")
        .env("CLATHRATE_S7_OUT_JSON", exe.to_str().expect("exe str"));
        cmd.env(k, v);
        let status = cmd
            .output()
            .expect("spawn fail-closed S7 exporter check")
            .status;
        assert!(
            !status.success(),
            "expected failure for {k}={v:?}, got {status:?}"
        );
    }
}

#[cfg(not(miri))]
#[test]
fn persistent_barrier_pool_panic_and_join_self_test() {
    if parse_bool_flag("CLATHRATE_S7_EMIT_FOOTPRINT") {
        return;
    }
    let out = Command::new(env!("CARGO"))
        .args([
            "test",
            "-p",
            "clathrate-sys",
            "--bench",
            "rbg_vs_os",
            "--locked",
        ])
        .env("CLATHRATE_S7_POOL_SELFTEST", "1")
        .output()
        .expect("invoke rbg_vs_os pool self-test");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success()
            && stdout.contains("PersistentBarrierPool panic/deadlock self-test PASSED"),
        "PersistentBarrierPool self-test failed ({:?}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
        out.status
    );
}

#[cfg(all(unix, not(miri)))]
#[test]
fn s7_perf_runner_verifier_regressions() {
    if env::var("CLATHRATE_SKIP_EXTERNAL_PYTHON_S7").as_deref() == Ok("1") {
        eprintln!(
            "EXPLICITLY SKIPPED s7_perf_runner_verifier_regressions \
             because CLATHRATE_SKIP_EXTERNAL_PYTHON_S7=1 was set"
        );
        return;
    }

    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root");
    let runner_py = repo_root.join("tools").join("s7_perf_runner.py");
    let out = Command::new("python3")
        .args([
            "-BOO",
            runner_py.to_str().expect("runner path"),
            "--self-test",
        ])
        .output()
        .unwrap_or_else(|e| {
            panic!(
                "failed to invoke `python3 -BOO` for S7 verifier regressions \
                 (install python3 or set CLATHRATE_SKIP_EXTERNAL_PYTHON_S7=1): {e}"
            )
        });
    assert!(
        out.status.success(),
        "S7 perf runner self-test failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
