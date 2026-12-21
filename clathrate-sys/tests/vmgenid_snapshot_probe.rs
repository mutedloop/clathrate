// SPDX-FileCopyrightText: 2026 mutedloop
// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

//! Live QEMU `/dev/vmgenid` VM snapshot-restore guest probe & runner regression suite (`#6` / `RB-03` / `VAULT-02`).
//!
//! - Under standard `cargo test`, validates the probe wire-encoding helpers, fail-closed option
//!   parsing, and `tools/qemu_vmgenid_runner.py --self-test` positive/negative regressions.
//! - Inside the Linux QEMU guest (`CLATHRATE_VMGENID_GUEST_PROBE=1`), executes the two-phase
//!   live snapshot/restore protocol:
//!   1. Asserts `/dev/vmgenid` is present and non-zero (`16` bytes) and matches
//!      `OsPlatform::execution_context_token()[8..24]`.
//!   2. Instantiates and warms `ClathrateRbg256`, `ClathrateRbg512`, and the sharded global pool,
//!      prints `CLATHRATE_VMGENID_PRE_SNAPSHOT {...}`, and parks waiting for `"RESUME"` on stdin.
//!   3. Upon VM snapshot restore, reads `OsPlatform::execution_context_token()` directly from the
//!      pre-snapshot `mmap`ped page (without reopening `/dev/vmgenid`), verifies `PID` is
//!      unchanged, draws post-restore outputs from `ClathrateRbg256`, `ClathrateRbg512`,
//!      `global_fill_with_alpha`, and `global_fill`, and prints `CLATHRATE_VMGENID_POST_RESTORE {...}`.

use std::env;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, BufRead, Read, Write};
use std::process::Command;
use std::thread;
use std::time::Duration;

use clathrate_sys::{
    ClathrateRbg256, ClathrateRbg512, ClathrateRbgConfig, OsPlatform, PlatformHooks, global_fill,
    global_fill_with_alpha,
};

const DET_PROBE_ALPHA: &[u8] = b"clathrate-vmgenid-det-probe-v1";
const WARMUP_ALPHA: &[u8] = b"clathrate-vmgenid-pre-snapshot-warmup";

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn parse_guest_probe_flag() -> bool {
    match env::var("CLATHRATE_VMGENID_GUEST_PROBE").as_deref() {
        Err(env::VarError::NotPresent) | Ok("0") => false,
        Ok("1") => true,
        other => panic!("CLATHRATE_VMGENID_GUEST_PROBE must be 0 or 1 (got {other:?})"),
    }
}

fn read_dev_vmgenid_16() -> [u8; 16] {
    let mut f = File::open("/dev/vmgenid")
        .unwrap_or_else(|e| panic!("failed to open /dev/vmgenid inside guest: {e}"));
    let mut buf = [0u8; 16];
    f.read_exact(&mut buf)
        .unwrap_or_else(|e| panic!("failed to read 16 bytes from /dev/vmgenid: {e}"));
    buf
}

fn run_live_guest_probe() {
    let raw_dev_pre = read_dev_vmgenid_16();
    assert_ne!(
        raw_dev_pre, [0u8; 16],
        "/dev/vmgenid must be non-zero before snapshotting"
    );

    let pid_pre = std::process::id();
    let token_pre = OsPlatform::execution_context_token();
    assert_eq!(
        &token_pre[8..24],
        &raw_dev_pre,
        "initial execution_context_token()[8..24] must match /dev/vmgenid"
    );

    let mut rbg256 =
        ClathrateRbg256::new(ClathrateRbgConfig::default()).expect("instantiate ClathrateRbg256");
    let mut rbg512 =
        ClathrateRbg512::new(ClathrateRbgConfig::default()).expect("instantiate ClathrateRbg512");

    let mut warm256 = [0u8; 32];
    let mut warm512 = [0u8; 64];
    let mut warm_global = [0u8; 32];
    rbg256
        .generate(&mut warm256, WARMUP_ALPHA)
        .expect("warm rbg256");
    rbg512
        .generate(&mut warm512, WARMUP_ALPHA)
        .expect("warm rbg512");
    global_fill_with_alpha(&mut warm_global, WARMUP_ALPHA).expect("warm global shard");

    assert_eq!(rbg256.reseed_count(), 1);
    assert_eq!(rbg512.reseed_count(), 1);

    println!(
        "CLATHRATE_VMGENID_PRE_SNAPSHOT {{\"pid\":{pid_pre},\"dev_vmgenid_hex\":\"{}\",\"token_hex\":\"{}\",\"rbg256_reseed_count\":{},\"rbg512_reseed_count\":{},\"warm256_hex\":\"{}\",\"warm512_hex\":\"{}\",\"warm_global_hex\":\"{}\"}}",
        hex_encode(&raw_dev_pre),
        hex_encode(&token_pre),
        rbg256.reseed_count(),
        rbg512.reseed_count(),
        hex_encode(&warm256),
        hex_encode(&warm512),
        hex_encode(&warm_global),
    );
    io::stdout().flush().expect("flush pre-snapshot stdout");

    let mut line = String::new();
    let stdin = io::stdin();
    let n = stdin
        .lock()
        .read_line(&mut line)
        .expect("read post-restore resume command from stdin");
    assert!(n > 0, "unexpected EOF waiting for RESUME command");
    assert_eq!(
        line.trim(),
        "RESUME",
        "expected RESUME command after snapshot restore, got {line:?}"
    );

    // Allow in-flight kernel GPE/timer notification to settle before sampling volatile mmap.
    thread::sleep(Duration::from_millis(50));

    // Sample `execution_context_token()` BEFORE touching `/dev/vmgenid` via filesystem so we
    // prove zero-syscall volatile `mmap` observation inside `OsPlatform`.
    let pid_post = std::process::id();
    let token_post = OsPlatform::execution_context_token();
    assert_eq!(
        pid_post, pid_pre,
        "process ID must remain unchanged across VM snapshot restore"
    );

    let mut out256_det = [0u8; 32];
    let mut out512_det = [0u8; 64];
    let mut out_global_det = [0u8; 32];
    let mut out_global_fill = [0u8; 32];
    let mut out256_amb = [0u8; 32];
    let mut out512_amb = [0u8; 64];

    rbg256
        .generate(&mut out256_det, DET_PROBE_ALPHA)
        .expect("post-restore rbg256 det generate");
    let reseed256_post = rbg256.reseed_count();

    rbg512
        .generate(&mut out512_det, DET_PROBE_ALPHA)
        .expect("post-restore rbg512 det generate");
    let reseed512_post = rbg512.reseed_count();

    global_fill_with_alpha(&mut out_global_det, DET_PROBE_ALPHA)
        .expect("post-restore global_fill_with_alpha");
    global_fill(&mut out_global_fill).expect("post-restore global_fill");

    rbg256
        .generate(&mut out256_amb, &[])
        .expect("post-restore rbg256 ambient generate");
    rbg512
        .generate(&mut out512_amb, &[])
        .expect("post-restore rbg512 ambient generate");

    let raw_dev_post = read_dev_vmgenid_16();
    assert_eq!(
        &token_post[8..24],
        &raw_dev_post,
        "post-restore execution_context_token()[8..24] must match /dev/vmgenid"
    );

    println!(
        "CLATHRATE_VMGENID_POST_RESTORE {{\"pid\":{pid_post},\"dev_vmgenid_hex\":\"{}\",\"token_hex\":\"{}\",\"rbg256_reseed_count\":{reseed256_post},\"rbg512_reseed_count\":{reseed512_post},\"rbg256_det_hex\":\"{}\",\"rbg512_det_hex\":\"{}\",\"global_det_hex\":\"{}\",\"global_fill_hex\":\"{}\",\"rbg256_amb_hex\":\"{}\",\"rbg512_amb_hex\":\"{}\"}}",
        hex_encode(&raw_dev_post),
        hex_encode(&token_post),
        hex_encode(&out256_det),
        hex_encode(&out512_det),
        hex_encode(&out_global_det),
        hex_encode(&out_global_fill),
        hex_encode(&out256_amb),
        hex_encode(&out512_amb),
    );
    io::stdout().flush().expect("flush post-restore stdout");
}

#[test]
fn vmgenid_guest_probe_entry() {
    if parse_guest_probe_flag() {
        run_live_guest_probe();
        return;
    }

    // Outside the QEMU guest, verify hex encoding and token invariants on the host platform.
    assert_eq!(hex_encode(&[0x00, 0x5a, 0xff]), "005aff");
    let tok_a = OsPlatform::execution_context_token();
    let tok_b = OsPlatform::execution_context_token();
    assert_eq!(
        tok_a, tok_b,
        "steady-state execution_context_token must be stable"
    );

    #[cfg(not(target_arch = "wasm32"))]
    {
        let exe = env::current_exe().expect("current test binary");
        let bad = Command::new(&exe)
            .args(["--exact", "vmgenid_guest_probe_entry", "--nocapture"])
            .env("CLATHRATE_VMGENID_GUEST_PROBE", "invalid")
            .output()
            .expect("spawn invalid-flag subprocess");
        assert!(
            !bad.status.success(),
            "invalid CLATHRATE_VMGENID_GUEST_PROBE must fail closed"
        );
    }
}

#[cfg(all(unix, not(miri)))]
#[test]
fn qemu_vmgenid_runner_verifier_regressions() {
    if parse_guest_probe_flag() {
        return;
    }
    if env::var("CLATHRATE_SKIP_EXTERNAL_PYTHON_VMGENID").as_deref() == Ok("1") {
        eprintln!(
            "EXPLICITLY SKIPPED qemu_vmgenid_runner_verifier_regressions \
             because CLATHRATE_SKIP_EXTERNAL_PYTHON_VMGENID=1 was set"
        );
        return;
    }

    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root");
    let runner_py = repo_root.join("tools").join("qemu_vmgenid_runner.py");
    let out = Command::new("python3")
        .args([
            "-BOO",
            runner_py.to_str().expect("runner path"),
            "--self-test",
        ])
        .output()
        .unwrap_or_else(|e| {
            panic!(
                "failed to invoke `python3 -BOO` for QEMU vmgenid runner self-tests \
                 (install python3 or set CLATHRATE_SKIP_EXTERNAL_PYTHON_VMGENID=1): {e}"
            )
        });
    assert!(
        out.status.success(),
        "qemu_vmgenid_runner.py --self-test failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
