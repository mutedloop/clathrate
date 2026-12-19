// SPDX-FileCopyrightText: 2026 mutedloop
// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

use std::hint::black_box;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use clathrate_core::{
    EntropySource, HealthConfig, MonitoredSource, QuorumPolicy, SampleAlphabet, SampleWidth,
    SeedSource, Sha3_512, Shake256, Shake512, SourceKind, SourceReadError, Sp90bHealthMonitor,
    Xdrbg256, Xdrbg512, reseed_xdrbg256_from_sources, reseed_xdrbg512_from_sources,
};
use clathrate_sys::{
    ClathrateRbg256, ClathrateRbg512, ClathrateRbgConfig, CpuJitterSource, GlobalClathrateRbg,
    GlobalClathrateRng, LockPolicy, OsPlatform, PlatformHooks, global_reseed,
};
use criterion::{BenchmarkId, Criterion, Throughput, criterion_group};

const STD_WARMUP: Duration = Duration::from_millis(500);
const STD_MEASUREMENT: Duration = Duration::from_millis(1_200);
const STD_SAMPLE_SIZE: usize = 60;
const SLOW_SAMPLE_SIZE: usize = 30;

/// Zero-syscall deterministic splitmix64 entropy mock used solely in benchmarks to isolate
/// pure `Sp90bHealthMonitor` and `EntropyAccumulator` CPU costs from kernel syscalls or timers.
struct FastCounterEntropySource {
    id: &'static str,
    kind: SourceKind,
    width: SampleWidth,
    h_mbit: u32,
    state: u64,
}

impl FastCounterEntropySource {
    const fn new(id: &'static str, kind: SourceKind, width: SampleWidth, h_mbit: u32) -> Self {
        Self {
            id,
            kind,
            width,
            h_mbit,
            state: 0x243F_6A88_85A3_08D3,
        }
    }

    #[inline]
    fn next_word(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

impl EntropySource for FastCounterEntropySource {
    fn id(&self) -> &'static str {
        self.id
    }

    fn kind(&self) -> SourceKind {
        self.kind
    }

    fn alphabet(&self) -> SampleAlphabet {
        SampleAlphabet::NonBinary
    }

    fn sample_width(&self) -> SampleWidth {
        self.width
    }

    fn min_entropy_mbit_per_sample(&self) -> u32 {
        self.h_mbit
    }

    fn pull_raw_bytes(&mut self, dest: &mut [u8]) -> Result<usize, SourceReadError> {
        for chunk in dest.chunks_mut(8) {
            let bytes = self.next_word().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        Ok(dest.len())
    }
}

/// Persistent barrier-synchronized worker pool so `thread_scaling_persistent_64b` measures
/// steady-state multi-core RBG scaling without `pthread_create` / `pthread_join` inside `b.iter`.
///
/// Catches any worker panic via `catch_unwind`, still arrives at `end_barrier` so peers and the
/// coordinator can never deadlock, and propagates worker panics / join errors deterministically.
struct PersistentBarrierPool {
    start_barrier: Arc<Barrier>,
    end_barrier: Arc<Barrier>,
    stop: Arc<AtomicBool>,
    rounds: Arc<AtomicU64>,
    worker_panic: Arc<Mutex<Option<String>>>,
    shut_down: bool,
    handles: Vec<JoinHandle<()>>,
}

fn panic_payload_message(payload: Box<dyn core::any::Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        String::from("non-string worker panic payload")
    }
}

impl PersistentBarrierPool {
    fn new<F>(num_threads: usize, mut make_worker_op: F) -> Self
    where
        F: FnMut(usize) -> Box<dyn FnMut() + Send>,
    {
        assert!(
            num_threads >= 1,
            "PersistentBarrierPool requires >= 1 thread"
        );
        let start_barrier = Arc::new(Barrier::new(num_threads + 1));
        let end_barrier = Arc::new(Barrier::new(num_threads + 1));
        let stop = Arc::new(AtomicBool::new(false));
        let rounds = Arc::new(AtomicU64::new(1));
        let worker_panic = Arc::new(Mutex::new(None));
        let mut handles = Vec::with_capacity(num_threads);

        for tid in 0..num_threads {
            let sb = Arc::clone(&start_barrier);
            let eb = Arc::clone(&end_barrier);
            let st = Arc::clone(&stop);
            let rn = Arc::clone(&rounds);
            let wp = Arc::clone(&worker_panic);
            let mut op = make_worker_op(tid);
            handles.push(thread::spawn(move || {
                loop {
                    sb.wait();
                    if st.load(Ordering::Acquire) {
                        break;
                    }
                    let n = rn.load(Ordering::Relaxed);
                    let res = catch_unwind(AssertUnwindSafe(|| {
                        for _ in 0..n {
                            op();
                        }
                    }));
                    if let Err(payload) = res {
                        let msg =
                            format!("worker {tid} panicked: {}", panic_payload_message(payload));
                        if let Ok(mut slot) = wp.lock() {
                            if slot.is_none() {
                                *slot = Some(msg);
                            }
                        }
                    }
                    eb.wait();
                }
            }));
        }

        Self {
            start_barrier,
            end_barrier,
            stop,
            rounds,
            worker_panic,
            shut_down: false,
            handles,
        }
    }

    #[inline]
    fn execute_iters(&mut self, iters: u64) {
        self.rounds.store(iters, Ordering::Relaxed);
        self.start_barrier.wait();
        self.end_barrier.wait();
        let worker_err = self
            .worker_panic
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(msg) = worker_err {
            self.shutdown_workers_checked(false);
            panic!("PersistentBarrierPool aborted due to worker failure: {msg}");
        }
    }

    fn shutdown_workers_checked(&mut self, panic_on_join_err: bool) {
        if self.shut_down {
            return;
        }
        self.shut_down = true;
        self.stop.store(true, Ordering::Release);
        self.start_barrier.wait();
        let mut first_join_err: Option<String> = None;
        for (idx, h) in self.handles.drain(..).enumerate() {
            if let Err(payload) = h.join() {
                if first_join_err.is_none() {
                    first_join_err = Some(format!(
                        "worker {idx} join failed: {}",
                        panic_payload_message(payload)
                    ));
                }
            }
        }
        if panic_on_join_err && !thread::panicking() {
            if let Some(err) = first_join_err {
                panic!("PersistentBarrierPool worker join error: {err}");
            }
        }
    }
}

impl Drop for PersistentBarrierPool {
    fn drop(&mut self) {
        self.shutdown_workers_checked(true);
    }
}

fn steady_vault_config() -> ClathrateRbgConfig {
    ClathrateRbgConfig {
        lock_policy: LockPolicy::BestEffort,
        quorum: QuorumPolicy::default(),
        reseed_interval: None,
        max_calls_between_reseeds: u64::MAX,
        max_bytes_between_reseeds: u64::MAX,
    }
}

fn bench_primitive_sponges(c: &mut Criterion) {
    const LEN: usize = 65_536;
    let mut group = c.benchmark_group("primitive_sponges_64k");
    group.warm_up_time(STD_WARMUP);
    group.measurement_time(STD_MEASUREMENT);
    group.sample_size(STD_SAMPLE_SIZE);
    group.throughput(Throughput::Bytes(LEN as u64));

    let input = vec![0x5Au8; LEN];

    group.bench_function("Sha3_512_absorb_64k", |b| {
        b.iter(|| black_box(Sha3_512::digest(black_box(&input))));
    });

    group.bench_function("Shake256_squeeze_64k", |b| {
        let mut out = vec![0u8; LEN];
        b.iter(|| {
            let mut xof = Shake256::new();
            xof.absorb(black_box(b"clathrate-s7-shake256"));
            xof.squeeze(black_box(&mut out));
            black_box(out[0]);
        });
    });

    group.bench_function("Shake512_squeeze_64k", |b| {
        let mut out = vec![0u8; LEN];
        b.iter(|| {
            let mut xof = Shake512::new();
            xof.absorb(black_box(b"clathrate-s7-shake512"));
            xof.squeeze(black_box(&mut out));
            black_box(out[0]);
        });
    });

    group.finish();
}

fn bench_single_thread_sizes(c: &mut Criterion) {
    let mut group = c.benchmark_group("pqc_seed_and_bulk_generation");
    group.warm_up_time(STD_WARMUP);
    group.measurement_time(STD_MEASUREMENT);
    group.sample_size(STD_SAMPLE_SIZE);

    let mut core256 = Xdrbg256::new_unseeded();
    core256.set_reseed_limits(u64::MAX, u64::MAX);
    core256.instantiate(&[0x42u8; 48], b"bench-256").unwrap();

    let mut core512 = Xdrbg512::new_unseeded();
    core512.set_reseed_limits(u64::MAX, u64::MAX);
    core512.instantiate(&[0x42u8; 96], b"bench-512").unwrap();

    let mut vault256 = ClathrateRbg256::new(ClathrateRbgConfig::default()).unwrap();
    let mut vault512 = ClathrateRbg512::new(ClathrateRbgConfig::default()).unwrap();

    let mut warmup = [0u8; 32];
    GlobalClathrateRbg.fill(&mut warmup).unwrap();

    for &size in &[1usize, 32, 64, 96, 344, 4096] {
        group.throughput(Throughput::Bytes(size as u64));

        group.bench_with_input(BenchmarkId::new("Xdrbg256_core", size), &size, |b, &sz| {
            let mut buf = vec![0u8; sz];
            b.iter(|| {
                core256.generate(black_box(&mut buf), &[]).unwrap();
                black_box(buf[0]);
            });
        });

        group.bench_with_input(BenchmarkId::new("Xdrbg512_core", size), &size, |b, &sz| {
            let mut buf = vec![0u8; sz];
            b.iter(|| {
                core512.generate(black_box(&mut buf), &[]).unwrap();
                black_box(buf[0]);
            });
        });

        group.bench_with_input(
            BenchmarkId::new("ClathrateRbg256_vaulted", size),
            &size,
            |b, &sz| {
                let mut buf = vec![0u8; sz];
                b.iter(|| {
                    vault256.generate(black_box(&mut buf), &[]).unwrap();
                    black_box(buf[0]);
                });
            },
        );

        group.bench_with_input(
            BenchmarkId::new("ClathrateRbg512_vaulted", size),
            &size,
            |b, &sz| {
                let mut buf = vec![0u8; sz];
                b.iter(|| {
                    vault512.generate(black_box(&mut buf), &[]).unwrap();
                    black_box(buf[0]);
                });
            },
        );

        group.bench_with_input(
            BenchmarkId::new("GlobalClathrateRbg_sharded", size),
            &size,
            |b, &sz| {
                let mut buf = vec![0u8; sz];
                b.iter(|| {
                    GlobalClathrateRbg.fill(black_box(&mut buf)).unwrap();
                    black_box(buf[0]);
                });
            },
        );

        group.bench_with_input(
            BenchmarkId::new("OS_fill_entropy_syscall", size),
            &size,
            |b, &sz| {
                let mut buf = vec![0u8; sz];
                b.iter(|| {
                    OsPlatform::fill_os_entropy(black_box(&mut buf)).unwrap();
                    black_box(buf[0]);
                });
            },
        );
    }

    group.finish();
}

fn bench_bulk_and_autoreseed_amortization(c: &mut Criterion) {
    let mut group = c.benchmark_group("bulk_64k_and_1mib");
    group.warm_up_time(STD_WARMUP);
    group.measurement_time(STD_MEASUREMENT);
    group.sample_size(STD_SAMPLE_SIZE);

    let mut core256 = Xdrbg256::new_unseeded();
    core256.set_reseed_limits(u64::MAX, u64::MAX);
    core256
        .instantiate(&[0x24u8; 48], b"bench-bulk-256")
        .unwrap();

    let mut core512 = Xdrbg512::new_unseeded();
    core512.set_reseed_limits(u64::MAX, u64::MAX);
    core512
        .instantiate(&[0x51u8; 96], b"bench-bulk-512")
        .unwrap();

    group.throughput(Throughput::Bytes(65_536));
    group.bench_function("Xdrbg256_core_64KiB", |b| {
        let mut buf = vec![0u8; 65_536];
        b.iter(|| {
            core256.generate(black_box(&mut buf), &[]).unwrap();
            black_box(buf[0]);
        });
    });
    group.bench_function("Xdrbg512_core_64KiB", |b| {
        let mut buf = vec![0u8; 65_536];
        b.iter(|| {
            core512.generate(black_box(&mut buf), &[]).unwrap();
            black_box(buf[0]);
        });
    });

    const ONE_MIB: usize = 1_048_576;
    let mut vault256_steady = ClathrateRbg256::new(steady_vault_config()).unwrap();
    let mut vault256_default = ClathrateRbg256::new(ClathrateRbgConfig::default()).unwrap();
    let mut vault512_steady = ClathrateRbg512::new(steady_vault_config()).unwrap();

    group.throughput(Throughput::Bytes(ONE_MIB as u64));
    group.bench_function("ClathrateRbg256_steady_no_autoreseed_1MiB", |b| {
        let mut buf = vec![0u8; ONE_MIB];
        b.iter(|| {
            vault256_steady.generate(black_box(&mut buf), &[]).unwrap();
            black_box(buf[0]);
        });
    });
    group.bench_function("ClathrateRbg256_default_64MiB_policy_1MiB", |b| {
        let mut buf = vec![0u8; ONE_MIB];
        b.iter(|| {
            vault256_default.generate(black_box(&mut buf), &[]).unwrap();
            black_box(buf[0]);
        });
    });
    group.bench_function("ClathrateRbg512_steady_no_autoreseed_1MiB", |b| {
        let mut buf = vec![0u8; ONE_MIB];
        b.iter(|| {
            vault512_steady.generate(black_box(&mut buf), &[]).unwrap();
            black_box(buf[0]);
        });
    });
    group.bench_function("OS_fill_entropy_syscall_1MiB", |b| {
        let mut buf = vec![0u8; ONE_MIB];
        b.iter(|| {
            OsPlatform::fill_os_entropy(black_box(&mut buf)).unwrap();
            black_box(buf[0]);
        });
    });

    group.finish();
}

fn bench_lifecycle_init_reseed_pr(c: &mut Criterion) {
    let mut group = c.benchmark_group("lifecycle_init_reseed_pr");
    group.warm_up_time(STD_WARMUP);
    group.measurement_time(STD_MEASUREMENT);
    group.sample_size(STD_SAMPLE_SIZE);

    let seed48 = [0xA5u8; 48];
    let seed96 = [0x5Au8; 96];
    let rseed32 = [0x3Cu8; 32];
    let rseed64 = [0xC3u8; 64];

    group.bench_function("core_Xdrbg256_instantiate_48b", |b| {
        let mut drbg = Xdrbg256::new_unseeded();
        b.iter(|| {
            drbg.instantiate(black_box(&seed48), black_box(b"s7-inst-256"))
                .unwrap();
            black_box(drbg.is_instantiated());
        });
    });

    group.bench_function("core_Xdrbg512_instantiate_96b", |b| {
        let mut drbg = Xdrbg512::new_unseeded();
        b.iter(|| {
            drbg.instantiate(black_box(&seed96), black_box(b"s7-inst-512"))
                .unwrap();
            black_box(drbg.is_instantiated());
        });
    });

    group.bench_function("core_Xdrbg256_reseed_32b", |b| {
        let mut drbg = Xdrbg256::new_unseeded();
        drbg.instantiate(&seed48, b"s7-rsd-256").unwrap();
        b.iter(|| {
            drbg.reseed(black_box(&rseed32), black_box(b"s7-rsd-alpha"))
                .unwrap();
        });
    });

    group.bench_function("core_Xdrbg512_reseed_64b", |b| {
        let mut drbg = Xdrbg512::new_unseeded();
        drbg.instantiate(&seed96, b"s7-rsd-512").unwrap();
        b.iter(|| {
            drbg.reseed(black_box(&rseed64), black_box(b"s7-rsd-alpha"))
                .unwrap();
        });
    });

    group.bench_function("vault_ClathrateRbg256_new_lazy", |b| {
        b.iter(|| {
            let rbg = ClathrateRbg256::new_lazy(black_box(ClathrateRbgConfig::default())).unwrap();
            black_box(rbg.protection_status());
        });
    });

    let mut rbg256_def = ClathrateRbg256::new(ClathrateRbgConfig::default()).unwrap();
    let mut rbg256_hyb = ClathrateRbg256::new(ClathrateRbgConfig::strict_hybrid()).unwrap();
    let mut rbg512_def = ClathrateRbg512::new(ClathrateRbgConfig::default()).unwrap();

    // Ensure all 4 global shards are active before timing `global_reseed()`
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| {
                let mut w = [0u8; 32];
                GlobalClathrateRbg.fill(&mut w).unwrap();
            });
        }
    });

    group.bench_function("warm_reseed_ClathrateRbg256_default", |b| {
        b.iter(|| black_box(rbg256_def.reseed_with_alpha(black_box(&[])).unwrap()));
    });

    group.bench_function("warm_reseed_ClathrateRbg256_strict_hybrid", |b| {
        b.iter(|| black_box(rbg256_hyb.reseed_with_alpha(black_box(&[])).unwrap()));
    });

    group.bench_function("warm_reseed_ClathrateRbg512_default", |b| {
        b.iter(|| black_box(rbg512_def.reseed_with_alpha(black_box(&[])).unwrap()));
    });

    group.bench_function("warm_reseed_GlobalClathrateRbg_4shards", |b| {
        b.iter(|| global_reseed().unwrap());
    });

    group.bench_function("pr_generate_ClathrateRbg256_64b", |b| {
        let mut out = [0u8; 64];
        b.iter(|| {
            rbg256_def
                .generate_pr(black_box(&mut out), black_box(&[]))
                .unwrap();
            black_box(out[0]);
        });
    });

    group.bench_function("pr_generate_ClathrateRbg512_64b", |b| {
        let mut out = [0u8; 64];
        b.iter(|| {
            rbg512_def
                .generate_pr(black_box(&mut out), black_box(&[]))
                .unwrap();
            black_box(out[0]);
        });
    });

    group.bench_function("pr_fill_GlobalClathrateRbg_64b", |b| {
        let mut out = [0u8; 64];
        b.iter(|| {
            GlobalClathrateRbg
                .fill_pr(black_box(&mut out), black_box(&[]))
                .unwrap();
            black_box(out[0]);
        });
    });

    group.bench_function("raw_CpuJitterSource_pull_64b_8words", |b| {
        let mut jitter = CpuJitterSource::new();
        let mut out = [0u8; 64];
        b.iter(|| {
            let n = jitter.pull_raw_bytes(black_box(&mut out)).unwrap();
            black_box(n ^ usize::from(out[0]));
        });
    });

    // Cold initialization includes the mandatory 1,024-sample SP 800-90B startup gate (~3-4 ms)
    group.sample_size(SLOW_SAMPLE_SIZE);
    group.bench_function("cold_init_ClathrateRbg256_default", |b| {
        b.iter(|| {
            let rbg = ClathrateRbg256::new(black_box(ClathrateRbgConfig::default())).unwrap();
            black_box(rbg.reseed_count());
        });
    });

    group.bench_function("cold_init_ClathrateRbg256_strict_hybrid", |b| {
        b.iter(|| {
            let rbg = ClathrateRbg256::new(black_box(ClathrateRbgConfig::strict_hybrid())).unwrap();
            black_box(rbg.reseed_count());
        });
    });

    group.bench_function("cold_init_ClathrateRbg512_default", |b| {
        b.iter(|| {
            let rbg = ClathrateRbg512::new(black_box(ClathrateRbgConfig::default())).unwrap();
            black_box(rbg.reseed_count());
        });
    });

    group.finish();
}

fn bench_health_and_conditioning(c: &mut Criterion) {
    let mut group = c.benchmark_group("health_and_conditioning");
    group.warm_up_time(STD_WARMUP);
    group.measurement_time(STD_MEASUREMENT);
    group.sample_size(STD_SAMPLE_SIZE);

    group.bench_function("cutoff_calc_HealthConfig_os_u8_7500mbit", |b| {
        b.iter(|| {
            black_box(
                HealthConfig::standard(
                    black_box(SampleAlphabet::NonBinary),
                    black_box(SampleWidth::U8),
                    black_box(7_500),
                )
                .unwrap(),
            )
        });
    });

    group.bench_function("cutoff_calc_HealthConfig_jitter_u64_500mbit", |b| {
        b.iter(|| {
            black_box(
                HealthConfig::standard(
                    black_box(SampleAlphabet::NonBinary),
                    black_box(SampleWidth::U64),
                    black_box(500),
                )
                .unwrap(),
            )
        });
    });

    group.bench_function("cutoff_calc_HealthConfig_binary_1000mbit", |b| {
        b.iter(|| {
            black_box(
                HealthConfig::standard(
                    black_box(SampleAlphabet::Binary),
                    black_box(SampleWidth::U8),
                    black_box(1_000),
                )
                .unwrap(),
            )
        });
    });

    group.throughput(Throughput::Bytes(64));
    group.bench_function("online_Sp90bHealthMonitor_64x_u8", |b| {
        let cfg =
            HealthConfig::standard(SampleAlphabet::NonBinary, SampleWidth::U8, 7_500).unwrap();
        let mut mon = Sp90bHealthMonitor::new(cfg);
        let mut s = 0u64;
        for _ in 0..1_024 {
            s = s.wrapping_add(37);
            mon.observe_sample(s & 0xFF, "bench-u8").unwrap();
        }
        b.iter(|| {
            for _ in 0..64 {
                s = s.wrapping_add(37);
                mon.observe_sample(black_box(s & 0xFF), "bench-u8").unwrap();
            }
            black_box(mon.is_healthy());
        });
    });

    group.bench_function("online_Sp90bHealthMonitor_8x_u64", |b| {
        let cfg = HealthConfig::standard(SampleAlphabet::NonBinary, SampleWidth::U64, 500).unwrap();
        let mut mon = Sp90bHealthMonitor::new(cfg);
        let mut s = 1u64;
        for _ in 0..1_024 {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
            mon.observe_sample(s, "bench-u64").unwrap();
        }
        b.iter(|| {
            for _ in 0..8 {
                s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
                mon.observe_sample(black_box(s), "bench-u64").unwrap();
            }
            black_box(mon.is_healthy());
        });
    });

    // Reset throughput to None for non-64B composite operations by finishing & opening sub-checks
    group.finish();

    let mut group2 = c.benchmark_group("health_and_conditioning_ops");
    group2.warm_up_time(STD_WARMUP);
    group2.measurement_time(STD_MEASUREMENT);
    group2.sample_size(STD_SAMPLE_SIZE);

    let cfg_u8 = HealthConfig::standard(SampleAlphabet::NonBinary, SampleWidth::U8, 7_500).unwrap();
    group2.bench_function("startup_gate_MonitoredSource_1024_u8_inmem", |b| {
        b.iter(|| {
            let src = FastCounterEntropySource::new(
                "fast-os",
                SourceKind::NonPhysical,
                SampleWidth::U8,
                7_500,
            );
            let mut mon_src = MonitoredSource::new(src, cfg_u8);
            mon_src.ensure_healthy().unwrap();
            black_box(mon_src.state());
        });
    });

    group2.bench_function("conditioner_xdrbg256_reseed_2sources", |b| {
        let mut s_os = MonitoredSource::with_standard_health(FastCounterEntropySource::new(
            "fast-os",
            SourceKind::NonPhysical,
            SampleWidth::U8,
            7_500,
        ))
        .unwrap();
        let mut s_phys = MonitoredSource::with_standard_health(FastCounterEntropySource::new(
            "fast-phys",
            SourceKind::Physical,
            SampleWidth::U64,
            500,
        ))
        .unwrap();
        s_os.ensure_healthy().unwrap();
        s_phys.ensure_healthy().unwrap();

        let mut drbg = Xdrbg256::new_unseeded();
        drbg.instantiate(&[0x11u8; 48], b"cond-256").unwrap();
        let policy = QuorumPolicy {
            min_healthy_sources: 2,
            require_physical_source: true,
        };

        b.iter(|| {
            let mut refs: [&mut dyn SeedSource; 2] = [&mut s_os, &mut s_phys];
            let c = reseed_xdrbg256_from_sources(&mut drbg, &mut refs, policy, black_box(b"alpha"))
                .unwrap();
            black_box(c);
        });
    });

    group2.bench_function("conditioner_xdrbg512_reseed_2sources", |b| {
        let mut s_os = MonitoredSource::with_standard_health(FastCounterEntropySource::new(
            "fast-os",
            SourceKind::NonPhysical,
            SampleWidth::U8,
            7_500,
        ))
        .unwrap();
        let mut s_phys = MonitoredSource::with_standard_health(FastCounterEntropySource::new(
            "fast-phys",
            SourceKind::Physical,
            SampleWidth::U64,
            500,
        ))
        .unwrap();
        s_os.ensure_healthy().unwrap();
        s_phys.ensure_healthy().unwrap();

        let mut drbg = Xdrbg512::new_unseeded();
        drbg.instantiate(&[0x22u8; 96], b"cond-512").unwrap();
        let policy = QuorumPolicy {
            min_healthy_sources: 2,
            require_physical_source: true,
        };

        b.iter(|| {
            let mut refs: [&mut dyn SeedSource; 2] = [&mut s_os, &mut s_phys];
            let c = reseed_xdrbg512_from_sources(&mut drbg, &mut refs, policy, black_box(b"alpha"))
                .unwrap();
            black_box(c);
        });
    });

    group2.finish();
}

fn bench_multithreaded_contention(c: &mut Criterion) {
    const THREADS: usize = 8;
    const OPS_PER_THREAD: usize = 256;
    const SEED_BYTES: usize = 64; // ML-KEM-768/1024 keygen (d || z)

    let mut group = c.benchmark_group("multithreaded_8t_ml_kem_64b");
    group.warm_up_time(STD_WARMUP);
    group.measurement_time(STD_MEASUREMENT);
    group.sample_size(STD_SAMPLE_SIZE);
    group.throughput(Throughput::Bytes(
        (THREADS * OPS_PER_THREAD * SEED_BYTES) as u64,
    ));

    // Pre-warm all 4 shards of GlobalClathrateRbg
    std::thread::scope(|s| {
        for _ in 0..THREADS {
            s.spawn(|| {
                let mut w = [0u8; 32];
                GlobalClathrateRbg.fill(&mut w).unwrap();
            });
        }
    });

    let single_mutex = Arc::new(Mutex::new(
        ClathrateRbg256::new(ClathrateRbgConfig::default()).unwrap(),
    ));

    group.bench_function("single_mutex_ClathrateRbg256", |b| {
        b.iter(|| {
            std::thread::scope(|s| {
                for _ in 0..THREADS {
                    let lock_ref = Arc::clone(&single_mutex);
                    s.spawn(move || {
                        let mut buf = [0u8; SEED_BYTES];
                        for _ in 0..OPS_PER_THREAD {
                            lock_ref
                                .lock()
                                .unwrap()
                                .generate(black_box(&mut buf), &[])
                                .unwrap();
                            black_box(buf[0]);
                        }
                    });
                }
            });
        });
    });

    group.bench_function("4_shard_GlobalClathrateRbg", |b| {
        b.iter(|| {
            std::thread::scope(|s| {
                for _ in 0..THREADS {
                    s.spawn(|| {
                        let mut buf = [0u8; SEED_BYTES];
                        for _ in 0..OPS_PER_THREAD {
                            GlobalClathrateRbg.fill(black_box(&mut buf)).unwrap();
                            black_box(buf[0]);
                        }
                    });
                }
            });
        });
    });

    group.bench_function("OS_fill_entropy_syscall", |b| {
        b.iter(|| {
            std::thread::scope(|s| {
                for _ in 0..THREADS {
                    s.spawn(|| {
                        let mut buf = [0u8; SEED_BYTES];
                        for _ in 0..OPS_PER_THREAD {
                            OsPlatform::fill_os_entropy(black_box(&mut buf)).unwrap();
                            black_box(buf[0]);
                        }
                    });
                }
            });
        });
    });

    group.finish();
}

fn bench_thread_scaling_persistent(c: &mut Criterion) {
    const OPS_PER_THREAD: usize = 256;
    const SEED_BYTES: usize = 64;

    let mut group = c.benchmark_group("thread_scaling_persistent_64b");
    group.warm_up_time(STD_WARMUP);
    group.measurement_time(STD_MEASUREMENT);
    group.sample_size(STD_SAMPLE_SIZE);

    for &threads in &[1usize, 2, 4, 8, 12] {
        group.throughput(Throughput::Bytes(
            (threads * OPS_PER_THREAD * SEED_BYTES) as u64,
        ));

        // 1. Ideal uncontended baseline: dedicated ClathrateRbg256 per worker thread (equivalent default reseed policy)
        {
            let mut preinit: Vec<Option<ClathrateRbg256>> = (0..threads)
                .map(|_| Some(ClathrateRbg256::new(ClathrateRbgConfig::default()).unwrap()))
                .collect();
            let mut pool = PersistentBarrierPool::new(threads, |tid| {
                let mut local_rbg = preinit[tid].take().unwrap();
                Box::new(move || {
                    let mut buf = [0u8; SEED_BYTES];
                    for _ in 0..OPS_PER_THREAD {
                        local_rbg.generate(black_box(&mut buf), &[]).unwrap();
                        black_box(buf[0]);
                    }
                })
            });
            group.bench_with_input(
                BenchmarkId::new("per_thread_ClathrateRbg256", threads),
                &threads,
                |b, _| {
                    b.iter_custom(|iters| {
                        let t0 = std::time::Instant::now();
                        pool.execute_iters(iters);
                        t0.elapsed()
                    });
                },
            );
        }

        // 2. Process-wide 4-shard GlobalClathrateRbg work-stealing pool
        {
            let mut pool = PersistentBarrierPool::new(threads, |_| {
                let mut warm = [0u8; 32];
                GlobalClathrateRbg.fill(&mut warm).unwrap();
                Box::new(move || {
                    let mut buf = [0u8; SEED_BYTES];
                    for _ in 0..OPS_PER_THREAD {
                        GlobalClathrateRbg.fill(black_box(&mut buf)).unwrap();
                        black_box(buf[0]);
                    }
                })
            });
            group.bench_with_input(
                BenchmarkId::new("global_4shard_GlobalClathrateRbg", threads),
                &threads,
                |b, _| {
                    b.iter_custom(|iters| {
                        let t0 = std::time::Instant::now();
                        pool.execute_iters(iters);
                        t0.elapsed()
                    });
                },
            );
        }

        // 3. Single shared Mutex<ClathrateRbg256> contention baseline (equivalent default reseed policy)
        {
            let shared = Arc::new(Mutex::new(
                ClathrateRbg256::new(ClathrateRbgConfig::default()).unwrap(),
            ));
            let mut pool = PersistentBarrierPool::new(threads, |_| {
                let lock_ref = Arc::clone(&shared);
                Box::new(move || {
                    let mut buf = [0u8; SEED_BYTES];
                    for _ in 0..OPS_PER_THREAD {
                        lock_ref
                            .lock()
                            .unwrap()
                            .generate(black_box(&mut buf), &[])
                            .unwrap();
                        black_box(buf[0]);
                    }
                })
            });
            group.bench_with_input(
                BenchmarkId::new("single_mutex_ClathrateRbg256", threads),
                &threads,
                |b, _| {
                    b.iter_custom(|iters| {
                        let t0 = std::time::Instant::now();
                        pool.execute_iters(iters);
                        t0.elapsed()
                    });
                },
            );
        }

        // 4. Kernel OS CSPRNG syscall (`getentropy`) scaling across cores
        {
            let mut pool = PersistentBarrierPool::new(threads, |_| {
                Box::new(move || {
                    let mut buf = [0u8; SEED_BYTES];
                    for _ in 0..OPS_PER_THREAD {
                        OsPlatform::fill_os_entropy(black_box(&mut buf)).unwrap();
                        black_box(buf[0]);
                    }
                })
            });
            group.bench_with_input(
                BenchmarkId::new("os_getentropy_syscall", threads),
                &threads,
                |b, _| {
                    b.iter_custom(|iters| {
                        let t0 = std::time::Instant::now();
                        pool.execute_iters(iters);
                        t0.elapsed()
                    });
                },
            );
        }
    }

    group.finish();
}

fn bench_rng_typed_helpers(c: &mut Criterion) {
    let mut group = c.benchmark_group("typed_rng_helpers");
    group.warm_up_time(STD_WARMUP);
    group.measurement_time(STD_MEASUREMENT);
    group.sample_size(STD_SAMPLE_SIZE);

    group.bench_function("GlobalClathrateRng_u64", |b| {
        b.iter(|| black_box(GlobalClathrateRng.u64()));
    });
    group.bench_function("GlobalClathrateRng_uniform_u64", |b| {
        b.iter(|| black_box(GlobalClathrateRng.uniform_u64(black_box(1_000_003))));
    });
    group.bench_function("GlobalClathrateRng_uniform_u64_worst_threshold", |b| {
        b.iter(|| black_box(GlobalClathrateRng.uniform_u64(black_box((1u64 << 63) + 1))));
    });
    group.bench_function("GlobalClathrateRng_f64_01", |b| {
        b.iter(|| black_box(GlobalClathrateRng.f64_01()));
    });
    group.finish();
}

fn verify_persistent_barrier_pool_self_test() {
    use std::sync::atomic::AtomicUsize;

    // 1. Worker panic must catch, release end_barrier (no deadlock), and propagate to coordinator
    let healthy_runs = Arc::new(AtomicUsize::new(0));
    let hr = Arc::clone(&healthy_runs);
    let mut pool = PersistentBarrierPool::new(4, move |tid| {
        let hr_inner = Arc::clone(&hr);
        Box::new(move || {
            if tid == 2 {
                panic!("injected_worker_2_failure");
            }
            hr_inner.fetch_add(1, Ordering::Relaxed);
        })
    });
    let caught = catch_unwind(AssertUnwindSafe(|| {
        pool.execute_iters(3);
    }));
    let err = caught.expect_err("coordinator must propagate worker panic cleanly");
    let msg = panic_payload_message(err);
    assert!(
        msg.contains("worker 2 panicked: injected_worker_2_failure"),
        "unexpected panic message: {msg}"
    );
    assert_eq!(healthy_runs.load(Ordering::Relaxed), 3 * 3);

    // 2. Multi-round normal execution and checked Drop join
    let total = Arc::new(AtomicUsize::new(0));
    {
        let tot = Arc::clone(&total);
        let mut pool = PersistentBarrierPool::new(3, move |_| {
            let t = Arc::clone(&tot);
            Box::new(move || {
                t.fetch_add(1, Ordering::Relaxed);
            })
        });
        pool.execute_iters(4);
        pool.execute_iters(2);
    }
    assert_eq!(total.load(Ordering::Relaxed), 3 * (4 + 2));
}

criterion_group!(
    benches,
    bench_primitive_sponges,
    bench_single_thread_sizes,
    bench_bulk_and_autoreseed_amortization,
    bench_lifecycle_init_reseed_pr,
    bench_health_and_conditioning,
    bench_multithreaded_contention,
    bench_thread_scaling_persistent,
    bench_rng_typed_helpers
);

fn main() {
    if std::env::var("CLATHRATE_S7_POOL_SELFTEST").as_deref() == Ok("1") {
        verify_persistent_barrier_pool_self_test();
        println!("PersistentBarrierPool panic/deadlock self-test PASSED");
        return;
    }
    benches();
    Criterion::default().configure_from_args().final_summary();
}
