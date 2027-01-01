//! End-to-end IPC + BrokerDaemon + mock provider latency and saturation benchmark.
//!
//! Prints nearest-rank p50, p95, p99, min, max, and throughput using only
//! synthetic fixture credentials and a local Unix socket / Windows named pipe.
//! No real provider endpoint, token, or Redis instance is touched.

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use nexus_ephemera::broker::{AuthorizedCall, BrokerError, SecureTransport, TransportReply};
use nexus_ephemera::enterprise::{WORKER_CAP, WorkerGate};
use nexus_ephemera::ipc::{BrokerDaemon, DaemonConfig, IpcError, NexusClient};
use tokio::sync::oneshot;

const BENCH_ENDPOINT: &str = "https://provider.example/bench";
const BENCH_HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

struct DelayTransport {
    delay: Duration,
    dispatches: Arc<AtomicUsize>,
}

impl SecureTransport for DelayTransport {
    fn dispatch(&mut self, _call: &AuthorizedCall<'_>) -> Result<TransportReply, BrokerError> {
        self.dispatches.fetch_add(1, Ordering::SeqCst);
        if !self.delay.is_zero() {
            std::thread::sleep(self.delay);
        }
        Ok(TransportReply { status: 204 })
    }
}

struct Stats {
    ok: usize,
    rate_limited: usize,
    errors: usize,
    min_us: u128,
    p50_us: u128,
    p95_us: u128,
    p99_us: u128,
    max_us: u128,
    wall_ms: f64,
    throughput_rps: f64,
}

fn summarize(
    samples: &mut [Duration],
    ok: usize,
    rate_limited: usize,
    errors: usize,
    wall: Duration,
) -> Stats {
    samples.sort();
    let pick = |pct: usize| -> u128 {
        if samples.is_empty() {
            return 0;
        }
        let idx = (pct * samples.len()).div_ceil(100).saturating_sub(1);
        samples[idx.min(samples.len() - 1)].as_micros()
    };
    let wall_secs = wall.as_secs_f64().max(1e-9);
    Stats {
        ok,
        rate_limited,
        errors,
        min_us: samples.first().map_or(0, Duration::as_micros),
        p50_us: pick(50),
        p95_us: pick(95),
        p99_us: pick(99),
        max_us: samples.last().map_or(0, Duration::as_micros),
        wall_ms: wall.as_secs_f64() * 1000.0,
        throughput_rps: ok as f64 / wall_secs,
    }
}

fn print_stats(label: &str, stats: &Stats) {
    println!(
        "{label}: ok={} rate_limited={} err={} min_us={} p50_us={} p95_us={} p99_us={} max_us={} wall_ms={:.2} throughput_rps={:.2}",
        stats.ok,
        stats.rate_limited,
        stats.errors,
        stats.min_us,
        stats.p50_us,
        stats.p95_us,
        stats.p99_us,
        stats.max_us,
        stats.wall_ms,
        stats.throughput_rps,
    );
}

fn unique_listen_endpoint(tag: &str) -> String {
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let short = &suffix[..8];
    #[cfg(windows)]
    {
        format!(r"\\.\pipe\nexus-bench-{tag}-{short}")
    }
    #[cfg(unix)]
    {
        std::env::temp_dir()
            .join(format!("nxb-{tag}-{short}.sock"))
            .to_string_lossy()
            .into_owned()
    }
}

fn bench_in_process_baseline(delay: Duration, count: usize) -> Stats {
    let dispatches = Arc::new(AtomicUsize::new(0));
    let mut transport = DelayTransport {
        delay,
        dispatches: Arc::clone(&dispatches),
    };
    let call = AuthorizedCall {
        target_endpoint: BENCH_ENDPOINT,
        payload_hash: BENCH_HASH,
        binding_digest_hex: BENCH_HASH,
        call_nonce: 1,
        issued_at_unix_ms: 0,
        idempotency_key: "baseline",
        nexus_signature: "",
    };
    let mut samples = Vec::with_capacity(count);
    let wall_start = Instant::now();
    for _ in 0..count {
        let t0 = Instant::now();
        let _ = transport.dispatch(&call);
        samples.push(t0.elapsed());
    }
    let wall = wall_start.elapsed();
    summarize(&mut samples, dispatches.load(Ordering::SeqCst), 0, 0, wall)
}

async fn bench_ipc_scenario(
    tag: &str,
    delay: Duration,
    total_requests: usize,
    concurrency: usize,
    warmup: usize,
) -> Result<(Stats, usize), String> {
    let listen = unique_listen_endpoint(tag);
    let dispatches = Arc::new(AtomicUsize::new(0));
    let server_dispatches = Arc::clone(&dispatches);
    let server_listen = listen.clone();
    let (ready_tx, ready_rx) = oneshot::channel::<Result<(), String>>();
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();

    // Run BrokerDaemon on a dedicated current_thread runtime, matching daemon_main.rs.
    let server = std::thread::Builder::new()
        .name(format!("bench-daemon-{tag}"))
        .spawn(move || -> Result<(), String> {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|err| format!("daemon runtime failed: {err}"))?;
            rt.block_on(async move {
                let config = DaemonConfig {
                    listen: server_listen,
                    allowlist: vec![BENCH_ENDPOINT.to_string()],
                    max_payload_bytes: 4096,
                    timeout: Duration::from_secs(10),
                    idempotency_ttl: Duration::from_secs(60),
                    single_use: false,
                };
                let mut synthetic_secret = b"bench-fixture-only-not-a-real-key".to_vec();
                let mut daemon = match BrokerDaemon::bind(
                    config,
                    &mut synthetic_secret,
                    DelayTransport {
                        delay,
                        dispatches: server_dispatches,
                    },
                )
                .await
                {
                    Ok(daemon) => daemon,
                    Err(err) => {
                        let msg = format!("daemon bind failed: {err}");
                        let _ = ready_tx.send(Err(msg.clone()));
                        return Err(msg);
                    }
                };
                let _ = ready_tx.send(Ok(()));
                loop {
                    tokio::select! {
                        _ = &mut stop_rx => break,
                        res = daemon.serve_one() => {
                            let _ = res;
                        }
                    }
                }
                daemon
                    .shutdown()
                    .map(|_| ())
                    .map_err(|err| format!("daemon shutdown failed: {err}"))
            })
        })
        .map_err(|err| format!("daemon thread spawn failed: {err}"))?;

    ready_rx
        .await
        .map_err(|_| "daemon ready channel closed".to_string())??;

    let client = Arc::new(
        NexusClient::new(listen.clone(), Duration::from_secs(15), 4096)
            .map_err(|err| format!("client init failed: {err}"))?,
    );

    // Warmup calls to prime the pipe/socket and worker path.
    for i in 0..warmup {
        let key = format!("warm-{tag}-{i}");
        let _ = client.execute(BENCH_ENDPOINT, BENCH_HASH, &key).await;
    }
    let before_dispatches = dispatches.load(Ordering::SeqCst);

    let next_idx = Arc::new(AtomicUsize::new(0));
    let sem_workers = concurrency.min(total_requests).max(1);
    let wall_start = Instant::now();
    let mut handles = Vec::with_capacity(sem_workers);
    for _ in 0..sem_workers {
        let client = Arc::clone(&client);
        let next_idx = Arc::clone(&next_idx);
        let tag = tag.to_string();
        handles.push(tokio::spawn(async move {
            let mut lat = Vec::new();
            let mut ok = 0usize;
            let mut limited = 0usize;
            let mut errs = 0usize;
            loop {
                let idx = next_idx.fetch_add(1, Ordering::SeqCst);
                if idx >= total_requests {
                    break;
                }
                let key = format!("b-{tag}-{idx}");
                let t0 = Instant::now();
                match client.execute(BENCH_ENDPOINT, BENCH_HASH, &key).await {
                    Ok(_) => {
                        ok += 1;
                        lat.push(t0.elapsed());
                    }
                    Err(IpcError::RateLimited) => {
                        limited += 1;
                    }
                    Err(_) => {
                        errs += 1;
                    }
                }
            }
            (lat, ok, limited, errs)
        }));
    }

    let mut all_samples = Vec::with_capacity(total_requests);
    let mut ok = 0usize;
    let mut limited = 0usize;
    let mut errs = 0usize;
    for handle in handles {
        let (lat, w_ok, w_lim, w_err) = handle
            .await
            .map_err(|err| format!("worker join failed: {err}"))?;
        all_samples.extend(lat);
        ok += w_ok;
        limited += w_lim;
        errs += w_err;
    }
    let wall = wall_start.elapsed();
    let after_dispatches = dispatches.load(Ordering::SeqCst);
    let _ = stop_tx.send(());
    let shutdown = server
        .join()
        .map_err(|_| "server thread panicked".to_string())?;
    shutdown?;

    let stats = summarize(&mut all_samples, ok, limited, errs, wall);
    Ok((stats, after_dispatches.saturating_sub(before_dispatches)))
}

fn bench_worker_gate_saturation() -> Result<(), String> {
    let gate = Arc::new(WorkerGate::new());
    let mut permits = Vec::with_capacity(WORKER_CAP);
    let mut acquire_lat = Vec::with_capacity(WORKER_CAP);
    let wall_acq = Instant::now();
    for i in 0..WORKER_CAP {
        let t0 = Instant::now();
        let permit = gate
            .try_acquire_owned()
            .map_err(|err| format!("expected permit {i} to succeed: {err}"))?;
        acquire_lat.push(t0.elapsed());
        permits.push(permit);
    }
    let acq_stats = summarize(&mut acquire_lat, permits.len(), 0, 0, wall_acq.elapsed());
    let occupied = gate.occupied();
    if occupied != WORKER_CAP {
        return Err(format!("expected occupied={WORKER_CAP}, got {occupied}"));
    }

    // Confirm 33rd..1032nd acquisitions deterministically shed with RateLimited.
    const SHED_PROBES: usize = 1000;
    let mut shed_lat = Vec::with_capacity(SHED_PROBES);
    let mut shed_ok = 0usize;
    let mut unexpected_admit = 0usize;
    let wall_shed = Instant::now();
    for _ in 0..SHED_PROBES {
        let t0 = Instant::now();
        match gate.try_acquire_owned() {
            Err(IpcError::RateLimited) => {
                shed_ok += 1;
                shed_lat.push(t0.elapsed());
            }
            _ => {
                unexpected_admit += 1;
            }
        }
    }
    let shed_stats = summarize(
        &mut shed_lat,
        shed_ok,
        0,
        unexpected_admit,
        wall_shed.elapsed(),
    );
    if unexpected_admit != 0 || shed_ok != SHED_PROBES {
        return Err(format!(
            "WorkerGate shedding violated: shed_ok={shed_ok}, unexpected_admit={unexpected_admit}"
        ));
    }

    drop(permits);
    if gate.occupied() != 0 {
        return Err(format!(
            "expected occupied=0 after drop, got {}",
            gate.occupied()
        ));
    }
    let _reacquired = gate
        .try_acquire_owned()
        .map_err(|err| format!("expected reacquire after release: {err}"))?;

    println!("worker_cap={WORKER_CAP}");
    print_stats("worker_gate_acquire_32", &acq_stats);
    print_stats("worker_gate_shed_overflow_1000", &shed_stats);
    Ok(())
}

fn main() {
    if let Err(err) = run() {
        eprintln!("ipc_e2e_bench error: {err}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .map_err(|err| format!("tokio runtime failed: {err}"))?;

    println!("=== baseline_in_process ===");
    print_stats(
        "baseline_0ms_n60",
        &bench_in_process_baseline(Duration::ZERO, 60),
    );
    print_stats(
        "baseline_10ms_n40",
        &bench_in_process_baseline(Duration::from_millis(10), 40),
    );
    print_stats(
        "baseline_50ms_n20",
        &bench_in_process_baseline(Duration::from_millis(50), 20),
    );

    println!("=== ipc_e2e_serial_daemon ===");
    rt.block_on(async {
        let (stats0, d0) = bench_ipc_scenario("d0c1", Duration::ZERO, 50, 1, 5).await?;
        print_stats(&format!("ipc_0ms_c1_n50_dispatches{d0}"), &stats0);

        let (burst, db) = bench_ipc_scenario("d0burst", Duration::ZERO, 100, 1, 0).await?;
        print_stats(&format!("ipc_0ms_c1_burst100_dispatches{db}"), &burst);

        for &conc in &[1usize, 4, 8, 16, 32, 40] {
            let tag = format!("d10c{conc}");
            let (stats, disp) =
                bench_ipc_scenario(&tag, Duration::from_millis(10), 40, conc, 2).await?;
            print_stats(&format!("ipc_10ms_c{conc}_n40_dispatches{disp}"), &stats);
        }

        for &conc in &[1usize, 4, 8, 16, 32, 40] {
            let tag = format!("d50c{conc}");
            let (stats, disp) =
                bench_ipc_scenario(&tag, Duration::from_millis(50), 40, conc, 2).await?;
            print_stats(&format!("ipc_50ms_c{conc}_n40_dispatches{disp}"), &stats);
        }
        Ok::<(), String>(())
    })?;

    println!("=== worker_gate_saturation ===");
    bench_worker_gate_saturation()?;

    Ok(())
}
