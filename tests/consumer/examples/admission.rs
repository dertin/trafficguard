//! Compare one worker with four sharing a policy. Fixed clock isolates the
//! lookup and debit costs and makes the exact number of grants reproducible.
#[cfg(not(feature = "inbound"))]
fn main() {
    eprintln!("Enable inbound for the admission benchmark.");
    std::process::exit(2);
}

#[cfg(feature = "inbound")]
fn main() {
    use std::{
        sync::Barrier,
        time::{Duration, Instant},
    };
    use traffic_guard::{
        Config, InboundPolicy, KeyLimits, Quota,
        inbound::{Decision, Identity, InboundHandle},
    };
    const COUNT: usize = 65536;
    println!("workers,keys,calls,allowed,p50_ns,p95_ns,p99_ns,wall_ns");
    for workers in [1, 4] {
        for keys in [0, 1, 1024] {
            let mut policy = InboundPolicy::new("orders").quota(Quota::StaticWindow {
                windows: vec![(120, Duration::from_secs(60))],
                max_senders: 12,
                headroom_bps: 0,
            });
            if keys == 0 {
                policy = InboundPolicy::new("orders").quota(Quota::Local {
                    requests: 10,
                    period: Duration::from_secs(1),
                    burst: 10,
                });
            } else {
                policy = policy.key_by(
                    "tenant_user",
                    KeyLimits {
                        max_keys: 1024,
                        idle: Duration::from_secs(60),
                    },
                );
            }
            let config = Config::builder().inbound(policy).build().unwrap();
            let time = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
            let clock = time.clone();
            let guard = InboundHandle::with_clock(config, move || {
                Duration::from_secs(clock.load(std::sync::atomic::Ordering::Relaxed))
            })
            .unwrap();
            time.store(60, std::sync::atomic::Ordering::Relaxed);
            let handle = guard.policy("orders").unwrap();
            let barrier = Barrier::new(workers + 1);
            let mut samples = Vec::with_capacity(COUNT);
            let mut allowed = 0;
            let elapsed = std::thread::scope(|scope| {
                let tasks: Vec<_> = (0..workers)
                    .map(|worker| {
                        let handle = handle.clone();
                        let barrier = &barrier;
                        scope.spawn(move || {
                            let mut times = Vec::with_capacity(COUNT / workers);
                            let mut grants = 0;
                            barrier.wait();
                            for index in (worker..COUNT).step_by(workers) {
                                let identity = (keys != 0).then(|| {
                                    let mut key = [0; 32];
                                    key[..8]
                                        .copy_from_slice(&((index % keys) as u64).to_be_bytes());
                                    Identity(key)
                                });
                                let start = Instant::now();
                                let decision = handle.check(identity);
                                times.push(start.elapsed().as_nanos());
                                match decision {
                                    Decision::Allow => grants += 1,
                                    Decision::Reject { .. } => {}
                                    Decision::Unavailable => panic!("unexpected unavailable"),
                                }
                            }
                            (times, grants)
                        })
                    })
                    .collect();
                let start = Instant::now();
                barrier.wait();
                for task in tasks {
                    let (times, count) = task.join().unwrap();
                    samples.extend(times);
                    allowed += count;
                }
                start.elapsed()
            });
            assert_eq!(allowed, 10 * keys.max(1));
            assert_eq!(samples.len(), COUNT);
            samples.sort_unstable();
            let percentile = |p: usize| samples[(p * COUNT).div_ceil(100) - 1];
            println!(
                "{workers},{keys},{COUNT},{allowed},{},{},{},{}",
                percentile(50),
                percentile(95),
                percentile(99),
                elapsed.as_nanos()
            );
        }
    }
}
