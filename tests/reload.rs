#![cfg(feature = "inbound")]
#[cfg(feature = "config-toml")]
#[path = "../scripts/observations.rs"]
mod report;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::time::Duration;
use traffic_guard::inbound::{Decision, InboundHandle};
use traffic_guard::{Config, InboundPolicy, Quota};
fn config(rate: u32) -> Config {
    Config::builder()
        .inbound(InboundPolicy::new("orders").quota(Quota::local_per_second(rate)))
        .build()
        .unwrap()
}
#[test]
fn reload_preserves_debt() {
    let time = Arc::new(AtomicU64::new(0));
    let clock = time.clone();
    let guard = InboundHandle::with_clock(config(2), move || {
        Duration::from_millis(clock.load(Ordering::SeqCst))
    })
    .unwrap();
    let worker = guard.clone();
    assert_eq!(worker.check("orders"), Decision::Allow);
    time.store(250, Ordering::SeqCst);
    assert!(guard.reload(config(3)).is_err());
    assert_eq!(worker.generation(), Some(1));
    assert_eq!(
        worker.check("orders"),
        Decision::Reject {
            policy: "orders",
            retry_after: Duration::from_millis(250)
        }
    );
    assert_eq!(guard.reload(config(1)), Ok(2));
    assert_eq!(
        worker.check("orders"),
        Decision::Reject {
            policy: "orders",
            retry_after: Duration::from_millis(500)
        }
    );
    time.store(750, Ordering::SeqCst);
    assert_eq!(worker.check("orders"), Decision::Allow);
}
#[test]
fn shared_process_limit() {
    let guard = InboundHandle::with_clock(config(1), || Duration::ZERO).unwrap();
    let workers: Vec<_> = (0..32)
        .map(|_| {
            let worker = guard.clone();
            std::thread::spawn(move || worker.check("orders"))
        })
        .collect();
    assert_eq!(
        workers
            .into_iter()
            .map(|w| w.join().unwrap())
            .filter(|d| *d == Decision::Allow)
            .count(),
        1
    );
}

#[test]
fn key_pressure_preserves_debt() {
    use traffic_guard::{KeyLimits, inbound::Identity};
    let time = Arc::new(AtomicU64::new(0));
    let clock = time.clone();
    let make = || {
        Config::builder()
            .inbound(
                InboundPolicy::new("user")
                    .quota(Quota::local_per_second(1))
                    .by_identity(KeyLimits {
                        max_keys: 2,
                        idle: Duration::from_millis(10),
                    }),
            )
            .build()
            .unwrap()
    };
    let guard = InboundHandle::with_clock(make(), move || {
        Duration::from_millis(clock.load(Ordering::SeqCst))
    })
    .unwrap();
    let check = |n| guard.check_identity("user", Some(Identity([n; 32])));
    assert_eq!(guard.check("user"), Decision::Unavailable);
    assert_eq!(check(1), Decision::Allow);
    assert_eq!(check(2), Decision::Allow);
    time.store(100, Ordering::SeqCst);
    guard.reload(make()).unwrap();
    assert_eq!(check(3), Decision::Unavailable);
    assert_eq!(
        check(1),
        Decision::Reject {
            policy: "user",
            retry_after: Duration::from_millis(900)
        }
    );
    time.store(1000, Ordering::SeqCst);
    assert_eq!(check(3), Decision::Allow);
    assert_eq!(check(2), Decision::Allow);
    assert!(matches!(check(3), Decision::Reject { .. }));
}

#[test]
fn observation_is_independent() {
    let config = Config::builder()
        .inbound(
            InboundPolicy::new("monitor")
                .quota(Quota::local_per_second(1))
                .observe_only(),
        )
        .inbound(InboundPolicy::new("live").quota(Quota::local_per_second(1)))
        .build()
        .unwrap();
    let handle = InboundHandle::with_clock(config, || Duration::ZERO).unwrap();
    for _ in 0..10 {
        assert_eq!(handle.check("monitor"), Decision::Allow)
    }
    assert_eq!(handle.would_reject("monitor"), Some(9));
    assert_eq!(handle.check("live"), Decision::Allow);
    assert!(matches!(handle.check("live"), Decision::Reject { .. }));
}

#[cfg(feature = "config-toml")]
#[test]
fn equivalent_sources() {
    struct Dto {
        rate: u32,
        burst: u32,
    }
    impl TryFrom<Dto> for Config {
        type Error = traffic_guard::ConfigError;
        fn try_from(dto: Dto) -> Result<Self, Self::Error> {
            Config::builder()
                .inbound(InboundPolicy::new("orders_read").quota(Quota::Local {
                    requests: dto.rate,
                    period: Duration::from_secs(1),
                    burst: dto.burst,
                }))
                .build()
        }
    }
    let rust = Config::builder()
        .inbound(InboundPolicy::new("orders_read").quota(Quota::Local {
            requests: 100,
            period: Duration::from_secs(1),
            burst: 10,
        }))
        .build()
        .unwrap();
    let text = Config::from_toml_str(include_str!("../examples/fixtures/inbound.toml")).unwrap();
    let file = Config::from_toml_file("examples/fixtures/inbound.toml").unwrap();
    let dto = Config::try_from(Dto {
        rate: 100,
        burst: 10,
    })
    .unwrap();
    for config in [&text, &file, &dto] {
        assert_eq!(*config, rust)
    }
    for (id, config) in ["T22.001", "T22.002", "T22.003", "T22.004"]
        .into_iter()
        .zip([rust, text, file, dto])
    {
        let time = Arc::new(AtomicU64::new(0));
        let clock = time.clone();
        let handle = InboundHandle::with_clock(config, move || {
            Duration::from_millis(clock.load(Ordering::SeqCst))
        })
        .unwrap();
        for _ in 0..10 {
            assert_eq!(handle.check("orders_read"), Decision::Allow)
        }
        let mut waits = Vec::new();
        for elapsed in [0, 1, 9] {
            time.store(elapsed, Ordering::SeqCst);
            let decision = handle.check("orders_read");
            if let Decision::Reject { retry_after, .. } = &decision {
                waits.push(retry_after.as_millis());
            }
            assert_eq!(
                decision,
                Decision::Reject {
                    policy: "orders_read",
                    retry_after: Duration::from_millis(10 - elapsed)
                }
            );
        }
        time.store(10, Ordering::SeqCst);
        assert_eq!(handle.check("orders_read"), Decision::Allow);
        report::compare(
            id,
            "config::equivalent_sources",
            "config",
            "debt after burst, milliseconds",
            vec![10, 9, 1],
            waits,
        );
    }
}

#[test]
fn resolved_policy_keeps_debt_after_reload() {
    let guard = InboundHandle::with_clock(config(2), || Duration::ZERO).unwrap();
    assert!(guard.policy("typo").is_err());
    let first = guard.policy("orders").unwrap();
    let second = guard.policy("orders").unwrap();
    assert_eq!(first.check(None), Decision::Allow);
    guard.reload(config(1)).unwrap();
    for handle in [second, first.clone()] {
        assert_eq!(
            handle.check(None),
            Decision::Reject {
                policy: "orders",
                retry_after: Duration::from_secs(1)
            }
        );
    }
}

#[test]
fn full_table_respects_debt_idle_and_a_shorter_recovery_after_reload() {
    use traffic_guard::{KeyLimits, inbound::Identity};
    let time = Arc::new(AtomicU64::new(0));
    let clock = time.clone();
    let make = |burst| {
        Config::builder()
            .inbound(
                InboundPolicy::new("user")
                    .quota(Quota::Local {
                        requests: 3,
                        period: Duration::from_secs(1),
                        burst,
                    })
                    .by_identity(KeyLimits {
                        max_keys: 1,
                        idle: Duration::from_millis(10),
                    }),
            )
            .build()
            .unwrap()
    };
    let guard = InboundHandle::with_clock(make(2), move || {
        Duration::from_nanos(clock.load(Ordering::SeqCst))
    })
    .unwrap();
    let check = |key| guard.check_identity("user", Some(Identity([key; 32])));
    assert_eq!(check(1), Decision::Allow);
    assert_eq!(check(1), Decision::Allow);
    time.store(100_000_000, Ordering::SeqCst);
    assert_eq!(check(2), Decision::Unavailable);
    assert_eq!(guard.reload(make(1)), Ok(2));
    time.store(333_333_333, Ordering::SeqCst);
    assert_eq!(check(2), Decision::Unavailable);
    time.store(333_333_334, Ordering::SeqCst);
    assert_eq!(check(2), Decision::Allow);
    assert_eq!(check(1), Decision::Unavailable);
    time.store(666_666_668, Ordering::SeqCst);
    assert_eq!(check(1), Decision::Allow);
    let m = guard.metrics("user").unwrap();
    assert_eq!((m.keys_active, m.key_overflow), (1, 3));
}

#[test]
fn idle_eviction_wraps_and_new_access_postpones_removal() {
    use traffic_guard::{KeyLimits, inbound::Identity};
    for quota in [
        Quota::local_per_second(100),
        Quota::StaticWindow {
            windows: vec![(100, Duration::from_millis(10))],
            max_senders: 1,
            headroom_bps: 0,
        },
    ] {
        let time = Arc::new(AtomicU64::new(0));
        let clock = time.clone();
        let config = Config::builder()
            .inbound(
                InboundPolicy::new("user")
                    .quota(quota)
                    .by_identity(KeyLimits {
                        max_keys: 2,
                        idle: Duration::from_millis(100),
                    }),
            )
            .build()
            .unwrap();
        let guard = InboundHandle::with_clock(config, move || {
            Duration::from_millis(clock.load(Ordering::SeqCst))
        })
        .unwrap();
        let check = |key| guard.check_identity("user", Some(Identity([key; 32])));
        assert_ne!(check(2), Decision::Unavailable);
        assert_ne!(check(3), Decision::Unavailable);
        time.store(90, Ordering::SeqCst);
        assert_eq!(check(4), Decision::Unavailable);
        assert_ne!(check(2), Decision::Unavailable);
        time.store(100, Ordering::SeqCst);
        assert_eq!(check(4), Decision::Allow);
        assert_eq!(check(3), Decision::Unavailable);
        time.store(189, Ordering::SeqCst);
        assert_eq!(check(1), Decision::Unavailable);
        time.store(190, Ordering::SeqCst);
        assert_eq!(check(1), Decision::Allow);
        assert_eq!(guard.metrics("user").unwrap().keys_active, 2);
    }
}
