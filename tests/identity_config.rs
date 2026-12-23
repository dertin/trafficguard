#![cfg(all(feature = "inbound", feature = "config-toml"))]
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::SeqCst},
    },
    time::Duration,
};
use traffic_guard::{
    Config, Guard, InboundPolicy, KeyLimits, Quota,
    inbound::{Decision, Identity, InboundHandle},
};
#[path = "../scripts/observations.rs"]
mod report;
const STATIC: &str = r#"
[inbound.policies.orders]
mode="static_window"
key="tenant_user"
requests=120
seconds=60
max_senders=12
max_keys=20
idle_ttl_seconds=60
"#;
fn limits() -> KeyLimits {
    KeyLimits {
        max_keys: 20,
        idle: Duration::from_secs(60),
    }
}
#[test]
fn static_per_key() {
    let a = Config::from_toml_str(STATIC).unwrap();
    let b = Config::builder()
        .inbound(
            InboundPolicy::new("orders")
                .key_by("tenant_user", limits())
                .quota(Quota::StaticWindow {
                    windows: vec![(120, Duration::from_secs(60))],
                    max_senders: 12,
                    headroom_bps: 0,
                }),
        )
        .build()
        .unwrap();
    assert_eq!(a, b);
    let mut counts = Vec::new();
    for config in [a, b] {
        let time = Arc::new(AtomicU64::new(0));
        let clock = time.clone();
        let guard =
            InboundHandle::with_clock(config, move || Duration::from_secs(clock.load(SeqCst)))
                .unwrap();
        let policy = guard.policy("orders").unwrap();
        assert!(matches!(
            policy.check(Some(Identity([1; 32]))),
            Decision::Reject { .. }
        ));
        time.store(60, SeqCst);
        for k in [1, 2] {
            let mut grants = 0;
            for _ in 0..10 {
                grants += usize::from(policy.check(Some(Identity([k; 32]))) == Decision::Allow);
            }
            counts.push(grants);
            assert!(matches!(
                policy.check(Some(Identity([k; 32]))),
                Decision::Reject { .. }
            ));
        }
    }
    report::compare(
        "T30.002",
        "config::identity_modes",
        "config",
        "120 per minute M=12, two keys Rust and TOML",
        vec![10; 4],
        counts,
    );
    let invalid = |quota| {
        Config::builder()
            .inbound(
                InboundPolicy::new("orders")
                    .key_by("tenant_user", limits())
                    .quota(quota),
            )
            .build()
            .unwrap_err()
    };
    let window = |windows| Quota::StaticWindow {
        windows,
        max_senders: 12,
        headroom_bps: 0,
    };
    let zero = invalid(window(vec![(11, Duration::from_secs(60))]));
    let from_file = Config::from_toml_str(&STATIC.replace("120", "11")).unwrap_err();
    report::compare(
        "T30.006",
        "config::invalid_identity_modes",
        "config",
        "L=M-1",
        zero,
        from_file,
    );
    let ttl = invalid(window(vec![(120, Duration::from_secs(61))]));
    let ttl_file = Config::from_toml_str(
        &STATIC.replace("seconds=60\nmax_senders", "seconds=61\nmax_senders"),
    )
    .unwrap_err();
    let empty = invalid(window(vec![]));
    let burst = Config::from_toml_str(&format!("{STATIC}burst=1\n")).unwrap_err();
    report::compare(
        "T30.007",
        "config::invalid_identity_modes",
        "config",
        &format!("empty window {empty:?}, incompatible burst {burst:?}, short TTL"),
        ttl,
        ttl_file,
    );
    let peer = invalid(Quota::Peer {
        requests: 120,
        period: Duration::from_secs(60),
        fleet_burst: 12,
        headroom_bps: 0,
    });
    let peer_file = Config::from_toml_str(
        &STATIC
            .replace("static_window", "peer")
            .replace("max_senders=12", "fleet_burst=12"),
    )
    .unwrap_err();
    report::compare(
        "T30.005",
        "config::invalid_identity_modes",
        "config",
        &format!("peer by key {peer:?}, {peer_file:?}"),
        true,
        peer == peer_file,
    );
}
#[test]
fn local_without_runtime() {
    let source = STATIC
        .replace("static_window", "local")
        .replace("max_senders=12", "burst=1")
        .replace("requests=120", "requests=1");
    let a = Config::from_toml_str(&source).unwrap();
    let b = Config::builder()
        .inbound(
            InboundPolicy::new("orders")
                .key_by("tenant_user", limits())
                .quota(Quota::Local {
                    requests: 1,
                    period: Duration::from_secs(60),
                    burst: 1,
                }),
        )
        .build()
        .unwrap();
    assert_eq!(a, b);
    let mut decisions = Vec::new();
    for cfg in [a, b] {
        let policy = Guard::local(cfg).unwrap().policy("orders").unwrap();
        assert_eq!(policy.check(Some(Identity([4; 32]))), Decision::Allow);
        assert!(matches!(
            policy.check(Some(Identity([4; 32]))),
            Decision::Reject { .. }
        ));

        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        for _ in 0..2 {
            let mut work = std::pin::pin!(policy.check_async(Some(Identity([5; 32])), deadline));
            let result = work
                .as_mut()
                .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()));
            decisions.push(match result {
                std::task::Poll::Ready(Decision::Allow) => 200,
                std::task::Poll::Ready(Decision::Reject { .. }) => 429,
                _ => panic!("local decision unavailable"),
            });
        }
    }
    report::compare(
        "T30.001",
        "config::identity_modes",
        "config",
        "sync and async without runtime, two local instances",
        vec![200, 429, 200, 429],
        decisions,
    );
}
