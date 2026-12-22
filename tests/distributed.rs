#![cfg(all(feature = "config-toml", feature = "cluster", feature = "outbound"))]
use serde::Deserialize;
use std::time::Duration;
use traffic_guard::{
    Config, ConfigError, Credentials, DestinationLimits, HttpOperation, OperationKind,
    OutboundPolicy, PeerConfig, Quota, ScopeLimits,
};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Scale {
    pods: Vec<u32>,
    max_senders: u32,
    fleet_burst: u32,
}
fn credentials(_: &str) -> Option<Credentials> {
    Credentials::new(
        "test-pod".into(),
        "127.0.0.1".parse().unwrap(),
        vec![47; 32],
    )
    .ok()
}
fn fixture(scale: &Scale, retry: bool) -> String {
    let min = scale.pods.iter().copied().min().unwrap().min(2);
    let mut output = String::new();
    for line in include_str!("../examples/fixtures/distributed.toml").lines() {
        let key = line.split_once(" = ").map(|(k, _)| k);
        let value = match key {
            Some("max_senders") => format!("max_senders = {}", scale.max_senders),
            Some("min_expected") => format!("min_expected = {min}"),
            Some("fleet_burst") => format!("fleet_burst = {}", scale.fleet_burst),
            Some("max_attempts") if !retry => "max_attempts = 1".into(),
            Some("retry_mode") if !retry => "retry_mode = \"never\"".into(),
            Some("backoff_min_ms" | "backoff_max_ms") if !retry => continue,
            _ => line.to_owned(),
        };
        output.push_str(&value);
        output.push('\n');
    }
    output
}
fn typed(scale: &Scale, retry: bool) -> Result<Config, ConfigError> {
    let ms = Duration::from_millis;
    let peer = PeerConfig {
        cluster_id: "orders-staging".into(),
        dns_name: "orders-egress.apps.svc.cluster.local.".into(),
        confirmation_dns_name: Some("orders-confirmation.apps.svc.cluster.local.".into()),
        udp_port: 7946,
        max_senders: scale.max_senders,
        min_expected: scale.pods.iter().copied().min().unwrap().min(2),
        tick_ms: 250,
        dns_refresh_ms: 5000,
        peer_stale_ms: 1500,
        stable_ms: 3000,
        dns_stale_ms: 15000,
        max_clock_skew_ms: 2000,
        credentials: credentials(""),
    };
    let quota = Quota::Peer {
        requests: 1000,
        period: ms(1000),
        headroom_bps: 1000,
        fleet_burst: scale.fleet_burst,
    };
    let destination = DestinationLimits {
        connect: ms(250),
        attempt: ms(900),
        response_bytes: 1048576,
        breaker: Some((5, ms(10000))),
    };
    let limits = ScopeLimits {
        floor_bps: 500,
        outstanding: 96,
        admission_wait: ms(500),
        total: ms(2000),
        request_bytes: 262144,
        feedback: Duration::from_secs(86400),
        policies: vec!["default".into(), "burst".into()],
        budget_bps: 1000,
        budget_capacity: 5,
        budget_initial: 1,
    };
    let read = if retry {
        OperationKind::SafeRead {
            min: ms(100),
            max: ms(500),
        }
    } else {
        OperationKind::Get
    };
    let policy = OutboundPolicy::new("partner", "https://api.partner.example")
        .defer_peer_start()
        .max_in_flight(32)
        .limits(destination)
        .peer_scope("partner_a".into(), quota, limits)
        .operation(HttpOperation {
            scope: "partner_a".into(),
            name: "create_order".into(),
            path: "/orders".into(),
            kind: OperationKind::Post,
        })
        .operation(HttpOperation {
            scope: "partner_a".into(),
            name: "read_order".into(),
            path: "/orders/{id}".into(),
            kind: read,
        });
    Config::builder().cluster(peer).outbound(policy).build()
}
#[test]
fn distributed_equivalence() {
    let path = std::env::var_os("SCALE").unwrap_or_else(|| "tests/fixtures/scale.toml".into());
    let scale: Scale = toml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert!(scale.pods.len() >= 2 && scale.pods.iter().all(|n| *n > 0 && *n <= scale.max_senders));
    for retry in [false, true] {
        let text = fixture(&scale, retry);
        let parsed = Config::from_toml_with_credentials(&text, credentials);
        let rust = typed(&scale, retry);
        assert_eq!(parsed, rust);
        if !cfg!(feature = "breaker") {
            assert_eq!(parsed, Err(ConfigError::MissingFeature("breaker")))
        } else if !cfg!(feature = "quota-headers") {
            assert_eq!(parsed, Err(ConfigError::MissingFeature("quota-headers")))
        } else if retry && !cfg!(feature = "retry") {
            assert_eq!(parsed, Err(ConfigError::MissingFeature("retry")))
        } else {
            parsed.unwrap();
        }
        assert_eq!(
            Config::from_toml_with_credentials(
                &text.replace("method = \"GET\"", "method = \"POST\""),
                credentials
            )
            .is_err(),
            retry || rust.is_err()
        );
    }
}
