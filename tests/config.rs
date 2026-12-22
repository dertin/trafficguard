use traffic_guard::{Config, ConfigError, InboundPolicy, Quota};
#[cfg(feature = "config-toml")]
const INPUT: &str = include_str!("../examples/fixtures/inbound.toml");

#[test]
fn reject_empty_or_unsupported() {
    assert_eq!(
        Config::builder().build(),
        Err(ConfigError::Invalid("policies"))
    );
    let result = Config::builder()
        .inbound(InboundPolicy::new("orders").quota(Quota::local_per_second(0)))
        .build();
    let error = if cfg!(feature = "inbound") {
        ConfigError::Invalid("requests")
    } else {
        ConfigError::MissingFeature("inbound")
    };
    assert_eq!(result, Err(error));
}
#[cfg(feature = "config-toml")]
#[test]
fn invalid_input() {
    let dir = std::env::temp_dir().join(format!("traffic-guard-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("policy.toml");
    assert_eq!(
        Config::from_toml_file(&path),
        Err(ConfigError::Io(std::io::ErrorKind::NotFound))
    );
    std::fs::write(&path, [0xff]).unwrap();
    assert_eq!(
        Config::from_toml_file(&path),
        Err(ConfigError::Syntax(Some(0)))
    );
    std::fs::write(&path, vec![b' '; 1024 * 1024 + 1]).unwrap();
    assert_eq!(
        Config::from_toml_file(&path),
        Err(ConfigError::Invalid("document size"))
    );
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(dir).unwrap();
    for suffix in ["burst = 55", "secret = 'never-print-this'"] {
        let err = Config::from_toml_str(&format!("{INPUT}\n{suffix}")).unwrap_err();
        assert!(matches!(err, ConfigError::Syntax(Some(_))));
        assert!(!format!("{err:?} {err}").contains("never-print-this"));
    }
    if !cfg!(feature = "inbound") {
        assert_eq!(
            Config::from_toml_str(INPUT),
            Err(ConfigError::MissingFeature("inbound"))
        )
    }
}
#[cfg(all(feature = "config-toml", feature = "inbound"))]
#[test]
fn local_equivalence() {
    let q = Quota::Local {
        requests: 100,
        period: std::time::Duration::from_secs(1),
        burst: 10,
    };
    let rust = Config::builder()
        .inbound(InboundPolicy::new("orders_read").quota(q))
        .build()
        .unwrap();
    assert_eq!(Config::from_toml_str(INPUT).unwrap(), rust);
    for (old, new, field) in [
        ("seconds = 1", "seconds = 9223372036854775807", "period"),
        ("requests = 100", "requests = 0", "requests"),
    ] {
        assert_eq!(
            Config::from_toml_str(&INPUT.replace(old, new)),
            Err(ConfigError::Invalid(field))
        );
    }
}
#[cfg(all(feature = "config-toml", feature = "outbound"))]
#[test]
fn static_equivalence() {
    let policy = || {
        traffic_guard::OutboundPolicy::new("service_a", "https://a.example")
            .max_in_flight(32)
            .shared_quota(
                "a_global",
                Quota::StaticWindow {
                    windows: vec![(1000, std::time::Duration::from_secs(1))],
                    max_senders: 12,
                    headroom_bps: 0,
                },
            )
            .get("a_global", "read_order", "/orders/{id}")
    };
    let rust = Config::builder().outbound(policy()).build().unwrap();
    let text = include_str!("../examples/fixtures/outbound.toml");
    assert_eq!(
        Config::from_toml_str(&text.replace(
            "max_in_flight = 32",
            "max_in_flight = 32\ndefer_peer_start = true"
        )),
        Err(ConfigError::Invalid("deferred start requires peer quota"))
    );
    assert_eq!(Config::from_toml_str(text).unwrap(), rust);
    for enabled in [false, true] {
        let configured = Config::builder()
            .outbound(policy().coalesce_dns(enabled))
            .build()
            .unwrap();
        assert_eq!(configured == rust, !enabled);
        let toml = text.replace(
            "max_in_flight = 32",
            &format!("max_in_flight = 32\ncoalesce_dns = {enabled}"),
        );
        assert_eq!(Config::from_toml_str(&toml).unwrap(), configured);
    }
    assert_eq!(
        Config::from_toml_str(&text.replace("1000", "11")),
        Err(ConfigError::Invalid("windows.capacity"))
    );
}
#[cfg(all(feature = "config-toml", feature = "inbound"))]
#[test]
fn peer_requires_credentials() {
    let text = include_str!("../examples/fixtures/peer.toml");
    if !cfg!(feature = "cluster") {
        assert_eq!(
            Config::from_toml_str(text),
            Err(ConfigError::MissingFeature("cluster"))
        );
        return;
    }
    assert_eq!(
        Config::from_toml_str(text),
        Err(ConfigError::Invalid("cluster credentials"))
    );
    let resolve = |reference: &str| {
        assert_eq!(reference, "/var/run/traffic-guard/keys");
        traffic_guard::Credentials::new(
            "test-only-uid".into(),
            "127.0.0.1".parse().unwrap(),
            vec![123; 32],
        )
        .ok()
    };
    let config = Config::from_toml_with_credentials(text, resolve).unwrap();
    let debug = format!("{config:?}");
    assert!(!debug.contains("test-only-uid") && !debug.contains("123, 123"));
    assert!(traffic_guard::inbound::InboundHandle::new(config).is_err());
    assert_eq!(
        Config::from_toml_with_credentials(
            &text.replace("fleet_burst = 16", "fleet_burst = 1"),
            resolve
        ),
        Err(ConfigError::Invalid("fleet_burst"))
    );
}
