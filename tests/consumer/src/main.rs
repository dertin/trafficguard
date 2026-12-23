use traffic_guard::{Config, InboundPolicy, Quota};

fn main() {
    let config = Config::builder()
        .inbound(InboundPolicy::new("orders").quota(Quota::local_per_second(1)))
        .build();
    #[cfg(not(feature = "inbound"))]
    assert_eq!(
        config,
        Err(traffic_guard::ConfigError::MissingFeature("inbound"))
    );
    #[cfg(feature = "inbound")]
    {
        use traffic_guard::inbound::{Decision, InboundHandle};
        let guard =
            InboundHandle::with_clock(config.unwrap(), || std::time::Duration::ZERO).unwrap();
        #[cfg(feature = "axum")]
        let _layer =
            traffic_guard::inbound::axum::RateLimitLayer::new(guard.policy("orders").unwrap());
        #[cfg(feature = "actix-web")]
        let _middleware =
            traffic_guard::inbound::actix::RateLimit::new(guard.policy("orders").unwrap());
        assert_eq!(guard.check("orders"), Decision::Allow);
        assert!(matches!(guard.check("orders"), Decision::Reject { .. }));
    }
    #[cfg(feature = "outbound")]
    let _call = traffic_guard::outbound::Call::new("read", "/orders/1");
    #[cfg(feature = "config-toml")]
    assert!(Config::from_toml_str("broken = [").is_err());
    #[cfg(feature = "cluster")]
    assert_ne!(
        traffic_guard::cluster::policy_id(1, "orders"),
        traffic_guard::cluster::policy_id(2, "orders")
    );
    #[cfg(feature = "keyed-cluster")]
    let _owner = traffic_guard::OwnerConfig::new(vec![7; 32], "v1");
}
