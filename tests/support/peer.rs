use std::time::Duration;
use traffic_guard::{
    Config, Credentials, InboundPolicy, PeerConfig, Quota, cluster::Guard, inbound::PolicyHandle,
};
pub async fn orders() -> PolicyHandle {
    let port = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let cfg = PeerConfig {
        cluster_id: "lab".into(),
        dns_name: "localhost.".into(),
        confirmation_dns_name: None,
        udp_port: port,
        max_senders: 4,
        min_expected: 2,
        tick_ms: 100,
        dns_refresh_ms: 500,
        peer_stale_ms: 400,
        stable_ms: 800,
        dns_stale_ms: 2000,
        max_clock_skew_ms: 500,
        credentials: Some(
            Credentials::new("pod-b".into(), [127, 0, 0, 1].into(), vec![17; 32]).unwrap(),
        ),
    };
    let policy = InboundPolicy::new("orders").quota(Quota::Peer {
        requests: 4,
        period: Duration::from_secs(1),
        fleet_burst: 4,
        headroom_bps: 0,
    });
    let config = Config::builder()
        .cluster(cfg)
        .inbound(policy)
        .build()
        .unwrap();
    let guard = Guard::start(config, 7).await.unwrap();
    guard.inbound.unwrap().policy("orders").unwrap()
}
