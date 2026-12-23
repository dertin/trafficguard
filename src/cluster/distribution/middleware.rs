use super::*;
use crate::{Credentials, InboundPolicy, PeerConfig, inbound::PolicyHandle};
use std::sync::atomic::{AtomicUsize, Ordering};
mod report {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/scripts/observations.rs"
    ));
}

async fn node(index: u8, port: u16, incoming: bool, outgoing: bool) -> Guard {
    let cfg = PeerConfig {
        cluster_id: "lab".into(),
        dns_name: "control.loopback.invalid.".into(),
        confirmation_dns_name: None,
        udp_port: port,
        max_senders: 4,
        min_expected: 2,
        tick_ms: 50,
        dns_refresh_ms: 200,
        peer_stale_ms: 500,
        stable_ms: 600,
        dns_stale_ms: 1500,
        max_clock_skew_ms: 500,
        credentials: Some(
            Credentials::new(
                format!("pod-{index}"),
                [127, 0, 0, index].into(),
                vec![17; 32],
            )
            .unwrap(),
        ),
    };
    let quota = || Quota::Peer {
        requests: 20,
        period: Duration::from_secs(1),
        fleet_burst: 4,
        headroom_bps: 0,
    };
    let mut config = Config::builder().cluster(cfg);
    if incoming {
        config = config.inbound(InboundPolicy::new("orders").quota(quota()));
    }
    if outgoing {
        #[cfg(feature = "outbound")]
        {
            config = config.outbound(
                crate::OutboundPolicy::new("test", "https://first.invalid")
                    .max_in_flight(1)
                    .shared_quota("orders", quota())
                    .get("orders", "read", "/orders/{id}"),
            );
        }
    }
    Guard::start(config.build().unwrap(), 7).await.unwrap()
}

#[cfg(feature = "axum")]
async fn axum_request(policy: PolicyHandle, calls: Arc<AtomicUsize>) -> u16 {
    use axum::{Router, body::Body, http::Request, routing::get};
    use tower::ServiceExt;
    let app = Router::new()
        .route(
            "/",
            get(move || {
                calls.fetch_add(1, Ordering::SeqCst);
                async { "ok" }
            }),
        )
        .route_layer(crate::inbound::axum::RateLimitLayer::new(policy));
    app.oneshot(Request::new(Body::empty()))
        .await
        .unwrap()
        .status()
        .as_u16()
}
#[cfg(feature = "actix-web")]
async fn actix_request(policy: PolicyHandle, calls: Arc<AtomicUsize>) -> u16 {
    use actix_web::{App, test, web};
    let app = test::init_service(
        App::new()
            .wrap(crate::inbound::actix::RateLimit::new(policy))
            .route(
                "/",
                web::get().to(move || {
                    calls.fetch_add(1, Ordering::SeqCst);
                    async { "ok" }
                }),
            ),
    )
    .await;
    test::call_service(&app, test::TestRequest::get().to_request())
        .await
        .status()
        .as_u16()
}

#[tokio::test]
async fn peer_direction() {
    let full = cfg!(all(
        feature = "outbound",
        feature = "axum",
        feature = "actix-web"
    ));
    let (base, profile) = if full {
        (7, "full")
    } else if cfg!(feature = "axum") {
        (1, "axum+cluster")
    } else {
        (4, "actix+cluster")
    };
    let mut rejections = Vec::new();
    let mut policies = Vec::new();
    let mut expected = Vec::new();
    let mut rates = Vec::new();
    for (incoming, outgoing) in [(true, false), (false, true), (true, true)] {
        if outgoing && !full {
            continue;
        }
        let port = crate::cluster::test_port();
        let a = node(1, port, incoming, outgoing).await;
        let b = node(2, port, incoming, outgoing).await;
        if incoming {
            let calls = Arc::new(AtomicUsize::new(0));
            let policy = || a.inbound.as_ref().unwrap().policy("orders").unwrap();
            #[cfg(feature = "axum")]
            rejections.push((
                axum_request(policy(), calls.clone()).await,
                calls.load(Ordering::SeqCst),
            ));
            #[cfg(feature = "actix-web")]
            rejections.push((
                actix_request(policy(), calls.clone()).await,
                calls.load(Ordering::SeqCst),
            ));
            #[cfg(feature = "outbound")]
            if let Some(client) = &a.outbound {
                assert_eq!(client.snapshot().unwrap().metrics.transport_started, 0);
            }
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            while a.control.mode().unwrap() != Mode::Healthy
                || b.control.mode().unwrap() != Mode::Healthy
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        let directions: Vec<u8> = (1..=2)
            .filter(|d| if *d == 1 { incoming } else { outgoing })
            .collect();
        for _ in 0..20 {
            for &d in &directions {
                for (sender, offers) in [
                    (&a, if d == 1 { 9 } else { 1 }),
                    (&b, if d == 2 { 9 } else { 1 }),
                ] {
                    for _ in 0..offers {
                        sender.control.admit_with_demand(policy_id(d, "orders"));
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        for (local, other) in [(&a, 2), (&b, 1)] {
            let state = local.control.shared.lock().unwrap();
            let (sample, _) = state.sample([127, 0, 0, other].into()).unwrap();
            let mut received = Vec::new();
            for record in &sample.records {
                if record.direction == 3 {
                    assert!(outgoing);
                    assert_eq!(record.demand, 0);
                } else {
                    assert_eq!(record.id, policy_id(record.direction, "orders"));
                    assert!(record.demand > 0);
                    received.push(record.direction);
                }
            }
            received.sort_unstable();
            policies.push(received);
            expected.push(directions.clone());
        }
        for d in directions {
            let rate =
                |g: &Guard| g.control.shared.lock().unwrap().flows[&policy_id(d, "orders")].rate;
            let (left, right) = (rate(&a), rate(&b));
            rates.push(if d == 1 { left > right } else { right > left });
        }
        assert!(a.shutdown(Duration::from_secs(1)).await);
        assert!(b.shutdown(Duration::from_secs(1)).await);
    }
    let test = "middleware::peer_direction";
    let adapters = usize::from(cfg!(feature = "axum")) + usize::from(cfg!(feature = "actix-web"));
    report::compare(
        &format!("T21.{base:03}"),
        test,
        profile,
        "opposite demand on two real UDP peers",
        vec![true; if full { 4 } else { 1 }],
        rates,
    );
    report::compare(
        &format!("T21.{:03}", base + 1),
        test,
        profile,
        "empty peer quota before handlers",
        vec![(429, 0); adapters * (1 + usize::from(full))],
        rejections,
    );
    report::compare(
        &format!("T21.{:03}", base + 2),
        test,
        profile,
        "only enabled aggregate records",
        expected,
        policies,
    );
}
