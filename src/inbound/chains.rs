#[path = "../../scripts/observations.rs"]
mod report;
use super::{Identity, InboundHandle, VerifiedIdentities};
use crate::{Config, Credentials, Guard, InboundPolicy, KeyLimits, OwnerConfig, PeerConfig, Quota};
use std::time::Duration;
fn port() -> u16 {
    crate::cluster::test_port()
}
async fn pair() -> Vec<InboundHandle> {
    let cp = port();
    let mut rp = port();
    while rp == cp {
        rp = port();
    }
    let mut pair = Vec::new();
    for i in 1..=2 {
        let cfg = PeerConfig {
            cluster_id: "lab".into(),
            dns_name: "control.loopback.invalid.".into(),
            confirmation_dns_name: None,
            udp_port: cp,
            max_senders: 4,
            min_expected: 2,
            tick_ms: 25,
            dns_refresh_ms: 100,
            peer_stale_ms: 250,
            stable_ms: 300,
            dns_stale_ms: 500,
            max_clock_skew_ms: 500,
            credentials: Some(
                Credentials::new(format!("pod-{i}"), [127, 0, 0, i].into(), vec![9; 32]).unwrap(),
            ),
        };
        let mut builder = Config::builder().cluster(cfg).owner(
            OwnerConfig::new(vec![17; 32], "v1")
                .udp_port(rp)
                .timeout(Duration::from_millis(200)),
        );
        for name in SCHEMAS.into_iter().chain(["shadow"]) {
            let p = InboundPolicy::new(name)
                .key_by(
                    if name == "shadow" { "api_key_id" } else { name },
                    KeyLimits {
                        max_keys: 100,
                        idle: Duration::from_secs(2),
                    },
                )
                .quota(Quota::keyed_owner(1, Duration::from_secs(1)));
            builder = builder.inbound(if name == "shadow" {
                p.observe_only()
            } else {
                p
            });
        }
        pair.push(Guard::start(builder.build().unwrap(), 1).await.unwrap());
    }
    // A common view must be established before the cold-owner window starts.
    // A sleep measured from process startup races the initial DNS exchange.
    tokio::time::timeout(Duration::from_secs(6), async {
        let mut stable = None;
        loop {
            if pair
                .iter()
                .all(|g| g.control.mode().unwrap() == crate::cluster::Mode::Healthy)
            {
                let since = stable.get_or_insert_with(tokio::time::Instant::now);
                if since.elapsed() >= Duration::from_millis(1100) {
                    break;
                }
            } else {
                stable = None;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("pair failed to establish a stable view");
    pair.into_iter().map(|g| g.inbound.unwrap()).collect()
}
const NAMES: [&str; 4] = ["tenant", "shadow", "api_key_id", "tenant_user"];
fn cases(guard: &InboundHandle) -> Vec<(VerifiedIdentities, u16)> {
    let mut items = Vec::new();
    for (values, status) in [
        ([1, 1, 1, 0], 503),
        ([1, 1, 1, 1], 200),
        ([1, 1, 2, 2], 429),
        ([2, 1, 1, 2], 429),
        ([3, 1, 2, 1], 429),
        ([4, 1, 3, 2], 200),
        ([5, 5, 5, 5], 503),
        ([5, 6, 6, 6], 429),
        ([6, 7, 5, 6], 429),
        ([7, 8, 7, 5], 200),
    ] {
        let mut identities = VerifiedIdentities::default();
        for (name, value) in NAMES.into_iter().zip(values) {
            if value > 0 {
                identities.insert(&guard.policy(name).unwrap(), Identity([value; 32]));
            }
        }
        if values == [5; 4] {
            identities.2 = Some("api_key_id");
        }
        if items.len() == 1 {
            items.push((
                identities.clone().with_deadline(std::time::Instant::now()),
                503,
            ));
        }
        items.push((identities, status));
    }
    items
}
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

fn totals(guard: &InboundHandle) -> [u64; 6] {
    let [a, b, c] =
        ["tenant", "api_key_id", "tenant_user"].map(|name| guard.metrics(name).unwrap());
    [
        a.allowed, a.rejected, b.allowed, b.rejected, c.allowed, c.rejected,
    ]
}
fn ordered(adapter: &str, index: usize, status: u16, calls: usize, deltas: [u64; 6]) {
    let (id, label, expected) = match index {
        2 => (5, "all granted", (200, 1, [1, 0, 1, 0, 1, 0])),
        3 => (1, "tenant exhausted", (429, 0, [0, 1, 0, 0, 0, 0])),
        4 => (2, "key exhausted", (429, 0, [1, 0, 0, 1, 0, 0])),
        5 => (3, "user exhausted", (429, 0, [1, 0, 1, 0, 0, 1])),
        7 => (
            6,
            "common deadline before user",
            (503, 0, [1, 0, 1, 0, 0, 0]),
        ),
        _ => return,
    };
    let offset = if adapter == "axum" { 0 } else { 6 };
    report::compare(
        &format!("T26.{:03}", id + offset),
        "middleware::ordered_chain",
        &format!("{adapter}/keyed_owner"),
        label,
        expected,
        (status, calls, deltas),
    );
}
fn shadow_request(guard: &InboundHandle, value: u8) -> VerifiedIdentities {
    let mut ids = VerifiedIdentities::default();
    for name in ["tenant", "shadow", "tenant_user"] {
        ids.insert(
            &guard.policy(name).unwrap(),
            Identity([if name == "shadow" { 1 } else { value }; 32]),
        );
    }
    ids
}
fn shadow(adapter: &str, rows: Vec<(u16, usize, [u64; 6], u64, bool)>) {
    report::compare(
        if adapter == "axum" {
            "T26.004"
        } else {
            "T26.010"
        },
        "middleware::shadow_chain",
        &format!("{adapter}/keyed_owner"),
        "without and with exhausted API key shadow",
        vec![
            (200, 1, [1, 0, 0, 0, 1, 0], 0, false),
            (200, 1, [1, 0, 0, 0, 1, 0], 1, false),
        ],
        rows,
    );
}
#[cfg(all(feature = "axum", feature = "quota-headers"))]
#[tokio::test]
async fn axum_owner_advertises_only_enforced_available_decisions() {
    use axum::{Router, body::Body, extract::Request, routing::get};
    use tower::ServiceExt;
    let guards = pair().await;
    let advertised = Some("\"public\";q=1;w=1");
    for (name, expected) in [
        (
            "tenant",
            [(503, None), (200, advertised), (429, advertised)],
        ),
        ("shadow", [(503, None), (200, None), (200, None)]),
    ] {
        let policy = guards[0].policy(name).unwrap();
        let layer = super::axum::RateLimitLayer::new(policy)
            .publish_ietf12("public")
            .unwrap();
        let app = Router::new()
            .route("/", get(async || "ok"))
            .route_layer(layer);
        for (has_id, (status, header)) in [false, true, true].into_iter().zip(expected) {
            let mut req = Request::new(Body::empty());
            if has_id {
                req.extensions_mut().insert(Identity([19; 32]));
            }
            let response = app.clone().oneshot(req).await.unwrap();
            assert_eq!(response.status(), status);
            let value = response
                .headers()
                .get("ratelimit-policy")
                .map(|v| v.to_str().unwrap());
            assert_eq!(value, header);
        }
    }
}

#[cfg(feature = "axum")]
#[tokio::test]
async fn axum_chain() {
    use axum::{Router, body::Body, extract::Request, routing::get};
    use tower::ServiceExt;
    let guards = pair().await;
    let guard = &guards[0];
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    let app = Router::new()
        .route(
            "/",
            get(move || {
                counter.fetch_add(1, Ordering::SeqCst);
                async { "ok" }
            }),
        )
        .route_layer(super::axum::RateLimitLayer::new(
            guard.chain(NAMES).unwrap(),
        ));
    for (i, (ids, status)) in cases(guard).into_iter().enumerate() {
        let before = totals(guard);
        calls.store(0, Ordering::SeqCst);
        let mut request = Request::new(Body::empty());
        request.extensions_mut().insert(ids);
        let response = app.clone().oneshot(request).await.unwrap();
        let after = totals(guard);
        ordered(
            "axum",
            i,
            response.status().as_u16(),
            calls.load(Ordering::SeqCst),
            std::array::from_fn(|j| after[j] - before[j]),
        );
        assert_eq!(response.status(), status);
    }
    assert_eq!(guard.would_reject("shadow"), Some(3));
    let mut rows = Vec::new();
    for (value, names) in [
        (101, vec!["tenant", "tenant_user"]),
        (102, vec!["tenant", "shadow", "tenant_user"]),
    ] {
        let ids = shadow_request(guard, value);
        let count = guard.would_reject("shadow").unwrap();
        let before = totals(guard);
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        let app = Router::new()
            .route(
                "/",
                get(move || {
                    counter.fetch_add(1, Ordering::SeqCst);
                    async { "ok" }
                }),
            )
            .route_layer(super::axum::RateLimitLayer::new(
                guard.chain(names).unwrap(),
            ));
        let mut request = Request::new(Body::empty());
        request.extensions_mut().insert(ids);
        let response = app.clone().oneshot(request).await.unwrap();
        let after = totals(guard);
        let fields = ["ratelimit", "ratelimit-policy", "retry-after"]
            .iter()
            .any(|n| response.headers().contains_key(*n));
        rows.push((
            response.status().as_u16(),
            calls.load(Ordering::SeqCst),
            std::array::from_fn(|j| after[j] - before[j]),
            guard.would_reject("shadow").unwrap() - count,
            fields,
        ));
    }
    shadow("axum", rows);
}
#[cfg(feature = "actix-web")]
#[actix_web::test]
async fn actix_chain() {
    use actix_web::{App, HttpMessage, test, web};
    let guards = pair().await;
    let guard = &guards[0];
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    let app = test::init_service(
        App::new()
            .wrap(super::actix::RateLimit::new(guard.chain(NAMES).unwrap()))
            .route(
                "/",
                web::get().to(move || {
                    counter.fetch_add(1, Ordering::SeqCst);
                    async { "ok" }
                }),
            ),
    )
    .await;
    for (i, (ids, status)) in cases(guard).into_iter().enumerate() {
        let before = totals(guard);
        calls.store(0, Ordering::SeqCst);
        let request = test::TestRequest::get().uri("/").to_request();
        request.extensions_mut().insert(ids);
        let response = test::call_service(&app, request).await;
        let after = totals(guard);
        ordered(
            "actix",
            i,
            response.status().as_u16(),
            calls.load(Ordering::SeqCst),
            std::array::from_fn(|j| after[j] - before[j]),
        );
        assert_eq!(response.status(), status);
    }
    assert_eq!(guard.would_reject("shadow"), Some(3));
    let mut rows = Vec::new();
    for (value, names) in [
        (101, vec!["tenant", "tenant_user"]),
        (102, vec!["tenant", "shadow", "tenant_user"]),
    ] {
        let ids = shadow_request(guard, value);
        let count = guard.would_reject("shadow").unwrap();
        let before = totals(guard);
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        let app = test::init_service(
            App::new()
                .wrap(super::actix::RateLimit::new(guard.chain(names).unwrap()))
                .route(
                    "/",
                    web::get().to(move || {
                        counter.fetch_add(1, Ordering::SeqCst);
                        async { "ok" }
                    }),
                ),
        )
        .await;
        let request = test::TestRequest::get().uri("/").to_request();
        request.extensions_mut().insert(ids);
        let response = test::call_service(&app, request).await;
        let after = totals(guard);
        let fields = ["ratelimit", "ratelimit-policy", "retry-after"]
            .iter()
            .any(|n| response.headers().contains_key(*n));
        rows.push((
            response.status().as_u16(),
            calls.load(Ordering::SeqCst),
            std::array::from_fn(|j| after[j] - before[j]),
            guard.would_reject("shadow").unwrap() - count,
            fields,
        ));
    }
    shadow("actix", rows);
}

const SCHEMAS: [&str; 7] = [
    "user",
    "tenant",
    "tenant_user",
    "api_key_id",
    "client_id",
    "ip",
    "account",
];
#[derive(Clone)]
struct Verified {
    schema: &'static str,
    value: u8,
    unrelated: u8,
}
impl Verified {
    fn identity(&self) -> Option<Identity> {
        use crate::cluster::owner::{Context, IdentityKey, Subject};
        let value = self.value.to_string();
        let subject = match self.schema {
            "user" => Subject::User(&value),
            "tenant" => Subject::Tenant(&value),
            "tenant_user" => Subject::TenantUser("tenant", &value),
            "api_key_id" => Subject::ApiKeyId(&value),
            "client_id" => Subject::ClientId(&value),
            "ip" => Subject::Ip([192, 0, 2, self.value].into()),
            "account" => Subject::Registered("account", &value),
            _ => return None,
        };
        let context = Context {
            environment: "lab",
            cluster: "lab",
            direction: 1,
            policy: self.schema,
            issuer: "auth",
            subject,
        };
        let key = IdentityKey::new(&[17; 32])
            .unwrap()
            .pseudonym(&context)
            .ok()?;
        Some(Identity(key.into_bytes()))
    }
}
fn individual(fixed: bool) -> InboundHandle {
    let mut builder = Config::builder();
    for name in SCHEMAS {
        let quota = if fixed {
            Quota::StaticWindow {
                windows: vec![(4, Duration::from_secs(10))],
                max_senders: 4,
                headroom_bps: 0,
            }
        } else {
            Quota::Local {
                requests: 1,
                period: Duration::from_secs(10),
                burst: 1,
            }
        };
        builder = builder.inbound(
            InboundPolicy::new(name)
                .key_by(
                    name,
                    KeyLimits {
                        max_keys: 100,
                        idle: Duration::from_secs(10),
                    },
                )
                .quota(quota),
        );
    }
    let started = std::sync::atomic::AtomicBool::new(false);
    InboundHandle::with_clock(builder.build().unwrap(), move || {
        if started.swap(true, std::sync::atomic::Ordering::Relaxed) {
            Duration::from_secs(10)
        } else {
            Duration::ZERO
        }
    })
    .unwrap()
}
async fn profiles() -> [(&'static str, Vec<InboundHandle>); 3] {
    [
        ("local", vec![individual(false)]),
        ("static_window", vec![individual(true)]),
        ("keyed_owner", pair().await),
    ]
}
fn requests(schema: &'static str) -> impl Iterator<Item = (Verified, u16)> {
    [(1, 1, 200), (1, 2, 429), (2, 2, 200)]
        .into_iter()
        .map(move |(value, unrelated, status)| {
            (
                Verified {
                    schema,
                    value,
                    unrelated,
                },
                status,
            )
        })
}
#[cfg(feature = "axum")]
#[tokio::test]
async fn axum_identity_scope() {
    use axum::{Router, body::Body, extract::Request, routing::get};
    use tower::ServiceExt;
    let extract: super::axum::Extractor = |e| e.get::<Verified>()?.identity();
    let registry = std::collections::BTreeMap::from([("account".into(), extract)]);
    for (mode, guards) in profiles().await {
        for schema in SCHEMAS {
            let mut seen = Vec::new();
            for (verified, status) in requests(schema) {
                let guard = &guards[usize::from(status == 429 && guards.len() > 1)];
                let layer = super::axum::RateLimitLayer::new(guard.policy(schema).unwrap())
                    .extractor("account", &registry)
                    .unwrap();
                let app = Router::new()
                    .route("/", get(|| async { "ok" }))
                    .route_layer(layer);
                let mut request = Request::new(Body::empty());
                assert_ne!(verified.unrelated, 0);
                request.extensions_mut().insert(verified);
                seen.push(app.oneshot(request).await.unwrap().status().as_u16());
            }
            record_scope("axum", mode, schema, seen);
        }
    }
}
#[cfg(feature = "actix-web")]
#[actix_web::test]
async fn actix_identity_scope() {
    use actix_web::{App, HttpMessage, test, web};
    let extract: super::actix::Extractor = |e| e.get::<Verified>()?.identity();
    let registry = std::collections::BTreeMap::from([("account".into(), extract)]);
    for (mode, guards) in profiles().await {
        for schema in SCHEMAS {
            let mut seen = Vec::new();
            for (verified, status) in requests(schema) {
                let guard = &guards[usize::from(status == 429 && guards.len() > 1)];
                let layer = super::actix::RateLimit::new(guard.policy(schema).unwrap())
                    .extractor("account", &registry)
                    .unwrap();
                let app = test::init_service(
                    App::new()
                        .wrap(layer)
                        .route("/", web::get().to(|| async { "ok" })),
                )
                .await;
                let request = test::TestRequest::get().uri("/").to_request();
                assert_ne!(verified.unrelated, 0);
                request.extensions_mut().insert(verified);
                seen.push(test::call_service(&app, request).await.status().as_u16());
            }
            record_scope("actix", mode, schema, seen);
        }
    }
}

// Fields outside the identity key must not affect the quota.
fn record_scope(adapter: &str, mode: &str, schema: &str, seen: Vec<u16>) {
    let base = match (adapter, mode) {
        ("axum", "local") => 1,
        ("actix", "local") => 8,
        ("axum", "static_window") => 15,
        ("actix", "static_window") => 22,
        ("axum", "keyed_owner") => 29,
        ("actix", "keyed_owner") => 36,
        _ => unreachable!(),
    };
    let n = base + SCHEMAS.iter().position(|s| *s == schema).unwrap();
    report::compare(
        &format!("T25.{n:03}"),
        "middleware::identity_scope",
        &format!("{adapter}/{mode}"),
        schema,
        vec![200, 429, 200],
        seen,
    );
}
