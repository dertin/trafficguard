#![cfg(feature = "axum")]
use axum::{
    Router,
    body::{Body, to_bytes},
    extract::Request,
    response::{IntoResponse, Response},
    routing::get,
};
use std::{
    convert::Infallible,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::{Layer, Service, ServiceExt};
use traffic_guard::{
    Config, InboundPolicy, Quota,
    inbound::{InboundHandle, axum::RateLimitLayer},
};

fn layer(clock: Arc<AtomicUsize>) -> RateLimitLayer {
    let quota = Quota::Local {
        requests: 10,
        period: Duration::from_secs(1),
        burst: 10,
    };
    let config = Config::builder()
        .inbound(InboundPolicy::new("orders").quota(quota))
        .build()
        .unwrap();
    let handle = InboundHandle::with_clock(config, move || {
        Duration::from_millis(clock.load(Ordering::SeqCst) as u64)
    })
    .unwrap();
    RateLimitLayer::new(handle.policy("orders").unwrap())
}
#[derive(Default)]
struct Probe {
    held: Arc<AtomicUsize>,
    calls: Arc<AtomicUsize>,
    ready: bool,
}
impl Clone for Probe {
    fn clone(&self) -> Self {
        Self {
            held: self.held.clone(),
            calls: self.calls.clone(),
            ready: false,
        }
    }
}
impl Drop for Probe {
    fn drop(&mut self) {
        if self.ready {
            self.held.fetch_sub(1, Ordering::SeqCst);
        }
    }
}
impl Service<Request> for Probe {
    type Response = Response;
    type Error = Infallible;
    type Future = std::future::Ready<Result<Response, Infallible>>;
    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        if !self.ready {
            assert_eq!(self.held.fetch_add(1, Ordering::SeqCst), 0);
            self.ready = true
        }
        Poll::Ready(Ok(()))
    }
    fn call(&mut self, _: Request) -> Self::Future {
        assert!(self.ready);
        self.ready = false;
        self.held.fetch_sub(1, Ordering::SeqCst);
        self.calls.fetch_add(1, Ordering::SeqCst);
        std::future::ready(Ok("ok".into_response()))
    }
}
#[tokio::test]
async fn local_quota() {
    let mut burst = admission::Burst::default();
    let time = Arc::new(AtomicUsize::new(0));
    let limit = layer(time.clone());
    let probe = Probe::default();
    let mut service = limit.layer(limit.layer(probe.clone()));
    for i in 0..102 {
        if i == 100 {
            time.store(100, Ordering::SeqCst)
        }
        let ready = service.ready().await.unwrap();
        assert_eq!(probe.held.load(Ordering::SeqCst), 1);
        let req = Request::new(Body::new(Alarm));
        let response = ready.call(req).await.unwrap();
        assert_eq!(probe.held.load(Ordering::SeqCst), 0);
        if i == 10 {
            report::compare(
                "T23.005",
                "middleware::release_on_abort",
                "axum",
                "active reservation released without call",
                [429, 0, 10],
                [
                    response.status().as_u16() as usize,
                    probe.held.load(Ordering::SeqCst),
                    probe.calls.load(Ordering::SeqCst),
                ],
            );
        }
        burst.observe(i, response.status().as_u16());
        if i < 10 || i == 100 {
            assert_eq!(response.status(), 200);
            continue;
        }
        burst.headers(
            response
                .headers()
                .get("content-type")
                .is_some_and(|v| v == "application/problem+json"),
            response
                .headers()
                .get("retry-after")
                .is_some_and(|v| v == "1"),
            response
                .headers()
                .get("cache-control")
                .is_some_and(|v| v == "no-store"),
        );
        assert_eq!(response.status(), 429);
        assert_eq!(response.headers()["retry-after"], "1");
        assert_eq!(response.headers()["cache-control"], "no-store");
        assert_eq!(
            response.headers()["content-type"],
            "application/problem+json"
        );
        let body = to_bytes(response.into_body(), 256).await.unwrap();
        assert_eq!(
            body.as_ref(),
            br#"{"type":"about:blank","title":"Too Many Requests","status":429}"#
        );
    }
    assert_eq!(probe.calls.load(Ordering::SeqCst), 11);
    burst.finish("axum", probe.calls.load(Ordering::SeqCst));
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shared_connections() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new()
        .route("/orders", get(async || "ok"))
        .route_layer(layer(Arc::default()))
        .route("/healthz", get(async || "healthy"));
    let (stop, rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = rx.await;
            })
            .await
            .unwrap()
    });
    let mut tasks = tokio::task::JoinSet::new();
    for i in 0..41 {
        tasks.spawn(async move {
            let path = if i == 40 { "/healthz" } else { "/orders" };
            let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            stream
                .write_all(
                    format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                        .as_bytes(),
                )
                .await
                .unwrap();
            let mut reply = String::new();
            stream.read_to_string(&mut reply).await.unwrap();
            if i == 40 {
                assert!(reply.ends_with("healthy"));
                return 0;
            }
            if reply.starts_with("HTTP/1.1 200") {
                return 1;
            }
            assert!(reply.starts_with("HTTP/1.1 429"));
            0
        });
    }
    let mut success = 0;
    while let Some(result) = tasks.join_next().await {
        success += result.unwrap()
    }
    assert_eq!(success, 10);
    stop.send(()).unwrap();
    server.await.unwrap();
}

struct Alarm;
impl http_body::Body for Alarm {
    type Data = axum::body::Bytes;
    type Error = Infallible;
    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        panic!("unexpected request body read")
    }
    fn size_hint(&self) -> http_body::SizeHint {
        http_body::SizeHint::with_exact(8 * 1024 * 1024)
    }
}

struct Delayed {
    first: bool,
    release: tokio::sync::oneshot::Receiver<()>,
}
impl http_body::Body for Delayed {
    type Data = axum::body::Bytes;
    type Error = Infallible;
    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        if self.first {
            self.first = false;
            return Poll::Ready(Some(Ok(http_body::Frame::data("first".into()))));
        }
        std::pin::Pin::new(&mut self.release)
            .poll(cx)
            .map(|result| {
                result.unwrap();
                Some(Ok(http_body::Frame::data("last".into())))
            })
    }
}
#[tokio::test]
async fn streaming() {
    use http_body_util::BodyExt;
    let (send, recv) = tokio::sync::oneshot::channel();
    let recv = Arc::new(std::sync::Mutex::new(Some(recv)));
    let inner = tower::service_fn(move |req: Request| {
        assert_eq!(req.extensions().get::<u32>(), Some(&42));
        let mut response = Response::new(Body::new(Delayed {
            first: true,
            release: recv.lock().unwrap().take().unwrap(),
        }));
        response.extensions_mut().insert(99u32);
        std::future::ready(Ok::<_, Infallible>(response))
    });
    let mut req = Request::new(Body::new(Alarm));
    req.extensions_mut().insert(42u32);
    let service = layer(Arc::default()).layer(inner);
    let mut response = tokio::time::timeout(Duration::from_secs(1), service.oneshot(req))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.extensions().get::<u32>(), Some(&99));
    let body = response.body_mut();
    let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
    assert_eq!(first, "first");
    send.send(()).unwrap();
    let last = body.frame().await.unwrap().unwrap().into_data().unwrap();
    report::compare(
        "T23.002",
        "middleware::service_lifecycle",
        "axum",
        "first frame before releasing last",
        (&b"first"[..], &b"last"[..]),
        (first.as_ref(), last.as_ref()),
    );
}

#[tokio::test]
async fn authenticated_keys() {
    use traffic_guard::{
        KeyLimits,
        inbound::{Identity, axum::Extractor},
    };
    let clock = Arc::new(AtomicUsize::new(0));
    let read = clock.clone();
    let policy = InboundPolicy::new("user")
        .quota(Quota::local_per_second(1))
        .by_identity(KeyLimits {
            max_keys: 2,
            idle: Duration::from_millis(5),
        });
    let guard = InboundHandle::with_clock(
        Config::builder().inbound(policy).build().unwrap(),
        move || Duration::from_millis(read.load(Ordering::SeqCst) as u64),
    )
    .unwrap();
    let layer = RateLimitLayer::new(guard.policy("user").unwrap());
    let mut registry = std::collections::BTreeMap::<String, Extractor>::new();
    report::compare(
        "T20.006",
        "middleware::extractor_failure",
        "axum",
        "missing alias",
        true,
        layer.clone().extractor("user", &registry).is_err(),
    );
    registry.insert("user".into(), |ext| {
        ext.get::<Identity>().copied().filter(|id| id.0 != [99; 32])
    });
    let probe = Probe::default();
    let mut service = layer
        .extractor("user", &registry)
        .unwrap()
        .layer(probe.clone());
    for (time, key, status) in [
        (0, None, 503),
        (0, Some(1), 200),
        (0, Some(2), 200),
        (10, Some(3), 503),
        (10, Some(1), 429),
        (1000, Some(2), 200),
        (1001, Some(3), 200),
    ] {
        clock.store(time, Ordering::SeqCst);
        let mut req = Request::builder()
            .header("authorization", "secret-marker")
            .header("forwarded", format!("for=192.0.2.{time}"))
            .header("x-forwarded-for", "198.51.100.3")
            .body(Body::new(Alarm))
            .unwrap();
        req.extensions_mut()
            .insert(Identity([key.unwrap_or(99); 32]));
        let response = service.ready().await.unwrap().call(req).await.unwrap();
        admission::keys(
            "axum",
            key,
            response.status().as_u16(),
            probe.calls.load(Ordering::SeqCst),
            guard.metrics("user").unwrap(),
        );
        assert_eq!(response.status(), status);
        let body = to_bytes(response.into_body(), 4096).await.unwrap();
        assert!(!String::from_utf8_lossy(&body).contains("secret-marker"));
    }
    assert_eq!(probe.calls.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn route_scope() {
    use axum::routing::post;
    let mut builder = Config::builder();
    for name in ["global", "group", "endpoint"] {
        builder = builder.inbound(InboundPolicy::new(name).quota(Quota::Local {
            requests: 1,
            period: Duration::from_secs(1),
            burst: 10,
        }));
    }
    let guard = InboundHandle::with_clock(builder.build().unwrap(), || Duration::ZERO).unwrap();
    let limit = |name: &'static str| RateLimitLayer::new(guard.policy(name).unwrap());
    let group = Router::new()
        .route("/orders", get(async || "ok").layer(limit("endpoint")))
        .route("/another", get(async || "ok"))
        .route_layer(limit("group"));
    let app = Router::new()
        .nest("/api", group)
        .route("/healthz", get(async || "ok"))
        .route("/external", post(async || "ok"))
        .layer(
            limit("global")
                .exclude(|req| req.uri().path() == "/healthz" || req.method() == "OPTIONS"),
        );
    for (method, url, status) in [
        ("GET", "/api/orders", 200),
        ("GET", "/api/another", 200),
        ("GET", "/healthz", 200),
        ("OPTIONS", "/external", 405),
        ("GET", "/outside", 404),
        ("GET", "/external", 405),
    ] {
        let req = Request::builder()
            .method(method)
            .uri(url)
            .body(Body::empty())
            .unwrap();
        let actual = app.clone().oneshot(req).await.unwrap().status();
        admission::route("axum", url, method, actual.as_u16(), &guard);
        assert_eq!(actual, status);
    }
    for (id, expected) in [("global", 6), ("group", 8), ("endpoint", 9)] {
        let mut remaining = 0;
        while guard.check(id) == traffic_guard::inbound::Decision::Allow {
            remaining += 1
        }
        assert_eq!(remaining, expected);
    }
}

#[derive(Clone)]
struct Gated {
    probe: Probe,
    open: Arc<std::sync::atomic::AtomicBool>,
}
impl Service<Request> for Gated {
    type Response = Response;
    type Error = Infallible;
    type Future = <Probe as Service<Request>>::Future;
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        let reserved = self.probe.poll_ready(cx);
        if self.open.load(Ordering::SeqCst) {
            reserved
        } else {
            Poll::Pending
        }
    }
    fn call(&mut self, req: Request) -> Self::Future {
        self.probe.call(req)
    }
}
#[tokio::test]
async fn release_on_abort() {
    let probe = Probe::default();
    let open = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let service = layer(Arc::default()).layer(Gated {
        probe: probe.clone(),
        open: open.clone(),
    });
    let request = || Request::new(Body::new(Alarm));
    let timeout = tokio::time::timeout(
        Duration::from_millis(15),
        service.clone().oneshot(request()),
    )
    .await;
    report::compare(
        "T23.004",
        "middleware::release_on_abort",
        "axum",
        "readiness timeout, held, calls",
        (true, 0, 0),
        (
            timeout.is_err(),
            probe.held.load(Ordering::SeqCst),
            probe.calls.load(Ordering::SeqCst),
        ),
    );
    assert_eq!(probe.held.load(Ordering::SeqCst), 0);
    let pending = tokio::spawn(service.clone().oneshot(request()));
    tokio::time::timeout(Duration::from_secs(1), async {
        while probe.held.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await
        }
    })
    .await
    .unwrap();
    pending.abort();
    report::compare(
        "T23.003",
        "middleware::release_on_abort",
        "axum",
        "cancel, held, calls",
        (true, 0, 0),
        (
            pending.await.unwrap_err().is_cancelled(),
            probe.held.load(Ordering::SeqCst),
            probe.calls.load(Ordering::SeqCst),
        ),
    );
    assert_eq!(probe.calls.load(Ordering::SeqCst), 0);
    assert_eq!(probe.held.load(Ordering::SeqCst), 0);
    let mut waiting = Box::pin(service.clone().oneshot(request()));
    let mut cx = Context::from_waker(std::task::Waker::noop());
    assert!(waiting.as_mut().poll(&mut cx).is_pending());
    assert_eq!(probe.held.load(Ordering::SeqCst), 1);
    open.store(true, Ordering::SeqCst);
    let result = waiting.await.unwrap();
    report::compare(
        "T23.001",
        "middleware::service_lifecycle",
        "axum",
        "prepared instance, held, calls",
        (200, 0, 1),
        (
            result.status().as_u16(),
            probe.held.load(Ordering::SeqCst),
            probe.calls.load(Ordering::SeqCst),
        ),
    );
    open.store(false, Ordering::SeqCst);
    let mut shutdown = Box::pin(service.oneshot(request()));
    assert!(shutdown.as_mut().poll(&mut cx).is_pending());
    drop(shutdown);
    assert_eq!(probe.calls.load(Ordering::SeqCst), 1);
    assert_eq!(probe.held.load(Ordering::SeqCst), 0);
}

#[cfg(feature = "quota-headers")]
#[tokio::test]
async fn chain_advertises_quota_without_overwriting_the_handler() {
    let policy = admission::pair().chain(["orders", "payments"]).unwrap();
    let layer = RateLimitLayer::new(policy)
        .publish_ietf12("public")
        .unwrap()
        .exclude(|req| req.uri().path() == "/health");
    let app = Router::new()
        .route("/health", get(async || "ok"))
        .route(
            "/custom",
            get(async || ([("ratelimit-policy", "own;q=5;w=2")], "ok")),
        )
        .route("/orders", get(async || "ok"))
        .route_layer(layer);
    let send = |path: &'static str| {
        app.clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
    };
    let skipped = send("/health").await.unwrap();
    assert!(!skipped.headers().contains_key("ratelimit-policy"));
    let custom = send("/custom").await.unwrap();
    assert_eq!(custom.headers()["ratelimit-policy"], "own;q=5;w=2");
    for index in 0..10 {
        let response = send("/orders").await.unwrap();
        assert_eq!(response.status(), if index == 9 { 429 } else { 200 });
        assert_eq!(
            response.headers()["ratelimit-policy"],
            "\"public\";q=10;w=1"
        );
        assert!(!response.headers().contains_key("ratelimit"));
    }
}

#[cfg(feature = "quota-headers")]
#[tokio::test]
async fn quota_visibility() {
    let mut counts = [0; 2];
    let limit = layer(Arc::default());
    let response = limit
        .layer(Probe::default())
        .oneshot(Request::new(Body::empty()))
        .await
        .unwrap();
    assert!(!response.headers().contains_key("ratelimit-policy"));
    let enabled = limit.publish_ietf12("public").unwrap();
    let handler = tower::service_fn(|_: Request| async {
        Ok::<_, Infallible>(([("ratelimit-policy", "own;q=5;w=2")], "ok").into_response())
    });
    let response = enabled
        .layer(handler)
        .oneshot(Request::new(Body::empty()))
        .await
        .unwrap();
    assert_eq!(response.headers()["ratelimit-policy"], "own;q=5;w=2");
    for i in 0..9 {
        let response = enabled
            .layer(Probe::default())
            .oneshot(Request::new(Body::empty()))
            .await
            .unwrap();
        assert_eq!(
            response.headers()["ratelimit-policy"],
            "\"public\";q=10;w=1"
        );
        assert!(!response.headers().contains_key("ratelimit"));
        counts[usize::from(response.status() == 429)] += 1;
        if i == 8 {
            assert_eq!(response.status(), 429);
            assert_eq!(response.headers()["retry-after"], "1")
        }
    }
    #[cfg(feature = "cluster")]
    {
        let peer = peer::orders().await;
        let response = RateLimitLayer::new(peer)
            .publish_ietf12("public")
            .unwrap()
            .layer(Probe::default())
            .oneshot(Request::new(Body::empty()))
            .await
            .unwrap();
        assert!(!response.headers().contains_key("ratelimit"));
        assert_eq!(response.status(), 429);
    }
    report::compare(
        "T17.013",
        "middleware::quota_visibility",
        "axum+quota",
        "disabled, handler field, public policy, no leaked balance",
        [8, 1],
        counts,
    );
}

#[tokio::test]
async fn trusted_identity() {
    use axum::{
        extract::ConnectInfo,
        http::StatusCode,
        middleware::{Next, from_fn},
    };
    use std::net::SocketAddr;
    use traffic_guard::{
        KeyLimits,
        inbound::{Identity, axum::Extractor},
    };
    let mut config = Config::builder();
    for name in ["user", "ip"] {
        config = config.inbound(
            InboundPolicy::new(name)
                .quota(Quota::local_per_second(1))
                .by_identity(KeyLimits {
                    max_keys: 4,
                    idle: Duration::from_secs(5),
                }),
        );
    }
    let handle = InboundHandle::with_clock(config.build().unwrap(), || Duration::ZERO).unwrap();
    async fn authenticate(mut req: Request, next: Next) -> Response {
        if req
            .headers()
            .get("authorization")
            .is_none_or(|v| v != "Bearer fixture")
        {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        req.extensions_mut().insert(Identity([1; 32]));
        next.run(req).await
    }
    let mut registry = std::collections::BTreeMap::<String, Extractor>::new();
    registry.insert("ip".into(), |ext| {
        let addr = ext.get::<ConnectInfo<SocketAddr>>()?.0.ip();
        let octets = match addr {
            std::net::IpAddr::V4(v) => v.to_ipv6_mapped().octets(),
            std::net::IpAddr::V6(v) => v.octets(),
        };
        let mut id = [0; 32];
        id[..16].copy_from_slice(&octets);
        Some(Identity(id))
    });
    let ip = RateLimitLayer::new(handle.policy("ip").unwrap())
        .extractor("ip", &registry)
        .unwrap();
    let app = Router::new()
        .route(
            "/user",
            get(async || "ok")
                .layer(RateLimitLayer::new(handle.policy("user").unwrap()))
                .layer(from_fn(authenticate)),
        )
        .route("/ip", get(async || "ok").layer(ip));
    for (i, status) in [401, 200, 429, 200, 429].into_iter().enumerate() {
        let mut req = Request::builder()
            .uri(if i < 3 { "/user" } else { "/ip" })
            .header("forwarded", format!("for=192.0.2.{i}"))
            .header("x-forwarded-for", format!("192.0.2.{i}"));
        if i > 0 {
            req = req.header("authorization", "Bearer fixture")
        }
        let req = req
            .extension(ConnectInfo("127.0.0.1:9000".parse::<SocketAddr>().unwrap()))
            .body(Body::empty())
            .unwrap();
        let actual = app.clone().oneshot(req).await.unwrap().status();
        admission::trusted("axum", i, actual.as_u16(), &handle);
        assert_eq!(actual, status);
    }
}

#[cfg(feature = "axum-ws")]
#[tokio::test]
async fn upgrade_charged_once() {
    use axum::extract::ws::WebSocketUpgrade;
    async fn echo(ws: WebSocketUpgrade) -> Response {
        ws.on_upgrade(async move |mut socket| {
            for _ in 0..3 {
                let msg = socket.recv().await.unwrap().unwrap();
                socket.send(msg).await.unwrap();
            }
        })
    }
    let handle = InboundHandle::with_clock(
        Config::builder()
            .inbound(InboundPolicy::new("global").quota(Quota::Local {
                requests: 1,
                period: Duration::from_secs(1),
                burst: 2,
            }))
            .build()
            .unwrap(),
        || Duration::ZERO,
    )
    .unwrap();
    let app = Router::new()
        .route("/ws", get(echo))
        .layer(RateLimitLayer::new(handle.policy("global").unwrap()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    tokio::task::spawn_blocking(move || ws::exercise(addr))
        .await
        .unwrap();
    server.abort();
    let _ = server.await;
    report::compare(
        "T19.010",
        "middleware::route_scope",
        "axum",
        "upgrade and three echoes",
        1,
        handle.metrics("global").unwrap().allowed,
    );
    assert_eq!(
        handle.check("global"),
        traffic_guard::inbound::Decision::Allow
    );
    assert!(matches!(
        handle.check("global"),
        traffic_guard::inbound::Decision::Reject { .. }
    ));
}

#[cfg(feature = "axum-ws")]
#[path = "common/ws.rs"]
mod ws;

#[cfg(feature = "cluster")]
#[path = "support/peer.rs"]
mod peer;
#[cfg(feature = "cluster")]
#[tokio::test(start_paused = true)]
async fn peer_before_handler() {
    let counter = Arc::new(AtomicUsize::new(0));
    let calls = counter.clone();
    let app = Router::new()
        .route(
            "/orders",
            get(move || async move {
                calls.fetch_add(1, Ordering::SeqCst);
                "ok"
            }),
        )
        .route_layer(RateLimitLayer::new(peer::orders().await));
    for (delta, status, hits) in [(0, 429, 0), (999, 429, 0), (1, 200, 1), (0, 429, 1)] {
        tokio::time::advance(Duration::from_millis(delta)).await;
        let req = Request::builder()
            .uri("/orders")
            .body(Body::empty())
            .unwrap();
        assert_eq!(app.clone().oneshot(req).await.unwrap().status(), status);
        assert_eq!(counter.load(Ordering::SeqCst), hits);
    }
}

#[path = "common/admission.rs"]
mod admission;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quota_shared() {
    let handle = admission::pair();
    let layer = |name| RateLimitLayer::new(handle.policy(name).unwrap());
    let app = Router::new()
        .route("/orders", get(async || "ok").layer(layer("orders")))
        .route("/payments", get(async || "ok").layer(layer("payments")));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        axum::serve(listener, app.clone())
            .with_graceful_shutdown(async {
                let _ = rx.await;
            })
            .await
            .unwrap()
    });
    let mut sockets = Vec::new();
    for _ in 0..100 {
        sockets.push(tokio::net::TcpStream::connect(addr).await.unwrap());
    }
    let mut tasks = tokio::task::JoinSet::new();
    let gate = Arc::new(tokio::sync::Barrier::new(100));
    for (i, mut socket) in sockets.into_iter().enumerate() {
        let gate = gate.clone();
        tasks.spawn(async move {
            let path = ["orders", "payments"][i % 2];
            gate.wait().await;
            socket
                .write_all(
                    format!("GET /{path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                        .as_bytes(),
                )
                .await
                .unwrap();
            let mut reply = String::new();
            socket.read_to_string(&mut reply).await.unwrap();
            if reply.starts_with("HTTP/1.1 200") {
                i % 2
            } else {
                assert!(reply.starts_with("HTTP/1.1 429"));
                2
            }
        });
    }
    let mut counts = [0; 3];
    while let Some(r) = tasks.join_next().await {
        counts[r.unwrap()] += 1;
    }
    stop.send(()).unwrap();
    server.await.unwrap();
    admission::shared("axum", counts);
}

#[tokio::test]
async fn duplicate_layer() {
    let mut counts = [0; 3];
    for name in ["orders", "payments"] {
        let handle = admission::pair();
        let layer = |name| RateLimitLayer::new(handle.policy(name).unwrap());
        let app = Router::new()
            .route("/", get(async || "ok").layer(layer(name)))
            .layer(layer("orders"));
        for _ in 0..11 {
            let res = app
                .clone()
                .oneshot(Request::new(Body::empty()))
                .await
                .unwrap();
            counts[usize::from(name == "payments")] += usize::from(res.status() == 200);
        }
        for _ in 0..10 {
            counts[2] +=
                usize::from(handle.check("payments") == traffic_guard::inbound::Decision::Allow);
        }
    }
    admission::duplicate("axum", counts);
}

use admission::report;
