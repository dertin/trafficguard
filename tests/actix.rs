#![cfg(feature = "actix-web")]
use actix_web::{App, HttpResponse, HttpServer, test, web};
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use traffic_guard::{
    Config, InboundPolicy, Quota,
    inbound::{InboundHandle, actix::RateLimit},
};

fn guard(clock: Arc<AtomicUsize>) -> InboundHandle {
    let quota = Quota::Local {
        requests: 10,
        period: Duration::from_secs(1),
        burst: 10,
    };
    let cfg = Config::builder()
        .inbound(InboundPolicy::new("orders").quota(quota))
        .build()
        .unwrap();
    InboundHandle::with_clock(cfg, move || {
        Duration::from_millis(clock.load(Ordering::SeqCst) as u64)
    })
    .unwrap()
}
#[actix_web::test]
async fn local_quota() {
    let mut burst = admission::Burst::default();
    let time = Arc::new(AtomicUsize::new(0));
    let limit = RateLimit::new(guard(time.clone()).policy("orders").unwrap());
    let calls = Arc::new(AtomicUsize::new(0));
    let handler = calls.clone();
    let app = test::init_service(
        App::new()
            .app_data(web::PayloadConfig::new(1024 * 1024))
            .wrap(limit.clone())
            .service(web::resource("/orders").wrap(limit).route(web::post().to(
                move |body: web::Bytes| {
                    handler.fetch_add(1, Ordering::SeqCst);
                    async move { HttpResponse::Ok().body(body) }
                },
            ))),
    )
    .await;
    for i in 0..102 {
        if i == 100 {
            time.store(100, Ordering::SeqCst)
        }
        let req = test::TestRequest::post()
            .uri("/orders")
            .set_payload(vec![42; 1024 * 1024])
            .to_request();
        let response = test::call_service(&app, req).await;
        burst.observe(i, response.status().as_u16());
        if i < 10 || i == 100 {
            assert_eq!(response.status(), 200);
            assert_eq!(test::read_body(response).await.len(), 1024 * 1024);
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
        for (name, value) in [
            ("retry-after", "1"),
            ("cache-control", "no-store"),
            ("content-type", "application/problem+json"),
        ] {
            assert_eq!(response.headers().get(name).unwrap(), value);
        }
        assert_eq!(
            test::read_body(response).await.as_ref(),
            br#"{"type":"about:blank","title":"Too Many Requests","status":429}"#
        );
    }
    assert_eq!(calls.load(Ordering::SeqCst), 11);
    verify_alarm().await;
    burst.finish("actix", calls.load(Ordering::SeqCst));
}

#[actix_web::test]
async fn shared_workers() {
    let handle = guard(Arc::default());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = HttpServer::new(move || {
        App::new()
            .wrap(RateLimit::new(handle.policy("orders").unwrap()))
            .route("/orders", web::get().to(async || "ok"))
    })
    .workers(4)
    .listen(listener)
    .unwrap()
    .run();
    let control = server.handle();
    let task = actix_web::rt::spawn(server);
    let clients = actix_web::rt::task::spawn_blocking(move || {
        use std::io::{Read, Write};
        let mut admitted = 0;
        for _ in 0..40 {
            let mut stream =
                std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            stream
                .write_all(b"GET /orders HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .unwrap();
            let mut text = String::new();
            stream.read_to_string(&mut text).unwrap();
            if text.starts_with("HTTP/1.1 200") {
                admitted += 1
            } else {
                assert!(text.starts_with("HTTP/1.1 429"))
            }
        }
        admitted
    })
    .await;
    control.stop(true).await;
    task.await.unwrap().unwrap();
    assert_eq!(clients.unwrap(), 10);
}

struct Alarm;
impl futures_core::Stream for Alarm {
    type Item = Result<web::Bytes, actix_web::error::PayloadError>;
    fn poll_next(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        panic!("rejected body was read")
    }
}
#[actix_web::test]
async fn reject_without_read() {
    verify_alarm().await;
}
async fn verify_alarm() {
    use actix_web::dev::{Payload, ServiceRequest, Transform, fn_service};
    let handle = guard(Arc::default());
    for _ in 0..10 {
        assert_eq!(
            handle.check("orders"),
            traffic_guard::inbound::Decision::Allow
        )
    }
    let inner = fn_service(|req: ServiceRequest| async move {
        assert_ne!(
            req.method(),
            actix_web::http::Method::POST,
            "rejection reached handler"
        );
        Ok::<_, actix_web::Error>(req.into_response(HttpResponse::Ok().finish()))
    });
    let layer = RateLimit::new(handle.policy("orders").unwrap())
        .new_transform(inner)
        .await
        .unwrap();
    let mut req = test::TestRequest::post().to_srv_request();
    let body: std::pin::Pin<
        Box<dyn futures_core::Stream<Item = Result<web::Bytes, actix_web::error::PayloadError>>>,
    > = Box::pin(Alarm);
    req.set_payload(Payload::from(body));
    assert_eq!(test::call_service(&layer, req).await.status(), 429);
}

#[cfg(all(feature = "axum", feature = "quota-headers"))]
#[actix_web::test]
async fn framework_parity() {
    use axum::{body::Body, http::Request, response::IntoResponse};
    use tower::{Layer, ServiceExt};
    use traffic_guard::inbound::axum::RateLimitLayer;
    let clock = Arc::new(AtomicUsize::new(0));
    let left = RateLimit::new(guard(clock.clone()).policy("orders").unwrap())
        .publish_ietf12("public")
        .unwrap();
    let right = RateLimitLayer::new(guard(clock.clone()).policy("orders").unwrap())
        .publish_ietf12("public")
        .unwrap();
    let actix = test::init_service(
        App::new()
            .wrap(left)
            .route("/", web::get().to(async || HttpResponse::Ok().finish())),
    )
    .await;
    let axum = right.layer(tower::service_fn(|_: Request<Body>| async {
        Ok::<_, std::convert::Infallible>("ok".into_response())
    }));
    for i in 0..102 {
        if i == 100 {
            clock.store(100, Ordering::SeqCst)
        }
        let a = test::call_service(&actix, test::TestRequest::get().to_request()).await;
        let b = axum
            .clone()
            .oneshot(Request::new(Body::empty()))
            .await
            .unwrap();
        let expected = if i < 10 || i == 100 { 200 } else { 429 };
        assert_eq!(a.status().as_u16(), expected);
        assert_eq!(b.status().as_u16(), expected);
        for name in [
            "ratelimit-policy",
            "ratelimit",
            "retry-after",
            "cache-control",
        ] {
            assert_eq!(
                a.headers().get(name).map(|h| h.as_bytes()),
                b.headers().get(name).map(|h| h.as_bytes())
            );
        }
        if expected == 429 {
            let bytes = test::read_body(a).await;
            assert_eq!(
                bytes,
                axum::body::to_bytes(b.into_body(), 256).await.unwrap()
            );
        }
    }
}

#[actix_web::test]
async fn bounded_keys() {
    use actix_web::HttpMessage;
    use traffic_guard::{
        KeyLimits,
        inbound::{Identity, actix::Extractor},
    };
    let time = Arc::new(AtomicUsize::new(0));
    let read = time.clone();
    let cfg = Config::builder()
        .inbound(
            InboundPolicy::new("tenant")
                .quota(Quota::local_per_second(1))
                .by_identity(KeyLimits {
                    max_keys: 2,
                    idle: Duration::from_millis(5),
                }),
        )
        .build()
        .unwrap();
    let guard = InboundHandle::with_clock(cfg, move || {
        Duration::from_millis(read.load(Ordering::SeqCst) as u64)
    })
    .unwrap();
    let layer = RateLimit::new(guard.policy("tenant").unwrap());
    let mut registry = std::collections::BTreeMap::<String, Extractor>::new();
    report::compare(
        "T20.012",
        "middleware::extractor_failure",
        "actix",
        "missing alias",
        true,
        layer.clone().extractor("subject", &registry).is_err(),
    );
    registry.insert("subject".into(), |ext| {
        ext.get::<Identity>().copied().filter(|id| id.0 != [99; 32])
    });
    let count = Arc::new(AtomicUsize::new(0));
    let calls = count.clone();
    let app = test::init_service(
        App::new()
            .wrap(layer.extractor("subject", &registry).unwrap())
            .route(
                "/",
                web::get().to(move || {
                    calls.fetch_add(1, Ordering::SeqCst);
                    async { "ok" }
                }),
            ),
    )
    .await;
    for (stamp, key, status) in [
        (0, None, 503),
        (0, Some(1), 200),
        (0, Some(2), 200),
        (10, Some(3), 503),
        (10, Some(1), 429),
        (1000, Some(2), 200),
        (1001, Some(3), 200),
    ] {
        time.store(stamp, Ordering::SeqCst);
        let req = test::TestRequest::get()
            .insert_header(("authorization", "secret-marker"))
            .to_request();
        req.extensions_mut()
            .insert(Identity([key.unwrap_or(99); 32]));
        let res = test::call_service(&app, req).await;
        admission::keys(
            "actix",
            key,
            res.status().as_u16(),
            count.load(Ordering::SeqCst),
            guard.metrics("tenant").unwrap(),
        );
        assert_eq!(res.status(), status);
        let body = test::read_body(res).await;
        assert!(!String::from_utf8_lossy(&body).contains("secret-marker"));
    }
    assert_eq!(count.load(Ordering::SeqCst), 4);
}

#[actix_web::test]
async fn route_scope() {
    let mut builder = Config::builder();
    for name in ["global", "group", "endpoint"] {
        builder = builder.inbound(InboundPolicy::new(name).quota(Quota::Local {
            requests: 1,
            period: Duration::from_secs(1),
            burst: 10,
        }));
    }
    let guard = InboundHandle::with_clock(builder.build().unwrap(), || Duration::ZERO).unwrap();
    let layer = |name: &'static str| RateLimit::new(guard.policy(name).unwrap());
    let group = web::scope("/api")
        .wrap(layer("group"))
        .service(
            web::resource("/orders")
                .wrap(layer("endpoint"))
                .route(web::get().to(async || "ok")),
        )
        .route("/another", web::get().to(async || "ok"));
    let app = test::init_service(
        App::new()
            .wrap(
                layer("global")
                    .exclude(|req| req.path() == "/healthz" || req.method() == "OPTIONS"),
            )
            .service(group)
            .route("/healthz", web::get().to(async || "ok"))
            .service(web::resource("/external").route(web::post().to(async || "ok"))),
    )
    .await;
    for (method, url, status) in [
        ("GET", "/api/orders", 200),
        ("GET", "/api/another", 200),
        ("GET", "/healthz", 200),
        ("OPTIONS", "/external", 405),
        ("GET", "/outside", 404),
        ("GET", "/external", 405),
    ] {
        let req = test::TestRequest::default()
            .method(method.parse().unwrap())
            .uri(url)
            .to_request();
        let actual = test::call_service(&app, req).await.status();
        admission::route("actix", url, method, actual.as_u16(), &guard);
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

#[actix_web::test]
async fn lifecycle() {
    use actix_web::{
        HttpMessage,
        body::MessageBody,
        dev::{Service, ServiceRequest, ServiceResponse, Transform},
    };
    use std::{
        cell::Cell,
        pin::Pin,
        rc::Rc,
        task::{Context, Poll},
    };
    struct Probe {
        ready: Rc<Cell<bool>>,
        open: Rc<Cell<bool>>,
        calls: Rc<Cell<u32>>,
        release: Rc<Cell<bool>>,
    }
    struct Stream {
        n: u8,
        release: Rc<Cell<bool>>,
    }
    impl futures_core::Stream for Stream {
        type Item = Result<web::Bytes, actix_web::Error>;
        fn poll_next(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            match self.n {
                0 => {
                    self.n = 1;
                    Poll::Ready(Some(Ok(web::Bytes::from_static(b"first"))))
                }
                1 if !self.release.get() => Poll::Pending,
                1 => {
                    self.n = 2;
                    Poll::Ready(Some(Ok(web::Bytes::from_static(b"last"))))
                }
                _ => Poll::Ready(None),
            }
        }
    }
    impl Service<ServiceRequest> for Probe {
        type Response = ServiceResponse;
        type Error = actix_web::Error;
        type Future = std::future::Ready<Result<ServiceResponse, Self::Error>>;
        fn poll_ready(&self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            if !self.open.get() {
                return Poll::Pending;
            }
            assert!(!self.ready.replace(true));
            Poll::Ready(Ok(()))
        }
        fn call(&self, req: ServiceRequest) -> Self::Future {
            assert!(self.ready.replace(false));
            assert_eq!(req.extensions().get::<u8>(), Some(&42));
            self.calls.set(self.calls.get() + 1);
            let mut response = HttpResponse::Ok().streaming(Stream {
                n: 0,
                release: self.release.clone(),
            });
            response.extensions_mut().insert(99u8);
            std::future::ready(Ok(req.into_response(response)))
        }
    }
    let open = Rc::new(Cell::new(false));
    let release = Rc::new(Cell::new(false));
    let calls = Rc::new(Cell::new(0));
    let held = Rc::new(Cell::new(false));
    let probe = Probe {
        ready: held.clone(),
        open: open.clone(),
        calls: calls.clone(),
        release: release.clone(),
    };
    let time = Arc::new(AtomicUsize::new(0));
    let layer = RateLimit::new(guard(time.clone()).policy("orders").unwrap())
        .new_transform(probe)
        .await
        .unwrap();
    let request = || {
        let mut req = test::TestRequest::get().to_srv_request();
        let body: Pin<
            Box<
                dyn futures_core::Stream<Item = Result<web::Bytes, actix_web::error::PayloadError>>,
            >,
        > = Box::pin(Alarm);
        req.set_payload(actix_web::dev::Payload::from(body));
        req.extensions_mut().insert(42u8);
        req
    };
    let mut cancelled = layer.call(request());
    assert!(
        cancelled
            .as_mut()
            .poll(&mut Context::from_waker(std::task::Waker::noop()))
            .is_pending()
    );
    drop(cancelled);
    report::compare(
        "T23.008",
        "middleware::release_on_abort",
        "actix",
        "cancel before readiness",
        (0, false),
        (calls.get(), held.get()),
    );
    assert!(
        actix_web::rt::time::timeout(Duration::from_millis(10), layer.call(request()))
            .await
            .is_err()
    );
    assert_eq!(calls.get(), 0);
    report::compare(
        "T23.009",
        "middleware::release_on_abort",
        "actix",
        "timeout before readiness",
        (0, false),
        (calls.get(), held.get()),
    );
    let mut waiting = layer.call(request());
    assert!(
        waiting
            .as_mut()
            .poll(&mut Context::from_waker(std::task::Waker::noop()))
            .is_pending()
    );
    open.set(true);
    let res = waiting.await.unwrap();
    report::compare(
        "T23.006",
        "middleware::service_lifecycle",
        "actix",
        "released prepared instance",
        (1, false),
        (calls.get(), held.get()),
    );
    assert_eq!(calls.get(), 1);
    assert_eq!(res.response().extensions().get::<u8>(), Some(&99));
    let mut stream = Box::pin(res.into_body());
    let next = |cx: &mut Context<'_>| stream.as_mut().poll_next(cx);
    let first = std::future::poll_fn(next).await.unwrap().unwrap();
    assert_eq!(first, "first");
    release.set(true);
    let last = std::future::poll_fn(|cx| stream.as_mut().poll_next(cx))
        .await
        .unwrap()
        .unwrap();
    report::compare(
        "T23.007",
        "middleware::service_lifecycle",
        "actix",
        "first frame before releasing last",
        (&b"first"[..], &b"last"[..]),
        (first.as_ref(), last.as_ref()),
    );
    for _ in 0..7 {
        assert_eq!(layer.call(request()).await.unwrap().status(), 200)
    }
    assert_eq!(layer.call(request()).await.unwrap().status(), 429);
    assert_eq!(calls.get(), 8);
    report::compare(
        "T23.010",
        "middleware::release_on_abort",
        "actix",
        "reject before inner reservation",
        (8, false),
        (calls.get(), held.get()),
    );
    time.store(100, Ordering::SeqCst);
    assert_eq!(layer.call(request()).await.unwrap().status(), 200);
    time.store(200, Ordering::SeqCst);
    open.set(false);
    let mut pending = layer.call(request());
    assert!(
        pending
            .as_mut()
            .poll(&mut Context::from_waker(std::task::Waker::noop()))
            .is_pending()
    );
    drop(pending);
    drop(layer);
    assert_eq!(
        (calls.get(), held.get(), Rc::strong_count(&held)),
        (9, false, 1)
    );
}

#[cfg(feature = "actix-ws")]
#[path = "common/ws.rs"]
mod ws;
#[cfg(feature = "actix-ws")]
#[actix_web::test]
async fn upgrade_charged_once() {
    async fn echo(
        req: actix_web::HttpRequest,
        body: web::Payload,
    ) -> Result<HttpResponse, actix_web::Error> {
        let (response, mut session, mut stream) = actix_ws::handle(&req, body)?;
        actix_web::rt::spawn(async move {
            while let Some(Ok(actix_ws::Message::Text(text))) = stream.recv().await {
                if session.text(text).await.is_err() {
                    break;
                }
            }
        });
        Ok(response)
    }
    let guard = guard(Arc::default());
    let shared = guard.clone();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = HttpServer::new(move || {
        App::new()
            .wrap(RateLimit::new(shared.policy("orders").unwrap()))
            .route("/ws", web::get().to(echo))
    })
    .workers(1)
    .listen(listener)
    .unwrap()
    .run();
    let stop = server.handle();
    let task = actix_web::rt::spawn(server);
    let result = actix_web::rt::task::spawn_blocking(move || ws::exercise(addr)).await;
    stop.stop(false).await;
    task.await.unwrap().unwrap();
    result.unwrap();
    report::compare(
        "T19.022",
        "middleware::route_scope",
        "actix",
        "upgrade and three echoes",
        1,
        guard.metrics("orders").unwrap().allowed,
    );
    for _ in 0..9 {
        assert_eq!(
            guard.check("orders"),
            traffic_guard::inbound::Decision::Allow
        )
    }
    assert!(matches!(
        guard.check("orders"),
        traffic_guard::inbound::Decision::Reject { .. }
    ));
}

#[actix_web::test]
async fn trusted_identity() {
    use actix_web::{HttpMessage, dev::Service};
    use traffic_guard::{KeyLimits, inbound::Identity};
    let mut cfg = Config::builder();
    for name in ["user", "ip"] {
        cfg = cfg.inbound(
            InboundPolicy::new(name)
                .quota(Quota::local_per_second(1))
                .by_identity(KeyLimits {
                    max_keys: 4,
                    idle: Duration::from_secs(1),
                }),
        );
    }
    let guard = InboundHandle::with_clock(cfg.build().unwrap(), || Duration::ZERO).unwrap();
    let app = test::init_service(
        App::new()
            .service(
                web::resource("/user")
                    .wrap(RateLimit::new(guard.policy("user").unwrap()))
                    .route(web::get().to(async || "ok")),
            )
            .service(
                web::resource("/ip")
                    .wrap(RateLimit::new(guard.policy("ip").unwrap()))
                    .route(web::get().to(async || "ok")),
            )
            .wrap_fn(|req, service| {
                let id = if req.path() == "/ip" {
                    req.peer_addr().map(|addr| {
                        let mut id = [0; 32];
                        match addr.ip() {
                            std::net::IpAddr::V4(ip) => {
                                id[..16].copy_from_slice(&ip.to_ipv6_mapped().octets())
                            }
                            std::net::IpAddr::V6(ip) => id[..16].copy_from_slice(&ip.octets()),
                        };
                        Identity(id)
                    })
                } else {
                    req.headers()
                        .get("authorization")
                        .filter(|v| *v == "Bearer fixture")
                        .map(|_| Identity([1; 32]))
                };
                let result = if let Some(id) = id {
                    req.extensions_mut().insert(id);
                    Ok(service.call(req))
                } else {
                    Err(req.into_response(HttpResponse::Unauthorized().finish()))
                };
                async move {
                    match result {
                        Ok(future) => future.await.map(|r| r.map_into_left_body()),
                        Err(r) => Ok(r.map_into_right_body()),
                    }
                }
            }),
    )
    .await;
    for (i, status) in [401, 200, 429, 200, 429].into_iter().enumerate() {
        let mut req = test::TestRequest::get()
            .uri(if i < 3 { "/user" } else { "/ip" })
            .peer_addr("127.0.0.1:9000".parse().unwrap())
            .insert_header(("forwarded", format!("for=192.0.2.{i}")))
            .insert_header(("x-forwarded-for", format!("192.0.2.{i}")));
        if i > 0 {
            req = req.insert_header(("authorization", "Bearer fixture"))
        }
        let actual = test::call_service(&app, req.to_request()).await.status();
        admission::trusted("actix", i, actual.as_u16(), &guard);
        assert_eq!(actual, status);
    }
}

#[cfg(feature = "quota-headers")]
#[actix_web::test]
async fn quota_visibility() {
    let mut counts = [0; 2];
    for enabled in [true, false] {
        let mut limit = RateLimit::new(guard(Arc::default()).policy("orders").unwrap());
        if enabled {
            limit = limit.publish_ietf12("public").unwrap()
        }
        let app = test::init_service(
            App::new()
                .wrap(limit)
                .route(
                    "/own",
                    web::get().to(async || {
                        HttpResponse::Ok()
                            .insert_header(("ratelimit-policy", "own;q=5;w=2"))
                            .finish()
                    }),
                )
                .route("/", web::get().to(async || "ok")),
        )
        .await;
        for (uri, expected) in [
            ("/own", Some("own;q=5;w=2")),
            ("/", enabled.then_some("\"public\";q=10;w=1")),
        ] {
            let response =
                test::call_service(&app, test::TestRequest::get().uri(uri).to_request()).await;
            assert_eq!(
                response
                    .headers()
                    .get("ratelimit-policy")
                    .map(|v| v.to_str().unwrap()),
                expected
            );
            assert!(!response.headers().contains_key("ratelimit"));
        }
        for i in 0..9 {
            let response = test::call_service(&app, test::TestRequest::get().to_request()).await;
            assert_eq!(response.status().as_u16(), if i < 8 { 200 } else { 429 });
            assert!(!response.headers().contains_key("ratelimit"));
            if i == 8 {
                assert_eq!(response.headers().get("retry-after").unwrap(), "1");
                counts[usize::from(enabled)] +=
                    usize::from(response.headers().contains_key("ratelimit-policy") == enabled);
            }
        }
    }
    #[cfg(feature = "cluster")]
    {
        let peer = peer::orders().await;
        let app = test::init_service(
            App::new()
                .wrap(RateLimit::new(peer).publish_ietf12("public").unwrap())
                .route("/", web::get().to(async || "ok")),
        )
        .await;
        let response = test::call_service(&app, test::TestRequest::get().to_request()).await;
        assert!(!response.headers().contains_key("ratelimit"));
        assert_eq!(response.status(), 429);
    }
    report::compare(
        "T17.014",
        "middleware::quota_visibility",
        "actix+quota",
        "disabled, handler field, public policy, no leaked balance",
        [1, 1],
        counts,
    );
}

#[cfg(feature = "cluster")]
#[path = "support/peer.rs"]
mod peer;
#[cfg(feature = "cluster")]
#[actix_web::test]
async fn peer_before_handler() {
    tokio::time::pause();
    let counter = Arc::new(AtomicUsize::new(0));
    let calls = counter.clone();
    let app = test::init_service(App::new().wrap(RateLimit::new(peer::orders().await)).route(
        "/orders",
        web::get().to(move || {
            calls.fetch_add(1, Ordering::SeqCst);
            async { HttpResponse::Ok().finish() }
        }),
    ))
    .await;
    for (delta, status, hits) in [(0, 429, 0), (999, 429, 0), (1, 200, 1), (0, 429, 1)] {
        tokio::time::advance(Duration::from_millis(delta)).await;
        let req = test::TestRequest::get().uri("/orders").to_request();
        assert_eq!(test::call_service(&app, req).await.status(), status);
        assert_eq!(counter.load(Ordering::SeqCst), hits);
    }
}

#[path = "common/admission.rs"]
mod admission;

#[actix_web::test]
async fn quota_shared() {
    let handle = admission::pair();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = HttpServer::new(move || {
        let layer = |name| RateLimit::new(handle.policy(name).unwrap());
        App::new()
            .service(
                web::resource("/orders")
                    .wrap(layer("orders"))
                    .to(async || "ok"),
            )
            .service(
                web::resource("/payments")
                    .wrap(layer("payments"))
                    .to(async || "ok"),
            )
    })
    .workers(4)
    .listen(listener)
    .unwrap()
    .run();
    let control = server.handle();
    let task = actix_web::rt::spawn(server);
    let counts = actix_web::rt::task::spawn_blocking(move || {
        use std::io::{Read, Write};
        let mut sockets = Vec::new();
        for _ in 0..100 {
            let s = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(3)).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            sockets.push(s);
        }
        for (i, socket) in sockets.iter_mut().enumerate() {
            let path = ["orders", "payments"][i % 2];
            write!(
                socket,
                "GET /{path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
        }
        let mut counts = [0; 3];
        for (i, mut socket) in sockets.into_iter().enumerate() {
            let mut reply = String::new();
            socket.read_to_string(&mut reply).unwrap();
            if reply.starts_with("HTTP/1.1 200") {
                counts[i % 2] += 1
            } else {
                assert!(reply.starts_with("HTTP/1.1 429"));
                counts[2] += 1
            }
        }
        counts
    })
    .await;
    control.stop(true).await;
    task.await.unwrap().unwrap();
    admission::shared("actix", counts.unwrap());
}

#[actix_web::test]
async fn nested_chain_uses_verified_identity_after_deduplication() {
    use actix_web::HttpMessage;
    use traffic_guard::{
        KeyLimits,
        inbound::{Identity, VerifiedIdentities},
    };

    for quota in [
        Quota::local_per_second(1),
        Quota::StaticWindow {
            windows: vec![(1, Duration::from_secs(1))],
            max_senders: 1,
            headroom_bps: 0,
        },
    ] {
        let config = Config::builder()
            .inbound(InboundPolicy::new("shared").quota(Quota::Local {
                requests: 10,
                period: Duration::from_secs(1),
                burst: 10,
            }))
            .inbound(InboundPolicy::new("tenant").quota(quota).key_by(
                "tenant",
                KeyLimits {
                    max_keys: 4,
                    idle: Duration::from_secs(2),
                },
            ))
            .build()
            .unwrap();
        let clock = Arc::new(AtomicUsize::new(0));
        let now = clock.clone();
        let guard = InboundHandle::with_clock(config, move || {
            Duration::from_secs(now.load(Ordering::SeqCst) as u64)
        })
        .unwrap();
        // Finish the static window warmup before measuring per-tenant limits.
        clock.store(1, Ordering::SeqCst);
        let tenant = guard.policy("tenant").unwrap();
        let app = test::init_service(
            App::new()
                .wrap(RateLimit::new(guard.chain(["shared", "tenant"]).unwrap()))
                .wrap(RateLimit::new(guard.policy("shared").unwrap()))
                .route("/", web::get().to(async || "ok")),
        )
        .await;

        let mut statuses = Vec::new();
        for (verified, fallback) in [
            (Some(1), None),
            (Some(2), Some(1)),
            (Some(1), Some(3)),
            (None, Some(4)),
        ] {
            let request = test::TestRequest::get().uri("/").to_request();
            if let Some(id) = verified {
                let mut ids = VerifiedIdentities::default();
                ids.insert(&tenant, Identity([id; 32]));
                request.extensions_mut().insert(ids);
            }
            if let Some(id) = fallback {
                request.extensions_mut().insert(Identity([id; 32]));
            }
            let response = test::call_service(&app, request).await;
            statuses.push(response.status().as_u16());
        }
        assert_eq!(statuses, [200, 200, 429, 503]);
    }
}

#[actix_web::test]
async fn duplicate_layer() {
    let mut counts = [0; 3];
    for name in ["orders", "payments"] {
        let handle = admission::pair();
        let layer = |name| RateLimit::new(handle.policy(name).unwrap());
        let app = test::init_service(
            App::new()
                .wrap(layer("orders"))
                .service(web::resource("/").wrap(layer(name)).to(async || "ok")),
        )
        .await;
        for _ in 0..11 {
            let res =
                test::call_service(&app, test::TestRequest::get().uri("/").to_request()).await;
            counts[usize::from(name == "payments")] += usize::from(res.status() == 200);
        }
        for _ in 0..10 {
            counts[2] +=
                usize::from(handle.check("payments") == traffic_guard::inbound::Decision::Allow);
        }
    }
    admission::duplicate("actix", counts);
}

use admission::report;
