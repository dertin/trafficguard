mod queue;
mod races;
#[cfg(feature = "tracing")]
mod traces;
mod report {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/scripts/observations.rs"
    ));
}
use super::{Error, HeaderMap, Method, Transport};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer},
};

#[derive(Default)]
struct Log {
    connected: usize,
    valid_events: usize,
    signed_events: usize,
    effects: std::collections::BTreeSet<String>,
    receipts: Vec<(Duration, bool)>,
}
struct Server {
    address: std::net::SocketAddr,
    log: Arc<Mutex<Log>>,
    cert: reqwest::Certificate,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort()
    }
}
impl Server {
    async fn start(name: &str, response: &[u8]) -> Self {
        Self::start_mode(name, response, false, None).await
    }
    async fn start_mode(
        name: &str,
        response: &[u8],
        h2_reset: bool,
        hold: Option<Arc<tokio::sync::Notify>>,
    ) -> Self {
        let key = rcgen::generate_simple_self_signed(vec![name.into()]).unwrap();
        let cert = reqwest::Certificate::from_der(key.cert.der()).unwrap();
        let mut tls = ServerConfig::builder_with_provider(
            tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![key.cert.der().clone()],
            PrivatePkcs8KeyDer::from(key.signing_key.serialize_der()).into(),
        )
        .unwrap();
        if h2_reset {
            tls.alpn_protocols = vec![b"h2".to_vec()];
        }
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let log = Arc::new(Mutex::new(Log::default()));
        let observed = log.clone();
        let started = Instant::now();
        let response = response.to_vec();
        let task = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                observed.lock().unwrap().connected += 1;
                let Ok(mut stream) = acceptor.accept(socket).await else {
                    continue;
                };
                if h2_reset {
                    let mut conn = h2::server::handshake(stream).await.unwrap();
                    while let Some(Ok((req, mut response))) = conn.accept().await {
                        observed.lock().unwrap().receipts.push((
                            started.elapsed(),
                            req.headers().contains_key("authorization"),
                        ));
                        response.send_reset(h2::Reason::REFUSED_STREAM);
                    }
                    continue;
                }
                let mut head = Vec::new();
                while head.len() < 8192 && !head.ends_with(b"\r\n\r\n") {
                    let Ok(byte) = stream.read_u8().await else {
                        break;
                    };
                    head.push(byte);
                }
                if !head.ends_with(b"\r\n\r\n") {
                    continue;
                }
                let text = String::from_utf8_lossy(&head).to_ascii_lowercase();
                let length = text
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length: "))
                    .map_or(0, |n| n.parse::<usize>().unwrap());
                assert!(length <= 262144);
                let mut bytes = vec![0; length];
                stream.read_exact(&mut bytes).await.unwrap();
                if let Some(key) = text
                    .lines()
                    .find_map(|line| line.strip_prefix("idempotency-key: "))
                    && key == "order-fixture"
                    && bytes == b"order=42"
                {
                    let mut log = observed.lock().unwrap();
                    log.valid_events += 1;
                    if text
                        .lines()
                        .any(|line| line == format!("authorization: test {}", log.valid_events))
                    {
                        log.signed_events += 1;
                    }
                    log.effects.insert(key.into());
                }
                let authorized = String::from_utf8_lossy(&head)
                    .to_ascii_lowercase()
                    .contains("authorization: bearer fixture");
                observed
                    .lock()
                    .unwrap()
                    .receipts
                    .push((started.elapsed(), authorized));
                let mut selected = response.as_slice();
                for _ in 1..observed.lock().unwrap().receipts.len() {
                    let Some(at) = selected.windows(4).position(|v| v == b"NEXT") else {
                        break;
                    };
                    selected = &selected[at + 4..];
                }
                if let Some(at) = selected.windows(4).position(|v| v == b"NEXT") {
                    selected = &selected[..at];
                }
                if let Some(tail) = selected.strip_prefix(b"HOLD") {
                    let gate = hold.clone().unwrap();
                    let tail = tail.to_owned();
                    tokio::spawn(async move {
                        gate.notified().await;
                        let _ = stream.write_all(&tail).await;
                        let _ = stream.shutdown().await;
                    });
                    continue;
                }
                if selected == b"STALL" {
                    tokio::time::sleep(Duration::from_millis(280)).await;
                }
                let _ = stream.write_all(selected).await;
                if let Some(gate) = &hold
                    && !response.windows(4).any(|v| v == b"HOLD")
                {
                    gate.notified().await;
                    let _ = stream.write_all(b"abcd").await;
                }
                let _ = stream.shutdown().await;
            }
        });
        Self {
            address,
            log,
            task,
            cert,
        }
    }
}
const ORIGIN: &str = "https://first.invalid";
fn builder(first: &Server, second: &Server) -> reqwest::ClientBuilder {
    Transport::builder(Duration::from_secs(1), Duration::from_secs(2), 2)
        .resolve("first.invalid", first.address)
        .resolve("second.invalid", second.address)
}
fn request(client: &Transport, path: &str, headers: HeaderMap) -> Result<reqwest::Request, Error> {
    client.prepare(
        Method::GET,
        "/orders/{id}",
        path,
        headers,
        Some("Bearer fixture"),
        bytes::Bytes::new(),
    )
}
#[tokio::test]
async fn enforce_origin_and_tls() {
    let first=Server::start("first.invalid",b"HTTP/1.1 302 Found\r\nLocation: https://second.invalid/orders/2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
    let second = Server::start(
        "second.invalid",
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
    )
    .await;
    let invalid_origin = |id, scenario, invalid| {
        let first = first.log.lock().unwrap();
        let second = second.log.lock().unwrap();
        if !cfg!(any(
            feature = "retry",
            feature = "breaker",
            feature = "quota-headers"
        )) {
            report::compare(
                id,
                "http::enforce_origin_and_tls",
                "outbound",
                scenario,
                (true, 0, 0),
                (invalid, first.connected, second.connected),
            );
        }
        assert!(invalid);
    };
    for (id, origin, label) in [
        ("T37.001", "http://first.invalid", "plaintext"),
        ("T37.003", "https://first.invalid:8443", "wrong port"),
        ("T37.006", "https://user:pass@first.invalid", "userinfo"),
    ] {
        invalid_origin(
            id,
            label,
            matches!(
                Transport::build(origin, builder(&first, &second)),
                Err(Error::InvalidOrigin)
            ),
        );
    }
    let client = Transport::build(ORIGIN, builder(&first, &second)).unwrap();
    for (id, label, paths) in [
        (
            "T37.004",
            "absolute and network path",
            &[
                "https://second.invalid/orders/1",
                "//second.invalid/orders/1",
            ][..],
        ),
        (
            "T37.005",
            "path escape and query",
            &[
                "/orders/../secret",
                "/orders/%2fsecret",
                "/orders/..",
                "/orders/1?secret=x",
            ][..],
        ),
    ] {
        invalid_origin(
            id,
            label,
            paths.iter().all(|path| {
                matches!(
                    request(&client, path, HeaderMap::new()),
                    Err(Error::InvalidOrigin)
                )
            }),
        );
    }
    let mut headers = HeaderMap::new();
    headers.insert("host", "second.invalid".parse().unwrap());
    invalid_origin(
        "T37.007",
        "Host override",
        matches!(
            request(&client, "/orders/1", headers),
            Err(Error::InvalidOrigin)
        ),
    );
    let invalid = client
        .send(request(&client, "/orders/1", HeaderMap::new()).unwrap())
        .await;
    assert!(matches!(invalid, Err(Error::Connection)));
    {
        let log = first.log.lock().unwrap();
        let tls = (
            log.connected,
            log.receipts.len(),
            second.log.lock().unwrap().connected,
        );
        if !cfg!(any(
            feature = "retry",
            feature = "breaker",
            feature = "quota-headers"
        )) {
            report::compare(
                "T37.002",
                "http::enforce_origin_and_tls",
                "outbound",
                "TLS connections, HTTP requests, second connections",
                (1, 0, 0),
                tls,
            );
        }
        assert_eq!(tls, (1, 0, 0));
    }
    let trusted = Transport::build(
        ORIGIN,
        builder(&first, &second)
            .add_root_certificate(first.cert.clone())
            .add_root_certificate(second.cert.clone()),
    )
    .unwrap();
    let response = trusted
        .send(request(&trusted, "/orders/1", HeaderMap::new()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), 302);
    assert_eq!(
        response.headers()["location"],
        "https://second.invalid/orders/2"
    );
    let log = first.log.lock().unwrap();
    assert_eq!(log.receipts.len(), 1);
    if !cfg!(any(
        feature = "retry",
        feature = "breaker",
        feature = "quota-headers"
    )) {
        report::compare(
            "T37.008",
            "http::no_hidden_dispatch",
            "outbound",
            "redirect, first receipts, second connections",
            (302, 1, 0),
            (
                response.status().as_u16(),
                log.receipts.len(),
                second.log.lock().unwrap().connected,
            ),
        );
    }
    assert!(log.receipts[0].1);
    assert_eq!(second.log.lock().unwrap().connected, 0);
}

#[tokio::test]
async fn no_implicit_retry_after_disconnect() {
    let first = Server::start("first.invalid", b"").await;
    let second = Server::start("second.invalid", b"").await;
    let transport = Transport::build(
        ORIGIN,
        builder(&first, &second).add_root_certificate(first.cert.clone()),
    )
    .unwrap();
    let result = transport
        .send(request(&transport, "/orders/1", HeaderMap::new()).unwrap())
        .await;
    assert!(matches!(result, Err(Error::Transport { .. })));
    assert_eq!(first.log.lock().unwrap().receipts.len(), 1);
    assert_eq!(second.log.lock().unwrap().connected, 0);
}

use crate::{
    Config, DestinationLimits, OutboundPolicy, Quota,
    outbound::{Call, Client},
};
fn local(first: &Server, second: &Server) -> Client {
    with_limit(first, second, 4)
}
fn with_limit(first: &Server, second: &Server, limit: u32) -> Client {
    let policy = OutboundPolicy::new("test", ORIGIN)
        .max_in_flight(1)
        .limits(DestinationLimits {
            connect: Duration::from_secs(1),
            attempt: Duration::from_secs(2),
            response_bytes: limit,
            breaker: None,
        })
        .shared_quota("a", Quota::local_per_second(100))
        .shared_quota("b", Quota::local_per_second(100))
        .get("a", "read", "/orders/{id}")
        .get("b", "other", "/orders/{id}");
    configured(first, second, policy)
}
fn configured(first: &Server, second: &Server, policy: OutboundPolicy) -> Client {
    let config = Config::builder().outbound(policy).build().unwrap();
    Client::build(
        config,
        None,
        crate::outbound::Limits::default(),
        |origin, _| {
            Transport::build(
                origin,
                builder(first, second)
                    .add_root_certificate(first.cert.clone())
                    .add_root_certificate(second.cert.clone()),
            )
        },
    )
    .unwrap()
}
fn deadline() -> tokio::time::Instant {
    tokio::time::Instant::now() + Duration::from_secs(2)
}
#[tokio::test]
async fn public_dispatch() {
    let second = Server::start("second.invalid", b"").await;
    let first=Server::start("first.invalid",b"HTTP/1.1 302 Found\r\nLocation: https://second.invalid/orders/1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
    let client = local(&first, &second);
    for path in [
        "https://second.invalid/orders/1",
        "/orders/../secret",
        "/orders/%2fabc",
    ] {
        assert!(matches!(
            client.execute(Call::new("read", path), deadline()).await,
            Err(crate::outbound::Failure {
                kind: Error::InvalidOrigin,
                ..
            })
        ));
    }
    let mut call = Call::new("read", "/orders/1");
    call.authorization = Some("Bearer fixture");
    let result = client.try_execute(call, deadline()).await.unwrap();
    assert_eq!(result.attempts_sent, 1);
    assert_eq!(result.status, 302);
    assert_eq!(first.log.lock().unwrap().receipts.len(), 1);
    assert_eq!(second.log.lock().unwrap().connected, 0);
    client.clone().close();
    assert!(matches!(
        client
            .execute(Call::new("read", "/orders/1"), deadline())
            .await,
        Err(crate::outbound::Failure {
            kind: Error::ShuttingDown,
            ..
        })
    ));
}
#[tokio::test]
async fn interrupted_quota_response() {
    let second = Server::start("second.invalid", b"").await;
    let first=Server::start("first.invalid",b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 1\r\nContent-Length: 4\r\nConnection: close\r\n\r\nx").await;
    let client = local(&first, &second);
    let attempt = |op| client.execute(Call::new(op, "/orders/1"), deadline());
    assert!(matches!(
        attempt("read").await,
        Err(crate::outbound::Failure {
            phase: crate::outbound::Phase::Read,
            attempts_sent: 1,
            possible_remote_effect: true,
            retry_after: super::Hint::Until(_),
            kind: Error::Transport {
                status: Some(429),
                ..
            },
            ..
        })
    ));
    assert!(matches!(
        attempt("read").await,
        Err(crate::outbound::Failure {
            kind: Error::QuotaDeferred,
            ..
        })
    ));
    assert!(matches!(
        attempt("other").await,
        Err(crate::outbound::Failure {
            phase: crate::outbound::Phase::Read,
            attempts_sent: 1,
            possible_remote_effect: true,
            retry_after: super::Hint::Until(_),
            kind: Error::Transport {
                status: Some(429),
                ..
            },
            ..
        })
    ));
    assert_eq!(first.log.lock().unwrap().receipts.len(), 2);
    let metrics = client.snapshot().unwrap().metrics;
    report::compare(
        "T04.003",
        "outbound::pause_during_capacity_wait",
        "outbound",
        "truncated 429, A blocked and B sent",
        (2, 2, 2),
        (
            metrics.confirmed,
            metrics.transport_started,
            metrics.upstream_429,
        ),
    );
}
#[tokio::test]
async fn bounded_chunks() {
    let second = Server::start("second.invalid", b"").await;
    let mut lengths = Vec::new();
    for (id, chunk) in [("T07.004", "2\r\ncd"), ("T07.005", "3\r\ncde")] {
        let response = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nab\r\n{chunk}\r\n0\r\n\r\n"
        );
        let first = Server::start("first.invalid", response.as_bytes()).await;
        let client = local(&first, &second);
        let mut outcomes = Vec::new();
        for op in ["read", "other"] {
            let result = client
                .try_execute(Call::new(op, "/orders/1"), deadline())
                .await;
            let observation = result.map(|r| r.body).map_err(|e| e.kind);
            lengths.push(observation.as_ref().ok().map(|b| b.len()));
            outcomes.push(observation);
        }
        let expected = if id == "T07.004" {
            Ok(bytes::Bytes::from_static(b"abcd"))
        } else {
            Err(Error::BodyTooLarge)
        };
        report::compare(
            id,
            "outbound::bounded_response",
            "outbound",
            chunk,
            vec![&expected; 2],
            outcomes.iter().collect(),
        );
        assert_eq!(first.log.lock().unwrap().receipts.len(), 2);
    }
    report::compare(
        "T07.002",
        "outbound::bounded_response",
        "outbound",
        "chunked without Content-Length",
        vec![Some(4), Some(4), None, None],
        lengths,
    );
}

#[tokio::test]
async fn refused_stream() {
    let first = Server::start_mode("first.invalid", b"", true, None).await;
    let second = Server::start("second.invalid", b"").await;
    let client = local(&first, &second);
    let result = client
        .execute(Call::new("read", "/orders/1"), deadline())
        .await;
    assert!(matches!(
        result,
        Err(crate::outbound::Failure {
            kind: Error::Transport { timeout: false, .. },
            ..
        })
    ));
    if !cfg!(any(
        feature = "retry",
        feature = "breaker",
        feature = "quota-headers"
    )) {
        let log = first.log.lock().unwrap();
        report::compare(
            "T37.009",
            "http::no_hidden_dispatch",
            "outbound",
            "REFUSED_STREAM connections, receipts, second connections",
            (1, 1, 0),
            (
                log.connected,
                log.receipts.len(),
                second.log.lock().unwrap().connected,
            ),
        );
    }
    assert_eq!(first.log.lock().unwrap().receipts.len(), 1);
    assert_eq!(first.log.lock().unwrap().connected, 1);
    assert_eq!(second.log.lock().unwrap().connected, 0);
}
#[tokio::test]
async fn slow_body_keeps_capacity() {
    let gate = Arc::new(tokio::sync::Notify::new());
    let first = Server::start_mode(
        "first.invalid",
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\n",
        false,
        Some(gate.clone()),
    )
    .await;
    let second = Server::start("second.invalid", b"").await;
    let client = local(&first, &second);
    let handle = client.clone();
    let in_flight = tokio::spawn(async move {
        handle
            .execute(Call::new("read", "/orders/1"), deadline())
            .await
    });
    tokio::time::timeout(Duration::from_secs(1), async {
        while first.log.lock().unwrap().receipts.is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    report::compare(
        "T07.001",
        "outbound::bounded_response",
        "outbound",
        "held response body",
        1,
        client.snapshot().unwrap().in_flight,
    );
    assert!(matches!(
        client
            .try_execute(Call::new("other", "/orders/1"), deadline())
            .await,
        Err(crate::outbound::Failure {
            kind: Error::QueueFull,
            ..
        })
    ));
    gate.notify_one();
    assert_eq!(in_flight.await.unwrap().unwrap().body, "abcd");
    gate.notify_one();
    assert_eq!(
        client
            .try_execute(Call::new("other", "/orders/1"), deadline())
            .await
            .unwrap()
            .body,
        "abcd"
    );
    report::compare(
        "T07.006",
        "outbound::bounded_response",
        "outbound",
        "network capacity restored after read",
        (0, 2),
        (
            client.snapshot().unwrap().in_flight,
            first.log.lock().unwrap().receipts.len(),
        ),
    );
}

#[tokio::test]
async fn pause_during_capacity_wait() {
    let first = Server::start(
        "first.invalid",
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
    )
    .await;
    let second = Server::start("second.invalid", b"").await;
    let client = local(&first, &second);
    let reserved = client.0.network.clone().acquire_owned().await.unwrap();
    let mut waiting = Box::pin(client.execute(Call::new("read", "/orders/1"), deadline()));
    assert!(
        waiting
            .as_mut()
            .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
            .is_pending()
    );
    let mut headers = HeaderMap::new();
    headers.insert("retry-after", "1".parse().unwrap());
    let signal = client.0.headers("a", 429, &headers).unwrap();
    assert!(matches!(signal.0, super::Hint::Until(_)));
    let before = client.snapshot().unwrap();
    client.0.headers("a", 200, &HeaderMap::new()).unwrap();
    let after = client.snapshot().unwrap();
    let paused = |s: &crate::outbound::Snapshot| {
        matches!(
            s.scopes["a"].pause,
            crate::outbound::PauseState::Remaining(_)
        )
    };
    report::compare(
        "T04.002",
        "outbound::pause_during_capacity_wait",
        "outbound",
        "late 200 preserves A pause",
        (true, true),
        (paused(&before), paused(&after)),
    );
    drop(reserved);
    assert!(matches!(
        waiting.await,
        Err(crate::outbound::Failure {
            kind: Error::QuotaDeferred,
            ..
        })
    ));
    report::compare(
        "T04.001",
        "outbound::pause_during_capacity_wait",
        "outbound",
        "release network slot during pause",
        (0, 0),
        (
            client.snapshot().unwrap().metrics.confirmed,
            first.log.lock().unwrap().receipts.len(),
        ),
    );
    let response = client
        .try_execute(Call::new("other", "/orders/1"), deadline())
        .await
        .unwrap();
    assert_eq!(response.status, 200);
    assert_eq!(first.log.lock().unwrap().receipts.len(), 1);
    report::compare(
        "T04.004",
        "outbound::pause_during_capacity_wait",
        "outbound",
        "independent group B",
        (200, 1),
        (
            response.status,
            client.snapshot().unwrap().metrics.confirmed,
        ),
    );
}
#[tokio::test]
async fn cancel_releases_turn_and_network() {
    let gate = Arc::new(tokio::sync::Notify::new());
    let first = Server::start_mode(
        "first.invalid",
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\n",
        false,
        Some(gate.clone()),
    )
    .await;
    let second = Server::start("second.invalid", b"").await;
    let client = local(&first, &second);
    let runner = client.clone();
    let pending = tokio::spawn(async move {
        runner
            .execute(Call::new("read", "/orders/1"), deadline())
            .await
    });
    tokio::time::timeout(Duration::from_secs(1), async {
        while first.log.lock().unwrap().receipts.is_empty() {
            tokio::task::yield_now().await
        }
    })
    .await
    .unwrap();
    let mut blocked = Box::pin(client.execute(Call::new("other", "/orders/2"), deadline()));
    assert!(
        blocked
            .as_mut()
            .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
            .is_pending()
    );
    drop(blocked);
    pending.abort();
    assert!(pending.await.unwrap_err().is_cancelled());
    assert_eq!(client.0.network.available_permits(), 1);
    gate.notify_one();
    let release = gate.clone();
    let log = first.log.clone();
    let task = tokio::spawn(async move {
        while log.lock().unwrap().receipts.len() < 2 {
            tokio::task::yield_now().await
        }
        release.notify_one();
    });
    assert_eq!(
        client
            .try_execute(Call::new("other", "/orders/3"), deadline())
            .await
            .unwrap()
            .body,
        "abcd"
    );
    task.await.unwrap();
    let s = client.snapshot().unwrap();
    report::compare(
        "T07.011",
        "outbound::cancel_in_flight",
        "full",
        "abort body and drain successor",
        (0, 0, 2, 2, 2),
        (
            s.in_flight,
            s.outstanding,
            s.metrics.confirmed,
            s.metrics.transport_started,
            first.log.lock().unwrap().receipts.len(),
        ),
    );
}

#[tokio::test]
async fn server_minimum_before_next_confirmation() {
    let first=Server::start("first.invalid",b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
    let second = Server::start("second.invalid", b"").await;
    let client = local(&first, &second);
    let send = || client.execute(Call::new("read", "/orders/1"), deadline());
    let first_response = send().await.unwrap();
    assert_eq!(first_response.status, 429);
    let super::Hint::Until(minimum) = first_response.retry_after else {
        panic!("expected monotonic pause")
    };
    assert!(matches!(
        send().await,
        Err(crate::outbound::Failure {
            kind: Error::QuotaDeferred,
            ..
        })
    ));
    assert_eq!(first.log.lock().unwrap().receipts.len(), 1);
    tokio::time::sleep_until(client.0.start + minimum).await;
    assert_eq!(send().await.unwrap().status, 429);
    let log = first.log.lock().unwrap();
    assert_eq!(log.receipts.len(), 2);
    assert!(log.receipts[1].0 - log.receipts[0].0 >= Duration::from_secs(1));
}

#[tokio::test]
async fn encoded_body_is_not_implicitly_inflated() {
    let first=Server::start("first.invalid",b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 40\r\nConnection: close\r\n\r\n\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\xff\xed\xc1\x01\x0d\x00\x00\x00\xc2\xa0\xac\xef\x5f\xc2\x1e\x0e\x28\x00\x00\x00\xe0\xdd\x00\x73\xdc\x99\x9c\x00\x10\x00\x00").await;
    let second = Server::start("second.invalid", b"").await;
    let client = with_limit(&first, &second, 40);
    let reply = client
        .execute(Call::new("read", "/orders/1"), deadline())
        .await
        .unwrap();
    assert_eq!(reply.headers["content-encoding"], "gzip");
    assert_eq!(reply.body.len(), 40);
    let limited = with_limit(&first, &second, 40 - 1);
    assert!(matches!(
        limited
            .execute(Call::new("read", "/orders/1"), deadline())
            .await,
        Err(crate::outbound::Failure {
            kind: Error::BodyTooLarge,
            ..
        })
    ));
    report::compare(
        "T07.003",
        "outbound::bounded_response",
        "outbound",
        "encoded size limit",
        (40, 0),
        (reply.body.len(), limited.snapshot().unwrap().in_flight),
    );
}
#[tokio::test]
async fn bounds_before_connect() {
    let limits = crate::outbound::Limits {
        total_body_bytes: 1024,
        ..Default::default()
    };
    let config = Config::builder()
        .outbound(
            OutboundPolicy::new("test", ORIGIN)
                .max_in_flight(1)
                .shared_quota("a", Quota::local_per_second(1))
                .get("a", "read", "/orders/{id}"),
        )
        .build()
        .unwrap();
    assert!(matches!(
        Client::with_limits(config, None, limits),
        Err(Error::InvalidConfig)
    ));
    let first = Server::start("first.invalid", b"").await;
    let second = Server::start("second.invalid", b"").await;
    let client = local(&first, &second);
    let mut call = Call::new("read", "/orders/1");
    call.body = bytes::Bytes::from(vec![0; 262145]);
    let error = client.execute(call, deadline()).await.unwrap_err();
    assert_eq!(error.kind, Error::BodyTooLarge);
    assert_eq!(error.attempts_sent, 0);
    assert!(!error.possible_remote_effect);
    let expired = client
        .try_execute(Call::new("read", "/orders/1"), tokio::time::Instant::now())
        .await
        .unwrap_err();
    assert_eq!(expired.kind, Error::DeadlineExceeded);
    assert_eq!(first.log.lock().unwrap().connected, 0);
}
#[tokio::test]
async fn close_while_network_pending() {
    let first = Server::start("first.invalid", b"").await;
    let second = Server::start("second.invalid", b"").await;
    let client = local(&first, &second);
    let permit = client.0.network.clone().acquire_owned().await.unwrap();
    let mut pending = Box::pin(client.execute(Call::new("read", "/orders/1"), deadline()));
    assert!(
        pending
            .as_mut()
            .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
            .is_pending()
    );
    client.clone().close();
    drop(permit);
    let err = pending.await.unwrap_err();
    assert_eq!(err.kind, Error::ShuttingDown);
    assert_eq!(err.attempts_sent, 0);
    assert_eq!(first.log.lock().unwrap().connected, 0);
}

#[cfg(feature = "retry")]
fn retry_client(first: &Server, second: &Server) -> Client {
    retry_with_timeout(first, second, Duration::from_millis(900))
}
#[cfg(feature = "retry")]
fn retry_with_timeout(first: &Server, second: &Server, attempt: Duration) -> Client {
    use crate::{HttpOperation, OperationKind};
    let policy = OutboundPolicy::new("test", ORIGIN)
        .max_in_flight(1)
        .limits(DestinationLimits {
            attempt,
            connect: attempt,
            response_bytes: 1024,
            breaker: None,
        })
        .shared_quota(
            "a",
            Quota::Local {
                requests: 100,
                period: Duration::from_secs(1),
                burst: 32,
            },
        )
        .operation(HttpOperation {
            scope: "a".into(),
            name: "read".into(),
            path: "/orders/{id}".into(),
            kind: OperationKind::SafeRead {
                min: Duration::from_millis(15),
                max: Duration::from_millis(20),
            },
        })
        .operation(HttpOperation {
            scope: "a".into(),
            name: "write".into(),
            path: "/orders".into(),
            kind: OperationKind::Post,
        });
    configured(first, second, policy)
}
#[cfg(feature = "retry")]
#[tokio::test]
async fn safe_read_only() {
    let second = Server::start("second.invalid", b"").await;
    let first=Server::start("first.invalid",b"HTTP/1.1 503 Unavailable\r\nContent-Length: 3\r\nConnection: close\r\n\r\noldNEXTHTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nnew").await;
    let client = retry_client(&first, &second);
    let response = client
        .execute(Call::new("read", "/orders/1"), deadline())
        .await
        .unwrap();
    assert_eq!(response.status, 200);
    assert_eq!(response.body, "new");
    assert_eq!(response.attempts_sent, 2);
    {
        let log = first.log.lock().unwrap();
        assert_eq!(log.receipts.len(), 2);
        assert!(log.receipts[1].0 - log.receipts[0].0 >= Duration::from_millis(15));
    }
    let lost = Server::start("first.invalid", b"").await;
    let client = retry_client(&lost, &second);
    let mut call = Call::new("write", "/orders");
    call.headers
        .insert("idempotency-key", "uncontracted".parse().unwrap());
    let error = client.execute(call, deadline()).await.unwrap_err();
    assert_eq!(error.attempts_sent, 1);
    assert!(error.possible_remote_effect);
    assert_eq!(lost.log.lock().unwrap().receipts.len(), 1);
}

#[cfg(feature = "retry")]
#[tokio::test]
async fn shared_budget() {
    let second = Server::start("second.invalid", b"").await;
    for status in ["500 Error", "503 Busy"] {
        let script =
            format!("HTTP/1.1 {status}\r\nContent-Length: 3\r\nConnection: close\r\n\r\nold");
        let first = Server::start("first.invalid", script.as_bytes()).await;
        let client = retry_client(&first, &second);
        if status == "503 Busy" {
            report::compare(
                "T36.006",
                "retry::shared_budget",
                "retry",
                "initial shared credit in units of 1/10000",
                10_000,
                client.0.state.lock().unwrap().groups["a"].2.balance,
            );
        }
        for count in 1..=11 {
            let result = client
                .clone()
                .execute(Call::new("read", "/orders/1"), deadline())
                .await
                .unwrap();
            if count == 2 && status == "503 Busy" {
                report::compare(
                    "T06.017",
                    "http::retry_stop_conditions",
                    "retry",
                    "503 without second budget credit",
                    (503, 1, crate::outbound::StopReason::Budget, 3),
                    (
                        result.status,
                        result.attempts_sent,
                        result.stop_reason,
                        first.log.lock().unwrap().receipts.len(),
                    ),
                );
            }
            assert_eq!(result.body, "old");
            assert_eq!(
                result.attempts_sent,
                if count == 1 || count == 10 { 2 } else { 1 }
            );
        }
        assert_eq!(first.log.lock().unwrap().receipts.len(), 13);
    }
    let ok = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\nNEXT";
    let script = format!(
        "{}HTTP/1.1 503 Busy\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ok.repeat(50)
    );
    let saturated = Server::start("first.invalid", script.as_bytes()).await;
    let client = retry_client(&saturated, &second);
    let mut credits = Vec::new();
    for index in 1..=57 {
        let result = client
            .clone()
            .execute(Call::new("read", "/orders/1"), deadline())
            .await
            .unwrap();
        assert_eq!(result.status, if index <= 50 { 200 } else { 503 });
        if index >= 50 {
            credits.push((
                result.attempts_sent,
                client.0.state.lock().unwrap().groups["a"].2.balance,
            ));
        }
    }
    report::compare(
        "T36.007",
        "retry::shared_budget",
        "retry",
        "50 initial successes, then seven failures across clones",
        vec![
            (1, 50000),
            (2, 40000),
            (2, 31000),
            (2, 22000),
            (2, 13000),
            (2, 4000),
            (1, 5000),
            (1, 6000),
        ],
        credits,
    );
    assert_eq!(saturated.log.lock().unwrap().receipts.len(), 62);
    let unavailable=Server::start("first.invalid",b"HTTP/1.1 503 Unavailable\r\nRetry-After: 5\r\nContent-Length: 3\r\nConnection: close\r\n\r\nold").await;
    let client = retry_client(&unavailable, &second);
    let retained = client
        .execute(Call::new("read", "/orders/1"), deadline())
        .await
        .unwrap();
    report::compare(
        "T36.005",
        "retry::respect_http_minimum",
        "retry",
        "HTTP minimum exceeds deadline, no retry debit",
        (503, 1, 1, 11000),
        (
            retained.status,
            retained.attempts_sent,
            retained.confirmed,
            client.0.state.lock().unwrap().groups["a"].2.balance,
        ),
    );
    assert_eq!(retained.status, 503);
    assert_eq!(retained.body, "old");
    assert_eq!(retained.stop_reason, crate::outbound::StopReason::Deadline);
    assert_eq!(unavailable.log.lock().unwrap().receipts.len(), 1);
}

#[cfg(feature = "retry")]
#[tokio::test]
async fn safe_replay() {
    use crate::{HttpOperation, OperationKind, ReplayContract};
    let second = Server::start("second.invalid", b"").await;
    struct Refresh;
    impl crate::outbound::Signer for Refresh {
        fn authorize(&self, attempt: u8, call: &Call<'_>) -> Result<String, Error> {
            assert_eq!(call.body.as_ref(), b"order=42");
            assert_eq!(call.headers["idempotency-key"], "order-fixture");
            Ok(format!("Test {attempt}"))
        }
    }
    let retention = Duration::from_secs(5);
    let ms = Duration::from_millis;
    for (id, contract) in [8, 9, 10, 11, 13].into_iter().zip([
        ReplayContract::DeduplicatedPost { retention },
        ReplayContract::DeduplicatedPatch { retention },
        ReplayContract::IdempotentPut,
        ReplayContract::IdempotentDelete,
        ReplayContract::Head,
    ]) {
        let first = Server::start(
            "first.invalid",
            b"NEXTHTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        let keyed = matches!(
            contract,
            ReplayContract::DeduplicatedPost { .. } | ReplayContract::DeduplicatedPatch { .. }
        );
        let policy = OutboundPolicy::new("test", ORIGIN)
            .max_in_flight(1)
            .shared_quota("a", Quota::local_per_second(100))
            .operation(HttpOperation {
                scope: "a".into(),
                name: "operation".into(),
                path: "/orders".into(),
                kind: OperationKind::Replay {
                    contract,
                    min: ms(10),
                    max: ms(20),
                },
            });
        let client = configured(&first, &second, policy);
        let mut call = Call::new("operation", "/orders");
        if keyed {
            let err = client
                .execute(Call::new("operation", "/orders"), deadline())
                .await
                .unwrap_err();
            assert_eq!(err.kind, Error::InvalidConfig);
            assert_eq!(first.log.lock().unwrap().connected, 0);
            call.headers
                .insert("idempotency-key", "order-fixture".parse().unwrap());
            call.body = bytes::Bytes::from_static(b"order=42");
            call.signer = Some(&Refresh);
        }
        let result = client.execute(call, deadline()).await.unwrap();
        report::compare(
            &format!("T05.{id:03}"),
            "http::safe_replay",
            "retry",
            "connection lost after receipt",
            (2, 2, 2, 200),
            (
                result.confirmed,
                result.attempts_sent,
                first.log.lock().unwrap().receipts.len(),
                result.status,
            ),
        );
        assert_eq!(result.attempts_sent, 2);
        assert_eq!(result.status, 200);
        let log = first.log.lock().unwrap();
        assert_eq!(log.receipts.len(), 2);
        if keyed {
            assert_eq!(log.valid_events, 2);
            assert_eq!(log.signed_events, 2);
            assert_eq!(log.effects.len(), 1)
        }
    }
}

#[cfg(feature = "retry")]
#[tokio::test]
async fn no_contract_no_replay() {
    use crate::{HttpOperation, OperationKind};
    let second = Server::start("second.invalid", b"").await;
    for (id, kind) in (1..=4).zip([
        OperationKind::Post,
        OperationKind::Patch,
        OperationKind::Put,
        OperationKind::Delete,
    ]) {
        let first = Server::start("first.invalid", b"").await;
        let policy = OutboundPolicy::new("test", ORIGIN)
            .max_in_flight(1)
            .shared_quota("a", Quota::local_per_second(100))
            .operation(HttpOperation {
                scope: "a".into(),
                name: "write".into(),
                path: "/orders".into(),
                kind,
            });
        let client = configured(&first, &second, policy);
        let mut call = Call::new("write", "/orders");
        call.headers
            .insert("idempotency-key", "order-fixture".parse().unwrap());
        call.body = bytes::Bytes::from_static(b"order=42");
        let failure = client.execute(call, deadline()).await.unwrap_err();
        report::compare(
            &format!("T05.{id:03}"),
            "http::unsafe_replay",
            "retry",
            "write received without reply",
            (1, 1, true),
            (
                failure.attempts_sent,
                first.log.lock().unwrap().receipts.len(),
                failure.possible_remote_effect,
            ),
        );
        assert_eq!(failure.attempts_sent, 1);
        assert!(failure.possible_remote_effect);
        assert_eq!(first.log.lock().unwrap().receipts.len(), 1);
    }
}

#[cfg(feature = "retry")]
#[tokio::test]
async fn last_attempt_outcome() {
    let second = Server::start("second.invalid", b"").await;
    for truncated in [true, false] {
        let response = if truncated {
            &b"HTTP/1.1 503 Busy\r\nX-First: secret-marker\r\nContent-Length: 3\r\nConnection: close\r\n\r\noldNEXTHTTP/1.1 200 OK\r\nX-Second: marker\r\nContent-Length: 4\r\nConnection: close\r\n\r\nx"[..]
        } else {
            &b"HTTP/1.1 503 Busy\r\nX-First: secret-marker\r\nContent-Length: 3\r\nConnection: close\r\n\r\noldNEXT"[..]
        };
        let first = Server::start("first.invalid", response).await;
        let client = retry_client(&first, &second);
        let error = client
            .execute(Call::new("read", "/orders/1"), deadline())
            .await
            .unwrap_err();
        assert_eq!(error.previous_status, Some(503));
        assert_eq!(
            error.previous_headers.as_ref().unwrap()["x-first"],
            "secret-marker"
        );
        assert!(!format!("{error:?}").contains("secret-marker"));
        assert_eq!(error.attempts_sent, 2);
        assert_eq!(first.log.lock().unwrap().receipts.len(), 2);
        report::compare(
            if truncated { "T32.018" } else { "T32.017" },
            "api::last_attempt_outcome",
            "retry",
            if truncated {
                "truncated body"
            } else {
                "connection closed"
            },
            (Some(503), if truncated { Some(200) } else { None }, 2, 2),
            (
                error.previous_status,
                error.status,
                error.confirmed,
                error.attempts_sent,
            ),
        );
        if truncated {
            assert_eq!(error.status, Some(200));
            assert_eq!(error.phase, crate::outbound::Phase::Read);
            assert_eq!(error.received_headers.unwrap()["x-second"], "marker");
        } else {
            assert_eq!(error.status, None);
            assert_eq!(error.phase, crate::outbound::Phase::Send)
        }
    }
    let first = Server::start(
        "first.invalid",
        b"HTTP/1.1 503 Busy\r\nContent-Length: 3\r\nConnection: close\r\n\r\nold",
    )
    .await;
    let blocked = Server::start(
        "first.invalid",
        b"HTTP/1.1 503 Busy\r\nRetry-After: 5\r\nContent-Length: 3\r\nConnection: close\r\n\r\nold",
    )
    .await;
    let prior = retry_client(&blocked, &second)
        .execute(Call::new("read", "/orders/1"), deadline())
        .await
        .unwrap();
    assert_eq!(prior.stop_reason, crate::outbound::StopReason::Deadline);
    assert_eq!(prior.body, "old");
    let client = retry_client(&first, &second);
    client
        .0
        .abort_after_confirmation
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let retained = client
        .execute(Call::new("read", "/orders/1"), deadline())
        .await
        .unwrap();
    let metrics = client.snapshot().unwrap().metrics;
    report::compare(
        "T32.016",
        "api::last_attempt_outcome",
        "retry",
        "retry stopped before and after confirmation",
        [(503, 1, 1), (503, 2, 1)],
        [
            (prior.status, prior.confirmed, prior.attempts_sent),
            (retained.status, retained.confirmed, retained.attempts_sent),
        ],
    );
    assert_eq!(metrics.confirmed, 2);
    assert_eq!(metrics.transport_started, 1);
    assert_eq!(metrics.pending_dispatch, 0);
    assert_eq!(metrics.confirmed_not_sent, 1);
    assert_eq!(retained.confirmed, 2);
    assert_eq!(retained.attempts_sent, 1);
    assert_eq!(
        retained.stop_reason,
        crate::outbound::StopReason::ConfirmedNotSent
    );
    assert_eq!(retained.body, "old");
    assert_eq!(first.log.lock().unwrap().receipts.len(), 1);
}

#[cfg(feature = "retry")]
#[tokio::test]
async fn retry_transient_once() {
    let second = Server::start("second.invalid", b"").await;
    for (id, status) in (1..=8).zip([408, 429, 500, 502, 503, 504, 0, 1]) {
        let mut script = match status {
            0 => String::new(),
            1 => "STALL".to_owned(),
            _ => format!(
                "HTTP/1.1 {status} Error\r\nRetry-After: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
        };
        script.push_str("NEXTHTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        let first = Server::start("first.invalid", script.as_bytes()).await;
        let client = retry_with_timeout(&first, &second, Duration::from_millis(200));
        let response = client
            .execute(Call::new("read", "/orders/1"), deadline())
            .await
            .unwrap();
        let metrics = client.snapshot().unwrap().metrics;
        let actual = (
            response.status,
            response.confirmed,
            response.attempts_sent,
            metrics.confirmed,
            metrics.transport_started,
            metrics.retries,
            first.log.lock().unwrap().receipts.len(),
        );
        let expected = (200, 2, 2, 2, 2, 1, 2);
        report::compare(
            &format!("T06.{id:03}"),
            "http::retry_transient_once",
            "retry",
            &format!("first={status}, 0 disconnect, 1 network timeout"),
            expected,
            actual,
        );
        if status == 503 {
            report::compare(
                "T32.019",
                "api::last_attempt_outcome",
                "retry",
                "complete response on second send",
                expected,
                actual,
            );
        }
        if status == 0 {
            report::compare(
                "T05.012",
                "http::safe_replay",
                "retry",
                "GET after disconnect",
                expected,
                actual,
            );
        }
        assert_eq!(response.status, 200, "first={status}");
        assert_eq!(response.confirmed, 2);
        assert_eq!(response.attempts_sent, 2);
        assert_eq!(first.log.lock().unwrap().receipts.len(), 2);
    }
}
#[cfg(feature = "retry")]
#[tokio::test]
async fn retry_stop_conditions() {
    let second = Server::start("second.invalid", b"").await;
    for (id, status) in (9..=14).zip([200, 302, 401, 403, 501, 505]) {
        let script = format!(
            "HTTP/1.1 {status} Result\r\nContent-Length: 0\r\nLocation: https://second.invalid/orders/1\r\nConnection: close\r\n\r\n"
        );
        let first = Server::start("first.invalid", script.as_bytes()).await;
        let client = retry_client(&first, &second);
        let response = client
            .execute(Call::new("read", "/orders/1"), deadline())
            .await
            .unwrap();
        report::compare(
            &format!("T06.{id:03}"),
            "http::retry_stop_conditions",
            "retry",
            &format!("non-retryable {status}"),
            (status, 1, 1, 0),
            (
                response.status,
                response.attempts_sent,
                first.log.lock().unwrap().receipts.len(),
                second.log.lock().unwrap().connected,
            ),
        );
        assert_eq!(response.status, status);
        assert_eq!(response.attempts_sent, 1);
        assert_eq!(first.log.lock().unwrap().receipts.len(), 1);
    }
    assert_eq!(second.log.lock().unwrap().connected, 0);
    let first = Server::start(
        "first.invalid",
        b"HTTP/1.1 503 Busy\r\nContent-Length: 1025\r\nConnection: close\r\n\r\n",
    )
    .await;
    let client = retry_client(&first, &second);
    let err = client
        .execute(Call::new("read", "/orders/1"), deadline())
        .await
        .unwrap_err();
    report::compare(
        "T06.016",
        "http::retry_stop_conditions",
        "retry",
        "response over byte budget",
        (1, 1, true),
        (
            err.attempts_sent,
            first.log.lock().unwrap().receipts.len(),
            err.kind == Error::BodyTooLarge,
        ),
    );
    assert_eq!(err.kind, Error::BodyTooLarge);
    assert_eq!(first.log.lock().unwrap().receipts.len(), 1);
}

#[cfg(feature = "retry")]
#[tokio::test(start_paused = true)]
async fn respect_http_minimum() {
    use crate::outbound::{StopReason, http::Hint};
    let ms = Duration::from_millis;
    let first = Server::start("first.invalid", b"").await;
    let second = Server::start("second.invalid", b"").await;
    let client = retry_client(&first, &second);
    let engine = &client.0;
    let start = engine.start;
    tokio::time::advance(ms(50)).await;
    for end in [119, 120] {
        assert_eq!(
            engine
                .wait_for_retry("a", Hint::Until(ms(100)), ms(20), start + ms(end))
                .await,
            Err(StopReason::Deadline)
        );
        assert_eq!(start.elapsed(), ms(50));
    }
    engine
        .wait_for_retry("a", Hint::Until(ms(100)), ms(20), start + ms(121))
        .await
        .unwrap();
    report::compare(
        "T36.003",
        "retry::respect_http_minimum",
        "retry",
        "one 20ms delay after 100ms minimum",
        ms(120),
        start.elapsed(),
    );
    assert_eq!(start.elapsed(), ms(120));
    let change = async {
        tokio::time::sleep(ms(5)).await;
        let mut headers = HeaderMap::new();
        headers.insert("retry-after", "1".parse().unwrap());
        engine.headers("a", 503, &headers).unwrap();
        tokio::time::sleep(ms(10)).await;
        engine.changes.send_modify(|n| *n += 1);
    };
    let (out, ()) = tokio::join!(
        engine.wait_for_retry("a", Hint::Until(ms(100)), ms(20), start + ms(1200)),
        change
    );
    out.unwrap();
    report::compare(
        "T36.004",
        "retry::respect_http_minimum",
        "retry",
        "updated HTTP minimum dominates notifications",
        ms(1145),
        start.elapsed(),
    );
    assert_eq!(engine.state.lock().unwrap().groups["a"].2.balance, 10000);
}

#[cfg(feature = "retry")]
#[tokio::test]
async fn retained_error_body() {
    let second = Server::start("second.invalid", b"").await;
    let mut retained = vec![];
    for allow in [false, true] {
        let script = format!(
            "HTTP/1.1 503 Unavailable\r\nContent-Length: 1024\r\nConnection: close\r\n\r\n{}NEXTHTTP/1.1 200 OK\r\nContent-Length: 1024\r\nConnection: close\r\n\r\n{}",
            "a".repeat(1024),
            "b".repeat(1024)
        );
        let first = Server::start("first.invalid", script.as_bytes()).await;
        let client = retry_client(&first, &second);
        if !allow {
            client
                .0
                .state
                .lock()
                .unwrap()
                .groups
                .get_mut("a")
                .unwrap()
                .2
                .balance = 0;
        }
        let result = client
            .execute(Call::new("read", "/orders/1"), deadline())
            .await
            .unwrap();
        assert_eq!(
            result.body.as_ref(),
            &[if allow { b'b' } else { b'a' }; 1024]
        );
        assert_eq!(result.confirmed, if allow { 2 } else { 1 });
        assert_eq!(
            first.log.lock().unwrap().receipts.len(),
            usize::from(result.confirmed)
        );
        let meter = client.0.bodies.clone();
        let peak = meter.peak.load(std::sync::atomic::Ordering::SeqCst);
        let status = result.status;
        drop(result);
        retained.push((
            status,
            peak,
            meter.current.load(std::sync::atomic::Ordering::SeqCst),
        ));
    }
    report::compare(
        "T07.007",
        "outbound::retained_error_body",
        "retry",
        "retained 503 or successful replacement",
        vec![(503, 1024, 0), (200, 1024, 0)],
        retained,
    );
}

#[cfg(feature = "retry")]
#[tokio::test]
async fn cancel_backoff_without_debit() {
    let first=Server::start("first.invalid",b"HTTP/1.1 503 Unavailable\r\nRetry-After: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
    let second = Server::start("second.invalid", b"").await;
    let client = retry_client(&first, &second);
    let engine = &client.0;
    let mut changed = engine.changes.subscribe();
    let worker = client.clone();
    let task = tokio::spawn(async move {
        worker
            .execute(Call::new("read", "/orders/1"), deadline())
            .await
    });
    tokio::time::timeout(Duration::from_secs(1), async {
        changed.changed().await.unwrap();
        while engine.network.available_permits() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    task.abort();
    assert!(matches!(task.await,Err(e) if e.is_cancelled()));
    assert_eq!(first.log.lock().unwrap().receipts.len(), 1);
    assert_eq!(engine.process.available_permits(), engine.limits.process);
    report::compare(
        "T06.018",
        "http::retry_stop_conditions",
        "retry",
        "cancel during 503 backoff",
        (1, 0, 0),
        (
            first.log.lock().unwrap().receipts.len(),
            client.snapshot().unwrap().outstanding,
            client.snapshot().unwrap().metrics.retries,
        ),
    );
    let mut state = engine.state.lock().unwrap();
    let budget = &mut state.groups.get_mut("a").unwrap().2;
    assert_eq!(budget.balance, 11000);
    for _ in 0..80 {
        budget.confirm(false);
    }
    assert_eq!(budget.balance, 50000);
    for _ in 0..5 {
        budget.confirm(true);
    }
    assert_eq!(budget.balance, 0);
}

#[cfg(all(feature = "retry", feature = "legacy-headers"))]
#[tokio::test]
async fn provider_profiles() {
    let mut ordinary = Vec::new();
    use crate::outbound::http::legacy::Provider;
    let second = Server::start("second.invalid", b"").await;
    for (enabled, remaining, expected) in [(true, 0, 2), (true, 1, 1), (false, 0, 1)] {
        let script = format!(
            "HTTP/1.1 403 Forbidden\r\nX-RateLimit-Limit: 100\r\nX-RateLimit-Remaining: {remaining}\r\nX-RateLimit-Reset: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\nNEXTHTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let first = Server::start("first.invalid", script.as_bytes()).await;
        let mut client = retry_client(&first, &second);
        Arc::get_mut(&mut client.0).unwrap().limits.provider = enabled.then_some(Provider::GitHub);
        let answer = client
            .execute(Call::new("read", "/orders/1"), deadline())
            .await
            .unwrap();
        let result = (answer.status, first.log.lock().unwrap().receipts.len());
        if expected == 2 {
            report::compare(
                "T03.048",
                "http::provider_profiles",
                "legacy",
                "confirmed GitHub 403 with safe GET",
                (200, 2),
                result,
            );
        } else {
            ordinary.push(result);
        }
    }
    report::compare(
        "T03.049",
        "http::provider_profiles",
        "legacy",
        "remaining positive or provider disabled",
        vec![(403, 1); 2],
        ordinary,
    );
}

#[cfg(feature = "retry")]
#[tokio::test]
async fn concurrent_retention() {
    use std::sync::atomic::Ordering::SeqCst;
    let script = format!(
        "HTTP/1.1 500 Error\r\nRetry-After: 1\r\nContent-Length: 1024\r\nConnection: close\r\n\r\n{}",
        "x".repeat(1024)
    );
    let first = Server::start("first.invalid", script.as_bytes()).await;
    let second = Server::start("second.invalid", b"").await;
    let mut client = retry_client(&first, &second);
    let engine = Arc::get_mut(&mut client.0).unwrap();
    engine.process = Arc::new(tokio::sync::Semaphore::new(2));
    engine.limits.process = 2;
    engine.limits.total_body_bytes = 2 * (engine.limits.request_bytes + 1024);
    let run = || client.execute(Call::new("read", "/orders/1"), deadline());
    let pressure = async {
        tokio::time::timeout(Duration::from_millis(900), async {
            while client.0.bodies.current.load(SeqCst) < 2048 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(run().await.unwrap_err().kind, Error::QueueFull);
    };
    let (a, b, ()) = tokio::join!(run(), run(), pressure);
    let (a, b) = (a.unwrap(), b.unwrap());
    assert_eq!(a.confirmed + b.confirmed, 3);
    assert_eq!(client.0.bodies.peak.load(SeqCst), 2048);
    drop((a, b));
    assert_eq!(client.0.bodies.current.load(SeqCst), 0);
    report::compare(
        "T40.012",
        "operations::memory_and_redaction",
        "full",
        "simultaneous retained 1 KiB bodies, third denied, drain",
        (2048, 0, 2),
        (
            client.0.bodies.peak.load(SeqCst),
            client.0.bodies.current.load(SeqCst),
            client.0.process.available_permits(),
        ),
    );
}

#[cfg(feature = "retry")]
#[tokio::test]
async fn tls_failure_has_no_replay() {
    let first = Server::start("wrong.invalid", b"").await;
    let second = Server::start("second.invalid", b"").await;
    let client = retry_client(&first, &second);
    let failure = client
        .execute(Call::new("read", "/orders/1"), deadline())
        .await
        .unwrap_err();
    assert_eq!(failure.kind, Error::Connection);
    assert_eq!(failure.attempts_sent, 1);
    let log = first.log.lock().unwrap();
    report::compare(
        "T06.015",
        "http::retry_stop_conditions",
        "retry",
        "TLS name mismatch",
        (1, 1, 0),
        (failure.attempts_sent, log.connected, log.receipts.len()),
    );
    assert_eq!(log.connected, 1);
    assert!(log.receipts.is_empty());
}

#[cfg(feature = "breaker")]
mod circuit {
    use super::*;
    const BAD: &str = "HTTP/1.1 500 Fail\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    const GOOD: &str = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    fn protected(first: &Server, second: &Server) -> Client {
        let policy = OutboundPolicy::new("test", ORIGIN)
            .max_in_flight(128)
            .limits(DestinationLimits {
                connect: Duration::from_secs(1),
                attempt: Duration::from_secs(2),
                response_bytes: 1024,
                breaker: Some((5, Duration::from_secs(10))),
            })
            .shared_quota(
                "a",
                Quota::Local {
                    requests: 1000,
                    period: Duration::from_secs(1),
                    burst: 200,
                },
            )
            .shared_quota("b", Quota::local_per_second(100))
            .get("a", "read", "/orders/{id}")
            .get("b", "other", "/orders/{id}");
        configured(first, second, policy)
    }
    async fn send(client: &Client) -> Result<u16, Error> {
        client
            .execute(Call::new("read", "/orders/1"), deadline())
            .await
            .map(|r| r.status)
            .map_err(|e| e.kind)
    }
    async fn received(server: &Server, n: usize) {
        tokio::time::timeout(Duration::from_secs(1), async {
            while server.log.lock().unwrap().receipts.len() < n {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
    #[test]
    fn recover_once() {
        failsafe::clock::freeze(|clock| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let second = Server::start("second.invalid", b"").await;
                    let mut observations = vec![];
                    for probe in [GOOD, BAD] {
                        let script = format!(
                            "{}{}NEXT{}HOLD{probe}NEXT{GOOD}",
                            format!("{BAD}NEXT").repeat(4),
                            GOOD,
                            format!("{BAD}NEXT").repeat(5)
                        );
                        let gate = Arc::new(tokio::sync::Notify::new());
                        let first = Server::start_mode(
                            "first.invalid",
                            script.as_bytes(),
                            false,
                            Some(gate.clone()),
                        )
                        .await;
                        let client = protected(&first, &second);
                        for expected in [500, 500, 500, 500, 200, 500, 500, 500, 500, 500] {
                            let response = send(&client).await;
                            assert_eq!(response, Ok(expected));
                            observations.push(response);
                        }
                        let blocked = client
                            .execute(Call::new("read", "/orders/1"), deadline())
                            .await
                            .unwrap_err();
                        if probe == GOOD {
                            report::compare(
                                "T32.020",
                                "api::errors_match_effects",
                                "full",
                                "open circuit after ten requests",
                                (
                                    &Error::CircuitOpen,
                                    crate::outbound::Phase::Network,
                                    0,
                                    0,
                                    false,
                                    None,
                                    10,
                                ),
                                (
                                    &blocked.kind,
                                    blocked.phase,
                                    blocked.confirmed,
                                    blocked.attempts_sent,
                                    blocked.possible_remote_effect,
                                    blocked.status,
                                    first.log.lock().unwrap().receipts.len(),
                                ),
                            );
                        }
                        observations.push(Err(blocked.kind));
                        clock.advance(Duration::from_secs(10));
                        observations.push(send(&client).await);
                        clock.advance(Duration::from_nanos(1));
                        let worker = client.clone();
                        let pending = tokio::spawn(async move { send(&worker).await });
                        received(&first, 11).await;
                        let mut tasks = tokio::task::JoinSet::new();
                        for _ in 0..100 {
                            let worker = client.clone();
                            tasks.spawn(async move { send(&worker).await });
                        }
                        while let Some(out) = tasks.join_next().await {
                            observations.push(out.unwrap());
                        }
                        assert_eq!(first.log.lock().unwrap().receipts.len(), 11);
                        gate.notify_one();
                        let good = probe == GOOD;
                        let probe_result = pending.await.unwrap();
                        let next = send(&client).await;
                        let (id, label, expected) = if good {
                            ("T08.010", "success closes circuit", [Ok(200), Ok(200)])
                        } else {
                            (
                                "T08.011",
                                "failure reopens circuit",
                                [Ok(500), Err(Error::CircuitOpen)],
                            )
                        };
                        report::compare(
                            id,
                            "outbound::recover_once",
                            "breaker",
                            label,
                            expected.each_ref(),
                            [&probe_result, &next],
                        );
                        observations.push(probe_result);
                    }
                    let trace = |from: usize, to: usize| {
                        observations
                            .as_chunks::<113>()
                            .0
                            .iter()
                            .flat_map(|x| {
                                x[from..to].iter().map(|s| match s {
                                    Ok(c) => *c,
                                    Err(Error::CircuitOpen) => 0,
                                    _ => 999,
                                })
                            })
                            .collect::<Vec<_>>()
                    };
                    assert_eq!(observations.len(), 226);
                    for (id, label, expected, actual) in [
                        (
                            1,
                            "fifth consecutive failure opens",
                            [500, 500, 500, 500, 500, 0].repeat(2),
                            trace(5, 11),
                        ),
                        (
                            2,
                            "success after four failures",
                            [500, 500, 500, 500, 200].repeat(2),
                            trace(0, 5),
                        ),
                        (3, "at expiration", vec![0, 0], trace(11, 12)),
                        (4, "one ns later", vec![200, 500], trace(112, 113)),
                        (
                            5,
                            "100 blocked contenders for both outcomes",
                            vec![0; 200],
                            trace(12, 112),
                        ),
                    ] {
                        report::compare(
                            &format!("T08.{id:03}"),
                            "outbound::recover_once",
                            "breaker",
                            label,
                            expected,
                            actual,
                        );
                    }
                })
        });
    }
    #[test]
    fn stale_probe_results() {
        failsafe::clock::freeze(|clock| {
            tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async{
        let second=Server::start("second.invalid",b"").await;
        let quota="HTTP/1.1 429 Limited\r\nRetry-After: 30\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let mut quota_probes=vec![];
        let mut cancellations=vec![];
        for late in [GOOD,BAD] {
            let script=format!("HOLD{late}NEXT{}{quota}NEXTHOLD{GOOD}NEXT{GOOD}",format!("{BAD}NEXT").repeat(5));
            let gate=Arc::new(tokio::sync::Notify::new());
            let first=Server::start_mode("first.invalid",script.as_bytes(),false,Some(gate.clone())).await;
            let client=protected(&first,&second);
            let worker=client.clone();
            let old=tokio::spawn(async move{send(&worker).await});
            received(&first,1).await;
            for _ in 0..5 {assert_eq!(send(&client).await,Ok(500));}
            clock.advance(Duration::from_secs(11));
            quota_probes.push(send(&client).await.unwrap());
            assert_eq!(send(&client).await,Err(Error::QuotaDeferred));
            let worker=client.clone();
            let probe=tokio::spawn(async move{worker.execute(Call::new("other","/orders/2"),deadline()).await});
            received(&first,8).await;
            gate.notify_one();
            assert_eq!(old.await.unwrap(),Ok(if late==GOOD{200}else{500}));
            let other=||client.execute(Call::new("other","/orders/2"),deadline());
            report::compare(if late==GOOD{"T08.008"}else{"T08.009"},"outbound::stale_probe_results","breaker","old result while new probe is pending",Error::CircuitOpen,other().await.unwrap_err().kind);
            probe.abort();
            assert!(matches!(probe.await,Err(e) if e.is_cancelled()));
            gate.notify_one();
            cancellations.push(other().await.unwrap().status);
            assert_eq!(first.log.lock().unwrap().receipts.len(),9);
            let snapshot=client.snapshot().unwrap();
            assert_eq!((snapshot.in_flight,snapshot.outstanding,snapshot.metrics.confirmed,snapshot.metrics.transport_started),(0,0,9,9));
        }
        report::compare("T08.006","outbound::stale_probe_results","breaker","neutral probe keeps quota pause",vec![429,429],quota_probes);
        report::compare("T07.013","outbound::cancel_in_flight","full","cancel probe, drain and admit successor",vec![200,200],cancellations.clone());
        report::compare("T08.007","outbound::stale_probe_results","breaker","new probe after cancellation",vec![200,200],cancellations);
    })
        });
    }
}

#[tokio::test]
async fn minimal_http_policy() {
    let mut trace = Vec::new();
    let second = Server::start("second.invalid", b"").await;
    let failure = "HTTP/1.1 503 Fail\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    for hint in ["Retry-After: 1\r\n", ""] {
        let script = format!(
            "{}HTTP/1.1 429 Limited\r\n{hint}Content-Length: 0\r\nConnection: close\r\n\r\nNEXTHTTP/1.1 200 OK\r\nRateLimit: burst;a=0;w=8\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            format!("{failure}NEXT").repeat(6)
        );
        let first = Server::start("first.invalid", script.as_bytes()).await;
        let client = local(&first, &second);
        let run = || client.execute(Call::new("read", "/orders/1"), deadline());
        for status in [503, 503, 503, 503, 503, 503, 429] {
            let out = run().await.unwrap();
            trace.push((out.status, out.attempts_sent));
            assert_eq!((out.status, out.attempts_sent), (status, 1));
        }
        assert_eq!(run().await.unwrap_err().kind, Error::QuotaDeferred);
        tokio::time::sleep(Duration::from_secs(1)).await;
        for _ in 0..2 {
            let out = run().await.unwrap();
            trace.push((out.status, out.attempts_sent));
            assert_eq!(out.status, 200);
        }
        let log = first.log.lock().unwrap();
        assert_eq!(log.receipts.len(), 9);
        assert!(log.receipts[7].0 - log.receipts[6].0 >= Duration::from_secs(1));
    }
    let expected = [503, 503, 503, 503, 503, 503, 429, 200, 200]
        .repeat(2)
        .into_iter()
        .map(|status| (status, 1))
        .collect::<Vec<_>>();
    if cfg!(all(
        feature = "breaker",
        feature = "retry",
        feature = "quota-headers"
    )) {
        report::compare(
            "T36.013",
            "outbound::minimal_http_policy",
            "full",
            "features compiled, controls disabled",
            expected,
            trace,
        );
    } else if !cfg!(any(
        feature = "breaker",
        feature = "retry",
        feature = "quota-headers"
    )) {
        for (id, label) in [
            ("T36.010", "no retry"),
            ("T36.011", "no breaker"),
            ("T36.012", "no optional headers"),
        ] {
            report::compare(
                id,
                "outbound::minimal_http_policy",
                "outbound",
                label,
                &expected,
                &trace,
            );
        }
    }
}

#[cfg(all(feature = "breaker", feature = "retry", feature = "quota-headers"))]
#[tokio::test]
async fn independent_effects() {
    use crate::{HttpOperation, OperationKind};
    let second = Server::start("second.invalid", b"").await;
    let ok = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let control_server = Server::start("first.invalid", ok.as_bytes()).await;
    let control = local(&control_server, &second);
    let bad = "HTTP/1.1 500 Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let mut posts = vec![];
    for (status, fields, length) in [
        (429, "Retry-After: 30", 0),
        (429, "Retry-After: 30", 4),
        (200, "RateLimit: burst;a=0;w=8", 0),
        (503, "Retry-After: 1", 0),
    ] {
        let prior = if status == 503 { 3 } else { 4 };
        let next = if status == 503 { ok } else { bad };
        let script = format!(
            "{}HTTP/1.1 {status} Response\r\n{fields}\r\nContent-Length: {length}\r\nConnection: close\r\n\r\nNEXT{next}",
            format!("{bad}NEXT").repeat(prior)
        );
        let first = Server::start("first.invalid", script.as_bytes()).await;
        let policy = OutboundPolicy::new("test", ORIGIN)
            .max_in_flight(4)
            .limits(DestinationLimits {
                connect: Duration::from_secs(1),
                attempt: Duration::from_secs(2),
                response_bytes: 1024,
                breaker: Some((5, Duration::from_secs(10))),
            })
            .shared_quota("a", Quota::local_per_second(100))
            .shared_quota("b", Quota::local_per_second(100))
            .enforce_exhaustion("a", "burst")
            .operation(HttpOperation {
                name: "write".into(),
                scope: "a".into(),
                path: "/orders".into(),
                kind: OperationKind::Post,
            })
            .operation(HttpOperation {
                name: "safe".into(),
                scope: "a".into(),
                path: "/orders/{id}".into(),
                kind: OperationKind::SafeRead {
                    min: Duration::from_millis(10),
                    max: Duration::from_millis(20),
                },
            })
            .get("a", "read", "/orders/{id}")
            .get("b", "other", "/orders/{id}");
        let client = configured(&first, &second, policy);
        let other = || client.execute(Call::new("other", "/orders/1"), deadline());
        for _ in 0..prior {
            assert_eq!(other().await.unwrap().status, 500);
        }
        let mut updates = client.0.changes.subscribe();
        let call = if status == 429 {
            Call::new("write", "/orders")
        } else {
            Call::new("safe", "/orders/1")
        };
        let during = async {
            tokio::time::timeout(Duration::from_secs(1), updates.changed())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                control
                    .execute(Call::new("read", "/orders/1"), deadline())
                    .await
                    .unwrap()
                    .status,
                200
            );
            assert_eq!(
                client
                    .try_execute(Call::new("read", "/orders/1"), deadline())
                    .await
                    .unwrap_err()
                    .kind,
                Error::QuotaDeferred
            );
            if status == 503 {
                assert_eq!(
                    client
                        .try_execute(Call::new("other", "/orders/1"), deadline())
                        .await
                        .unwrap_err()
                        .kind,
                    Error::QuotaDeferred
                );
            }
        };
        let (out, ()) = tokio::join!(client.execute(call, deadline()), during);
        let observed = match &out {
            Ok(r) => (Some(r.status), r.attempts_sent, r.confirmed),
            Err(e) => (e.status, e.attempts_sent, e.confirmed),
        };
        if length > 0 {
            let err = out.unwrap_err();
            assert_eq!((err.status, err.attempts_sent), (Some(429), 1));
            assert!(err.received_headers.is_some());
        } else {
            let result = out.unwrap();
            assert_eq!(
                (result.status, result.attempts_sent),
                if status == 503 { (200, 2) } else { (status, 1) }
            );
        }
        if status == 503 {
            let log = first.log.lock().unwrap();
            assert_eq!(log.receipts.len(), prior + 2);
            assert!(
                log.receipts[prior + 1].0 - log.receipts[prior].0 >= Duration::from_millis(1010)
            );
        } else {
            for _ in 0..if status == 429 { 1 } else { 5 } {
                assert_eq!(other().await.unwrap().status, 500);
            }
            assert_eq!(other().await.unwrap_err().kind, Error::CircuitOpen);
        }
        match status {
            429 => posts.push(observed),
            503 => report::compare(
                "T06.020",
                "http::independent_effects",
                "full",
                "503 destination pause then recovery",
                (Some(200), 2, 2),
                observed,
            ),
            200 => report::compare(
                "T06.021",
                "http::independent_effects",
                "full",
                "success with exhausted scope",
                (Some(200), 1, 1),
                observed,
            ),
            _ => unreachable!(),
        }
    }
    report::compare(
        "T06.019",
        "http::independent_effects",
        "full",
        "POST 429 complete and interrupted",
        vec![(Some(429), 1, 1); 2],
        posts,
    );
}

#[cfg(all(feature = "cluster", feature = "inbound"))]
#[tokio::test]
async fn direction_isolation() {
    use crate::{Credentials, InboundPolicy, PeerConfig, cluster::Guard, inbound::Decision};
    let second = Server::start("second.invalid", b"").await;
    for status in [429, 503, 200] {
        let script = format!(
            "HTTP/1.1 {status} Busy\r\nRetry-After: 30\r\nRateLimit: burst;a=0;w=90\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let reply = if status == 200 {
            &b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"[..]
        } else {
            script.as_bytes()
        };
        let first = Server::start("first.invalid", reply).await;
        let port = crate::cluster::test_port();
        let cfg = PeerConfig {
            cluster_id: "lab".into(),
            dns_name: "localhost.".into(),
            confirmation_dns_name: None,
            udp_port: port,
            max_senders: 4,
            min_expected: 2,
            tick_ms: 50,
            dns_refresh_ms: 500,
            peer_stale_ms: 400,
            stable_ms: 800,
            dns_stale_ms: 2000,
            max_clock_skew_ms: 500,
            credentials: Some(
                Credentials::new("pod-b".into(), [127, 0, 0, 1].into(), vec![17; 32]).unwrap(),
            ),
        };
        let quota = || Quota::Peer {
            requests: if status == 200 { 200 } else { 80 },
            period: Duration::from_secs(1),
            fleet_burst: 4,
            headroom_bps: 0,
        };
        let config = Config::builder()
            .cluster(cfg)
            .inbound(InboundPolicy::new("orders").quota(quota()))
            .outbound(
                OutboundPolicy::new("test", ORIGIN)
                    .max_in_flight(2)
                    .shared_quota("orders", quota())
                    .get("orders", "read", "/orders/{id}"),
            )
            .build()
            .unwrap();
        let guard = Guard::start(config, 7).await.unwrap();
        let mut client = guard.outbound.unwrap();
        Arc::get_mut(&mut client.0).unwrap().transport = Transport::build(
            ORIGIN,
            builder(&first, &second).add_root_certificate(first.cert.clone()),
        )
        .unwrap();
        let incoming = guard.inbound.unwrap().policy("orders").unwrap();
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(incoming.check(None), Decision::Allow);
        if status == 200 {
            // One local peer, degraded to 200/4 RPS. Short quota waits must
            // recheck credit even if the OS timer fails or wakes early.
            let start = std::time::Instant::now();
            for _ in 0..5 {
                let response = client
                    .execute(Call::new("read", "/orders/1"), deadline())
                    .await
                    .unwrap();
                assert_eq!(response.status, 200);
            }
            assert!(start.elapsed() >= Duration::from_millis(80));
            assert_eq!(first.log.lock().unwrap().receipts.len(), 5);
            assert_eq!(incoming.check(None), Decision::Allow);
            continue;
        }
        let response = client
            .execute(Call::new("read", "/orders/1"), deadline())
            .await
            .unwrap();
        assert_eq!(response.status, status);
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(incoming.check(None), Decision::Allow);
        assert_eq!(
            client
                .try_execute(Call::new("read", "/orders/1"), deadline())
                .await
                .unwrap_err()
                .kind,
            Error::QuotaDeferred
        );
        assert_eq!(first.log.lock().unwrap().receipts.len(), 1);
    }
}

#[cfg(feature = "quota-headers")]
#[tokio::test(start_paused = true)]
async fn static_feedback_preserves_window() {
    use crate::outbound::{Confirmation, Limits};
    let s = Duration::from_secs;
    let policy = OutboundPolicy::new("test", ORIGIN)
        .max_in_flight(1)
        .shared_quota(
            "a",
            Quota::StaticWindow {
                windows: vec![(16, s(10))],
                max_senders: 8,
                headroom_bps: 0,
            },
        )
        .enforce_exhaustion("a", "burst")
        .get("a", "read", "/orders/{id}");
    let client = Client::with_limits(
        Config::builder().outbound(policy).build().unwrap(),
        Some(2),
        Limits::default(),
    )
    .unwrap();
    let engine = &client.0;
    let confirm = || {
        engine
            .admission("a", deadline(), Some(&mut Confirmation::default()), false)
            .unwrap()
    };
    tokio::time::advance(s(10)).await;
    assert_eq!(confirm(), Duration::ZERO);
    let mut headers = HeaderMap::new();
    headers.insert("ratelimit", "burst;a=16;w=2".parse().unwrap());
    engine.headers("a", 200, &headers).unwrap();
    assert_eq!(confirm(), s(1));
    tokio::time::advance(Duration::from_millis(500)).await;
    engine.headers("a", 200, &headers).unwrap();
    assert_eq!(confirm(), Duration::from_millis(500));
    tokio::time::advance(Duration::from_millis(500)).await;
    assert_eq!(confirm(), Duration::ZERO);
    tokio::time::advance(s(2)).await;
    report::compare(
        "T35.009",
        "feedback::balance_scope",
        "quota",
        "static history remains binding after pacing expires",
        s(7),
        confirm(),
    );
}

#[tokio::test(start_paused = true)]
async fn pause_and_review() {
    let first = Server::start("first.invalid", b"").await;
    let second = Server::start("second.invalid", b"").await;
    let mut reviewed = Vec::new();
    for status in [429, 503] {
        let client = local(&first, &second);
        let mut headers = HeaderMap::new();
        headers.insert("retry-after", "86401".parse().unwrap());
        client.0.headers("a", status, &headers).unwrap();
        tokio::time::advance(Duration::from_secs(90000)).await;
        let check = |group| client.0.admission(group, deadline(), None, false);
        assert_eq!(check("a"), Err(Error::QuotaDeferred));
        assert_eq!(
            check("b"),
            if status == 429 {
                Ok(Duration::ZERO)
            } else {
                Err(Error::QuotaDeferred)
            }
        );
        let scope = (status == 429).then_some("a");
        assert_eq!(client.apply_review(scope, 0), Err(Error::InvalidConfig));
        client.apply_review(scope, 1).unwrap();
        assert_eq!(check("a"), Ok(Duration::ZERO));
        headers.insert("retry-after", "3".parse().unwrap());
        client.0.headers("a", status, &headers).unwrap();
        client.apply_review(scope, 2).unwrap();
        reviewed.push(check("a"));
    }
    report::compare(
        "T35.007",
        "feedback::pause_and_review",
        "quota",
        "review clears suspension but keeps finite waits for 429 and 503",
        vec![Ok(Duration::from_secs(3)), Ok(Duration::from_secs(3))],
        reviewed,
    );
}

#[cfg(all(feature = "cluster", feature = "quota-headers"))]
#[tokio::test]
async fn peer_pause_does_not_echo() {
    use crate::{
        Credentials, PeerConfig,
        cluster::{Guard, Mode},
    };
    let port = crate::cluster::test_port();
    let start = |node| {
        let cfg = PeerConfig {
            cluster_id: "lab".into(),
            dns_name: "control.loopback.invalid.".into(),
            confirmation_dns_name: None,
            udp_port: port,
            max_senders: 4,
            min_expected: 2,
            tick_ms: 25,
            dns_refresh_ms: 100,
            peer_stale_ms: 200,
            stable_ms: 250,
            dns_stale_ms: 500,
            max_clock_skew_ms: 500,
            credentials: Some(
                Credentials::new(
                    format!("pod-{node}"),
                    [127, 0, 0, node].into(),
                    vec![17; 32],
                )
                .unwrap(),
            ),
        };
        let quota = Quota::Peer {
            requests: 80,
            period: Duration::from_secs(1),
            fleet_burst: 4,
            headroom_bps: 0,
        };
        let config = Config::builder()
            .cluster(cfg)
            .outbound(
                OutboundPolicy::new("test", ORIGIN)
                    .defer_peer_start()
                    .max_in_flight(2)
                    .peer_scope(
                        "orders".into(),
                        quota,
                        crate::ScopeLimits {
                            floor_bps: 500,
                            outstanding: 3,
                            request_bytes: 32,
                            total: Duration::from_millis(1300),
                            admission_wait: Duration::from_millis(170),
                            feedback: Duration::from_secs(30),
                            policies: vec!["burst".into()],
                            budget_bps: 2500,
                            budget_capacity: 2,
                            budget_initial: 0,
                        },
                    )
                    .get("orders", "read", "/orders/{id}"),
            )
            .build()
            .unwrap();
        Guard::start(config, 7)
    };
    let a = start(1).await.unwrap();
    // A joining sender must not spend the emergency share while
    // incumbents are still using the old view (20 RPS, 50 ms/token).
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        a.outbound
            .as_ref()
            .unwrap()
            .0
            .admission("orders", deadline(), None, false)
            .unwrap()
            > Duration::ZERO
    );
    let b = start(2).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while a.control.mode().unwrap() != Mode::Healthy
            || b.control.mode().unwrap() != Mode::Healthy
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let origin = a.outbound.unwrap();
    let remote = b.outbound.unwrap();
    let check = || remote.0.admission("orders", deadline(), None, false);
    let mut headers = HeaderMap::new();
    headers.insert("ratelimit", "burst;a=1;w=1".parse().unwrap());
    origin.0.headers("orders", 200, &headers).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(check().unwrap() > Duration::from_millis(500));
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(check(), Ok(Duration::ZERO));
    headers.clear();
    headers.insert("retry-after", "1".parse().unwrap());
    origin.0.headers("orders", 429, &headers).unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    let remote_wait = check().unwrap();
    tokio::time::sleep(Duration::from_millis(1100)).await;
    report::compare(
        "T35.006",
        "feedback::pause_and_review",
        "quota",
        "429 finite pause reaches peer and expires on both",
        (true, Ok(Duration::ZERO), Ok(Duration::ZERO)),
        (
            remote_wait > Duration::from_millis(500),
            check(),
            origin.0.admission("orders", deadline(), None, false),
        ),
    );
    headers.insert("retry-after", "999999".parse().unwrap());
    for status in [429, 503] {
        origin.0.headers("orders", status, &headers).unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(check(), Err(Error::QuotaDeferred));
        origin
            .apply_review((status == 429).then_some("orders"), 1)
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(check(), Ok(Duration::ZERO));
    }
    let group = &origin.0.groups["orders"];
    assert_eq!(group.outstanding.available_permits(), 3);
    assert_eq!(group.request_bytes, 32);
    assert_eq!(group.total, Duration::from_millis(1300));
    assert_eq!(group.admission, Duration::from_millis(170));
    assert_eq!(group.feedback, Duration::from_secs(30));
    {
        let mut state = origin.0.state.lock().unwrap();
        let budget = &mut state.groups.get_mut("orders").unwrap().2;
        assert_eq!(budget.balance, 0);
        budget.confirm(false);
        assert_eq!(budget.balance, 2500);
        for _ in 0..10 {
            budget.confirm(false);
        }
        assert_eq!(budget.balance, 20000);
    }
    headers.insert("retry-after", "31".parse().unwrap());
    origin.0.headers("orders", 429, &headers).unwrap();
    let before = origin.snapshot().unwrap();
    let generation = origin.disable_retries().unwrap();
    assert_eq!(origin.clone().disable_retries().unwrap(), generation);
    a.control.force_static(true).unwrap();
    assert_eq!(a.control.mode().unwrap(), Mode::Degraded);
    let snapshot = origin.snapshot().unwrap();
    let scope = &snapshot.scopes["orders"];
    assert!(!scope.retries_enabled);
    assert_eq!(scope.retry_credit, before.scopes["orders"].retry_credit);
    assert_eq!(scope.pause, crate::outbound::PauseState::ReviewRequired);
    assert_eq!(
        origin.0.admission("orders", deadline(), None, false),
        Err(Error::QuotaDeferred)
    );
}

#[cfg(all(feature = "keyed-cluster", feature = "retry", feature = "inbound"))]
async fn identity_nodes(
    first: &Server,
    second: &Server,
    timeout: Duration,
) -> (Vec<crate::cluster::Guard>, Client, u16, u16, bool) {
    use crate::{
        Credentials, Guard, HttpOperation, InboundPolicy, KeyLimits, OperationKind, OwnerConfig,
        PeerConfig,
    };
    let port = crate::cluster::test_port;
    let cp = port();
    let mut rp = port();
    while rp == cp {
        rp = port();
    }
    let mut nodes = Vec::new();
    let mut failed_start = false;
    for (i, occupied) in [(1, true), (1, false), (2, false)] {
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
        let policy = || {
            InboundPolicy::new("orders")
                .key_by(
                    "tenant_user",
                    KeyLimits {
                        max_keys: 100,
                        idle: Duration::from_secs(2),
                    },
                )
                .quota(Quota::keyed_owner(2, Duration::from_secs(1)))
        };
        let out = OutboundPolicy::new("test", ORIGIN)
            .max_in_flight(1)
            .shared_quota("scope", Quota::local_per_second(100))
            .identity(policy())
            .operation(
                HttpOperation {
                    name: "read".into(),
                    scope: "scope".into(),
                    path: "/orders/{id}".into(),
                    kind: OperationKind::SafeRead {
                        min: Duration::from_millis(15),
                        max: Duration::from_millis(20),
                    },
                }
                .identity_policy("orders"),
            );
        let config = Config::builder()
            .cluster(cfg)
            .owner(
                OwnerConfig::new(vec![17; 32], "v1")
                    .udp_port(rp)
                    .timeout(timeout),
            )
            .inbound(policy())
            .outbound(out)
            .build()
            .unwrap();
        if occupied {
            let _busy = tokio::net::UdpSocket::bind(("127.0.0.1", rp))
                .await
                .unwrap();
            failed_start = matches!(
                Guard::start(config, 7).await,
                Err(crate::cluster::Error::Io)
            );
            assert!(failed_start);
            let _free = tokio::net::UdpSocket::bind(("127.0.0.1", cp))
                .await
                .unwrap();
            continue;
        }
        nodes.push(Guard::start(config, 7).await.unwrap());
    }
    let mut client = nodes[0].outbound.take().unwrap();
    Arc::get_mut(&mut client.0).unwrap().transport = Transport::build(
        ORIGIN,
        builder(first, second).add_root_certificate(first.cert.clone()),
    )
    .unwrap();
    (nodes, client, cp, rp, failed_start)
}

#[cfg(all(feature = "keyed-cluster", feature = "retry", feature = "inbound"))]
#[tokio::test]
async fn identity_per_attempt() {
    use crate::{
        cluster::owner::Pseudonym,
        inbound::{Decision, Identity},
    };
    let second = Server::start("second.invalid", b"").await;
    let ok = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let limited =
        "HTTP/1.1 429 Limited\r\nRetry-After: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let mut replies = [ok; 11];
    replies[0] = limited;
    replies[10] = limited;
    let gate = Arc::new(tokio::sync::Notify::new());
    let script = format!("{}NEXTHOLD{limited}", replies.join("NEXT"));
    let first = Server::start_mode(
        "first.invalid",
        script.as_bytes(),
        false,
        Some(gate.clone()),
    )
    .await;
    let (mut nodes, client, cp, rp, failed_start) =
        identity_nodes(&first, &second, Duration::from_millis(100)).await;
    report::compare(
        "T14.004",
        "guard::startup_and_supervision",
        "full",
        "owner port occupied, control rebound and guards started",
        (true, 2),
        (failed_start, nodes.len()),
    );
    let incoming = nodes[0].inbound.as_ref().unwrap().policy("orders").unwrap();
    let missing = client
        .execute(Call::new("read", "/orders/1"), deadline())
        .await
        .unwrap_err();
    assert_eq!(
        missing.kind,
        Error::IdentityUnavailable {
            missing_identity: true,
            would_block: false
        }
    );
    report::compare(
        "T31.008",
        "outbound::identity_denied",
        "full",
        "no verified identity",
        (0, 0, 0),
        (
            missing.confirmed,
            missing.attempts_sent,
            first.log.lock().unwrap().connected,
        ),
    );
    let read = |n| Call::new("read", "/orders/1").with_identity(Pseudonym::from_bytes([n; 32]));
    let immediate = client.try_execute(read(1), deadline()).await.unwrap_err();
    assert_eq!(
        immediate.kind,
        Error::IdentityUnavailable {
            missing_identity: false,
            would_block: true
        }
    );
    report::compare(
        "T32.004",
        "api::try_once_without_wait",
        "full",
        "remote identity requires waiting",
        (0, 0, 0, 0),
        (
            immediate.confirmed,
            immediate.attempts_sent,
            first.log.lock().unwrap().connected,
            nodes[0].owner_metrics().unwrap().unwrap().remote,
        ),
    );
    let err = client.execute(read(1), deadline()).await.unwrap_err();
    assert_eq!(
        err.kind,
        Error::IdentityUnavailable {
            missing_identity: false,
            would_block: false
        }
    );
    report::compare(
        "T32.021",
        "api::errors_match_effects",
        "full",
        "owner not ready",
        (crate::outbound::Phase::Preparation, 0, 0, false, None, 0),
        (
            err.phase,
            err.confirmed,
            err.attempts_sent,
            err.possible_remote_effect,
            err.status,
            first.log.lock().unwrap().connected,
        ),
    );
    let initial_denial = err.confirmed;
    assert_eq!(first.log.lock().unwrap().connected, 0);
    tokio::time::sleep(Duration::from_millis(1600)).await;
    let check = || {
        incoming.check_async(
            Some(Identity([1; 32])),
            Instant::now() + Duration::from_millis(200),
        )
    };
    assert_eq!(check().await, Decision::Allow);
    let response = client.execute(read(1), deadline()).await.unwrap();
    assert_eq!(
        (response.confirmed, response.attempts_sent, response.status),
        (2, 2, 200)
    );
    assert_eq!(check().await, Decision::Allow);
    report::compare(
        "T31.002",
        "outbound::identity_per_attempt",
        "full",
        "429 then retry with fresh authorization",
        (2, 2, 200, 2),
        (
            response.confirmed,
            response.attempts_sent,
            response.status,
            first.log.lock().unwrap().receipts.len(),
        ),
    );
    let err = client.execute(read(1), deadline()).await.unwrap_err();
    assert_eq!(
        (err.kind, err.confirmed, err.attempts_sent),
        (Error::QuotaDeferred, 0, 0)
    );
    assert_eq!(first.log.lock().unwrap().receipts.len(), 2);
    let exhausted = err.confirmed;
    let network = client.0.network.clone().acquire_owned().await.unwrap();
    let waiting = client.execute(read(2), deadline());
    let release = async {
        for _ in 0..10 {
            tokio::time::sleep(Duration::from_millis(20)).await;
            client.0.changes.send_modify(|v| *v += 1);
        }
        drop(network);
    };
    let (result, ()) = tokio::join!(waiting, release);
    assert_eq!(result.unwrap().attempts_sent, 1);
    assert_eq!(
        client.execute(read(2), deadline()).await.unwrap().status,
        200
    );
    assert_eq!(
        client.execute(read(2), deadline()).await.unwrap_err().kind,
        Error::QuotaDeferred
    );
    assert_eq!(first.log.lock().unwrap().receipts.len(), 4);
    // Accumulate retry credit with real initial attempts. The last key
    // has only one permission left when the upstream responds with 429.
    for key in 4..=9 {
        assert_eq!(
            client.execute(read(key), deadline()).await.unwrap().status,
            200
        );
    }
    let retained = client.execute(read(9), deadline()).await.unwrap();
    assert_eq!(
        (retained.status, retained.confirmed, retained.attempts_sent),
        (429, 1, 1)
    );
    assert_eq!(
        retained.stop_reason,
        crate::outbound::StopReason::IdentityExhausted
    );
    assert_eq!(first.log.lock().unwrap().receipts.len(), 11);
    report::compare(
        "T31.003",
        "outbound::identity_denied",
        "full",
        "exhausted before first send and before retry",
        (0, 429, 1, 1),
        (
            exhausted,
            retained.status,
            retained.confirmed,
            retained.attempts_sent,
        ),
    );
    let before_retry = client.execute(read(10), deadline());
    let queued = async {
        tokio::time::timeout(Duration::from_millis(500), async {
            while first.log.lock().unwrap().receipts.len() < 12 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let pending = client.execute(read(3), deadline());
        let invalidate = async {
            tokio::time::timeout(Duration::from_millis(300), async {
                while client.0.groups["scope"].turn.available_permits() != 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            struct ChangeView<'a>(&'a crate::cluster::Control);
            impl crate::outbound::Signer for ChangeView<'_> {
                fn authorize(&self, _: u8, _: &Call<'_>) -> Result<String, Error> {
                    self.0.force_static(true).unwrap();
                    Ok("Bearer fixture".into())
                }
            }
            let signer = ChangeView(&nodes[0].control);
            let mut changed = read(11);
            changed.signer = Some(&signer);
            let err = client.execute(changed, deadline()).await.unwrap_err();
            assert!(matches!(err.kind, Error::IdentityUnavailable { .. }));
            assert_eq!((err.confirmed, err.attempts_sent), (0, 0));
            gate.notify_one();
        };
        tokio::join!(pending, invalidate)
    };
    let (prior, (failure, ())) = tokio::join!(before_retry, queued);
    let prior = prior.unwrap();
    assert_eq!(
        (prior.status, prior.confirmed, prior.attempts_sent),
        (429, 1, 1)
    );
    assert_eq!(
        prior.stop_reason,
        crate::outbound::StopReason::IdentityUnavailable
    );
    report::compare(
        "T31.004",
        "outbound::identity_denied",
        "full",
        "owner unavailable before first send and before retry",
        (0, 429, 1, 1),
        (
            initial_denial,
            prior.status,
            prior.confirmed,
            prior.attempts_sent,
        ),
    );
    let failure = failure.unwrap_err();
    assert_eq!(
        failure.kind,
        Error::IdentityUnavailable {
            missing_identity: false,
            would_block: false
        }
    );
    assert_eq!((failure.confirmed, failure.attempts_sent), (0, 0));
    assert_eq!(
        client.0.wasted.load(std::sync::atomic::Ordering::Relaxed),
        1
    );
    report::compare(
        "T31.006",
        "outbound::identity_validity",
        "full",
        "changed view discards queued grant",
        (0, 0, 1, 12),
        (
            failure.confirmed,
            failure.attempts_sent,
            client.snapshot().unwrap().wasted_identity,
            first.log.lock().unwrap().receipts.len(),
        ),
    );
    assert_eq!(first.log.lock().unwrap().receipts.len(), 12);
    let snapshot = client.snapshot().unwrap();
    let m = snapshot.metrics;
    assert_eq!(
        (m.confirmed, m.transport_started, m.responses),
        (12, 12, 12)
    );
    assert_eq!((m.upstream_429, m.retries), (3, 1));
    assert_eq!(
        (
            snapshot.in_flight,
            snapshot.outstanding,
            snapshot.wasted_identity
        ),
        (0, 0, 1)
    );
    assert_eq!(
        m.transport_started as usize,
        first.log.lock().unwrap().receipts.len()
    );
    let incoming_metrics = nodes[0]
        .inbound
        .as_ref()
        .unwrap()
        .metrics("orders")
        .unwrap();
    assert_eq!(
        (incoming_metrics.allowed, incoming_metrics.rejected),
        (2, 0)
    );
    report::compare(
        "T31.001",
        "outbound::identity_per_attempt",
        "full",
        "inbound remains independent of provider pause",
        (2, 0, 12),
        (
            incoming_metrics.allowed,
            incoming_metrics.rejected,
            m.transport_started,
        ),
    );
    assert!(!format!("{snapshot:?}").contains("Bearer fixture"));
    nodes[0].outbound = Some(client.clone());
    let clone = nodes[0].clone();
    let (one, two) = tokio::join!(
        nodes[0].shutdown(Duration::from_secs(1)),
        clone.shutdown(Duration::ZERO)
    );
    assert!(one && two);
    assert_eq!(check().await, Decision::Unavailable);
    assert!(client.snapshot().unwrap().draining);
    let _control = tokio::net::UdpSocket::bind(("127.0.0.1", cp))
        .await
        .unwrap();
    let _identity = tokio::net::UdpSocket::bind(("127.0.0.1", rp))
        .await
        .unwrap();
}

#[tokio::test]
async fn shutdown_shared_deadline() {
    let mut restored = Vec::new();
    for complete in [true, false] {
        let gate = Arc::new(tokio::sync::Notify::new());
        let first = Server::start_mode(
            "first.invalid",
            b"HOLDHTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            false,
            Some(gate.clone()),
        )
        .await;
        let second = Server::start("second.invalid", b"").await;
        let client = local(&first, &second);
        let other = client.clone();
        let transfer = client.execute(Call::new("read", "/orders/1"), deadline());
        let stop = async {
            tokio::time::timeout(Duration::from_secs(1), async {
                while first.log.lock().unwrap().receipts.is_empty() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            let mut queued = Box::pin(client.execute(Call::new("read", "/orders/3"), deadline()));
            assert!(
                queued
                    .as_mut()
                    .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
                    .is_pending()
            );
            let grace = Duration::from_millis(if complete { 500 } else { 30 });
            let check = async {
                let stopped = queued.await.unwrap_err();
                assert_eq!(
                    (&stopped.kind, stopped.confirmed),
                    (&Error::ShuttingDown, 0)
                );
                if complete {
                    report::compare(
                        "T14.001",
                        "guard::shutdown_barrier",
                        "full",
                        "queued before stop",
                        (Error::ShuttingDown, 0, 0),
                        (stopped.kind, stopped.confirmed, stopped.attempts_sent),
                    );
                }
                assert!(client.0.process.is_closed());
                let denied = client
                    .execute(Call::new("read", "/orders/2"), deadline())
                    .await
                    .unwrap_err();
                assert_eq!((denied.kind, denied.confirmed), (Error::ShuttingDown, 0));
                if complete {
                    gate.notify_one();
                }
            };
            let (a, b, ()) = tokio::join!(biased;client.shutdown(grace),other.shutdown(Duration::from_secs(5)),check);
            if complete {
                assert!(a && b);
            }
            assert_eq!(first.log.lock().unwrap().receipts.len(), 1);
        };
        let (result, ()) = tokio::join!(transfer, stop);
        if complete {
            assert_eq!(result.unwrap().status, 200);
        } else {
            let err = result.unwrap_err();
            assert_eq!(
                (err.kind, err.confirmed, err.attempts_sent),
                (Error::ShuttingDown, 1, 1)
            );
            assert!(err.possible_remote_effect);
        }
        assert!(client.shutdown(Duration::ZERO).await);
        assert_eq!(client.0.network.available_permits(), 1);
        assert_eq!(
            client.0.process.available_permits(),
            client.0.limits.process
        );
        restored.push((
            client.0.network.available_permits(),
            client.0.process.available_permits() == client.0.limits.process,
            first.log.lock().unwrap().receipts.len(),
        ));
    }
    report::compare(
        "T14.003",
        "guard::shutdown_barrier",
        "full",
        "two clones, complete and cancelled",
        vec![(1, true, 1); 2],
        restored,
    );
}

#[cfg(feature = "retry")]
#[tokio::test]
async fn restrict_during_backoff() {
    use crate::outbound::{PauseState, StopReason};
    let first=Server::start("first.invalid",b"HTTP/1.1 503 Unavailable\r\nRetry-After: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
    let second = Server::start("second.invalid", b"").await;
    let client = retry_client(&first, &second);
    let before = client.snapshot().unwrap();
    let mut changes = client.0.changes.subscribe();
    let work = client.execute(Call::new("read", "/orders/1"), deadline());
    let update = async {
        changes.changed().await.unwrap();
        while client.0.network.available_permits() == 0 {
            tokio::task::yield_now().await;
        }
        let during = client.snapshot().unwrap();
        assert!(matches!(during.destination,PauseState::Remaining(t) if t<=Duration::from_secs(1)));
        assert_eq!(
            client.restrict("a", Quota::local_per_second(1), true),
            Ok(2)
        );
        let applied = client.snapshot().unwrap();
        for (id, label, bad) in [
            ("T39.002", "zero", Quota::local_per_second(0)),
            (
                "T39.003",
                "strategy",
                Quota::static_window(1, Duration::from_secs(1)),
            ),
        ] {
            let result = client.restrict("a", bad, false);
            let current = client.snapshot().unwrap();
            report::compare(
                id,
                "reload::atomic_policy_change",
                "full",
                label,
                (Err(Error::InvalidConfig), 2, true, true),
                (
                    result,
                    current.generation,
                    current.scopes == applied.scopes,
                    current.outstanding == applied.outstanding,
                ),
            );
        }
        assert_eq!(
            client.restrict("a", Quota::local_per_second(2), false),
            Err(Error::InvalidConfig)
        );
        let after = client.snapshot().unwrap();
        assert_eq!(after.generation, 2);
        assert!(matches!(after.destination, PauseState::Remaining(_)));
        assert_eq!(after.scopes["a"].retry_credit, 11000);
        assert!(!after.scopes["a"].retries_enabled);
        assert_eq!(
            after.scopes["a"].local_quota,
            Some(Quota::local_per_second(1))
        );
        assert_eq!(before.destination, PauseState::Ready);
        assert_eq!(before.generation, 1);
        report::compare(
            "T32.022",
            "api::snapshot_during_reload",
            "full",
            "immutable snapshots with relative waits",
            (1, 1, 2, true, true, false, false),
            (
                before.generation,
                during.generation,
                after.generation,
                before.scopes["a"].retries_enabled,
                during.scopes["a"].retries_enabled,
                after.scopes["a"].retries_enabled,
                format!("{after:?}").contains("/orders/1"),
            ),
        );
        assert!(before.scopes["a"].retries_enabled);
    };
    let (response, ()) = tokio::time::timeout(Duration::from_millis(700), async {
        tokio::join!(work, update)
    })
    .await
    .unwrap();
    let response = response.unwrap();
    assert_eq!(
        (
            response.status,
            response.stop_reason,
            response.attempts_sent
        ),
        (503, StopReason::Budget, 1)
    );
    report::compare(
        "T39.001",
        "reload::atomic_policy_change",
        "full",
        "lower rate during backoff preserves debit and stops retry",
        (503, 1, 1, 11000, 1),
        (
            response.status,
            response.confirmed,
            response.attempts_sent,
            client.snapshot().unwrap().scopes["a"].retry_credit,
            first.log.lock().unwrap().receipts.len(),
        ),
    );
    assert_eq!(first.log.lock().unwrap().receipts.len(), 1);
}

#[cfg(feature = "inbound")]
#[tokio::test]
async fn observation_rollback() {
    use crate::{Guard, InboundPolicy, inbound::Decision};
    let second = Server::start("second.invalid", b"").await;
    let mut shadows = Vec::new();
    let mut real = Vec::new();
    for direction in ["control", "inbound", "outbound"] {
        let first = Server::start(
            "first.invalid",
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        let quota = |burst| Quota::Local {
            requests: 1,
            period: Duration::from_secs(60),
            burst,
        };
        let inbound = Guard::local(
            Config::builder()
                .inbound(InboundPolicy::new("a").quota(quota(3)))
                .build()
                .unwrap(),
        )
        .unwrap();
        let client = configured(
            &first,
            &second,
            OutboundPolicy::new("test", ORIGIN)
                .max_in_flight(1)
                .shared_quota("a", quota(3))
                .get("a", "read", "/orders/{id}"),
        );
        for n in 0..3 {
            if n == 0 || n == 2 {
                let trial = (n == 0).then(|| quota(1));
                match direction {
                    "inbound" => {
                        inbound.observe("a", trial).unwrap();
                    }
                    "outbound" => {
                        client.observe("a", trial).unwrap();
                    }
                    _ => {}
                }
            }
            let (decision, result) = tokio::join!(
                async { inbound.check("a") },
                client.try_execute(Call::new("read", "/orders/1"), deadline())
            );
            assert_eq!(decision, Decision::Allow);
            assert_eq!(result.unwrap().status, 200);
        }
        assert!(matches!(inbound.check("a"), Decision::Reject { .. }));
        assert_eq!(
            client
                .try_execute(Call::new("read", "/orders/1"), deadline())
                .await
                .unwrap_err()
                .kind,
            Error::QuotaDeferred
        );
        assert_eq!(
            inbound.would_reject("a"),
            Some(u64::from(direction == "inbound"))
        );
        let snapshot = client.snapshot().unwrap();
        assert_eq!(
            snapshot.scopes["a"].would_reject,
            u64::from(direction == "outbound")
        );
        shadows.push((
            inbound.would_reject("a").unwrap(),
            snapshot.scopes["a"].would_reject,
        ));
        real.push((
            inbound.metrics("a").unwrap().allowed,
            snapshot.metrics.transport_started,
            first.log.lock().unwrap().receipts.len(),
            snapshot.scopes["a"].observing,
        ));
        assert!(!snapshot.scopes["a"].observing);
        assert_eq!(first.log.lock().unwrap().receipts.len(), 3);
    }
    report::compare(
        "T39.004",
        "reload::observe_and_rollback",
        "full",
        "would reject counts for control, inbound and outbound",
        vec![(0, 0), (1, 0), (0, 1)],
        shadows,
    );
    report::compare(
        "T39.006",
        "reload::observe_and_rollback",
        "full",
        "inbound grants, sends, receipts, shadow after rollback",
        vec![(3, 3, 3, false); 3],
        real,
    );
}

#[cfg(feature = "retry")]
#[tokio::test]
async fn last_credit_has_one_winner() {
    use crate::outbound::StopReason;
    let second = Server::start("second.invalid", b"").await;
    let mut retry = Vec::new();
    let mut quota = Vec::new();
    for reverse in [false, true] {
        let paths = if reverse {
            ["/orders/2", "/orders/1"]
        } else {
            ["/orders/1", "/orders/2"]
        };
        let first = Server::start(
            "first.invalid",
            b"HTTP/1.1 500 Error\r\nContent-Length: 3\r\nConnection: close\r\n\r\nold",
        )
        .await;
        let client = retry_client(&first, &second);
        let clone = client.clone();
        let mut first_call = Box::pin(client.execute(Call::new("read", paths[0]), deadline()));
        let mut second_call = Box::pin(clone.execute(Call::new("read", paths[1]), deadline()));
        // Stop polling each operation as soon as it enters backoff.
        for (i, call) in [&mut first_call, &mut second_call].into_iter().enumerate() {
            std::future::poll_fn(|cx| {
                assert!(call.as_mut().poll(cx).is_pending());
                if client.0.network.available_permits() == 1
                    && first.log.lock().unwrap().receipts.len() == i + 1
                {
                    std::task::Poll::Ready(())
                } else {
                    std::task::Poll::Pending
                }
            })
            .await;
        }
        assert_eq!(client.snapshot().unwrap().scopes["a"].retry_credit, 12000);
        tokio::time::sleep(Duration::from_millis(30)).await;
        let (winner, loser) = tokio::join!(biased;first_call,second_call);
        let (winner, loser) = (winner.unwrap(), loser.unwrap());
        retry.push((
            winner.attempts_sent,
            loser.attempts_sent,
            client.snapshot().unwrap().scopes["a"].retry_credit,
            first.log.lock().unwrap().receipts.len(),
        ));
        assert_eq!((loser.status, loser.stop_reason), (500, StopReason::Budget));
        assert_eq!(loser.body, "old");
        assert_eq!(client.snapshot().unwrap().scopes["a"].retry_credit, 2000);
        assert_eq!(first.log.lock().unwrap().receipts.len(), 3);

        let client = configured(
            &first,
            &second,
            OutboundPolicy::new("test", ORIGIN)
                .max_in_flight(2)
                .shared_quota(
                    "a",
                    Quota::Local {
                        requests: 1,
                        period: Duration::from_secs(60),
                        burst: 1,
                    },
                )
                .get("a", "read", "/orders/{id}"),
        );
        let clone = client.clone();
        let (winner, loser) = tokio::join!(biased;
            client.execute(Call::new("read",paths[0]),deadline()),
            clone.execute(Call::new("read",paths[1]),deadline()));
        let winner = winner.unwrap();
        let loser = loser.unwrap_err();
        quota.push((
            winner.confirmed,
            winner.attempts_sent,
            loser.confirmed,
            loser.attempts_sent,
            first.log.lock().unwrap().receipts.len(),
        ));
        assert_eq!((loser.kind, loser.confirmed), (Error::QuotaDeferred, 0));
        assert_eq!(first.log.lock().unwrap().receipts.len(), 4);
    }
    report::compare(
        "T33.003",
        "races::last_credit_has_one_winner",
        "full",
        "last aggregate credit in both orders",
        vec![(1, 1, 0, 0, 4); 2],
        quota,
    );
    report::compare(
        "T33.004",
        "races::last_credit_has_one_winner",
        "full",
        "last retry token in both orders",
        vec![(2, 1, 2000, 3); 2],
        retry,
    );
}

#[tokio::test]
async fn fifo_after_cancellation() {
    let second = Server::start("second.invalid", b"").await;
    let first=Server::start("first.invalid",b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\n1NEXTHTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\n2").await;
    let client = local(&first, &second);
    let network = client.0.network.clone().acquire_owned().await.unwrap();
    let request = || Box::pin(client.execute(Call::new("read", "/orders/1"), deadline()));
    let (mut head, mut aborted, mut survivor, mut last) =
        (request(), request(), request(), request());
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    for call in [&mut head, &mut aborted, &mut survivor, &mut last] {
        assert!(call.as_mut().poll(&mut cx).is_pending());
    }
    drop(aborted);
    drop(head);
    assert!(survivor.as_mut().poll(&mut cx).is_pending());
    // Wake the network waiter before it polls the channel again.
    {
        let now = client.0.start.elapsed();
        let mut state = client.0.state.lock().unwrap();
        state.destination.apply(
            now,
            super::Hint::Until(now + Duration::from_millis(40)),
            None,
            false,
        );
    }
    client.0.changes.send_modify(|v| *v += 1);
    drop(network);
    assert!(survivor.as_mut().poll(&mut cx).is_pending());
    assert_eq!(client.0.network.available_permits(), 1);
    assert_eq!(
        client
            .try_execute(Call::new("read", "/orders/1"), deadline())
            .await
            .unwrap_err()
            .kind,
        Error::QueueFull
    );
    let (b, a) = tokio::join!(biased;last,survivor);
    assert_eq!(a.unwrap().body, "1");
    assert_eq!(b.unwrap().body, "2");
    assert_eq!(client.0.groups["a"].turn.available_permits(), 1);
    assert_eq!(
        client.0.process.available_permits(),
        client.0.limits.process
    );
    let log = first.log.lock().unwrap();
    assert_eq!(log.receipts.len(), 2);
    assert!(log.receipts[0].0 >= Duration::from_millis(40));
}

#[tokio::test]
async fn ready_at_admission_deadline() {
    let first = Server::start(
        "first.invalid",
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    let second = Server::start("second.invalid", b"").await;
    let mut confirmations = Vec::new();
    for exact in [true, false] {
        let client = local(&first, &second);
        let permit = client.0.network.clone().acquire_owned().await.unwrap();
        tokio::time::pause();
        let mut work = Box::pin(client.execute(Call::new("read", "/orders/1"), deadline()));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(work.as_mut().poll(&mut cx).is_pending());
        let margin = if exact {
            Duration::ZERO
        } else {
            Duration::from_nanos(1)
        };
        tokio::time::advance(client.0.limits.admission - margin).await;
        drop(permit);
        let result = work.as_mut().poll(&mut cx);
        tokio::time::resume();
        if exact {
            let std::task::Poll::Ready(Err(err)) = result else {
                panic!("expired request advanced")
            };
            assert_eq!(
                (err.kind, err.confirmed, err.attempts_sent),
                (Error::DeadlineExceeded, 0, 0)
            );
            assert_eq!(first.log.lock().unwrap().connected, 0);
        } else {
            assert!(result.is_pending());
            assert_eq!(client.snapshot().unwrap().scopes["a"].retry_credit, 11000);
            assert_eq!(work.await.unwrap().attempts_sent, 1);
        }
        assert_eq!(client.0.network.available_permits(), 1);
        confirmations.push(client.snapshot().unwrap().metrics.confirmed);
    }
    report::compare(
        "T33.008",
        "races::commit_revalidates_policy",
        "full",
        "ready at deadline and one ns before",
        vec![0, 1],
        confirmations,
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn sigterm_in_flight() {
    use std::process::Command;
    use tokio::signal::unix::{SignalKind, signal};
    if std::env::var_os("TG_SIGNAL_CHILD").is_none() {
        let status = Command::new(std::env::current_exe().unwrap())
            .env("TG_SIGNAL_CHILD", "1")
            .args(["--exact", "outbound::http::tests::sigterm_in_flight"])
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    let mut signal = signal(SignalKind::terminate()).unwrap();
    let first = Server::start_mode(
        "first.invalid",
        b"HOLDHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        false,
        Some(Arc::default()),
    )
    .await;
    let second = Server::start("second.invalid", b"").await;
    let client = local(&first, &second);
    let send = client.execute(Call::new("read", "/orders/1"), deadline());
    let stop = async {
        while first.log.lock().unwrap().receipts.is_empty() {
            tokio::task::yield_now().await;
        }
        assert!(
            Command::new("/usr/bin/kill")
                .arg("-TERM")
                .arg(std::process::id().to_string())
                .status()
                .unwrap()
                .success()
        );
        signal.recv().await.unwrap();
        client.shutdown(Duration::from_millis(25)).await;
    };
    let (result, ()) =
        tokio::time::timeout(Duration::from_secs(2), async { tokio::join!(send, stop) })
            .await
            .unwrap();
    let err = result.unwrap_err();
    report::compare(
        "T14.002",
        "guard::shutdown_barrier",
        "full",
        "SIGTERM after receipt",
        (Error::ShuttingDown, 1, 1, 1),
        (
            err.kind,
            err.attempts_sent,
            err.confirmed,
            client.0.network.available_permits(),
        ),
    );
}

#[cfg(feature = "retry")]
#[tokio::test]
async fn shutdown_during_backoff() {
    let first = Server::start(
        "first.invalid",
        b"HTTP/1.1 503 Busy\r\nRetry-After: 1\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
    )
    .await;
    let second = Server::start("second.invalid", b"").await;
    let client = retry_client(&first, &second);
    let mut changes = client.0.changes.subscribe();
    let work = client.execute(Call::new("read", "/orders/1"), deadline());
    let close = async {
        changes.changed().await.unwrap();
        while client.0.network.available_permits() == 0 {
            tokio::task::yield_now().await;
        }
        client.shutdown(Duration::from_millis(100)).await
    };
    let (result, drained) = tokio::time::timeout(Duration::from_millis(700), async {
        tokio::join!(work, close)
    })
    .await
    .unwrap();
    let response = result.unwrap();
    report::compare(
        "T14.006",
        "guard::shutdown_barrier",
        "full",
        "backoff drain, sends, provider receipts",
        (true, 1, 1),
        (
            drained,
            response.attempts_sent,
            first.log.lock().unwrap().receipts.len(),
        ),
    );
    assert!(drained);
    assert_eq!((response.status, response.attempts_sent), (503, 1));
    assert_eq!(
        response.stop_reason,
        crate::outbound::StopReason::Unavailable
    );
    assert_eq!(first.log.lock().unwrap().receipts.len(), 1);
}

// Only provider responses contribute to the quota alarm.
#[tokio::test]
async fn alert_and_recovery() {
    let second = Server::start("second.invalid", b"").await;
    let ok = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let limited =
        "HTTP/1.1 429 Limited\r\nRetry-After: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let first = Server::start(
        "first.invalid",
        format!("{limited}NEXT{limited}NEXT{ok}").as_bytes(),
    )
    .await;
    let client = configured(
        &first,
        &second,
        OutboundPolicy::new("test", ORIGIN)
            .max_in_flight(1)
            .shared_quota(
                "a",
                Quota::Local {
                    requests: 100,
                    period: Duration::from_secs(1),
                    burst: 200,
                },
            )
            .get("a", "read", "/orders/{id}"),
    );
    let mut alerts = Vec::new();
    let mut baseline = client.snapshot().unwrap().metrics;
    for window in 0..2 {
        for i in 0..100 {
            let path = format!("/orders/secret-sentinel-{i}");
            let mut call = Call::new("read", &path);
            call.authorization = Some("Bearer secret-sentinel");
            let response = client.try_execute(call, deadline()).await.unwrap();
            assert_eq!(
                response.status,
                if window == 0 && i < 2 { 429 } else { 200 }
            );
            let snapshot = client.snapshot().unwrap();
            assert_eq!(snapshot.scopes.len(), 1);
            assert!(!format!("{response:?} {snapshot:?}").contains("secret-sentinel"));
            if i == 98 {
                assert_eq!(snapshot.metrics.quota_alert(&baseline), Some(false));
            }
        }
        let current = client.snapshot().unwrap().metrics;
        assert_eq!(current.quota_alert(&baseline), Some(window == 0));
        assert_eq!(
            current.transport_started as usize,
            first.log.lock().unwrap().receipts.len()
        );
        alerts.push(current.quota_alert(&baseline));
        baseline = current;
    }
    #[cfg(all(feature = "inbound", feature = "retry"))]
    {
        use crate::{
            InboundPolicy,
            inbound::{Decision, InboundHandle},
        };
        let input = InboundHandle::new(
            Config::builder()
                .inbound(InboundPolicy::new("orders").quota(Quota::local_per_second(1)))
                .build()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(input.check("orders"), Decision::Allow);
        assert!(matches!(input.check("orders"), Decision::Reject { .. }));
        let denied = input.metrics("orders").unwrap().rejected;

        let transient = "HTTP/1.1 503 Busy\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let server =
            Server::start("first.invalid", format!("{transient}NEXT{ok}").as_bytes()).await;
        let retry = retry_client(&server, &second);
        retry
            .0
            .suspend_dispatch
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let mut interrupted = Box::pin(retry.execute(Call::new("read", "/orders/1"), deadline()));
        assert!(
            interrupted
                .as_mut()
                .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
                .is_pending()
        );
        drop(interrupted);
        let cut = retry.snapshot().unwrap().metrics;
        assert_eq!(
            (
                cut.operations,
                cut.cancelled,
                cut.confirmed,
                cut.confirmed_not_sent,
                cut.transport_started,
                server.log.lock().unwrap().receipts.len()
            ),
            (1, 1, 1, 1, 0, 0)
        );
        let response = retry
            .execute(Call::new("read", "/orders/1"), deadline())
            .await
            .unwrap();
        assert_eq!((response.status, response.attempts_sent), (200, 2));
        let m = retry.snapshot().unwrap().metrics;
        report::compare(
            "T40.009",
            "operations::reconcile_attempts_and_alerts",
            "full",
            "local rejection, two remote 429s, cancellation between debit and transport, retry and recovery",
            (
                (1, 2, vec![Some(true), Some(false)]),
                (200, 200, 200, 200),
                (2, 3, 1, 2, 2, 1, 0),
            ),
            (
                (denied, baseline.upstream_429, alerts),
                (
                    baseline.operations,
                    baseline.confirmed,
                    baseline.transport_started,
                    first.log.lock().unwrap().receipts.len(),
                ),
                (
                    m.operations,
                    m.confirmed,
                    m.confirmed_not_sent,
                    m.transport_started,
                    server.log.lock().unwrap().receipts.len(),
                    m.retries,
                    m.pending_dispatch,
                ),
            ),
        );
    }
}

#[cfg(all(feature = "retry", feature = "quota-headers"))]
#[tokio::test]
async fn problem_status_and_safety() {
    let second = Server::start("second.invalid", b"").await;
    for (id, http, kind, json_status, read) in [
        ("T03.036", 429, "quota-exceeded", 429, false),
        ("T03.037", 503, "temporary-reduced-capacity", 503, false),
        ("T03.038", 429, "abnormal-usage-detected", 429, true),
        ("T03.039", 400, "malformed", 400, true),
        ("T03.040", 400, "quota-exceeded", 429, true),
    ] {
        let body = if kind == "malformed" {
            "{".to_owned()
        } else {
            serde_json::json!({"type":format!("https://iana.org/assignments/http-problem-types#{kind}"),"status":json_status,"violated-policies":["private-marker"]}).to_string()
        };
        let script = format!(
            "HTTP/1.1 {http} Problem\r\nContent-Type: application/problem+json\r\nRetry-After: 0\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let first = Server::start("first.invalid", script.as_bytes()).await;
        let client = retry_client(&first, &second);
        let call = if read {
            Call::new("read", "/orders/1")
        } else {
            Call::new("write", "/orders")
        };
        let response = client.execute(call, deadline()).await.unwrap();
        let m = client.snapshot().unwrap().metrics;
        report::compare(
            id,
            "http::resolve_quota_conflicts",
            "quota",
            kind,
            (
                http,
                true,
                1,
                0,
                u64::from(kind == "abnormal-usage-detected"),
                u64::from(kind != "malformed"),
            ),
            (
                response.status,
                response.body.as_ref() == body.as_bytes(),
                first.log.lock().unwrap().receipts.len(),
                m.retries,
                m.abnormal_usage,
                m.reported_violations,
            ),
        );
    }
}

#[cfg(all(feature = "axum", feature = "actix-web", feature = "quota-headers"))]
#[tokio::test]
async fn external_feedback() {
    use crate::{
        InboundPolicy,
        inbound::{InboundHandle, actix::RateLimit, axum::RateLimitLayer},
    };
    use actix_web::{App, test, web};
    use axum::{Router, body::Body, http::Request, routing::get};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tower::ServiceExt;
    async fn handler(client: Client, calls: Arc<AtomicUsize>, status: u16) -> &'static str {
        if calls.fetch_add(1, Ordering::SeqCst) == 0 {
            let response = client
                .execute(Call::new("read", "/orders/1"), deadline())
                .await
                .unwrap();
            assert_eq!(response.status, status);
        }
        "own"
    }
    let second = Server::start("second.invalid", b"").await;
    for status in [429, 503] {
        let mut observed = Vec::new();
        for axum in [true, false] {
            let script = format!(
                "HTTP/1.1 {status} Busy\r\nRetry-After: 30\r\nRateLimit: burst;a=0;w=90\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let first = Server::start("first.invalid", script.as_bytes()).await;
            let client = configured(
                &first,
                &second,
                OutboundPolicy::new("test", ORIGIN)
                    .max_in_flight(1)
                    .shared_quota("orders", Quota::local_per_second(100))
                    .get("orders", "read", "/orders/{id}"),
            );
            let handle = InboundHandle::with_clock(
                Config::builder()
                    .inbound(InboundPolicy::new("orders").quota(Quota::Local {
                        requests: 2,
                        period: Duration::from_secs(1),
                        burst: 2,
                    }))
                    .build()
                    .unwrap(),
                || Duration::ZERO,
            )
            .unwrap();
            let policy = handle.policy("orders").unwrap();
            let calls = Arc::new(AtomicUsize::new(0));
            let count = calls.clone();
            let outgoing = client.clone();
            let action = move || handler(outgoing.clone(), count.clone(), status);
            let fields = ["retry-after", "ratelimit", "ratelimit-policy"];
            if axum {
                let app = Router::new()
                    .route("/", get(action))
                    .layer(RateLimitLayer::new(policy));
                for _ in 0..2 {
                    let res = app
                        .clone()
                        .oneshot(Request::new(Body::empty()))
                        .await
                        .unwrap();
                    assert_eq!(res.status(), 200);
                    assert!(fields.iter().all(|name| !res.headers().contains_key(*name)));
                    assert_eq!(
                        axum::body::to_bytes(res.into_body(), 32).await.unwrap(),
                        "own"
                    );
                }
            } else {
                let app = test::init_service(
                    App::new()
                        .wrap(RateLimit::new(policy))
                        .route("/", web::get().to(action)),
                )
                .await;
                for _ in 0..2 {
                    let res = test::call_service(&app, test::TestRequest::get().to_request()).await;
                    assert_eq!(res.status(), 200);
                    assert!(fields.iter().all(|name| !res.headers().contains_key(*name)));
                    assert_eq!(test::read_body(res).await, "own");
                }
            }
            assert_eq!(
                client
                    .try_execute(Call::new("read", "/orders/1"), deadline())
                    .await
                    .unwrap_err()
                    .kind,
                Error::QuotaDeferred
            );
            observed.push((
                calls.load(Ordering::SeqCst),
                handle.metrics("orders").unwrap().allowed,
                first.log.lock().unwrap().receipts.len(),
            ));
        }
        report::compare(
            if status == 429 { "T21.010" } else { "T21.011" },
            "middleware::external_feedback",
            "full",
            &format!("provider {status}, Axum then Actix: handler calls, grants, receipts"),
            vec![(2, 2, 1); 2],
            observed,
        );
    }
}

#[cfg(feature = "quota-headers")]
#[tokio::test(start_paused = true)]
async fn positive_balance_scope() {
    use crate::outbound::Confirmation;
    for observe in [false, true] {
        let policy = OutboundPolicy::new("test", ORIGIN)
            .max_in_flight(1)
            .shared_quota(
                "a",
                Quota::Local {
                    requests: 60,
                    period: Duration::from_secs(1),
                    burst: 20,
                },
            )
            .get("a", "read", "/orders/{id}");
        let policy = if observe {
            policy.observe_quota("a", "burst")
        } else {
            policy.enforce_exhaustion("a", "burst")
        };
        let client = Client::with_limits(
            Config::builder().outbound(policy).build().unwrap(),
            None,
            Default::default(),
        )
        .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("ratelimit", "burst;a=20;w=2".parse().unwrap());
        client.0.headers("a", 200, &headers).unwrap();
        let confirm = || {
            client
                .0
                .admission("a", deadline(), Some(&mut Confirmation::default()), false)
                .unwrap()
        };
        let grants = (0..20).filter(|_| confirm().is_zero()).count();
        assert!(!confirm().is_zero());
        let count = client.snapshot().unwrap().metrics.quota_samples;
        if observe {
            tokio::time::advance(Duration::from_secs(1)).await;
            headers.insert("ratelimit", "burst;a=0;w=2".parse().unwrap());
            client.0.headers("a", 200, &headers).unwrap();
            assert_eq!(confirm(), Duration::ZERO);
            assert_eq!(client.snapshot().unwrap().metrics.quota_samples, 2);
        }
        report::compare(
            if observe { "T35.010" } else { "T35.008" },
            "feedback::balance_scope",
            "quota",
            if observe {
                "observe only"
            } else {
                "local without exclusivity"
            },
            (20, 1),
            (grants, count),
        );
    }
}

#[cfg(all(feature = "cluster", feature = "quota-headers"))]
#[tokio::test]
async fn peak_balance() {
    use crate::{
        Credentials, PeerConfig,
        cluster::{Guard, Mode},
    };
    let path = std::env::var_os("SCALE").unwrap_or_else(|| "tests/fixtures/scale.toml".into());
    let scale: toml::Table = toml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let n = scale["pods"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| u8::try_from(v.as_integer().unwrap()).unwrap())
        .max()
        .unwrap();
    let port = crate::cluster::test_port();
    let mut nodes = Vec::new();
    for i in 1..=n {
        let cfg = PeerConfig {
            cluster_id: "lab".into(),
            dns_name: format!("{n}.loopback.invalid."),
            confirmation_dns_name: None,
            udp_port: port,
            max_senders: scale["max_senders"]
                .as_integer()
                .unwrap()
                .try_into()
                .unwrap(),
            min_expected: n.into(),
            tick_ms: 100,
            dns_refresh_ms: 500,
            peer_stale_ms: 800,
            stable_ms: 1000,
            dns_stale_ms: 2000,
            max_clock_skew_ms: 500,
            credentials: Some(
                Credentials::new(format!("pod-{i}"), [127, 0, 0, i].into(), vec![17; 32]).unwrap(),
            ),
        };
        let outbound = OutboundPolicy::new("test", ORIGIN)
            .max_in_flight(1)
            .shared_quota(
                "orders",
                Quota::Peer {
                    requests: 900,
                    period: Duration::from_secs(1),
                    fleet_burst: scale["fleet_burst"]
                        .as_integer()
                        .unwrap()
                        .try_into()
                        .unwrap(),
                    headroom_bps: 0,
                },
            )
            .enforce_exhaustion("orders", "burst")
            .get("orders", "read", "/orders/{id}");
        nodes.push(
            Guard::start(
                Config::builder()
                    .cluster(cfg)
                    .outbound(outbound)
                    .build()
                    .unwrap(),
                7,
            )
            .await
            .unwrap(),
        );
    }
    tokio::time::timeout(Duration::from_secs(10), async {
        while !nodes
            .iter()
            .all(|node| node.control.mode().unwrap() == Mode::Healthy)
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    let ready = || {
        nodes
            .iter()
            .map(|node| {
                node.outbound
                    .as_ref()
                    .unwrap()
                    .0
                    .admission("orders", deadline(), None, false)
                    .unwrap()
                    .is_zero()
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(ready(), vec![true; usize::from(n)]);
    let mut headers = HeaderMap::new();
    headers.insert("ratelimit", "burst;a=1;w=2".parse().unwrap());
    nodes[0]
        .outbound
        .as_ref()
        .unwrap()
        .0
        .headers("orders", 200, &headers)
        .unwrap();
    tokio::time::sleep(Duration::from_millis(350)).await;
    let blocked = ready();
    tokio::time::sleep(Duration::from_millis(1900)).await;
    let size = usize::from(n);
    report::compare(
        "T35.003",
        "feedback::balance_scope",
        "quota",
        "one remaining across peak, during pause and after expiry",
        (vec![false; size], vec![true; size]),
        (blocked, ready()),
    );
    for node in nodes {
        assert!(node.shutdown(Duration::from_secs(1)).await);
    }
}

#[tokio::test]
async fn errors_match_effects() {
    use crate::outbound::{Phase::*, Signer};
    struct Unreachable;
    impl Signer for Unreachable {
        fn authorize(&self, _: u8, _: &Call<'_>) -> Result<String, Error> {
            panic!("conflicting credentials reached signer")
        }
    }
    let second = Server::start("second.invalid", b"").await;
    for (id, expected, phase) in [
        (7, Error::InvalidConfig, Preparation),
        (8, Error::UnknownOperation, Preparation),
        (9, Error::InvalidOrigin, Preparation),
        (10, Error::QueueFull, Turn),
        (11, Error::QuotaDeferred, Quota),
        (12, Error::DeadlineExceeded, Preparation),
        (
            13,
            Error::Transport {
                timeout: false,
                status: None,
            },
            Send,
        ),
        (14, Error::BodyTooLarge, Read),
        (15, Error::ShuttingDown, Preparation),
    ] {
        let body = if id == 14 {
            &b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nlarge"[..]
        } else {
            &b""[..]
        };
        let first = Server::start("first.invalid", body).await;
        let client = local(&first, &second);
        let mut call = Call::new("read", "/orders/1");
        let mut until = deadline();
        let mut reserved = None;
        match id {
            7 => {
                call.signer = Some(&Unreachable);
                call.authorization = Some("fixture");
            }
            8 => call.operation = "unknown",
            9 => call.path = "https://second.invalid/orders/1",
            10 => {
                reserved = Some(
                    client.0.groups["a"]
                        .turn
                        .clone()
                        .acquire_owned()
                        .await
                        .unwrap(),
                )
            }
            11 => {
                let mut headers = HeaderMap::new();
                headers.insert("retry-after", "1".parse().unwrap());
                client.0.headers("a", 429, &headers).unwrap();
            }
            12 => until = tokio::time::Instant::now(),
            15 => assert!(client.shutdown(Duration::ZERO).await),
            _ => {}
        }
        let error = client.try_execute(call, until).await.unwrap_err();
        drop(reserved);
        let sent = matches!(id, 13 | 14);
        let receipts = first.log.lock().unwrap().receipts.len();
        let observation = (
            error.kind,
            error.phase,
            error.confirmed,
            error.attempts_sent,
            error.possible_remote_effect,
            error.status,
            error.wait.is_some_and(|w| !w.is_zero()),
            receipts,
        );
        let expected = (
            expected,
            phase,
            u8::from(sent),
            u8::from(sent),
            sent,
            (id == 14).then_some(200),
            id == 11,
            usize::from(sent),
        );
        if !cfg!(any(
            feature = "retry",
            feature = "breaker",
            feature = "quota-headers"
        )) {
            report::compare(
                &format!("T32.{id:03}"),
                "api::errors_match_effects",
                "outbound",
                "error, phase, confirmations, sends, possible effect, status, wait, receipts",
                &expected,
                &observation,
            );
        }
        if cfg!(feature = "retry") && (10..=12).contains(&id) {
            let variant = match id {
                10 => 2,
                11 => 1,
                _ => 6,
            };
            report::compare(
                &format!("T32.{variant:03}"),
                "api::try_once_without_wait",
                "full",
                "immediate rejection without debit",
                &expected,
                &observation,
            );
        }
        assert_eq!(observation, expected);
    }
    assert_eq!(second.log.lock().unwrap().connected, 0);
}

#[cfg(feature = "retry")]
#[tokio::test]
async fn try_once_without_wait() {
    let first = Server::start(
        "first.invalid",
        b"HTTP/1.1 503 Busy\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    let second = Server::start("second.invalid", b"").await;
    let client = retry_client(&first, &second);
    let call = || client.try_execute(Call::new("read", "/orders/1"), deadline());
    let held = client.0.network.clone().acquire_owned().await.unwrap();
    let err = call().await.unwrap_err();
    report::compare(
        "T32.003",
        "api::try_once_without_wait",
        "full",
        "occupied HTTP capacity",
        (Error::QueueFull, crate::outbound::Phase::Network, 0, 0, 0),
        (
            err.kind,
            err.phase,
            err.confirmed,
            err.attempts_sent,
            first.log.lock().unwrap().receipts.len(),
        ),
    );
    drop(held);
    let out = call().await.unwrap();
    report::compare(
        "T32.005",
        "api::try_once_without_wait",
        "full",
        "eligible 503 without retry",
        (503, 1, 1, 1, 0),
        (
            out.status,
            out.attempts_sent,
            out.confirmed,
            first.log.lock().unwrap().receipts.len(),
            client.snapshot().unwrap().metrics.retries,
        ),
    );
}

#[cfg(all(feature = "keyed-cluster", feature = "inbound"))]
#[tokio::test]
async fn redact_identity() {
    use crate::{
        Guard, InboundPolicy, KeyLimits,
        cluster::owner::{Context, IdentityKey, Subject},
        inbound::Identity,
    };
    if std::env::var_os("TG_PRIVACY_CHILD").is_none() {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .env("TG_PRIVACY_CHILD", "1")
            .env_remove("TG_EVIDENCE")
            .args([
                "--exact",
                "outbound::http::tests::redact_identity",
                "--nocapture",
            ])
            .output()
            .unwrap();
        assert!(child.status.success(), "privacy fixture failed");
        let logs =
            String::from_utf8(child.stdout).unwrap() + &String::from_utf8(child.stderr).unwrap();
        let events = |tag: &str| logs.lines().filter(|line| line.starts_with(tag)).count();
        let leaks = logs.matches("tg-sensitive-").count();
        for (id, label, expected, actual) in [
            ("T12.001", "child output and Debug", 2, events("diagnosis ")),
            (
                "T12.002",
                "one bounded aggregate per process",
                1,
                events("metrics "),
            ),
            (
                "T12.003",
                "application trace for allowed, denied, failed",
                3,
                events("trace "),
            ),
            (
                "T12.005",
                "snapshot and returned failures",
                1,
                events("snapshot "),
            ),
        ] {
            report::compare(
                id,
                "privacy::redact_identity",
                "full",
                label,
                (expected, 0),
                (actual, leaks),
            );
        }
        report::compare(
            "T40.010",
            "operations::memory_and_redaction",
            "full",
            "identity cardinality and sentinels in child diagnostics",
            (1, 0),
            (events("bounded 1024 64 960 2"), leaks),
        );
        return;
    }
    let policy = InboundPolicy::new("tenant")
        .by_identity(KeyLimits {
            max_keys: 64,
            idle: Duration::from_secs(60),
        })
        .quota(Quota::local_per_second(1));
    let inbound = Guard::local(Config::builder().inbound(policy).build().unwrap()).unwrap();
    let tenant = inbound.policy("tenant").unwrap();
    let key = IdentityKey::new(&[17; 32]).unwrap();
    let mut private = Vec::new();
    for index in 0..1024 {
        let subject = format!("tg-sensitive-tenant-{index}");
        let bytes = key
            .pseudonym(&Context {
                environment: "lab",
                cluster: "lab",
                direction: 1,
                policy: "tenant",
                issuer: "issuer",
                subject: Subject::Tenant(&subject),
            })
            .unwrap()
            .into_bytes();
        private.push(format!("{bytes:?}"));
        private.push(
            bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>(),
        );
        let result = tenant.check(Some(Identity(bytes)));
        assert_eq!(result == crate::inbound::Decision::Allow, index < 64);
    }
    let first=Server::start("first.invalid",b"HTTP/1.1 200 OK\r\nX-Probe: tg-sensitive-header\r\nContent-Length: 17\r\nConnection: close\r\n\r\ntg-sensitive-bodyNEXT").await;
    let second = Server::start("second.invalid", b"").await;
    let client = with_limit(&first, &second, 17);
    fn call(path: &str) -> Call<'_> {
        let mut call = Call::new("read", path);
        call.authorization = Some("Bearer tg-sensitive-token");
        call
    }
    let ok = client
        .execute(call("/orders/tg-sensitive-allowed"), deadline())
        .await
        .unwrap();
    assert_eq!(ok.body, "tg-sensitive-body");
    let denied = client
        .execute(call("/orders/../tg-sensitive-invalid"), deadline())
        .await
        .unwrap_err();
    assert_eq!(denied.kind, Error::InvalidOrigin);
    let failed = client
        .execute(call("/orders/tg-sensitive-failure"), deadline())
        .await
        .unwrap_err();
    assert_eq!(failed.attempts_sent, 1);
    for i in 0..1024 {
        let path = format!("/orders/../tg-sensitive-{i}");
        assert_eq!(
            client
                .try_execute(call(&path), deadline())
                .await
                .unwrap_err()
                .kind,
            Error::InvalidOrigin
        );
    }
    let snap = client.snapshot().unwrap();
    let m = inbound.metrics("tenant").unwrap();
    assert_eq!(snap.scopes.len(), 2);
    let log = format!(
        "diagnosis {denied:?}\ndiagnosis {failed:?}\nmetrics {m:?} {:?}\ntrace {ok:?}\ntrace {denied:?}\ntrace {failed:?}\nsnapshot {snap:?}",
        snap.metrics
    );
    assert!(!private.iter().any(|value| log.contains(value)));
    eprintln!("{log}");
    eprintln!(
        "bounded {} {} {} {}",
        m.allowed + m.unavailable,
        m.keys_active,
        m.key_overflow,
        snap.scopes.len()
    );
}
