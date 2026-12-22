use super::{Call, Server, deadline, local};
use crate::outbound::dns::Resolver;
use reqwest::dns::Resolve;
use std::sync::{Arc, Mutex};
use tracing::{
    Event, Metadata, Subscriber,
    span::{Attributes, Id, Record},
};

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<String>>>);

impl Subscriber for Capture {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.target().starts_with("traffic_guard::")
    }

    fn new_span(&self, attrs: &Attributes<'_>) -> Id {
        self.0.lock().unwrap().push(format!("{attrs:?}"));
        Id::from_u64(1)
    }

    fn event(&self, event: &Event<'_>) {
        let mut fields = String::new();
        event.record(
            &mut |field: &tracing::field::Field, value: &dyn std::fmt::Debug| {
                fields.push_str(&format!("{}={value:?} ", field.name()));
            },
        );
        self.0.lock().unwrap().push(fields);
    }

    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

#[tokio::test]
async fn subscriber_sees_dns_and_http_without_raw_request_data() {
    // Keep two dispatchers alive so a callsite first used on another test thread
    // cannot cache that thread's lack of interest for this subscriber.
    let _silent = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::new());
    let capture = Capture::default();
    let _guard = tracing::subscriber::set_default(capture.clone());
    let dns = Resolver::new("partner", true);
    let start = || dns.resolve("127.0.0.1".parse().unwrap());
    let first = start();
    let second = start();
    assert!(first.await.unwrap().next().is_some());
    assert!(second.await.unwrap().next().is_some());

    let server = Server::start(
        "first.invalid",
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody",
    )
    .await;
    let other = Server::start("second.invalid", b"").await;
    let client = local(&server, &other);
    let call = Call::new("read", "/orders/secret123");
    let response = client.execute(call, deadline()).await.unwrap();
    assert_eq!(response.status, 200);
    let unknown = Call::new("untrusted_name", "/orders/secret123");
    assert!(client.execute(unknown, deadline()).await.is_err());

    let events = capture.0.lock().unwrap();
    let count = |pattern: &str| events.iter().filter(|line| line.contains(pattern)).count();
    assert_eq!(count("outbound_operation"), 2);
    assert_eq!(count("message=dns_resolution"), 2);
    assert_eq!(count("role=\"lookup\""), 1);
    assert_eq!(count("role=\"waiter\""), 1);
    assert_eq!(count("message=attempt"), 1);
    assert_eq!(count("message=operation"), 2);
    assert_eq!(count("outcome=\"rejected\""), 1);
    assert_eq!(count("duration_us="), 5);
    for private in [
        "first.invalid",
        "127.0.0.1",
        "secret123",
        "untrusted_name",
        "body",
    ] {
        assert_eq!(count(private), 0);
    }
}
