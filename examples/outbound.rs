//! Exercise local validation without connecting to a provider.
use std::time::Duration;
use tokio::time::Instant;
use traffic_guard::{
    Config, OutboundPolicy, Quota,
    outbound::{Call, Client, Error},
};

#[tokio::main]
async fn main() {
    let api = OutboundPolicy::new("partner", "https://orders.invalid")
        .max_in_flight(2)
        .shared_quota("orders", Quota::local_per_second(10))
        .get("orders", "read_order", "/orders/{id}");
    let config = Config::builder()
        .outbound(api)
        .build()
        .expect("valid policy");
    let client = Client::new(config, None).expect("client");
    let request = Call::new("read_order", "/orders/42");
    // A deliberately expired deadline keeps this standalone example offline.
    let error = client.execute(request, Instant::now()).await.unwrap_err();
    assert_eq!(error.kind, Error::DeadlineExceeded);
    assert_eq!(client.snapshot().unwrap().metrics.transport_started, 0);
    assert!(client.shutdown(Duration::from_secs(1)).await);
    println!("Deadline exceeded before transport. Client drained.");
}
