use axum::{Router, routing::get};
use traffic_guard::{
    Config, InboundPolicy, Quota,
    inbound::{InboundHandle, axum::RateLimitLayer},
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let orders = "orders";
    let config = Config::builder()
        .inbound(InboundPolicy::new(orders).quota(Quota::local_per_second(10)))
        .build()?;
    let guard = InboundHandle::new(config)?;
    let orders_limit = guard.policy(orders)?;
    let app = Router::new()
        .route("/orders/{id}", get(async || "order"))
        .route_layer(RateLimitLayer::new(orders_limit))
        .route("/healthz", get(async || "ok"));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    println!("Listening on {}", listener.local_addr()?);
    axum::serve(listener, app).await?;
    Ok(())
}
