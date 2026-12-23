//! Apply separate quotas to an Axum route and its HTTPS provider.
use axum::{
    Router,
    body::Bytes,
    extract::{Path, State},
    http::StatusCode,
    routing::get,
};
use std::{env, time::Duration};
use tokio::time::Instant;
use traffic_guard::{
    Config, Guard, InboundPolicy, OutboundPolicy, Quota,
    inbound::axum::RateLimitLayer,
    outbound::{Call, Client, Error},
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let inbound = Config::builder()
        .inbound(InboundPolicy::new("orders_api").quota(Quota::local_per_second(10)))
        .build()?;
    let guard = Guard::local(inbound)?;
    let orders_limit = guard.policy("orders_api")?;

    let origin = env::var("ORDERS_ORIGIN")?;
    let provider = OutboundPolicy::new("partner", origin)
        .max_in_flight(2)
        .shared_quota("orders", Quota::local_per_second(5))
        .get("orders", "read_order", "/orders/{id}");
    let provider = match env::var_os("ORDERS_CA_DER") {
        Some(path) => provider.private_root_der(std::fs::read(path)?)?,
        None => provider,
    };
    let outbound = Config::builder().outbound(provider).build()?;
    let client = Client::new(outbound, None).expect("valid provider configuration");

    let app = Router::new()
        .route("/orders/{id}", get(read_order))
        .route_layer(RateLimitLayer::new(orders_limit))
        .route("/healthz", get(async || "ok"))
        .with_state(client.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    println!("Listening on {}", listener.local_addr()?);
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            tokio::signal::ctrl_c().await.expect("listen for Ctrl+C");
        })
        .await?;
    guard.close();
    if !client.shutdown(Duration::from_secs(2)).await {
        return Err("provider client did not drain".into());
    }
    Ok(())
}

async fn read_order(
    State(client): State<Client>,
    Path(id): Path<u64>,
) -> Result<Bytes, StatusCode> {
    let path = format!("/orders/{id}");
    let call = Call::new("read_order", &path);
    let deadline = Instant::now() + Duration::from_secs(2);
    let result = client.execute(call, deadline).await;
    match result {
        Ok(response) => match response.status {
            200 => Ok(response.body),
            404 => Err(StatusCode::NOT_FOUND),
            429 | 503 => Err(StatusCode::SERVICE_UNAVAILABLE),
            _ => Err(StatusCode::BAD_GATEWAY),
        },
        Err(failure) => match failure.kind {
            Error::QueueFull | Error::QuotaDeferred => Err(StatusCode::SERVICE_UNAVAILABLE),
            Error::DeadlineExceeded | Error::Transport { timeout: true, .. } => {
                Err(StatusCode::GATEWAY_TIMEOUT)
            }
            _ => Err(StatusCode::BAD_GATEWAY),
        },
    }
}
