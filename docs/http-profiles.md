# Call an HTTPS provider

The **quota** sets the number of calls you can start per second. The **concurrency limit** sets the number of calls you can have in progress at the same time. In this example, the client starts up to ten calls per second. It waits for up to two responses at a time.

## Create the client

In `Cargo.toml`, enable `outbound` for Traffic Guard and `time` for Tokio. Create the client when the application starts. Replace `https://api.example` with your provider’s address.

```rust
use traffic_guard::{Config, OutboundPolicy, Quota};
use traffic_guard::outbound::Client;

let api = OutboundPolicy::new("partner", "https://api.example")
    .max_in_flight(2)
    .shared_quota("orders", Quota::local_per_second(10))
    .get("orders", "read_order", "/orders/{id}");

let config = Config::builder().outbound(api).build()?;
let client = Client::new(config, None).expect("valid local client");
```

The `read_order` operation uses the `orders` quota. To apply the same limit to the order list, add `.get("orders", "list_orders", "/orders")` to the same policy. The two operations share the limit of ten calls per second.

Share the client across [Axum or Actix Web handlers](inbound.md#where-to-install-the-middleware). The policy applies to calls through that client. If you already have a function that gets orders, pass `&Client` to it. Use `execute` to send the request from that function.

## Get an order

To get order 42, pass the operation name and the path `/orders/42` to `Call::new`. The two-second time limit includes the wait for quota and the call to the provider.

```rust
use std::time::Duration;
use tokio::time::Instant;
use traffic_guard::outbound::Call;

let call = Call::new("read_order", "/orders/42");
let deadline = Instant::now() + Duration::from_secs(2);
match client.execute(call, deadline).await {
    Ok(response) => println!("HTTP {}", response.status),
    Err(failure) => eprintln!("Attempts sent: {}", failure.attempts_sent),
}
```

A complete response returns as `Ok(response)`, even with status `429` or `503`. Check `status` before you use the body. If an error occurs, check `failure.kind` and `attempts_sent` before you decide whether to send the request again.

| If you need to… | Use… |
|---|---|
| Wait for a permit before the deadline | `execute` with an [admission wait](configuration.md#queue-capacity) limit. |
| Discard work that would have to wait for quota | `try_execute`. It makes at most one attempt. If it sends the request, it waits for the response. |
| Prevent service overload | Reduce incoming work when you get `QueueFull`, `QuotaDeferred`, or `CircuitOpen`. A loop that immediately puts work back in the queue increases the load. |
| Shut down the client | Stop sending work. Call `client.shutdown(timeout).await`. Check that the client finished draining. |

The client accepts paths relative to the configured origin. It disables redirects, proxies from the environment, and automatic resends by the transport.

**Test without a network.** Run `cargo run --locked --example outbound --features outbound`. The [program](../examples/outbound.rs) checks that the client rejects a call with an expired deadline before it opens a connection.

## Test inbound and outbound limits together

The [order service](../examples/orders.rs) accepts up to ten requests per second. It limits calls to the provider to five per second. Use a test provider that serves `GET /orders/{id}` over HTTPS. Replace the origin with your own, without a path or a trailing slash.

```sh
ORDERS_ORIGIN=https://api.example cargo run --locked --example orders --features axum,outbound
```

If your provider uses a private certificate authority, set `ORDERS_CA_DER` to the path of the DER root certificate. The client then trusts only that root for this destination.

In another terminal, replace `PORT` with the port number the server shows.

```sh
base=http://127.0.0.1:PORT
curl -i "$base/orders/42" "$base/orders/43" "$base/healthz"
```

| What happens | What you see |
|---|---|
| The first request gets a permit and the provider returns 200 | The API returns the order body. |
| The second request arrives less than 100 ms after the first admission | The middleware returns 429. The provider receives only the first request. |
| The second request gets through the middleware before the outbound quota recovers | The client waits for the next permit until the deadline. Check the times at the provider. |
| The provider returns 429 | The client pauses the group. This handler returns 503 to distinguish the provider response from an inbound rejection. |
| A request arrives at `/healthz` | The API returns 200 without using either quota. |

`curl` sends the two requests in sequence. If the first takes more than 100 ms, the second can get through. To test the inbound limit in isolation, use the [server without a provider](../README.md#getting-started).

## Interpret responses

| Signal | What happens |
|---|---|
| `429` | The client pauses the group. The status alone does not authorize a second attempt. |
| `503` with a valid `Retry-After` | The client restricts the destination. If the circuit breaker is active, it counts this failure. |
| `Retry-After` | The client accepts a value in seconds or an HTTP date. Two values are invalid. If the wait exceeds the configured time limit, review the destination. |
| `RateLimit-Policy` and `RateLimit` | With `quota-headers`, you can identify known provider policies. [Configure the headers](#monitor-the-remaining-provider-quota) |

## When to retry

Start with one attempt. If a write might have succeeded, check the result with the provider before you repeat it.

- For GET requests that you can repeat, enable `retry`. Configure [`safe_read`](configuration.md#operations). You can make at most one additional attempt. It requires sufficient time, quota, and retry budget. The wait time from the provider still applies.
- For POST and PATCH requests that you can repeat, the Rust API requires a deduplication contract. The provider must keep the same key for longer than the effective time limit. Use the same bytes for both attempts.
- To find out why the client did not send a second request, check `stop_reason`, `attempts_sent`, and the remaining time. Do not log bodies or headers.

## Monitor the remaining provider quota

With `quota-headers`, add `.observe_quota("orders", "burst")` to the destination policy. Check `snapshot.metrics.quota_samples`. Observation leaves the local quota unchanged. Pauses for 429 responses still apply.

To apply restrictions, select `enforce_exhaustion` instead of observation for that group. If several senders share the remaining quota, a positive value can still be too low for all of them.

With `legacy-headers`, select one profile per client in `Limits.provider` from Draft09, Draft07, Triplet, XRateLimit, and GitHub. Check how the provider specifies the reset time. It can be a duration, Unix seconds, Unix milliseconds, or an HTTP date. A single 403 response does not confirm quota exhaustion.

[Outbound options](configuration.md#destinations) · [Measure with tracing](operations.md#outbound-traces) · [Home](../README.md)
