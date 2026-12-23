<h1 align="center">Traffic Guard</h1>

<p align="center">
  <strong>Limit the requests your API receives and the requests you send to other services.</strong>
</p>
<p align="center">
  Protect a route, share a quota across replicas, or limit simultaneous calls to a provider.
</p>
<p align="center">
  <a href="https://github.com/dertin/trafficguard/actions/workflows/rust-ci.yml"><img alt="Rust CI" src="https://github.com/dertin/trafficguard/actions/workflows/rust-ci.yml/badge.svg?branch=main"></a>
  <a href="https://crates.io/crates/traffic-guard"><img alt="crates.io" src="https://img.shields.io/crates/v/traffic-guard"></a>
  <a href="https://docs.rs/traffic-guard"><img alt="API documentation" src="https://docs.rs/traffic-guard/badge.svg"></a>
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-168467"></a>
  <a href="Cargo.toml"><img alt="Rust 1.96 or later" src="https://img.shields.io/badge/Rust-1.96%2B-b45327"></a>
  <a href="examples/axum.rs"><img alt="Axum 0.8" src="https://img.shields.io/badge/Axum-0.8-2867ad"></a>
  <a href="examples/actix.rs"><img alt="Actix Web 4" src="https://img.shields.io/badge/Actix_Web-4-2867ad"></a>
  <a href="docs/configuration.md"><img alt="Configuration in Rust or TOML" src="https://img.shields.io/badge/config-Rust%20%7C%20TOML-7752b3"></a>
</p>
<p align="center">
  <a href="#getting-started"><strong>Getting started</strong></a> ·
  <a href="docs/inbound.md"><strong>Protect an API</strong></a> ·
  <a href="docs/http-profiles.md"><strong>Call a provider</strong></a> ·
  <a href="docs/configuration.md"><strong>Configuration</strong></a>
</p>

## Getting started

Enable the features you need. For example, to protect an Axum route and limit outbound calls, run this command in your project.

```sh
cargo add traffic-guard --features axum,outbound
```

For Actix Web, use `actix-web` instead of `axum`. See the [feature list](docs/configuration.md#cargo-features) for other options.

### Try the examples

Clone the [repository](https://github.com/dertin/trafficguard). From its root directory, run one of these examples.

**Axum**

```sh
cargo run --locked --example axum --features axum
```

**Actix Web**

```sh
cargo run --locked --example actix --features actix-web
```

Open another terminal. Replace `PORT` with the number the server shows.

```sh
base=http://127.0.0.1:PORT
curl -i "$base/orders/42" "$base/orders/43" "$base/healthz"
```

Requests to `/orders/42` and `/orders/43` share the same quota. The first request returns `200`. If the second request arrives within 100 ms, you see `429 Too Many Requests` and the `Retry-After` header. The limit does not apply to `/healthz`. This route returns `200`.

## Integrate Traffic Guard into your application

In this [Axum example](examples/orders.rs), the API accepts ten requests per second. The order provider permits five. Each has its own limit.

The example uses these dependencies in `Cargo.toml`.

```toml
[dependencies]
traffic-guard = { version = "0.1.0", features = ["axum", "outbound"] }
axum = "0.8"
tokio = { version = "1", features = ["macros", "rt-multi-thread", "net", "time", "signal"] }
```

### 1. Set the inbound quota at startup

```rust
let inbound = Config::builder()
    .inbound(InboundPolicy::new("orders_api").quota(Quota::local_per_second(10)))
    .build()?;
let guard = Guard::local(inbound)?;
let orders_limit = guard.policy("orders_api")?;
```

Use `guard.policy` to select the middleware policy. If several routes share `orders_limit`, their requests count toward the same limit.

### 2. Create a client for the provider

```rust
let origin = env::var("ORDERS_ORIGIN")?;
let provider = OutboundPolicy::new("partner", origin)
    .max_in_flight(2)
    .shared_quota("orders", Quota::local_per_second(5))
    .get("orders", "read_order", "/orders/{id}");
```

Register the policy in the outbound configuration. Create the client only once.

```rust
let outbound = Config::builder().outbound(provider).build()?;
let client = Client::new(outbound, None).expect("valid provider configuration");
```

`shared_quota` sets the `orders` quota. `get` assigns it to `read_order`. The client permits up to two simultaneous calls.

### 3. Install the middleware and share the client

```rust
let app = Router::new()
    .route("/orders/{id}", get(read_order))
    .route_layer(RateLimitLayer::new(orders_limit))
    .route("/healthz", get(async || "ok"))
    .with_state(client.clone());
```

In Axum, `route_layer` protects the routes you already registered. If the quota runs out, the middleware returns 429 before it runs `read_order`.

The handler gets the client through `State<Client>`. If you call `check` again in the handler, you count the same request twice.

In **Actix Web**, apply `.wrap(RateLimit::new(orders_limit.clone()))` to the resource. Share the client through `web::Data`. [Actix Web integration](docs/inbound.md#actix-web)

### 4. Run the operation from the handler

```rust
let path = format!("/orders/{id}");
let call = Call::new("read_order", &path);
let deadline = Instant::now() + Duration::from_secs(2);
let result = client.execute(call, deadline).await;
```

`execute` applies the quota for `read_order` before it sends the request. Check the HTTP status even if you get `Ok`. This policy does not apply to direct calls from a different HTTP client.

[Run the service and test both limits](docs/http-profiles.md#test-inbound-and-outbound-limits-together) · [Interpret a 429 response from the provider](docs/http-profiles.md#interpret-responses)

<details>
<summary>Check a quota without a server or middleware</summary>

Enable `inbound` to check the quota directly with `check`. In this example, the first request goes through immediately. The next request can go through 100 ms later.

```rust
use traffic_guard::{Config, Guard, InboundPolicy, Quota};
use traffic_guard::inbound::Decision;

fn main() -> Result<(), traffic_guard::ConfigError> {
    let config = Config::builder()
        .inbound(InboundPolicy::new("orders").quota(Quota::local_per_second(10)))
        .build()?;
    let guard = Guard::local(config)?;
    let orders = guard.policy("orders")?;

    assert_eq!(orders.check(None), Decision::Allow);
    guard.close();
    Ok(())
}
```

Create the `guard` when the application starts. Share `orders` across routes that use the same quota. If you create a `guard` for each request, each request starts with the full quota.

</details>

## Use cases

| I want to… | Where to start |
|---|---|
| Limit requests to a route and keep the health check available | [Axum and Actix Web](docs/inbound.md) |
| Give each user a separate quota | [Local and distributed identities](docs/distributed-identities.md) |
| Stay within a provider’s quota and handle a 429 response | [HTTPS client and retries](docs/http-profiles.md) |
| Share a limit across replicas | [Choose between a static window and Peer](docs/limits-and-guarantees.md) |
| Change limits, timeouts, or queue sizes | [Options, defaults, and TOML examples](docs/configuration.md) |
| Find the cause of a rejection or a delay | [Diagnostics, metrics, and traces](docs/operations.md) |

Before deployment, review the [production requirements](docs/production-readiness.md) and [security controls](docs/security-review.md). If the provider requires a strict limit, check the conditions for a static window. Peer can exceed the quota if replicas lose communication.

[API reference](https://docs.rs/traffic-guard) · [Changelog](CHANGELOG.md) · [Technical details](docs/architecture.md) · [MIT license](LICENSE) · [Third-party notices](docs/license-inventory.md)
