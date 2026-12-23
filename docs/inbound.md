# Protect an HTTP route

This example limits requests to `/orders/{id}` to ten per second. The limit does not apply to `/healthz`. In `Cargo.toml`, enable `axum` or `actix-web` for your server. Both options include `inbound`.

## One quota for all orders

Create the `orders` policy when the server starts. Then use `guard.policy("orders")` to pass the policy to the middleware.

```rust
use traffic_guard::{Config, Guard, InboundPolicy, Quota};

let config = Config::builder()
    .inbound(InboundPolicy::new("orders").quota(Quota::local_per_second(10)))
    .build()?;
let guard = Guard::local(config)?;
let orders_limit = guard.policy("orders")?;
```

## Where to install the middleware

Apply the middleware to the route or group of routes you want to protect. For a per-user limit, authenticate the user first. The middleware already checks the quota. A call to `check` in the handler would count the request twice.

### Axum

Register the routes you want to protect before `route_layer`. Then add routes that do not need a limit, such as `/healthz`. [Complete program](../examples/axum.rs)

```rust
use axum::{Router, routing::get};
use traffic_guard::inbound::axum::RateLimitLayer;

let app = Router::new()
    .route("/orders/{id}", get(async || "order"))
    .route_layer(RateLimitLayer::new(orders_limit))
    .route("/healthz", get(async || "ok"));
```

If the handler calls a provider, add `.with_state(client.clone())` to the router. Get the client with `State(client): State<Client>`. [Complete service with inbound and outbound limits](../examples/orders.rs)

### Actix Web

Create the policy **outside** `HttpServer::new`. Clone `orders_limit` so that all workers share the quota. If each worker had a quota of ten requests per second, four workers could accept up to forty. [Complete program](../examples/actix.rs)

```rust
use actix_web::{App, HttpServer, web};
use traffic_guard::inbound::actix::RateLimit;

let server = HttpServer::new(move || {
    App::new()
        .service(
            web::resource("/orders/{id}")
                .wrap(RateLimit::new(orders_limit.clone()))
                .route(web::get().to(async || "order")),
        )
        .route("/healthz", web::get().to(async || "ok"))
});
```

If the handler calls a provider, also enable `outbound`. [Create the client](http-profiles.md#create-the-client) before `HttpServer::new`. Make these three changes to the example above.

1. Before the factory, add `let provider = web::Data::new(client);`.
2. In the factory, register `App::new().app_data(provider.clone())`. Replace the fixed route response with `.route(web::get().to(read_order))`. Keep `wrap` on the resource.
3. In `read_order`, get `client: web::Data<Client>` and `id: web::Path<u64>`. Use `client.execute` with the [registered operation](http-profiles.md#get-an-order). All workers share the provider quota.

## What the client receives

| Decision | Result | What to do |
|---|---|---|
| `Allow` | The server runs the route handler | Process the request as usual. |
| `Reject` | `429` with `Retry-After` and `Cache-Control: no-store` | Wait at least the specified number of seconds before you request quota again. |
| `Unavailable` | `503` | Check the required identity, capacity, and peer availability. |

The middleware rejects the request before it reads the body. If you chain two policies, the first can use a permit even if the second rejects the request.

## Variations

- **Per user.** Authenticate the user first. Insert a trusted `Identity` into the request extensions. You can also use `extractor` with a registered alias. [Assign a quota to each identity](distributed-identities.md)
- **Exclude requests.** Use `exclude` if an exception such as `OPTIONS` depends on the request. For WebSocket, the limit applies to the opening handshake. Control messages separately.
- **Measure before activation.** With `InboundPolicy::observe_only()`, check `would_reject` to estimate the effect of the policy.
- **Publish the quota.** Enable `quota-headers`. Call `publish_ietf12` with an alias suitable for public use. Do not include user data or internal names.

[Test the server](../README.md#getting-started) · [Inbound options](configuration.md#inbound)
