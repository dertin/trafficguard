# Configuration

[Inbound](#inbound) · [Destinations](#destinations) · [Operations](#operations) · [Outbound quotas](#outbound-quotas) · [Wait times and memory](#queue-capacity) · [Peer](#peer) · [Identities](#distributed-identities) · [Features](#cargo-features)

If the limits are part of your application, use `Config::builder()` as in the [inbound](inbound.md) and [outbound](http-profiles.md) examples. If the limits vary by environment, also enable `config-toml`. Load the file when the service starts.

## Load a file

With `features = ["inbound", "config-toml"]`, save this example as `traffic.toml`. It permits a burst of up to ten requests and restores 100 permits per second.

```toml
[inbound.policies.orders_read]
mode = "local"
key = "policy"
requests = 100
seconds = 1
burst = 10
on_exhausted = "reject"
```

```rust
use traffic_guard::{Config, Guard};

let config = Config::from_toml_file("traffic.toml")?;
let guard = Guard::local(config)?;
let orders = guard.policy("orders_read")?;
```

If you already have the text, use `Config::from_toml_str`. The parser accepts up to 1 MiB of UTF-8 text. Unknown fields cause a load error. Policy, destination, group, and operation names can contain 1 to 64 ASCII letters, digits, `_`, or `-`.

| Complete file | Required features |
|---|---|
| [Local inbound quota](../examples/fixtures/inbound.toml) | `inbound`, `config-toml` |
| [Provider with a static window](../examples/fixtures/outbound.toml) | `outbound`, `config-toml` |
| [Shared inbound quota](../examples/fixtures/peer.toml) | `inbound`, `config-toml`, `cluster` |
| [Provider with Peer and retries](../examples/fixtures/distributed.toml) | `outbound`, `config-toml`, `cluster`, `quota-headers`, `retry`, `breaker` |

In the tables, **required** means that you must specify the value in TOML. The suffixes `_ms` and `_seconds` indicate milliseconds and seconds. For `_bps`, 100 means 1% and 1 000 means 10%.

## Inbound

Create one `[inbound.policies.name]` table per quota. Use `key = "policy"` to share the quota across all requests to the route.

| Field | Value and effect |
|---|---|
| `mode` | Required. Select one row from the next table. |
| `requests`, `seconds` | Both are required and must be positive. For example, 60 requests in 30 seconds. |
| `key` | Required. Use `policy` or an identity of type `tenant`, `tenant_user`, `client_id`, `user`, `api_key_id`, or `ip`. The application supplies the [verified identity](distributed-identities.md). |
| `on_exhausted` | Only `"reject"`. Required for `policy` and optional for per-identity quotas. |
| `max_keys` | For per-identity quotas only. Required. From 1 to 1 000 000 identities in memory. |
| `idle_ttl_seconds` | Only for per-identity quotas. Required and positive. Idle time before the system releases the key. For windows, specify at least the window duration. |

| `mode` | When to use it | Specific fields |
|---|---|---|
| `local` | One process, for the full route or per identity | `burst` is required and must be positive. It sets the maximum number of permits that can accumulate. |
| `static_window` | A fixed share per sender and identity | `max_senders` is required and must be positive. `headroom_bps` ranges from 0 to 9 999. The default is 0. |
| `peer` | Dynamic allocation of a `policy` quota | Requires [Peer](#peer). `fleet_burst` is required and must be at least `cluster.max_senders`. `headroom_bps` ranges from 0 to 9 999. The default is 0. |
| `keyed_owner` | Processes share one window per identity | Requires [distributed identities](#distributed-identities). |

In Rust, `Quota::local_per_second(10)` sets `burst` to 1. To admit up to ten requests at once, use `Quota::Local { requests: 10, period: Duration::from_secs(1), burst: 10 }`.

## Destinations

For outbound calls, specify **where** to send the request, **which operation** to run, and **which quota** it uses. In the [static example](../examples/fixtures/outbound.toml), the `read_order` operation uses the `a_global` group. That group points to the `service_a` destination.

Create `[outbound.destinations.name]`. Use one `Client` per destination. Share its clones. The configuration permits up to 8 destinations and a combined total of 16 outbound groups and inbound policies.

| Field | Initial value | What it controls |
|---|---|---|
| `origin` | Required | HTTPS origin such as `https://api.example`, without a port, path, or trailing slash. |
| `max_in_flight` | Required | Maximum number of simultaneous network attempts. Must be positive. |
| `connect_timeout_ms` | 250 | Time to connect. Must be positive and within the time limit for one attempt. |
| `attempt_timeout_ms` | 900 | Maximum time for one attempt. |
| `max_response_bytes` | 1 048 576 | Maximum number of bytes per response. Must be positive. |
| `breaker_failures`, `breaker_open_ms` | Disabled | With `breaker`, the number of failures that open the circuit and the time it stays open. Both must be positive. |
| `adaptive_queue` | `true` | Rejects work early if it is unlikely to get quota in time. |
| `peer_queue_percent` | 35 | From 1 to 100. Adjusts the [wait for Peer reads](#queue-capacity). |
| `coalesce_dns` | `false` | [Shares simultaneous DNS lookups](#outbound-dns-coalescing) for the provider. |
| `defer_peer_start` | `false` | With a Peer quota, waits for the first stability interval before it starts to send requests. |

If you change `connect_timeout_ms`, `attempt_timeout_ms`, or `max_response_bytes`, **set all three together**. To enable the circuit breaker, also include these three fields.

In the Rust API, `OutboundPolicy::private_root_der` lets you trust only a private certificate authority for this destination. Supply a DER certificate of up to 64 KiB. The server name and certificate chain must still be valid.

## Operations

Create `[outbound.operations.name]`. Use the name in `Call::new`. Names must be unique across destinations.

| Field | Value and effect |
|---|---|
| `scope` | Required. Name of the [quota group](#outbound-quotas). |
| `path_template` | Required. A path such as `/orders/{id}`. It starts with `/` and accepts ASCII letters, digits, `/`, `_`, `-`, and braces. Do not use `//` or `..`. |
| `method`, `max_attempts`, `retry_mode` | Required. For a single attempt, use `GET` or `POST` with `1` and `"never"`. For a repeatable read, use `GET` with `2` and `"safe_read"`. Enable `retry`. |
| `backoff_min_ms`, `backoff_max_ms` | Both required for `safe_read` only. Minimum and maximum delay between attempts. From 1 to 86 400 000, minimum ≤ maximum. |
| `identity_policy` | Optional. Name of the additional [per-identity quota](#distributed-identities). |

For HEAD, PUT, DELETE, PATCH, and contracts for repeatable writes, use `HttpOperation` and `OperationKind` in Rust. [When to retry](http-profiles.md#when-to-retry)

## Outbound quotas

Create `[outbound.scopes.name]`. All operations that specify this `scope` share the same quota. For a local outbound quota, use `shared_quota` with `Quota::Local` in Rust.

| Required field | What to specify |
|---|---|
| `destination` | Destination name. |
| `mode` | `"static_window"` for a known maximum number of senders or `"peer"` for dynamic allocation. [How to choose](limits-and-guarantees.md) |
| `windows` | List of positive limits such as `[{ requests = 1000, seconds = 1 }]`. Peer accepts only one window. |
| `headroom_bps` | Reserved margin, from 0 to 9 999. A value of 1 000 uses 90% of the quota. |

**Static window.** Set `max_senders` to the maximum number of processes that can run at the same time. Include processes that are starting or stopping. After you subtract the margin and round down, each window must leave 1 to 1 000 000 permits per sender. In `Client::new(config, Some(12))`, 12 is a verified maximum. It must be positive and cannot exceed `max_senders`.

**Peer.** Add the [cluster configuration](#peer) and the group fields below. Use the [complete example](../examples/fixtures/distributed.toml) as a template.

<details>
<summary>Additional required fields for an outbound Peer quota</summary>

| Field | What to specify |
|---|---|
| `fleet_burst` | Burst for the entire fleet. Must be at least `cluster.max_senders`. |
| `floor_bps` | Fraction of the rate to divide equally, from 1 to 10 000. Demand determines the allocation of the remaining rate. |
| `max_outstanding` | Maximum number of operations in the group, including those that wait and those on the network. Must be positive. |
| `max_total_ms`, `max_admission_wait_ms` | Positive time limit and the part available to wait for quota across all attempts. The wait can be zero and cannot exceed the total. |
| `max_request_bytes` | Maximum number of bytes per request. Must be positive. |
| `profile`, `feedback_mode` | `"ietf_12"` and `"enforce"`. Both require `quota-headers`. |
| `known_policies` | From 1 to 16 different provider policy names. |
| `max_feedback_seconds` | Positive time limit for restrictions from the provider. |
| `retry_budget_bps` | From 0 to 10 000. With 1 000, each set of ten confirmed first attempts adds one retry credit. |
| `retry_budget_capacity`, `retry_budget_initial` | Maximum credits and initial balance per sender and group. The initial balance cannot exceed the maximum. |

</details>

## Queue capacity

In Rust, `Client::with_limits` accepts `outbound::Limits`. If you use `Client::new`, you get the values below. If you also set group limits, the lower limit applies. The caller’s deadline can shorten the operation further.

| Rust field | Default | Purpose |
|---|---|---|
| `process`, `per_group` | 96 and 96 | Outstanding operations in the client and per group. Both must be positive. The second cannot exceed the first. |
| `request_bytes` | 256 KiB | Maximum size of each request. |
| `total_body_bytes` | 128 MiB | Combined budget for requests and responses. |
| `total`, `admission` | 2 s and 500 ms | Total time limit and cumulative admission wait. Both must be positive. The wait must fit within the time limit. |
| `provider` | `None` | Profile for `legacy-headers`. Select only one profile per client. |
| `progressive_recovery` | `false` | With `retry`, increases the pause for episodes of 429 responses without a specified wait time. |

**To limit memory use**, make sure that `process × (request_bytes + max_response_bytes)` fits in `total_body_bytes`. With the initial values, the result is 120 MiB. This calculation covers the bodies. The application and transport use additional memory.

**To prevent long waits**, keep `adaptive_queue = true`. A local quota can return `QuotaDeferred`. Peer reads with `safe_read`, retries enabled, and no remote identity can get `QueueFull`. For earlier rejection, decrease `peer_queue_percent`. To apply only the fixed limits, use `adaptive_queue = false`. [How to measure the effect](operations.md#measurements) · [How to calculate the number of slots](architecture.md#wait-for-quota)

## Outbound DNS coalescing

If many new connections to the same destination overload the resolver, try `coalesce_dns = true` or `.coalesce_dns(true)`. A slow or failed lookup affects all callers that share it. For persistent connections, unstable DNS, or very short deadlines, start with `false`.

Compare [lookups, errors, and latency with tracing](operations.md#outbound-traces) under the same load. Each call keeps its deadline. Calls share only a lookup in progress. The client does not store answers for future calls. Both coalescing and `tracing` use the system resolver through Tokio. If your application selects another resolver in Reqwest, check compatibility.

## Peer

Enable `cluster`. Load the text with `Config::from_toml_with_credentials`. Your application uses `Credentials::new` to resolve `key_file`. It supplies the sender’s unique ID, its IP address, and a shared key of at least 32 bytes. Use `Guard::start(config, key_id).await` to start the peers. [Inbound example](../examples/fixtures/peer.toml)

In `[cluster]`, all fields except `confirmation_dns_name` are required.

| Field | What to specify |
|---|---|
| `mode`, `cluster_id` | `"peer"` and an ID common to the senders in the group. |
| `dns_name`, `confirmation_dns_name` | An absolute DNS name with a trailing dot. You can specify a different second name to [confirm the view](#confirm-membership-with-dns). |
| `udp_port` | Control port from 1 to 65 535. |
| `min_expected`, `max_senders` | Minimum number of senders for normal operation and maximum number of simultaneous senders. 1 ≤ minimum ≤ maximum ≤ 32. |
| `tick_ms`, `peer_stale_ms`, `stable_ms` | Positive communication interval, time before a peer becomes stale, and duration of a stable view. `tick_ms < peer_stale_ms ≤ stable_ms`. |
| `dns_refresh_ms`, `dns_stale_ms` | Positive lookup interval and time until the DNS view expires. The second must be longer. |
| `max_clock_skew_ms` | Maximum permitted clock difference. Must be positive. |
| `key_file` | Reference to the transport key that the application resolves. Keep the secret out of the TOML file. |

### Confirm membership with DNS

On all senders, configure two names that use independent selectors to point to the same set of IP addresses. The [Kubernetes example](../examples/fixtures/peer-services.yaml) shows both services. If the results differ or one is missing, Peer limits traffic and inbound identity checks fail with 503. If the combined set exceeds `max_senders`, senders stop sending requests.

If both names omit the same senders, the answers match even when members are missing. Compare the answers with an independent inventory. [Stop dynamic allocation if they differ](operations.md#roll-back-outbound-peer-operation). In a fixed fleet of eight senders, `min_expected = 8` lets you detect a view of seven. For automatic scaling, select the actual minimum for operation.

## Distributed identities

Enable `keyed-cluster`. Use `Config::from_toml_with_secrets` to resolve the two keys separately. All fields in `[cluster.owner]` are required in TOML. The initial values below are for `OwnerConfig::new` in Rust.

| Field | What to specify |
|---|---|
| `identity_key_file`, `identity_key_version` | Reference and version of the identity secret. Use a different reference and key from those for transport. The key must contain at least 32 bytes. |
| `udp_port` | Port from 1 to 65 535, different from the control port. Rust uses 7947. |
| `timeout_ms` | Time limit for a query to the owner, from 1 to 60 000. Rust uses 15 ms. |
| `max_pending` | Pending queries, from 1 to 65 536. Rust uses 512. |

For inbound requests, use `mode = "keyed_owner"` and one key per identity. For outbound calls, create `[outbound.identity_policies.name]` with `mode = "keyed_owner"`. Set `key` to a value other than `"policy"`. Specify `requests`, `seconds`, and a positive `max_keys`. Set `idle_ttl_seconds` to at least the window duration. Use `identity_policy` to assign the policy to an operation. [Configure the identity](distributed-identities.md) · [Protect the channel](operations.md#confidentiality-for-identity-queries)

## Cargo features

In `features = […]`, select only the features you will use. For dependencies and timers, see the [technical details](dependencies.md).

| Feature | What it enables |
|---|---|
| `default` | No optional integrations. |
| `inbound` | Evaluation of inbound policies. |
| `axum`, `actix-web` | HTTP adapters. Each includes `inbound`. |
| `axum-ws`, `actix-ws` | `axum-ws` includes WebSocket support for Axum. `actix-ws` enables the Actix Web adapter. The application handles the messages. |
| `outbound` | HTTPS client with quotas and concurrency limits. |
| `retry`, `breaker` | Retries or a circuit breaker. Both include `outbound`. |
| `tracing` | Client and DNS events. Includes `outbound`. |
| `quota-headers` | Quota headers. Use with the selected adapter or client. |
| `legacy-headers` | Additional provider profiles. Includes `quota-headers` and `outbound`. |
| `config-toml` | Explicit loading of TOML configuration. |
| `cluster` | Peer coordination. Use with inbound or outbound traffic. |
| `keyed-cluster` | Distributed per-identity quota. Includes `cluster`. |
| `precise-timers` | Short waits for Peer quota on Linux. Includes `cluster` and `outbound`. |
| `lab-observer` | Test lab observations. Includes `keyed-cluster`. |

[Home](../README.md) · [Operations](operations.md) · [Limits and guarantees](limits-and-guarantees.md)
