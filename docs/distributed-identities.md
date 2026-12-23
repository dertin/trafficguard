# One quota per user

If each client can request ten orders per second, heavy use of a route by one client should not exhaust other clients’ quotas. First, authenticate the request. Then assign each client a stable identity that only your application can determine.

## One process

Enable `inbound` or one of the HTTP adapters. Register this policy in `Config::builder().inbound(policy)`.

```rust
use std::time::Duration;
use traffic_guard::{InboundPolicy, KeyLimits, Quota};

let policy = InboundPolicy::new("orders")
    .key_by("user", KeyLimits {
        max_keys: 50_000,
        idle: Duration::from_secs(60),
    })
    .quota(Quota::local_per_second(10));
```

The limit applies per user. The application stores up to 50 000 identities. Set the capacity for the number of different users you expect during the idle period. Monitor `keys_active` and `key_overflow`.

In [Axum and Actix Web](inbound.md), put `Identity` in the extensions before the quota check. To check the policy directly, use `orders.check(Some(identity))`. The name `"user"` describes the key. The application gets its value. Never use an arbitrary header as proof of identity.

## Multiple replicas

| Requirement | Mode | Effect |
|---|---|---|
| A separate limit for each process | `local` | With three replicas, one person could use up to three times the rate. |
| A fixed share of the limit in each process | `static_window` | One replica can use its full share while another is idle. |
| A shared quota for each person | `keyed_owner` | One member makes decisions for each identity. Some requests require a query to another member. |

### Share the quota

1. Enable `keyed-cluster`. Configure [Peer and the identity secret](configuration.md#distributed-identities). Check the [channel protection](operations.md#confidentiality-for-identity-queries).
2. In the example above, change the quota to `Quota::keyed_owner(10, Duration::from_secs(1))`. Keep `idle` at least as long as the window.
3. Use `IdentityKey::pseudonym` to calculate the pseudonym from the authenticated subject. Include the environment, cluster, direction, policy, issuer, and schema. Keep IDs, secrets, and pseudonyms out of logs and metrics.
4. Start the peers with `Guard::start`. For inbound requests, resolve the policy in `guard.inbound` at startup. Insert `Identity(pseudonym.into_bytes())` into the extensions. For direct decisions, use `check_async` with a deadline.
5. For outbound calls, register `OutboundPolicy::identity`. Bind the policy with `HttpOperation::identity_policy`. Supply the outbound pseudonym with `Call::with_identity`. Each attempt requires identity authorization and provider quota.

**How to interpret a rejection.** A 429 response confirms quota exhaustion. A 503 response can indicate a missing owner, a query timeout, or a history that is still under reconstruction. A lost response can consume quota. If views differ, suspend the affected queries.

To rotate the identity secret, separate the generations. Drain the previous generation. Wait for the longest window. [How members select the owner](architecture.md#why-the-peer-view-matters) · [Home](../README.md)
