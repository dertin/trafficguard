# Dependencies and Cargo profiles

The core and synchronous local admission use the standard library. The features you select in the [manifest](../Cargo.toml) enable optional dependencies. To check the actual dependency tree, run these commands from the project that uses Traffic Guard.

```sh
cargo tree --locked --edges normal
cargo tree --locked --edges features --invert traffic-guard
```

## Dependencies by function

The versions in the table match the repository lockfiles. The application can resolve different versions. Before you distribute a binary, review the artifact’s dependency tree and the [third-party notices](license-inventory.md).

| Packages | Declared license | Use |
|---|---|---|
| Tokio 1.54.2 | MIT | Permits, notifications, deadlines, DNS resolution, and UDP sockets |
| tracing 0.1.45 | MIT | Outbound spans and events for the application’s subscriber |
| reqwest 0.12.28 and bytes 1.12.2 | MIT OR Apache-2.0 and MIT | HTTP/2 client with TLS, connection reuse, and incremental response reads |
| backon 1.7.1 | Apache-2.0 | Delay and random jitter between attempts |
| failsafe 1.3.0 | MIT | Circuit breaker per destination |
| time 0.3.55 | MIT OR Apache-2.0 | HTTP dates and wait times |
| sfv 0.17.0 and serde_json 1.0.157 | MIT OR Apache-2.0 | Structured quota fields and JSON documents |
| serde 1.0.230 and toml 1.2.3+spec-1.1.0 | MIT OR Apache-2.0 | TOML configuration deserialization and validation |
| ring 0.17.14 | Apache-2.0 AND ISC | Datagram authentication, fingerprints, and random number generation |
| axum 0.8.9 and tower 0.5.3 | MIT | Integration with Axum and Tower |
| actix-web 4.24.2 and actix-ws 0.4.1 | MIT OR Apache-2.0 | Integration with Actix Web. Tests use the actix-ws package |
| h2 0.4.21, http-body 1.1.0, http-body-util 0.1.5 | MIT | Tests for transport and HTTP body streams |
| futures-core 0.3.34, rcgen 0.14.12, tokio-rustls 0.26.6 | MIT OR Apache-2.0 | Test TLS servers and temporary certificates |
| libfuzzer-sys 0.4.13 | (MIT OR Apache-2.0) AND NCSA | Tests with generated inputs |

## Quota timers

The `precise-timers` feature enables `outbound` and `cluster`. On Linux, it uses `tokio-osinterval` to wait for a monotonic clock event from Tokio. This can help when each sender has only one or two burst credits and inaccurate waits reduce effective capacity.

This applies only to the first request in a Peer quota queue for waits of up to 25 ms. The timer consumes one event. It releases the descriptor on wake-up, a policy change, or cancellation. The minimum period of 50 µs prevents an excessive frequency when very little time remains. Each short wait requires the system to create, register, arm, and close a descriptor. If creation, arming, or reading fails, the client uses the Tokio timer. In all cases, the client checks credit and the deadline again before confirmation. Other platforms keep the Tokio timer.

Before you enable this feature, compare throughput, CPU usage, and open descriptors under the usual service load.
