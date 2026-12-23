# Changelog

## 0.1.0

- Limit incoming requests with Axum and Actix Web middleware. Apply shared quotas or separate quotas for authenticated users.
- Limit concurrent HTTPS calls and the time each request can wait for a permit. Configure retries and circuit breakers for each provider.
- Share quotas across replicas with static windows or Peer allocation.
- Configure policies in Rust or TOML. Inspect quota decisions with metrics and optional tracing.
