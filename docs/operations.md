# Diagnostics and operations

| What you see | First check |
|---|---|
| Your API returns 429 | Check the route policy and whether other users share the quota. [Inbound decisions](inbound.md#what-the-client-receives) |
| The provider returns 429 | Check the quota that all replicas share and the [response headers](http-profiles.md#interpret-responses). |
| Wait times increase or the client rejects requests before transmission | Compare outstanding operations with network attempts. Check the [queue and deadlines](configuration.md#queue-capacity). |
| Memory use stays high after a peak | Compare several load and idle cycles. [What to measure](#measurements) |
| Connections take too long to open | Use [tracing](#outbound-traces) to separate DNS resolution time from network time. |
| Replicas are missing or identity checks return 503 | Compare the inventory with the [peer view](#incomplete-view-alert). If they differ, [suspend dynamic allocation](#roll-back-outbound-peer-operation). |

[Dashboard and alerts](#dashboard-and-rules-for-import) · [Shutdown and rotation](#rotation-rollback-and-shutdown) · [Channel protection](#confidentiality-for-identity-queries)

Export metrics with the application registry. Collect them outside the admission path. Calculate the differences between samples from the same process. If the process restarts, start a new measurement window.

## Measurements

To investigate increases in RAM use, compare RSS under the same traffic after each peak drains. Record body sizes, outstanding operations, network attempts, quota rejections, timeouts, and successful responses separately.

An operation keeps its slot during transmission and while it waits for a retry. Each attempt releases its network permit when it ends. Check the [queue capacity](configuration.md#queue-capacity) and the number of tasks the application creates before it calls the client. On Linux, compare `RssAnon` with live allocations and RSS after several load and idle cycles. The allocator can keep free pages for reuse.

The byte limit applies to each response body. The client allocates more space as data arrives. It separates header values from the network buffer. After the client delivers a response, the application controls its lifetime. Also limit result queues and copies that share the body. Responses can stay in memory even when `outstanding` is zero.

<details>
<summary>Export metrics with the application registry</summary>

Use the `traffic_guard_` prefix. Use labels only for direction, configured policy or destination aliases, and fixed categories. Outbound metrics apply to the engine for one destination. Do not duplicate them when you export groups. Counters record events since process startup. The `Latency` histograms have 12 independent buckets with inclusive upper bounds in microseconds in `UPPER_US` and an open final bucket. When you publish histograms in seconds, accumulate the counts. Divide the bounds by one million.

| Source | Series for the host |
|---|---|
| InboundHandle::metrics(alias) | inbound_decisions_total by result, inbound_check_seconds, inbound_keys_active, inbound_key_overflow_total, inbound_would_reject_total |
| Client::snapshot().metrics | operations_total, offered_total, confirmed_total, attempts_total at transport start, retries_total, responses_total, upstream_429_total, upstream_5xx_total, cancelled_total, failed_total, finished_after_close_total |
| Client durations | admission_seconds until confirmation, attempt_seconds for network time, backoff_seconds for completed waits, operation_seconds including cancellations |
| Client::snapshot() | outstanding, in_flight, wasted_identity_total and, per group, pause_seconds_remaining or required review, would_reject_total, retry balance in ten-thousandths |
| Guard::owner_metrics() | Local decisions, remote queries sent, exhaustion, unavailability, local and remote latency. Pending queries, resident keys, replay protection maps, frames, and drops due to budget limits |
| Control::metrics() and mode() | Expected and fresh peers, missing DNS confirmation (`dns_unconfirmed`), manual cutoff (`static_safe`), control bytes sent and received. Drops, invalid signatures, restarts, and time in degraded mode in seconds |

For inbound traffic, each policy check counts as one decision. A request can go through several policies. Measure 429 responses from the adapter to the client separately from those the outbound client receives from the provider.

</details>

## Outbound traces

The `tracing` Cargo feature includes `outbound`. The application installs its own subscriber. With an `EnvFilter`-compatible filter, enable only the library targets during measurement.

```sh
export RUST_LOG=traffic_guard::dns=debug,traffic_guard::outbound=debug
```

Each operation opens the `outbound_operation` span. Events include the configured alias `destination`, the `coalesced` option, the result `outcome`, and the duration `duration_us` in microseconds. Use the duration as a histogram sample. Do not use URLs, IP addresses, or request IDs as labels.

| Target and message | What you can measure |
|---|---|
| `traffic_guard::dns` · `dns_resolution` | `role=lookup` starts a system lookup. `role=waiter` shares a lookup in progress. Results are `ok`, `error`, and `cancelled`. |
| `traffic_guard::outbound` · `attempt` | Completed HTTP attempt, attempt number, and status if there was a response. |
| `traffic_guard::outbound` · `operation` | Total time including admission and retries. Count timeouts (`deadline`, `timeout`), connection failures, cancellations, and rejections. For `response`, also check the HTTP status. |

Compare two windows with the same volume, concurrency, and connection reuse. First use `coalesce_dns = false`, then `true`. Keep the same filter and sampling settings. For exact event counts, measure without sampling for a short period.

1. Divide the `lookup` event count by the transport starts from `Client::snapshot().metrics.transport_started` in the window. A reused connection can serve many operations without a DNS lookup. Resolver calls do not correspond one-to-one to DNS packets.
2. Compare CPU usage and thread counts at the peak and after draining. Measure p95 and p99 of `duration_us` for DNS waits and operations. Count failures for all requests, including those that waited.
3. Keep coalescing only if the savings justify the cost and the service meets its availability and latency targets.

Cancellation can end a wait while the system call continues. If the caller that started the lookup cancels, another participant can take its place. Compare with HTTP results before you attribute a timeout to DNS.

<details>
<summary>What to show on an operations dashboard</summary>

1. Plot total attempts per second across all senders against one copy each of the contract quota and effective ceiling. Mark changes to the view, ceiling, and deployment. Measure excess traffic at the server in rolling windows of 1 and 10 seconds.
2. Show remote 429 responses per attempt, 5xx errors, retries per initial attempt, and inbound rejections as separate series. If the denominator is zero, indicate that there is no sample.
3. Show p50, p95, and p99 for admission, network, operation, and RPC times. Compare active operations and network permits with their capacities. Monitor active keys, rejected registrations, maps, and pending queries.
4. Show degradation status and duration, fresh versus expected peers, restarts, UDP volume, and drops. Use deployment data to check version differences and capacity per sender.

</details>

## Alerts and response

- If `abnormal_usage` increases, suspend automatic retries for the operation. Check the credentials. Coordinate with the provider. `reported_violations` counts the reported items without exposing their values or creating labels.

- Evaluate `current.quota_alert(&baseline)` with samples five minutes apart. For at least 100 attempts and more than 1% of 429 responses, check the quota, origin, and signal profile. For low volumes, check absolute counts. Close the alert when a full window returns to normal.
- If the topology is unsafe, review is necessary, or control is lost, suspend activation. Check senders, credentials, and DNS. Do not clear quota debt. If degradation lasts more than 30 seconds, check the network and sessions before you resume dynamic allocation.
- If invalid signatures persist, check the rotation phases. If keys, bitmaps, or pending slots run out, keep the history. Check capacity. If an identity check is unavailable, the inbound adapter must return 503.
- Investigate a queue that stays full, a p99 near the deadline, or a circuit that opens repeatedly. Drain before you change capacity, strategy, or windows.

Keep URLs, idempotency keys, pseudonyms, bodies, and headers out of application traces. Although `Debug` omits the headers, the client gives their values to the application.

## Rotation, rollback, and shutdown

- **Adjust a quota during operation.** `InboundHandle::reload` accepts compatible local restrictions and keeps the balance. For outbound calls, `Client::restrict` can reduce the local quota or disable retries. Check the generation and counters after each change. Before you change the strategy, period, or identity, drain the active instances.

- **Rotate the transport key.** Distribute the second key. Before you use it to sign, make sure all senders accept it. Keep both keys during the transition. If invalid signatures increase, stop rotation. Check the versions. Keep the identity secret independent.
- **Drain.** Stop traffic to the instance. Stop creating work. For local inbound traffic, use `close()`. For outbound traffic, use `client.shutdown(grace).await`. If the process uses a distributed guard, call `guard.shutdown(grace).await` to close the control channels too. A result of `false` means that draining did not finish within the time limit.
- **Restore service.** Keep active pauses and quota debt. A full restart clears this state from memory. Before you resume traffic, check usage with the provider, protocol compatibility, and the senders’ view.

## Reconcile sends

The following equation must hold for each `Client::snapshot().metrics`.

```text
confirmed = transport_started + pending_dispatch + confirmed_not_sent
```

A confirmation consumes credit even if the send is canceled. After draining, make sure `pending_dispatch`, `outstanding`, and `in_flight` are zero. Compare transport starts with arrivals at the provider in the same window. If they differ, check transport errors, resends, and clocks. A request can have a remote effect even if the connection breaks.

## Dashboard and rules for import

Import [dashboard.json](../deploy/monitoring/dashboard.json) into Grafana with Prometheus as the data source. The [rules](../deploy/monitoring/alerts.yaml) are optional for the host. Before you deploy them, run these commands from the repository root.

```sh
promtool check rules deploy/monitoring/alerts.yaml
promtool test rules deploy/monitoring/test-alerts.yaml
```

Group by cluster and destination only when the destination has a single fleet budget. For multiple budgets, separate the scopes and their ceilings in the host instrumentation before you enable the dashboard. The dashboard uses the minimum of the ceiling copies. Do not add the copies together. Label histograms with `le` and the mode with `mode`. The excess traffic series at the receiver requires a fixed `window` of 1 s or 10 s. Measure this traffic directly at the server.

Supply application series for the configured ceiling and burst, network and admission capacity, queue rejections, and circuit openings. Also supply series for control tasks, configuration differences, and mode. Observe the environment to measure capacity per process and receiver times. The rules alone do not detect a missing exporter. Keep the monitoring system’s availability alarm. Adjust volume, saturation, and circuit opening thresholds to the usual service load. Check alert delivery.

## Roll back outbound Peer operation

1. Keep the guard. Stop admitting new work during the change. Run `client.disable_retries()?` on each client. In the snapshot, check the generation and `retries_enabled == false` for all groups. This operation is idempotent and keeps the budget. The client might already have sent a confirmed attempt.
2. Only after you verify the maximum number of senders, apply `guard.control.force_static(true)?` on each sender. Check degraded mode, the conservative ceiling, pauses, and permits in use. The change affects the entire control plane, including identity policies that lose their healthy view. UnsafeTopology keeps the block in effect.
3. Check total usage before you resume traffic. To resume dynamic allocation, apply `force_static(false)`. Wait for a stable view and stable rates. Retries stay disabled. To change that setting, prepare a new configuration. Drain the previous configuration. Keep restrictions until they expire.

For a canary deployment, use separate credentials or reserve part of the budget for each group. At each stage, observe one contract window and a representative period. Stop and roll back for duplicate effects, data exposure, unapproved overruns, or sustained deterioration in business results. Assign responsibility for rollback before deployment starts.

## Confidentiality for identity queries

Before you enable sensitive identity queries, the deployment pipeline must run the check against the authorized context. The pipeline must stop deployment on any nonzero exit code.

```bash
python3 -B scripts/identity_channel.py --context "$CONTEXT" --namespace "$NAMESPACE" --service-account "$SERVICE_ACCOUNT"
```

The platform must manage a ConfigMap named `kube-system/traffic-guard-identity-channel` with RBAC protection. Only the network administrator who verified encryption can publish it. The `assessment.json` key contains the UIDs for kube-system and the target namespace in `cluster_uid` and `namespace_uid`. It includes the ordered list `node_uids` and `protection` with the value `cni-encryption` or `approved-encrypted-transport`. It also includes the boolean values `udp_7947`, `same_node`, and `cross_node`. The interval in Unix seconds includes `verified_at` and excludes `expires_at`. Also check isolation between pods on the same node. If the network or set of nodes changes, renew the assessment.

The check verifies the platform assessment. Verify actual encryption separately. Block deployment if the assessment is missing or the application can change it. Also block deployment if protection excludes traffic within the same node.

Check the account that the pod uses. The verifier needs read access and permission to run [kubectl auth can-i](https://kubernetes.io/docs/reference/kubectl/generated/kubectl_auth/kubectl_auth_can-i/) as that account and its groups. It accepts only an explicit denial of permission to create, change, or delete the assessment in kube-system. An authorization error in the verifier blocks the check. Separately verify that the deployment uses the assessed account. Check indirect administrative permissions and actual encryption. Do not give these permissions to the application process.

## Incomplete view alert

Export `traffic_guard_peers_fresh` from `Control::metrics().peers_fresh` once per sender. The series must have the same scrape labels as `traffic_guard_mode` except for `mode`. Use a unique cluster alias for each fleet and environment. `TrafficGuardIncompleteHealthyView` compares the number of fresh peers plus the sender itself with the number of observed senders. A group that reports a healthy state with fewer members triggers the alert. Check the independent pod list. Stop sensitive admissions. Apply the mitigation in the rollback section. The monitor must see both partitions from outside. A missing series, duplicate or misaligned scrapes, and a deployment in transition can affect the count. The alert does not guarantee a limit or stop traffic.

[Configuration](configuration.md) · [Production requirements](production-readiness.md) · [Home](../README.md)
