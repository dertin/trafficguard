# Production requirements

Before you enable traffic, validate quota limits, security, and capacity under your application’s own load. Traffic Guard has no production certification.

## Select the quota guarantee

Dynamic allocation can exceed the contract limit during a DNS partition. Two groups of senders can use the same quota or independently authorize the same identity. [DNS confirmation](configuration.md#confirm-membership-with-dns) detects differences between the two views. If both views contain the same incomplete subset, the partition can go undetected.

For a strict admission limit, check the [static window](limits-and-guarantees.md) requirements. Also measure arrivals at the provider. They depend on the network and the receiver.

## Before you enable traffic

1. Count all senders that operate at the same time during startup, scaling, and draining. Check `max_senders`, the margin, and the total burst capacity.
2. Apply the [security controls](security-review.md). For sensitive identity queries, check the [channel protection](operations.md#confidentiality-for-identity-queries). Make sure the system blocks queries without that protection.
3. Validate the [retry contract](http-profiles.md#when-to-retry) for each operation. If the result of a write is unknown, reconcile it with the provider before you repeat the write.
4. Test sustained load, bursts, disconnections, and 429 and 503 responses. Measure throughput, time limits, memory, and outstanding operations after draining. Make sure pauses reach all senders.
5. Review the [dependencies](dependencies.md) of the deployed binary. Exclude `lab-observer` and test credentials.
6. Test [alerts and rollback](operations.md) with the error, latency, and resource usage thresholds for the service.

## When to stop

Suspend affected admissions if views differ, extra senders appear, or continuity is lost. Also suspend them if information is exposed, effects occur twice, or usage exceeds the quota. Before you resume traffic, check the status of operations in progress and the usage windows.
