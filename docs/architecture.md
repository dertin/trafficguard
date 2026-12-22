# Technical details

[Use the library](../README.md) · [UDP protocol](wire-v1.md) · [Dependencies and timers](dependencies.md)

## Why an unsent request can use a permit

The [client](../src/outbound/dispatch.rs) confirms quota use just before it passes the attempt to the transport. After that point, cancellation leaves the remote effect uncertain. An automatic refund could let the client use the same permit twice.

When you investigate a difference in traffic, distinguish between three measurements.

1. `confirmed` counts the credit used. It includes retries.
2. `transport_started` counts attempts for which the transport started to send a request. [How to reconcile the two counters](operations.md#reconcile-sends)
3. The provider measures arrivals. The network can group requests that the client sent at intervals.

A per-identity decision can also use quota if the owner’s response is lost. A local cancellation does not tell you what happened at the other end.

## Wait for quota

The client reserves one slot per operation until the operation ends. This includes the wait for a retry. Each attempt holds a network permit only while it sends the request and reads the response. This limits memory use for bodies and lets the client reuse the connection while other operations wait.

For a local quota, the adaptive queue checks whether the expected permits cover the operations already in the queue. With Peer, the first admission in `execute` for a `SafeRead` uses the rate assigned to the sender. This applies when retries are enabled and there is no remote identity.

```text
slots = max(1, floor(rate per second × available seconds × peer_queue_percent / 100))
```

With 500 ms available and 35%, 300 requests per second give 52 slots and 112.5 give 19. The caller’s deadline can reduce the available time. The fixed limits still apply. A rate reduction affects new admissions. Operations in progress keep their slots. Each retry requests credit again.

Occupied slots include writes and other operations in the group. A read that the client rejects for lack of capacity can contribute to the demand for [Peer allocation](../src/cluster/distribution.rs). For operations with remote identity checks, demand counts after authorization.

## Why the peer view matters

Members select the owner of an identity with the same calculation on the pseudonym and the available IDs. If two groups see different lists, they can select two owners for one identity. [DNS confirmation](configuration.md#confirm-membership-with-dns) detects differences between lookups, but both can omit the same members.

The owner uses its monotonic clock to count admissions in the interval `(t − window, t]`. The history stays intact if the UID, session, and address stay the same. Without verifiable history, a full window must pass after the view becomes stable. During this interval, the sender can return 503.

To check the HRW assignment, calculate SHA-256 over the versioned domain, the pseudonym, and the fingerprint of each UID. The highest value wins. The UID breaks ties. Synthetic vectors for the [input](fixtures/identity.bin), [pseudonym](fixtures/pseudonym.bin), and [winner](fixtures/winner.bin).

With twelve senders, uniformly distributed keys, and an origin independent of the owner, 11 of 12 decisions require a remote query. At 1 200 decisions per second, each query uses two 240-byte datagrams. This gives approximately 528 000 bytes per second, excluding headers and membership messages. One owner handles all the load from a dominant user.
