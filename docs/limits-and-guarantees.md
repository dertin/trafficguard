# Limits and guarantees

Does your provider limit the entire service or each process separately? If three replicas use the same credential, tripling the limit can exhaust the provider quota.

- **Local** if each process has its own budget.
- **Static window** if you know the maximum number of senders and need a strict limit on admissions. Each sender uses its share even when others are idle.
- **Peer** if demand varies across replicas and you can accept an overrun during a partition. The allocation adapts to the load.

## Example with twelve senders and a contract for 1,000 requests per second

| Strategy | Result | Conditions |
|---|---|---|
| Local | Up to 12,000 sustained RPS if each process has 1,000 | Each process maintains its own balance and can have burst capacity |
| Peer | Target of 900 RPS with a 10% margin, approximately 75 per pod with uniform demand | Reallocation depends on the view, pauses, and convergence. The rate can exceed the limit |
| StaticWindow | 83 admissions per sender in each rolling second, up to 996 in total | Verified maximum of 12, no additional senders, no borrowing, full warm-up, and no history reset |

For a user quota of 10 per second, twelve local quotas can multiply usage. The distributed owner provides a shared decision if the view, generation, and secret agree and the history stays intact. A query that times out can consume quota without running the handler. See [identities](distributed-identities.md).

## Scope of the guarantee

The quota controls when the client authorizes a request. The network can group requests that the client sent separately. If the contract counts arrivals, also measure requests that reach the provider. [How to interpret the counters](architecture.md#why-an-unsent-request-can-use-a-permit)

During a partition, two groups of senders can spend the same budget and select different owners for one identity. A sender can report `Healthy` even when members are missing. Require a complete, verifiable view. If views differ, stop the deployment. For a strict limit on remote acceptance, apply consistent control at the provider’s edge.

Count all processes that can send requests during startup, scaling, and draining as senders. If two generations run in parallel, include both in the `max_senders` limit.

[Configure windows](configuration.md#outbound-quotas) · [Configure Peer](configuration.md#peer) · [Home](../README.md)
