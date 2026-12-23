# UDP control v1

One complete snapshot per peer per tick. All integers are unsigned and in network byte order. Offsets start at zero. The exact length is 144 + 64 × N + 32 bytes. The total is 1 to 16 records for inbound traffic, outbound traffic, and destinations. The 1200-byte maximum includes the signature. The protocol does not paginate or fragment records. Reject larger configurations. Use a buffer of at least 1201 bytes for reads.

| Offset | Bytes | Field |
|---|---|---|
| 0 | 4 | ASCII TGRD |
| 4 | 1 | Version 1 |
| 5 | 1 | Type 1, aggregate state |
| 6 | 2 | Total length |
| 8 | 4 | Key ID |
| 12 | 4 | Record count |
| 16 | 16 | Cluster ID |
| 32 | 16 | Protocol fingerprint |
| 48 | 16 | Fingerprint of the ordered membership view |
| 64 | 16 | Sender UID digest |
| 80 | 16 | Random session for each startup |
| 96 | 8 | Increasing sequence that starts at one |
| 104 | 8 | Unix time of transmission in ms |
| 112 | 16 | Destination IP address, with IPv4 mapped to IPv6 |
| 128 | 16 | Sender IP address in the same format |

Each record uses relative offsets. The ID is the first 16 bytes of SHA-256 of the direction byte followed by the UTF-8 alias. Check for collisions at construction. The other digests also use the first 16 bytes of SHA-256. The UID and cluster use their UTF-8 values. The protocol uses TGRD/1. The view concatenates triples in IP address order. Each triple contains the IP address, UID digest, and session, each 16 bytes long. The policy fingerprint is a separate calculation on the canonical policy configuration.

| Offset | Bytes | Field |
|---|---|---|
| 0 | 16 | Stable ID |
| 16 | 16 | Policy fingerprint |
| 32 | 1 | Inbound 1, outbound 2, or destination 3 |
| 33 | 1 | Suspension for review, zero or one |
| 34 | 2 | Reserved, set to zero |
| 36 | 4 | Demand in thousandths of an RPS |
| 40 | 4 | Remaining pause in ms, rounded up |
| 44 | 4 | Ceiling in thousandths of an RPS |
| 48 | 4 | Ceiling validity in ms, zero for no ceiling |
| 52 | 8 | Review generation |
| 60 | 4 | Reserved, set to zero |

Durations cannot exceed 86400000 ms. A destination reports neither demand nor a ceiling. Publish only your own signals. The receiver adds the durations to its local monotonic clock. Do not send client IDs, routes, tokens, headers, bodies, or partitions. Identity queries use a different channel.

The final tag is the HMAC-SHA-256 of all preceding bytes. The sender signs with the active key. During rotation, the receiver also accepts a second key with a different ID and an expiration time. Add the new key for verification before you make it active. Remove the old key at the end of the transition. Shared authentication does not encrypt data or prevent a compromised member from reporting false demand. If you need confidentiality, require CNI encryption. Do not reply to invalid messages. Check the session, freshness, source, and destination before you publish the sample.

The binary vectors in docs/fixtures use only the 32-byte test key with each byte set to 0x11. The valid vector has one outbound group. The invalid version has a valid signature to test schema validation.

## Discovery resources

Each Peer control plane uses one system resolver thread per configured DNS name. Confirmation uses two independent threads. The control plane reuses the threads across refreshes and supervisor task restarts. Each name permits one lookup in progress and at most one pending request.

The time limit for each lookup is the refresh interval. The resolver discards late responses and skips expired requests before resolution. When the control plane shuts down, a busy thread stops when the system call returns. Shutdown does not wait for that call.

## Partition risk

With a single DNS view and datagram loss, the published view becomes invalid when a peer expires. This also detects asymmetric loss. When a session changes, the receiver remembers up to 128 retired sessions for twice the clock tolerance. If that space runs out, the receiver rejects the replacement. A missing member does not authorize redistribution of its share. Emergency mode stops publication between peers. It keeps the R/M limit while the topology stays within the maximum. Keep discovery active to detect excess senders.

Two groups of senders with disjoint DNS views can each consume the full quota. If the receive or resolution task stops, the supervisor marks the control plane as degraded during recovery. A restart of all senders clears the pauses in memory. Before you resume sending, check the common view and the provider restrictions. See [limits and guarantees](limits-and-guarantees.md).

## Identities v1

The local HMAC input starts with ASCII TGID and byte 01. Each field has a one-byte tag and a u16 length in network byte order. Tags 1 to 6 represent the environment, cluster, direction (01 inbound or 02 outbound), policy, schema, and issuer. Normalized application values use tags 7 and 8. The identity HMAC-SHA-256 key is independent of the transport key. Do not send the canonical input. The owner has the highest SHA-256 value for ASCII TGHRW, byte 01, the 32-byte pseudonym, and the 16-byte canonical UID. The higher UID wins a tie.

The calculation of identity.bin, pseudonym.bin, and winner.bin used Python hashlib and hmac. The inputs were lab, orders, inbound, read, tenant_user, issuer, A, and 42. The test key is 0x37 repeated 32 times. The UIDs are the SHA-256 prefixes for pod-0 through pod-3. The files contain no real data.

## Decision channel v1

A separate 240-byte datagram uses the private identity port. HMAC-SHA-256 covers the first 208 bytes. All integers use network byte order. There is no retransmission. The ID includes the traffic direction. The response reuses the random ID, view, policy fingerprint, generation, mode, and pseudonym from the query. Only the selected owner can reply. A previous session never authorizes the request.

| Offset | Field |
|---|---|
| 0 | TGRI, version 01, type 02 query or 03 decision, mode 00 live or 01 observation. Result 00 query, 01 allow, 02 exhausted, or 03 unavailable |
| 8 | u32 key ID and 4 zero bytes |
| 16 | Cluster ID, 16 bytes |
| 32 | Source session and destination session, 16 bytes each |
| 64 | View fingerprint followed by the policy ID and policy fingerprint, 16 bytes each |
| 112 | Random 16-byte query ID |
| 128 | Sequence, UTC ms, key generation, remaining wait in ns, all u64 |
| 160 | 32-byte pseudonym |
| 192 | 16-byte destination IP address in the control protocol format |
| 208 | 32-byte HMAC |

Each flow between two sessions keeps 128 bits of history per type. Claim the bit before you check the counter. The receiver discards duplicate packets and packets older than the window without a reply. A lost or canceled request can use a permit. Let pending requests expire without a refund or a query to another owner. Send the pseudonym only over a protected private channel.

During construction from configuration, the identity generation field is an eight-byte tag for equality checks. It comes from the first eight bytes of the version fingerprint in network byte order. The full policy fingerprint also binds the version, schema, and proof of the secret. The announcement direction matches the direction in the policy ID. This generation is independent of transport key rotation. Do not mix senders that use different conventions. Before an incompatible change, drain the senders. Wait for the longest window.
