# Security controls

## Inbound HTTP

- Authenticate the request before you extract the identity. Use extensions from trusted code. For a forwarded IP address, check who can set it and how the system discards values from the client.
- Check the middleware order, excluded routes, CORS requests, and protocol upgrades. If the adapter rejects a request, it returns the response before the request reaches the service.

## Outbound HTTPS

- Set the origin, methods, and path templates when you create the client. The transport validates TLS and disables redirects and proxies from the environment. If you configure a private root, check its source and validity.
- Limit body sizes and request times. The signer receives an immutable reference to the request. Protect the signer’s credentials. Check which operations permit [retries](http-profiles.md#when-to-retry).
- If the connection breaks after you send a write, check the effect at the provider before you repeat it.

## Coordination and identity

The [control protocol](wire-v1.md) checks the signature, session, source, destination, clock, and sequence. A compromised shared key affects the entire group. Restrict traffic between members. Follow the [rotation procedure](operations.md#rotation-rollback-and-shutdown).

The signature authenticates the datagrams and leaves their contents visible. Protect sensitive traffic between nodes and within each node. For [distributed identities](distributed-identities.md), check the [channel protection](operations.md#confidentiality-for-identity-queries). Keep identity and transport secrets separate. If the fleet loses its common view, suspend per-identity admissions.

## Observability and distribution

Use bounded aliases as labels. Keep bodies, headers, credentials, pseudonyms, and session IDs out of logs and traces. Also review the application’s exporters. Use `lab-observer` only for tests with synthetic data.

Check the origin and [dependency licenses](license-inventory.md) of the artifact you plan to distribute.
