# Federation v1

This contract governs the direct Outpost-to-Hub control plane. Each Hub administers its own users, logical devices, subscriptions, rules, and desired authorization. Each Outpost owns the selected engines, endpoints, credentials, and its final grant decisions. A client sends proxy traffic directly to the selected endpoint. Multiple Hubs can pair with an Outpost, with separate identities, grants, and credentials for every pair.

The [HTTP bindings](../api/v1.md), [JSON Schema bundle](../schemas/federation-v1.json), [examples](../fixtures/v1/), and [Rust wire types](../src/lib.rs) share this revision. JSON body member names are lowercase snake case. Version is the integer 1. ID fields are UUIDs; compare parsed UUIDs rather than string spelling. The comparison code is six decimal digits and conveys no authority. Revisions and generations start at 1. Acknowledged revision 0 means that no desired state has been processed. Timestamps are UTC Unix seconds. A lease or invitation expires at its stated instant.

## Identity and activation

1. A Hub administrator creates a single-use invitation. Its 32 CSPRNG bytes are hex-encoded as 64 lowercase ASCII characters, and the Hub stores only the SHA-256 of the decoded bytes. It expires 600 seconds after creation.
2. Before contacting the Hub, the Outpost persists the expected HTTPS origin and Hub ID, its attempt ID, and a fresh pair token. It sends the invitation and the lowercase hex SHA-256 of the decoded pair token with the attempt in `begin`. A valid first attempt reserves the invitation and creates a pending pair in one transaction. An exact repeat while pending returns the original pair. Changes to the attempt ID, digest, Outpost ID, claimed Hub ID, or capabilities are conflicts. Active or terminal pairs cannot be reopened via the invitation.
3. The Outpost administrator authorizes a local grant and scopes it to selected endpoints. The Outpost uses the pair token as a bearer for confirmation and status. The Hub administrator independently approves the recorded Outpost. `accepted` means both approvals are persisted and the final acknowledgement remains outstanding.
4. After persisting local approval, the Outpost sends `activate: true` in a sync. This is the final acknowledgement and is idempotent. The Hub persists `active` before returning the first desired snapshot. The Hub exposes eligible catalog entries only while the pair is active. `cancelled`, `expired`, and `revoked` are terminal. A suspended pair cannot accept active grants. The pair token can be rotated by revoking the old pair and creating a new pair.

```mermaid
stateDiagram-v2
    [*] --> pending: reserve invite
    pending --> accepted: local grant and Hub approval
    accepted --> active: final ACK
    pending --> expired
    pending --> cancelled
    accepted --> expired
    accepted --> cancelled
    active --> suspended
    suspended --> active: administrator resumes
    active --> revoked
    suspended --> revoked
```

## Synchronization and data plane

- The Outpost initiates all control traffic. It binds each pair to an expected HTTPS origin and Hub ID and validates the TLS trust chain and hostname on every request. A private CA requires explicit operator trust. Clients must disable redirection for authenticated requests. The Hub authorizes the path pair ID and bearer together, comparing fixed-size digests in constant time. There are no cross-pair credentials or remote system administration commands.
- An endpoint is an advertised address with one immutable protocol per stable endpoint ID. Hysteria2 uses UDP and VLESS+REALITY uses TCP. Bind addresses, server private keys and TLS materials stay local. The client parameters describe certificate/REALITY server name, plus the REALITY public key and short ID where needed. The TCP and UDP addresses may use the same port.
- `grant.allowed_endpoint_ids` is an allowlist. The Outpost is the sole grant writer. Each immutable grant revision covers pair ID, quota, endpoints, expiry and enabled state. The endpoint snapshot is the subset visible to the pair. Changing the endpoint snapshot increments its revision. A grant is effective only when enabled and unexpired; the local Outpost still validates every desired authorization against it.
- Each sync request sends a complete snapshot of its scoped grant, scoped endpoints, last applied results, and last processed revision. Endpoint and grant payloads must match their previous payload when a revision repeats. A lower revision or a mutation at the same revision is rejected. The Hub rejects commands outside the authenticated scope. Bounded arrays and bodies are required.
- Each sync response is a complete desired snapshot, scoped to the same Hub, Outpost, pair, grant and endpoint IDs. `desired_revision` strictly increases when the desired list changes, including lease renewals. `server_time` and the validity window may change for transport without changing the list. The default maximum authorization lease is 259200 seconds and can be shorter. Renew before expiry while online; an Outpost enforces locally the minimum of authorization and grant expiry. A retry of the same revision with exactly the same list is safe. Reject lower revisions, alternate payloads at the same revision, and lower generations. Maintain tombstones for terminal revocations while the pair remains able to synchronize.
- `valid_until` is the freshness cutoff for the sync response. An Outpost rejects a stale response even if its desired list contains future authorization expiries. This field cannot extend a cached authorization or replace local expiry computed from the grant, the authorization, and the configured lease limit.
- `authz_id` is an opaque, stable authorization ID scoped to one endpoint and pair. A credential is generated only at the Outpost. A same-generation renewal or repeat keeps the existing credential. An intentional rotation increments generation and removes the ability to authenticate with the old credential before reporting the new one applied. `revoked` is terminal for that authorization. Reissue under a new ID if needed. Suspension immediately stops issuance at the Hub and requires Outpost enforcement. Resuming a suspended authorization uses a new generation. Omitting a formerly active ID from a full snapshot removes its authorization locally.
- Apply out-of-range, contradictory or malformed state as an explicit rejection with no new access. Confirm `applied` only after the live engine configuration or auth callback has committed it. Only applied entries with matching endpoint, generation, and lease are publishable. Return a proxy credential only with `applied` and within its owning pair's sync. `existing_connections` records observed termination separately from new authentication.
- Bind reported application results to the acknowledged desired revision. An older or future acknowledgement cannot publish results or replace newer observations. Evidence for a shorter lease cannot extend Hub publication before the renewal revision has been acknowledged. The current allowlist and quota constrain active authorizations. A terminal result for a previously known authorization stays reportable when an endpoint is removed from the grant.
- A relationship revoke stops Hub publication immediately. The pair may poll terminal desired state until it sends `terminated: true` after actual local rejection. After acknowledged termination the Hub rejects the bearer. Immediate bearer disablement leaves remote data-plane revocation unconfirmed until a local revoke or expiry. Either side isolates that pair from all other grants. Until confirmed, display pending.
- A locally revoked Outpost pair sends `terminated: true` only after rejecting its former credentials. A Hub receiving this on an active, suspended, or revoked pair records terminal revocation, ignores grant, catalog, and authorization reports on that limited path, returns a revoked response with an empty desired list, and disables the bearer. `activate` and `terminated` cannot both be true.
- Default sync interval is 15 seconds. Retry with bounded jittered backoff, at most 60 seconds. Size and time limits apply. Failure preserves only still-valid, locally authorized state. Expiry runs without the network. Use persistent revisions, generations, and tombstones after restart. A restored database whose freshness cannot be verified must deny access and synchronize before reopening authorization. Reject implausible clock skew rather than extending expiry.

## REALITY client parameters

The first-flight VLESS+REALITY profile uses the upstream TCP transport and the Xray flow token **xtls-rprx-vision**. The Outpost applies that flow when registering a VLESS account. The Hub emits the same flow in Mihomo profiles. For the first-flight Xray v26.11.9 and Mihomo v1.19.35 pairing, the profile sets **support-x25519mlkem768** to true under **reality-opts**. Authenticated forwarding still requires the issued UUID, the endpoint's REALITY public parameters, and the validated TLS server name.

The flow and Mihomo capability are implied by the v1 VLESS+REALITY configuration for this pair of upstream versions. Pairing, grant and authorization JSON fields stay the same.

## Subscription and rules

A publication belongs to one logical device and only the required grants, endpoints, rule sets and policy. Store the random subscription token by digest. Rotation of the URL does not rotate proxy credentials. A retired URL immediately loses subscription and rule access. Cached configurations remain usable only while their underlying data-plane credentials are accepted. Pausing and permanent revocation stop distribution immediately; expose data-plane confirmation independently.

Return full Mihomo YAML with `mode: rule`, `allow-lan: false` by default and no implicit TUN configuration. Scope each rule provider URL to the same subscription token and origin. Only serve declared sets. A provider uses binary MRS with the specified behavior; provider cache paths are unique per Hub and subscription. There are five allowlisted sets:

| Set | Behavior |
| --- | --- |
| private-domain | domain |
| private-ip | ipcidr |
| cn-domain | domain |
| cn-ip | ipcidr |
| gfw-domain | domain |

First matching rule wins. Overrides are ordered REJECT, FORCE_DIRECT, then FORCE_PROXY or the selected proxy group, followed by private-domain and private-ip DIRECT. Reject conflicting duplicate matches. Supported override forms are DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD, IP-CIDR, and IP-CIDR6. A policy adds the following rules after overrides and the private sets:

| Policy | Additional rules in order | Final rule |
| --- | --- | --- |
| cn-whitelist-v1 | cn-domain DIRECT, cn-ip DIRECT | MATCH PROXY |
| gfw-blacklist-v1 | gfw-domain PROXY | MATCH DIRECT |
| default-proxy | | MATCH PROXY |
| default-direct | | MATCH DIRECT |

An IP rule may use `no-resolve` where appropriate to avoid performing DNS solely to evaluate that rule. Only authorized nodes may belong to a proxy group. A rule-source refresh is bounded, validated, and versioned. A failed refresh keeps the previous verified version. Keep third-party rule-data provenance and licensing distinct from the software.
