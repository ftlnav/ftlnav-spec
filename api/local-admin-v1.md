# Local Admin API v1

This read-only interface is for the instance owner on Linux. It has no HTTP route. [Federation v1](v1.md) and the existing local CLI command protocol are unchanged.

## Transport and trust

The service owns the data. The adapter connects to the existing `admin.sock` in a private instance directory and verifies the owner, mode, path components and kernel peer UID. Directory and socket modes are 0700 and 0600. The daemon checks the peer UID against its effective UID. A local owner already has the authority to run the CLI. The socket also accepts those unversioned CLI commands. Do not delegate access to the socket, forward browser messages, or expose a generic command endpoint. Construct only the request below from a local registry. Validate the product and expected instance UUID again on return.

Choose the state location using the [instance layout](../ops/README.md#local-layout). Resolve ambiguity only through an explicit operator selection. Reject untrusted links, unsafe ownership and path traversal. Never read a private configuration or database to populate the browser. Obtain the expected UUID from the operator's authenticated CLI status.

Send one UTF-8 JSON object and shut down the write half. Read one response through EOF. The request limit is 4096 bytes for v1, with an absolute transport limit of 1048576 bytes in either direction. The service limits input time to three seconds. Clients must bound connection, total read time, page count and retained data. Reject duplicate fields and unsupported operations. Versioned requests cannot invoke legacy commands.

See the [closed frame schema](../schemas/local-admin-v1.json), [typed definitions](../ops/src/local_admin.rs) and [synthetic examples](../fixtures/local-admin-v1/).

```json
{"operation":"local_snapshot","version":1,"product":"hub","instance_id":"00000000-0000-4000-8000-000000000001","offset":0,"limit":100}
```

Each array is independently sliced at the same zero-based offset with a limit of 1–100. Use the returned `next_offset` until null. Scalars describe each observation. A sequence of pages is not transactional. Start over on identity changes, conflicting rows or an incomplete page sequence. Never present a partial series as complete.

## Interpreting a result

The outer object contains only `result` or only `error`. Version 1 is the only supported version. The `capabilities` list identifies supported collections and singleton resources. An unsupported collection is empty and an unsupported singleton is null. A supported collection may legitimately be empty. Display unsupported resources as `not_supported`.

- `observed_at` and all other timestamps are UTC RFC 3339 seconds. The service reports a local observation. A client must mark retained observations stale on missed refresh, and show offline when the socket is unavailable. An older service that closes a valid request without a response has no confirmed v1 support. Display `not_supported` or an explicit incompatibility diagnostic and never retry with arbitrary CLI operations.
- `health` describes the local service. A valid snapshot alone proves neither public reachability nor authenticated traffic. Missing observations are unknown. Resources are the daemon PID, resident bytes and cumulative user plus system CPU ticks from Linux procfs. Missing counters are null.
- Hub returns users, logical devices, subscriptions and policy. Subscription `phase` preserves active, suspended, revoked or deleted. `expired` is true at or beyond the deadline. `expires_at:null` means no subscription deadline. The legacy CLI retains its original integer field. Revocation and deadline can both apply. `enabled` reports combined account and device permission. The count of non-retired bindings is independent of authorization lease validity and publication. No URL, token, digest or credential is included.
- Policy reports the default, active validated rules manifest source, number of rule files and local pointer modification time when available. Empty means no installed set. Unavailable means the active manifest could not be read or validated. A failed refresh can leave the last good set active. This observation does not assert a recent successful fetch.
- Hub endpoints are the authorized catalog. Outpost reports local endpoints, core process observations and target mode. Port and host are advertised coordinates. A core PID alone is not a readiness test. Beacon mode distinguishes managed, external and off. An external target is outside the service lifecycle.
- Certificate observations describe the configured public leaf validity window. Current, expired, not_yet_valid and unknown do not assert which generation a listener serves, chain trust or client authentication. No private path, key or certificate content is returned.
- Pairs expose peer identity, lifecycle, known revisions, last contact and revocation confirmation. A pending local pair can use the local reference before a remote ID exists. Null grant indicates no established grant. Its ceiling and authorized endpoint count do not indicate actual use. Acknowledgement and denial of new connections do not establish termination of existing streams.

## Errors

| Code | Meaning |
| --- | --- |
| invalid_request | Invalid field, operation, syntax or pagination |
| wrong_instance | Product or expected instance UUID mismatch |
| forbidden | Peer permission denied, which may also cause a connection failure |
| not_supported | Requested API version unavailable |
| too_large | Request or result exceeds the bound. Reduce the page size for large results |
| unavailable | A required value could not be represented or observed |

No paths or internal errors belong in a v1 error. Timeouts, malformed responses and disconnections must not be mapped to a successful empty result.
