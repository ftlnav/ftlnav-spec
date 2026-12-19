# Native Client Pairing v1

[简体中文](native-pairing-v1.zh-CN.md) · [Frame schema](../schemas/native-pairing-v1.json) · [Synthetic exchange](../fixtures/native-pairing-v1/frames.json)

**Frozen design · NOT IMPLEMENTED.** This proposal freezes the invitation, pairing and session messages and lifecycle. It adds no listener, API route, client, write operation or runtime dependency. Transport bindings, configuration payload encoding and platform integration require separate implementation and review. Never send these frames to the [Federation API](v1.md).

## What the user approves

The owner selects one Hub, one local account and a fixed set of authorized endpoints. The client displays the independently verified Hub name, HTTPS origin and instance ID, account and exact scope with readable labels and IDs. The owner compares these, the device key fingerprint and the six digits on both screens before approving that attempt through an authenticated local interface. The client explicitly accepts the same details before signing the final request. On disagreement, cancel and start again. A matching code alone grants nothing.

Pilot may eventually read only its device configuration and report application status. It cannot list accounts, manage other devices or grant access. [Local Admin v1](local-admin-v1.md) stays read-only. Any future Console issue, approve, cancel, reapprove or revoke operation requires a separately versioned, typed owner command. Do not forward the admin socket or interpret a device session as administrator consent.

## One invitation, three carriers

Use the exact same ASCII bytes, at most 2048 bytes, with no BOM, whitespace, padding or trailing newline.

```text
<origin>/pair#<base64url(JCS(invitation))>
```

1. Open as an OS-verified HTTPS app link for that origin, directly into the trusted app. No browser fallback, custom scheme, query, redirect or callback is allowed. For a non-default port, use only the protected file or trusted in-app scanner unless the OS verifies the app binding to that exact HTTPS origin including its port. Host-only verification is insufficient. If dispatch cannot be secured, use the file or local scanner.
2. Store those bytes in a new private `.ftlnav-pair` file. Use owner-only permissions, refuse links and replacement, and import via a protected OS file handle. File associations confer no trust.
3. Encode those bytes locally as QR byte data and scan inside the trusted app. Refuse truncation or an encoding that cannot fit. Do not send the link to a QR service.

Strictly decode and re-encode to confirm byte equality. Reject alternate spellings, multiple fragments, malformed base64url and duplicate JSON keys. A fragment still leaks through history, screenshots, handlers or analytics. Never log or send the link as a request target, referrer or process argument. Disable previews, sync, diagnostics and shared caches. Use `Cache-Control: no-store`, `Referrer-Policy: no-referrer` and no third-party resources. Delete temporary copies after use or cancellation. Treat exposure as compromise and cancel the invitation or revoke a completed device.

### Trust before disclosure

Obtain the origin, Hub UUID and Ed25519 verification key independently from an authenticated owner channel. Pin this tuple per Hub. Require exact agreement of link, invitation and pin **before any request**. Use HTTPS and a lowercase ASCII DNS name of at most 253 characters as in the schema. Omit the default port. A non-default port must be explicit decimal 1–65535 without leading zeros. Reject explicit :443, userinfo, a trailing dot, path or IP literal. Display and bind the full canonical origin including any non-default port in every identity check. Changing or dropping the port selects a different origin even if the hostname, certificate and Hub ID match. Verify the invitation signature and deadline locally. Validate the TLS certificate chain, validity and [service identity](https://www.rfc-editor.org/rfc/rfc9525.html) against that origin on every connection, with no redirects or trust bypass. Require independent owner verification again on key or identity change. Never install trust roots supplied by an invitation.

## Message rules

The [closed schema](../schemas/native-pairing-v1.json) defines the complete field lists. Require bounded UTF-8 JSON (64 KiB per frame), integer version 1, unique keys, lowercase UUIDv4 identifiers and integer Unix seconds in UTC. Reject unknown members, types, unsafe numbers, future versions and implausible clocks. Expiry is exclusive, without a grace period. Sort scope by `(pair_id, grant_id, endpoint_id)` in ASCII order with no duplicates. Each of the 1–64 entries must belong to the selected Hub, account and effective Grant. `scope_sha256` is lowercase SHA-256 hex over that canonical array. New Grants never expand it.

Use [JCS](https://www.rfc-editor.org/rfc/rfc8785.html) for canonical JSON bytes. Use pure [Ed25519](https://www.rfc-editor.org/rfc/rfc8032.html) with a vetted library, raw public keys and signatures in lowercase hex. Sign the ASCII prefix `ftlnav/native-pairing/v1/` followed directly by the canonical frame with only its outer `signature` removed. Keep nested signatures, type and version. Verify every signed frame and nested signature with its expected signer. Never accept a key chosen by the message as the Hub trust anchor.

| Frame | Signer | Required checks and effect |
| --- | --- | --- |
| `invitation` | Hub | Issue a random UUID and 32 CSPRNG secret bytes as lowercase hex. Default and maximum lifetime 600 s. Retain only SHA-256 of the canonical secret string and non-secret binding metadata. Compare digests in constant time. |
| `begin` | Device | Generate a fresh local key per Hub and enrollment. Submit the invitation in a private HTTPS body, new request UUID and public key. Check signature with that key, the stored tuple, secret, dates, account and current scope. |
| `challenge` | Hub | Bind Hub, invitation ID, account, exact scope, request UUID and device key. Generate a fresh 32-byte CSPRNG nonce and random six-digit comparison code. Expire at the earlier of invitation expiry and 120 s from claim. Both parties verify every binding and scope digest. |
| `finish` | Device | Sign the complete challenge with the claiming key. Verify that exact challenge, nonce, both deadlines, local approval and live authority inside the consumption transaction. |
| `paired` | Hub | Return the device identity and matching request ID. This receipt contains no session or configuration. |
| `session_request` → `session` | Device → Hub | Require fresh proof with the registered key and exact Hub/account/device. Return the request nonce, a fresh session ID, fixed scope and deadlines. The ID alone has no authority. |
| `read_config` → `revision` | Device → Hub | Require current session and device proof. Echo nonce and bind revision, scope digest, SHA-256 of exact protected payload bytes and offline cutoff. |
| `report` | Device | Accept only the current delivered revision and `applied` or `failed` for this device. Acknowledge without content. No URLs, traffic, diagnostics or control commands. |
| `error` | None | Bounded diagnostic over authenticated TLS. Never use an error to confer access or override signed state. |

## State and races

- **Issued → pending.** Atomically reserve the first valid claim. Identical signed bytes return the original challenge while live. A different attempt conflicts, including a different key with the same request ID. Limit attempts per origin, invitation and caller. An intercepted invitation can cause denial of service. Never transfer the reservation. Cancel and reissue.
- **Pending → approved → consumed.** Bind approval to the exact signed challenge. Under a single durable transaction recheck state, approval and authority, consume exactly once, record a request digest and create one device and receipt. Concurrent identical finishes or a lost reply may recover only that receipt before both deadlines while still authorized. Reject changed finishes and new begins. Never mint a second identity or return session material on retry.
- **Issued, pending or approved → cancelled or expired.** Whichever cancellation or consumption commits first wins. Challenge expiry also closes the invitation. No reopening or deadline extension. After consumption use device revocation. If the receipt cannot be recovered, the owner must resolve the recorded device before re-pairing.
- **Paired → blocked or revoked.** Recheck account, device, fixed scope, Grant and endpoint at every privileged transition. On loss, block publication and sessions immediately, require fresh approval for recovery and a new invitation for changed scope. Revocation is terminal. Keep tombstones, consumption records and replay fences across crashes. Deny service if state freshness or time is uncertain. Never restore an old authorization snapshot to recover access.

## Sessions, offline use and revocation

Each session request, read and report uses a fresh 32-byte CSPRNG nonce and signed deadline at most 60 s ahead. Atomically reject reused nonces per device, persisting them through their entire acceptance window. Match every response to the outstanding request, signer, device and session where applicable. Renew by fresh key proof, replacing the previous handle. On lost session response request a new handle. Limit sessions to 300 s and cap them by all authorization deadlines. Require explicit owner reapproval of the same identity, key and scope within 24 h of approval, without sliding renewal. Revoke previous sessions on reapproval. Keep the private key, which serves as the renewal credential, in protected platform storage, non-exportable where available. No separate refresh bearer. Fail closed if storage is unavailable. Lost key or reinstall requires revocation and fresh pairing.

Start `known_revision` at zero. Revisions start at one per device, increasing whenever payload or scope changes. Reject regression, conflicting bytes at equal revision, a future known revision, incorrect digest or a mismatched audience. Install a complete verified payload atomically. Offline use ends at the earliest of signed `valid_until`, session, account, reapproval, Grant and actual authorization lease deadlines. Stop opening connections on expiry, observed revocation or clock uncertainty. A disconnected client can miss revocation until that cutoff.

Use distinct Outpost-issued credentials per Hub, pair, Grant, endpoint and device authorization under [Federation v1](../docs/federation-v1.md). Publish only confirmed live generations. Revocation stops Hub reads and renewal immediately. Display data-plane revocation as pending until the Outpost confirms rejection of new connections. Already established streams are separate. Remove cached material on revocation. Two Hubs on the same machine require separate pins, accounts, keys, sessions, nonces, caches, credentials and deadlines. No shared account, global identity provider or automatic failover.

## Errors and migration

| Code | Safe response |
| --- | --- |
| `invalid_request`, `unsupported_version` | Stop. Validate format or upgrade explicitly. |
| `untrusted_hub`, `invalid_proof`, `forbidden` | Stop and verify identity and authority independently. |
| `expired`, `cancelled`, `revoked` | Discard the affected capability. Renew only an eligible expired session. Otherwise obtain fresh approval or pair again. |
| `approval_required`, `conflict`, `replay` | Inspect pending state locally. Never override another attempt or retry a consumed action as new. |
| `stale_revision`, `unavailable` | Keep only still-valid verified state. Reconcile with bounded backoff. Never reset revision floors. |

Collapse unauthenticated lookup failures to a generic denial. Never echo secrets or internal details. Standard HTTPS subscriptions remain reusable bearer capabilities. FlClash consumes standard subscriptions, not native invitations. Existing subscriptions continue independently. Enroll separately, verify native operation, then retire old access only by explicit owner action. Never convert a URL, share its credentials or silently fall back.

## Offline review

Run `python tests/native_pairing_v1.py` with Python 3.10+ and an existing Draft 2020-12 validator (`jsonschema` 4.18+). The [model](../tests/native_pairing_v1.py) checks frame closure, byte identity, races, replay, recovery and deadlines. It injects trust verdicts and synthetic acknowledgements. It does not test cryptography, physical QR transport, OS dispatch, database durability or network enforcement.

Before sharing evidence, check that every host ends in `.invalid`, every identifier and key is synthetic, signatures and invitation secrets are inert placeholders, and no real link, QR, session, proxy credential, refresh material, CA private key, private file or identifying screenshot appears. A real invitation must contain only the schema allowlist, never long-lived secrets.
