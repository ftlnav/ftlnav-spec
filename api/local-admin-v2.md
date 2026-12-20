# Local Admin API v2

This owner-only Linux Unix socket interface extends [Local Admin API v1](local-admin-v1.md) with structured read queries and two-phase (`plan` -> `commit`) typed writes for explicitly registered local Hub and Outpost instances. Local Admin v1 remains strictly read-only and byte-compatible. [Federation v1](v1.md), [Native Client Pairing v1](native-pairing-v1.md) and the legacy CLI protocol are unchanged.

## Transport and trust

- Same local Unix domain socket (`admin.sock`, mode `0600`) inside a private `0700` state directory owned by the same operating-system user.
- Every connection verifies kernel peer credentials (`SO_PEERCRED` effective UID match). No TCP or public HTTPS route exists.
- Request frame limit: 65,536 bytes (v1 remains 4,096 bytes). Response frame limit: 1,048,576 bytes.
- Duplicate JSON keys, unknown top-level fields, mixed v1/v2 envelopes (`operation` + `method`), and unknown methods or actions are rejected before business dispatch.
- Unknown API versions return `not_supported` and fail closed. Old v1-only instances never accept v2 writes.

## Request and response envelopes

Every v2 request uses `version: 2`, a bounded `request_id`, explicit `product` (`hub` or `outpost`), expected canonical `instance_id` UUID, a closed `method` name, and a typed `params` object:

```json
{
  "request_id": "req-0001",
  "version": 2,
  "product": "hub",
  "instance_id": "00000000-0000-4000-8000-000000000001",
  "method": "capabilities",
  "params": {}
}
```

Every v2 response includes `request_id`, `version: 2`, `instance_id`, `schema_version: 1`, authoritative state `revision`, UTC RFC 3339 `observed_at`, and either `result` or `error` (never both).

## Closed read methods

- Common: `capabilities`, `status`, `snapshot`, `health`, `diagnostics.summary`, `federation.pairs`, `federation.grants`, `endpoints.list`, `endpoints.get`, `certificates.status`, `lifecycle.status`, `operations.get`, `operations.list`.
- Hub: `users.list`, `users.get`, `devices.list`, `devices.get`, `subscriptions.list`, `subscriptions.get`, `routing.policy`, `routing.list`, `rules.catalog`, `rules.search`, `rules.explain`.
- Outpost: `cores.catalog`, `beacon.status`.

Calling a Hub-only method on Outpost or an Outpost-only method on Hub returns `not_supported`.

## Two-phase typed writes (`operations.plan` -> `operations.commit`)

1. `operations.plan` accepts `actor_id`, `session_id`, closed `action`, optional `resource_id`, optional `if_revision` / `if_digest`, `idempotency_key`, and typed `payload`. It validates arguments against live authoritative state without side effects and returns `plan_id`, `expected_revision`, `payload_digest`, `expires_at`, `confirmation_required`, `high_risk`, and structured `impact`.
2. `operations.commit` accepts `actor_id`, `session_id`, `plan_id`, `idempotency_key`, `expected_revision`, optional `expected_digest`, and `confirm: true`.
   - Replaying a previously committed `idempotency_key` by the same actor returns the persisted `OperationRecord` without executing a second mutation.
   - Any concurrent change (including CLI/TUI edits) changes the state `revision` or `digest`, causing commit to fail with `revision_conflict` without side effects.
   - Consumed or expired plans fail with `plan_consumed` or `plan_expired`.
3. `operations.delivery` consumes a short-lived in-memory secret produced by `subscription.onboard`, `subscription.create`, `subscription.rotate_url`, `subscription.export`, `federation.invite`, `subscription.delivery.reveal`, or `subscription.delivery.export`. Every delivery slot is bound to the originating `(actor_id, session_id)`, re-validates live subscription state (`active`, unexpired, enabled, matching `url_generation` and digest) before release, is deleted atomically on first read (or drift), and is never written to disk, snapshots, or audit journals.
4. Incremental `delivery.v1` capability (`capabilities.delivery`) advertises Hub subscription custody (`digest_only` / `managed`, vault readiness, and `supports_reveal` / `supports_import` / `supports_mode_change` / `supports_managed_export`). Legacy Hubs omit `delivery` so clients degrade cleanly.
   - `subscription.delivery.reveal` and `subscription.delivery.export` are non-mutating, confirmation-required, rate-limited privileged methods that issue short-lived (`<= 60s`) single-consume `dlv_*` tickets consumed via `operations.delivery` without changing business `revision`.

## Closed actions

- Hub: `user.create`, `user.rename`, `user.set_enabled`, `user.delete`, `device.create`, `device.rename`, `device.set_enabled`, `device.revoke`, `subscription.onboard`, `subscription.create`, `subscription.edit`, `subscription.transition`, `subscription.rotate_url`, `subscription.rotate_credentials`, `subscription.export`, `subscription.delivery.import`, `subscription.delivery.mode`, `routing.set_default`, `rules.refresh`, `rules.stage`, `rules.activate`, `rules.rollback`, `federation.invite`, `federation.invite_cancel`, `federation.approve`, `federation.revoke_pair`, `certificate.renew`, `certificate.schedule`, `backup.create`.
- Outpost: `federation.join`, `federation.grant_upsert`, `federation.revoke_pair`, `endpoint.edit`, `core.use`, `core.rollback`, `certificate.renew`, `certificate.schedule`, `beacon.reload`, `beacon.renew`, `beacon.schedule`, `backup.create`.

High-risk host operations (first-time `init`, private key / DNS secret import, destructive restore, unmanaged upgrades) are intentionally excluded and remain native CLI/TUI workflows.

## Error codes

`invalid_request`, `wrong_instance`, `forbidden`, `not_supported`, `not_found`, `validation_failed`, `revision_conflict`, `plan_expired`, `plan_consumed`, `plan_mismatch`, `rate_limited`, `too_large`, `timeout`, `unavailable`, `outcome_unknown`.
