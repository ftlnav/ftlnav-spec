# Data schemas

[federation-v1.json](federation-v1.json) maps each public request or response type to a standalone Draft 2020-12 JSON Schema. Cross-message identity, lifecycle, monotonicity, and scope checks are specified in the [contract](../docs/federation-v1.md).

Regenerate with `cargo run --locked --quiet --features schema --example schema`. The checked-in file reflects the Rust wire types at this revision.

[Local Admin v1](local-admin-v1.json) describes the closed local request, result and error frames. Run the Linux tests under [ops](../ops/) for fixture round trips.

[Local Admin v2](local-admin-v2.json) describes the closed v2 request and response envelopes, methods, actions and error codes.

[Native Client Pairing v1](native-pairing-v1.json) is a hand-authored Draft 2020-12 design schema. Its [message rules](../api/native-pairing-v1.md) also require cross-frame identity, proof and lifecycle checks. No runtime types are generated.
