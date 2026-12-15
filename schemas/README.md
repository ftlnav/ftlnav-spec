# Data schemas

[federation-v1.json](federation-v1.json) maps each public request or response type to a standalone Draft 2020-12 JSON Schema. Cross-message identity, lifecycle, monotonicity, and scope checks are specified in the [contract](../docs/federation-v1.md).

Regenerate with `cargo run --locked --quiet --features schema --example schema`. The checked-in file reflects the Rust wire types at this revision.
