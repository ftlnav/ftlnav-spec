# Synthetic fixtures

The [v1 fixtures](v1/) exercise the same wire types consumed by both products. All IDs, domains and secret-shaped values are synthetic. The zero-valued invitation and repeated-digit digest demonstrate serialization only; never use them for authentication.

[Local Admin v1](local-admin-v1/) contains a request, a typed error and one read projection per product.

[Local Admin v2](local-admin-v2/) contains synthetic v2 capability, plan and error frames.

[Native Client Pairing v1](native-pairing-v1/frames.json) is an ordered synthetic exchange with a separate replay error. Its obsolete timestamps, reserved host, zero secret and invalid signatures cannot authenticate. Run `python tests/native_pairing_v1.py` as described in the [design](../api/native-pairing-v1.md#offline-review).
