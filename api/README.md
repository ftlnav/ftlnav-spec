# API specifications

[Federation HTTPS API v1](v1.md) documents the Hub's public bindings for Outpost and subscription clients.

[Local Admin API v1](local-admin-v1.md) defines the owner-only read operation over a Unix socket.

[Local Admin API v2](local-admin-v2.md) defines structured read queries and two-phase (`plan` -> `commit`) typed writes over the same owner-only Unix socket while preserving v1 read-only compatibility.

[Native Client Pairing v1](native-pairing-v1.md) ([简体中文](native-pairing-v1.zh-CN.md)) freezes the proposed device exchange. No runtime endpoints are implemented.
