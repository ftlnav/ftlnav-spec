# FTL Nav shared Linux operations

This library is used by Outpost and Hub. Its configuration is local to each deployment. Federation v1 schemas and transport stay in the parent crate.

## Local layout

- `$XDG_CONFIG_HOME/ftlnav/setup.toml` contains optional defaults for each product.
- `$XDG_CONFIG_HOME/ftlnav/profiles/<instance>.toml` contains instance overrides. The CLI can also select a profile file explicitly.
- `$XDG_STATE_HOME/ftlnav-{outpost,hub}/<instance>` keeps private state for one instance. The default instance name is `default`.
- `$XDG_CACHE_HOME/ftlnav/cores` caches verified Outpost core releases.
- Existing instance directories are discovered at their previous locations. When both old and new locations contain the same instance, select its state with `--data-dir`.

Unset XDG variables use `~/.config`, `~/.local/state` and `~/.cache`. Explicit CLI settings override profiles and setup defaults. Both files use TOML data tables under `[outpost.init]`, `[hub.init]`, `[outpost.cert]` and `[hub.cert]`. Provider variables refer to absolute, owner-only files. Relative XDG environment overrides fall back to standard paths.

## Certificate backend

Lego 5.8.1 is downloaded from its official Linux amd64 release and verified against a compiled SHA-256. DNS-01 monitors the authoritative name servers and the configured public resolvers. Cloudflare accepts a zone-scoped DNS edit token plus an optional separate zone read token. The backend uses its scoped challenge cleanup. The optional backend_archive setting points to the original Lego release archive for a restricted network. Its digest is still verified, and the checked executable is reused from the user cache. Other supported Lego DNS providers may read credential values through their documented `_FILE` bindings. For HTTP-01, provide a listener that can receive the CA's inbound public port 80 challenge. Network and firewall setup are operator managed.

For networks that can reach the authoritative name servers and public resolvers over TCP port 53 only, set `dns_tcp_only = true` in the instance's certificate profile. This uses Lego's TCP-only DNS transport for propagation checks and retains the setting for renewal. The default uses Lego's standard DNS transport.

For RFC2136 (`dnsupdate`), FTL Nav connects Lego’s authenticated loopback HTTP hook to a TCP DNS update adapter. It appends one challenge TXT value and deletes only that RDATA. Other TXT values may coexist. Use a direct challenge name without a CNAME. Configure `DNSUPDATE_NAMESERVER` and, outside loopback, `DNSUPDATE_TSIG_KEY` and `DNSUPDATE_TSIG_SECRET` as private files. Optional `DNSUPDATE_ZONES` limits the zone selection. TSIG defaults to HMAC-SHA256 and also supports SHA384 and SHA512. A private pending record precedes publication. If cleanup fails or issuance is interrupted, retry with the same server and challenge name so the adapter can remove the recorded value before a new order. Do not clear the RRset or discard the pending record.

Each instance stores a separate ACME directory for staging and production. Staging requires the staging CA trust bundle. External PEM import supports an operator-managed issuer and manual DNS-01. Issued and imported pairs are checked with OpenSSL for domain or IP SAN, trust, validity and matching keys. The validated certificate, key and renewal settings switch together. Older instances without an ownership marker can renew when the active pair matches the ACME client's stored certificate and key. If ownership cannot be verified, explicitly import or issue a certificate.

Importing a PEM pair makes the external issuer responsible for renewal. An existing FTL Nav timer skips renewal while the imported pair is active. After the external issuer renews the certificate, run `cert import` again to activate it. Run `cert issue` to return the instance to ACME management. The timer restarts the managed instance only when certificate material changes.

Official component references [Lego v5.8.1](https://github.com/go-acme/lego/releases/tag/v5.8.1), [Cloudflare DNS provider](https://go-acme.github.io/lego/dns/cloudflare/), [Hysteria2 v2.14.0](https://github.com/apernet/hysteria/releases/tag/app/v2.14.0), and [Xray v26.11.9](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9). Components are downloaded at runtime under their upstream licenses.
