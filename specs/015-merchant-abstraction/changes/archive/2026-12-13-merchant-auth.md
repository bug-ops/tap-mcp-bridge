# Delta: merchant auth and configuration (#350, #351, #352, #353, #356) (015-merchant-abstraction)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-13
**Branch**: `feat/350-merchant-auth`

## ADDED

### Edge case: reserved env var

| `env_var = "TAP_SIGNING_KEY"` | Rejected at load; the variable is not read |

## MODIFIED

### Status

**Old:**

````text
updated 2026-12-13 for the hardening batch
````

**New:**

````text
updated 2026-12-13 for the hardening batch and the merchant auth changes
````

### Source

**Old:**

````text
`tap-mcp-bridge/src/merchant/{
````

**New:**

````text
`tap-mcp-bridge/src/security/loopback.rs`,
`tap-mcp-bridge/src/merchant/{
````

### Problem statement

**Old:**

````text
expressed as data (a TOML file) rather than new Rust code, with
`DefaultMerchant`
````

**New:**

````text
described as data (a TOML file), with
`DefaultMerchant`
````

### Goal

**Old:**

````text
`MerchantApi` implementation, validated against injection and SSRF-adjacent
attack patterns before use.
````

**New:**

````text
`MerchantApi` implementation, validated against injection and SSRF-adjacent
attack patterns before use.

> [!important]
> The `mcp` tools use only `auth_config()` of a merchant. Custom endpoints, field
> mappings, transformers and pagination style are parsed and exposed by the
> trait, but no tool applies them, product tools included.
````

### FR-1

**Old:**

````text
| FR-1 | WHEN `DefaultMerchant::from_toml` or `::from_file` loads a config THE SYSTEM SHALL call `MerchantConfig::validate()` before returning a usable instance | must |
````

**New:**

````text
| FR-1 | WHEN a `DefaultMerchant` is built from a caller's configuration (`with_config`, `from_toml`, `from_file`) THE SYSTEM SHALL call `MerchantConfig::validate()` and return `Result`; `new()`/`Default` use the built-in configuration, which a test shows to be valid | must |
````

### FR-2

**Old:**

````text
| FR-2 | WHEN `base_url` is validated THE SYSTEM SHALL require HTTPS and SHALL reject loopback hosts (`localhost`, `127.0.0.0/8`, `::1`, IPv4-mapped IPv6 loopback), unspecified addresses (`0.0.0.0`, `::`), userinfo in the URL, and port `0` | must |
````

**New:**

````text
| FR-2 | WHEN `base_url` is validated THE SYSTEM SHALL require HTTPS and SHALL reject loopback hosts (`localhost`, `127.0.0.0/8`, `::1`, IPv4-mapped IPv6 loopback), unspecified addresses (`0.0.0.0`, `::`), userinfo in the URL, and port `0`; WHEN `TAP_ALLOW_LOOPBACK=1` THE SYSTEM SHALL also accept `http` and `https` to `localhost` and `127.0.0.1`, the same hosts as for `merchant_url` | must |
````

### FR-5

**Old:**

````text
header names SHALL be restricted to the RFC 7230 token subset (alphanumeric, `-`, `_`) | must |
````

**New:**

````text
header names SHALL be restricted to the RFC 7230 token subset (alphanumeric, `-`, `_`); an env-var name starting with `TAP_` in any letter case SHALL be rejected, so that a config cannot send the bridge's own secrets to a merchant | must |
````

### FR-7

**Old:**

````text
| FR-7 | WHEN a product request is made with a merchant that configures authentication (`get_products_with`, `get_product_with`) THE SYSTEM SHALL attach the API key header or `Authorization: Bearer` value, marked sensitive; no other request type attaches credentials | must |
````

**New:**

````text
| FR-7 | WHEN any tool request is made with a merchant that configures authentication THE SYSTEM SHALL attach the API key header or `Authorization: Bearer` value, marked sensitive | must |
````

### NFR-2

**Old:**

````text
| NFR-2 | Extensibility | Adding a new merchant integration requires only a new TOML file (and, for non-standard field/pagination conventions, no Rust code at all) — `DefaultMerchant` is intended to cover the majority case |
````

**New:**

````text
| NFR-2 | Extensibility | A TOML file alone describes a merchant's credentials. Its endpoint, field and pagination settings take effect only for callers of the `MerchantApi` methods, not in the `mcp` tools |
````

### Edge case: no TLS

**Old:**

````text
Rejected by `validate_https_url` at load time — `MerchantConfigError`
````

**New:**

````text
Rejected by `validate_https_url` at load time — `MerchantConfigError` (loopback hosts under `TAP_ALLOW_LOOPBACK=1` excepted)
````

### Open gaps

**Old:**

````text
Open gaps tracked as issues: authentication reaches only product requests and `tap-mcp-server` loads no merchant config (#350); example TOML files place `pagination` where it is ignored (#351); `DefaultMerchant::with_config` accepts configurations `from_toml` rejects (#352); OAuth2 client-credentials authentication is not available (#362).
````

**New:**

````text
Open gaps tracked as issues: OAuth2 client-credentials authentication is not available (#362).
````

## REMOVED

None.

## Deviations

None.
