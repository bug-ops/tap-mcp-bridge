# Delta: hardening batch (015-merchant-abstraction)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-13
**Branch**: `239-hardening-batch`

## ADDED

### FR-7 to FR-12 (#232, #244)

| FR-7 | WHEN a product request is made with a merchant that configures authentication (`get_products_with`, `get_product_with`) THE SYSTEM SHALL attach the API key header or `Authorization: Bearer` value, marked sensitive; no other request type attaches credentials | must |
| FR-8 | WHEN the secret variable is unset or empty, or its value is not a valid header value, THE SYSTEM SHALL fail the request instead of sending it without authentication | must |
| FR-9 | WHEN a config has `[auth]` THE SYSTEM SHALL require `base_url` and SHALL release the credentials only to a request URL with the same origin, checking the origin before the secret is read | must |
| FR-10 | WHEN an API key header name is `Signature`, `Signature-Input`, `Signature-Agent`, `Content-Digest`, `Content-Type`, `Content-Length`, `Host` or `Transfer-Encoding` (any case) THE SYSTEM SHALL reject the config, both at validation and at credential resolution | must |
| FR-11 | WHEN `DefaultSubscriptionMerchant::auth_config` is called THE SYSTEM SHALL delegate to the base merchant | must |
| FR-12 | WHEN a merchant response carries a currency THE SYSTEM SHALL parse it as `CurrencyCode` and reject a malformed value | must |

## MODIFIED

### Status

**Old:**

````text
**Status**: Documented (as-built)
````

**New:**

````text
**Status**: Documented (as-built; updated 2026-12-13 for the hardening batch)
````

### Data model: MerchantApi

**Old:**

````text
| `MerchantApi` (trait) | Central abstraction every merchant integration implements | associated types `ProductCatalog`, `Product`, `CartState`, `Order`, `PaymentResult`; methods `endpoint_resolver()`, `field_mapper()`, optional `request_transformer()`/`response_transformer()`, `to_standard_*` conversions |
````

**New:**

````text
| `MerchantApi` (trait) | Central abstraction every merchant integration implements | associated types `ProductCatalog`, `Product`, `CartState`, `Order`, `PaymentResult`; methods `endpoint_resolver()`, `field_mapper()`, `auth_config() -> Option<MerchantAuth>` (default `None`), optional `request_transformer()`/`response_transformer()`, `to_standard_*` conversions |
````

### Data model: AuthConfig, MerchantAuth

**Old:**

````text
| `AuthConfig` | Tagged enum for auth scheme | `ApiKey{header,env_var} \| Bearer{env_var} \| OAuth2{token_url,client_id_env,client_secret_env}` |
````

**New:**

````text
| `AuthConfig` | Tagged enum for auth scheme | `ApiKey{header,env_var} \| Bearer{env_var}` |
| `MerchantAuth` | Configured credentials bound to `base_url`; only the crate constructs it | resolved per request, secret read from `env_var` |
````

### FR-2

**Old:**

````text
| FR-2 | WHEN `base_url` or an OAuth2 `token_url` is validated THE SYSTEM SHALL require HTTPS and SHALL reject loopback hosts (`localhost`, `127.0.0.0/8`, `::1`, IPv4-mapped IPv6 loopback), unspecified addresses (`0.0.0.0`, `::`), userinfo in the URL, and port `0` | must |
````

**New:**

````text
| FR-2 | WHEN `base_url` is validated THE SYSTEM SHALL require HTTPS and SHALL reject loopback hosts (`localhost`, `127.0.0.0/8`, `::1`, IPv4-mapped IPv6 loopback), unspecified addresses (`0.0.0.0`, `::`), userinfo in the URL, and port `0` | must |
````

### Edge cases: auth

**Old:**

````text
| Auth env-var name is `"9_TOKEN"` (starts with digit) | Rejected — must start with letter or underscore |
````

**New:**

````text
| Auth env-var name is `"9_TOKEN"` (starts with digit) | Rejected — must start with letter or underscore |
| `[auth]` without `base_url`, or a request URL of another origin | `MerchantConfigError`; the secret is not read |
| A TOML file declares OAuth2 authentication | Rejected at load; OAuth2 is not supported (#362) |
````

### Open Questions

**Old:**

````text
- `[NEEDS CLARIFICATION: is there a plan to support merchant config sources other than local TOML files (e.g. remote-fetched config), and if so, does the current validate()-on-load pattern need to move to validate-on-every-use?]`
````

**New:**

````text
- `[NEEDS CLARIFICATION: is there a plan to support merchant config sources other than local TOML files (e.g. remote-fetched config), and if so, does the current validate()-on-load pattern need to move to validate-on-every-use?]`

Open gaps tracked as issues: authentication reaches only product requests and `tap-mcp-server` loads no merchant config (#350); example TOML files place `pagination` where it is ignored (#351); `DefaultMerchant::with_config` accepts configurations `from_toml` rejects (#352); OAuth2 client-credentials authentication is not available (#362).
````

## REMOVED

None.

## Deviations

- #232 is closed for library product requests only; the rest is #350.
- OAuth2 was removed from `AuthConfig` by user decision.
