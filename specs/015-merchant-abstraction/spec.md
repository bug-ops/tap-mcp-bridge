# Spec 015 — `merchant` Subsystem: Merchant API Abstraction and TOML Configuration

**Status**: Documented (as-built; updated 2026-12-13 for the hardening batch, the merchant auth changes and OAuth2)
**Priority**: N/A (subsystem documentation, not a fix)
**Type**: Subsystem specification — documents existing behavior
**Owner**: N/A
**Discovered**: Authored during specs migration cycle, 2026-08-08, closing the
subsystem-coverage gap against `.claude/rules/continuous-improvement.md` §
Project Subsystems
**Source**: `tap-mcp-bridge/src/security/loopback.rs`,
`tap-mcp-bridge/src/merchant/{mod,traits,default,config,oauth2,endpoint,field_map,transform,subscription_config,subscription_traits}.rs`,
`tap-mcp-bridge/examples/merchants/*.toml`

> [!note]
> Describes existing, tested code — including the extensive input-validation
> surface added in response to prior findings (issues #150, #143).

## 1. Overview

### Problem Statement

Merchants expose different REST conventions — endpoint paths, field names,
pagination styles, auth schemes. The bridge cannot hardcode one merchant's
shape. The `merchant` module provides a trait-based abstraction
(`MerchantApi` + `EndpointResolver` + `FieldMapper` + optional
`RequestTransformer`/`ResponseTransformer`) so a merchant integration is
described as data (a TOML file), with
`DefaultMerchant` as the out-of-box implementation for standard-TAP-shaped
merchants.

### Goal

A merchant integrator can describe their API surface entirely in a TOML file
(base URL, endpoint templates, field-name mappings, pagination style, auth)
and have `DefaultMerchant::from_toml` (or `::from_file`) produce a working
`MerchantApi` implementation, validated against injection and SSRF-adjacent
attack patterns before use.

> [!important]
> The `mcp` tools use only `auth_config()` of a merchant. Custom endpoints, field
> mappings, transformers and pagination style are parsed and exposed by the
> trait, but no tool applies them, product tools included.

### Out of Scope

- The subscription-specific mirror types (`SubscriptionMerchantConfig`, etc.)
  are documented at the type level here but their business logic
  (proration, pricing) is covered in [[014-mcp-tool-surface]]
- Actual HTTP transport — that's [[016-transport-layer]]

## 2. Data Model

| Entity | Description | Key Attributes |
|--------|-------------|-----------------|
| `MerchantApi` (trait) | Central abstraction every merchant integration implements | associated types `ProductCatalog`, `Product`, `CartState`, `Order`, `PaymentResult`; methods `endpoint_resolver()`, `field_mapper()`, `auth_config() -> Option<MerchantAuth>` (default `None`), optional `request_transformer()`/`response_transformer()`, `to_standard_*` conversions |
| `EndpointResolver` (trait) | Maps logical operations to concrete paths | `products_endpoint`, `product_endpoint`, `cart_endpoint`, `add_to_cart_endpoint`, `update_cart_item_endpoint`, `remove_cart_item_endpoint`, `create_order_endpoint`, `order_endpoint`, `checkout_endpoint` |
| `FieldMapper` (trait) | Maps standard field names to merchant-specific ones | `map_request_field`, `map_response_field`, `has_custom_mappings` |
| `MerchantConfig` | Deserialized TOML root | `name, base_url, api_prefix, endpoints, field_mappings, auth: Option<AuthConfig>, pagination` |
| `AuthConfig` | Tagged enum for auth scheme | `ApiKey{header,env_var} \| Bearer{env_var} \| OAuth2ClientCredentials{token_url,client_id,client_secret_env,scope}` (TOML type `oauth2_client_credentials`; `scope` is optional) |
| `MerchantAuth` | Configured credentials bound to `base_url`; only the crate constructs it | resolved per request: a static secret is read from `env_var`, an OAuth2 token comes from the merchant's token cache (shared by clones of the merchant) |
| `PaginationStyle` | Tagged enum | `PageBased (default) \| OffsetBased \| CursorBased` |
| `DefaultMerchant` | Standard-TAP `MerchantApi` implementation | `config: MerchantConfig`, `endpoint_resolver: ConfigurableEndpointResolver`, `field_mapper: ConfigurableFieldMapper` |

## 3. Functional Requirements

| ID | Requirement | Priority |
|----|------------|----------|
| FR-1 | WHEN a `DefaultMerchant` is built from a caller's configuration (`with_config`, `from_toml`, `from_file`) THE SYSTEM SHALL call `MerchantConfig::validate()` and return `Result`; `new()`/`Default` use the built-in configuration, which a test shows to be valid | must |
| FR-2 | WHEN `base_url` is validated THE SYSTEM SHALL require HTTPS and SHALL reject loopback hosts (`localhost`, `127.0.0.0/8`, `::1`, IPv4-mapped IPv6 loopback), unspecified addresses (`0.0.0.0`, `::`), userinfo in the URL, and port `0`; WHEN `TAP_ALLOW_LOOPBACK=1` THE SYSTEM SHALL also accept `http` and `https` to `localhost` and `127.0.0.1`, the same hosts as for `merchant_url` | must |
| FR-3 | WHEN an endpoint template is validated THE SYSTEM SHALL reject templates containing `..`, `//`, not starting with `/`, or containing NUL/`?`/`#`/whitespace | must |
| FR-4 | WHEN a field-mapping name is validated THE SYSTEM SHALL reject empty names, prototype-pollution-shaped names (`__proto__`, `constructor`, `prototype`, `__defineGetter__`, case-insensitively), NUL bytes, and SQL-injection-shaped patterns (`'; drop`, `-- `, `/*`, `*/`) | must |
| FR-5 | WHEN an auth config env-var name is validated THE SYSTEM SHALL require it start with a letter or underscore and contain only alphanumerics/underscores thereafter; header names SHALL be restricted to the RFC 7230 token subset (alphanumeric, `-`, `_`); an env-var name starting with `TAP_` in any letter case SHALL be rejected, so that a config cannot send the bridge's own secrets to a merchant | must |
| FR-6 | WHEN a `MerchantApi` implementor's methods run THE SYSTEM SHALL convert between the merchant's native response shape and the standard wire types defined in [[014-mcp-tool-surface]] via `to_standard_*` methods | must |
| FR-7 | WHEN any tool request is made with a merchant that configures authentication THE SYSTEM SHALL attach the API key header, `Authorization: Bearer` value or `Authorization: Bearer` OAuth2 access token, marked sensitive | must |
| FR-8 | WHEN the secret variable (`env_var` or `client_secret_env`) is unset or empty, or a static credential is not a valid header value, THE SYSTEM SHALL fail the request instead of sending it without authentication | must |
| FR-9 | WHEN a config has `[auth]` THE SYSTEM SHALL require `base_url` and SHALL release the credentials only to a request URL with the same origin, checking the origin before the secret is read or a token is requested | must |
| FR-10 | WHEN an API key header name is `Signature`, `Signature-Input`, `Signature-Agent`, `Content-Digest`, `Content-Type`, `Content-Length`, `Host` or `Transfer-Encoding` (any case) THE SYSTEM SHALL reject the config, both at validation and at credential resolution | must |
| FR-11 | WHEN `DefaultSubscriptionMerchant::auth_config` is called THE SYSTEM SHALL delegate to the base merchant | must |
| FR-12 | WHEN a merchant response carries a currency THE SYSTEM SHALL parse it as `CurrencyCode` and reject a malformed value | must |
| FR-13 | WHEN an OAuth2 config is validated THE SYSTEM SHALL require `token_url` to satisfy FR-2 (including its loopback rule), `client_id` to be non-empty printable ASCII, `client_secret_env` to satisfy FR-5, and `scope`, if present, to be space-separated RFC 6749 scope tokens | must |
| FR-14 | WHEN a token is needed THE SYSTEM SHALL request it with the client-credentials grant (RFC 6749 section 4.4) and HTTP Basic client authentication, without following redirects, with the 30 s client timeout and the 4 MiB response limit, and SHALL accept only a 2xx bearer token response; `expires_in` may be a number or a digit string | must |
| FR-15 | WHEN callers need a token concurrently THE SYSTEM SHALL send one request and give all of them its token or failure; a token SHALL be cached only when `expires_in > 60` and replaced 60 s before expiry; a failure or uncacheable token SHALL NOT be kept; a cancelled fetch SHALL be taken over by a waiting caller | must |
| FR-16 | WHEN a merchant answers 401 to a request carrying an OAuth2 token THE SYSTEM SHALL drop that token, unless a newer one has replaced it, and SHALL NOT retry the request | must |
| FR-17 | WHEN no usable token can be obtained THE SYSTEM SHALL return `BridgeError::TokenEndpoint` with a `TokenFailure` (`Transport`, `Status(NonSuccessStatus)`, `Malformed`, `NotBearer`) that carries no response body and no secret | must |

## 4. Non-Functional Requirements

| ID | Category | Requirement |
|----|----------|-------------|
| NFR-1 | Security | Validation is exhaustive enough to have a dedicated "Regression tests for issue #150" block in `config.rs` covering unspecified-address, IPv4-mapped-loopback, userinfo, port-0, and path-traversal edge cases together |
| NFR-2 | Extensibility | A TOML file alone describes a merchant's credentials. Its endpoint, field and pagination settings take effect only for callers of the `MerchantApi` methods, not in the `mcp` tools |
| NFR-3 | Testability | `config.rs` alone carries roughly 50 inline tests; every other file in the module has its own `#[cfg(test)]` block |

## 5. Edge Cases and Error Handling

| Scenario | Expected Behavior |
|----------|--------------------|
| `base_url` points at `http://api.example.com` (no TLS) | Rejected by `validate_https_url` at load time — `MerchantConfigError` (loopback hosts under `TAP_ALLOW_LOOPBACK=1` excepted) |
| `base_url` resolves to `0.0.0.0` or `::` | Rejected by `host_is_disallowed` (unspecified-address check) |
| Endpoint template is `/cart/../admin` | Rejected — traversal pattern |
| Field mapping maps `"total"` → `"__proto__"` | Rejected — prototype-pollution pattern, case-insensitive |
| Auth env-var name is `"9_TOKEN"` (starts with digit) | Rejected — must start with letter or underscore |
| `[auth]` without `base_url`, or a request URL of another origin | `MerchantConfigError`; the secret is not read |
| `env_var = "TAP_SIGNING_KEY"` | Rejected at load; the variable is not read |
| The token endpoint fails, redirects or returns an unusable response | `BridgeError::TokenEndpoint`; the merchant request is not sent (FR-17) |
| The merchant answers 401 to a request with an OAuth2 token | The `MerchantStatus` error is returned and the token is dropped (FR-16) |
| A merchant's response omits a field the `FieldMapper` expects | Behavior is implementation-specific per `MerchantApi` impl; `DefaultMerchant`'s conversions are the reference behavior, not enforced generically by the trait |

## 6. Agent Boundaries

### Always (without asking)
- Run `MerchantConfig::validate()` (directly or via `from_toml`/`from_file`) before using any loaded config
- Keep new merchant TOML fixtures under `tap-mcp-bridge/examples/merchants/` in sync with schema changes (per `.claude/rules/branching.md`)

### Ask First
- Loosening any of the FR-2 through FR-5 validation rules — each corresponds to a specific historical finding (issue #150, #143)
- Adding a new `AuthConfig` variant or `PaginationStyle` variant — changes the TOML schema surface

### Never
- Skip `validate()` when loading merchant config from an untrusted or user-editable source
- Allow endpoint templates or field-mapping names sourced from config to be interpolated into requests without the FR-3/FR-4 checks

## 7. Open Questions

- `[NEEDS CLARIFICATION: is there a plan to support merchant config sources other than local TOML files (e.g. remote-fetched config), and if so, does the current validate()-on-load pattern need to move to validate-on-every-use?]`

Open gaps: OAuth2 client authentication is HTTP Basic only (no `client_secret_post`), and refresh tokens are not used.

## 8. See Also

- [[MOC-specs]] — all specifications
- [[004-id-fields-path-traversal]] — related path-traversal finding (in `mcp`, not `merchant`, but same defect class as FR-3)
- [[014-mcp-tool-surface]] — the standard wire types this module's `to_standard_*` conversions target
- `tap-mcp-bridge/examples/merchants/standard-tap.toml`, `acme-store.toml`, `shopify-style.toml` — reference configs
