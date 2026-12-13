# Delta: hardening batch (014-mcp-tool-surface)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-13
**Branch**: `239-hardening-batch`

## ADDED

### Data model: ConsumerContext, CurrencyCode

| `ConsumerContext` | Consumer location and device data sent in the ACRO | flattened into the parameters of calls that send an ACRO |
| `CurrencyCode` | Validated currency type | three ASCII letters in any case, normalized to uppercase |

### FR-9 to FR-16

| FR-9 | WHEN a merchant answers with a non-success status THE SYSTEM SHALL return `BridgeError::MerchantStatus` carrying the status and an excerpt of at most 512 bytes, with card numbers, CVV, SSN, JWT-shaped tokens and the sent IP address, postal code and user agent masked and control characters removed, and SHALL label the excerpt as untrusted merchant output | must |
| FR-10 | WHEN a request carried merchant credentials THE SYSTEM SHALL NOT read or quote the error body | must |
| FR-11 | WHEN a response body exceeds 4 MiB THE SYSTEM SHALL fail with `BridgeError::ResponseTooLarge` | must |
| FR-12 | WHEN a non-GET request is answered 2xx with a response that cannot be read or parsed THE SYSTEM SHALL return the non-retryable `BridgeError::AcceptedResponseUnreadable` | must |
| FR-13 | WHEN `checkout_with_tap` or `browse_merchant` receives a 2xx THE SYSTEM SHALL report success without reading the body | must |
| FR-14 | WHEN a 2xx response to a read cannot be parsed THE SYSTEM SHALL report only the error kind and position, never response values | must |
| FR-15 | WHEN a call is a GET that sends an ACRO THE SYSTEM SHALL retry transient failures behind a per-origin circuit breaker ([[017-reliability-patterns]]); no other call is retried | must |
| FR-16 | WHEN `get_products_with` or `get_product_with` is used with a merchant that configures authentication THE SYSTEM SHALL attach the credentials as defined in [[015-merchant-abstraction]] | must |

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

### Goal

**Old:**

````text
Every commerce operation the bridge supports (legacy checkout/browse, catalog,
cart, orders, payment, subscription lifecycle) is reachable through one
consistent function-per-operation shape, sharing two executor primitives
(`execute_tap_request_with_acro`, `execute_tap_request_with_custom_nonce`) so
that TAP signing and HTTP request construction are implemented exactly once.
````

**New:**

````text
Every commerce operation the bridge supports (legacy checkout/browse, catalog,
cart, orders, payment, subscription lifecycle) is reachable through one
consistent function-per-operation shape, sharing one crate-private executor
(`execute_tap_request`) so that TAP signing and HTTP request construction are
implemented exactly once.
````

### FR-1

**Old:**

````text
| FR-1 | WHEN any tool function in this module sends an HTTP request THE SYSTEM SHALL route it through exactly one of the two executors in `http.rs` (`execute_tap_request_with_acro` or `execute_tap_request_with_custom_nonce`) rather than constructing requests ad hoc | must |
````

**New:**

````text
| FR-1 | WHEN any tool function in this module sends an HTTP request THE SYSTEM SHALL route it through the single executor in `mcp/http.rs` and its shared client rather than constructing requests ad hoc | must |
````

### FR-2

**Old:**

````text
| FR-2 | WHEN `execute_tap_request_with_acro` is called with `request_body = Some(_)` THE SYSTEM SHALL send `request_body` as the wire body and SHALL NOT transmit the generated ACRO object; WHEN called with `request_body = None` THE SYSTEM SHALL serialize the ACRO object itself as the entire wire body | must |
````

**New:**

````text
| FR-2 | WHEN a call has no operation payload of its own THE SYSTEM SHALL send the ACRO as the body; WHEN it has one THE SYSTEM SHALL send that payload and SHALL NOT generate an ACRO or ID token | must |
````

### FR-3

**Old:**

````text
| FR-3 | WHEN `payment::process_payment` executes THE SYSTEM SHALL use `execute_tap_request_with_custom_nonce` so that the APC nonce and the HTTP signature nonce are identical | must |
````

**New:**

````text
| FR-3 | WHEN a call embeds an APC (`process_payment`, `create_subscription` with a payment method, `update_payment_method`) THE SYSTEM SHALL sign the request with the APC nonce; WHEN a call sends an ACRO THE SYSTEM SHALL use one nonce for the ID token, ACRO and signature | must |
````

### NFR-2

**Old:**

````text
| NFR-2 | Consistency | All 12+ tool functions (`checkout_with_tap`, `browse_merchant`, `get_products`, `get_product`, `add_to_cart`, `get_cart`, `update_cart_item`, `remove_from_cart`, `create_order`, `get_order`, `process_payment`, `process_payment_rate_limited`, plus 11 subscription tools) follow the identical `async fn(&TapSigner, Params) -> Result<T>` shape |
````

**New:**

````text
| NFR-2 | Consistency | All tool functions (`checkout_with_tap`, `browse_merchant`, `get_products`, `get_product`, `add_to_cart`, `get_cart`, `update_cart_item`, `remove_from_cart`, `create_order`, `get_order`, `process_payment`, `process_payment_rate_limited`, plus the subscription tools) follow the `async fn(&TapSigner, Params) -> Result<T>` shape |
````

### NFR-4

**Old:**

````text
| NFR-4 | Duplication | `execute_tap_request_with_acro` and `execute_tap_request_with_custom_nonce` share substantial logic (nonce handling, ACRO generation, header construction); issue #240 tracks deduplicating them into a shared executor — this spec documents the current pre-deduplication state |
````

**New:**

````text
| NFR-4 | Performance | One `reqwest::Client` is shared by all tools; HTTP/2 is negotiated by ALPN, without prior knowledge |
````

### Edge case: non-2xx

**Old:**

````text
| Merchant responds with a non-2xx status | Surfaced as `BridgeError::MerchantError`, never silently retried inside this module (retry is a caller/`reliability` concern) |
````

**New:**

````text
| Merchant responds with a non-2xx status | `BridgeError::MerchantStatus` (FR-9, FR-10); a 5xx on a retried GET is retried |
````

### Edge case: process_payment context

**Old:**

````text
| `process_payment` receives ACRO-context fields (`country_code`, `zip`, etc.) | Per [[011-process-payment-acro-wire-contract]], these are currently signed into an ACRO that is generated but never transmitted for this call path — tracked as a known defect in that spec, not restated as correct behavior here |
````

**New:**

````text
| `process_payment` parameters | Carry no consumer context; no ACRO or ID token is generated ([[011-process-payment-acro-wire-contract]]) |
````

### Agent boundary: executor

**Old:**

````text
- Route new HTTP calls through the existing executors in `http.rs`, not a new ad hoc client
````

**New:**

````text
- Route new HTTP calls through `execute_tap_request`, not a new ad hoc client
````

### Open Questions

**Old:**

````text
- `[NEEDS CLARIFICATION: is issue #240's executor deduplication scheduled, and should it be coordinated with the FR-5 follow-up from spec 011 (extending the ACRO-discard fix to add_to_cart/update_cart_item/remove_from_cart/subscription mutations)?]`
````

**New:**

````text
Open gaps tracked as issues: merchant authentication reaches only product requests (#350); the request signature does not match the sent request for non-default ports, query strings and base paths (#349); the product catalog is read with `perPage` (#356); tools other than `process_payment` have no rate limit (#353); only the sent consumer context is masked in echoed request fields (#367); money amounts and currencies are not paired in a type (#363).
````

## REMOVED

### Ask First: executor deduplication (#240 done)

````text
- Deduplicating `execute_tap_request_with_acro` / `execute_tap_request_with_custom_nonce` (issue #240) — significant refactor touching every call site
````

## Deviations

None.
