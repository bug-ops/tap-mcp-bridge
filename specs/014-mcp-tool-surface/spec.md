# Spec 014 — `mcp` Subsystem: TAP Operations Exposed as Callable Tools

**Status**: Documented (as-built; updated 2026-12-13 for the hardening batch and the wire/transport changes the merchant auth changes, the merchant routing batch and #410)
**Priority**: N/A (subsystem documentation, not a fix)
**Type**: Subsystem specification — documents existing behavior
**Owner**: N/A
**Discovered**: Authored during specs migration cycle, 2026-08-08, closing the
subsystem-coverage gap against `.claude/rules/continuous-improvement.md` §
Project Subsystems
**Source**: `tap-mcp-bridge/src/mcp/{mod,tools,models,http,cart,orders,payment,products,ids,merchant_io}.rs`,
`tap-mcp-bridge/src/mcp/subscriptions/{mod,tools,models,lifecycle,pricing,proration}.rs`

> [!note]
> Describes existing, tested code. This is the largest subsystem by surface
> area — it is the library-side implementation consumed by the
> `tap-mcp-server` binary (see [[020-tap-mcp-server-binary]]) to expose MCP
> tools over stdio.

## 1. Overview

### Problem Statement

An AI agent needs a catalog of async, strongly-typed operations — browse,
cart, checkout, orders, payment, subscriptions — that internally handle TAP
signing, HTTP transport, and merchant-specific request/response shaping. The
`mcp` module is this catalog: every public `async fn` here takes a `&TapSigner`
plus a `Params` struct and returns a typed `Result`.

### Goal

Every commerce operation the bridge supports (legacy checkout/browse, catalog,
cart, orders, payment, subscription lifecycle) is reachable through one
consistent function-per-operation shape, parameterized by the merchant, sharing one crate-private executor
(`execute_tap_request`) so that TAP signing and HTTP request construction are
implemented exactly once.

### Out of Scope

- The MCP wire protocol / tool registration itself (JSON-RPC framing, stdio
  transport) — that's [[020-tap-mcp-server-binary]]
- Merchant configuration and its validation — that's [[015-merchant-abstraction]]
- Whether ACRO actually reaches the wire for body-bearing requests — already
  fully analyzed in [[011-process-payment-acro-wire-contract]]; this spec
  states the current behavior as fact without re-litigating it

## 2. Data Model

| Entity | Description | Key Attributes |
|--------|-------------|-----------------|
| `Product` / `ProductVariant` / `ProductCatalog` | Standard catalog wire format | merchant-agnostic; the tools parse merchant responses directly into this shape |
| `CartItem` / `CartState` | Standard cart wire format | same conversion pattern |
| `Order` / `OrderLineItem` / `OrderStatus` / `Address` | Standard order wire format | `OrderStatus` is an enum |
| `PaymentResult` / `PaymentStatus` | Standard payment result | `amount: Money` (JSON keeps separate `amount` and `currency`); `PaymentStatus` is an enum |
| `ConsumerContext` | Consumer location and device data sent in the ACRO | flattened into the parameters of calls that send an ACRO |
| `CurrencyCode` | Validated currency type | three ASCII letters in any case, normalized to uppercase |
| `Money` | Amount paired with its currency, private fields | used by `PaymentResult`, `calculate_credit`, `calculate_charge`; `UsageSummary` and `ProrationPreview` hold one `currency` and `Decimal` amounts, paired by their `money(amount)` method; cart, order and product amounts are not paired |
| `PaymentMethodParams` | Payment method supplied by the caller | card number, CVV, account number, routing number and wallet token are `secrecy::SecretString` |
| `PlanId` / `SubscriptionId` | Validated newtype IDs (1-64 ASCII alphanumerics, `-`, `_`) | every construction path, deserialization included, goes through `::new()` |
| `CartId` / `ProductId` / `VariantId` / `OrderId` / `ItemId` | `ResourceId<K>` phantom-tagged ids, same allowlist | checked by `new` and on deserialization; no `Default` or `From<&str>` |
| `Subscription<State>` | Typestate-pattern subscription; `State ∈ {Trial, Active, Paused, PastDue, Canceled, Expired}` | consuming transition methods return the next state type, making illegal transitions a compile error |
| `PricingModel` | Flat / Tiered / PerSeat / Usage / Hybrid pricing | `minimum_price() -> Result<Decimal>`; `SubscriptionPlan::minimum_price() -> Result<Money>` |

## 3. Functional Requirements

| ID | Requirement | Priority |
|----|------------|----------|
| FR-1 | WHEN any tool function in this module sends an HTTP request THE SYSTEM SHALL route it through the single executor in `mcp/http.rs` and its shared client rather than constructing requests ad hoc | must |
| FR-2 | WHEN a call has no operation payload of its own THE SYSTEM SHALL send the ACRO as the body; WHEN it has one THE SYSTEM SHALL send that payload and SHALL NOT generate an ACRO or ID token | must |
| FR-3 | WHEN a call embeds an APC (`process_payment`, `create_subscription` with a payment method, `update_payment_method`) THE SYSTEM SHALL sign the request with the APC nonce; WHEN a call sends an ACRO THE SYSTEM SHALL use one nonce for the ID token, ACRO and signature | must |
| FR-4 | WHEN a non-empty request path does not start with `/`, contains `//`, a `.` or `..` segment (in any `%2e` spelling or with trailing spaces), a backslash or an ASCII control character THE SYSTEM SHALL reject the call via `reject_path_traversal` before sending; a trailing `/` is allowed and query values are not restricted | must |
| FR-5 | WHEN an HTTP response with a 3xx status is received by the shared `reqwest::Client` (built via `create_http_client`) THE SYSTEM SHALL NOT follow it (`Policy::none()`) — the response is surfaced as-is to the caller | must |
| FR-6 | WHEN `validate_consumer_id` receives a consumer ID THE SYSTEM SHALL reject it unless non-empty, ≤64 characters, and composed only of alphanumerics, `-`, and `_` | must |
| FR-7 | WHEN `parse_merchant_url` receives a merchant URL THE SYSTEM SHALL require HTTPS, EXCEPT WHEN the `TAP_ALLOW_LOOPBACK` environment variable is set to `1`, in which case `http://localhost` and `http://127.0.0.1` are also accepted | must |
| FR-8 | WHEN a `Subscription<State>` transition method is called on a state that does not define that transition THE SYSTEM SHALL fail to compile (no runtime state-transition validation is needed for statically-known transitions) | must |
| FR-9 | WHEN a merchant answers with a non-success status THE SYSTEM SHALL return `BridgeError::MerchantStatus` (for a write answered with a 5xx, wrapped in `OutcomeUnknown`, FR-18) carrying the status and an excerpt of at most 512 bytes, with card numbers, CVV, SSN, JWT-shaped tokens and the echoed values of the request masked and control characters removed (the ACRO IP address, postal code and user agent, and every string and number of at least 4 characters in a sent JSON body, matched also when JSON-escaped, up to 4 levels), and SHALL label the excerpt as untrusted merchant output | must |
| FR-10 | WHEN a request carried merchant credentials THE SYSTEM SHALL NOT read or quote the error body | must |
| FR-11 | WHEN a response body exceeds 4 MiB THE SYSTEM SHALL fail with `BridgeError::ResponseTooLarge` | must |
| FR-12 | WHEN a non-GET request is answered 2xx with a response that cannot be read or parsed THE SYSTEM SHALL return the non-retryable `BridgeError::AcceptedResponseUnreadable` | must |
| FR-13 | WHEN `checkout_with_tap` or `browse_merchant` receives a 2xx THE SYSTEM SHALL report success without reading the body | must |
| FR-14 | WHEN a 2xx response to a read cannot be parsed THE SYSTEM SHALL report only the error kind and, when the parser has one, the position, never response values | must |
| FR-15 | WHEN a call is a GET that sends an ACRO THE SYSTEM SHALL retry transient failures, including a truncated or undecodable response body, behind a per-origin circuit breaker ([[017-reliability-patterns]]); no other call is retried | must |
| FR-16 | WHEN any of the 24 tool functions is called with `merchant: &M` (`M: MerchantApi`, and `M: SubscriptionMerchantApi` for the subscription tools) THE SYSTEM SHALL attach the credentials of `merchant.auth_config()`, if any, to every request it sends, only for a `merchant_url` with the origin of the merchant's `base_url` ([[015-merchant-abstraction]] FR-7, FR-9) | must |
| FR-17 | WHEN the executor builds a request THE SYSTEM SHALL append the path to the merchant base path, sign the resulting URL and send that same URL ([[016-transport-layer]] FR-10), rejecting a `merchant_url` with a query or fragment | must |
| FR-18 | WHEN a POST, PUT or DELETE sent to the merchant fails with an unknown effect, including a 3xx answer, THE SYSTEM SHALL return `BridgeError::OutcomeUnknown` with the `WriteMethod` and the underlying error, whose message it includes ([[016-transport-layer]] FR-12); a failure of credential resolution before sending is not reclassified | must |
| FR-19 | WHEN `get_products` pages a page-based merchant THE SYSTEM SHALL send `page` (default 1) and `per_page` (default 20) and read `per_page` from the response | must |
| FR-20 | WHEN a tool builds a request THE SYSTEM SHALL take the path from the merchant's `endpoint_resolver()` (`subscription_endpoints()` for subscription tools), append its own standard query, and rename query names and JSON body keys with the merchant's field mapper; WHEN a response is read THE SYSTEM SHALL rename its keys, deserialize the merchant type and convert it with `to_standard_*` (`report_usage` returns `UsageRecord` as parsed). With `DefaultMerchant::new()`, also wrapped in `DefaultSubscriptionMerchant::new`, paths and bodies are the standard TAP ones | must |
| FR-21 | WHEN `Money::checked_add` or `checked_sub` combines different currencies THE SYSTEM SHALL return `BridgeError::CurrencyMismatch`; an overflow, including in `minimum_price`, SHALL return `BridgeError::InvalidInput` | must |
| FR-22 | WHEN a `UsageSummary` or `ProrationPreview` is built or deserialized THE SYSTEM SHALL hold exactly one `currency` for all of its amounts, so mixed currencies cannot be represented; the JSON shape is unchanged | must |
| FR-23 | WHEN a `payment_method` value of the wrong shape is deserialized, including a positional array, THE SYSTEM SHALL fail with one fixed message that contains no part of the input | must |
| FR-24 | WHEN a cart, product, variant, order or item id is empty, longer than 64 bytes or holds anything but ASCII alphanumerics, `-` and `_` THE SYSTEM SHALL refuse it with `InvalidInput` naming the field and not the value; every plan and subscription id SHALL be checked the same way before anything is sent | must |
| FR-25 | WHEN `get_products` or `get_subscription_plans` pages a merchant THE SYSTEM SHALL follow `pagination()`: page-based sends the given `page`/`per_page`; offset-based sends `offset = (page-1)*per_page` and `limit`, refusing page 0 or overflow; cursor-based sends `limit` and refuses any page but 1; both refusals are `InvalidInput` before anything is sent. `get_subscription_plans` with neither `page` nor `per_page` sends no paging keys. For offset and cursor merchants a `page`/`per_page` missing from the response is taken from the request, else page 1 and the number of entries | must |
| FR-26 | WHEN a merchant's `subscription_settings()` has `supports_pause`, `supports_usage` or `supports_proration_preview` false THE SYSTEM SHALL refuse `pause_subscription`/`resume_subscription`, `report_usage`/`get_usage` or `preview_proration` respectively with `SubscriptionError` before sending | must |
| FR-27 | WHEN object keys are renamed THE SYSTEM SHALL rename at every depth, keep the key order, never rename string values, ACRO, ID token or signature, and copy the value of `metadata` verbatim. Two keys with one resulting name SHALL fail: `FieldMappingError` for a request before signing, `MerchantError` without values for a read, `AcceptedResponseUnreadable` for a write | must |
| FR-28 | WHEN a response that is mapped, paged for a non-page-based merchant, or answers a write under a custom mapping repeats a key in one object, at any depth, THE SYSTEM SHALL reject it | must |
| FR-29 | WHEN a resolver returns a path without a leading `/`, with `?`, `#` or a trailing space, or one that `reject_path_traversal` refuses THE SYSTEM SHALL return `InvalidInput` and send nothing | must |
| FR-30 | WHEN an `Address` is deserialized, from tool arguments or a merchant response, THE SYSTEM SHALL accept a JSON object only and refuse a positional array | must |
| FR-31 | WHEN a `PlanId` or `SubscriptionId` is deserialized, including from a merchant response, THE SYSTEM SHALL apply the FR-24 allowlist and fail without quoting the value | must |

## 4. Non-Functional Requirements

| ID | Category | Requirement |
|----|----------|-------------|
| NFR-1 | Security | `TAP_ALLOW_LOOPBACK=1` is a documented escape hatch for local testing; it must never be set in production merchant integrations. This is flagged in `.claude/rules/continuous-improvement.md` § Security Audit Depth as an item requiring continued scrutiny |
| NFR-2 | Consistency | All tool functions (`checkout_with_tap`, `browse_merchant`, `get_products`, `get_product`, `add_to_cart`, `get_cart`, `update_cart_item`, `remove_from_cart`, `create_order`, `get_order`, `process_payment`, `process_payment_rate_limited`, plus the subscription tools) follow the `async fn(&TapSigner, &M, Params) -> Result<T>` shape with `M: MerchantApi` |
| NFR-3 | Testability | Inline `#[cfg(test)]` modules exist per file across `mcp/` and `mcp/subscriptions/` |
| NFR-4 | Performance | One `reqwest::Client` is shared by all tools; HTTP/2 is negotiated by ALPN, without prior knowledge |

## 5. Edge Cases and Error Handling

| Scenario | Expected Behavior |
|----------|--------------------|
| Search/query parameter exceeds `MAX_SEARCH_PARAM_LENGTH` (256 chars) | Rejected by `validate_search_param` before the request is sent |
| Search parameter contains a NUL byte or non-graphic character | Rejected by `validate_search_param` |
| Base URL has a trailing slash and path starts with `/` | `request_url` joins them with exactly one `/` |
| Merchant responds with a non-2xx status | `BridgeError::MerchantStatus` (FR-9, FR-10); a 5xx on a retried GET is retried, a 5xx on a write is `OutcomeUnknown` (FR-18) |
| `process_payment` parameters | Carry no consumer context; no ACRO or ID token is generated ([[011-process-payment-acro-wire-contract]]) |
| `merchant_url` already ends with the merchant's `api_prefix` | The prefix appears twice; `merchant_url` must not repeat it. Nothing checks this |
| `get_cart` for a merchant whose `cart` template has `{id}` | `cart_id` is in the path and still in the query |

## 6. Agent Boundaries

### Always (without asking)
- Add new tool functions following the existing `async fn(&TapSigner, &M, Params) -> Result<T>` shape
- Route new HTTP calls through `execute_tap_request`, not a new ad hoc client

### Ask First
- Changing `TAP_ALLOW_LOOPBACK` semantics or default

### Never
- Bypass `reject_path_traversal` or `validate_consumer_id` for a new call site
- Re-enable HTTP redirect following on the shared client (`create_http_client`) — see [[005-redirects-leak-tap-headers]] and [[006-incomplete-redirect-fix]] for why this was disabled

## 7. Open Questions

No open gaps are tracked for this subsystem.

## 8. See Also

- [[MOC-specs]] — all specifications
- [[001-cart-id-silently-dropped]] — precedent bug in this subsystem (cart tools)
- [[003-rate-limit-not-per-consumer]] — `process_payment_rate_limited` behavior history
- [[004-id-fields-path-traversal]] — origin of `reject_path_traversal` (FR-4)
- [[005-redirects-leak-tap-headers]], [[006-incomplete-redirect-fix]] — origin of the no-redirect policy (FR-5)
- [[011-process-payment-acro-wire-contract]] — deep analysis of FR-2's ACRO transmission rule and its `process_payment` defect
- [[015-merchant-abstraction]] — the trait layer this module's tools convert to/from
- [[020-tap-mcp-server-binary]] — where these functions are registered as MCP tools
