# Delta: merchant routing, typed ids and hardening (#389, #395, #392, #393, #376-#378, #367, #380, #384, #385, #390) (014-mcp-tool-surface)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-14
**Branch**: `feat/389-merchant-endpoint-overrides`

## ADDED

### Edge case: paging and prefix

````text
| `merchant_url` already ends with the merchant's `api_prefix` | The prefix appears twice; `merchant_url` must not repeat it. Nothing checks this |
| `get_cart` for a merchant whose `cart` template has `{id}` | `cart_id` is in the path and still in the query |
````

## MODIFIED

### Status

**Old:**

````text
and the merchant auth changes)
````

**New:**

````text
the merchant auth changes and the merchant routing batch)
````

### Source

**Old:**

````text
`tap-mcp-bridge/src/mcp/{mod,tools,models,http,cart,orders,payment,products}.rs`,
````

**New:**

````text
`tap-mcp-bridge/src/mcp/{mod,tools,models,http,cart,orders,payment,products,ids,merchant_io}.rs`,
````

### Out of scope

**Old:**

````text
- Merchant-specific endpoint/field mapping — that's
````

**New:**

````text
- Merchant configuration and its validation — that's
````

### Data model: ids

**Old:**

````text
| `PlanId` / `SubscriptionId` | Validated newtype IDs (non-empty, ≤64 chars) | constructed only via `::new()` |
````

**New:**

````text
| `PlanId` / `SubscriptionId` | Validated newtype IDs (1-64 ASCII alphanumerics, `-`, `_`) | built with `::new()` at every tool entry; their derived `Deserialize` skips the check (#397) |
| `CartId` / `ProductId` / `VariantId` / `OrderId` / `ItemId` | `ResourceId<K>` phantom-tagged ids, same allowlist | checked by `new` and on deserialization; no `Default` or `From<&str>` |
````

### Data model: documents

**Old:**

````text
| `Money` | Amount paired with its currency, private fields | used by `PaymentResult`, proration previews and line items, usage summaries and metric charges, `calculate_credit`, `calculate_charge`; cart, order and product amounts are not paired |
````

**New:**

````text
| `Money` | Amount paired with its currency, private fields | used by `PaymentResult`, `calculate_credit`, `calculate_charge`; `UsageSummary` and `ProrationPreview` hold one `currency` and `Decimal` amounts, paired by their `money(amount)` method; cart, order and product amounts are not paired |
````

### FR-4

**Old:**

````text
| FR-4 | WHEN a request path contains a `.` or `..` segment (in any `%2e` spelling or with trailing spaces), a backslash or an ASCII control character THE SYSTEM SHALL reject the call via `reject_path_traversal` before sending; the query is not inspected | must |
````

**New:**

````text
| FR-4 | WHEN a non-empty request path does not start with `/`, contains `//`, a `.` or `..` segment (in any `%2e` spelling or with trailing spaces), a backslash or an ASCII control character THE SYSTEM SHALL reject the call via `reject_path_traversal` before sending; a trailing `/` is allowed and query values are not restricted | must |
````

### FR-9

**Old:**

````text
and the sent IP address, postal code and user agent masked and control characters removed,
````

**New:**

````text
and the echoed values of the request masked and control characters removed (the ACRO IP address, postal code and user agent, and every string of at least 4 characters in a sent JSON body, matched also when JSON-escaped, up to 4 levels),
````

### FR-14

**Old:**

````text
THE SYSTEM SHALL report only the error kind and position, never response values
````

**New:**

````text
THE SYSTEM SHALL report only the error kind and, when the parser has one, the position, never response values
````

### FR-15

**Old:**

````text
WHEN a call is a GET that sends an ACRO THE SYSTEM SHALL retry transient failures
````

**New:**

````text
WHEN a call is a GET that sends an ACRO THE SYSTEM SHALL retry transient failures, including a truncated or undecodable response body,
````

### FR-16

**Old:**

````text
| FR-16 | WHEN any of the 24 tool functions is called with `merchant: &M` (`M: MerchantApi`) THE SYSTEM SHALL attach the credentials of `merchant.auth_config()`, if any, to every request it sends, only for a `merchant_url` with the origin of the merchant's `base_url` ([[015-merchant-abstraction]] FR-7, FR-9) | must |
````

**New:**

````text
| FR-16 | WHEN any of the 24 tool functions is called with `merchant: &M` (`M: MerchantApi`, and `M: SubscriptionMerchantApi` for the subscription tools) THE SYSTEM SHALL attach the credentials of `merchant.auth_config()`, if any, to every request it sends, only for a `merchant_url` with the origin of the merchant's `base_url` ([[015-merchant-abstraction]] FR-7, FR-9) | must |
````

### FR-18

**Old:**

````text
WHEN a POST, PUT or DELETE sent to the merchant fails with an unknown effect
````

**New:**

````text
WHEN a POST, PUT or DELETE sent to the merchant fails with an unknown effect, including a 3xx answer,
````

### FR-19

**Old:**

````text
| FR-19 | WHEN `get_products` sends or reads the catalog page size THE SYSTEM SHALL use `per_page`, in the query and in the response | must |
````

**New:**

````text
| FR-19 | WHEN `get_products` pages a page-based merchant THE SYSTEM SHALL send `page` (default 1) and `per_page` (default 20) and read `per_page` from the response | must |
````

### FR-20

**Old:**

````text
| FR-20 | THE SYSTEM SHALL build every tool path from the standard TAP conventions; no tool applies the merchant's `endpoint_resolver()`, `field_mapper()`, transformers or `to_standard_*` conversions, so a merchant configuration contributes only credentials | must |
````

**New:**

````text
| FR-20 | WHEN a tool builds a request THE SYSTEM SHALL take the path from the merchant's `endpoint_resolver()` (`subscription_endpoints()` for subscription tools), append its own standard query, and rename query names and JSON body keys with the merchant's field mapper; WHEN a response is read THE SYSTEM SHALL rename its keys, deserialize the merchant type and convert it with `to_standard_*` (`report_usage` returns `UsageRecord` as parsed). With `DefaultMerchant::new()`, also wrapped in `DefaultSubscriptionMerchant::new`, paths and bodies are the standard TAP ones | must |
````

### FR-22

**Old:**

````text
| FR-22 | WHEN a proration preview or usage summary holding more than one currency is serialized THE SYSTEM SHALL fail; `MetricUsage` and `ProrationLineItem` have no serde implementation of their own | must |
````

**New:**

````text
| FR-22 | WHEN a `UsageSummary` or `ProrationPreview` is built or deserialized THE SYSTEM SHALL hold exactly one `currency` for all of its amounts, so mixed currencies cannot be represented; the JSON shape is unchanged | must |
````

### FR-23 and FR-24..FR-29

**Old:**

````text
| FR-23 | WHEN a `payment_method` value of the wrong shape is deserialized THE SYSTEM SHALL fail with one fixed message that contains no part of the input | must |
````

**New:**

````text
| FR-23 | WHEN a `payment_method` value of the wrong shape is deserialized, including a positional array, THE SYSTEM SHALL fail with one fixed message that contains no part of the input | must |
| FR-24 | WHEN a cart, product, variant, order or item id is empty, longer than 64 bytes or holds anything but ASCII alphanumerics, `-` and `_` THE SYSTEM SHALL refuse it with `InvalidInput` naming the field and not the value; every plan and subscription id SHALL be checked the same way before anything is sent | must |
| FR-25 | WHEN `get_products` or `get_subscription_plans` pages a merchant THE SYSTEM SHALL follow `pagination()`: page-based sends the given `page`/`per_page`; offset-based sends `offset = (page-1)*per_page` and `limit`, refusing page 0 or overflow; cursor-based sends `limit` and refuses any page but 1; both refusals are `InvalidInput` before anything is sent. `get_subscription_plans` with neither `page` nor `per_page` sends no paging keys. For offset and cursor merchants a `page`/`per_page` missing from the response is taken from the request, else page 1 and the number of entries | must |
| FR-26 | WHEN a merchant's `subscription_settings()` has `supports_pause`, `supports_usage` or `supports_proration_preview` false THE SYSTEM SHALL refuse `pause_subscription`/`resume_subscription`, `report_usage`/`get_usage` or `preview_proration` respectively with `SubscriptionError` before sending | must |
| FR-27 | WHEN object keys are renamed THE SYSTEM SHALL rename at every depth, keep the key order, never rename string values, ACRO, ID token or signature, and copy the value of `metadata` verbatim. Two keys with one resulting name SHALL fail: `FieldMappingError` for a request before signing, `MerchantError` without values for a read, `AcceptedResponseUnreadable` for a write | must |
| FR-28 | WHEN a response that is mapped, paged for a non-page-based merchant, or answers a write under a custom mapping repeats a key in one object, at any depth, THE SYSTEM SHALL reject it | must |
| FR-29 | WHEN a resolver returns a path without a leading `/`, with `?`, `#` or a trailing space, or one that `reject_path_traversal` refuses THE SYSTEM SHALL return `InvalidInput` and send nothing | must |
````

### Open questions

**Old:**

````text
Open gaps tracked as issues: only the sent consumer context is masked in echoed request fields (#367); a write answered with 3xx is reported as a rejection although its effect is unknown (#376); request spans and retry warnings record the consumer id and the full query (#378).
````

**New:**

````text
Open gaps tracked as issues: `PlanId`/`SubscriptionId` deserialization skips the id allowlist (#397); addresses are accepted as positional arrays (#398); tool spans record unvalidated client strings (#402).
````

## REMOVED

None.

## Deviations

None.
