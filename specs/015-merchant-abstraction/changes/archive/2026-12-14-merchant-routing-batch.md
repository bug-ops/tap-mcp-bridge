# Delta: merchant routing, typed ids and hardening (#389, #395, #392, #393, #376-#378, #367, #380, #384, #385, #390) (015-merchant-abstraction)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-14
**Branch**: `feat/389-merchant-endpoint-overrides`

## ADDED

### Data model: subscriptions

````text
| `SubscriptionMerchantApi` (trait) | `MerchantApi` plus subscription behavior; implementable outside the crate | `subscription_endpoints()`, `subscription_fields(SubscriptionDocument)`, `subscription_settings()`, `to_standard_*` |
| `SubscriptionMerchantConfig` | TOML: the `MerchantConfig` keys plus subscription tables | `subscription_endpoints` (`plans, plan, subscriptions, subscription, cancel, pause, resume, usage, usage_summary, payment_method, proration_preview`), `subscription_field_mappings.{plan,subscription,usage,proration}`, `subscription_settings` (`grace_period_days` 7, `max_payment_retries` 4, `supports_pause`/`supports_usage`/`supports_proration_preview` true) |
| `DefaultSubscriptionMerchant` | Standard `SubscriptionMerchantApi` | `new(DefaultMerchant)` keeps standard subscription paths under the base `api_prefix`; `with_config(SubscriptionMerchantConfig) -> Result` |
````

### FR-18..FR-20

````text
| FR-18 | WHEN `DefaultSubscriptionMerchant::with_config` is called THE SYSTEM SHALL validate the base config, subscription templates, tables and settings and return `MerchantConfigError` on a failure | must |
| FR-19 | WHEN a subscription document table is validated THE SYSTEM SHALL require every value to be a standard field of that document (`SubscriptionDocument::standard_fields`) and to occur once; keys are merchant names, values standard names | must |
| FR-20 | WHEN a subscription response is renamed THE SYSTEM SHALL apply the document table first and the base response table to the keys it does not name; requests use the base request table only | must |
````

### Edge case: repeated prefix

````text
| `api_prefix` is set and `merchant_url` already contains it | The prefix is sent twice; not checked |
| A request mapping gives two fields of one object the same name | The call fails ([[014-mcp-tool-surface]] FR-27) |
````

## MODIFIED

### Status

**Old:**

````text
the merchant auth changes and OAuth2)
````

**New:**

````text
the merchant auth changes, OAuth2 and the merchant routing batch)
````

### Source

**Old:**

````text
endpoint,field_map,transform,subscription_config,subscription_traits}.rs`,
````

**New:**

````text
endpoint,field_map,subscription_config,subscription_traits}.rs`,
````

### Problem statement

**Old:**

````text
(`MerchantApi` + `EndpointResolver` + `FieldMapper` + optional
`RequestTransformer`/`ResponseTransformer`) so
````

**New:**

````text
(`MerchantApi` + `EndpointResolver` + `FieldMapper`, and
`SubscriptionMerchantApi` for subscriptions) so
````

### Applied settings note

**Old:**

````text
> [!important]
> The `mcp` tools use only `auth_config()` of a merchant. Custom endpoints, field
> mappings, transformers and pagination style are parsed and exposed by the
> trait, but no tool applies them, product tools included.
````

**New:**

````text
> [!important]
> The `mcp` tools apply the merchant's endpoints, `api_prefix`, field mappings,
> pagination style, subscription settings and credentials
> ([[014-mcp-tool-surface]] FR-20, FR-25 to FR-29). `request_transformer`,
> `response_transformer` and `Operation` were removed.
````

### Out of scope

**Old:**

````text
are documented at the type level here but their business logic
````

**New:**

````text
are documented here but their business logic
````

### Data model: MerchantApi

**Old:**

````text
| `MerchantApi` (trait) | Central abstraction every merchant integration implements | associated types `ProductCatalog`, `Product`, `CartState`, `Order`, `PaymentResult`; methods `endpoint_resolver()`, `field_mapper()`, `auth_config() -> Option<MerchantAuth>` (default `None`), optional `request_transformer()`/`response_transformer()`, `to_standard_*` conversions |
````

**New:**

````text
| `MerchantApi` (trait) | Central abstraction every merchant integration implements | associated types `ProductCatalog`, `Product`, `CartState`, `Order`, `PaymentResult`; methods `endpoint_resolver()`, `field_mapper()`, `auth_config() -> Option<MerchantAuth>` (default `None`), `pagination()` (default `PageBased`), `to_standard_*` conversions |
````

### Data model: EndpointResolver

**Old:**

````text
| `EndpointResolver` (trait) | Maps logical operations to concrete paths | `products_endpoint`, `product_endpoint`, `cart_endpoint`, `add_to_cart_endpoint`, `update_cart_item_endpoint`, `remove_cart_item_endpoint`, `create_order_endpoint`, `order_endpoint`, `checkout_endpoint` |
````

**New:**

````text
| `EndpointResolver` (trait) | Maps logical operations to paths below the merchant URL, `api_prefix` included, without a query | takes typed ids; `products_endpoint`, `catalog_endpoint`, `product_endpoint`, `cart_endpoint`, `add_to_cart_endpoint`, `update_cart_item_endpoint`, `remove_cart_item_endpoint`, `create_order_endpoint`, `order_endpoint`, `checkout_endpoint` |
````

### FR-3

**Old:**

````text
| FR-3 | WHEN an endpoint template is validated THE SYSTEM SHALL reject templates containing `..`, `//`, not starting with `/`, or containing NUL/`?`/`#`/whitespace | must |
````

**New:**

````text
| FR-3 | WHEN an endpoint template or `api_prefix` is validated THE SYSTEM SHALL reject a value not starting with `/`, containing `..`, `//`, NUL, `?`, `#`, whitespace or anything a request path may not carry ([[014-mcp-tool-surface]] FR-4), or using braces other than `{id}`. `{id}` SHALL be required in `product`, `cart_item`, `order` and the subscription templates except `plans` and `subscriptions`, optional in `cart`, and refused elsewhere, including `api_prefix`, which SHALL NOT end with `/` (it may be empty) | must |
````

### FR-4

**Old:**

````text
case-insensitively), NUL bytes, and SQL-injection-shaped patterns (`'; drop`, `-- `, `/*`, `*/`)
````

**New:**

````text
case-insensitively), NUL bytes, and SQL-injection-shaped patterns (`'; drop`, `-- `, `/*`, `*/`), and SHALL reject a request or response table that maps two names to one
````

### FR-6

**Old:**

````text
WHEN a `MerchantApi` implementor's methods run THE SYSTEM SHALL convert
````

**New:**

````text
WHEN a tool reads a merchant response ([[014-mcp-tool-surface]] FR-20) THE SYSTEM SHALL convert
````

### FR-17

**Old:**

````text
WHEN no usable token can be obtained THE SYSTEM SHALL
````

**New:**

````text
WHEN no usable token can be obtained, including a token response that is not a JSON object, THE SYSTEM SHALL
````

### NFR-2

**Old:**

````text
| NFR-2 | Extensibility | A TOML file alone describes a merchant's credentials. Its endpoint, field and pagination settings take effect only for callers of the `MerchantApi` methods, not in the `mcp` tools |
````

**New:**

````text
| NFR-2 | Extensibility | A TOML file alone describes a merchant: endpoints, field mappings, pagination, subscription settings and credentials all take effect in the `mcp` tools. `tap-mcp-server` exposes no subscription tools |
````

## REMOVED

None.

## Deviations

- `DefaultSubscriptionEndpointResolver` stays without a prefix; `ConfigurableSubscriptionEndpointResolver` holds it (architect amendment 1 over the base plan).
- The `usage` table also accepts the `UsageRecord` fields `quantity`, `timestamp`, `idempotency_key`, `action`, because `report_usage` reads through it (architect clarification).
- `SubscriptionMerchantApi` is unsealed (user decision), so library users can implement it.
