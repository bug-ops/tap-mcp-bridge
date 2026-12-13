# Delta: merchant auth and configuration (#350, #351, #352, #353, #356) (014-mcp-tool-surface)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-13
**Branch**: `feat/350-merchant-auth`

## ADDED

### FR-19, FR-20

| FR-19 | WHEN `get_products` sends or reads the catalog page size THE SYSTEM SHALL use `per_page`, in the query and in the response | must |
| FR-20 | THE SYSTEM SHALL build every tool path from the standard TAP conventions; no tool applies the merchant's `endpoint_resolver()`, `field_mapper()`, transformers or `to_standard_*` conversions, so a merchant configuration contributes only credentials | must |

## MODIFIED

### Status

**Old:**

````text
updated 2026-12-13 for the hardening batch and the wire/transport changes
````

**New:**

````text
updated 2026-12-13 for the hardening batch and the wire/transport changes and the merchant auth changes
````

### Goal

**Old:**

````text
consistent function-per-operation shape
````

**New:**

````text
consistent function-per-operation shape, parameterized by the merchant
````

### Data model: Product

**Old:**

````text
merchant-agnostic; `MerchantApi` implementors convert to/from this shape
````

**New:**

````text
merchant-agnostic; the tools parse merchant responses directly into this shape
````

### FR-16

**Old:**

````text
| FR-16 | WHEN `get_products_with` or `get_product_with` is used with a merchant that configures authentication THE SYSTEM SHALL attach the credentials as defined in [[015-merchant-abstraction]] | must |
````

**New:**

````text
| FR-16 | WHEN any of the 24 tool functions is called with `merchant: &M` (`M: MerchantApi`) THE SYSTEM SHALL attach the credentials of `merchant.auth_config()`, if any, to every request it sends, only for a `merchant_url` with the origin of the merchant's `base_url` ([[015-merchant-abstraction]] FR-7, FR-9) | must |
````

### NFR-2

**Old:**

````text
follow the `async fn(&TapSigner, Params) -> Result<T>` shape
````

**New:**

````text
follow the `async fn(&TapSigner, &M, Params) -> Result<T>` shape with `M: MerchantApi`
````

### Boundaries: shape

**Old:**

````text
following the existing `async fn(&TapSigner, Params) -> Result<T>` shape
````

**New:**

````text
following the existing `async fn(&TapSigner, &M, Params) -> Result<T>` shape
````

### Open gaps

**Old:**

````text
merchant authentication reaches only product requests (#350); the product catalog is read with `perPage` (#356); tools other than `process_payment` have no rate limit (#353); 
````

**New:**

````text

````

## REMOVED

None.

## Deviations

None.
