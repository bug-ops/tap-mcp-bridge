# Delta: OAuth2, money and payment secrets (#358, #362, #363) (014-mcp-tool-surface)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-13
**Branch**: `feat/362-oauth2`

## ADDED

### Data model: Money and PaymentMethodParams (#358, #363)

| `Money` | Amount paired with its currency, private fields | used by `PaymentResult`, proration previews and line items, usage summaries and metric charges, `calculate_credit`, `calculate_charge`; cart, order and product amounts are not paired |
| `PaymentMethodParams` | Payment method supplied by the caller | card number, CVV, account number, routing number and wallet token are `secrecy::SecretString` |

### FR-21 to FR-23 (#358, #363)

| FR-21 | WHEN `Money::checked_add` or `checked_sub` combines different currencies THE SYSTEM SHALL return `BridgeError::CurrencyMismatch`; an overflow, including in `minimum_price`, SHALL return `BridgeError::InvalidInput` | must |
| FR-22 | WHEN a proration preview or usage summary holding more than one currency is serialized THE SYSTEM SHALL fail; `MetricUsage` and `ProrationLineItem` have no serde implementation of their own | must |
| FR-23 | WHEN a `payment_method` value of the wrong shape is deserialized THE SYSTEM SHALL fail with one fixed message that contains no part of the input | must |

## MODIFIED

### Data model: PaymentResult

**Old:**

````text
| `PaymentResult` / `PaymentStatus` | Standard payment result | `PaymentStatus` is an enum |
````

**New:**

````text
| `PaymentResult` / `PaymentStatus` | Standard payment result | `amount: Money` (JSON keeps separate `amount` and `currency`); `PaymentStatus` is an enum |
````

### Data model: PricingModel

**Old:**

````text
`minimum_price() -> Decimal` |
````

**New:**

````text
`minimum_price() -> Result<Decimal>`; `SubscriptionPlan::minimum_price() -> Result<Money>` |
````

### Open gaps

**Old:**

````text
money amounts and currencies are not paired in a type (#363); 
````

**New:**

````text

````

## REMOVED

None.

## Deviations

`PricingModel::minimum_price` also returns `Result`, because the overflowing multiplication is there.
