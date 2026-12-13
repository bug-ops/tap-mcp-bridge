# Delta: OAuth2, money and payment secrets (#358, #362, #363) (020-tap-mcp-server-binary)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-13
**Branch**: `feat/362-oauth2`

## ADDED

### Data model: PaymentMethodRequest (#358)

| `PaymentMethodRequest` | Describes only the JSON schema of `payment_method` | the server deserializes straight into the library's `PaymentMethodParams`; the `tools/list` schema is unchanged |

## MODIFIED

### Open gaps (#358 closed)

**Old:**

````text
; payment request types derive `Debug` over card data (#358).
````

**New:**

````text
.
````

## REMOVED

None.

## Deviations

The server request type is schema-only and the server tests keep a mirror conversion from `PaymentMethodParams` (approved by the architect).
