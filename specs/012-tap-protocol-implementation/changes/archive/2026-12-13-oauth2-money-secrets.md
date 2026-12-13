# Delta: OAuth2, money and payment secrets (#358, #362, #363) (012-tap-protocol-implementation)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-13
**Branch**: `feat/362-oauth2`

## ADDED

None.

## MODIFIED

### FR-7

**Old:**

````text
| FR-7 | WHEN a `CardData`/`BankAccountData` value is formatted via `{:?}` (`Debug`) THE SYSTEM SHALL redact the PAN/CVV/account/routing numbers, showing at most the last 4 digits | must |
````

**New:**

````text
| FR-7 | WHEN a `CardData`/`BankAccountData`/`DigitalWalletData` value is formatted via `{:?}` (`Debug`) THE SYSTEM SHALL redact the PAN/CVV/account/routing numbers, showing at most the last 4 digits, and the wallet token | must |
````

### FR-13

**Old:**

````text
expose no public `Serialize` implementation on payment data | must |
````

**New:**

````text
expose no public `Serialize` implementation on payment data. The secret fields of `PaymentMethodParams` are `SecretString`, and a wrong-shaped input yields one fixed message | must |
````

### Open gaps (#358 closed)

**Old:**

````text
; `PaymentMethodParams` derives `Debug` over card data and is not wiped on every path, and `DigitalWalletData` derives `Debug` over `wallet_token` (#358).
````

**New:**

````text
. Plaintext copies of payment values and tokens can remain in MCP argument values and HTTP transport buffers, which the bridge does not wipe.
````

## REMOVED

None.

## Deviations

None.
