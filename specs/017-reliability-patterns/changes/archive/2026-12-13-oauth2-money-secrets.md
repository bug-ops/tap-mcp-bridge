# Delta: OAuth2, money and payment secrets (#358, #362, #363) (017-reliability-patterns)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-13
**Branch**: `feat/362-oauth2`

## ADDED

None.

## MODIFIED

### FR-6

**Old:**

````text
`OutcomeUnknown` and `CircuitOpen` errors as not retryable.
````

**New:**

````text
`OutcomeUnknown`, `TokenEndpoint`, `CurrencyMismatch` and `CircuitOpen` errors as not retryable.
````

### FR-7

**Old:**

````text
every other request SHALL be sent once | must |
````

**New:**

````text
every other request SHALL be sent once. Credentials, including an OAuth2 token, are resolved before the breaker and retry loop, so a token endpoint failure is not retried and does not count against the breaker | must |
````

## REMOVED

None.

## Deviations

None.
