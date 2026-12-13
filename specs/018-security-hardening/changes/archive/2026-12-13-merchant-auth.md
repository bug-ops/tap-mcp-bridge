# Delta: merchant auth and configuration (#350, #351, #352, #353, #356) (018-security-hardening)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-13
**Branch**: `feat/350-merchant-auth`

## ADDED

### FR-9

| FR-9 | WHEN `tap-mcp-server` receives a call of any of its 11 merchant tools THE SYSTEM SHALL first take a token from one server-wide `RateLimiter` (`RateLimitConfig::default()`), before a merchant is selected, and SHALL reject a limited call without contacting a merchant; `process_payment` also keeps its per-consumer limit | must |

## MODIFIED

### Status

**Old:**

````text
updated 2026-12-13 for the hardening batch
````

**New:**

````text
updated 2026-12-13 for the hardening batch and the merchant auth changes
````

### Open gap

**Old:**

````text


Open gap tracked as an issue: merchant tools other than `process_payment` have no rate limit (#353).
````

**New:**

````text

````

## REMOVED

None.

## Deviations

None.
