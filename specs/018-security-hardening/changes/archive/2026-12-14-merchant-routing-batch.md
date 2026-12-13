# Delta: merchant routing, typed ids and hardening (#389, #395, #392, #393, #376-#378, #367, #380, #384, #385, #390) (018-security-hardening)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-14
**Branch**: `feat/389-merchant-endpoint-overrides`

## ADDED

### FR-10, FR-11

````text
| FR-10 | WHEN a `RateLimiter` refills THE SYSTEM SHALL use integer arithmetic and keep the fraction of time not yet turned into tokens, so that the tokens admitted over an interval do not exceed `burst_size + floor(rate * interval)` and no refill is lost by frequent calls; a full bucket banks no time | must |
| FR-11 | WHEN `requests_per_second` is 0 THE SYSTEM SHALL never refill, and `acquire_blocking` on an empty bucket SHALL stay pending instead of panicking | must |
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

## REMOVED

None.

## Deviations

None.
