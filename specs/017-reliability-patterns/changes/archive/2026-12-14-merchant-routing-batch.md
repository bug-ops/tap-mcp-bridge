# Delta: merchant routing, typed ids and hardening (#389, #395, #392, #393, #376-#378, #367, #380, #384, #385, #390) (017-reliability-patterns)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-14
**Branch**: `feat/389-merchant-endpoint-overrides`

## ADDED

None.

## MODIFIED

### Status

**Old:**

````text
and the wire/transport changes)
````

**New:**

````text
the wire/transport changes and the merchant routing batch)
````

### FR-6

**Old:**

````text
requests dropped before a response and 5xx statuses
````

**New:**

````text
requests dropped before a response, truncated or undecodable response bodies and 5xx statuses
````

## REMOVED

### Open questions

````text
Open gaps tracked as issues: a read whose body is cut off is not retried and counts as a breaker success (#377).
````

## Deviations

None.
