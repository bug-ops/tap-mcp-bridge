# Delta: merchant routing, typed ids and hardening (#389, #395, #392, #393, #376-#378, #367, #380, #384, #385, #390) (019-observability)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-14
**Branch**: `feat/389-merchant-endpoint-overrides`

## ADDED

### FR-7

````text
| FR-7 | WHEN a span of a tool function, the request executor or a `tap-mcp-server` tool handler records a consumer id THE SYSTEM SHALL record it redacted ([[018-security-hardening]] FR-7); request paths are recorded without query or fragment ([[016-transport-layer]] FR-14) | must |
````

## MODIFIED

### Status

**Old:**

````text
updated 2026-12-13 for the hardening batch)
````

**New:**

````text
updated 2026-12-13 for the hardening batch and 2026-12-14 for the merchant routing batch)
````

### Open questions

**Old:**

````text
- `[NEEDS CLARIFICATION: is Prometheus metrics
````

**New:**

````text
Open gaps tracked as issues: spans record other client strings unvalidated (#402).

- `[NEEDS CLARIFICATION: is Prometheus metrics
````

## REMOVED

None.

## Deviations

None.
