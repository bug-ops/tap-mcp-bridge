# Delta: span logging, error excerpts and id validation (#397, #398, #402, #405; PR #410) (019-observability)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-14
**Branch**: `release/v0.4.0` (synced after merge)

## ADDED

None.

## MODIFIED

### Status

**Old:**

````text
2026-12-14 for the merchant routing batch)
````

**New:**

````text
2026-12-14 for the merchant routing batch and #410)
````

### FR-7

**Old:**

````text
request paths are recorded without query or fragment ([[016-transport-layer]] FR-14) | must |
````

**New:**

````text
request paths are recorded without query or fragment ([[016-transport-layer]] FR-14); merchant and base URLs are recorded through `log_url` ([[018-security-hardening]] FR-12); client values are recorded as string fields, so formatters escape them | must |
````

### Open questions

**Old:**

````text
Open gaps tracked as issues: spans record other client strings unvalidated (#402).
````

**New:**

````text
Open gaps tracked as issues: consumer id redaction can leave most of an invalid value unmasked in spans (#408).
````

## REMOVED

None.

## Deviations

None.
