# Delta: span logging, error excerpts and id validation (#397, #398, #402, #405; PR #410) (014-mcp-tool-surface)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-14
**Branch**: `release/v0.4.0` (synced after merge)

## ADDED

### FR-30, FR-31

````text
| FR-30 | WHEN an `Address` is deserialized, from tool arguments or a merchant response, THE SYSTEM SHALL accept a JSON object only and refuse a positional array | must |
| FR-31 | WHEN a `PlanId` or `SubscriptionId` is deserialized, including from a merchant response, THE SYSTEM SHALL apply the FR-24 allowlist and fail without quoting the value | must |
````

## MODIFIED

### Status

**Old:**

````text
the merchant auth changes and the merchant routing batch)
````

**New:**

````text
the merchant auth changes, the merchant routing batch and #410)
````

### Data model, ids

**Old:**

````text
built with `::new()` at every tool entry; their derived `Deserialize` skips the check (#397)
````

**New:**

````text
every construction path, deserialization included, goes through `::new()`
````

### FR-9 masked values

**Old:**

````text
every string of at least 4 characters in a sent JSON body
````

**New:**

````text
every string and number of at least 4 characters in a sent JSON body
````

### Open questions

**Old:**

````text
Open gaps tracked as issues: `PlanId`/`SubscriptionId` deserialization skips the id allowlist (#397); addresses are accepted as positional arrays (#398); tool spans record unvalidated client strings (#402).
````

**New:**

````text
No open gaps are tracked for this subsystem.
````

## REMOVED

None.

## Deviations

None.
