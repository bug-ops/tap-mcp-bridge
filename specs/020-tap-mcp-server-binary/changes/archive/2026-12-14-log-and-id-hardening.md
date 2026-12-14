# Delta: span logging, error excerpts and id validation (#397, #398, #402, #405; PR #410) (020-tap-mcp-server-binary)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-14
**Branch**: `release/v0.4.0` (synced after merge)

## ADDED

### Data model, AddressRequest

````text
| `AddressRequest` | Describes only the JSON schema of `shipping_address`/`billing_address` | the server deserializes straight into the library `Address`, object only ([[014-mcp-tool-surface]] FR-30) |
````

## MODIFIED

### Status

**Old:**

````text
the rmcp 3.13 upgrade and the merchant routing batch)
````

**New:**

````text
the rmcp 3.13 upgrade, the merchant routing batch and #410)
````

## REMOVED

None.

## Deviations

None.
