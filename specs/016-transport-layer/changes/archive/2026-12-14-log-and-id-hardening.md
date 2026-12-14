# Delta: span logging, error excerpts and id validation (#397, #398, #402, #405; PR #410) (016-transport-layer)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-14
**Branch**: `release/v0.4.0` (synced after merge)

## ADDED

None.

## MODIFIED

### Status

**Old:**

````text
the wire/transport changes and the merchant routing batch)
````

**New:**

````text
the wire/transport changes, the merchant routing batch and #410)
````

### FR-7

**Old:**

````text
with a masked excerpt labelled as untrusted ([[014-mcp-tool-surface]] FR-9) | must |
````

**New:**

````text
with a masked excerpt labelled as untrusted ([[014-mcp-tool-surface]] FR-9). `HttpTransport` SHALL mask every string and number of at least 4 characters of a sent JSON body, and SHALL withhold the excerpt when the sent body is not JSON or repeats an object key | must |
````

### FR-14

**Old:**

````text
the path without query or fragment, and the `mcp` executor
````

**New:**

````text
the path without query or fragment and the base or merchant URL through `log_url` ([[018-security-hardening]] FR-12), and the `mcp` executor
````

### Open questions

**Old:**

````text
Open gaps tracked as issues: `HttpTransport` does not mask values echoed from a caller's body in error excerpts (#405).
````

**New:**

````text
Open gaps tracked as issues: `HttpTransport` does not mask echoed caller header and query values in error excerpts (#407).
````

## REMOVED

None.

## Deviations

None.
