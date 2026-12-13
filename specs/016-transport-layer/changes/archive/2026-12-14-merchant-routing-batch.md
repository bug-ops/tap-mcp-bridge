# Delta: merchant routing, typed ids and hardening (#389, #395, #392, #393, #376-#378, #367, #380, #384, #385, #390) (016-transport-layer)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-14
**Branch**: `feat/389-merchant-endpoint-overrides`

## ADDED

### FR-13, FR-14

````text
| FR-13 | WHEN a `reqwest::Error` is converted into `BridgeError::HttpError` THE SYSTEM SHALL remove its URL | must |
| FR-14 | WHEN a request span is recorded THE SYSTEM SHALL record the method name and the path without query or fragment, and the `mcp` executor SHALL record the consumer id redacted | must |
````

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

### FR-4

**Old:**

````text
| FR-4 | WHEN `HttpTransport` receives a path THE SYSTEM SHALL require it to start with `/` and contain no `..` or `//` (`sanitize_path`), and then apply the `request_url` rules (FR-11) | must |
````

**New:**

````text
| FR-4 | WHEN `HttpTransport` receives a path THE SYSTEM SHALL apply only the `request_url` rules (FR-11); it has no second path validator | must |
````

### FR-11

**Old:**

````text
WHEN the path (the part before `?` or `#`) has a `.` or `..` segment
````

**New:**

````text
WHEN the path (the part before `?` or `#`) is non-empty and does not start with `/`, contains `//`, has a `.` or `..` segment
````

### FR-12

**Old:**

````text
or with a 5xx `MerchantStatus`, THE SYSTEM SHALL return
````

**New:**

````text
or with a 3xx or 5xx `MerchantStatus`, THE SYSTEM SHALL return
````

### Edge case: traversal

**Old:**

````text
| Path is `/cart/../admin` | Rejected by `sanitize_path` |
````

**New:**

````text
| Path is `/cart/../admin`, `cart` or `//cart` | `InvalidInput` from `request_url`; `""`, a trailing `/` and `..` in a query value are accepted |
````

### Open questions

**Old:**

````text
Open gaps tracked as issues: a write answered with 3xx is reported as a rejection (#376); request spans and retry warnings record the consumer id and the full query (#378); `HttpTransport` validates the path twice with different rules (#380).
````

**New:**

````text
Open gaps tracked as issues: `HttpTransport` does not mask values echoed from a caller's body in error excerpts (#405).
````

## REMOVED

None.

## Deviations

None.
