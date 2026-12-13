# Delta: wire and transport (#349, #354, #355, #360, #368) (014-mcp-tool-surface)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-13
**Branch**: `fix/349-wire-transport`

## ADDED

### FR-17, FR-18

| FR-17 | WHEN the executor builds a request THE SYSTEM SHALL append the path to the merchant base path, sign the resulting URL and send that same URL ([[016-transport-layer]] FR-10), rejecting a `merchant_url` with a query or fragment | must |
| FR-18 | WHEN a POST, PUT or DELETE sent to the merchant fails with an unknown effect THE SYSTEM SHALL return `BridgeError::OutcomeUnknown` with the `WriteMethod` and the underlying error, whose message it includes ([[016-transport-layer]] FR-12); a failure of credential resolution before sending is not reclassified | must |

## MODIFIED

### Status

**Old:**

````text
**Status**: Documented (as-built; updated 2026-12-13 for the hardening batch)
````

**New:**

````text
**Status**: Documented (as-built; updated 2026-12-13 for the hardening batch and the wire/transport changes)
````

### FR-4

**Old:**

````text
| FR-4 | WHEN any path segment supplied to an executor contains a `.` or `..` component THE SYSTEM SHALL reject the call via `reject_path_traversal` before constructing the request | must |
````

**New:**

````text
| FR-4 | WHEN a request path contains a `.` or `..` segment (in any `%2e` spelling or with trailing spaces), a backslash or an ASCII control character THE SYSTEM SHALL reject the call via `reject_path_traversal` before sending; the query is not inspected | must |
````

### FR-9

**Old:**

````text
| FR-9 | WHEN a merchant answers with a non-success status THE SYSTEM SHALL return `BridgeError::MerchantStatus` carrying the status and an excerpt of at most 512 bytes, with card numbers, CVV, SSN, JWT-shaped tokens and the sent IP address, postal code and user agent masked and control characters removed, and SHALL label the excerpt as untrusted merchant output | must |
````

**New:**

````text
| FR-9 | WHEN a merchant answers with a non-success status THE SYSTEM SHALL return `BridgeError::MerchantStatus` (for a write answered with a 5xx, wrapped in `OutcomeUnknown`, FR-18) carrying the status and an excerpt of at most 512 bytes, with card numbers, CVV, SSN, JWT-shaped tokens and the sent IP address, postal code and user agent masked and control characters removed, and SHALL label the excerpt as untrusted merchant output | must |
````

### Edge case: URL composition

**Old:**

````text
| Base URL has a trailing slash and path starts with `/` | `compose_request_url` avoids the resulting double-slash |
````

**New:**

````text
| Base URL has a trailing slash and path starts with `/` | `request_url` joins them with exactly one `/` |
````

### Edge case: non-2xx

**Old:**

````text
| Merchant responds with a non-2xx status | `BridgeError::MerchantStatus` (FR-9, FR-10); a 5xx on a retried GET is retried |
````

**New:**

````text
| Merchant responds with a non-2xx status | `BridgeError::MerchantStatus` (FR-9, FR-10); a 5xx on a retried GET is retried, a 5xx on a write is `OutcomeUnknown` (FR-18) |
````

### Open gaps

**Old:**

````text
Open gaps tracked as issues: merchant authentication reaches only product requests (#350); the request signature does not match the sent request for non-default ports, query strings and base paths (#349); the product catalog is read with `perPage` (#356); tools other than `process_payment` have no rate limit (#353); only the sent consumer context is masked in echoed request fields (#367); money amounts and currencies are not paired in a type (#363).
````

**New:**

````text
Open gaps tracked as issues: merchant authentication reaches only product requests (#350); the product catalog is read with `perPage` (#356); tools other than `process_payment` have no rate limit (#353); only the sent consumer context is masked in echoed request fields (#367); money amounts and currencies are not paired in a type (#363); a write answered with 3xx is reported as a rejection although its effect is unknown (#376); request spans and retry warnings record the consumer id and the full query (#378).
````

## REMOVED

None.

## Deviations

- The `OutcomeUnknown` message includes the underlying error, because the MCP server renders only the top message. Error-chain reporters therefore print the cause twice.
