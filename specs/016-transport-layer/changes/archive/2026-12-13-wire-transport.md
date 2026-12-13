# Delta: wire and transport (#349, #354, #355, #360, #368) (016-transport-layer)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-13
**Branch**: `fix/349-wire-transport`

## ADDED

### Data model: WriteMethod

| `WriteMethod` | HTTP methods that change merchant state, so that a GET cannot be reported as an unknown write | `Post \| Put \| Delete`; `From<WriteMethod> for HttpMethod`, `TryFrom<HttpMethod>` |

### FR-10 to FR-12

| FR-10 | WHEN `HttpTransport` or the `mcp` executor builds a request THE SYSTEM SHALL compose the URL with the shared `request_url`: the path is appended to the base path with exactly one `/`, an empty path leaves the base URL unchanged, and the returned `Url` is both signed and sent | must |
| FR-11 | WHEN `request_url` receives a base URL with a query or fragment THE SYSTEM SHALL return `InvalidMerchantUrl`; WHEN the path (the part before `?` or `#`) has a `.` or `..` segment in any `%2e` spelling or with trailing spaces, a backslash or an ASCII control character, or the parsed result leaves the base path, THE SYSTEM SHALL return `InvalidInput` | must |
| FR-12 | WHEN sending a POST, PUT or DELETE fails with a transport error other than a connect, builder or redirect error, or with a 5xx `MerchantStatus`, THE SYSTEM SHALL return `BridgeError::OutcomeUnknown` (`classify_failure`); GET errors and all other errors are unchanged | must |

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

### Source

**Old:**

````text
`transport/http/mod.rs`

> [!note]
````

**New:**

````text
`transport/http/{mod,body}.rs`

> [!note]
````

### FR-4

**Old:**

````text
| FR-4 | WHEN a path is sanitized (`sanitize_path`) THE SYSTEM SHALL reject `..` and `//` segments and SHALL require the path to start with `/` | must |
````

**New:**

````text
| FR-4 | WHEN `HttpTransport` receives a path THE SYSTEM SHALL require it to start with `/` and contain no `..` or `//` (`sanitize_path`), and then apply the `request_url` rules (FR-11) | must |
````

### Edge case: traversal

**Old:**

````text
| Path is `/cart/../admin` | Rejected by `sanitize_path` |
````

**New:**

````text
| Path is `/cart/../admin` | Rejected by `sanitize_path` |
| Path is `/cart/%2e%2e/admin` or contains `\` | Rejected by `request_url` (`InvalidInput`) |
| A POST is dropped after connecting, or times out | `BridgeError::OutcomeUnknown`; a refused connection keeps `HttpError` |
````

### Open Questions

**Old:**

````text
## 7. Open Questions


````

**New:**

````text
## 7. Open Questions

Open gaps tracked as issues: a write answered with 3xx is reported as a rejection (#376); request spans and retry warnings record the consumer id and the full query (#378); `HttpTransport` validates the path twice with different rules (#380).


````

## REMOVED

None.

## Deviations

- Rejection of encoded dot segments, backslashes, control characters and paths leaving the base path was not in the plan; it was added for a security finding, because the signature now covers the parsed URL.
