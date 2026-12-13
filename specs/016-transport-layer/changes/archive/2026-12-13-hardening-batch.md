# Delta: hardening batch (016-transport-layer)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-13
**Branch**: `239-hardening-batch`

## ADDED

### FR-7 to FR-9

| FR-7 | WHEN a merchant answers with a non-success status THE SYSTEM SHALL return `BridgeError::MerchantStatus` with a masked excerpt labelled as untrusted ([[014-mcp-tool-surface]] FR-9) | must |
| FR-8 | WHEN a response body exceeds 4 MiB THE SYSTEM SHALL fail with `BridgeError::ResponseTooLarge` | must |
| FR-9 | WHEN reading a 2xx response to a non-GET request fails, including on size, THE SYSTEM SHALL return `BridgeError::AcceptedResponseUnreadable` | must |

## MODIFIED

### Status

**Old:**

````text
**Status**: Documented (as-built)
````

**New:**

````text
**Status**: Documented (as-built; updated 2026-12-13 for the hardening batch)
````

### Out of Scope: clients

**Old:**

````text
- The TAP-signing-specific request executors in `mcp/http.rs` (which build on
  top of a plain `reqwest::Client`, not this module's `Transport` trait) —
  see [[014-mcp-tool-surface]]. The two HTTP client configurations
  (`mcp/http.rs`'s `create_http_client` and this module's
  `DEFAULT_HTTP_CLIENT`) are separate, parallel client instances with
  equivalent but independently maintained security settings
````

**New:**

````text
- The TAP-signing-specific request executor in `mcp/http.rs` (which builds on
  top of a plain `reqwest::Client`, not this module's `Transport` trait) —
  see [[014-mcp-tool-surface]]. The two HTTP client configurations
  (`mcp/http.rs`'s shared client and this module's `DEFAULT_HTTP_CLIENT`) are
  separate instances with equivalent but independently maintained security
  settings; both read responses through `transport/http/body.rs`
````

### Data model: TransportResponse

**Old:**

````text
| `TransportResponse` | Uniform response shape | `status: u16, body: Vec<u8>, headers: Vec<(String,String)>` |
````

**New:**

````text
| `TransportResponse` | Uniform shape of a successful response | `status: u16, body: Vec<u8>, headers: Vec<(String,String)>` |
````

## REMOVED

None.

## Deviations

None.
