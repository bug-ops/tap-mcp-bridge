# Delta: span logging, error excerpts and id validation (#397, #398, #402, #405; PR #410) (018-security-hardening)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-14
**Branch**: `release/v0.4.0` (synced after merge)

## ADDED

### FR-12

````text
| FR-12 | WHEN `log_url` receives a client-supplied URL THE SYSTEM SHALL return scheme, host, port and path without userinfo or query, and `<unparsable URL>` for a value that is not a URL with a host or whose `@` does not clearly end its userinfo | must |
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

### Goal

**Old:**

````text
logging path for security events.
````

**New:**

````text
logging path for security events. The library and `tap-mcp-server` do not emit audit events themselves: `audit_log` and the `audit!` macro are for embedders.
````

### FR-5

**Old:**

````text
| FR-5 | WHEN a rate limit is exceeded THE SYSTEM SHALL itself emit an audit event (`RateLimitExceeded` `AuditEventType`), so rate-limit hits are forensically visible | should |
````

**New:**

````text
| FR-5 | WHEN `RateLimiter::acquire` refuses a call THE SYSTEM SHALL log a `warn` event; it does not emit an audit event, although `AuditEventType::RateLimitExceeded` exists for callers | should |
````

### Open questions

**Old:**

````text
## 7. Open Questions

````

**New:**

````text
## 7. Open Questions

Open gaps: `redact_consumer_id` leaves everything before the first `-` unmasked, however long (#408). No production path calls `audit_log`, so the audit trail is empty unless an embedder writes it.

````

## REMOVED

None.

## Deviations

None.
