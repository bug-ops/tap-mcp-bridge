# Delta: hardening batch (018-security-hardening)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-13
**Branch**: `239-hardening-batch`

## ADDED

### FR-7, FR-8 (#241, #250)

| FR-7 | WHEN `redact_consumer_id` receives any string THE SYSTEM SHALL mask it, keeping the last 4 characters of a longer identifier and dropping the prefix when keeping it would hide nothing (`abc-1234` becomes `****1234`) | must |
| FR-8 | WHEN the `process_payment` MCP tool is called THE SYSTEM SHALL apply rate limiting before processing the payment | must |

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

### FR-4

**Old:**

````text
| FR-4 | WHEN `redact_sensitive` processes a string containing card numbers, CVV, or SSN-shaped data THE SYSTEM SHALL redact it before it reaches an audit log entry | must |
````

**New:**

````text
| FR-4 | WHEN `redact_sensitive` processes any string containing card numbers, CVV, or SSN-shaped data THE SYSTEM SHALL redact it without panicking | must |
````

### Open Questions

**Old:**

````text
- `[NEEDS CLARIFICATION: should AuditEvent's consumer_id field require pre-redacted input at the type level (e.g. a RedactedConsumerId newtype) rather than relying on callers to remember to call redact_consumer_id? Current FR-3 is a "should", not enforced by the type system.]`
````

**New:**

````text
- `[NEEDS CLARIFICATION: should AuditEvent's consumer_id field require pre-redacted input at the type level (e.g. a RedactedConsumerId newtype) rather than relying on callers to remember to call redact_consumer_id? Current FR-3 is a "should", not enforced by the type system.]`

Open gap tracked as an issue: merchant tools other than `process_payment` have no rate limit (#353).
````

## REMOVED

None.

## Deviations

None.
