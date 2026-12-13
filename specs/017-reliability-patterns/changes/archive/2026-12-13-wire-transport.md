# Delta: wire and transport (#349, #354, #355, #360, #368) (017-reliability-patterns)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-13
**Branch**: `fix/349-wire-transport`

## ADDED

None.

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

### FR-2

**Old:**

````text
| FR-2 | WHEN `retry_with_backoff` (operations returning `BridgeError`) meets a non-retryable error or reaches `max_attempts` THE SYSTEM SHALL return the last error without another attempt | must |
````

**New:**

````text
| FR-2 | WHEN `retry_with_backoff` (operations returning `BridgeError`) meets a non-retryable error or reaches `max_attempts` THE SYSTEM SHALL return the last error without another attempt; WHEN a later attempt yields `CircuitOpen` THE SYSTEM SHALL return the error of the attempt before it | must |
````

### FR-6

**Old:**

````text
| FR-6 | WHEN `is_retryable` classifies an error THE SYSTEM SHALL treat timeouts, connect failures and 5xx statuses (including `MerchantStatus`) as retryable, and validation, security, configuration, `ResponseTooLarge`, `AcceptedResponseUnreadable` and `CircuitOpen` errors as not retryable. Retryable means transient, not safe to repeat for a state-changing request | must |
````

**New:**

````text
| FR-6 | WHEN `is_retryable` classifies an error THE SYSTEM SHALL treat timeouts, connect failures, requests dropped before a response and 5xx statuses (including `MerchantStatus`) as retryable, and validation, security, configuration, `ResponseTooLarge`, `AcceptedResponseUnreadable`, `OutcomeUnknown` and `CircuitOpen` errors as not retryable. Retryable means transient, not safe to repeat for a state-changing request | must |
````

### FR-8

**Old:**

````text
| FR-8 | WHEN that breaker is open THE SYSTEM SHALL return `BridgeError::CircuitOpen` without sending | must |
````

**New:**

````text
| FR-8 | WHEN that breaker is open THE SYSTEM SHALL NOT send, and SHALL return `BridgeError::CircuitOpen`, or the error of the previous attempt when the same call already made one (FR-2) | must |
````

### Open gaps

**Old:**

````text
Open gaps tracked as issues: dropped connections are neither retried nor counted by the breaker, and `CircuitOpen` can hide the last error (#354); `is_retryable` reports outcome-unknown failures of state-changing requests as retryable (#355).
````

**New:**

````text
Open gaps tracked as issues: a read whose body is cut off is not retried and counts as a breaker success (#377).
````

## REMOVED

None.

## Deviations

None.
