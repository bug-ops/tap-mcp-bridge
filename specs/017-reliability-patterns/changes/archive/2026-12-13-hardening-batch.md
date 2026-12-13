# Delta: hardening batch (017-reliability-patterns)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-13
**Branch**: `239-hardening-batch`

## ADDED

### FR-7, FR-8 (#251)

| FR-7 | WHEN the `mcp` executor sends a GET with an ACRO THE SYSTEM SHALL apply the default `RetryPolicy` (3 attempts, each signed with a new nonce) behind a circuit breaker per merchant origin (at most 1024, least recently used dropped), counting only retryable errors as failures; every other request SHALL be sent once | must |
| FR-8 | WHEN that breaker is open THE SYSTEM SHALL return `BridgeError::CircuitOpen` without sending | must |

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

### Out of Scope: integration

**Old:**

````text
- Any specific merchant-call integration of these primitives — this spec
````

**New:**

````text
- Merchant-specific resilience configuration; the only built-in integration is the GET path of the `mcp` executor (FR-7)
````

### FR-2

**Old:**

````text
| FR-2 | WHEN `retry_with_backoff` reaches `max_attempts` without success THE SYSTEM SHALL return the last error, not retry further | must |
````

**New:**

````text
| FR-2 | WHEN `retry_with_backoff` (operations returning `BridgeError`) meets a non-retryable error or reaches `max_attempts` THE SYSTEM SHALL return the last error without another attempt | must |
````

### FR-3

**Old:**

````text
| FR-3 | WHEN a `CircuitBreaker` in `Closed` state observes `failure_threshold` consecutive failures THE SYSTEM SHALL transition to `Open` | must |
````

**New:**

````text
| FR-3 | WHEN a `CircuitBreaker` in `Closed` state observes `failure_threshold` consecutive failures THE SYSTEM SHALL transition to `Open`; any success in `Closed` SHALL reset the failure count | must |
````

### FR-6

**Old:**

````text
| FR-6 | WHEN `is_retryable` classifies an error THE SYSTEM SHALL determine whether `retry_with_backoff` should attempt another call for that error kind | should |
````

**New:**

````text
| FR-6 | WHEN `is_retryable` classifies an error THE SYSTEM SHALL treat timeouts, connect failures and 5xx statuses (including `MerchantStatus`) as retryable, and validation, security, configuration, `ResponseTooLarge`, `AcceptedResponseUnreadable` and `CircuitOpen` errors as not retryable. Retryable means transient, not safe to repeat for a state-changing request | must |
````

### NFR-3, NFR-4

**Old:**

````text
| NFR-3 | Performance | No `criterion` benchmark exists for either primitive — not flagged as a Critical Path in `.claude/rules/continuous-improvement.md`, so this is a lower-priority gap than the `tap`/`jwe` benchmark gaps |
````

**New:**

````text
| NFR-3 | Performance | No `criterion` benchmark exists for either primitive |
| NFR-4 | Latency | A GET against a merchant that hangs on every attempt takes about 90 s (3 attempts of the 30 s client timeout plus backoff) |
````

### Open Questions

**Old:**

````text
- `[NEEDS CLARIFICATION: which of the mcp tool functions in specs 014 currently have retry_with_backoff and/or CircuitBreaker wired in, versus relying on caller-side retry? This spec documents the primitives; a follow-up audit could map actual call-site adoption.]`
````

**New:**

````text
Open gaps tracked as issues: dropped connections are neither retried nor counted by the breaker, and `CircuitOpen` can hide the last error (#354); `is_retryable` reports outcome-unknown failures of state-changing requests as retryable (#355).
````

## REMOVED

None.

## Deviations

None.
