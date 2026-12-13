# Spec 017 — `reliability` Subsystem: Retry with Backoff and Circuit Breaker

**Status**: Documented (as-built; updated 2026-12-13 for the hardening batch and the wire/transport changes)
**Priority**: N/A (subsystem documentation, not a fix)
**Type**: Subsystem specification — documents existing behavior
**Owner**: N/A
**Discovered**: Authored during specs migration cycle, 2026-08-08, closing the
subsystem-coverage gap against `.claude/rules/continuous-improvement.md` §
Project Subsystems
**Source**: `tap-mcp-bridge/src/reliability/{mod,retry,circuit_breaker}.rs`

> [!note]
> Describes existing, tested code. Rate limiting is a related but separate
> reliability concern implemented in the `security` module — see
> [[018-security-hardening]] — not in this one, despite the name suggesting
> otherwise; this is confirmed directly from the module's own doc comment.

## 1. Overview

### Problem Statement

Merchant endpoints are external services and will occasionally fail
transiently (network blips, momentary overload). Callers need a standard way
to retry with exponential backoff, and a way to stop hammering a merchant that
is persistently failing (circuit breaker), without every call site
reimplementing this logic.

### Goal

`RetryPolicy` + `retry_with_backoff` gives any async operation configurable
exponential-backoff retry; `CircuitBreaker` gives any operation a
three-state (Closed/Open/HalfOpen) failure-isolation wrapper. Both are
general-purpose and not TAP-specific — they take arbitrary async closures.

### Out of Scope

- Rate limiting (token bucket) — implemented in `security::rate_limit`, see
  [[018-security-hardening]]
- Merchant-specific resilience configuration; the only built-in integration is the GET path of the `mcp` executor (FR-7)
  documents the primitives themselves, not where they are or aren't yet wired
  into `mcp` tool functions

## 2. Data Model

| Entity | Description | Key Attributes |
|--------|-------------|-----------------|
| `RetryPolicy` | Exponential backoff configuration | `max_attempts, initial_delay, max_delay, backoff_multiplier`; `Default`: `3, 100ms, 5s, 2.0` |
| `CircuitState` | Three-state enum, `#[repr(u8)]` for atomic storage | `Closed = 0, Open = 1, HalfOpen = 2` |
| `CircuitBreakerConfig` | Thresholds and timeout | `failure_threshold, success_threshold, reset_timeout`; defaults `failure_threshold=5, success_threshold=2` |
| `CircuitBreaker` | Atomic state machine wrapping an operation | internally `AtomicU8`/`AtomicU64` counters + `tokio::sync::RwLock` |
| `CircuitBreakerError` | `thiserror` error type for breaker rejections | — |

## 3. Functional Requirements

| ID | Requirement | Priority |
|----|------------|----------|
| FR-1 | WHEN `retry_with_backoff` retries a failed operation THE SYSTEM SHALL compute the delay for attempt N as `initial_delay * backoff_multiplier^(N-1)`, capped at `max_delay` | must |
| FR-2 | WHEN `retry_with_backoff` (operations returning `BridgeError`) meets a non-retryable error or reaches `max_attempts` THE SYSTEM SHALL return the last error without another attempt; WHEN a later attempt yields `CircuitOpen` THE SYSTEM SHALL return the error of the attempt before it | must |
| FR-3 | WHEN a `CircuitBreaker` in `Closed` state observes `failure_threshold` consecutive failures THE SYSTEM SHALL transition to `Open`; any success in `Closed` SHALL reset the failure count | must |
| FR-4 | WHEN a `CircuitBreaker` in `Open` state has been open for at least `reset_timeout` THE SYSTEM SHALL transition to `HalfOpen` on the next call attempt | must |
| FR-5 | WHEN a `CircuitBreaker` in `HalfOpen` state observes `success_threshold` consecutive successes THE SYSTEM SHALL transition to `Closed`; WHEN it observes any failure in `HalfOpen` THE SYSTEM SHALL transition back to `Open` | must |
| FR-6 | WHEN `is_retryable` classifies an error THE SYSTEM SHALL treat timeouts, connect failures, requests dropped before a response and 5xx statuses (including `MerchantStatus`) as retryable, and validation, security, configuration, `ResponseTooLarge`, `AcceptedResponseUnreadable`, `OutcomeUnknown`, `TokenEndpoint`, `CurrencyMismatch` and `CircuitOpen` errors as not retryable. Retryable means transient, not safe to repeat for a state-changing request | must |
| FR-7 | WHEN the `mcp` executor sends a GET with an ACRO THE SYSTEM SHALL apply the default `RetryPolicy` (3 attempts, each signed with a new nonce) behind a circuit breaker per merchant origin (at most 1024, least recently used dropped), counting only retryable errors as failures; every other request SHALL be sent once. Credentials, including an OAuth2 token, are resolved before the breaker and retry loop, so a token endpoint failure is not retried and does not count against the breaker | must |
| FR-8 | WHEN that breaker is open THE SYSTEM SHALL NOT send, and SHALL return `BridgeError::CircuitOpen`, or the error of the previous attempt when the same call already made one (FR-2) | must |

## 4. Non-Functional Requirements

| ID | Category | Requirement |
|----|----------|-------------|
| NFR-1 | Concurrency | `CircuitBreaker` state is stored in atomics (`AtomicU8` state, `AtomicU64` counters) so concurrent callers observe consistent state without a full mutex on the hot path |
| NFR-2 | Testability | `retry.rs` and `circuit_breaker.rs` each carry inline `#[cfg(test)]` coverage plus doc-tests demonstrating state transitions |
| NFR-3 | Performance | No `criterion` benchmark exists for either primitive |
| NFR-4 | Latency | A GET against a merchant that hangs on every attempt takes about 90 s (3 attempts of the 30 s client timeout plus backoff) |

## 5. Edge Cases and Error Handling

| Scenario | Expected Behavior |
|----------|--------------------|
| `max_attempts = 1` | No retries occur; the first failure is returned immediately |
| Computed delay would exceed `max_delay` | Delay is capped at `max_delay`, not left unbounded |
| A call is attempted while the breaker is `Open` and `reset_timeout` has not yet elapsed | The call is rejected immediately via `CircuitBreakerError`, without invoking the wrapped operation |
| A single failure occurs while `HalfOpen` | Breaker reopens immediately (does not require reaching `failure_threshold` again while half-open) |

## 6. Agent Boundaries

### Always (without asking)
- Use `retry_with_backoff`/`CircuitBreaker` for new merchant-call resilience needs rather than hand-rolled retry loops

### Ask First
- Changing default `RetryPolicy`/`CircuitBreakerConfig` values — affects every current caller's behavior
- Wiring `CircuitBreaker` into a new call site that doesn't currently have one — worth confirming the failure mode is actually transient/circuit-appropriate

### Never
- Retry non-idempotent operations (e.g. payment submission) without confirming idempotency at the merchant/API level first

## 7. Open Questions

Open gaps tracked as issues: a read whose body is cut off is not retried and counts as a breaker success (#377).

## 8. See Also

- [[MOC-specs]] — all specifications
- [[018-security-hardening]] — the sibling subsystem holding the token-bucket rate limiter (not this one)
- `tap-mcp-bridge/src/reliability/mod.rs` — module entry point and doc comment clarifying scope
