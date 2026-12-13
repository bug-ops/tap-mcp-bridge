# Delta: hardening batch (012-tap-protocol-implementation)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-13
**Branch**: `239-hardening-batch`

## ADDED

### FR-9 to FR-13

| FR-9 | WHEN a TAP request of the `mcp` layer carries an ACRO THE SYSTEM SHALL use one nonce for the ID token `nonce` claim, the ACRO `nonce` and the `Signature-Input` nonce, and a new nonce for every attempt | must |
| FR-10 | WHEN a TAP request of the `mcp` layer carries an APC THE SYSTEM SHALL use the same nonce for the APC and for the `Signature-Input` | must |
| FR-11 | WHEN `verify_request` processes a request THE SYSTEM SHALL record the nonce only after the signature has been verified, so that forged requests consume no replay-cache capacity | must |
| FR-12 | WHEN `created` is later than now plus `CLOCK_SKEW_TOLERANCE_SECS` (60 s), `expires` is earlier than `created`, or `expires` is not representable as a timestamp THE SYSTEM SHALL reject the request with `BridgeError::CryptoError` without panicking | must |
| FR-13 | WHEN `PaymentMethodParams` is converted to a `PaymentMethod` THE SYSTEM SHALL validate card expiry and bank account type into typed values, reject malformed input without echoing it, and expose no public `Serialize` implementation on payment data | must |

### NFR-5

| NFR-5 | Capacity | The replay cache holds every accepted nonce until its signature expires; size it for at least `peak_RPS x 600` (480 s window plus 60 s skew on both ends) |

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
| FR-4 | WHEN `TapVerifier::verify_request` is called with a signature that reuses a nonce already present and unexpired in the nonce cache THE SYSTEM SHALL reject the request with `BridgeError::ReplayAttack` | must |
````

**New:**

````text
| FR-4 | WHEN `TapVerifier::verify_request` is called with a validly signed request that reuses a nonce already present and unexpired in the nonce cache THE SYSTEM SHALL reject the request with `BridgeError::ReplayAttack` | must |
````

### NFR-1

**Old:**

````text
| NFR-1 | Security | Clock skew tolerance is fixed at 60 seconds (`CLOCK_SKEW_TOLERANCE_SECS`); a `RequestTooOld` error is returned outside the combined validity + skew window |
````

**New:**

````text
| NFR-1 | Security | Clock skew tolerance is fixed at 60 seconds (`CLOCK_SKEW_TOLERANCE_SECS`) and applies to both `created` and `expires`; `RequestTooOld` is returned when now is later than `expires` plus the tolerance |
````

### NFR-4

**Old:**

````text
| NFR-4 | Performance | No `criterion` benchmark currently exists for RFC 9421 signing, ACRO/APC serialization, or JWT issuance — this is a known coverage gap per `.claude/rules/continuous-improvement.md` § Performance & Benchmark Coverage, not something this spec resolves |
````

**New:**

````text
| NFR-4 | Performance | `criterion` benchmarks in `tap-mcp-bridge/benches/tap_critical_paths.rs` cover RFC 9421 sign and verify, the replay-cache sweep, JWK thumbprint, ID token issuance, ACRO, JWE and APC (#246). ID token verification does not exist in the library and is not benchmarked |
````

### Edge case: timestamps

**Old:**

````text
| Signature `created`/`expires` outside the 480s window | `verify_request` returns `RequestTooOld` |
````

**New:**

````text
| Signature expired beyond the skew tolerance | `verify_request` returns `RequestTooOld` |
| Validity window over 480 s, future `created`, or `expires` before `created` | `verify_request` returns `CryptoError` |
````

### Open Questions

**Old:**

````text
- `[NEEDS CLARIFICATION: is RSA-PSS-SHA256 support (spec 009) still planned, and if so, does it require a breaking change to TapSigner's single-algorithm design, or an additive enum-based signer?]`
````

**New:**

````text
- `[NEEDS CLARIFICATION: is RSA-PSS-SHA256 support (spec 009) still planned, and if so, does it require a breaking change to TapSigner's single-algorithm design, or an additive enum-based signer?]`

Open gaps tracked as issues: the signature base does not match the sent request for non-default ports, query strings and base paths (#349); signatures, ID tokens and ACRO have no post-quantum option (#348); APC key wrapping is RSA-OAEP-256 only (#347); `PaymentMethodParams` derives `Debug` over card data and is not wiped on every path (#358); the replay-cache sweep is O(n) under a global lock (#360); short RSA keys and zeroization are not covered by tests (#368).
````

## REMOVED

None.

## Deviations

None.
