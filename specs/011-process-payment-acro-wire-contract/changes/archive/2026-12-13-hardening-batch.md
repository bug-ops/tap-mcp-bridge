# Delta: hardening batch (011-process-payment-acro-wire-contract)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-13
**Branch**: `239-hardening-batch`

## ADDED

None.

## MODIFIED

### Status

**Old:**

````text
**Status**: Draft
````

**New:**

````text
**Status**: Implemented (2026-12-13, hardening batch: #239, #242). Position B applied to every body-bearing call; the Problem Statement below describes the code before the change
````

### Problem Statement table, `remove_from_cart` row

**Old:**

````text
| `cart::remove_from_cart` (`cart.rs:317`) | DELETE | `Some(&request_body)` | **No** |
````

**New:**

````text
| `cart::remove_from_cart` (`cart.rs:317`) | DELETE | `None` | Yes — ACRO *is* the body |
````

### Open Question 3

**Old:**

````text
- `[NEEDS CLARIFICATION: should the FR-5 follow-up issue be filed as part of this spec's closure, or deferred until #240's shared-executor refactor is scheduled, since fixing the Some(request_body) call sites likely touches the same executor code #240 targets?]`
````

**New:**

````text
- Resolved: the FR-5 follow-up was filed as #242 and implemented in the same change as #239 and #240.
````

### Implementation Record

**Old:**

````text
## See Also
````

**New:**

````text
## Implementation Record (2026-12-13)

- One executor, `mcp::http::execute_tap_request`, replaces the two executors named above (#240). Its payload is either the ACRO (no other body), a JSON operation payload (no ACRO or ID token is generated), or a prepared body that embeds an APC.
- Calls that send the ACRO as the body: `checkout_with_tap`, `browse_merchant`, every read, and `cart::remove_from_cart` (DELETE).
- `ProcessPaymentParams` and the other body-bearing parameter structs no longer carry consumer context fields; the calls that send an ACRO take it as `context: ConsumerContext`.
- Nonce correlation: the ACRO `nonce` and the ID token `nonce` claim equal the `Signature-Input` nonce of the same attempt, and the APC `nonce` of `process_payment`, `create_subscription` (with a payment method) and `update_payment_method` equals the signature nonce of that request.

## See Also


````

## REMOVED

None.

## Deviations

- FR-5 asked only for a follow-up issue; the follow-up (#242) was implemented in the same change.
