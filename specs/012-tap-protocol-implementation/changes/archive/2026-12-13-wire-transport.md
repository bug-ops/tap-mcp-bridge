# Delta: wire and transport (#349, #354, #355, #360, #368) (012-tap-protocol-implementation)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-13
**Branch**: `fix/349-wire-transport`

## ADDED

### Data model: RequestTarget

| `RequestTarget` | The signed parts of a request URL, built only from a parsed `Url` | `authority` (host, plus the port when it is not the scheme default), `path`, `query` (`?` alone when there is none) |

### FR-14, FR-15

| FR-14 | WHEN a request is signed or verified THE SYSTEM SHALL take authority, path and query from a `&RequestTarget` (`TapSigner::sign_request`, `TapVerifier::verify_request`, `RateLimitedSigner::sign_request` and `sign_request_blocking`), so that the signed values are those of a parsed URL | must |
| FR-15 | WHEN the nonce cache sweeps expired entries THE SYSTEM SHALL visit only the expired ones (a set for the replay lookup and the same nonces ordered by `expires`), and SHALL keep a nonce whose `expires` equals now minus the clock skew tolerance | must |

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
**Source**: `tap-mcp-bridge/src/tap/{mod,signer,verifier,jwk,jwt,acro,apc}.rs`
````

**New:**

````text
**Source**: `tap-mcp-bridge/src/tap/{mod,signer,target,verifier,jwk,jwt,acro,apc}.rs`
````

### Data model: TapVerifier

**Old:**

````text
`nonce_cache: Arc<Mutex<NonceCache>>` |
````

**New:**

````text
`nonce_cache: Arc<Mutex<NonceCache>>`; the cache is a `HashSet` of nonces plus a `BTreeSet<(expires, nonce)>` |
````

### FR-1

**Old:**

````text
| FR-1 | WHEN `TapSigner::sign_request` is called with method, authority, path, body, and an `InteractionType` THE SYSTEM SHALL produce a `TapSignature` whose `signature_input` covers `@method`, `@authority`, `@path`, `content-digest`, `created`, `expires`, `nonce`, `keyid`, `alg`, and `tag`, per RFC 9421 | must |
````

**New:**

````text
| FR-1 | WHEN `TapSigner::sign_request` is called with method, `RequestTarget`, body, and an `InteractionType` THE SYSTEM SHALL produce a `TapSignature` whose `signature_input` covers, in this order, `@method`, `@authority`, `@path`, `@query` and `content-digest`, with the parameters `created`, `expires`, `keyid`, `alg`, `nonce` and `tag`, per RFC 9421 | must |
````

### FR-8

**Old:**

````text
| FR-8 | WHEN a `CardData`/`BankAccountData`/`DigitalWalletData` value is dropped THE SYSTEM SHALL zero its memory (`zeroize()`) | must |
````

**New:**

````text
| FR-8 | WHEN a `CardData`/`BankAccountData`/`DigitalWalletData` value is dropped THE SYSTEM SHALL zero the card number and CVV, the account and routing numbers, and the wallet token (`ZeroizeOnDrop` derive; the other fields are skipped) | must |
````

### Open gaps

**Old:**

````text
Open gaps tracked as issues: the signature base does not match the sent request for non-default ports, query strings and base paths (#349); signatures, ID tokens and ACRO have no post-quantum option (#348); APC key wrapping is RSA-OAEP-256 only (#347); `PaymentMethodParams` derives `Debug` over card data and is not wiped on every path (#358); the replay-cache sweep is O(n) under a global lock (#360); short RSA keys and zeroization are not covered by tests (#368).
````

**New:**

````text
Open gaps tracked as issues: signatures, ID tokens and ACRO have no post-quantum option (#348); APC key wrapping is RSA-OAEP-256 only (#347); `PaymentMethodParams` derives `Debug` over card data and is not wiped on every path, and `DigitalWalletData` derives `Debug` over `wallet_token` (#358).
````

## REMOVED

None.

## Deviations

- The nonce lookup is a `HashSet`, not the `HashMap` of the plan: the value would never be read. Approved by the architect.
