# Delta: wire and transport (#349, #354, #355, #360, #368) (013-jwe-encryption)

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

### Constants

**Old:**

````text
`A256GCM_IV_LEN = 12`, `MIN_RSA_KEY_BITS = 2048`.
````

**New:**

````text
`A256GCM_IV_LEN = 12`. `MIN_RSA_KEY_BITS = 2048` is defined in the `tap` module
and enforced by its crate-private `ensure_rsa_key_bits`.
````

### FR-2

**Old:**

````text
| FR-2 | WHEN a parsed RSA key has fewer than `MIN_RSA_KEY_BITS` (2048) bits THE SYSTEM SHALL reject it at parse time | must |
````

**New:**

````text
| FR-2 | WHEN an RSA key has fewer than 2048 bits THE SYSTEM SHALL reject it at parse time; `aws-lc-rs` refuses such a key while parsing, and `ensure_rsa_key_bits` checks the parsed size as a second gate | must |
````

### Open gaps

**Old:**

````text
Open gaps tracked as issues: no post-quantum key establishment (#347); no test loads a key below the RSA minimum (#368).
````

**New:**

````text
Open gaps tracked as issues: no post-quantum key establishment (#347).
````

## REMOVED

None.

## Deviations

None.
