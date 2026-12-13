# Delta: hardening batch (013-jwe-encryption)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-13
**Branch**: `239-hardening-batch`

## ADDED

None.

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

### NFR-4

**Old:**

````text
| NFR-4 | Performance | No `criterion` benchmark exists yet for JWE encryption — known gap, not resolved by this spec |
````

**New:**

````text
| NFR-4 | Performance | JWE encryption is benchmarked in `tap-mcp-bridge/benches/tap_critical_paths.rs` (#246) |
````

### Open Questions

**Old:**

````text
- `[NEEDS CLARIFICATION: does any current or planned merchant integration require JWE decryption (bridge as receiver), or is sender-only always sufficient given TAP's payment-container direction?]`
````

**New:**

````text
- `[NEEDS CLARIFICATION: does any current or planned merchant integration require JWE decryption (bridge as receiver), or is sender-only always sufficient given TAP's payment-container direction?]`

Open gaps tracked as issues: no post-quantum key establishment (#347); no test loads a key below the RSA minimum (#368).
````

## REMOVED

None.

## Deviations

None.
