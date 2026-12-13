# Delta: merchant routing, typed ids and hardening (#389, #395, #392, #393, #376-#378, #367, #380, #384, #385, #390) (012-tap-protocol-implementation)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-14
**Branch**: `feat/389-merchant-endpoint-overrides`

## ADDED

None.

## MODIFIED

### FR-18

**Old:**

````text
| FR-18 | WHEN `AgentSigningKey::rsa_pss_from_pkcs8_der` receives anything but an unencrypted PKCS#8 DER RSA key of 2048 to 8192 bits THE SYSTEM SHALL return `BridgeError::CryptoError` without key material. Bytes after a valid structure are accepted (`aws-lc-rs` behavior) | must |
````

**New:**

````text
| FR-18 | WHEN `AgentSigningKey::rsa_pss_from_pkcs8_der` receives anything but exactly one unencrypted PKCS#8 DER structure holding an RSA key of 2048 to 8192 bits, including bytes before or after it, THE SYSTEM SHALL return `BridgeError::CryptoError` without key material | must |
````

## REMOVED

None.

## Deviations

None.
