# Delta: merchant routing, typed ids and hardening (#389, #395, #392, #393, #376-#378, #367, #380, #384, #385, #390) (009-rsa-pss-signing-support)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-14
**Branch**: `feat/389-merchant-endpoint-overrides`

## ADDED

None.

## MODIFIED

### FR-6

**Old:**

````text
rejection posture of Spec 007.
````

**New:**

````text
rejection posture of Spec 007. The key MUST be exactly one PKCS#8 DER structure:
bytes before or after it are refused (#384).
````

## REMOVED

None.

## Deviations

None.
