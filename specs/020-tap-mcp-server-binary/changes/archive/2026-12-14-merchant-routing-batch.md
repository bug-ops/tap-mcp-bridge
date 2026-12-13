# Delta: merchant routing, typed ids and hardening (#389, #395, #392, #393, #376-#378, #367, #380, #384, #385, #390) (020-tap-mcp-server-binary)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-14
**Branch**: `feat/389-merchant-endpoint-overrides`

## ADDED

### FR-20..FR-22

````text
| FR-20 | WHEN the only argument is `--print-jwks` THE SYSTEM SHALL load the identity and key variables as for serving (not `TAP_MERCHANT_CONFIGS`), write the public JWKS as one line to stdout and exit 0 without starting an MCP session | must |
| FR-21 | WHEN the command line holds anything else THE SYSTEM SHALL fail before starting, without echoing the argument | must |
| FR-22 | WHEN a tool call carries a cart, product, variant, order or item id that breaks [[014-mcp-tool-surface]] FR-24 THE SYSTEM SHALL refuse it while deserializing the parameters, without quoting the value; the `tools/list` schema types them as strings | must |
````

## MODIFIED

### Status

**Old:**

````text
the merchant auth changes and the rmcp 3.13 upgrade)
````

**New:**

````text
the merchant auth changes, the rmcp 3.13 upgrade and the merchant routing batch)
````

### FR-13

**Old:**

````text
of an unencrypted PKCS#8 DER RSA private key of 2048 to 8192 bits, and SHALL reject startup otherwise
````

**New:**

````text
of exactly one unencrypted PKCS#8 DER structure holding an RSA private key of 2048 to 8192 bits, and SHALL reject startup otherwise, also for bytes before or after it
````

### NFR-2

**Old:**

````text
`LOG_FORMAT` (optional, default `pretty`), `TAP_MERCHANT_CONFIGS` (optional) |
````

**New:**

````text
`LOG_FORMAT` (optional, default `pretty`), `TAP_MERCHANT_CONFIGS` (optional). The only command-line argument is `--print-jwks` |
````

## REMOVED

None.

## Deviations

None.
