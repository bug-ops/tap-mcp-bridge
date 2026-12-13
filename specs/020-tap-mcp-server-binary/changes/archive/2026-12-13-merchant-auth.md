# Delta: merchant auth and configuration (#350, #351, #352, #353, #356) (020-tap-mcp-server-binary)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-13
**Branch**: `feat/350-merchant-auth`

## ADDED

### Data model: MerchantRegistry

| `MerchantRegistry` | Configured merchants keyed by the origin of their `base_url`, plus a default merchant without credentials; owns the server-wide `RateLimiter` | `admit(merchant_url)`, the only way to obtain a merchant |

### FR-15 to FR-17

| FR-15 | WHEN the server starts THE SYSTEM SHALL load the TOML files listed in `TAP_MERCHANT_CONFIGS` (separated like `PATH`; unset or empty means none) and SHALL fail startup if a file does not load, has no `base_url`, or repeats the origin of another file | must |
| FR-16 | WHEN a merchant tool is called THE SYSTEM SHALL use the configured merchant whose `base_url` has the origin of `merchant_url`, and otherwise the default merchant, so that credentials never go to another origin | must |
| FR-17 | WHEN a merchant tool is called THE SYSTEM SHALL apply the server-wide rate limit first ([[018-security-hardening]] FR-9) | must |

## MODIFIED

### Status

**Old:**

````text
updated 2026-12-13 for the hardening batch and RSA-PSS signing
````

**New:**

````text
updated 2026-12-13 for the hardening batch and RSA-PSS signing and the merchant auth changes
````

### Source

**Old:**

````text
**Source**: `tap-mcp-server/src/main.rs`
````

**New:**

````text
**Source**: `tap-mcp-server/src/{main,merchants}.rs`
````

### Data model: TapMcpServer

**Old:**

````text
`Arc<TapSigner>`, `ToolRouter`, start time, `agent_id`
````

**New:**

````text
`Arc<TapSigner>`, `ToolRouter`, start time, `agent_id`, `Arc<MerchantRegistry>`
````

### NFR-2

**Old:**

````text
`LOG_FORMAT` (optional, default `pretty`) |
````

**New:**

````text
`LOG_FORMAT` (optional, default `pretty`), `TAP_MERCHANT_CONFIGS` (optional) |
````

### Open gaps

**Old:**

````text
the server loads no merchant config, so it cannot authenticate to merchants (#350); only `process_payment` is rate limited (#353); 
````

**New:**

````text

````

## REMOVED

None.

## Deviations

None.
