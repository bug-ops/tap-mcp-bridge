# Delta: hardening batch (020-tap-mcp-server-binary)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-13
**Branch**: `239-hardening-batch`

## ADDED

### FR-9 to FR-11

| FR-9 | WHEN `process_payment` is invoked THE SYSTEM SHALL call `process_payment_rate_limited` | must |
| FR-10 | WHEN `tools/call` carries `"arguments": null` THE SYSTEM SHALL handle it as a call without arguments; `rmcp` is held at `~3.12` for this | must |
| FR-11 | THE SYSTEM SHALL NOT log tool arguments at any `RUST_LOG` level ([[019-observability]] FR-6) | must |

### NFR-5

| NFR-5 | Build | The workspace requires Rust 1.96 or newer |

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

### Data model: request wrappers

**Old:**

````text
| Per-tool request wrapper structs | e.g. `CheckoutRequest`, `BrowseRequest` | derive `Deserialize + JsonSchema`; map 1:1 into the corresponding `mcp::*Params` type |
````

**New:**

````text
| Per-tool request wrapper structs | e.g. `CheckoutRequest`, `BrowseRequest` | derive `Deserialize + JsonSchema`; map into the corresponding `mcp::*Params` type |
| `ConsumerContextArgs` | Consumer context flattened into the tools that send an ACRO | `add_to_cart`, `update_cart_item`, `create_order` and `process_payment` do not take it |
````

### Open Questions

**Old:**

````text
- `[NEEDS CLARIFICATION: is a network transport (HTTP/SSE per newer MCP spec revisions) planned, given rmcp 3.x's feature set now supports it, or is stdio-only a deliberate, permanent scope boundary for this binary?]`
````

**New:**

````text
- `[NEEDS CLARIFICATION: is a network transport (HTTP/SSE per newer MCP spec revisions) planned, given rmcp 3.x's feature set now supports it, or is stdio-only a deliberate, permanent scope boundary for this binary?]`

Open gaps tracked as issues: the server loads no merchant config, so it cannot authenticate to merchants (#350); only `process_payment` is rate limited (#353); the `rmcp` upgrade is undecided (#357); payment request types derive `Debug` over card data (#358).
````

## REMOVED

None.

## Deviations

None.
