# Spec 020 — `tap-mcp-server` Binary: MCP Stdio Server Exposing TAP Tools

**Status**: Documented (as-built; updated 2026-12-13 for the hardening batch and RSA-PSS signing, the merchant auth changes, the rmcp 3.13 upgrade, the merchant routing batch and #410)
**Priority**: N/A (subsystem documentation, not a fix)
**Type**: Subsystem specification — documents existing behavior
**Owner**: N/A
**Discovered**: Authored during specs migration cycle, 2026-08-08, closing the
subsystem-coverage gap against `.claude/rules/continuous-improvement.md` §
Project Subsystems
**Source**: `tap-mcp-server/src/{main,merchants,stdio}.rs`

> [!note]
> Describes existing, tested code. This is the binary crate that consumes
> [[014-mcp-tool-surface]]'s library functions and exposes them over the
> Model Context Protocol.

## 1. Overview

### Problem Statement

An MCP-compatible AI agent client (e.g. Claude Desktop) needs to discover and
invoke TAP operations as MCP tools over a standard transport. `tap-mcp-server`
is the binary that loads agent credentials from the environment, builds a
`TapSigner`, registers every `mcp` library function as an MCP tool, and serves
them over stdio using JSON-RPC 2.0 framing.

### Goal

Running `tap-mcp-server` with three required environment variables
(`TAP_AGENT_ID`, `TAP_AGENT_DIRECTORY`, `TAP_SIGNING_KEY`) and the optional
`TAP_SIGNING_ALGORITHM` produces a working
MCP server an agent client can `initialize` and `tools/list`/`tools/call`
against, with shutdown on Ctrl-C or when stdin closes.

### Out of Scope

- The tool implementations themselves — see [[014-mcp-tool-surface]]
- Logging/health-check internals — see [[019-observability]]

## 2. Data Model

| Entity | Description | Key Attributes |
|--------|-------------|-----------------|
| `Config` | Validated startup configuration | loaded via `Config::from_env()`; holds the parsed `AgentSigningKey`, not the key text |
| `TapMcpServer` | The MCP service implementor | `Arc<TapSigner>`, `ToolRouter`, start time, `agent_id`, `Arc<MerchantRegistry>`; manual `Debug` redacts the signer field as `"[TapSigner]"` |
| `MerchantRegistry` | Configured merchants keyed by the origin of their `base_url`, plus a default merchant without credentials; owns the server-wide `RateLimiter` | `admit(merchant_url)`, the only way to obtain a merchant |
| Per-tool request wrapper structs | e.g. `CheckoutRequest`, `BrowseRequest` | derive `Deserialize + JsonSchema`; map into the corresponding `mcp::*Params` type |
| `ConsumerContextArgs` | Consumer context flattened into the tools that send an ACRO | `add_to_cart`, `update_cart_item`, `create_order` and `process_payment` do not take it |
| `PaymentMethodRequest` | Describes only the JSON schema of `payment_method` | the server deserializes straight into the library's `PaymentMethodParams`; the `tools/list` schema is unchanged |
| `AddressRequest` | Describes only the JSON schema of `shipping_address`/`billing_address` | the server deserializes straight into the library `Address`, object only ([[014-mcp-tool-surface]] FR-30) |
| `EmptyRequest` | Zero-field request marker for parameterless tools | Declared as `struct EmptyRequest {}` (brace form), not a unit struct |
| `stdio` transport | Line filter on stdin and redaction of invalid-params errors around `rmcp`'s codec | replacements keep the length of the line; all other bytes are unchanged |

## 3. Functional Requirements

| ID | Requirement | Priority |
|----|------------|----------|
| FR-1 | WHEN the binary starts THE SYSTEM SHALL read and validate `TAP_AGENT_ID` (alphanumeric + `-`/`_`, 1–64 chars), `TAP_AGENT_DIRECTORY` (must be `https://`, must reject loopback hosts, userinfo, port 0, and `.`/`..` path segments), `TAP_SIGNING_ALGORITHM` (optional) and `TAP_SIGNING_KEY` in the encoding of that algorithm before constructing a signer | must |
| FR-2 | WHEN the algorithm is `ed25519` THE SYSTEM SHALL require exactly 64 hex characters and SHALL reject a seed whose bytes are all equal, since such a key is publicly derivable | must |
| FR-3 | WHEN the server starts THE SYSTEM SHALL call `init_observability` before config validation output is needed, so startup errors are captured by the configured log format | must |
| FR-4 | THE SYSTEM SHALL register exactly these MCP tools via `#[tool_router]`/`#[tool]`: `checkout_with_tap`, `browse_merchant`, `get_products`, `get_product`, `add_to_cart`, `get_cart`, `update_cart_item`, `remove_from_cart`, `create_order`, `get_order`, `process_payment`, `verify_agent_identity` | must |
| FR-5 | WHEN a tool takes no parameters THE SYSTEM SHALL use `Parameters<EmptyRequest>` (brace-form empty struct) rather than `Parameters<()>`, so the emitted JSON Schema is `type: "object"` rather than `type: "null"` (regression fix for #120) | must |
| FR-6 | WHEN the server reports its identity (MCP `initialize` response) THE SYSTEM SHALL override `ServerInfo` via `Implementation::new(CARGO_PKG_NAME, CARGO_PKG_VERSION)` so clients see `tap-mcp-server`'s own name/version, not the underlying `rmcp` framework's build identity | must |
| FR-7 | WHEN the process receives `Ctrl-C` or stdin closes THE SYSTEM SHALL exit, without waiting for a pending read of stdin (`main` shuts the runtime down in the background) | must |
| FR-8 | WHEN `verify_agent_identity` is invoked THE SYSTEM SHALL report signing-key-loaded status naming the algorithm, a JWKS-generation check, process uptime, and version — as a `HealthReport` (see [[019-observability]]) | must |
| FR-9 | WHEN `process_payment` is invoked THE SYSTEM SHALL call `process_payment_rate_limited` | must |
| FR-10 | WHEN a `tools/call` line carries an explicit `null` as `arguments`, `inputResponses` or `requestState` THE SYSTEM SHALL accept the call: a stdin filter in front of the codec replaces the `null` with `{}`, `{}` and `""` respectively, also when the line starts with a byte order mark (`rmcp` `~3.13` rejects these `null`s) | must |
| FR-11 | THE SYSTEM SHALL NOT log tool arguments at any `RUST_LOG` level ([[019-observability]] FR-6) | must |
| FR-12 | WHEN `TAP_SIGNING_ALGORITHM` is unset THE SYSTEM SHALL sign with Ed25519; WHEN it is set to anything but `ed25519` or `rsa-pss-sha256`, including empty, THE SYSTEM SHALL reject startup without echoing the value | must |
| FR-13 | WHEN the algorithm is `rsa-pss-sha256` THE SYSTEM SHALL read `TAP_SIGNING_KEY` as standard base64, on one line, of exactly one unencrypted PKCS#8 DER structure holding an RSA private key of 2048 to 8192 bits, and SHALL reject startup otherwise, also for bytes before or after it | must |
| FR-14 | WHEN `TAP_SIGNING_KEY` is not valid UTF-8 or cannot be loaded THE SYSTEM SHALL fail with an error that contains no part of the value | must |
| FR-15 | WHEN the server starts THE SYSTEM SHALL load the TOML files listed in `TAP_MERCHANT_CONFIGS` (separated like `PATH`; unset or empty means none) and SHALL fail startup if a file does not load, has no `base_url`, or repeats the origin of another file | must |
| FR-16 | WHEN a merchant tool is called THE SYSTEM SHALL use the configured merchant whose `base_url` has the origin of `merchant_url`, and otherwise the default merchant, so that credentials never go to another origin | must |
| FR-17 | WHEN a merchant tool is called THE SYSTEM SHALL apply the server-wide rate limit first ([[018-security-hardening]] FR-9) | must |
| FR-18 | WHEN the server sends a `-32602` (invalid params) error THE SYSTEM SHALL omit its `data`, which can quote client values | must |
| FR-19 | WHEN MCP initialization fails THE SYSTEM SHALL report a fixed text per failure kind; a transport failure additionally reports the SDK's operation context and the I/O error. The report contains nothing the client sent | must |
| FR-20 | WHEN the only argument is `--print-jwks` THE SYSTEM SHALL load the identity and key variables as for serving (not `TAP_MERCHANT_CONFIGS`), write the public JWKS as one line to stdout and exit 0 without starting an MCP session | must |
| FR-21 | WHEN the command line holds anything else THE SYSTEM SHALL fail before starting, without echoing the argument | must |
| FR-22 | WHEN a tool call carries a cart, product, variant, order or item id that breaks [[014-mcp-tool-surface]] FR-24 THE SYSTEM SHALL refuse it while deserializing the parameters, without quoting the value; the `tools/list` schema types them as strings | must |

## 4. Non-Functional Requirements

| ID | Category | Requirement |
|----|----------|-------------|
| NFR-1 | Transport | MCP is served exclusively over stdio with JSON-RPC 2.0 framing: `stdio::transport()` puts the stdin filter and the error redaction around `rmcp`'s codec; no network listener exists in this binary |
| NFR-2 | Configuration | All configuration is environment-variable-based: `TAP_AGENT_ID`, `TAP_AGENT_DIRECTORY`, `TAP_SIGNING_KEY` (required), `TAP_SIGNING_ALGORITHM` (optional, default `ed25519`), `RUST_LOG` (optional, default `info`), `LOG_FORMAT` (optional, default `pretty`), `TAP_MERCHANT_CONFIGS` (optional). The only command-line argument is `--print-jwks` |
| NFR-3 | Testability | Inline `#[cfg(test)]` module in `main.rs` covers config validation (including the loopback/userinfo/port-0/traversal/all-equal-byte-key regressions), algorithm selection and key loading, `get_info` identity, tool-list completeness (regression #121), and empty-request schema shape (regression #120) |
| NFR-4 | Secrets | `TAP_SIGNING_KEY` is read directly from the process environment by this binary at runtime — this is the one place in the project where a `TAP_*` secret is expected to come from an env var rather than the Zeph vault, since the binary itself has no vault integration; the vault is a development-workflow concern for this repo's own contributors, not a deployment requirement for consumers of the binary |
| NFR-5 | Build | The workspace requires Rust 1.96 or newer |

## 5. Edge Cases and Error Handling

| Scenario | Expected Behavior |
|----------|--------------------|
| `TAP_AGENT_DIRECTORY` is `https://user:pass@directory.example/` (userinfo present) | Startup rejected |
| `TAP_AGENT_DIRECTORY` path contains `..` | Startup rejected (regression #149 class) |
| `TAP_SIGNING_KEY` is 64 hex chars of all `0`s or all `f`s (`ed25519`) | Startup rejected (regression #148 class) |
| A tool call arrives before `initialize` completes | Handled by the underlying `rmcp` service lifecycle, not this binary's own logic |
| Ctrl-C arrives while a tool call is in flight | The server exits without waiting for the call; the client gets no result |
| A stdin line is longer than 16 MiB | It is passed on unchanged as it arrives, for the codec to reject; the filter never buffers more than the limit |
| A line is not a `tools/call` object, or repeats one of the three members | It is passed on byte for byte |
| Reading stdin fails | The error is logged and handled as end of input |

## 6. Agent Boundaries

### Always (without asking)
- Keep `Config::from_env()` as the single validation choke point for the agent and signing env vars
- Keep the tool list in FR-4 in sync with `tap-mcp-bridge`'s `mcp` module — if a new library tool function is added, register it here or explicitly note it is intentionally not yet exposed

### Ask First
- Adding a network-based transport (HTTP/SSE) alongside stdio — currently stdio-only by design
- Adding new required environment variables — expands the deployment contract for every consumer

### Never
- Read `TAP_SIGNING_KEY` (or any secret) from a file path or hardcoded default — env-var-only per FR-1
- Expose `ServerInfo` reflecting the underlying `rmcp` framework's identity instead of `tap-mcp-server`'s own (FR-6)

## 7. Open Questions

- `[NEEDS CLARIFICATION: is a network transport (HTTP/SSE per newer MCP spec revisions) planned, given rmcp 3.x's feature set now supports it, or is stdio-only a deliberate, permanent scope boundary for this binary?]`

> [!note]
> `requestState: null` reaches `rmcp` as `""`, not as an absent member. Neither the
> server nor `rmcp`'s tool router reads it; a server that adopts input-required
> retries would have to remove the member instead.

Known limits: an invalid-params error no longer tells the client what failed to parse, and the filter's buffers and `rmcp`'s argument values are not wiped.

## 8. See Also

- [[MOC-specs]] — all specifications
- [[007-weak-signing-keys-accepted]] — origin of FR-2's all-equal-byte-key rejection
- [[014-mcp-tool-surface]] — the library functions registered as tools here
- [[019-observability]] — `init_observability`/`HealthReport`, invoked from this binary's startup and `verify_agent_identity` respectively
- `tap-mcp-server/src/main.rs` — full implementation and inline tests
