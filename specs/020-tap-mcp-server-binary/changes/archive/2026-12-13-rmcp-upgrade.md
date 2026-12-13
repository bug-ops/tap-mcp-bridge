# Delta: rmcp 3.13 upgrade and stdio filter (#357, #369) (020-tap-mcp-server-binary)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-13
**Branch**: `feat/357-rmcp-upgrade`

## ADDED

### Data model: stdio transport (#357)

| `stdio` transport | Line filter on stdin and redaction of invalid-params errors around `rmcp`'s codec | replacements keep the length of the line; all other bytes are unchanged |

### FR-18, FR-19 (#357, #369)

| FR-18 | WHEN the server sends a `-32602` (invalid params) error THE SYSTEM SHALL omit its `data`, which can quote client values | must |
| FR-19 | WHEN MCP initialization fails THE SYSTEM SHALL report a fixed text per failure kind; a transport failure additionally reports the SDK's operation context and the I/O error. The report contains nothing the client sent | must |

## MODIFIED

### Status

**Old:**

````text
RSA-PSS signing and the merchant auth changes)
````

**New:**

````text
RSA-PSS signing, the merchant auth changes and the rmcp 3.13 upgrade)
````

### Source list

**Old:**

````text
`tap-mcp-server/src/{main,merchants}.rs`
````

**New:**

````text
`tap-mcp-server/src/{main,merchants,stdio}.rs`
````

### Goal: shutdown

**Old:**

````text
with graceful shutdown on Ctrl-C.
````

**New:**

````text
with shutdown on Ctrl-C or when stdin closes.
````

### FR-7

**Old:**

````text
| FR-7 | WHEN the process receives `Ctrl-C` (or the MCP service's `waiting()` future completes) THE SYSTEM SHALL shut down gracefully via `tokio::select!` between the two futures | must |
````

**New:**

````text
| FR-7 | WHEN the process receives `Ctrl-C` or stdin closes THE SYSTEM SHALL exit, without waiting for a pending read of stdin (`main` shuts the runtime down in the background) | must |
````

### FR-10

**Old:**

````text
| FR-10 | WHEN `tools/call` carries `"arguments": null` THE SYSTEM SHALL handle it as a call without arguments; `rmcp` is held at `~3.12` for this | must |
````

**New:**

````text
| FR-10 | WHEN a `tools/call` line carries an explicit `null` as `arguments`, `inputResponses` or `requestState` THE SYSTEM SHALL accept the call: a stdin filter in front of the codec replaces the `null` with `{}`, `{}` and `""` respectively, also when the line starts with a byte order mark (`rmcp` `~3.13` rejects these `null`s) | must |
````

### NFR-1

**Old:**

````text
| NFR-1 | Transport | MCP is served exclusively over stdio (`rmcp::transport::stdio()`) with JSON-RPC 2.0 framing; no network listener exists in this binary |
````

**New:**

````text
| NFR-1 | Transport | MCP is served exclusively over stdio with JSON-RPC 2.0 framing: `stdio::transport()` puts the stdin filter and the error redaction around `rmcp`'s codec; no network listener exists in this binary |
````

### Edge case: Ctrl-C in flight

**Old:**

````text
| Ctrl-C arrives while a tool call is in flight | `tokio::select!` races shutdown against the service's `waiting()` future; in-flight call completion behavior is governed by `rmcp`'s own service shutdown semantics, not re-implemented here |
````

**New:**

````text
| Ctrl-C arrives while a tool call is in flight | The server exits without waiting for the call; the client gets no result |
| A stdin line is longer than 16 MiB | It is passed on unchanged as it arrives, for the codec to reject; the filter never buffers more than the limit |
| A line is not a `tools/call` object, or repeats one of the three members | It is passed on byte for byte |
| Reading stdin fails | The error is logged and handled as end of input |
````

### Open gaps (#357 closed)

**Old:**

````text
Open gaps tracked as issues: the `rmcp` upgrade is undecided (#357).
````

**New:**

````text
> [!note]
> `requestState: null` reaches `rmcp` as `""`, not as an absent member. Neither the
> server nor `rmcp`'s tool router reads it; a server that adopts input-required
> retries would have to remove the member instead.

Known limits: an invalid-params error no longer tells the client what failed to parse, and the filter's buffers and `rmcp`'s argument values are not wiped.
````

## REMOVED

None.

## Deviations

Invalid-params errors are redacted on output instead of validating the input, which would have to mirror `rmcp`'s types (developer's choice during validation). `requestState: null` becomes `""` rather than being removed.
