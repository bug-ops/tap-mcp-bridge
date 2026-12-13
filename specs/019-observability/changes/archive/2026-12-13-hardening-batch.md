# Delta: hardening batch (019-observability)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-13
**Branch**: `239-hardening-batch`

## ADDED

### FR-6

| FR-6 | WHEN any `RUST_LOG` directive enables `debug` or `trace` for `rmcp` targets THE SYSTEM SHALL still drop their events and spans below `info`, so that tool arguments (card, bank account and wallet data) never reach the logs | must |

## MODIFIED

### Status

**Old:**

````text
**Status**: Documented (as-built)
````

**New:**

````text
**Status**: Documented (as-built; metrics unwired; updated 2026-12-13 for the hardening batch)
````

### Open Question 1

**Old:**

````text
- `[NEEDS CLARIFICATION: is Prometheus metrics integration still planned (README/CHANGELOG reference it as a "production feature"), and if so, is a pull-based scrape endpoint or push-based exporter the intended design? This determines whether main.rs needs a second listener alongside the MCP stdio transport.]`
````

**New:**

````text
- `[NEEDS CLARIFICATION: is Prometheus metrics integration still planned (the documentation no longer claims a metrics endpoint, #238), and if so, is a pull-based scrape endpoint or push-based exporter the intended design? This determines whether main.rs needs a second listener alongside the MCP stdio transport.]`
````

## REMOVED

None.

## Deviations

None.
