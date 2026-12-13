# Delta: lint suppressions use `expect` (#361) (019-observability)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-13
**Branch**: `feat/357-rmcp-upgrade`

## ADDED

None.

## MODIFIED

### Overview warning

**Old:**

````text
> whole module carries `#![allow(dead_code, reason = "Metrics struct prepared
> for future integration")]`.
````

**New:**

````text
> whole module carries `expect(dead_code, reason = "Metrics struct prepared for
> future integration")`, applied outside test builds.
````

### Ask First: dead-code suppression

**Old:**

````text
- Removing the `#![allow(dead_code, ...)]` on this module — only do so once `Metrics` actually has a caller
````

**New:**

````text
- Removing the `expect(dead_code, ...)` on this module — only do so once `Metrics` actually has a caller
````

## REMOVED

None.

## Deviations

None.
