# Delta: RSA-PSS-SHA256 signing (#236) (020-tap-mcp-server-binary)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-13
**Branch**: `feat/236-rsa-pss-signing`

## ADDED

### FR-12 to FR-14

| FR-12 | WHEN `TAP_SIGNING_ALGORITHM` is unset THE SYSTEM SHALL sign with Ed25519; WHEN it is set to anything but `ed25519` or `rsa-pss-sha256`, including empty, THE SYSTEM SHALL reject startup without echoing the value | must |
| FR-13 | WHEN the algorithm is `rsa-pss-sha256` THE SYSTEM SHALL read `TAP_SIGNING_KEY` as standard base64, on one line, of an unencrypted PKCS#8 DER RSA private key of 2048 to 8192 bits, and SHALL reject startup otherwise | must |
| FR-14 | WHEN `TAP_SIGNING_KEY` is not valid UTF-8 or cannot be loaded THE SYSTEM SHALL fail with an error that contains no part of the value | must |

## MODIFIED

### Status

**Old:**

````text
updated 2026-12-13 for the hardening batch)
````

**New:**

````text
updated 2026-12-13 for the hardening batch and RSA-PSS signing)
````

### Data model: Config

**Old:**

````text
| `Config` | Validated startup configuration | loaded via `Config::from_env()` |
````

**New:**

````text
| `Config` | Validated startup configuration | loaded via `Config::from_env()`; holds the parsed `AgentSigningKey`, not the key text |
````

### FR-1

**Old:**

````text
| FR-1 | WHEN the binary starts THE SYSTEM SHALL read and validate `TAP_AGENT_ID` (alphanumeric + `-`/`_`, 1–64 chars), `TAP_AGENT_DIRECTORY` (must be `https://`, must reject loopback hosts, userinfo, port 0, and `.`/`..` path segments), and `TAP_SIGNING_KEY` (exactly 64 hex characters / 32 bytes, must reject any all-bytes-equal seed) before constructing a signer | must |
````

**New:**

````text
| FR-1 | WHEN the binary starts THE SYSTEM SHALL read and validate `TAP_AGENT_ID` (alphanumeric + `-`/`_`, 1–64 chars), `TAP_AGENT_DIRECTORY` (must be `https://`, must reject loopback hosts, userinfo, port 0, and `.`/`..` path segments), `TAP_SIGNING_ALGORITHM` (optional) and `TAP_SIGNING_KEY` in the encoding of that algorithm before constructing a signer | must |
````

### FR-2

**Old:**

````text
| FR-2 | WHEN `TAP_SIGNING_KEY` decodes to a seed where every byte is equal (all-zero, all-`0xff`, or any other repeated byte) THE SYSTEM SHALL reject startup, since such a key is publicly derivable | must |
````

**New:**

````text
| FR-2 | WHEN the algorithm is `ed25519` THE SYSTEM SHALL require exactly 64 hex characters and SHALL reject a seed whose bytes are all equal, since such a key is publicly derivable | must |
````

### FR-8

**Old:**

````text
status, a JWKS-generation check
````

**New:**

````text
status naming the algorithm, a JWKS-generation check
````

### NFR-2

**Old:**

````text
`TAP_SIGNING_KEY` (required), `RUST_LOG`
````

**New:**

````text
`TAP_SIGNING_KEY` (required), `TAP_SIGNING_ALGORITHM` (optional, default `ed25519`), `RUST_LOG`
````

### NFR-3

**Old:**

````text
signer creation, `get_info`
````

**New:**

````text
algorithm selection and key loading, `get_info`
````

### Edge case: weak seed

**Old:**

````text
| `TAP_SIGNING_KEY` is 64 hex chars of all `0`s or all `f`s | Startup rejected (regression #148 class) |
````

**New:**

````text
| `TAP_SIGNING_KEY` is 64 hex chars of all `0`s or all `f`s (`ed25519`) | Startup rejected (regression #148 class) |
````

### Boundaries: Config

**Old:**

````text
for all three required env vars
````

**New:**

````text
for the agent and signing env vars
````

### Goal

**Old:**

````text
(`TAP_AGENT_ID`, `TAP_AGENT_DIRECTORY`, `TAP_SIGNING_KEY`) produces
````

**New:**

````text
(`TAP_AGENT_ID`, `TAP_AGENT_DIRECTORY`, `TAP_SIGNING_KEY`) and the optional
`TAP_SIGNING_ALGORITHM` produces
````

## REMOVED

None.

## Deviations

None.
