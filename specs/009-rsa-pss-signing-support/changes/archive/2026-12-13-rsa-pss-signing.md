# Delta: RSA-PSS-SHA256 signing (#236) (009-rsa-pss-signing-support)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-13
**Branch**: `feat/236-rsa-pss-signing`

## ADDED

None.

## MODIFIED

### Status

**Old:**

````text
**Status**: Draft
````

**New:**

````text
**Status**: Implemented (#236)
````

### Owner

**Old:**

````text
**Owner**: TBD
````

**New:**

````text
**Owner**: N/A
````

### Problem statement tense

**Old:**

````text
## Problem Statement

````

**New:**

````text
## Problem Statement

> [!note]
> Describes the state before #236. The requirements below are as implemented.

````

### FR-2

**Old:**

````text
**FR-2**: The bridge MUST support signing RFC 9421 message signatures
with RSA-PSS-SHA256 (RSASSA-PSS using SHA-256, per RFC 9421 §3.3.6 /
the `rsa-pss-sha256` registered algorithm identifier), in addition to
the existing Ed25519 (`ed25519`) path.
````

**New:**

````text
**FR-2**: The bridge MUST support signing RFC 9421 message signatures with
RSASSA-PSS, SHA-256 as hash and MGF1 hash, and the longest possible salt, sent as
`alg="rsa-pss-sha256"`, in addition to Ed25519. This is the form of Visa's TAP
reference agent. `rsa-pss-sha256` is not an RFC 9421 registered identifier: §3.3
registers `rsa-pss-sha512` (salt 64). ACRO and APC signatures use the same
parameters. The ID token of an RSA key is JWS `PS256` (salt 32, RFC 7518 §3.5).
````

### FR-3

**Old:**

````text
**FR-3**: RSA key material MUST be loadable through a mechanism
consistent with the project's existing key-handling conventions (e.g.
`TAP_SIGNING_KEY`-style configuration in `tap-mcp-server`, or an
equivalent explicit key-loading API in the library). Exact format
(PEM, PKCS#8, raw modulus/exponent) is left to `/sdd plan`.
````

**New:**

````text
**FR-3**: `tap-mcp-server` MUST select the algorithm from `TAP_SIGNING_ALGORITHM`
(`ed25519` or `rsa-pss-sha256`). An RSA key in `TAP_SIGNING_KEY` is standard
base64, on one line, of an unencrypted PKCS#8 DER private key. The library loads
it with `AgentSigningKey::rsa_pss_from_pkcs8_der`.
````

### FR-4

**Old:**

````text
thumbprinting (RFC 7638) work for both algorithms.
````

**New:**

````text
thumbprinting (RFC 7638) work for both algorithms. An RSA JWK has no `alg`,
because the same key signs with two salt lengths.
````

### FR-6

**Old:**

````text
**FR-6**: WHEN an RSA key is configured, THE SYSTEM SHALL validate key
strength (e.g. minimum modulus size — align with common TAP/PKI
guidance, likely 2048-bit minimum, `[NEEDS CLARIFICATION: minimum RSA
key size mandated or recommended by the TAP spec, if any]`) before
accepting it, mirroring the existing weak-key rejection posture
established for Ed25519 seeds (see Spec 007).
````

**New:**

````text
**FR-6**: WHEN an RSA key is configured, THE SYSTEM SHALL accept only a modulus of
2048 to 8192 bits (the bounds enforced by `aws-lc-rs`), mirroring the weak-key
rejection posture of Spec 007.
````

### FR-7

**Old:**

````text
**FR-7**: A regression test suite MUST cover RSA-PSS-SHA256 signing
end-to-end: `Acro`/`Apc` construction with `alg: "rsa-pss-sha256"`,
`Signature-Input` header construction, and signature verification
against a known-good fixture (mirroring the existing Ed25519 test
coverage in `acro.rs`, `apc.rs`, and `signer.rs`).
````

**New:**

````text
**FR-7**: Tests MUST cover RSA-PSS-SHA256 `Acro`/`Apc` construction,
`Signature-Input`, and signature verification by an independent implementation
(the `openssl` CLI). `TapVerifier` verifies Ed25519 only.
````

### NFR Compatibility

**Old:**

````text
- **Compatibility**: Adding RSA-PSS-SHA256 support MUST NOT change the
  wire format, default algorithm, or public API behavior for existing
  Ed25519-only callers. This is an additive capability.
````

**New:**

````text
- **Compatibility**: The default algorithm and the Ed25519 wire format MUST NOT
  change, and `TapSigner::new` keeps its signature. Other public API breaks are
  allowed (narrowed from "no public API change for Ed25519 callers"; approved by
  the user on 2026-12-13): `Acro::create`, `Apc::create` and `IdToken::create`
  take `&AgentSigningKey`, `Acro::alg`/`Apc::alg` are `SignatureAlgorithm`, and
  `Jwk` carries `key: JwkKey` with an optional `alg`.
````

### NFR Crypto library

**Old:**

````text
- **Crypto library choice**: `[NEEDS CLARIFICATION: which RSA crate —
  `rsa` (pure Rust, RustCrypto), `ring`, or an OpenSSL binding — best
  fits this project's existing dependency posture (`ed25519-dalek`,
  workspace `deny.toml` license/advisory constraints)? This is a
  `/sdd plan` decision but flagged here since it affects feasibility.]`
````

**New:**

````text
- **Crypto library choice**: `aws-lc-rs` (1.19 or newer), already a dependency.
  No `rsa` crate and no `ring`.
````

### NFR Performance latency

**Old:**

````text
latency once implemented.
````

**New:**

````text
latency. Benchmark: `rsa_pss_sign` in `benches/tap_critical_paths.rs`.
````

### NFR Security

**Old:**

````text
- **Security**: RSA-PSS-SHA256 must use a cryptographically secure
  salt length and SHA-256 as both hash and MGF1 hash, per RFC 9421
  §3.3.6, to avoid downgrade or malleability issues. No custom padding
  scheme.
````

**New:**

````text
- **Security**: salt from a CSPRNG, SHA-256 as hash and MGF1 hash, the salt length
  of FR-2. No custom padding scheme. Errors never contain key material. RSA-PSS,
  like Ed25519, is not post-quantum secure (#348).
````

### Edge case: malformed

**Old:**

````text
| RSA key configured but malformed (bad PEM/DER) | Fail fast at load time with a clear parse error, not a silent fallback to Ed25519 |
````

**New:**

````text
| RSA key configured but malformed (not base64, PEM, PKCS#1, encrypted, or another key type) | Fail at load time with an error that names the expected encoding and never echoes the value; no fallback to Ed25519 |
````

### Edge case: dual key

**Old:**

````text
| Both an Ed25519 and RSA key configured simultaneously | `[NEEDS CLARIFICATION: is dual-key configuration in scope, or is algorithm selection strictly one-key-one-algorithm per deployment?]` |
````

**New:**

````text
| Both an Ed25519 and RSA key wanted | Not supported: one key and one algorithm per deployment |
````

### Design choices

**Old:**

````text
This research finding intentionally stops short of prescribing HOW.
Key questions for the planning phase:
````

**New:**

````text
Resolved in #236: `TAP_SIGNING_ALGORITHM` and the `SignatureAlgorithm` enum select
the algorithm; `aws-lc-rs` signs RSA; `AgentSigningKey` is an enum-backed key type
without a signer trait; thumbprints use the members of each `kty`.
````

## REMOVED

### Design questions

````text
1. **Algorithm selection mechanism** — new env var
   (`TAP_SIGNING_ALGORITHM`), key-format sniffing (detect RSA vs
   Ed25519 from the key material itself), or explicit
   `SigningAlgorithm` enum on the library's public API?
2. **RSA crate choice** — pure-Rust `rsa` crate vs. `ring` vs. an
   OpenSSL binding; must satisfy `cargo make deny` (license/advisory
   bans) and the workspace's `unsafe`-avoidance posture.
3. **Signer abstraction** — does `tap-mcp-bridge/src/tap/signer.rs`
   need a `Signer` trait with `Ed25519Signer` / `RsaPssSigner`
   implementations, or a simpler enum-dispatch approach appropriate
   for an MVP (per this project's "no premature abstraction"
   convention)?
4. **JWK/thumbprint impact** — RFC 7638 thumbprint computation differs
   between OKP (`crv`, `kty`, `x`) and RSA (`e`, `kty`, `n`) member
   sets; verify the thumbprint module generalizes correctly for both.
````

## Deviations

- FR-2: Visa's maximum salt instead of the RFC 9421 3.3.6 parameters cited by the draft.
- Compatibility NFR narrowed (approved by the user, 2026-12-13).
