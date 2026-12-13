# Spec 009 — `tap-mcp-bridge` signs exclusively with Ed25519; official TAP reference agent also supports RSA-PSS-SHA256

**Status**: Implemented (#236)
**Priority**: P2 (Research / parity gap — interoperability risk with RSA-only merchants, not a defect in current behavior)
**Type**: Research finding — algorithm parity gap
**Owner**: N/A
**Discovered**: Cycle 26, 2026-08-08
**Source**: Research comparison against https://github.com/visa/trusted-agent-protocol (`tap-agent/` reference implementation README)

## Problem Statement

> [!note]
> Describes the state before #236. The requirements below are as implemented.

`tap-mcp-bridge`'s TAP signing implementation hardcodes the RFC 9421
signature algorithm to Ed25519. The `alg` field is a string literal,
not a configurable or pluggable value:

- `tap-mcp-bridge/src/tap/acro.rs:185` — `alg: "ed25519".to_owned()`
  inside `Acro` construction (also documented as "always ed25519" at
  `acro.rs:122`).
- `tap-mcp-bridge/src/tap/apc.rs:195` — same pattern for `Apc`
  (documented as "always ed25519" at `apc.rs:146`).
- `tap-mcp-bridge/src/tap/signer.rs:150-151` and `:430-431` — the
  `Signature-Input` header is built with a literal
  `alg="ed25519"` component.
- `tap-mcp-bridge/src/tap/jwk.rs` — the JWK representation is
  hardcoded to `kty: "OKP"`, `crv: "Ed25519"` (an Octet Key Pair JWK);
  there is no `kty: "RSA"` path.
- `tap-mcp-bridge/Cargo.toml:26` — only `ed25519-dalek` is a signing
  dependency; no RSA crate (`rsa`, `ring`, or similar) is present.
- No `SigningAlgorithm` enum, trait abstraction, or algorithm
  selection point exists anywhere under `tap-mcp-bridge/src/tap/`.

Visa's official reference implementation at
[visa/trusted-agent-protocol](https://github.com/visa/trusted-agent-protocol)
(the `tap-agent/` Streamlit reference agent) documents support for two
RFC 9421-compatible signing algorithms:

- **Ed25519** — recommended, modern, fast (this bridge's only path today).
- **RSA-PSS-SHA256** — traditional RSA with PSS padding and SHA-256,
  used by merchants whose key-management infrastructure is RSA-based
  (e.g. existing HSM/PKI deployments that predate widespread Ed25519
  adoption).

`tap-mcp-bridge` exists specifically to let AI agents interoperate
with TAP-conformant merchants. Because the reference implementation —
the interoperability baseline for the whole protocol ecosystem —
treats RSA-PSS-SHA256 as a first-class algorithm choice, any merchant
that only accepts RSA-PSS-SHA256 signatures (by policy, compliance
requirement, or existing key infrastructure) **cannot transact through
this bridge at all**. This is a genuine interoperability gap, not a
cosmetic omission: the bridge's entire purpose is broad merchant
compatibility, and the current implementation silently narrows that to
"merchants that accept Ed25519."

This spec captures **what** the gap is and **why** it matters. It
deliberately does not prescribe an implementation (crate choice, key
storage format, negotiation protocol) — that belongs to `/sdd plan`.

## User Stories

### US-1: Merchant that only accepts RSA-PSS-SHA256

AS A merchant operator running a TAP-conformant backend that only
verifies RSA-PSS-SHA256 signatures (e.g. because their HSM/PKI
infrastructure issues RSA keys and cannot mint Ed25519 keys)
I WANT an agent using `tap-mcp-bridge` to be able to sign TAP requests
with RSA-PSS-SHA256
SO THAT agents built on this bridge can complete checkout flows against
my storefront without me having to add Ed25519 key support first.

**Acceptance criteria:**
```
GIVEN a merchant backend configured to verify RFC 9421 signatures
      using RSA-PSS-SHA256 only
WHEN an agent operator configures tap-mcp-bridge with an RSA signing
     key and the matching algorithm selection
THEN the bridge produces an ACRO/APC payload and Signature-Input
     header with alg="rsa-pss-sha256", and the merchant's verifier
     accepts the request
```

### US-2: Agent operator wanting broader merchant compatibility

AS A TAP agent operator deploying `tap-mcp-server` across multiple
merchants
I WANT to choose the signing algorithm per deployment (Ed25519 or
RSA-PSS-SHA256) via configuration, without forking the bridge
SO THAT I can target the widest possible set of TAP-conformant
merchants with a single codebase, matching what the official
reference agent already offers.

**Acceptance criteria:**
```
GIVEN an operator configuring TAP_SIGNING_KEY (or equivalent) for
      tap-mcp-server
WHEN the operator supplies an RSA private key and selects
     RSA-PSS-SHA256 as the algorithm
THEN the server starts successfully, signs all outbound TAP requests
     with RSA-PSS-SHA256, and Ed25519-only deployments remain
     unaffected (no behavior change for existing Ed25519 users)
```

## Functional Requirements

**FR-1**: The signing algorithm MUST become a selectable/pluggable
property rather than a hardcoded literal. `Acro::alg`, `Apc::alg`, and
the `Signature-Input` header's `alg` parameter MUST reflect the
algorithm actually used to produce the signature, not a fixed string.

**FR-2**: The bridge MUST support signing RFC 9421 message signatures with
RSASSA-PSS, SHA-256 as hash and MGF1 hash, and the longest possible salt, sent as
`alg="rsa-pss-sha256"`, in addition to Ed25519. This is the form of Visa's TAP
reference agent. `rsa-pss-sha256` is not an RFC 9421 registered identifier: §3.3
registers `rsa-pss-sha512` (salt 64). ACRO and APC signatures use the same
parameters. The ID token of an RSA key is JWS `PS256` (salt 32, RFC 7518 §3.5).

**FR-3**: `tap-mcp-server` MUST select the algorithm from `TAP_SIGNING_ALGORITHM`
(`ed25519` or `rsa-pss-sha256`). An RSA key in `TAP_SIGNING_KEY` is standard
base64, on one line, of an unencrypted PKCS#8 DER private key. The library loads
it with `AgentSigningKey::rsa_pss_from_pkcs8_der`.

**FR-4**: The JWK representation (`tap-mcp-bridge/src/tap/jwk.rs`)
MUST be extended to represent RSA public keys (`kty: "RSA"` with `n`
and `e` members per RFC 7518 §6.3.1) alongside the existing OKP/Ed25519
representation, so that agent-directory publication and JWK
thumbprinting (RFC 7638) work for both algorithms. An RSA JWK has no `alg`,
because the same key signs with two salt lengths.

**FR-5**: WHEN no algorithm is explicitly configured, THE SYSTEM SHALL
default to Ed25519, preserving current behavior for all existing
deployments (no breaking change for the default path).

**FR-6**: WHEN an RSA key is configured, THE SYSTEM SHALL accept only a modulus of
2048 to 8192 bits (the bounds enforced by `aws-lc-rs`), mirroring the weak-key
rejection posture of Spec 007. The key MUST be exactly one PKCS#8 DER structure:
bytes before or after it are refused (#384).

**FR-7**: Tests MUST cover RSA-PSS-SHA256 `Acro`/`Apc` construction,
`Signature-Input`, and signature verification by an independent implementation
(the `openssl` CLI). `TapVerifier` verifies Ed25519 only.

**FR-8**: Both a library example (per this repo's convention of
exercising critical paths through `tap-mcp-bridge/examples/`) and the
`tap-mcp-server` MCP tool path MUST be able to exercise RSA-PSS-SHA256
signing, consistent with the project's cross-interface-consistency
requirement (`.claude/rules/continuous-improvement.md`).

## Non-Functional Requirements

- **Compatibility**: The default algorithm and the Ed25519 wire format MUST NOT
  change, and `TapSigner::new` keeps its signature. Other public API breaks are
  allowed (narrowed from "no public API change for Ed25519 callers"; approved by
  the user on 2026-12-13): `Acro::create`, `Apc::create` and `IdToken::create`
  take `&AgentSigningKey`, `Acro::alg`/`Apc::alg` are `SignatureAlgorithm`, and
  `Jwk` carries `key: JwkKey` with an optional `alg`.
- **Crypto library choice**: `aws-lc-rs` (1.19 or newer), already a dependency.
  No `rsa` crate and no `ring`.
- **Performance**: RSA-PSS-SHA256 signing/verification is
  computationally heavier than Ed25519 (larger keys, modular
  exponentiation vs. elliptic-curve operations). The chosen
  implementation should not introduce unbounded latency in the
  checkout hot path; benchmark against existing Ed25519 signing
  latency. Benchmark: `rsa_pss_sign` in `benches/tap_critical_paths.rs`.
- **Key management**: RSA private keys are larger and have more
  encoding variants (PKCS#1 vs PKCS#8, DER vs PEM) than the raw 32-byte
  Ed25519 seed currently accepted via `TAP_SIGNING_KEY`. The configured
  loading mechanism must not weaken the "secrets never in this repo's
  dev workflow, resolved via the Zeph age vault" convention.
- **Security**: salt from a CSPRNG, SHA-256 as hash and MGF1 hash, the salt length
  of FR-2. No custom padding scheme. Errors never contain key material. RSA-PSS,
  like Ed25519, is not post-quantum secure (#348).
- **No regression to Ed25519 default path**: existing test suites,
  examples, and merchant TOML fixtures under
  `tap-mcp-bridge/examples/merchants/` must continue to pass unchanged.

## Edge Cases and Error Handling

| Scenario | Expected Behavior |
|----------|-------------------|
| No algorithm configured | Default to Ed25519 (current behavior, unchanged) |
| RSA key configured but below minimum strength | Bridge refuses to start / sign, with an explicit error message (mirrors Spec 007's weak-key rejection posture) |
| RSA key configured but malformed (not base64, PEM, PKCS#1, encrypted, or another key type) | Fail at load time with an error that names the expected encoding and never echoes the value; no fallback to Ed25519 |
| Merchant rejects the chosen algorithm | Out of scope for this spec — algorithm negotiation/fallback (trying both algorithms against a merchant) is a design question for `/sdd plan`, not assumed here |
| Both an Ed25519 and RSA key wanted | Not supported: one key and one algorithm per deployment |

## Design Choices

Resolved in #236: `TAP_SIGNING_ALGORITHM` and the `SignatureAlgorithm` enum select
the algorithm; `aws-lc-rs` signs RSA; `AgentSigningKey` is an enum-backed key type
without a signer trait; thumbprints use the members of each `kty`.

## See Also

- [Visa Trusted Agent Protocol reference implementation](https://github.com/visa/trusted-agent-protocol) — `tap-agent/` README documents both Ed25519 and RSA-PSS-SHA256 as supported signing algorithms
- [RFC 9421 — HTTP Message Signatures](https://www.rfc-editor.org/rfc/rfc9421.html) — §3.3.6 defines `rsa-pss-sha256`; §3.3.7 defines `ed25519` (this bridge's current sole path)
- [RFC 7518 — JSON Web Algorithms](https://www.rfc-editor.org/rfc/rfc7518.html) — §6.3.1 defines the RSA JWK member set (`n`, `e`) needed to extend `tap-mcp-bridge/src/tap/jwk.rs`
- [RFC 7638 — JSON Web Key (JWK) Thumbprint](https://www.rfc-editor.org/rfc/rfc7638.html) — thumbprint canonicalization differs by `kty`
- Spec 007 (`specs/007-weak-signing-keys-accepted/spec.md`) — precedent for weak-key rejection posture, to be mirrored for RSA key strength validation (FR-6)
- `tap-mcp-bridge/src/tap/acro.rs`, `apc.rs`, `signer.rs`, `jwk.rs` — current Ed25519-only implementation
