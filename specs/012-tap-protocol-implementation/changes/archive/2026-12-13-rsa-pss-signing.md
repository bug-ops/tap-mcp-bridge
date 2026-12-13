# Delta: RSA-PSS-SHA256 signing (#236) (012-tap-protocol-implementation)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-13
**Branch**: `feat/236-rsa-pss-signing`

## ADDED

### Data model: AgentSigningKey

| `AgentSigningKey` | The agent's private key, Ed25519 or RSA; not `Clone`, `Debug` shows only the algorithm | `From<ed25519_dalek::SigningKey>`, `rsa_pss_from_pkcs8_der`, `algorithm()`, `public_jwk()` |
| `SignatureAlgorithm` | Algorithm of an agent's signatures | `Ed25519` (`ed25519`, JWS `EdDSA`), `RsaPssSha256` (`rsa-pss-sha256`, JWS `PS256`) |

### FR-16 to FR-18

| FR-16 | WHEN anything is signed THE SYSTEM SHALL use the algorithm of the signing key and name it in `alg`: `Signature-Input`, `Acro::alg`, `Apc::alg` (`SignatureAlgorithm`) and the ID token header (JWS name) | must |
| FR-17 | WHEN an RSA key signs an HTTP message, ACRO or APC THE SYSTEM SHALL use RSASSA-PSS with SHA-256 and the longest possible salt; WHEN it signs an ID token THE SYSTEM SHALL use `PS256` (salt 32) | must |
| FR-18 | WHEN `AgentSigningKey::rsa_pss_from_pkcs8_der` receives anything but an unencrypted PKCS#8 DER RSA key of 2048 to 8192 bits THE SYSTEM SHALL return `BridgeError::CryptoError` without key material. Bytes after a valid structure are accepted (`aws-lc-rs` behavior) | must |

## MODIFIED

### Status

**Old:**

````text
the wire/transport changes)
````

**New:**

````text
the wire/transport and RSA-PSS changes)
````

### Source

**Old:**

````text
`tap-mcp-bridge/src/tap/{mod,signer,target,
````

**New:**

````text
`tap-mcp-bridge/src/tap/{mod,key,signer,target,
````

### Problem statement

**Old:**

````text
RFC 9421 HTTP Message Signature over Ed25519, plus
````

**New:**

````text
RFC 9421 HTTP Message Signature (Ed25519 or RSA-PSS-SHA256), plus
````

### Goal

**Old:**

````text
A single `TapSigner` instance, constructed once from an `Ed25519` signing key
````

**New:**

````text
A single `TapSigner` instance, constructed once from an `AgentSigningKey`
````

### Data model: TapSigner

**Old:**

````text
| `TapSigner` | Holds the agent's Ed25519 signing key and identity; the sole signing entry point | `signing_key: SigningKey`, `agent_id: String`, `agent_directory: Arc<str>` |
````

**New:**

````text
| `TapSigner` | Holds the agent's signing key and identity; the sole signing entry point. `new` takes an Ed25519 key, `from_key` any `AgentSigningKey` | `signing_key: AgentSigningKey`, `agent_id: String`, `agent_directory: Arc<str>` |
````

### Data model: Jwk

**Old:**

````text
| `Jwk` / `Jwks` | Public key material for the agent directory endpoint | `kty, crv, x, kid, alg, key_use`; `Jwks.keys: Vec<Jwk>` |
````

**New:**

````text
| `Jwk` / `Jwks` | Public key material for the agent directory endpoint; parsing accepts only OKP and RSA keys and `EdDSA`/`PS256` | `key: JwkKey` (OKP `crv, x` or RSA `n, e`), `kid`, `alg: Option<JwsAlgorithm>`, `key_use`; `Jwks.keys: Vec<Jwk>` |
````

### FR-3

**Old:**

````text
| FR-3 | WHEN `TapSigner::generate_jwks` is called THE SYSTEM SHALL derive `kid` as the RFC 7638 JWK thumbprint of the agent's Ed25519 public key | must |
````

**New:**

````text
| FR-3 | WHEN `TapSigner::generate_jwks` is called THE SYSTEM SHALL publish the public key of the signing key with `kid` as its RFC 7638 thumbprint (OKP members `crv, kty, x`; RSA members `e, kty, n`); an Ed25519 JWK has `alg` `EdDSA`, an RSA JWK has no `alg` | must |
````

### NFR-2

**Old:**

````text
| NFR-2 | Security | The only supported signing algorithm today is Ed25519. No algorithm negotiation or downgrade path exists in `sign_request` (relevant to spec [[009-rsa-pss-signing-support]]) |
````

**New:**

````text
| NFR-2 | Security | The algorithm is a property of the key (Ed25519 or RSA-PSS-SHA256); there is no negotiation or fallback. `TapVerifier` verifies Ed25519 only and rebuilds the signature base with `alg="ed25519"`. Neither algorithm is post-quantum secure |
````

### Ask First

**Old:**

````text
- Adding a second signing algorithm (RSA-PSS) — see [[009-rsa-pss-signing-support]] for the open research spec that must resolve first
````

**New:**

````text
- Adding another signing algorithm, or RSA verification in `TapVerifier`
````

### Open gaps

**Old:**

````text
signatures, ID tokens and ACRO have no post-quantum option (#348)
````

**New:**

````text
HTTP signatures, ID tokens, ACRO and APC signatures have no post-quantum option (#348)
````

### See Also: spec 009

**Old:**

````text
open research on adding a second signing algorithm
````

**New:**

````text
RSA-PSS-SHA256 signing
````

## REMOVED

### Out of Scope: RSA-PSS

````text
- RSA-PSS-SHA256 as an alternative signing algorithm — not yet implemented;
  tracked separately in [[009-rsa-pss-signing-support]]
````

### Open question on spec 009

````text
- `[NEEDS CLARIFICATION: is RSA-PSS-SHA256 support (spec 009) still planned, and if so, does it require a breaking change to TapSigner's single-algorithm design, or an additive enum-based signer?]`
````

## Deviations

None.
