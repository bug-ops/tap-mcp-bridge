# Spec 012 — `tap` Subsystem: RFC 9421 Signatures, JWK/JWT, ACRO/APC

**Status**: Documented (as-built; updated 2026-12-13 for the hardening batch and the wire/transport and RSA-PSS changes)
**Priority**: N/A (subsystem documentation, not a fix)
**Type**: Subsystem specification — documents existing behavior
**Owner**: N/A
**Discovered**: Authored during specs migration cycle, 2026-08-08, to close the
subsystem-coverage gap identified against `.claude/rules/continuous-improvement.md`
§ Project Subsystems (the 11 pre-existing specs are individual bug-fix/finding
specs, not subsystem-level documentation)
**Source**: `tap-mcp-bridge/src/tap/{mod,key,signer,target,verifier,jwk,jwt,acro,apc}.rs`

> [!note]
> This spec describes the `tap` module **as currently implemented**. It is not a
> proposal for new functionality — every requirement below is a description of
> code that already exists and is tested. Its purpose is to give a coding agent
> (or reviewer) a single reference for this subsystem's contract without reading
> every source file, and to serve as the baseline against which future changes
> (e.g. spec [[009-rsa-pss-signing-support]], spec [[008-replay-cache-lru-eviction]])
> are diffed.

## 1. Overview

### Problem Statement

The bridge must let an AI agent prove its identity to a merchant on every HTTP
request, per Visa's Trusted Agent Protocol (TAP). TAP defines this proof as an
RFC 9421 HTTP Message Signature (Ed25519 or RSA-PSS-SHA256), plus a set of TAP-specific
payloads (JWKS for public key distribution, JWT ID tokens, ACRO for consumer
context, APC for encrypted payment data). The `tap` module is the sole place in
the codebase where these cryptographic primitives are constructed; every other
module (`mcp`, `merchant`) calls into it rather than re-implementing signing.

### Goal

A single `TapSigner` instance, constructed once from an `AgentSigningKey`
and an agent identity, can produce every TAP-required artifact (request
signature, JWKS, ID token, ACRO, APC) needed for a full checkout/browse
interaction, and a paired `TapVerifier` can validate an inbound signed request
including replay protection.

### Out of Scope

- Transport/HTTP client concerns (see [[016-transport-layer]] and `mcp/http.rs`,
  covered in [[014-mcp-tool-surface]])
- JWE compact serialization internals (see [[013-jwe-encryption]] — `tap`
  depends on it for `Apc::create` but does not implement it)

## 2. Data Model

| Entity | Description | Key Attributes |
|--------|-------------|-----------------|
| `TapSigner` | Holds the agent's signing key and identity; the sole signing entry point. `new` takes an Ed25519 key, `from_key` any `AgentSigningKey` | `signing_key: AgentSigningKey`, `agent_id: String`, `agent_directory: Arc<str>` |
| `AgentSigningKey` | The agent's private key, Ed25519 or RSA; not `Clone`, `Debug` shows only the algorithm | `From<ed25519_dalek::SigningKey>`, `rsa_pss_from_pkcs8_der`, `algorithm()`, `public_jwk()` |
| `SignatureAlgorithm` | Algorithm of an agent's signatures | `Ed25519` (`ed25519`, JWS `EdDSA`), `RsaPssSha256` (`rsa-pss-sha256`, JWS `PS256`) |
| `TapSignature` | Output of `sign_request` — the four TAP HTTP headers | `signature`, `signature_input`, `agent_directory`, `nonce` |
| `InteractionType` | Distinguishes browse vs. checkout interactions for the `tag` signature parameter | `Browse` → `"agent-browser-auth"`, `Checkout` → `"agent-payer-auth"` |
| `TapVerifier` | Validates inbound signed requests and tracks replay state | `nonce_cache: Arc<Mutex<NonceCache>>`; the cache is a `HashSet` of nonces plus a `BTreeSet<(expires, nonce)>` |
| `RequestTarget` | The signed parts of a request URL, built only from a parsed `Url` | `authority` (host, plus the port when it is not the scheme default), `path`, `query` (`?` alone when there is none) |
| `Jwk` / `Jwks` | Public key material for the agent directory endpoint; parsing accepts only OKP and RSA keys and `EdDSA`/`PS256` | `key: JwkKey` (OKP `crv, x` or RSA `n, e`), `kid`, `alg: Option<JwsAlgorithm>`, `key_use`; `Jwks.keys: Vec<Jwk>` |
| `IdTokenClaims` / `IdToken` | JWT proving consumer identity to the merchant | `sub, iss, aud, exp, iat, nonce, agent_directory` |
| `Acro` | Agentic Consumer Recognition Object — consumer/device context, signed | `nonce, id_token, contextual_data, kid, alg, signature` |
| `ContextualData` / `DeviceData` | Fields carried inside ACRO | `country_code, zip, ip_address` / `user_agent, platform` |
| `Apc` | Agentic Payment Container — encrypted payment method, signed | `nonce, encrypted_payment_data, kid, alg, signature` |
| `PaymentMethod` | Card / BankAccount / DigitalWallet payload encrypted into APC | `Card(CardData) \| BankAccount(BankAccountData) \| DigitalWallet(DigitalWalletData)` |

## 3. Functional Requirements

| ID | Requirement | Priority |
|----|------------|----------|
| FR-1 | WHEN `TapSigner::sign_request` is called with method, `RequestTarget`, body, and an `InteractionType` THE SYSTEM SHALL produce a `TapSignature` whose `signature_input` covers, in this order, `@method`, `@authority`, `@path`, `@query` and `content-digest`, with the parameters `created`, `expires`, `keyid`, `alg`, `nonce` and `tag`, per RFC 9421 | must |
| FR-2 | WHEN a signature is generated THE SYSTEM SHALL set `expires - created` to at most `TAP_MAX_VALIDITY_WINDOW_SECS` (480s / 8 minutes), per TAP's maximum validity window requirement | must |
| FR-3 | WHEN `TapSigner::generate_jwks` is called THE SYSTEM SHALL publish the public key of the signing key with `kid` as its RFC 7638 thumbprint (OKP members `crv, kty, x`; RSA members `e, kty, n`); an Ed25519 JWK has `alg` `EdDSA`, an RSA JWK has no `alg` | must |
| FR-4 | WHEN `TapVerifier::verify_request` is called with a validly signed request that reuses a nonce already present and unexpired in the nonce cache THE SYSTEM SHALL reject the request with `BridgeError::ReplayAttack` | must |
| FR-5 | WHEN the nonce cache is at capacity and a new nonce must be recorded THE SYSTEM SHALL reject the request with `BridgeError::ReplayCacheSaturated` rather than evict an unexpired entry to make room (fail-closed; see [[008-replay-cache-lru-eviction]] for the incident this behavior resolves) | must |
| FR-6 | WHEN `TapSigner::generate_acro` or `generate_apc` is called THE SYSTEM SHALL compute the signature over the canonical JSON of all fields except `signature` itself, and set `kid` to the same RFC 7638 thumbprint used in FR-3 | must |
| FR-7 | WHEN a `CardData`/`BankAccountData`/`DigitalWalletData` value is formatted via `{:?}` (`Debug`) THE SYSTEM SHALL redact the PAN/CVV/account/routing numbers, showing at most the last 4 digits, and the wallet token | must |
| FR-8 | WHEN a `CardData`/`BankAccountData`/`DigitalWalletData` value is dropped THE SYSTEM SHALL zero the card number and CVV, the account and routing numbers, and the wallet token (`ZeroizeOnDrop` derive; the other fields are skipped) | must |
| FR-9 | WHEN a TAP request of the `mcp` layer carries an ACRO THE SYSTEM SHALL use one nonce for the ID token `nonce` claim, the ACRO `nonce` and the `Signature-Input` nonce, and a new nonce for every attempt | must |
| FR-10 | WHEN a TAP request of the `mcp` layer carries an APC THE SYSTEM SHALL use the same nonce for the APC and for the `Signature-Input` | must |
| FR-11 | WHEN `verify_request` processes a request THE SYSTEM SHALL record the nonce only after the signature has been verified, so that forged requests consume no replay-cache capacity | must |
| FR-12 | WHEN `created` is later than now plus `CLOCK_SKEW_TOLERANCE_SECS` (60 s), `expires` is earlier than `created`, or `expires` is not representable as a timestamp THE SYSTEM SHALL reject the request with `BridgeError::CryptoError` without panicking | must |
| FR-13 | WHEN `PaymentMethodParams` is converted to a `PaymentMethod` THE SYSTEM SHALL validate card expiry and bank account type into typed values, reject malformed input without echoing it, and expose no public `Serialize` implementation on payment data. The secret fields of `PaymentMethodParams` are `SecretString`, and a wrong-shaped input yields one fixed message | must |
| FR-14 | WHEN a request is signed or verified THE SYSTEM SHALL take authority, path and query from a `&RequestTarget` (`TapSigner::sign_request`, `TapVerifier::verify_request`, `RateLimitedSigner::sign_request` and `sign_request_blocking`), so that the signed values are those of a parsed URL | must |
| FR-15 | WHEN the nonce cache sweeps expired entries THE SYSTEM SHALL visit only the expired ones (a set for the replay lookup and the same nonces ordered by `expires`), and SHALL keep a nonce whose `expires` equals now minus the clock skew tolerance | must |
| FR-16 | WHEN anything is signed THE SYSTEM SHALL use the algorithm of the signing key and name it in `alg`: `Signature-Input`, `Acro::alg`, `Apc::alg` (`SignatureAlgorithm`) and the ID token header (JWS name) | must |
| FR-17 | WHEN an RSA key signs an HTTP message, ACRO or APC THE SYSTEM SHALL use RSASSA-PSS with SHA-256 and the longest possible salt; WHEN it signs an ID token THE SYSTEM SHALL use `PS256` (salt 32) | must |
| FR-18 | WHEN `AgentSigningKey::rsa_pss_from_pkcs8_der` receives anything but exactly one unencrypted PKCS#8 DER structure holding an RSA key of 2048 to 8192 bits, including bytes before or after it, THE SYSTEM SHALL return `BridgeError::CryptoError` without key material | must |

## 4. Non-Functional Requirements

| ID | Category | Requirement |
|----|----------|-------------|
| NFR-1 | Security | Clock skew tolerance is fixed at 60 seconds (`CLOCK_SKEW_TOLERANCE_SECS`) and applies to both `created` and `expires`; `RequestTooOld` is returned when now is later than `expires` plus the tolerance |
| NFR-2 | Security | The algorithm is a property of the key (Ed25519 or RSA-PSS-SHA256); there is no negotiation or fallback. `TapVerifier` verifies Ed25519 only and rebuilds the signature base with `alg="ed25519"`. Neither algorithm is post-quantum secure |
| NFR-3 | Testability | Every file in the module has an inline `#[cfg(test)]` module; `tap/tests/proptest_signatures.rs` adds property-based round-trip coverage for signature generation/verification |
| NFR-4 | Performance | `criterion` benchmarks in `tap-mcp-bridge/benches/tap_critical_paths.rs` cover RFC 9421 sign and verify, the replay-cache sweep, JWK thumbprint, ID token issuance, ACRO, JWE and APC (#246). ID token verification does not exist in the library and is not benchmarked |
| NFR-5 | Capacity | The replay cache holds every accepted nonce until its signature expires; size it for at least `peak_RPS x 600` (480 s window plus 60 s skew on both ends) |

## 5. Edge Cases and Error Handling

| Scenario | Expected Behavior |
|----------|--------------------|
| Nonce cache constructed with `capacity = 0` | Falls back to a default capacity of 1000 (`TapVerifier::new(0)`) |
| Signature expired beyond the skew tolerance | `verify_request` returns `RequestTooOld` |
| Validity window over 480 s, future `created`, or `expires` before `created` | `verify_request` returns `CryptoError` |
| `kid` in an ACRO/APC does not match the signer's own JWK thumbprint | Verification fails with `CryptoError` (mismatched key identification) |
| Nonce cache full of entries that have not yet expired | New signatures are rejected (`ReplayCacheSaturated`), never silently evicted (FR-5) |

## 6. Agent Boundaries

### Always (without asking)
- Route all new signing/verification logic through `TapSigner`/`TapVerifier` — never construct a raw RFC 9421 signature base outside this module
- Keep the 480-second validity cap and 60-second skew tolerance unless a spec explicitly changes them

### Ask First
- Adding another signing algorithm, or RSA verification in `TapVerifier`
- Changing the nonce-cache fail-closed policy (FR-5) — this is a deliberate security posture, not an oversight

### Never
- Log or `Debug`-print raw `CardData`/`BankAccountData`/`DigitalWalletData` contents outside the redacted `Debug` impl
- Widen the signature validity window beyond what TAP's spec permits without a dedicated spec change

## 7. Open Questions

Open gaps tracked as issues: HTTP signatures, ID tokens, ACRO and APC signatures have no post-quantum option (#348); APC key wrapping is RSA-OAEP-256 only (#347). Plaintext copies of payment values and tokens can remain in MCP argument values and HTTP transport buffers, which the bridge does not wipe.

## 8. See Also

- [[MOC-specs]] — all specifications
- [[008-replay-cache-lru-eviction]] — the incident that produced FR-5's fail-closed policy
- [[009-rsa-pss-signing-support]] — RSA-PSS-SHA256 signing
- [[013-jwe-encryption]] — `Apc::create` depends on this subsystem for compact serialization
- [[011-process-payment-acro-wire-contract]] — analysis of when ACRO output actually reaches the wire (a `mcp`-layer concern, not a `tap`-layer one)
- `tap-mcp-bridge/src/tap/mod.rs` — module entry point and signature base documentation
