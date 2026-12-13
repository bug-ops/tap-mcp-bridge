# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Breaking

- `Address` deserializes from a JSON object only, in tool arguments and merchant responses (#398)
- `PlanId` and `SubscriptionId` reject ids outside the allowlist on deserialization, including merchant responses (#397)
- Cart, product, variant, order and item id parameters are validated types, plan ids are validated by every tool, and endpoint resolver signatures take them (#406)
- Merchant `api_prefix`, endpoints, field mappings and pagination, ignored before, now change the requests; `merchant_url` must not repeat the prefix (#406)
- `EndpointResolver` requires `catalog_endpoint`, and `EndpointConfig` has a new `catalog` field (#406)
- Endpoint resolvers return paths with `api_prefix`, and `ConfigurableEndpointResolver::new` takes `&MerchantConfig` (#406)
- Subscription tools require `SubscriptionMerchantApi`; subscription response field tables map merchant names to standard names (#406)
- `RequestTransformer`, `ResponseTransformer`, `Operation`, `ProductQueryParams`, `PlanQueryParams` and `BridgeError::TransformationError` are removed (#406)
- Merchant configurations with invalid `api_prefix`, endpoint templates or field mappings are rejected (#406)
- `UsageSummary` and `ProrationPreview` hold one `currency` and `Decimal` amounts (#406)
- A write answered with 3xx returns `BridgeError::OutcomeUnknown` (#406)
- `HttpTransport` path errors are `InvalidInput`, query values may contain `..` and `//`, and `HttpError` no longer carries the URL (#406)
- `tap-mcp-server` rejects unknown command line arguments (#406)
- `PricingModel::minimum_price` returns `Result<Decimal>` (#394)
- `calculate_credit` and `calculate_charge` take and return `Money` (#394)
- `AuthConfig::OAuth2ClientCredentials` and new `BridgeError` variants break exhaustive matches (#394)
- Card number, CVV, account number, routing number and wallet token in `PaymentMethodParams` are `secrecy::SecretString` (#394)
- Payment, proration and usage amounts use `Money` instead of separate `currency` fields; `MetricUsage` and `ProrationLineItem` no longer implement serde traits; the JSON is unchanged (#394)
- All MCP tool functions take a `merchant: &impl MerchantApi` argument; `get_products_with` and `get_product_with` are removed (#391)
- `DefaultMerchant::with_config` returns `Result` and validates the configuration (#391)
- `get_products` reads `per_page` instead of `perPage` from the merchant response (#391)
- Merchant credential `env_var` names starting with `TAP_` are rejected (#391)
- `Acro::create`, `Apc::create` and `IdToken::create` take `&AgentSigningKey`; `Acro::alg` and `Apc::alg` are `SignatureAlgorithm` (#388)
- `Jwk` has `key: JwkKey` in place of `kty`/`crv`/`x`, and `alg` is optional; a JWKS with other key types or algorithms no longer deserializes (#388)
- Requests dropped before a response are retried and count against the circuit breaker; an open circuit keeps the last error (#383)
- Signatures cover `@query` and a non-default port in `@authority` (#383)
- `sign_request`, `verify_request` and `RateLimitedSigner::sign_request*` take `&RequestTarget` (#383)
- Writes with an unknown effect return `BridgeError::OutcomeUnknown` with a `transport::WriteMethod`; the error handling example covers it (#383)
- A `merchant_url` with a query or fragment is rejected (#383)
- Minimum supported Rust version is 1.96 (#247) (#370)
- Consumer context fields are removed from 12 body-bearing `*Params` and four MCP tool schemas; the rest take them as `context: ConsumerContext` (#239, #242, #229, #256) (#370)
- `execute_tap_request_with_acro` and `execute_tap_request_with_custom_nonce` are removed (#240) (#370)
- Non-2xx responses return `BridgeError::MerchantStatus` with a redacted excerpt; bodies over 4 MiB return `ResponseTooLarge` (#240, #245) (#370)
- Card expiry, account type and `currency` fields are typed; malformed values are rejected (#255, #244) (#370)
- OAuth2 is removed from `AuthConfig`, and reserved API key header names are rejected (#232) (#370)
- `retry_with_backoff` works on `BridgeError` only and retries only retryable errors (#251) (#370)
- `MerchantApi::auth_config` returns `MerchantAuth`; `[auth]` requires `base_url`, credentials go only to its origin, and errors of authenticated requests carry no merchant excerpt (#232) (#370)
- State-changing requests answered 2xx with an unreadable response return the new non-retryable `BridgeError::AcceptedResponseUnreadable` (#244) (#370)

### Added

- `security::log_url` for logging URLs without userinfo and query (#402)
- `tap-mcp-server --print-jwks` prints the public JWKS of the signing key (#406)
- `catalog` merchant endpoint and `MerchantApi::pagination` (#406)
- `SubscriptionMerchantApi` can be implemented outside the crate (#406)
- `oauth2_client_credentials` merchant authentication with token caching (#394)
- `Money`, `SubscriptionPlan::minimum_price`, `BridgeError::TokenEndpoint` with `TokenFailure` and `NonSuccessStatus`, and `BridgeError::CurrencyMismatch` (#394)
- `tap-mcp-server` loads merchant configurations from `TAP_MERCHANT_CONFIGS` and rate limits merchant tools (#391)
- `SignatureAlgorithm` implements `FromStr` (#388)
- RSA-PSS-SHA256 signing (`AgentSigningKey`, `TapSigner::from_key`), selected in the server with `TAP_SIGNING_ALGORITHM` (#236) (#388)
- Critical path benchmarks and `cargo make mutants` (#246, #249) (#370)

### Fixed

- Log spans escape client values and omit URL userinfo and query (#402)
- Dependabot auto-merge applies only to Dependabot commits on branches of this repository (#403)
- Tools apply merchant endpoint overrides, `api_prefix`, field mappings, pagination and subscription settings (#406)
- OAuth2 token responses and `payment_method` given as JSON arrays are rejected (#406)
- Reads with a truncated body are retried and count against the circuit breaker (#406)
- Error excerpts mask echoed request body values, and spans and retry warnings omit the query and redact the consumer id (#406)
- The rate limiter no longer drops fractions of a refill, and a zero rate no longer panics `acquire_blocking` (#406)
- An RSA signing key with bytes outside its PKCS#8 structure is rejected (#406)
- CI checks MSRV and publishes with the requested toolchain, checkouts keep no token, and the root Docker image is patched and scanned (#406)
- `tools/call` with null `arguments`, `inputResponses` or `requestState` is accepted (#396)
- Ctrl+C ends `tap-mcp-server` while stdin is open (#396)
- Payment argument errors and `DigitalWalletData` debug output no longer show payment values (#394)
- Concurrent calls are no longer rate limited while tokens remain (#391)
- Merchant configuration errors no longer echo a malformed `env_var` value (#391)
- `pagination` in the example merchant TOML files was parsed as a response field mapping (#391)
- A non-UTF-8 `TAP_SIGNING_KEY` is no longer echoed in the startup error (#388)
- Signatures and requests include the merchant base path (#383)
- `TapVerifier` records a nonce only after the signature is verified, and no longer panics on a huge `expires` (#231) (#370)
- `TapVerifier` rejects signatures created in the future beyond clock skew, or expiring before creation (#231) (#370)
- ACRO, ID token and APC nonces now equal the signature nonce, as TAP requires (#370)
- Merchant API key and Bearer auth are sent with product requests (#232) (#370)
- The `process_payment` MCP tool is rate limited (#250) (#370)
- Audit log redaction no longer panics, and `redact_consumer_id` masks short identifiers (#241) (#370)
- The circuit breaker opens only on consecutive failures; GETs without a JSON payload are retried behind it, up to about 90 s against a hanging merchant (#251) (#370)
- Checkout, browse and subscription calls no longer force HTTP/2 prior knowledge (#240) (#370)
- Documentation no longer claims a Prometheus metrics endpoint (#238) (#370)
- `checkout_with_tap` and `browse_merchant` no longer fail on a 2xx with a truncated or oversized body (#245) (#370)
- Merchant error excerpts mask JWTs and the sent consumer context and are labelled as untrusted (#240) (#370)
- `tap-mcp-server` no longer logs tool arguments (card, bank and wallet data) at any `RUST_LOG` level; `rmcp` logs are capped at `warn` (#370)
- Parse errors for successful merchant responses no longer quote response values (#370)
- Bump `curve25519-dalek` to 5.1.0 and `serde_json` to 1.0.157 to clear RUSTSEC-2026-0620/0649/0650 failing the Security Audit job (#345)
- Bump `rustls` to 0.23.46, `rustls-webpki` to 0.103.16, `webpki-root-certs` to 1.0.10 to clear RUSTSEC-2026-0382/0383 and the rustls resumption advisory failing the Security Audit job (#309)
- Pin `rust-toolchain.toml` to `nightly-2026-08-14` instead of the floating `nightly` channel — a later nightly (rustc 1.100.0-nightly, 2026-08-21) hit an internal compiler error (`unexpected rigid alias in layout_of after normalization`) in clippy's `large_futures` pass on this codebase's async fns with opaque return types, failing `cargo clippy --all-targets --all-features -- -D warnings` workspace-wide

### Changed

- `HttpTransport` error excerpts mask echoed request body values, or are withheld for a non-JSON body (#405)
- A fixable CRITICAL or HIGH container scan finding fails CI (#401)
- Release jobs build without a cache and publish the release with `gh` (#404, #399)
- The root Docker image builds with `--locked` (#400)
- `rmcp` upgraded to 3.13 (#396)
- Lint suppressions use `#[expect]`; `allow_attributes` is linted (#396)
- `docs/MCP_INTEGRATION.md` rewritten from the server tool surface (#396)
- Merchant credentials are attached to every tool request, only to the configured origin; `TAP_ALLOW_LOOPBACK=1` also applies to merchant config validation (#391)
- The minimum `aws-lc-rs` version is 1.19 (#388)
- The replay cache sweep visits only expired nonces (#383)
- All GitHub Actions are pinned to full commit SHAs (#375)
- Refreshed `Cargo.lock` and set the `ed25519-dalek` requirement to 3.0.0 (#233, #234, #235) (#370)
- Local builds deny warnings on Cargo 1.97 or newer; override with `CARGO_BUILD_WARNINGS=warn` (#331) (#370)
- Internal refactoring: shared signing, thumbprint and method types, paused-clock tests, `assert_matches!` (#230, #247, #252, #253, #254, #257) (#370)
- Moved the SDD spec archive from the untracked `.local/specs/` working folder to a
  git-tracked top-level `specs/` directory, mirroring the convention used by sibling
  projects (zeph, exarch, mcp-execution). All 11 existing specs (`001`–`011`) and
  `MOC-specs.md` moved as-is, with internal `.local/specs/` path references updated to
  `specs/`. `.local/specs/` remains reserved for scratch/working documents per this
  project's convention; durable specs now live in `specs/` and are part of the repo history
- Added 9 subsystem specs (`012`–`020`) documenting the current, as-built behavior of
  every logical subsystem tracked in `.claude/rules/continuous-improvement.md` §
  Project Subsystems (`tap`, `jwe`, `mcp`, `merchant`, `transport`, `reliability`,
  `security`, `observability`, `tap-mcp-server`), none of which previously had
  dedicated spec coverage — the existing 11 specs are individual bug-fix/finding
  specs, not subsystem-level documentation. These specs describe existing, tested
  code; they do not propose new functionality

#### Lints

- `unsafe_code` is `deny` at the workspace level; no `unsafe` block remains in either crate (#396)

#### Dependencies

- `rmcp` 2.2.0 → 3.1.0 (#226). MCP 2026-07-28 / SEP-2322 (Multi Round-Trip Requests) changed `ServerHandler::call_tool` to return `CallToolResponse` instead of `CallToolResult`; `TapMcpServer::call_tool` now returns `CallToolResponse` (the tool router's result converts via `From<CallToolResult>`, so individual tool handlers are unaffected). SEP-2549 (list-result caching) added `ttl_ms` and `cache_scope` fields to `ListToolsResult`; `list_tools` now builds it via `ListToolsResult::with_all_items` instead of a manual struct literal
- Removed the `cargo-deny` advisory ignore for RUSTSEC-2024-0436 (unmaintained `paste` crate) — the crate has left the dependency tree entirely since `rmcp` 3.x switched to `pastey`

### Security

- A failed MCP initialization no longer prints the client message (#396)
- MCP invalid-params errors no longer carry `data`, which quoted client values (#396)
- Request paths with encoded dot segments or backslashes are rejected (#383)
- `cargo deny` bans `ring`, which has no post-quantum support (#375)
- The container image applies Ubuntu package updates at build time, fixing CVE-2026-136270 in glibc (#375)

## [0.3.3] - 2026-07-29

### Fixed

- Suppress deprecation error on `AtomicU64::fetch_update` in `security::rate_limit` — its replacement `try_update` (rust-lang/rust#135894) is not yet stable on the project's MSRV, and `-D warnings` was failing the build under newer toolchains (#200)
- Bump `crossbeam-epoch` to 0.9.20 for RUSTSEC-2026-0204 (invalid pointer dereference in `fmt::Display` impls); pulled in transitively via the `criterion` dev-dependency, no source changes needed (#200)

### Changed

#### Dependencies

- `rmcp` 1.8.0 → 2.1.0 → 2.2.0 (#197, #205). The 2.1.0 jump realigned `rmcp`'s model types with the MCP 2025-11-25 spec; `tap-mcp-server` updated its single affected import from `rmcp::model::Content` to the renamed `ContentBlock` (same API, no behavior change — verified via a stdio `initialize`/`tools/list` smoke test). The 2.2.0 follow-up was a routine minor bump with no source impact
- `jsonwebtoken` 10.4.0 → 11.0.0 (#222), dependency-only major bump — no source changes required
- `ed25519-dalek` 3.0.0-rc.1 → 3.0.0 stable (#201)
- `tokio` 1.52.3 → 1.53.1; `tokio-util` 0.7.18 → 0.7.19; `futures`/`futures-*` 0.3.32 → 0.3.33; `async-trait` 0.1.89 → 0.1.91; `tokio-macros` 2.7.0 → 2.7.1 (#211, #219)
- `hyper` 1.10.1 → 1.11.0 (#220)
- `serde` 1.0.228 → 1.0.229; `serde_json` 1.0.150 → 1.0.151; `serde_core`/`serde_derive` 1.0.228 → 1.0.229 (#212)
- `aws-lc-rs` 1.17.0 → 1.17.3 (#201, #213)
- `uuid` 1.23.4 → 1.24.0 (dev dep, #206, #214)
- `thiserror` 2.0.18 → 2.0.19 (#214)
- `lru` 0.18.0 → 0.18.1 (#204)
- `either` 1.16.0 → 1.17.0 (#221)
- `rustls-pki-types` 1.14.1 → 1.15.1; `rustls` 0.23.41 → 0.23.42 (#209, #210, #218)
- `rmcp-macros` 2.1.0 → 2.2.0 (#208)
- `toml`/`toml_edit`/`toml_writer` and `time`/`time-macros` security-update sweeps (#210)
- `clap`/`clap_builder` 4.6.0 → 4.6.4; `libc` 0.2.186 → 0.2.189; `zerocopy`/`zerocopy-derive` 0.8.52 → 0.8.55 (#203, #210, #218)
- Further transitive security-update sweeps: `arrayvec`, `bitflags`, `bytes`, `cc`, `cfg_aliases`, `crossbeam-deque`, `crossbeam-utils`, `jobserver`, `memchr`, `mio`, `num-bigint`, `proc-macro2`, `quinn`/`quinn-proto`/`quinn-udp`, `quote`, `rand`, `ref-cast`/`ref-cast-impl`, `regex-automata`, `rustc-hash`, `rustversion`, `simd_cesu8`, `socket2`, `thread_local`, `webpki-root-certs`, `winnow`, `zmij` (#198, #199, #203, #204, #207, #210, #215)

#### CI

- `actions/labeler` v6 → v7 (#217)
- `lewagon/wait-on-check-action` 1.8.0 → 1.9.0 (#194, #216)

## [0.3.2] - 2026-06-29

### Fixed

- Remove unused `async` from `list_tools` trait impl in `tap-mcp-server` (#192)

### Changed

#### Dependencies

- `rmcp` 1.7.0 → 1.8.0
- `ed25519-dalek` 3.0.0-pre.7 → 3.0.0-rc.1 (via two consecutive Dependabot bumps: #172, #183)
- `reqwest` 0.13.3 → 0.13.4; `hyper` 1.9.0 → 1.10.1 (#173)
- `bytes` 1.11.1 → 1.12.0 (#184); `bitvec` 1.0.1 → 1.1.1 (#185); `borsh` 1.6.1 → 1.7.0 (#186)
- Security-update sweeps: `anyhow` 1.0.102 → 1.0.103, `hybrid-array` 0.4.12 → 0.4.13, `rustls` 0.23.40 → 0.23.41 (#189)
- Security-update sweeps: `arrayvec` 0.7.6 → 0.7.7, `quinn`/`quinn-proto` 0.11.9 → 0.11.11, `time` 0.3.49 → 0.3.51, `log` 0.4.30 → 0.4.33, `cc` 1.2.62 → 1.2.65 (#179, #188)
- Security-update sweeps: `chrono` 0.4.44 → 0.4.45, `h2` 0.4.14 → 0.4.15, `http` 1.4.0 → 1.4.2, `memchr` 2.8.0 → 2.8.2, `mio` 1.2.0 → 1.2.1, `rust_decimal` 1.42.0 → 1.42.1, and 15 further transitive updates (#179)
- `uuid` 1.23.1 → 1.23.4 (dev dep, via #174, #191)

#### CI

- `actions/checkout` v6 → v7 (#181)
- `codecov/codecov-action` v6 → v7 (#175)
- `lewagon/wait-on-check-action` bump (#177)

## [0.3.1] - 2026-05-26

### Added

- `TAP_ALLOW_LOOPBACK=1` developer escape hatch in `parse_merchant_url`: when set, the function accepts `http://localhost`, `http://127.0.0.1`, and their `https` counterparts so wiremock-style harnesses can drive the full request-response loop end to end. The override is scoped to loopback hosts — non-loopback `http://` URLs are still rejected — and is documented as dev-only; it must never be set in production (#126)
- `tap::jwe` module — JWE compact serialization (RFC 7516) implemented directly on top of `aws-lc-rs`: `RSA-OAEP-256` key wrap from `aws_lc_rs::rsa::OaepPublicEncryptingKey` and `A256GCM` content encryption from `aws_lc_rs::aead`. `RsaPublicKey` lives in this module and continues to be re-exported from `tap::apc` for source-compatible callers (#129)

### Changed

- Drop `josekit` and the entire OpenSSL stack (`openssl`, `openssl-sys`, `openssl-src`, `openssl-macros`, `openssl-probe`) from the `tap-mcp-bridge` dependency graph. Payment-data JWE encryption now runs against the same `aws-lc-rs` backend `jsonwebtoken` already uses, removing the only call site that pulled OpenSSL into the build. Cold builds drop ~30s on Linux/macOS and significantly more on Windows where vendored OpenSSL was previously unavoidable. The `[target.'cfg(windows)'.dependencies]` `josekit` `vendored` override is gone, and CI no longer needs `OPENSSL_DIR=$(brew --prefix openssl@3)` on macOS (#129)
- **Breaking:** `RsaPublicKey::from_pem` now accepts only X.509 `SubjectPublicKeyInfo` PEM (`-----BEGIN PUBLIC KEY-----`). PKCS#1 (`-----BEGIN RSA PUBLIC KEY-----`) and other headers are rejected with a clear error. `josekit`'s implicit dual-format acceptance was undocumented and unused inside this workspace — TAP and the example fixtures all use SPKI (#129)
- CI overhaul (`.github/workflows/ci.yml`): unified test build via `cargo nextest archive` (built once with `sccache`, replayed by the `test` matrix from the uploaded artifact); added a `coverage` job using `cargo-llvm-cov nextest` with Codecov upload on master pushes; dropped the dedicated release-build job — only debug builds remain. `Swatinem/rust-cache` is now per-job (`ci-check`, `ci-deny`, `ci-msrv`, `ci-features`, `ci-udeps`, `ci-build-${os}`, `ci-coverage`) and runs with `cache-targets: false` on sccache-enabled jobs to keep the two caches from clashing on `target/`.
- New `[profile.ci]` (inherits `dev`, `debug = 0`, `codegen-units = 16`) and `.github/nextest.toml` (`ci`, `ci-partition` profiles with slow-test surfacing) drive the archive workflow.
- Docker job (`docker-build-and-scan`) reuses the `tap-mcp-server` binary produced by `build-tests` instead of rebuilding from source. New `docker/Dockerfile` is a runtime-only image (Ubuntu 24.04 to match the GHA runner glibc) that copies the prebuilt binary; the legacy root-level multi-stage `Dockerfile` is kept for ad-hoc end-to-end builds. Trivy now scans the built image and uploads SARIF findings to the GitHub Security tab (CRITICAL/HIGH severities).
- `josekit` `vendored` feature is now scoped to Windows only (`[target.'cfg(windows)'.dependencies]`). On Linux/macOS the crate links against system OpenSSL (libssl-dev preinstalled on `ubuntu-latest`; `OPENSSL_DIR=$(brew --prefix openssl@3)` set by CI on `macos-latest`), avoiding the ~50 second cold `openssl-src` compile that previously dominated the build profile.
- `build-tests` and `coverage` jobs now install the `mold` linker on Linux via `rui314/setup-mold@v1`, shaving a few seconds off the final link step for binaries and tests.
- `tap-mcp-server` production binary is now built by a dedicated `build-binary` job (Linux only) instead of an in-matrix conditional step, keeping the matrix uniform across OSes. `docker-build-and-scan` consumes its `tap-mcp-server-binary` artifact; both jobs run in parallel against shared sccache.

### Fixed

- **Breaking (security):** `tap-mcp-server`'s `Config::validate_signing_key` now rejects `TAP_SIGNING_KEY` values whose 32 decoded bytes are all identical (covers the all-zero `0000...0000`, all-ones `ffff...ffff`, and any all-byte-equal placeholder pattern). The previous validator only checked length and hex alphabet, so a copy-paste placeholder seed silently produced a publicly-known Ed25519 keypair (the all-zero seed yields public key `3b6a27bc...da29` — anyone using the same placeholder signs identically) and was used for every TAP request. The error message now mentions "no entropy", names the offending byte value, and points operators at `openssl rand -hex 32`. Operators currently running with such a placeholder will see a startup failure — security-positive. Regression tests in `tap-mcp-server::tests` cover all-zero, all-ones, and all-bytes-equal seeds (#148)
- **Breaking (security):** `TapVerifier`'s replay-protection cache no longer uses LRU eviction. The previous `LruCache<nonce, expires>` would silently drop the least-recently-used entry once full, even when its `expires` had not passed — letting an attacker who could flood the verifier with `capacity + 1` distinct fresh nonces inside an 8-minute window evict a legitimate captured signature and successfully replay it. The cache is now a TTL-driven `HashMap`: entries are held until `expires + CLOCK_SKEW_TOLERANCE_SECS`, which is exactly when the signature itself would also fail timestamp validation. When the cache is at capacity with only unexpired entries, fresh requests are refused fail-closed with the new `BridgeError::ReplayCacheSaturated` variant rather than evicting a still-valid nonce. `TapVerifier::new(capacity)` now documents the sizing rule (`peak_RPS × 540` to cover the validity window plus skew); under-sized deployments must increase capacity or apply upstream rate limiting. Regression tests in `tap::verifier` flood the cache with `capacity` extra distinct nonces and assert the original is still detected as a replay (#153)
- `tap-mcp-server`'s `Config::validate_agent_directory` is hardened to mirror the bridge's `parse_merchant_url`. Previously it only checked for the `https://` prefix and a successful `url::Url::parse`, so a misconfigured `TAP_AGENT_DIRECTORY` (loopback host, embedded userinfo, port 0, `..` path-traversal) would let the server start cleanly while every signed TAP request carried a `Signature-Agent` header that merchants couldn't fetch JWKS from — silently breaking signature verification on the merchant side. The validator now rejects loopback hosts (`localhost`, `127.0.0.1`, `[::1]`), URLs with userinfo (which would leak credentials into the `Signature-Agent` header), port `0`, and `.` / `..` path segments (which `url::Url::parse` silently normalises away). New unit tests in `tap-mcp-server::tests` cover each rejection case (#149)
- `MerchantConfig::validate` now closes a cluster of operator-input gaps in the four TOML validators (`validate_base_url`, `validate_oauth_token_url`, `validate_endpoint_path`, `validate_field_name`). A new shared `validate_https_url` helper rejects loopback in every spelling (`localhost`, `127.0.0.0/8`, `::1`, the bracketed `[::1]` form `host_str()` returns for IPv6 URLs, IPv4-mapped IPv6 loopback such as `::ffff:127.0.0.1`), the unspecified addresses `0.0.0.0` / `::`, URLs that embed userinfo (`https://user:pass@host` — a silent way to bypass `client_id_env`/`client_secret_env` env-var indirection), and explicit port `0`. `validate_endpoint_path` additionally rejects NUL bytes, query strings (`?`), fragments (`#`), and whitespace — endpoint templates are paths only and `build_url_with_query` appends query params separately. `validate_field_name` now rejects empty keys and matches the prototype-pollution forbidden list case-insensitively, so `__PROTO__` / `Constructor` are caught alongside `__proto__` / `constructor` (#150)
- **Breaking (security):** All three workspace HTTP clients (`mcp::http::create_http_client`, `mcp::subscriptions::tools::SUBSCRIPTION_HTTP_CLIENT`, `transport::http::DEFAULT_HTTP_CLIENT`, plus `HttpTransport::with_config`) now build with `reqwest::redirect::Policy::none()`. `reqwest`'s default `Policy::limited(10)` would forward TAP-specific headers (`Signature`, `Signature-Input`, `Signature-Agent`, `Content-Digest`) and 307/308 request bodies — which for ACRO requests are unencrypted PII (`country_code`, `zip`, `ip_address`, `user_agent`, `platform`) tied to `consumer_id` — to a redirect target on a different host. Only `Authorization`, `Cookie`, `Proxy-Authorization`, `Cookie2` are stripped by reqwest on cross-host redirects; TAP headers are not. RFC 9421 §1 binds a signature to a specific request, so silently following a 30x violates the protocol's authority guarantees. After this fix, a merchant returning 30x surfaces as a `BridgeError::MerchantError` carrying the status code rather than being followed; callers that legitimately need redirect behavior must implement it at a higher layer (re-signing for the new `@path`/`@authority`). Callers relying on the previous behavior will start receiving errors. Regression tests in `mcp::http::tests` and `transport::http::tests` assert that a 307 response is returned as-is and not followed (#144)
- **Security:** Close the redirect-leak hole that #144 missed. The `HTTP_CLIENT` `LazyLock` static in `mcp::tools` — used by `checkout_with_tap` and `browse_merchant` end-to-end — was still using `reqwest`'s default `Policy::limited(10)` and would forward signed TAP headers and unencrypted ACRO bodies to whichever host a merchant 30x'd to. The static now builds through a shared `tap_http_client_builder()` helper that pins `reqwest::redirect::Policy::none()`, matching the other four clients fixed in #144. A regression test in `mcp::tools::tests` mirrors `mcp::http::tests::test_create_http_client_does_not_follow_redirects` so any future refactor that drops the redirect policy on this code path fails CI (#146)
- All MCP tool functions that embed a caller-supplied id field into a URL path (`update_cart_item`, `remove_from_cart`, `get_product`, `get_order`, `get_subscription_plan`, `get_subscription`, `update_subscription`, `cancel_subscription`, `pause_subscription`, `resume_subscription`, `report_usage`, `get_usage`, `update_payment_method`, `preview_proration`) now validate the id at entry through a new `validate_path_id` helper (ASCII alphanumeric, `-`, `_`, max 64 chars — same allowlist as `validate_consumer_id` and the typed `SubscriptionId`/`PlanId` constructors). Previously the id was concatenated verbatim via `format!("/.../{id}")`, and any value containing `..` segments caused the wire path produced by `reqwest`/`url::Url` to collapse to an arbitrary endpoint while the RFC 9421 signature was bound to the original verbatim `@path`. Strict (RFC 9421 §2.2.6 conformant) merchants rejected the divergent signature, breaking legitimate calls; loose merchants executed the request against the collapsed path, exposing the bridge as an oracle for caller-controlled endpoint targeting via 14 distinct tool surfaces. As defense in depth, `execute_tap_request_with_acro` and `execute_tap_request_with_custom_nonce` now reject any request path whose path component contains `.` or `..` segments before signing — future code paths bypassing the entry-point validation cannot reintroduce the gap (#142)
- `process_payment_rate_limited` now enforces the per-consumer scope its docs always claimed. The previous implementation kept a single process-global `RateLimiter` behind a static `Mutex<Option<Arc<RateLimiter>>>` and ignored `params.consumer_id` entirely, so any one caller draining the bucket denied service to every other consumer in the same process — a multi-tenant DoS surface. The static is replaced by a new `KeyedRateLimiter` (in `security::rate_limit`) that maintains an independent token bucket per `consumer_id` inside an LRU map bounded at 10 000 keys; eviction is acceptable since the evicted bucket is simply re-created full on next use. Doc comments on both `process_payment_rate_limited` and the static now describe the actual configuration (1 req/sec, burst 3) instead of the old, never-implemented "5 per minute". A regression test in `mcp::payment` drives the production static with two distinct `consumer_id`s and asserts that exhausting one does not throttle the other (#140)
- `update_cart_item` and `remove_from_cart` silently dropped the required `cart_id` parameter: the field was declared on `UpdateCartItemParams`/`RemoveFromCartParams` and advertised as required in the MCP `tools/list` schema, but the value never reached the merchant. Both functions now append `cart_id` to the query string alongside `consumer_id`, mirroring the `get_cart` convention; the `#[instrument]` field list is updated accordingly so traces capture cart context. Multi-cart-per-consumer flows are now disambiguated on the wire (#131)
- Restore source-declaration key order for every `serde_json::json!{}` call site by enabling `serde_json/preserve_order` at the workspace level. PR #130 silently dropped the `preserve_order` feature when it removed `josekit` (whose dep tree had transitively activated it via `indexmap`), causing `verify_agent_identity` MCP responses, `PaymentMethod::to_json` plaintext (which is encrypted into the APC), and any other `json!{}` output to switch to `BTreeMap`-backed alphabetical ordering. The change is invisible to RFC-8259 JSON parsers but shifts the ciphertext bytes downstream consumers may have built snapshots/hashes around. Regression tests now pin the byte layout of `HealthReport::to_json` and all `PaymentMethod::to_json` variants (#138)
- `tap-mcp-server` exited immediately after responding to `initialize`, dropping every subsequent request. Under rmcp 1.5, `Service::serve(transport)` resolves at initialization and returns a `RunningService` whose background task drives the request loop; the server now awaits `RunningService::waiting()` so the connection lives for its full lifetime (#118)
- Merchant request URLs no longer contain a duplicated separator (`https://host//checkout`) when the configured `merchant_url` has no trailing slash. `Url::Display` always emits a trailing `/` for an origin with an empty path, and the previous `format!("{url}{path}")` concatenation produced the wrong wire path on every checkout/browse call. The wire path now matches the `@path` value used to build the RFC 9421 signature base, fixing verification against strict merchants. Introduces `compose_request_url` which preserves the base URL's path prefix and ensures exactly one slash between segments (#116)
- `tap-mcp-server` advertised itself as `rmcp/1.5.0` in the `initialize` response because rmcp's default `Implementation::from_build_env` captures `env!("CARGO_*")` inside the rmcp crate. `ServerHandler::get_info` is now overridden on `TapMcpServer` to return `tap-mcp-server` and the workspace version, giving MCP clients the correct identity (#117)
- `verify_agent_identity` was uncallable from any MCP client. `Parameters<()>` made rmcp publish the input schema as `{"type":"null"}`, but rmcp 1.5's dispatcher feeds `{}` to the deserializer regardless of the client-sent argument shape, so `{}`, `null`, and omitted-arguments all failed with `-32602 invalid type: map, expected unit`. The tool now uses an empty `EmptyRequest` struct, producing `{"type":"object","properties":{}}` which deserializes happily from `{}` (#120)

### Added

- `tap-mcp-server` now exposes the full e-commerce flow as MCP tools, mirroring the library's public functions: `get_products`, `get_product`, `add_to_cart`, `get_cart`, `update_cart_item`, `remove_from_cart`, `create_order`, `get_order`, `process_payment`. Together with the existing `checkout_with_tap`, `browse_merchant`, `verify_agent_identity` the server now lists 12 tools (#121)

## [0.3.0] - 2026-05-01


### Added

#### MCP E-Commerce Flow (#21)

- Full cart-and-order MCP tool suite: `get_products`, `get_product`, `add_to_cart`, `get_cart`, `update_cart_item`, `remove_from_cart`, `create_order`, `get_order`, `process_payment`
- End-to-end checkout flow from product browsing to APC-encrypted payment

#### Merchant Abstraction Layer (#22)

- `MerchantApi` trait for pluggable merchant integrations
- `DefaultMerchant` with TOML-based configuration
- Field mapping for adapting non-standard merchant APIs (request/response key remapping)
- `examples/merchants/` with reference TOML configurations

#### Transport Abstraction Layer (#23)

- `HttpTransport` with `HttpConfig` (timeout, pool sizing, HTTP version selection)
- HTTP/1.1 and HTTP/2 support with multiplexing
- Hooks reserved for future HTTP/3, gRPC, and JSON-RPC transports

#### Subscription Management (#24)

- Recurring payment / subscription management primitives

#### CI/CD

- Dependabot auto-merge workflow for patch and minor dependency updates
- `softprops/action-gh-release` v3 (Node 24 runtime) for GitHub releases
- `dependabot/fetch-metadata` v3 (Node 24 runtime)
- `actions/checkout` v5 → v6, `actions/labeler` v5 → v6
- `docker/build-push-action` v6 → v7, `docker/setup-buildx-action` v3 → v4

### Changed

#### Dependencies

- `rmcp` 0.11 → 0.17 (multiple major bumps)
- `clap` 4.5 → 4.6
- `tempfile` 3.23 → 3.27
- `rust_decimal` 1.39 → 1.40
- `uuid` 1.19 → 1.22
- `jsonwebtoken` 10.2 → 10.3
- `schemars` 1.1 → 1.2
- `toml` 0.9 → 1.0
- `aws-lc-rs` 1.15 → 1.16
- Numerous transitive bumps across `tokio`, `serde`, `reqwest`, `hyper`, `rkyv`, `bytes`, and security-update groups

### Fixed

#### Security

- RUSTSEC-2026-0049 — `rustls-webpki` bumped to 0.103.13 (CRL distribution-point matching)
- GHSA-cq8v-f236-94qc — `rand` bumped to 0.9.4 (unsound `rand::rng()` with custom logger)
- `openssl` 0.10.77 → 0.10.78

## [0.2.0] - 2025-12-10

### Added

#### Phase 7: Enhanced Observability

- `Metrics` struct with atomic counters for Prometheus-format metrics
- `MetricsSnapshot` for point-in-time metrics capture
- `to_prometheus()` method for Prometheus text format export
- Request/response tracking for checkout, browse, verify operations
- Error categorization and counting by type
- Health check integration with metrics reporting

#### Phase 8: Reliability Patterns

- **Retry with exponential backoff** (`reliability::retry`)
  - `RetryPolicy` with configurable max attempts, delays, and multiplier
  - `retry_with_backoff()` async wrapper function
  - `is_retryable()` helper for error classification
  - Jitter support for thundering herd prevention
- **Circuit breaker** (`reliability::circuit_breaker`)
  - `CircuitBreaker` with three states: Closed, Open, HalfOpen
  - `CircuitBreakerConfig` with configurable thresholds
  - Automatic recovery with half-open probing
  - `CircuitBreakerError` for state-specific errors

#### Phase 9: Security Hardening

- **Token bucket rate limiting** (`security::rate_limit`)
  - `RateLimiter` with configurable RPS and burst size
  - `RateLimitedSigner` wrapper for `TapSigner`
  - Async `acquire()` and blocking `acquire_blocking()` methods
- **Structured audit logging** (`security::audit`)
  - `AuditEventType` enum for security events
  - `AuditEvent` with builder pattern and metadata
  - Sensitive data redaction (credit cards, CVV, SSN)
  - Tracing target "audit" for log filtering

#### New Error Variants

- `BridgeError::RateLimitExceeded` - Rate limit exceeded
- `BridgeError::CircuitOpen` - Circuit breaker is open

### Changed

#### Dependencies

- Upgraded `rmcp` from 0.10 to 0.11
- Reorganized workspace dependencies (versions in root, features in crates)
- Sorted all dependencies alphabetically

#### Documentation

- Updated README with production features section
- Added all 8 examples to README
- Updated lib.rs with new modules and test count (200+)
- Improved error handling documentation

### Fixed

- Removed redundant `Future` imports (Rust 2024 prelude)
- Fixed rmcp 0.11 compatibility (added `meta` field to `ListToolsResult`)

## [0.1.2] - 2025-12-08

### Changed

#### Dependencies

- Upgraded `rmcp` from 0.9.0 to 0.10.0
- Upgraded `criterion` from 0.7 to 0.8
- Upgraded `uuid` from 1.18 to 1.19
- Bumped security updates across 17 dependencies
- Centralized all dependency versions in workspace `Cargo.toml`
- Sorted dependencies alphabetically for better maintainability

#### CI/CD

- Added GitHub Actions labeler for automatic PR labeling
- Added release workflow for automated crates.io publishing on version tags
- Moved Miri to separate weekly workflow (reduces CI time)
- Upgraded `actions/checkout` from v5 to v6
- Upgraded `docker/build-push-action` from v5 to v6
- Removed sccache, simplified to Swatinem/rust-cache only
- Use nextest for Miri with 6 parallel jobs

#### Testing

- Skip OpenSSL-dependent tests under Miri (FFI limitation)

## [0.1.1] - 2025-11-20

### Added

#### TapVerifier Implementation

- `TapVerifier` for RFC 9421 HTTP Message Signatures verification
- Replay attack prevention using LRU-based nonce cache with 8-minute window
- Property-based testing with `proptest` for signature verification
- Clock skew tolerance (60 seconds) per RFC 9421 Section 2.3
- Comprehensive test coverage for verification logic (128 tests passing)

#### New Dependencies

- `lru` 0.16 - LRU cache for efficient replay protection
- `proptest` 1.9 - Property-based testing framework (dev dependency)

### Changed

#### Code Quality & Maintainability

- Extracted `TAP_MAX_VALIDITY_WINDOW_SECS` constant (480 seconds) for consistency
- Extracted `CLOCK_SKEW_TOLERANCE_SECS` constant (60 seconds) for RFC compliance
- Changed `build_signature_base` visibility to `pub(crate)` to keep API surface minimal
- Improved `Cargo.toml` formatting and dependency documentation

### Fixed

#### Security & Reliability

- Smart nonce cache eviction: expired nonces are now properly removed
- Prevents unbounded memory growth from stale cache entries
- Clock drift handling prevents false rejections due to time differences
- Fixed `clippy::string_slice` warning with safe UTF-8 string handling

### Documentation

- Added comprehensive API documentation for `TapVerifier`
- Documented replay protection strategy and clock skew tolerance
- Added examples for signature verification workflow
- Security considerations for production deployments

## [0.1.0] - 2025-11-18

### Added

#### Core TAP Protocol Implementation

- RFC 9421 HTTP Message Signatures with Ed25519
- JWK Thumbprints per RFC 7638
- Content-Digest computation per RFC 9530
- ID Token (JWT) generation for consumer authentication
- ACRO (Agentic Consumer Recognition Object) with contextual data
- APC (Agentic Payment Container) with JWE encryption (RFC 7516)
- Signature expiration (8-minute validity window)
- Replay protection via UUID v4 nonce

#### MCP Integration

- MCP tools: `checkout_with_tap`, `browse_merchant`, `verify_agent_identity`
- JSON-RPC 2.0 protocol support
- Stdio transport for MCP clients

#### MCP Server Binary (`tap-mcp-server`)

- Standalone binary for AI agent integration
- Environment-based configuration (TAP_AGENT_ID, TAP_AGENT_DIRECTORY, TAP_SIGNING_KEY)
- Graceful shutdown (SIGINT/SIGTERM)
- Comprehensive input validation with clear error messages

#### Observability (Phase 7)

- Structured logging (JSON and Pretty formats)
- Health check system via `verify_agent_identity` tool
- Request instrumentation with `#[instrument]` macros
- Log format configuration via LOG_FORMAT environment variable

#### Security

- Custom `Debug` implementations for payment data (PCI-DSS compliance)
- PAN masking (show only last 4 digits)
- CVV complete redaction
- Routing number redaction
- Account holder name redaction in examples
- CI workflow permissions (principle of least privilege)

#### Documentation

- Comprehensive README with Quick Start guide
- TAP Specification guide (`docs/TAP_SPECIFICATION.md`)
- MCP Integration guide (`docs/MCP_INTEGRATION.md`)
- Observability guide (`docs/OBSERVABILITY.md`)
- API documentation with examples

#### Testing

- 124 automated tests (unit, integration, binary configuration)
- 51 documentation tests
- Performance benchmarks with Criterion
- RFC test vectors validation (RFC 7638)

#### Development Infrastructure

- Cargo workspace structure (library + binary)
- cargo-make tasks for development workflow
- cargo-deny for security and license compliance
- GitHub Actions CI/CD pipeline
- sccache integration for faster builds

### Security

- PCI-DSS 3.2.1 compliant payment data handling
- GDPR-compliant PII redaction
- No sensitive data in logs or error messages
- HTTPS-only merchant URLs
- Input validation for consumer IDs and URLs

### Performance

- <0.1% overhead from observability instrumentation
- <1ms health check latency
- Sub-microsecond span creation
- JSON log formatting: 3.59 µs average

---

[Unreleased]: https://github.com/bug-ops/tap-mcp-bridge/compare/v0.3.3...HEAD
[0.3.3]: https://github.com/bug-ops/tap-mcp-bridge/compare/v0.3.2...v0.3.3
[0.3.2]: https://github.com/bug-ops/tap-mcp-bridge/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/bug-ops/tap-mcp-bridge/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/bug-ops/tap-mcp-bridge/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/bug-ops/tap-mcp-bridge/releases/tag/v0.2.0
[0.1.2]: https://github.com/bug-ops/tap-mcp-bridge/releases/tag/v0.1.2
[0.1.1]: https://github.com/bug-ops/tap-mcp-bridge/releases/tag/v0.1.1
[0.1.0]: https://github.com/bug-ops/tap-mcp-bridge/releases/tag/v0.1.0
