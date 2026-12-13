# TAP-MCP Bridge

[![Crates.io](https://img.shields.io/crates/v/tap-mcp-bridge)](https://crates.io/crates/tap-mcp-bridge)
[![docs.rs](https://img.shields.io/docsrs/tap-mcp-bridge)](https://docs.rs/tap-mcp-bridge)
[![CI](https://img.shields.io/github/actions/workflow/status/bug-ops/tap-mcp-bridge/ci.yml?branch=master)](https://github.com/bug-ops/tap-mcp-bridge/actions)
[![codecov](https://codecov.io/gh/bug-ops/tap-mcp-bridge/graph/badge.svg?token=WFAE1K5ZS7)](https://codecov.io/gh/bug-ops/tap-mcp-bridge)
[![License](https://img.shields.io/crates/l/tap-mcp-bridge)](LICENSE)

Rust library and MCP server for Visa's Trusted Agent Protocol (TAP), enabling AI agents to securely authenticate with merchants and execute payment transactions.

## Workspace Structure

| Crate | Type | Description |
|-------|------|-------------|
| [`tap-mcp-bridge`](tap-mcp-bridge/) | Library | RFC 9421 signatures, JWE encryption, TAP protocol |
| [`tap-mcp-server`](tap-mcp-server/) | Binary | MCP server exposing TAP tools for Claude and other AI agents |

## Installation

### As a Library

```toml
[dependencies]
tap-mcp-bridge = "0.3"
```

### As MCP Server

```bash
cargo install --path tap-mcp-server
```

Configure your MCP client (Claude Desktop, etc.):

```json
{
  "mcpServers": {
    "tap": {
      "command": "tap-mcp-server",
      "env": {
        "TAP_AGENT_ID": "your-agent-id",
        "TAP_AGENT_DIRECTORY": "https://your-agent-directory.com",
        "TAP_SIGNING_KEY": "64-hex-characters-ed25519-key"
      }
    }
  }
}
```

The server reads these environment variables:

| Variable | Required | Value |
|----------|----------|-------|
| `TAP_AGENT_ID` | Yes | Agent identifier: letters, digits, `-` and `_`, up to 64 characters |
| `TAP_AGENT_DIRECTORY` | Yes | HTTPS URL of your agent directory |
| `TAP_SIGNING_ALGORITHM` | No | `ed25519` (default) or `rsa-pss-sha256` |
| `TAP_SIGNING_KEY` | Yes | Private key, encoded as the algorithm requires (see below) |
| `TAP_MERCHANT_CONFIGS` | No | Merchant TOML files, separated like `PATH` (see [Merchant Credentials](#merchant-credentials)) |
| `RUST_LOG` | No | Log level, `info` by default |
| `LOG_FORMAT` | No | Log format: `pretty` (default) or `json` |

All merchant tools share one rate limit of 10 calls per second with a burst of 5. A call over the limit is rejected and does not reach the merchant. `process_payment` also has a limit per consumer.

### Merchant Credentials

If a merchant requires an API key, a bearer token or OAuth2, describe it in a TOML file. The file names the environment variable that holds the secret, not the secret itself:

```toml
name = "My Merchant"
base_url = "https://api.merchant.com"

[auth]
type = "api_key"          # or "bearer", which takes no header
header = "X-API-Key"
env_var = "MERCHANT_API_KEY"
```

List the file in `TAP_MERCHANT_CONFIGS` and set `MERCHANT_API_KEY` in the server environment. Separate several files with `:` on Unix and `;` on Windows.

- A tool call uses the file whose `base_url` has the same origin (scheme, host and port) as the call's `merchant_url`, and sends its credentials. Calls to any other origin carry no credentials.
- The server does not start if a file cannot be loaded, has no `base_url`, or repeats the origin of another file.
- A call fails if the named variable is unset or empty.
- Variable names starting with `TAP_` are reserved for the server's own settings and are rejected.

The server tools also apply the `api_prefix`, endpoints, field mappings and pagination style of the same file (see [Merchant Configuration](#merchant-configuration-toml)). Subscription sections have no effect, because the server has no subscription tools.

#### OAuth2 Client Credentials

For a merchant that issues tokens with the OAuth2 client credentials grant:

```toml
name = "My Merchant"
base_url = "https://api.merchant.com"

[auth]
type = "oauth2_client_credentials"
token_url = "https://auth.merchant.com/oauth/token"
client_id = "your-client-id"
client_secret_env = "MERCHANT_CLIENT_SECRET"
scope = "read write"      # optional, space-separated
```

Set `MERCHANT_CLIENT_SECRET` in the server environment. The bridge fetches a token from `token_url` and sends it as `Authorization: Bearer`.

- `token_url` follows the same rules as `base_url`: remote HTTPS, unless the loopback exception below applies. It may be on a different origin.
- The client authenticates to the token endpoint with HTTP Basic. Sending the secret in the request body (`client_secret_post`) and refresh tokens are not supported.
- A token is reused until 60 seconds before it expires. If the response has no `expires_in`, or it is 60 or less, every call fetches a new token.
- If the merchant answers 401, the token is dropped and the next call fetches a new one. The failed call is not repeated.
- If the token endpoint fails, the call fails and nothing is sent to the merchant.

### Signing Key

Use Ed25519 unless your merchant accepts only RSA.

**Ed25519** takes a 32-byte seed as 64 hex characters:

```bash
openssl rand -hex 32
```

**RSA-PSS-SHA256** takes an unencrypted PKCS#8 DER private key of 2048 to 8192 bits, as standard base64 on one line. PEM and PKCS#1 keys are rejected.

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 | openssl pkcs8 -topk8 -nocrypt -outform DER | openssl base64 -A
```

Put the output into `TAP_SIGNING_KEY` and select the algorithm:

```json
"env": {
  "TAP_AGENT_ID": "your-agent-id",
  "TAP_AGENT_DIRECTORY": "https://your-agent-directory.com",
  "TAP_SIGNING_ALGORITHM": "rsa-pss-sha256",
  "TAP_SIGNING_KEY": "base64-pkcs8-der-private-key"
}
```

Merchants verify your signatures with the public key from your agent directory. Print the JWKS to publish there:

```bash
TAP_AGENT_ID=your-agent-id \
TAP_AGENT_DIRECTORY=https://your-agent-directory.com \
TAP_SIGNING_KEY="$(cat signing-key)" \
tap-mcp-server --print-jwks > jwks.json
```

The server writes one line with the public key only, `{"keys":[...]}`, and exits without starting an MCP session. It reads the same signing variables as when it serves, including `TAP_SIGNING_ALGORITHM`, and does not read `TAP_MERCHANT_CONFIGS`. Any other command line argument is an error. In your own code, use `TapSigner::generate_jwks`.

An RSA key with bytes missing from, or added to, its PKCS#8 structure is rejected.

> [!WARNING]
> `TAP_SIGNING_KEY` is a private key. Keep it, and any client configuration that contains it, out of version control.

> [!NOTE]
> Neither Ed25519 nor RSA-PSS is post-quantum secure.

> [!IMPORTANT]
> Requires Rust 1.96+ (Edition 2024, resolver v3).

## Quick Example

Sign a checkout request. The signature covers the URL you send, so build the `RequestTarget` from that same URL.

> [!IMPORTANT]
> This example uses the unreleased API on `master`. The published 0.3.3 release has no `RequestTarget`, so depend on the Git repository until the next release.

```toml
[dependencies]
tap-mcp-bridge = { git = "https://github.com/bug-ops/tap-mcp-bridge", branch = "master" }
ed25519-dalek = "3"
url = "2"
```

```rust
use ed25519_dalek::SigningKey;
use tap_mcp_bridge::tap::{InteractionType, RequestTarget, TapSigner};
use url::Url;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Demo key only. Load a randomly generated key in real code.
    let signing_key = SigningKey::from_bytes(&[0u8; 32]);
    let signer = TapSigner::new(signing_key, "agent-123", "https://agent.example.com");

    let url = Url::parse("https://merchant.example.com/checkout")?;
    let signature = signer.sign_request(
        "POST",
        &RequestTarget::try_from(&url)?,
        b"request body",
        InteractionType::Checkout,
    )?;

    println!("Signature: {}", signature.signature);
    println!("Signature-Input: {}", signature.signature_input);
    Ok(())
}
```

## MCP Tools

The server exposes tools for AI agents:

| Tool | Description |
|------|-------------|
| `checkout_with_tap` | Execute payment with TAP authentication |
| `browse_merchant` | Browse merchant catalog with verified identity |
| `verify_agent_identity` | Health check and agent verification |
| `get_products` | Browse product catalog with filters |
| `get_product` | Get single product details |
| `add_to_cart` | Add item to shopping cart |
| `get_cart` | Get current cart state |
| `update_cart_item` | Update item quantity |
| `remove_from_cart` | Remove item from cart |
| `create_order` | Create order from cart |
| `get_order` | Get order status |
| `process_payment` | Complete payment with APC encryption |

Cart, product, variant, order and item IDs hold 1 to 64 ASCII letters, digits, `-` or `_`. Any other value is rejected before a request is sent.

Tools that send an ACRO also require the consumer context fields `country_code`, `zip`, `ip_address`, `user_agent` and `platform`: `checkout_with_tap`, `browse_merchant`, `get_products`, `get_product`, `get_cart`, `remove_from_cart` and `get_order`. `add_to_cart`, `update_cart_item`, `create_order` and `process_payment` do not accept them.

## Features

### TAP Protocol

- **RFC 9421** HTTP Message Signatures with Ed25519 or RSA-PSS-SHA256
- **RFC 7516** JWE encryption for payment data (A256GCM + RSA-OAEP-256)
- **RFC 7638** JWK Thumbprints for key identification
- **ID Tokens** (JWT) for consumer authentication
- **ACRO** — Agentic Consumer Recognition Object
- **APC** — Agentic Payment Container with JWE encryption

### Merchant Abstraction

Flexible merchant API integration with trait-based abstraction:

```rust
use tap_mcp_bridge::{DefaultMerchant, MerchantApi};

// Standard TAP merchant
let merchant = DefaultMerchant::new();

// Custom merchant from TOML configuration
let merchant = DefaultMerchant::from_toml(r#"
    name = "ACME Store"
    base_url = "https://api.acme.com"
    api_prefix = "/api/v2"

    [endpoints]
    products = "/catalog/items"
    cart = "/basket"

    [field_mappings.request]
    consumer_id = "customerId"
    product_id = "sku"
"#)?;
```

Every function in `tap_mcp_bridge::mcp` takes the merchant as its second argument and attaches that merchant's credentials to its requests:

```rust
let catalog = get_products(&signer, &merchant, params).await?;
```

The functions apply the merchant's endpoints, `api_prefix`, field mappings and pagination style. IDs are typed, so an unchecked string cannot reach a path:

```rust
use tap_mcp_bridge::mcp::ids::ProductId;

let product_id = ProductId::new("sku-42")?;
```

The subscription functions in `tap_mcp_bridge::mcp::subscriptions` need a `SubscriptionMerchantApi`: use `DefaultSubscriptionMerchant` or implement the trait for your own type (see [Subscriptions](#subscriptions)).

> [!TIP]
> See [`examples/merchants/`](tap-mcp-bridge/examples/merchants/) for TOML configuration examples.

### Transport Abstraction

Pluggable transport layer supporting multiple protocols:

```rust
use tap_mcp_bridge::transport::{HttpTransport, HttpConfig, HttpVersion};

// Default HTTP transport with connection pooling
let transport = HttpTransport::new();

// HTTP/2 with custom configuration
let config = HttpConfig {
    http_version: HttpVersion::Http2,
    timeout_secs: 60,
    pool_max_idle_per_host: 50,
    ..Default::default()
};
let transport = HttpTransport::with_config(&config)?;
```

**Supported protocols:**
- HTTP/1.1 (default)
- HTTP/2 with multiplexing
- HTTP/3 (QUIC) — planned
- gRPC — planned
- JSON-RPC — planned

### Production Features

- **Retry with backoff** — Exponential backoff for transient failures of `GET` requests without a JSON payload; requests that may change merchant state are sent once
- **Circuit breaker** — Per-merchant-origin protection for those `GET` requests
- **Rate limiting** — Token bucket limiter; the server applies one to all merchant tools
- **Audit logging** — Structured security events with sensitive data redaction
- **Replay protection** — UUID v4 nonce with TTL-driven, fail-closed cache validation

### Security

- HTTPS enforcement (HTTP URLs rejected)
- Localhost/loopback blocking
- Path traversal prevention
- CRLF header injection prevention
- Field mapping injection protection
- Timeout bounds validation

## Examples

```bash
# Basic checkout flow
cargo run --example basic_checkout

# Full e-commerce flow (products → cart → order → payment)
cargo run --example full_checkout_flow

# Browse merchant catalog
cargo run --example browse_catalog

# Error handling patterns
cargo run --example error_handling

# TAP signature generation
cargo run --example signature_generation

# RSA-PSS-SHA256 signing
cargo run --example rsa_pss_signing

# JWKS for agent directory
cargo run --example jwks_generation

# ID Token (JWT) generation
cargo run --example id_token_generation

# ACRO generation
cargo run --example acro_generation

# APC encryption/decryption
cargo run --example apc_generation
```

> [!TIP]
> Set `AGENT_SIGNING_KEY` environment variable before running examples:
> ```bash
> export AGENT_SIGNING_KEY=$(openssl rand -hex 32)
> ```

## Configuration

### Merchant Configuration (TOML)

```toml
name = "My Merchant"
base_url = "https://api.merchant.com"
api_prefix = "/api/v1"
pagination = "page_based"  # or "offset_based", "cursor_based"

[endpoints]
catalog = "/store"
products = "/items"
product = "/items/{id}"
cart_item = "/basket/lines/{id}"

[field_mappings.request]
consumer_id = "customer_id"
product_id = "item_id"

[field_mappings.response]
customer_id = "consumer_id"

[auth]
type = "api_key"
header = "X-API-Key"
env_var = "MERCHANT_API_KEY"  # type = "bearer" needs only env_var
```

For OAuth2, use `type = "oauth2_client_credentials"` as shown in [OAuth2 Client Credentials](#oauth2-client-credentials).

`[auth]` applies to every request the `mcp` functions send for this merchant. The credentials are sent only to the origin of the configured `base_url`, and error excerpts are withheld for authenticated requests.

`base_url` must be a remote HTTPS URL. For local development, `TAP_ALLOW_LOOPBACK=1` also accepts `localhost` and `127.0.0.1` over HTTP or HTTPS; do not set it in production.

#### Endpoints and API Prefix

A request goes to the call's `merchant_url`, followed by `api_prefix` and the endpoint path.

**Note:** `merchant_url` must not already contain the prefix. With `api_prefix = "/api/v1"`, pass `https://api.merchant.com`, not `https://api.merchant.com/api/v1`, or the prefix appears twice.

| Key | Default | Used by | `{id}` |
|-----|---------|---------|--------|
| `catalog` | `/catalog` | `browse_merchant` | No |
| `products` | `/products` | `get_products` | No |
| `product` | `/products/{id}` | `get_product` | Required (product) |
| `cart` | `/cart` | `get_cart` | Optional (cart) |
| `add_to_cart` | `/cart/add` | `add_to_cart` | No |
| `cart_item` | `/cart/items/{id}` | `update_cart_item`, `remove_from_cart` | Required (item) |
| `orders` | `/orders` | `create_order` | No |
| `order` | `/orders/{id}` | `get_order` | Required (order) |
| `checkout` | `/checkout` | `checkout_with_tap`, `process_payment` | No |

A template shapes the path only: the tools send their usual query parameters as well. Templates and `api_prefix` start with `/` and contain no `..`, `//`, `?`, `#` or whitespace. `api_prefix` has no `{id}` and no trailing `/`. A file that breaks a rule does not load.

#### Field Mappings

`[field_mappings.request]` maps standard names to merchant names, and `[field_mappings.response]` maps merchant names back to standard ones.

- Request mappings rename query parameters and JSON body keys. Response mappings rename response keys.
- Both apply to nested objects, such as addresses. Values, the contents of `metadata`, and the ACRO, ID token and signature stay unchanged.
- Two entries of one table cannot have the same target. If renaming still gives one object two equal keys, the call fails. For a request, nothing is sent; for a state-changing call that the merchant has answered, the error says the request was accepted.

#### Pagination

| `pagination` | `get_products` sends | Limits |
|--------------|----------------------|--------|
| `page_based` (default) | `page`, `per_page` | none |
| `offset_based` | `offset`, `limit` | `page` starts at 1 |
| `cursor_based` | `limit` | first page only; no cursor is sent |

A page that the style cannot express is rejected before a request is sent. Offset and cursor merchants may omit `page` and `per_page` from the response. Parameter names go through the request mappings.

#### Subscriptions

Subscription functions are part of the library only. `DefaultSubscriptionMerchant::new(DefaultMerchant::new())` uses the standard paths. To change them, deserialize a `SubscriptionMerchantConfig` (this needs the `toml` crate) from a file that holds the merchant settings above and these sections:

```rust
use tap_mcp_bridge::merchant::{DefaultSubscriptionMerchant, SubscriptionMerchantConfig};

let config: SubscriptionMerchantConfig = toml::from_str(r#"
    name = "My Merchant"
    base_url = "https://api.merchant.com"
    api_prefix = "/api/v1"

    [subscription_endpoints]
    plans = "/billing/plans"
    cancel = "/subscriptions/{id}/terminate"

    [subscription_field_mappings.subscription]
    sub_id = "id"

    [subscription_settings]
    supports_pause = false
"#)?;
let merchant = DefaultSubscriptionMerchant::with_config(config)?;
```

- `[subscription_endpoints]` keys are `plans`, `plan`, `subscriptions`, `subscription`, `cancel`, `pause`, `resume`, `usage`, `usage_summary`, `payment_method` and `proration_preview`. `plans` and `subscriptions` take no `{id}`; all others require it. `api_prefix` applies to them too.
- `[subscription_field_mappings.plan]`, `.subscription`, `.usage` and `.proration` apply to responses only, ahead of `[field_mappings.response]`. Write them as `merchant_name = "standard_name"`; an unknown standard name is rejected. Request names come from `[field_mappings.request]`.
- `supports_pause`, `supports_usage` and `supports_proration_preview` default to `true`. A function for a disabled capability returns an error without sending anything.
- `grace_period_days` (1 to 365, default 7) and `max_payment_retries` (default 4) are available through `subscription_settings()`. No subscription function uses them.
- `get_subscription_plans` follows the pagination style, and sends no paging parameters if you give neither `page` nor `per_page`.

### Transport Configuration (TOML)

```toml
[transport]
protocol = "http2"

[transport.http]
timeout_secs = 30
connect_timeout_secs = 10
pool_max_idle_per_host = 100
http_version = "http2"  # or "http1", "auto"
```

## Documentation

| Resource | Description |
|----------|-------------|
| [API Reference](https://docs.rs/tap-mcp-bridge) | Complete API documentation |
| [Examples](tap-mcp-bridge/examples/) | Runnable code examples |
| [Merchant Configs](tap-mcp-bridge/examples/merchants/) | TOML configuration examples |

## Development

```bash
# Install tools
cargo install cargo-nextest cargo-make cargo-deny

# Quick verification
cargo make pre-commit

# Full test suite (490+ tests)
cargo nextest run --all-features

# Security audit
cargo deny check

# Documentation
cargo doc --no-deps --open
```

## License

Licensed under MIT OR Apache-2.0 at your option.

## Resources

- [TAP Protocol](https://developer.visa.com/capabilities/trusted-agent-protocol/) — Official Visa documentation
- [MCP Protocol](https://modelcontextprotocol.io/) — Anthropic's Model Context Protocol
- [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html) — HTTP Message Signatures
- [RFC 7516](https://www.rfc-editor.org/rfc/rfc7516.html) — JSON Web Encryption (JWE)
