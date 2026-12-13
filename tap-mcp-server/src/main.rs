//! TAP-MCP Server - MCP server binary for TAP integration with AI agents
//!
//! This binary exposes TAP (Trusted Agent Protocol) functionality as MCP tools,
//! enabling AI agents to authenticate with TAP-protected merchants.
//!
//! # Configuration
//!
//! The server is configured via environment variables:
//! - `TAP_AGENT_ID`: Agent identifier (required, alphanumeric + `-_`, max 64 chars)
//! - `TAP_AGENT_DIRECTORY`: Agent directory URL (required, must be HTTPS)
//! - `TAP_SIGNING_ALGORITHM`: `ed25519` (default) or `rsa-pss-sha256`
//! - `TAP_SIGNING_KEY`: private key (required), encoded as the algorithm requires:
//!   - `ed25519`: 64 hex chars. Must have actual entropy — placeholder seeds whose 32 decoded bytes
//!     are all identical (e.g. all `0x00`, all `0xff`) are rejected since they yield a
//!     publicly-known keypair. Generate with `openssl rand -hex 32`.
//!   - `rsa-pss-sha256`: standard base64, on one line, of an unencrypted PKCS#8 DER RSA private key
//!     of 2048 to 8192 bits. Generate with `openssl genpkey -algorithm RSA -pkeyopt
//!     rsa_keygen_bits:2048 | openssl pkcs8 -topk8 -nocrypt -outform DER | openssl base64 -A`.
//! - `RUST_LOG`: Log level (optional, default: "info")
//! - `TAP_MERCHANT_CONFIGS`: merchant TOML files (optional), separated like `PATH`. A tool call
//!   uses the file whose `base_url` has the origin of its `merchant_url`, including that file's
//!   credentials; any other URL is called without credentials. Each file needs its own `base_url`
//!   origin, otherwise the server does not start.
//!
//! All merchant tools share one rate limit of 10 calls per second with a burst of 5.
//!
//! # Command line
//!
//! Without arguments the server serves MCP on stdio. `--print-jwks` writes the public JWKS of the
//! signing key, to be published in the agent directory, as one line to stdout and exits. It needs
//! the same identity and key variables. Any other argument is refused.
//!
//! # Example
//!
//! ```bash
//! export TAP_AGENT_ID="agent-123"
//! export TAP_AGENT_DIRECTORY="https://agent.example.com"
//! export TAP_SIGNING_KEY="$(openssl rand -hex 32)"  # 64 hex chars, real entropy
//! export RUST_LOG="info"
//! tap-mcp-server
//! ```

#![warn(missing_docs)]
#![warn(missing_debug_implementations)]

mod merchants;
mod observability;
mod stdio;

use std::{
    borrow::Cow,
    env,
    ffi::OsString,
    io::{self, Write as _},
    sync::Arc,
    time::Instant,
};

use anyhow::{Context, Result, anyhow, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::SigningKey;
use merchants::MerchantRegistry;
use observability::{HealthCheck, HealthReport, LogFormat};
use rmcp::{
    ErrorData as McpError, RoleServer, ServerHandler,
    handler::server::{tool::ToolRouter, wrapper::Parameters},
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
        ListToolsResult, PaginatedRequestParams, ServerConfig,
    },
    schemars,
    schemars::JsonSchema,
    service::{RequestContext, ServerInitializeError, ServiceExt},
    tool, tool_router,
};
use serde::Deserialize;
use tap_mcp_bridge::{
    DefaultMerchant,
    mcp::{
        BrowseParams, CheckoutParams, browse_merchant,
        cart::{
            AddToCartParams, GetCartParams, RemoveFromCartParams, UpdateCartItemParams,
            add_to_cart, get_cart, remove_from_cart, update_cart_item,
        },
        checkout_with_tap,
        context::ConsumerContext,
        ids::{CartId, ItemId, OrderId, ProductId, VariantId},
        models::Address,
        orders::{CreateOrderParams, GetOrderParams, create_order, get_order},
        payment::{PaymentMethodParams, ProcessPaymentParams, process_payment_rate_limited},
        products::{GetProductParams, GetProductsParams, get_product, get_products},
    },
    security::{log_url, redact_consumer_id},
    tap::{AgentSigningKey, SignatureAlgorithm, TapSigner},
};
use tracing::{error, info, instrument};
use zeroize::Zeroizing;

/// Configuration for TAP-MCP server loaded from environment variables.
#[derive(Debug)]
struct Config {
    /// Agent identifier (alphanumeric + `-_`, max 64 chars)
    agent_id: String,
    /// Agent directory URL (must be HTTPS)
    agent_directory: String,
    /// Private key from `TAP_SIGNING_KEY`, loaded for `TAP_SIGNING_ALGORITHM`
    signing_key: AgentSigningKey,
}

impl Config {
    /// Loads configuration from environment variables with comprehensive validation.
    ///
    /// # Errors
    ///
    /// Returns error if any required variable is missing or invalid.
    fn from_env() -> Result<Self> {
        let agent_id = env::var("TAP_AGENT_ID").context(
            "TAP_AGENT_ID environment variable is required. Example: export \
             TAP_AGENT_ID='agent-123'",
        )?;

        // Validate agent_id format
        Self::validate_agent_id(&agent_id)?;

        let agent_directory = env::var("TAP_AGENT_DIRECTORY")
            .context("TAP_AGENT_DIRECTORY environment variable is required. Example: export TAP_AGENT_DIRECTORY='https://agent.example.com'")?;

        // Validate agent_directory is HTTPS
        Self::validate_agent_directory(&agent_directory)?;

        let algorithm = Self::parse_signing_algorithm(env::var_os("TAP_SIGNING_ALGORITHM"))?;

        // Not `env::var`: its error quotes the whole value.
        let signing_key = env::var_os("TAP_SIGNING_KEY")
            .context(
                "TAP_SIGNING_KEY environment variable is required: 64 hex chars for ed25519, or \
                 base64 PKCS#8 DER for rsa-pss-sha256",
            )?
            .into_string()
            .ok()
            .context("TAP_SIGNING_KEY must be valid UTF-8")?;
        let signing_key = Self::load_signing_key(algorithm, &signing_key)?;

        Ok(Self { agent_id, agent_directory, signing_key })
    }

    /// Parses `TAP_SIGNING_ALGORITHM`, Ed25519 when unset.
    ///
    /// The rejected value is not echoed, in case the key was put in this variable.
    fn parse_signing_algorithm(value: Option<OsString>) -> Result<SignatureAlgorithm> {
        let Some(value) = value else {
            return Ok(SignatureAlgorithm::Ed25519);
        };
        value
            .to_str()
            .and_then(|name| name.parse().ok())
            .context("TAP_SIGNING_ALGORITHM must be 'ed25519' or 'rsa-pss-sha256'")
    }

    /// Loads the private key in the encoding of `algorithm`. Errors never contain the value.
    fn load_signing_key(algorithm: SignatureAlgorithm, value: &str) -> Result<AgentSigningKey> {
        match algorithm {
            SignatureAlgorithm::Ed25519 => {
                Self::validate_signing_key(value)?;
                let bytes = hex::decode(value).ok().map(Zeroizing::new);
                let seed = bytes
                    .and_then(|bytes| <[u8; 32]>::try_from(bytes.as_slice()).ok())
                    .map(Zeroizing::new)
                    .context("TAP_SIGNING_KEY must decode to exactly 32 bytes")?;
                Ok(SigningKey::from_bytes(&seed).into())
            }
            SignatureAlgorithm::RsaPssSha256 => {
                const EXPECTED: &str = "TAP_SIGNING_KEY must be standard base64, on one line, of \
                                        an unencrypted PKCS#8 DER RSA private key of 2048 to 8192 \
                                        bits";
                // The decoder's error would quote a character of the key.
                let der = Zeroizing::new(STANDARD.decode(value).ok().context(EXPECTED)?);
                AgentSigningKey::rsa_pss_from_pkcs8_der(&der).context(EXPECTED)
            }
        }
    }

    /// Validates agent ID format (alphanumeric + `-_`, 1-64 chars).
    fn validate_agent_id(agent_id: &str) -> Result<()> {
        if agent_id.is_empty() {
            bail!("TAP_AGENT_ID cannot be empty");
        }

        if agent_id.len() > 64 {
            bail!("TAP_AGENT_ID must be at most 64 characters, got {}", agent_id.len());
        }

        if !agent_id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            bail!(
                "TAP_AGENT_ID must contain only alphanumeric characters, hyphens, and \
                 underscores. Got: '{agent_id}'"
            );
        }

        Ok(())
    }

    /// Validates agent directory is a valid, externally reachable HTTPS URL.
    ///
    /// `TAP_AGENT_DIRECTORY` flows into the `Signature-Agent` HTTP header on
    /// every outbound TAP request, the `iss` claim of every JWT ID token, and
    /// the `kid` URL fragment merchants use to fetch the agent's JWKS. A
    /// misconfigured directory therefore breaks signature verification on the
    /// merchant side without the bridge surfacing any error locally.
    ///
    /// The validator rejects:
    /// - non-`https://` schemes (HTTPS is mandatory; no loopback escape hatch here — the directory
    ///   is operator-controlled and is supposed to be reachable from merchants on the public
    ///   internet);
    /// - loopback hosts (`localhost`, `127.0.0.1`, `[::1]`) — merchants cannot fetch JWKS from the
    ///   agent's own loopback;
    /// - URLs containing userinfo (`https://user:pass@host`) — credentials would leak into the
    ///   `Signature-Agent` header;
    /// - port `0` — invalid for client connections;
    /// - paths containing `.` or `..` segments — `url::Url::parse` silently normalises
    ///   `/foo/../bar` to `/bar`, which diverges from the literal string the operator typed
    ///   (mirrors the #142 / spec-004 defense).
    fn validate_agent_directory(url_str: &str) -> Result<()> {
        if !url_str.starts_with("https://") {
            bail!(
                "TAP_AGENT_DIRECTORY must be an HTTPS URL. Got: '{url_str}'. Example: \
                 https://agent.example.com"
            );
        }

        let url = url::Url::parse(url_str).with_context(|| {
            format!("TAP_AGENT_DIRECTORY must be a valid HTTPS URL. Got: '{url_str}'")
        })?;

        let host = url.host_str().ok_or_else(|| {
            anyhow::anyhow!("TAP_AGENT_DIRECTORY must have a host component. Got: '{url_str}'")
        })?;

        // `url::Url::host_str` returns IPv6 hosts wrapped in brackets, e.g.
        // `[::1]`, while bare hostnames are returned without decoration.
        if matches!(host, "localhost" | "127.0.0.1" | "[::1]") {
            bail!(
                "TAP_AGENT_DIRECTORY must not point to a loopback host (got '{host}'). Merchants \
                 cannot fetch JWKS from the agent's loopback interface."
            );
        }

        if !url.username().is_empty() || url.password().is_some() {
            bail!(
                "TAP_AGENT_DIRECTORY must not contain userinfo (username or password). The URL is \
                 sent verbatim in the Signature-Agent header on every TAP request."
            );
        }

        if url.port() == Some(0) {
            bail!("TAP_AGENT_DIRECTORY port 0 is invalid for client connections");
        }

        // Check the original string for `.` / `..` segments before parsing
        // normalises them away. `url::Url::parse` collapses `/foo/../bar` to
        // `/bar`, hiding operator typos that would otherwise produce a wrong
        // `Signature-Agent` URL in the wire request.
        if let Some(after_authority) = url_str
            .split_once("://")
            .and_then(|(_, rest)| rest.split_once('/').map(|(_, path_and_after)| path_and_after))
        {
            let path_only = after_authority.split(['?', '#']).next().unwrap_or("");
            if path_only.split('/').any(|seg| seg == "." || seg == "..") {
                bail!(
                    "TAP_AGENT_DIRECTORY must not contain '.' or '..' path segments. Got: \
                     '{url_str}'"
                );
            }
        }

        Ok(())
    }

    /// Validates signing key format and entropy.
    ///
    /// Enforces:
    /// - Exactly 64 hex characters (32 bytes after decoding).
    /// - Alphabet limited to `[0-9a-fA-F]`.
    /// - The decoded 32-byte seed is not a placeholder pattern where every byte is identical
    ///   (covers all-zero, all-ones, and any all-bytes-equal seed). Such seeds yield publicly-known
    ///   Ed25519 keypairs — anyone using the same placeholder produces the same private key — so
    ///   accepting them is a silent impersonation surface.
    ///
    /// Stricter randomness tests (Shannon entropy, NIST SP 800-22) are out of
    /// scope for a one-shot startup validator; the all-bytes-equal check rejects
    /// the operator-mistake cases that motivate this guard.
    fn validate_signing_key(key_hex: &str) -> Result<()> {
        if key_hex.len() != 64 {
            bail!(
                "TAP_SIGNING_KEY must be exactly 64 hex characters (32 bytes). Got {} characters",
                key_hex.len()
            );
        }

        if !key_hex.chars().all(|c| c.is_ascii_hexdigit()) {
            bail!("TAP_SIGNING_KEY must contain only hexadecimal characters (0-9, a-f, A-F)");
        }

        let bytes = Zeroizing::new(hex::decode(key_hex).context(
            "TAP_SIGNING_KEY failed to hex-decode after passing length and alphabet checks",
        )?);

        if let Some((&first, rest)) = bytes.split_first()
            && rest.iter().all(|&b| b == first)
        {
            bail!(
                "TAP_SIGNING_KEY appears to be a placeholder with no entropy (all 32 bytes equal \
                 0x{first:02x}). All-bytes-equal seeds yield publicly-known Ed25519 keypairs. \
                 Generate a real seed with: openssl rand -hex 32"
            );
        }

        Ok(())
    }
}

/// Consumer context accepted by the tools that send an ACRO (mirrors
/// `tap_mcp_bridge::mcp::context::ConsumerContext`).
#[derive(Debug, Deserialize, JsonSchema)]
struct ConsumerContextArgs {
    /// ISO 3166-1 alpha-2 country code
    country_code: String,
    /// Postal code
    zip: String,
    /// IP address
    ip_address: String,
    /// User agent
    user_agent: String,
    /// Platform
    platform: String,
}

impl From<ConsumerContextArgs> for ConsumerContext {
    fn from(c: ConsumerContextArgs) -> Self {
        Self {
            country_code: c.country_code,
            zip: c.zip,
            ip_address: c.ip_address,
            user_agent: c.user_agent,
            platform: c.platform,
        }
    }
}

/// Checkout request parameters wrapper for MCP deserialization
#[derive(Debug, Deserialize, JsonSchema)]
struct CheckoutRequest {
    /// Merchant URL
    merchant_url: String,
    /// Consumer identifier
    consumer_id: String,
    /// Purchase intent
    intent: String,
    #[serde(flatten)]
    context: ConsumerContextArgs,
}

/// Browse request parameters wrapper for MCP deserialization
#[derive(Debug, Deserialize, JsonSchema)]
struct BrowseRequest {
    /// Merchant URL
    merchant_url: String,
    /// Consumer identifier
    consumer_id: String,
    #[serde(flatten)]
    context: ConsumerContextArgs,
}

/// Get-products request parameters wrapper for MCP deserialization
#[derive(Debug, Deserialize, JsonSchema)]
struct GetProductsRequest {
    /// Merchant URL
    merchant_url: String,
    /// Consumer identifier
    consumer_id: String,
    #[serde(flatten)]
    context: ConsumerContextArgs,
    /// Product category filter
    category: Option<String>,
    /// Search query
    search: Option<String>,
    /// Page number (default 1)
    page: Option<u32>,
    /// Items per page (default 20)
    per_page: Option<u32>,
}

/// Get-product request parameters wrapper for MCP deserialization
#[derive(Debug, Deserialize, JsonSchema)]
struct GetProductRequest {
    /// Merchant URL
    merchant_url: String,
    /// Consumer identifier
    consumer_id: String,
    /// Product ID
    #[schemars(with = "String")]
    product_id: ProductId,
    #[serde(flatten)]
    context: ConsumerContextArgs,
}

/// Add-to-cart request parameters wrapper for MCP deserialization
#[derive(Debug, Deserialize, JsonSchema)]
struct AddToCartRequest {
    /// Merchant URL
    merchant_url: String,
    /// Consumer identifier
    consumer_id: String,
    /// Cart ID (omit to create a new cart)
    #[schemars(with = "Option<String>")]
    cart_id: Option<CartId>,
    /// Product ID to add
    #[schemars(with = "String")]
    product_id: ProductId,
    /// Product variant ID
    #[schemars(with = "Option<String>")]
    variant_id: Option<VariantId>,
    /// Quantity to add
    quantity: u32,
}

/// Get-cart request parameters wrapper for MCP deserialization
#[derive(Debug, Deserialize, JsonSchema)]
struct GetCartRequest {
    /// Merchant URL
    merchant_url: String,
    /// Consumer identifier
    consumer_id: String,
    /// Cart ID
    #[schemars(with = "String")]
    cart_id: CartId,
    #[serde(flatten)]
    context: ConsumerContextArgs,
}

/// Update-cart-item request parameters wrapper for MCP deserialization
#[derive(Debug, Deserialize, JsonSchema)]
struct UpdateCartItemRequest {
    /// Merchant URL
    merchant_url: String,
    /// Consumer identifier
    consumer_id: String,
    /// Cart ID
    #[schemars(with = "String")]
    cart_id: CartId,
    /// Cart item ID
    #[schemars(with = "String")]
    item_id: ItemId,
    /// New quantity
    quantity: u32,
}

/// Remove-from-cart request parameters wrapper for MCP deserialization
#[derive(Debug, Deserialize, JsonSchema)]
struct RemoveFromCartRequest {
    /// Merchant URL
    merchant_url: String,
    /// Consumer identifier
    consumer_id: String,
    /// Cart ID
    #[schemars(with = "String")]
    cart_id: CartId,
    /// Cart item ID to remove
    #[schemars(with = "String")]
    item_id: ItemId,
    #[serde(flatten)]
    context: ConsumerContextArgs,
}

/// Address fields exposed to MCP clients (mirrors `tap_mcp_bridge::mcp::models::Address`).
#[derive(JsonSchema)]
#[expect(
    dead_code,
    reason = "describes the input schema; the library type is deserialized"
)]
struct AddressRequest {
    /// Recipient name
    name: String,
    /// Street address
    street: String,
    /// City
    city: String,
    /// State or province
    state: String,
    /// Postal code
    postal_code: String,
    /// ISO 3166-1 alpha-2 country code
    country: String,
    /// Phone number
    phone: Option<String>,
}

/// Create-order request parameters wrapper for MCP deserialization
#[derive(Debug, Deserialize, JsonSchema)]
struct CreateOrderRequest {
    /// Merchant URL
    merchant_url: String,
    /// Consumer identifier
    consumer_id: String,
    /// Cart ID
    #[schemars(with = "String")]
    cart_id: CartId,
    /// Shipping address
    #[schemars(with = "AddressRequest")]
    shipping_address: Address,
    /// Billing address (omit to reuse shipping address)
    #[schemars(with = "Option<AddressRequest>")]
    billing_address: Option<Address>,
    /// Delivery option (e.g. `standard`, `express`)
    delivery_option: Option<String>,
    /// Promotional code
    promo_code: Option<String>,
}

/// Get-order request parameters wrapper for MCP deserialization
#[derive(Debug, Deserialize, JsonSchema)]
struct GetOrderRequest {
    /// Merchant URL
    merchant_url: String,
    /// Consumer identifier
    consumer_id: String,
    /// Order ID
    #[schemars(with = "String")]
    order_id: OrderId,
    #[serde(flatten)]
    context: ConsumerContextArgs,
}

/// Payment method request (mirrors `tap_mcp_bridge::mcp::payment::PaymentMethodParams`).
#[derive(JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
#[expect(
    dead_code,
    reason = "describes the input schema; the library type is deserialized"
)]
enum PaymentMethodRequest {
    /// Credit or debit card
    Card {
        /// Card number
        card_number: String,
        /// Expiry month (01-12)
        expiry_month: String,
        /// Expiry year (2-digit or 4-digit)
        expiry_year: String,
        /// CVV/CVC
        cvv: String,
        /// Cardholder name
        cardholder_name: String,
    },
    /// Bank account (ACH)
    BankAccount {
        /// Account number
        account_number: String,
        /// Routing number
        routing_number: String,
        /// Account type (checking or savings)
        account_type: String,
        /// Account holder name
        account_holder_name: String,
    },
    /// Digital wallet
    DigitalWallet {
        /// Wallet type (`apple_pay`, `google_pay`, etc.)
        wallet_type: String,
        /// Encrypted wallet token
        wallet_token: String,
        /// Account holder name
        account_holder_name: String,
    },
}

/// Process-payment request parameters wrapper for MCP deserialization
#[derive(Debug, Deserialize, JsonSchema)]
struct ProcessPaymentRequest {
    /// Merchant URL
    merchant_url: String,
    /// Consumer identifier
    consumer_id: String,
    /// Order ID
    #[schemars(with = "String")]
    order_id: OrderId,
    /// Payment method (sensitive fields are encrypted into APC)
    #[schemars(with = "PaymentMethodRequest")]
    payment_method: PaymentMethodParams,
    /// Merchant RSA public key in PEM format (for APC encryption)
    merchant_public_key_pem: String,
}

// `Parameters<()>` would make rmcp publish the input schema as `{"type":"null"}`,
// but the dispatcher always feeds `{}` to the deserializer regardless of what the
// client sent — so every standard MCP argument shape (`{}`, `null`, omitted) fails.
// An empty struct produces `{"type":"object","properties":{},"required":[]}` instead,
// which deserializes happily from `{}`. A unit struct (`struct EmptyRequest;`) would
// derive a `null` JSON Schema and reproduce the original bug, so the brace-form is
// load-bearing.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[expect(
    clippy::empty_structs_with_brackets,
    reason = "brace-form is required for derive(JsonSchema) to emit type:object"
)]
struct EmptyRequest {}

/// TAP-MCP Server implementing MCP server handler.
///
/// This server exposes TAP functionality as MCP tools for Claude Desktop.
#[derive(Clone)]
pub struct TapMcpServer {
    /// Shared TAP signer (wrapped in Arc since `SigningKey` doesn't implement `Clone`)
    signer: Arc<TapSigner>,
    /// Tool router for MCP tool registration
    tool_router: ToolRouter<Self>,
    /// Server start time for uptime tracking
    start_time: Arc<Instant>,
    /// Agent ID for health reporting
    agent_id: Arc<str>,
    /// Merchant configurations and the rate limit shared by all merchant tools
    merchants: Arc<MerchantRegistry>,
}

impl std::fmt::Debug for TapMcpServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TapMcpServer")
            .field("signer", &"[TapSigner]")
            .field("tool_router", &"[ToolRouter]")
            .field("start_time", &self.start_time)
            .field("agent_id", &self.agent_id)
            .field("merchants", &self.merchants)
            .finish()
    }
}

#[tool_router]
impl TapMcpServer {
    /// Creates a new TAP-MCP server with the given signer and agent ID.
    fn new(signer: TapSigner, agent_id: &str, merchants: MerchantRegistry) -> Self {
        Self {
            signer: Arc::new(signer),
            tool_router: Self::tool_router(),
            start_time: Arc::new(Instant::now()),
            agent_id: Arc::from(agent_id),
            merchants: Arc::new(merchants),
        }
    }

    /// [`MerchantRegistry::admit`] with the refusal as an MCP error.
    async fn admit(&self, merchant_url: &str) -> Result<&DefaultMerchant, McpError> {
        self.merchants
            .admit(merchant_url)
            .await
            .map_err(|e| McpError::invalid_request(e.to_string(), None))
    }

    /// Execute a payment checkout with TAP authentication
    #[tool(
        description = "Execute a payment checkout with TAP (Trusted Agent Protocol) authentication"
    )]
    #[instrument(skip(self, params), fields(merchant_url = log_url(&params.0.merchant_url).as_str(), consumer_id = redact_consumer_id(&params.0.consumer_id).as_str()))]
    async fn checkout_with_tap(
        &self,
        params: Parameters<CheckoutRequest>,
    ) -> Result<CallToolResult, McpError> {
        info!(tool = "checkout_with_tap", "processing checkout request");

        // Convert MCP params to library params
        let checkout_params = CheckoutParams {
            merchant_url: params.0.merchant_url,
            consumer_id: params.0.consumer_id,
            intent: params.0.intent,
            context: params.0.context.into(),
        };

        // Execute checkout
        let merchant = self.admit(&checkout_params.merchant_url).await?;
        let result =
            checkout_with_tap(&self.signer, merchant, checkout_params).await.map_err(|e| {
                error!(error = %e, "checkout failed");
                McpError::invalid_request(format!("Checkout failed: {e}"), None)
            })?;

        info!(status = %result.status, "checkout completed successfully");

        // Return result
        Ok(CallToolResult::success(vec![ContentBlock::text(format!(
            "Status: {}\nMessage: {}",
            result.status, result.message
        ))]))
    }

    /// Browse merchant catalog with verified agent identity
    #[tool(
        description = "Browse merchant catalog with TAP (Trusted Agent Protocol) authentication"
    )]
    #[instrument(skip(self, params), fields(merchant_url = log_url(&params.0.merchant_url).as_str(), consumer_id = redact_consumer_id(&params.0.consumer_id).as_str()))]
    async fn browse_merchant(
        &self,
        params: Parameters<BrowseRequest>,
    ) -> Result<CallToolResult, McpError> {
        info!(tool = "browse_merchant", "processing browse request");

        // Convert MCP params to library params
        let browse_params = BrowseParams {
            merchant_url: params.0.merchant_url,
            consumer_id: params.0.consumer_id,
            context: params.0.context.into(),
        };

        // Execute browse
        let merchant = self.admit(&browse_params.merchant_url).await?;
        let result = browse_merchant(&self.signer, merchant, browse_params).await.map_err(|e| {
            error!(error = %e, "browse failed");
            McpError::invalid_request(format!("Browse failed: {e}"), None)
        })?;

        info!(status = %result.status, "browse completed successfully");

        // Return result
        Ok(CallToolResult::success(vec![ContentBlock::text(format!(
            "Status: {}\nData: {}",
            result.status, result.data
        ))]))
    }

    /// Retrieve product catalog from merchant
    #[tool(description = "Get product catalog from merchant with TAP authentication")]
    #[instrument(skip(self, params), fields(merchant_url = log_url(&params.0.merchant_url).as_str(), consumer_id = redact_consumer_id(&params.0.consumer_id).as_str()))]
    async fn get_products(
        &self,
        params: Parameters<GetProductsRequest>,
    ) -> Result<CallToolResult, McpError> {
        info!(tool = "get_products", "processing get_products request");

        let lib_params = GetProductsParams {
            merchant_url: params.0.merchant_url,
            consumer_id: params.0.consumer_id,
            context: params.0.context.into(),
            category: params.0.category,
            search: params.0.search,
            page: params.0.page,
            per_page: params.0.per_page,
        };

        let merchant = self.admit(&lib_params.merchant_url).await?;
        let catalog = get_products(&self.signer, merchant, lib_params).await.map_err(|e| {
            error!(error = %e, "get_products failed");
            McpError::invalid_request(format!("get_products failed: {e}"), None)
        })?;

        let json = serde_json::to_string(&catalog).map_err(|e| {
            McpError::internal_error(format!("catalog serialization failed: {e}"), None)
        })?;
        Ok(CallToolResult::success(vec![ContentBlock::text(json)]))
    }

    /// Retrieve a single product
    #[tool(description = "Get a single product from merchant with TAP authentication")]
    #[instrument(skip(self, params), fields(merchant_url = log_url(&params.0.merchant_url).as_str(), product_id = %params.0.product_id))]
    async fn get_product(
        &self,
        params: Parameters<GetProductRequest>,
    ) -> Result<CallToolResult, McpError> {
        info!(tool = "get_product", "processing get_product request");

        let lib_params = GetProductParams {
            merchant_url: params.0.merchant_url,
            consumer_id: params.0.consumer_id,
            product_id: params.0.product_id,
            context: params.0.context.into(),
        };

        let merchant = self.admit(&lib_params.merchant_url).await?;
        let product = get_product(&self.signer, merchant, lib_params).await.map_err(|e| {
            error!(error = %e, "get_product failed");
            McpError::invalid_request(format!("get_product failed: {e}"), None)
        })?;

        let json = serde_json::to_string(&product).map_err(|e| {
            McpError::internal_error(format!("product serialization failed: {e}"), None)
        })?;
        Ok(CallToolResult::success(vec![ContentBlock::text(json)]))
    }

    /// Add an item to a cart
    #[tool(description = "Add an item to a shopping cart with TAP authentication")]
    #[instrument(skip(self, params), fields(merchant_url = log_url(&params.0.merchant_url).as_str(), product_id = %params.0.product_id))]
    async fn add_to_cart(
        &self,
        params: Parameters<AddToCartRequest>,
    ) -> Result<CallToolResult, McpError> {
        info!(tool = "add_to_cart", "processing add_to_cart request");

        let lib_params = AddToCartParams {
            merchant_url: params.0.merchant_url,
            consumer_id: params.0.consumer_id,
            cart_id: params.0.cart_id,
            product_id: params.0.product_id,
            variant_id: params.0.variant_id,
            quantity: params.0.quantity,
        };

        let merchant = self.admit(&lib_params.merchant_url).await?;
        let cart = add_to_cart(&self.signer, merchant, lib_params).await.map_err(|e| {
            error!(error = %e, "add_to_cart failed");
            McpError::invalid_request(format!("add_to_cart failed: {e}"), None)
        })?;

        let json = serde_json::to_string(&cart).map_err(|e| {
            McpError::internal_error(format!("cart serialization failed: {e}"), None)
        })?;
        Ok(CallToolResult::success(vec![ContentBlock::text(json)]))
    }

    /// Get current cart state
    #[tool(description = "Get the state of a shopping cart with TAP authentication")]
    #[instrument(skip(self, params), fields(merchant_url = log_url(&params.0.merchant_url).as_str(), cart_id = %params.0.cart_id))]
    async fn get_cart(
        &self,
        params: Parameters<GetCartRequest>,
    ) -> Result<CallToolResult, McpError> {
        info!(tool = "get_cart", "processing get_cart request");

        let lib_params = GetCartParams {
            merchant_url: params.0.merchant_url,
            consumer_id: params.0.consumer_id,
            cart_id: params.0.cart_id,
            context: params.0.context.into(),
        };

        let merchant = self.admit(&lib_params.merchant_url).await?;
        let cart = get_cart(&self.signer, merchant, lib_params).await.map_err(|e| {
            error!(error = %e, "get_cart failed");
            McpError::invalid_request(format!("get_cart failed: {e}"), None)
        })?;

        let json = serde_json::to_string(&cart).map_err(|e| {
            McpError::internal_error(format!("cart serialization failed: {e}"), None)
        })?;
        Ok(CallToolResult::success(vec![ContentBlock::text(json)]))
    }

    /// Update the quantity of a cart item
    #[tool(description = "Update the quantity of a cart item with TAP authentication")]
    #[instrument(skip(self, params), fields(merchant_url = log_url(&params.0.merchant_url).as_str(), cart_id = %params.0.cart_id, item_id = %params.0.item_id))]
    async fn update_cart_item(
        &self,
        params: Parameters<UpdateCartItemRequest>,
    ) -> Result<CallToolResult, McpError> {
        info!(tool = "update_cart_item", "processing update_cart_item request");

        let lib_params = UpdateCartItemParams {
            merchant_url: params.0.merchant_url,
            consumer_id: params.0.consumer_id,
            cart_id: params.0.cart_id,
            item_id: params.0.item_id,
            quantity: params.0.quantity,
        };

        let merchant = self.admit(&lib_params.merchant_url).await?;
        let cart = update_cart_item(&self.signer, merchant, lib_params).await.map_err(|e| {
            error!(error = %e, "update_cart_item failed");
            McpError::invalid_request(format!("update_cart_item failed: {e}"), None)
        })?;

        let json = serde_json::to_string(&cart).map_err(|e| {
            McpError::internal_error(format!("cart serialization failed: {e}"), None)
        })?;
        Ok(CallToolResult::success(vec![ContentBlock::text(json)]))
    }

    /// Remove an item from a cart
    #[tool(description = "Remove an item from a cart with TAP authentication")]
    #[instrument(skip(self, params), fields(merchant_url = log_url(&params.0.merchant_url).as_str(), cart_id = %params.0.cart_id, item_id = %params.0.item_id))]
    async fn remove_from_cart(
        &self,
        params: Parameters<RemoveFromCartRequest>,
    ) -> Result<CallToolResult, McpError> {
        info!(tool = "remove_from_cart", "processing remove_from_cart request");

        let lib_params = RemoveFromCartParams {
            merchant_url: params.0.merchant_url,
            consumer_id: params.0.consumer_id,
            cart_id: params.0.cart_id,
            item_id: params.0.item_id,
            context: params.0.context.into(),
        };

        let merchant = self.admit(&lib_params.merchant_url).await?;
        let cart = remove_from_cart(&self.signer, merchant, lib_params).await.map_err(|e| {
            error!(error = %e, "remove_from_cart failed");
            McpError::invalid_request(format!("remove_from_cart failed: {e}"), None)
        })?;

        let json = serde_json::to_string(&cart).map_err(|e| {
            McpError::internal_error(format!("cart serialization failed: {e}"), None)
        })?;
        Ok(CallToolResult::success(vec![ContentBlock::text(json)]))
    }

    /// Create an order from a cart
    #[tool(description = "Create an order from a shopping cart with TAP authentication")]
    #[instrument(skip(self, params), fields(merchant_url = log_url(&params.0.merchant_url).as_str(), cart_id = %params.0.cart_id))]
    async fn create_order(
        &self,
        params: Parameters<CreateOrderRequest>,
    ) -> Result<CallToolResult, McpError> {
        info!(tool = "create_order", "processing create_order request");

        let lib_params = CreateOrderParams {
            merchant_url: params.0.merchant_url,
            consumer_id: params.0.consumer_id,
            cart_id: params.0.cart_id,
            shipping_address: params.0.shipping_address,
            billing_address: params.0.billing_address,
            delivery_option: params.0.delivery_option,
            promo_code: params.0.promo_code,
        };

        let merchant = self.admit(&lib_params.merchant_url).await?;
        let order = create_order(&self.signer, merchant, lib_params).await.map_err(|e| {
            error!(error = %e, "create_order failed");
            McpError::invalid_request(format!("create_order failed: {e}"), None)
        })?;

        let json = serde_json::to_string(&order).map_err(|e| {
            McpError::internal_error(format!("order serialization failed: {e}"), None)
        })?;
        Ok(CallToolResult::success(vec![ContentBlock::text(json)]))
    }

    /// Retrieve an order
    #[tool(description = "Get the details of an order with TAP authentication")]
    #[instrument(skip(self, params), fields(merchant_url = log_url(&params.0.merchant_url).as_str(), order_id = %params.0.order_id))]
    async fn get_order(
        &self,
        params: Parameters<GetOrderRequest>,
    ) -> Result<CallToolResult, McpError> {
        info!(tool = "get_order", "processing get_order request");

        let lib_params = GetOrderParams {
            merchant_url: params.0.merchant_url,
            consumer_id: params.0.consumer_id,
            order_id: params.0.order_id,
            context: params.0.context.into(),
        };

        let merchant = self.admit(&lib_params.merchant_url).await?;
        let order = get_order(&self.signer, merchant, lib_params).await.map_err(|e| {
            error!(error = %e, "get_order failed");
            McpError::invalid_request(format!("get_order failed: {e}"), None)
        })?;

        let json = serde_json::to_string(&order).map_err(|e| {
            McpError::internal_error(format!("order serialization failed: {e}"), None)
        })?;
        Ok(CallToolResult::success(vec![ContentBlock::text(json)]))
    }

    /// Process a payment for an order (sensitive fields encrypted into APC)
    #[tool(
        description = "Process a payment for an order with TAP authentication; sensitive fields \
                       are encrypted into APC using the merchant's RSA public key"
    )]
    #[instrument(skip(self, params), fields(merchant_url = log_url(&params.0.merchant_url).as_str(), order_id = %params.0.order_id))]
    async fn process_payment(
        &self,
        params: Parameters<ProcessPaymentRequest>,
    ) -> Result<CallToolResult, McpError> {
        info!(tool = "process_payment", "processing process_payment request");

        let lib_params = ProcessPaymentParams {
            merchant_url: params.0.merchant_url,
            consumer_id: params.0.consumer_id,
            order_id: params.0.order_id,
            payment_method: params.0.payment_method,
            merchant_public_key_pem: params.0.merchant_public_key_pem,
        };

        let merchant = self.admit(&lib_params.merchant_url).await?;
        let result = process_payment_rate_limited(&self.signer, merchant, lib_params)
            .await
            .map_err(|e| {
                error!(error = %e, "process_payment failed");
                McpError::invalid_request(format!("process_payment failed: {e}"), None)
            })?;

        let json = serde_json::to_string(&result).map_err(|e| {
            McpError::internal_error(format!("payment result serialization failed: {e}"), None)
        })?;
        Ok(CallToolResult::success(vec![ContentBlock::text(json)]))
    }

    /// Verify agent identity and report health status
    #[tool(description = "Verify agent identity and check server health status")]
    #[instrument(skip(self, _params), fields(agent_id = %self.agent_id))]
    async fn verify_agent_identity(
        &self,
        _params: Parameters<EmptyRequest>,
    ) -> Result<CallToolResult, McpError> {
        info!(tool = "verify_agent_identity", "processing health check");

        let uptime_secs = self.start_time.elapsed().as_secs();

        let mut checks = Vec::new();

        // Check 1: Signing key loaded
        let key_loaded = match self.signer.algorithm() {
            SignatureAlgorithm::Ed25519 => "Ed25519 signing key loaded successfully",
            SignatureAlgorithm::RsaPssSha256 => "RSA-PSS signing key loaded successfully",
        };
        checks.push(HealthCheck::pass_with_message("signing_key", key_loaded));

        // Check 2: JWKS generation
        match self.signer.generate_jwks().to_json() {
            Ok(_) => checks.push(HealthCheck::pass_with_message(
                "jwks_generation",
                "JWKS generated successfully",
            )),
            Err(e) => checks
                .push(HealthCheck::fail("jwks_generation", format!("JWKS generation failed: {e}"))),
        }

        // Determine overall status
        let status = HealthReport::compute_status(&checks);

        let report = HealthReport {
            status,
            version: env!("CARGO_PKG_VERSION").to_owned(),
            agent_id: self.agent_id.to_string(),
            uptime_secs,
            checks,
            metrics: None, // TODO: Add metrics collection in future implementation
        };

        let json = report.to_json().map_err(|e| {
            error!(error = %e, "health report serialization failed");
            McpError::internal_error(format!("Health report serialization failed: {e}"), None)
        })?;

        info!(status = %report.status.as_str(), uptime_secs, "health check completed");

        Ok(CallToolResult::success(vec![ContentBlock::text(json)]))
    }
}

impl ServerHandler for TapMcpServer {
    fn get_info(&self) -> ServerConfig {
        // Default `ServerConfig` reports `rmcp` / rmcp's own version, because
        // `Implementation::from_build_env` captures `env!("CARGO_*")` inside
        // the rmcp crate. Override with this binary's identity so MCP clients
        // see `tap-mcp-server` instead of the framework name.
        ServerConfig::default().with_server_info(Implementation::new(
            env!("CARGO_PKG_NAME"),
            env!("CARGO_PKG_VERSION"),
        ))
    }

    fn list_tools(
        &self,
        _pagination: Option<PaginatedRequestParams>,
        _ctx: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<ListToolsResult, McpError>> {
        std::future::ready(Ok(ListToolsResult::with_all_items(self.tool_router.list_all())))
    }

    async fn call_tool(
        &self,
        params: CallToolRequestParams,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        use rmcp::handler::server::tool::ToolCallContext;

        let context = ToolCallContext::new(self, params, ctx);
        self.tool_router.call(context).await
    }
}

/// Why the server could not be initialized, without the message that caused it: the SDK's error
/// text quotes what the client sent. A transport failure carries only the SDK's own context and
/// the I/O error, so both are kept.
fn initialization_failure(error: &ServerInitializeError) -> Cow<'static, str> {
    let fixed = match error {
        ServerInitializeError::ExpectedInitializeRequest(_) => {
            "the first message was not an initialize request"
        }
        ServerInitializeError::ConnectionClosed(_) => "the connection closed",
        ServerInitializeError::UnexpectedInitializeResponse(_) => "unexpected initialize result",
        ServerInitializeError::InitializeFailed(_) => "the initialize request was rejected",
        ServerInitializeError::TransportError { error, context } => {
            return format!("transport error while {context}: {}", error.error).into();
        }
        ServerInitializeError::Cancelled => "cancelled",
        _ => "unknown reason",
    };
    fixed.into()
}

/// What the command line asks the binary to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Command {
    /// Serve MCP on stdio.
    Serve,
    /// Print the public JWKS of the signing key and exit.
    PrintJwks,
}

impl Command {
    /// Parses the arguments that follow the program name.
    ///
    /// The refused argument is not echoed, in case a secret was passed.
    fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Self> {
        let mut args = args.into_iter();
        match (args.next(), args.next()) {
            (None, _) => Ok(Self::Serve),
            (Some(argument), None) if argument == "--print-jwks" => Ok(Self::PrintJwks),
            _ => bail!("unsupported argument: the only one accepted is a single --print-jwks"),
        }
    }
}

/// Writes the public JWKS of the configured signing key to stdout as one line.
fn print_jwks() -> Result<()> {
    let config = Config::from_env().context("Failed to load configuration")?;
    let signer = TapSigner::from_key(config.signing_key, &config.agent_id, &config.agent_directory);
    let jwks =
        serde_json::to_string(&signer.generate_jwks()).context("Failed to encode the JWKS")?;
    writeln!(io::stdout().lock(), "{jwks}").context("Failed to write the JWKS")
}

/// Main entry point for TAP-MCP server.
///
/// Either prints the JWKS, or initializes logging, loads configuration, creates TAP signer,
/// sets up MCP server with tools, and runs with graceful shutdown.
///
/// # Errors
///
/// Returns error if initialization, configuration, or server execution fails.
fn main() -> Result<()> {
    match Command::parse(env::args_os().skip(1))? {
        Command::Serve => serve(),
        Command::PrintJwks => print_jwks(),
    }
}

/// Runs the MCP server on its own runtime.
fn serve() -> Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("Failed to start the async runtime")?;
    let result = runtime.block_on(run());
    // Dropping the runtime would wait for a read of stdin that only the client can end.
    runtime.shutdown_background();
    result
}

async fn run() -> Result<()> {
    // Initialize observability first
    let log_format = LogFormat::from_env();
    observability::init_observability(log_format);

    info!(
        log_format = ?log_format,
        version = %env!("CARGO_PKG_VERSION"),
        "Starting TAP-MCP Server"
    );

    // Load and validate configuration
    let config = Config::from_env().context("Failed to load configuration")?;

    info!("Configuration loaded successfully");
    info!(agent_id = %config.agent_id, "Agent ID");
    info!(agent_directory = %config.agent_directory, "Agent Directory");
    info!("Signing key: [REDACTED]");

    let merchants =
        MerchantRegistry::from_env().context("Failed to load merchant configurations")?;

    let signer = TapSigner::from_key(config.signing_key, &config.agent_id, &config.agent_directory);

    info!(algorithm = signer.algorithm().as_str(), "TAP signer created successfully");

    // Create server with tools
    let server = TapMcpServer::new(signer, &config.agent_id, merchants);

    let tool_names: Vec<String> =
        server.tool_router.list_all().into_iter().map(|t| t.name.into_owned()).collect();
    info!(tools = ?tool_names, count = tool_names.len(), "MCP server configured");
    info!("MCP server started, listening on stdio");
    info!("Press Ctrl+C to shutdown");

    // Serve on stdio transport with graceful shutdown
    let transport = stdio::transport();

    // `Service::serve` resolves once the service is initialized and returns a
    // `RunningService` whose background task drives the request loop. Awaiting
    // `serve` directly would race the loop and cause the binary to exit right
    // after `initialize`, dropping every subsequent request.
    let running = server.serve(transport).await.map_err(|error| {
        anyhow!("Server initialization failed: {}", initialization_failure(&error))
    })?;

    tokio::select! {
        result = running.waiting() => {
            let quit_reason = result.context("Server task join failed")?;
            info!(?quit_reason, "Server task finished");
        }
        _ = tokio::signal::ctrl_c() => {
            info!("Received shutdown signal (Ctrl+C)");
        }
    }

    info!("Server shutdown complete");

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_agent_id() {
        // Valid IDs
        assert!(Config::validate_agent_id("agent-123").is_ok());
        assert!(Config::validate_agent_id("my_agent").is_ok());
        assert!(Config::validate_agent_id("a").is_ok());
        assert!(Config::validate_agent_id(&"a".repeat(64)).is_ok());

        // Invalid IDs
        assert!(Config::validate_agent_id("").is_err());
        assert!(Config::validate_agent_id(&"a".repeat(65)).is_err());
        assert!(Config::validate_agent_id("agent@123").is_err());
        assert!(Config::validate_agent_id("agent 123").is_err());
    }

    #[test]
    fn test_command_parse() {
        let parse = |args: &[&str]| Command::parse(args.iter().map(OsString::from));
        assert_eq!(parse(&[]).unwrap(), Command::Serve);
        assert_eq!(parse(&["--print-jwks"]).unwrap(), Command::PrintJwks);
        for args in [&["--print-jwk"][..], &["--print-jwks", "--print-jwks"], &["secret-value"]] {
            let error = parse(args).unwrap_err().to_string();
            assert!(!error.contains("secret-value"), "{error}");
        }
    }

    #[test]
    fn test_validate_agent_directory() {
        // Valid URLs
        assert!(Config::validate_agent_directory("https://agent.example.com").is_ok());
        assert!(Config::validate_agent_directory("https://agent.example.com/").is_ok());
        assert!(
            Config::validate_agent_directory("https://agent.example.com:8443/.well-known/").is_ok()
        );

        // Scheme rejections
        assert!(Config::validate_agent_directory("http://agent.example.com").is_err());
        assert!(Config::validate_agent_directory("agent.example.com").is_err());
        assert!(Config::validate_agent_directory("").is_err());
        assert!(Config::validate_agent_directory("file:///etc/passwd").is_err());
        assert!(Config::validate_agent_directory("javascript:alert(1)").is_err());
    }

    /// Issue #149: loopback hosts must be rejected — merchants on the public
    /// internet cannot fetch JWKS from the agent's own loopback interface.
    #[test]
    fn test_validate_agent_directory_rejects_loopback() {
        assert!(Config::validate_agent_directory("https://localhost").is_err());
        assert!(Config::validate_agent_directory("https://localhost:8080").is_err());
        assert!(Config::validate_agent_directory("https://localhost:8080/").is_err());
        assert!(Config::validate_agent_directory("https://127.0.0.1").is_err());
        assert!(Config::validate_agent_directory("https://127.0.0.1:8080").is_err());
        assert!(Config::validate_agent_directory("https://[::1]").is_err());
        assert!(Config::validate_agent_directory("https://[::1]:8080").is_err());
    }

    /// Issue #149: userinfo in the URL would leak credentials into the
    /// `Signature-Agent` header on every TAP request.
    #[test]
    fn test_validate_agent_directory_rejects_userinfo() {
        assert!(Config::validate_agent_directory("https://user@agent.example.com").is_err());
        assert!(Config::validate_agent_directory("https://user:pass@agent.example.com").is_err());
        assert!(Config::validate_agent_directory("https://:pass@agent.example.com").is_err());
    }

    /// Issue #149: port 0 is the wildcard "any-port" sentinel and is invalid
    /// for outbound client connections.
    #[test]
    fn test_validate_agent_directory_rejects_port_zero() {
        assert!(Config::validate_agent_directory("https://agent.example.com:0").is_err());
        assert!(Config::validate_agent_directory("https://agent.example.com:0/").is_err());
    }

    /// Issue #149: `url::Url::parse` silently normalises `/foo/../bar` to
    /// `/bar`. The literal string the operator typed must round-trip into the
    /// `Signature-Agent` header, so we reject `.` / `..` segments outright.
    #[test]
    fn test_validate_agent_directory_rejects_path_traversal() {
        assert!(Config::validate_agent_directory("https://agent.example.com/../etc").is_err());
        assert!(Config::validate_agent_directory("https://agent.example.com/foo/../bar").is_err());
        assert!(Config::validate_agent_directory("https://agent.example.com/./bar").is_err());
        assert!(Config::validate_agent_directory("https://agent.example.com/a/./b/../c").is_err());
    }

    #[test]
    fn test_validate_signing_key() {
        // Valid keys: alternating bytes provide non-zero entropy under the
        // all-bytes-equal check.
        assert!(Config::validate_signing_key(&"abcdef0123456789".repeat(4)).is_ok());
        assert!(Config::validate_signing_key(&"0123456789abcdef".repeat(4)).is_ok());

        // Invalid: wrong length.
        assert!(Config::validate_signing_key(&"0".repeat(63)).is_err());
        assert!(Config::validate_signing_key(&"0".repeat(65)).is_err());
        assert!(Config::validate_signing_key("not-hex-chars!!!").is_err());
    }

    #[test]
    fn test_validate_signing_key_rejects_all_zero_seed() {
        // Regression for #148: the all-zero seed produces a publicly-known
        // Ed25519 keypair (`3b6a27bc...da29`). Must be rejected with a message
        // that mentions entropy and points the operator at `openssl rand -hex 32`.
        let err = Config::validate_signing_key(&"0".repeat(64)).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("placeholder"), "expected entropy diagnostic, got: {msg}");
        assert!(msg.contains("openssl rand -hex 32"), "expected generator hint, got: {msg}");
    }

    #[test]
    fn test_validate_signing_key_rejects_all_ones_seed() {
        // Regression for #148: 32 × 0xff is the second obvious operator
        // placeholder; must be rejected for the same reason as all-zero.
        let err = Config::validate_signing_key(&"f".repeat(64)).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("placeholder"), "expected entropy diagnostic, got: {msg}");
    }

    #[test]
    fn test_validate_signing_key_rejects_all_bytes_equal_seed() {
        // Regression for #148: any seed whose 32 bytes are all the same byte
        // value (here 0xab) collapses to a deterministic, publicly-derivable
        // keypair. The all-bytes-equal check must catch every such pattern,
        // not just 0x00 and 0xff.
        let err = Config::validate_signing_key(&"ab".repeat(32)).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("0xab"), "expected byte value in diagnostic, got: {msg}");
    }

    /// A fresh seed in the hex form of `TAP_SIGNING_KEY`.
    fn random_hex_seed() -> String {
        format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple())
    }

    #[test]
    fn test_load_signing_key_with_valid_seed() {
        let key =
            Config::load_signing_key(SignatureAlgorithm::Ed25519, &random_hex_seed()).unwrap();
        assert_eq!(key.algorithm(), SignatureAlgorithm::Ed25519);
    }

    #[test]
    fn test_load_signing_key_rejects_wrong_encodings() {
        let hex_seed = random_hex_seed();
        assert!(Config::load_signing_key(SignatureAlgorithm::Ed25519, "not-hex").is_err());
        for value in ["", "not base64!", &hex_seed] {
            let err =
                Config::load_signing_key(SignatureAlgorithm::RsaPssSha256, value).unwrap_err();
            assert!(format!("{err:#}").contains("PKCS#8"), "{err:#}");
        }
    }

    #[test]
    fn test_parse_signing_algorithm() {
        let parse = |value: &str| Config::parse_signing_algorithm(Some(value.into()));
        assert_eq!(Config::parse_signing_algorithm(None).unwrap(), SignatureAlgorithm::Ed25519);
        assert_eq!(parse("ed25519").unwrap(), SignatureAlgorithm::Ed25519);
        assert_eq!(parse("rsa-pss-sha256").unwrap(), SignatureAlgorithm::RsaPssSha256);
        for value in ["", "rsa", "RS256", "PS256", "RSA-PSS-SHA256"] {
            let err = parse(value).unwrap_err().to_string();
            assert!(err.contains("'ed25519' or 'rsa-pss-sha256'"), "{err}");
        }
    }

    #[test]
    fn test_get_info_reports_binary_identity() {
        let signing_key = SigningKey::from_bytes(&[1u8; 32]);
        let signer = TapSigner::new(signing_key, "test-agent", "https://agent.example.com");
        let server = TapMcpServer::new(signer, "test-agent", MerchantRegistry::default());

        let info = server.get_info().server_info;
        assert_eq!(info.name, env!("CARGO_PKG_NAME"));
        assert_eq!(info.version, env!("CARGO_PKG_VERSION"));
        assert_ne!(info.name, "rmcp");
    }

    #[test]
    fn test_verify_agent_identity_schema_is_object() {
        // Regression for #120: `Parameters<()>` made the schema `{"type":"null"}`,
        // which rmcp 1.5's dispatcher could not deserialize from any standard
        // MCP argument shape. Empty struct must produce `{"type":"object"}`.
        let signing_key = SigningKey::from_bytes(&[1u8; 32]);
        let signer = TapSigner::new(signing_key, "test-agent", "https://agent.example.com");
        let server = TapMcpServer::new(signer, "test-agent", MerchantRegistry::default());

        let tools = server.tool_router.list_all();
        let verify = tools.iter().find(|t| t.name == "verify_agent_identity").expect("tool listed");
        let schema = serde_json::to_value(&verify.input_schema).unwrap();
        assert_eq!(schema.get("type").and_then(|v| v.as_str()), Some("object"));
    }

    #[test]
    fn test_tool_router_lists_all_expected_tools() {
        // Regression for #121: server must register every public e-commerce tool
        // exposed by the library, not just the original three.
        let signing_key = SigningKey::from_bytes(&[1u8; 32]);
        let signer = TapSigner::new(signing_key, "test-agent", "https://agent.example.com");
        let server = TapMcpServer::new(signer, "test-agent", MerchantRegistry::default());

        let mut names: Vec<String> =
            server.tool_router.list_all().into_iter().map(|t| t.name.into_owned()).collect();
        names.sort();

        let expected = [
            "add_to_cart",
            "browse_merchant",
            "checkout_with_tap",
            "create_order",
            "get_cart",
            "get_order",
            "get_product",
            "get_products",
            "process_payment",
            "remove_from_cart",
            "update_cart_item",
            "verify_agent_identity",
        ];
        assert_eq!(names, expected);
    }

    #[test]
    fn test_empty_request_deserializes_from_empty_map() {
        // Regression for #120: rmcp's dispatcher feeds the JSON-RPC `arguments`
        // (or `{}` if absent) to this type's deserializer. An empty map must
        // succeed; that's the convention every MCP client uses for parameter-less
        // tools. rmcp supplies `{}` for omitted `arguments` and the stdin filter turns
        // `null` into `{}`, so the e2e contract is covered by this single check.
        assert!(serde_json::from_str::<EmptyRequest>("{}").is_ok());
    }

    #[test]
    fn test_transport_failure_keeps_context_and_io_error() {
        let error = ServerInitializeError::TransportError {
            error: rmcp::transport::DynamicTransportError::from_parts(
                "stdio",
                std::any::TypeId::of::<()>(),
                Box::new(io::Error::other("broken pipe")),
            ),
            context: "sending initialize response".into(),
        };

        assert_eq!(
            initialization_failure(&error),
            "transport error while sending initialize response: broken pipe"
        );
    }

    // Fails to compile when a field of either type has no counterpart.
    impl From<&PaymentMethodParams> for PaymentMethodRequest {
        fn from(params: &PaymentMethodParams) -> Self {
            match params {
                PaymentMethodParams::Card {
                    card_number: _,
                    expiry_month,
                    expiry_year,
                    cvv: _,
                    cardholder_name,
                } => Self::Card {
                    card_number: String::new(),
                    expiry_month: expiry_month.clone(),
                    expiry_year: expiry_year.clone(),
                    cvv: String::new(),
                    cardholder_name: cardholder_name.clone(),
                },
                PaymentMethodParams::BankAccount {
                    account_number: _,
                    routing_number: _,
                    account_type,
                    account_holder_name,
                } => Self::BankAccount {
                    account_number: String::new(),
                    routing_number: String::new(),
                    account_type: account_type.clone(),
                    account_holder_name: account_holder_name.clone(),
                },
                PaymentMethodParams::DigitalWallet {
                    wallet_type,
                    wallet_token: _,
                    account_holder_name,
                } => Self::DigitalWallet {
                    wallet_type: wallet_type.clone(),
                    wallet_token: String::new(),
                    account_holder_name: account_holder_name.clone(),
                },
            }
        }
    }

    #[test]
    fn test_payment_schema_type_covers_the_library_type() {
        let json = serde_json::json!({"type": "digital_wallet", "wallet_type": "apple_pay",
            "wallet_token": uuid::Uuid::new_v4(), "account_holder_name": "Bob"});
        let params: PaymentMethodParams = serde_json::from_value(json).unwrap();

        assert!(matches!(
            PaymentMethodRequest::from(&params),
            PaymentMethodRequest::DigitalWallet { .. }
        ));
    }

    #[test]
    fn test_payment_argument_errors_do_not_echo_payment_values() {
        let number = uuid::Uuid::new_v4().as_u128().to_string();
        for method in [serde_json::json!(number), serde_json::json!({"type": number})] {
            let arguments = serde_json::json!({"merchant_url": "u", "consumer_id": "c",
                "order_id": "o", "merchant_public_key_pem": "k", "payment_method": method});

            let error = serde_json::from_value::<ProcessPaymentRequest>(arguments).unwrap_err();

            assert!(!error.to_string().contains(&number), "{error}");
        }
    }

    // Fails to compile when a field of either type has no counterpart.
    impl From<Address> for AddressRequest {
        fn from(address: Address) -> Self {
            let Address { name, street, city, state, postal_code, country, phone } = address;
            Self { name, street, city, state, postal_code, country, phone }
        }
    }

    #[test]
    fn test_address_arguments_are_objects_in_the_schema_and_on_the_wire() {
        let address = serde_json::json!({"name": "n", "street": "s", "city": "c",
            "state": "st", "postal_code": "p", "country": "US"});
        let array = serde_json::json!(["n", "s", "c", "st", "p", "US", null]);
        for field in ["shipping_address", "billing_address"] {
            let mut arguments = serde_json::json!({"merchant_url": "u", "consumer_id": "c",
                "cart_id": "c1", "shipping_address": address});
            assert!(serde_json::from_value::<CreateOrderRequest>(arguments.clone()).is_ok());
            arguments[field] = array.clone();
            assert!(serde_json::from_value::<CreateOrderRequest>(arguments).is_err(), "{field}");
        }

        let schema = serde_json::to_value(schemars::schema_for!(CreateOrderRequest)).unwrap();
        assert_eq!(schema["$defs"]["AddressRequest"]["type"], "object");
        assert_eq!(schema["properties"]["shipping_address"]["$ref"], "#/$defs/AddressRequest");
    }
}
