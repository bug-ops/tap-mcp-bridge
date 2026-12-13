//! MCP tools for TAP operations.

use serde::{Deserialize, Serialize};
use tracing::{info, instrument};

use crate::{
    error::{BridgeError, Result},
    mcp::{
        context::ConsumerContext,
        http::{HttpMethod, TapPayload, TapRequest, execute_tap_request_discarding_body},
    },
    merchant::MerchantApi,
    security::{LoopbackPolicy, is_named_loopback},
    tap::{InteractionType, TapSigner},
};

/// Parameters for checkout operation.
#[derive(Debug, Deserialize)]
pub struct CheckoutParams {
    /// Merchant URL.
    pub merchant_url: String,
    /// Consumer identifier.
    pub consumer_id: String,
    /// Purchase intent.
    pub intent: String,
    /// Consumer context sent in the ACRO.
    #[serde(flatten)]
    pub context: ConsumerContext,
}

/// Result of checkout operation.
#[derive(Debug, Serialize)]
pub struct CheckoutResult {
    /// Transaction status.
    pub status: String,
    /// Merchant response message.
    pub message: String,
}

/// Parameters for browse merchant operation.
#[derive(Debug, Deserialize)]
pub struct BrowseParams {
    /// Merchant URL.
    pub merchant_url: String,
    /// Consumer identifier.
    pub consumer_id: String,
    /// Consumer context sent in the ACRO.
    #[serde(flatten)]
    pub context: ConsumerContext,
}

/// Result of browse merchant operation.
#[derive(Debug, Serialize)]
pub struct BrowseResult {
    /// Browse status.
    pub status: String,
    /// Catalog data or message.
    pub data: String,
}

/// Executes TAP-authenticated checkout with a merchant.
///
/// This is the primary TAP-MCP integration tool for payment transactions.
///
/// # Errors
///
/// Returns error if signature generation or HTTP request fails.
///
/// # Examples
///
/// ```no_run
/// # use tap_mcp_bridge::merchant::DefaultMerchant;
/// # use tap_mcp_bridge::mcp::checkout_with_tap;
/// # use tap_mcp_bridge::mcp::CheckoutParams;
/// # use tap_mcp_bridge::mcp::context::ConsumerContext;
/// # use tap_mcp_bridge::tap::TapSigner;
/// # use ed25519_dalek::SigningKey;
/// # async fn example() -> tap_mcp_bridge::error::Result<()> {
/// let signing_key = SigningKey::from_bytes(&[0u8; 32]);
/// let signer = TapSigner::new(signing_key, "agent-123", "https://agent.example.com");
/// let merchant = DefaultMerchant::new();
///
/// let params = CheckoutParams {
///     merchant_url: "https://merchant.com".into(),
///     consumer_id: "user-123".into(),
///     intent: "payment".into(),
///     context: ConsumerContext {
///         country_code: "US".into(),
///         zip: "94025".into(),
///         ip_address: "192.168.1.100".into(),
///         user_agent: "Mozilla/5.0".into(),
///         platform: "macOS".into(),
///     },
/// };
///
/// let result = checkout_with_tap(&signer, &merchant, params).await?;
/// # Ok(())
/// # }
/// ```
#[instrument(skip(signer, merchant, params), fields(merchant_url = %params.merchant_url, consumer_id = %params.consumer_id, interaction_type = "checkout"))]
pub async fn checkout_with_tap<M: MerchantApi>(
    signer: &TapSigner,
    merchant: &M,
    params: CheckoutParams,
) -> Result<CheckoutResult> {
    info!(method = "POST", "executing TAP checkout");

    let path = super::http::build_url_with_query("/checkout", &[
        ("consumer_id", &params.consumer_id),
        ("intent", &params.intent),
    ])?;

    execute_tap_request_discarding_body(signer, TapRequest {
        merchant_url: &params.merchant_url,
        consumer_id: &params.consumer_id,
        method: HttpMethod::Post,
        path: &path,
        interaction_type: InteractionType::Checkout,
        payload: TapPayload::Acro(params.context.into()),
        auth: merchant.auth_config(),
    })
    .await?;

    info!(status = "completed", "TAP checkout completed");

    Ok(CheckoutResult {
        status: "completed".to_owned(),
        message: "Checkout completed successfully".to_owned(),
    })
}

/// Browses merchant catalog with TAP authentication.
///
/// This tool enables browsing merchant catalogs with consumer identity verification.
///
/// # Errors
///
/// Returns error if signature generation or HTTP request fails.
///
/// # Examples
///
/// ```no_run
/// # use tap_mcp_bridge::merchant::DefaultMerchant;
/// # use tap_mcp_bridge::mcp::browse_merchant;
/// # use tap_mcp_bridge::mcp::BrowseParams;
/// # use tap_mcp_bridge::mcp::context::ConsumerContext;
/// # use tap_mcp_bridge::tap::TapSigner;
/// # use ed25519_dalek::SigningKey;
/// # async fn example() -> tap_mcp_bridge::error::Result<()> {
/// let signing_key = SigningKey::from_bytes(&[0u8; 32]);
/// let signer = TapSigner::new(signing_key, "agent-123", "https://agent.example.com");
/// let merchant = DefaultMerchant::new();
///
/// let params = BrowseParams {
///     merchant_url: "https://merchant.com".into(),
///     consumer_id: "user-123".into(),
///     context: ConsumerContext {
///         country_code: "US".into(),
///         zip: "94025".into(),
///         ip_address: "192.168.1.100".into(),
///         user_agent: "Mozilla/5.0".into(),
///         platform: "macOS".into(),
///     },
/// };
///
/// let result = browse_merchant(&signer, &merchant, params).await?;
/// # Ok(())
/// # }
/// ```
#[instrument(skip(signer, merchant, params), fields(merchant_url = %params.merchant_url, consumer_id = %params.consumer_id, interaction_type = "browse"))]
pub async fn browse_merchant<M: MerchantApi>(
    signer: &TapSigner,
    merchant: &M,
    params: BrowseParams,
) -> Result<BrowseResult> {
    info!(method = "GET", "browsing merchant catalog");

    let path =
        super::http::build_url_with_query("/catalog", &[("consumer_id", &params.consumer_id)])?;

    execute_tap_request_discarding_body(signer, TapRequest {
        merchant_url: &params.merchant_url,
        consumer_id: &params.consumer_id,
        method: HttpMethod::Get,
        path: &path,
        interaction_type: InteractionType::Browse,
        payload: TapPayload::Acro(params.context.into()),
        auth: merchant.auth_config(),
    })
    .await?;

    info!(status = "completed", "browse catalog completed");

    Ok(BrowseResult {
        status: "completed".to_owned(),
        data: "Catalog retrieved successfully".to_owned(),
    })
}

/// Validates consumer ID format.
pub(crate) fn validate_consumer_id(consumer_id: &str) -> Result<()> {
    if consumer_id.is_empty() {
        return Err(BridgeError::InvalidConsumerId("consumer_id cannot be empty".into()));
    }

    if consumer_id.len() > 64 {
        return Err(BridgeError::InvalidConsumerId(
            "consumer_id must be 64 characters or less".into(),
        ));
    }

    if !consumer_id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err(BridgeError::InvalidConsumerId(
            "consumer_id must contain only alphanumeric characters, hyphens, and underscores"
                .into(),
        ));
    }

    Ok(())
}

/// Validates a caller-supplied identifier that will be embedded as a URL
/// path segment (`item_id`, `order_id`, `product_id`, `subscription_id`,
/// `plan_id`).
///
/// Without validation, ids containing `..`, `/`, or other reserved characters
/// cause the wire path produced by `reqwest`/`url::Url` to diverge from the
/// signed RFC 9421 `@path` value: strict merchants reject the signature, and
/// loose merchants execute the request against an attacker-chosen endpoint.
/// The allowlist (ASCII alphanumeric, `-`, `_`, max 64 chars) matches
/// [`validate_consumer_id`] and the typed `SubscriptionId`/`PlanId`
/// constructors, so any value that survives validation is unambiguous as a
/// single path segment.
pub(crate) fn validate_path_id(id: &str, field: &str) -> Result<()> {
    if id.is_empty() {
        return Err(BridgeError::InvalidInput(format!("{field} cannot be empty")));
    }

    if id.len() > 64 {
        return Err(BridgeError::InvalidInput(format!("{field} must be 64 characters or less")));
    }

    if !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err(BridgeError::InvalidInput(format!(
            "{field} must contain only alphanumeric characters, hyphens, and underscores"
        )));
    }

    Ok(())
}

/// Parses and validates merchant URL.
///
/// Production policy rejects any URL that is not `https://` and any URL whose
/// host is `localhost` or `127.0.0.1`. For local end-to-end testing against
/// loopback-bound mocks (e.g. `wiremock`), set `TAP_ALLOW_LOOPBACK=1` in the
/// process environment: the function will then accept `http://localhost`,
/// `http://127.0.0.1`, and their `https` counterparts. The override is
/// scoped to loopback hosts — non-loopback `http://` URLs are still rejected.
///
/// `TAP_ALLOW_LOOPBACK` is a developer escape hatch and must never be set in
/// production: it disables HTTPS enforcement on the loopback interface and
/// exposes signed TAP requests over plaintext.
pub(crate) fn parse_merchant_url(url_str: &str) -> Result<url::Url> {
    parse_merchant_url_with_policy(url_str, LoopbackPolicy::from_env())
}

/// Pure policy helper used by [`parse_merchant_url`].
///
/// Splitting the env-var read from the URL validation lets unit tests
/// exercise both branches without mutating process state.
fn parse_merchant_url_with_policy(url_str: &str, policy: LoopbackPolicy) -> Result<url::Url> {
    let url = url::Url::parse(url_str)
        .map_err(|e| BridgeError::InvalidMerchantUrl(format!("parse error: {e}")))?;

    let is_loopback_host = url.host_str().is_some_and(is_named_loopback);
    let admitted_loopback = url.host_str().is_some_and(|host| policy.admits(host));

    let scheme_ok = match url.scheme() {
        "https" => true,
        "http" => admitted_loopback,
        _ => false,
    };
    if !scheme_ok {
        return Err(BridgeError::InvalidMerchantUrl("URL must use HTTPS".into()));
    }

    if is_loopback_host && !admitted_loopback {
        return Err(BridgeError::InvalidMerchantUrl("localhost URLs not allowed".into()));
    }

    Ok(url)
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;

    #[test]
    fn test_parse_merchant_url_valid() {
        let url = parse_merchant_url("https://merchant.com");
        assert!(url.is_ok());
    }

    #[test]
    fn test_parse_merchant_url_with_path() {
        let url = parse_merchant_url("https://merchant.com/api/v1");
        assert!(url.is_ok());
    }

    #[test]
    fn test_parse_merchant_url_with_port() {
        let url = parse_merchant_url("https://merchant.com:8443");
        assert!(url.is_ok());
    }

    #[test]
    fn test_parse_merchant_url_requires_https() {
        let url = parse_merchant_url("http://merchant.com");
        assert_matches!(
            url,
            Err(BridgeError::InvalidMerchantUrl(_)),
            "expected InvalidMerchantUrl error for HTTP URL"
        );
        if let Err(BridgeError::InvalidMerchantUrl(msg)) = url {
            assert!(msg.contains("HTTPS"));
        }
    }

    #[test]
    fn test_parse_merchant_url_rejects_localhost() {
        let url = parse_merchant_url_with_policy("https://localhost:3000", LoopbackPolicy::Deny);
        assert_matches!(
            url,
            Err(BridgeError::InvalidMerchantUrl(_)),
            "expected InvalidMerchantUrl error for localhost URL"
        );
        if let Err(BridgeError::InvalidMerchantUrl(msg)) = url {
            assert!(msg.contains("localhost"));
        }
    }

    #[test]
    fn test_parse_merchant_url_rejects_localhost_plain() {
        let url = parse_merchant_url_with_policy("https://localhost", LoopbackPolicy::Deny);
        assert!(url.is_err());
    }

    #[test]
    fn test_parse_merchant_url_rejects_127_0_0_1() {
        let url = parse_merchant_url_with_policy("https://127.0.0.1:8080", LoopbackPolicy::Deny);
        assert!(url.is_err());
    }

    #[test]
    fn test_parse_merchant_url_invalid() {
        let url = parse_merchant_url("not a url");
        assert!(url.is_err());
    }

    #[test]
    fn test_parse_merchant_url_empty() {
        let url = parse_merchant_url("");
        assert!(url.is_err());
    }

    #[test]
    fn test_parse_merchant_url_ftp_rejected() {
        let url = parse_merchant_url("ftp://merchant.com");
        assert!(url.is_err());
    }

    #[test]
    fn test_parse_merchant_url_ws_rejected() {
        let url = parse_merchant_url("ws://merchant.com");
        assert!(url.is_err());
    }

    #[test]
    fn test_parse_merchant_url_with_policy_default_rejects_http_loopback() {
        let url = parse_merchant_url_with_policy("http://127.0.0.1:1234", LoopbackPolicy::Deny);
        assert_matches!(url, Err(BridgeError::InvalidMerchantUrl(_)));
    }

    #[test]
    fn test_parse_merchant_url_with_policy_default_rejects_https_loopback() {
        let url = parse_merchant_url_with_policy("https://localhost:1234", LoopbackPolicy::Deny);
        assert_matches!(url, Err(BridgeError::InvalidMerchantUrl(_)));
    }

    #[test]
    fn test_parse_merchant_url_with_policy_loopback_accepts_http_127001() {
        let url = parse_merchant_url_with_policy(
            "http://127.0.0.1:8080/api",
            LoopbackPolicy::AllowPlainHttp,
        );
        assert!(url.is_ok(), "expected http://127.0.0.1 to be accepted: {url:?}");
    }

    #[test]
    fn test_parse_merchant_url_with_policy_loopback_accepts_http_localhost() {
        let url =
            parse_merchant_url_with_policy("http://localhost:3000", LoopbackPolicy::AllowPlainHttp);
        assert!(url.is_ok(), "expected http://localhost to be accepted: {url:?}");
    }

    #[test]
    fn test_parse_merchant_url_with_policy_loopback_accepts_https_loopback() {
        let url = parse_merchant_url_with_policy(
            "https://127.0.0.1:1234",
            LoopbackPolicy::AllowPlainHttp,
        );
        assert!(url.is_ok(), "expected https://127.0.0.1 to be accepted: {url:?}");
    }

    #[test]
    fn test_parse_merchant_url_with_policy_loopback_still_rejects_http_remote() {
        // The override is scoped to loopback hosts — plaintext to a remote host
        // remains rejected even with allow_loopback=true.
        let url =
            parse_merchant_url_with_policy("http://merchant.com", LoopbackPolicy::AllowPlainHttp);
        assert_matches!(url, Err(BridgeError::InvalidMerchantUrl(_)));
    }

    #[test]
    fn test_parse_merchant_url_with_policy_loopback_still_rejects_ws() {
        let url =
            parse_merchant_url_with_policy("ws://127.0.0.1:1234", LoopbackPolicy::AllowPlainHttp);
        assert_matches!(url, Err(BridgeError::InvalidMerchantUrl(_)));
    }

    #[test]
    fn test_compute_content_digest_empty() {
        let digest = TapSigner::compute_content_digest(b"");
        assert!(digest.starts_with("sha-256=:"));
        assert!(digest.ends_with(':'));
        // SHA-256 of empty string
        assert_eq!(digest, "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:");
    }

    #[test]
    fn test_compute_content_digest_known_value() {
        use sha2::{Digest, Sha256};

        let digest = TapSigner::compute_content_digest(b"test body");
        // Verify against known SHA-256 hash
        let hash = Sha256::digest(b"test body");
        let hash_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, hash);
        let expected = format!("sha-256=:{hash_b64}:");
        assert_eq!(digest, expected);
    }

    #[test]
    fn test_validate_consumer_id_valid() {
        assert!(validate_consumer_id("user-123").is_ok());
        assert!(validate_consumer_id("user_456").is_ok());
        assert!(validate_consumer_id("abc123-def456_ghi789").is_ok());
    }

    #[test]
    fn test_validate_consumer_id_empty() {
        let result = validate_consumer_id("");
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_consumer_id_too_long() {
        let long_id = "a".repeat(65);
        let result = validate_consumer_id(&long_id);
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_consumer_id_max_length() {
        let max_id = "a".repeat(64);
        assert!(validate_consumer_id(&max_id).is_ok());
    }

    #[test]
    fn test_validate_consumer_id_invalid_characters() {
        assert!(validate_consumer_id("user@example").is_err());
        assert!(validate_consumer_id("user#123").is_err());
        assert!(validate_consumer_id("user 123").is_err());
        assert!(validate_consumer_id("user.123").is_err());
    }

    #[test]
    fn test_validate_consumer_id_alphanumeric_only() {
        assert!(validate_consumer_id("abc123").is_ok());
        assert!(validate_consumer_id("ABC123").is_ok());
        assert!(validate_consumer_id("123456").is_ok());
    }

    // validate_path_id

    #[test]
    fn test_validate_path_id_accepts_allowlist() {
        assert!(validate_path_id("item-123", "item_id").is_ok());
        assert!(validate_path_id("sub_456", "subscription_id").is_ok());
        assert!(validate_path_id("ABC123_abc-def", "plan_id").is_ok());
    }

    #[test]
    fn test_validate_path_id_rejects_traversal_segments() {
        let err = validate_path_id("../../admin", "item_id").unwrap_err();
        assert_matches!(err, BridgeError::InvalidInput(msg) if msg.contains("item_id"));
        assert!(validate_path_id("..", "order_id").is_err());
        assert!(validate_path_id(".", "order_id").is_err());
    }

    #[test]
    fn test_validate_path_id_rejects_separators_and_query() {
        assert!(validate_path_id("foo/bar", "item_id").is_err());
        assert!(validate_path_id("foo?x=1", "item_id").is_err());
        assert!(validate_path_id("foo#frag", "item_id").is_err());
        assert!(validate_path_id("foo bar", "item_id").is_err());
        assert!(validate_path_id("foo%2Fbar", "item_id").is_err());
        assert!(validate_path_id("foo\nbar", "item_id").is_err());
        assert!(validate_path_id("foo\0bar", "item_id").is_err());
    }

    #[test]
    fn test_validate_path_id_empty() {
        let err = validate_path_id("", "subscription_id").unwrap_err();
        assert_matches!(err, BridgeError::InvalidInput(msg) if msg.contains("subscription_id"));
    }

    #[test]
    fn test_validate_path_id_length_boundary() {
        let exactly_64 = "a".repeat(64);
        assert!(validate_path_id(&exactly_64, "plan_id").is_ok());

        let too_long = "a".repeat(65);
        let err = validate_path_id(&too_long, "plan_id").unwrap_err();
        assert_matches!(err, BridgeError::InvalidInput(msg) if msg.contains("64"));
    }
}
