//! Error types for the TAP-MCP Bridge.
//!
//! This module defines all error types that can occur during TAP-MCP bridge operations.
//! All errors implement the standard [`std::error::Error`] trait via [`thiserror::Error`].
//!
//! # Error Categories
//!
//! - **Signature Errors** ([`BridgeError::SignatureError`], [`BridgeError::CryptoError`]):
//!   Cryptographic operation failures
//! - **Network Errors** ([`BridgeError::HttpError`]): HTTP communication failures
//! - **Validation Errors** ([`BridgeError::InvalidMerchantUrl`]): Input validation failures
//! - **Protocol Errors** ([`BridgeError::MerchantError`]): TAP protocol violations
//!
//! # Examples
//!
//! ```
//! use tap_mcp_bridge::error::{BridgeError, Result};
//!
//! fn validate_url(url: &str) -> Result<String> {
//!     if !url.starts_with("https://") {
//!         return Err(BridgeError::InvalidMerchantUrl("URL must use HTTPS".to_string()));
//!     }
//!     Ok(url.to_string())
//! }
//! ```

use thiserror::Error;

use crate::{mcp::models::CurrencyCode, transport::WriteMethod};

/// Result type alias for bridge operations.
///
/// This is a convenience type that uses [`BridgeError`] as the error type.
/// All fallible functions in this crate return this type.
///
/// Results should be handled by the caller - either checked for errors,
/// propagated with `?`, or explicitly acknowledged with `.unwrap()` or
/// `.expect()` in cases where failure is impossible.
pub type Result<T> = std::result::Result<T, BridgeError>;

/// Errors that can occur in the TAP-MCP bridge.
///
/// All variants include contextual information about what went wrong.
/// The error messages are designed to be user-facing and actionable.
///
/// # Error Recovery
///
/// - **Transient errors** ([`HttpError`](Self::HttpError)): Retry with exponential backoff
/// - **Unknown write outcome** ([`OutcomeUnknown`](Self::OutcomeUnknown)): Do not retry; ask the
///   merchant for the state of the resource first
/// - **Validation errors** ([`InvalidMerchantUrl`](Self::InvalidMerchantUrl)): Fix input and retry
/// - **Cryptographic errors** ([`SignatureError`](Self::SignatureError),
///   [`CryptoError`](Self::CryptoError)): Check key configuration
/// - **Protocol errors** ([`MerchantError`](Self::MerchantError)): Contact merchant support
///
/// This type implements `#[must_use]` to ensure errors are not silently ignored.
/// Always handle errors by checking, propagating, or explicitly panicking.
#[must_use = "errors should be handled, propagated, or explicitly panicked"]
#[derive(Debug, Error)]
pub enum BridgeError {
    /// TAP signature generation failed.
    ///
    /// This error occurs when the bridge cannot generate a valid RFC 9421 HTTP Message Signature.
    /// Common causes include:
    /// - Invalid signing key format
    /// - System time errors (cannot determine signature timestamp)
    /// - Signature base string construction failures
    ///
    /// # Recovery
    ///
    /// Check that the signing key is valid and system time is correctly set.
    #[error("TAP signature generation failed: {0}")]
    SignatureError(String),

    /// HTTP request failed.
    ///
    /// This error wraps [`reqwest::Error`] and occurs when network communication with
    /// the merchant fails. Common causes include:
    /// - Network timeouts (default: 30 seconds)
    /// - Connection refused (merchant server down)
    /// - DNS resolution failures
    /// - TLS/SSL errors
    ///
    /// The conversion from [`reqwest::Error`] removes the request URL, whose query carries the
    /// consumer identifier and search terms, so the error is safe to log.
    ///
    /// # Recovery
    ///
    /// Retry the request with exponential backoff. If the error persists, verify:
    /// - Merchant URL is correct and accessible
    /// - Network connectivity is available
    /// - Firewall/proxy settings allow HTTPS connections
    #[error("HTTP request failed: {0}")]
    HttpError(#[source] reqwest::Error),

    /// Invalid merchant response.
    ///
    /// This error occurs when the merchant returns a response that violates the TAP protocol.
    /// Common causes include:
    /// - Unexpected HTTP status code
    /// - Malformed JSON response
    /// - Missing required fields in response
    /// - Protocol version mismatch
    ///
    /// # Recovery
    ///
    /// This usually indicates a merchant-side issue. Contact the merchant to verify:
    /// - Their TAP implementation is up to date
    /// - The endpoint accepts the request format being sent
    /// - Any API keys or authentication tokens are valid
    #[error("Invalid merchant response: {0}")]
    MerchantError(String),

    /// Cryptographic operation failed.
    ///
    /// This error occurs when a low-level cryptographic operation fails.
    /// Common causes include:
    /// - Invalid key material
    /// - Hash computation failures
    /// - Base64 encoding/decoding errors
    ///
    /// # Recovery
    ///
    /// Verify that:
    /// - Signing keys are valid Ed25519 or RSA keys
    /// - Key material has not been corrupted
    /// - System has sufficient entropy for cryptographic operations
    #[error("Cryptographic operation failed: {0}")]
    CryptoError(String),

    /// Invalid merchant URL.
    ///
    /// This error occurs when input validation rejects a merchant URL.
    /// Common causes include:
    /// - Non-HTTPS URL (HTTP is not allowed)
    /// - Localhost or loopback addresses (security restriction)
    /// - Malformed URL syntax
    ///
    /// # Recovery
    ///
    /// Ensure the merchant URL:
    /// - Uses HTTPS scheme (`https://`)
    /// - Is not a localhost address (`localhost`, `127.0.0.1`)
    /// - Has valid syntax per [RFC 3986](https://www.rfc-editor.org/rfc/rfc3986)
    ///
    /// # Examples
    ///
    /// ```
    /// use tap_mcp_bridge::error::BridgeError;
    ///
    /// // These URLs will be rejected:
    /// let err = BridgeError::InvalidMerchantUrl("http://example.com".to_string());
    /// assert!(err.to_string().contains("Invalid merchant URL"));
    ///
    /// let err = BridgeError::InvalidMerchantUrl("https://localhost/checkout".to_string());
    /// assert!(err.to_string().contains("Invalid merchant URL"));
    /// ```
    #[error("Invalid merchant URL: {0}")]
    InvalidMerchantUrl(String),

    /// Invalid consumer ID.
    ///
    /// This error occurs when input validation rejects a consumer ID.
    /// Consumer IDs must meet these requirements:
    /// - Not empty
    /// - Maximum 64 characters
    /// - Only alphanumeric characters, hyphens, and underscores
    ///
    /// # Recovery
    ///
    /// Ensure the consumer ID:
    /// - Contains only letters (a-z, A-Z), numbers (0-9), hyphens (-), and underscores (_)
    /// - Has at least 1 character
    /// - Has no more than 64 characters
    ///
    /// # Examples
    ///
    /// ```
    /// use tap_mcp_bridge::error::BridgeError;
    ///
    /// // These consumer IDs will be rejected:
    /// let err = BridgeError::InvalidConsumerId("consumer@example.com".to_string());
    /// assert!(err.to_string().contains("Invalid consumer ID"));
    ///
    /// let err = BridgeError::InvalidConsumerId("".to_string());
    /// assert!(err.to_string().contains("Invalid consumer ID"));
    /// ```
    #[error("Invalid consumer ID: {0}")]
    InvalidConsumerId(String),

    /// Replay attack detected.
    ///
    /// This error occurs when a request with a previously seen nonce is received
    /// within the 8-minute validity window.
    #[error("Replay attack detected")]
    ReplayAttack,

    /// Replay-protection cache saturated.
    ///
    /// The verifier holds nonces until their signature validity window expires
    /// (TTL-driven eviction). When the cache is full of still-valid nonces,
    /// fresh requests are rejected fail-closed rather than evicting unexpired
    /// entries — silently dropping a still-valid nonce would shorten the
    /// replay-protection window and let an attacker replay an evicted-but-unexpired
    /// signature.
    ///
    /// # Recovery
    ///
    /// This indicates the verifier capacity is below the workload's peak RPS
    /// times the 8-minute TAP validity window. Increase `TapVerifier::new`
    /// capacity (recommended: `peak_RPS * 600` to cover the validity window plus
    /// clock-skew tolerance at both ends) or apply upstream rate limiting. Requests rejected
    /// with this error are safe to retry once the cache drains.
    #[error("Replay-protection cache saturated; refusing fresh request to preserve replay window")]
    ReplayCacheSaturated,

    /// Request too old.
    ///
    /// This error occurs when the request timestamp is outside the allowed window.
    #[error("Request too old (timestamp: {0:?})")]
    RequestTooOld(std::time::SystemTime),

    /// Rate limit exceeded.
    ///
    /// This error occurs when too many requests are made in a short period.
    /// Rate limiting protects against `DoS` attacks and ensures fair resource usage.
    ///
    /// # Recovery
    ///
    /// Wait a short period (e.g., 1 second) and retry the request.
    /// Consider implementing exponential backoff for repeated failures.
    #[error("Rate limit exceeded, try again later")]
    RateLimitExceeded,

    /// Circuit breaker is open.
    ///
    /// This error occurs when the circuit breaker has detected too many failures
    /// and is temporarily rejecting all requests to prevent cascading failures.
    /// The circuit will automatically transition to half-open state after the
    /// reset timeout expires.
    ///
    /// # Recovery
    ///
    /// Wait for the circuit breaker's reset timeout to expire (typically 60 seconds).
    /// The circuit will then allow limited test requests to determine if the
    /// underlying service has recovered.
    #[error("Circuit breaker is open")]
    CircuitOpen,

    /// Invalid input parameter.
    ///
    /// This error occurs when input validation rejects a parameter value.
    /// Common causes include:
    /// - Parameter exceeds maximum length
    /// - Parameter contains null bytes or invalid characters
    /// - Parameter format doesn't match expected pattern
    ///
    /// # Recovery
    ///
    /// Check the parameter value and ensure it meets the documented requirements.
    #[error("Invalid input: {0}")]
    InvalidInput(String),

    /// Merchant configuration error.
    ///
    /// This error occurs when merchant configuration is invalid or cannot be loaded.
    #[error("Merchant configuration error: {0}")]
    MerchantConfigError(String),

    /// Field mapping error.
    ///
    /// This error occurs when response fields cannot be mapped to standard format.
    #[error("Field mapping error: {0}")]
    FieldMappingError(String),

    /// Transport error.
    ///
    /// This error occurs when a transport-layer operation fails.
    /// Common causes include:
    /// - Protocol-specific failures (HTTP/2 stream errors, gRPC connection issues)
    /// - Transport configuration errors
    /// - Protocol negotiation failures
    ///
    /// # Recovery
    ///
    /// Check the transport configuration and ensure the merchant supports
    /// the selected protocol.
    #[error("Transport error: {0}")]
    TransportError(String),

    /// Unsupported protocol.
    ///
    /// This error occurs when attempting to use a protocol that is not
    /// supported or not enabled via feature flags.
    ///
    /// # Recovery
    ///
    /// Verify that:
    /// - The protocol is supported by the library
    /// - The necessary feature flags are enabled in Cargo.toml
    /// - The merchant supports the selected protocol
    #[error("Protocol not supported: {0}")]
    UnsupportedProtocol(String),

    /// Invalid subscription plan ID.
    ///
    /// This error occurs when a plan ID fails validation.
    /// Plan IDs must be non-empty and 64 characters or less.
    #[error("Invalid plan ID: {0}")]
    InvalidPlanId(String),

    /// Invalid subscription ID.
    ///
    /// This error occurs when a subscription ID fails validation.
    /// Subscription IDs must be non-empty and 64 characters or less.
    #[error("Invalid subscription ID: {0}")]
    InvalidSubscriptionId(String),

    /// Subscription operation failed.
    ///
    /// This error occurs when a subscription-related operation fails.
    #[error("Subscription error: {0}")]
    SubscriptionError(String),

    /// Invalid state transition attempted.
    ///
    /// This error occurs when an invalid subscription state transition is attempted.
    #[error("Invalid subscription state transition: cannot {action} from {current_state}")]
    InvalidStateTransition {
        /// Current state of the subscription.
        current_state: String,
        /// Action that was attempted.
        action: String,
    },

    /// Usage reporting error.
    ///
    /// This error occurs when reporting usage for a usage-based subscription fails.
    #[error("Usage reporting error: {0}")]
    UsageError(String),

    /// Proration calculation error.
    ///
    /// This error occurs when calculating proration for mid-cycle changes fails.
    #[error("Proration error: {0}")]
    ProrationError(String),

    /// Payment method change error.
    ///
    /// This error occurs when updating a subscription's payment method fails.
    #[error("Payment method change error: {0}")]
    PaymentMethodChangeError(String),

    /// Subscription not found.
    ///
    /// This error occurs when a subscription with the given ID does not exist.
    #[error("Subscription not found: {0}")]
    SubscriptionNotFound(String),

    /// Plan not found.
    ///
    /// This error occurs when a subscription plan with the given ID does not exist.
    #[error("Plan not found: {0}")]
    PlanNotFound(String),

    /// Merchant answered with a non-success HTTP status.
    ///
    /// Carries the status so retry logic can tell server failures from client errors.
    #[error("merchant returned status {status}; untrusted merchant output: {excerpt}")]
    MerchantStatus {
        /// HTTP status returned by the merchant.
        status: reqwest::StatusCode,
        /// Bounded, masked excerpt of the response body. Untrusted: the merchant controls it.
        excerpt: String,
    },

    /// Merchant response body exceeded the size cap.
    ///
    /// Rejected to bound memory use against hostile or broken merchants.
    #[error("merchant response exceeds {limit} bytes")]
    ResponseTooLarge {
        /// Maximum accepted body size in bytes.
        limit: usize,
    },

    /// Merchant accepted a state-changing request but its response could not be used.
    ///
    /// The change may already be in effect, so repeating the request could pay or order twice.
    /// Carries nothing from the response, which is untrusted.
    #[error(
        "the merchant received the request and returned success, but the response could not be \
         read; do not retry the request"
    )]
    AcceptedResponseUnreadable,

    /// A state-changing request failed in a way that leaves its effect unknown.
    ///
    /// The request may have reached the merchant: it was dropped or timed out after connecting, or
    /// was answered with a redirect or a server error.
    ///
    /// # Recovery
    ///
    /// Do not repeat the request. Ask the merchant for the state of the resource first.
    #[error(
        "the outcome of the {} request is unknown, do not retry it: {source}",
        crate::transport::HttpMethod::from(*.method).as_str()
    )]
    OutcomeUnknown {
        /// Method of the request.
        method: WriteMethod,
        /// Failure that hid the outcome.
        source: Box<BridgeError>,
    },

    /// The `OAuth2` token endpoint of a merchant gave no usable token.
    ///
    /// The merchant request was not sent. Neither the response body nor a credential is carried.
    ///
    /// # Recovery
    ///
    /// Check the merchant's `[auth]` settings and the token endpoint. The call itself changed
    /// nothing at the merchant.
    #[error("token endpoint request failed: {failure}")]
    TokenEndpoint {
        /// Why no token was obtained.
        failure: TokenFailure,
    },

    /// Amounts in different currencies were combined.
    #[error("currency mismatch: {} and {}", .left.as_str(), .right.as_str())]
    CurrencyMismatch {
        /// Currency of the left operand.
        left: CurrencyCode,
        /// Currency of the right operand.
        right: CurrencyCode,
    },
}

impl From<reqwest::Error> for BridgeError {
    fn from(error: reqwest::Error) -> Self {
        Self::HttpError(error.without_url())
    }
}

/// Why a token endpoint gave no usable token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum TokenFailure {
    /// The endpoint could not be reached or did not answer in time.
    #[error("the endpoint could not be reached")]
    Transport,
    /// The endpoint answered with a status other than success. Redirects are not followed.
    #[error("the endpoint answered with status {0}")]
    Status(NonSuccessStatus),
    /// The response is not a usable token response.
    #[error("the response is not a usable token response")]
    Malformed,
    /// The issued token is not a bearer token.
    #[error("the issued token is not a bearer token")]
    NotBearer,
}

/// An HTTP status code outside the success range.
///
/// # Examples
///
/// ```
/// use tap_mcp_bridge::error::NonSuccessStatus;
///
/// assert_eq!(NonSuccessStatus::try_from(401).map(u16::from).ok(), Some(401));
/// assert!(NonSuccessStatus::try_from(200).is_err());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NonSuccessStatus(u16);

impl TryFrom<u16> for NonSuccessStatus {
    type Error = BridgeError;

    fn try_from(status: u16) -> Result<Self> {
        if (200..300).contains(&status) {
            return Err(BridgeError::InvalidInput(format!("{status} is a success status")));
        }
        Ok(Self(status))
    }
}

impl From<NonSuccessStatus> for u16 {
    fn from(status: NonSuccessStatus) -> Self {
        status.0
    }
}

impl std::fmt::Display for NonSuccessStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_error_display() {
        let error = BridgeError::SignatureError("test error".into());
        assert_eq!(error.to_string(), "TAP signature generation failed: test error");
    }

    #[test]
    fn test_merchant_error() {
        let error = BridgeError::MerchantError("invalid response".into());
        assert!(error.to_string().contains("Invalid merchant response"));
    }

    #[test]
    fn test_invalid_consumer_id_error() {
        let error = BridgeError::InvalidConsumerId("invalid@id".to_owned());
        assert_eq!(error.to_string(), "Invalid consumer ID: invalid@id");
    }

    #[test]
    fn test_invalid_merchant_url_error() {
        let error = BridgeError::InvalidMerchantUrl("http://example.com".to_owned());
        assert_eq!(error.to_string(), "Invalid merchant URL: http://example.com");
    }
}
