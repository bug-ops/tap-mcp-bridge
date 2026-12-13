//! Audit logging for security-relevant events.
//!
//! Provides structured audit logging with sensitive data redaction
//! and unique correlation IDs for tracking requests across operations.

use std::{
    ops::Range,
    time::{Duration, SystemTime},
};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Types of auditable events.
///
/// Each variant represents a security-relevant operation that should be
/// tracked for compliance and incident response purposes.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AuditEventType {
    /// Signature was generated for a TAP request.
    SignatureGenerated,
    /// Checkout operation was attempted.
    CheckoutAttempted,
    /// Checkout operation succeeded.
    CheckoutSucceeded,
    /// Checkout operation failed.
    CheckoutFailed,
    /// Browse operation was attempted.
    BrowseAttempted,
    /// Browse operation succeeded.
    BrowseSucceeded,
    /// Authentication failed (invalid signature, expired token, etc).
    AuthenticationFailed,
    /// Rate limit exceeded for an agent.
    RateLimitExceeded,
    /// Circuit breaker state changed.
    CircuitBreakerStateChanged,
}

/// Details for audit log entry.
///
/// Contains contextual information about the audited event.
/// Sensitive fields are marked with `skip_serializing_if` to avoid
/// logging when not applicable.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AuditDetails {
    /// Merchant URL (may be redacted if sensitive).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub merchant_url: Option<String>,
    /// Consumer ID (may be partially redacted).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub consumer_id: Option<String>,
    /// Request nonce for replay attack prevention.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    /// Error message (sensitive data automatically redacted).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Duration of the operation in milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
}

/// Audit log entry.
///
/// Represents a single auditable event with timestamp, type,
/// agent identity, and contextual details.
///
/// # Examples
///
/// ```
/// use tap_mcp_bridge::security::audit::{AuditEvent, AuditEventType};
/// use uuid::Uuid;
///
/// let event = AuditEvent::new(AuditEventType::SignatureGenerated, "agent-123", Uuid::new_v4())
///     .with_merchant_url("https://merchant.example.com")
///     .with_nonce("550e8400-e29b-41d4-a716-446655440000");
///
/// // Log the event
/// tap_mcp_bridge::security::audit::audit_log(&event);
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    /// Event timestamp (when the event occurred).
    pub timestamp: SystemTime,
    /// Event type (what happened).
    pub event_type: AuditEventType,
    /// Agent ID (who performed the action).
    pub agent_id: String,
    /// Request correlation ID (for tracking across operations).
    pub request_id: Uuid,
    /// Event details (contextual information).
    pub details: AuditDetails,
}

impl AuditEvent {
    /// Creates a new audit event.
    ///
    /// # Examples
    ///
    /// ```
    /// use tap_mcp_bridge::security::audit::{AuditEvent, AuditEventType};
    /// use uuid::Uuid;
    ///
    /// let event = AuditEvent::new(AuditEventType::CheckoutAttempted, "agent-456", Uuid::new_v4());
    /// ```
    #[must_use]
    #[expect(
        clippy::impl_trait_in_params,
        reason = "impl Into<String> is idiomatic for builder methods"
    )]
    pub fn new(event_type: AuditEventType, agent_id: impl Into<String>, request_id: Uuid) -> Self {
        Self {
            timestamp: SystemTime::now(),
            event_type,
            agent_id: agent_id.into(),
            request_id,
            details: AuditDetails::default(),
        }
    }

    /// Adds merchant URL to details.
    ///
    /// # Examples
    ///
    /// ```
    /// use tap_mcp_bridge::security::audit::{AuditEvent, AuditEventType};
    /// use uuid::Uuid;
    ///
    /// let event = AuditEvent::new(AuditEventType::CheckoutAttempted, "agent-789", Uuid::new_v4())
    ///     .with_merchant_url("https://merchant.example.com/checkout");
    /// ```
    #[must_use]
    #[expect(
        clippy::impl_trait_in_params,
        reason = "impl Into<String> is idiomatic for builder methods"
    )]
    pub fn with_merchant_url(mut self, url: impl Into<String>) -> Self {
        self.details.merchant_url = Some(url.into());
        self
    }

    /// Adds consumer ID to details.
    ///
    /// Consumer IDs should be partially redacted before logging
    /// to protect user privacy. Use `redact_consumer_id` helper.
    ///
    /// # Examples
    ///
    /// ```
    /// use tap_mcp_bridge::security::audit::{AuditEvent, AuditEventType, redact_consumer_id};
    /// use uuid::Uuid;
    ///
    /// let consumer_id = "user-1234567890";
    /// let event = AuditEvent::new(AuditEventType::CheckoutAttempted, "agent-123", Uuid::new_v4())
    ///     .with_consumer_id(redact_consumer_id(consumer_id));
    /// ```
    #[must_use]
    #[expect(
        clippy::impl_trait_in_params,
        reason = "impl Into<String> is idiomatic for builder methods"
    )]
    pub fn with_consumer_id(mut self, id: impl Into<String>) -> Self {
        self.details.consumer_id = Some(id.into());
        self
    }

    /// Adds nonce to details.
    ///
    /// # Examples
    ///
    /// ```
    /// use tap_mcp_bridge::security::audit::{AuditEvent, AuditEventType};
    /// use uuid::Uuid;
    ///
    /// let event = AuditEvent::new(AuditEventType::SignatureGenerated, "agent-456", Uuid::new_v4())
    ///     .with_nonce("550e8400-e29b-41d4-a716-446655440000");
    /// ```
    #[must_use]
    #[expect(
        clippy::impl_trait_in_params,
        reason = "impl Into<String> is idiomatic for builder methods"
    )]
    pub fn with_nonce(mut self, nonce: impl Into<String>) -> Self {
        self.details.nonce = Some(nonce.into());
        self
    }

    /// Adds error message to details.
    ///
    /// Automatically redacts sensitive data from the error message.
    ///
    /// # Examples
    ///
    /// ```
    /// use tap_mcp_bridge::security::audit::{AuditEvent, AuditEventType};
    /// use uuid::Uuid;
    ///
    /// let event = AuditEvent::new(AuditEventType::CheckoutFailed, "agent-789", Uuid::new_v4())
    ///     .with_error("Network timeout after 30s");
    /// ```
    #[must_use]
    #[expect(
        clippy::impl_trait_in_params,
        reason = "impl Into<String> is idiomatic for builder methods"
    )]
    pub fn with_error(mut self, error: impl Into<String>) -> Self {
        let error_msg = error.into();
        self.details.error = Some(redact_sensitive(&error_msg));
        self
    }

    /// Adds duration to details.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    ///
    /// use tap_mcp_bridge::security::audit::{AuditEvent, AuditEventType};
    /// use uuid::Uuid;
    ///
    /// let event = AuditEvent::new(AuditEventType::CheckoutSucceeded, "agent-123", Uuid::new_v4())
    ///     .with_duration(Duration::from_millis(1250));
    /// ```
    #[must_use]
    #[expect(
        clippy::cast_possible_truncation,
        reason = "duration in ms fits u64 for practical values"
    )]
    pub fn with_duration(mut self, duration: Duration) -> Self {
        self.details.duration_ms = Some(duration.as_millis() as u64);
        self
    }
}

/// Returns a client-supplied URL as it may be written to a log: scheme, host, port and path.
///
/// Userinfo and query are dropped, so that they never reach a log. A value that is not a URL with
/// a host is replaced whole, and so is one with an `@` that does not clearly end its userinfo: an
/// unencoded `/`, `\`, `?` or `#` in a password ends the authority early, which leaves parts of
/// the userinfo in the host and path. Record the result as a `str` field: formatters then escape it
/// in text output and store it unquoted in JSON.
///
/// # Examples
///
/// ```
/// use tap_mcp_bridge::security::log_url;
///
/// assert_eq!(
///     log_url("https://user:secret@shop.example/api?token=t"),
///     "https://shop.example/api"
/// );
/// assert_eq!(log_url("user:secret@shop"), "<unparsable URL>");
/// ```
#[must_use]
pub fn log_url(input: &str) -> String {
    let shown = url::Url::parse(input).ok().and_then(|url| {
        // Without a host, userinfo is read as part of the path.
        let host = url.host_str()?;
        let has_userinfo = !url.username().is_empty() || url.password().is_some();
        let stray_at = [Some(url.path()), url.query(), url.fragment()]
            .into_iter()
            .flatten()
            .any(|part| part.contains('@'));
        if input.contains('@') && (!has_userinfo || stray_at) {
            return None;
        }
        let port = url.port().map(|port| format!(":{port}")).unwrap_or_default();
        Some(format!("{}://{host}{port}{}", url.scheme(), url.path()))
    });
    shown.unwrap_or_else(|| "<unparsable URL>".to_owned())
}

/// Logs audit event to tracing with target "audit".
///
/// Audit logs use a special target for easy filtering and routing
/// to separate log files or SIEM systems.
///
/// # Examples
///
/// ```
/// use tap_mcp_bridge::security::audit::{AuditEvent, AuditEventType, audit_log};
/// use uuid::Uuid;
///
/// let event = AuditEvent::new(AuditEventType::SignatureGenerated, "agent-123", Uuid::new_v4())
///     .with_merchant_url("https://merchant.example.com")
///     .with_nonce("550e8400-e29b-41d4-a716-446655440000");
///
/// audit_log(&event);
/// ```
pub fn audit_log(event: &AuditEvent) {
    tracing::info!(
        target: "audit",
        timestamp = ?event.timestamp,
        event_type = ?event.event_type,
        agent_id = %event.agent_id,
        request_id = %event.request_id,
        details = ?event.details,
        "AUDIT"
    );
}

/// Redacts sensitive data from error messages.
///
/// Removes potential credit card numbers, CVV codes, and other
/// sensitive payment information from error messages before logging.
///
/// # Pattern Matching
///
/// - Credit card numbers (4 groups of 4 digits): `1234-5678-9012-3456` → `XXXX-XXXX-XXXX-XXXX`
/// - CVV codes (3-4 digits after CVV keyword): `CVV: 123` → `CVV: XXX`
/// - SSNs (3-2-4 digit pattern): `123-45-6789` → `XXX-XX-XXXX`
///
/// # Examples
///
/// ```
/// use tap_mcp_bridge::security::audit::redact_sensitive;
///
/// let msg = "Payment failed for card 1234-5678-9012-3456";
/// let redacted = redact_sensitive(msg);
/// assert!(redacted.contains("XXXX-XXXX-XXXX-XXXX"));
/// assert!(!redacted.contains("1234-5678-9012-3456"));
/// ```
#[must_use]
pub fn redact_sensitive(input: &str) -> String {
    let cards = mask_shapes(input, &CARD_SHAPES);
    let ssns = mask_shapes(&cards, &SSN_SHAPES);
    mask_cvv(&ssns)
}

/// Digit layouts to mask: `#` is an ASCII digit, `_` is `-` or a space.
const CARD_SHAPES: [(&str, &str); 2] = [
    ("####_####_####_####", "XXXX-XXXX-XXXX-XXXX"),
    ("################", "XXXX-XXXX-XXXX-XXXX"),
];
const SSN_SHAPES: [(&str, &str); 1] = [("###-##-####", "XXX-XX-XXXX")];
const CVV_KEYWORDS: [&str; 8] = ["cvv:", "cvc:", "cvv2:", "cid:", "cvv=", "cvc=", "cvv ", "cvc "];

fn matches_shape(bytes: &[u8], shape: &str) -> bool {
    bytes.len() >= shape.len()
        && shape.bytes().zip(bytes).all(|(expected, &byte)| match expected {
            b'#' => byte.is_ascii_digit(),
            b'_' => byte == b'-' || byte == b' ',
            literal => byte == literal,
        })
}

fn mask_shapes(input: &str, shapes: &[(&str, &'static str)]) -> String {
    mask_spans(input, |start| {
        let rest = input.as_bytes().get(start..)?;
        let (shape, mask) = shapes.iter().find(|(shape, _)| matches_shape(rest, shape))?;
        Some((start..start + shape.len(), *mask))
    })
}

fn mask_cvv(input: &str) -> String {
    mask_spans(input, |start| {
        let rest = input.as_bytes().get(start..)?;
        let keyword = CVV_KEYWORDS.iter().find(|keyword| {
            rest.get(..keyword.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(keyword.as_bytes()))
        })?;
        let value = input.get(start + keyword.len()..)?.trim_start();
        let digits = value.bytes().take_while(u8::is_ascii_digit).count();
        let digits_start = input.len() - value.len();
        (3..=4).contains(&digits).then(|| (digits_start..digits_start + digits, "XXX"))
    })
}

/// Replaces every span reported by `span_at` for a match beginning at a byte offset.
///
/// Spans must start and end next to ASCII bytes, which keeps them on char boundaries.
#[expect(
    clippy::string_slice,
    reason = "span bounds are adjacent to ASCII matches, hence char boundaries"
)]
fn mask_spans(
    input: &str,
    span_at: impl Fn(usize) -> Option<(Range<usize>, &'static str)>,
) -> String {
    let mut result = String::with_capacity(input.len());
    let mut copied = 0;
    let mut start = 0;
    while start < input.len() {
        if let Some((span, mask)) = span_at(start) {
            result.push_str(&input[copied..span.start]);
            result.push_str(mask);
            copied = span.end;
            start = span.end;
        } else {
            start += 1;
        }
    }
    result.push_str(&input[copied..]);
    result
}

/// Redacts consumer ID to show only last 4 characters.
///
/// Provides enough information for correlation while protecting
/// user privacy. A prefix up to the first `-` (such as `user-`) stays visible
/// only if at least one character remains to be masked between it and the last
/// four. IDs of four characters or fewer are returned unchanged.
///
/// # Examples
///
/// ```
/// use tap_mcp_bridge::security::audit::redact_consumer_id;
///
/// assert_eq!(redact_consumer_id("user-1234567890"), "user-******7890");
/// assert_eq!(redact_consumer_id("abc-1234"), "****1234");
/// assert_eq!(redact_consumer_id("abc"), "abc");
/// assert_eq!(redact_consumer_id(""), "");
/// ```
#[must_use]
pub fn redact_consumer_id(consumer_id: &str) -> String {
    let Some((tail_start, _)) = consumer_id.char_indices().nth_back(3) else {
        return consumer_id.to_owned();
    };
    let (head, tail) = consumer_id.split_at(tail_start);
    let mask = |hidden: &str| "*".repeat(hidden.chars().count());

    match head.split_once('-') {
        Some((prefix, middle)) if !middle.is_empty() => {
            format!("{prefix}-{}{tail}", mask(middle))
        }
        _ => format!("{}{tail}", mask(head)),
    }
}

/// Convenience macro for audit logging.
///
/// Simplifies creating and logging audit events in a single expression.
///
/// # Examples
///
/// ```
/// use tap_mcp_bridge::{audit, security::audit::AuditEventType};
/// use uuid::Uuid;
///
/// // Simple event without details
/// audit!(AuditEventType::SignatureGenerated, "agent-123", Uuid::new_v4());
///
/// // Event with details
/// audit!(
///     AuditEventType::CheckoutAttempted,
///     "agent-456",
///     Uuid::new_v4(),
///     with_merchant_url("https://merchant.example.com"),
///     with_consumer_id("user-123")
/// );
/// ```
#[macro_export]
macro_rules! audit {
    ($event_type:expr, $agent_id:expr, $request_id:expr) => {
        $crate::security::audit::audit_log(
            &$crate::security::audit::AuditEvent::new($event_type, $agent_id, $request_id)
        )
    };
    ($event_type:expr, $agent_id:expr, $request_id:expr, $($method:ident($arg:expr)),+ $(,)?) => {
        $crate::security::audit::audit_log(
            &$crate::security::audit::AuditEvent::new($event_type, $agent_id, $request_id)
                $(.$method($arg))+
        )
    };
}

#[cfg(test)]
#[expect(
    clippy::str_to_string,
    reason = "test code uses this pattern for readability"
)]
mod tests {
    use super::*;

    #[test]
    fn test_redact_credit_card() {
        let inputs = [
            ("Card: 1234-5678-9012-3456", "Card: XXXX-XXXX-XXXX-XXXX"),
            ("Card: 1234 5678 9012 3456", "Card: XXXX-XXXX-XXXX-XXXX"),
            ("Card: 1234567890123456", "Card: XXXX-XXXX-XXXX-XXXX"),
        ];

        for (input, expected) in &inputs {
            let result = redact_sensitive(input);
            assert_eq!(&result, expected, "Failed to redact: {input}");
        }
    }

    #[test]
    fn test_redact_cvv() {
        let inputs = [("CVV: 123", "CVV: XXX"), ("cvv: 1234", "cvv: XXX"), ("CVC=456", "CVC: XXX")];

        for (input, _expected) in &inputs {
            let result = redact_sensitive(input);
            assert!(!result.contains("123"), "CVV not redacted in: {result}");
            assert!(!result.contains("1234"), "CVV not redacted in: {result}");
            assert!(!result.contains("456"), "CVV not redacted in: {result}");
        }
    }

    #[test]
    fn test_redact_ssn() {
        let input = "SSN: 123-45-6789";
        let result = redact_sensitive(input);
        assert!(result.contains("XXX-XX-XXXX"), "SSN not redacted");
        assert!(!result.contains("123-45-6789"), "Original SSN still present");
    }

    #[test]
    fn test_redact_consumer_id() {
        assert_eq!(redact_consumer_id("user-1234567890"), "user-******7890");
        assert_eq!(redact_consumer_id("1234567890"), "******7890");
        assert_eq!(redact_consumer_id("abc"), "abc");
        assert_eq!(redact_consumer_id(""), "");
        assert_eq!(redact_consumer_id("a"), "a");
    }

    #[test]
    fn test_audit_event_builder() {
        let request_id = Uuid::new_v4();
        let event = AuditEvent::new(AuditEventType::CheckoutSucceeded, "test-agent", request_id)
            .with_merchant_url("https://example.com")
            .with_consumer_id("user-123")
            .with_nonce("test-nonce")
            .with_duration(Duration::from_millis(1500));

        assert_eq!(event.agent_id, "test-agent");
        assert_eq!(event.request_id, request_id);
        assert_eq!(event.details.merchant_url, Some("https://example.com".to_string()));
        assert_eq!(event.details.consumer_id, Some("user-123".to_string()));
        assert_eq!(event.details.nonce, Some("test-nonce".to_string()));
        assert_eq!(event.details.duration_ms, Some(1500));
    }

    #[test]
    fn test_audit_event_with_error() {
        let request_id = Uuid::new_v4();
        let event = AuditEvent::new(AuditEventType::CheckoutFailed, "test-agent", request_id)
            .with_error("Payment failed for card 1234-5678-9012-3456");

        let error = event.details.error.expect("Error should be set");
        assert!(!error.contains("1234-5678-9012-3456"), "Card number should be redacted");
        assert!(error.contains("XXXX-XXXX-XXXX-XXXX"), "Redacted placeholder should be present");
    }

    #[test]
    fn test_audit_event_serialization() {
        let request_id = Uuid::new_v4();
        let event = AuditEvent::new(AuditEventType::SignatureGenerated, "agent-123", request_id)
            .with_merchant_url("https://merchant.example.com")
            .with_nonce("test-nonce");

        let json = serde_json::to_string(&event).expect("Should serialize");
        assert!(json.contains("signature_generated"));
        assert!(json.contains("agent-123"));
        assert!(json.contains("merchant.example.com"));
    }

    #[test]
    fn test_redact_multiple_credit_cards() {
        let input = "Cards: 1234-5678-9012-3456 and 9876-5432-1098-7654";
        let result = redact_sensitive(input);

        assert!(result.contains("XXXX-XXXX-XXXX-XXXX"));
        assert!(!result.contains("1234-5678-9012-3456"));
        assert!(!result.contains("9876-5432-1098-7654"));
    }

    #[test]
    fn test_redact_cvv_no_space() {
        let inputs = [("cvv:123", "cvv: XXX"), ("CVV:456", "CVV: XXX"), ("cvc=789", "cvc: XXX")];

        for (input, _expected) in &inputs {
            let result = redact_sensitive(input);
            assert!(!result.contains("123"), "CVV not redacted in: {result}");
            assert!(!result.contains("456"), "CVV not redacted in: {result}");
            assert!(!result.contains("789"), "CVV not redacted in: {result}");
        }
    }

    #[test]
    fn test_redact_sensitive_preserves_safe_data() {
        let input = "Order ID: 12345, Amount: $67.89, Date: 2024-01-15";
        let result = redact_sensitive(input);

        // Safe data should be unchanged
        assert!(result.contains("Order ID: 12345"));
        assert!(result.contains("Amount: $67.89"));
        assert!(result.contains("Date: 2024-01-15"));
    }

    #[test]
    fn test_redact_credit_card_without_separators() {
        let input = "Card number: 1234567890123456";
        let result = redact_sensitive(input);

        assert!(result.contains("XXXX-XXXX-XXXX-XXXX"));
        assert!(!result.contains("1234567890123456"));
    }

    #[test]
    fn test_redact_credit_card_with_spaces() {
        let input = "Card: 1234 5678 9012 3456";
        let result = redact_sensitive(input);

        assert!(result.contains("XXXX-XXXX-XXXX-XXXX"));
        assert!(!result.contains("1234 5678 9012 3456"));
    }

    #[test]
    fn test_redact_consumer_id_edge_cases() {
        // Very short IDs (length <=4, returned unchanged)
        assert_eq!(redact_consumer_id(""), "");
        assert_eq!(redact_consumer_id("a"), "a");
        assert_eq!(redact_consumer_id("ab"), "ab");
        assert_eq!(redact_consumer_id("abc"), "abc");
        assert_eq!(redact_consumer_id("abcd"), "abcd");

        // ID longer than 4 characters (no dash)
        // For "abcde" (5 chars): show last 4, redact 1 => "*bcde"
        assert_eq!(redact_consumer_id("abcde"), "*bcde");

        // Longer ID with no dash
        // For "1234567890" (10 chars): show last 4, redact 6 => "******7890"
        assert_eq!(redact_consumer_id("1234567890"), "******7890");

        // ID with dash - keeps prefix
        // For "user-1234567890": keeps "user-", redacts middle, shows last 4
        assert_eq!(redact_consumer_id("user-1234567890"), "user-******7890");

        // ID with multiple dashes - only keeps first prefix
        // For "user-org-12345" (14 chars): keeps "user-" (5 chars), redacts 5 chars, shows last 4
        assert_eq!(redact_consumer_id("user-org-12345"), "user-*****2345");
    }

    #[test]
    fn test_redact_sensitive_non_ascii_text_is_preserved() {
        assert_eq!(redact_sensitive("é1234567890123456"), "éXXXX-XXXX-XXXX-XXXX");
        assert_eq!(redact_sensitive("né 123-45-6789 é"), "né XXX-XX-XXXX é");
        assert_eq!(redact_sensitive("clé CVV:\u{a0}123 é"), "clé CVV:\u{a0}XXX é");
    }

    #[test]
    fn test_redact_sensitive_card_wins_over_overlapping_ssn() {
        let result = redact_sensitive("123-45-1234567890123456");
        assert_eq!(result, "123-45-XXXX-XXXX-XXXX-XXXX");
    }

    #[test]
    fn test_redact_consumer_id_dash_near_end_and_non_ascii() {
        assert_eq!(redact_consumer_id("abc-1234"), "****1234");
        assert_eq!(redact_consumer_id("abcdefgh-x"), "******gh-x");
        assert_eq!(redact_consumer_id("éabc"), "éabc");
        assert_eq!(redact_consumer_id("é-abcdé"), "é-*bcdé");
    }

    #[test]
    fn test_redact_sensitive_empty_string() {
        let result = redact_sensitive("");
        assert_eq!(result, "");
    }

    #[test]
    fn test_redact_sensitive_with_multiple_patterns() {
        let input = "Payment failed: card 1234-5678-9012-3456, CVV: 123, SSN: 987-65-4321";
        let result = redact_sensitive(input);

        // All sensitive data should be redacted
        assert!(result.contains("XXXX-XXXX-XXXX-XXXX"));
        assert!(result.contains("XXX-XX-XXXX"));
        assert!(!result.contains("1234-5678-9012-3456"));
        assert!(!result.contains("123"));
        assert!(!result.contains("987-65-4321"));
    }

    #[test]
    fn test_audit_event_with_very_long_error() {
        let request_id = Uuid::new_v4();
        let long_error = format!(
            "Error: Transaction failed with card {} and CVV {} due to {}",
            "1234-5678-9012-3456", "456", "network timeout after 30 seconds"
        );

        let event = AuditEvent::new(AuditEventType::CheckoutFailed, "agent-test", request_id)
            .with_error(&long_error);

        let error = event.details.error.expect("Error should be set");
        assert!(error.contains("XXXX-XXXX-XXXX-XXXX"), "Card should be redacted");
        assert!(!error.contains("1234-5678-9012-3456"), "Original card should be gone");
        assert!(error.contains("network timeout"), "Safe parts should remain");
    }

    #[test]
    fn test_log_url_withholds_userinfo_that_ends_the_authority_early() {
        for url in [
            "https://user:/secret@shop.example",
            r"https://user:\secret@shop.example",
            "https://user:?secret@shop.example",
            "https://user:#secret@shop.example",
            "https://user:12/secret@shop.example",
            "https://user:p@secret/more@shop.example",
            "https://user:p@secret?more@shop.example",
        ] {
            assert_eq!(log_url(url), "<unparsable URL>", "{url}");
        }
    }

    #[test]
    fn test_log_url_keeps_scheme_host_port_and_path_only() {
        let cases = [
            ("https://u:p@m.example:8443/a?q=1#f", "https://m.example:8443/a"),
            ("https://m.example/a\nb", "https://m.example/ab"),
            ("u:p@m.example", "<unparsable URL>"),
            ("https://u:p@x\n2026 INFO forged", "<unparsable URL>"),
        ];
        for (url, shown) in cases {
            assert_eq!(log_url(url), shown, "{url}");
        }
    }
}
