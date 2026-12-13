//! Bounded reading of merchant responses, which are untrusted input.

use reqwest::Response;

use crate::{
    error::{BridgeError, Result},
    security::audit::redact_sensitive,
};

/// Largest response body accepted from a merchant.
pub(crate) const MAX_RESPONSE_BODY_BYTES: usize = 4 * 1024 * 1024;
/// How much of an error response is read to build its excerpt.
const EXCERPT_SOURCE_BYTES: usize = 1024;
/// Longest excerpt carried by [`BridgeError::MerchantStatus`].
const MAX_EXCERPT_BYTES: usize = 512;

/// Whether an error response may be quoted in the error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExcerptPolicy {
    Include,
    /// The request carried merchant credentials, which the merchant may echo back.
    Withhold,
}

const WITHHELD_EXCERPT: &str = "excerpt withheld: request carried merchant credentials";

/// Returns the body of a successful response.
///
/// # Errors
///
/// Returns [`BridgeError::MerchantStatus`] for a non-success status,
/// [`BridgeError::ResponseTooLarge`] for a body over [`MAX_RESPONSE_BODY_BYTES`], or
/// [`BridgeError::HttpError`] if reading fails.
pub(crate) async fn read_response(
    mut response: Response,
    policy: ExcerptPolicy,
) -> Result<Vec<u8>> {
    let status = response.status();
    if !status.is_success() {
        let excerpt = match policy {
            ExcerptPolicy::Include => read_excerpt(response).await,
            ExcerptPolicy::Withhold => WITHHELD_EXCERPT.to_owned(),
        };
        return Err(BridgeError::MerchantStatus { status, excerpt });
    }

    let too_large = || BridgeError::ResponseTooLarge { limit: MAX_RESPONSE_BODY_BYTES };
    if response
        .content_length()
        .is_some_and(|length| length > MAX_RESPONSE_BODY_BYTES as u64)
    {
        return Err(too_large());
    }

    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if chunk.len() > MAX_RESPONSE_BODY_BYTES - body.len() {
            return Err(too_large());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

async fn read_excerpt(mut response: Response) -> String {
    let mut head = Vec::new();
    // A failed read only shortens the excerpt; the status is the error being reported.
    while head.len() < EXCERPT_SOURCE_BYTES
        && let Ok(Some(chunk)) = response.chunk().await
    {
        let wanted = chunk.len().min(EXCERPT_SOURCE_BYTES - head.len());
        head.extend(chunk.iter().take(wanted));
    }
    excerpt(&head)
}

fn excerpt(body: &[u8]) -> String {
    // Control characters go first, so that they cannot hide a card number from redaction.
    let line: String = String::from_utf8_lossy(body)
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let mut redacted = redact_sensitive(&line);
    redacted.truncate(redacted.floor_char_boundary(MAX_EXCERPT_BYTES));
    redacted
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_excerpt_redacts_card_number_split_by_control_characters() {
        assert_eq!(excerpt(b"card 4111\n1111\r1111\t1111"), "card XXXX-XXXX-XXXX-XXXX");
    }

    #[test]
    fn test_excerpt_is_bounded_on_a_char_boundary() {
        let text = excerpt("é".repeat(600).as_bytes());
        assert!(text.len() <= MAX_EXCERPT_BYTES);
        assert!(text.chars().all(|c| c == 'é'));
    }
}
