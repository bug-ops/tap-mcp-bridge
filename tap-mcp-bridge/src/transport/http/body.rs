//! Bounded reading of merchant responses, which are untrusted input.

use reqwest::Response;

use crate::{
    error::{BridgeError, Result},
    security::audit::redact_sensitive,
    transport::{HttpMethod, WriteMethod},
};

/// Largest response body accepted from a merchant.
pub(crate) const MAX_RESPONSE_BODY_BYTES: usize = 4 * 1024 * 1024;
/// How much of an error response is read to build its excerpt.
const EXCERPT_SOURCE_BYTES: usize = 1024;
/// Longest excerpt carried by [`BridgeError::MerchantStatus`].
const MAX_EXCERPT_BYTES: usize = 512;
const MASK: &str = "[masked]";

/// Whether an error response may be quoted in the error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExcerptPolicy<'a> {
    /// Quote it, masking these values that the request sent.
    Include(&'a [&'a str]),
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
/// [`BridgeError::HttpError`] if reading fails. When `method` is not GET, either failure after a
/// success status is [`BridgeError::AcceptedResponseUnreadable`] instead.
pub(crate) async fn read_response(
    response: Response,
    policy: ExcerptPolicy<'_>,
    method: HttpMethod,
) -> Result<Vec<u8>> {
    let status = response.status();
    if !status.is_success() {
        let excerpt = match policy {
            ExcerptPolicy::Include(sent) => read_excerpt(response, sent).await,
            ExcerptPolicy::Withhold => WITHHELD_EXCERPT.to_owned(),
        };
        return Err(BridgeError::MerchantStatus { status, excerpt });
    }

    read_bounded(response).await.map_err(|error| {
        if method == HttpMethod::Get {
            error
        } else {
            BridgeError::AcceptedResponseUnreadable
        }
    })
}

/// Reports a failed write whose effect on the merchant is unknown as
/// [`BridgeError::OutcomeUnknown`].
///
/// Apply it only to the result of sending the request to the merchant. A request that never left
/// (connect or build failure), one the merchant rejected, and a redirect that the client refused to
/// follow keep their errors, as does any failed read.
pub(crate) fn classify_failure(method: HttpMethod, error: BridgeError) -> BridgeError {
    let Ok(method) = WriteMethod::try_from(method) else {
        return error;
    };
    let unknown = match &error {
        BridgeError::HttpError(e) => !(e.is_connect() || e.is_builder() || e.is_redirect()),
        BridgeError::MerchantStatus { status, .. } => status.is_server_error(),
        _ => false,
    };
    if unknown {
        BridgeError::OutcomeUnknown { method, source: Box::new(error) }
    } else {
        error
    }
}

pub(crate) async fn read_bounded(mut response: Response) -> Result<Vec<u8>> {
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

async fn read_excerpt(mut response: Response, sent: &[&str]) -> String {
    let mut head = Vec::new();
    // A failed read only shortens the excerpt; the status is the error being reported.
    while head.len() < EXCERPT_SOURCE_BYTES
        && let Ok(Some(chunk)) = response.chunk().await
    {
        let wanted = chunk.len().min(EXCERPT_SOURCE_BYTES - head.len());
        head.extend(chunk.iter().take(wanted));
    }
    excerpt(&head, sent)
}

fn excerpt(body: &[u8], sent: &[&str]) -> String {
    // Control characters go first, so that they cannot hide a card number from redaction.
    let line = printable(&String::from_utf8_lossy(body)).replace("\\/", "/");
    // Cards go before sent values: masking a zip inside a card number would hide the rest of it.
    let mut text = redact_sensitive(&line);

    let mut values: Vec<String> = sent
        .iter()
        .map(|value| printable(value))
        .filter(|value| !value.is_empty())
        .collect();
    values.sort_by_key(|value| std::cmp::Reverse(value.len()));
    for value in &values {
        text = text.replace(value.as_str(), MASK);
    }
    if body.len() >= EXCERPT_SOURCE_BYTES {
        drop_cut_value(&mut text, &values);
    }

    let mut masked = mask_tokens(&text);
    masked.truncate(masked.floor_char_boundary(MAX_EXCERPT_BYTES));
    masked
}

fn printable(text: &str) -> String {
    // Line separators and bidi controls are not `is_control`, yet break or reorder a log line.
    text.chars()
        .map(|c| match c {
            '\u{61C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}' => ' ',
            c if c.is_control() => ' ',
            c => c,
        })
        .collect()
}

/// Removes the start of a sent value that the read limit cut in two.
fn drop_cut_value(text: &mut String, values: &[String]) {
    text.truncate(text.trim_end_matches(char::REPLACEMENT_CHARACTER).len());
    let cut = values
        .iter()
        .flat_map(|value| value.char_indices().skip(1).map(|(end, _)| value.split_at(end).0))
        .filter(|prefix| text.ends_with(prefix))
        .map(str::len)
        .max();
    if let Some(cut) = cut {
        text.truncate(text.len() - cut);
    }
}

/// Masks JWS and JWE compact tokens, including ones cut short: base64url of `{"` is `eyJ`.
fn mask_tokens(mut text: &str) -> String {
    let mut masked = String::with_capacity(text.len());
    while let Some(start) = text.find("eyJ") {
        let (before, token) = text.split_at(start);
        let end = token
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
            .unwrap_or(token.len());
        masked.push_str(before);
        masked.push_str(MASK);
        text = token.split_at(end).1;
    }
    masked.push_str(text);
    masked
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use reqwest::{Client, StatusCode};

    use super::*;

    fn status(status: StatusCode) -> BridgeError {
        BridgeError::MerchantStatus { status, excerpt: String::new() }
    }

    /// A request that the server received and then dropped.
    async fn dropped_request() -> BridgeError {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { drop(listener.accept().await) });
        Client::new().post(url).send().await.unwrap_err().into()
    }

    async fn refused_request() -> BridgeError {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);
        Client::new().post(url).send().await.unwrap_err().into()
    }

    #[tokio::test]
    async fn test_classify_failure_reports_unknown_writes() {
        for error in [dropped_request().await, status(StatusCode::BAD_GATEWAY)] {
            let classified = classify_failure(HttpMethod::Put, error);
            assert_matches!(classified, BridgeError::OutcomeUnknown {
                method: WriteMethod::Put,
                ..
            });
        }
    }

    #[tokio::test]
    async fn test_classify_failure_keeps_errors_of_writes_that_had_no_effect() {
        let unbuilt = Client::new().get("not a url").build().unwrap_err().into();
        for error in [refused_request().await, unbuilt] {
            let classified = classify_failure(HttpMethod::Post, error);
            assert_matches!(classified, BridgeError::HttpError(_));
        }
        let rejected = classify_failure(HttpMethod::Post, status(StatusCode::CONFLICT));
        assert_matches!(rejected, BridgeError::MerchantStatus { .. });
    }

    #[tokio::test]
    async fn test_classify_failure_leaves_reads_unchanged() {
        let dropped = classify_failure(HttpMethod::Get, dropped_request().await);
        assert_matches!(dropped, BridgeError::HttpError(_));
        let failed = classify_failure(HttpMethod::Get, status(StatusCode::BAD_GATEWAY));
        assert_matches!(failed, BridgeError::MerchantStatus { .. });
    }

    #[test]
    fn test_excerpt_redacts_card_number_split_by_control_characters() {
        assert_eq!(excerpt(b"card 4111\n1111\r1111\t1111", &[]), "card XXXX-XXXX-XXXX-XXXX");
    }

    #[test]
    fn test_excerpt_is_bounded_on_a_char_boundary() {
        let text = excerpt("é".repeat(600).as_bytes(), &[]);
        assert!(text.len() <= MAX_EXCERPT_BYTES);
        assert!(text.chars().all(|c| c == 'é'));
    }

    const SENT: [&str; 3] = ["203.0.113.77", "94103", "Mozilla/5.0 (X11; Linux x86_64)"];

    #[test]
    fn test_excerpt_masks_sent_values_and_tokens() {
        let body = br"ip=203.0.113.77 zip=94103 ua=Mozilla\/5.0 (X11; Linux x86_64) t=eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJ1In0.c2ln.";
        assert_eq!(excerpt(body, &SENT), "ip=[masked] zip=[masked] ua=[masked] t=[masked]");
    }

    #[test]
    fn test_excerpt_masks_before_truncation() {
        let body = format!("{}203.0.113.77", "x".repeat(MAX_EXCERPT_BYTES - 6));
        assert!(!excerpt(body.as_bytes(), &SENT).contains("203."));
    }

    #[test]
    fn test_excerpt_drops_a_value_cut_by_the_read_limit() {
        // Masked tokens shrink the text, which would otherwise pull the cut value into view.
        let token = format!("eyJ{} ", "a".repeat(EXCERPT_SOURCE_BYTES - 12));
        let body = format!("{token}203.0.11");
        assert_eq!(body.len(), EXCERPT_SOURCE_BYTES);
        assert_eq!(excerpt(body.as_bytes(), &SENT), "[masked] ");
    }

    #[test]
    fn test_excerpt_redacts_a_card_number_that_contains_the_zip() {
        assert_eq!(excerpt(b"4111941031111111", &SENT), "XXXX-XXXX-XXXX-XXXX");
    }

    #[test]
    fn test_excerpt_replaces_line_separators_and_bidi_controls() {
        let body = "a\u{2028}b\u{2029}c\u{202E}d\u{2066}e\u{200F}f\u{61C}g";
        assert_eq!(excerpt(body.as_bytes(), &[]), "a b c d e f g");
    }

    #[tokio::test]
    async fn test_excerpt_source_is_cut_inside_a_later_chunk() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let _read = socket.read(&mut [0; 4096]).await.unwrap();
            // The limit falls inside the second chunk, after 1000 bytes are already buffered.
            let first = format!("eyJ{}", "a".repeat(997));
            let second = format!("{} MARKER", "a".repeat(200));
            let response = format!(
                "HTTP/1.1 400 X\r\nTransfer-Encoding: chunked\r\nConnection: \
                 close\r\n\r\n{:x}\r\n{first}\r\n{:x}\r\n{second}\r\n0\r\n\r\n",
                first.len(),
                second.len()
            );
            socket.write_all(response.as_bytes()).await.unwrap();
        });
        let response = Client::new().get(url).send().await.unwrap();

        let text = read_excerpt(response, &[]).await;

        assert_eq!(text, MASK);
    }
}
