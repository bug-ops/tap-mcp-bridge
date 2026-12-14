//! Bounded reading of merchant responses, which are untrusted input.

use std::borrow::Cow;

use reqwest::Response;
use serde_json::Value;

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
/// Shortest sent value that is masked in an error excerpt.
const MIN_MASKED_CHARS: usize = 4;
/// How many times JSON escapes are decoded, for a body echoed as a string inside another one. The
/// bound keeps a crafted value from being decoded once per byte.
const ESCAPE_DECODING_PASSES: usize = 4;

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
/// Apply it only to the result of sending the request to the merchant. A redirect status does not
/// prove that the write was refused (`303` usually follows a processed `POST`), so it is unknown
/// like a server error. A request that never left (connect or build failure) and one the merchant
/// rejected keep their errors, as does any failed read.
pub(crate) fn classify_failure(method: HttpMethod, error: BridgeError) -> BridgeError {
    let Ok(method) = WriteMethod::try_from(method) else {
        return error;
    };
    let unknown = match &error {
        BridgeError::HttpError(e) => !(e.is_connect() || e.is_builder() || e.is_redirect()),
        BridgeError::MerchantStatus { status, .. } => {
            status.is_server_error() || status.is_redirection()
        }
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

/// Adds the string and number values of `body` that are long enough to identify someone. Shorter
/// ones, such as country and currency codes, stay readable in the excerpt.
pub(crate) fn collect_maskable_strings<'a>(body: &'a Value, strings: &mut Vec<Cow<'a, str>>) {
    let text = match body {
        Value::String(text) => Cow::Borrowed(text.as_str()),
        Value::Number(number) => Cow::Owned(number.to_string()),
        Value::Array(items) => {
            for item in items {
                collect_maskable_strings(item, strings);
            }
            return;
        }
        Value::Object(fields) => {
            for field in fields.values() {
                collect_maskable_strings(field, strings);
            }
            return;
        }
        Value::Null | Value::Bool(_) => return,
    };
    if text.chars().nth(MIN_MASKED_CHARS - 1).is_some() {
        strings.push(text);
    }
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
    let cut = body.len() >= EXCERPT_SOURCE_BYTES;
    // Escapes and control characters go first, so that they cannot hide a value from masking.
    let line = printable(&unescape_json(&String::from_utf8_lossy(body), cut));
    // Cards go before sent values: masking a zip inside a card number would hide the rest of it.
    let mut text = redact_sensitive(&line);

    let mut values: Vec<String> = sent
        .iter()
        // The same decoding as for the body, so that both spell a value alike. A trailing
        // backslash would join the quote that follows the value in an echo.
        .map(|value| printable(unescape_json(value, false).trim_end_matches('\\')))
        .filter(|value| !value.is_empty())
        .collect();
    values.sort_unstable();
    values.dedup();
    // A value that the read limit cut in two is left out of the excerpt altogether.
    let end = if cut {
        start_of_cut_value(&text, &values)
    } else {
        text.len()
    };
    text = mask_values(&text, &values, end);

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

/// Decodes JSON string escapes, so that a sent value is found however the merchant spelled it.
///
/// With `cut`, an escape that the read limit left incomplete at the end is dropped, as it would
/// hide the start of a value before it.
fn unescape_json(text: &str, cut: bool) -> String {
    let mut decoded = text.to_owned();
    for _ in 0..ESCAPE_DECODING_PASSES {
        let next = unescape_once(&decoded, cut);
        if next == decoded {
            break;
        }
        decoded = next;
    }
    decoded
}

fn unescape_once(text: &str, cut: bool) -> String {
    let mut decoded = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((before, escape)) = rest.split_once('\\') {
        decoded.push_str(before);
        match read_escape(escape) {
            Escape::Decoded(c, tail) => {
                decoded.push(c);
                rest = tail;
            }
            Escape::Incomplete if cut => return decoded,
            Escape::Incomplete | Escape::Literal => {
                decoded.push('\\');
                rest = escape;
            }
        }
    }
    decoded.push_str(rest);
    decoded
}

/// What follows a backslash.
enum Escape<'a> {
    /// A JSON escape, with the text after it.
    Decoded(char, &'a str),
    /// The text ends inside an escape.
    Incomplete,
    /// Not a JSON escape.
    Literal,
}

fn read_escape(text: &str) -> Escape<'_> {
    let mut chars = text.chars();
    match chars.next() {
        None => Escape::Incomplete,
        Some(c @ ('"' | '\\' | '/')) => Escape::Decoded(c, chars.as_str()),
        Some('b' | 'f' | 'n' | 'r' | 't') => Escape::Decoded(' ', chars.as_str()),
        Some('u') => read_unicode_escape(chars.as_str()),
        Some(_) => Escape::Literal,
    }
}

/// Reads the digits of a `\u` escape, and the second escape of a surrogate pair.
fn read_unicode_escape(text: &str) -> Escape<'_> {
    let (first, tail) = match read_code_unit(text) {
        Ok(unit) => unit,
        Err(escape) => return escape,
    };
    if let Some(c) = char::from_u32(first.into()) {
        return Escape::Decoded(c, tail);
    }
    let Some(second) = tail.strip_prefix("\\u") else {
        return if "\\u".starts_with(tail) {
            Escape::Incomplete
        } else {
            Escape::Literal
        };
    };
    match read_code_unit(second) {
        Ok((second, tail)) => match char::decode_utf16([first, second]).next() {
            Some(Ok(c)) => Escape::Decoded(c, tail),
            _ => Escape::Literal,
        },
        Err(escape) => escape,
    }
}

fn read_code_unit(text: &str) -> std::result::Result<(u16, &str), Escape<'_>> {
    let is_hex = |digits: &str| digits.bytes().all(|b| b.is_ascii_hexdigit());
    match text.split_at_checked(4) {
        Some((digits, tail)) if is_hex(digits) => u16::from_str_radix(digits, 16)
            .map(|unit| (unit, tail))
            .map_err(|_| Escape::Literal),
        None if text.len() < 4 && is_hex(text) => Err(Escape::Incomplete),
        _ => Err(Escape::Literal),
    }
}

/// Copies `text` up to `end`, writing one [`MASK`] for every run of overlapping occurrences of
/// `values`.
///
/// Every occurrence is found in the unmasked text, so a value cannot match inside a mask and the
/// result grows at most by the length of a mask per byte of `text`.
fn mask_values(text: &str, values: &[String], end: usize) -> String {
    // For each byte offset, where the longest occurrence starting there ends.
    let mut reach = vec![0; text.len()];
    for value in values {
        let step = value.chars().next().map_or(1, char::len_utf8);
        let mut from = 0;
        while let Some(found) = text.get(from..).and_then(|rest| rest.find(value.as_str())) {
            let start = from + found;
            if let Some(reached) = reach.get_mut(start) {
                *reached = (start + value.len()).max(*reached);
            }
            from = start + step;
        }
    }

    let mut masked = String::with_capacity(text.len());
    let mut copied = 0;
    for (start, &reached) in reach.iter().enumerate().take(end) {
        if reached == 0 {
            continue;
        }
        if start >= copied {
            masked.push_str(text.get(copied..start).unwrap_or_default());
            masked.push_str(MASK);
        }
        copied = copied.max(reached);
    }
    masked.push_str(text.get(copied..end).unwrap_or_default());
    masked
}

/// Where the start of a sent value that the read limit cut in two begins, or the end of `text`
/// without the character the limit cut.
fn start_of_cut_value(text: &str, values: &[String]) -> usize {
    let text = text.trim_end_matches(char::REPLACEMENT_CHARACTER);
    let cut = values
        .iter()
        .flat_map(|value| {
            // A prefix longer than the text cannot be its suffix.
            value
                .char_indices()
                .skip(1)
                .map(|(end, _)| value.split_at(end).0)
                .take_while(|prefix| prefix.len() <= text.len())
        })
        .filter(|prefix| text.ends_with(prefix))
        .map(str::len)
        .max();
    text.len() - cut.unwrap_or(0)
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
        let redirected = status(StatusCode::SEE_OTHER);
        for error in [dropped_request().await, status(StatusCode::BAD_GATEWAY), redirected] {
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
    fn test_excerpt_does_not_match_sent_values_inside_its_own_masks() {
        // Replacing one value after another would double the text with every pair.
        let sent: Vec<&str> = ["[mas", "ked]"].into_iter().cycle().take(80).collect();
        assert_eq!(excerpt(b"[masked]", &sent), "[masked][masked]");
    }

    #[test]
    fn test_excerpt_writes_one_mask_for_overlapping_values() {
        assert_eq!(
            excerpt(b"a abcdef aaaaa z", &["abcd", "cdef", "aaaa"]),
            "a [masked] [masked] z"
        );
    }

    #[test]
    fn test_excerpt_drops_a_cut_value_that_holds_another_sent_value() {
        let body = format!("{}203.0.11", " ".repeat(EXCERPT_SOURCE_BYTES - 8));
        let text = excerpt(body.as_bytes(), &["203.0.113.77", "203.0"]);
        assert!(!text.contains("[masked]") && !text.contains(".11"), "{text:?}");
    }

    #[test]
    fn test_excerpt_masks_values_echoed_with_json_escapes() {
        let sent = ["Jürgen Müller", r#"12 "Old" Mill Road"#, r"C:\dir\file", "🏠 home"];
        let ascii = br#"{"a":"J\u00fcrgen M\u00FCller","b":"12 \"Old\" Mill Road","c":"C:\\dir\\file","d":"\ud83c\udfe0 home"}"#;
        let nested = br#"{"echo":"{\"a\":\"J\\u00fcrgen M\\u00fcller\",\"b\":\"12 \\\"Old\\\" Mill Road\"}"}"#;
        assert_eq!(
            excerpt(ascii, &sent),
            r#"{"a":"[masked]","b":"[masked]","c":"[masked]","d":"[masked]"}"#
        );
        assert_eq!(excerpt(nested, &sent), r#"{"echo":"{"a":"[masked]","b":"[masked]"}"}"#);
    }

    #[test]
    fn test_excerpt_drops_a_value_cut_inside_an_escape() {
        for tail in [r"J\", r"J\u00f", r"J\\u0", r"J\ud83c", r"J\ud83c\ud"] {
            // A masked token fills the read limit without filling the excerpt.
            let token = format!("eyJ{}", "a".repeat(EXCERPT_SOURCE_BYTES));
            let body = format!("{token} to=Jü{tail}");
            assert_eq!(excerpt(body.as_bytes(), &["JüJ🏠"]), "[masked] to=", "{tail}");
        }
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

    #[test]
    fn test_collect_maskable_strings_starts_at_four_characters() {
        let body = serde_json::json!({"a": ["abc", "abcd", "éàü", "éàüö", 123, 4_155_550_123_u64]});
        let mut strings = Vec::new();

        collect_maskable_strings(&body, &mut strings);

        assert_eq!(strings, ["abcd", "éàüö", "4155550123"]);
    }
}
