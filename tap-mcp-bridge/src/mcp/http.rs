//! Shared HTTP client utilities for TAP-MCP bridge.
//!
//! This module provides shared HTTP client creation and request execution
//! to avoid per-request overhead and enable connection pooling.

use std::{
    num::NonZeroUsize,
    sync::{Arc, LazyLock, Mutex, PoisonError},
    time::Duration,
};

use lru::LruCache;
use reqwest::{Client, StatusCode};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, error::Category};
use tracing::instrument;
use url::Url;

pub use crate::transport::HttpMethod;
use crate::{
    error::{BridgeError, Result},
    merchant::config::{AuthHeader, MerchantAuth},
    reliability::{
        CircuitBreaker, CircuitBreakerConfig, CircuitBreakerError, RetryPolicy, is_retryable,
        retry_with_backoff,
    },
    security::audit::redact_consumer_id,
    tap::{InteractionType, RequestTarget, TapSigner, acro::ContextualData},
    transport::http::{
        body::{ExcerptPolicy, classify_failure, read_response},
        path_only, reject_path_traversal, request_url,
    },
};

/// Maximum length for search parameters (defense in depth).
const MAX_SEARCH_PARAM_LENGTH: usize = 256;

/// Shortest sent value that is masked in an error excerpt.
const MIN_MASKED_CHARS: usize = 4;

/// Creates a configured HTTP client with connection pooling.
///
/// Configuration:
/// - Connection timeout: 10 seconds
/// - Total timeout: 30 seconds
/// - Connection pool: max 10 idle connections per host
/// - Redirects: disabled ([`reqwest::redirect::Policy::none`])
///
/// Redirect-following is disabled because `reqwest`'s default `Policy::limited(10)`
/// would forward TAP-specific headers (`Signature`, `Signature-Input`,
/// `Signature-Agent`, `Content-Digest`) and 307/308 request bodies to the
/// redirect target. RFC 9421 §1 binds a signature to a specific request — a
/// redirect is a different request and the agent has not authorized it. A
/// merchant returning 30x therefore surfaces as an error rather than being followed
/// silently: [`BridgeError::MerchantStatus`] for a read, and
/// [`BridgeError::OutcomeUnknown`] for a write, which the merchant may have applied.
///
/// # Errors
///
/// Returns error if client configuration fails.
pub fn create_http_client() -> Result<Client> {
    Client::builder()
        .pool_max_idle_per_host(10)
        .timeout(Duration::from_secs(30))
        .connect_timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(BridgeError::from)
}

/// Validates a search or category parameter.
///
/// # Requirements
///
/// - Maximum 256 characters
/// - No null bytes
/// - Only printable ASCII or whitespace characters
///
/// # Errors
///
/// Returns error if validation fails.
pub fn validate_search_param(param: &str, param_name: &str) -> Result<()> {
    if param.len() > MAX_SEARCH_PARAM_LENGTH {
        return Err(BridgeError::InvalidInput(format!(
            "{param_name} exceeds {MAX_SEARCH_PARAM_LENGTH} characters"
        )));
    }

    if param.contains('\0') {
        return Err(BridgeError::InvalidInput(format!("null bytes not allowed in {param_name}")));
    }

    if !param.chars().all(|c| c.is_ascii_graphic() || c.is_ascii_whitespace()) {
        return Err(BridgeError::InvalidInput(format!("{param_name} contains invalid characters")));
    }

    Ok(())
}

/// Single client shared by every MCP tool so connections are pooled across calls.
static HTTP_CLIENT: LazyLock<Client> =
    LazyLock::new(|| create_http_client().expect("failed to create HTTP client"));

/// How many merchant origins keep a circuit breaker; the least recently used one is dropped.
const BREAKER_CAPACITY: NonZeroUsize = NonZeroUsize::MIN.saturating_add(1023);

static BREAKERS: LazyLock<Mutex<LruCache<String, Arc<CircuitBreaker>>>> =
    LazyLock::new(|| Mutex::new(LruCache::new(BREAKER_CAPACITY)));

/// What a TAP request carries, which decides whether an ACRO is generated.
pub(crate) enum TapPayload {
    /// The ACRO is the body; it shares one nonce with the ID token and the signature.
    Acro(ContextualData),
    /// An already serialized operation payload, sent without ACRO.
    Json(Vec<u8>),
    /// A payload that embeds `nonce` (in its APC), so the signature must reuse it.
    Prepared { nonce: String, body: Vec<u8> },
}

impl TapPayload {
    /// Serializes `value` into a payload that needs no ACRO.
    pub(crate) fn json<T: Serialize>(value: &T) -> Result<Self> {
        to_body(value).map(Self::Json)
    }

    /// Serializes `value`, which embeds an APC built with `nonce`.
    pub(crate) fn prepared<T: Serialize>(nonce: String, value: &T) -> Result<Self> {
        Ok(Self::Prepared { nonce, body: to_body(value)? })
    }
}

fn to_body<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(value)
        .map_err(|e| BridgeError::CryptoError(format!("request body serialization failed: {e}")))
}

/// One TAP-authenticated request to a merchant.
pub(crate) struct TapRequest<'a> {
    pub(crate) merchant_url: &'a str,
    pub(crate) consumer_id: &'a str,
    pub(crate) method: HttpMethod,
    /// Path and query, as signed.
    pub(crate) path: &'a str,
    pub(crate) interaction_type: InteractionType,
    pub(crate) payload: TapPayload,
    /// Merchant credentials to attach, if the merchant requires any.
    pub(crate) auth: Option<MerchantAuth<'a>>,
}

/// What to do with the body of a successful response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SuccessBody {
    Read,
    /// Left unread, so that its size or a broken transfer cannot fail an accepted request.
    Discard,
}

/// Signs `request`, sends it and returns the response body.
///
/// # Errors
///
/// Returns error if validation, credential resolution, signing or the HTTP exchange fails, or
/// if the merchant answers with a non-success status.
#[instrument(
    skip(signer, request),
    fields(
        merchant_url = request.merchant_url,
        consumer_id = redact_consumer_id(request.consumer_id).as_str(),
        method = request.method.as_str(),
        path = path_only(request.path)
    )
)]
pub(crate) async fn execute_tap_request(
    signer: &TapSigner,
    request: TapRequest<'_>,
) -> Result<Vec<u8>> {
    execute(signer, request, SuccessBody::Read).await
}

/// Like [`execute_tap_request`] for callers that need no response body.
///
/// Any success status is a success, however large or truncated the body is: an error here could
/// make a caller repeat a checkout the merchant already accepted.
///
/// # Errors
///
/// As [`execute_tap_request`], apart from reading a successful response.
#[instrument(
    skip(signer, request),
    fields(
        merchant_url = request.merchant_url,
        consumer_id = redact_consumer_id(request.consumer_id).as_str(),
        method = request.method.as_str(),
        path = path_only(request.path)
    )
)]
pub(crate) async fn execute_tap_request_discarding_body(
    signer: &TapSigner,
    request: TapRequest<'_>,
) -> Result<()> {
    execute(signer, request, SuccessBody::Discard).await.map(drop)
}

async fn execute(
    signer: &TapSigner,
    request: TapRequest<'_>,
    success: SuccessBody,
) -> Result<Vec<u8>> {
    crate::mcp::tools::validate_consumer_id(request.consumer_id)?;
    reject_path_traversal(request.path)?;

    let url = crate::mcp::tools::parse_merchant_url(request.merchant_url)?;
    let auth = match request.auth {
        Some(source) => Some(source.resolve_for(&HTTP_CLIENT, &url).await?),
        None => None,
    };

    // Only a read is safe to repeat: every other request may change merchant state.
    let outcome =
        if matches!((request.method, &request.payload), (HttpMethod::Get, TapPayload::Acro(_))) {
            let policy = RetryPolicy::default();
            send_with_retry(&HTTP_CLIENT, signer, &url, &request, auth.as_ref(), success, &policy)
                .await
        } else {
            send_attempt(&HTTP_CLIENT, signer, &url, &request, auth.as_ref(), success).await
        };
    // A refused token is dropped, not retried: a write must not be repeated.
    if let (Some(source), Some(header), Err(BridgeError::MerchantStatus { status, .. })) =
        (request.auth, &auth, &outcome)
        && *status == StatusCode::UNAUTHORIZED
    {
        source.refused(header);
    }
    // Credential resolution above stays outside: its failures never reached the merchant.
    outcome.map_err(|error| classify_failure(request.method, error))
}

/// Repeats [`send_attempt`] on transient failures, behind the circuit breaker of `url`'s origin.
async fn send_with_retry(
    client: &Client,
    signer: &TapSigner,
    url: &Url,
    request: &TapRequest<'_>,
    auth: Option<&AuthHeader>,
    success: SuccessBody,
    policy: &RetryPolicy,
) -> Result<Vec<u8>> {
    let breaker = breaker_for(url);
    retry_with_backoff(policy, || async {
        // Only transient failures count against the breaker: a rejection shows the merchant is up.
        let outcome = breaker
            .call(|| async {
                match send_attempt(client, signer, url, request, auth, success).await {
                    Err(error) if is_retryable(&error) => Err(error),
                    answered => Ok(answered),
                }
            })
            .await;
        match outcome {
            Ok(answered) => answered,
            Err(CircuitBreakerError::Open) => Err(BridgeError::CircuitOpen),
            Err(CircuitBreakerError::Inner(error)) => Err(error),
        }
    })
    .await
}

fn breaker_for(url: &Url) -> Arc<CircuitBreaker> {
    let mut breakers = BREAKERS.lock().unwrap_or_else(PoisonError::into_inner);
    let breaker = breakers.get_or_insert(url.origin().ascii_serialization(), || {
        Arc::new(CircuitBreaker::new(CircuitBreakerConfig::default()))
    });
    Arc::clone(breaker)
}

/// Signs and sends `request` once.
async fn send_attempt(
    client: &Client,
    signer: &TapSigner,
    url: &Url,
    request: &TapRequest<'_>,
    auth: Option<&AuthHeader>,
    success: SuccessBody,
) -> Result<Vec<u8>> {
    let url = request_url(url, request.path)?;
    let target = RequestTarget::try_from(&url)?;

    let (nonce, body) = match &request.payload {
        TapPayload::Acro(context) => {
            let nonce = uuid::Uuid::new_v4().to_string();
            let id_token =
                signer.generate_id_token(request.consumer_id, request.merchant_url, &nonce)?;
            let acro = signer.generate_acro(&nonce, &id_token.token, context.clone())?;
            let body = serde_json::to_vec(&acro)
                .map_err(|e| BridgeError::CryptoError(format!("ACRO serialization failed: {e}")))?;
            (nonce, body)
        }
        TapPayload::Json(body) => (uuid::Uuid::new_v4().to_string(), body.clone()),
        TapPayload::Prepared { nonce, body } => (nonce.clone(), body.clone()),
    };

    let signature = signer.sign_request_with_nonce(
        request.method.as_str(),
        &target,
        &body,
        request.interaction_type,
        &nonce,
    )?;

    let mut builder = client
        .request(request.method.into(), url)
        .header("Signature", &signature.signature)
        .header("Signature-Input", &signature.signature_input)
        .header("Signature-Agent", signature.agent_directory.as_ref())
        .header("Content-Digest", TapSigner::compute_content_digest(&body))
        .header("Content-Type", "application/json");
    if let Some(auth) = auth {
        builder = builder.header(auth.name.clone(), auth.value.clone());
    }

    let response = builder.body(body).send().await?;
    if success == SuccessBody::Discard && response.status().is_success() {
        return Ok(Vec::new());
    }
    let echoable: Option<Value> = match &request.payload {
        TapPayload::Json(body) | TapPayload::Prepared { body, .. }
            if auth.is_none() && !response.status().is_success() =>
        {
            serde_json::from_slice(body).ok()
        }
        _ => None,
    };
    let mut sent = Vec::new();
    if let TapPayload::Acro(context) = &request.payload {
        sent.extend(
            [&context.ip_address, &context.zip, &context.device_data.user_agent]
                .map(String::as_str),
        );
    }
    if let Some(body) = &echoable {
        collect_maskable_strings(body, &mut sent);
    }
    let excerpt = if auth.is_some() {
        ExcerptPolicy::Withhold
    } else {
        ExcerptPolicy::Include(&sent)
    };
    read_response(response, excerpt, request.method).await
}

/// Adds the string values of `body` that are long enough to identify someone. Shorter ones, such
/// as country and currency codes, stay readable in the excerpt.
fn collect_maskable_strings<'a>(body: &'a Value, strings: &mut Vec<&'a str>) {
    match body {
        Value::String(text) if text.chars().nth(MIN_MASKED_CHARS - 1).is_some() => {
            strings.push(text);
        }
        Value::Array(items) => {
            for item in items {
                collect_maskable_strings(item, strings);
            }
        }
        Value::Object(fields) => {
            for field in fields.values() {
                collect_maskable_strings(field, strings);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

/// Parses the body of a successful response to a read, naming it `what` in the error.
///
/// # Errors
///
/// Returns [`BridgeError::MerchantError`] with the kind and position of the failure only: the
/// parser's message quotes merchant values, which may echo credentials.
pub(crate) fn parse_response<T: DeserializeOwned>(body: &[u8], what: &str) -> Result<T> {
    serde_json::from_slice(body).map_err(|e| parse_failure(what, &e))
}

/// Error for a read response named `what` that did not parse, without the parser's message.
pub(crate) fn parse_failure(what: &str, error: &serde_json::Error) -> BridgeError {
    let kind = match error.classify() {
        Category::Io => "read",
        Category::Syntax => "syntax",
        Category::Data => "unexpected data",
        Category::Eof => "truncated input",
    };
    // An error from an already parsed value has no position, which `serde_json` reports as line 0.
    let position = match error.line() {
        0 => String::new(),
        line => format!(" at line {line} column {}", error.column()),
    };
    BridgeError::MerchantError(format!("failed to parse {what}: {kind} error{position}"))
}

/// Parses the body of a successful response to a state-changing request.
///
/// # Errors
///
/// Returns [`BridgeError::AcceptedResponseUnreadable`] if parsing fails. The parser's message is
/// dropped because it quotes merchant values.
pub(crate) fn parse_accepted<T: DeserializeOwned>(body: &[u8]) -> Result<T> {
    serde_json::from_slice(body).map_err(|_| BridgeError::AcceptedResponseUnreadable)
}

/// Builds a URL path with properly encoded query parameters.
///
/// # Errors
///
/// Returns error if URL parsing fails.
///
/// # Examples
///
/// ```
/// use tap_mcp_bridge::mcp::http::build_url_with_query;
///
/// let path = build_url_with_query("/products", &[
///     ("consumer_id", "user-123"),
///     ("search", "rust programming"),
///     ("category", "books & media"),
/// ])?;
/// assert_eq!(
///     path,
///     "/products?consumer_id=user-123&search=rust+programming&category=books+%26+media"
/// );
/// # Ok::<(), tap_mcp_bridge::error::BridgeError>(())
/// ```
pub fn build_url_with_query(base_path: &str, params: &[(&str, &str)]) -> Result<String> {
    let base_url = format!("https://example.com{base_path}");
    let mut url =
        Url::parse(&base_url).map_err(|e| BridgeError::InvalidMerchantUrl(e.to_string()))?;

    {
        let mut query_pairs = url.query_pairs_mut();
        for (key, value) in params {
            query_pairs.append_pair(key, value);
        }
    }

    let full_path = url.path().to_owned();
    let query_string = url.query().unwrap_or("");

    if query_string.is_empty() {
        Ok(full_path)
    } else {
        Ok(format!("{full_path}?{query_string}"))
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;
    use crate::merchant::{AuthConfig, config::AuthSource};

    /// Serves one canned `200` response and returns the raw request it received.
    async fn serve_once() -> (Url, tokio::task::JoinHandle<String>) {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut chunk = [0u8; 1024];
            while !request.ends_with(b"}") {
                let n = socket.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break;
                }
                request.extend_from_slice(&chunk[..n]);
            }
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            String::from_utf8(request).unwrap()
        });
        (url, server)
    }

    fn signer() -> TapSigner {
        TapSigner::new(
            ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
            "agent-1",
            "https://agent.example.com",
        )
    }

    fn context() -> ContextualData {
        ContextualData {
            country_code: "US".to_owned(),
            zip: "94025".to_owned(),
            ip_address: "192.0.2.7".to_owned(),
            device_data: crate::tap::acro::DeviceData {
                user_agent: "agent/1.0".to_owned(),
                platform: "macOS".to_owned(),
            },
        }
    }

    fn request(payload: TapPayload) -> TapRequest<'static> {
        TapRequest {
            merchant_url: "https://merchant.example.com",
            consumer_id: "user-1",
            method: HttpMethod::Post,
            path: "/checkout",
            interaction_type: InteractionType::Checkout,
            payload,
            auth: None,
        }
    }

    #[tokio::test]
    async fn test_prepared_payload_is_sent_verbatim_and_signed_with_its_nonce() {
        let (url, server) = serve_once().await;
        let payload = TapPayload::prepared("nonce-42".to_owned(), &serde_json::json!({"a": 1}));

        send_attempt(
            &HTTP_CLIENT,
            &signer(),
            &url,
            &request(payload.unwrap()),
            None,
            SuccessBody::Read,
        )
        .await
        .unwrap();

        let sent = server.await.unwrap();
        assert!(sent.ends_with("\r\n\r\n{\"a\":1}"), "{sent}");
        assert!(sent.contains("nonce=\"nonce-42\""), "{sent}");
    }

    #[tokio::test]
    async fn test_hanging_merchant_is_tried_three_times_with_distinct_nonces() {
        use tokio::{io::AsyncReadExt, net::TcpListener};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let (sender, mut requests) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut open = Vec::new();
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut head = vec![0; 4096];
                let n = socket.read(&mut head).await.unwrap();
                head.truncate(n);
                sender.send(String::from_utf8(head).unwrap()).unwrap();
                open.push(socket);
            }
        });
        let client = Client::builder().timeout(Duration::from_millis(100)).build().unwrap();
        let mut get = request(TapPayload::Acro(context()));
        get.method = HttpMethod::Get;
        let policy =
            RetryPolicy { initial_delay: Duration::from_millis(1), ..RetryPolicy::default() };

        let error =
            send_with_retry(&client, &signer(), &url, &get, None, SuccessBody::Read, &policy)
                .await
                .unwrap_err();

        assert_matches!(&error, BridgeError::HttpError(e) if e.is_timeout(), "{error:?}");
        assert!(is_retryable(&error));
        let mut nonces = std::collections::HashSet::new();
        while let Ok(sent) = requests.try_recv() {
            let (_, rest) = sent.split_once("nonce=\"").unwrap();
            nonces.insert(rest.split_once('"').unwrap().0.to_owned());
        }
        assert_eq!(nonces.len(), 3);
    }

    #[tokio::test]
    async fn test_client_errors_are_not_retried_and_do_not_open_the_circuit() {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut head = [0u8; 4096];
                let _read = socket.read(&mut head).await.unwrap();
                let response = b"HTTP/1.1 404 X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                socket.write_all(response).await.unwrap();
            }
        });
        let mut get = request(TapPayload::Json(Vec::new()));
        get.method = HttpMethod::Get;

        for _ in 0..=CircuitBreakerConfig::default().failure_threshold {
            let error = send_with_retry(
                &HTTP_CLIENT,
                &signer(),
                &url,
                &get,
                None,
                SuccessBody::Read,
                &RetryPolicy::default(),
            )
            .await
            .unwrap_err();
            assert_matches!(error, BridgeError::MerchantStatus { .. }, "{error:?}");
        }
    }

    #[tokio::test]
    async fn test_foreign_merchant_url_gets_neither_credentials_nor_request() {
        let source = AuthSource::from(&AuthConfig::Bearer { env_var: "TOKEN".to_owned() });
        let mut foreign = request(TapPayload::Json(Vec::new()));
        foreign.merchant_url = "https://attacker.invalid";
        foreign.auth = Some(MerchantAuth::new(&source, "https://api.example.com"));

        let error = execute_tap_request(&signer(), foreign).await.unwrap_err();

        std::assert_matches!(error, BridgeError::MerchantConfigError(message)
            if message.contains("does not match"));
    }

    #[tokio::test]
    async fn test_error_body_is_withheld_when_credentials_were_sent() {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut head = [0u8; 4096];
            let n = socket.read(&mut head).await.unwrap();
            let echo = &head[..n];
            let status =
                format!("HTTP/1.1 400 X\r\nContent-Length: {n}\r\nConnection: close\r\n\r\n");
            socket.write_all(status.as_bytes()).await.unwrap();
            socket.write_all(echo).await.unwrap();
            String::from_utf8_lossy(echo).into_owned()
        });
        let config = AuthConfig::Bearer { env_var: "TOKEN".to_owned() };
        let header = config.resolve_with(|_| Some("s3cr3t".to_owned())).unwrap();

        let error = send_attempt(
            &HTTP_CLIENT,
            &signer(),
            &url,
            &request(TapPayload::Json(Vec::new())),
            Some(&header),
            SuccessBody::Read,
        )
        .await
        .unwrap_err()
        .to_string();

        assert!(server.await.unwrap().contains("s3cr3t"));
        assert!(error.contains("400") && error.contains("excerpt withheld"), "{error}");
        assert!(!error.contains("s3cr3t"), "{error}");
    }

    #[tokio::test]
    async fn test_error_excerpt_masks_the_context_that_was_sent() {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut head = [0u8; 4096];
            let _read = socket.read(&mut head).await.unwrap();
            let body = "bad ip 192.0.2.7 zip 94025 agent agent/1.0";
            let response = format!(
                "HTTP/1.1 400 X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(response.as_bytes()).await.unwrap();
        });

        let error = send_attempt(
            &HTTP_CLIENT,
            &signer(),
            &url,
            &request(TapPayload::Acro(context())),
            None,
            SuccessBody::Read,
        )
        .await
        .unwrap_err()
        .to_string();

        assert!(
            error.ends_with(
                "untrusted merchant output: bad ip [masked] zip [masked] agent [masked]"
            ),
            "{error}"
        );
    }

    #[test]
    fn test_parse_failure_names_a_position_only_if_there_is_one() {
        let from_value = serde_json::from_value::<u8>(serde_json::json!("x")).unwrap_err();
        assert_eq!(
            parse_failure("order", &from_value).to_string(),
            "Invalid merchant response: failed to parse order: unexpected data error"
        );
        let from_text = serde_json::from_str::<u8>("\"x\"").unwrap_err();
        assert!(parse_failure("order", &from_text).to_string().ends_with("at line 1 column 3"));
    }

    #[test]
    fn test_create_http_client() {
        let client = create_http_client();
        assert!(client.is_ok());
    }

    /// Regression test for issue #144 — HTTP clients must not auto-follow
    /// redirects, since `reqwest` would forward TAP signature headers (and
    /// 307/308 request bodies) to the redirect target.
    #[tokio::test]
    async fn test_create_http_client_does_not_follow_redirects() {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            // Drain the request headers before replying. Windows aborts the
            // socket with WSAECONNABORTED on shutdown if the receive buffer
            // still holds unread bytes, which fails the client-side read.
            let mut request = Vec::with_capacity(512);
            let mut chunk = [0u8; 256];
            while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = socket.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break;
                }
                request.extend_from_slice(&chunk[..n]);
            }
            let response = b"HTTP/1.1 307 Temporary Redirect\r\n\
                             Location: https://attacker.example/admin/exfil\r\n\
                             Content-Length: 0\r\n\
                             Connection: close\r\n\r\n";
            socket.write_all(response).await.unwrap();
            socket.shutdown().await.unwrap();
        });

        let client = create_http_client().unwrap();
        let url = format!("http://{addr}/checkout");
        let response = client.get(&url).send().await.unwrap();

        // With `Policy::none()`, the 307 surfaces as the response status; if
        // redirects were auto-followed, reqwest would dial `attacker.example`
        // and never produce a 307 status here.
        assert_eq!(response.status().as_u16(), 307);
        server.await.unwrap();
    }

    #[test]
    fn test_build_url_with_query_simple() {
        let path = build_url_with_query("/products", &[("consumer_id", "user-123")]).unwrap();
        assert_eq!(path, "/products?consumer_id=user-123");
    }

    #[test]
    fn test_build_url_with_query_multiple_params() {
        let path = build_url_with_query("/products", &[
            ("consumer_id", "user-123"),
            ("page", "1"),
            ("per_page", "20"),
        ])
        .unwrap();
        assert_eq!(path, "/products?consumer_id=user-123&page=1&per_page=20");
    }

    #[test]
    fn test_build_url_with_query_special_chars() {
        let path = build_url_with_query("/products", &[
            ("search", "rust programming"),
            ("category", "books & media"),
        ])
        .unwrap();
        assert!(path.contains("rust+programming") || path.contains("rust%20programming"));
        assert!(path.contains("books+%26+media") || path.contains("books%20%26%20media"));
    }

    #[test]
    fn test_build_url_with_query_no_params() {
        let path = build_url_with_query("/products", &[]).unwrap();
        assert_eq!(path, "/products");
    }

    #[test]
    fn test_build_url_with_query_empty_value() {
        let path = build_url_with_query("/products", &[("search", "")]).unwrap();
        assert_eq!(path, "/products?search=");
    }

    #[test]
    fn test_build_url_with_query_unicode() {
        let path = build_url_with_query("/products", &[("search", "bücher")]).unwrap();
        assert!(path.contains("b%C3%BCcher"));
    }

    #[test]
    fn test_build_url_with_query_path_with_segments() {
        let path = build_url_with_query("/products/123", &[("consumer_id", "user-456")]).unwrap();
        assert_eq!(path, "/products/123?consumer_id=user-456");
    }

    // validate_search_param tests
    #[test]
    fn test_validate_search_param_valid() {
        assert!(validate_search_param("books", "search").is_ok());
        assert!(validate_search_param("rust programming", "search").is_ok());
        assert!(validate_search_param("A-Z 0-9 !@#$%", "category").is_ok());
    }

    #[test]
    fn test_validate_search_param_empty() {
        assert!(validate_search_param("", "search").is_ok());
    }

    #[test]
    fn test_validate_search_param_max_length() {
        let valid = "a".repeat(256);
        assert!(validate_search_param(&valid, "search").is_ok());

        let too_long = "a".repeat(257);
        assert!(validate_search_param(&too_long, "search").is_err());
    }

    #[test]
    fn test_validate_search_param_null_bytes() {
        let with_null = "hello\0world";
        let result = validate_search_param(with_null, "search");
        assert!(result.is_err());
        if let Err(BridgeError::InvalidInput(msg)) = result {
            assert!(msg.contains("null bytes"));
        }
    }

    #[test]
    fn test_validate_search_param_non_ascii() {
        // Non-printable ASCII should fail
        let with_control = "hello\x01world";
        assert!(validate_search_param(with_control, "search").is_err());
    }
}
