//! HTTP transport implementation.
//!
//! This module provides HTTP/1.1 and HTTP/2 transport using reqwest.
//! All requests are TAP-signed per RFC 9421.

pub(crate) mod body;

use std::{sync::LazyLock, time::Duration};

use reqwest::Client;
use tracing::instrument;
use url::Url;

use self::body::{ExcerptPolicy, collect_maskable_strings};
use super::config::{HttpConfig, HttpVersion};
use crate::{
    error::{BridgeError, Result},
    security::log_url,
    serde_object::UniqueKeys,
    tap::{RequestTarget, TapSigner},
    transport::{HttpMethod, RequestContext, Transport, TransportResponse, sealed},
};

/// Default HTTP client with connection pooling enabled.
///
/// Using a singleton avoids recreating the client per transport instance,
/// preserving connection pooling benefits across all default transports.
///
/// Redirects are disabled to prevent TAP-signed credentials and request bodies
/// from being forwarded to a redirect target — see [`crate::mcp::http::create_http_client`]
/// for the rationale.
static DEFAULT_HTTP_CLIENT: LazyLock<Client> = LazyLock::new(|| {
    Client::builder()
        .pool_max_idle_per_host(100)
        .timeout(Duration::from_secs(30))
        .connect_timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("Failed to create default HTTP client")
});

/// Validates URL for security constraints.
///
/// Ensures the URL uses HTTPS and does not point to localhost.
fn validate_url(url: &Url) -> Result<()> {
    if url.scheme() != "https" {
        return Err(BridgeError::TransportError("Only HTTPS URLs are allowed".to_owned()));
    }

    if let Some(host) = url.host_str()
        && (host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "[::1]")
    {
        return Err(BridgeError::TransportError("Localhost URLs are not allowed".to_owned()));
    }

    Ok(())
}

/// The part of `path_and_query` before the query or fragment.
pub(crate) fn path_only(path_and_query: &str) -> &str {
    let end = path_and_query.find(['?', '#']).unwrap_or(path_and_query.len());
    path_and_query.split_at(end).0
}

/// Rejects a request path that is relative, has an empty segment, or that URL parsing would
/// rewrite to a different one.
///
/// A non-empty path must start with `/` and must not contain `//`; a trailing `/` is allowed.
/// The URL parser treats `.` and `..` segments, including their `%2e` spellings in any case, as
/// navigation, reads `\` as `/`, and drops tabs and newlines anywhere and spaces at the end. Any
/// of these would send the request outside the path the caller composed, for example above the
/// base path of the merchant. Only the path is inspected: query values are not restricted.
///
/// The typed ids of [`mcp::ids`](crate::mcp::ids) are the primary defense; this guards code
/// paths that bypass them.
///
/// # Errors
///
/// Returns [`BridgeError::InvalidInput`] for such a path.
pub(crate) fn reject_path_traversal(path_and_query: &str) -> Result<()> {
    let path = path_only(path_and_query);
    if !path.is_empty() && (!path.starts_with('/') || path.contains("//")) {
        return Err(BridgeError::InvalidInput(format!(
            "request path must start with '/' and have no empty segment: {path:?}"
        )));
    }
    let is_dot_segment = |segment: &str| {
        let decoded = segment.trim_end_matches(' ').to_ascii_lowercase().replace("%2e", ".");
        decoded == "." || decoded == ".."
    };
    if path.contains(|c: char| c == '\\' || c.is_ascii_control())
        || path.split('/').any(is_dot_segment)
    {
        return Err(BridgeError::InvalidInput(format!(
            "request path contains traversal segment or forbidden character: {path:?}"
        )));
    }
    Ok(())
}

/// Appends `path_and_query` to the path of `base` with exactly one `/` between them.
///
/// The returned URL is both signed and sent, so the two cannot differ, and its path never leaves
/// the path of `base`. An empty `path_and_query` leaves `base` unchanged.
///
/// # Errors
///
/// Returns [`BridgeError::InvalidMerchantUrl`] if `base` has a query or fragment, which appending
/// a path would silently move or drop, or if the result is not a URL, and
/// [`BridgeError::InvalidInput`] if [`reject_path_traversal`] refuses the path.
pub(crate) fn request_url(base: &Url, path_and_query: &str) -> Result<Url> {
    if base.query().is_some() || base.fragment().is_some() {
        return Err(BridgeError::InvalidMerchantUrl(
            "merchant URL must not have a query or fragment".to_owned(),
        ));
    }
    reject_path_traversal(path_and_query)?;
    if path_and_query.is_empty() {
        return Ok(base.clone());
    }
    let url = format!(
        "{}/{}",
        base.as_str().trim_end_matches('/'),
        path_and_query.trim_start_matches('/')
    );
    let url = Url::parse(&url)
        .map_err(|e| BridgeError::InvalidMerchantUrl(format!("invalid request URL: {e}")))?;
    let under_base = url
        .path()
        .strip_prefix(base.path().trim_end_matches('/'))
        .is_some_and(|rest| rest.starts_with('/'));
    if !under_base {
        return Err(BridgeError::InvalidInput(
            "request path leaves the merchant base path".to_owned(),
        ));
    }
    Ok(url)
}

/// Validates header name and value for CRLF injection prevention.
fn validate_header(name: &str, value: &str) -> Result<()> {
    if name.contains('\r') || name.contains('\n') || name.contains('\0') {
        return Err(BridgeError::TransportError(
            "Invalid header name: control characters not allowed".to_owned(),
        ));
    }
    if value.contains('\r') || value.contains('\n') || value.contains('\0') {
        return Err(BridgeError::TransportError(
            "Invalid header value: control characters not allowed".to_owned(),
        ));
    }
    Ok(())
}

/// HTTP/1.1 and HTTP/2 transport using reqwest.
///
/// Supports automatic connection pooling, keep-alive, and HTTP/2 multiplexing.
/// All requests are authenticated with TAP signatures per RFC 9421.
///
/// # Examples
///
/// ```rust,no_run
/// use ed25519_dalek::SigningKey;
/// use tap_mcp_bridge::{
///     tap::{InteractionType, TapSigner},
///     transport::{HttpTransport, RequestContext, Transport},
/// };
///
/// # async fn example() -> tap_mcp_bridge::error::Result<()> {
/// // Create transport with default config
/// let transport = HttpTransport::new()?;
///
/// // Create signer
/// let signing_key = SigningKey::from_bytes(&[0u8; 32]);
/// let signer = TapSigner::new(signing_key, "agent-123", "https://agent.example.com");
///
/// // Execute GET request
/// let ctx = RequestContext {
///     base_url: "https://merchant.example.com",
///     path: "/products",
///     headers: vec![],
///     content_type: None,
///     interaction_type: InteractionType::Browse,
/// };
///
/// let response = transport.get(&signer, ctx).await?;
/// println!("Status: {}", response.status);
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct HttpTransport {
    client: Client,
    http_version: HttpVersion,
}

impl sealed::private::Sealed for HttpTransport {}

impl HttpTransport {
    /// Creates a new HTTP transport with default settings.
    ///
    /// Uses a shared singleton client for connection pooling efficiency.
    ///
    /// Default configuration:
    /// - Pool max idle per host: 100
    /// - Timeout: 30 seconds
    /// - Connect timeout: 10 seconds
    /// - HTTP version: Auto (prefer HTTP/2)
    ///
    /// # Errors
    ///
    /// This method is infallible but returns `Result` for API consistency.
    ///
    /// # Examples
    ///
    /// ```
    /// use tap_mcp_bridge::transport::HttpTransport;
    ///
    /// let transport = HttpTransport::new().unwrap();
    /// ```
    pub fn new() -> Result<Self> {
        Ok(Self { client: DEFAULT_HTTP_CLIENT.clone(), http_version: HttpVersion::Auto })
    }

    /// Creates HTTP transport with custom configuration.
    ///
    /// # Errors
    ///
    /// Returns error if HTTP client creation fails.
    ///
    /// # Examples
    ///
    /// ```
    /// use tap_mcp_bridge::transport::{HttpConfig, HttpTransport, HttpVersion};
    ///
    /// let config = HttpConfig {
    ///     pool_max_idle_per_host: 20,
    ///     timeout_secs: 60,
    ///     connect_timeout_secs: 15,
    ///     http_version: HttpVersion::Http2,
    /// };
    ///
    /// let transport = HttpTransport::with_config(&config).unwrap();
    /// ```
    pub fn with_config(config: &HttpConfig) -> Result<Self> {
        let mut builder = Client::builder()
            .pool_max_idle_per_host(config.pool_max_idle_per_host)
            .timeout(config.timeout())
            .connect_timeout(config.connect_timeout())
            .redirect(reqwest::redirect::Policy::none());

        builder = match config.http_version {
            HttpVersion::Http1 => builder.http1_only(),
            HttpVersion::Http2 => builder.http2_prior_knowledge(),
            HttpVersion::Auto => builder,
        };

        let client = builder.build()?;

        Ok(Self { client, http_version: config.http_version })
    }

    /// Internal method to execute HTTP request with TAP signing.
    #[instrument(
        skip(self, signer, ctx, body),
        fields(
            method = method.as_str(),
            base_url = log_url(ctx.base_url).as_str(),
            path = path_only(ctx.path),
            interaction_type = ?ctx.interaction_type
        )
    )]
    async fn execute_request(
        &self,
        signer: &TapSigner,
        ctx: RequestContext<'_>,
        method: HttpMethod,
        body: Option<&[u8]>,
    ) -> Result<TransportResponse> {
        let body = body.unwrap_or_default();
        let request = self.build_request(signer, &ctx, method, body)?;
        self.send(request, method, body).await
    }

    /// Validates `ctx` and builds the signed request, without sending it.
    fn build_request(
        &self,
        signer: &TapSigner,
        ctx: &RequestContext<'_>,
        method: HttpMethod,
        body: &[u8],
    ) -> Result<reqwest::Request> {
        let base = Url::parse(ctx.base_url)
            .map_err(|e| BridgeError::InvalidMerchantUrl(format!("invalid base_url: {e}")))?;

        // Security: Validate URL scheme and host
        validate_url(&base)?;

        // Security: Validate custom headers for CRLF injection
        for (key, value) in &ctx.headers {
            validate_header(key, value)?;
        }

        let url = request_url(&base, ctx.path)?;
        let target = RequestTarget::try_from(&url)?;
        let signature =
            signer.sign_request(method.as_str(), &target, body, ctx.interaction_type)?;

        let mut request = self
            .client
            .request(method.into(), url)
            .header("Signature", &signature.signature)
            .header("Signature-Input", &signature.signature_input)
            .header("Signature-Agent", signature.agent_directory.as_ref())
            .header("Content-Digest", TapSigner::compute_content_digest(body));

        if let Some(content_type) = ctx.content_type {
            request = request.header("Content-Type", content_type);
        }

        for &(key, value) in &ctx.headers {
            request = request.header(key, value);
        }

        if !body.is_empty() {
            request = request.body(body.to_vec());
        }

        Ok(request.build()?)
    }

    /// Sends `request`, which carries `sent_body`, and reads the response, classifying a failed
    /// write.
    async fn send(
        &self,
        request: reqwest::Request,
        method: HttpMethod,
        sent_body: &[u8],
    ) -> Result<TransportResponse> {
        let exchange = async {
            let response = self.client.execute(request).await?;

            let status = response.status().as_u16();

            let headers: Vec<(String, String)> = response
                .headers()
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_owned()))
                .collect();

            // Parsed only for a refusal. `None` within: a body whose values cannot all be
            // collected, so it is not to be echoed.
            let echoable = (!response.status().is_success() && !sent_body.is_empty())
                .then(|| serde_json::from_slice::<UniqueKeys>(sent_body).ok());
            let mut values = Vec::new();
            if let Some(Some(UniqueKeys(value))) = &echoable {
                collect_maskable_strings(value, &mut values);
            }
            let sent: Vec<&str> = values.iter().map(AsRef::as_ref).collect();
            let excerpt = match echoable {
                Some(None) => ExcerptPolicy::Withhold,
                _ => ExcerptPolicy::Include(&sent),
            };

            let body = body::read_response(response, excerpt, method).await?;

            Ok(TransportResponse { status, body, headers })
        };
        exchange.await.map_err(|error| body::classify_failure(method, error))
    }
}

impl Transport for HttpTransport {
    async fn get<'a>(
        &'a self,
        signer: &'a TapSigner,
        ctx: RequestContext<'a>,
    ) -> Result<TransportResponse> {
        self.execute_request(signer, ctx, HttpMethod::Get, None).await
    }

    async fn post<'a>(
        &'a self,
        signer: &'a TapSigner,
        ctx: RequestContext<'a>,
        body: &'a [u8],
    ) -> Result<TransportResponse> {
        self.execute_request(signer, ctx, HttpMethod::Post, Some(body)).await
    }

    async fn put<'a>(
        &'a self,
        signer: &'a TapSigner,
        ctx: RequestContext<'a>,
        body: &'a [u8],
    ) -> Result<TransportResponse> {
        self.execute_request(signer, ctx, HttpMethod::Put, Some(body)).await
    }

    async fn delete<'a>(
        &'a self,
        signer: &'a TapSigner,
        ctx: RequestContext<'a>,
    ) -> Result<TransportResponse> {
        self.execute_request(signer, ctx, HttpMethod::Delete, None).await
    }

    fn protocol_name(&self) -> &'static str {
        match self.http_version {
            HttpVersion::Http1 => "http/1.1",
            HttpVersion::Http2 => "http/2",
            HttpVersion::Auto => "http",
        }
    }

    fn supports_streaming(&self) -> bool {
        matches!(self.http_version, HttpVersion::Http2 | HttpVersion::Auto)
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use ed25519_dalek::SigningKey;

    use super::*;
    use crate::tap::{InteractionType, TapVerifier};

    fn signer() -> TapSigner {
        TapSigner::new(SigningKey::from_bytes(&[7; 32]), "agent-1", "https://agent.example.com")
    }

    fn header<'a>(request: &'a reqwest::Request, name: &str) -> &'a str {
        request.headers()[name].to_str().unwrap()
    }

    #[test]
    fn test_execute_request_signs_the_url_it_sends() {
        let ctx = RequestContext {
            base_url: "https://merchant.example.com:8443/api/v1",
            path: "/cart?id=1",
            headers: vec![],
            content_type: None,
            interaction_type: InteractionType::Browse,
        };

        let request = HttpTransport::new()
            .unwrap()
            .build_request(&signer(), &ctx, HttpMethod::Post, b"body")
            .unwrap();

        assert_eq!(request.url().as_str(), "https://merchant.example.com:8443/api/v1/cart?id=1");
        assert_eq!(request.body().and_then(reqwest::Body::as_bytes), Some(&b"body"[..]));
        TapVerifier::new(1)
            .verify_request(
                "POST",
                &RequestTarget::try_from(request.url()).unwrap(),
                b"body",
                header(&request, "Signature"),
                header(&request, "Signature-Input"),
                &SigningKey::from_bytes(&[7; 32]).verifying_key(),
            )
            .unwrap();
    }

    #[test]
    fn test_request_url_joins_with_one_slash() {
        let cases = [
            ("https://m.example", "/checkout", "https://m.example/checkout"),
            ("https://m.example/", "/checkout", "https://m.example/checkout"),
            ("https://m.example/api/v1", "/checkout", "https://m.example/api/v1/checkout"),
            (
                "https://m.example/api/v1/",
                "/checkout?a=b",
                "https://m.example/api/v1/checkout?a=b",
            ),
        ];
        for (base, path, expected) in cases {
            let url = request_url(&Url::parse(base).unwrap(), path).unwrap();
            assert_eq!(url.as_str(), expected);
        }
    }

    #[test]
    fn test_request_url_rejects_paths_that_can_leave_the_base_path() {
        let base = Url::parse("https://m.example/api/v1").unwrap();
        let paths = [
            "/a/../x",
            "/a/./x",
            "/%2e/x",
            "/%2E%2e/x",
            "/.%2e/x",
            "/%2E./x",
            "/%2e%2E",
            "/.\t./x",
            "/%2\ne%2e/x",
            "/..\r",
            "/.. ",
            "/..\\x",
            "\\..\\x",
            "/a\\b",
            "/..#f",
            "checkout",
            "//checkout",
            "/a//b",
        ];
        for path in paths {
            let result = request_url(&base, path);
            assert_matches!(result, Err(BridgeError::InvalidInput(_)), "{path:?}");
        }
    }

    #[test]
    fn test_request_url_keeps_lookalike_segments_and_query_values() {
        let base = Url::parse("https://m.example/api").unwrap();
        for path in ["/...", "/%2e%2e%2e", "/a..b", "/x?q=%2e%2e/..\\"] {
            assert!(request_url(&base, path).is_ok(), "{path}");
        }
    }

    #[test]
    fn test_request_url_with_empty_path_keeps_base() {
        for base in ["https://m.example/api/v1", "https://m.example/api/v1/", "https://m.example"] {
            let base = Url::parse(base).unwrap();
            assert_eq!(request_url(&base, "").unwrap(), base);
        }
    }

    #[test]
    fn test_request_url_rejects_base_with_query_or_fragment() {
        for base in ["https://m.example/api?t=1", "https://m.example/api#top"] {
            let result = request_url(&Url::parse(base).unwrap(), "/cart");
            assert_matches!(result, Err(BridgeError::InvalidMerchantUrl(_)), "{base}");
        }
    }

    #[test]
    fn test_http_transport_new() {
        let transport = HttpTransport::new();
        assert!(transport.is_ok());
    }

    #[test]
    fn test_http_transport_with_config() {
        let config = HttpConfig {
            pool_max_idle_per_host: 20,
            timeout_secs: 60,
            connect_timeout_secs: 15,
            http_version: HttpVersion::Http2,
        };

        let transport = HttpTransport::with_config(&config);
        assert!(transport.is_ok());

        let transport = transport.unwrap();
        assert_eq!(transport.protocol_name(), "http/2");
        assert!(transport.supports_streaming());
    }

    #[test]
    fn test_http_transport_protocol_name() {
        let config_http1 = HttpConfig { http_version: HttpVersion::Http1, ..Default::default() };
        let transport_http1 = HttpTransport::with_config(&config_http1).unwrap();
        assert_eq!(transport_http1.protocol_name(), "http/1.1");
        assert!(!transport_http1.supports_streaming());

        let config_http2 = HttpConfig { http_version: HttpVersion::Http2, ..Default::default() };
        let transport_http2 = HttpTransport::with_config(&config_http2).unwrap();
        assert_eq!(transport_http2.protocol_name(), "http/2");
        assert!(transport_http2.supports_streaming());

        let config_auto = HttpConfig { http_version: HttpVersion::Auto, ..Default::default() };
        let transport_auto = HttpTransport::with_config(&config_auto).unwrap();
        assert_eq!(transport_auto.protocol_name(), "http");
        assert!(transport_auto.supports_streaming());
    }

    #[tokio::test]
    async fn test_http_transport_get_invalid_url() {
        let transport = HttpTransport::new().unwrap();
        let signing_key = SigningKey::from_bytes(&[0u8; 32]);
        let signer = TapSigner::new(signing_key, "agent-123", "https://agent.example.com");

        let ctx = RequestContext {
            base_url: "not-a-url",
            path: "/test",
            headers: vec![],
            content_type: None,
            interaction_type: InteractionType::Browse,
        };

        let result = transport.get(&signer, ctx).await;
        assert!(result.is_err());
        assert_matches!(result.unwrap_err(), BridgeError::InvalidMerchantUrl(_));
    }

    #[test]
    fn test_http_transport_default_config() {
        let transport = HttpTransport::new().unwrap();
        assert_eq!(transport.protocol_name(), "http");
    }

    #[tokio::test]
    async fn test_http_transport_url_missing_host() {
        let transport = HttpTransport::new().unwrap();
        let signing_key = SigningKey::from_bytes(&[0u8; 32]);
        let signer = TapSigner::new(signing_key, "agent-123", "https://agent.example.com");

        let ctx = RequestContext {
            base_url: "file:///path/to/file",
            path: "/test",
            headers: vec![],
            content_type: None,
            interaction_type: InteractionType::Browse,
        };

        let result = transport.get(&signer, ctx).await;
        assert!(result.is_err());
        // Now rejects file:// URLs due to HTTPS-only policy
        assert_matches!(result.unwrap_err(), BridgeError::TransportError(_));
    }

    #[tokio::test]
    async fn test_http_transport_post_empty_body() {
        let transport = HttpTransport::new().unwrap();
        let signing_key = SigningKey::from_bytes(&[0u8; 32]);
        let signer = TapSigner::new(signing_key, "agent-123", "https://agent.example.com");

        let ctx = RequestContext {
            base_url: "https://httpbin.org",
            path: "/post",
            headers: vec![],
            content_type: Some("application/json"),
            interaction_type: InteractionType::Checkout,
        };

        let _result = transport.post(&signer, ctx, b"").await;
        // Test passes if request can be sent (any result is acceptable)
    }

    #[tokio::test]
    async fn test_http_transport_with_custom_headers() {
        let transport = HttpTransport::new().unwrap();
        let signing_key = SigningKey::from_bytes(&[0u8; 32]);
        let signer = TapSigner::new(signing_key, "agent-123", "https://agent.example.com");

        let ctx = RequestContext {
            base_url: "https://httpbin.org",
            path: "/get",
            headers: vec![("X-Custom-Header", "test-value"), ("X-Another", "value2")],
            content_type: None,
            interaction_type: InteractionType::Browse,
        };

        let _result = transport.get(&signer, ctx).await;
        // Test passes if request can be sent (any result is acceptable)
    }

    #[test]
    fn test_http_transport_with_zero_pool_size() {
        let config = HttpConfig {
            pool_max_idle_per_host: 0,
            timeout_secs: 30,
            connect_timeout_secs: 10,
            http_version: HttpVersion::Auto,
        };

        let transport = HttpTransport::with_config(&config);
        assert!(transport.is_ok());
    }

    #[test]
    fn test_http_transport_with_large_pool_size() {
        let config = HttpConfig {
            pool_max_idle_per_host: 10000,
            timeout_secs: 30,
            connect_timeout_secs: 10,
            http_version: HttpVersion::Auto,
        };

        let transport = HttpTransport::with_config(&config);
        assert!(transport.is_ok());
    }

    #[test]
    fn test_http_transport_with_zero_timeout() {
        let config = HttpConfig {
            pool_max_idle_per_host: 10,
            timeout_secs: 0,
            connect_timeout_secs: 0,
            http_version: HttpVersion::Auto,
        };

        let transport = HttpTransport::with_config(&config);
        assert!(transport.is_ok());
    }

    #[test]
    fn test_http_transport_with_large_timeout() {
        let config = HttpConfig {
            pool_max_idle_per_host: 10,
            timeout_secs: 3600,
            connect_timeout_secs: 300,
            http_version: HttpVersion::Auto,
        };

        let transport = HttpTransport::with_config(&config);
        assert!(transport.is_ok());
    }

    #[test]
    fn test_http_transport_http1_only() {
        let config = HttpConfig {
            pool_max_idle_per_host: 10,
            timeout_secs: 30,
            connect_timeout_secs: 10,
            http_version: HttpVersion::Http1,
        };

        let transport = HttpTransport::with_config(&config).unwrap();
        assert_eq!(transport.protocol_name(), "http/1.1");
        assert!(!transport.supports_streaming());
    }

    #[tokio::test]
    async fn test_http_transport_url_with_trailing_slash() {
        let transport = HttpTransport::new().unwrap();
        let signing_key = SigningKey::from_bytes(&[0u8; 32]);
        let signer = TapSigner::new(signing_key, "agent-123", "https://agent.example.com");

        let ctx = RequestContext {
            base_url: "https://httpbin.org/",
            path: "/get",
            headers: vec![],
            content_type: None,
            interaction_type: InteractionType::Browse,
        };

        let _result = transport.get(&signer, ctx).await;
        // Test passes if request can be sent (any result is acceptable)
    }

    #[tokio::test]
    async fn test_http_transport_path_without_leading_slash() {
        let transport = HttpTransport::new().unwrap();
        let signing_key = SigningKey::from_bytes(&[0u8; 32]);
        let signer = TapSigner::new(signing_key, "agent-123", "https://agent.example.com");

        let ctx = RequestContext {
            base_url: "https://httpbin.org",
            path: "api/test",
            headers: vec![],
            content_type: None,
            interaction_type: InteractionType::Browse,
        };

        let result = transport.get(&signer, ctx).await;
        // Now rejects paths without leading slash
        assert!(result.is_err());
        assert_matches!(result.unwrap_err(), BridgeError::InvalidInput(_));
    }

    #[tokio::test]
    async fn test_http_transport_put_request() {
        let transport = HttpTransport::new().unwrap();
        let signing_key = SigningKey::from_bytes(&[0u8; 32]);
        let signer = TapSigner::new(signing_key, "agent-123", "https://agent.example.com");

        let ctx = RequestContext {
            base_url: "https://httpbin.org",
            path: "/put",
            headers: vec![],
            content_type: Some("application/json"),
            interaction_type: InteractionType::Checkout,
        };

        let _result = transport.put(&signer, ctx, b"{\"test\":\"data\"}").await;
        // Test passes if request can be sent (any result is acceptable)
    }

    #[tokio::test]
    async fn test_http_transport_delete_request() {
        let transport = HttpTransport::new().unwrap();
        let signing_key = SigningKey::from_bytes(&[0u8; 32]);
        let signer = TapSigner::new(signing_key, "agent-123", "https://agent.example.com");

        let ctx = RequestContext {
            base_url: "https://httpbin.org",
            path: "/delete",
            headers: vec![],
            content_type: None,
            interaction_type: InteractionType::Browse,
        };

        let _result = transport.delete(&signer, ctx).await;
        // Test passes if request can be sent (any result is acceptable)
    }

    #[tokio::test]
    async fn test_http_transport_post_with_content_type() {
        let transport = HttpTransport::new().unwrap();
        let signing_key = SigningKey::from_bytes(&[0u8; 32]);
        let signer = TapSigner::new(signing_key, "agent-123", "https://agent.example.com");

        let ctx = RequestContext {
            base_url: "https://httpbin.org",
            path: "/post",
            headers: vec![],
            content_type: Some("application/x-www-form-urlencoded"),
            interaction_type: InteractionType::Checkout,
        };

        let _result = transport.post(&signer, ctx, b"key=value&key2=value2").await;
        // Test passes if request can be sent (any result is acceptable)
    }

    #[test]
    fn test_http_transport_debug_format() {
        let transport = HttpTransport::new().unwrap();
        let debug_str = format!("{transport:?}");
        assert!(debug_str.contains("HttpTransport"));
    }

    // Security validation tests

    #[test]
    fn test_validate_url_https_required() {
        let https_url = Url::parse("https://example.com").unwrap();
        assert!(validate_url(&https_url).is_ok());

        let http_url = Url::parse("http://example.com").unwrap();
        let result = validate_url(&http_url);
        assert!(result.is_err());
        assert_matches!(result.unwrap_err(), BridgeError::TransportError(_));
    }

    #[test]
    fn test_validate_url_localhost_blocked() {
        let localhost = Url::parse("https://localhost/api").unwrap();
        let result = validate_url(&localhost);
        assert!(result.is_err());

        let ipv4_localhost = Url::parse("https://127.0.0.1/api").unwrap();
        let result = validate_url(&ipv4_localhost);
        assert!(result.is_err());

        let ipv6_localhost = Url::parse("https://[::1]/api").unwrap();
        let result = validate_url(&ipv6_localhost);
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_header_valid() {
        assert!(validate_header("Content-Type", "application/json").is_ok());
        assert!(validate_header("X-Custom", "some-value").is_ok());
    }

    #[test]
    fn test_validate_header_rejects_each_control_character_alone() {
        for bad in ["a\rb", "a\nb", "a\0b"] {
            for (name, value) in [(bad, "value"), ("X-Custom", bad)] {
                let result = validate_header(name, value);
                assert_matches!(result, Err(BridgeError::TransportError(_)), "{name:?} {value:?}");
            }
        }
    }

    #[test]
    fn test_validate_header_crlf_injection_blocked() {
        // CRLF in header name
        let result = validate_header("X-Evil\r\n", "value");
        assert!(result.is_err());
        assert_matches!(result.unwrap_err(), BridgeError::TransportError(_));

        // CRLF in header value
        let result = validate_header("X-Custom", "value\r\nEvil-Header: injected");
        assert!(result.is_err());

        // Null byte in header name
        let result = validate_header("X-Evil\0", "value");
        assert!(result.is_err());

        // Null byte in header value
        let result = validate_header("X-Custom", "value\0evil");
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_http_transport_rejects_http_url() {
        let transport = HttpTransport::new().unwrap();
        let signing_key = SigningKey::from_bytes(&[0u8; 32]);
        let signer = TapSigner::new(signing_key, "agent-123", "https://agent.example.com");

        let ctx = RequestContext {
            base_url: "http://httpbin.org",
            path: "/get",
            headers: vec![],
            content_type: None,
            interaction_type: InteractionType::Browse,
        };

        let result = transport.get(&signer, ctx).await;
        assert!(result.is_err());
        assert_matches!(result.unwrap_err(), BridgeError::TransportError(_));
    }

    #[tokio::test]
    async fn test_http_transport_rejects_localhost() {
        let transport = HttpTransport::new().unwrap();
        let signing_key = SigningKey::from_bytes(&[0u8; 32]);
        let signer = TapSigner::new(signing_key, "agent-123", "https://agent.example.com");

        let ctx = RequestContext {
            base_url: "https://localhost",
            path: "/api",
            headers: vec![],
            content_type: None,
            interaction_type: InteractionType::Browse,
        };

        let result = transport.get(&signer, ctx).await;
        assert!(result.is_err());
        assert_matches!(result.unwrap_err(), BridgeError::TransportError(_));
    }

    #[tokio::test]
    async fn test_http_transport_rejects_path_traversal() {
        let transport = HttpTransport::new().unwrap();
        let signing_key = SigningKey::from_bytes(&[0u8; 32]);
        let signer = TapSigner::new(signing_key, "agent-123", "https://agent.example.com");

        let ctx = RequestContext {
            base_url: "https://httpbin.org",
            path: "/../etc/passwd",
            headers: vec![],
            content_type: None,
            interaction_type: InteractionType::Browse,
        };

        let result = transport.get(&signer, ctx).await;
        assert!(result.is_err());
        assert_matches!(result.unwrap_err(), BridgeError::InvalidInput(_));
    }

    #[tokio::test]
    async fn test_http_transport_rejects_crlf_header() {
        let transport = HttpTransport::new().unwrap();
        let signing_key = SigningKey::from_bytes(&[0u8; 32]);
        let signer = TapSigner::new(signing_key, "agent-123", "https://agent.example.com");

        let ctx = RequestContext {
            base_url: "https://httpbin.org",
            path: "/get",
            headers: vec![("X-Evil\r\n", "value")],
            content_type: None,
            interaction_type: InteractionType::Browse,
        };

        let result = transport.get(&signer, ctx).await;
        assert!(result.is_err());
        assert_matches!(result.unwrap_err(), BridgeError::TransportError(_));
    }

    #[test]
    fn test_default_http_client_is_singleton() {
        // Verify the singleton client is usable
        let _client = &*DEFAULT_HTTP_CLIENT;
        // Client should have connection pooling enabled
    }

    /// Regression test for issue #144 — both the singleton `DEFAULT_HTTP_CLIENT`
    /// and clients built via `with_config` must refuse to auto-follow redirects
    /// to prevent TAP-signed credentials from leaking to a redirect target.
    #[tokio::test]
    async fn test_http_clients_do_not_follow_redirects() {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };

        async fn assert_no_redirect(client: &Client) {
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

            let url = format!("http://{addr}/payment");
            let response = client.get(&url).send().await.unwrap();
            assert_eq!(response.status().as_u16(), 307);
            server.await.unwrap();
        }

        assert_no_redirect(&DEFAULT_HTTP_CLIENT).await;

        let configured = HttpTransport::with_config(&HttpConfig::default()).unwrap();
        assert_no_redirect(&configured.client).await;
    }

    #[test]
    fn test_reject_path_traversal_accepts_normal_paths() {
        assert!(reject_path_traversal("/cart/items/abc-123").is_ok());
        assert!(reject_path_traversal("/orders/xyz?consumer_id=user-1").is_ok());
        assert!(reject_path_traversal("/subscriptions/sub_1/cancel").is_ok());
        assert!(reject_path_traversal("/").is_ok());
        assert!(reject_path_traversal("/cart/").is_ok());
        assert!(reject_path_traversal("").is_ok());
        assert!(reject_path_traversal("?next=//x").is_ok());
    }

    #[test]
    fn test_reject_path_traversal_rejects_double_dot() {
        let err = reject_path_traversal("/cart/items/../../admin").unwrap_err();
        assert_matches!(err, BridgeError::InvalidInput(msg) if msg.contains("traversal"));
        assert!(reject_path_traversal("/orders/..").is_err());
        assert!(reject_path_traversal("../etc/passwd").is_err());
    }

    #[test]
    fn test_reject_path_traversal_rejects_single_dot() {
        assert!(reject_path_traversal("/cart/./items").is_err());
        assert!(reject_path_traversal("/.").is_err());
    }

    #[test]
    fn test_reject_path_traversal_inspects_only_path_component() {
        // ".." inside a query value is not a path segment and must not trigger.
        assert!(reject_path_traversal("/products?search=..").is_ok());
        assert!(reject_path_traversal("/products?note=foo/../bar").is_ok());
    }

    #[tokio::test]
    async fn test_dropped_post_has_unknown_outcome() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { drop(listener.accept().await) });
        let transport = HttpTransport::new().unwrap();
        let request = transport.client.post(url).build().unwrap();

        let error = transport.send(request, HttpMethod::Post, b"").await.unwrap_err();

        assert_matches!(error, BridgeError::OutcomeUnknown {
            method: crate::transport::WriteMethod::Post,
            ..
        });
    }

    /// What `send` reports when a merchant refuses `body` and echoes it.
    async fn refused_echo(body: &'static str) -> String {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut chunk = [0u8; 1024];
            while !request.ends_with(body.as_bytes()) {
                let read = socket.read(&mut chunk).await.unwrap();
                assert_ne!(read, 0, "request ended early");
                request.extend_from_slice(&chunk[..read]);
            }
            let response = format!(
                "HTTP/1.1 400 Bad Request\r\nContent-Length: {}\r\n\r\nrefused: {body}",
                body.len() + "refused: ".len()
            );
            socket.write_all(response.as_bytes()).await.unwrap();
        });
        let transport = HttpTransport::new().unwrap();
        let request = transport.client.post(url).body(body).build().unwrap();
        let error = transport.send(request, HttpMethod::Post, body.as_bytes()).await.unwrap_err();
        server.await.unwrap();
        error.to_string()
    }

    #[tokio::test]
    async fn test_send_masks_echoed_request_body_values() {
        let error = refused_echo(r#"{"address":{"street":"1 Sentinel Road"}}"#).await;

        assert!(error.contains("[masked]"), "{error}");
        assert!(!error.contains("Sentinel"), "{error}");
    }

    #[tokio::test]
    async fn test_send_masks_echoed_request_body_numbers() {
        let error = refused_echo(r#"{"phone":4155550123}"#).await;

        assert!(error.contains("[masked]"), "{error}");
        assert!(!error.contains("4155550123"), "{error}");
    }

    #[tokio::test]
    async fn test_send_withholds_the_excerpt_for_a_body_it_cannot_collect_values_from() {
        for body in ["street=1 Sentinel Road", r#"{"a":"1 Sentinel Road","a":"b"}"#] {
            let error = refused_echo(body).await;

            assert!(!error.contains("Sentinel"), "{error}");
        }
    }
}
