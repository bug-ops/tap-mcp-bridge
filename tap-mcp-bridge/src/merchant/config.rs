//! Merchant configuration types.
//!
//! This module defines TOML-deserializable configuration structures for merchants.

use std::{
    collections::{HashMap, HashSet},
    net::{Ipv4Addr, Ipv6Addr},
    sync::Arc,
};

use reqwest::{
    Client,
    header::{AUTHORIZATION, HeaderName, HeaderValue},
};
use serde::Deserialize;
use url::{Host, Url};

use crate::{
    error::{BridgeError, Result},
    merchant::oauth2::{TokenCache, TokenGeneration},
    security::LoopbackPolicy,
    transport::http::reject_path_traversal,
};

/// Root merchant configuration.
#[derive(Debug, Clone, Deserialize)]
pub struct MerchantConfig {
    /// Merchant display name.
    pub name: String,

    /// Base URL for the merchant API.
    pub base_url: String,

    /// API version prefix (e.g., "/api/v1").
    #[serde(default)]
    pub api_prefix: String,

    /// Endpoint configuration.
    #[serde(default)]
    pub endpoints: EndpointConfig,

    /// Field mapping configuration.
    #[serde(default)]
    pub field_mappings: FieldMappingConfig,

    /// Authentication configuration.
    #[serde(default)]
    pub auth: Option<AuthConfig>,

    /// Pagination style.
    #[serde(default)]
    pub pagination: PaginationStyle,
}

impl Default for MerchantConfig {
    fn default() -> Self {
        Self {
            name: "Default Merchant".to_owned(),
            base_url: String::new(),
            api_prefix: String::new(),
            endpoints: EndpointConfig::default(),
            field_mappings: FieldMappingConfig::default(),
            auth: None,
            pagination: PaginationStyle::default(),
        }
    }
}

impl MerchantConfig {
    /// Validates the merchant configuration for security issues.
    ///
    /// This method checks for:
    /// - Base URL must be HTTPS (not HTTP)
    /// - Base URL must not be localhost or loopback addresses, unless `TAP_ALLOW_LOOPBACK=1` admits
    ///   `http` or `https` to `localhost` or `127.0.0.1` for local development
    /// - Endpoint templates must not contain path traversal sequences
    /// - Field mapping names must not contain injection patterns
    /// - Environment variable names in auth config must be alphanumeric and must not start with
    ///   `TAP_`, the prefix of this bridge's own settings
    ///
    /// # Errors
    ///
    /// Returns `BridgeError::MerchantConfigError` if any validation fails.
    ///
    /// # Examples
    ///
    /// ```
    /// use tap_mcp_bridge::merchant::MerchantConfig;
    ///
    /// let toml = r#"
    ///     name = "Test"
    ///     base_url = "https://api.example.com"
    /// "#;
    ///
    /// let config: MerchantConfig = toml::from_str(toml).unwrap();
    /// assert!(config.validate().is_ok());
    /// ```
    pub fn validate(&self) -> Result<()> {
        self.validate_with(LoopbackPolicy::from_env())
    }

    fn validate_with(&self, loopback: LoopbackPolicy) -> Result<()> {
        // Validate base_url if not empty (empty is allowed for default config)
        if !self.base_url.is_empty() {
            self.validate_base_url(loopback)?;
        }

        if !self.api_prefix.is_empty() {
            validate_api_prefix(&self.api_prefix)?;
        }

        // Validate endpoint templates
        self.endpoints.validate()?;

        // Validate field mappings
        self.field_mappings.validate()?;

        // Validate auth configuration
        if let Some(ref auth) = self.auth {
            auth.validate_with(loopback)?;
            if self.base_url.is_empty() {
                return Err(BridgeError::MerchantConfigError(NO_BASE_URL.to_owned()));
            }
        }

        Ok(())
    }

    /// Validates the base URL.
    fn validate_base_url(&self, loopback: LoopbackPolicy) -> Result<()> {
        validate_https_url("base_url", &self.base_url, loopback)
    }
}

/// HTTPS URL validator used for `base_url`.
///
/// Rejects:
/// - non-HTTPS schemes
/// - loopback hosts in any spelling (`localhost`, `127.0.0.0/8`, `::1`, IPv4-mapped IPv6 loopback
///   such as `::ffff:127.0.0.1`)
/// - the unspecified address (`0.0.0.0`, `::`)
/// - URLs that embed userinfo (`https://user:pass@host`)
/// - explicit port `0`
///
/// The loopback policy relaxes the first two rules for the hosts it admits.
fn validate_https_url(label: &str, url_str: &str, loopback: LoopbackPolicy) -> Result<()> {
    let url = Url::parse(url_str).map_err(|e| {
        BridgeError::MerchantConfigError(format!("invalid {label} '{url_str}': {e}"))
    })?;

    let admitted = url.host_str().is_some_and(|host| loopback.admits(host));

    if url.scheme() != "https" && !(admitted && url.scheme() == "http") {
        return Err(BridgeError::MerchantConfigError(format!(
            "{label} must use HTTPS, got: {}",
            url.scheme()
        )));
    }

    if !url.username().is_empty() || url.password().is_some() {
        return Err(BridgeError::MerchantConfigError(format!(
            "{label} must not contain userinfo (username/password)"
        )));
    }

    if url.port() == Some(0) {
        return Err(BridgeError::MerchantConfigError(format!("{label} must not use port 0")));
    }

    if let Some(host) = url.host()
        && !admitted
        && host_is_disallowed(&host)
    {
        return Err(BridgeError::MerchantConfigError(format!(
            "{label} must not be localhost, loopback, or unspecified address: {host}"
        )));
    }

    Ok(())
}

/// Returns `true` if `host` is a forbidden destination for outbound TAP traffic.
///
/// Catches every spelling of loopback (`localhost`, `127.0.0.0/8`, `::1`,
/// IPv4-mapped IPv6 loopback) and the unspecified addresses `0.0.0.0` / `::`.
fn host_is_disallowed(host: &Host<&str>) -> bool {
    match *host {
        Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
        Host::Ipv4(addr) => addr.is_loopback() || addr == Ipv4Addr::UNSPECIFIED,
        Host::Ipv6(addr) => {
            if addr.is_loopback() || addr == Ipv6Addr::UNSPECIFIED {
                return true;
            }
            addr.to_ipv4_mapped()
                .is_some_and(|v4| v4.is_loopback() || v4 == Ipv4Addr::UNSPECIFIED)
        }
    }
}

/// Endpoint path overrides.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct EndpointConfig {
    /// Catalog endpoint of the browse tool (default: "/catalog").
    pub catalog: Option<String>,

    /// Products list endpoint (default: "/products").
    pub products: Option<String>,

    /// Single product endpoint template (default: "/products/{id}").
    /// Use `{id}` as placeholder for product ID.
    pub product: Option<String>,

    /// Cart endpoint (default: "/cart").
    pub cart: Option<String>,

    /// Add to cart endpoint (default: "/cart/add").
    pub add_to_cart: Option<String>,

    /// Cart item endpoint template (default: "/cart/items/{id}").
    pub cart_item: Option<String>,

    /// Orders endpoint (default: "/orders").
    pub orders: Option<String>,

    /// Single order endpoint template (default: "/orders/{id}").
    pub order: Option<String>,

    /// Checkout/payment endpoint (default: "/checkout").
    pub checkout: Option<String>,
}

impl EndpointConfig {
    /// Validates endpoint templates for security issues.
    ///
    /// Checks that endpoint templates:
    /// - Do not contain path traversal sequences (`..`, `//`)
    /// - Do not start with absolute paths on Windows (`C:`, `D:`, etc.)
    /// - Start with `/` (relative paths only)
    /// - Do not contain NUL bytes, query strings (`?`), fragments (`#`), or whitespace
    /// - Use braces only as `{id}`, which `product`, `cart_item` and `order` require, `cart` allows
    ///   and the other endpoints must not contain
    ///
    /// # Errors
    ///
    /// Returns `BridgeError::MerchantConfigError` if any endpoint is invalid.
    pub fn validate(&self) -> Result<()> {
        let endpoints = [
            ("catalog", &self.catalog, IdSlot::Forbidden),
            ("products", &self.products, IdSlot::Forbidden),
            ("product", &self.product, IdSlot::Required),
            ("cart", &self.cart, IdSlot::Optional),
            ("add_to_cart", &self.add_to_cart, IdSlot::Forbidden),
            ("cart_item", &self.cart_item, IdSlot::Required),
            ("orders", &self.orders, IdSlot::Forbidden),
            ("order", &self.order, IdSlot::Required),
            ("checkout", &self.checkout, IdSlot::Forbidden),
        ];

        for (name, endpoint, slot) in endpoints {
            if let Some(path) = endpoint {
                validate_template(name, path, slot)?;
            }
        }

        Ok(())
    }
}

/// Whether an endpoint template takes the `{id}` placeholder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IdSlot {
    Required,
    Optional,
    Forbidden,
}

/// Validates an endpoint template and its use of `{id}`.
pub(crate) fn validate_template(name: &str, path: &str, slot: IdSlot) -> Result<()> {
    validate_endpoint_path(name, path)?;
    let has_id = path.contains("{id}");
    let rule = if path.replace("{id}", "").contains(['{', '}']) {
        "may use braces only as '{id}'"
    } else if has_id && slot == IdSlot::Forbidden {
        "must not contain '{id}'"
    } else if !has_id && slot == IdSlot::Required {
        "must contain '{id}'"
    } else {
        return Ok(());
    };
    Err(BridgeError::MerchantConfigError(format!("endpoint '{name}' {rule}: {path}")))
}

/// Validates a prefix, which is put before every endpoint path.
fn validate_api_prefix(prefix: &str) -> Result<()> {
    validate_template("api_prefix", prefix, IdSlot::Forbidden)?;
    if prefix.ends_with('/') {
        return Err(BridgeError::MerchantConfigError(format!(
            "api_prefix must not end with '/': {prefix}"
        )));
    }
    Ok(())
}

/// Validates an endpoint path template for security issues.
pub(crate) fn validate_endpoint_path(name: &str, path: &str) -> Result<()> {
    // Check for path traversal
    if path.contains("..") {
        return Err(BridgeError::MerchantConfigError(format!(
            "endpoint '{name}' contains path traversal sequence '..': {path}"
        )));
    }

    // Check for double slashes (can be used for path confusion)
    if path.contains("//") {
        return Err(BridgeError::MerchantConfigError(format!(
            "endpoint '{name}' contains double slash '//': {path}"
        )));
    }

    // Check for absolute Windows paths
    if path.len() >= 2 && path.chars().nth(1) == Some(':') {
        return Err(BridgeError::MerchantConfigError(format!(
            "endpoint '{name}' appears to be an absolute Windows path: {path}"
        )));
    }

    // Must start with /
    if !path.starts_with('/') {
        return Err(BridgeError::MerchantConfigError(format!(
            "endpoint '{name}' must start with '/': {path}"
        )));
    }

    // Reject NUL bytes (undefined wire behavior).
    if path.contains('\0') {
        return Err(BridgeError::MerchantConfigError(format!(
            "endpoint '{name}' contains null byte"
        )));
    }

    // Endpoint templates are paths only; query parameters are appended by
    // `build_url_with_query` and fragments are not server-visible.
    if path.contains('?') {
        return Err(BridgeError::MerchantConfigError(format!(
            "endpoint '{name}' must not contain query string '?': {path}"
        )));
    }

    if path.contains('#') {
        return Err(BridgeError::MerchantConfigError(format!(
            "endpoint '{name}' must not contain fragment '#': {path}"
        )));
    }

    if path.chars().any(char::is_whitespace) {
        return Err(BridgeError::MerchantConfigError(format!(
            "endpoint '{name}' must not contain whitespace: {path}"
        )));
    }

    // What every request refuses must not load.
    reject_path_traversal(path).map_err(|_| {
        BridgeError::MerchantConfigError(format!(
            "endpoint '{name}' contains a segment or character no request may carry: {path:?}"
        ))
    })
}

/// Field name mappings.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct FieldMappingConfig {
    /// Request field mappings (standard -> merchant).
    #[serde(default)]
    pub request: HashMap<String, String>,

    /// Response field mappings (merchant -> standard).
    #[serde(default)]
    pub response: HashMap<String, String>,
}

/// Forbidden field names that could indicate injection attempts.
const FORBIDDEN_FIELD_NAMES: &[&str] = &[
    "__proto__",
    "constructor",
    "prototype",
    "__defineGetter__",
    "__defineSetter__",
    "__lookupGetter__",
    "__lookupSetter__",
];

impl FieldMappingConfig {
    /// Validates field mapping names for security issues.
    ///
    /// Checks that field mapping names:
    /// - Are not empty
    /// - Do not contain JavaScript prototype pollution patterns (case-insensitive)
    /// - Do not contain SQL-like injection patterns
    /// - Do not contain null bytes
    ///
    /// # Errors
    ///
    /// Returns `BridgeError::MerchantConfigError` if any field name is invalid.
    pub fn validate(&self) -> Result<()> {
        for (key, value) in &self.request {
            validate_field_name("request key", key)?;
            validate_field_name("request value", value)?;
        }

        for (key, value) in &self.response {
            validate_field_name("response key", key)?;
            validate_field_name("response value", value)?;
        }

        ensure_distinct_values("request", &self.request)?;
        ensure_distinct_values("response", &self.response)
    }
}

/// Refuses a table that renames two fields to one name, which would drop a value.
pub(crate) fn ensure_distinct_values(
    table: &str,
    mappings: &HashMap<String, String>,
) -> Result<()> {
    let mut seen = HashSet::new();
    match mappings.values().find(|value| !seen.insert(value.as_str())) {
        None => Ok(()),
        Some(value) => Err(BridgeError::MerchantConfigError(format!(
            "{table} field mappings use '{value}' twice"
        ))),
    }
}

/// Validates a field name for security issues.
pub(crate) fn validate_field_name(context: &str, name: &str) -> Result<()> {
    // Empty field names produce invalid JSON keys.
    if name.is_empty() {
        return Err(BridgeError::MerchantConfigError(format!("{context} must not be empty")));
    }

    // Check for forbidden names (prototype pollution).
    // Case-insensitive: `__PROTO__` is just as dangerous as `__proto__` once the
    // receiving JS runtime lowercases or normalises before lookup.
    let name_lower = name.to_lowercase();
    if FORBIDDEN_FIELD_NAMES
        .iter()
        .any(|forbidden| forbidden.eq_ignore_ascii_case(&name_lower))
    {
        return Err(BridgeError::MerchantConfigError(format!(
            "{context} contains forbidden name: {name}"
        )));
    }

    // Check for null bytes
    if name.contains('\0') {
        return Err(BridgeError::MerchantConfigError(format!("{context} contains null byte")));
    }

    // Check for SQL-like patterns (basic detection)
    if name_lower.contains("'; drop")
        || name_lower.contains("-- ")
        || name_lower.contains("/*")
        || name_lower.contains("*/")
    {
        return Err(BridgeError::MerchantConfigError(format!(
            "{context} contains suspicious SQL pattern: {name}"
        )));
    }

    Ok(())
}

const NO_BASE_URL: &str = "merchant credentials require a base_url";
const ORIGIN_MISMATCH: &str =
    "merchant_url does not match the merchant's configured base_url; credentials not sent";

/// A merchant's credentials, bound to the origin they were configured for.
///
/// The merchant URL of a request comes from the caller, so credentials are only released to a URL
/// with the same origin as the configured `base_url`. For `OAuth2` this also covers the token
/// request: a foreign URL obtains no token.
#[derive(Debug, Clone, Copy)]
pub struct MerchantAuth<'a> {
    source: &'a AuthSource,
    base_url: &'a str,
}

impl<'a> MerchantAuth<'a> {
    pub(crate) fn new(source: &'a AuthSource, base_url: &'a str) -> Self {
        Self { source, base_url }
    }

    /// Builds the credential header for a request to `url` from the process environment,
    /// fetching an `OAuth2` token over `client` when needed.
    pub(crate) async fn resolve_for(self, client: &Client, url: &Url) -> Result<AuthHeader> {
        self.resolve_for_with(client, url, |name| std::env::var(name).ok()).await
    }

    /// Like [`resolve_for`](Self::resolve_for), reading the secret through `lookup`.
    ///
    /// The origin is checked first, so the secret is not even read for a foreign URL.
    pub(crate) async fn resolve_for_with<F>(
        self,
        client: &Client,
        url: &Url,
        lookup: F,
    ) -> Result<AuthHeader>
    where
        F: Fn(&str) -> Option<String>,
    {
        if self.base_url.is_empty() {
            return Err(BridgeError::MerchantConfigError(NO_BASE_URL.to_owned()));
        }
        if !Url::parse(self.base_url).is_ok_and(|base| base.origin() == url.origin()) {
            return Err(BridgeError::MerchantConfigError(ORIGIN_MISMATCH.to_owned()));
        }
        match self.source {
            AuthSource::Static(config) => config.resolve_with(lookup),
            AuthSource::OAuth2(cache) => cache.authorization(client, lookup).await,
        }
    }

    /// Records that the merchant refused `header`, so that the next call fetches a new token.
    pub(crate) fn refused(self, header: &AuthHeader) {
        if let (AuthSource::OAuth2(cache), Some(generation)) = (self.source, header.generation) {
            cache.invalidate(generation);
        }
    }
}

/// Where a merchant's credentials come from, built once from a validated [`AuthConfig`].
#[derive(Debug, Clone)]
pub(crate) enum AuthSource {
    /// A secret sent as it is.
    Static(AuthConfig),
    /// Bearer tokens obtained with client credentials; clones share the cache.
    OAuth2(Arc<TokenCache>),
}

impl From<&AuthConfig> for AuthSource {
    fn from(config: &AuthConfig) -> Self {
        match config {
            AuthConfig::ApiKey { .. } | AuthConfig::Bearer { .. } => Self::Static(config.clone()),
            AuthConfig::OAuth2ClientCredentials {
                token_url,
                client_id,
                client_secret_env,
                scope,
            } => Self::OAuth2(Arc::new(TokenCache::new(
                token_url.clone(),
                client_id.clone(),
                client_secret_env.clone(),
                scope.clone(),
            ))),
        }
    }
}

/// Reads the secret named by a configuration.
///
/// Fails when the secret is missing or empty, so that a request is never sent without the
/// configured authentication.
pub(crate) fn read_secret<F>(env_var: &str, lookup: F) -> Result<String>
where
    F: Fn(&str) -> Option<String>,
{
    lookup(env_var).filter(|secret| !secret.is_empty()).ok_or_else(|| {
        BridgeError::MerchantConfigError(format!(
            "environment variable {} is not set",
            shown_env_var(env_var)
        ))
    })
}

/// A header value that stays out of `Debug` output, or `None` if `text` cannot be one.
pub(crate) fn sensitive_header(text: &str) -> Option<HeaderValue> {
    let mut value = HeaderValue::from_str(text).ok()?;
    value.set_sensitive(true);
    Some(value)
}

/// Authentication configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AuthConfig {
    /// API key authentication.
    ApiKey {
        /// Header name for the API key.
        header: String,
        /// Environment variable containing the key.
        env_var: String,
    },
    /// Bearer token authentication.
    Bearer {
        /// Environment variable containing the token.
        env_var: String,
    },
    /// `OAuth2` client credentials (RFC 6749 section 4.4): bearer tokens are fetched from
    /// `token_url`, cached until shortly before they expire and sent to the merchant.
    #[serde(rename = "oauth2_client_credentials")]
    OAuth2ClientCredentials {
        /// HTTPS URL of the token endpoint.
        token_url: String,
        /// Client identifier.
        client_id: String,
        /// Environment variable containing the client secret.
        client_secret_env: String,
        /// Space-separated scopes to request (optional).
        #[serde(default)]
        scope: Option<String>,
    },
}

/// Header carrying a merchant credential, ready to attach to a request.
///
/// The value is marked sensitive, so it never shows up in `Debug` output.
#[derive(Debug)]
pub(crate) struct AuthHeader {
    /// Header name.
    pub(crate) name: HeaderName,
    /// Header value holding the secret.
    pub(crate) value: HeaderValue,
    /// Which `OAuth2` token the value holds, if it holds one.
    pub(crate) generation: Option<TokenGeneration>,
}

impl AuthConfig {
    /// Validates authentication configuration for security issues.
    ///
    /// Checks that:
    /// - Environment variable names are alphanumeric with underscores only
    /// - Environment variable names do not start with `TAP_` in any letter case, so that a
    ///   configuration cannot send the bridge's own secrets to a merchant
    /// - Header names do not contain injection characters
    /// - API key headers do not replace a TAP or message framing header
    /// - `OAuth2` `token_url` obeys the rules of `base_url`, `client_id` is printable ASCII and
    ///   `scope` is a space-separated list of RFC 6749 scope tokens
    ///
    /// # Errors
    ///
    /// Returns `BridgeError::MerchantConfigError` if any value is invalid.
    pub fn validate(&self) -> Result<()> {
        self.validate_with(LoopbackPolicy::from_env())
    }

    fn validate_with(&self, loopback: LoopbackPolicy) -> Result<()> {
        match self {
            Self::ApiKey { header, env_var } => {
                validate_env_var_name(env_var)?;
                validate_header_name(header)?;
                reject_reserved_header(header)?;
            }
            Self::Bearer { env_var } => {
                validate_env_var_name(env_var)?;
            }
            Self::OAuth2ClientCredentials { token_url, client_id, client_secret_env, scope } => {
                validate_https_url("token_url", token_url, loopback)?;
                validate_client_id(client_id)?;
                validate_env_var_name(client_secret_env)?;
                if let Some(scope) = scope {
                    validate_scope(scope)?;
                }
            }
        }
        Ok(())
    }

    /// Builds the header from the secret returned by `lookup`, for the static schemes.
    pub(crate) fn resolve_with<F>(&self, lookup: F) -> Result<AuthHeader>
    where
        F: Fn(&str) -> Option<String>,
    {
        // Configurations built in code skip `MerchantConfig::validate`.
        self.validate()?;
        let (env_var, api_key_header) = match self {
            Self::ApiKey { header, env_var } => (env_var, Some(header)),
            Self::Bearer { env_var } => (env_var, None),
            Self::OAuth2ClientCredentials { .. } => {
                return Err(BridgeError::MerchantConfigError(
                    "OAuth2 credentials come from the token endpoint".to_owned(),
                ));
            }
        };
        let secret = read_secret(env_var, lookup)?;

        let (name, text) = match api_key_header {
            Some(header) => {
                let name = HeaderName::from_bytes(header.as_bytes()).map_err(|_| {
                    BridgeError::MerchantConfigError(format!("invalid header name: {header}"))
                })?;
                (name, secret)
            }
            None => (AUTHORIZATION, format!("Bearer {secret}")),
        };

        let value = sensitive_header(&text).ok_or_else(|| {
            BridgeError::MerchantConfigError(format!(
                "environment variable {} is not a valid header value",
                shown_env_var(env_var)
            ))
        })?;

        Ok(AuthHeader { name, value, generation: None })
    }
}

/// Validates an `OAuth2` client identifier: RFC 6749 allows printable ASCII.
fn validate_client_id(client_id: &str) -> Result<()> {
    if client_id.is_empty() || !client_id.bytes().all(|b| matches!(b, b' '..=b'~')) {
        return Err(BridgeError::MerchantConfigError(
            "client_id must be non-empty printable ASCII".to_owned(),
        ));
    }
    Ok(())
}

/// Validates a space-separated scope list against the RFC 6749 scope-token characters.
fn validate_scope(scope: &str) -> Result<()> {
    let is_token = |token: &str| {
        !token.is_empty() && token.bytes().all(|b| matches!(b, b'!' | b'#'..=b'[' | b']'..=b'~'))
    };
    if !scope.split(' ').all(is_token) {
        return Err(BridgeError::MerchantConfigError(
            "scope must be a space-separated list of RFC 6749 scope tokens".to_owned(),
        ));
    }
    Ok(())
}

/// The configured name as errors may show it.
///
/// Errors reach MCP clients, and a secret pasted where the name belongs must not, so only a name
/// in the conventional upper-case form is shown.
fn shown_env_var(name: &str) -> &str {
    let conventional =
        name.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    if conventional {
        name
    } else {
        "named by env_var"
    }
}

/// Validates an environment variable name.
fn validate_env_var_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(BridgeError::MerchantConfigError(
            "environment variable name cannot be empty".to_owned(),
        ));
    }

    // Must be alphanumeric with underscores, starting with letter or underscore
    // We already checked is_empty, so first char exists
    let first_char = name.chars().next().expect("name is not empty");
    if !first_char.is_ascii_alphabetic() && first_char != '_' {
        return Err(BridgeError::MerchantConfigError(
            "environment variable name must start with letter or underscore".to_owned(),
        ));
    }

    for ch in name.chars() {
        if !ch.is_ascii_alphanumeric() && ch != '_' {
            return Err(BridgeError::MerchantConfigError(
                "environment variable name contains invalid character".to_owned(),
            ));
        }
    }

    if name.to_ascii_uppercase().starts_with("TAP_") {
        return Err(BridgeError::MerchantConfigError(format!(
            "environment variable name must not start with TAP_, which is reserved for the \
             bridge's own settings: {}",
            shown_env_var(name)
        )));
    }

    Ok(())
}

/// Validates an HTTP header name.
fn validate_header_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(BridgeError::MerchantConfigError("header name cannot be empty".to_owned()));
    }

    // HTTP header names: token characters per RFC 7230
    for ch in name.chars() {
        if !ch.is_ascii_alphanumeric() && !"-_".contains(ch) {
            return Err(BridgeError::MerchantConfigError(format!(
                "header name contains invalid character '{ch}': {name}"
            )));
        }
    }

    Ok(())
}

/// Headers owned by TAP signing and HTTP framing.
const RESERVED_HEADERS: [&str; 8] = [
    "signature",
    "signature-input",
    "signature-agent",
    "content-digest",
    "content-type",
    "content-length",
    "host",
    "transfer-encoding",
];

/// Rejects a credential header that would collide with one the bridge sets.
fn reject_reserved_header(name: &str) -> Result<()> {
    if RESERVED_HEADERS.iter().any(|reserved| name.eq_ignore_ascii_case(reserved)) {
        return Err(BridgeError::MerchantConfigError(format!("header name is reserved: {name}")));
    }
    Ok(())
}

/// Pagination style used by merchant.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaginationStyle {
    /// Page-based pagination (`page`, `per_page`).
    #[default]
    PageBased,
    /// Offset-based pagination (`offset`, `limit`).
    OffsetBased,
    /// Cursor-based pagination (`cursor`, `limit`).
    CursorBased,
}

#[cfg(test)]
#[expect(
    clippy::unreachable,
    reason = "test code uses unreachable for expected-path assertions"
)]
mod tests {
    use std::assert_matches;

    use super::*;

    #[test]
    fn test_merchant_config_default() {
        let config = MerchantConfig::default();
        assert_eq!(config.name, "Default Merchant");
        assert_eq!(config.base_url, "");
    }

    #[test]
    fn test_merchant_config_from_toml() {
        let toml = r#"
            name = "Test Merchant"
            base_url = "https://api.test.com"
            api_prefix = "/api/v2"
        "#;

        let config: MerchantConfig = toml::from_str(toml).unwrap();
        assert_eq!(config.name, "Test Merchant");
        assert_eq!(config.base_url, "https://api.test.com");
        assert_eq!(config.api_prefix, "/api/v2");
    }

    #[test]
    fn test_endpoint_config_from_toml() {
        let toml = r#"
            name = "Test"
            base_url = "https://test.com"

            [endpoints]
            products = "/catalog"
            product = "/catalog/{id}"
        "#;

        let config: MerchantConfig = toml::from_str(toml).unwrap();
        assert_eq!(config.endpoints.products.as_ref().unwrap(), "/catalog");
        assert_eq!(config.endpoints.product.as_ref().unwrap(), "/catalog/{id}");
    }

    #[test]
    fn test_field_mappings_from_toml() {
        let toml = r#"
            name = "Test"
            base_url = "https://test.com"

            [field_mappings.request]
            consumer_id = "customerId"
            product_id = "sku"

            [field_mappings.response]
            customerId = "consumer_id"
        "#;

        let config: MerchantConfig = toml::from_str(toml).unwrap();
        assert_eq!(&config.field_mappings.request["consumer_id"], "customerId");
        assert_eq!(&config.field_mappings.response["customerId"], "consumer_id");
    }

    #[test]
    fn test_auth_config_api_key() {
        let toml = r#"
            name = "Test"
            base_url = "https://test.com"

            [auth]
            type = "api_key"
            header = "X-API-Key"
            env_var = "MERCHANT_API_KEY"
        "#;

        let config: MerchantConfig = toml::from_str(toml).unwrap();
        let Some(AuthConfig::ApiKey { header, env_var }) = config.auth else {
            unreachable!("expected ApiKey auth config")
        };
        assert_eq!(header, "X-API-Key");
        assert_eq!(env_var, "MERCHANT_API_KEY");
    }

    #[test]
    fn test_auth_config_bearer() {
        let toml = r#"
            name = "Test"
            base_url = "https://test.com"

            [auth]
            type = "bearer"
            env_var = "BEARER_TOKEN"
        "#;

        let config: MerchantConfig = toml::from_str(toml).unwrap();
        let Some(AuthConfig::Bearer { env_var }) = config.auth else {
            unreachable!("expected Bearer auth config")
        };
        assert_eq!(env_var, "BEARER_TOKEN");
    }

    #[test]
    fn test_pagination_style() {
        let toml = r#"
            name = "Test"
            base_url = "https://test.com"
            pagination = "offset_based"
        "#;

        let config: MerchantConfig = toml::from_str(toml).unwrap();
        assert_matches!(config.pagination, PaginationStyle::OffsetBased);
    }

    #[test]
    fn test_pagination_style_default() {
        let toml = r#"
            name = "Test"
            base_url = "https://test.com"
        "#;

        let config: MerchantConfig = toml::from_str(toml).unwrap();
        assert_matches!(config.pagination, PaginationStyle::PageBased);
    }

    #[test]
    fn test_complete_config() {
        let toml = r#"
            name = "ACME Store"
            base_url = "https://api.acme.com"
            api_prefix = "/api/v2"
            pagination = "offset_based"

            [endpoints]
            products = "/catalog"
            product = "/catalog/{id}"
            cart = "/basket"
            add_to_cart = "/basket/add"

            [field_mappings.request]
            consumer_id = "customerId"
            product_id = "sku"

            [field_mappings.response]
            customerId = "consumer_id"
            sku = "product_id"

            [auth]
            type = "api_key"
            header = "X-ACME-Key"
            env_var = "ACME_API_KEY"
        "#;

        let config: MerchantConfig = toml::from_str(toml).unwrap();
        assert_eq!(config.name, "ACME Store");
        assert_eq!(config.api_prefix, "/api/v2");
        assert!(config.endpoints.products.is_some());
        assert!(config.field_mappings.request.contains_key("consumer_id"));
        assert!(config.auth.is_some());
        assert_matches!(config.pagination, PaginationStyle::OffsetBased);
    }

    #[test]
    fn test_invalid_toml_syntax() {
        let toml = "name = unclosed string";
        let result: std::result::Result<MerchantConfig, _> = toml::from_str(toml);
        assert!(result.is_err());
    }

    #[test]
    fn test_missing_required_name() {
        let toml = r#"
            base_url = "https://test.com"
        "#;
        let result: std::result::Result<MerchantConfig, _> = toml::from_str(toml);
        assert!(result.is_err());
    }

    #[test]
    fn test_missing_required_base_url() {
        let toml = r#"
            name = "Test"
        "#;
        let result: std::result::Result<MerchantConfig, _> = toml::from_str(toml);
        assert!(result.is_err());
    }

    #[test]
    fn test_empty_field_mappings() {
        let config = FieldMappingConfig::default();
        assert!(config.request.is_empty());
        assert!(config.response.is_empty());
    }

    #[test]
    fn test_endpoint_config_default() {
        let config = EndpointConfig::default();
        assert!(config.products.is_none());
        assert!(config.product.is_none());
        assert!(config.cart.is_none());
    }

    #[test]
    fn test_pagination_cursor_based() {
        let toml = r#"
            name = "Test"
            base_url = "https://test.com"
            pagination = "cursor_based"
        "#;

        let config: MerchantConfig = toml::from_str(toml).unwrap();
        assert_matches!(config.pagination, PaginationStyle::CursorBased);
    }

    #[test]
    fn test_empty_api_prefix_default() {
        let config = MerchantConfig::default();
        assert_eq!(config.api_prefix, "");
    }

    #[test]
    fn test_none_auth_config() {
        let config = MerchantConfig::default();
        assert!(config.auth.is_none());
    }

    #[test]
    fn test_all_endpoints_configured() {
        let toml = r#"
            name = "Full Endpoints"
            base_url = "https://test.com"

            [endpoints]
            products = "/p"
            product = "/p/{id}"
            cart = "/c"
            add_to_cart = "/c/add"
            cart_item = "/c/i/{id}"
            orders = "/o"
            order = "/o/{id}"
            checkout = "/ch"
        "#;

        let config: MerchantConfig = toml::from_str(toml).unwrap();
        assert!(config.endpoints.products.is_some());
        assert!(config.endpoints.product.is_some());
        assert!(config.endpoints.cart.is_some());
        assert!(config.endpoints.add_to_cart.is_some());
        assert!(config.endpoints.cart_item.is_some());
        assert!(config.endpoints.orders.is_some());
        assert!(config.endpoints.order.is_some());
        assert!(config.endpoints.checkout.is_some());
    }

    // Security validation tests

    #[test]
    fn test_validate_valid_config() {
        let toml = r#"
            name = "Valid Config"
            base_url = "https://api.example.com"

            [endpoints]
            products = "/catalog"
            product = "/catalog/{id}"
        "#;

        let config: MerchantConfig = toml::from_str(toml).unwrap();
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_validate_http_base_url_rejected() {
        let config = MerchantConfig {
            name: "Test".to_owned(),
            base_url: "http://api.example.com".to_owned(),
            ..Default::default()
        };

        let result = config.validate_with(LoopbackPolicy::Deny);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.to_string().contains("HTTPS"));
    }

    #[test]
    fn test_validate_localhost_base_url_rejected() {
        let config = MerchantConfig {
            name: "Test".to_owned(),
            base_url: "https://localhost/api".to_owned(),
            ..Default::default()
        };

        let result = config.validate_with(LoopbackPolicy::Deny);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.to_string().contains("localhost"));
    }

    #[test]
    fn test_validate_loopback_base_url_rejected() {
        let config = MerchantConfig {
            name: "Test".to_owned(),
            base_url: "https://127.0.0.1/api".to_owned(),
            ..Default::default()
        };

        let result = config.validate_with(LoopbackPolicy::Deny);
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_path_traversal_endpoint_rejected() {
        let config = MerchantConfig {
            name: "Test".to_owned(),
            base_url: "https://api.example.com".to_owned(),
            endpoints: EndpointConfig {
                products: Some("/../../../etc/passwd".to_owned()),
                ..Default::default()
            },
            ..Default::default()
        };

        let result = config.validate();
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.to_string().contains("path traversal"));
    }

    #[test]
    fn test_validate_double_slash_endpoint_rejected() {
        let config = MerchantConfig {
            name: "Test".to_owned(),
            base_url: "https://api.example.com".to_owned(),
            endpoints: EndpointConfig {
                products: Some("//evil.com/products".to_owned()),
                ..Default::default()
            },
            ..Default::default()
        };

        let result = config.validate();
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.to_string().contains("double slash"));
    }

    #[test]
    fn test_validate_endpoint_must_start_with_slash() {
        let config = MerchantConfig {
            name: "Test".to_owned(),
            base_url: "https://api.example.com".to_owned(),
            endpoints: EndpointConfig {
                products: Some("products".to_owned()),
                ..Default::default()
            },
            ..Default::default()
        };

        let result = config.validate();
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.to_string().contains("must start with '/'"));
    }

    #[test]
    fn test_validate_prototype_pollution_field_rejected() {
        let mut request = HashMap::new();
        request.insert("__proto__".to_owned(), "malicious".to_owned());

        let config = MerchantConfig {
            name: "Test".to_owned(),
            base_url: "https://api.example.com".to_owned(),
            field_mappings: FieldMappingConfig { request, response: HashMap::new() },
            ..Default::default()
        };

        let result = config.validate();
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.to_string().contains("forbidden name"));
    }

    #[test]
    fn test_loopback_policy_admits_only_named_loopback_hosts() {
        let config =
            |base_url: &str| MerchantConfig { base_url: base_url.to_owned(), ..Default::default() };

        for url in ["http://127.0.0.1:8080", "https://localhost/api"] {
            assert!(config(url).validate_with(LoopbackPolicy::AllowPlainHttp).is_ok(), "{url}");
            assert!(config(url).validate_with(LoopbackPolicy::Deny).is_err(), "{url}");
        }
        for url in ["http://[::1]:8080", "https://0.0.0.0", "http://merchant.example"] {
            assert!(config(url).validate_with(LoopbackPolicy::AllowPlainHttp).is_err(), "{url}");
        }
    }

    #[test]
    fn test_validate_null_byte_field_rejected() {
        let mut request = HashMap::new();
        request.insert("field\0name".to_owned(), "value".to_owned());

        let config = MerchantConfig {
            name: "Test".to_owned(),
            base_url: "https://api.example.com".to_owned(),
            field_mappings: FieldMappingConfig { request, response: HashMap::new() },
            ..Default::default()
        };

        let result = config.validate();
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.to_string().contains("null byte"));
    }

    #[test]
    fn test_validate_env_var_name_invalid_chars() {
        let config = MerchantConfig {
            name: "Test".to_owned(),
            base_url: "https://api.example.com".to_owned(),
            auth: Some(AuthConfig::ApiKey {
                header: "X-API-Key".to_owned(),
                env_var: "MY-ENV-VAR".to_owned(), // Invalid: contains hyphen
            }),
            ..Default::default()
        };

        let result = config.validate();
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.to_string().contains("invalid character"));
    }

    #[test]
    fn test_validate_header_name_invalid_chars() {
        let config = MerchantConfig {
            name: "Test".to_owned(),
            base_url: "https://api.example.com".to_owned(),
            auth: Some(AuthConfig::ApiKey {
                header: "X-API:Key".to_owned(), // Invalid: contains colon
                env_var: "API_KEY".to_owned(),
            }),
            ..Default::default()
        };

        let result = config.validate();
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.to_string().contains("invalid character"));
    }

    #[test]
    fn test_validate_empty_base_url_allowed() {
        // Default config has empty base_url, which is allowed
        let config = MerchantConfig::default();
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_validate_valid_auth_configs() {
        // Valid API Key
        let config = MerchantConfig {
            name: "Test".to_owned(),
            base_url: "https://api.example.com".to_owned(),
            auth: Some(AuthConfig::ApiKey {
                header: "X-API-Key".to_owned(),
                env_var: "MY_API_KEY".to_owned(),
            }),
            ..Default::default()
        };
        assert!(config.validate().is_ok());

        // Valid Bearer
        let config = MerchantConfig {
            name: "Test".to_owned(),
            base_url: "https://api.example.com".to_owned(),
            auth: Some(AuthConfig::Bearer { env_var: "BEARER_TOKEN".to_owned() }),
            ..Default::default()
        };
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_validate_env_var_starts_with_number_rejected() {
        let config = MerchantConfig {
            name: "Test".to_owned(),
            base_url: "https://api.example.com".to_owned(),
            auth: Some(AuthConfig::Bearer { env_var: "1_INVALID_VAR".to_owned() }),
            ..Default::default()
        };

        let result = config.validate();
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.to_string().contains("must start with letter"));
    }

    #[test]
    fn test_validate_sql_injection_field_rejected() {
        let mut request = HashMap::new();
        request.insert("field'; DROP TABLE users-- ".to_owned(), "value".to_owned());

        let config = MerchantConfig {
            name: "Test".to_owned(),
            base_url: "https://api.example.com".to_owned(),
            field_mappings: FieldMappingConfig { request, response: HashMap::new() },
            ..Default::default()
        };

        let result = config.validate();
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.to_string().contains("SQL pattern"));
    }

    // Regression tests for issue #150 — validator hardening.

    fn config_with_base_url(base_url: &str) -> MerchantConfig {
        MerchantConfig {
            name: "Test".to_owned(),
            base_url: base_url.to_owned(),
            ..Default::default()
        }
    }

    fn config_with_endpoint(path: &str) -> MerchantConfig {
        MerchantConfig {
            name: "Test".to_owned(),
            base_url: "https://api.example.com".to_owned(),
            endpoints: EndpointConfig { products: Some(path.to_owned()), ..Default::default() },
            ..Default::default()
        }
    }

    fn config_with_field_request_key(key: &str) -> MerchantConfig {
        let mut request = HashMap::new();
        request.insert(key.to_owned(), "value".to_owned());
        MerchantConfig {
            name: "Test".to_owned(),
            base_url: "https://api.example.com".to_owned(),
            field_mappings: FieldMappingConfig { request, response: HashMap::new() },
            ..Default::default()
        }
    }

    #[test]
    fn test_validate_base_url_rejects_unspecified_v4() {
        let result = config_with_base_url("https://0.0.0.0").validate();
        assert!(result.is_err(), "0.0.0.0 should be rejected");
        assert!(result.unwrap_err().to_string().contains("unspecified address"));
    }

    #[test]
    fn test_validate_base_url_rejects_ipv4_mapped_ipv6_loopback() {
        let result = config_with_base_url("https://[::ffff:7f00:1]").validate();
        assert!(result.is_err(), "IPv4-mapped IPv6 loopback should be rejected");
    }

    #[test]
    fn test_validate_base_url_rejects_userinfo() {
        let result = config_with_base_url("https://user:pass@merchant.example.com").validate();
        assert!(result.is_err(), "URL with userinfo should be rejected");
        assert!(result.unwrap_err().to_string().contains("userinfo"));
    }

    #[test]
    fn test_validate_base_url_rejects_127_x_loopback() {
        let result = config_with_base_url("https://127.10.20.30/api").validate();
        assert!(result.is_err(), "127.0.0.0/8 loopback range should be rejected");
    }

    #[test]
    fn test_validate_base_url_rejects_bracketed_ipv6_loopback() {
        let result = config_with_base_url("https://[::1]/api").validate();
        assert!(result.is_err(), "[::1] should be rejected");
    }

    #[test]
    fn test_validate_base_url_rejects_port_zero() {
        let result = config_with_base_url("https://merchant.example.com:0/api").validate();
        assert!(result.is_err(), "port 0 should be rejected");
        assert!(result.unwrap_err().to_string().contains("port 0"));
    }

    #[test]
    fn test_validate_endpoint_rejects_null_byte() {
        let result = config_with_endpoint("/products\0evil").validate();
        assert!(result.is_err(), "endpoint with NUL byte should be rejected");
        assert!(result.unwrap_err().to_string().contains("null byte"));
    }

    #[test]
    fn test_validate_endpoint_rejects_query_string() {
        let result = config_with_endpoint("/products?inject=1").validate();
        assert!(result.is_err(), "endpoint with query string should be rejected");
        assert!(result.unwrap_err().to_string().contains("query string"));
    }

    #[test]
    fn test_validate_endpoint_rejects_fragment() {
        let result = config_with_endpoint("/products#fragment").validate();
        assert!(result.is_err(), "endpoint with fragment should be rejected");
        assert!(result.unwrap_err().to_string().contains("fragment"));
    }

    #[test]
    fn test_validate_endpoint_rejects_whitespace() {
        let result = config_with_endpoint("/prod ucts").validate();
        assert!(result.is_err(), "endpoint with whitespace should be rejected");
        assert!(result.unwrap_err().to_string().contains("whitespace"));
    }

    #[test]
    fn test_validate_field_name_uppercase_proto_rejected() {
        let result = config_with_field_request_key("__PROTO__").validate();
        assert!(result.is_err(), "uppercase __PROTO__ should be rejected (case-insensitive)");
        assert!(result.unwrap_err().to_string().contains("forbidden name"));
    }

    #[test]
    fn test_validate_field_name_mixed_case_constructor_rejected() {
        let result = config_with_field_request_key("Constructor").validate();
        assert!(result.is_err(), "mixed-case Constructor should be rejected");
    }

    #[test]
    fn test_validate_field_name_empty_rejected() {
        let result = config_with_field_request_key("").validate();
        assert!(result.is_err(), "empty field name should be rejected");
        assert!(result.unwrap_err().to_string().contains("must not be empty"));
    }

    #[tokio::test]
    async fn test_resolve_for_releases_credentials_only_to_the_base_url_origin() {
        let source = AuthSource::from(&AuthConfig::Bearer { env_var: "TOKEN".to_owned() });
        let auth = MerchantAuth::new(&source, "https://api.example.com/v1");
        let client = Client::new();
        let resolve = async |url: &str| {
            let url = Url::parse(url).unwrap();
            auth.resolve_for_with(&client, &url, |_| Some("s3cr3t".to_owned())).await
        };

        for same in ["https://api.example.com", "https://API.example.com:443/other"] {
            assert!(resolve(same).await.is_ok(), "{same}");
        }
        for foreign in [
            "https://attacker.example",
            "https://api.example.com.attacker.example",
            "https://sub.api.example.com",
            "https://api.example.com:8443",
            "http://api.example.com",
        ] {
            let error = resolve(foreign).await.unwrap_err().to_string();
            assert!(error.contains(ORIGIN_MISMATCH), "{foreign}: {error}");
            assert!(!error.contains("attacker") && !error.contains("s3cr3t"), "{error}");
        }
    }

    #[tokio::test]
    async fn test_resolve_for_without_usable_base_url_does_not_read_the_secret() {
        let source = AuthSource::from(&AuthConfig::Bearer { env_var: "TOKEN".to_owned() });
        let client = Client::new();
        let url = Url::parse("https://api.example.com").unwrap();

        for base_url in ["", "not a url", "data:text/plain,x"] {
            let result = MerchantAuth::new(&source, base_url)
                .resolve_for_with(&client, &url, |_| unreachable!("secret read for {base_url}"))
                .await;
            assert!(result.is_err(), "{base_url}");
        }
    }

    #[test]
    fn test_errors_do_not_echo_a_secret_given_as_env_var() {
        for pasted in ["sk-live-9f8e7d", "9f8e7d", "sk_live_9f8e7d"] {
            let auth = AuthConfig::Bearer { env_var: pasted.to_owned() };

            let error = auth.resolve_with(|_| None).unwrap_err().to_string();
            assert!(!error.contains("9f8e7d"), "{error}");
        }
    }

    #[test]
    fn test_auth_requires_base_url() {
        let config = MerchantConfig {
            auth: Some(AuthConfig::Bearer { env_var: "TOKEN".to_owned() }),
            ..Default::default()
        };

        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains(NO_BASE_URL), "{error}");
    }

    #[test]
    fn test_resolve_with_rejects_reserved_header_of_unvalidated_config() {
        let auth = AuthConfig::ApiKey { header: "Signature".to_owned(), env_var: "KEY".to_owned() };

        assert!(auth.resolve_with(|_| Some("k".to_owned())).is_err());
    }

    #[test]
    fn test_resolve_with_bearer_marks_value_sensitive() {
        let auth = AuthConfig::Bearer { env_var: "TOKEN".to_owned() };
        let header = auth.resolve_with(|_| Some("s3cr3t".to_owned())).unwrap();
        assert_eq!(header.name, AUTHORIZATION);
        assert_eq!(header.value, "Bearer s3cr3t");
        assert!(!format!("{header:?}").contains("s3cr3t"));
    }

    #[test]
    fn test_resolve_with_api_key_uses_configured_header() {
        let auth = AuthConfig::ApiKey { header: "X-Api-Key".to_owned(), env_var: "KEY".to_owned() };
        let header = auth.resolve_with(|name| (name == "KEY").then(|| "k".to_owned())).unwrap();
        assert_eq!(header.name.as_str(), "x-api-key");
        assert_eq!(header.value, "k");
    }

    #[test]
    fn test_resolve_with_missing_empty_or_invalid_secret_fails_closed() {
        let auth = AuthConfig::Bearer { env_var: "TOKEN".to_owned() };
        for secret in [None, Some(""), Some("s3cr3t\r\nX: y")] {
            let error = auth.resolve_with(|_| secret.map(str::to_owned)).unwrap_err();
            assert_matches!(error, BridgeError::MerchantConfigError(_), "{error:?}");
            assert!(!error.to_string().contains("s3cr3t"), "{error}");
        }
    }
}
