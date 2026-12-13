//! Merchant configurations the server applies to its tool calls, chosen by URL origin and handed
//! out under the server-wide rate limit.

use std::{collections::HashMap, env, ffi::OsStr};

use anyhow::{Context, Result, bail};
use tap_mcp_bridge::{
    DefaultMerchant,
    merchant::AuthConfig,
    security::{RateLimitConfig, RateLimiter},
};
use tracing::info;
use url::Url;

/// Path list of merchant TOML files.
const CONFIGS_VAR: &str = "TAP_MERCHANT_CONFIGS";

/// Configured merchants keyed by the origin of their `base_url`.
///
/// Any other origin gets the default merchant, which carries no credentials. A merchant is only
/// obtainable through [`Self::admit`], so no tool call can skip the rate limit.
#[derive(Debug)]
pub struct MerchantRegistry {
    by_origin: HashMap<String, DefaultMerchant>,
    fallback: DefaultMerchant,
    limiter: RateLimiter,
}

impl Default for MerchantRegistry {
    fn default() -> Self {
        Self::new(HashMap::new())
    }
}

impl MerchantRegistry {
    fn new(by_origin: HashMap<String, DefaultMerchant>) -> Self {
        Self {
            by_origin,
            fallback: DefaultMerchant::new(),
            limiter: RateLimiter::new(RateLimitConfig::default()),
        }
    }

    /// Loads the files listed in `TAP_MERCHANT_CONFIGS`; unset or empty means none.
    ///
    /// # Errors
    ///
    /// Returns an error if a file cannot be loaded, has no `base_url`, or repeats the origin of
    /// another file.
    pub fn from_env() -> Result<Self> {
        Self::load(&env::var_os(CONFIGS_VAR).unwrap_or_default())
    }

    fn load(path_list: &OsStr) -> Result<Self> {
        let mut by_origin = HashMap::new();
        for path in env::split_paths(path_list).filter(|path| !path.as_os_str().is_empty()) {
            let file = path.display();
            let merchant = DefaultMerchant::from_file(&path)
                .with_context(|| format!("{CONFIGS_VAR}: cannot load {file}"))?;
            let base_url = &merchant.config().base_url;
            if base_url.is_empty() {
                bail!("{CONFIGS_VAR}: {file} has no base_url");
            }
            let origin = Url::parse(base_url)
                .with_context(|| format!("{CONFIGS_VAR}: invalid base_url in {file}"))?
                .origin()
                .ascii_serialization();
            // Makes a misspelled `[auth]` table visible; neither the name nor the secret is logged.
            let auth = match merchant.config().auth {
                Some(AuthConfig::ApiKey { .. }) => "api_key",
                Some(AuthConfig::Bearer { .. }) => "bearer",
                Some(AuthConfig::OAuth2ClientCredentials { .. }) => "oauth2_client_credentials",
                None => "none",
            };
            info!(origin = %origin, auth, "merchant configuration loaded");
            if by_origin.insert(origin.clone(), merchant).is_some() {
                bail!("{CONFIGS_VAR}: {file} repeats the origin {origin} of another file");
            }
        }
        Ok(Self::new(by_origin))
    }

    /// Takes a token from the server-wide limit and returns the merchant for `merchant_url`.
    ///
    /// # Errors
    ///
    /// Returns `BridgeError::RateLimitExceeded` if no token is left.
    pub async fn admit(&self, merchant_url: &str) -> tap_mcp_bridge::Result<&DefaultMerchant> {
        self.limiter.acquire().await?;
        Ok(self.for_url(merchant_url))
    }

    /// Returns the merchant configured for the origin of `merchant_url`, or the default one.
    fn for_url(&self, merchant_url: &str) -> &DefaultMerchant {
        Url::parse(merchant_url)
            .ok()
            .and_then(|url| self.by_origin.get(&url.origin().ascii_serialization()))
            .unwrap_or(&self.fallback)
    }
}
