//! Components of a request URL that an RFC 9421 signature covers.

use url::Url;

use crate::error::{BridgeError, Result};

/// The `@authority`, `@path` and `@query` of the URL a request is sent to.
///
/// Built only from a parsed [`Url`], so that the signed values are the ones that reach the wire.
///
/// # Examples
///
/// ```
/// use tap_mcp_bridge::tap::RequestTarget;
/// use url::Url;
///
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let url = Url::parse("https://merchant.example.com:8443/cart?id=1")?;
/// let target = RequestTarget::try_from(&url)?;
/// assert_eq!(target.authority(), "merchant.example.com:8443");
/// assert_eq!(target.path(), "/cart");
/// assert_eq!(target.query(), "?id=1");
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestTarget {
    authority: String,
    path: String,
    query: String,
}

impl RequestTarget {
    /// Returns the host, with the port when it is not the scheme default.
    #[must_use]
    pub fn authority(&self) -> &str {
        &self.authority
    }

    /// Returns the percent-encoded path.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Returns `?` followed by the query, or `?` alone when there is none.
    #[must_use]
    pub fn query(&self) -> &str {
        &self.query
    }
}

impl TryFrom<&Url> for RequestTarget {
    type Error = BridgeError;

    fn try_from(url: &Url) -> Result<Self> {
        let host = url
            .host_str()
            .ok_or_else(|| BridgeError::InvalidMerchantUrl("URL has no host".to_owned()))?;
        let authority = url.port().map_or_else(|| host.to_owned(), |port| format!("{host}:{port}"));
        Ok(Self {
            authority,
            path: url.path().to_owned(),
            query: format!("?{}", url.query().unwrap_or_default()),
        })
    }
}

/// Target of a literal URL, for tests.
#[cfg(test)]
pub(crate) fn test_target(url: &str) -> RequestTarget {
    RequestTarget::try_from(&Url::parse(url).unwrap()).unwrap()
}
