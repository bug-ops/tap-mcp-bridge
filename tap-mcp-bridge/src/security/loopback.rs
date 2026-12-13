//! Loopback policy shared by merchant URL and merchant configuration validation.

/// Whether loopback merchants may be addressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LoopbackPolicy {
    /// Only remote HTTPS endpoints are accepted.
    Deny,
    /// `http` and `https` to `localhost` or `127.0.0.1` are accepted as well.
    AllowPlainHttp,
}

impl LoopbackPolicy {
    /// Reads the `TAP_ALLOW_LOOPBACK` developer escape hatch; only the value `1` enables it.
    pub(crate) fn from_env() -> Self {
        if std::env::var("TAP_ALLOW_LOOPBACK").is_ok_and(|v| v == "1") {
            Self::AllowPlainHttp
        } else {
            Self::Deny
        }
    }

    /// Whether `host` is one of the loopback spellings this policy admits.
    pub(crate) fn admits(self, host: &str) -> bool {
        self == Self::AllowPlainHttp && is_named_loopback(host)
    }
}

/// The loopback spellings the escape hatch is limited to.
pub(crate) fn is_named_loopback(host: &str) -> bool {
    host == "localhost" || host == "127.0.0.1"
}
