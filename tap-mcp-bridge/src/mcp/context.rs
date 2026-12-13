//! Consumer context shared by the MCP tool parameters.
//!
//! One definition of the ACRO contextual data fields, flattened into tool parameters.

use serde::Deserialize;

use crate::tap::acro::ContextualData;

/// Consumer location and device data sent with a tool call.
#[derive(Debug, Clone, Deserialize)]
pub struct ConsumerContext {
    /// ISO 3166-1 alpha-2 country code (e.g., "US").
    pub country_code: String,
    /// Postal code or city/state (max 16 chars).
    pub zip: String,
    /// Consumer device IP address.
    pub ip_address: String,
    /// Browser/device user agent.
    pub user_agent: String,
    /// Operating system platform.
    pub platform: String,
}

impl From<ConsumerContext> for ContextualData {
    #[expect(clippy::todo, reason = "W0 signature stub")]
    fn from(_context: ConsumerContext) -> Self {
        todo!()
    }
}
