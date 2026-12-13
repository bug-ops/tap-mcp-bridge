//! Consumer context shared by the MCP tool parameters.
//!
//! One definition of the ACRO contextual data fields, flattened into tool parameters.

use serde::Deserialize;

use crate::tap::acro::{ContextualData, DeviceData};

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
    fn from(context: ConsumerContext) -> Self {
        Self {
            country_code: context.country_code,
            zip: context.zip,
            ip_address: context.ip_address,
            device_data: DeviceData { user_agent: context.user_agent, platform: context.platform },
        }
    }
}
