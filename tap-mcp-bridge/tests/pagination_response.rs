//! Catalogs of merchants that do not page by page number, and load-time refusal of templates that
//! no request may carry.

#[expect(
    dead_code,
    reason = "each test binary uses a part of the shared helpers"
)]
mod common;

use std::assert_matches;

use common::{Merchant, block_on, in_child, params, signer};
use serde_json::{Value, json};
use tap_mcp_bridge::{
    BridgeError, DefaultMerchant,
    mcp::{products, subscriptions::tools as subs},
    merchant::DefaultSubscriptionMerchant,
};

fn merchant(toml: &str) -> DefaultMerchant {
    DefaultMerchant::from_toml(&format!("name = \"M\"\nbase_url = \"\"\n{toml}"))
        .expect("merchant config")
}

fn products_page(
    style: &str,
    response: &'static str,
    extra: &Value,
) -> tap_mcp_bridge::Result<(u32, u32)> {
    let server = Merchant::replying(200, response);
    block_on(products::get_products(
        &signer(),
        &merchant(&format!("pagination = \"{style}\"")),
        params(&server.url, extra),
    ))
    .map(|catalog| (catalog.page, catalog.per_page))
}

#[test]
fn test_offset_and_cursor_catalogs_need_no_page_numbers() {
    if !in_child() {
        return;
    }
    let offset = r#"{"products":[],"total":0,"offset":20,"limit":10}"#;
    let cursor = r#"{"products":[],"total":0,"next_cursor":"abc","limit":5}"#;
    let page = products_page("offset_based", offset, &json!({"page": 3, "per_page": 10}));
    assert_eq!(page.expect("offset catalog"), (3, 10));
    let page = products_page("cursor_based", cursor, &json!({"per_page": 5}));
    assert_eq!(page.expect("cursor catalog"), (1, 5));
}

#[test]
fn test_page_based_catalog_still_requires_page_numbers() {
    if !in_child() {
        return;
    }
    let result = products_page("page_based", r#"{"products":[],"total":0}"#, &json!({}));
    assert_matches!(result, Err(BridgeError::MerchantError(_)));
}

#[test]
fn test_offset_plan_catalog_needs_no_page_numbers() {
    if !in_child() {
        return;
    }
    let server = Merchant::replying(200, r#"{"plans":[],"total":0,"offset":0}"#);
    let subscription = DefaultSubscriptionMerchant::new(merchant("pagination = \"offset_based\""));
    let catalog = block_on(subs::get_subscription_plans(
        &signer(),
        &subscription,
        params(&server.url, &json!({})),
    ))
    .expect("plan catalog");
    assert_eq!((catalog.page, catalog.per_page), (1, 0));
}

#[test]
fn test_cursor_based_pagination_refuses_page_zero() {
    if !in_child() {
        return;
    }
    let result = products_page("cursor_based", "{}", &json!({"page": 0}));
    assert_matches!(result, Err(BridgeError::InvalidInput(_)));
}

#[test]
fn test_templates_no_request_may_carry_are_refused_at_load() {
    for path in ["/a/./b", "/a/%2E/b", "/a\\b"] {
        let toml = format!("name = \"M\"\nbase_url = \"\"\n[endpoints]\ncart = '{path}'");
        assert_matches!(
            DefaultMerchant::from_toml(&toml),
            Err(BridgeError::MerchantConfigError(_)),
            "{path}"
        );
    }
    for prefix in ["/%2e%2e", "/a\\\\b", "/a\\u0001b"] {
        let toml = format!("name = \"M\"\nbase_url = \"\"\napi_prefix = \"{prefix}\"");
        assert_matches!(
            DefaultMerchant::from_toml(&toml),
            Err(BridgeError::MerchantConfigError(_)),
            "{prefix}"
        );
    }
}
