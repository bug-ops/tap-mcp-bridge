//! Acceptance tests for typed identifiers (#395), one currency per document (#392) and the
//! configured pagination style (#389).

use std::assert_matches;

use proptest::prelude::*;
use rust_decimal::Decimal;
use serde_json::{Value, json};
use tap_mcp_bridge::{
    BridgeError, DefaultMerchant, MerchantApi,
    mcp::{
        ids::{CartId, ItemId, OrderId, ProductId, VariantId},
        models::{CurrencyCode, Money},
        subscriptions::{models::UsageSummary, tools::ProrationPreview},
    },
    merchant::PaginationStyle,
};

fn allowed(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

proptest! {
    #[test]
    fn test_resource_id_is_accepted_exactly_when_it_follows_the_rule(
        id in "[a-zA-Z0-9_-]{0,70}|.{0,70}",
    ) {
        let built = CartId::new(id.clone());
        let parsed: serde_json::Result<CartId> = serde_json::from_value(json!(id.clone()));
        prop_assert_eq!(built.is_ok(), allowed(&id));
        prop_assert_eq!(parsed.is_ok(), allowed(&id));
        if let Ok(built) = built {
            prop_assert_eq!(built.as_str(), id.as_str());
            prop_assert_eq!(built.to_string(), id.clone());
            prop_assert_eq!(serde_json::to_value(&built).expect("JSON"), json!(id));
        }
    }
}

#[test]
fn test_resource_id_errors_name_the_field_and_not_the_value() {
    let bad = "s3cr3t value";
    let errors = [
        (CartId::new(bad).map(drop), "cart_id"),
        (ProductId::new(bad).map(drop), "product_id"),
        (VariantId::new(bad).map(drop), "variant_id"),
        (OrderId::new(bad).map(drop), "order_id"),
        (ItemId::new(bad).map(drop), "item_id"),
    ];
    for (result, field) in errors {
        assert_matches!(
            result,
            Err(BridgeError::InvalidInput(ref message))
                if message.contains(field) && !message.contains("s3cr3t"),
            "{field}"
        );
    }
}

fn usd() -> CurrencyCode {
    "USD".parse().expect("currency")
}

const USAGE: &str = concat!(
    r#"{"subscription_id":"sub-1","period_start":"2026-01-01T00:00:00Z","#,
    r#""period_end":"2026-02-01T00:00:00Z","metrics":[{"metric_id":"m","metric_name":"M","#,
    r#""current_usage":5,"included":3,"overage":2,"charges":"0.20"}],"#,
    r#""estimated_charges":"10.20","currency":"USD"}"#
);

const PRORATION: &str = concat!(
    r#"{"credit_amount":"1.00","charge_amount":"3.50","net_amount":"2.50","#,
    r#""effective_date":"2026-01-01T00:00:00Z","currency":"USD","line_items":[{"#,
    r#""description":"d","amount":"2.50","quantity":1,"#,
    r#""period_start":"2026-01-01T00:00:00Z","period_end":"2026-02-01T00:00:00Z"}]}"#
);

#[test]
fn test_usage_summary_holds_one_currency_and_keeps_its_wire_form() {
    let summary: UsageSummary = serde_json::from_str(USAGE).expect("usage");
    let amounts: [Decimal; 2] = [summary.estimated_charges, summary.metrics[0].charges];
    assert_eq!(amounts, [Decimal::new(1020, 2), Decimal::new(20, 2)]);
    assert_eq!(summary.currency, usd());
    assert_eq!(summary.money(amounts[1]), Money::new(amounts[1], usd()));
    assert_eq!(serde_json::to_string(&summary).expect("JSON"), USAGE);
}

#[test]
fn test_proration_preview_holds_one_currency_and_keeps_its_wire_form() {
    let preview: ProrationPreview = serde_json::from_str(PRORATION).expect("preview");
    let amounts: [Decimal; 2] = [preview.net_amount, preview.line_items[0].amount];
    assert_eq!(preview.currency, usd());
    assert_eq!(preview.money(amounts[0]), Money::new(Decimal::new(250, 2), usd()));
    assert_eq!(serde_json::to_string(&preview).expect("JSON"), PRORATION);
    let value: Value = serde_json::from_str(PRORATION).expect("JSON");
    assert_eq!(value["currency"], "USD");
}

#[test]
fn test_merchant_reports_its_configured_pagination_style() {
    assert_eq!(DefaultMerchant::new().pagination(), PaginationStyle::PageBased);
    let merchant = DefaultMerchant::from_toml(
        "name = \"M\"\nbase_url = \"\"\npagination = \"cursor_based\"\n",
    )
    .expect("config");
    assert_eq!(merchant.pagination(), PaginationStyle::CursorBased);
}
