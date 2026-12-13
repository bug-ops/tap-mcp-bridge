//! Every shipped merchant configuration reads an order that has items.

#[expect(
    dead_code,
    reason = "each test binary uses a part of the shared helpers"
)]
mod common;

use common::{Action, Merchant, block_on, in_child, params, signer};
use serde_json::{Map, Value, json};
use tap_mcp_bridge::{DefaultMerchant, mcp::orders, merchant::MerchantConfig};

/// An order as the merchant sends it: its own names at the top, standard names in the items.
fn order_body(config: &MerchantConfig) -> String {
    let address = json!({"name": "J", "street": "1 Main", "city": "X", "state": "CA",
                         "postal_code": "94025", "country": "US"});
    let order = json!({
        "order_id": "o1", "status": "Pending",
        "items": [{"product_id": "p1", "name": "N", "quantity": 1,
                   "unit_price": "1.00", "total_price": "1.00"}],
        "subtotal": "1.00", "tax": "0.00", "shipping": "0.00", "total": "1.00",
        "currency": "USD", "shipping_address": address, "billing_address": address,
        "created_at": "2026-01-01T00:00:00Z"
    });
    let order: Map<String, Value> = serde_json::from_value(order).expect("an object");
    let renamed: Map<String, Value> = order
        .into_iter()
        .map(|(name, value)| {
            let merchant_name = config
                .field_mappings
                .response
                .iter()
                .find_map(|(theirs, standard)| (*standard == name).then(|| theirs.clone()));
            (merchant_name.unwrap_or(name), value)
        })
        .collect();
    Value::Object(renamed).to_string()
}

#[test]
fn test_shipped_example_configs_read_an_order_with_items() {
    if !in_child() {
        return;
    }
    let directory = concat!(env!("CARGO_MANIFEST_DIR"), "/examples/merchants");
    for entry in std::fs::read_dir(directory).expect("examples") {
        let path = entry.expect("entry").path();
        let toml = std::fs::read_to_string(&path).expect("example");
        let mut config: MerchantConfig = toml::from_str(&toml).expect("example TOML");
        config.auth = None;
        config.base_url = String::new();
        let body = order_body(&config);
        let merchant = DefaultMerchant::with_config(config).expect("example config");
        let server =
            Merchant::start(move |_| Action::Reply { status: 200, body: body.clone(), missing: 0 });
        let order = block_on(orders::get_order(
            &signer(),
            &merchant,
            params(&server.url, &json!({"order_id": "o1"})),
        ));
        assert!(order.is_ok(), "{path:?}: {order:?}");
    }
}
