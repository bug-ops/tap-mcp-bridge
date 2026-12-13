//! Acceptance tests for merchant-driven routing (#389), pagination and identifier rules (#395).

#[expect(
    dead_code,
    reason = "each test binary uses a part of the shared helpers"
)]
mod common;
mod wire_support;

use std::assert_matches;

use common::{Merchant, block_on, in_child, params, signer};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tap_mcp_bridge::{
    BridgeError, DefaultMerchant,
    mcp::{self, cart, orders, payment, products, subscriptions::tools as subs},
    merchant::{DefaultSubscriptionMerchant, MerchantConfig},
};
use wire_support::{body, json_body, pairs, silent, target};

const PUBLIC_KEY_PEM: &str = "-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAu1SU1LfVLPHCozMxH2Mo
4lgOEePzNm0tRgeLezV6ffAt0gunVTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u
+qKhbwKfBstIs+bMY2Zkp18gnTxKLxoS2tFczGkPLPgizskuemMghRniWaoLcyeh
kd3qqGElvW/VDL5AaWTg0nLVkjRo9z+40RQzuVaE8AkAFmxZzow3x+VJYKdjykkJ
0iT9wCS0DRTXu269V264Vf/3jvredZiKRkgwlL9xNAwxXFg0x/XFw005UWVRIkdg
cKWTjpBP2dPwVZ4WWC+9aGVd+Gyn1o0CLelf4rEjGoXbAAEgAqeGUxrcIlbjXfbc
mwIDAQAB
-----END PUBLIC KEY-----";

const CUSTOM_ENDPOINTS: &str = r#"
    api_prefix = "/api/v2"
    [endpoints]
    catalog = "/browse"
    products = "/items"
    product = "/items/{id}"
    cart = "/basket"
    add_to_cart = "/basket/add"
    cart_item = "/basket/lines/{id}"
    orders = "/purchases"
    order = "/purchases/{id}"
    checkout = "/pay"
"#;

fn merchant(toml: &str) -> DefaultMerchant {
    DefaultMerchant::from_toml(&format!("name = \"M\"\nbase_url = \"\"\n{toml}"))
        .expect("merchant config")
}

fn address() -> Value {
    json!({"name": "J", "street": "1 Main", "city": "Xyz", "state": "CA",
           "postal_code": "94025", "country": "US"})
}

fn payment_extra(order_id: &str) -> Value {
    json!({
        "order_id": order_id, "merchant_public_key_pem": PUBLIC_KEY_PEM,
        "payment_method": {
            "type": "card", "card_number": "4111111111111111", "expiry_month": "12",
            "expiry_year": "27", "cvv": "123", "cardholder_name": "J"
        }
    })
}

macro_rules! sent {
    ($config:expr, $function:path, $extra:expr) => {{
        let server = silent();
        drop(block_on($function(&signer(), &merchant($config), params(&server.url, &$extra))));
        target(&server.single())
    }};
}

// #389 endpoints and prefix

#[test]
fn test_tools_send_to_the_configured_prefix_and_endpoints() {
    if !in_child() {
        return;
    }
    let item = json!({"cart_id": "c1", "item_id": "i1", "quantity": 2});
    let order = json!({"cart_id": "c1", "shipping_address": address()});
    let seen = [
        ("GET", "/browse", sent!(CUSTOM_ENDPOINTS, mcp::browse_merchant, json!({}))),
        (
            "POST",
            "/pay",
            sent!(CUSTOM_ENDPOINTS, mcp::checkout_with_tap, json!({"intent": "b"})),
        ),
        ("GET", "/items", sent!(CUSTOM_ENDPOINTS, products::get_products, json!({}))),
        (
            "GET",
            "/items/p1",
            sent!(CUSTOM_ENDPOINTS, products::get_product, json!({"product_id": "p1"})),
        ),
        (
            "GET",
            "/basket",
            sent!(CUSTOM_ENDPOINTS, cart::get_cart, json!({"cart_id": "c1"})),
        ),
        (
            "POST",
            "/basket/add",
            sent!(CUSTOM_ENDPOINTS, cart::add_to_cart, json!({"product_id": "p1", "quantity": 1})),
        ),
        ("PUT", "/basket/lines/i1", sent!(CUSTOM_ENDPOINTS, cart::update_cart_item, item)),
        (
            "DELETE",
            "/basket/lines/i1",
            sent!(CUSTOM_ENDPOINTS, cart::remove_from_cart, item),
        ),
        ("POST", "/purchases", sent!(CUSTOM_ENDPOINTS, orders::create_order, order)),
        (
            "GET",
            "/purchases/o1",
            sent!(CUSTOM_ENDPOINTS, orders::get_order, json!({"order_id": "o1"})),
        ),
        (
            "POST",
            "/pay",
            sent!(CUSTOM_ENDPOINTS, payment::process_payment, payment_extra("o1")),
        ),
    ];
    for (method, path, (sent_method, sent_path, _)) in seen {
        assert_eq!((sent_method.as_str(), sent_path), (method, format!("/api/v2{path}")));
    }
}

#[test]
fn test_cart_template_with_id_keeps_the_cart_id_query() {
    if !in_child() {
        return;
    }
    let config = "[endpoints]\ncart = \"/carts/{id}\"\n";
    let (_, path, query) = sent!(config, cart::get_cart, json!({"cart_id": "c1"}));
    assert_eq!(path, "/carts/c1");
    assert_eq!(query, pairs(&[("cart_id", "c1"), ("consumer_id", "user-1")]));
}

#[test]
fn test_subscription_tools_use_the_base_api_prefix() {
    if !in_child() {
        return;
    }
    let server = silent();
    let subscription = DefaultSubscriptionMerchant::new(merchant("api_prefix = \"/api/v2\""));
    drop(block_on(subs::get_subscription_plan(
        &signer(),
        &subscription,
        params(&server.url, &json!({"plan_id": "plan-1"})),
    )));
    assert_eq!(target(&server.single()).1, "/api/v2/subscriptions/plans/plan-1");
}

// #389 field mappings

const REQUEST_MAPPINGS: &str = r#"
    [field_mappings.request]
    consumer_id = "customer_id"
    product_id = "sku"
"#;

#[test]
fn test_request_mappings_rename_query_and_body_keys_in_order() {
    if !in_child() {
        return;
    }
    let server = silent();
    drop(block_on(cart::add_to_cart(
        &signer(),
        &merchant(REQUEST_MAPPINGS),
        params(&server.url, &json!({"product_id": "p1", "quantity": 2})),
    )));
    let request = server.single();
    assert_eq!(target(&request).2, pairs(&[("customer_id", "user-1")]));
    assert_eq!(body(&request), r#"{"sku":"p1","quantity":2}"#);
}

#[test]
fn test_request_mappings_apply_to_nested_body_objects() {
    if !in_child() {
        return;
    }
    let server = silent();
    let config = "[field_mappings.request]\npostal_code = \"zip_code\"\n";
    drop(block_on(orders::create_order(
        &signer(),
        &merchant(config),
        params(&server.url, &json!({"cart_id": "c1", "shipping_address": address()})),
    )));
    let sent = json_body(&server.single());
    assert_eq!(sent["shipping_address"]["zip_code"], "94025", "{sent}");
    assert!(sent["shipping_address"].get("postal_code").is_none(), "{sent}");
}

const RESPONSE_MAPPINGS: &str = r#"
    [field_mappings.response]
    basket = "cart_id"
    lines = "items"
    sku = "product_id"
"#;

#[test]
fn test_response_mappings_rename_nested_response_keys() {
    if !in_child() {
        return;
    }
    let server = Merchant::replying(
        200,
        r#"{"basket":"c9","lines":[{"sku":"p9","variant_id":null,"quantity":1,"price":"2",
            "name":"N"}],"subtotal":"2","tax":"0","shipping":null,"total":"2","currency":"USD"}"#,
    );
    let state = block_on(cart::get_cart(
        &signer(),
        &merchant(RESPONSE_MAPPINGS),
        params(&server.url, &json!({"cart_id": "c9"})),
    ))
    .expect("mapped cart");
    assert_eq!(state.cart_id, "c9");
    assert_eq!(state.items[0].product_id, "p9");
}

#[test]
fn test_metadata_content_is_not_renamed() {
    if !in_child() {
        return;
    }
    let server = Merchant::replying(
        200,
        r#"{"sid":"sub-1","plan_id":"plan-1","consumer_id":"user-1","quantity":1,
            "created_at":"2026-01-01T00:00:00Z","current_period_start":"2026-01-01T00:00:00Z",
            "current_period_end":"2026-02-01T00:00:00Z","billing_address":null,
            "billing_cycle":{"type":"monthly","anchor_day":1},"currency":"USD",
            "current_period_amount":"1","payment_method_id":null,"metadata":{"sid":"keep"},
            "state_data":{"state":"active","activated_at":"2026-01-01T00:00:00Z",
            "last_payment_at":null},"status":"active"}"#,
    );
    let subscription =
        DefaultSubscriptionMerchant::new(merchant("[field_mappings.response]\nsid = \"id\"\n"));
    let response = block_on(subs::get_subscription(
        &signer(),
        &subscription,
        params(&server.url, &json!({"subscription_id": "sub-1"})),
    ))
    .expect("mapped subscription");
    assert_eq!(response.data.id.as_str(), "sub-1");
    assert_eq!(response.data.metadata, json!({"sid": "keep"}));
}

#[test]
fn test_request_rename_collision_fails_before_sending() {
    if !in_child() {
        return;
    }
    let server = silent();
    let error = block_on(cart::add_to_cart(
        &signer(),
        &merchant("[field_mappings.request]\nproduct_id = \"quantity\"\n"),
        params(&server.url, &json!({"product_id": "p1", "quantity": 2})),
    ))
    .expect_err("collision");
    assert_matches!(error, BridgeError::FieldMappingError(_), "{error:?}");
    assert!(server.requests().is_empty());
}

#[test]
fn test_response_rename_collision_on_read_and_write() {
    if !in_child() {
        return;
    }
    let config = "[field_mappings.response]\ngross = \"total\"\n";
    let reply = r#"{"cart_id":"c1","items":[],"subtotal":"1","tax":"0","shipping":null,
        "gross":"secret-value","total":"1","currency":"USD"}"#;
    let server = Merchant::replying(200, reply);
    let error = block_on(cart::get_cart(
        &signer(),
        &merchant(config),
        params(&server.url, &json!({"cart_id": "c1"})),
    ))
    .expect_err("read collision");
    assert_matches!(error, BridgeError::MerchantError(_), "{error:?}");
    assert!(!error.to_string().contains("secret-value"), "{error}");
    let error = block_on(cart::update_cart_item(
        &signer(),
        &merchant(config),
        params(&server.url, &json!({"cart_id": "c1", "item_id": "i1", "quantity": 1})),
    ))
    .expect_err("write collision");
    assert_matches!(error, BridgeError::AcceptedResponseUnreadable, "{error:?}");
}

#[test]
fn test_config_validation_rejects_bad_prefixes_templates_and_duplicate_values() {
    let rejected = [
        "api_prefix = \"api\"",
        "api_prefix = \"/api/\"",
        "api_prefix = \"/api/{id}\"",
        "[endpoints]\nproduct = \"/p\"",
        "[endpoints]\ncart_item = \"/c\"",
        "[endpoints]\norder = \"/o\"",
        "[endpoints]\nproducts = \"/p/{id}\"",
        "[endpoints]\norder = \"/o/{order}\"",
        "[endpoints]\ncatalog = \"browse\"",
        "[field_mappings.request]\na = \"z\"\nb = \"z\"",
        "[field_mappings.response]\na = \"z\"\nb = \"z\"",
    ];
    for toml in rejected {
        let result =
            DefaultMerchant::from_toml(&format!("name = \"M\"\nbase_url = \"\"\n{toml}\n"));
        assert_matches!(result, Err(BridgeError::MerchantConfigError(_)), "{toml}");
    }
    merchant("api_prefix = \"/api\"\n[endpoints]\ncart = \"/c/{id}\"\n");
}

#[test]
fn test_shipped_example_configs_load_and_send_a_mapped_request() {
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
        let prefix = config.api_prefix.clone();
        let endpoint = config.endpoints.add_to_cart.clone().unwrap_or_else(|| "/cart/add".into());
        let merchant = DefaultMerchant::with_config(config).expect("example config");
        let server = silent();
        drop(block_on(cart::add_to_cart(
            &signer(),
            &merchant,
            params(
                &server.url,
                &json!({"cart_id": "c1", "product_id": "p1", "variant_id": "v1", "quantity": 1}),
            ),
        )));
        assert_eq!(target(&server.single()).1, format!("{prefix}{endpoint}"), "{path:?}");
    }
}

// pagination

fn products_query(config: &str, extra: &Value) -> std::collections::BTreeMap<String, String> {
    let (_, _, mut query) = sent!(config, products::get_products, extra.clone());
    query.remove("consumer_id");
    query
}

#[test]
fn test_offset_based_pagination_sends_offset_and_limit() {
    if !in_child() {
        return;
    }
    let config = "pagination = \"offset_based\"";
    assert_eq!(
        products_query(config, &json!({"page": 3, "per_page": 10})),
        pairs(&[("offset", "20"), ("limit", "10")])
    );
    assert_eq!(products_query(config, &json!({})), pairs(&[("offset", "0"), ("limit", "20")]));
}

#[test]
fn test_pagination_names_pass_request_mappings() {
    if !in_child() {
        return;
    }
    let config = "pagination = \"offset_based\"\n[field_mappings.request]\nlimit = \"count\"\n";
    assert_eq!(products_query(config, &json!({})), pairs(&[("offset", "0"), ("count", "20")]));
}

#[test]
fn test_cursor_based_pagination_serves_the_first_page_only() {
    if !in_child() {
        return;
    }
    let config = "pagination = \"cursor_based\"";
    assert_eq!(products_query(config, &json!({"per_page": 5})), pairs(&[("limit", "5")]));
    let server = silent();
    let error = block_on(products::get_products(
        &signer(),
        &merchant(config),
        params(&server.url, &json!({"page": 2})),
    ))
    .expect_err("page 2");
    assert_matches!(error, BridgeError::InvalidInput(_), "{error:?}");
    assert!(server.requests().is_empty());
}

#[test]
fn test_offset_based_pagination_refuses_page_zero() {
    if !in_child() {
        return;
    }
    let server = silent();
    let error = block_on(products::get_products(
        &signer(),
        &merchant("pagination = \"offset_based\""),
        params(&server.url, &json!({"page": 0})),
    ))
    .expect_err("page 0");
    assert_matches!(error, BridgeError::InvalidInput(_), "{error:?}");
    assert!(server.requests().is_empty());
}

#[test]
fn test_subscription_plans_follow_the_pagination_style() {
    if !in_child() {
        return;
    }
    let server = silent();
    let subscription = DefaultSubscriptionMerchant::new(merchant("pagination = \"offset_based\""));
    drop(block_on(subs::get_subscription_plans(
        &signer(),
        &subscription,
        params(&server.url, &json!({"page": 2, "per_page": 5})),
    )));
    let mut query = target(&server.single()).2;
    query.remove("consumer_id");
    assert_eq!(query, pairs(&[("offset", "5"), ("limit", "5")]));
}

// #395

/// Calls `call` with `extra`; the value must be refused while parsing or before any request.
fn assert_refused<P: DeserializeOwned, T, F: Future<Output = tap_mcp_bridge::Result<T>>>(
    what: &str,
    mut extra: Value,
    field: &str,
    bad: &str,
    call: impl FnOnce(P, &str) -> F,
) {
    let server = silent();
    extra[field] = bad.into();
    let mut all = json!({
        "merchant_url": server.url, "consumer_id": "user-1", "country_code": "US",
        "zip": "94025", "ip_address": "192.0.2.7", "user_agent": "a/1", "platform": "macOS",
    });
    all.as_object_mut()
        .expect("object")
        .extend(extra.as_object().expect("object").clone());
    let message = match serde_json::from_value::<P>(all) {
        Err(error) => error.to_string(),
        Ok(params) => {
            let error = block_on(call(params, &server.url)).err().expect("refused");
            assert_matches!(
                error,
                BridgeError::InvalidInput(_)
                    | BridgeError::InvalidPlanId(_)
                    | BridgeError::InvalidSubscriptionId(_),
                "{what} {bad:?}: {error:?}"
            );
            error.to_string()
        }
    };
    assert!(server.requests().is_empty(), "{what} {bad:?}");
    assert!(bad.len() < 3 || !message.contains(bad), "{what} echoes the value: {message}");
}

macro_rules! refuses {
    ($function:path, $extra:expr, $field:literal) => {
        for bad in ["", "bad id", "a/b?c", "x".repeat(65).as_str()] {
            let merchant = DefaultSubscriptionMerchant::new(DefaultMerchant::new());
            let signer = signer();
            assert_refused(stringify!($function), $extra, $field, bad, |p, _: &str| async move {
                $function(&signer, &merchant, p).await
            });
        }
    };
}

#[test]
fn test_cart_and_product_identifiers_are_validated_before_signing() {
    if !in_child() {
        return;
    }
    let add = json!({"cart_id": "c1", "product_id": "p1", "quantity": 1});
    refuses!(cart::add_to_cart, add.clone(), "product_id");
    refuses!(cart::add_to_cart, add.clone(), "cart_id");
    refuses!(cart::add_to_cart, add.clone(), "variant_id");
    refuses!(cart::get_cart, json!({"cart_id": "c1"}), "cart_id");
    let item = json!({"cart_id": "c1", "item_id": "i1", "quantity": 1});
    refuses!(cart::update_cart_item, item.clone(), "cart_id");
    refuses!(cart::remove_from_cart, item.clone(), "cart_id");
    let order = json!({"cart_id": "c1", "shipping_address": address()});
    refuses!(orders::create_order, order.clone(), "cart_id");
    refuses!(payment::process_payment, payment_extra("o1"), "order_id");
}

#[test]
fn test_plan_identifiers_in_request_bodies_are_validated_before_signing() {
    if !in_child() {
        return;
    }
    refuses!(subs::create_subscription, json!({"plan_id": "plan-1"}), "plan_id");
    refuses!(subs::update_subscription, json!({"subscription_id": "sub-1"}), "plan_id");
    refuses!(subs::preview_proration, json!({"subscription_id": "sub-1"}), "target_plan_id");
}
