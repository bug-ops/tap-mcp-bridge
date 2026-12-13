//! Acceptance tests for #393: a JSON array never stands in for an object.

#[expect(
    dead_code,
    reason = "each test binary uses a part of the shared helpers"
)]
mod common;

use std::assert_matches;

use common::{Action, Merchant, block_on, in_child, params, signer};
use serde_json::{Value, json};
use tap_mcp_bridge::{
    BridgeError, DefaultMerchant,
    error::TokenFailure,
    mcp::{cart, payment::ProcessPaymentParams},
};

fn oauth_merchant(url: &str) -> DefaultMerchant {
    // Cargo sets `CARGO_PKG_NAME` for test processes; any non-empty secret will do.
    DefaultMerchant::from_toml(&format!(
        "name = \"M\"\nbase_url = \"{url}\"\n[auth]\ntype = \
         \"oauth2_client_credentials\"\ntoken_url = \"{url}/token\"\nclient_id = \
         \"agent\"\nclient_secret_env = \"CARGO_PKG_NAME\"\n"
    ))
    .expect("merchant config")
}

#[test]
fn test_token_response_array_is_malformed_and_never_used() {
    if !in_child() {
        return;
    }
    let server = Merchant::start(|index| Action::Reply {
        status: 200,
        body: if index == 0 {
            r#"["tok","Bearer",3600]"#.to_owned()
        } else {
            "{}".to_owned()
        },
        missing: 0,
    });
    let error = block_on(cart::get_cart(
        &signer(),
        &oauth_merchant(&server.url),
        params(&server.url, &json!({"cart_id": "c1"})),
    ))
    .expect_err("array token");
    assert_matches!(
        error,
        BridgeError::TokenEndpoint { failure: TokenFailure::Malformed },
        "{error:?}"
    );
    assert_eq!(server.requests().len(), 1, "the merchant must not be called");
}

fn payment_params(payment_method: &Value) -> serde_json::Result<ProcessPaymentParams> {
    serde_json::from_value(json!({
        "merchant_url": "https://merchant.example", "consumer_id": "c", "order_id": "o1",
        "payment_method": payment_method, "merchant_public_key_pem": "k",
    }))
}

#[test]
fn test_positional_payment_method_is_refused_without_echoing_values() {
    let positional = json!(["card", "4111111111111111", "12", "27", "7391", "J"]);
    let error = payment_params(&positional).expect_err("array").to_string();
    assert!(error.contains("expected an object"), "{error}");
    assert!(!error.contains("4111111111111111") && !error.contains("7391"), "{error}");
}
