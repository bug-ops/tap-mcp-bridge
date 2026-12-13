//! Acceptance tests for PR4 that need no new signature: `OAuth2` configuration loading (#362),
//! redaction of payment parameters (#358) and the unchanged wire form of money fields (#363).

use std::assert_matches;

use serde_json::{Value, json};
use tap_mcp_bridge::{
    BridgeError, DefaultMerchant,
    mcp::{
        models::PaymentResult,
        payment::{PaymentMethodParams, ProcessPaymentParams},
        subscriptions::{models::UsageSummary, tools::ProrationPreview},
    },
};

fn oauth2_toml(token_url: &str, client_id: &str, env_var: &str, scope: Option<&str>) -> String {
    let scope = scope.map_or_else(String::new, |scope| format!("scope = \"{scope}\"\n"));
    format!(
        "name = \"M\"\nbase_url = \"https://api.example.com\"\n[auth]\ntype = \
         \"oauth2_client_credentials\"\ntoken_url = \"{token_url}\"\nclient_id = \
         \"{client_id}\"\nclient_secret_env = \"{env_var}\"\n{scope}"
    )
}

const TOKEN_URL: &str = "https://auth.example.com/oauth/token";

// #362

#[test]
fn test_oauth2_client_credentials_config_loads() {
    for scope in [None, Some("read"), Some("read write:cart")] {
        let toml = oauth2_toml(TOKEN_URL, "agent id:+", "MERCHANT_CLIENT_SECRET", scope);
        let merchant = DefaultMerchant::from_toml(&toml).expect("valid oauth2 config");
        assert!(merchant.config().auth.is_some());
    }
}

#[test]
fn test_oauth2_config_rejects_unsafe_values() {
    let env = "MERCHANT_CLIENT_SECRET";
    let cases = [
        ("plain http", oauth2_toml("http://auth.example.com/t", "id", env, None)),
        ("userinfo", oauth2_toml("https://u@auth.example.com/t", "id", env, None)),
        ("unspecified host", oauth2_toml("https://0.0.0.0/t", "id", env, None)),
        ("not a url", oauth2_toml("auth.example.com", "id", env, None)),
        ("empty client_id", oauth2_toml(TOKEN_URL, "", env, None)),
        ("control character in client_id", oauth2_toml(TOKEN_URL, "a\\u0007b", env, None)),
        ("invalid env name", oauth2_toml(TOKEN_URL, "id", "1SECRET", None)),
        ("reserved env name", oauth2_toml(TOKEN_URL, "id", "TAP_SIGNING_KEY", None)),
        ("reserved env name, lowercase", oauth2_toml(TOKEN_URL, "id", "tap_secret", None)),
        ("quote in scope", oauth2_toml(TOKEN_URL, "id", env, Some("a\\\"b"))),
        ("backslash in scope", oauth2_toml(TOKEN_URL, "id", env, Some("a\\\\b"))),
        ("non-ascii scope", oauth2_toml(TOKEN_URL, "id", env, Some("caf\u{e9}"))),
        (
            "no base_url",
            oauth2_toml(TOKEN_URL, "id", env, None).replace("https://api.example.com", ""),
        ),
    ];
    for (case, toml) in cases {
        let result = DefaultMerchant::from_toml(&toml);
        assert_matches!(result, Err(BridgeError::MerchantConfigError(_)), "{case}");
    }
}

// #358

const CARD_NUMBER: &str = "4000009995550001";
const CVV: &str = "8731";
const ACCOUNT_NUMBER: &str = "000111222333";
const ROUTING_NUMBER: &str = "021000021";

fn secret_methods(wallet_token: &str) -> [(Value, Vec<String>); 3] {
    [
        (
            json!({"type": "card", "card_number": CARD_NUMBER, "expiry_month": "12",
                   "expiry_year": "27", "cvv": CVV, "cardholder_name": "J"}),
            vec![CARD_NUMBER.to_owned(), CVV.to_owned()],
        ),
        (
            json!({"type": "bank_account", "account_number": ACCOUNT_NUMBER,
                   "routing_number": ROUTING_NUMBER, "account_type": "checking",
                   "account_holder_name": "J"}),
            vec![ACCOUNT_NUMBER.to_owned(), ROUTING_NUMBER.to_owned()],
        ),
        (
            json!({"type": "digital_wallet", "wallet_type": "apple_pay",
                   "wallet_token": wallet_token, "account_holder_name": "J"}),
            vec![wallet_token.to_owned()],
        ),
    ]
}

#[test]
fn test_debug_of_payment_parameters_shows_no_secret() {
    let wallet_token = uuid::Uuid::new_v4().simple().to_string();
    for (method, secrets) in secret_methods(&wallet_token) {
        let parsed: PaymentMethodParams =
            serde_json::from_value(method.clone()).expect("payment method");
        let params: ProcessPaymentParams = serde_json::from_value(json!({
            "merchant_url": "https://api.example.com", "consumer_id": "u", "order_id": "o",
            "payment_method": method, "merchant_public_key_pem": "pem",
        }))
        .expect("payment params");
        for debug in [format!("{parsed:?}"), format!("{params:#?}")] {
            for secret in &secrets {
                assert!(!debug.contains(secret.as_str()), "Debug exposes a payment secret");
            }
        }
    }
}

// #363: characterization, passes before the change and pins the JSON of the retyped responses.

fn assert_round_trips<T: serde::de::DeserializeOwned + serde::Serialize>(wire: &Value) {
    let parsed: T = serde_json::from_value(wire.clone()).expect("wire form");
    assert_eq!(&serde_json::to_value(parsed).expect("serialize"), wire);
}

#[test]
fn test_money_bearing_responses_keep_their_wire_form() {
    let time = "2026-01-15T00:00:00Z";
    assert_round_trips::<PaymentResult>(&json!({
        "transaction_id": "t1", "status": "Approved", "order_id": "o1", "amount": "12.50",
        "currency": "EUR", "message": null,
    }));
    assert_round_trips::<ProrationPreview>(&json!({
        "credit_amount": "1.00", "charge_amount": "3.50", "net_amount": "2.50",
        "effective_date": time, "currency": "EUR",
        "line_items": [{"description": "d", "amount": "-1.00", "quantity": 1,
                        "period_start": time, "period_end": time}],
    }));
    assert_round_trips::<UsageSummary>(&json!({
        "subscription_id": "sub-1", "period_start": time, "period_end": time,
        "metrics": [{"metric_id": "m", "metric_name": "M", "current_usage": 5, "included": 1,
                     "overage": 4, "charges": "0.40"}],
        "estimated_charges": "0.40", "currency": "EUR",
    }));
}
