//! Acceptance tests for #355: a write whose outcome is unknown is not reported as repeatable.

mod common;

use std::{assert_matches, net::TcpListener};

use common::{Action, Merchant, block_on, in_child, params, signer};
use serde_json::{Value, json};
use tap_mcp_bridge::{
    BridgeError, DefaultMerchant,
    mcp::{cart, payment},
    reliability::{RetryPolicy, is_retryable, retry_with_backoff},
    transport::{HttpMethod, WriteMethod},
};

const PUBLIC_KEY_PEM: &str = "-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAu1SU1LfVLPHCozMxH2Mo
4lgOEePzNm0tRgeLezV6ffAt0gunVTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u
+qKhbwKfBstIs+bMY2Zkp18gnTxKLxoS2tFczGkPLPgizskuemMghRniWaoLcyeh
kd3qqGElvW/VDL5AaWTg0nLVkjRo9z+40RQzuVaE8AkAFmxZzow3x+VJYKdjykkJ
0iT9wCS0DRTXu269V264Vf/3jvredZiKRkgwlL9xNAwxXFg0x/XFw005UWVRIkdg
cKWTjpBP2dPwVZ4WWC+9aGVd+Gyn1o0CLelf4rEjGoXbAAEgAqeGUxrcIlbjXfbc
mwIDAQAB
-----END PUBLIC KEY-----";

fn payment_extra() -> Value {
    json!({
        "order_id": "order-1", "merchant_public_key_pem": PUBLIC_KEY_PEM,
        "payment_method": {
            "type": "card", "card_number": "4111111111111111", "expiry_month": "12",
            "expiry_year": "27", "cvv": "123", "cardholder_name": "J"
        }
    })
}

async fn pay(url: &str) -> tap_mcp_bridge::Result<()> {
    payment::process_payment(&signer(), &DefaultMerchant::new(), params(url, &payment_extra()))
        .await
        .map(drop)
}

fn assert_unknown(error: &BridgeError, expected: WriteMethod) {
    assert_matches!(
        error,
        BridgeError::OutcomeUnknown { method, .. } if *method == expected,
        "{error:?}"
    );
    assert!(!is_retryable(error), "{error:?}");
}

#[test]
fn test_payment_answered_with_server_error_has_unknown_outcome() {
    if !in_child() {
        return;
    }
    let merchant = Merchant::replying(503, "busy");
    let error = block_on(pay(&merchant.url)).expect_err("503");
    assert_unknown(&error, WriteMethod::Post);
    assert_matches!(
        &error,
        BridgeError::OutcomeUnknown { source, .. }
            if matches!(**source, BridgeError::MerchantStatus { .. })
    );
}

#[test]
fn test_payment_with_dropped_connection_has_unknown_outcome() {
    if !in_child() {
        return;
    }
    let merchant = Merchant::start(|_| Action::Drop);
    let error = block_on(pay(&merchant.url)).expect_err("drop");
    assert_unknown(&error, WriteMethod::Post);
    assert_matches!(
        &error,
        BridgeError::OutcomeUnknown { source, .. }
            if matches!(**source, BridgeError::HttpError(_))
    );
    assert!(merchant.single().raw.starts_with("POST "));
}

#[test]
fn test_put_and_delete_report_their_method() {
    if !in_child() {
        return;
    }
    let merchant = Merchant::replying(500, "boom");
    let item = json!({"cart_id": "c1", "item_id": "i1", "quantity": 2});
    block_on(async {
        let error = cart::update_cart_item(
            &signer(),
            &DefaultMerchant::new(),
            params(&merchant.url, &item),
        )
        .await
        .expect_err("500");
        assert_unknown(&error, WriteMethod::Put);
        let error = cart::remove_from_cart(
            &signer(),
            &DefaultMerchant::new(),
            params(&merchant.url, &item),
        )
        .await
        .expect_err("500");
        assert_unknown(&error, WriteMethod::Delete);
    });
}

#[test]
fn test_payment_wrapped_in_retry_is_sent_once() {
    if !in_child() {
        return;
    }
    let merchant = Merchant::replying(503, "busy");
    let policy = RetryPolicy::default();
    let result = block_on(retry_with_backoff(&policy, || pay(&merchant.url)));
    assert!(result.is_err());
    merchant.single();
}

#[test]
fn test_rejected_write_keeps_merchant_status() {
    if !in_child() {
        return;
    }
    for status in [302, 409, 422, 429] {
        let merchant = Merchant::replying(status, "no");
        let error = block_on(pay(&merchant.url)).expect_err("rejected");
        assert_matches!(error, BridgeError::MerchantStatus { .. }, "{status}: {error:?}");
    }
}

#[test]
fn test_write_that_never_connected_keeps_http_error() {
    if !in_child() {
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("address"));
    drop(listener);
    let error = block_on(pay(&url)).expect_err("refused");
    assert_matches!(&error, BridgeError::HttpError(e) if e.is_connect(), "{error:?}");
}

#[test]
fn test_accepted_write_with_truncated_body_stays_accepted_response_unreadable() {
    if !in_child() {
        return;
    }
    let merchant = Merchant::replying(200, "not json");
    let error = block_on(pay(&merchant.url)).expect_err("unreadable");
    assert_matches!(error, BridgeError::AcceptedResponseUnreadable, "{error:?}");
}

#[test]
fn test_failed_read_is_not_reported_as_unknown_outcome() {
    if !in_child() {
        return;
    }
    let merchant = Merchant::replying(503, "busy");
    let error = block_on(cart::get_cart(
        &signer(),
        &DefaultMerchant::new(),
        params(&merchant.url, &json!({"cart_id": "c1"})),
    ))
    .expect_err("503");
    assert_matches!(error, BridgeError::MerchantStatus { .. }, "{error:?}");
}

#[test]
fn test_write_method_converts_to_and_from_http_method() {
    let pairs = [
        (WriteMethod::Post, HttpMethod::Post),
        (WriteMethod::Put, HttpMethod::Put),
        (WriteMethod::Delete, HttpMethod::Delete),
    ];
    for (write, http) in pairs {
        assert_eq!(HttpMethod::from(write), http);
        assert_eq!(WriteMethod::try_from(http), Ok(write));
    }
    assert_eq!(WriteMethod::try_from(HttpMethod::Get), Err(HttpMethod::Get));
}
