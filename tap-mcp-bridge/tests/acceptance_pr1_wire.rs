//! Acceptance tests for #349, #354 and #368 that only use the API existing before the change.

mod common;

use std::{assert_matches, time::Duration};

use base64::{Engine, engine::general_purpose::STANDARD};
use common::{Action, Merchant, Request, block_on, in_child, params, signer, signing_key};
use ed25519_dalek::{Signature, Verifier};
use serde_json::json;
use tap_mcp_bridge::{
    BridgeError, DefaultMerchant,
    mcp::{self, cart},
    reliability::{RetryPolicy, retry_with_backoff},
    tap::{TapSigner, jwe::RsaPublicKey},
};

async fn get_cart(url: &str) -> tap_mcp_bridge::Result<mcp::models::CartState> {
    cart::get_cart(&signer(), &DefaultMerchant::new(), params(url, &json!({"cart_id": "c1"}))).await
}

fn head(request: &Request) -> &str {
    request.raw.split_once("\r\n\r\n").expect("head").0
}

fn body(request: &Request) -> &str {
    request.raw.split_once("\r\n\r\n").expect("head").1
}

fn method(request: &Request) -> &str {
    request.raw.split(' ').next().expect("method")
}

fn request_target(request: &Request) -> &str {
    request.raw.split(' ').nth(1).expect("request target")
}

fn header<'a>(request: &'a Request, name: &str) -> &'a str {
    head(request)
        .lines()
        .filter_map(|line| line.split_once(": "))
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v)
        .expect("header present")
}

fn authority(merchant: &Merchant) -> &str {
    merchant.url.strip_prefix("http://").expect("http url")
}

/// Rebuilds the RFC 9421 base from what arrived and checks the signature over it.
fn assert_signed(request: &Request, authority: &str, path: &str, query: &str) {
    let input = header(request, "signature-input");
    let signature_params = input.strip_prefix("sig1=").expect("sig1 label");
    assert!(
        signature_params
            .starts_with("(\"@method\" \"@authority\" \"@path\" \"@query\" \"content-digest\");"),
        "covered components: {input}"
    );
    let digest = header(request, "content-digest");
    assert_eq!(digest, TapSigner::compute_content_digest(body(request).as_bytes()));
    let base = format!(
        "\"@method\": {method}\n\"@authority\": {authority}\n\"@path\": {path}\n\"@query\": \
         {query}\n\"content-digest\": {digest}\n\"@signature-params\": {signature_params}",
        method = method(request),
    );
    let encoded = header(request, "signature")
        .strip_prefix("sig1=:")
        .and_then(|s| s.strip_suffix(':'))
        .expect("signature form");
    let bytes = STANDARD.decode(encoded).expect("base64");
    signing_key()
        .verifying_key()
        .verify(base.as_bytes(), &Signature::from_slice(&bytes).expect("signature"))
        .expect("signature verifies over the request that was received");
}

// #349

#[test]
fn test_get_signature_covers_port_path_and_query() {
    if !in_child() {
        return;
    }
    let merchant = Merchant::replying(200, "{}");
    drop(block_on(get_cart(&merchant.url)));
    let request = merchant.single();
    assert_eq!(request_target(&request), "/cart?cart_id=c1&consumer_id=user-1");
    assert_signed(&request, authority(&merchant), "/cart", "?cart_id=c1&consumer_id=user-1");
}

#[test]
fn test_get_signature_covers_merchant_base_path() {
    if !in_child() {
        return;
    }
    let cases = [("/api/v1", "/api/v1/cart"), ("/api/", "/api/cart"), ("/a%20b", "/a%20b/cart")];
    for (base, path) in cases {
        let merchant = Merchant::replying(200, "{}");
        drop(block_on(get_cart(&format!("{}{base}", merchant.url))));
        let request = merchant.single();
        assert_eq!(
            request_target(&request),
            format!("{path}?cart_id=c1&consumer_id=user-1"),
            "{base}"
        );
        assert_signed(&request, authority(&merchant), path, "?cart_id=c1&consumer_id=user-1");
    }
}

#[test]
fn test_body_bearing_signature_covers_base_path_and_query() {
    if !in_child() {
        return;
    }
    let merchant = Merchant::replying(200, "{}");
    let url = format!("{}/shop", merchant.url);
    drop(block_on(cart::add_to_cart(
        &signer(),
        &DefaultMerchant::new(),
        params(&url, &json!({"product_id": "p1", "quantity": 1})),
    )));
    let request = merchant.single();
    assert_eq!(method(&request), "POST");
    assert_signed(&request, authority(&merchant), "/shop/cart/add", "?consumer_id=user-1");
}

#[test]
fn test_merchant_url_with_query_or_fragment_is_rejected_before_sending() {
    if !in_child() {
        return;
    }
    for suffix in ["/api?tenant=1", "/api#top"] {
        let merchant = Merchant::replying(200, "{}");
        let result = block_on(get_cart(&format!("{}{suffix}", merchant.url)));
        assert_matches!(result, Err(BridgeError::InvalidMerchantUrl(_)), "{suffix}");
        assert!(merchant.requests().is_empty(), "{suffix}");
    }
}

// #354

#[test]
fn test_get_dropped_connection_is_retried() {
    if !in_child() {
        return;
    }
    let merchant = Merchant::start(|_| Action::Drop);
    let result = block_on(get_cart(&merchant.url));
    assert_matches!(result, Err(BridgeError::HttpError(_)));
    assert_eq!(merchant.requests().len(), 3);
}

#[test]
fn test_get_repeated_drops_open_the_circuit() {
    if !in_child() {
        return;
    }
    let merchant = Merchant::start(|_| Action::Drop);
    block_on(async {
        drop(get_cart(&merchant.url).await);
        drop(get_cart(&merchant.url).await);
        let before = merchant.requests().len();
        let result = get_cart(&merchant.url).await;
        assert_matches!(result, Err(BridgeError::CircuitOpen));
        assert_eq!(merchant.requests().len(), before);
    });
}

#[test]
fn test_get_reports_merchant_error_when_circuit_opens_between_attempts() {
    if !in_child() {
        return;
    }
    let merchant = Merchant::replying(503, "busy");
    block_on(async {
        drop(get_cart(&merchant.url).await);
        // The fifth failure opens the circuit during this call's second attempt.
        let error = get_cart(&merchant.url).await.expect_err("503");
        assert_matches!(error, BridgeError::MerchantStatus { .. }, "{error:?}");
        assert_eq!(merchant.requests().len(), 5);
    });
}

#[tokio::test(start_paused = true)]
async fn test_retry_with_backoff_keeps_last_error_when_circuit_opens() {
    let mut calls = 0;
    let result: tap_mcp_bridge::Result<()> = retry_with_backoff(&RetryPolicy::default(), || {
        calls += 1;
        let call = calls;
        async move {
            Err(if call == 1 {
                BridgeError::MerchantStatus {
                    status: reqwest::StatusCode::SERVICE_UNAVAILABLE,
                    excerpt: "first".to_owned(),
                }
            } else {
                BridgeError::CircuitOpen
            })
        }
    })
    .await;
    assert_matches!(result, Err(BridgeError::MerchantStatus { .. }), "{result:?}");
    assert_eq!(calls, 2);
}

// #368

#[test]
fn test_error_body_read_stops_at_the_excerpt_source_limit() {
    if !in_child() {
        return;
    }
    let merchant = Merchant::start(|_| Action::Reply {
        status: 400,
        body: "x".repeat(1024),
        missing: 100_000,
    });
    block_on(async {
        let error = tokio::time::timeout(Duration::from_secs(10), get_cart(&merchant.url))
            .await
            .expect("the call must not wait for the rest of the error body")
            .expect_err("400");
        assert_matches!(error, BridgeError::MerchantStatus { .. }, "{error:?}");
    });
}

const RSA_1024_PUBLIC_PEM: &str = "-----BEGIN PUBLIC KEY-----
MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC3xH2+7L8zaH6JWW1Wj8UiSeBg
wRu5c1j/klPUGIlnTzcNIA3ltJXYk+RjOmvcQAoQRKsIIE3mOtXGsvVaycRNeqRb
vhProIYIrIlOGpQjRjhs/l+JTgoTkPGpjP4Nd5voHe26VjygeReS/KFaMwdulG4m
kCTksUa5hKyJ/2RklQIDAQAB
-----END PUBLIC KEY-----";

const RSA_2047_PUBLIC_PEM: &str = "-----BEGIN PUBLIC KEY-----
MIIBITANBgkqhkiG9w0BAQEFAAOCAQ4AMIIBCQKCAQBpqvh2qJms9hqX5R1wEtQH
MsvkjhYnpt7/Bw0NxO1cRbRaL9oadVqYlkJaDN7HKk/rlYWNVEF2RUBSEMbHu2Sq
rtexEnyLUf6n7COGeisCzfUKnuSzq1rcTMn/C/1G9pZGF7E4nNc5E65UEDffT1QR
D8Ve4WjEWdA84T8qbRoj1dfLCtAk0Aoeqq/9VzDWK84pWK7bgZhGE7atNoppEvve
RyrIqHHO31+nXJhQV0eQ4z4C3uoF+EuyFpHARusLLdfmKoa2+RZ7qHHr/w1i3RPM
tMZyGFC0MRQ2BHBqbZZDX83ABoCfwPfwZqHsQmNwi7cmt1gmidKhS9iFSws9aKtb
AgMBAAE=
-----END PUBLIC KEY-----";

#[test]
fn test_rsa_public_key_below_2048_bits_is_rejected() {
    for pem in [RSA_1024_PUBLIC_PEM, RSA_2047_PUBLIC_PEM] {
        let result = RsaPublicKey::from_pem(pem.as_bytes());
        assert_matches!(result, Err(BridgeError::CryptoError(_)));
    }
}
