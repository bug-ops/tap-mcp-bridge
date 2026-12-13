//! Acceptance tests for public library behaviour that needs no new API.

use std::{
    assert_matches,
    sync::atomic::{AtomicU32, Ordering},
    time::Duration,
};

use ed25519_dalek::SigningKey;
use proptest::prelude::*;
use serde_json::{Value, json};
use tap_mcp_bridge::{
    BridgeError, DefaultMerchant,
    mcp::{
        models::{CartState, PaymentResult},
        payment::PaymentMethodParams,
    },
    reliability::{
        CircuitBreaker, CircuitBreakerConfig, CircuitState, RetryPolicy, retry_with_backoff,
    },
    security::{redact_consumer_id, redact_sensitive},
    tap::{InteractionType, RequestTarget, TapSigner, TapVerifier, apc::PaymentMethod},
};

fn target(url: &str) -> RequestTarget {
    RequestTarget::try_from(&url::Url::parse(url).expect("url")).expect("target")
}

fn signer() -> TapSigner {
    TapSigner::new(SigningKey::from_bytes(&[7; 32]), "agent-1", "https://agent.example.com")
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
}

// #241

#[test]
fn test_redact_sensitive_non_ascii_before_card_number_redacts() {
    let out = redact_sensitive("é1234567890123456");
    assert!(!out.contains("1234567890123456"), "{out}");
    assert!(out.starts_with('é'), "{out}");
}

#[test]
fn test_redact_sensitive_non_ascii_before_grouped_card_and_ssn_redacts() {
    let out = redact_sensitive("Carte refusée: 4111-1111-1111-1111, né 123-45-6789 ééé");
    assert!(!out.contains("4111-1111-1111-1111"), "{out}");
    assert!(!out.contains("123-45-6789"), "{out}");
}

#[test]
fn test_redact_consumer_id_non_ascii_does_not_panic() {
    assert!(redact_consumer_id("éabc").ends_with("abc"));
}

#[test]
fn test_redact_consumer_id_dash_near_end_masks_prefix() {
    assert_eq!(redact_consumer_id("abc-1234"), "****1234");
    assert!(redact_consumer_id("abcdefgh-x").ends_with("gh-x"));
    assert!(!redact_consumer_id("abcdefgh-x").starts_with("abc"));
}

#[test]
fn test_redact_consumer_id_long_prefixed_id_keeps_prefix_and_tail() {
    let out = redact_consumer_id("user-1234567890");
    assert!(out.starts_with("user-") && out.ends_with("7890"), "{out}");
    assert!(!out.contains("123456"), "{out}");
}

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn test_redact_sensitive_is_total(input in "[0-9é€😀 :=a-z-]{0,48}|\\PC{0,48}") {
        drop(redact_sensitive(&input));
    }

    #[test]
    fn test_redact_consumer_id_is_total(input in "[0-9é€😀a-z-]{0,24}|\\PC{0,24}") {
        drop(redact_consumer_id(&input));
    }
}

// #231

#[test]
fn test_verify_request_invalid_signatures_do_not_consume_replay_cache() {
    let signer = signer();
    let key = SigningKey::from_bytes(&[7; 32]).verifying_key();
    let verifier = TapVerifier::new(2);
    let sign = || {
        signer
            .sign_request(
                "POST",
                &target("https://merchant.com/checkout"),
                b"body",
                InteractionType::Checkout,
            )
            .expect("sign")
    };
    let forged = format!("sig1=:{}==:", "A".repeat(86));
    for _ in 0..5 {
        let sig = sign();
        let result = verifier.verify_request(
            "POST",
            &target("https://merchant.com/checkout"),
            b"body",
            &forged,
            &sig.signature_input,
            &key,
        );
        assert_matches!(result, Err(BridgeError::CryptoError(_)), "{result:?}");
    }

    let sig = sign();
    let verify = || {
        verifier.verify_request(
            "POST",
            &target("https://merchant.com/checkout"),
            b"body",
            &sig.signature,
            &sig.signature_input,
            &key,
        )
    };
    verify().expect("legitimate request after forged ones");
    assert_matches!(verify(), Err(BridgeError::ReplayAttack));
}

// #251 L1

#[test]
fn test_circuit_breaker_success_resets_consecutive_failures() {
    runtime().block_on(async {
        let breaker = CircuitBreaker::new(CircuitBreakerConfig {
            failure_threshold: 3,
            success_threshold: 1,
            reset_timeout: Duration::from_mins(1),
        });
        for _ in 0..5 {
            drop(breaker.call(|| async { Err::<(), _>("boom") }).await);
            drop(breaker.call(|| async { Ok::<_, &str>(()) }).await);
        }
        assert_eq!(breaker.state(), CircuitState::Closed);
        for _ in 0..3 {
            drop(breaker.call(|| async { Err::<(), _>("boom") }).await);
        }
        assert_eq!(breaker.state(), CircuitState::Open);
    });
}

// #251 retry contract

#[test]
fn test_retry_with_backoff_permanent_error_runs_once() {
    runtime().block_on(async {
        let calls = AtomicU32::new(0);
        let policy = RetryPolicy {
            max_attempts: 3,
            initial_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(2),
            backoff_multiplier: 2.0,
        };
        let result: Result<(), BridgeError> = retry_with_backoff(&policy, || {
            calls.fetch_add(1, Ordering::SeqCst);
            async { Err(BridgeError::InvalidInput("permanent".to_owned())) }
        })
        .await;
        assert_matches!(result, Err(BridgeError::InvalidInput(_)));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    });
}

// #244

fn cart(currency: &str) -> serde_json::Result<CartState> {
    serde_json::from_value(json!({"cart_id": "c", "items": [], "subtotal": "1", "tax": "0",
                                  "total": "1", "currency": currency}))
}

#[test]
fn test_cart_state_currency_lowercase_normalized_to_uppercase() {
    let out = serde_json::to_value(cart("usd").expect("lowercase accepted")).expect("serialize");
    assert_eq!(out["currency"], Value::from("USD"));
}

#[test]
fn test_cart_state_currency_malformed_rejected_without_echo() {
    for bad in ["", "US", "USDX", "U1D", "ÉUR", "zq9"] {
        let error = cart(bad).expect_err(bad).to_string();
        assert!(bad.len() < 3 || !error.contains(bad), "{error}");
    }
}

#[test]
fn test_payment_result_currency_malformed_rejected() {
    let result = serde_json::from_value::<PaymentResult>(json!({
        "transaction_id": "t", "status": "Approved", "order_id": "o", "amount": "1",
        "currency": "dollars"
    }));
    let error = result.expect_err("invalid currency").to_string();
    assert!(!error.contains("unknown variant"), "{error}");
}

// #257

fn convert<P: TryInto<PaymentMethod>>(params: P) -> Option<PaymentMethod> {
    params.try_into().ok()
}

#[test]
fn test_last_four_non_ascii_number_does_not_panic() {
    for number in ["12é45", "é€😀", "1é", ""] {
        let params: PaymentMethodParams = serde_json::from_value(json!({
            "type": "card", "card_number": number, "expiry_month": "12", "expiry_year": "27",
            "cvv": "123", "cardholder_name": "J"
        }))
        .expect("params");
        let Some(PaymentMethod::Card(card)) = convert(params) else {
            continue;
        };
        assert!(number.ends_with(card.last_four()));
        assert!(number.len() < 4 || card.last_four().len() <= 4);
    }
}

// #232

fn merchant(auth: &str) -> tap_mcp_bridge::Result<DefaultMerchant> {
    DefaultMerchant::from_toml(&format!(
        "name = \"M\"\nbase_url = \"https://api.example.com\"\n[auth]\n{auth}"
    ))
}

#[test]
fn test_merchant_config_oauth2_auth_is_rejected() {
    let result = merchant(
        "type = \"o_auth2\"\ntoken_url = \"https://a.example.com/t\"\nclient_id_env = \
         \"A\"\nclient_secret_env = \"B\"\n",
    );
    assert!(result.is_err());
}

#[test]
fn test_merchant_config_api_key_reserved_header_is_rejected() {
    for header in [
        "Signature",
        "signature-input",
        "Signature-Agent",
        "CONTENT-DIGEST",
        "Content-Type",
        "content-length",
        "Host",
        "Transfer-Encoding",
    ] {
        let result =
            merchant(&format!("type = \"api_key\"\nheader = \"{header}\"\nenv_var = \"K\"\n"));
        assert_matches!(result, Err(BridgeError::MerchantConfigError(_)), "{header}");
    }
}

#[test]
fn test_merchant_config_api_key_custom_header_is_accepted() {
    merchant("type = \"api_key\"\nheader = \"X-Api-Key\"\nenv_var = \"K\"\n").expect("valid");
    merchant("type = \"bearer\"\nenv_var = \"T\"\n").expect("valid");
}

// #252, #253 regression guards

#[test]
fn test_signature_keyid_matches_jwks_kid() {
    let signer = signer();
    let sig = signer
        .sign_request("GET", &target("https://merchant.com/"), b"", InteractionType::Browse)
        .expect("sign");
    let kid = &signer.generate_jwks().keys[0].kid;
    assert!(sig.signature_input.contains(&format!("keyid=\"{kid}\"")), "{kid}");
}
