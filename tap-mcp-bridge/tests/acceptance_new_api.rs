//! Acceptance tests for API declared by the plan that does not exist yet (W0 stubs).

use std::{
    assert_matches,
    sync::atomic::{AtomicU32, Ordering},
    time::Duration,
};

use proptest::prelude::*;
use serde_json::json;
use tap_mcp_bridge::{
    BridgeError, DefaultMerchant, MerchantApi,
    mcp::{
        cart::GetCartParams, context::ConsumerContext, models::CurrencyCode,
        payment::PaymentMethodParams,
    },
    reliability::{
        CircuitBreaker, CircuitBreakerConfig, RetryPolicy, is_retryable, retry_with_backoff,
    },
    security::{RateLimitConfig, RateLimiter},
    tap::{
        acro::ContextualData,
        apc::{AccountType, ExpiryMonth, ExpiryYear, PaymentMethod},
    },
};

// #244

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn test_currency_code_from_str_accepts_exactly_three_ascii_letters(
        input in "[a-zA-Z0-9é ]{0,5}|[a-zA-Z]{3}",
    ) {
        let valid = input.len() == 3 && input.bytes().all(|b| b.is_ascii_alphabetic());
        match input.parse::<CurrencyCode>() {
            Ok(code) => {
                prop_assert!(valid);
                let upper = input.to_ascii_uppercase();
                prop_assert_eq!(code.as_str(), upper.as_str());
                let owned = CurrencyCode::try_from(input.clone()).expect("same as from_str");
                prop_assert_eq!(owned.as_str(), upper.as_str());
            }
            Err(_) => prop_assert!(!valid),
        }
    }
}

// #255

#[test]
fn test_expiry_and_account_type_keep_accepted_text() {
    for month in ["1", "01", "9", "12"] {
        assert_eq!(month.parse::<ExpiryMonth>().expect(month).as_str(), month);
    }
    for month in ["", "0", "00", "13", "001", "+1", "1a", "١"] {
        assert!(month.parse::<ExpiryMonth>().is_err(), "{month}");
    }
    for year in ["27", "2027"] {
        assert_eq!(year.parse::<ExpiryYear>().expect(year).as_str(), year);
    }
    for year in ["", "7", "027", "20270", "2a", "+27"] {
        assert!(year.parse::<ExpiryYear>().is_err(), "{year}");
    }
    assert_matches!("checking".parse(), Ok(AccountType::Checking));
    assert_matches!("savings".parse(), Ok(AccountType::Savings));
    for bad in ["", "Checking", "current"] {
        assert!(bad.parse::<AccountType>().is_err(), "{bad}");
    }
}

#[test]
fn test_try_from_payment_params_rejects_invalid_values_without_echo() {
    let card = |month: &str, year: &str| {
        json!({"type": "card", "card_number": "4111111111111111", "expiry_month": month,
               "expiry_year": year, "cvv": "123", "cardholder_name": "J"})
    };
    let bank = json!({"type": "bank_account", "account_number": "1", "routing_number": "2",
                      "account_type": "zzyzx", "account_holder_name": "J"});
    for (params, secret) in
        [(card("77", "27"), "77"), (card("12", "zzyzx"), "zzyzx"), (bank, "zzyzx")]
    {
        let params: PaymentMethodParams = serde_json::from_value(params).expect("params");
        let error = PaymentMethod::try_from(params).expect_err("invalid value");
        assert_matches!(error, BridgeError::InvalidInput(_), "{error:?}");
        assert!(!error.to_string().contains(secret), "{error}");
    }
}

// #240 / #245 / #251

fn status_error(status: u16) -> BridgeError {
    BridgeError::MerchantStatus {
        status: status.try_into().expect("status"),
        excerpt: String::new(),
    }
}

#[test]
fn test_is_retryable_new_variants() {
    assert!(is_retryable(&status_error(500)));
    assert!(is_retryable(&status_error(503)));
    assert!(!is_retryable(&status_error(400)));
    assert!(!is_retryable(&status_error(429)));
    assert!(!is_retryable(&BridgeError::ResponseTooLarge { limit: 1 }));
}

#[tokio::test(start_paused = true)]
async fn test_retry_with_backoff_server_error_uses_all_attempts() {
    let calls = AtomicU32::new(0);
    let result: tap_mcp_bridge::Result<()> = retry_with_backoff(&RetryPolicy::default(), || {
        calls.fetch_add(1, Ordering::SeqCst);
        async { Err(status_error(503)) }
    })
    .await;
    assert_matches!(result, Err(BridgeError::MerchantStatus { .. }));
    assert_eq!(calls.load(Ordering::SeqCst), 3);
}

// #230

#[tokio::test(start_paused = true)]
async fn test_rate_limiter_refills_on_tokio_clock() {
    let limiter = RateLimiter::new(RateLimitConfig { requests_per_second: 1, burst_size: 1 });
    limiter.acquire().await.expect("burst token");
    assert!(limiter.acquire().await.is_err());
    tokio::time::advance(Duration::from_secs(1)).await;
    limiter.acquire().await.expect("refilled token");
}

#[tokio::test(start_paused = true)]
async fn test_circuit_breaker_reset_timeout_follows_tokio_clock() {
    let breaker = CircuitBreaker::new(CircuitBreakerConfig {
        failure_threshold: 1,
        success_threshold: 1,
        reset_timeout: Duration::from_mins(1),
    });
    drop(breaker.call(|| async { Err::<(), _>("boom") }).await);
    assert!(breaker.call(|| async { Ok::<_, &str>(()) }).await.is_err());
    tokio::time::advance(Duration::from_secs(61)).await;
    breaker.call(|| async { Ok::<_, &str>(()) }).await.expect("half-open trial");
}

// #232

#[test]
fn test_default_merchant_auth_config_reflects_configuration() {
    assert!(DefaultMerchant::new().auth_config().is_none());
    let merchant = DefaultMerchant::from_toml(
        "name = \"M\"\nbase_url = \"https://api.example.com\"\n[auth]\ntype = \"bearer\"\nenv_var \
         = \"T\"\n",
    )
    .expect("config");
    assert!(merchant.auth_config().is_some());
}

// #229

#[test]
fn test_consumer_context_is_flattened_and_converts_to_contextual_data() {
    let params: GetCartParams = serde_json::from_value(json!({
        "merchant_url": "https://m.example.com", "consumer_id": "u", "cart_id": "c",
        "country_code": "US", "zip": "94025", "ip_address": "192.0.2.7",
        "user_agent": "agent/1.0", "platform": "macOS"
    }))
    .expect("flat JSON");
    let context: ConsumerContext = params.context;
    let data = ContextualData::from(context);
    assert_eq!(data.country_code, "US");
    assert_eq!(data.zip, "94025");
    assert_eq!(data.ip_address, "192.0.2.7");
    assert_eq!(data.device_data.user_agent, "agent/1.0");
    assert_eq!(data.device_data.platform, "macOS");
}
