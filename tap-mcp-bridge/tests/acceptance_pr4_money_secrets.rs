//! Acceptance tests for the `Money` type (#363) and the secret payment fields (#358).

use std::assert_matches;

use chrono::{TimeZone, Utc};
use proptest::prelude::*;
use rust_decimal::Decimal;
use secrecy::SecretString;
use serde_json::{Value, json};
use tap_mcp_bridge::{
    BridgeError,
    mcp::{
        models::{CurrencyCode, Money, PaymentResult},
        payment::PaymentMethodParams,
        subscriptions::{
            calculate_charge, calculate_credit,
            models::{SubscriptionPlan, UsageSummary},
            tools::ProrationPreview,
        },
    },
    tap::apc::PaymentMethod,
};

fn code(code: &str) -> CurrencyCode {
    code.parse().expect("currency")
}

fn money(cents: i64, currency: &str) -> Money {
    Money::new(Decimal::new(cents, 2), code(currency))
}

fn assert_money(money: &Money, amount: Decimal, currency: &str) {
    assert_eq!(money.amount(), amount, "amount");
    assert_eq!(money.currency(), &code(currency), "currency");
}

// #363

proptest! {
    #[test]
    fn test_money_arithmetic_keeps_the_currency_and_inverts(a in any::<i64>(), b in any::<i64>()) {
        let sum = money(a, "EUR").checked_add(money(b, "EUR")).expect("sum");
        assert_money(&sum, Decimal::new(a, 2) + Decimal::new(b, 2), "EUR");
        let back = sum.checked_sub(money(b, "EUR")).expect("difference");
        assert_money(&back, Decimal::new(a, 2), "EUR");
    }
}

#[test]
fn test_money_of_different_currencies_cannot_be_combined() {
    for result in [
        money(100, "EUR").checked_add(money(100, "USD")),
        money(100, "EUR").checked_sub(money(100, "USD")),
    ] {
        let error = result.expect_err("mismatch");
        assert_matches!(
            error,
            BridgeError::CurrencyMismatch { ref left, ref right }
                if *left == code("EUR") && *right == code("USD"),
            "{error:?}"
        );
    }
}

#[test]
fn test_money_overflow_is_an_error() {
    let max = || Money::new(Decimal::MAX, code("EUR"));
    let min = Money::new(Decimal::MIN, code("EUR"));
    assert_matches!(max().checked_add(max()), Err(BridgeError::InvalidInput(_)));
    assert_matches!(min.checked_sub(max()), Err(BridgeError::InvalidInput(_)));
}

#[test]
fn test_response_amounts_carry_the_currency_of_the_response() {
    let time = "2026-01-15T00:00:00Z";
    let payment: PaymentResult = serde_json::from_value(json!({
        "transaction_id": "t1", "status": "Approved", "order_id": "o1", "amount": "12.50",
        "currency": "eur", "message": null,
    }))
    .expect("payment");
    assert_money(&payment.amount, Decimal::new(1250, 2), "EUR");

    let preview: ProrationPreview = serde_json::from_value(json!({
        "credit_amount": "1.00", "charge_amount": "3.50", "net_amount": "2.50",
        "effective_date": time, "currency": "CHF",
        "line_items": [{"description": "d", "amount": "-1.00", "quantity": 1,
                        "period_start": time, "period_end": time}],
    }))
    .expect("preview");
    assert_money(&preview.credit_amount, Decimal::new(100, 2), "CHF");
    assert_money(&preview.charge_amount, Decimal::new(350, 2), "CHF");
    assert_money(&preview.net_amount, Decimal::new(250, 2), "CHF");
    assert_money(&preview.line_items[0].amount, Decimal::new(-100, 2), "CHF");

    let usage: UsageSummary = serde_json::from_value(json!({
        "subscription_id": "sub-1", "period_start": time, "period_end": time,
        "metrics": [{"metric_id": "m", "metric_name": "M", "current_usage": 5, "included": 1,
                     "overage": 4, "charges": "0.40"}],
        "estimated_charges": "0.70", "currency": "GBP",
    }))
    .expect("usage");
    assert_money(&usage.estimated_charges, Decimal::new(70, 2), "GBP");
    assert_money(&usage.metrics[0].charges, Decimal::new(40, 2), "GBP");
}

#[test]
fn test_proration_returns_money_in_the_currency_it_was_given() {
    let day = |day| Utc.with_ymd_and_hms(2026, 1, day, 0, 0, 0).single().expect("date");
    let credit = calculate_credit(day(1), day(31), day(16), money(3000, "SEK")).expect("credit");
    assert_money(&credit, Decimal::new(1500, 2), "SEK");
    let charge = calculate_charge(day(1), day(31), day(16), money(5000, "SEK")).expect("charge");
    assert_money(&charge, Decimal::new(2500, 2), "SEK");
}

fn plan_with(pricing: &Value) -> SubscriptionPlan {
    serde_json::from_value(json!({
        "id": "plan-1", "name": "P", "description": "D", "pricing": pricing,
        "billing_cycle": {"type": "monthly", "anchor_day": 1}, "trial": null,
        "features": [], "active": true, "currency": "NOK",
    }))
    .expect("plan")
}

#[test]
fn test_plan_minimum_price_is_money_in_the_plan_currency() {
    for (pricing, expected) in [
        (
            json!({"type": "flat_rate", "amount": "9.00", "setup_fee": null}),
            Decimal::new(900, 2),
        ),
        (
            json!({"type": "per_seat", "price_per_seat": "4.00", "minimum_seats": 3,
                   "maximum_seats": null, "volume_discounts": []}),
            Decimal::new(1200, 2),
        ),
    ] {
        let price = plan_with(&pricing).minimum_price().expect("price");
        assert_money(&price, expected, "NOK");
    }
}

#[test]
fn test_plan_minimum_price_overflow_is_an_error() {
    let pricing = json!({"type": "per_seat", "price_per_seat": Decimal::MAX.to_string(),
                         "minimum_seats": 2, "maximum_seats": null, "volume_discounts": []});
    assert_matches!(plan_with(&pricing).minimum_price(), Err(BridgeError::InvalidInput(_)));
}

fn assert_mixed_currencies_are_not_serialized<T: serde::Serialize>(value: &T, field: &str) {
    let error = serde_json::to_value(value).expect_err(field).to_string();
    assert!(error.contains("currency mismatch"), "{field}: {error}");
}

#[test]
fn test_preview_with_mixed_currencies_is_not_serialized() {
    let time = "2026-01-15T00:00:00Z";
    let preview: ProrationPreview = serde_json::from_value(json!({
        "credit_amount": "1.00", "charge_amount": "3.50", "net_amount": "2.50",
        "effective_date": time, "currency": "CHF",
        "line_items": [{"description": "d", "amount": "-1.00", "quantity": 1,
                        "period_start": time, "period_end": time}],
    }))
    .expect("preview");
    serde_json::to_value(&preview).expect("one currency");

    let mut mixed = preview.clone();
    mixed.credit_amount = money(100, "USD");
    assert_mixed_currencies_are_not_serialized(&mixed, "credit_amount");
    let mut mixed = preview.clone();
    mixed.charge_amount = money(350, "USD");
    assert_mixed_currencies_are_not_serialized(&mixed, "charge_amount");
    let mut mixed = preview.clone();
    mixed.net_amount = money(250, "USD");
    assert_mixed_currencies_are_not_serialized(&mixed, "net_amount");
    let mut mixed = preview;
    mixed.line_items[0].amount = money(-100, "USD");
    assert_mixed_currencies_are_not_serialized(&mixed, "line item");
}

#[test]
fn test_usage_summary_with_mixed_currencies_is_not_serialized() {
    let time = "2026-01-15T00:00:00Z";
    let usage: UsageSummary = serde_json::from_value(json!({
        "subscription_id": "sub-1", "period_start": time, "period_end": time,
        "metrics": [{"metric_id": "m", "metric_name": "M", "current_usage": 5, "included": 1,
                     "overage": 4, "charges": "0.40"}],
        "estimated_charges": "0.70", "currency": "GBP",
    }))
    .expect("usage");
    serde_json::to_value(&usage).expect("one currency");

    let mut mixed = usage.clone();
    mixed.estimated_charges = money(70, "USD");
    assert_mixed_currencies_are_not_serialized(&mixed, "estimated_charges");
    let mut mixed = usage;
    mixed.metrics[0].charges = money(40, "USD");
    assert_mixed_currencies_are_not_serialized(&mixed, "metric charges");
}

// #358

fn secret(value: &str) -> SecretString {
    SecretString::from(value.to_owned())
}

#[test]
fn test_secret_payment_fields_are_secret_strings_and_still_convert() {
    let token = uuid::Uuid::new_v4().simple().to_string();
    let methods = [
        PaymentMethodParams::Card {
            card_number: secret("4111111111111111"),
            expiry_month: "12".to_owned(),
            expiry_year: "27".to_owned(),
            cvv: secret("123"),
            cardholder_name: "J".to_owned(),
        },
        PaymentMethodParams::BankAccount {
            account_number: secret("000111222333"),
            routing_number: secret("021000021"),
            account_type: "checking".to_owned(),
            account_holder_name: "J".to_owned(),
        },
        PaymentMethodParams::DigitalWallet {
            wallet_type: "apple_pay".to_owned(),
            wallet_token: secret(&token),
            account_holder_name: "J".to_owned(),
        },
    ];
    for method in methods {
        PaymentMethod::try_from(method).expect("valid payment method");
    }
}

#[test]
fn test_secret_payment_fields_keep_their_validation() {
    let invalid: Value = json!({"type": "card", "card_number": "1", "expiry_month": "13",
                                "expiry_year": "27", "cvv": "1", "cardholder_name": "J"});
    let params: PaymentMethodParams = serde_json::from_value(invalid).expect("shape");
    assert!(PaymentMethod::try_from(params).is_err());
}
