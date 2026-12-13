//! Acceptance tests for `SubscriptionMerchantConfig` wired into the subscription tools (#389).

#[expect(
    dead_code,
    reason = "each test binary uses a part of the shared helpers"
)]
mod common;
#[expect(
    dead_code,
    reason = "each test binary uses a part of the shared helpers"
)]
mod wire_support;

use std::assert_matches;

use common::{Merchant, block_on, in_child, params, signer};
use serde_json::{Value, json};
use tap_mcp_bridge::{
    BridgeError, DefaultMerchant, MerchantApi,
    mcp::subscriptions::tools as subs,
    merchant::{
        DefaultSubscriptionMerchant, SubscriptionMerchantApi, SubscriptionMerchantConfig,
        subscription_traits::SubscriptionDocument,
    },
};
use wire_support::{json_body, silent, target};

const PUBLIC_KEY_PEM: &str = "-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAu1SU1LfVLPHCozMxH2Mo
4lgOEePzNm0tRgeLezV6ffAt0gunVTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u
+qKhbwKfBstIs+bMY2Zkp18gnTxKLxoS2tFczGkPLPgizskuemMghRniWaoLcyeh
kd3qqGElvW/VDL5AaWTg0nLVkjRo9z+40RQzuVaE8AkAFmxZzow3x+VJYKdjykkJ
0iT9wCS0DRTXu269V264Vf/3jvredZiKRkgwlL9xNAwxXFg0x/XFw005UWVRIkdg
cKWTjpBP2dPwVZ4WWC+9aGVd+Gyn1o0CLelf4rEjGoXbAAEgAqeGUxrcIlbjXfbc
mwIDAQAB
-----END PUBLIC KEY-----";

fn config(toml: &str) -> SubscriptionMerchantConfig {
    toml::from_str(&format!("name = \"M\"\nbase_url = \"\"\n{toml}")).expect("TOML")
}

fn merchant(toml: &str) -> DefaultSubscriptionMerchant {
    DefaultSubscriptionMerchant::with_config(config(toml)).expect("subscription config")
}

#[derive(Debug, Clone, Copy)]
enum Tool {
    Plans,
    Plan,
    Create,
    Get,
    Update,
    Cancel,
    Pause,
    Resume,
    Report,
    Usage,
    PaymentMethod,
    Proration,
}

/// Calls `tool` against `url`; the result only matters for its error.
async fn call(
    merchant: &DefaultSubscriptionMerchant,
    url: &str,
    tool: Tool,
) -> tap_mcp_bridge::Result<()> {
    let signer = signer();
    let sub = json!({"subscription_id": "sub-1"});
    macro_rules! run {
        ($function:path, $extra:expr) => {
            $function(&signer, merchant, params(url, &$extra)).await.map(drop)
        };
    }
    match tool {
        Tool::Plans => run!(subs::get_subscription_plans, json!({})),
        Tool::Plan => run!(subs::get_subscription_plan, json!({"plan_id": "plan-1"})),
        Tool::Create => run!(subs::create_subscription, json!({"plan_id": "plan-1"})),
        Tool::Get => run!(subs::get_subscription, sub),
        Tool::Update => run!(subs::update_subscription, sub),
        Tool::Cancel => run!(subs::cancel_subscription, sub),
        Tool::Pause => run!(subs::pause_subscription, sub),
        Tool::Resume => run!(subs::resume_subscription, sub),
        Tool::Report => run!(
            subs::report_usage,
            json!({"subscription_id": "sub-1", "metric_id": "m", "quantity": 1})
        ),
        Tool::Usage => run!(subs::get_usage, sub),
        Tool::PaymentMethod => run!(
            subs::update_payment_method,
            json!({"subscription_id": "sub-1", "merchant_public_key_pem": PUBLIC_KEY_PEM,
                   "payment_method": {"type": "card", "card_number": "4111111111111111",
                   "expiry_month": "12", "expiry_year": "27", "cvv": "123",
                   "cardholder_name": "J"}})
        ),
        Tool::Proration => run!(subs::preview_proration, sub),
    }
}

fn path_of(merchant: &DefaultSubscriptionMerchant, tool: Tool) -> (String, String) {
    let server = silent();
    drop(block_on(call(merchant, &server.url, tool)));
    let (method, path, _) = target(&server.single());
    (method, path)
}

#[test]
fn test_every_subscription_tool_uses_its_configured_endpoint() {
    if !in_child() {
        return;
    }
    let merchant = merchant(
        r#"
        api_prefix = "/api"
        [subscription_endpoints]
        plans = "/billing/plans"
        plan = "/billing/plans/{id}"
        subscriptions = "/subs"
        subscription = "/subs/{id}"
        cancel = "/subs/{id}/stop"
        pause = "/subs/{id}/hold"
        resume = "/subs/{id}/go"
        usage = "/subs/{id}/meter"
        usage_summary = "/subs/{id}/meter/total"
        payment_method = "/subs/{id}/card"
        proration_preview = "/subs/{id}/quote"
        "#,
    );
    let expected = [
        (Tool::Plans, "GET", "/api/billing/plans"),
        (Tool::Plan, "GET", "/api/billing/plans/plan-1"),
        (Tool::Create, "POST", "/api/subs"),
        (Tool::Get, "GET", "/api/subs/sub-1"),
        (Tool::Update, "PUT", "/api/subs/sub-1"),
        (Tool::Cancel, "POST", "/api/subs/sub-1/stop"),
        (Tool::Pause, "POST", "/api/subs/sub-1/hold"),
        (Tool::Resume, "POST", "/api/subs/sub-1/go"),
        (Tool::Report, "POST", "/api/subs/sub-1/meter"),
        (Tool::Usage, "GET", "/api/subs/sub-1/meter/total"),
        (Tool::PaymentMethod, "PUT", "/api/subs/sub-1/card"),
        (Tool::Proration, "POST", "/api/subs/sub-1/quote"),
    ];
    for (tool, method, path) in expected {
        assert_eq!(path_of(&merchant, tool), (method.to_owned(), path.to_owned()), "{tool:?}");
    }
}

#[test]
fn test_unset_subscription_endpoints_fall_back_to_the_standard_paths() {
    if !in_child() {
        return;
    }
    let merchant = merchant("[subscription_endpoints]\ncancel = \"/stop/{id}\"\n");
    assert_eq!(path_of(&merchant, Tool::Cancel).1, "/stop/sub-1");
    assert_eq!(path_of(&merchant, Tool::Pause).1, "/subscriptions/sub-1/pause");
    let standard = DefaultSubscriptionMerchant::new(DefaultMerchant::new());
    assert_eq!(path_of(&merchant, Tool::Get), path_of(&standard, Tool::Get));
}

#[test]
fn test_invalid_subscription_templates_and_tables_are_refused() {
    let rejected = [
        "[subscription_endpoints]\nplans = \"/p/{id}\"",
        "[subscription_endpoints]\nsubscriptions = \"/s/{id}\"",
        "[subscription_endpoints]\nplan = \"/p\"",
        "[subscription_endpoints]\ncancel = \"/c\"",
        "[subscription_field_mappings.plan]\nx = \"not_a_field\"",
        "[subscription_field_mappings.usage]\nx = \"plan_id\"",
        "[subscription_field_mappings.subscription]\na = \"id\"\nb = \"id\"",
    ];
    for toml in rejected {
        let result = DefaultSubscriptionMerchant::with_config(config(toml));
        assert_matches!(result, Err(BridgeError::MerchantConfigError(_)), "{toml}");
    }
}

#[test]
fn test_document_table_renames_responses_but_not_requests() {
    if !in_child() {
        return;
    }
    let merchant = merchant(
        r#"
        [field_mappings.response]
        owner = "consumer_id"
        [subscription_field_mappings.subscription]
        sid = "id"
        product = "plan_id"
        "#,
    );
    let server = Merchant::replying(
        200,
        r#"{"sid":"sub-1","product":"plan-1","owner":"user-1","quantity":1,
            "created_at":"2026-01-01T00:00:00Z","current_period_start":"2026-01-01T00:00:00Z",
            "current_period_end":"2026-02-01T00:00:00Z","billing_address":null,
            "billing_cycle":{"type":"monthly","anchor_day":1},"currency":"USD",
            "current_period_amount":"1","payment_method_id":null,"metadata":{"sid":"keep"},
            "state_data":{"state":"active","activated_at":"2026-01-01T00:00:00Z",
            "last_payment_at":null},"status":"active"}"#,
    );
    let response = block_on(subs::get_subscription(
        &signer(),
        &merchant,
        params(&server.url, &json!({"subscription_id": "sub-1"})),
    ))
    .expect("mapped subscription");
    assert_eq!(response.data.id.as_str(), "sub-1");
    assert_eq!(response.data.plan_id.as_str(), "plan-1");
    assert_eq!(response.data.consumer_id, "user-1");
    assert_eq!(response.data.metadata, json!({"sid": "keep"}));

    let server = silent();
    drop(block_on(call(&merchant, &server.url, Tool::Create)));
    let sent: Value = json_body(&server.single());
    assert_eq!(sent, json!({"plan_id": "plan-1"}));
}

#[test]
fn test_disabled_capabilities_refuse_their_tools_before_sending() {
    if !in_child() {
        return;
    }
    let cases: [(&str, &[Tool]); 3] = [
        ("supports_pause", &[Tool::Pause, Tool::Resume]),
        ("supports_usage", &[Tool::Report, Tool::Usage]),
        ("supports_proration_preview", &[Tool::Proration]),
    ];
    for (flag, tools) in cases {
        let merchant = merchant(&format!("[subscription_settings]\n{flag} = false\n"));
        for &tool in tools {
            let server = silent();
            let error = block_on(call(&merchant, &server.url, tool)).expect_err("disabled");
            assert_matches!(error, BridgeError::SubscriptionError(_), "{tool:?}: {error:?}");
            assert!(server.requests().is_empty(), "{tool:?}");
        }
    }
}

#[test]
fn test_merchant_exposes_settings_document_mappers_and_base_config() {
    let merchant = merchant(
        r#"
        [subscription_settings]
        grace_period_days = 14
        max_payment_retries = 2
        [subscription_field_mappings.plan]
        plan_id = "id"
        "#,
    );
    let settings = merchant.subscription_settings();
    assert_eq!((settings.grace_period_days, settings.max_payment_retries), (14, 2));
    let plan = merchant.subscription_fields(SubscriptionDocument::Plan);
    assert_eq!(plan.map_response_field("plan_id"), "id");
    assert_eq!(plan.map_request_field("plan_id"), "plan_id");
    let usage = merchant.subscription_fields(SubscriptionDocument::Usage);
    assert_eq!(usage.map_response_field("plan_id"), "plan_id");
    assert!(merchant.auth_config().is_none());
}

#[test]
fn test_standard_fields_cover_every_variant_of_a_document() {
    let expected: [(SubscriptionDocument, &[&str]); 4] = [
        (SubscriptionDocument::Plan, &[
            "plans",
            "id",
            "pricing",
            "interval_days",
            "validity_days",
        ]),
        (SubscriptionDocument::Subscription, &[
            "status",
            "state",
            "trial_end",
            "refund_amount",
        ]),
        (SubscriptionDocument::Usage, &["estimated_charges", "charges", "overage"]),
        (SubscriptionDocument::Proration, &["net_amount", "line_items", "period_start"]),
    ];
    for (document, fields) in expected {
        for field in fields {
            assert!(document.standard_fields().contains(field), "{document:?}: {field}");
        }
    }
}
