//! A merchant type of its own implements `SubscriptionMerchantApi` and uses the subscription tools.

#[expect(
    dead_code,
    reason = "each test binary uses a part of the shared helpers"
)]
mod common;

use std::assert_matches;

use common::{Merchant, block_on, in_child, params, signer};
use serde::Deserialize;
use serde_json::json;
use tap_mcp_bridge::{
    BridgeError, DefaultMerchant, Result,
    mcp::{
        ids::{CartId, ItemId, OrderId, ProductId},
        models,
        subscriptions::{
            lifecycle::SubscriptionResponse,
            models::{PlanCatalog, SubscriptionPlan, UsageSummary},
            tools::{self as subs, ProrationPreview},
        },
        tools,
    },
    merchant::{
        DefaultSubscriptionEndpointResolver, EndpointResolver, FieldMapper, MerchantApi,
        MerchantAuth, SubscriptionDocument, SubscriptionEndpointResolver, SubscriptionMerchantApi,
        SubscriptionSettings,
    },
};

#[derive(Debug)]
struct OwnMerchant {
    base: DefaultMerchant,
    resolver: OwnResolver,
    settings: SubscriptionSettings,
}

/// Answers every operation with the same path.
#[derive(Debug)]
struct OwnResolver(&'static str);

impl EndpointResolver for OwnResolver {
    fn products_endpoint(&self) -> String {
        self.0.to_owned()
    }

    fn catalog_endpoint(&self) -> String {
        self.0.to_owned()
    }

    fn product_endpoint(&self, _: &ProductId) -> String {
        self.0.to_owned()
    }

    fn cart_endpoint(&self, _: &CartId) -> String {
        self.0.to_owned()
    }

    fn add_to_cart_endpoint(&self) -> String {
        self.0.to_owned()
    }

    fn update_cart_item_endpoint(&self, _: &ItemId) -> String {
        self.0.to_owned()
    }

    fn remove_cart_item_endpoint(&self, _: &ItemId) -> String {
        self.0.to_owned()
    }

    fn create_order_endpoint(&self) -> String {
        self.0.to_owned()
    }

    fn order_endpoint(&self, _: &OrderId) -> String {
        self.0.to_owned()
    }

    fn checkout_endpoint(&self) -> String {
        self.0.to_owned()
    }
}

fn own_merchant(path: &'static str) -> OwnMerchant {
    OwnMerchant {
        base: DefaultMerchant::new(),
        resolver: OwnResolver(path),
        settings: SubscriptionSettings::default(),
    }
}

#[derive(Deserialize)]
struct OwnCatalog {
    offers: Vec<SubscriptionPlan>,
}

impl MerchantApi for OwnMerchant {
    type CartState = models::CartState;
    type Order = models::Order;
    type PaymentResult = models::PaymentResult;
    type Product = models::Product;
    type ProductCatalog = models::ProductCatalog;

    fn endpoint_resolver(&self) -> &dyn EndpointResolver {
        &self.resolver
    }

    fn field_mapper(&self) -> &dyn FieldMapper {
        self.base.field_mapper()
    }

    fn auth_config(&self) -> Option<MerchantAuth<'_>> {
        None
    }

    fn to_standard_catalog(&self, catalog: Self::ProductCatalog) -> Result<models::ProductCatalog> {
        Ok(catalog)
    }

    fn to_standard_product(&self, product: Self::Product) -> Result<models::Product> {
        Ok(product)
    }

    fn to_standard_cart(&self, cart: Self::CartState) -> Result<models::CartState> {
        Ok(cart)
    }

    fn to_standard_order(&self, order: Self::Order) -> Result<models::Order> {
        Ok(order)
    }

    fn to_standard_payment(&self, result: Self::PaymentResult) -> Result<models::PaymentResult> {
        Ok(result)
    }
}

impl SubscriptionMerchantApi for OwnMerchant {
    type Plan = SubscriptionPlan;
    type PlanCatalog = OwnCatalog;
    type ProrationPreview = ProrationPreview;
    type Subscription = SubscriptionResponse;
    type UsageSummary = UsageSummary;

    fn subscription_endpoints(&self) -> &dyn SubscriptionEndpointResolver {
        &DefaultSubscriptionEndpointResolver
    }

    fn subscription_fields(&self, _document: SubscriptionDocument) -> &dyn FieldMapper {
        self.base.field_mapper()
    }

    fn subscription_settings(&self) -> &SubscriptionSettings {
        &self.settings
    }

    fn to_standard_plan_catalog(&self, catalog: Self::PlanCatalog) -> Result<PlanCatalog> {
        let total = 7;
        Ok(PlanCatalog { plans: catalog.offers, total, page: 1, per_page: total })
    }

    fn to_standard_plan(&self, plan: Self::Plan) -> Result<SubscriptionPlan> {
        Ok(plan)
    }

    fn to_standard_subscription(&self, sub: Self::Subscription) -> Result<SubscriptionResponse> {
        Ok(sub)
    }

    fn to_standard_usage(&self, usage: Self::UsageSummary) -> Result<UsageSummary> {
        Ok(usage)
    }

    fn to_standard_proration(&self, preview: Self::ProrationPreview) -> Result<ProrationPreview> {
        Ok(preview)
    }
}

#[test]
fn test_custom_merchant_uses_a_subscription_tool() {
    if !in_child() {
        return;
    }
    let server = Merchant::replying(200, r#"{"offers":[]}"#);
    let merchant = own_merchant("/unused");
    let catalog = block_on(subs::get_subscription_plans(
        &signer(),
        &merchant,
        params(&server.url, &json!({})),
    ))
    .expect("plan catalog");
    assert_eq!(catalog.total, 7);
    assert!(format!("{:?}", server.single()).contains("/subscriptions/plans"));
}

#[test]
fn test_resolver_path_that_would_be_rewritten_is_refused_before_sending() {
    if !in_child() {
        return;
    }
    for path in ["api/checkout", "", "/a/../admin", "/a?x=1", "/a#frag", "/a ", "@other.example/"] {
        let server = Merchant::replying(200, "{}");
        let result = block_on(tools::checkout_with_tap(
            &signer(),
            &own_merchant(path),
            params(&server.url, &json!({"intent": "buy"})),
        ));
        assert_matches!(result, Err(BridgeError::InvalidInput(_)), "{path:?}");
        assert!(server.requests().is_empty(), "{path:?}");
    }
}

#[test]
fn test_resolver_path_is_sent_as_written() {
    if !in_child() {
        return;
    }
    let server = Merchant::replying(200, "{}");
    drop(block_on(tools::checkout_with_tap(
        &signer(),
        &own_merchant("/api/checkout"),
        params(&server.url, &json!({"intent": "buy"})),
    )));
    assert!(format!("{:?}", server.single()).contains("/api/checkout?"));
}
