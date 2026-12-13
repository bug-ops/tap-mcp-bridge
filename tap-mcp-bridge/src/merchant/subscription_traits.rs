//! Subscription merchant API traits.
//!
//! Extends `MerchantApi` with subscription-specific operations.

use std::borrow::Cow;

use serde::de::DeserializeOwned;

use crate::{
    error::Result,
    mcp::{
        models,
        subscriptions::{
            lifecycle::SubscriptionResponse,
            models::{PlanCatalog, PlanId, SubscriptionId, SubscriptionPlan, UsageSummary},
            tools::ProrationPreview,
        },
    },
    merchant::{
        ConfigurableFieldMapper, DefaultMerchant, EndpointResolver, MerchantAuth, PaginationStyle,
        SubscriptionEndpointConfig, SubscriptionFieldMappingConfig, SubscriptionMerchantConfig,
        SubscriptionSettings,
        traits::{FieldMapper, MerchantApi},
    },
};

/// Extension of `MerchantApi` for subscription operations.
///
/// This trait extends the base `MerchantApi` with subscription-specific
/// type mappings and conversions. Implementors can map merchant-specific
/// subscription response formats to the standard types.
///
/// # Implementor contract
///
/// The subscription tools rely on the following.
///
/// - [`subscription_endpoints`](Self::subscription_endpoints) returns full paths below the merchant
///   origin, any prefix included, without a query or fragment.
/// - [`subscription_fields`](Self::subscription_fields) renames query and request body names on the
///   way out and response names on the way in, never two names of one object to the same one. A
///   mapper whose [`FieldMapper::has_custom_mappings`] is `false` renames query names only.
/// - The associated response types deserialize what the merchant sends after that renaming. A usage
///   report is read as the standard
///   [`UsageRecord`](crate::mcp::subscriptions::models::UsageRecord), without conversion.
/// - The tools refuse an operation that [`subscription_settings`](Self::subscription_settings)
///   disables before sending anything.
/// - A conversion may fail. After a state-changing request the tool then reports that the merchant
///   accepted it but the response was unreadable, and drops the conversion error.
/// - Authentication and pagination come from the [`MerchantApi`] implementation.
pub trait SubscriptionMerchantApi: MerchantApi {
    /// Subscription plan catalog response type.
    type PlanCatalog: DeserializeOwned + Send;

    /// Single subscription plan response type.
    type Plan: DeserializeOwned + Send;

    /// Subscription response type.
    type Subscription: DeserializeOwned + Send;

    /// Usage summary response type.
    type UsageSummary: DeserializeOwned + Send;

    /// Proration preview response type.
    type ProrationPreview: DeserializeOwned + Send;

    /// Returns the subscription endpoint resolver.
    fn subscription_endpoints(&self) -> &dyn SubscriptionEndpointResolver;

    /// Returns the field mapper of one subscription document: responses go through the document's
    /// table and then the base response table, requests through the base request table alone.
    fn subscription_fields(&self, document: SubscriptionDocument) -> &dyn FieldMapper;

    /// Returns the subscription capabilities and limits of the merchant.
    fn subscription_settings(&self) -> &SubscriptionSettings;

    /// Converts merchant plan catalog to standard format.
    ///
    /// # Errors
    ///
    /// Returns error if conversion fails.
    fn to_standard_plan_catalog(&self, catalog: Self::PlanCatalog) -> Result<PlanCatalog>;

    /// Converts merchant plan to standard format.
    ///
    /// # Errors
    ///
    /// Returns error if conversion fails.
    fn to_standard_plan(&self, plan: Self::Plan) -> Result<SubscriptionPlan>;

    /// Converts merchant subscription to standard format.
    ///
    /// # Errors
    ///
    /// Returns error if conversion fails.
    fn to_standard_subscription(&self, sub: Self::Subscription) -> Result<SubscriptionResponse>;

    /// Converts merchant usage summary to standard format.
    ///
    /// # Errors
    ///
    /// Returns error if conversion fails.
    fn to_standard_usage(&self, usage: Self::UsageSummary) -> Result<UsageSummary>;

    /// Converts merchant proration preview to standard format.
    ///
    /// # Errors
    ///
    /// Returns error if conversion fails.
    fn to_standard_proration(&self, preview: Self::ProrationPreview) -> Result<ProrationPreview>;
}

const PLAN_FIELDS: &[&str] = &[
    "plans",
    "total",
    "page",
    "per_page",
    "id",
    "name",
    "description",
    "pricing",
    "billing_cycle",
    "trial",
    "features",
    "active",
    "currency",
    "metadata",
    "type",
    "amount",
    "setup_fee",
    "tiers",
    "tier_mode",
    "price",
    "up_to",
    "price_per_seat",
    "minimum_seats",
    "maximum_seats",
    "volume_discounts",
    "min_seats",
    "discount_percent",
    "metric",
    "unit",
    "aggregation",
    "price_per_unit",
    "minimum_commitment",
    "usage_tiers",
    "from",
    "base_price",
    "included_usage",
    "overage_pricing",
    "quantity",
    "max_overage",
    "bill_immediately",
    "anchor_day",
    "anchor_month",
    "interval_days",
    "validity_days",
    "duration_days",
    "requires_payment_method",
    "auto_convert",
    "included_quantity",
];

const SUBSCRIPTION_FIELDS: &[&str] = &[
    "id",
    "plan_id",
    "consumer_id",
    "quantity",
    "created_at",
    "current_period_start",
    "current_period_end",
    "billing_address",
    "billing_cycle",
    "currency",
    "current_period_amount",
    "payment_method_id",
    "metadata",
    "state_data",
    "status",
    "name",
    "street",
    "city",
    "state",
    "postal_code",
    "country",
    "phone",
    "type",
    "anchor_day",
    "anchor_month",
    "interval_days",
    "validity_days",
    "trial_start",
    "trial_end",
    "activated_at",
    "last_payment_at",
    "paused_at",
    "resume_at",
    "pause_reason",
    "became_past_due_at",
    "grace_period_ends",
    "failure_count",
    "last_failure_reason",
    "canceled_at",
    "effective_end",
    "cancellation_reason",
    "refund_amount",
    "expired_at",
];

const USAGE_FIELDS: &[&str] = &[
    "subscription_id",
    "period_start",
    "period_end",
    "metrics",
    "estimated_charges",
    "currency",
    "metric_id",
    "metric_name",
    "current_usage",
    "included",
    "overage",
    "charges",
    "quantity",
    "timestamp",
    "idempotency_key",
    "action",
];

const PRORATION_FIELDS: &[&str] = &[
    "credit_amount",
    "charge_amount",
    "net_amount",
    "effective_date",
    "currency",
    "line_items",
    "description",
    "amount",
    "quantity",
    "period_start",
    "period_end",
];

/// Response document of the subscription API that has its own field table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubscriptionDocument {
    /// Plan catalog and single plan.
    Plan,
    /// Subscription.
    Subscription,
    /// Usage summary and usage record.
    Usage,
    /// Proration preview.
    Proration,
}

impl SubscriptionDocument {
    /// Returns the field names that occur at any depth in the standard response of this document.
    #[must_use]
    pub fn standard_fields(self) -> &'static [&'static str] {
        match self {
            Self::Plan => PLAN_FIELDS,
            Self::Subscription => SUBSCRIPTION_FIELDS,
            Self::Usage => USAGE_FIELDS,
            Self::Proration => PRORATION_FIELDS,
        }
    }
}

/// Resolves subscription-specific API endpoints.
///
/// Implementors return the full path below the merchant origin, prefix included, without a query
/// or fragment. Ids are already validated by their types.
pub trait SubscriptionEndpointResolver: Send + Sync {
    /// Subscription plans list endpoint.
    fn plans_endpoint(&self) -> String;

    /// Single plan endpoint.
    fn plan_endpoint(&self, plan_id: &PlanId) -> String;

    /// Subscriptions list endpoint.
    fn subscriptions_endpoint(&self) -> String;

    /// Single subscription endpoint.
    fn subscription_endpoint(&self, subscription_id: &SubscriptionId) -> String;

    /// Subscription cancel endpoint.
    fn cancel_endpoint(&self, subscription_id: &SubscriptionId) -> String;

    /// Subscription pause endpoint.
    fn pause_endpoint(&self, subscription_id: &SubscriptionId) -> String;

    /// Subscription resume endpoint.
    fn resume_endpoint(&self, subscription_id: &SubscriptionId) -> String;

    /// Usage reporting endpoint.
    fn usage_endpoint(&self, subscription_id: &SubscriptionId) -> String;

    /// Usage summary endpoint.
    fn usage_summary_endpoint(&self, subscription_id: &SubscriptionId) -> String;

    /// Payment method update endpoint.
    fn payment_method_endpoint(&self, subscription_id: &SubscriptionId) -> String;

    /// Proration preview endpoint.
    fn proration_preview_endpoint(&self, subscription_id: &SubscriptionId) -> String;
}

/// Mapper of one subscription document: its own response table before the base one.
#[derive(Debug, Clone)]
struct DocumentFieldMapper {
    table: std::collections::HashMap<String, String>,
    base: ConfigurableFieldMapper,
}

impl FieldMapper for DocumentFieldMapper {
    fn map_request_field<'a>(&self, standard_name: &'a str) -> Cow<'a, str> {
        self.base.map_request_field(standard_name)
    }

    fn map_response_field<'a>(&self, merchant_name: &'a str) -> Cow<'a, str> {
        self.table.get(merchant_name).map_or_else(
            || self.base.map_response_field(merchant_name),
            |name| Cow::Owned(name.clone()),
        )
    }

    fn has_custom_mappings(&self) -> bool {
        !self.table.is_empty() || self.base.has_custom_mappings()
    }
}

/// Default implementation for standard TAP subscription merchants.
#[derive(Debug)]
pub struct DefaultSubscriptionMerchant {
    base: DefaultMerchant,
    endpoints: ConfigurableSubscriptionEndpointResolver,
    plan: DocumentFieldMapper,
    subscription: DocumentFieldMapper,
    usage: DocumentFieldMapper,
    proration: DocumentFieldMapper,
    settings: SubscriptionSettings,
}

impl DefaultSubscriptionMerchant {
    /// Creates a subscription merchant with standard subscription paths, under the `api_prefix`
    /// of `base`, and standard settings.
    #[must_use]
    pub fn new(base: DefaultMerchant) -> Self {
        Self::assemble(
            base,
            &SubscriptionEndpointConfig::default(),
            SubscriptionFieldMappingConfig::default(),
            SubscriptionSettings::default(),
        )
    }

    /// Creates a subscription merchant from its configuration.
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError::MerchantConfigError`](crate::BridgeError::MerchantConfigError) if
    /// [`SubscriptionMerchantConfig::validate`] rejects the configuration.
    ///
    /// # Examples
    ///
    /// ```
    /// use tap_mcp_bridge::merchant::{DefaultSubscriptionMerchant, SubscriptionMerchantConfig};
    ///
    /// let config = SubscriptionMerchantConfig::default();
    /// assert!(DefaultSubscriptionMerchant::with_config(config).is_ok());
    /// ```
    pub fn with_config(config: SubscriptionMerchantConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self::assemble(
            DefaultMerchant::with_config(config.base)?,
            &config.subscription_endpoints,
            config.subscription_field_mappings,
            config.subscription_settings,
        ))
    }

    fn assemble(
        base: DefaultMerchant,
        endpoints: &SubscriptionEndpointConfig,
        tables: SubscriptionFieldMappingConfig,
        settings: SubscriptionSettings,
    ) -> Self {
        let endpoints =
            ConfigurableSubscriptionEndpointResolver::new(&base.config().api_prefix, endpoints);
        let mapper = ConfigurableFieldMapper::new(&base.config().field_mappings);
        let document = |table| DocumentFieldMapper { table, base: mapper.clone() };
        Self {
            plan: document(tables.plan),
            subscription: document(tables.subscription),
            usage: document(tables.usage),
            proration: document(tables.proration),
            settings,
            endpoints,
            base,
        }
    }
}

impl MerchantApi for DefaultSubscriptionMerchant {
    type CartState = models::CartState;
    type Order = models::Order;
    type PaymentResult = models::PaymentResult;
    type Product = models::Product;
    type ProductCatalog = models::ProductCatalog;

    fn endpoint_resolver(&self) -> &dyn EndpointResolver {
        self.base.endpoint_resolver()
    }

    fn field_mapper(&self) -> &dyn FieldMapper {
        self.base.field_mapper()
    }

    fn auth_config(&self) -> Option<MerchantAuth<'_>> {
        self.base.auth_config()
    }

    fn pagination(&self) -> PaginationStyle {
        self.base.pagination()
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

/// Default subscription endpoint resolver, with the standard paths and no prefix.
#[derive(Debug)]
pub struct DefaultSubscriptionEndpointResolver;

impl SubscriptionEndpointResolver for DefaultSubscriptionEndpointResolver {
    fn plans_endpoint(&self) -> String {
        "/subscriptions/plans".to_owned()
    }

    fn plan_endpoint(&self, plan_id: &PlanId) -> String {
        format!("/subscriptions/plans/{}", plan_id.as_str())
    }

    fn subscriptions_endpoint(&self) -> String {
        "/subscriptions".to_owned()
    }

    fn subscription_endpoint(&self, subscription_id: &SubscriptionId) -> String {
        format!("/subscriptions/{}", subscription_id.as_str())
    }

    fn cancel_endpoint(&self, subscription_id: &SubscriptionId) -> String {
        format!("/subscriptions/{}/cancel", subscription_id.as_str())
    }

    fn pause_endpoint(&self, subscription_id: &SubscriptionId) -> String {
        format!("/subscriptions/{}/pause", subscription_id.as_str())
    }

    fn resume_endpoint(&self, subscription_id: &SubscriptionId) -> String {
        format!("/subscriptions/{}/resume", subscription_id.as_str())
    }

    fn usage_endpoint(&self, subscription_id: &SubscriptionId) -> String {
        format!("/subscriptions/{}/usage", subscription_id.as_str())
    }

    fn usage_summary_endpoint(&self, subscription_id: &SubscriptionId) -> String {
        format!("/subscriptions/{}/usage/summary", subscription_id.as_str())
    }

    fn payment_method_endpoint(&self, subscription_id: &SubscriptionId) -> String {
        format!("/subscriptions/{}/payment-method", subscription_id.as_str())
    }

    fn proration_preview_endpoint(&self, subscription_id: &SubscriptionId) -> String {
        format!("/subscriptions/{}/proration-preview", subscription_id.as_str())
    }
}

/// Subscription endpoint resolver using merchant configuration.
///
/// A template that is not configured falls back to the standard path. Every path starts with
/// the merchant's `api_prefix`.
#[derive(Debug, Clone)]
pub struct ConfigurableSubscriptionEndpointResolver {
    prefix: String,
    config: SubscriptionEndpointConfig,
}

impl ConfigurableSubscriptionEndpointResolver {
    /// Creates a resolver from a prefix and templates that
    /// [`SubscriptionMerchantConfig::validate`] must have accepted.
    #[must_use]
    pub fn new(prefix: &str, config: &SubscriptionEndpointConfig) -> Self {
        Self { prefix: prefix.to_owned(), config: config.clone() }
    }

    fn path(&self, configured: Option<&String>, standard: impl FnOnce() -> String) -> String {
        format!("{}{}", self.prefix, configured.cloned().unwrap_or_else(standard))
    }

    fn path_with_id(
        &self,
        configured: Option<&String>,
        id: &str,
        standard: impl FnOnce() -> String,
    ) -> String {
        self.path(configured, standard).replace("{id}", id)
    }
}

impl SubscriptionEndpointResolver for ConfigurableSubscriptionEndpointResolver {
    fn plans_endpoint(&self) -> String {
        self.path(self.config.plans.as_ref(), || {
            DefaultSubscriptionEndpointResolver.plans_endpoint()
        })
    }

    fn plan_endpoint(&self, plan_id: &PlanId) -> String {
        self.path_with_id(self.config.plan.as_ref(), plan_id.as_str(), || {
            DefaultSubscriptionEndpointResolver.plan_endpoint(plan_id)
        })
    }

    fn subscriptions_endpoint(&self) -> String {
        self.path(self.config.subscriptions.as_ref(), || {
            DefaultSubscriptionEndpointResolver.subscriptions_endpoint()
        })
    }

    fn subscription_endpoint(&self, subscription_id: &SubscriptionId) -> String {
        self.path_with_id(self.config.subscription.as_ref(), subscription_id.as_str(), || {
            DefaultSubscriptionEndpointResolver.subscription_endpoint(subscription_id)
        })
    }

    fn cancel_endpoint(&self, subscription_id: &SubscriptionId) -> String {
        self.path_with_id(self.config.cancel.as_ref(), subscription_id.as_str(), || {
            DefaultSubscriptionEndpointResolver.cancel_endpoint(subscription_id)
        })
    }

    fn pause_endpoint(&self, subscription_id: &SubscriptionId) -> String {
        self.path_with_id(self.config.pause.as_ref(), subscription_id.as_str(), || {
            DefaultSubscriptionEndpointResolver.pause_endpoint(subscription_id)
        })
    }

    fn resume_endpoint(&self, subscription_id: &SubscriptionId) -> String {
        self.path_with_id(self.config.resume.as_ref(), subscription_id.as_str(), || {
            DefaultSubscriptionEndpointResolver.resume_endpoint(subscription_id)
        })
    }

    fn usage_endpoint(&self, subscription_id: &SubscriptionId) -> String {
        self.path_with_id(self.config.usage.as_ref(), subscription_id.as_str(), || {
            DefaultSubscriptionEndpointResolver.usage_endpoint(subscription_id)
        })
    }

    fn usage_summary_endpoint(&self, subscription_id: &SubscriptionId) -> String {
        self.path_with_id(self.config.usage_summary.as_ref(), subscription_id.as_str(), || {
            DefaultSubscriptionEndpointResolver.usage_summary_endpoint(subscription_id)
        })
    }

    fn payment_method_endpoint(&self, subscription_id: &SubscriptionId) -> String {
        self.path_with_id(self.config.payment_method.as_ref(), subscription_id.as_str(), || {
            DefaultSubscriptionEndpointResolver.payment_method_endpoint(subscription_id)
        })
    }

    fn proration_preview_endpoint(&self, subscription_id: &SubscriptionId) -> String {
        self.path_with_id(self.config.proration_preview.as_ref(), subscription_id.as_str(), || {
            DefaultSubscriptionEndpointResolver.proration_preview_endpoint(subscription_id)
        })
    }
}

impl SubscriptionMerchantApi for DefaultSubscriptionMerchant {
    type Plan = SubscriptionPlan;
    type PlanCatalog = PlanCatalog;
    type ProrationPreview = ProrationPreview;
    type Subscription = SubscriptionResponse;
    type UsageSummary = UsageSummary;

    fn subscription_endpoints(&self) -> &dyn SubscriptionEndpointResolver {
        &self.endpoints
    }

    fn subscription_fields(&self, document: SubscriptionDocument) -> &dyn FieldMapper {
        match document {
            SubscriptionDocument::Plan => &self.plan,
            SubscriptionDocument::Subscription => &self.subscription,
            SubscriptionDocument::Usage => &self.usage,
            SubscriptionDocument::Proration => &self.proration,
        }
    }

    fn subscription_settings(&self) -> &SubscriptionSettings {
        &self.settings
    }

    fn to_standard_plan_catalog(&self, catalog: Self::PlanCatalog) -> Result<PlanCatalog> {
        Ok(catalog)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_subscription_merchant_exposes_base_auth_config() {
        let base = DefaultMerchant::from_toml(
            "name = \"M\"\nbase_url = \"https://api.example.com\"\n[auth]\ntype = \
             \"api_key\"\nheader = \"X-Api-Key\"\nenv_var = \"KEY\"\n",
        )
        .unwrap();
        let merchant = DefaultSubscriptionMerchant::new(base);

        let url = url::Url::parse("https://api.example.com").unwrap();
        let header = merchant
            .auth_config()
            .unwrap()
            .resolve_for_with(&reqwest::Client::new(), &url, |name| {
                (name == "KEY").then(|| "k".to_owned())
            })
            .await
            .unwrap();

        assert_eq!(header.name, "x-api-key");
    }

    // ========================================================================
    // DefaultSubscriptionEndpointResolver Tests
    // ========================================================================

    #[test]
    fn test_default_subscription_endpoint_resolver_plans() {
        let resolver = DefaultSubscriptionEndpointResolver;
        assert_eq!(resolver.plans_endpoint(), "/subscriptions/plans");
    }

    #[test]
    fn test_default_subscription_endpoint_resolver_plan() {
        let resolver = DefaultSubscriptionEndpointResolver;
        let endpoint = resolver.plan_endpoint(&PlanId::new("plan-basic").unwrap());
        assert_eq!(endpoint, "/subscriptions/plans/plan-basic");
    }

    #[test]
    fn test_default_subscription_endpoint_resolver_subscriptions() {
        let resolver = DefaultSubscriptionEndpointResolver;
        let endpoint = resolver.subscriptions_endpoint();
        assert_eq!(endpoint, "/subscriptions");
    }

    #[test]
    fn test_default_subscription_endpoint_resolver_subscription() {
        let resolver = DefaultSubscriptionEndpointResolver;
        let endpoint = resolver.subscription_endpoint(&SubscriptionId::new("sub-123").unwrap());
        assert_eq!(endpoint, "/subscriptions/sub-123");
    }

    #[test]
    fn test_default_subscription_endpoint_resolver_cancel() {
        let resolver = DefaultSubscriptionEndpointResolver;
        let endpoint = resolver.cancel_endpoint(&SubscriptionId::new("sub-456").unwrap());
        assert_eq!(endpoint, "/subscriptions/sub-456/cancel");
    }

    #[test]
    fn test_default_subscription_endpoint_resolver_pause() {
        let resolver = DefaultSubscriptionEndpointResolver;
        let endpoint = resolver.pause_endpoint(&SubscriptionId::new("sub-789").unwrap());
        assert_eq!(endpoint, "/subscriptions/sub-789/pause");
    }

    #[test]
    fn test_default_subscription_endpoint_resolver_resume() {
        let resolver = DefaultSubscriptionEndpointResolver;
        let endpoint = resolver.resume_endpoint(&SubscriptionId::new("sub-101").unwrap());
        assert_eq!(endpoint, "/subscriptions/sub-101/resume");
    }

    #[test]
    fn test_default_subscription_endpoint_resolver_usage() {
        let resolver = DefaultSubscriptionEndpointResolver;
        let endpoint = resolver.usage_endpoint(&SubscriptionId::new("sub-202").unwrap());
        assert_eq!(endpoint, "/subscriptions/sub-202/usage");
    }

    #[test]
    fn test_default_subscription_endpoint_resolver_usage_summary() {
        let resolver = DefaultSubscriptionEndpointResolver;
        let endpoint = resolver.usage_summary_endpoint(&SubscriptionId::new("sub-303").unwrap());
        assert_eq!(endpoint, "/subscriptions/sub-303/usage/summary");
    }

    #[test]
    fn test_default_subscription_endpoint_resolver_payment_method() {
        let resolver = DefaultSubscriptionEndpointResolver;
        let endpoint = resolver.payment_method_endpoint(&SubscriptionId::new("sub-404").unwrap());
        assert_eq!(endpoint, "/subscriptions/sub-404/payment-method");
    }

    #[test]
    fn test_default_subscription_endpoint_resolver_proration_preview() {
        let resolver = DefaultSubscriptionEndpointResolver;
        let endpoint =
            resolver.proration_preview_endpoint(&SubscriptionId::new("sub-505").unwrap());
        assert_eq!(endpoint, "/subscriptions/sub-505/proration-preview");
    }

    // ========================================================================
    // DefaultSubscriptionMerchant Tests
    // ========================================================================

    #[test]
    fn test_default_subscription_merchant_creation() {
        let base = DefaultMerchant::new();
        let merchant = DefaultSubscriptionMerchant::new(base);

        let resolver = merchant.subscription_endpoints();
        assert_eq!(resolver.subscriptions_endpoint(), "/subscriptions");
    }

    #[test]
    fn test_default_subscription_merchant_plan_catalog_passthrough() {
        use crate::mcp::subscriptions::models::PlanCatalog;

        let base = DefaultMerchant::new();
        let merchant = DefaultSubscriptionMerchant::new(base);

        let catalog = PlanCatalog { plans: vec![], total: 0, page: 1, per_page: 10 };

        let result = merchant.to_standard_plan_catalog(catalog.clone());
        assert!(result.is_ok());
        let converted = result.unwrap();
        assert_eq!(converted.total, catalog.total);
        assert_eq!(converted.page, catalog.page);
    }

    #[test]
    fn test_default_subscription_merchant_subscription_passthrough() {
        use crate::mcp::subscriptions::{
            lifecycle::{SubscriptionResponse, SubscriptionStatus},
            models::{PlanId, SubscriptionId},
        };

        let base = DefaultMerchant::new();
        let merchant = DefaultSubscriptionMerchant::new(base);

        let sub_response = SubscriptionResponse {
            data: crate::mcp::subscriptions::lifecycle::SubscriptionData {
                id: SubscriptionId::new("sub-test").unwrap(),
                plan_id: PlanId::new("plan-test").unwrap(),
                consumer_id: "consumer-test".to_owned(),
                quantity: 1,
                created_at: chrono::Utc::now(),
                current_period_start: chrono::Utc::now(),
                current_period_end: chrono::Utc::now() + chrono::Duration::days(30),
                billing_address: None,
                billing_cycle: crate::mcp::subscriptions::models::BillingCycle::Monthly {
                    anchor_day: 1,
                },
                currency: "USD".parse().unwrap(),
                current_period_amount: rust_decimal::Decimal::new(999, 2),
                payment_method_id: None,
                metadata: serde_json::Value::Null,
                state_data: crate::mcp::subscriptions::lifecycle::StateData::Active {
                    activated_at: chrono::Utc::now(),
                    last_payment_at: None,
                },
            },
            status: SubscriptionStatus::Active,
        };

        let result = merchant.to_standard_subscription(sub_response.clone());
        assert!(result.is_ok());
        let converted = result.unwrap();
        assert_eq!(converted.status, sub_response.status);
        assert_eq!(converted.data.id, sub_response.data.id);
    }

    // ========================================================================
    // SubscriptionDocument::standard_fields
    // ========================================================================

    mod standard_fields {
        use std::collections::BTreeSet;

        use chrono::{DateTime, Utc};
        use rust_decimal::Decimal;
        use serde::Serialize;
        use serde_json::Value;

        use super::*;
        use crate::mcp::{
            models::{Address, CurrencyCode},
            subscriptions::{
                lifecycle::{StateData, SubscriptionData, SubscriptionStatus},
                models::{
                    BillingCycle, MetricUsage, PlanFeature, TrialConfig, UsageAction, UsageRecord,
                },
                pricing::{
                    FlatRatePrice, HybridPrice, IncludedUsage, OveragePricing, PerSeatPrice,
                    PriceTier, PricingModel, TierMode, TieredPrice, UsageAggregation,
                    UsageBasedPrice, UsageMetric, UsageTier, VolumeDiscount,
                },
                tools::ProrationLineItem,
            },
        };

        const CYCLES: [BillingCycle; 5] = [
            BillingCycle::Monthly { anchor_day: 1 },
            BillingCycle::Annual { anchor_month: 1, anchor_day: 1 },
            BillingCycle::Weekly { anchor_day: 1 },
            BillingCycle::Custom { interval_days: 1 },
            BillingCycle::OneTime { validity_days: Some(1) },
        ];

        fn collect(value: &Value, keys: &mut BTreeSet<String>) {
            match value {
                Value::Object(object) => {
                    for (key, value) in object {
                        keys.insert(key.clone());
                        collect(value, keys);
                    }
                }
                Value::Array(items) => items.iter().for_each(|item| collect(item, keys)),
                _ => {}
            }
        }

        fn assert_fields<T: Serialize>(document: SubscriptionDocument, values: &[T]) {
            let mut keys = BTreeSet::new();
            for value in values {
                collect(&serde_json::to_value(value).unwrap(), &mut keys);
            }
            let listed: BTreeSet<String> =
                document.standard_fields().iter().map(|&f| f.to_owned()).collect();
            assert_eq!(listed, keys, "{document:?}");
        }

        fn now() -> DateTime<Utc> {
            DateTime::UNIX_EPOCH
        }

        fn usd() -> CurrencyCode {
            "USD".parse().unwrap()
        }

        fn metric() -> UsageMetric {
            UsageMetric {
                id: "m".to_owned(),
                name: "M".to_owned(),
                unit: "u".to_owned(),
                aggregation: UsageAggregation::Sum,
            }
        }

        fn pricing_models() -> [PricingModel; 5] {
            let one = Decimal::ONE;
            [
                PricingModel::FlatRate(FlatRatePrice { amount: one, setup_fee: Some(one) }),
                PricingModel::Tiered(TieredPrice {
                    tiers: vec![PriceTier {
                        id: "t".to_owned(),
                        name: "T".to_owned(),
                        price: one,
                        up_to: Some(1),
                        features: Vec::new(),
                    }],
                    tier_mode: TierMode::Volume,
                }),
                PricingModel::PerSeat(PerSeatPrice {
                    price_per_seat: one,
                    minimum_seats: Some(1),
                    maximum_seats: Some(2),
                    volume_discounts: vec![VolumeDiscount { min_seats: 2, discount_percent: one }],
                }),
                PricingModel::UsageBased(UsageBasedPrice {
                    metric: metric(),
                    price_per_unit: one,
                    minimum_commitment: Some(one),
                    usage_tiers: vec![UsageTier { from: 0, up_to: Some(1), price_per_unit: one }],
                }),
                PricingModel::Hybrid(HybridPrice {
                    base_price: one,
                    included_usage: IncludedUsage { metric: metric(), quantity: 1 },
                    overage_pricing: OveragePricing {
                        price_per_unit: one,
                        max_overage: Some(1),
                        bill_immediately: true,
                    },
                }),
            ]
        }

        fn plan(pricing: PricingModel, billing_cycle: BillingCycle) -> SubscriptionPlan {
            SubscriptionPlan {
                id: PlanId::new("p").unwrap(),
                name: "P".to_owned(),
                description: "D".to_owned(),
                pricing,
                billing_cycle,
                trial: Some(TrialConfig {
                    duration_days: 1,
                    requires_payment_method: true,
                    auto_convert: true,
                }),
                features: vec![PlanFeature {
                    id: "f".to_owned(),
                    name: "F".to_owned(),
                    description: Some("d".to_owned()),
                    included_quantity: Some(1),
                    unit: Some("u".to_owned()),
                }],
                active: true,
                currency: usd(),
                metadata: Value::Null,
            }
        }

        fn states() -> [StateData; 6] {
            let text = Some("r".to_owned());
            [
                StateData::Trial { trial_start: now(), trial_end: now() },
                StateData::Active { activated_at: now(), last_payment_at: Some(now()) },
                StateData::Paused {
                    paused_at: now(),
                    resume_at: Some(now()),
                    pause_reason: text.clone(),
                },
                StateData::PastDue {
                    became_past_due_at: now(),
                    grace_period_ends: now(),
                    failure_count: 1,
                    last_failure_reason: text.clone(),
                },
                StateData::Canceled {
                    canceled_at: now(),
                    effective_end: now(),
                    cancellation_reason: text,
                    refund_amount: Some(Decimal::ONE),
                },
                StateData::Expired { expired_at: now() },
            ]
        }

        fn subscription(
            state_data: StateData,
            billing_cycle: BillingCycle,
        ) -> SubscriptionResponse {
            let text = || "x".to_owned();
            SubscriptionResponse {
                data: SubscriptionData {
                    id: SubscriptionId::new("s").unwrap(),
                    plan_id: PlanId::new("p").unwrap(),
                    consumer_id: text(),
                    quantity: 1,
                    created_at: now(),
                    current_period_start: now(),
                    current_period_end: now(),
                    billing_address: Some(Address {
                        name: text(),
                        street: text(),
                        city: text(),
                        state: text(),
                        postal_code: text(),
                        country: text(),
                        phone: Some(text()),
                    }),
                    billing_cycle,
                    currency: usd(),
                    current_period_amount: Decimal::ONE,
                    payment_method_id: Some(text()),
                    metadata: Value::Null,
                    state_data,
                },
                status: SubscriptionStatus::Active,
            }
        }

        #[test]
        fn test_plan_fields_match_the_serialized_catalog() {
            let plans = pricing_models()
                .into_iter()
                .zip(CYCLES)
                .map(|(pricing, cycle)| plan(pricing, cycle))
                .collect();
            let catalog = PlanCatalog { plans, total: 5, page: 1, per_page: 5 };
            assert_fields(SubscriptionDocument::Plan, &[catalog]);
        }

        #[test]
        fn test_subscription_fields_match_every_state_and_cycle() {
            let values: Vec<_> = states()
                .into_iter()
                .zip(CYCLES.into_iter().cycle())
                .map(|(state, cycle)| subscription(state, cycle))
                .collect();
            assert_fields(SubscriptionDocument::Subscription, &values);
        }

        #[test]
        fn test_usage_and_proration_fields_match_their_documents() {
            let usage = UsageSummary {
                subscription_id: SubscriptionId::new("s").unwrap(),
                period_start: now(),
                period_end: now(),
                metrics: vec![MetricUsage {
                    metric_id: "m".to_owned(),
                    metric_name: "M".to_owned(),
                    current_usage: 1,
                    included: Some(1),
                    overage: Some(1),
                    charges: Decimal::ONE,
                }],
                estimated_charges: Decimal::ONE,
                currency: usd(),
            };
            let record = UsageRecord {
                subscription_id: SubscriptionId::new("s").unwrap(),
                metric_id: "m".to_owned(),
                quantity: 1,
                timestamp: now(),
                idempotency_key: Some("k".to_owned()),
                action: UsageAction::Set,
            };
            let mut values = [usage].map(|v| serde_json::to_value(v).unwrap()).to_vec();
            values.push(serde_json::to_value(record).unwrap());
            assert_fields(SubscriptionDocument::Usage, &values);

            let preview = ProrationPreview {
                credit_amount: Decimal::ONE,
                charge_amount: Decimal::ONE,
                net_amount: Decimal::ONE,
                effective_date: now(),
                currency: usd(),
                line_items: vec![ProrationLineItem {
                    description: "d".to_owned(),
                    amount: Decimal::ONE,
                    quantity: Some(1),
                    period_start: now(),
                    period_end: now(),
                }],
            };
            assert_fields(SubscriptionDocument::Proration, &[preview]);
        }
    }
}
