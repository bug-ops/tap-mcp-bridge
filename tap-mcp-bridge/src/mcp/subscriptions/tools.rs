//! MCP tools for subscription management.
//!
//! Provides TAP-authenticated subscription operations.

use chrono::{DateTime, Utc};
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use tracing::{info, instrument};

use super::{
    lifecycle::SubscriptionResponse,
    models::{
        PlanCatalog, PlanId, SubscriptionId, SubscriptionPlan, UsageAction, UsageRecord,
        UsageSummary,
    },
};
use crate::{
    error::{BridgeError, Result},
    mcp::{
        context::ConsumerContext,
        http::{HttpMethod, TapPayload, TapRequest, execute_tap_request},
        merchant_io,
        models::{Address, CurrencyCode, Money},
    },
    merchant::{SubscriptionDocument, SubscriptionMerchantApi},
    security::{log_url, redact_consumer_id},
    tap::{InteractionType, TapSigner},
};

// ============================================================================
// Tool Parameters
// ============================================================================

/// Parameters for retrieving subscription plans.
#[derive(Debug, Deserialize)]
pub struct GetPlansParams {
    /// Merchant URL.
    pub merchant_url: String,
    /// Consumer identifier.
    pub consumer_id: String,
    /// Filter by billing cycle type.
    pub billing_cycle: Option<String>,
    /// Filter by pricing model type.
    pub pricing_type: Option<String>,
    /// Include inactive plans.
    pub include_inactive: Option<bool>,
    /// Page number.
    pub page: Option<u32>,
    /// Items per page.
    pub per_page: Option<u32>,
    /// Consumer context sent in the ACRO.
    #[serde(flatten)]
    pub context: ConsumerContext,
}

/// Parameters for retrieving a single plan.
#[derive(Debug, Deserialize)]
pub struct GetPlanParams {
    /// Merchant URL.
    pub merchant_url: String,
    /// Consumer identifier.
    pub consumer_id: String,
    /// Plan identifier.
    pub plan_id: String,
    /// Consumer context sent in the ACRO.
    #[serde(flatten)]
    pub context: ConsumerContext,
}

/// Parameters for creating a subscription.
#[derive(Debug, Deserialize)]
pub struct CreateSubscriptionParams {
    /// Merchant URL.
    pub merchant_url: String,
    /// Consumer identifier.
    pub consumer_id: String,
    /// Plan identifier.
    pub plan_id: String,
    /// Initial quantity (seats, licenses).
    pub quantity: Option<u32>,
    /// Whether to start with trial (if available).
    pub start_trial: Option<bool>,
    /// Billing address.
    pub billing_address: Option<Address>,
    /// Payment method (encrypted via APC).
    pub payment_method: Option<crate::mcp::payment::PaymentMethodParams>,
    /// Merchant RSA public key for APC.
    pub merchant_public_key_pem: Option<String>,
    /// Promo code.
    pub promo_code: Option<String>,
}

/// Parameters for retrieving a subscription.
#[derive(Debug, Deserialize)]
pub struct GetSubscriptionParams {
    /// Merchant URL.
    pub merchant_url: String,
    /// Consumer identifier.
    pub consumer_id: String,
    /// Subscription identifier.
    pub subscription_id: String,
    /// Consumer context sent in the ACRO.
    #[serde(flatten)]
    pub context: ConsumerContext,
}

/// Parameters for updating a subscription.
#[derive(Debug, Deserialize)]
pub struct UpdateSubscriptionParams {
    /// Merchant URL.
    pub merchant_url: String,
    /// Consumer identifier.
    pub consumer_id: String,
    /// Subscription identifier.
    pub subscription_id: String,
    /// New quantity (triggers proration).
    pub quantity: Option<u32>,
    /// New plan ID (upgrade/downgrade).
    pub plan_id: Option<String>,
    /// Proration behavior.
    pub proration_behavior: Option<ProrationBehavior>,
}

/// Proration behavior for mid-cycle changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProrationBehavior {
    /// Create prorated invoice immediately.
    CreateProrations,
    /// Apply proration to next invoice.
    None,
    /// Always charge full price (no credit).
    AlwaysInvoice,
}

/// Parameters for canceling a subscription.
#[derive(Debug, Deserialize)]
pub struct CancelSubscriptionParams {
    /// Merchant URL.
    pub merchant_url: String,
    /// Consumer identifier.
    pub consumer_id: String,
    /// Subscription identifier.
    pub subscription_id: String,
    /// Cancel immediately or at period end.
    pub cancel_at_period_end: Option<bool>,
    /// Cancellation reason.
    pub reason: Option<String>,
    /// Request refund for unused time.
    pub request_refund: Option<bool>,
}

/// Parameters for pausing a subscription.
#[derive(Debug, Deserialize)]
pub struct PauseSubscriptionParams {
    /// Merchant base URL.
    pub merchant_url: String,
    /// Consumer identifier.
    pub consumer_id: String,
    /// Subscription identifier.
    pub subscription_id: String,
    /// When to automatically resume (optional).
    pub resume_at: Option<DateTime<Utc>>,
    /// Pause reason.
    pub reason: Option<String>,
}

/// Parameters for resuming a subscription.
#[derive(Debug, Deserialize)]
pub struct ResumeSubscriptionParams {
    /// Merchant base URL.
    pub merchant_url: String,
    /// Consumer identifier.
    pub consumer_id: String,
    /// Subscription identifier.
    pub subscription_id: String,
    /// Whether to charge immediately for resumed period.
    pub charge_immediately: Option<bool>,
}

/// Parameters for reporting usage.
#[derive(Debug, Deserialize)]
pub struct ReportUsageParams {
    /// Merchant base URL.
    pub merchant_url: String,
    /// Consumer identifier.
    pub consumer_id: String,
    /// Subscription identifier.
    pub subscription_id: String,
    /// Metric identifier.
    pub metric_id: String,
    /// Usage quantity.
    pub quantity: u64,
    /// Idempotency key.
    pub idempotency_key: Option<String>,
    /// Action (set or increment).
    pub action: Option<UsageAction>,
}

/// Parameters for getting usage summary.
#[derive(Debug, Deserialize)]
pub struct GetUsageParams {
    /// Merchant base URL.
    pub merchant_url: String,
    /// Consumer identifier.
    pub consumer_id: String,
    /// Subscription identifier.
    pub subscription_id: String,
    /// Consumer context sent in the ACRO.
    #[serde(flatten)]
    pub context: ConsumerContext,
}

/// Parameters for updating payment method.
#[derive(Debug, Deserialize)]
pub struct UpdatePaymentMethodParams {
    /// Merchant base URL.
    pub merchant_url: String,
    /// Consumer identifier.
    pub consumer_id: String,
    /// Subscription identifier.
    pub subscription_id: String,
    /// New payment method (encrypted via APC).
    pub payment_method: crate::mcp::payment::PaymentMethodParams,
    /// Merchant RSA public key for APC.
    pub merchant_public_key_pem: String,
}

/// Parameters for previewing proration.
#[derive(Debug, Deserialize)]
pub struct PreviewProrationParams {
    /// Merchant base URL.
    pub merchant_url: String,
    /// Consumer identifier.
    pub consumer_id: String,
    /// Subscription identifier.
    pub subscription_id: String,
    /// Target plan ID (for plan change).
    pub target_plan_id: Option<String>,
    /// Target quantity (for quantity change).
    pub target_quantity: Option<u32>,
}

// ============================================================================
// Response Types
// ============================================================================

/// Proration preview response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProrationPreview {
    /// Credit for unused time on current plan.
    pub credit_amount: Decimal,
    /// Charge for new plan prorated.
    pub charge_amount: Decimal,
    /// Net amount (charge - credit).
    pub net_amount: Decimal,
    /// When proration would apply.
    pub effective_date: DateTime<Utc>,
    /// Currency of every amount in this document.
    pub currency: CurrencyCode,
    /// Line items breakdown.
    pub line_items: Vec<ProrationLineItem>,
}

/// Single line item in proration preview.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProrationLineItem {
    /// Item description.
    pub description: String,
    /// Item amount.
    pub amount: Decimal,
    /// Item quantity.
    pub quantity: Option<u32>,
    /// Period start.
    pub period_start: DateTime<Utc>,
    /// Period end.
    pub period_end: DateTime<Utc>,
}

impl ProrationPreview {
    /// Returns `amount` in the currency of this document.
    #[must_use]
    pub fn money(&self, amount: Decimal) -> Money {
        Money::new(amount, self.currency.clone())
    }
}

// ============================================================================
// Tool Implementations
// ============================================================================

/// Retrieves available subscription plans from merchant.
///
/// # Errors
///
/// Returns error if signature generation, HTTP request, or response parsing fails.
#[instrument(skip(signer, merchant, params), fields(merchant_url = log_url(&params.merchant_url).as_str(), consumer_id = redact_consumer_id(&params.consumer_id).as_str()))]
pub async fn get_subscription_plans<M: SubscriptionMerchantApi>(
    signer: &TapSigner,
    merchant: &M,
    params: GetPlansParams,
) -> Result<PlanCatalog> {
    info!("fetching subscription plans");

    let style = merchant.pagination();
    let page = (params.page, params.per_page);
    let pages = merchant_io::page_params(style, page.0, page.1)?;
    let mut query_params = vec![("consumer_id", params.consumer_id.as_str())];
    if let Some(ref cycle) = params.billing_cycle {
        query_params.push(("billing_cycle", cycle));
    }
    if let Some(ref pricing) = params.pricing_type {
        query_params.push(("pricing_type", pricing));
    }
    if params.include_inactive.unwrap_or(false) {
        query_params.push(("include_inactive", "true"));
    }
    query_params.extend(pages.iter().map(|(name, value)| (*name, value.as_str())));

    let mapper = merchant.subscription_fields(SubscriptionDocument::Plan);
    let path = merchant_io::query_path(
        mapper,
        &merchant.subscription_endpoints().plans_endpoint(),
        &query_params,
    )?;

    let response = execute_tap_request(signer, TapRequest {
        merchant_url: &params.merchant_url,
        consumer_id: &params.consumer_id,
        method: HttpMethod::Get,
        path: &path,
        interaction_type: InteractionType::Browse,
        payload: TapPayload::Acro(params.context.into()),
        auth: merchant.auth_config(),
    })
    .await?;

    let catalog = merchant_io::read_page(mapper, style, page, "plans", &response, "plan catalog")?;
    merchant.to_standard_plan_catalog(catalog)
}

/// Retrieves a single subscription plan.
///
/// # Errors
///
/// Returns error if signature generation, HTTP request, or response parsing fails.
#[instrument(skip(signer, merchant, params), fields(merchant_url = log_url(&params.merchant_url).as_str(), consumer_id = redact_consumer_id(&params.consumer_id).as_str(), plan_id = params.plan_id.as_str()))]
pub async fn get_subscription_plan<M: SubscriptionMerchantApi>(
    signer: &TapSigner,
    merchant: &M,
    params: GetPlanParams,
) -> Result<SubscriptionPlan> {
    let plan_id = PlanId::new(params.plan_id)?;
    info!("fetching subscription plan");

    let mapper = merchant.subscription_fields(SubscriptionDocument::Plan);
    let path = merchant_io::query_path(
        mapper,
        &merchant.subscription_endpoints().plan_endpoint(&plan_id),
        &[("consumer_id", &params.consumer_id)],
    )?;

    let response = execute_tap_request(signer, TapRequest {
        merchant_url: &params.merchant_url,
        consumer_id: &params.consumer_id,
        method: HttpMethod::Get,
        path: &path,
        interaction_type: InteractionType::Browse,
        payload: TapPayload::Acro(params.context.into()),
        auth: merchant.auth_config(),
    })
    .await?;

    merchant.to_standard_plan(merchant_io::read(mapper, &response, "plan")?)
}

/// Request body for creating a subscription.
#[derive(Debug, Serialize)]
struct CreateSubscriptionRequest {
    plan_id: PlanId,
    #[serde(skip_serializing_if = "Option::is_none")]
    quantity: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    start_trial: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    billing_address: Option<Address>,
    #[serde(skip_serializing_if = "Option::is_none")]
    apc: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    promo_code: Option<String>,
}

/// Creates a new subscription.
///
/// # Errors
///
/// Returns error if signature generation, HTTP request, or response parsing fails.
#[instrument(skip(signer, merchant, params), fields(merchant_url = log_url(&params.merchant_url).as_str(), consumer_id = redact_consumer_id(&params.consumer_id).as_str(), plan_id = params.plan_id.as_str()))]
pub async fn create_subscription<M: SubscriptionMerchantApi>(
    signer: &TapSigner,
    merchant: &M,
    params: CreateSubscriptionParams,
) -> Result<SubscriptionResponse> {
    let plan_id = PlanId::new(params.plan_id)?;
    info!("creating subscription");

    let nonce = uuid::Uuid::new_v4().to_string();
    let apc = if let (Some(payment_method), Some(merchant_key_pem)) =
        (params.payment_method, params.merchant_public_key_pem)
    {
        let merchant_public_key =
            crate::tap::apc::RsaPublicKey::from_pem(merchant_key_pem.as_bytes())?;
        let payment_method = payment_method.try_into()?;
        let apc_jwe = signer.generate_apc(&nonce, &payment_method, &merchant_public_key)?;
        Some(
            serde_json::to_string(&apc_jwe)
                .map_err(|e| BridgeError::CryptoError(format!("APC serialization failed: {e}")))?,
        )
    } else {
        None
    };

    let request_body = CreateSubscriptionRequest {
        plan_id,
        quantity: params.quantity,
        start_trial: params.start_trial,
        billing_address: params.billing_address,
        apc,
        promo_code: params.promo_code,
    };

    let mapper = merchant.subscription_fields(SubscriptionDocument::Subscription);
    let path = merchant_io::query_path(
        mapper,
        &merchant.subscription_endpoints().subscriptions_endpoint(),
        &[("consumer_id", &params.consumer_id)],
    )?;

    let response = execute_tap_request(signer, TapRequest {
        merchant_url: &params.merchant_url,
        consumer_id: &params.consumer_id,
        method: HttpMethod::Post,
        path: &path,
        interaction_type: InteractionType::Checkout,
        payload: merchant_io::prepared_payload(mapper, nonce, &request_body)?,
        auth: merchant.auth_config(),
    })
    .await?;

    merchant_io::read_accepted(mapper, &response, |raw| merchant.to_standard_subscription(raw))
}

/// Retrieves subscription details.
///
/// # Errors
///
/// Returns error if signature generation, HTTP request, or response parsing fails.
#[instrument(skip(signer, merchant, params), fields(merchant_url = log_url(&params.merchant_url).as_str(), consumer_id = redact_consumer_id(&params.consumer_id).as_str(), subscription_id = params.subscription_id.as_str()))]
pub async fn get_subscription<M: SubscriptionMerchantApi>(
    signer: &TapSigner,
    merchant: &M,
    params: GetSubscriptionParams,
) -> Result<SubscriptionResponse> {
    let subscription_id = SubscriptionId::new(params.subscription_id)?;
    info!("fetching subscription");

    let mapper = merchant.subscription_fields(SubscriptionDocument::Subscription);
    let path = merchant_io::query_path(
        mapper,
        &merchant.subscription_endpoints().subscription_endpoint(&subscription_id),
        &[("consumer_id", &params.consumer_id)],
    )?;

    let response = execute_tap_request(signer, TapRequest {
        merchant_url: &params.merchant_url,
        consumer_id: &params.consumer_id,
        method: HttpMethod::Get,
        path: &path,
        interaction_type: InteractionType::Browse,
        payload: TapPayload::Acro(params.context.into()),
        auth: merchant.auth_config(),
    })
    .await?;

    merchant.to_standard_subscription(merchant_io::read(mapper, &response, "subscription")?)
}

/// Request body for updating a subscription.
#[derive(Debug, Serialize)]
struct UpdateSubscriptionRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    quantity: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    plan_id: Option<PlanId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    proration_behavior: Option<ProrationBehavior>,
}

/// Updates subscription (quantity, plan change).
///
/// # Errors
///
/// Returns error if signature generation, HTTP request, or response parsing fails.
#[instrument(skip(signer, merchant, params), fields(merchant_url = log_url(&params.merchant_url).as_str(), consumer_id = redact_consumer_id(&params.consumer_id).as_str(), subscription_id = params.subscription_id.as_str()))]
pub async fn update_subscription<M: SubscriptionMerchantApi>(
    signer: &TapSigner,
    merchant: &M,
    params: UpdateSubscriptionParams,
) -> Result<SubscriptionResponse> {
    let subscription_id = SubscriptionId::new(params.subscription_id)?;
    let plan_id = params.plan_id.map(PlanId::new).transpose()?;
    info!("updating subscription");

    let request_body = UpdateSubscriptionRequest {
        quantity: params.quantity,
        plan_id,
        proration_behavior: params.proration_behavior,
    };

    let mapper = merchant.subscription_fields(SubscriptionDocument::Subscription);
    let path = merchant_io::query_path(
        mapper,
        &merchant.subscription_endpoints().subscription_endpoint(&subscription_id),
        &[("consumer_id", &params.consumer_id)],
    )?;

    let response = execute_tap_request(signer, TapRequest {
        merchant_url: &params.merchant_url,
        consumer_id: &params.consumer_id,
        method: HttpMethod::Put,
        path: &path,
        interaction_type: InteractionType::Checkout,
        payload: merchant_io::json_payload(mapper, &request_body)?,
        auth: merchant.auth_config(),
    })
    .await?;

    merchant_io::read_accepted(mapper, &response, |raw| merchant.to_standard_subscription(raw))
}

/// Request body for canceling a subscription.
#[derive(Debug, Serialize)]
struct CancelSubscriptionRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    cancel_at_period_end: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_refund: Option<bool>,
}

/// Cancels a subscription.
///
/// # Errors
///
/// Returns error if signature generation, HTTP request, or response parsing fails.
#[instrument(skip(signer, merchant, params), fields(merchant_url = log_url(&params.merchant_url).as_str(), consumer_id = redact_consumer_id(&params.consumer_id).as_str(), subscription_id = params.subscription_id.as_str()))]
pub async fn cancel_subscription<M: SubscriptionMerchantApi>(
    signer: &TapSigner,
    merchant: &M,
    params: CancelSubscriptionParams,
) -> Result<SubscriptionResponse> {
    let subscription_id = SubscriptionId::new(params.subscription_id)?;
    info!("canceling subscription");

    let request_body = CancelSubscriptionRequest {
        cancel_at_period_end: params.cancel_at_period_end,
        reason: params.reason,
        request_refund: params.request_refund,
    };

    let mapper = merchant.subscription_fields(SubscriptionDocument::Subscription);
    let path = merchant_io::query_path(
        mapper,
        &merchant.subscription_endpoints().cancel_endpoint(&subscription_id),
        &[("consumer_id", &params.consumer_id)],
    )?;

    let response = execute_tap_request(signer, TapRequest {
        merchant_url: &params.merchant_url,
        consumer_id: &params.consumer_id,
        method: HttpMethod::Post,
        path: &path,
        interaction_type: InteractionType::Checkout,
        payload: merchant_io::json_payload(mapper, &request_body)?,
        auth: merchant.auth_config(),
    })
    .await?;

    merchant_io::read_accepted(mapper, &response, |raw| merchant.to_standard_subscription(raw))
}

/// Request body for pausing a subscription.
#[derive(Debug, Serialize)]
struct PauseSubscriptionRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    resume_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

/// Pauses a subscription.
///
/// # Errors
///
/// Returns error if signature generation, HTTP request, or response parsing fails.
#[instrument(skip(signer, merchant, params), fields(merchant_url = log_url(&params.merchant_url).as_str(), consumer_id = redact_consumer_id(&params.consumer_id).as_str(), subscription_id = params.subscription_id.as_str()))]
pub async fn pause_subscription<M: SubscriptionMerchantApi>(
    signer: &TapSigner,
    merchant: &M,
    params: PauseSubscriptionParams,
) -> Result<SubscriptionResponse> {
    require(merchant.subscription_settings().supports_pause, "pausing subscriptions")?;
    let subscription_id = SubscriptionId::new(params.subscription_id)?;
    info!("pausing subscription");

    let request_body =
        PauseSubscriptionRequest { resume_at: params.resume_at, reason: params.reason };

    let mapper = merchant.subscription_fields(SubscriptionDocument::Subscription);
    let path = merchant_io::query_path(
        mapper,
        &merchant.subscription_endpoints().pause_endpoint(&subscription_id),
        &[("consumer_id", &params.consumer_id)],
    )?;

    let response = execute_tap_request(signer, TapRequest {
        merchant_url: &params.merchant_url,
        consumer_id: &params.consumer_id,
        method: HttpMethod::Post,
        path: &path,
        interaction_type: InteractionType::Checkout,
        payload: merchant_io::json_payload(mapper, &request_body)?,
        auth: merchant.auth_config(),
    })
    .await?;

    merchant_io::read_accepted(mapper, &response, |raw| merchant.to_standard_subscription(raw))
}

/// Request body for resuming a subscription.
#[derive(Debug, Serialize)]
struct ResumeSubscriptionRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    charge_immediately: Option<bool>,
}

/// Resumes a paused subscription.
///
/// # Errors
///
/// Returns error if signature generation, HTTP request, or response parsing fails.
#[instrument(skip(signer, merchant, params), fields(merchant_url = log_url(&params.merchant_url).as_str(), consumer_id = redact_consumer_id(&params.consumer_id).as_str(), subscription_id = params.subscription_id.as_str()))]
pub async fn resume_subscription<M: SubscriptionMerchantApi>(
    signer: &TapSigner,
    merchant: &M,
    params: ResumeSubscriptionParams,
) -> Result<SubscriptionResponse> {
    require(merchant.subscription_settings().supports_pause, "resuming subscriptions")?;
    let subscription_id = SubscriptionId::new(params.subscription_id)?;
    info!("resuming subscription");

    let request_body = ResumeSubscriptionRequest { charge_immediately: params.charge_immediately };

    let mapper = merchant.subscription_fields(SubscriptionDocument::Subscription);
    let path = merchant_io::query_path(
        mapper,
        &merchant.subscription_endpoints().resume_endpoint(&subscription_id),
        &[("consumer_id", &params.consumer_id)],
    )?;

    let response = execute_tap_request(signer, TapRequest {
        merchant_url: &params.merchant_url,
        consumer_id: &params.consumer_id,
        method: HttpMethod::Post,
        path: &path,
        interaction_type: InteractionType::Checkout,
        payload: merchant_io::json_payload(mapper, &request_body)?,
        auth: merchant.auth_config(),
    })
    .await?;

    merchant_io::read_accepted(mapper, &response, |raw| merchant.to_standard_subscription(raw))
}

/// Request body for reporting usage.
#[derive(Debug, Serialize)]
struct ReportUsageRequest {
    metric_id: String,
    quantity: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    idempotency_key: Option<String>,
    action: UsageAction,
}

/// Reports usage for usage-based subscription.
///
/// # Errors
///
/// Returns error if signature generation, HTTP request, or response parsing fails.
#[instrument(skip(signer, merchant, params), fields(merchant_url = log_url(&params.merchant_url).as_str(), consumer_id = redact_consumer_id(&params.consumer_id).as_str(), subscription_id = params.subscription_id.as_str(), metric_id = params.metric_id.as_str()))]
pub async fn report_usage<M: SubscriptionMerchantApi>(
    signer: &TapSigner,
    merchant: &M,
    params: ReportUsageParams,
) -> Result<UsageRecord> {
    require(merchant.subscription_settings().supports_usage, "usage-based billing")?;
    let subscription_id = SubscriptionId::new(params.subscription_id)?;
    info!("reporting usage");

    let request_body = ReportUsageRequest {
        metric_id: params.metric_id,
        quantity: params.quantity,
        idempotency_key: params.idempotency_key,
        action: params.action.unwrap_or(UsageAction::Increment),
    };

    let mapper = merchant.subscription_fields(SubscriptionDocument::Usage);
    let path = merchant_io::query_path(
        mapper,
        &merchant.subscription_endpoints().usage_endpoint(&subscription_id),
        &[("consumer_id", &params.consumer_id)],
    )?;

    let response = execute_tap_request(signer, TapRequest {
        merchant_url: &params.merchant_url,
        consumer_id: &params.consumer_id,
        method: HttpMethod::Post,
        path: &path,
        interaction_type: InteractionType::Browse,
        payload: merchant_io::json_payload(mapper, &request_body)?,
        auth: merchant.auth_config(),
    })
    .await?;

    merchant_io::read_accepted(mapper, &response, Ok)
}

/// Gets current usage summary.
///
/// # Errors
///
/// Returns error if signature generation, HTTP request, or response parsing fails.
#[instrument(skip(signer, merchant, params), fields(merchant_url = log_url(&params.merchant_url).as_str(), consumer_id = redact_consumer_id(&params.consumer_id).as_str(), subscription_id = params.subscription_id.as_str()))]
pub async fn get_usage<M: SubscriptionMerchantApi>(
    signer: &TapSigner,
    merchant: &M,
    params: GetUsageParams,
) -> Result<UsageSummary> {
    require(merchant.subscription_settings().supports_usage, "usage-based billing")?;
    let subscription_id = SubscriptionId::new(params.subscription_id)?;
    info!("fetching usage summary");

    let mapper = merchant.subscription_fields(SubscriptionDocument::Usage);
    let path = merchant_io::query_path(
        mapper,
        &merchant.subscription_endpoints().usage_summary_endpoint(&subscription_id),
        &[("consumer_id", &params.consumer_id)],
    )?;

    let response = execute_tap_request(signer, TapRequest {
        merchant_url: &params.merchant_url,
        consumer_id: &params.consumer_id,
        method: HttpMethod::Get,
        path: &path,
        interaction_type: InteractionType::Browse,
        payload: TapPayload::Acro(params.context.into()),
        auth: merchant.auth_config(),
    })
    .await?;

    merchant.to_standard_usage(merchant_io::read(mapper, &response, "usage summary")?)
}

/// Request body for updating payment method.
#[derive(Debug, Serialize)]
struct UpdatePaymentMethodRequest {
    apc: String,
}

/// Updates payment method for subscription.
///
/// # Errors
///
/// Returns error if signature generation, HTTP request, or response parsing fails.
#[instrument(skip(signer, merchant, params), fields(merchant_url = log_url(&params.merchant_url).as_str(), consumer_id = redact_consumer_id(&params.consumer_id).as_str(), subscription_id = params.subscription_id.as_str()))]
pub async fn update_payment_method<M: SubscriptionMerchantApi>(
    signer: &TapSigner,
    merchant: &M,
    params: UpdatePaymentMethodParams,
) -> Result<SubscriptionResponse> {
    let subscription_id = SubscriptionId::new(params.subscription_id)?;
    info!("updating payment method");

    let merchant_public_key =
        crate::tap::apc::RsaPublicKey::from_pem(params.merchant_public_key_pem.as_bytes())?;
    let payment_method = params.payment_method.try_into()?;
    let nonce = uuid::Uuid::new_v4().to_string();
    let apc_jwe = signer.generate_apc(&nonce, &payment_method, &merchant_public_key)?;
    let apc_json = serde_json::to_string(&apc_jwe)
        .map_err(|e| BridgeError::CryptoError(format!("APC serialization failed: {e}")))?;

    let request_body = UpdatePaymentMethodRequest { apc: apc_json };

    let mapper = merchant.subscription_fields(SubscriptionDocument::Subscription);
    let path = merchant_io::query_path(
        mapper,
        &merchant.subscription_endpoints().payment_method_endpoint(&subscription_id),
        &[("consumer_id", &params.consumer_id)],
    )?;

    let response = execute_tap_request(signer, TapRequest {
        merchant_url: &params.merchant_url,
        consumer_id: &params.consumer_id,
        method: HttpMethod::Put,
        path: &path,
        interaction_type: InteractionType::Checkout,
        payload: merchant_io::prepared_payload(mapper, nonce, &request_body)?,
        auth: merchant.auth_config(),
    })
    .await?;

    merchant_io::read_accepted(mapper, &response, |raw| merchant.to_standard_subscription(raw))
}

/// Request body for proration preview.
#[derive(Debug, Serialize)]
struct PreviewProrationRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    target_plan_id: Option<PlanId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_quantity: Option<u32>,
}

/// Previews proration for a planned change.
///
/// # Errors
///
/// Returns error if signature generation, HTTP request, or response parsing fails.
#[instrument(skip(signer, merchant, params), fields(merchant_url = log_url(&params.merchant_url).as_str(), consumer_id = redact_consumer_id(&params.consumer_id).as_str(), subscription_id = params.subscription_id.as_str()))]
pub async fn preview_proration<M: SubscriptionMerchantApi>(
    signer: &TapSigner,
    merchant: &M,
    params: PreviewProrationParams,
) -> Result<ProrationPreview> {
    require(
        merchant.subscription_settings().supports_proration_preview,
        "proration previews",
    )?;
    let subscription_id = SubscriptionId::new(params.subscription_id)?;
    let target_plan_id = params.target_plan_id.map(PlanId::new).transpose()?;
    info!("previewing proration");

    let request_body =
        PreviewProrationRequest { target_plan_id, target_quantity: params.target_quantity };

    let mapper = merchant.subscription_fields(SubscriptionDocument::Proration);
    let path = merchant_io::query_path(
        mapper,
        &merchant.subscription_endpoints().proration_preview_endpoint(&subscription_id),
        &[("consumer_id", &params.consumer_id)],
    )?;

    let response = execute_tap_request(signer, TapRequest {
        merchant_url: &params.merchant_url,
        consumer_id: &params.consumer_id,
        method: HttpMethod::Post,
        path: &path,
        interaction_type: InteractionType::Browse,
        payload: merchant_io::json_payload(mapper, &request_body)?,
        auth: merchant.auth_config(),
    })
    .await?;

    merchant_io::read_accepted(mapper, &response, |raw| merchant.to_standard_proration(raw))
}

/// Refuses an operation the merchant's settings rule out, before anything is signed.
fn require(supported: bool, what: &str) -> Result<()> {
    if supported {
        Ok(())
    } else {
        Err(BridgeError::SubscriptionError(format!("the merchant does not support {what}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ========================================================================
    // ProrationBehavior Serialization Tests
    // ========================================================================

    #[test]
    fn test_proration_preview_validates_and_normalizes_currency() {
        let preview = |currency: &str| {
            serde_json::from_value::<ProrationPreview>(serde_json::json!({
                "credit_amount": "1", "charge_amount": "2", "net_amount": "1",
                "effective_date": "2026-01-01T00:00:00Z", "currency": currency, "line_items": []
            }))
        };

        assert_eq!(preview("usd").unwrap().currency.as_str(), "USD");
        assert!(preview("dollars").is_err());
    }

    #[test]
    fn test_proration_behavior_create_prorations_serialization() {
        let behavior = ProrationBehavior::CreateProrations;
        let json = serde_json::to_string(&behavior).unwrap();
        assert_eq!(json, "\"create_prorations\"");

        let deserialized: ProrationBehavior = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized, ProrationBehavior::CreateProrations);
    }

    #[test]
    fn test_proration_behavior_none_serialization() {
        let behavior = ProrationBehavior::None;
        let json = serde_json::to_string(&behavior).unwrap();
        assert_eq!(json, "\"none\"");

        let deserialized: ProrationBehavior = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized, ProrationBehavior::None);
    }

    #[test]
    fn test_proration_behavior_always_invoice_serialization() {
        let behavior = ProrationBehavior::AlwaysInvoice;
        let json = serde_json::to_string(&behavior).unwrap();
        assert_eq!(json, "\"always_invoice\"");

        let deserialized: ProrationBehavior = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized, ProrationBehavior::AlwaysInvoice);
    }

    #[test]
    fn test_proration_behavior_all_variants() {
        let variants = vec![
            ProrationBehavior::CreateProrations,
            ProrationBehavior::None,
            ProrationBehavior::AlwaysInvoice,
        ];

        for variant in variants {
            let json = serde_json::to_string(&variant).unwrap();
            let deserialized: ProrationBehavior = serde_json::from_str(&json).unwrap();
            assert_eq!(deserialized, variant);
        }
    }
}
