//! Shopping cart management tools for TAP-MCP bridge.
//!
//! This module provides functions for managing shopping cart operations
//! with TAP authentication.

use serde::{Deserialize, Serialize};
use tracing::{info, instrument};

use crate::{
    error::Result,
    mcp::{
        context::ConsumerContext,
        http::{HttpMethod, TapPayload, TapRequest, execute_tap_request},
        ids::{CartId, ItemId, ProductId, VariantId},
        merchant_io,
        models::CartState,
    },
    merchant::MerchantApi,
    security::{log_url, redact_consumer_id},
    tap::{InteractionType, TapSigner},
};

/// Parameters for adding item to cart.
#[derive(Debug, Deserialize)]
pub struct AddToCartParams {
    /// Merchant URL.
    pub merchant_url: String,
    /// Consumer identifier.
    pub consumer_id: String,
    /// Cart ID (None creates new cart).
    pub cart_id: Option<CartId>,
    /// Product ID to add.
    pub product_id: ProductId,
    /// Product variant ID (optional).
    pub variant_id: Option<VariantId>,
    /// Quantity to add.
    pub quantity: u32,
}

/// Parameters for getting cart state.
#[derive(Debug, Deserialize)]
pub struct GetCartParams {
    /// Merchant URL.
    pub merchant_url: String,
    /// Consumer identifier.
    pub consumer_id: String,
    /// Cart ID.
    pub cart_id: CartId,

    /// ACRO contextual data.
    #[serde(flatten)]
    pub context: ConsumerContext,
}

/// Parameters for updating cart item.
#[derive(Debug, Deserialize)]
pub struct UpdateCartItemParams {
    /// Merchant URL.
    pub merchant_url: String,
    /// Consumer identifier.
    pub consumer_id: String,
    /// Cart ID.
    pub cart_id: CartId,
    /// Cart item ID.
    pub item_id: ItemId,
    /// New quantity.
    pub quantity: u32,
}

/// Parameters for removing item from cart.
#[derive(Debug, Deserialize)]
pub struct RemoveFromCartParams {
    /// Merchant URL.
    pub merchant_url: String,
    /// Consumer identifier.
    pub consumer_id: String,
    /// Cart ID.
    pub cart_id: CartId,
    /// Cart item ID to remove.
    pub item_id: ItemId,
    /// Consumer context sent in the ACRO.
    #[serde(flatten)]
    pub context: ConsumerContext,
}

/// Request body for add to cart.
#[derive(Debug, Serialize, Deserialize)]
struct AddToCartRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    cart_id: Option<CartId>,
    product_id: ProductId,
    #[serde(skip_serializing_if = "Option::is_none")]
    variant_id: Option<VariantId>,
    quantity: u32,
}

/// Request body for update cart item.
#[derive(Debug, Serialize, Deserialize)]
struct UpdateCartItemRequest {
    quantity: u32,
}

/// Adds item to shopping cart with TAP authentication.
///
/// # Errors
///
/// Returns error if signature generation, HTTP request, or response parsing fails.
#[instrument(skip(signer, merchant, params), fields(merchant_url = log_url(&params.merchant_url).as_str(), consumer_id = redact_consumer_id(&params.consumer_id).as_str()))]
pub async fn add_to_cart<M: MerchantApi>(
    signer: &TapSigner,
    merchant: &M,
    params: AddToCartParams,
) -> Result<CartState> {
    info!("adding item to cart");

    let request_body = AddToCartRequest {
        cart_id: params.cart_id,
        product_id: params.product_id,
        variant_id: params.variant_id,
        quantity: params.quantity,
    };

    let mapper = merchant.field_mapper();
    let path =
        merchant_io::query_path(mapper, &merchant.endpoint_resolver().add_to_cart_endpoint(), &[
            ("consumer_id", &params.consumer_id),
        ])?;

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

    merchant_io::read_accepted(mapper, &response, |raw| merchant.to_standard_cart(raw))
}

/// Retrieves current cart state with TAP authentication.
///
/// # Errors
///
/// Returns error if signature generation, HTTP request, or response parsing fails.
#[instrument(skip(signer, merchant, params), fields(merchant_url = log_url(&params.merchant_url).as_str(), consumer_id = redact_consumer_id(&params.consumer_id).as_str(), cart_id = %params.cart_id))]
pub async fn get_cart<M: MerchantApi>(
    signer: &TapSigner,
    merchant: &M,
    params: GetCartParams,
) -> Result<CartState> {
    info!("fetching cart state");

    let mapper = merchant.field_mapper();
    let path = merchant_io::query_path(
        mapper,
        &merchant.endpoint_resolver().cart_endpoint(&params.cart_id),
        &[("cart_id", params.cart_id.as_str()), ("consumer_id", &params.consumer_id)],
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

    merchant.to_standard_cart(merchant_io::read(mapper, &response, "cart state")?)
}

/// Updates cart item quantity with TAP authentication.
///
/// # Errors
///
/// Returns error if signature generation, HTTP request, or response parsing fails.
#[instrument(skip(signer, merchant, params), fields(merchant_url = log_url(&params.merchant_url).as_str(), consumer_id = redact_consumer_id(&params.consumer_id).as_str(), cart_id = %params.cart_id, item_id = %params.item_id))]
pub async fn update_cart_item<M: MerchantApi>(
    signer: &TapSigner,
    merchant: &M,
    params: UpdateCartItemParams,
) -> Result<CartState> {
    info!("updating cart item");

    let request_body = UpdateCartItemRequest { quantity: params.quantity };

    let mapper = merchant.field_mapper();
    let path = merchant_io::query_path(
        mapper,
        &merchant.endpoint_resolver().update_cart_item_endpoint(&params.item_id),
        &[("cart_id", params.cart_id.as_str()), ("consumer_id", &params.consumer_id)],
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

    merchant_io::read_accepted(mapper, &response, |raw| merchant.to_standard_cart(raw))
}

/// Removes item from cart with TAP authentication.
///
/// # Errors
///
/// Returns error if signature generation, HTTP request, or response parsing fails.
#[instrument(skip(signer, merchant, params), fields(merchant_url = log_url(&params.merchant_url).as_str(), consumer_id = redact_consumer_id(&params.consumer_id).as_str(), cart_id = %params.cart_id, item_id = %params.item_id))]
pub async fn remove_from_cart<M: MerchantApi>(
    signer: &TapSigner,
    merchant: &M,
    params: RemoveFromCartParams,
) -> Result<CartState> {
    info!("removing item from cart");

    let mapper = merchant.field_mapper();
    let path = merchant_io::query_path(
        mapper,
        &merchant.endpoint_resolver().remove_cart_item_endpoint(&params.item_id),
        &[("cart_id", params.cart_id.as_str()), ("consumer_id", &params.consumer_id)],
    )?;

    let response = execute_tap_request(signer, TapRequest {
        merchant_url: &params.merchant_url,
        consumer_id: &params.consumer_id,
        method: HttpMethod::Delete,
        path: &path,
        interaction_type: InteractionType::Checkout,
        payload: TapPayload::Acro(params.context.into()),
        auth: merchant.auth_config(),
    })
    .await?;

    merchant_io::read_accepted(mapper, &response, |raw| merchant.to_standard_cart(raw))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_add_to_cart_params_creation() {
        let params = AddToCartParams {
            merchant_url: "https://merchant.com".to_owned(),
            consumer_id: "user-123".to_owned(),
            cart_id: Some(CartId::new("cart-456").unwrap()),
            product_id: ProductId::new("prod-789").unwrap(),
            variant_id: None,
            quantity: 2,
        };

        assert_eq!(params.product_id.as_str(), "prod-789");
        assert_eq!(params.quantity, 2);
    }

    #[test]
    fn test_add_to_cart_params_new_cart() {
        let params = AddToCartParams {
            merchant_url: "https://shop.example.com".to_owned(),
            consumer_id: "new-user".to_owned(),
            cart_id: None,
            product_id: ProductId::new("prod-abc").unwrap(),
            variant_id: Some(VariantId::new("var-small").unwrap()),
            quantity: 1,
        };

        assert!(params.cart_id.is_none());
        assert!(params.variant_id.is_some());
    }

    #[test]
    fn test_add_to_cart_params_quantity_edge_cases() {
        let quantities = vec![0, 1, 10, 100, u32::MAX];

        for qty in quantities {
            let params = AddToCartParams {
                merchant_url: "https://merchant.com".to_owned(),
                consumer_id: "user-test".to_owned(),
                cart_id: Some(CartId::new("cart-test").unwrap()),
                product_id: ProductId::new("prod-test").unwrap(),
                variant_id: None,
                quantity: qty,
            };

            assert_eq!(params.quantity, qty);
        }
    }

    #[test]
    fn test_get_cart_params_creation() {
        let params = GetCartParams {
            merchant_url: "https://merchant.com".to_owned(),
            consumer_id: "user-123".to_owned(),
            cart_id: CartId::new("cart-abc").unwrap(),
            context: ConsumerContext {
                country_code: "GB".to_owned(),
                zip: "SW1A1AA".to_owned(),
                ip_address: "192.168.0.100".to_owned(),
                user_agent: "Safari/17.0".to_owned(),
                platform: "macOS".to_owned(),
            },
        };

        assert_eq!(params.cart_id.as_str(), "cart-abc");
        assert_eq!(params.context.country_code, "GB");
    }

    #[test]
    fn test_update_cart_item_params_creation() {
        let params = UpdateCartItemParams {
            merchant_url: "https://merchant.com".to_owned(),
            consumer_id: "user-456".to_owned(),
            cart_id: CartId::new("cart-789").unwrap(),
            item_id: ItemId::new("item-xyz").unwrap(),
            quantity: 5,
        };

        assert_eq!(params.item_id.as_str(), "item-xyz");
        assert_eq!(params.quantity, 5);
    }

    #[test]
    fn test_update_cart_item_params_zero_quantity() {
        let params = UpdateCartItemParams {
            merchant_url: "https://merchant.com".to_owned(),
            consumer_id: "user-test".to_owned(),
            cart_id: CartId::new("cart-test").unwrap(),
            item_id: ItemId::new("item-test").unwrap(),
            quantity: 0,
        };

        assert_eq!(params.quantity, 0);
    }

    #[test]
    fn test_remove_from_cart_params_creation() {
        let params = RemoveFromCartParams {
            merchant_url: "https://merchant.com".to_owned(),
            consumer_id: "user-999".to_owned(),
            cart_id: CartId::new("cart-remove").unwrap(),
            item_id: ItemId::new("item-remove").unwrap(),
            context: ConsumerContext {
                country_code: "DE".to_owned(),
                zip: "10115".to_owned(),
                ip_address: "192.168.100.1".to_owned(),
                user_agent: "Edge/120.0".to_owned(),
                platform: "Windows".to_owned(),
            },
        };

        assert_eq!(params.item_id.as_str(), "item-remove");
    }

    #[test]
    fn test_add_to_cart_request_serialization() {
        let request = AddToCartRequest {
            cart_id: Some(CartId::new("cart-123").unwrap()),
            product_id: ProductId::new("prod-456").unwrap(),
            variant_id: Some(VariantId::new("var-large").unwrap()),
            quantity: 3,
        };

        let json = serde_json::to_string(&request).unwrap();
        assert!(json.contains("\"cart_id\":\"cart-123\""));
        assert!(json.contains("\"product_id\":\"prod-456\""));
        assert!(json.contains("\"variant_id\":\"var-large\""));
        assert!(json.contains("\"quantity\":3"));
    }

    #[test]
    fn test_add_to_cart_request_no_cart_id() {
        let request = AddToCartRequest {
            cart_id: None,
            product_id: ProductId::new("prod-new").unwrap(),
            variant_id: None,
            quantity: 1,
        };

        let json = serde_json::to_string(&request).unwrap();
        assert!(!json.contains("cart_id"));
        assert!(json.contains("\"product_id\":\"prod-new\""));
    }

    #[test]
    fn test_update_cart_item_request() {
        let request = UpdateCartItemRequest { quantity: 5 };
        let json = serde_json::to_string(&request).unwrap();
        assert!(json.contains("\"quantity\":5"));
    }

    #[test]
    fn test_update_cart_item_request_deserialization() {
        let json = r#"{"quantity":10}"#;
        let request: UpdateCartItemRequest = serde_json::from_str(json).unwrap();
        assert_eq!(request.quantity, 10);
    }

    #[test]
    fn test_add_to_cart_request_with_variant() {
        let request = AddToCartRequest {
            cart_id: Some(CartId::new("cart-variant").unwrap()),
            product_id: ProductId::new("prod-shirt").unwrap(),
            variant_id: Some(VariantId::new("var-xl-red").unwrap()),
            quantity: 2,
        };

        let json = serde_json::to_string(&request).unwrap();
        let parsed: AddToCartRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.product_id.as_str(), "prod-shirt");
        assert_eq!(parsed.variant_id.as_ref().unwrap().as_str(), "var-xl-red");
    }

    #[test]
    fn test_cart_id_formats() {
        let cart_ids =
            vec!["cart-simple", "CART-UPPERCASE", "cart_with_underscore", "cart-123-abc-xyz", "c"];

        for cart_id in cart_ids {
            let params = GetCartParams {
                merchant_url: "https://merchant.com".to_owned(),
                consumer_id: "user-test".to_owned(),
                cart_id: CartId::new(cart_id).unwrap(),
                context: ConsumerContext {
                    country_code: "US".to_owned(),
                    zip: "12345".to_owned(),
                    ip_address: "192.168.1.1".to_owned(),
                    user_agent: "Test/1.0".to_owned(),
                    platform: "Test".to_owned(),
                },
            };

            assert_eq!(params.cart_id.as_str(), cart_id);
        }
    }

    #[test]
    fn test_item_id_formats() {
        let item_ids =
            vec!["item-simple", "ITEM-UPPERCASE", "item_with_underscore", "item-123-abc-xyz", "i"];

        for item_id in item_ids {
            let params = RemoveFromCartParams {
                merchant_url: "https://merchant.com".to_owned(),
                consumer_id: "user-test".to_owned(),
                cart_id: CartId::new("cart-test").unwrap(),
                item_id: ItemId::new(item_id).unwrap(),
                context: ConsumerContext {
                    country_code: "US".to_owned(),
                    zip: "12345".to_owned(),
                    ip_address: "192.168.1.1".to_owned(),
                    user_agent: "Test/1.0".to_owned(),
                    platform: "Test".to_owned(),
                },
            };

            assert_eq!(params.item_id.as_str(), item_id);
        }
    }

    #[test]
    fn test_variant_id_none_vs_some() {
        let params_without = AddToCartParams {
            merchant_url: "https://merchant.com".to_owned(),
            consumer_id: "user-test".to_owned(),
            cart_id: Some(CartId::new("cart-test").unwrap()),
            product_id: ProductId::new("prod-test").unwrap(),
            variant_id: None,
            quantity: 1,
        };

        let params_with = AddToCartParams {
            merchant_url: "https://merchant.com".to_owned(),
            consumer_id: "user-test".to_owned(),
            cart_id: Some(CartId::new("cart-test").unwrap()),
            product_id: ProductId::new("prod-test").unwrap(),
            variant_id: Some(VariantId::new("var-test").unwrap()),
            quantity: 1,
        };

        assert!(params_without.variant_id.is_none());
        assert!(params_with.variant_id.is_some());
    }

    #[test]
    fn test_multiple_operations_same_cart() {
        let cart_id = "cart-shared";

        let add_params = AddToCartParams {
            merchant_url: "https://merchant.com".to_owned(),
            consumer_id: "user-test".to_owned(),
            cart_id: Some(CartId::new(cart_id).unwrap()),
            product_id: ProductId::new("prod-1").unwrap(),
            variant_id: None,
            quantity: 1,
        };

        let get_params = GetCartParams {
            merchant_url: "https://merchant.com".to_owned(),
            consumer_id: "user-test".to_owned(),
            cart_id: CartId::new(cart_id).unwrap(),
            context: ConsumerContext {
                country_code: "US".to_owned(),
                zip: "12345".to_owned(),
                ip_address: "192.168.1.1".to_owned(),
                user_agent: "Test/1.0".to_owned(),
                platform: "Test".to_owned(),
            },
        };

        assert_eq!(add_params.cart_id.as_ref().unwrap(), &get_params.cart_id);
    }
}
