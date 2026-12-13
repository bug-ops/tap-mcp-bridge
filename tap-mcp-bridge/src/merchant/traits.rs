//! Core merchant API abstraction traits.
//!
//! This module defines the trait interfaces for flexible merchant integration.

use std::borrow::Cow;

use serde::de::DeserializeOwned;

use crate::{
    error::Result,
    mcp::{
        ids::{CartId, ItemId, OrderId, ProductId},
        models,
    },
};

/// Abstraction over merchant-specific API behaviors.
///
/// This trait enables the bridge to communicate with merchants that have
/// different API conventions while maintaining type safety.
///
/// # Type Parameters
///
/// Each associated type represents a merchant's response format for that
/// operation. For standard TAP merchants, use the default models from
/// `crate::mcp::models`.
///
/// # Implementation Notes
///
/// - Implementors MUST ensure response types can deserialize merchant responses
/// - Field mapping is handled by `FieldMapper` trait
/// - Endpoint paths are resolved by `EndpointResolver` trait
pub trait MerchantApi: Send + Sync {
    /// Product catalog response type.
    type ProductCatalog: DeserializeOwned + Send;

    /// Single product response type.
    type Product: DeserializeOwned + Send;

    /// Cart state response type.
    type CartState: DeserializeOwned + Send;

    /// Order response type.
    type Order: DeserializeOwned + Send;

    /// Payment result response type.
    type PaymentResult: DeserializeOwned + Send;

    /// Returns the endpoint resolver for this merchant.
    fn endpoint_resolver(&self) -> &dyn EndpointResolver;

    /// Returns the field mapper for this merchant.
    fn field_mapper(&self) -> &dyn FieldMapper;

    /// Returns the credentials the bridge must attach to requests for this merchant.
    ///
    /// Every [`mcp`](crate::mcp) tool attaches them to the requests it sends for this merchant.
    ///
    /// `None` means the merchant needs no authentication beyond TAP signatures. The credentials
    /// are only sent to a request URL with the origin of the merchant's configured `base_url`.
    /// [`MerchantAuth`](crate::merchant::MerchantAuth) has no public constructor, so an
    /// implementation outside this crate can only return `None` or forward the value of a
    /// merchant built by this crate, such as [`DefaultMerchant`](crate::DefaultMerchant).
    fn auth_config(&self) -> Option<crate::merchant::MerchantAuth<'_>> {
        None
    }

    /// Returns how this merchant pages through lists.
    fn pagination(&self) -> crate::merchant::PaginationStyle {
        crate::merchant::PaginationStyle::PageBased
    }

    /// Converts this merchant's product catalog to standard format.
    ///
    /// # Errors
    ///
    /// Returns error if conversion fails due to incompatible data formats.
    fn to_standard_catalog(&self, catalog: Self::ProductCatalog) -> Result<models::ProductCatalog>;

    /// Converts this merchant's product to standard format.
    ///
    /// # Errors
    ///
    /// Returns error if conversion fails due to incompatible data formats.
    fn to_standard_product(&self, product: Self::Product) -> Result<models::Product>;

    /// Converts this merchant's cart state to standard format.
    ///
    /// # Errors
    ///
    /// Returns error if conversion fails due to incompatible data formats.
    fn to_standard_cart(&self, cart: Self::CartState) -> Result<models::CartState>;

    /// Converts this merchant's order to standard format.
    ///
    /// # Errors
    ///
    /// Returns error if conversion fails due to incompatible data formats.
    fn to_standard_order(&self, order: Self::Order) -> Result<models::Order>;

    /// Converts this merchant's payment result to standard format.
    ///
    /// # Errors
    ///
    /// Returns error if conversion fails due to incompatible data formats.
    fn to_standard_payment(&self, result: Self::PaymentResult) -> Result<models::PaymentResult>;
}

/// Resolves API endpoint paths for merchant operations.
///
/// Different merchants use different URL structures for their APIs. Implementors return the full
/// path below the merchant origin, prefix included: it starts with `/` and holds neither a query
/// nor a fragment. Callers append the query themselves. Ids are already validated by their types.
pub trait EndpointResolver: Send + Sync {
    /// Resolves the products list endpoint.
    fn products_endpoint(&self) -> String;

    /// Resolves the endpoint of the catalog browse tool.
    fn catalog_endpoint(&self) -> String;

    /// Resolves the single product endpoint.
    fn product_endpoint(&self, product_id: &ProductId) -> String;

    /// Resolves the cart retrieval endpoint.
    fn cart_endpoint(&self, cart_id: &CartId) -> String;

    /// Resolves the add-to-cart endpoint.
    fn add_to_cart_endpoint(&self) -> String;

    /// Resolves the cart item update endpoint.
    fn update_cart_item_endpoint(&self, item_id: &ItemId) -> String;

    /// Resolves the cart item removal endpoint.
    fn remove_cart_item_endpoint(&self, item_id: &ItemId) -> String;

    /// Resolves the order creation endpoint.
    fn create_order_endpoint(&self) -> String;

    /// Resolves the order retrieval endpoint.
    fn order_endpoint(&self, order_id: &OrderId) -> String;

    /// Resolves the checkout/payment endpoint.
    fn checkout_endpoint(&self) -> String;
}

/// Maps field names between standard TAP format and merchant-specific format.
///
/// This trait handles the translation of field names in request and response
/// bodies. For example, mapping `consumer_id` to `customerId` or `buyer_id`.
pub trait FieldMapper: Send + Sync {
    /// Maps a standard field name to merchant-specific name.
    ///
    /// # Arguments
    /// * `standard_name` - The field name in standard TAP format
    ///
    /// # Returns
    /// The merchant-specific field name, or the original if no mapping exists
    fn map_request_field<'a>(&self, standard_name: &'a str) -> Cow<'a, str>;

    /// Maps a merchant-specific field name to standard name.
    fn map_response_field<'a>(&self, merchant_name: &'a str) -> Cow<'a, str>;

    /// Returns true if this mapper has any custom mappings.
    fn has_custom_mappings(&self) -> bool;
}
