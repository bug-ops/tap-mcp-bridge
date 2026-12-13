//! Endpoint resolution implementations.
//!
//! This module provides endpoint resolvers for merchant APIs.

use crate::{
    mcp::ids::{CartId, ItemId, OrderId, ProductId},
    merchant::{EndpointConfig, EndpointResolver, MerchantConfig},
};

/// Default endpoint resolver using standard TAP paths.
#[derive(Debug, Clone)]
pub struct DefaultEndpointResolver;

impl Default for DefaultEndpointResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl DefaultEndpointResolver {
    /// Creates a new default endpoint resolver.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl EndpointResolver for DefaultEndpointResolver {
    fn products_endpoint(&self) -> String {
        "/products".to_owned()
    }

    fn catalog_endpoint(&self) -> String {
        "/catalog".to_owned()
    }

    fn product_endpoint(&self, product_id: &ProductId) -> String {
        format!("/products/{product_id}")
    }

    fn cart_endpoint(&self, _cart_id: &CartId) -> String {
        "/cart".to_owned()
    }

    fn add_to_cart_endpoint(&self) -> String {
        "/cart/add".to_owned()
    }

    fn update_cart_item_endpoint(&self, item_id: &ItemId) -> String {
        format!("/cart/items/{item_id}")
    }

    fn remove_cart_item_endpoint(&self, item_id: &ItemId) -> String {
        format!("/cart/items/{item_id}")
    }

    fn create_order_endpoint(&self) -> String {
        "/orders".to_owned()
    }

    fn order_endpoint(&self, order_id: &OrderId) -> String {
        format!("/orders/{order_id}")
    }

    fn checkout_endpoint(&self) -> String {
        "/checkout".to_owned()
    }
}

/// Configurable endpoint resolver using merchant configuration.
///
/// Every path starts with the configured `api_prefix`.
#[derive(Debug, Clone)]
pub struct ConfigurableEndpointResolver {
    prefix: String,
    config: EndpointConfig,
}

impl ConfigurableEndpointResolver {
    /// Creates a resolver from the prefix and endpoint templates of `config`, which
    /// [`MerchantConfig::validate`] must have accepted.
    #[must_use]
    pub fn new(config: &MerchantConfig) -> Self {
        Self { prefix: config.api_prefix.clone(), config: config.endpoints.clone() }
    }

    fn path(&self, configured: Option<&String>, standard: &str) -> String {
        format!("{}{}", self.prefix, configured.map_or(standard, String::as_str))
    }

    fn path_with_id(&self, configured: Option<&String>, standard: &str, id: &str) -> String {
        self.path(configured, standard).replace("{id}", id)
    }
}

impl EndpointResolver for ConfigurableEndpointResolver {
    fn products_endpoint(&self) -> String {
        self.path(self.config.products.as_ref(), "/products")
    }

    fn catalog_endpoint(&self) -> String {
        self.path(self.config.catalog.as_ref(), "/catalog")
    }

    fn product_endpoint(&self, product_id: &ProductId) -> String {
        self.path_with_id(self.config.product.as_ref(), "/products/{id}", product_id.as_str())
    }

    fn cart_endpoint(&self, cart_id: &CartId) -> String {
        self.path_with_id(self.config.cart.as_ref(), "/cart", cart_id.as_str())
    }

    fn add_to_cart_endpoint(&self) -> String {
        self.path(self.config.add_to_cart.as_ref(), "/cart/add")
    }

    fn update_cart_item_endpoint(&self, item_id: &ItemId) -> String {
        self.path_with_id(self.config.cart_item.as_ref(), "/cart/items/{id}", item_id.as_str())
    }

    fn remove_cart_item_endpoint(&self, item_id: &ItemId) -> String {
        self.update_cart_item_endpoint(item_id)
    }

    fn create_order_endpoint(&self) -> String {
        self.path(self.config.orders.as_ref(), "/orders")
    }

    fn order_endpoint(&self, order_id: &OrderId) -> String {
        self.path_with_id(self.config.order.as_ref(), "/orders/{id}", order_id.as_str())
    }

    fn checkout_endpoint(&self) -> String {
        self.path(self.config.checkout.as_ref(), "/checkout")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_endpoint_resolver() {
        let resolver = DefaultEndpointResolver::new();

        assert_eq!(resolver.catalog_endpoint(), "/catalog");
        assert_eq!(resolver.products_endpoint(), "/products");
        assert_eq!(
            resolver.product_endpoint(&ProductId::new("prod-123").unwrap()),
            "/products/prod-123"
        );
        assert_eq!(resolver.cart_endpoint(&CartId::new("cart-456").unwrap()), "/cart");
        assert_eq!(resolver.add_to_cart_endpoint(), "/cart/add");
        assert_eq!(
            resolver.update_cart_item_endpoint(&ItemId::new("item-789").unwrap()),
            "/cart/items/item-789"
        );
        assert_eq!(
            resolver.remove_cart_item_endpoint(&ItemId::new("item-999").unwrap()),
            "/cart/items/item-999"
        );
        assert_eq!(resolver.create_order_endpoint(), "/orders");
        assert_eq!(
            resolver.order_endpoint(&OrderId::new("order-111").unwrap()),
            "/orders/order-111"
        );
        assert_eq!(resolver.checkout_endpoint(), "/checkout");
    }

    #[test]
    fn test_configurable_endpoint_resolver_defaults() {
        let config = EndpointConfig::default();
        let resolver = ConfigurableEndpointResolver::new(&MerchantConfig {
            endpoints: config,
            ..MerchantConfig::default()
        });

        assert_eq!(resolver.products_endpoint(), "/products");
        assert_eq!(
            resolver.product_endpoint(&ProductId::new("prod-123").unwrap()),
            "/products/prod-123"
        );
    }

    #[test]
    fn test_configurable_endpoint_resolver_custom() {
        let config = EndpointConfig {
            catalog: None,
            products: Some("/api/catalog".to_owned()),
            product: Some("/api/catalog/{id}".to_owned()),
            cart: Some("/basket".to_owned()),
            add_to_cart: Some("/basket/add".to_owned()),
            cart_item: Some("/basket/items/{id}".to_owned()),
            orders: Some("/purchases".to_owned()),
            order: Some("/purchases/{id}".to_owned()),
            checkout: Some("/payment".to_owned()),
        };

        let resolver = ConfigurableEndpointResolver::new(&MerchantConfig {
            endpoints: config,
            ..MerchantConfig::default()
        });

        assert_eq!(resolver.products_endpoint(), "/api/catalog");
        assert_eq!(
            resolver.product_endpoint(&ProductId::new("sku-789").unwrap()),
            "/api/catalog/sku-789"
        );
        assert_eq!(resolver.cart_endpoint(&CartId::new("cart-123").unwrap()), "/basket");
        assert_eq!(resolver.add_to_cart_endpoint(), "/basket/add");
        assert_eq!(
            resolver.update_cart_item_endpoint(&ItemId::new("item-456").unwrap()),
            "/basket/items/item-456"
        );
        assert_eq!(
            resolver.remove_cart_item_endpoint(&ItemId::new("item-999").unwrap()),
            "/basket/items/item-999"
        );
        assert_eq!(resolver.create_order_endpoint(), "/purchases");
        assert_eq!(
            resolver.order_endpoint(&OrderId::new("order-abc").unwrap()),
            "/purchases/order-abc"
        );
        assert_eq!(resolver.checkout_endpoint(), "/payment");
    }

    #[test]
    fn test_configurable_endpoint_resolver_partial() {
        let config = EndpointConfig { products: Some("/catalog".to_owned()), ..Default::default() };

        let resolver = ConfigurableEndpointResolver::new(&MerchantConfig {
            endpoints: config,
            ..MerchantConfig::default()
        });

        assert_eq!(resolver.products_endpoint(), "/catalog");
        assert_eq!(
            resolver.product_endpoint(&ProductId::new("prod-123").unwrap()),
            "/products/prod-123"
        );
    }

    #[test]
    fn test_template_substitution() {
        let config = EndpointConfig {
            product: Some("/items/{id}/details".to_owned()),
            ..Default::default()
        };

        let resolver = ConfigurableEndpointResolver::new(&MerchantConfig {
            endpoints: config,
            ..MerchantConfig::default()
        });
        assert_eq!(
            resolver.product_endpoint(&ProductId::new("xyz").unwrap()),
            "/items/xyz/details"
        );
    }

    #[test]
    fn test_default_endpoint_resolver_default_trait() {
        let resolver = <DefaultEndpointResolver as Default>::default();
        assert_eq!(resolver.checkout_endpoint(), "/checkout");
    }

    #[test]
    fn test_configurable_multiple_template_placeholders() {
        let config = EndpointConfig {
            product: Some("/api/{id}/details/{id}".to_owned()),
            ..Default::default()
        };

        let resolver = ConfigurableEndpointResolver::new(&MerchantConfig {
            endpoints: config,
            ..MerchantConfig::default()
        });
        assert_eq!(
            resolver.product_endpoint(&ProductId::new("xyz").unwrap()),
            "/api/xyz/details/xyz"
        );
    }

    #[test]
    fn test_configurable_no_template_placeholder() {
        let config =
            EndpointConfig { product: Some("/static-product".to_owned()), ..Default::default() };

        let resolver = ConfigurableEndpointResolver::new(&MerchantConfig {
            endpoints: config,
            ..MerchantConfig::default()
        });
        assert_eq!(
            resolver.product_endpoint(&ProductId::new("ignored").unwrap()),
            "/static-product"
        );
    }

    #[test]
    fn test_configurable_template_with_special_chars() {
        let config = EndpointConfig {
            product: Some("/items/{id}?format=json".to_owned()),
            ..Default::default()
        };

        let resolver = ConfigurableEndpointResolver::new(&MerchantConfig {
            endpoints: config,
            ..MerchantConfig::default()
        });
        assert_eq!(
            resolver.product_endpoint(&ProductId::new("123").unwrap()),
            "/items/123?format=json"
        );
    }

    #[test]
    fn test_all_endpoints_with_same_resolver() {
        let resolver = DefaultEndpointResolver::new();

        // Verify all methods work with same resolver instance
        let _ = resolver.products_endpoint();
        let _ = resolver.product_endpoint(&ProductId::new("1").unwrap());
        let _ = resolver.cart_endpoint(&CartId::new("2").unwrap());
        let _ = resolver.add_to_cart_endpoint();
        let _ = resolver.update_cart_item_endpoint(&ItemId::new("3").unwrap());
        let _ = resolver.remove_cart_item_endpoint(&ItemId::new("4").unwrap());
        let _ = resolver.create_order_endpoint();
        let _ = resolver.order_endpoint(&OrderId::new("5").unwrap());
        let _ = resolver.checkout_endpoint();
    }

    #[test]
    fn test_configurable_clone() {
        let config = EndpointConfig { products: Some("/catalog".to_owned()), ..Default::default() };
        let resolver = ConfigurableEndpointResolver::new(&MerchantConfig {
            endpoints: config,
            ..MerchantConfig::default()
        });
        let cloned = resolver.clone();

        assert_eq!(resolver.products_endpoint(), cloned.products_endpoint());
    }
}
