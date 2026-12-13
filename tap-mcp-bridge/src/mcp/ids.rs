//! Validated, kind-tagged identifiers of merchant resources.
//!
//! Every id a tool puts into a path, query or request body has one of these types, so an
//! unchecked string cannot reach a merchant and ids of different resources cannot be swapped.

use std::{fmt, marker::PhantomData};

use serde::{Deserialize, Serialize, Serializer};

use crate::error::Result;

mod sealed {
    pub trait Sealed {}
}

/// Kind of a [`ResourceId`].
///
/// Sealed: the set of kinds is fixed by this crate. An implementor guarantees that `FIELD` is the
/// parameter name used to report a rejected id.
pub trait IdKind: sealed::Sealed {
    /// Parameter name of ids of this kind.
    const FIELD: &'static str;
}

macro_rules! id_kind {
    ($(#[$doc:meta])* $marker:ident, $alias:ident, $field:literal) => {
        #[doc = concat!("Marker of `", $field, "` values.")]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum $marker {}

        impl sealed::Sealed for $marker {}

        impl IdKind for $marker {
            const FIELD: &'static str = $field;
        }

        $(#[$doc])*
        pub type $alias = ResourceId<$marker>;
    };
}

id_kind!(
    /// Identifier of a shopping cart.
    CartKind,
    CartId,
    "cart_id"
);
id_kind!(
    /// Identifier of a catalog product.
    ProductKind,
    ProductId,
    "product_id"
);
id_kind!(
    /// Identifier of a product variant.
    VariantKind,
    VariantId,
    "variant_id"
);
id_kind!(
    /// Identifier of an order.
    OrderKind,
    OrderId,
    "order_id"
);
id_kind!(
    /// Identifier of a cart line item.
    ItemKind,
    ItemId,
    "item_id"
);

/// Identifier of a merchant resource of kind `K`.
///
/// Holds 1 to 64 ASCII letters, digits, `-` or `_`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize)]
#[serde(try_from = "String", bound = "K: IdKind")]
pub struct ResourceId<K>(String, PhantomData<fn() -> K>);

impl<K: IdKind> ResourceId<K> {
    /// Checks `value` and tags it with the kind `K`.
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError::InvalidInput`](crate::BridgeError::InvalidInput) naming
    /// [`IdKind::FIELD`], and not the value, if `value` breaks the rule of this type.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use tap_mcp_bridge::mcp::ids::CartId;
    ///
    /// # fn main() -> tap_mcp_bridge::Result<()> {
    /// let id = CartId::new("cart-1")?;
    /// assert_eq!(id.as_str(), "cart-1");
    /// assert!(CartId::new("../cart").is_err());
    /// # Ok(())
    /// # }
    /// ```
    #[expect(clippy::todo, reason = "signature stub for #395")]
    pub fn new<S: Into<String>>(value: S) -> Result<Self> {
        drop(value.into());
        todo!("#395")
    }

    /// Returns the identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<K: IdKind> TryFrom<String> for ResourceId<K> {
    type Error = crate::error::BridgeError;

    fn try_from(value: String) -> Result<Self> {
        Self::new(value)
    }
}

impl<K: IdKind> fmt::Display for ResourceId<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl<K: IdKind> Serialize for ResourceId<K> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}
