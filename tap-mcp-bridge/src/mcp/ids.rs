//! Validated, kind-tagged identifiers of merchant resources.
//!
//! Every id a tool puts into a path, query or request body has one of these types, so an
//! unchecked string cannot reach a merchant and ids of different resources cannot be swapped.

use std::{fmt, marker::PhantomData};

use serde::{Deserialize, Serialize, Serializer};

use crate::error::{BridgeError, Result};

/// Longest identifier accepted.
const MAX_ID_LENGTH: usize = 64;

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

/// The rule an identifier breaks, or `None` if it is safe as one path segment.
pub(crate) fn allowlist_violation(value: &str) -> Option<&'static str> {
    if value.is_empty() {
        Some("cannot be empty")
    } else if value.len() > MAX_ID_LENGTH {
        Some("must be 64 characters or less")
    } else if !value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        Some("must contain only alphanumeric characters, hyphens, and underscores")
    } else {
        None
    }
}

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
    /// Returns [`BridgeError::InvalidInput`] naming [`IdKind::FIELD`], and not the value, if
    /// `value` is empty, longer than 64 bytes or holds anything but ASCII letters, digits, `-`
    /// and `_`. Such an id is unambiguous as one path segment, so the path that is signed is the
    /// path that is sent.
    ///
    /// # Examples
    ///
    /// ```
    /// use tap_mcp_bridge::mcp::ids::CartId;
    ///
    /// # fn main() -> tap_mcp_bridge::Result<()> {
    /// let id = CartId::new("cart-1")?;
    /// assert_eq!(id.as_str(), "cart-1");
    /// assert!(CartId::new("../cart").is_err());
    /// # Ok(())
    /// # }
    /// ```
    pub fn new<S: Into<String>>(value: S) -> Result<Self> {
        let value = value.into();
        match allowlist_violation(&value) {
            None => Ok(Self(value, PhantomData)),
            Some(rule) => Err(BridgeError::InvalidInput(format!("{} {rule}", K::FIELD))),
        }
    }

    /// Returns the identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<K: IdKind> TryFrom<String> for ResourceId<K> {
    type Error = BridgeError;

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

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;

    #[test]
    fn test_id_accepts_the_allowlist_up_to_64_bytes() {
        for id in ["item-123", "ABC123_abc-def", &"a".repeat(64)] {
            assert_eq!(ItemId::new(id).unwrap().as_str(), id);
        }
    }

    #[test]
    fn test_id_refuses_traversal_separators_and_length() {
        let too_long = "a".repeat(65);
        for bad in [
            "",
            ".",
            "..",
            "../../admin",
            "foo/bar",
            "foo?x=1",
            "foo#frag",
            "foo bar",
            "foo%2Fbar",
            "foo\nbar",
            "foo\0bar",
            &too_long,
        ] {
            assert_matches!(OrderId::new(bad), Err(BridgeError::InvalidInput(_)), "{bad:?}");
        }
    }
}
