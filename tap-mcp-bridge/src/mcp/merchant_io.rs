//! The one place where tools apply a merchant's field mappings and pagination style.
//!
//! Without custom mappings bytes go out and come in unchanged. ACRO, ID token, signature and
//! string values are never renamed.

use std::borrow::Cow;

use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Map, Value};

use crate::{
    error::{BridgeError, Result},
    mcp::http::{TapPayload, build_url_with_query, parse_accepted, parse_failure, parse_response},
    merchant::{FieldMapper, PaginationStyle},
    serde_object::UniqueKeys,
    transport::http::reject_path_traversal,
};

/// Merchant-specific extensions, copied verbatim.
const OPAQUE_FIELDS: &[&str] = &["metadata"];

/// Page size sent to a merchant that does not page by page number, if the caller names none.
const DEFAULT_PER_PAGE: u32 = 20;

/// Which table of a [`FieldMapper`] applies.
#[derive(Debug, Clone, Copy)]
enum Direction {
    Request,
    Response,
}

impl Direction {
    fn map<'a>(self, mapper: &dyn FieldMapper, name: &'a str) -> Cow<'a, str> {
        match self {
            Self::Request => mapper.map_request_field(name),
            Self::Response => mapper.map_response_field(name),
        }
    }
}

/// Two keys of one object were renamed to this name.
struct Collision(String);

/// Renames the keys of every object in `value`, keeping their order.
fn rename_keys(
    value: Value,
    mapper: &dyn FieldMapper,
    direction: Direction,
) -> std::result::Result<Value, Collision> {
    Ok(match value {
        Value::Object(object) => {
            let mut renamed = Map::with_capacity(object.len());
            for (key, value) in object {
                let name = direction.map(mapper, &key).into_owned();
                let value = if OPAQUE_FIELDS.contains(&name.as_str()) {
                    value
                } else {
                    rename_keys(value, mapper, direction)?
                };
                if renamed.insert(name.clone(), value).is_some() {
                    return Err(Collision(name));
                }
            }
            Value::Object(renamed)
        }
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|item| rename_keys(item, mapper, direction))
                .collect::<std::result::Result<_, _>>()?,
        ),
        scalar => scalar,
    })
}

fn request_collision(Collision(name): Collision) -> BridgeError {
    BridgeError::FieldMappingError(format!("two request fields are mapped to '{name}'"))
}

/// Refuses a resolver path that URL building would rewrite, sending the request elsewhere.
fn check_resolver_path(path: &str) -> Result<()> {
    if !path.starts_with('/') || path.ends_with(' ') || path.contains(['?', '#']) {
        return Err(BridgeError::InvalidInput(format!(
            "endpoint path must start with '/' and have no query, fragment or trailing space: \
             {path:?}"
        )));
    }
    reject_path_traversal(path)
}

/// Builds `path` with the query `params`, their names mapped for the merchant.
///
/// # Errors
///
/// Returns [`BridgeError::InvalidInput`] for a path the request could not carry as written, and
/// [`BridgeError::FieldMappingError`] if two parameters are mapped to one name.
pub(crate) fn query_path(
    mapper: &dyn FieldMapper,
    path: &str,
    params: &[(&str, &str)],
) -> Result<String> {
    check_resolver_path(path)?;
    let mut mapped: Vec<(Cow<'_, str>, &str)> = Vec::with_capacity(params.len());
    for &(name, value) in params {
        let name = mapper.map_request_field(name);
        if mapped.iter().any(|(other, _)| *other == name) {
            return Err(request_collision(Collision(name.into_owned())));
        }
        mapped.push((name, value));
    }
    let pairs: Vec<(&str, &str)> =
        mapped.iter().map(|(name, value)| (name.as_ref(), *value)).collect();
    build_url_with_query(path, &pairs)
}

fn mapped_body<T: Serialize>(mapper: &dyn FieldMapper, body: &T) -> Result<Value> {
    let value = serde_json::to_value(body)
        .map_err(|e| BridgeError::CryptoError(format!("request body serialization failed: {e}")))?;
    rename_keys(value, mapper, Direction::Request).map_err(request_collision)
}

/// Payload of an operation that sends no APC.
pub(crate) fn json_payload<T: Serialize>(mapper: &dyn FieldMapper, body: &T) -> Result<TapPayload> {
    if mapper.has_custom_mappings() {
        TapPayload::json(&mapped_body(mapper, body)?)
    } else {
        TapPayload::json(body)
    }
}

/// Payload that embeds an APC built with `nonce`.
pub(crate) fn prepared_payload<T: Serialize>(
    mapper: &dyn FieldMapper,
    nonce: String,
    body: &T,
) -> Result<TapPayload> {
    if mapper.has_custom_mappings() {
        TapPayload::prepared(nonce, &mapped_body(mapper, body)?)
    } else {
        TapPayload::prepared(nonce, body)
    }
}

/// Parses the response to a read, naming it `what` in errors, which never quote its values.
pub(crate) fn read<T: DeserializeOwned>(
    mapper: &dyn FieldMapper,
    body: &[u8],
    what: &str,
) -> Result<T> {
    if !mapper.has_custom_mappings() {
        return parse_response(body, what);
    }
    let UniqueKeys(value) = parse_response(body, what)?;
    let value = rename_keys(value, mapper, Direction::Response).map_err(|_| {
        BridgeError::MerchantError(format!("failed to map {what}: field name collision"))
    })?;
    serde_json::from_value(value).map_err(|e| parse_failure(what, &e))
}

/// Parses one page of a list, whose entries are under `items`.
///
/// A merchant that does not page by page number need not send `page` and `per_page`: a missing one
/// is taken from the request, or is page 1 with the number of entries received.
pub(crate) fn read_page<T: DeserializeOwned>(
    mapper: &dyn FieldMapper,
    style: PaginationStyle,
    (page, per_page): (Option<u32>, Option<u32>),
    items: &str,
    body: &[u8],
    what: &str,
) -> Result<T> {
    if style == PaginationStyle::PageBased {
        return read(mapper, body, what);
    }
    // Without mappings `read` would build the `Value` itself and drop a repeated key.
    let mut value = if mapper.has_custom_mappings() {
        read(mapper, body, what)?
    } else {
        parse_response::<UniqueKeys>(body, what)?.0
    };
    if let Value::Object(object) = &mut value {
        let received = object.get(items).and_then(Value::as_array).map_or(0, Vec::len);
        object.entry("page").or_insert_with(|| page.unwrap_or(1).into());
        object
            .entry("per_page")
            .or_insert_with(|| per_page.map_or_else(|| received.into(), Value::from));
    }
    serde_json::from_value(value).map_err(|e| parse_failure(what, &e))
}

/// Parses and converts the response to a state-changing request.
///
/// The merchant has accepted the request by now, so every failure is
/// [`BridgeError::AcceptedResponseUnreadable`].
pub(crate) fn read_accepted<T: DeserializeOwned, S>(
    mapper: &dyn FieldMapper,
    body: &[u8],
    convert: impl FnOnce(T) -> Result<S>,
) -> Result<S> {
    let parsed = if mapper.has_custom_mappings() {
        let UniqueKeys(value) = parse_accepted(body)?;
        rename_keys(value, mapper, Direction::Response)
            .ok()
            .and_then(|value| serde_json::from_value(value).ok())
            .ok_or(BridgeError::AcceptedResponseUnreadable)?
    } else {
        parse_accepted(body)?
    };
    convert(parsed).map_err(|_| BridgeError::AcceptedResponseUnreadable)
}

/// Query pairs that select a page in the merchant's pagination style.
///
/// Returns nothing if neither `page` nor `per_page` is given.
///
/// # Errors
///
/// Returns [`BridgeError::InvalidInput`] for a page the style cannot express: page 0 or an
/// overflowing offset for offsets, and any page but the first for cursors. A page-based merchant
/// receives the page number as given.
pub(crate) fn page_params(
    style: PaginationStyle,
    page: Option<u32>,
    per_page: Option<u32>,
) -> Result<Vec<(&'static str, String)>> {
    // ASSUMPTION: a list request that names no page stays unpaged, as the plan list always did.
    if page.is_none() && per_page.is_none() {
        return Ok(Vec::new());
    }
    Ok(match style {
        PaginationStyle::PageBased => [("page", page), ("per_page", per_page)]
            .into_iter()
            .filter_map(|(name, value)| Some((name, value?.to_string())))
            .collect(),
        PaginationStyle::OffsetBased => {
            let limit = per_page.unwrap_or(DEFAULT_PER_PAGE);
            let offset = page
                .unwrap_or(1)
                .checked_sub(1)
                .and_then(|pages| pages.checked_mul(limit))
                .ok_or_else(|| BridgeError::InvalidInput("page is out of range".to_owned()))?;
            vec![("offset", offset.to_string()), ("limit", limit.to_string())]
        }
        PaginationStyle::CursorBased => {
            if page.is_some_and(|page| page != 1) {
                return Err(BridgeError::InvalidInput(
                    "this merchant pages by cursor: only the first page can be requested"
                        .to_owned(),
                ));
            }
            vec![("limit", per_page.unwrap_or(DEFAULT_PER_PAGE).to_string())]
        }
    })
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use serde_json::json;

    use super::*;
    use crate::merchant::{ConfigurableFieldMapper, FieldMappingConfig};

    fn mapper(request: &[(&str, &str)]) -> ConfigurableFieldMapper {
        ConfigurableFieldMapper::new(&FieldMappingConfig {
            request: request.iter().map(|&(k, v)| (k.to_owned(), v.to_owned())).collect(),
            response: std::collections::HashMap::new(),
        })
    }

    #[test]
    fn test_rename_keeps_order_allows_swaps_and_skips_metadata() {
        let value = json!({"a": 1, "b": [{"a": 2}], "metadata": {"a": 3}});
        let renamed = mapped_body(&mapper(&[("a", "b"), ("b", "a")]), &value).unwrap();
        assert_eq!(renamed.to_string(), r#"{"b":1,"a":[{"b":2}],"metadata":{"a":3}}"#);
    }

    #[test]
    fn test_mapped_and_paged_reads_refuse_a_repeated_key() {
        let body = br#"{"a":1,"a":2}"#;
        let mapped = read::<Value>(&mapper(&[("x", "y")]), body, "doc");
        assert_matches!(mapped, Err(BridgeError::MerchantError(_)));
        let style = PaginationStyle::OffsetBased;
        let paged = read_page::<Value>(&mapper(&[]), style, (None, None), "i", body, "doc");
        assert_matches!(paged, Err(BridgeError::MerchantError(_)));
        let accepted = read_accepted(&mapper(&[("x", "y")]), body, |value: Value| Ok(value));
        assert_matches!(accepted, Err(BridgeError::AcceptedResponseUnreadable));
    }

    #[test]
    fn test_query_collision_is_refused() {
        let result = query_path(&mapper(&[("a", "b")]), "/p", &[("a", "1"), ("b", "2")]);
        assert_matches!(result, Err(BridgeError::FieldMappingError(_)));
    }

    #[test]
    fn test_page_params_send_a_page_or_a_size_given_alone() {
        let style = PaginationStyle::PageBased;
        assert_eq!(page_params(style, Some(2), None).unwrap(), [("page", "2".to_owned())]);
        assert_eq!(page_params(style, None, Some(5)).unwrap(), [("per_page", "5".to_owned())]);
    }

    #[test]
    fn test_page_params_refuse_an_overflowing_offset() {
        let result = page_params(PaginationStyle::OffsetBased, Some(u32::MAX), Some(2));
        assert_matches!(result, Err(BridgeError::InvalidInput(_)));
    }
}
