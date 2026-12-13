//! Request parsing and tool calls shared by the merchant routing acceptance tests.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::common::{Merchant, Request};

/// Method, path without query, and query pairs of a recorded request.
pub fn target(request: &Request) -> (String, String, BTreeMap<String, String>) {
    let line = request.raw.lines().next().expect("request line");
    let mut parts = line.split(' ');
    let method = parts.next().expect("method").to_owned();
    let url = url::Url::parse("http://merchant")
        .expect("base")
        .join(parts.next().expect("target"))
        .expect("target URL");
    let query = url.query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
    (method, url.path().to_owned(), query)
}

/// Raw body of a recorded request.
pub fn body(request: &Request) -> &str {
    request.raw.split_once("\r\n\r\n").expect("head").1
}

pub fn json_body(request: &Request) -> Value {
    serde_json::from_str(body(request)).expect("JSON body")
}

pub fn pairs(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs.iter().map(|&(k, v)| (k.to_owned(), v.to_owned())).collect()
}

/// A merchant that answers every request with an empty object.
pub fn silent() -> Merchant {
    Merchant::replying(200, "{}")
}
