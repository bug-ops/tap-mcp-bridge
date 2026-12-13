//! Acceptance tests for #376, #377, #367, #380, #384 and #390.

#[expect(
    dead_code,
    reason = "each test binary uses a part of the shared helpers"
)]
mod common;

use std::{
    assert_matches,
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use aws_lc_rs::{
    encoding::{AsDer, Pkcs8V1Der},
    rsa::{KeyPair, KeySize},
};
use common::{Merchant, block_on, in_child, params, signer};
use serde_json::json;
use tap_mcp_bridge::{
    BridgeError, DefaultMerchant,
    mcp::{cart, orders},
    reliability::is_retryable,
    security::{RateLimitConfig, RateLimiter},
    tap::{AgentSigningKey, InteractionType},
    transport::{HttpTransport, RequestContext, Transport, WriteMethod},
};

async fn update_item(url: &str) -> tap_mcp_bridge::Result<()> {
    let item = json!({"cart_id": "c1", "item_id": "i1", "quantity": 2});
    cart::update_cart_item(&signer(), &DefaultMerchant::new(), params(url, &item))
        .await
        .map(drop)
}

async fn get_cart(url: &str) -> tap_mcp_bridge::Result<()> {
    let cart = json!({"cart_id": "c1"});
    cart::get_cart(&signer(), &DefaultMerchant::new(), params(url, &cart))
        .await
        .map(drop)
}

// #376

#[test]
fn test_write_answered_with_redirect_status_has_unknown_outcome() {
    if !in_child() {
        return;
    }
    for status in [301, 302, 303, 307, 308] {
        let server = Merchant::replying(status, "moved");
        let error = block_on(update_item(&server.url)).expect_err("3xx");
        assert_matches!(
            &error,
            BridgeError::OutcomeUnknown { method: WriteMethod::Put, source }
                if matches!(**source, BridgeError::MerchantStatus { .. }),
            "{status}: {error:?}"
        );
        assert!(!is_retryable(&error));
        assert_eq!(server.requests().len(), 1);
    }
}

// #377

/// Answers every connection with a body shorter than declared and closes it.
fn truncating_merchant() -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("address"));
    let count = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&count);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.expect("accept");
            seen.fetch_add(1, Ordering::SeqCst);
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut line = String::new();
            // The ACRO body of the request is left unread; only the head matters.
            while reader.read_line(&mut line).expect("head") > 0 && !line.ends_with("\r\n\r\n") {}
            drop(stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort"));
        }
    });
    (url, count)
}

#[test]
fn test_read_with_truncated_body_is_retried_and_opens_the_circuit() {
    if !in_child() {
        return;
    }
    let (url, count) = truncating_merchant();
    block_on(async {
        let error = get_cart(&url).await.expect_err("truncated");
        assert!(is_retryable(&error), "{error:?}");
        assert!(count.load(Ordering::SeqCst) > 1, "not retried");
        for _ in 0..4 {
            drop(get_cart(&url).await);
        }
        let error = get_cart(&url).await.expect_err("open circuit");
        assert_matches!(error, BridgeError::CircuitOpen, "{error:?}");
    });
}

// #367

#[test]
fn test_error_excerpt_masks_echoed_request_body_values() {
    if !in_child() {
        return;
    }
    let server = Merchant::replying(
        422,
        "cannot ship to Evelyn Quillfeather, 742 Evergreen Terrace, Springfield, US",
    );
    let order = json!({
        "cart_id": "c1",
        "shipping_address": {
            "name": "Evelyn Quillfeather", "street": "742 Evergreen Terrace",
            "city": "Springfield", "state": "OR", "postal_code": "97403", "country": "US",
        },
    });
    let error = block_on(orders::create_order(
        &signer(),
        &DefaultMerchant::new(),
        params(&server.url, &order),
    ))
    .expect_err("422");
    let text = format!("{error} {error:?}");
    for personal in ["Evelyn Quillfeather", "742 Evergreen Terrace", "Springfield"] {
        assert!(!text.contains(personal), "{personal}: {text}");
    }
    assert!(text.contains("cannot ship to") && text.contains("US"), "{text}");
}

// #380

fn transport_get(path: &str) -> BridgeError {
    let signer = signer();
    let context = RequestContext {
        base_url: "https://merchant.invalid",
        path,
        headers: Vec::new(),
        content_type: None,
        interaction_type: InteractionType::Browse,
    };
    block_on(async {
        HttpTransport::new()
            .expect("transport")
            .get(&signer, context)
            .await
            .expect_err("unresolvable host")
    })
}

#[test]
fn test_transport_accepts_query_values_that_look_like_traversal() {
    for path in ["/products?search=..", "/redirect?to=https://example.com", "?x=1", "/cart/"] {
        let error = transport_get(path);
        assert_matches!(error, BridgeError::HttpError(_), "{path}: {error:?}");
    }
}

#[test]
fn test_transport_refuses_bad_paths_as_invalid_input() {
    for path in ["cart", "/a//b", "/../admin"] {
        let error = transport_get(path);
        assert_matches!(error, BridgeError::InvalidInput(_), "{path}: {error:?}");
    }
}

// #384

#[test]
fn test_rsa_key_with_trailing_or_missing_bytes_is_refused() {
    let key = KeyPair::generate(KeySize::Rsa2048).expect("RSA key");
    let der = AsDer::<Pkcs8V1Der>::as_der(&key).expect("DER");
    let der = der.as_ref();
    AgentSigningKey::rsa_pss_from_pkcs8_der(der).expect("exact input");
    let trailing = [der, &[0, 0]].concat();
    let doubled = [der, der].concat();
    let short = der.split_last().expect("bytes").1;
    for bad in [&trailing, &doubled, short] {
        let result = AgentSigningKey::rsa_pss_from_pkcs8_der(bad);
        assert_matches!(result, Err(BridgeError::CryptoError(_)), "{} bytes", bad.len());
    }
}

// #390

#[tokio::test(start_paused = true)]
async fn test_frequent_callers_receive_the_configured_rate() {
    let limiter = RateLimiter::new(RateLimitConfig { requests_per_second: 10, burst_size: 1 });
    let mut admitted = 0;
    for _ in 0..20_000 {
        admitted += u32::from(limiter.acquire().await.is_ok());
        tokio::time::advance(Duration::from_micros(150)).await;
    }
    // Three simulated seconds: the burst token plus thirty refilled ones, less the last.
    assert!((30..=31).contains(&admitted), "admitted {admitted}");
}
