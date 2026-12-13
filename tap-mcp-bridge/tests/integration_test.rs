//! Integration tests for TAP-MCP bridge.
//!
//! Tests end-to-end flow from signature generation to HTTP request.

use std::{
    assert_matches,
    io::{Read, Write},
    net::TcpListener,
    process::Command,
};

use ed25519_dalek::SigningKey;
use tap_mcp_bridge::{
    error::BridgeError,
    mcp::{
        BrowseParams, CheckoutParams, browse_merchant,
        cart::{AddToCartParams, add_to_cart, get_cart},
        checkout_with_tap,
        context::ConsumerContext,
        ids::ProductId,
        products::{get_product, get_products},
    },
    merchant::{AuthConfig, DefaultMerchant, MerchantConfig},
    tap::{InteractionType, RequestTarget, TapSigner},
};

fn target(url: &str) -> RequestTarget {
    RequestTarget::try_from(&url::Url::parse(url).expect("url")).expect("target")
}

#[test]
fn test_signature_generation_end_to_end() {
    let signing_key = SigningKey::from_bytes(&[1u8; 32]);
    let signer = TapSigner::new(signing_key, "test-agent", "https://agent.example.com");

    let signature = signer
        .sign_request(
            "POST",
            &target("https://merchant.com/checkout"),
            b"test body",
            InteractionType::Checkout,
        )
        .expect("signature generation should succeed");

    assert!(
        signature.signature.starts_with("sig1=:"),
        "signature should have correct format"
    );
    assert!(
        signature.signature_input.contains("created="),
        "signature input should contain timestamp"
    );
    assert!(
        signature.signature_input.contains("ed25519"),
        "signature should use ed25519 algorithm"
    );
    assert_eq!(
        signature.agent_directory.as_ref(),
        "https://agent.example.com",
        "agent directory should be preserved"
    );
}

#[tokio::test]
async fn test_checkout_with_invalid_url() {
    let signing_key = SigningKey::from_bytes(&[1u8; 32]);
    let signer = TapSigner::new(signing_key, "test-agent", "https://agent.example.com");

    let params = CheckoutParams {
        merchant_url: "http://insecure.com".into(),
        consumer_id: "user-123".into(),
        intent: "payment".into(),
        context: ConsumerContext {
            country_code: "US".into(),
            zip: "94103".into(),
            ip_address: "192.168.1.100".into(),
            user_agent: "Mozilla/5.0".into(),
            platform: "Linux".into(),
        },
    };

    let result = checkout_with_tap(&signer, &DefaultMerchant::new(), params).await;

    assert!(result.is_err(), "checkout with HTTP URL should fail");
}

#[tokio::test]
async fn test_checkout_params_validation() {
    let signing_key = SigningKey::from_bytes(&[1u8; 32]);
    let signer = TapSigner::new(signing_key, "test-agent", "https://agent.example.com");

    let params = CheckoutParams {
        merchant_url: "not a url".into(),
        consumer_id: "user-123".into(),
        intent: "payment".into(),
        context: ConsumerContext {
            country_code: "US".into(),
            zip: "94103".into(),
            ip_address: "192.168.1.100".into(),
            user_agent: "Mozilla/5.0".into(),
            platform: "Linux".into(),
        },
    };

    let result = checkout_with_tap(&signer, &DefaultMerchant::new(), params).await;

    assert!(result.is_err(), "checkout with invalid URL should fail");
}

/// Marks a child process spawned by [`in_loopback_child`].
const LOOPBACK_CHILD: &str = "TAP_INTEGRATION_LOOPBACK_CHILD";
/// Bearer token of the authenticated merchant in the child process.
const SECRET: &str = "tok-integration-9f8e7d";

/// Returns `true` inside the child; in the parent, runs `test` in a child and checks that it
/// passed.
///
/// Loopback needs `TAP_ALLOW_LOOPBACK`, and setting a variable in-process is `unsafe`.
fn in_loopback_child(test: &str) -> bool {
    if std::env::var_os(LOOPBACK_CHILD).is_some() {
        return true;
    }
    let output = Command::new(std::env::current_exe().expect("test binary"))
        .args([test, "--exact", "--nocapture"])
        .env(LOOPBACK_CHILD, "1")
        .env("TAP_ALLOW_LOOPBACK", "1")
        .env("MERCHANT_INTEGRATION_SECRET", SECRET)
        .env("NO_PROXY", "127.0.0.1")
        .output()
        .expect("run child test");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success() && stdout.contains("1 passed"), "{stdout}");
    false
}

/// Serves every connection a `200` that declares `declared` body bytes and sends `body`.
fn merchant_answering(declared: usize, body: String) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("address"));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.expect("accept");
            let mut request = Vec::new();
            let mut chunk = [0u8; 1024];
            while !request.ends_with(b"}") {
                let read = stream.read(&mut chunk).expect("request");
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&chunk[..read]);
            }
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {declared}\r\nConnection: close\r\n\r\n{body}"
            );
            stream.write_all(response.as_bytes()).expect("response");
        }
    });
    url
}

/// A checkout the merchant accepted must not be reported as failed, or the caller repeats it.
#[test]
fn test_checkout_and_browse_ignore_unusable_success_bodies() {
    if !in_loopback_child("test_checkout_and_browse_ignore_unusable_success_bodies") {
        return;
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let signer = TapSigner::new(
        SigningKey::from_bytes(&[1u8; 32]),
        "test-agent",
        "https://agent.example.com",
    );
    let context = || ConsumerContext {
        country_code: "US".into(),
        zip: "94103".into(),
        ip_address: "192.168.1.100".into(),
        user_agent: "Mozilla/5.0".into(),
        platform: "Linux".into(),
    };

    // Truncated, then over the 4 MiB response limit.
    for declared in [100, 5 * 1024 * 1024] {
        let url = merchant_answering(declared, "short".into());
        let checkout = CheckoutParams {
            merchant_url: url.clone(),
            consumer_id: "user-123".into(),
            intent: "payment".into(),
            context: context(),
        };
        let browse =
            BrowseParams { merchant_url: url, consumer_id: "user-123".into(), context: context() };

        runtime
            .block_on(checkout_with_tap(&signer, &DefaultMerchant::new(), checkout))
            .expect("accepted checkout");
        runtime
            .block_on(browse_merchant(&signer, &DefaultMerchant::new(), browse))
            .expect("accepted browse");
    }

    let cart = |currency: &str| {
        format!(
            r#"{{"cart_id":"c1","items":[],"subtotal":"1","tax":"0","total":"1","currency":"{currency}"}}"#
        )
    };
    // Unsupported currency, empty currency, then a truncated body.
    for (body, missing) in [(cart("USDC"), 0), (cart(""), 0), (cart("USD"), 100)] {
        let params = AddToCartParams {
            merchant_url: merchant_answering(body.len() + missing, body),
            consumer_id: "user-123".into(),
            cart_id: None,
            product_id: ProductId::new("p1").unwrap(),
            variant_id: None,
            quantity: 1,
        };
        let error = runtime
            .block_on(add_to_cart(&signer, &DefaultMerchant::new(), params))
            .expect_err("unreadable");
        assert_matches!(error, BridgeError::AcceptedResponseUnreadable, "{error:?}");
        assert!(error.to_string().contains("do not retry"), "{error}");
        assert!(!error.to_string().contains("USDC"), "{error}");
    }
}

/// A parser error quotes the offending value, which may be a credential the merchant echoed.
#[test]
fn test_parse_errors_do_not_quote_an_echoed_credential() {
    if !in_loopback_child("test_parse_errors_do_not_quote_an_echoed_credential") {
        return;
    }

    let echo = format!(r#""Bearer {SECRET}""#);
    let url = merchant_answering(echo.len(), echo);
    let merchant = DefaultMerchant::with_config(MerchantConfig {
        name: "M".into(),
        base_url: url.clone(),
        auth: Some(AuthConfig::Bearer { env_var: "MERCHANT_INTEGRATION_SECRET".into() }),
        ..MerchantConfig::default()
    })
    .expect("loopback merchant config");
    let signer = TapSigner::new(
        SigningKey::from_bytes(&[1u8; 32]),
        "test-agent",
        "https://agent.example.com",
    );
    let params = |extra: serde_json::Value| {
        let mut params = serde_json::json!({
            "merchant_url": url, "consumer_id": "user-123", "country_code": "US", "zip": "94103",
            "ip_address": "192.168.1.100", "user_agent": "Mozilla/5.0", "platform": "Linux",
        });
        params
            .as_object_mut()
            .expect("object")
            .extend(extra.as_object().expect("object").clone());
        params
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");

    let errors = runtime.block_on(async {
        let list = serde_json::from_value(params(serde_json::json!({}))).expect("params");
        let single = serde_json::from_value(params(serde_json::json!({"product_id": "p1"})))
            .expect("params");
        let cart =
            serde_json::from_value(params(serde_json::json!({"cart_id": "c1"}))).expect("params");
        [
            get_products(&signer, &merchant, list).await.expect_err("list"),
            get_product(&signer, &merchant, single).await.expect_err("single"),
            get_cart(&signer, &DefaultMerchant::new(), cart).await.expect_err("cart"),
        ]
    });

    for error in errors {
        assert_matches!(error, BridgeError::MerchantError(_), "{error:?}");
        assert!(!format!("{error} {error:?}").contains(SECRET), "{error:?}");
    }
}
