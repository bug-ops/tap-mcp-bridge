//! Integration tests for TAP-MCP bridge.
//!
//! Tests end-to-end flow from signature generation to HTTP request.

use std::{
    io::{Read, Write},
    net::TcpListener,
    process::Command,
};

use ed25519_dalek::SigningKey;
use tap_mcp_bridge::{
    error::BridgeError,
    mcp::{
        BrowseParams, CheckoutParams, browse_merchant,
        cart::{AddToCartParams, add_to_cart},
        checkout_with_tap,
        context::ConsumerContext,
    },
    tap::{InteractionType, TapSigner},
};

#[test]
fn test_signature_generation_end_to_end() {
    let signing_key = SigningKey::from_bytes(&[1u8; 32]);
    let signer = TapSigner::new(signing_key, "test-agent", "https://agent.example.com");

    let signature = signer
        .sign_request("POST", "merchant.com", "/checkout", b"test body", InteractionType::Checkout)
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

    let result = checkout_with_tap(&signer, params).await;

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

    let result = checkout_with_tap(&signer, params).await;

    assert!(result.is_err(), "checkout with invalid URL should fail");
}

/// Marks the child process of [`test_checkout_and_browse_ignore_unusable_success_bodies`].
const LOOPBACK_CHILD: &str = "TAP_INTEGRATION_LOOPBACK_CHILD";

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
    // Loopback needs `TAP_ALLOW_LOOPBACK`, and setting it in-process is `unsafe`.
    if std::env::var_os(LOOPBACK_CHILD).is_none() {
        let output = Command::new(std::env::current_exe().expect("test binary"))
            .args([
                "test_checkout_and_browse_ignore_unusable_success_bodies",
                "--exact",
                "--nocapture",
            ])
            .env(LOOPBACK_CHILD, "1")
            .env("TAP_ALLOW_LOOPBACK", "1")
            .env("NO_PROXY", "127.0.0.1")
            .output()
            .expect("run child test");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success() && stdout.contains("1 passed"), "{stdout}");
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
            .block_on(checkout_with_tap(&signer, checkout))
            .expect("accepted checkout");
        runtime.block_on(browse_merchant(&signer, browse)).expect("accepted browse");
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
            product_id: "p1".into(),
            variant_id: None,
            quantity: 1,
        };
        let error = runtime.block_on(add_to_cart(&signer, params)).expect_err("unreadable");
        assert!(matches!(error, BridgeError::AcceptedResponseUnreadable), "{error:?}");
        assert!(error.to_string().contains("do not retry"), "{error}");
        assert!(!error.to_string().contains("USDC"), "{error}");
    }
}
