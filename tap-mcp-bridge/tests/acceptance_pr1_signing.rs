//! Acceptance tests for the `RequestTarget`-based signing API (#349).

use std::assert_matches;

use ed25519_dalek::SigningKey;
use proptest::prelude::*;
use tap_mcp_bridge::{
    BridgeError,
    security::{RateLimitConfig, RateLimitedSigner},
    tap::{InteractionType, RequestTarget, TapSigner, TapVerifier, signer::TapSignature},
};
use url::Url;

fn key() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn signer() -> TapSigner {
    TapSigner::new(key(), "agent-1", "https://agent.example.com")
}

fn target(url: &str) -> RequestTarget {
    let url = Url::parse(url).expect("url");
    RequestTarget::try_from(&url).expect("target")
}

fn sign(url: &str) -> TapSignature {
    signer()
        .sign_request("POST", &target(url), b"body", InteractionType::Checkout)
        .expect("sign")
}

fn verify(url: &str, signature: &TapSignature) -> tap_mcp_bridge::Result<()> {
    TapVerifier::new(10).verify_request(
        "POST",
        &target(url),
        b"body",
        &signature.signature,
        &signature.signature_input,
        &key().verifying_key(),
    )
}

#[test]
fn test_request_target_components() {
    let cases = [
        ("https://Merchant.Example.com/a", "merchant.example.com", "/a", "?"),
        ("https://m.example.com:443/a?", "m.example.com", "/a", "?"),
        (
            "https://m.example.com:8443/a/b?x=1&y=%20",
            "m.example.com:8443",
            "/a/b",
            "?x=1&y=%20",
        ),
        ("http://m.example.com:80", "m.example.com", "/", "?"),
        ("https://[2001:DB8::1]:8443/a%2Fb", "[2001:db8::1]:8443", "/a%2Fb", "?"),
    ];
    for (url, authority, path, query) in cases {
        let target = target(url);
        assert_eq!(target.authority(), authority, "{url}");
        assert_eq!(target.path(), path, "{url}");
        assert_eq!(target.query(), query, "{url}");
    }
}

#[test]
fn test_request_target_without_host_is_rejected() {
    let url = Url::parse("data:text/plain,hi").expect("url");
    assert_matches!(RequestTarget::try_from(&url), Err(BridgeError::InvalidMerchantUrl(_)));
}

#[test]
fn test_signature_input_covers_query_even_when_absent() {
    let url = "https://merchant.example.com/checkout";
    let signature = sign(url);
    assert!(
        signature.signature_input.starts_with(
            "sig1=(\"@method\" \"@authority\" \"@path\" \"@query\" \"content-digest\");"
        )
    );
    verify(url, &signature).expect("round trip");
}

#[test]
fn test_verification_fails_when_port_path_or_query_changes() {
    let signed = "https://merchant.example.com:8443/api/cart?id=1";
    let signature = sign(signed);
    verify(signed, &signature).expect("round trip");
    for other in [
        "https://merchant.example.com/api/cart?id=1",
        "https://merchant.example.com:8444/api/cart?id=1",
        "https://merchant.example.com:8443/cart?id=1",
        "https://merchant.example.com:8443/api/cart?id=2",
        "https://merchant.example.com:8443/api/cart",
    ] {
        assert!(verify(other, &signature).is_err(), "{other}");
    }
}

#[test]
fn test_rate_limited_signer_signs_a_request_target() {
    let url = "https://merchant.example.com:8443/a?b=1";
    let limited = RateLimitedSigner::new(signer(), RateLimitConfig::default());
    let target = target(url);
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
    let (plain, blocking) = runtime.expect("runtime").block_on(async {
        let plain = limited.sign_request("POST", &target, b"body", InteractionType::Checkout).await;
        let blocking = limited
            .sign_request_blocking("POST", &target, b"body", InteractionType::Checkout)
            .await;
        (plain.expect("sign"), blocking.expect("sign"))
    });
    verify(url, &plain).expect("plain");
    verify(url, &blocking).expect("blocking");
}

proptest! {
    #[test]
    fn test_signature_binds_port_path_and_query(
        port in 1024u16..u16::MAX,
        path in "[a-z0-9]{1,12}",
        query in "[a-z0-9=&]{0,16}",
    ) {
        let url = format!("https://m.example.com:{port}/{path}?{query}");
        let signature = sign(&url);
        prop_assert!(verify(&url, &signature).is_ok());
        let changed = [
            format!("https://m.example.com:{}/{path}?{query}", port + 1),
            format!("https://m.example.com:{port}/{path}x?{query}"),
            format!("https://m.example.com:{port}/{path}?{query}x"),
        ];
        for other in changed {
            prop_assert!(verify(&other, &signature).is_err(), "{}", other);
        }
    }
}
