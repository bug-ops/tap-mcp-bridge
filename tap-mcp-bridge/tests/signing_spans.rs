//! The tracing spans of signing and verification must not record the query of the request.
//!
//! A test binary of its own: tracing caches callsite interest for the whole process, so tests that
//! sign without a subscriber on other threads would make the captured output flaky.

use std::sync::{Arc, Mutex};

use ed25519_dalek::SigningKey;
use tap_mcp_bridge::{
    security::{RateLimitConfig, RateLimitedSigner},
    tap::{InteractionType, RequestTarget, TapSigner, TapVerifier},
};
use tracing_subscriber::fmt::format::FmtSpan;
use url::Url;

fn target(url: &str) -> RequestTarget {
    RequestTarget::try_from(&Url::parse(url).expect("url")).expect("target")
}

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("lock").extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn test_signing_spans_record_the_method_but_not_the_query() {
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .with_span_events(FmtSpan::NEW)
        .with_writer(move || writer.clone())
        .finish();
    let key = SigningKey::from_bytes(&[7; 32]);
    let signer = TapSigner::new(key.clone(), "agent", "https://agent.example.com");
    let second = TapSigner::new(key.clone(), "agent", "https://agent.example.com");
    let limited = RateLimitedSigner::new(second, RateLimitConfig::default());
    let target = target("https://merchant.example/cart?consumer_id=s3cr3t");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("signing");

    tracing::subscriber::with_default(subscriber, || {
        let kind = InteractionType::Browse;
        let signed = signer.sign_request("GET", &target, b"", kind).expect("signing");
        TapVerifier::new(1)
            .verify_request(
                "GET",
                &target,
                b"",
                &signed.signature,
                &signed.signature_input,
                &key.verifying_key(),
            )
            .expect("signing");
        runtime.block_on(async {
            limited.sign_request("GET", &target, b"", kind).await.expect("signing");
            limited.sign_request_blocking("GET", &target, b"", kind).await.expect("signing");
        });
    });

    let output = String::from_utf8(log.0.lock().expect("lock").clone()).expect("signing");
    assert!(!output.contains("s3cr3t"), "{output}");
    for span in ["sign_request{", "verify_request{", "sign_request_blocking{"] {
        assert!(
            output
                .lines()
                .any(|line| line.contains(span) && line.contains("method=\"GET\"")),
            "{span}: {output}"
        );
    }
}
