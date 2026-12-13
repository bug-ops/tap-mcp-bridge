//! Request spans and retry warnings carry no consumer id and no query (#378).
//!
//! A test binary of its own: tracing caches callsite interest for the whole process.

#[expect(
    dead_code,
    reason = "each test binary uses a part of the shared helpers"
)]
mod common;

use std::sync::{Arc, Mutex};

use common::{Action, Merchant, in_child, params, signer};
use serde_json::json;
use tap_mcp_bridge::{
    DefaultMerchant,
    mcp::cart,
    tap::InteractionType,
    transport::{HttpTransport, RequestContext, Transport},
};
use tracing_subscriber::fmt::format::FmtSpan;

const CONSUMER: &str = "cust-9f8e7d6c5b4a";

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

fn captured(run: impl Future<Output = ()>) -> String {
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .with_span_events(FmtSpan::NEW)
        .with_writer(move || writer.clone())
        .finish();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    tracing::subscriber::with_default(subscriber, || runtime.block_on(run));
    String::from_utf8(log.0.lock().expect("lock").clone()).expect("UTF-8 log")
}

#[test]
fn test_tool_and_request_spans_and_retry_warnings_omit_consumer_and_query() {
    if !in_child() {
        return;
    }
    let server = Merchant::start(|_| Action::Drop);
    let output = captured(async {
        let mut read = params::<cart::GetCartParams>(&server.url, &json!({"cart_id": "c1"}));
        read.consumer_id = CONSUMER.to_owned();
        drop(cart::get_cart(&signer(), &DefaultMerchant::new(), read).await);
        let mut add = params::<cart::AddToCartParams>(
            &server.url,
            &json!({"product_id": "p1", "quantity": 1}),
        );
        add.consumer_id = CONSUMER.to_owned();
        drop(cart::add_to_cart(&signer(), &DefaultMerchant::new(), add).await);
    });
    assert!(output.contains("execute_tap_request{"), "{output}");
    assert!(output.contains("retrying"), "{output}");
    assert!(!output.contains(CONSUMER), "{output}");
    assert!(!output.contains("consumer_id=cust"), "{output}");
    assert!(!output.contains("?cart_id"), "{output}");
}

#[test]
fn test_transport_span_records_the_method_and_no_query() {
    let output = captured(async {
        let context = RequestContext {
            base_url: "https://merchant.invalid",
            path: "/cart?consumer_id=s3cr3t",
            headers: Vec::new(),
            content_type: None,
            interaction_type: InteractionType::Browse,
        };
        let transport = HttpTransport::new().expect("transport");
        drop(transport.get(&signer(), context).await);
    });
    let span = output
        .lines()
        .find(|line| line.contains("execute_request{"))
        .expect("transport span");
    assert!(span.contains("GET"), "{span}");
    assert!(!output.contains("s3cr3t"), "{output}");
}
