//! Payment data passed as tool arguments must never reach the server's logs.

mod common;

use std::{
    io::{BufRead, BufReader, Read, Write},
    process::Stdio,
};

use common::server_command;
use serde_json::{Value, json};

const PUBLIC_KEY_PEM: &str = "-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAu1SU1LfVLPHCozMxH2Mo
4lgOEePzNm0tRgeLezV6ffAt0gunVTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u
+qKhbwKfBstIs+bMY2Zkp18gnTxKLxoS2tFczGkPLPgizskuemMghRniWaoLcyeh
kd3qqGElvW/VDL5AaWTg0nLVkjRo9z+40RQzuVaE8AkAFmxZzow3x+VJYKdjykkJ
0iT9wCS0DRTXu269V264Vf/3jvredZiKRkgwlL9xNAwxXFg0x/XFw005UWVRIkdg
cKWTjpBP2dPwVZ4WWC+9aGVd+Gyn1o0CLelf4rEjGoXbAAEgAqeGUxrcIlbjXfbc
mwIDAQAB
-----END PUBLIC KEY-----";

/// Quoted as `Debug` and JSON print them, so that short values cannot match ids or timestamps.
const SECRETS: [&str; 5] = [
    "4111111111111111",
    "\"7391\"",
    "99887766554433",
    "\"021000021\"",
    "wallet-token-sentinel",
];

#[test]
fn test_trace_logging_leaves_no_payment_data_in_stderr() {
    let mut child = server_command()
        .env("LOG_FORMAT", "pretty")
        .env("RUST_LOG", "trace,rmcp=trace,rmcp::service=trace")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn server");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut stdout = BufReader::new(child.stdout.take().expect("stdout")).lines();
    let mut stderr = child.stderr.take().expect("stderr");
    let logs = std::thread::spawn(move || {
        let mut logs = String::new();
        stderr.read_to_string(&mut logs).expect("stderr");
        logs
    });

    let mut request = |id: u32, method: &str, params: Value| {
        let message = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        writeln!(stdin, "{message}").expect("write");
        loop {
            let line = stdout.next().expect("response").expect("stdout");
            if serde_json::from_str::<Value>(&line).is_ok_and(|reply| reply["id"] == id) {
                break;
            }
        }
        if method == "initialize" {
            let initialized = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
            // A call without `id` is a notification, which rmcp logs whole.
            let unanswered = json!({"jsonrpc": "2.0", "method": "tools/call", "params": {
                "name": "process_payment",
                "arguments": {"payment_method": {"type": "card",
                    "card_number": "4111111111111111", "cvv": "7391"}}}});
            writeln!(stdin, "{initialized}\n{unanswered}").expect("write");
        }
    };

    request(
        1,
        "initialize",
        json!({"protocolVersion": "2025-06-18", "capabilities": {},
               "clientInfo": {"name": "redaction", "version": "0"}}),
    );
    let methods = [
        json!({"type": "card", "card_number": "4111111111111111", "expiry_month": "12",
               "expiry_year": "27", "cvv": "7391", "cardholder_name": "J"}),
        json!({"type": "bank_account", "account_number": "99887766554433",
               "routing_number": "021000021", "account_type": "checking",
               "account_holder_name": "J"}),
        json!({"type": "digital_wallet", "wallet_type": "apple_pay",
               "wallet_token": "wallet-token-sentinel", "account_holder_name": "J"}),
        // Rejected while the arguments are parsed; the last three quote a value in the error.
        json!({"type": "card", "card_number": "4111111111111111", "cvv": "7391"}),
        json!({"type": "card", "card_number": 4_111_111_111_111_111_u64, "expiry_month": "12",
               "expiry_year": "27", "cvv": "7391", "cardholder_name": "J"}),
        json!("wallet-token-sentinel"),
        json!({"type": "99887766554433"}),
    ];
    for (id, payment_method) in (2..).zip(methods) {
        let arguments = json!({"merchant_url": "https://merchant.invalid", "consumer_id": "user-1",
                               "order_id": "o1", "payment_method": payment_method,
                               "merchant_public_key_pem": PUBLIC_KEY_PEM});
        request(id, "tools/call", json!({"name": "process_payment", "arguments": arguments}));
    }

    drop(stdin);
    child.wait().expect("server exit");
    let logs = logs.join().expect("stderr reader");

    assert!(logs.contains("process_payment"), "the calls were not logged: {logs}");
    for secret in SECRETS {
        assert!(!logs.contains(secret), "{secret} was logged: {logs}");
    }
}

#[test]
fn test_server_tool_spans_redact_the_consumer_id() {
    const CONSUMER: &str = "cust-1a2b3c4d5e6f";
    let mut child = server_command()
        .env("LOG_FORMAT", "pretty")
        .env("RUST_LOG", "info")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn server");
    let mut stdin = child.stdin.take().expect("stdin");
    let arguments = json!({"merchant_url": "https://merchant.invalid", "consumer_id": CONSUMER,
        "intent": "buy", "country_code": "US", "zip": "94025", "ip_address": "192.0.2.7",
        "user_agent": "a/1", "platform": "macOS"});
    let mut messages = vec![
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params":
            {"protocolVersion": "2025-06-18", "capabilities": {},
             "clientInfo": {"name": "spans", "version": "0"}}}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
    ];
    let tools = ["checkout_with_tap", "browse_merchant", "get_products"];
    messages.extend((2..).zip(tools).map(|(id, name)| {
        json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
               "params": {"name": name, "arguments": arguments}})
    }));
    for message in &messages {
        writeln!(stdin, "{message}").expect("write");
    }

    // One reply per request; the notification gets none.
    let stdout = BufReader::new(child.stdout.take().expect("stdout"));
    let replies = stdout.lines().take(tools.len() + 1).count();
    assert_eq!(replies, tools.len() + 1);

    drop(stdin);
    let output = child.wait_with_output().expect("server exit");
    let logs = String::from_utf8_lossy(&output.stderr);
    for tool in tools {
        assert!(logs.contains(tool), "{tool} was not logged: {logs}");
    }
    assert!(!logs.contains(CONSUMER), "{logs}");
}
