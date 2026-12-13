//! Payment data passed as tool arguments must never reach the server's logs.

use std::{
    io::{BufRead, BufReader, Read, Write},
    process::{Command, Stdio},
};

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
    let mut child = Command::new(env!("CARGO_BIN_EXE_tap-mcp-server"))
        .env("TAP_AGENT_ID", "agent-1")
        .env("TAP_AGENT_DIRECTORY", "https://agent.example.com")
        .env(
            "TAP_SIGNING_KEY",
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        )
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
