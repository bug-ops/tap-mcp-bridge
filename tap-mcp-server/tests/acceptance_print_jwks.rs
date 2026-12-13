//! Acceptance tests for `--print-jwks` (#385) and the redaction in server spans (#378).

mod common;

use std::{
    io::{BufRead, BufReader, Read, Write},
    process::{Output, Stdio},
};

use common::server_command;
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};

const SEED_HEX: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";

fn run(args: &[&str]) -> Output {
    server_command().args(args).stdin(Stdio::null()).output().expect("run server")
}

#[test]
fn test_print_jwks_writes_the_public_key_set_and_exits() {
    let output = run(&["--print-jwks"]);
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).expect("UTF-8");
    assert_eq!(stdout.lines().count(), 1, "{stdout}");
    let jwks: Value = serde_json::from_str(&stdout).expect("JWKS JSON");
    let keys = jwks["keys"].as_array().expect("keys");
    assert_eq!(keys.len(), 1);
    let seed: [u8; 32] = hex::decode(SEED_HEX).expect("hex").try_into().expect("32 bytes");
    let public = SigningKey::from_bytes(&seed).verifying_key();
    assert_eq!(keys[0]["x"], base64_url(public.as_bytes()));
    assert!(keys[0].get("d").is_none(), "private member: {stdout}");
    assert!(!stdout.contains(SEED_HEX), "{stdout}");
}

fn base64_url(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

#[test]
fn test_unknown_argument_fails_without_starting() {
    for args in [&["--print-jwk"][..], &["--print-jwks", "extra"], &["serve-me"]] {
        let output = run(args);
        assert!(!output.status.success(), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{args:?}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("argument"), "{args:?}: {stderr}");
    }
}

#[test]
fn test_tool_spans_redact_the_consumer_id() {
    const CONSUMER: &str = "cust-9f8e7d6c5b4a";
    let mut child = server_command()
        .env("LOG_FORMAT", "pretty")
        .env("RUST_LOG", "info")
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
            writeln!(stdin, "{initialized}").expect("write");
        }
    };
    request(
        1,
        "initialize",
        json!({"protocolVersion": "2025-06-18", "capabilities": {},
               "clientInfo": {"name": "spans", "version": "0"}}),
    );
    let arguments = json!({
        "merchant_url": "https://merchant.invalid", "consumer_id": CONSUMER, "cart_id": "c1",
        "country_code": "US", "zip": "94025", "ip_address": "192.0.2.7", "user_agent": "a/1",
        "platform": "macOS",
    });
    request(2, "tools/call", json!({"name": "get_cart", "arguments": arguments}));
    drop(stdin);
    child.wait().expect("server exit");
    let logs = logs.join().expect("stderr reader");
    assert!(logs.contains("get_cart"), "the call was not logged: {logs}");
    assert!(!logs.contains(CONSUMER), "{logs}");
}
