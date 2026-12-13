//! Acceptance tests for the MCP tool surface over stdio (issues #239, #250, #256).

use std::{
    io::{BufRead, BufReader, Write},
    process::{Child, ChildStdin, Command, Stdio},
    sync::mpsc::{Receiver, channel},
    time::Duration,
};

use serde_json::{Value, json};

const CONTEXT: [&str; 5] = ["country_code", "zip", "ip_address", "user_agent", "platform"];

struct Server {
    child: Child,
    stdin: ChildStdin,
    lines: Receiver<String>,
    next_id: u64,
}

impl Server {
    fn start() -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_tap-mcp-server"))
            .env("TAP_AGENT_ID", "agent-1")
            .env("TAP_AGENT_DIRECTORY", "https://agent.example.com")
            .env(
                "TAP_SIGNING_KEY",
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            )
            .env("RUST_LOG", "off")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn server");
        let stdin = child.stdin.take().expect("stdin");
        let stdout = BufReader::new(child.stdout.take().expect("stdout"));
        let (sender, lines) = channel();
        std::thread::spawn(move || {
            for line in stdout.lines().map_while(Result::ok) {
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        let mut server = Self { child, stdin, lines, next_id: 0 };
        server.request(
            "initialize",
            &json!({"protocolVersion": "2025-06-18", "capabilities": {},
                   "clientInfo": {"name": "acceptance", "version": "0"}}),
        );
        server.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
        server
    }

    fn send(&mut self, message: &Value) {
        writeln!(self.stdin, "{message}").expect("write");
    }

    fn request(&mut self, method: &str, params: &Value) -> Value {
        self.next_id += 1;
        let id = self.next_id;
        self.send(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        loop {
            let line = self.lines.recv_timeout(Duration::from_secs(20)).expect("response");
            let Ok(message) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            if message["id"] == id {
                return message;
            }
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        drop(self.child.kill());
        drop(self.child.wait());
    }
}

fn payment_arguments(context: bool) -> Value {
    let mut arguments = json!({
        "merchant_url": "https://merchant.example.invalid", "consumer_id": "user-1",
        "order_id": "o1", "merchant_public_key_pem": "not a key",
        "payment_method": {"type": "card", "card_number": "4111111111111111",
                           "expiry_month": "12", "expiry_year": "27", "cvv": "123",
                           "cardholder_name": "J"}
    });
    if context {
        for key in CONTEXT {
            arguments[key] = "x".into();
        }
    }
    arguments
}

fn call_payment(server: &mut Server, context: bool) -> String {
    server
        .request(
            "tools/call",
            &json!({"name": "process_payment", "arguments": payment_arguments(context)}),
        )
        .to_string()
}

#[test]
fn test_process_payment_tool_is_rate_limited_per_consumer() {
    let mut server = Server::start();
    for attempt in 0..3 {
        let response = call_payment(&mut server, true);
        assert!(!response.contains("Rate limit"), "{attempt}: {response}");
    }
    let response = call_payment(&mut server, true);
    assert!(response.contains("Rate limit"), "{response}");
}

#[test]
fn test_process_payment_tool_accepts_arguments_without_consumer_context() {
    let response = call_payment(&mut Server::start(), false);
    assert!(response.contains("process_payment failed"), "{response}");
}

#[test]
fn test_tool_schemas_expose_consumer_context_only_where_it_is_sent() {
    let response = Server::start().request("tools/list", &json!({}));
    let tools = response["result"]["tools"].as_array().expect("tools");
    let schema = |name: &str| {
        let tool = tools.iter().find(|tool| tool["name"] == name).expect(name);
        tool["inputSchema"].clone()
    };
    let has = |schema: &Value, key: &str| {
        let required = schema["required"].as_array().expect("required");
        (schema["properties"].get(key).is_some(), required.iter().any(|r| r == key))
    };
    for name in ["add_to_cart", "update_cart_item", "create_order", "process_payment"] {
        for key in CONTEXT {
            assert_eq!(has(&schema(name), key), (false, false), "{name}: {key}");
        }
    }
    for name in [
        "checkout_with_tap",
        "browse_merchant",
        "get_products",
        "get_product",
        "get_cart",
        "remove_from_cart",
        "get_order",
    ] {
        for key in CONTEXT {
            assert_eq!(has(&schema(name), key), (true, true), "{name}: {key}");
        }
    }
}
