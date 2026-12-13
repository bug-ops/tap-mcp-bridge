//! Acceptance tests for `OAuth2` merchant configs in the server (#362) and the unchanged payment
//! tool schema (#358).

mod common;

use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, Stdio},
    sync::{
        Arc, Mutex,
        mpsc::{Receiver, channel},
    },
    time::Duration,
};

use common::server_command;
use serde_json::{Value, json};

const CLIENT_SECRET: &str = "PR4_SERVER_CLIENT_SECRET";

/// `inputSchema` of `process_payment` as published before the change.
const PAYMENT_SCHEMA: &str = r##"{"$schema":"https://json-schema.org/draft/2020-12/schema","$defs":{"PaymentMethodRequest":{"description":"Payment method request (mirrors `tap_mcp_bridge::mcp::payment::PaymentMethodParams`).","oneOf":[{"description":"Credit or debit card","type":"object","properties":{"type":{"type":"string","const":"card"},"card_number":{"description":"Card number","type":"string"},"expiry_month":{"description":"Expiry month (01-12)","type":"string"},"expiry_year":{"description":"Expiry year (2-digit or 4-digit)","type":"string"},"cvv":{"description":"CVV/CVC","type":"string"},"cardholder_name":{"description":"Cardholder name","type":"string"}},"required":["type","card_number","expiry_month","expiry_year","cvv","cardholder_name"]},{"description":"Bank account (ACH)","type":"object","properties":{"type":{"type":"string","const":"bank_account"},"account_number":{"description":"Account number","type":"string"},"routing_number":{"description":"Routing number","type":"string"},"account_type":{"description":"Account type (checking or savings)","type":"string"},"account_holder_name":{"description":"Account holder name","type":"string"}},"required":["type","account_number","routing_number","account_type","account_holder_name"]},{"description":"Digital wallet","type":"object","properties":{"type":{"type":"string","const":"digital_wallet"},"wallet_type":{"description":"Wallet type (`apple_pay`, `google_pay`, etc.)","type":"string"},"wallet_token":{"description":"Encrypted wallet token","type":"string"},"account_holder_name":{"description":"Account holder name","type":"string"}},"required":["type","wallet_type","wallet_token","account_holder_name"]}]}},"required":["merchant_url","consumer_id","order_id","payment_method","merchant_public_key_pem"],"type":"object","properties":{"merchant_url":{"description":"Merchant URL","type":"string"},"consumer_id":{"description":"Consumer identifier","type":"string"},"order_id":{"description":"Order ID","type":"string"},"payment_method":{"description":"Payment method (sensitive fields are encrypted into APC)","$ref":"#/$defs/PaymentMethodRequest"},"merchant_public_key_pem":{"description":"Merchant RSA public key in PEM format (for APC encryption)","type":"string"}}}"##;

fn random_hex() -> String {
    format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple())
}

/// Removes its directory of merchant TOML files on drop.
struct Configs(PathBuf);

impl Configs {
    fn new() -> Self {
        let directory = std::env::temp_dir().join(format!("tap-pr4-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&directory).expect("config dir");
        Self(directory)
    }

    fn write(&self, name: &str, toml: &str) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, toml).expect("write config");
        path
    }
}

impl Drop for Configs {
    fn drop(&mut self) {
        drop(std::fs::remove_dir_all(&self.0));
    }
}

fn command(configs: &[&Path]) -> Command {
    let mut command = server_command();
    command
        .env("TAP_SIGNING_KEY", random_hex())
        .env("RUST_LOG", "off")
        .env("TAP_ALLOW_LOOPBACK", "1")
        .env("NO_PROXY", "127.0.0.1")
        .env("TAP_MERCHANT_CONFIGS", std::env::join_paths(configs).expect("config paths"));
    command
}

struct Server {
    child: Child,
    stdin: ChildStdin,
    lines: Receiver<String>,
    next_id: u64,
}

impl Server {
    /// `None` if the server exits instead of answering `initialize`.
    fn try_start(mut command: Command) -> Option<Self> {
        let mut child = command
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
        )?;
        server.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
        Some(server)
    }

    fn start(configs: &[&Path], secrets: &[(&str, &str)]) -> Self {
        let mut command = command(configs);
        command.envs(secrets.iter().copied());
        Self::try_start(command).expect("server starts")
    }

    fn send(&mut self, message: &Value) {
        // A server that already exited has closed the pipe.
        drop(writeln!(self.stdin, "{message}"));
    }

    fn request(&mut self, method: &str, params: &Value) -> Option<Value> {
        let id = self.post(method, params);
        loop {
            let message = self.receive()?;
            if message["id"] == id {
                return Some(message);
            }
        }
    }

    /// Sends a request without waiting for its answer and returns its id.
    fn post(&mut self, method: &str, params: &Value) -> u64 {
        self.next_id += 1;
        let id = self.next_id;
        self.send(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        id
    }

    /// Next JSON message; `None` once the server is gone or silent.
    fn receive(&mut self) -> Option<Value> {
        loop {
            let line = self.lines.recv_timeout(Duration::from_secs(20)).ok()?;
            if let Ok(message) = serde_json::from_str(&line) {
                return Some(message);
            }
        }
    }

    fn call(&mut self, tool: &str, merchant_url: &str) -> String {
        let arguments = json!({
            "merchant_url": merchant_url, "consumer_id": "user-1", "country_code": "US",
            "zip": "94025", "ip_address": "192.0.2.7", "user_agent": "agent/1.0",
            "platform": "macOS", "cart_id": "c1",
        });
        self.request("tools/call", &json!({"name": tool, "arguments": arguments}))
            .expect("tool response")
            .to_string()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        drop(self.child.kill());
        drop(self.child.wait());
    }
}

/// Loopback merchant recording the `Authorization` header of every request.
struct Merchant {
    url: String,
    authorizations: Arc<Mutex<Vec<Option<String>>>>,
}

impl Merchant {
    fn replying(body: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("address"));
        let authorizations = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&authorizations);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.expect("accept");
                let mut reader = BufReader::new(&stream);
                let mut authorization = None;
                let mut length = 0;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).expect("request head");
                    let line = line.trim_end();
                    if line.is_empty() {
                        break;
                    }
                    let Some((name, value)) = line.split_once(": ") else {
                        continue;
                    };
                    if name.eq_ignore_ascii_case("authorization") {
                        authorization = Some(value.to_owned());
                    }
                    if name.eq_ignore_ascii_case("content-length") {
                        length = value.parse().expect("length");
                    }
                }
                reader.read_exact(&mut vec![0; length]).expect("body");
                log.lock().expect("log").push(authorization);
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .expect("respond");
            }
        });
        Self { url, authorizations }
    }

    fn authorizations(&self) -> Vec<Option<String>> {
        self.authorizations.lock().expect("log").clone()
    }
}

// #362

#[test]
fn test_server_fetches_one_oauth2_token_for_all_tool_calls() {
    let token = random_hex();
    let body: &'static str =
        format!(r#"{{"access_token": "{token}", "token_type": "Bearer", "expires_in": 3600}}"#)
            .leak();
    let tokens = Merchant::replying(body);
    let merchant = Merchant::replying("{}");
    let configs = Configs::new();
    let path = configs.write(
        "oauth2.toml",
        &format!(
            "name = \"M\"\nbase_url = \"{}\"\n[auth]\ntype = \
             \"oauth2_client_credentials\"\ntoken_url = \"{}/token\"\nclient_id = \
             \"agent\"\nclient_secret_env = \"{CLIENT_SECRET}\"\n",
            merchant.url, tokens.url
        ),
    );
    let secret = random_hex();
    let mut server = Server::start(&[&path], &[(CLIENT_SECRET, &secret)]);
    for tool in ["get_cart", "browse_merchant", "get_products"] {
        let response = server.call(tool, &merchant.url);
        assert!(
            !response.contains(&token) && !response.contains(&secret),
            "{tool} exposes a credential"
        );
    }
    assert_eq!(tokens.authorizations().len(), 1, "one token request");
    assert_eq!(merchant.authorizations(), vec![Some(format!("Bearer {token}")); 3]);
}

// #358: characterization, passes before the change.

#[test]
fn test_payment_tool_schema_is_unchanged() {
    let mut server = Server::start(&[], &[]);
    let response = server.request("tools/list", &json!({})).expect("tools/list");
    let tools = response["result"]["tools"].as_array().expect("tools");
    let payment = tools
        .iter()
        .find(|tool| tool["name"] == "process_payment")
        .expect("process_payment");
    let expected: Value = serde_json::from_str(PAYMENT_SCHEMA).expect("schema");
    assert_eq!(payment["inputSchema"], expected);
}
