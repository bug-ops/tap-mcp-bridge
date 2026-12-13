//! Acceptance tests for merchant configs in the server (#350), the server-wide rate limit (#353)
//! and the `per_page` wire name (#356).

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

const SECRET_A: &str = "PR3_MERCHANT_SECRET_A";
const SECRET_B: &str = "PR3_MERCHANT_SECRET_B";

const PUBLIC_KEY_PEM: &str = "-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAu1SU1LfVLPHCozMxH2Mo
4lgOEePzNm0tRgeLezV6ffAt0gunVTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u
+qKhbwKfBstIs+bMY2Zkp18gnTxKLxoS2tFczGkPLPgizskuemMghRniWaoLcyeh
kd3qqGElvW/VDL5AaWTg0nLVkjRo9z+40RQzuVaE8AkAFmxZzow3x+VJYKdjykkJ
0iT9wCS0DRTXu269V264Vf/3jvredZiKRkgwlL9xNAwxXFg0x/XFw005UWVRIkdg
cKWTjpBP2dPwVZ4WWC+9aGVd+Gyn1o0CLelf4rEjGoXbAAEgAqeGUxrcIlbjXfbc
mwIDAQAB
-----END PUBLIC KEY-----";

fn random_hex() -> String {
    format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple())
}

/// Removes its directory of merchant TOML files on drop.
struct Configs(PathBuf);

impl Configs {
    fn new() -> Self {
        let directory = std::env::temp_dir().join(format!("tap-pr3-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&directory).expect("config dir");
        Self(directory)
    }

    fn write(&self, name: &str, toml: &str) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, toml).expect("write config");
        path
    }

    fn bearer(&self, name: &str, base_url: &str, env_var: &str) -> PathBuf {
        self.write(
            name,
            &format!(
                "name = \"{name}\"\nbase_url = \"{base_url}\"\n[auth]\ntype = \"bearer\"\nenv_var \
                 = \"{env_var}\"\n"
            ),
        )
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
        self.request("tools/call", &tool_call(tool, merchant_url))
            .expect("tool response")
            .to_string()
    }
}

/// `tools/call` parameters carrying the arguments of every merchant tool.
fn tool_call(tool: &str, merchant_url: &str) -> Value {
    let mut arguments = json!({
        "merchant_url": merchant_url, "consumer_id": "user-1", "country_code": "US",
        "zip": "94025", "ip_address": "192.0.2.7", "user_agent": "agent/1.0",
        "platform": "macOS", "intent": "buy", "product_id": "p1", "cart_id": "c1",
        "item_id": "i1", "order_id": "o1", "quantity": 1,
        "shipping_address": {"name": "J", "street": "1 Main", "city": "X", "state": "CA",
                             "postal_code": "94025", "country": "US"},
        "payment_method": {"type": "card", "card_number": "4111111111111111",
                           "expiry_month": "12", "expiry_year": "27", "cvv": "123",
                           "cardholder_name": "J"},
    });
    arguments["merchant_public_key_pem"] = PUBLIC_KEY_PEM.into();
    json!({"name": tool, "arguments": arguments})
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

const TOOLS: [&str; 11] = [
    "checkout_with_tap",
    "browse_merchant",
    "get_products",
    "get_product",
    "add_to_cart",
    "get_cart",
    "update_cart_item",
    "remove_from_cart",
    "create_order",
    "get_order",
    "process_payment",
];

// #350

#[test]
fn test_every_merchant_tool_uses_the_loaded_config_of_its_origin() {
    let configured = Merchant::replying("{}");
    let configs = Configs::new();
    let path = configs.bearer("a.toml", &configured.url, SECRET_A);
    let secret = random_hex();
    // Fewer calls per server than the burst of the server-wide rate limit.
    for tools in TOOLS.chunks(4) {
        let mut server = Server::start(&[&path], &[(SECRET_A, &secret)]);
        for tool in tools {
            server.call(tool, &configured.url);
        }
    }
    let sent = configured.authorizations();
    assert_eq!(sent.len(), TOOLS.len(), "one request per tool");
    for (tool, sent) in TOOLS.iter().zip(sent) {
        assert_eq!(sent, Some(format!("Bearer {secret}")), "{tool}");
    }
}

#[test]
fn test_each_origin_gets_only_its_own_credential() {
    let first = Merchant::replying("{}");
    let second = Merchant::replying("{}");
    let unknown = Merchant::replying("{}");
    let configs = Configs::new();
    let a = configs.bearer("a.toml", &first.url, SECRET_A);
    let b = configs.bearer("b.toml", &second.url, SECRET_B);
    let (secret_a, secret_b) = (random_hex(), random_hex());
    let mut server = Server::start(&[&a, &b], &[(SECRET_A, &secret_a), (SECRET_B, &secret_b)]);
    for merchant in [&first, &second, &unknown] {
        server.call("get_cart", &merchant.url);
    }
    assert_eq!(first.authorizations(), [Some(format!("Bearer {secret_a}"))]);
    assert_eq!(second.authorizations(), [Some(format!("Bearer {secret_b}"))]);
    assert_eq!(unknown.authorizations(), [None]);
}

#[test]
fn test_server_refuses_to_start_with_an_unusable_merchant_config() {
    let configs = Configs::new();
    let url = "https://api.example.com";
    let good = configs.bearer("good.toml", url, SECRET_A);
    assert!(Server::try_start(command(&[&good])).is_some(), "valid config starts");
    let cases = [
        ("no base_url", vec![
            configs.write("empty.toml", "name = \"M\"\nbase_url = \"\"\n"),
        ]),
        ("duplicate origin", vec![
            good.clone(),
            configs.bearer("dup.toml", "https://API.example.com:443/x", SECRET_B),
        ]),
        ("reserved env name", vec![configs.bearer("tap.toml", url, "TAP_SIGNING_KEY")]),
        ("invalid TOML", vec![configs.write("bad.toml", "name = ")]),
        ("missing file", vec![configs.0.join("absent.toml")]),
    ];
    for (case, paths) in cases {
        let paths: Vec<&Path> = paths.iter().map(PathBuf::as_path).collect();
        assert!(Server::try_start(command(&paths)).is_none(), "{case}");
    }
}

#[test]
fn test_empty_entries_in_the_config_list_are_ignored() {
    let merchant = Merchant::replying("{}");
    let configs = Configs::new();
    let path = configs.bearer("a.toml", &merchant.url, SECRET_A);
    let secret = random_hex();
    let empty = Path::new("");
    // An empty variable, then a list with a leading and a trailing separator.
    for paths in [vec![empty], vec![empty, path.as_path(), empty]] {
        Server::start(&paths, &[(SECRET_A, &secret)]).call("get_cart", &merchant.url);
    }
    assert_eq!(merchant.authorizations(), [None, Some(format!("Bearer {secret}"))]);
}

// #353

#[test]
fn test_calls_within_the_burst_are_not_rate_limited() {
    let merchant = Merchant::replying("{}");
    let mut server = Server::start(&[], &[]);
    for tool in &TOOLS[..5] {
        let response = server.call(tool, &merchant.url);
        assert!(!response.contains("Rate limit"), "{tool}: {response}");
    }
    assert_eq!(merchant.authorizations().len(), 5);
}

#[test]
fn test_merchant_tools_share_one_server_wide_rate_limit() {
    let merchants = [Merchant::replying("{}"), Merchant::replying("{}")];
    let mut server = Server::start(&[], &[]);
    // All calls are sent before any answer is read, so merchant latency cannot refill the bucket.
    // Payment is left out: it also has its own per-consumer limiter.
    let ids: Vec<u64> = TOOLS[..10]
        .iter()
        .cycle()
        .take(20)
        .zip(merchants.iter().cycle())
        .map(|(tool, merchant)| server.post("tools/call", &tool_call(tool, &merchant.url)))
        .collect();
    let responses: Vec<Value> =
        ids.iter().map(|_| server.receive().expect("tool response")).collect();
    let limited = responses.iter().filter(|r| r.to_string().contains("Rate limit")).count();
    let admitted = ids.len() - limited;
    // One limiter per merchant would admit 10 and one per tool all 20; the shared one admits the
    // burst of 5 plus what is refilled while the calls are dispatched.
    assert!((1..10).contains(&admitted), "{admitted} of 20 calls admitted");
    let received: usize = merchants.iter().map(|m| m.authorizations().len()).sum();
    assert_eq!(received, admitted, "a limited call reaches no merchant");
}

// #356

#[test]
fn test_get_products_tool_reads_per_page() {
    let merchant = Merchant::replying(r#"{"products": [], "total": 0, "page": 1, "per_page": 7}"#);
    let response = Server::start(&[], &[]).call("get_products", &merchant.url);
    assert!(!response.contains("get_products failed"), "{response}");
    assert!(response.contains("per_page"), "{response}");
}
