//! Acceptance tests for RSA-PSS signing through the server binary (#236, spec 009 US-1, US-2).

mod common;
#[path = "../../tap-mcp-bridge/tests/openssl/mod.rs"]
mod openssl;

use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    process::{Child, ChildStdin, Command, Stdio},
    sync::mpsc::{Receiver, channel},
    time::Duration,
};

use common::server_command;
use openssl::{DIGEST_SALT, MAX_SALT, RsaKey};
use serde_json::{Value, json};

/// Standard base64 of `bytes`, by way of `openssl`.
fn base64(key: &RsaKey, bytes: &[u8]) -> String {
    let path = key.path("plain");
    std::fs::write(&path, bytes).expect("write");
    let (ok, out) = openssl::run(&["base64", "-A", "-in", &path]);
    assert!(ok);
    String::from_utf8(out).expect("base64")
}

fn unbase64(key: &RsaKey, text: &str) -> Vec<u8> {
    let path = key.path("encoded");
    std::fs::write(&path, text).expect("write");
    let (ok, out) = openssl::run(&["base64", "-d", "-A", "-in", &path]);
    assert!(ok);
    out
}

fn unbase64url(key: &RsaKey, text: &str) -> Vec<u8> {
    let mut standard = text.replace('-', "+").replace('_', "/");
    while !standard.len().is_multiple_of(4) {
        standard.push('=');
    }
    unbase64(key, &standard)
}

fn rsa_command(key: &RsaKey) -> Command {
    let mut command = server_command();
    command
        .env("TAP_SIGNING_ALGORITHM", "rsa-pss-sha256")
        .env("TAP_SIGNING_KEY", base64(key, &key.pkcs8_der));
    command
}

struct Server {
    child: Child,
    stdin: ChildStdin,
    lines: Receiver<String>,
    next_id: u64,
}

impl Server {
    fn start(mut command: Command) -> Self {
        let mut child = command
            .env("RUST_LOG", "off")
            .env("TAP_ALLOW_LOOPBACK", "1")
            .env("NO_PROXY", "127.0.0.1")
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
        writeln!(self.stdin, "{message}").expect("server is running");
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

struct Received {
    head: String,
    body: String,
}

impl Received {
    fn header(&self, name: &str) -> &str {
        self.head
            .lines()
            .filter_map(|line| line.split_once(": "))
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
            .expect("header present")
    }
}

/// Calls one tool against a loopback merchant and returns what the merchant received.
fn call_tool(server: &mut Server, name: &str, extra: &Value) -> (String, Received) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let authority = listener.local_addr().expect("address").to_string();
    let merchant = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let mut reader = BufReader::new(stream.try_clone().expect("clone"));
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            assert_ne!(reader.read_line(&mut head).expect("head"), 0);
        }
        let length = head
            .lines()
            .filter_map(|line| line.split_once(": "))
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .map_or(0, |(_, v)| v.parse().expect("length"));
        let mut body = vec![0; length];
        reader.read_exact(&mut body).expect("body");
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
            .expect("reply");
        Received { head, body: String::from_utf8(body).expect("UTF-8") }
    });
    let mut arguments = json!({
        "merchant_url": format!("http://{authority}"), "consumer_id": "user-1",
    });
    arguments
        .as_object_mut()
        .expect("object")
        .extend(extra.as_object().expect("object").clone());
    server.request("tools/call", &json!({"name": name, "arguments": arguments}));
    (authority, merchant.join().expect("merchant"))
}

fn cart_arguments() -> Value {
    json!({"cart_id": "c1", "country_code": "US", "zip": "94025", "ip_address": "192.0.2.7",
           "user_agent": "agent/1.0", "platform": "macOS"})
}

/// The signature base of a received request, and the decoded signature.
fn signed_request(key: &RsaKey, authority: &str, request: &Received) -> (String, Vec<u8>) {
    let mut line = request.head.lines().next().expect("request line").split(' ');
    let method = line.next().expect("method");
    let target = line.next().expect("target");
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let params = request.header("signature-input").strip_prefix("sig1=").expect("label");
    let base = format!(
        "\"@method\": {method}\n\"@authority\": {authority}\n\"@path\": {path}\n\"@query\": \
         ?{query}\n\"content-digest\": {}\n\"@signature-params\": {params}",
        request.header("content-digest"),
    );
    let signature = request
        .header("signature")
        .strip_prefix("sig1=:")
        .and_then(|s| s.strip_suffix(':'))
        .expect("signature form");
    (base, unbase64(key, signature))
}

fn assert_object_signature(key: &RsaKey, json: &str) {
    let (unsigned, rest) = json.split_once(",\"signature\":\"").expect("signature last");
    let signature = unbase64url(key, rest.split_once('"').expect("end of signature").0);
    assert!(key.verifies(format!("{unsigned}}}").as_bytes(), &signature, MAX_SALT), "{json}");
}

#[test]
fn test_server_signs_request_acro_and_id_token_with_the_rsa_key() {
    let key = RsaKey::generate(2048);
    let mut server = Server::start(rsa_command(&key));
    let (authority, request) = call_tool(&mut server, "get_cart", &cart_arguments());

    assert!(request.header("signature-input").contains(";alg=\"rsa-pss-sha256\";"));
    let (base, signature) = signed_request(&key, &authority, &request);
    assert!(key.verifies(base.as_bytes(), &signature, MAX_SALT), "{base}");

    let acro: Value = serde_json::from_str(&request.body).expect("ACRO");
    assert_eq!(acro["alg"], "rsa-pss-sha256");
    assert_object_signature(&key, &request.body);

    let token = acro["idToken"].as_str().expect("ID token");
    let (message, signature) = token.rsplit_once('.').expect("JWT");
    let header = message.split_once('.').expect("header").0;
    let header: Value = serde_json::from_slice(&unbase64url(&key, header)).expect("header");
    assert_eq!(header["alg"], "PS256");
    assert!(key.verifies(message.as_bytes(), &unbase64url(&key, signature), DIGEST_SALT));
}

#[test]
fn test_server_signs_the_payment_apc_with_the_rsa_key() {
    let key = RsaKey::generate(2048);
    let mut server = Server::start(rsa_command(&key));
    let public_pem = std::fs::read_to_string(key.path("pub.pem")).expect("public key");
    let extra = json!({
        "order_id": "o1", "merchant_public_key_pem": public_pem,
        "payment_method": {"type": "card", "card_number": "4111111111111111",
                           "expiry_month": "12", "expiry_year": "27", "cvv": "123",
                           "cardholder_name": "J"}
    });
    let (authority, request) = call_tool(&mut server, "process_payment", &extra);

    let (base, signature) = signed_request(&key, &authority, &request);
    assert!(key.verifies(base.as_bytes(), &signature, MAX_SALT), "{base}");
    let start = request.body.find("\"apc\":").expect("apc member");
    let apc = request.body.split_at(start + "\"apc\":".len()).1;
    let apc: Value = serde_json::Deserializer::from_str(apc)
        .into_iter()
        .next()
        .expect("APC")
        .expect("APC JSON");
    let apc: Value = serde_json::from_str(apc.as_str().expect("APC string")).expect("APC");
    assert_eq!(apc["alg"], "rsa-pss-sha256");
    assert_object_signature(&key, &serde_json::to_string(&apc).expect("JSON"));
}

#[test]
fn test_server_health_check_names_the_rsa_algorithm() {
    let key = RsaKey::generate(2048);
    let mut server = Server::start(rsa_command(&key));
    let response =
        server.request("tools/call", &json!({"name": "verify_agent_identity", "arguments": {}}));
    let text = response.to_string().to_ascii_lowercase();
    assert!(text.contains("rsa-pss"), "{text}");
    assert!(!text.contains("ed25519"), "{text}");
}

#[test]
fn test_server_signs_with_ed25519_by_default_and_on_request() {
    for algorithm in [None, Some("ed25519")] {
        let mut command = server_command();
        command.env_remove("TAP_SIGNING_ALGORITHM");
        if let Some(algorithm) = algorithm {
            command.env("TAP_SIGNING_ALGORITHM", algorithm);
        }
        let mut server = Server::start(command);
        let (_, request) = call_tool(&mut server, "get_cart", &cart_arguments());
        assert!(request.header("signature-input").contains(";alg=\"ed25519\";"));
    }
}

/// A fresh Ed25519 seed in the form the server takes by default.
fn random_hex_seed() -> String {
    let (ok, out) = openssl::run(&["rand", "-hex", "32"]);
    assert!(ok);
    String::from_utf8(out).expect("hex").trim().to_owned()
}

/// Runs a server that must refuse to start and returns what it printed.
fn startup_failure(algorithm: &str, signing_key: &str) -> String {
    let output = server_command()
        .env("TAP_SIGNING_ALGORITHM", algorithm)
        .env("TAP_SIGNING_KEY", signing_key)
        .stdin(Stdio::null())
        .output()
        .expect("run server");
    assert!(!output.status.success(), "{algorithm}: server must not start");
    let text = [output.stdout, output.stderr].concat();
    let text = String::from_utf8_lossy(&text).into_owned();
    assert!(!text.contains(signing_key), "{algorithm}: the key must not be echoed");
    text
}

#[test]
fn test_server_refuses_an_unknown_algorithm() {
    let text = startup_failure("rsa-v1_5", &random_hex_seed());
    assert!(text.contains("TAP_SIGNING_ALGORITHM"), "{text}");
}

#[test]
fn test_server_refuses_keys_that_are_not_strong_rsa_pkcs8() {
    let weak = RsaKey::generate(1024);
    for key in [base64(&weak, &weak.pkcs8_der), random_hex_seed(), "not base64!".to_owned()] {
        let text = startup_failure("rsa-pss-sha256", &key);
        assert!(text.contains("PKCS#8"), "the error names the expected encoding: {text}");
    }
}
