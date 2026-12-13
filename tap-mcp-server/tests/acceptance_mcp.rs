//! Acceptance tests for the MCP tool surface over stdio (issues #239, #250, #256).

use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    process::{Child, ChildStdin, Command, Stdio},
    sync::{
        Arc, Mutex,
        mpsc::{Receiver, channel},
    },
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

const PUBLIC_KEY_PEM: &str = "-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAu1SU1LfVLPHCozMxH2Mo
4lgOEePzNm0tRgeLezV6ffAt0gunVTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u
+qKhbwKfBstIs+bMY2Zkp18gnTxKLxoS2tFczGkPLPgizskuemMghRniWaoLcyeh
kd3qqGElvW/VDL5AaWTg0nLVkjRo9z+40RQzuVaE8AkAFmxZzow3x+VJYKdjykkJ
0iT9wCS0DRTXu269V264Vf/3jvredZiKRkgwlL9xNAwxXFg0x/XFw005UWVRIkdg
cKWTjpBP2dPwVZ4WWC+9aGVd+Gyn1o0CLelf4rEjGoXbAAEgAqeGUxrcIlbjXfbc
mwIDAQAB
-----END PUBLIC KEY-----";

/// `(method, target, body)` of one received request.
type Received = (String, String, Vec<u8>);

/// Loopback merchant that answers every request with one canned body and records
/// `(method, path, body)`.
struct Merchant {
    url: String,
    requests: Arc<Mutex<Vec<Received>>>,
}

impl Merchant {
    fn start(response: String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("address"));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&requests);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.expect("accept");
                let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                let mut line = String::new();
                reader.read_line(&mut line).expect("request line");
                let mut parts = line.split(' ').map(str::to_owned);
                let method = parts.next().unwrap_or_default();
                let path = parts.next().unwrap_or_default();
                let mut length = 0;
                loop {
                    line.clear();
                    reader.read_line(&mut line).expect("header");
                    let Some((name, value)) = line.trim_end().split_once(": ") else {
                        break;
                    };
                    if name.eq_ignore_ascii_case("content-length") {
                        length = value.parse().expect("length");
                    }
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).expect("body");
                log.lock().expect("log").push((method, path, body));
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",
                    response.len()
                )
                .expect("respond");
            }
        });
        Self { url, requests }
    }
}

fn address() -> Value {
    json!({"name": "J", "street": "1 Main", "city": "X", "state": "CA",
           "postal_code": "94025", "country": "US", "phone": "555"})
}

struct ToolCase {
    tool: &'static str,
    arguments: Value,
    response: Value,
    method: &'static str,
    path: &'static str,
    query: &'static str,
    /// Expected JSON body; `None` means the body is an ACRO carrying the consumer context.
    body: Option<Value>,
    /// Text of the tool result that proves the merchant's answer was returned.
    marker: &'static str,
}

fn case(
    tool: &'static str,
    arguments: Value,
    response: &Value,
    (method, path, query): (&'static str, &'static str, &'static str),
    body: Option<Value>,
    marker: &'static str,
) -> ToolCase {
    let response = response.clone();
    ToolCase { tool, arguments, response, method, path, query, body, marker }
}

fn catalog_and_cart_cases() -> Vec<ToolCase> {
    let cart = json!({"cart_id": "cart-marker", "items": [], "subtotal": "1", "tax": "0",
                      "total": "1", "currency": "USD"});
    let product = json!({"id": "product-marker", "name": "N", "description": "D", "price": "1",
                         "currency": "USD", "images": [], "variants": []});
    vec![
        case(
            "checkout_with_tap",
            json!({"intent": "buy-now"}),
            &json!({}),
            ("POST", "/checkout", "intent=buy-now"),
            None,
            "Checkout completed",
        ),
        case(
            "browse_merchant",
            json!({}),
            &json!({}),
            ("GET", "/catalog", ""),
            None,
            "Catalog retrieved",
        ),
        case(
            "get_products",
            json!({"category": "books", "search": "rust", "page": 3, "per_page": 7}),
            &json!({"products": [product], "total": 1, "page": 3, "perPage": 7}),
            ("GET", "/products", "category=books&search=rust&page=3&per_page=7"),
            None,
            "product-marker",
        ),
        case(
            "get_product",
            json!({"product_id": "p1"}),
            &product,
            ("GET", "/products/p1", ""),
            None,
            "product-marker",
        ),
        case(
            "add_to_cart",
            json!({"cart_id": "c1", "product_id": "p1", "variant_id": "v1", "quantity": 2}),
            &cart,
            ("POST", "/cart/add", ""),
            Some(json!({"cart_id": "c1", "product_id": "p1", "variant_id": "v1",
                         "quantity": 2})),
            "cart-marker",
        ),
        case(
            "get_cart",
            json!({"cart_id": "c1"}),
            &cart,
            ("GET", "/cart", "cart_id=c1"),
            None,
            "cart-marker",
        ),
        case(
            "update_cart_item",
            json!({"cart_id": "c1", "item_id": "i1", "quantity": 4}),
            &cart,
            ("PUT", "/cart/items/i1", "cart_id=c1"),
            Some(json!({"quantity": 4})),
            "cart-marker",
        ),
        case(
            "remove_from_cart",
            json!({"cart_id": "c1", "item_id": "i1"}),
            &cart,
            ("DELETE", "/cart/items/i1", "cart_id=c1"),
            None,
            "cart-marker",
        ),
    ]
}

fn order_and_payment_cases() -> Vec<ToolCase> {
    let order = json!({"order_id": "order-marker", "status": "Pending", "items": [],
                       "subtotal": "1", "tax": "0", "shipping": "0", "total": "1",
                       "currency": "USD", "shipping_address": address(),
                       "billing_address": address(), "created_at": "2026-01-01T00:00:00Z"});
    vec![
        case(
            "create_order",
            json!({"cart_id": "c1", "shipping_address": address(), "delivery_option": "express",
                    "promo_code": "SAVE"}),
            &order,
            ("POST", "/orders", ""),
            Some(
                json!({"cart_id": "c1", "shipping_address": address(), "billing_address": address(),
                         "delivery_option": "express", "promo_code": "SAVE"}),
            ),
            "order-marker",
        ),
        case(
            "get_order",
            json!({"order_id": "o1"}),
            &order,
            ("GET", "/orders/o1", ""),
            None,
            "order-marker",
        ),
        case(
            "process_payment",
            json!({"order_id": "o1", "merchant_public_key_pem": PUBLIC_KEY_PEM,
                    "payment_method": {"type": "card", "card_number": "4111111111111111",
                                       "expiry_month": "12", "expiry_year": "27", "cvv": "123",
                                       "cardholder_name": "J"}}),
            &json!({"transaction_id": "txn-marker", "status": "Approved", "order_id": "o1",
                     "amount": "1", "currency": "USD"}),
            ("POST", "/checkout", ""),
            Some(json!({"order_id": "o1"})),
            "txn-marker",
        ),
    ]
}

#[test]
fn test_every_merchant_tool_sends_its_arguments_and_returns_the_answer() {
    let mut server = Server::start();
    for case in catalog_and_cart_cases().into_iter().chain(order_and_payment_cases()) {
        let tool = case.tool;
        let merchant = Merchant::start(case.response.to_string());
        let mut arguments = case.arguments;
        arguments["merchant_url"] = merchant.url.clone().into();
        arguments["consumer_id"] = "user-1".into();
        if case.body.is_none() {
            for key in CONTEXT {
                arguments[key] = format!("v-{key}").into();
            }
        }
        let response = server.request("tools/call", &json!({"name": tool, "arguments": arguments}));
        let text = response["result"]["content"][0]["text"].as_str().unwrap_or_default();
        assert!(text.contains(case.marker), "{tool}: {response}");

        let requests = merchant.requests.lock().expect("log");
        assert_eq!(requests.len(), 1, "{tool}");
        let (method, target, body) = &requests[0];
        let (path, query) = target.split_once('?').expect("query");
        assert_eq!((method.as_str(), path), (case.method, case.path), "{tool}");
        for pair in case.query.split('&').chain(["consumer_id=user-1"]) {
            assert!(query.contains(pair), "{tool}: {pair} missing in {query}");
        }
        let mut body: Value = serde_json::from_slice(body).expect("JSON body");
        if let Some(expected) = case.body {
            body.as_object_mut().expect("object").remove("apc");
            assert_eq!(body, expected, "{tool}");
        } else {
            let context = &body["contextualData"];
            let sent = [
                &context["countryCode"],
                &context["zip"],
                &context["ipAddress"],
                &context["deviceData"]["userAgent"],
                &context["deviceData"]["platform"],
            ];
            for (value, key) in sent.into_iter().zip(CONTEXT) {
                assert_eq!(value, &json!(format!("v-{key}")), "{tool}: {key}");
            }
        }
    }
}

#[test]
fn test_verify_agent_identity_tool_reports_the_agent() {
    let response = Server::start()
        .request("tools/call", &json!({"name": "verify_agent_identity", "arguments": {}}));
    assert!(response.to_string().contains("agent-1"), "{response}");
}
