//! Acceptance tests that observe what the public tool functions put on the wire.
//!
//! Loopback merchants need `TAP_ALLOW_LOOPBACK=1`. Setting it in-process is `unsafe`, so every
//! test re-runs itself in a child process that has the variable.

use std::{
    assert_matches,
    collections::HashSet,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    process::Command,
    sync::{Arc, Mutex},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, SigningKey, Verifier};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tap_mcp_bridge::{
    BridgeError, DefaultMerchant,
    mcp::{self, cart, orders, payment, products, subscriptions::tools as subs},
    merchant::{AuthConfig, DefaultSubscriptionMerchant, MerchantConfig},
    tap::TapSigner,
};

const PUBLIC_KEY_PEM: &str = "-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAu1SU1LfVLPHCozMxH2Mo
4lgOEePzNm0tRgeLezV6ffAt0gunVTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u
+qKhbwKfBstIs+bMY2Zkp18gnTxKLxoS2tFczGkPLPgizskuemMghRniWaoLcyeh
kd3qqGElvW/VDL5AaWTg0nLVkjRo9z+40RQzuVaE8AkAFmxZzow3x+VJYKdjykkJ
0iT9wCS0DRTXu269V264Vf/3jvredZiKRkgwlL9xNAwxXFg0x/XFw005UWVRIkdg
cKWTjpBP2dPwVZ4WWC+9aGVd+Gyn1o0CLelf4rEjGoXbAAEgAqeGUxrcIlbjXfbc
mwIDAQAB
-----END PUBLIC KEY-----";

const CHILD: &str = "TAP_ACCEPTANCE_CHILD";

/// Returns `true` inside the child; in the parent runs the child and checks that it passed.
fn in_child(env: &[(&str, &str)]) -> bool {
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    let name = std::thread::current().name().expect("test thread name").to_owned();
    let output = Command::new(std::env::current_exe().expect("test binary"))
        .args([name.as_str(), "--exact", "--nocapture"])
        .env(CHILD, "1")
        .env("TAP_ALLOW_LOOPBACK", "1")
        .env("NO_PROXY", "127.0.0.1")
        .env_remove("MERCHANT_ACCEPTANCE_SECRET")
        .envs(env.iter().copied())
        .output()
        .expect("run child test");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    false
}

fn block_on<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(future)
}

#[derive(Clone)]
struct Request {
    method: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn param(&self, name: &str) -> &str {
        let input = self.header("signature-input").expect("Signature-Input");
        let (_, rest) = input.split_once(&format!("{name}=\"")).expect("parameter");
        rest.split_once('"').expect("closing quote").0
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body)
            .map_err(|error| {
                let body = String::from_utf8_lossy(&self.body);
                format!("{} body is not JSON ({error}): {body}", self.method)
            })
            .expect("JSON body")
    }
}

struct Reply {
    status: u16,
    body: Vec<u8>,
    chunked: bool,
}

fn reply(status: u16, body: impl Into<Vec<u8>>) -> Reply {
    Reply { status, body: body.into(), chunked: false }
}

struct Merchant {
    url: String,
    requests: Arc<Mutex<Vec<Request>>>,
}

impl Merchant {
    fn start(respond: impl Fn(usize) -> Reply + Send + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("address"));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&requests);
        std::thread::spawn(move || {
            for (index, stream) in listener.incoming().enumerate() {
                let mut stream = stream.expect("accept");
                let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                let mut line = String::new();
                reader.read_line(&mut line).expect("request line");
                let method = line.split(' ').next().unwrap_or_default().to_owned();
                let mut headers = Vec::new();
                loop {
                    line.clear();
                    reader.read_line(&mut line).expect("header");
                    let Some((name, value)) = line.trim_end().split_once(": ") else {
                        break;
                    };
                    headers.push((name.to_owned(), value.to_owned()));
                }
                let length = headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                    .and_then(|(_, v)| v.parse().ok())
                    .unwrap_or(0);
                let mut body = vec![0; length];
                reader.read_exact(&mut body).expect("body");
                log.lock().expect("log").push(Request { method, headers, body });

                let Reply { status, body, chunked } = respond(index);
                let framing = if chunked {
                    "Transfer-Encoding: chunked".to_owned()
                } else {
                    format!("Content-Length: {}", body.len())
                };
                let head = format!("HTTP/1.1 {status} X\r\n{framing}\r\nConnection: close\r\n\r\n");
                // The client may hang up early on an oversized body.
                let sent = stream.write_all(head.as_bytes()).and_then(|()| {
                    if chunked {
                        write!(stream, "{:x}\r\n", body.len())?;
                        stream.write_all(&body)?;
                        stream.write_all(b"\r\n0\r\n\r\n")
                    } else {
                        stream.write_all(&body)
                    }
                });
                drop(sent);
            }
        });
        Self { url, requests }
    }

    fn ok() -> Self {
        Self::start(|_| reply(200, "{}"))
    }

    fn requests(&self) -> Vec<Request> {
        self.requests.lock().expect("log").clone()
    }

    fn single(&self) -> Request {
        let requests = self.requests();
        assert_eq!(requests.len(), 1, "expected exactly one request");
        requests[0].clone()
    }
}

fn signer() -> TapSigner {
    TapSigner::new(SigningKey::from_bytes(&[7; 32]), "agent-1", "https://agent.example.com")
}

fn params<T: DeserializeOwned>(url: &str, context: bool, extra: &Value) -> T {
    let mut all = json!({"merchant_url": url, "consumer_id": "user-1"});
    let object = all.as_object_mut().expect("object");
    if context {
        for (key, value) in [
            ("country_code", "US"),
            ("zip", "94025"),
            ("ip_address", "192.0.2.7"),
            ("user_agent", "agent/1.0"),
            ("platform", "macOS"),
        ] {
            object.insert(key.to_owned(), value.into());
        }
    }
    object.extend(extra.as_object().expect("object").clone());
    serde_json::from_value(all).expect("tool params")
}

fn card(month: &str) -> Value {
    json!({"type": "card", "card_number": "4111111111111111", "expiry_month": month,
           "expiry_year": "27", "cvv": "123", "cardholder_name": "J"})
}

fn payment_extra() -> Value {
    json!({"order_id": "order-1", "payment_method": card("12"),
           "merchant_public_key_pem": PUBLIC_KEY_PEM})
}

fn subscription_merchant() -> DefaultSubscriptionMerchant {
    DefaultSubscriptionMerchant::new(DefaultMerchant::new())
}

/// Sends every body-bearing operation and returns `(name, request, expected body without apc)`.
async fn send_mutations(context: bool) -> Vec<(&'static str, Request, Value)> {
    let signer = signer();
    let mut sent = Vec::new();
    macro_rules! case {
        ($function:path, $extra:expr, $expected:expr) => {
            case!(&DefaultMerchant::new(), $function, $extra, $expected)
        };
        ($merchant:expr, $function:path, $extra:expr, $expected:expr) => {{
            let merchant = Merchant::ok();
            drop($function(&signer, $merchant, params(&merchant.url, context, &$extra)).await);
            sent.push((stringify!($function), merchant.single(), $expected));
        }};
    }
    case!(
        cart::add_to_cart,
        json!({"product_id": "p1", "quantity": 2}),
        json!({"product_id": "p1", "quantity": 2})
    );
    case!(
        cart::update_cart_item,
        json!({"cart_id": "c1", "item_id": "i1", "quantity": 3}),
        json!({"quantity": 3})
    );
    case!(
        orders::create_order,
        json!({"cart_id": "c1", "shipping_address": address(), "billing_address": address()}),
        Value::Null
    );
    case!(payment::process_payment, payment_extra(), json!({"order_id": "order-1"}));
    case!(
        &subscription_merchant(),
        subs::create_subscription,
        json!({"plan_id": "plan-1"}),
        json!({"plan_id": "plan-1"})
    );
    case!(
        &subscription_merchant(),
        subs::update_subscription,
        json!({"subscription_id": "sub-1", "quantity": 2}),
        Value::Null
    );
    case!(
        &subscription_merchant(),
        subs::cancel_subscription,
        json!({"subscription_id": "sub-1"}),
        Value::Null
    );
    case!(
        &subscription_merchant(),
        subs::pause_subscription,
        json!({"subscription_id": "sub-1"}),
        Value::Null
    );
    case!(
        &subscription_merchant(),
        subs::resume_subscription,
        json!({"subscription_id": "sub-1"}),
        Value::Null
    );
    case!(
        &subscription_merchant(),
        subs::report_usage,
        json!({"subscription_id": "sub-1", "metric_id": "m", "quantity": 1}),
        Value::Null
    );
    case!(
        &subscription_merchant(),
        subs::update_payment_method,
        json!({"subscription_id": "sub-1", "payment_method": card("12"),
               "merchant_public_key_pem": PUBLIC_KEY_PEM}),
        Value::Null
    );
    case!(
        &subscription_merchant(),
        subs::preview_proration,
        json!({"subscription_id": "sub-1"}),
        Value::Null
    );
    sent
}

fn address() -> Value {
    json!({"name": "J", "street": "1 Main", "city": "X", "state": "CA",
           "postal_code": "94025", "country": "US"})
}

// #239 / #242 / #229

#[test]
fn test_body_bearing_requests_send_payload_without_acro() {
    if !in_child(&[]) {
        return;
    }
    for (name, request, expected) in block_on(send_mutations(true)) {
        let mut body = request.json();
        let object = body.as_object_mut().expect("object body");
        for acro_key in ["contextualData", "idToken", "signature", "country_code", "ip_address"] {
            assert!(!object.contains_key(acro_key), "{name}: {acro_key}");
        }
        if !expected.is_null() {
            object.remove("apc");
            assert_eq!(body, expected, "{name}");
        }
    }
}

#[test]
fn test_body_bearing_params_need_no_consumer_context() {
    if !in_child(&[]) {
        return;
    }
    assert_eq!(block_on(send_mutations(false)).len(), 12);
}

async fn send_reads() -> Vec<(&'static str, Request)> {
    let signer = signer();
    let mut sent = Vec::new();
    macro_rules! case {
        ($function:path, $extra:expr) => {
            case!(&DefaultMerchant::new(), $function, $extra)
        };
        ($merchant:expr, $function:path, $extra:expr) => {{
            let merchant = Merchant::ok();
            drop($function(&signer, $merchant, params(&merchant.url, true, &$extra)).await);
            sent.push((stringify!($function), merchant.single()));
        }};
    }
    case!(mcp::checkout_with_tap, json!({"intent": "buy"}));
    case!(mcp::browse_merchant, json!({}));
    case!(products::get_products, json!({}));
    case!(products::get_product, json!({"product_id": "p1"}));
    case!(cart::get_cart, json!({"cart_id": "c1"}));
    case!(cart::remove_from_cart, json!({"cart_id": "c1", "item_id": "i1"}));
    case!(orders::get_order, json!({"order_id": "o1"}));
    case!(&subscription_merchant(), subs::get_subscription_plans, json!({}));
    case!(
        &subscription_merchant(),
        subs::get_subscription_plan,
        json!({"plan_id": "plan-1"})
    );
    case!(
        &subscription_merchant(),
        subs::get_subscription,
        json!({"subscription_id": "sub-1"})
    );
    case!(&subscription_merchant(), subs::get_usage, json!({"subscription_id": "sub-1"}));
    sent
}

// #229 and follow-up F1

#[test]
fn test_bodiless_requests_send_acro_with_consumer_context() {
    if !in_child(&[]) {
        return;
    }
    for (name, request) in block_on(send_reads()) {
        let context = &request.json()["contextualData"];
        assert_eq!(context["countryCode"], "US", "{name}");
        assert_eq!(context["ipAddress"], "192.0.2.7", "{name}");
        assert_eq!(context["deviceData"]["userAgent"], "agent/1.0", "{name}");
    }
}

#[test]
fn test_bodiless_requests_share_one_nonce_across_acro_id_token_and_signature() {
    if !in_child(&[]) {
        return;
    }
    for (name, request) in block_on(send_reads()) {
        let acro = request.json();
        let token = acro["idToken"].as_str().expect("idToken");
        let claims = token.split('.').nth(1).expect("claims");
        let claims: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(claims).expect("base64"))
                .expect("claims JSON");
        assert_eq!(acro["nonce"], request.param("nonce"), "{name}");
        assert_eq!(claims["nonce"], request.param("nonce"), "{name}");
    }
}

#[test]
fn test_apc_nonce_equals_signature_nonce() {
    if !in_child(&[]) {
        return;
    }
    block_on(async {
        let signer = signer();
        let mut requests = Vec::new();
        let merchant = Merchant::ok();
        drop(
            payment::process_payment(
                &signer,
                &DefaultMerchant::new(),
                params(&merchant.url, true, &payment_extra()),
            )
            .await,
        );
        requests.push(merchant.single());
        let merchant = Merchant::ok();
        let extra = json!({"plan_id": "plan-1", "payment_method": card("12"),
                           "merchant_public_key_pem": PUBLIC_KEY_PEM});
        drop(
            subs::create_subscription(
                &signer,
                &subscription_merchant(),
                params(&merchant.url, true, &extra),
            )
            .await,
        );
        requests.push(merchant.single());
        let merchant = Merchant::ok();
        let extra = json!({"subscription_id": "sub-1", "payment_method": card("12"),
                           "merchant_public_key_pem": PUBLIC_KEY_PEM});
        drop(
            subs::update_payment_method(
                &signer,
                &subscription_merchant(),
                params(&merchant.url, true, &extra),
            )
            .await,
        );
        requests.push(merchant.single());

        for request in requests {
            let body = request.json();
            let apc: Value =
                serde_json::from_str(body["apc"].as_str().expect("apc string")).expect("apc JSON");
            assert_eq!(apc["nonce"], request.param("nonce"));
            assert_eq!(apc["kid"], request.param("keyid"));

            // #253 regression guard: the APC signature covers these fields in this order.
            let base = format!(
                r#"{{"nonce":{},"encryptedPaymentData":{},"kid":{},"alg":{}}}"#,
                apc["nonce"], apc["encryptedPaymentData"], apc["kid"], apc["alg"]
            );
            let signature = URL_SAFE_NO_PAD
                .decode(apc["signature"].as_str().expect("signature"))
                .expect("base64");
            SigningKey::from_bytes(&[7; 32])
                .verifying_key()
                .verify(base.as_bytes(), &Signature::from_slice(&signature).expect("64 bytes"))
                .expect("APC signature");
        }
    });
}

// #255

#[test]
fn test_process_payment_invalid_expiry_month_fails_before_sending() {
    if !in_child(&[]) {
        return;
    }
    block_on(async {
        for month in ["13", "0", "ab", "123"] {
            let merchant = Merchant::ok();
            let mut extra = payment_extra();
            extra["payment_method"] = card(month);
            let error = payment::process_payment(
                &signer(),
                &DefaultMerchant::new(),
                params(&merchant.url, true, &extra),
            )
            .await
            .expect_err("invalid month");
            assert_matches!(error, BridgeError::InvalidInput(_), "{month}: {error:?}");
            assert!(merchant.requests().is_empty(), "{month}");
        }
    });
}

// #240

async fn get_cart(url: &str) -> tap_mcp_bridge::Result<mcp::models::CartState> {
    cart::get_cart(&signer(), &DefaultMerchant::new(), params(url, true, &json!({"cart_id": "c1"})))
        .await
}

async fn get_cart_error(status: u16, body: String) -> BridgeError {
    let merchant = Merchant::start(move |_| reply(status, body.clone()));
    get_cart(&merchant.url).await.expect_err("non-2xx")
}

#[test]
fn test_non_success_response_error_carries_merchant_excerpt() {
    if !in_child(&[]) {
        return;
    }
    block_on(async {
        let error = get_cart_error(422, "Carte refusée: stock épuisé".to_owned()).await;
        let text = error.to_string();
        assert!(text.contains("422") && text.contains("Carte refusée: stock épuisé"), "{text}");
        assert!(format!("{error:?}").starts_with("MerchantStatus"), "{error:?}");
    });
}

#[test]
fn test_non_success_excerpt_is_redacted_bounded_and_single_line() {
    if !in_child(&[]) {
        return;
    }
    block_on(async {
        let body = format!("é numéro 4111111111111111\r\n\u{1b}[31m{}", "é".repeat(5_000));
        let text = get_cart_error(400, body).await.to_string();
        assert!(text.contains("XXXX"), "{text}");
        assert!(!text.contains("4111111111111111"), "{text}");
        assert!(!text.chars().any(char::is_control), "{text:?}");
        assert!(text.len() <= 512 + 128, "{}", text.len());
    });
}

// #245

fn padded_cart(size: usize) -> Vec<u8> {
    let mut body =
        br#"{"cart_id":"c1","items":[],"subtotal":"1","tax":"0","total":"1","currency":"USD"}"#
            .to_vec();
    body.resize(size, b' ');
    body
}

#[test]
fn test_response_under_size_limit_is_accepted() {
    if !in_child(&[]) {
        return;
    }
    let merchant = Merchant::start(|_| reply(200, padded_cart(3 * 1024 * 1024)));
    block_on(get_cart(&merchant.url)).expect("3 MiB response");
}

#[test]
fn test_response_of_exactly_the_size_limit_is_accepted() {
    if !in_child(&[]) {
        return;
    }
    for chunked in [false, true] {
        let merchant = Merchant::start(move |_| Reply {
            status: 200,
            body: padded_cart(4 * 1024 * 1024),
            chunked,
        });
        block_on(get_cart(&merchant.url)).expect("exactly 4 MiB");
    }
}

#[test]
fn test_oversized_response_is_rejected_for_declared_and_chunked_bodies() {
    if !in_child(&[]) {
        return;
    }
    for chunked in [false, true] {
        let merchant = Merchant::start(move |_| Reply {
            status: 200,
            body: padded_cart(4 * 1024 * 1024 + 1),
            chunked,
        });
        let error = block_on(get_cart(&merchant.url)).expect_err("oversized");
        assert!(format!("{error:?}").starts_with("ResponseTooLarge"), "{chunked}: {error:?}");
        assert_eq!(merchant.requests().len(), 1, "not retryable");
    }
}

// #251

#[test]
fn test_get_retries_server_errors_with_fresh_nonce_per_attempt() {
    if !in_child(&[]) {
        return;
    }
    let merchant = Merchant::start(|index| {
        if index < 2 {
            reply(503, "busy")
        } else {
            reply(200, padded_cart(100))
        }
    });
    block_on(get_cart(&merchant.url)).expect("third attempt succeeds");
    let requests = merchant.requests();
    assert_eq!(requests.len(), 3);
    let nonces: HashSet<&str> = requests.iter().map(|r| r.param("nonce")).collect();
    assert_eq!(nonces.len(), 3);
    for request in &requests {
        assert_eq!(request.json()["nonce"], request.param("nonce"));
    }
}

#[test]
fn test_get_client_error_is_not_retried() {
    if !in_child(&[]) {
        return;
    }
    let merchant = Merchant::start(|_| reply(404, "missing"));
    assert!(block_on(get_cart(&merchant.url)).is_err());
    assert_eq!(merchant.requests().len(), 1);
}

#[test]
fn test_body_bearing_server_error_is_never_retried() {
    if !in_child(&[]) {
        return;
    }
    let merchant = Merchant::start(|_| reply(503, "busy"));
    let signer = signer();
    let request = params(&merchant.url, true, &payment_extra());
    assert!(block_on(payment::process_payment(&signer, &DefaultMerchant::new(), request)).is_err());
    assert_eq!(merchant.single().method, "POST");
}

#[test]
fn test_persistently_failing_merchant_opens_circuit() {
    if !in_child(&[]) {
        return;
    }
    let merchant = Merchant::start(|_| reply(503, "busy"));
    block_on(async {
        drop(get_cart(&merchant.url).await);
        drop(get_cart(&merchant.url).await);
        let before = merchant.requests().len();
        let error = get_cart(&merchant.url).await.expect_err("open circuit");
        assert_matches!(error, BridgeError::CircuitOpen, "{error:?}");
        assert_eq!(merchant.requests().len(), before);
    });
}

// #232

const SECRET: &str = "tok-acceptance-9f8e7d";
const BEARER: &str = "type = \"bearer\"\nenv_var = \"MERCHANT_ACCEPTANCE_SECRET\"\n";
const API_KEY: &str =
    "type = \"api_key\"\nheader = \"X-Api-Key\"\nenv_var = \"MERCHANT_ACCEPTANCE_SECRET\"\n";

fn auth_configs() -> [(AuthConfig, &'static str, String); 2] {
    let env_var = "MERCHANT_ACCEPTANCE_SECRET".to_owned();
    [
        (
            AuthConfig::Bearer { env_var: env_var.clone() },
            "authorization",
            format!("Bearer {SECRET}"),
        ),
        (
            AuthConfig::ApiKey { header: "X-Api-Key".to_owned(), env_var },
            "x-api-key",
            SECRET.to_owned(),
        ),
    ]
}

/// Builds a merchant whose configured origin is the loopback mock.
///
/// The plain HTTP `base_url` passes validation because the child process runs with
/// `TAP_ALLOW_LOOPBACK=1`.
fn loopback_merchant(url: &str, auth: AuthConfig) -> DefaultMerchant {
    DefaultMerchant::with_config(MerchantConfig {
        name: "M".to_owned(),
        base_url: url.to_owned(),
        auth: Some(auth),
        ..MerchantConfig::default()
    })
    .expect("loopback merchant config")
}

async fn call_products(merchant: &DefaultMerchant, url: &str) -> [BridgeError; 2] {
    let signer = signer();
    let list = products::get_products(&signer, merchant, params(url, true, &json!({}))).await;
    let single =
        products::get_product(&signer, merchant, params(url, true, &json!({"product_id": "p1"})))
            .await;
    [list.expect_err("list"), single.expect_err("single")]
}

#[test]
fn test_auth_is_not_sent_outside_the_configured_origin() {
    if !in_child(&[("MERCHANT_ACCEPTANCE_SECRET", SECRET)]) {
        return;
    }
    block_on(async {
        for auth in [BEARER, API_KEY] {
            let merchant = DefaultMerchant::from_toml(&format!(
                "name = \"M\"\nbase_url = \"https://api.example.com\"\n[auth]\n{auth}"
            ))
            .expect("merchant config");
            let server = Merchant::ok();
            for error in call_products(&merchant, &server.url).await {
                assert_matches!(error, BridgeError::MerchantConfigError(_), "{error:?}");
                assert!(!error.to_string().contains(SECRET), "{error}");
            }
            assert!(server.requests().is_empty());
        }
    });
}

#[test]
fn test_configured_auth_is_attached_to_product_requests() {
    if !in_child(&[("MERCHANT_ACCEPTANCE_SECRET", SECRET)]) {
        return;
    }
    block_on(async {
        for (auth, header, value) in auth_configs() {
            let server = Merchant::ok();
            drop(call_products(&loopback_merchant(&server.url, auth), &server.url).await);
            let requests = server.requests();
            assert_eq!(requests.len(), 2, "{header}");
            for request in requests {
                assert_eq!(request.header(header), Some(value.as_str()), "{header}");
            }
        }
    });
}

#[test]
fn test_merchant_echoing_the_secret_does_not_leak_it_through_errors() {
    if !in_child(&[("MERCHANT_ACCEPTANCE_SECRET", SECRET)]) {
        return;
    }
    block_on(async {
        for (auth, header, value) in auth_configs() {
            let echo = format!("rejected {header}: {value} (token {SECRET})");
            let server = Merchant::start(move |_| reply(401, echo.clone()));
            let merchant = loopback_merchant(&server.url, auth);
            for error in call_products(&merchant, &server.url).await {
                assert_matches!(error, BridgeError::MerchantStatus { .. }, "{error:?}");
                assert!(!error.to_string().contains(SECRET), "{error}");
                assert!(!format!("{error:?}").contains(SECRET), "{error:?}");
            }
            assert_eq!(server.requests().len(), 2);
        }
    });
}

#[test]
fn test_missing_auth_secret_fails_closed_without_sending() {
    if !in_child(&[]) {
        return;
    }
    block_on(async {
        for (auth, header, _) in auth_configs() {
            let server = Merchant::ok();
            let merchant = loopback_merchant(&server.url, auth);
            for error in call_products(&merchant, &server.url).await {
                assert_matches!(error, BridgeError::MerchantConfigError(_), "{error:?}");
            }
            assert!(server.requests().is_empty(), "{header}");
        }
    });
}
