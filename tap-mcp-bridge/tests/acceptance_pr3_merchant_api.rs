//! Acceptance tests for the merchant parameter of every tool (#350), the validating
//! `DefaultMerchant::with_config` (#352) and the `per_page` wire name (#356).
//!
//! Loopback merchants need `TAP_ALLOW_LOOPBACK=1`. Setting it in-process is `unsafe`, so those
//! tests re-run themselves in a child process.

use std::{
    assert_matches,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    process::Command,
    sync::{Arc, Mutex},
};

use aws_lc_rs::rand::{SystemRandom, generate};
use ed25519_dalek::SigningKey;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tap_mcp_bridge::{
    BridgeError, DefaultMerchant,
    mcp::{cart, orders, payment, products, subscriptions::tools as subs, tools},
    merchant::{
        AuthConfig, DefaultSubscriptionMerchant, EndpointConfig, FieldMappingConfig, MerchantConfig,
    },
    tap::TapSigner,
};

const CHILD: &str = "PR3_ACCEPTANCE_CHILD";
const SECRET_VAR: &str = "PR3_ACCEPTANCE_SECRET";

const PUBLIC_KEY_PEM: &str = "-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAu1SU1LfVLPHCozMxH2Mo
4lgOEePzNm0tRgeLezV6ffAt0gunVTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u
+qKhbwKfBstIs+bMY2Zkp18gnTxKLxoS2tFczGkPLPgizskuemMghRniWaoLcyeh
kd3qqGElvW/VDL5AaWTg0nLVkjRo9z+40RQzuVaE8AkAFmxZzow3x+VJYKdjykkJ
0iT9wCS0DRTXu269V264Vf/3jvredZiKRkgwlL9xNAwxXFg0x/XFw005UWVRIkdg
cKWTjpBP2dPwVZ4WWC+9aGVd+Gyn1o0CLelf4rEjGoXbAAEgAqeGUxrcIlbjXfbc
mwIDAQAB
-----END PUBLIC KEY-----";

/// Returns `true` inside the child; in the parent runs the child and checks that it passed.
fn in_child(allow_loopback: bool) -> bool {
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    let name = std::thread::current().name().expect("test thread name").to_owned();
    let mut command = Command::new(std::env::current_exe().expect("test binary"));
    command
        .args([name.as_str(), "--exact", "--nocapture"])
        .env(CHILD, "1")
        .env("NO_PROXY", "127.0.0.1")
        .env(SECRET_VAR, uuid::Uuid::new_v4().to_string())
        .env_remove("TAP_ALLOW_LOOPBACK");
    if allow_loopback {
        command.env("TAP_ALLOW_LOOPBACK", "1");
    }
    let output = command.output().expect("run child test");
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

fn signer() -> TapSigner {
    let seed: [u8; 32] = generate(&SystemRandom::new()).expect("random").expose();
    TapSigner::new(SigningKey::from_bytes(&seed), "agent-1", "https://agent.example.com")
}

fn params<T: DeserializeOwned>(url: &str, extra: &Value) -> T {
    let mut all = json!({
        "merchant_url": url, "consumer_id": uuid::Uuid::new_v4().to_string(),
        "country_code": "US", "zip": "94025", "ip_address": "192.0.2.7",
        "user_agent": "agent/1.0", "platform": "macOS",
    });
    all.as_object_mut()
        .expect("object")
        .extend(extra.as_object().expect("object").clone());
    serde_json::from_value(all).expect("tool params")
}

/// Request heads received by a loopback merchant.
struct Merchant {
    url: String,
    requests: Arc<Mutex<Vec<Vec<String>>>>,
}

impl Merchant {
    fn replying(body: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("address"));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&requests);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.expect("accept");
                let mut reader = BufReader::new(&stream);
                let mut head = Vec::new();
                let mut length = 0;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).expect("request head");
                    let line = line.trim_end().to_owned();
                    if line.is_empty() {
                        break;
                    }
                    if let Some((name, value)) = line.split_once(": ")
                        && name.eq_ignore_ascii_case("content-length")
                    {
                        length = value.parse().expect("length");
                    }
                    head.push(line);
                }
                reader.read_exact(&mut vec![0; length]).expect("body");
                log.lock().expect("log").push(head);
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .expect("respond");
            }
        });
        Self { url, requests }
    }

    /// Value of header `name` in every received request.
    fn header(&self, name: &str) -> Vec<Option<String>> {
        let requests = self.requests.lock().expect("log");
        let find = |head: &Vec<String>| {
            head.iter()
                .filter_map(|line| line.split_once(": "))
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.to_owned())
        };
        requests.iter().map(find).collect()
    }
}

fn config(base_url: &str, auth: Option<AuthConfig>) -> MerchantConfig {
    MerchantConfig {
        name: "M".to_owned(),
        base_url: base_url.to_owned(),
        auth,
        ..MerchantConfig::default()
    }
}

fn bearer() -> AuthConfig {
    AuthConfig::Bearer { env_var: SECRET_VAR.to_owned() }
}

fn api_key() -> AuthConfig {
    AuthConfig::ApiKey { header: "X-Api-Key".to_owned(), env_var: SECRET_VAR.to_owned() }
}

/// Runs every merchant-facing function once, each against `target(name)`, and hands the
/// outcome to `check`.
async fn for_every_tool<F>(merchant: &DefaultMerchant, url: &str, mut check: F)
where
    F: FnMut(&'static str, Option<BridgeError>),
{
    let signer = signer();
    let card = json!({"type": "card", "card_number": "4111111111111111", "expiry_month": "12",
                      "expiry_year": "27", "cvv": "123", "cardholder_name": "J"});
    let address = json!({"name": "J", "street": "1 Main", "city": "X", "state": "CA",
                         "postal_code": "94025", "country": "US"});
    let payment = json!({"order_id": "o1", "payment_method": card,
                         "merchant_public_key_pem": PUBLIC_KEY_PEM});
    let subscription = json!({"subscription_id": "sub-1"});
    let subscriptions = DefaultSubscriptionMerchant::new(merchant.clone());
    macro_rules! case {
        ($function:path, $extra:expr) => {
            case!(merchant, $function, $extra)
        };
        ($merchant:expr, $function:path, $extra:expr) => {{
            let outcome = $function(&signer, $merchant, params(url, &$extra)).await;
            check(stringify!($function), outcome.err());
        }};
    }
    case!(tools::checkout_with_tap, json!({"intent": "buy"}));
    case!(tools::browse_merchant, json!({}));
    case!(products::get_products, json!({}));
    case!(products::get_product, json!({"product_id": "p1"}));
    case!(cart::add_to_cart, json!({"product_id": "p1", "quantity": 1}));
    case!(cart::get_cart, json!({"cart_id": "c1"}));
    case!(cart::update_cart_item, json!({"cart_id": "c1", "item_id": "i1", "quantity": 1}));
    case!(cart::remove_from_cart, json!({"cart_id": "c1", "item_id": "i1"}));
    case!(orders::create_order, json!({"cart_id": "c1", "shipping_address": address}));
    case!(orders::get_order, json!({"order_id": "o1"}));
    case!(payment::process_payment, payment);
    case!(payment::process_payment_rate_limited, payment);
    case!(&subscriptions, subs::get_subscription_plans, json!({}));
    case!(&subscriptions, subs::get_subscription_plan, json!({"plan_id": "plan-1"}));
    case!(&subscriptions, subs::create_subscription, json!({"plan_id": "plan-1"}));
    case!(&subscriptions, subs::get_subscription, subscription);
    case!(&subscriptions, subs::update_subscription, subscription);
    case!(&subscriptions, subs::cancel_subscription, subscription);
    case!(&subscriptions, subs::pause_subscription, subscription);
    case!(&subscriptions, subs::resume_subscription, subscription);
    case!(
        &subscriptions,
        subs::report_usage,
        json!({"subscription_id": "sub-1", "metric_id": "m", "quantity": 1})
    );
    case!(&subscriptions, subs::get_usage, subscription);
    case!(
        &subscriptions,
        subs::update_payment_method,
        json!({"subscription_id": "sub-1", "payment_method": card,
               "merchant_public_key_pem": PUBLIC_KEY_PEM})
    );
    case!(&subscriptions, subs::preview_proration, subscription);
}

// #350

#[test]
fn test_every_tool_attaches_the_credential_for_the_configured_origin() {
    if !in_child(true) {
        return;
    }
    let secret = std::env::var(SECRET_VAR).expect("secret");
    for (auth, header, value) in [
        (bearer(), "authorization", format!("Bearer {secret}")),
        (api_key(), "x-api-key", secret.clone()),
    ] {
        let server = Merchant::replying("{}");
        let merchant =
            DefaultMerchant::with_config(config(&server.url, Some(auth))).expect("merchant");
        let mut names = Vec::new();
        block_on(for_every_tool(&merchant, &server.url, |name, _| names.push(name)));
        let sent = server.header(header);
        assert_eq!(sent.len(), names.len(), "{header}: one request per tool");
        for (name, sent) in names.iter().zip(sent) {
            assert_eq!(sent.as_ref(), Some(&value), "{name}: {header}");
        }
    }
}

#[test]
fn test_every_tool_refuses_another_origin_before_sending() {
    if !in_child(true) {
        return;
    }
    let secret = std::env::var(SECRET_VAR).expect("secret");
    let configured = Merchant::replying("{}");
    let other = Merchant::replying("{}");
    let merchant =
        DefaultMerchant::with_config(config(&configured.url, Some(bearer()))).expect("merchant");
    let mut count = 0;
    block_on(for_every_tool(&merchant, &other.url, |name, error| {
        count += 1;
        let error = error.expect(name);
        assert_matches!(error, BridgeError::MerchantConfigError(_), "{name}: {error:?}");
        assert!(!error.to_string().contains(&secret), "{name}: {error}");
    }));
    assert_eq!(count, 24);
    assert_eq!(configured.header("host"), Vec::<Option<String>>::new());
    assert_eq!(other.header("host"), Vec::<Option<String>>::new());
}

#[test]
fn test_every_tool_sends_no_credential_for_a_merchant_without_auth() {
    if !in_child(true) {
        return;
    }
    let server = Merchant::replying("{}");
    block_on(for_every_tool(&DefaultMerchant::new(), &server.url, |_, _| {}));
    for header in ["authorization", "x-api-key"] {
        let sent = server.header(header);
        assert_eq!(sent.len(), 24, "{header}: one request per tool");
        assert!(sent.iter().all(Option::is_none), "{header}");
    }
}

// #352

/// One configuration both constructors must treat alike, in code and as TOML.
fn rejected_configs() -> Vec<(&'static str, MerchantConfig, &'static str)> {
    let valid = || config("https://api.example.com", None);
    let with_auth = |env_var: &str| {
        config(
            "https://api.example.com",
            Some(AuthConfig::Bearer { env_var: env_var.to_owned() }),
        )
    };
    let endpoint = MerchantConfig {
        endpoints: EndpointConfig {
            cart: Some("/a/../cart".to_owned()),
            ..EndpointConfig::default()
        },
        ..valid()
    };
    let mapping = MerchantConfig {
        field_mappings: FieldMappingConfig {
            request: [("consumer_id".to_owned(), "__proto__".to_owned())].into(),
            ..FieldMappingConfig::default()
        },
        ..valid()
    };
    let no_base_url = MerchantConfig { auth: Some(bearer()), ..config("", None) };
    vec![
        (
            "endpoint traversal",
            endpoint,
            "base_url = \"https://api.example.com\"\n[endpoints]\ncart = \"/a/../cart\"",
        ),
        (
            "forbidden field name",
            mapping,
            "base_url = \"https://api.example.com\"\n[field_mappings.request]\nconsumer_id = \
             \"__proto__\"",
        ),
        (
            "plain http",
            config("http://api.example.com", None),
            "base_url = \"http://api.example.com\"",
        ),
        (
            "userinfo",
            config("https://u@api.example.com", None),
            "base_url = \"https://u@api.example.com\"",
        ),
        (
            "auth without base_url",
            no_base_url,
            "base_url = \"\"\n[auth]\ntype = \"bearer\"\nenv_var = \"PR3_ACCEPTANCE_SECRET\"",
        ),
        (
            "reserved env name",
            with_auth("TAP_SIGNING_KEY"),
            "base_url = \"https://api.example.com\"\n[auth]\ntype = \"bearer\"\nenv_var = \
             \"TAP_SIGNING_KEY\"",
        ),
    ]
}

#[test]
fn test_with_config_rejects_what_from_toml_rejects() {
    for (case, config, toml) in rejected_configs() {
        let built = DefaultMerchant::with_config(config);
        assert_matches!(built, Err(BridgeError::MerchantConfigError(_)), "{case}");
        let parsed = DefaultMerchant::from_toml(&format!("name = \"M\"\n{toml}"));
        assert_matches!(parsed, Err(BridgeError::MerchantConfigError(_)), "{case}");
    }
}

#[test]
fn test_with_config_accepts_a_valid_and_the_default_configuration() {
    for config in [MerchantConfig::default(), config("https://api.example.com", Some(bearer()))] {
        DefaultMerchant::with_config(config).expect("valid configuration");
    }
}

fn loads(base_url: &str) -> [bool; 2] {
    [
        DefaultMerchant::with_config(config(base_url, None)).is_ok(),
        DefaultMerchant::from_toml(&format!("name = \"M\"\nbase_url = \"{base_url}\"")).is_ok(),
    ]
}

#[test]
fn test_loopback_base_url_is_accepted_only_with_the_escape_hatch() {
    let local = [
        "http://127.0.0.1:8080",
        "http://localhost:8080",
        "https://127.0.0.1",
        "https://localhost",
    ];
    if !in_child(true) {
        return;
    }
    for url in local {
        assert_eq!(loads(url), [true, true], "{url}");
    }
    for url in ["http://api.example.com", "https://0.0.0.0", "http://[::1]:8080"] {
        assert_eq!(loads(url), [false, false], "{url}");
    }
}

#[test]
fn test_loopback_base_url_is_rejected_without_the_escape_hatch() {
    if !in_child(false) {
        return;
    }
    for url in ["http://127.0.0.1:8080", "http://localhost:8080", "https://127.0.0.1"] {
        assert_eq!(loads(url), [false, false], "{url}");
    }
}

// #356

#[test]
fn test_product_catalog_is_read_with_per_page_only() {
    if !in_child(true) {
        return;
    }
    let get = |body: &'static str| {
        let server = Merchant::replying(body);
        block_on(products::get_products(
            &signer(),
            &DefaultMerchant::new(),
            params(&server.url, &json!({})),
        ))
    };
    let catalog = get(r#"{"products": [], "total": 0, "page": 1, "per_page": 7}"#);
    assert_eq!(catalog.expect("per_page").per_page, 7);
    let camel = get(r#"{"products": [], "total": 0, "page": 1, "perPage": 7}"#);
    assert!(camel.is_err(), "{camel:?}");
}
