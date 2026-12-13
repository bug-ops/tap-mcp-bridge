//! Acceptance tests for `OAuth2` client-credentials merchant authentication (#362).
//!
//! Loopback servers need `TAP_ALLOW_LOOPBACK=1`. Setting it in-process is `unsafe`, so every
//! test re-runs itself in a child process.

use std::{
    assert_matches,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    process::Command,
    sync::{Arc, Mutex},
    time::Duration,
};

use aws_lc_rs::rand::{SystemRandom, generate};
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::SigningKey;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tap_mcp_bridge::{
    BridgeError, DefaultMerchant,
    error::{NonSuccessStatus, TokenFailure},
    mcp::{cart, orders},
    merchant::{AuthConfig, MerchantConfig},
    reliability::is_retryable,
    tap::TapSigner,
};

const CHILD: &str = "PR4_ACCEPTANCE_CHILD";
const SECRET_VAR: &str = "PR4_CLIENT_SECRET";
const CLIENT_ID: &str = "agent id:+&";

/// Returns `true` inside the child; in the parent runs the child and checks that it passed.
fn in_child() -> bool {
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    let name = std::thread::current().name().expect("test thread name").to_owned();
    let output = Command::new(std::env::current_exe().expect("test binary"))
        .args([name.as_str(), "--exact", "--nocapture"])
        .env(CHILD, "1")
        .env("TAP_ALLOW_LOOPBACK", "1")
        .env("NO_PROXY", "127.0.0.1")
        // Characters that must be form-encoded before Basic authentication.
        .env(SECRET_VAR, format!("{} :+&%=", uuid::Uuid::new_v4().simple()))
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

fn client_secret() -> String {
    std::env::var(SECRET_VAR).expect("client secret")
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
        "merchant_url": url, "consumer_id": "user-1", "country_code": "US", "zip": "94025",
        "ip_address": "192.0.2.7", "user_agent": "agent/1.0", "platform": "macOS",
    });
    all.as_object_mut()
        .expect("object")
        .extend(extra.as_object().expect("object").clone());
    serde_json::from_value(all).expect("tool params")
}

#[derive(Clone)]
struct Request {
    head: Vec<String>,
    body: String,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.head
            .iter()
            .filter_map(|line| line.split_once(": "))
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value)
    }
}

struct Reply {
    status: u16,
    body: String,
    delay: Duration,
    location: Option<String>,
    /// Bytes declared but never sent before the connection closes.
    missing: usize,
}

fn reply(status: u16, body: impl Into<String>) -> Reply {
    Reply { status, body: body.into(), delay: Duration::ZERO, location: None, missing: 0 }
}

/// Loopback server that handles each connection on its own thread.
struct Server {
    url: String,
    requests: Arc<Mutex<Vec<Request>>>,
}

impl Server {
    fn start<F: Fn(&Request, usize) -> Reply + Send + Sync + 'static>(respond: F) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("address"));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&requests);
        let respond = Arc::new(respond);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.expect("accept");
                let log = Arc::clone(&log);
                let respond = Arc::clone(&respond);
                std::thread::spawn(move || {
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
                    let mut body = vec![0; length];
                    reader.read_exact(&mut body).expect("body");
                    let request =
                        Request { head, body: String::from_utf8_lossy(&body).into_owned() };
                    let index = {
                        let mut log = log.lock().expect("log");
                        log.push(request.clone());
                        log.len() - 1
                    };
                    let Reply { status, body, delay, location, missing } = respond(&request, index);
                    std::thread::sleep(delay);
                    let location =
                        location.map_or_else(String::new, |url| format!("Location: {url}\r\n"));
                    drop(write!(
                        stream,
                        "HTTP/1.1 {status} X\r\n{location}Content-Length: {}\r\nConnection: \
                         close\r\n\r\n{body}",
                        body.len() + missing
                    ));
                });
            }
        });
        Self { url, requests }
    }

    fn merchant() -> Self {
        Self::start(|_, _| reply(200, "{}"))
    }

    fn requests(&self) -> Vec<Request> {
        self.requests.lock().expect("log").clone()
    }

    fn bearers(&self) -> Vec<String> {
        self.requests()
            .iter()
            .map(|r| r.header("authorization").expect("Authorization").to_owned())
            .collect()
    }
}

fn token_body(token: &str, expires_in: Option<u64>) -> String {
    let mut body = json!({"access_token": token, "token_type": "Bearer"});
    if let Some(expires_in) = expires_in {
        body["expires_in"] = expires_in.into();
    }
    body.to_string()
}

/// Token endpoint issuing `<prefix>-<n>` to its n-th request.
fn issuer(prefix: &str, expires_in: Option<u64>) -> Server {
    let prefix = prefix.to_owned();
    Server::start(move |_, n| reply(200, token_body(&format!("{prefix}-{n}"), expires_in)))
}

fn prefix() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

fn oauth2(token_url: &str, base_url: &str, scope: Option<&str>) -> DefaultMerchant {
    DefaultMerchant::with_config(MerchantConfig {
        name: "M".to_owned(),
        base_url: base_url.to_owned(),
        auth: Some(AuthConfig::OAuth2ClientCredentials {
            token_url: format!("{token_url}/oauth/token"),
            client_id: CLIENT_ID.to_owned(),
            client_secret_env: SECRET_VAR.to_owned(),
            scope: scope.map(ToOwned::to_owned),
        }),
        ..MerchantConfig::default()
    })
    .expect("oauth2 merchant")
}

async fn read(merchant: &DefaultMerchant, url: &str) -> BridgeError {
    cart::get_cart(&signer(), merchant, params(url, &json!({"cart_id": "c1"})))
        .await
        .expect_err("the mock merchant sends no cart")
}

async fn write(merchant: &DefaultMerchant, url: &str) -> BridgeError {
    let item = json!({"product_id": "p1", "quantity": 1});
    cart::add_to_cart(&signer(), merchant, params(url, &item))
        .await
        .expect_err("the mock merchant sends no cart")
}

fn form(text: &str) -> Vec<(String, String)> {
    url::form_urlencoded::parse(text.as_bytes()).into_owned().collect()
}

#[test]
fn test_token_request_follows_client_credentials_with_basic_authentication() {
    if !in_child() {
        return;
    }
    for (scope, expected) in [
        (None, vec![("grant_type", "client_credentials")]),
        (Some("read write:cart"), vec![
            ("grant_type", "client_credentials"),
            ("scope", "read write:cart"),
        ]),
    ] {
        let tokens = issuer(&prefix(), Some(3600));
        let merchant = Server::merchant();
        drop(block_on(read(&oauth2(&tokens.url, &merchant.url, scope), &merchant.url)));
        let request = tokens.requests().pop().expect("token request");
        assert!(request.head[0].starts_with("POST /oauth/token "), "{}", request.head[0]);
        assert_eq!(request.header("content-type"), Some("application/x-www-form-urlencoded"));
        let expected: Vec<(String, String)> =
            expected.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect();
        assert_eq!(form(&request.body), expected);
        let basic = request.header("authorization").expect("Basic");
        let decoded = STANDARD
            .decode(basic.strip_prefix("Basic ").expect("Basic scheme"))
            .expect("base64");
        let decoded = String::from_utf8(decoded).expect("ascii");
        let (id, secret) = decoded.split_once(':').expect("id:secret");
        let plain = |encoded: &str| form(&format!("v={encoded}"))[0].1.clone();
        assert!(!id.contains(' ') && !secret.contains(' '), "credentials are not form-encoded");
        assert_eq!(plain(id), CLIENT_ID);
        assert_eq!(plain(secret), client_secret());
    }
}

#[test]
fn test_token_is_sent_only_to_the_merchant_and_the_secret_only_to_the_token_endpoint() {
    if !in_child() {
        return;
    }
    let token = prefix();
    let tokens = issuer(&token, Some(3600));
    let server = Server::merchant();
    let merchant = oauth2(&tokens.url, &server.url, None);
    block_on(async {
        drop(read(&merchant, &server.url).await);
        drop(write(&merchant, &server.url).await);
    });
    assert_eq!(server.bearers(), [format!("Bearer {token}-0"), format!("Bearer {token}-0")]);
    for request in server.requests() {
        let all = format!("{}\n{}", request.head.join("\n"), request.body);
        assert!(!all.contains(&client_secret()), "client secret sent to the merchant");
    }
    let debug = format!("{merchant:?}");
    assert!(
        !debug.contains(&token) && !debug.contains(&client_secret()),
        "Debug exposes a credential"
    );
}

#[test]
fn test_token_is_cached_and_shared_by_clones_of_the_merchant() {
    if !in_child() {
        return;
    }
    let tokens = issuer(&prefix(), Some(3600));
    let server = Server::merchant();
    let merchant = oauth2(&tokens.url, &server.url, None);
    let clone = merchant.clone();
    block_on(async {
        drop(read(&merchant, &server.url).await);
        drop(read(&clone, &server.url).await);
        drop(write(&merchant, &server.url).await);
    });
    assert_eq!(tokens.requests().len(), 1);
    assert_eq!(server.requests().len(), 3);
}

#[test]
fn test_concurrent_calls_share_one_token_request() {
    if !in_child() {
        return;
    }
    let token = prefix();
    let body = token_body(&token, Some(3600));
    let tokens = Server::start(move |_, _| Reply {
        delay: Duration::from_millis(300),
        ..reply(200, body.clone())
    });
    let server = Server::merchant();
    let merchant = oauth2(&tokens.url, &server.url, None);
    let clone = merchant.clone();
    block_on(async {
        drop(tokio::join!(
            read(&merchant, &server.url),
            read(&clone, &server.url),
            write(&merchant, &server.url),
            write(&clone, &server.url),
        ));
    });
    assert_eq!(tokens.requests().len(), 1);
    assert_eq!(server.bearers(), vec![format!("Bearer {token}"); 4]);
}

#[test]
fn test_token_without_more_than_a_minute_of_life_is_not_cached() {
    if !in_child() {
        return;
    }
    for expires_in in [None, Some(0), Some(30), Some(60)] {
        let tokens = issuer(&prefix(), expires_in);
        let server = Server::merchant();
        let merchant = oauth2(&tokens.url, &server.url, None);
        block_on(async {
            drop(read(&merchant, &server.url).await);
            drop(read(&merchant, &server.url).await);
        });
        assert_eq!(tokens.requests().len(), 2, "expires_in {expires_in:?}");
    }
}

#[test]
fn test_cached_token_is_refreshed_a_minute_before_it_expires() {
    if !in_child() {
        return;
    }
    let tokens = issuer(&prefix(), Some(61));
    let server = Server::merchant();
    let merchant = oauth2(&tokens.url, &server.url, None);
    block_on(async {
        drop(read(&merchant, &server.url).await);
        tokio::time::sleep(Duration::from_millis(1200)).await;
        drop(read(&merchant, &server.url).await);
    });
    assert_eq!(tokens.requests().len(), 2);
}

#[test]
fn test_merchant_401_drops_the_token_without_repeating_the_call() {
    if !in_child() {
        return;
    }
    for (status, fetched) in [(401, 2), (403, 1)] {
        let token = prefix();
        let tokens = issuer(&token, Some(3600));
        let server = Server::start(move |_, n| reply(if n == 0 { status } else { 200 }, "{}"));
        let merchant = oauth2(&tokens.url, &server.url, None);
        block_on(async {
            let error = read(&merchant, &server.url).await;
            assert_matches!(error, BridgeError::MerchantStatus { .. }, "{error:?}");
            assert_eq!(server.requests().len(), 1, "{status}: no automatic retry");
            drop(read(&merchant, &server.url).await);
        });
        assert_eq!(tokens.requests().len(), fetched, "{status}");
        assert_eq!(server.bearers()[1], format!("Bearer {token}-{}", fetched - 1), "{status}");
    }
}

#[test]
fn test_late_401_for_an_old_token_keeps_the_newer_one() {
    if !in_child() {
        return;
    }
    let tokens = issuer(&prefix(), Some(3600));
    // `get_order` is refused late, the first cart read at once.
    let carts = Mutex::new(0);
    let server = Server::start(move |request, _| {
        if request.head[0].contains("/orders/") {
            return Reply { delay: Duration::from_millis(800), ..reply(401, "{}") };
        }
        let mut carts = carts.lock().expect("count");
        *carts += 1;
        reply(if *carts == 1 { 401 } else { 200 }, "{}")
    });
    let merchant = oauth2(&tokens.url, &server.url, None);
    block_on(async {
        let signer = signer();
        let order = params(&server.url, &json!({"order_id": "o1"}));
        let (late, ()) = tokio::join!(orders::get_order(&signer, &merchant, order), async {
            drop(read(&merchant, &server.url).await);
            drop(read(&merchant, &server.url).await);
        });
        drop(late.expect_err("401"));
        drop(read(&merchant, &server.url).await);
    });
    assert_eq!(tokens.requests().len(), 2);
}

/// Runs a read and a write against a token endpoint and requires `expected` from both.
async fn assert_token_failure(tokens: &Server, expected: TokenFailure, forbidden: &str) {
    let server = Server::merchant();
    let merchant = oauth2(&tokens.url, &server.url, None);
    let before = tokens.requests().len();
    for error in [read(&merchant, &server.url).await, write(&merchant, &server.url).await] {
        assert_matches!(
            error,
            BridgeError::TokenEndpoint { failure } if failure == expected,
            "{expected:?}: {error:?}"
        );
        assert!(!is_retryable(&error), "{error:?}");
        for text in [error.to_string(), format!("{error:?}")] {
            assert!(!text.contains(forbidden), "the error echoes the token response");
            assert!(!text.contains(&client_secret()), "the error exposes the client secret");
        }
    }
    assert!(server.requests().is_empty(), "no merchant request without a token");
    if !tokens.requests().is_empty() {
        assert_eq!(tokens.requests().len() - before, 2, "one token request per call");
    }
}

#[test]
fn test_token_endpoint_status_is_reported_without_its_body() {
    if !in_child() {
        return;
    }
    for status in [400, 401, 500, 503] {
        let marker = prefix();
        let body = marker.clone();
        let tokens = Server::start(move |_, _| reply(status, body.clone()));
        let status = NonSuccessStatus::try_from(status).expect("non-success");
        block_on(assert_token_failure(&tokens, TokenFailure::Status(status), &marker));
    }
}

#[test]
fn test_token_endpoint_redirect_is_not_followed() {
    if !in_child() {
        return;
    }
    let target = issuer(&prefix(), Some(3600));
    let location = format!("{}/oauth/token", target.url);
    let marker = location.clone();
    let tokens =
        Server::start(move |_, _| Reply { location: Some(location.clone()), ..reply(307, "") });
    let status = NonSuccessStatus::try_from(307).expect("non-success");
    block_on(assert_token_failure(&tokens, TokenFailure::Status(status), &marker));
    assert!(target.requests().is_empty());
}

#[test]
fn test_unusable_token_responses_are_classified() {
    if !in_child() {
        return;
    }
    let marker = prefix();
    let cases = [
        (format!("not json {marker}"), TokenFailure::Malformed),
        (
            json!({"token_type": "Bearer", "note": marker}).to_string(),
            TokenFailure::Malformed,
        ),
        (
            json!({"access_token": format!("{marker}\r\nX: y"), "token_type": "Bearer"})
                .to_string(),
            TokenFailure::Malformed,
        ),
        (
            json!({"access_token": marker, "token_type": "mac"}).to_string(),
            TokenFailure::NotBearer,
        ),
    ];
    for (body, expected) in cases {
        let tokens = Server::start(move |_, _| reply(200, body.clone()));
        block_on(assert_token_failure(&tokens, expected, &marker));
    }
}

#[test]
fn test_truncated_token_response_is_a_transport_failure() {
    if !in_child() {
        return;
    }
    let marker = prefix();
    let body = token_body(&marker, Some(3600));
    let tokens = Server::start(move |_, _| Reply { missing: 16, ..reply(200, body.clone()) });
    block_on(assert_token_failure(&tokens, TokenFailure::Transport, &marker));
}

#[test]
fn test_unreachable_token_endpoint_is_a_transport_failure() {
    if !in_child() {
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("address"));
    drop(listener);
    let tokens = Server { url, requests: Arc::default() };
    block_on(assert_token_failure(&tokens, TokenFailure::Transport, &client_secret()));
}

#[test]
fn test_token_type_is_compared_without_case() {
    if !in_child() {
        return;
    }
    let token = prefix();
    let body = json!({"access_token": token, "token_type": "bEaReR"}).to_string();
    let tokens = Server::start(move |_, _| reply(200, body.clone()));
    let server = Server::merchant();
    drop(block_on(read(&oauth2(&tokens.url, &server.url, None), &server.url)));
    assert_eq!(server.bearers(), [format!("Bearer {token}")]);
}

#[test]
fn test_no_token_is_requested_for_another_origin_or_without_a_secret() {
    if !in_child() {
        return;
    }
    let tokens = issuer(&prefix(), Some(3600));
    let configured = Server::merchant();
    let other = Server::merchant();
    let merchant = oauth2(&tokens.url, &configured.url, None);
    let unset = DefaultMerchant::with_config(MerchantConfig {
        name: "M".to_owned(),
        base_url: configured.url.clone(),
        auth: Some(AuthConfig::OAuth2ClientCredentials {
            token_url: format!("{}/oauth/token", tokens.url),
            client_id: CLIENT_ID.to_owned(),
            client_secret_env: "PR4_UNSET_SECRET".to_owned(),
            scope: None,
        }),
        ..MerchantConfig::default()
    })
    .expect("oauth2 merchant");
    block_on(async {
        for error in [read(&merchant, &other.url).await, read(&unset, &configured.url).await] {
            assert_matches!(error, BridgeError::MerchantConfigError(_), "{error:?}");
        }
    });
    assert!(tokens.requests().is_empty());
    assert!(configured.requests().is_empty() && other.requests().is_empty());
}

// Critic N3

#[test]
fn test_token_failure_status_cannot_hold_a_success_status() {
    for status in 200..300 {
        assert!(NonSuccessStatus::try_from(status).is_err(), "{status}");
    }
    for status in [199, 300, 401, 599] {
        let held = NonSuccessStatus::try_from(status).expect("non-success");
        assert_eq!(u16::from(held), status);
    }
}
