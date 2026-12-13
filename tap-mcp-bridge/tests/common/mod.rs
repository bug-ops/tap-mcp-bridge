//! Loopback merchant shared by the PR1 acceptance tests.
//!
//! Loopback merchants need `TAP_ALLOW_LOOPBACK=1`. Setting it in-process is `unsafe`, so every
//! test re-runs itself in a child process that has the variable.

use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    process::Command,
    sync::{Arc, Mutex},
    time::Duration,
};

use ed25519_dalek::SigningKey;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tap_mcp_bridge::tap::TapSigner;

const CHILD: &str = "TAP_ACCEPTANCE_CHILD";

/// Returns `true` inside the child; in the parent runs the child and checks that it passed.
pub fn in_child() -> bool {
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    let name = std::thread::current().name().expect("test thread name").to_owned();
    let output = Command::new(std::env::current_exe().expect("test binary"))
        .args([name.as_str(), "--exact", "--nocapture"])
        .env(CHILD, "1")
        .env("TAP_ALLOW_LOOPBACK", "1")
        .env("NO_PROXY", "127.0.0.1")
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

pub fn block_on<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(future)
}

pub fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

pub fn signer() -> TapSigner {
    TapSigner::new(signing_key(), "agent-1", "https://agent.example.com")
}

/// Tool parameters for `url`, with consumer context and the fields of `extra`.
pub fn params<T: DeserializeOwned>(url: &str, extra: &Value) -> T {
    let mut all = json!({
        "merchant_url": url, "consumer_id": "user-1", "country_code": "US", "zip": "94025",
        "ip_address": "192.0.2.7", "user_agent": "agent/1.0", "platform": "macOS",
    });
    all.as_object_mut()
        .expect("object")
        .extend(extra.as_object().expect("object").clone());
    serde_json::from_value(all).expect("tool params")
}

#[derive(Debug, Clone)]
pub struct Request {
    /// Request line, headers and body exactly as received.
    pub raw: String,
}

/// What the merchant does after it has read a request.
pub enum Action {
    /// Answers, declaring `missing` more body bytes than are sent; if any are missing the
    /// connection stays open.
    Reply { status: u16, body: String, missing: usize },
    /// Closes the connection without answering.
    Drop,
}

pub struct Merchant {
    pub url: String,
    requests: Arc<Mutex<Vec<Request>>>,
}

impl Merchant {
    pub fn start<F: Fn(usize) -> Action + Send + 'static>(respond: F) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("address"));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&requests);
        std::thread::spawn(move || {
            let mut stalled = Vec::new();
            for (index, stream) in listener.incoming().enumerate() {
                let mut stream = stream.expect("accept");
                log.lock().expect("log").push(read_request(&stream));
                match respond(index) {
                    Action::Reply { status, body, missing } => {
                        send(&mut stream, status, body.len() + missing, &body);
                        if missing > 0 {
                            stalled.push(stream);
                        }
                    }
                    Action::Drop => {}
                }
            }
        });
        Self { url, requests }
    }

    pub fn replying(status: u16, body: &'static str) -> Self {
        Self::start(move |_| Action::Reply { status, body: body.to_owned(), missing: 0 })
    }

    pub fn requests(&self) -> Vec<Request> {
        self.requests.lock().expect("log").clone()
    }

    pub fn single(&self) -> Request {
        let requests = self.requests();
        assert_eq!(requests.len(), 1, "expected exactly one request");
        requests[0].clone()
    }
}

fn read_request(stream: &TcpStream) -> Request {
    stream.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    let mut reader = BufReader::new(stream);
    let mut raw = String::new();
    let mut length = 0;
    loop {
        let start = raw.len();
        reader.read_line(&mut raw).expect("request head");
        let line = raw.split_at(start).1.trim_end();
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(": ")
            && name.eq_ignore_ascii_case("content-length")
        {
            length = value.parse().expect("content length");
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).expect("body");
    raw.push_str(&String::from_utf8(body).expect("UTF-8 body"));
    Request { raw }
}

fn send(stream: &mut TcpStream, status: u16, length: usize, body: &str) {
    let head =
        format!("HTTP/1.1 {status} X\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n");
    // The client may hang up early.
    drop(
        stream
            .write_all(head.as_bytes())
            .and_then(|()| stream.write_all(body.as_bytes())),
    );
}
