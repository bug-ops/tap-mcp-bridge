//! Acceptance tests for the `rmcp` 3.13 upgrade (#357) and the startup error redaction (#369).

mod common;

use std::{
    io::{BufRead, BufReader, Read, Write},
    process::{Child, ChildStdin, ExitStatus, Stdio},
    sync::mpsc::{Receiver, channel},
    thread::JoinHandle,
    time::{Duration, Instant},
};

use common::server_command;
use serde_json::{Value, json};

/// `tools/list` result captured before the upgrade. A difference must be explained, not
/// re-captured.
const TOOLS_LIST: &str = include_str!("golden/tools_list.json");

/// `rmcp::transport::async_rw::DEFAULT_MAX_LINE_LENGTH`, newline included.
const MAX_LINE: usize = 16 * 1024 * 1024;

const RESPONSE_TIMEOUT: Duration = Duration::from_secs(20);
const EXIT_TIMEOUT: Duration = Duration::from_secs(5);

struct Server {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: Receiver<String>,
    stderr: Option<JoinHandle<String>>,
}

impl Server {
    fn start(rust_log: &str) -> Self {
        let key = format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple());
        let mut child = server_command()
            .env("TAP_SIGNING_KEY", key)
            .env("RUST_LOG", rust_log)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn server");
        let stdin = child.stdin.take();
        let lines = BufReader::new(child.stdout.take().expect("stdout")).lines();
        let (sender, stdout) = channel();
        std::thread::spawn(move || {
            for line in lines.map_while(Result::ok) {
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        let mut errors = child.stderr.take().expect("stderr");
        let stderr = std::thread::spawn(move || {
            let mut text = String::new();
            errors.read_to_string(&mut text).expect("stderr");
            text
        });
        Self { child, stdin, stdout, stderr: Some(stderr) }
    }

    fn initialized() -> Self {
        let mut server = Self::start("off");
        server.send(&json!({"jsonrpc": "2.0", "id": "init", "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                       "clientInfo": {"name": "pr5", "version": "0"}}}));
        assert_eq!(server.receive()["id"], "init");
        server.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
        server
    }

    fn write(&mut self, bytes: &[u8]) {
        let stdin = self.stdin.as_mut().expect("stdin open");
        stdin.write_all(bytes).expect("write");
        stdin.flush().expect("flush");
    }

    fn send_line(&mut self, line: &[u8]) {
        self.write(line);
        self.write(b"\n");
    }

    fn send(&mut self, message: &Value) {
        self.send_line(message.to_string().as_bytes());
    }

    fn receive(&mut self) -> Value {
        let line = self.stdout.recv_timeout(RESPONSE_TIMEOUT).expect("response");
        serde_json::from_str(&line).expect("JSON-RPC message")
    }

    fn call(&mut self, id: u32, tool: &str, arguments: &Value) -> Value {
        self.send(&json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
                          "params": {"name": tool, "arguments": arguments}}));
        let response = self.receive();
        assert_eq!(response["id"], id, "{response}");
        response
    }

    /// Sends a ping and returns every message received up to its answer.
    fn ping(&mut self) -> Vec<Value> {
        self.send(&json!({"jsonrpc": "2.0", "id": "ping", "method": "ping"}));
        let mut messages = Vec::new();
        loop {
            let message = self.receive();
            let done = message["id"] == "ping";
            messages.push(message);
            if done {
                return messages;
            }
        }
    }

    fn wait_exit(&mut self) -> ExitStatus {
        let deadline = Instant::now() + EXIT_TIMEOUT;
        loop {
            if let Some(status) = self.child.try_wait().expect("child status") {
                return status;
            }
            assert!(Instant::now() < deadline, "the server did not exit within {EXIT_TIMEOUT:?}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn close(&mut self) -> ExitStatus {
        drop(self.stdin.take());
        self.wait_exit()
    }

    fn stderr(&mut self) -> String {
        self.stderr.take().expect("read once").join().expect("stderr reader")
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        drop(self.child.kill());
        drop(self.child.wait());
    }
}

fn assert_tool_succeeded(response: &Value) {
    assert!(response["result"]["content"].is_array(), "{response}");
}

/// A `verify_agent_identity` call with null arguments, padded to `length` bytes, newline included.
fn padded_call(id: u32, length: usize) -> Vec<u8> {
    let head = format!(
        r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"verify_agent_identity","arguments":null,"_meta":{{"pad":""#
    );
    let tail = r#""}}}"#;
    let mut line = head.into_bytes();
    line.resize(length - tail.len() - 1, b'a');
    line.extend_from_slice(tail.as_bytes());
    line.push(b'\n');
    assert_eq!(line.len(), length);
    line
}

// Characterization: passes before the upgrade and must still pass after it.
#[test]
fn test_tools_list_is_unchanged_by_the_upgrade() {
    let mut server = Server::initialized();
    server.send(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}));
    let response = server.receive();
    let expected: Value = serde_json::from_str(TOOLS_LIST).expect("golden");

    let names = |result: &Value| -> Vec<Value> {
        result["tools"]
            .as_array()
            .expect("tools")
            .iter()
            .map(|t| t["name"].clone())
            .collect()
    };
    assert_eq!(names(&response["result"]), names(&expected));
    for (actual, golden) in response["result"]["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .zip(expected["tools"].as_array().expect("golden tools"))
    {
        assert_eq!(actual, golden, "tool {} changed", golden["name"]);
    }
}

#[test]
fn test_null_arguments_answer_like_empty_arguments_for_every_tool() {
    let golden: Value = serde_json::from_str(TOOLS_LIST).expect("golden");
    let mut server = Server::initialized();

    for tool in golden["tools"].as_array().expect("tools") {
        let tool = tool["name"].as_str().expect("name");
        let empty = server.call(1, tool, &json!({}));
        let null = server.call(1, tool, &Value::Null);
        if empty["result"].is_object() {
            assert_tool_succeeded(&null);
            assert_eq!(null["result"]["isError"], empty["result"]["isError"], "{tool}: {null}");
        } else {
            assert_eq!(null, empty, "{tool}");
        }
    }
}

#[test]
fn test_null_arguments_call_keeps_its_id() {
    let mut server = Server::initialized();
    let ids = [
        json!(0),
        json!(-1),
        json!(i64::MAX),
        json!("9007199254740993"),
        json!("a \"b\" / \u{e9}"),
    ];

    for id in ids {
        server.send(&json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {"name": "verify_agent_identity", "arguments": null}}));
        let response = server.receive();
        assert_eq!(response["id"], id, "{response}");
        assert_tool_succeeded(&response);
    }
}

#[test]
fn test_null_arguments_are_accepted_in_any_json_layout() {
    let lines = [
        // Whitespace around the value and a CRLF line ending.
        "{ \"jsonrpc\" : \"2.0\", \"id\" : 1, \"method\" : \"tools/call\", \"params\" : { \
         \"name\" : \"verify_agent_identity\", \"arguments\" :\t null } }\r",
        // `method` last and `arguments` first.
        r#"{"params":{"arguments":null,"name":"verify_agent_identity"},"id":1,"jsonrpc":"2.0","method":"tools/call"}"#,
        // An escaped method name and an escaped key.
        r#"{"jsonrpc":"2.0","id":1,"method":"tools\/call","params":{"name":"verify_agent_identity","arguments":null}}"#,
        // A second `arguments: null` that is not the tool arguments.
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":{"arguments":null},"name":"verify_agent_identity","arguments":null}}"#,
    ];
    let mut server = Server::initialized();

    for line in lines {
        server.send_line(line.as_bytes());
        let response = server.receive();
        assert_eq!(response["id"], 1, "{line}: {response}");
        assert_tool_succeeded(&response);
    }
}

#[test]
fn test_null_retry_params_are_treated_as_absent() {
    let name = r#""name":"verify_agent_identity""#;
    let params = [
        format!(r#"{name},"inputResponses":null"#),
        format!(r#"{name},"requestState":null"#),
        format!(r#""requestState":null,{name}"#),
        format!("\"inputResponses\" : null , {name} , \"requestState\"\t:\tnull "),
        format!(r#"{name},"inputResponses":null,"requestState":null"#),
        format!(r#""requestState":null,"inputResponses":null,"arguments":null,{name}"#),
        format!(r#"{name},"arguments":{{}},"request\u0053tate":null,"_meta":{{}}"#),
    ];
    let mut server = Server::initialized();

    for params in params {
        let line =
            format!(r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{{params}}}}}"#);
        server.send_line(line.as_bytes());
        let response = server.receive();
        assert_eq!(response["id"], 1, "{line}: {response}");
        assert_tool_succeeded(&response);
    }
}

#[test]
fn test_line_that_is_not_one_json_object_is_not_repaired() {
    let call = r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"verify_agent_identity","arguments":null}}"#;
    let duplicate_key = r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"verify_agent_identity","arguments":null,"arguments":null}}"#;
    let lines = [
        format!("{call} trailing").into_bytes(),
        format!("{call}{call}").into_bytes(),
        format!("[{call}]").into_bytes(),
        duplicate_key.as_bytes().to_vec(),
        [b"\xff\xfe".as_slice(), call.as_bytes()].concat(),
    ];

    for line in lines {
        let mut server = Server::initialized();
        server.send_line(&line);
        for message in server.ping() {
            assert!(
                message["id"] != 7 || message["result"].is_null(),
                "{} was executed: {message}",
                String::from_utf8_lossy(&line)
            );
        }
    }
}

#[test]
fn test_null_arguments_call_as_long_as_the_line_limit_is_answered() {
    let mut server = Server::initialized();
    server.write(&padded_call(1, MAX_LINE));
    let response = server.receive();
    assert_eq!(response["id"], 1, "{response}");
    assert_tool_succeeded(&response);
}

// Characterization: the SDK rejects an over-long request and keeps the session open.
#[test]
fn test_line_over_the_limit_is_rejected_and_the_server_keeps_serving() {
    let mut server = Server::initialized();
    server.write(&padded_call(1, MAX_LINE + 16));
    let response = server.receive();
    assert_eq!(response["id"], 1, "{response}");
    assert_eq!(response["error"]["code"], -32600, "{response}");

    let next = server.call(2, "verify_agent_identity", &json!({}));
    assert_tool_succeeded(&next);
}

#[test]
fn test_server_keeps_serving_after_a_long_line_of_garbage() {
    let mut server = Server::initialized();
    server.send_line(&vec![b'a'; 2 * MAX_LINE]);
    let response = server.call(1, "verify_agent_identity", &Value::Null);
    assert_tool_succeeded(&response);
}

#[test]
fn test_closing_stdin_ends_the_server() {
    let mut server = Server::initialized();
    assert!(server.close().success());
}

// Characterization: before `initialize` the status is a failure, so only the exit matters.
#[test]
fn test_closing_stdin_before_initialize_ends_the_server() {
    Server::start("off").close();
}

#[test]
fn test_closing_stdin_after_an_unterminated_line_ends_the_server() {
    let mut server = Server::initialized();
    server.write(br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","#);
    assert!(server.close().success());
}

#[test]
fn test_closing_stdin_after_a_newline_free_flood_ends_the_server() {
    let mut server = Server::initialized();
    server.write(&vec![b'a'; 2 * MAX_LINE]);
    assert!(server.close().success());
}

#[test]
fn test_startup_error_does_not_echo_the_first_message() {
    for rust_log in ["off", "trace"] {
        for kind in ["result", "error"] {
            let marker = uuid::Uuid::new_v4().simple().to_string();
            let body = if kind == "result" {
                json!({"note": marker})
            } else {
                json!({"code": -32000, "message": marker, "data": {"note": marker}})
            };
            let mut message = json!({"jsonrpc": "2.0", "id": 1});
            message[kind] = body;

            let mut server = Server::start(rust_log);
            server.send(&message);
            let status = server.close();
            let stderr = server.stderr();
            let stdout: String = server.stdout.iter().collect();

            assert!(!status.success(), "a {kind} is not an initialize request");
            assert!(!stderr.contains(&marker), "{kind}, RUST_LOG={rust_log}: {stderr}");
            assert!(!stdout.contains(&marker), "{kind}, RUST_LOG={rust_log}: {stdout}");
            assert!(stderr.to_lowercase().contains("initializ"), "unnamed failure: {stderr}");
        }
    }
}

// Characterization: the pump must not keep the process alive once startup has failed.
#[test]
fn test_rejected_first_message_ends_the_server_with_stdin_open() {
    let mut server = Server::start("off");
    server.send(&json!({"jsonrpc": "2.0", "id": 1, "result": {}}));
    assert!(!server.wait_exit().success());
}
