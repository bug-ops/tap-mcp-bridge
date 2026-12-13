//! `rmcp` 3.13 rejects `tools/call` with `"arguments": null`; the stdin filter normalises it.

mod common;

use std::{
    io::{BufRead, BufReader, Write},
    process::Stdio,
    sync::mpsc::channel,
    time::Duration,
};

use common::server_command;
use serde_json::{Value, json};

#[test]
fn test_tool_call_with_null_arguments_is_answered() {
    let mut server = server_command()
        .env("RUST_LOG", "off")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn server");
    let mut stdin = server.stdin.take().expect("stdin");
    let stdout = BufReader::new(server.stdout.take().expect("stdout"));
    let (sender, lines) = channel();
    std::thread::spawn(move || {
        for line in stdout.lines().map_while(Result::ok) {
            if sender.send(line).is_err() {
                break;
            }
        }
    });

    let mut send = |message: Value| writeln!(stdin, "{message}").expect("write");
    let receive = || -> Value {
        let line = lines.recv_timeout(Duration::from_secs(20)).expect("response");
        serde_json::from_str(&line).expect("JSON-RPC message")
    };

    send(json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                           "clientInfo": {"name": "null-arguments", "version": "0"}}}));
    receive();
    send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
    send(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "verify_agent_identity", "arguments": null}}));
    let response = receive();

    drop(server.kill());
    drop(server.wait());
    assert!(response["result"]["content"].is_array(), "{response}");
}
