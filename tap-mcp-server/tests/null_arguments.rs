//! Guards the `rmcp` requirement: 3.13 rejects `tools/call` with `"arguments": null`.

use std::{
    io::{BufRead, BufReader, Write},
    process::{Command, Stdio},
    sync::mpsc::channel,
    time::Duration,
};

use serde_json::{Value, json};

#[test]
fn test_tool_call_with_null_arguments_is_answered() {
    let mut server = Command::new(env!("CARGO_BIN_EXE_tap-mcp-server"))
        .env("TAP_AGENT_ID", "agent-1")
        .env("TAP_AGENT_DIRECTORY", "https://agent.example.com")
        .env(
            "TAP_SIGNING_KEY",
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        )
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
