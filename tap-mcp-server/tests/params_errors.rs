//! A `tools/call` that `rmcp` cannot parse is refused without quoting what the client sent.

mod common;

use std::{
    io::{BufRead, BufReader, Write},
    process::Stdio,
    sync::mpsc::channel,
    time::Duration,
};

use common::server_command;
use serde_json::{Value, json};

/// Sends `lines` after the handshake and returns the reply to each of them.
fn replies(lines: &[String]) -> Vec<String> {
    let mut server = server_command()
        .env("RUST_LOG", "off")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn server");
    let mut stdin = server.stdin.take().expect("stdin");
    let stdout = BufReader::new(server.stdout.take().expect("stdout"));
    let (sender, received) = channel();
    std::thread::spawn(move || {
        for line in stdout.lines().map_while(Result::ok) {
            if sender.send(line).is_err() {
                break;
            }
        }
    });
    let mut exchange = |line: &str| {
        writeln!(stdin, "{line}").expect("write");
        received.recv_timeout(Duration::from_secs(20)).expect("reply")
    };

    exchange(
        &json!({"jsonrpc": "2.0", "id": 0, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                       "clientInfo": {"name": "t", "version": "0"}}})
        .to_string(),
    );
    let notification = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
    let first = format!("{notification}\n{}", lines[0]);
    let mut answers = vec![exchange(&first)];
    answers.extend(lines[1..].iter().map(|line| exchange(line)));

    drop(server.kill());
    drop(server.wait());
    answers
}

#[test]
fn test_unparsable_call_params_are_not_quoted() {
    let marker = uuid::Uuid::new_v4().as_u128().to_string();
    let window = marker.get(..15).expect("digits");
    let number: u64 = window.parse().expect("digits");
    let name = "verify_agent_identity";
    let stringified = json!({"card_number": marker}).to_string();
    let params = [
        json!({"name": name, "arguments": stringified}),
        json!({"name": name, "arguments": [marker]}),
        json!({"name": name, "arguments": number}),
        json!({"name": name, "inputResponses": marker}),
        json!({"name": name, "requestState": number}),
        json!({"name": name, "_meta": marker}),
        json!({"name": number}),
        json!({"arguments": {"card_number": marker}}),
        json!(marker),
        json!([marker]),
    ];
    let lines: Vec<String> = params
        .iter()
        .map(|params| {
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}).to_string()
        })
        .collect();

    for (line, reply) in lines.iter().zip(replies(&lines)) {
        let reply_json: Value = serde_json::from_str(&reply).expect("JSON-RPC message");
        assert!(reply_json["error"].is_object(), "{line}: {reply}");
        assert!(!reply.contains(window), "{line}: {reply}");
    }
}

#[test]
fn test_null_arguments_behind_a_byte_order_mark_are_accepted() {
    let line = format!(
        "\u{feff}{}",
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": "verify_agent_identity", "arguments": null}})
    );

    let reply = &replies(&[line])[0];

    assert!(reply.contains(r#""content""#), "{reply}");
}
