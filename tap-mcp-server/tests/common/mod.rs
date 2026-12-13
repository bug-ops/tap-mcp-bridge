//! Shared setup for the tests that drive the server binary.

use std::process::Command;

/// Command that starts the server under test with a fixed test identity.
pub fn server_command() -> Command {
    // A nextest archive runs on another machine, where the compile-time path does not exist.
    let binary = std::env::var_os("NEXTEST_BIN_EXE_tap-mcp-server")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_tap-mcp-server").into());
    let mut command = Command::new(binary);
    command
        .env("TAP_AGENT_ID", "agent-1")
        .env("TAP_AGENT_DIRECTORY", "https://agent.example.com")
        .env(
            "TAP_SIGNING_KEY",
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        );
    command
}
