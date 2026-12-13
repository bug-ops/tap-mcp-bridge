//! How the server treats a `TAP_SIGNING_KEY` it cannot read.
#![cfg(unix)]

mod common;

use std::{ffi::OsString, os::unix::ffi::OsStringExt, process::Stdio};

use common::server_command;

#[test]
fn test_server_does_not_echo_a_non_utf8_signing_key() {
    let output = server_command()
        .env("TAP_SIGNING_KEY", OsString::from_vec(b"private-part\xff".to_vec()))
        .stdin(Stdio::null())
        .output()
        .expect("run server");

    assert!(!output.status.success());
    let text = [output.stdout, output.stderr].concat();
    let text = String::from_utf8_lossy(&text);
    assert!(text.contains("TAP_SIGNING_KEY"), "{text}");
    assert!(!text.contains("private-part"), "{text}");
}
