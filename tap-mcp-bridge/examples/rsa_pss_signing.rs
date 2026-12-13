//! Signs a request with RSA-PSS-SHA256 and prints what a merchant needs to verify it.
//!
//! The key is generated on each run and only its public half is printed.
//!
//! Run with: `cargo run -p tap-mcp-bridge --example rsa_pss_signing`

#![expect(
    clippy::print_stdout,
    reason = "the output is the point of the example"
)]

use aws_lc_rs::{
    encoding::{AsDer, PublicKeyX509Der},
    rsa::{KeyPair, KeySize},
    signature::{
        KeyPair as _, RSA_PSS_2048_8192_SHA256, RsaParameters, RsaPssSaltLength, UnparsedPublicKey,
    },
};
use base64::{Engine, engine::general_purpose::STANDARD};
use tap_mcp_bridge::tap::{AgentSigningKey, InteractionType, RequestTarget, TapSigner};
use url::Url;

/// RSA-PSS with the longest possible salt, as the message signatures use.
const VERIFICATION: RsaParameters =
    RSA_PSS_2048_8192_SHA256.with_pss_salt_length(RsaPssSaltLength::Max);

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let pair = KeyPair::generate(KeySize::Rsa2048)?;
    let public: PublicKeyX509Der<'_> = pair.public_key().as_der()?;
    let key = AgentSigningKey::rsa_pss_from_pkcs8_der(pair.as_der()?.as_ref())?;
    let signer = TapSigner::from_key(key, "agent-123", "https://agent.example.com");

    let url = Url::parse("https://merchant.example.com/checkout?cart=1")?;
    let body = br#"{"consumer_id":"user-456"}"#;
    let signed = signer.sign_request(
        "POST",
        &RequestTarget::try_from(&url)?,
        body,
        InteractionType::Checkout,
    )?;
    let params = signed.signature_input.strip_prefix("sig1=").ok_or("unexpected label")?;

    let base = [
        "\"@method\": POST".to_owned(),
        "\"@authority\": merchant.example.com".to_owned(),
        "\"@path\": /checkout".to_owned(),
        "\"@query\": ?cart=1".to_owned(),
        format!("\"content-digest\": {}", TapSigner::compute_content_digest(body)),
        format!("\"@signature-params\": {params}"),
    ]
    .join("\n");

    // Checks that the base shown here is the one that was signed.
    let signature = signed
        .signature
        .strip_prefix("sig1=:")
        .and_then(|value| value.strip_suffix(':'))
        .ok_or("unexpected signature form")?;
    UnparsedPublicKey::new(&VERIFICATION, pair.public_key().as_ref())
        .verify(base.as_bytes(), &STANDARD.decode(signature)?)
        .map_err(|_| "signature does not match the signature base")?;

    println!("Signature base:\n{base}\n");
    println!("Signature-Input: {}", signed.signature_input);
    println!("Signature: {}", signed.signature);
    println!();
    println!("-----BEGIN PUBLIC KEY-----");
    for line in STANDARD.encode(public.as_ref()).as_bytes().chunks(64) {
        println!("{}", std::str::from_utf8(line)?);
    }
    println!("-----END PUBLIC KEY-----");
    Ok(())
}
