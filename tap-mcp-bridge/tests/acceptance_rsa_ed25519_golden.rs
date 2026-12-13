//! Ed25519 output that RSA-PSS support (#236) must leave byte-identical.
//!
//! Keys and nonces are random. The expected bytes are built here: the member order is spelled
//! out, and Ed25519 signatures are deterministic.

use aws_lc_rs::rand::{SystemRandom, generate};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use tap_mcp_bridge::tap::{
    TapSigner,
    acro::{ContextualData, DeviceData},
};

fn random_key() -> SigningKey {
    let seed: [u8; 32] = generate(&SystemRandom::new()).expect("random").expose();
    SigningKey::from_bytes(&seed)
}

fn signer(key: &SigningKey) -> TapSigner {
    TapSigner::new(key.clone(), "agent-1", "https://agent.example.com")
}

fn x(key: &SigningKey) -> String {
    URL_SAFE_NO_PAD.encode(key.verifying_key().as_bytes())
}

fn kid(key: &SigningKey) -> String {
    let canonical = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{}"}}"#, x(key));
    URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
}

#[test]
fn test_ed25519_jwks_json_is_byte_identical() {
    let key = random_key();
    let (x, kid) = (x(&key), kid(&key));
    let jwks = signer(&key).generate_jwks();
    assert_eq!(
        serde_json::to_string(&jwks).expect("JSON"),
        format!(
            r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","x":"{x}","kid":"{kid}","alg":"EdDSA","use":"verify"}}]}}"#
        )
    );
    assert_eq!(jwks.keys[0].compute_thumbprint(), kid);
}

#[test]
fn test_ed25519_acro_json_is_byte_identical() {
    let key = random_key();
    let nonce = uuid::Uuid::new_v4().to_string();
    let context = ContextualData {
        country_code: "US".to_owned(),
        zip: "94025".to_owned(),
        ip_address: "192.0.2.7".to_owned(),
        device_data: DeviceData {
            user_agent: "agent/1.0".to_owned(),
            platform: "macOS".to_owned(),
        },
    };
    let acro = signer(&key).generate_acro(&nonce, "id.token.value", context).expect("ACRO");
    let kid = kid(&key);
    let unsigned = format!(
        r#"{{"nonce":"{nonce}","idToken":"id.token.value","contextualData":{{"countryCode":"US","zip":"94025","ipAddress":"192.0.2.7","deviceData":{{"userAgent":"agent/1.0","platform":"macOS"}}}},"kid":"{kid}","alg":"ed25519""#
    );
    let signature = URL_SAFE_NO_PAD.encode(key.sign(format!("{unsigned}}}").as_bytes()).to_bytes());
    assert_eq!(
        serde_json::to_string(&acro).expect("JSON"),
        format!("{unsigned},\"signature\":\"{signature}\"}}")
    );
}
