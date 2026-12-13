//! Acceptance tests for RSA-PSS-SHA256 signing (#236, spec 009). Signatures are checked with the
//! `openssl` command line, or `jsonwebtoken` for the ID token.

mod openssl;

use std::sync::OnceLock;

use aws_lc_rs::rand::{SystemRandom, generate};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use ed25519_dalek::{Signer, SigningKey};
use openssl::{DIGEST_SALT, MAX_SALT, RsaKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tap_mcp_bridge::{
    BridgeError,
    tap::{
        AgentSigningKey, InteractionType, RequestTarget, SignatureAlgorithm, TapSigner,
        acro::{Acro, ContextualData, DeviceData},
        apc::Apc,
        jwk::Jwk,
        jwt::{IdToken, IdTokenClaims},
    },
};

const MERCHANT: &str = "https://merchant.example.com";

fn rsa() -> &'static RsaKey {
    static KEY: OnceLock<RsaKey> = OnceLock::new();
    KEY.get_or_init(|| RsaKey::generate(2048))
}

fn rsa_key() -> AgentSigningKey {
    AgentSigningKey::rsa_pss_from_pkcs8_der(&rsa().pkcs8_der).expect("RSA key")
}

fn random_seed() -> [u8; 32] {
    generate(&SystemRandom::new()).expect("random").expose()
}

/// One random Ed25519 key per test process, so that two uses of it can be compared.
fn ed_signing_key() -> SigningKey {
    static SEED: OnceLock<[u8; 32]> = OnceLock::new();
    SigningKey::from_bytes(SEED.get_or_init(random_seed))
}

fn ed_key() -> AgentSigningKey {
    AgentSigningKey::from(ed_signing_key())
}

fn nonce() -> String {
    uuid::Uuid::new_v4().to_string()
}

fn signer(key: AgentSigningKey) -> TapSigner {
    TapSigner::from_key(key, "agent-1", "https://agent.example.com")
}

fn context() -> ContextualData {
    ContextualData {
        country_code: "US".to_owned(),
        zip: "94025".to_owned(),
        ip_address: "192.0.2.7".to_owned(),
        device_data: DeviceData {
            user_agent: "agent/1.0".to_owned(),
            platform: "macOS".to_owned(),
        },
    }
}

/// Checks an ACRO or APC: RSA-PSS with maximum salt over its JSON without `signature`.
fn assert_object_signature(object: &impl serde::Serialize) {
    let json = serde_json::to_string(object).expect("JSON");
    let value: Value = serde_json::from_str(&json).expect("JSON");
    assert_eq!(value["alg"], "rsa-pss-sha256");
    let (unsigned, rest) = json.split_once(",\"signature\":\"").expect("signature last");
    let signature = rest.strip_suffix("\"}").expect("end of object");
    let signature = URL_SAFE_NO_PAD.decode(signature).expect("base64url");
    let message = format!("{unsigned}}}");
    assert!(rsa().verifies(message.as_bytes(), &signature, MAX_SALT), "{json}");
    assert!(
        !rsa().verifies(message.as_bytes(), &signature, DIGEST_SALT),
        "salt must be maximal"
    );
}

#[test]
fn test_signature_algorithm_names() {
    let cases = [
        (SignatureAlgorithm::Ed25519, "ed25519", "EdDSA"),
        (SignatureAlgorithm::RsaPssSha256, "rsa-pss-sha256", "PS256"),
    ];
    for (algorithm, name, jws) in cases {
        assert_eq!(algorithm.as_str(), name);
        assert_eq!(algorithm.jws_name(), jws);
        assert_eq!(serde_json::to_value(algorithm).expect("JSON"), json!(name));
        let parsed: SignatureAlgorithm = serde_json::from_value(json!(name)).expect("parse");
        assert_eq!(parsed, algorithm);
    }
}

#[test]
fn test_key_and_signer_report_their_algorithm() {
    assert_eq!(rsa_key().algorithm(), SignatureAlgorithm::RsaPssSha256);
    assert_eq!(ed_key().algorithm(), SignatureAlgorithm::Ed25519);
    assert_eq!(signer(rsa_key()).algorithm(), SignatureAlgorithm::RsaPssSha256);
    assert_eq!(signer(ed_key()).algorithm(), SignatureAlgorithm::Ed25519);
}

#[test]
fn test_rsa_key_loading_rejects_weak_malformed_and_foreign_keys() {
    let weak = RsaKey::generate(1024);
    // PKCS#8 of an Ed25519 key: a fixed prefix and the seed.
    let mut ed25519 = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    ed25519.extend(random_seed());
    let good = &rsa().pkcs8_der;
    let truncated = &good[..good.len() / 2];
    for der in [&[] as &[u8], b"not DER", truncated, &weak.pkcs8_der, &ed25519] {
        let result = AgentSigningKey::rsa_pss_from_pkcs8_der(der);
        assert!(matches!(result, Err(BridgeError::CryptoError(_))), "{} bytes", der.len());
    }
}

#[test]
fn test_debug_output_does_not_contain_key_material() {
    let secret_tail = &rsa().pkcs8_der[rsa().pkcs8_der.len() - 16..];
    for text in [format!("{:?}", rsa_key()), format!("{:?}", signer(rsa_key()))] {
        assert!(text.len() < 300, "{text}");
        assert!(!text.contains(&hex::encode(secret_tail)), "{text}");
        assert!(!text.contains(&STANDARD.encode(secret_tail)), "{text}");
    }
}

#[test]
fn test_request_signature_is_rsa_pss_with_maximum_salt() {
    let url = url::Url::parse("https://merchant.example.com:8443/cart?id=1").expect("url");
    let target = RequestTarget::try_from(&url).expect("target");
    let signed = signer(rsa_key())
        .sign_request("POST", &target, b"body", InteractionType::Checkout)
        .expect("sign");

    let params = signed.signature_input.strip_prefix("sig1=").expect("label");
    assert!(params.contains(";alg=\"rsa-pss-sha256\";"), "{params}");
    let base = format!(
        "\"@method\": POST\n\"@authority\": merchant.example.com:8443\n\"@path\": \
         /cart\n\"@query\": ?id=1\n\"content-digest\": {}\n\"@signature-params\": {params}",
        TapSigner::compute_content_digest(b"body"),
    );
    let signature = signed
        .signature
        .strip_prefix("sig1=:")
        .and_then(|s| s.strip_suffix(':'))
        .expect("signature form");
    let signature = STANDARD.decode(signature).expect("base64");
    assert_eq!(signature.len(), 256);
    assert!(rsa().verifies(base.as_bytes(), &signature, MAX_SALT));
    assert!(!rsa().verifies(base.as_bytes(), &signature, DIGEST_SALT));
}

#[test]
fn test_acro_and_apc_are_signed_with_maximum_salt() {
    let signer = signer(rsa_key());
    let kid = rsa_key().public_jwk().kid;
    let nonce = nonce();
    let from_signer = signer.generate_acro(&nonce, "id.token", context()).expect("ACRO");
    assert_eq!(from_signer.kid, kid);
    assert_object_signature(&from_signer);
    let acro = Acro::create(&nonce, "id.token", context(), &kid, &rsa_key()).expect("ACRO");
    assert_eq!(acro.alg, SignatureAlgorithm::RsaPssSha256);
    assert_object_signature(&acro);
    let apc = Apc::create(&nonce, "a.b.c.d.e", &kid, &rsa_key()).expect("APC");
    assert_eq!(apc.alg, SignatureAlgorithm::RsaPssSha256);
    assert_object_signature(&apc);
}

#[test]
fn test_id_token_is_ps256() {
    let nonce = nonce();
    let claims = IdTokenClaims::new("user-1", "agent-1", MERCHANT, &nonce, None);
    let from_key = IdToken::create(&claims, &rsa_key()).expect("ID token");
    let from_signer = signer(rsa_key())
        .generate_id_token("user-1", MERCHANT, &nonce)
        .expect("ID token");
    let jwk = serde_json::to_value(rsa_key().public_jwk()).expect("JWK");
    let decoding = jsonwebtoken::DecodingKey::from_rsa_components(
        jwk["n"].as_str().expect("n"),
        jwk["e"].as_str().expect("e"),
    )
    .expect("decoding key");

    for token in [from_key.token, from_signer.token] {
        let header = jsonwebtoken::decode_header(&token).expect("header");
        assert_eq!(header.alg, jsonwebtoken::Algorithm::PS256);
        let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::PS256);
        validation.set_audience(&[MERCHANT]);
        jsonwebtoken::decode::<Value>(&token, &decoding, &validation).expect("verifies");

        let (message, signature) = token.rsplit_once('.').expect("JWT");
        let signature = URL_SAFE_NO_PAD.decode(signature).expect("base64url");
        assert!(rsa().verifies(message.as_bytes(), &signature, DIGEST_SALT));
        assert!(!rsa().verifies(message.as_bytes(), &signature, MAX_SALT));
    }
}

#[test]
fn test_rsa_jwk_has_the_public_key_and_no_alg() {
    let jwk = rsa_key().public_jwk();
    let value = serde_json::to_value(&jwk).expect("JSON");
    let object = value.as_object().expect("object");
    let mut members: Vec<&str> = object.keys().map(String::as_str).collect();
    members.sort_unstable();
    assert_eq!(members, ["e", "kid", "kty", "n", "use"]);
    assert_eq!(value["kty"], "RSA");
    assert_eq!(value["use"], "verify");
    assert_eq!(value["e"], "AQAB");

    let n = value["n"].as_str().expect("n");
    let (ok, modulus) =
        openssl::run(&["rsa", "-pubin", "-in", &rsa().path("pub.pem"), "-noout", "-modulus"]);
    assert!(ok);
    let modulus = String::from_utf8(modulus).expect("text");
    let expected = modulus.trim().strip_prefix("Modulus=").expect("modulus");
    let decoded = URL_SAFE_NO_PAD.decode(n).expect("base64url");
    assert_eq!(hex::encode(decoded), expected.to_ascii_lowercase());

    let canonical = format!(r#"{{"e":"AQAB","kty":"RSA","n":"{n}"}}"#);
    let thumbprint = URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()));
    assert_eq!(jwk.compute_thumbprint(), thumbprint);
    assert_eq!(value["kid"], thumbprint);
    let parsed: Jwk = serde_json::from_value(value).expect("round trip");
    assert_eq!(parsed, jwk);
}

#[test]
fn test_rsa_signer_publishes_the_key_it_names() {
    let signer = signer(rsa_key());
    let jwks = signer.generate_jwks();
    assert_eq!(jwks.keys, [rsa_key().public_jwk()]);
    let url = url::Url::parse(MERCHANT).expect("url");
    let target = RequestTarget::try_from(&url).expect("target");
    let signed = signer.sign_request("GET", &target, b"", InteractionType::Browse).expect("sign");
    let keyid = format!("keyid=\"{}\"", jwks.keys[0].kid);
    assert!(signed.signature_input.contains(&keyid), "{}", signed.signature_input);
}

#[test]
fn test_ed25519_from_key_matches_the_existing_constructor() {
    let new = TapSigner::new(ed_signing_key(), "agent-1", "https://agent.example.com");
    let from_key = signer(ed_key());
    let nonce = nonce();
    let json = |signer: &TapSigner| serde_json::to_string(&signer.generate_jwks()).expect("JSON");
    assert_eq!(json(&from_key), json(&new));
    let acro = |signer: &TapSigner| {
        let acro = signer.generate_acro(&nonce, "id.token", context()).expect("ACRO");
        serde_json::to_string(&acro).expect("JSON")
    };
    assert_eq!(acro(&from_key), acro(&new));

    let kid = ed_key().public_jwk().kid;
    let apc = Apc::create(&nonce, "a.b.c.d.e", &kid, &ed_key()).expect("APC");
    let unsigned = format!(
        r#"{{"nonce":"{nonce}","encryptedPaymentData":"a.b.c.d.e","kid":"{kid}","alg":"ed25519""#
    );
    let signature = ed_signing_key().sign(format!("{unsigned}}}").as_bytes()).to_bytes();
    let signature = URL_SAFE_NO_PAD.encode(signature);
    assert_eq!(
        serde_json::to_string(&apc).expect("JSON"),
        format!("{unsigned},\"signature\":\"{signature}\"}}")
    );
}
