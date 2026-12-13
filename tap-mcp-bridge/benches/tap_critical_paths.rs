//! Throughput of the signing, encryption, serialization and replay-cache critical paths.
//!
//! Run with: `cargo bench -p tap-mcp-bridge --bench tap_critical_paths`

#![expect(
    clippy::expect_used,
    reason = "a failing fixture must abort instead of being measured"
)]

use std::{assert_matches, hint::black_box};

use aws_lc_rs::{
    encoding::AsDer,
    rsa::{KeySize, PrivateDecryptingKey},
};
use criterion::{BatchSize, BenchmarkId, Criterion, criterion_group, criterion_main};
use ed25519_dalek::{SigningKey, VerifyingKey};
use tap_mcp_bridge::{
    BridgeError,
    tap::{
        AgentSigningKey, InteractionType, RequestTarget, TapSigner, TapVerifier,
        acro::{ContextualData, DeviceData},
        apc::{Apc, CardData, PaymentMethod, RsaPublicKey},
        jwk::Jwk,
        signer::TapSignature,
    },
};
use url::Url;

const METHOD: &str = "POST";
const URL: &str = "https://merchant.example.com/checkout";
const BODY: &[u8] = br#"{"consumer_id":"bench-consumer","intent":"purchase"}"#;
const NONCE: &str = "9f0c6f4e-5b0a-4c39-9a57-3f2f8a1d7e10";

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn signer() -> TapSigner {
    TapSigner::new(signing_key(), "bench-agent", "https://agent.example.com")
}

fn target() -> RequestTarget {
    RequestTarget::try_from(&Url::parse(URL).expect("url")).expect("target")
}

fn sign(signer: &TapSigner, target: &RequestTarget, body: &[u8]) -> TapSignature {
    signer
        .sign_request(METHOD, target, body, InteractionType::Checkout)
        .expect("sign request")
}

fn verify(
    verifier: &TapVerifier,
    target: &RequestTarget,
    signed: &TapSignature,
    key: &VerifyingKey,
) -> Result<(), BridgeError> {
    verifier.verify_request(METHOD, target, BODY, &signed.signature, &signed.signature_input, key)
}

fn bench_http_signatures(c: &mut Criterion) {
    let signer = signer();
    let key = signing_key().verifying_key();
    let target = target();

    let mut group = c.benchmark_group("rfc9421");
    for len in [256, 16 * 1024] {
        let body = vec![b'a'; len];
        group.bench_with_input(BenchmarkId::new("sign_request", len), &body, |b, body| {
            b.iter(|| sign(&signer, &target, black_box(body)));
        });
    }

    let signed = sign(&signer, &target, BODY);
    group.bench_function("verify_request", |b| {
        b.iter_batched(
            || TapVerifier::new(1),
            |verifier| {
                verify(&verifier, &target, black_box(&signed), &key).expect("valid signature");
                verifier
            },
            BatchSize::SmallInput,
        );
    });
    group.finish();
}

/// A full cache rejects a fresh nonce after sweeping only the expired entries, so the cost should
/// not grow with the occupancy.
fn bench_replay_cache(c: &mut Criterion) {
    let signer = signer();
    let key = signing_key().verifying_key();
    let target = target();

    let mut group = c.benchmark_group("replay_cache");
    for occupancy in [100, 1_000, 10_000] {
        let verifier = TapVerifier::new(occupancy);
        for _ in 0..occupancy {
            verify(&verifier, &target, &sign(&signer, &target, BODY), &key)
                .expect("cache has room");
        }
        let fresh = sign(&signer, &target, BODY);

        group.bench_function(BenchmarkId::new("sweep_when_full", occupancy), |b| {
            b.iter(|| {
                let outcome = verify(&verifier, &target, black_box(&fresh), &key);
                assert_matches!(outcome, Err(BridgeError::ReplayCacheSaturated));
            });
        });
    }
    group.finish();
}

fn bench_rsa_pss(c: &mut Criterion) {
    let der = PrivateDecryptingKey::generate(KeySize::Rsa2048).expect("RSA key");
    let der = der.as_der().expect("export private key");
    let key = AgentSigningKey::rsa_pss_from_pkcs8_der(der.as_ref()).expect("load private key");
    let signer = TapSigner::from_key(key, "bench-agent", "https://agent.example.com");
    let target = target();

    c.bench_function("rsa_pss_sign", |b| {
        b.iter(|| sign(&signer, &target, black_box(BODY)));
    });
}

fn bench_jwk(c: &mut Criterion) {
    let key = signing_key().verifying_key();
    c.bench_function("jwk/thumbprint", |b| {
        b.iter(|| Jwk::from_verifying_key(black_box(&key)));
    });
}

fn bench_id_token_and_acro(c: &mut Criterion) {
    let signer = signer();
    c.bench_function("jwt/generate_id_token", |b| {
        b.iter(|| {
            signer
                .generate_id_token(
                    black_box("bench-consumer"),
                    "https://merchant.example.com",
                    NONCE,
                )
                .expect("ID token")
        });
    });

    let id_token = signer
        .generate_id_token("bench-consumer", "https://merchant.example.com", NONCE)
        .expect("ID token")
        .token;
    let contextual_data = ContextualData {
        country_code: "US".to_owned(),
        zip: "94103".to_owned(),
        ip_address: "192.0.2.1".to_owned(),
        device_data: DeviceData {
            user_agent: "Mozilla/5.0".to_owned(),
            platform: "Linux".to_owned(),
        },
    };
    c.bench_function("acro/sign_and_serialize", |b| {
        b.iter_batched(
            || contextual_data.clone(),
            |data| {
                let acro = signer.generate_acro(NONCE, black_box(&id_token), data).expect("ACRO");
                serde_json::to_vec(&acro).expect("serialize ACRO")
            },
            BatchSize::SmallInput,
        );
    });
}

fn bench_apc(c: &mut Criterion) {
    let private = PrivateDecryptingKey::generate(KeySize::Rsa2048).expect("RSA key");
    let public = private.public_key();
    let der = public.as_der().expect("export public key");
    let merchant_key = RsaPublicKey::from_der(der.as_ref()).expect("load public key");
    let card = PaymentMethod::Card(CardData {
        number: "4111111111111111".to_owned(),
        exp_month: "12".parse().expect("month"),
        exp_year: "2030".parse().expect("year"),
        cvv: "123".to_owned(),
        cardholder_name: "Bench Consumer".to_owned(),
    });

    c.bench_function("jwe/serialize_and_encrypt_card", |b| {
        b.iter(|| black_box(&card).encrypt(&merchant_key).expect("JWE"));
    });

    let jwe = card.encrypt(&merchant_key).expect("JWE");
    let key = AgentSigningKey::from(signing_key());
    c.bench_function("apc/sign_and_serialize", |b| {
        b.iter(|| {
            let apc = Apc::create(NONCE, black_box(&jwe), "bench-kid", &key).expect("APC");
            serde_json::to_vec(&apc).expect("serialize APC")
        });
    });
}

criterion_group!(
    benches,
    bench_http_signatures,
    bench_replay_cache,
    bench_rsa_pss,
    bench_jwk,
    bench_id_token_and_acro,
    bench_apc
);
criterion_main!(benches);
