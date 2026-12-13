//! Golden test for the plaintext payment JSON inside the APC JWE (plan W0.3, issue #255).
//!
//! The serializer is private, so the bytes are observed by decrypting the JWE.

use aws_lc_rs::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    encoding::AsDer,
    rsa::{KeySize, OAEP_SHA256_MGF1SHA256, OaepPrivateDecryptingKey, PrivateDecryptingKey},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use tap_mcp_bridge::{
    mcp::payment::PaymentMethodParams,
    tap::apc::{PaymentMethod, RsaPublicKey},
};

fn keys() -> (OaepPrivateDecryptingKey, RsaPublicKey) {
    let private = PrivateDecryptingKey::generate(KeySize::Rsa2048).expect("generate RSA key");
    let der = private.public_key();
    let der = der.as_der().expect("export public key");
    let public = RsaPublicKey::from_der(der.as_ref()).expect("load public key");
    (OaepPrivateDecryptingKey::new(private).expect("OAEP key"), public)
}

fn decrypt(jwe: &str, key: &OaepPrivateDecryptingKey) -> String {
    let parts: Vec<&str> = jwe.split('.').collect();
    let &[header, wrapped, iv, ciphertext, tag] = parts.as_slice() else {
        return format!("not a compact JWE: {jwe}");
    };
    let decode = |part: &str| URL_SAFE_NO_PAD.decode(part).expect("base64url");

    let mut cek_buffer = vec![0_u8; key.min_output_size()];
    let cek = key
        .decrypt(&OAEP_SHA256_MGF1SHA256, &decode(wrapped), &mut cek_buffer, None)
        .expect("unwrap CEK");
    let aead = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, cek).expect("AES key"));

    let mut data = decode(ciphertext);
    data.extend(decode(tag));
    let nonce = Nonce::try_assume_unique_for_key(&decode(iv)).expect("IV");
    let plain = aead
        .open_in_place(nonce, Aad::from(header.as_bytes()), &mut data)
        .expect("decrypt payload");
    String::from_utf8(plain.to_vec()).expect("UTF-8 payload")
}

fn convert<P>(params: P) -> PaymentMethod
where
    P: TryInto<PaymentMethod>,
    P::Error: std::fmt::Debug,
{
    params.try_into().expect("valid payment method")
}

fn assert_golden(params: Value, expected: &str) {
    let params: PaymentMethodParams = serde_json::from_value(params).expect("params");
    let (private, public) = keys();
    let jwe = convert(params).encrypt(&public).expect("encrypt");
    assert_eq!(decrypt(&jwe, &private), expected);
}

#[test]
fn test_payment_json_card_is_byte_identical() {
    assert_golden(
        json!({"type": "card", "card_number": "4111111111111111", "expiry_month": "01",
               "expiry_year": "2027", "cvv": "012", "cardholder_name": "Zoë Doe"}),
        r#"{"type":"card","cardNumber":"4111111111111111","expiryMonth":"01","expiryYear":"2027","cvv":"012","cardholderName":"Zoë Doe"}"#,
    );
}

#[test]
fn test_payment_json_card_keeps_short_month_and_year_text() {
    assert_golden(
        json!({"type": "card", "card_number": "4111111111111111", "expiry_month": "7",
               "expiry_year": "27", "cvv": "1234", "cardholder_name": "J"}),
        r#"{"type":"card","cardNumber":"4111111111111111","expiryMonth":"7","expiryYear":"27","cvv":"1234","cardholderName":"J"}"#,
    );
}

#[test]
fn test_payment_json_bank_account_is_byte_identical() {
    for account_type in ["checking", "savings"] {
        assert_golden(
            json!({"type": "bank_account", "account_number": "000123", "routing_number": "021000021",
                   "account_type": account_type, "account_holder_name": "Jane"}),
            &format!(
                r#"{{"type":"bank_account","accountNumber":"000123","routingNumber":"021000021","accountType":"{account_type}","accountHolderName":"Jane"}}"#
            ),
        );
    }
}

#[test]
fn test_payment_json_digital_wallet_is_byte_identical() {
    assert_golden(
        json!({"type": "digital_wallet", "wallet_type": "apple_pay", "wallet_token": "tok\"1",
               "account_holder_name": "Jane"}),
        r#"{"type":"digital_wallet","walletType":"apple_pay","walletToken":"tok\"1","accountHolderName":"Jane"}"#,
    );
}
