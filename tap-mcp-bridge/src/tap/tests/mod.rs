mod proptest_signatures;

use std::assert_matches;

#[test]
fn test_ensure_rsa_key_bits_boundary() {
    assert_matches!(crate::tap::ensure_rsa_key_bits(2047), Err(crate::BridgeError::CryptoError(_)));
    assert_matches!(crate::tap::ensure_rsa_key_bits(2048), Ok(()));
}
