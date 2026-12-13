//! The agent's private signing key and the algorithms TAP supports for it.
//!
//! One key signs the HTTP message signatures, ACRO, APC and ID tokens of an agent.
//!
//! Neither Ed25519 nor RSA-PSS is post-quantum secure.

use std::{fmt, str::FromStr};

use aws_lc_rs::{
    rand::SystemRandom,
    rsa::KeyPair as RsaKeyPair,
    signature::{KeyPair as _, RSA_PSS_SHA256, RsaPssSaltLength, RsaSignatureEncoding},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use signature::Signer;

use crate::{
    error::{BridgeError, Result},
    tap::jwk::{Jwk, JwkKey},
};

/// Algorithm of an agent's signatures.
///
/// # Examples
///
/// ```
/// use tap_mcp_bridge::tap::SignatureAlgorithm;
///
/// assert_eq!(SignatureAlgorithm::RsaPssSha256.as_str(), "rsa-pss-sha256");
/// assert_eq!(SignatureAlgorithm::RsaPssSha256.jws_name(), "PS256");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignatureAlgorithm {
    /// Ed25519, the default.
    #[serde(rename = "ed25519")]
    Ed25519,
    /// RSASSA-PSS with SHA-256, for merchants that only accept RSA.
    #[serde(rename = "rsa-pss-sha256")]
    RsaPssSha256,
}

impl SignatureAlgorithm {
    /// Name used in `Signature-Input`, ACRO and APC.
    ///
    /// # Examples
    ///
    /// ```
    /// use tap_mcp_bridge::tap::SignatureAlgorithm;
    ///
    /// assert_eq!(SignatureAlgorithm::Ed25519.as_str(), "ed25519");
    /// ```
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::RsaPssSha256 => "rsa-pss-sha256",
        }
    }

    /// Name used in the header of a JWT (RFC 7518, RFC 8037).
    ///
    /// # Examples
    ///
    /// ```
    /// use tap_mcp_bridge::tap::SignatureAlgorithm;
    ///
    /// assert_eq!(SignatureAlgorithm::Ed25519.jws_name(), "EdDSA");
    /// ```
    #[must_use]
    pub const fn jws_name(self) -> &'static str {
        match self {
            Self::Ed25519 => "EdDSA",
            Self::RsaPssSha256 => "PS256",
        }
    }
}

/// Parses the name returned by [`SignatureAlgorithm::as_str`].
///
/// # Examples
///
/// ```
/// use tap_mcp_bridge::tap::SignatureAlgorithm;
///
/// let algorithm: SignatureAlgorithm = "rsa-pss-sha256".parse()?;
/// assert_eq!(algorithm, SignatureAlgorithm::RsaPssSha256);
/// assert!("PS256".parse::<SignatureAlgorithm>().is_err());
/// # Ok::<(), tap_mcp_bridge::BridgeError>(())
/// ```
impl FromStr for SignatureAlgorithm {
    type Err = BridgeError;

    /// The error does not quote `name`, which may be a misplaced secret.
    fn from_str(name: &str) -> Result<Self> {
        [Self::Ed25519, Self::RsaPssSha256]
            .into_iter()
            .find(|algorithm| algorithm.as_str() == name)
            .ok_or_else(|| BridgeError::CryptoError("unknown signature algorithm".to_owned()))
    }
}

/// Where a signature is used, which fixes the RSA-PSS salt length. Ed25519 has no parameters.
#[derive(Debug, Clone, Copy)]
pub(crate) enum SigningProfile {
    /// HTTP message signatures, ACRO and APC: the longest possible salt, as Visa's TAP uses.
    MessageSignature,
    /// JWS `PS256`: a salt as long as the digest (RFC 7518 section 3.5).
    Jws,
}

/// RSA-PSS-SHA256 with the longest possible salt; `RSA_PSS_SHA256` itself uses the digest length.
const PSS_MAX_SALT: RsaSignatureEncoding =
    RSA_PSS_SHA256.with_pss_salt_length(RsaPssSaltLength::Max);

enum KeyMaterial {
    Ed25519(SigningKey),
    RsaPss(RsaKeyPair),
}

/// The private key an agent signs with.
///
/// The key material never appears in the `Debug` output.
///
/// # Examples
///
/// ```
/// use ed25519_dalek::SigningKey;
/// use tap_mcp_bridge::tap::{AgentSigningKey, SignatureAlgorithm, TapSigner};
///
/// # let seed = aws_lc_rs::rand::generate(&aws_lc_rs::rand::SystemRandom::new())
/// #     .expect("system random")
/// #     .expose();
/// let key = AgentSigningKey::from(SigningKey::from_bytes(&seed));
/// assert_eq!(key.algorithm(), SignatureAlgorithm::Ed25519);
/// let signer = TapSigner::from_key(key, "agent-123", "https://agent.example.com");
/// ```
pub struct AgentSigningKey(KeyMaterial);

impl AgentSigningKey {
    /// Loads an RSA key that signs with RSA-PSS-SHA256.
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError::CryptoError`] if `der` is not an unencrypted PKCS#8 RSA private key
    /// of 2048 to 8192 bits, or has bytes before or after that one structure.
    ///
    /// # Examples
    ///
    /// ```
    /// use aws_lc_rs::{
    ///     encoding::AsDer,
    ///     rsa::{KeyPair, KeySize},
    /// };
    /// use tap_mcp_bridge::tap::{AgentSigningKey, SignatureAlgorithm};
    ///
    /// let der = KeyPair::generate(KeySize::Rsa2048)?.as_der()?;
    /// let key = AgentSigningKey::rsa_pss_from_pkcs8_der(der.as_ref())?;
    /// assert_eq!(key.algorithm(), SignatureAlgorithm::RsaPssSha256);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn rsa_pss_from_pkcs8_der(der: &[u8]) -> Result<Self> {
        // `from_pkcs8` ignores whatever follows the first structure.
        if !is_one_der_sequence(der) {
            return Err(BridgeError::CryptoError(
                "RSA key must be exactly one PKCS#8 DER structure".to_owned(),
            ));
        }
        let key = RsaKeyPair::from_pkcs8(der).map_err(|e| {
            BridgeError::CryptoError(format!(
                "RSA key must be unencrypted PKCS#8 DER of 2048 to 8192 bits: {e}"
            ))
        })?;
        Ok(Self(KeyMaterial::RsaPss(key)))
    }

    /// Algorithm this key signs with.
    ///
    /// # Examples
    ///
    /// ```
    /// use ed25519_dalek::SigningKey;
    /// use tap_mcp_bridge::tap::{AgentSigningKey, SignatureAlgorithm};
    ///
    /// # let seed = aws_lc_rs::rand::generate(&aws_lc_rs::rand::SystemRandom::new())
    /// #     .expect("system random")
    /// #     .expose();
    /// let key = AgentSigningKey::from(SigningKey::from_bytes(&seed));
    /// assert_eq!(key.algorithm(), SignatureAlgorithm::Ed25519);
    /// ```
    #[must_use]
    pub const fn algorithm(&self) -> SignatureAlgorithm {
        match self.0 {
            KeyMaterial::Ed25519(_) => SignatureAlgorithm::Ed25519,
            KeyMaterial::RsaPss(_) => SignatureAlgorithm::RsaPssSha256,
        }
    }

    /// Public key to publish in the agent directory. Its `kid` identifies this key.
    ///
    /// An RSA JWK carries no `alg`: the same key signs with two salt lengths.
    ///
    /// # Examples
    ///
    /// ```
    /// use ed25519_dalek::SigningKey;
    /// use tap_mcp_bridge::tap::AgentSigningKey;
    ///
    /// # let seed = aws_lc_rs::rand::generate(&aws_lc_rs::rand::SystemRandom::new())
    /// #     .expect("system random")
    /// #     .expose();
    /// let key = AgentSigningKey::from(SigningKey::from_bytes(&seed));
    /// assert_eq!(key.public_jwk().kid.len(), 43);
    /// ```
    #[must_use]
    pub fn public_jwk(&self) -> Jwk {
        match &self.0 {
            KeyMaterial::Ed25519(key) => Jwk::from_verifying_key(&key.verifying_key()),
            KeyMaterial::RsaPss(key) => {
                let public = key.public_key();
                let encode = |bytes: &[u8]| -> String { URL_SAFE_NO_PAD.encode(bytes) };
                Jwk::new(
                    JwkKey::Rsa {
                        n: encode(public.modulus().big_endian_without_leading_zero()),
                        e: encode(public.exponent().big_endian_without_leading_zero()),
                    },
                    None,
                )
            }
        }
    }

    /// Signs `message`, returning the raw signature bytes.
    pub(crate) fn sign(&self, message: &[u8], profile: SigningProfile) -> Result<Vec<u8>> {
        match &self.0 {
            KeyMaterial::Ed25519(key) => Ok(key.sign(message).to_bytes().to_vec()),
            KeyMaterial::RsaPss(key) => {
                let encoding: &'static RsaSignatureEncoding = match profile {
                    SigningProfile::MessageSignature => &PSS_MAX_SALT,
                    SigningProfile::Jws => &RSA_PSS_SHA256,
                };
                let mut signature = vec![0; key.public_modulus_len()];
                key.sign(encoding, &SystemRandom::new(), message, &mut signature)
                    .map_err(|_| BridgeError::CryptoError("RSA-PSS signing failed".to_owned()))?;
                Ok(signature)
            }
        }
    }
}

/// Whether `der` is one definite-length DER SEQUENCE with nothing after it.
fn is_one_der_sequence(der: &[u8]) -> bool {
    const SEQUENCE: u8 = 0x30;
    let [SEQUENCE, first, rest @ ..] = der else {
        return false;
    };
    let (length, contents) = match *first {
        short @ ..=0x7f => (usize::from(short), rest),
        long @ 0x81..=0x84 => {
            let Some((digits, contents)) = rest.split_at_checked(usize::from(long & 0x7f)) else {
                return false;
            };
            let length = digits.iter().fold(0_u64, |acc, &digit| acc << 8 | u64::from(digit));
            let Ok(length) = usize::try_from(length) else {
                return false;
            };
            (length, contents)
        }
        _ => return false,
    };
    contents.len() == length
}

impl From<SigningKey> for AgentSigningKey {
    fn from(key: SigningKey) -> Self {
        Self(KeyMaterial::Ed25519(key))
    }
}

impl fmt::Debug for AgentSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentSigningKey")
            .field("algorithm", &self.algorithm())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::{
        rsa::KeySize,
        signature::{RSA_PSS_2048_8192_SHA256, RsaParameters, UnparsedPublicKey},
    };

    use super::*;

    const MAX_SALT: RsaParameters =
        RSA_PSS_2048_8192_SHA256.with_pss_salt_length(RsaPssSaltLength::Max);
    const DIGEST_SALT: RsaParameters =
        RSA_PSS_2048_8192_SHA256.with_pss_salt_length(RsaPssSaltLength::Digest);

    #[test]
    fn test_rsa_salt_length_follows_the_profile() {
        let pair = RsaKeyPair::generate(KeySize::Rsa2048).expect("RSA key");
        let public = pair.public_key().as_ref().to_vec();
        let key = AgentSigningKey(KeyMaterial::RsaPss(pair));
        let verifies = |parameters: &'static RsaParameters, signature: &[u8]| {
            UnparsedPublicKey::new(parameters, &public)
                .verify(b"message", signature)
                .is_ok()
        };

        let message = key.sign(b"message", SigningProfile::MessageSignature).expect("sign");
        assert!(verifies(&MAX_SALT, &message));
        assert!(!verifies(&DIGEST_SALT, &message));

        let jws = key.sign(b"message", SigningProfile::Jws).expect("sign");
        assert!(verifies(&DIGEST_SALT, &jws));
        assert!(!verifies(&MAX_SALT, &jws));
    }
}
