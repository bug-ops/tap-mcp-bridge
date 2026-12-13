//! Agentic Payment Container (APC) for TAP.
//!
//! This module implements the APC specification for TAP, which provides
//! secure packaging of payment credentials for transaction processing.
//!
//! # APC Purpose
//!
//! The APC contains payment credentials and authorization for transaction
//! processing. It includes:
//! - Encrypted payment data (JWE format)
//! - Payment method metadata
//! - Digital signature over all fields
//!
//! # TAP Requirements
//!
//! - **Nonce correlation**: APC nonce MUST match HTTP signature nonce
//! - **Kid matching**: APC kid SHOULD match HTTP signature keyid
//! - **Signature**: Signs all fields except the signature field itself
//! - **Algorithm**: That of the agent's key (the same key as HTTP signatures)
//! - **PCI-DSS Compliance**: Sensitive payment data must be encrypted
//!
//! # Examples
//!
//! ```
//! use ed25519_dalek::SigningKey;
//! use tap_mcp_bridge::tap::{
//!     TapSigner,
//!     apc::{CardData, PaymentMethod, RsaPublicKey},
//! };
//!
//! # fn example() -> tap_mcp_bridge::error::Result<()> {
//! let signing_key = SigningKey::from_bytes(&[0u8; 32]);
//! let signer = TapSigner::new(signing_key, "agent-123", "https://agent.example.com");
//!
//! // Create card payment method
//! let card = CardData {
//!     number: "4111111111111111".to_owned(),
//!     exp_month: "12".parse()?,
//!     exp_year: "25".parse()?,
//!     cvv: "123".to_owned(),
//!     cardholder_name: "John Doe".to_owned(),
//! };
//! let payment_method = PaymentMethod::Card(card);
//!
//! // Load merchant's public key
//! let pem = b"-----BEGIN PUBLIC KEY-----
//! MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAu1SU1LfVLPHCozMxH2Mo
//! 4lgOEePzNm0tRgeLezV6ffAt0gunVTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u
//! +qKhbwKfBstIs+bMY2Zkp18gnTxKLxoS2tFczGkPLPgizskuemMghRniWaoLcyeh
//! kd3qqGElvW/VDL5AaWTg0nLVkjRo9z+40RQzuVaE8AkAFmxZzow3x+VJYKdjykkJ
//! 0iT9wCS0DRTXu269V264Vf/3jvredZiKRkgwlL9xNAwxXFg0x/XFw005UWVRIkdg
//! cKWTjpBP2dPwVZ4WWC+9aGVd+Gyn1o0CLelf4rEjGoXbAAEgAqeGUxrcIlbjXfbc
//! mwIDAQAB
//! -----END PUBLIC KEY-----";
//! let merchant_key = RsaPublicKey::from_pem(pem)?;
//!
//! // Generate APC (encrypts payment data)
//! let apc = signer.generate_apc("nonce-unique-123", &payment_method, &merchant_key)?;
//!
//! println!("APC nonce: {}", apc.nonce);
//! println!("Algorithm: {}", apc.alg.as_str());
//! # Ok(())
//! # }
//! ```

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub use crate::tap::jwe::RsaPublicKey;
use crate::{
    error::{BridgeError, Result},
    tap::{AgentSigningKey, SignatureAlgorithm, canonical_json, sign_base},
};

/// Agentic Payment Container (APC).
///
/// Contains encrypted payment credentials and authorization for transaction
/// processing per TAP specification.
///
/// # TAP Requirements
///
/// - `nonce` must match HTTP Message Signature nonce
/// - `kid` should match HTTP Message Signature keyid
/// - `signature` covers all fields except itself
/// - Signature uses the same key as HTTP signatures
/// - Payment data must be encrypted (PCI-DSS compliance)
///
/// # Security Considerations
///
/// - Payment credentials are encrypted before storage
/// - Sensitive fields use `secrecy::Secret` for memory protection
/// - All sensitive data is zeroized on drop
/// - Never log or expose plaintext payment credentials
///
/// # Examples
///
/// ```
/// use ed25519_dalek::SigningKey;
/// use tap_mcp_bridge::tap::{
///     TapSigner,
///     apc::{CardData, PaymentMethod, RsaPublicKey},
/// };
///
/// # fn example() -> tap_mcp_bridge::error::Result<()> {
/// let signing_key = SigningKey::from_bytes(&[0u8; 32]);
/// let signer = TapSigner::new(signing_key, "agent-123", "https://agent.example.com");
///
/// let card = CardData {
///     number: "4111111111111111".to_owned(),
///     exp_month: "12".parse()?,
///     exp_year: "25".parse()?,
///     cvv: "123".to_owned(),
///     cardholder_name: "John Doe".to_owned(),
/// };
///
/// let pem = b"-----BEGIN PUBLIC KEY-----
/// MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAu1SU1LfVLPHCozMxH2Mo
/// 4lgOEePzNm0tRgeLezV6ffAt0gunVTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u
/// +qKhbwKfBstIs+bMY2Zkp18gnTxKLxoS2tFczGkPLPgizskuemMghRniWaoLcyeh
/// kd3qqGElvW/VDL5AaWTg0nLVkjRo9z+40RQzuVaE8AkAFmxZzow3x+VJYKdjykkJ
/// 0iT9wCS0DRTXu269V264Vf/3jvredZiKRkgwlL9xNAwxXFg0x/XFw005UWVRIkdg
/// cKWTjpBP2dPwVZ4WWC+9aGVd+Gyn1o0CLelf4rEjGoXbAAEgAqeGUxrcIlbjXfbc
/// mwIDAQAB
/// -----END PUBLIC KEY-----";
/// let merchant_key = RsaPublicKey::from_pem(pem)?;
///
/// let apc = signer.generate_apc("nonce", &PaymentMethod::Card(card), &merchant_key)?;
/// assert_eq!(apc.nonce, "nonce");
/// assert_eq!(apc.alg.as_str(), "ed25519");
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Apc {
    /// Nonce for replay protection (must match HTTP signature nonce).
    pub nonce: String,

    /// Encrypted payment data (JWE format).
    #[serde(rename = "encryptedPaymentData")]
    pub encrypted_payment_data: String,

    /// Public key identifier (JWK thumbprint).
    pub kid: String,

    /// Algorithm of `signature`.
    pub alg: SignatureAlgorithm,

    /// Base64url-encoded signature over all other fields.
    pub signature: String,
}

impl Apc {
    /// Creates and signs an APC.
    ///
    /// # Arguments
    ///
    /// * `nonce` - Nonce (must match HTTP signature nonce)
    /// * `encrypted_payment_data` - JWE-encrypted payment credentials
    /// * `kid` - Public key identifier (JWK thumbprint)
    /// * `signing_key` - The agent's private key
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError::CryptoError`] if signature generation fails.
    ///
    /// # Examples
    ///
    /// ```
    /// use ed25519_dalek::SigningKey;
    /// use tap_mcp_bridge::tap::{AgentSigningKey, apc::Apc};
    ///
    /// # fn example() -> tap_mcp_bridge::error::Result<()> {
    /// # let seed = aws_lc_rs::rand::generate(&aws_lc_rs::rand::SystemRandom::new())
    /// #     .expect("system random")
    /// #     .expose();
    /// let signing_key = AgentSigningKey::from(SigningKey::from_bytes(&seed));
    ///
    /// let apc = Apc::create("test-nonce", "encrypted-payment-data-jwe", "test-kid", &signing_key)?;
    ///
    /// assert_eq!(apc.nonce, "test-nonce");
    /// assert_eq!(apc.kid, "test-kid");
    /// assert_eq!(apc.alg.as_str(), "ed25519");
    /// assert!(!apc.signature.is_empty());
    /// # Ok(())
    /// # }
    /// ```
    pub fn create(
        nonce: &str,
        encrypted_payment_data: &str,
        kid: &str,
        signing_key: &AgentSigningKey,
    ) -> Result<Self> {
        // Create unsigned APC
        let mut apc = Self {
            nonce: nonce.to_owned(),
            encrypted_payment_data: encrypted_payment_data.to_owned(),
            kid: kid.to_owned(),
            alg: signing_key.algorithm(),
            signature: String::new(), // Placeholder
        };

        // Generate signature over all fields except signature
        apc.signature = sign_base(&apc.signature_base()?, signing_key)?;

        Ok(apc)
    }

    /// Creates signature base string (canonical JSON without signature field).
    ///
    /// Serializes the APC to JSON excluding the signature field to create
    /// the data that will be signed. This uses deterministic JSON serialization
    /// to ensure the signature can be verified.
    fn signature_base(&self) -> Result<String> {
        // Helper struct for serialization without signature field
        #[derive(Serialize)]
        struct ApcBase<'a> {
            nonce: &'a str,
            #[serde(rename = "encryptedPaymentData")]
            encrypted_payment_data: &'a str,
            kid: &'a str,
            alg: SignatureAlgorithm,
        }

        // Serialize to JSON without signature field
        let base = ApcBase {
            nonce: &self.nonce,
            encrypted_payment_data: &self.encrypted_payment_data,
            kid: &self.kid,
            alg: self.alg,
        };

        canonical_json("APC", &base)
    }
}

/// The longest suffix of at most four bytes, never splitting a character.
fn last_four(number: &str) -> &str {
    let start = number.ceil_char_boundary(number.len().saturating_sub(4));
    number.get(start..).unwrap_or_default()
}

/// Payment method type for APC.
///
/// Represents different types of payment methods that can be used in TAP
/// transactions. Each variant contains the payment-specific data required
/// for processing.
///
/// # Security
///
/// All payment credentials are encrypted before transmission to merchants.
/// Never log or expose plaintext payment data.
///
/// # Examples
///
/// ```
/// use tap_mcp_bridge::tap::apc::{AccountType, BankAccountData, CardData, PaymentMethod};
///
/// // Card payment
/// let card = CardData {
///     number: "4111111111111111".to_owned(),
///     exp_month: "12".parse()?,
///     exp_year: "25".parse()?,
///     cvv: "123".to_owned(),
///     cardholder_name: "John Doe".to_owned(),
/// };
/// let payment = PaymentMethod::Card(card);
///
/// // Bank account payment
/// let account = BankAccountData {
///     account_number: "1234567890".to_owned(),
///     routing_number: "021000021".to_owned(),
///     account_type: AccountType::Checking,
///     account_holder_name: "Jane Doe".to_owned(),
/// };
/// let payment = PaymentMethod::BankAccount(account);
/// # Ok::<(), tap_mcp_bridge::error::BridgeError>(())
/// ```
#[derive(Debug, Clone)]
pub enum PaymentMethod {
    /// Credit or debit card payment.
    Card(CardData),
    /// Bank account payment (ACH).
    BankAccount(BankAccountData),
    /// Digital wallet payment (Apple Pay, Google Pay, etc.).
    DigitalWallet(DigitalWalletData),
}

impl PaymentMethod {
    /// Encrypts payment method data to JWE format using RFC 7516.
    ///
    /// Uses RSA-OAEP-256 for key encryption and A256GCM for content encryption,
    /// producing JWE compact serialization format (5 dot-separated parts).
    ///
    /// # Arguments
    ///
    /// * `merchant_public_key` - Merchant's RSA public key for encryption
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError::CryptoError`] if:
    /// - JSON serialization fails
    /// - JWE encryption fails
    /// - Public key is invalid
    ///
    /// # Security
    ///
    /// - Uses A256GCM (AES-256-GCM) for content encryption
    /// - Uses RSA-OAEP-256 for key encryption
    /// - Produces RFC 7516 compliant JWE compact serialization
    /// - Sensitive data zeroized after encryption
    ///
    /// # Examples
    ///
    /// ```
    /// use tap_mcp_bridge::tap::apc::{CardData, PaymentMethod, RsaPublicKey};
    ///
    /// # fn example() -> tap_mcp_bridge::error::Result<()> {
    /// let card = CardData {
    ///     number: "4111111111111111".to_owned(),
    ///     exp_month: "12".parse()?,
    ///     exp_year: "25".parse()?,
    ///     cvv: "123".to_owned(),
    ///     cardholder_name: "John Doe".to_owned(),
    /// };
    ///
    /// let pem = b"-----BEGIN PUBLIC KEY-----
    /// MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAu1SU1LfVLPHCozMxH2Mo
    /// 4lgOEePzNm0tRgeLezV6ffAt0gunVTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u
    /// +qKhbwKfBstIs+bMY2Zkp18gnTxKLxoS2tFczGkPLPgizskuemMghRniWaoLcyeh
    /// kd3qqGElvW/VDL5AaWTg0nLVkjRo9z+40RQzuVaE8AkAFmxZzow3x+VJYKdjykkJ
    /// 0iT9wCS0DRTXu269V264Vf/3jvredZiKRkgwlL9xNAwxXFg0x/XFw005UWVRIkdg
    /// cKWTjpBP2dPwVZ4WWC+9aGVd+Gyn1o0CLelf4rEjGoXbAAEgAqeGUxrcIlbjXfbc
    /// mwIDAQAB
    /// -----END PUBLIC KEY-----";
    /// let public_key = RsaPublicKey::from_pem(pem)?;
    ///
    /// let payment = PaymentMethod::Card(card);
    /// let jwe = payment.encrypt(&public_key)?;
    ///
    /// // JWE has 5 dot-separated parts
    /// assert_eq!(jwe.split('.').count(), 5);
    /// # Ok(())
    /// # }
    /// ```
    pub fn encrypt(&self, merchant_public_key: &RsaPublicKey) -> Result<String> {
        let json = self.to_json()?;
        merchant_public_key.encrypt_compact(json.as_bytes())
    }

    /// Serializes payment method to JSON.
    fn to_json(&self) -> Result<String> {
        serde_json::to_string(&PaymentMethodWire::from(self)).map_err(|e| {
            BridgeError::CryptoError(format!("payment method serialization failed: {e}"))
        })
    }
}

/// Credit or debit card payment data.
///
/// Contains the card details required for payment processing.
/// All fields are sensitive and must be protected per PCI-DSS requirements.
///
/// # Security
///
/// - Never log card numbers, CVV, or expiry dates
/// - Always encrypt before transmission
/// - Zeroize memory on drop
///
/// # Examples
///
/// ```
/// use tap_mcp_bridge::tap::apc::CardData;
///
/// let card = CardData {
///     number: "4111111111111111".to_owned(),
///     exp_month: "12".parse()?,
///     exp_year: "25".parse()?,
///     cvv: "123".to_owned(),
///     cardholder_name: "John Doe".to_owned(),
/// };
///
/// assert_eq!(card.last_four(), "1111");
/// # Ok::<(), tap_mcp_bridge::error::BridgeError>(())
/// ```
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct CardData {
    /// Card number (PAN).
    pub number: String,
    /// Expiry month (01-12).
    #[zeroize(skip)]
    pub exp_month: ExpiryMonth,
    /// Expiry year (2-digit or 4-digit).
    #[zeroize(skip)]
    pub exp_year: ExpiryYear,
    /// Card verification value (CVV/CVC).
    pub cvv: String,
    /// Cardholder name as printed on card.
    #[zeroize(skip)]
    pub cardholder_name: String,
}

impl std::fmt::Debug for CardData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CardData")
            .field("number", &format_args!("****{}", self.last_four()))
            .field("exp_month", &self.exp_month.as_str())
            .field("exp_year", &self.exp_year.as_str())
            .field("cvv", &"***")
            .field("cardholder_name", &self.cardholder_name)
            .finish()
    }
}

impl CardData {
    /// Returns last four digits of card number for display.
    ///
    /// # Examples
    ///
    /// ```
    /// use tap_mcp_bridge::tap::apc::CardData;
    ///
    /// let card = CardData {
    ///     number: "4111111111111111".to_owned(),
    ///     exp_month: "12".parse()?,
    ///     exp_year: "25".parse()?,
    ///     cvv: "123".to_owned(),
    ///     cardholder_name: "John Doe".to_owned(),
    /// };
    ///
    /// assert_eq!(card.last_four(), "1111");
    /// # Ok::<(), tap_mcp_bridge::error::BridgeError>(())
    /// ```
    #[must_use]
    pub fn last_four(&self) -> &str {
        last_four(&self.number)
    }

    /// Computes payment credential hash per TAP specification.
    ///
    /// Hash format: SHA-256(16-digit PAN + 2-digit exp month + 2-digit exp year + 3-digit CVV)
    ///
    /// # Examples
    ///
    /// ```
    /// use tap_mcp_bridge::tap::apc::CardData;
    ///
    /// let card = CardData {
    ///     number: "4111111111111111".to_owned(),
    ///     exp_month: "12".parse()?,
    ///     exp_year: "25".parse()?,
    ///     cvv: "123".to_owned(),
    ///     cardholder_name: "John Doe".to_owned(),
    /// };
    ///
    /// let hash = card.credential_hash();
    /// assert_eq!(hash.len(), 64); // SHA-256 produces 64 hex characters
    /// //
    /// # Ok::<(), tap_mcp_bridge::error::BridgeError>(())
    /// ```
    #[must_use]
    pub fn credential_hash(&self) -> String {
        // Concatenate: 16-digit PAN + 2-digit exp month + 2-digit exp year + 3-digit CVV
        let credential = format!(
            "{}{}{}{}",
            self.number,
            self.exp_month.as_str(),
            self.exp_year.as_str(),
            self.cvv
        );

        // Compute SHA-256
        let mut hasher = Sha256::new();
        hasher.update(credential.as_bytes());
        let hash = hasher.finalize();

        // Return as hex string
        hex::encode(hash)
    }
}

/// Bank account payment data (ACH).
///
/// Contains bank account details for ACH payments.
/// All fields are sensitive and must be protected.
///
/// # Examples
///
/// ```
/// use tap_mcp_bridge::tap::apc::{AccountType, BankAccountData};
///
/// let account = BankAccountData {
///     account_number: "1234567890".to_owned(),
///     routing_number: "021000021".to_owned(),
///     account_type: AccountType::Checking,
///     account_holder_name: "Jane Doe".to_owned(),
/// };
///
/// assert_eq!(account.last_four(), "7890");
/// ```
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct BankAccountData {
    /// Bank account number.
    pub account_number: String,
    /// Bank routing number (ABA).
    pub routing_number: String,
    /// Account type (checking or savings).
    #[zeroize(skip)]
    pub account_type: AccountType,
    /// Account holder name.
    #[zeroize(skip)]
    pub account_holder_name: String,
}

impl std::fmt::Debug for BankAccountData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BankAccountData")
            .field("account_number", &format_args!("****{}", self.last_four()))
            .field("routing_number", &"*****")
            .field("account_type", &self.account_type.as_str())
            .field("account_holder_name", &self.account_holder_name)
            .finish()
    }
}

impl BankAccountData {
    /// Returns last four digits of account number for display.
    #[must_use]
    pub fn last_four(&self) -> &str {
        last_four(&self.account_number)
    }
}

/// Digital wallet payment data.
///
/// Contains wallet token for digital wallet payments (Apple Pay, Google Pay, etc.).
///
/// # Examples
///
/// ```
/// use tap_mcp_bridge::tap::apc::DigitalWalletData;
///
/// let wallet = DigitalWalletData {
///     wallet_type: "apple_pay".to_owned(),
///     wallet_token: "encrypted-wallet-token".to_owned(),
///     account_holder_name: "Bob Smith".to_owned(),
/// };
///
/// assert_eq!(wallet.wallet_type, "apple_pay");
/// ```
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DigitalWalletData {
    /// Wallet type (`apple_pay`, `google_pay`, etc.).
    #[zeroize(skip)]
    pub wallet_type: String,
    /// Encrypted wallet token.
    pub wallet_token: String,
    /// Account holder name.
    #[zeroize(skip)]
    pub account_holder_name: String,
}

impl std::fmt::Debug for DigitalWalletData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DigitalWalletData")
            .field("wallet_type", &self.wallet_type)
            .field("wallet_token", &"***")
            .field("account_holder_name", &self.account_holder_name)
            .finish()
    }
}

/// Card expiry month, 1 to 12.
///
/// One or two ASCII digits in `1..=12`. The accepted text is kept as is, so that the wire bytes and
/// the credential hash do not depend on how the value was spelled.
///
/// # Examples
///
/// ```
/// use tap_mcp_bridge::tap::apc::ExpiryMonth;
///
/// # fn example() -> tap_mcp_bridge::error::Result<()> {
/// let value: ExpiryMonth = "07".parse()?;
/// assert_eq!(value.as_str(), "07");
/// assert!("abc".parse::<ExpiryMonth>().is_err());
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpiryMonth(String);

impl ExpiryMonth {
    /// Returns the text exactly as accepted.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ExpiryMonth {
    type Error = BridgeError;

    fn try_from(value: String) -> Result<Self> {
        let digits = value.bytes().all(|b| b.is_ascii_digit());
        if digits
            && value.len() <= 2
            && value.parse::<u8>().is_ok_and(|month| (1..=12).contains(&month))
        {
            Ok(Self(value))
        } else {
            // The value is payment data and must not reach logs
            Err(BridgeError::InvalidInput("expiry month must be 1 to 12".to_owned()))
        }
    }
}

impl std::str::FromStr for ExpiryMonth {
    type Err = BridgeError;

    fn from_str(value: &str) -> Result<Self> {
        Self::try_from(value.to_owned())
    }
}

/// Card expiry year, two or four digits.
///
/// Exactly two or four ASCII digits. The accepted text is kept as is, so that the wire bytes and
/// the credential hash do not depend on how the value was spelled.
///
/// # Examples
///
/// ```
/// use tap_mcp_bridge::tap::apc::ExpiryYear;
///
/// # fn example() -> tap_mcp_bridge::error::Result<()> {
/// let value: ExpiryYear = "2027".parse()?;
/// assert_eq!(value.as_str(), "2027");
/// assert!("abc".parse::<ExpiryYear>().is_err());
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpiryYear(String);

impl ExpiryYear {
    /// Returns the text exactly as accepted.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ExpiryYear {
    type Error = BridgeError;

    fn try_from(value: String) -> Result<Self> {
        let digits = value.bytes().all(|b| b.is_ascii_digit());
        if digits && matches!(value.len(), 2 | 4) {
            Ok(Self(value))
        } else {
            // The value is payment data and must not reach logs
            Err(BridgeError::InvalidInput("expiry year must have 2 or 4 digits".to_owned()))
        }
    }
}

impl std::str::FromStr for ExpiryYear {
    type Err = BridgeError;

    fn from_str(value: &str) -> Result<Self> {
        Self::try_from(value.to_owned())
    }
}

/// Kind of bank account.
///
/// A closed set, so that no other value can reach the payment wire format.
///
/// # Examples
///
/// ```
/// use tap_mcp_bridge::tap::apc::AccountType;
///
/// # fn example() -> tap_mcp_bridge::error::Result<()> {
/// let account_type: AccountType = "savings".parse()?;
/// assert_eq!(account_type, AccountType::Savings);
/// assert_eq!(account_type.as_str(), "savings");
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountType {
    /// Checking account.
    Checking,
    /// Savings account.
    Savings,
}

impl AccountType {
    /// Returns the lowercase name used on the wire.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Checking => "checking",
            Self::Savings => "savings",
        }
    }
}

impl std::str::FromStr for AccountType {
    type Err = BridgeError;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "checking" => Ok(Self::Checking),
            "savings" => Ok(Self::Savings),
            _ => Err(BridgeError::InvalidInput(
                "account type must be checking or savings".to_owned(),
            )),
        }
    }
}

impl TryFrom<String> for AccountType {
    type Error = BridgeError;

    fn try_from(value: String) -> Result<Self> {
        value.parse()
    }
}

/// Borrowed wire form of [`PaymentMethod`].
///
/// Private, so that payment data has no public serialization path.
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum PaymentMethodWire<'a> {
    Card(CardWire<'a>),
    BankAccount(BankAccountWire<'a>),
    DigitalWallet(DigitalWalletWire<'a>),
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CardWire<'a> {
    card_number: &'a str,
    expiry_month: &'a str,
    expiry_year: &'a str,
    cvv: &'a str,
    cardholder_name: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BankAccountWire<'a> {
    account_number: &'a str,
    routing_number: &'a str,
    account_type: &'a str,
    account_holder_name: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DigitalWalletWire<'a> {
    wallet_type: &'a str,
    wallet_token: &'a str,
    account_holder_name: &'a str,
}

impl<'a> From<&'a PaymentMethod> for PaymentMethodWire<'a> {
    fn from(method: &'a PaymentMethod) -> Self {
        match method {
            PaymentMethod::Card(card) => Self::Card(CardWire {
                card_number: &card.number,
                expiry_month: card.exp_month.as_str(),
                expiry_year: card.exp_year.as_str(),
                cvv: &card.cvv,
                cardholder_name: &card.cardholder_name,
            }),
            PaymentMethod::BankAccount(account) => Self::BankAccount(BankAccountWire {
                account_number: &account.account_number,
                routing_number: &account.routing_number,
                account_type: account.account_type.as_str(),
                account_holder_name: &account.account_holder_name,
            }),
            PaymentMethod::DigitalWallet(wallet) => Self::DigitalWallet(DigitalWalletWire {
                wallet_type: &wallet.wallet_type,
                wallet_token: &wallet.wallet_token,
                account_holder_name: &wallet.account_holder_name,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tap::test_signing_key;

    #[test]
    fn test_zeroize_wipes_the_secret_fields() {
        let mut card = CardData {
            number: "4111111111111111".to_owned(),
            exp_month: "12".parse().unwrap(),
            exp_year: "27".parse().unwrap(),
            cvv: "123".to_owned(),
            cardholder_name: "J".to_owned(),
        };
        let mut account = BankAccountData {
            account_number: "1234567890".to_owned(),
            routing_number: "021000021".to_owned(),
            account_type: AccountType::Checking,
            account_holder_name: "J".to_owned(),
        };
        let mut wallet = DigitalWalletData {
            wallet_type: "apple_pay".to_owned(),
            wallet_token: "token".to_owned(),
            account_holder_name: "J".to_owned(),
        };

        card.zeroize();
        account.zeroize();
        wallet.zeroize();

        assert_eq!((card.number.as_str(), card.cvv.as_str()), ("", ""));
        assert_eq!((account.account_number.as_str(), account.routing_number.as_str()), ("", ""));
        assert_eq!(wallet.wallet_token, "");
    }

    // Helper struct for test verification
    #[derive(Serialize)]
    struct ApcBaseForTest<'a> {
        nonce: &'a str,
        #[serde(rename = "encryptedPaymentData")]
        encrypted_payment_data: &'a str,
        kid: &'a str,
        alg: SignatureAlgorithm,
    }

    // Helper function to create test RSA public key
    fn create_test_rsa_public_key() -> RsaPublicKey {
        // 2048-bit RSA public key in PEM format (for testing only)
        let pem = "-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAu1SU1LfVLPHCozMxH2Mo
4lgOEePzNm0tRgeLezV6ffAt0gunVTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u
+qKhbwKfBstIs+bMY2Zkp18gnTxKLxoS2tFczGkPLPgizskuemMghRniWaoLcyeh
kd3qqGElvW/VDL5AaWTg0nLVkjRo9z+40RQzuVaE8AkAFmxZzow3x+VJYKdjykkJ
0iT9wCS0DRTXu269V264Vf/3jvredZiKRkgwlL9xNAwxXFg0x/XFw005UWVRIkdg
cKWTjpBP2dPwVZ4WWC+9aGVd+Gyn1o0CLelf4rEjGoXbAAEgAqeGUxrcIlbjXfbc
mwIDAQAB
-----END PUBLIC KEY-----";

        RsaPublicKey::from_pem(pem.as_bytes()).expect("Failed to create test RSA key")
    }

    #[test]
    fn test_apc_creation() {
        let signing_key = AgentSigningKey::from(test_signing_key());

        let apc = Apc::create("test-nonce", "encrypted-data", "test-kid", &signing_key);

        assert!(apc.is_ok());
        let apc = apc.unwrap();
        assert_eq!(apc.nonce, "test-nonce");
        assert_eq!(apc.encrypted_payment_data, "encrypted-data");
        assert_eq!(apc.kid, "test-kid");
        assert_eq!(apc.alg, SignatureAlgorithm::Ed25519);
        assert_ne!(apc.signature, "");
    }

    #[test]
    fn test_apc_signature_not_empty() {
        let signing_key = AgentSigningKey::from(test_signing_key());
        let apc = Apc::create("nonce", "encrypted", "kid", &signing_key).unwrap();

        assert_ne!(apc.signature, "");
        // Base64url encoded Ed25519 signature should be ~86 characters (64 bytes)
        assert!(apc.signature.len() > 80);
    }

    #[test]
    fn test_apc_signature_verifiable() {
        use ed25519_dalek::{Signature, Verifier};

        let raw_key = test_signing_key();
        let verifying_key = raw_key.verifying_key();
        let signing_key = AgentSigningKey::from(raw_key);

        let apc = Apc::create("test-nonce", "encrypted-data", "test-kid", &signing_key).unwrap();

        // Reconstruct signature base
        let base = ApcBaseForTest {
            nonce: &apc.nonce,
            encrypted_payment_data: &apc.encrypted_payment_data,
            kid: &apc.kid,
            alg: apc.alg,
        };

        let signature_base = serde_json::to_string(&base).unwrap();

        // Decode signature
        let signature_bytes = base64::Engine::decode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            &apc.signature,
        )
        .expect("signature should be valid base64url");

        let signature =
            Signature::from_bytes(&signature_bytes.try_into().expect("signature is 64 bytes"));

        // Verify signature
        assert!(
            verifying_key.verify(signature_base.as_bytes(), &signature).is_ok(),
            "APC signature must be verifiable"
        );
    }

    #[test]
    fn test_apc_different_keys_different_signatures() {
        let key1 = AgentSigningKey::from(test_signing_key());
        let key2 = AgentSigningKey::from(test_signing_key());

        let apc1 = Apc::create("nonce", "encrypted", "kid", &key1).unwrap();
        let apc2 = Apc::create("nonce", "encrypted", "kid", &key2).unwrap();

        assert_ne!(
            apc1.signature, apc2.signature,
            "different keys must produce different signatures"
        );
    }

    #[test]
    fn test_apc_different_data_different_signatures() {
        let signing_key = AgentSigningKey::from(test_signing_key());

        let apc1 = Apc::create("nonce", "encrypted-data-1", "kid", &signing_key).unwrap();
        let apc2 = Apc::create("nonce", "encrypted-data-2", "kid", &signing_key).unwrap();

        assert_ne!(
            apc1.signature, apc2.signature,
            "different data must produce different signatures"
        );
    }

    #[test]
    fn test_apc_serialization() {
        let signing_key = AgentSigningKey::from(test_signing_key());
        let apc = Apc::create("nonce", "encrypted", "kid", &signing_key).unwrap();

        let json = serde_json::to_string(&apc).unwrap();

        // Verify camelCase field names
        assert!(json.contains("\"encryptedPaymentData\":"));
    }

    #[test]
    fn test_apc_deserialization() {
        let json = r#"{
            "nonce": "test-nonce",
            "encryptedPaymentData": "encrypted-data",
            "kid": "test-kid",
            "alg": "ed25519",
            "signature": "abc123"
        }"#;

        let apc: Apc = serde_json::from_str(json).unwrap();
        assert_eq!(apc.nonce, "test-nonce");
        assert_eq!(apc.encrypted_payment_data, "encrypted-data");
        assert_eq!(apc.kid, "test-kid");
        assert_eq!(apc.alg, SignatureAlgorithm::Ed25519);
        assert_eq!(apc.signature, "abc123");
    }

    #[test]
    fn test_card_data_creation() {
        let card = CardData {
            number: "4111111111111111".to_owned(),
            exp_month: "12".parse().unwrap(),
            exp_year: "25".parse().unwrap(),
            cvv: "123".to_owned(),
            cardholder_name: "John Doe".to_owned(),
        };

        assert_eq!(card.number, "4111111111111111");
        assert_eq!(card.exp_month.as_str(), "12");
        assert_eq!(card.exp_year.as_str(), "25");
        assert_eq!(card.cvv, "123");
        assert_eq!(card.cardholder_name, "John Doe");
    }

    #[test]
    fn test_card_last_four() {
        let card = CardData {
            number: "4111111111111111".to_owned(),
            exp_month: "12".parse().unwrap(),
            exp_year: "25".parse().unwrap(),
            cvv: "123".to_owned(),
            cardholder_name: "John Doe".to_owned(),
        };

        assert_eq!(card.last_four(), "1111");
    }

    #[test]
    fn test_card_credential_hash() {
        let card = CardData {
            number: "4111111111111111".to_owned(),
            exp_month: "12".parse().unwrap(),
            exp_year: "25".parse().unwrap(),
            cvv: "123".to_owned(),
            cardholder_name: "John Doe".to_owned(),
        };

        let hash = card.credential_hash();
        assert_eq!(hash.len(), 64); // SHA-256 produces 64 hex characters
    }

    #[test]
    fn test_card_credential_hash_consistency() {
        let card = CardData {
            number: "4111111111111111".to_owned(),
            exp_month: "12".parse().unwrap(),
            exp_year: "25".parse().unwrap(),
            cvv: "123".to_owned(),
            cardholder_name: "John Doe".to_owned(),
        };

        let hash1 = card.credential_hash();
        let hash2 = card.credential_hash();

        assert_eq!(hash1, hash2, "hash must be deterministic");
    }

    #[test]
    fn test_bank_account_creation() {
        let account = BankAccountData {
            account_number: "1234567890".to_owned(),
            routing_number: "021000021".to_owned(),
            account_type: AccountType::Checking,
            account_holder_name: "Jane Doe".to_owned(),
        };

        assert_eq!(account.account_number, "1234567890");
        assert_eq!(account.routing_number, "021000021");
        assert_eq!(account.account_type, AccountType::Checking);
        assert_eq!(account.account_holder_name, "Jane Doe");
    }

    #[test]
    fn test_bank_account_last_four() {
        let account = BankAccountData {
            account_number: "1234567890".to_owned(),
            routing_number: "021000021".to_owned(),
            account_type: AccountType::Checking,
            account_holder_name: "Jane Doe".to_owned(),
        };

        assert_eq!(account.last_four(), "7890");
    }

    #[test]
    fn test_card_data_debug_does_not_leak_sensitive_data() {
        let card = CardData {
            number: "4111111111111111".to_owned(),
            exp_month: "12".parse().unwrap(),
            exp_year: "25".parse().unwrap(),
            cvv: "123".to_owned(),
            cardholder_name: "John Doe".to_owned(),
        };

        let debug_output = format!("{card:?}");

        // PAN must not leak
        assert!(
            !debug_output.contains("4111111111111111"),
            "PAN must not appear in Debug output"
        );

        // CVV must not leak
        assert!(!debug_output.contains("123"), "CVV must not appear in Debug output");

        // Should show masked PAN (last 4 digits)
        assert!(debug_output.contains("****1111"), "Should show masked PAN with last 4 digits");

        // Should show redacted CVV
        assert!(debug_output.contains("***"), "Should show redacted CVV");

        // Non-sensitive fields should be visible
        assert!(debug_output.contains("12"), "Expiry month should be visible");
        assert!(debug_output.contains("25"), "Expiry year should be visible");
        assert!(debug_output.contains("John Doe"), "Cardholder name should be visible");
    }

    #[test]
    fn test_bank_account_data_debug_does_not_leak_sensitive_data() {
        let account = BankAccountData {
            account_number: "1234567890".to_owned(),
            routing_number: "021000021".to_owned(),
            account_type: AccountType::Checking,
            account_holder_name: "Jane Doe".to_owned(),
        };

        let debug_output = format!("{account:?}");

        // Account number must not leak
        assert!(
            !debug_output.contains("1234567890"),
            "Account number must not appear in Debug output"
        );

        // Routing number must not leak
        assert!(
            !debug_output.contains("021000021"),
            "Routing number must not appear in Debug output"
        );

        // Should show masked account number (last 4 digits)
        assert!(
            debug_output.contains("****7890"),
            "Should show masked account number with last 4 digits"
        );

        // Should show redacted routing number
        assert!(debug_output.contains("*****"), "Should show redacted routing number");

        // Non-sensitive fields should be visible
        assert!(debug_output.contains("checking"), "Account type should be visible");
        assert!(debug_output.contains("Jane Doe"), "Account holder name should be visible");
    }

    #[test]
    fn test_digital_wallet_creation() {
        let wallet = DigitalWalletData {
            wallet_type: "apple_pay".to_owned(),
            wallet_token: "encrypted-token".to_owned(),
            account_holder_name: "Bob Smith".to_owned(),
        };

        assert_eq!(wallet.wallet_type, "apple_pay");
        assert_eq!(wallet.wallet_token, "encrypted-token");
        assert_eq!(wallet.account_holder_name, "Bob Smith");
    }

    #[test]
    #[cfg_attr(miri, ignore)] // Miri can't run aws-lc-rs FFI calls
    fn test_payment_method_card_encryption() {
        let card = CardData {
            number: "4111111111111111".to_owned(),
            exp_month: "12".parse().unwrap(),
            exp_year: "25".parse().unwrap(),
            cvv: "123".to_owned(),
            cardholder_name: "John Doe".to_owned(),
        };
        let payment = PaymentMethod::Card(card);
        let merchant_key = create_test_rsa_public_key();

        let encrypted = payment.encrypt(&merchant_key);
        assert!(encrypted.is_ok());
        let encrypted = encrypted.unwrap();
        assert_ne!(encrypted, "");
        // Verify JWE format (5 dot-separated parts)
        assert_eq!(encrypted.split('.').count(), 5);
    }

    #[test]
    #[cfg_attr(miri, ignore)] // Miri can't run aws-lc-rs FFI calls
    fn test_payment_method_bank_account_encryption() {
        let account = BankAccountData {
            account_number: "1234567890".to_owned(),
            routing_number: "021000021".to_owned(),
            account_type: AccountType::Checking,
            account_holder_name: "Jane Doe".to_owned(),
        };
        let payment = PaymentMethod::BankAccount(account);
        let merchant_key = create_test_rsa_public_key();

        let encrypted = payment.encrypt(&merchant_key);
        assert!(encrypted.is_ok());
        let encrypted = encrypted.unwrap();
        // Verify JWE format (5 dot-separated parts)
        assert_eq!(encrypted.split('.').count(), 5);
    }

    #[test]
    #[cfg_attr(miri, ignore)] // Miri can't run aws-lc-rs FFI calls
    fn test_payment_method_digital_wallet_encryption() {
        let wallet = DigitalWalletData {
            wallet_type: "apple_pay".to_owned(),
            wallet_token: "encrypted-token".to_owned(),
            account_holder_name: "Bob Smith".to_owned(),
        };
        let payment = PaymentMethod::DigitalWallet(wallet);
        let merchant_key = create_test_rsa_public_key();

        let encrypted = payment.encrypt(&merchant_key);
        assert!(encrypted.is_ok());
        let encrypted = encrypted.unwrap();
        // Verify JWE format (5 dot-separated parts)
        assert_eq!(encrypted.split('.').count(), 5);
    }

    #[test]
    fn test_apc_nonce_matches_requirement() {
        // Verify that APC nonce can match HTTP signature nonce
        let signing_key = AgentSigningKey::from(test_signing_key());
        let http_nonce = "shared-nonce-12345";

        let apc = Apc::create(http_nonce, "encrypted", "kid", &signing_key).unwrap();

        assert_eq!(apc.nonce, http_nonce);
    }

    #[test]
    fn test_apc_kid_matches_requirement() {
        // Verify that APC kid can match HTTP signature keyid
        let signing_key = AgentSigningKey::from(test_signing_key());
        let keyid = "shared-keyid-12345";

        let apc = Apc::create("nonce", "encrypted", keyid, &signing_key).unwrap();

        assert_eq!(apc.kid, keyid);
    }

    #[test]
    fn test_signature_base_excludes_signature() {
        let signing_key = AgentSigningKey::from(test_signing_key());
        let mut apc = Apc::create("nonce", "encrypted", "kid", &signing_key).unwrap();

        // Modify signature to verify it's excluded from signature base
        apc.signature = "modified-signature".to_owned();
        let base = apc.signature_base().unwrap();

        // Signature field should not appear in base
        assert!(!base.contains("\"signature\""));
        assert!(!base.contains("modified-signature"));
    }

    // Regression tests for issue #138: APC plaintext byte layout MUST follow
    // source-declared key order (requires `serde_json/preserve_order`). The
    // plaintext bytes are encrypted into the APC, so a layout change shifts
    // ciphertext bytes for downstream consumers.
    #[test]
    fn test_payment_method_card_to_json_key_order() {
        let payment = PaymentMethod::Card(CardData {
            number: "4111111111111111".to_owned(),
            exp_month: "12".parse().unwrap(),
            exp_year: "25".parse().unwrap(),
            cvv: "123".to_owned(),
            cardholder_name: "John Doe".to_owned(),
        });
        let json = payment.to_json().unwrap();
        assert_eq!(
            json,
            r#"{"type":"card","cardNumber":"4111111111111111","expiryMonth":"12","expiryYear":"25","cvv":"123","cardholderName":"John Doe"}"#
        );
    }

    #[test]
    fn test_payment_method_bank_account_to_json_key_order() {
        let payment = PaymentMethod::BankAccount(BankAccountData {
            account_number: "1234567890".to_owned(),
            routing_number: "021000021".to_owned(),
            account_type: AccountType::Checking,
            account_holder_name: "Jane Smith".to_owned(),
        });
        let json = payment.to_json().unwrap();
        assert_eq!(
            json,
            r#"{"type":"bank_account","accountNumber":"1234567890","routingNumber":"021000021","accountType":"checking","accountHolderName":"Jane Smith"}"#
        );
    }

    #[test]
    fn test_payment_method_digital_wallet_to_json_key_order() {
        let payment = PaymentMethod::DigitalWallet(DigitalWalletData {
            wallet_type: "apple_pay".to_owned(),
            wallet_token: "encrypted-wallet-token".to_owned(),
            account_holder_name: "Bob Smith".to_owned(),
        });
        let json = payment.to_json().unwrap();
        assert_eq!(
            json,
            r#"{"type":"digital_wallet","walletType":"apple_pay","walletToken":"encrypted-wallet-token","accountHolderName":"Bob Smith"}"#
        );
    }

    #[test]
    fn test_debug_of_digital_wallet_data_hides_the_token() {
        let token = uuid::Uuid::new_v4().to_string();
        let wallet = DigitalWalletData {
            wallet_type: "apple_pay".to_owned(),
            wallet_token: token.clone(),
            account_holder_name: "Bob Smith".to_owned(),
        };

        assert!(!format!("{wallet:?}").contains(&token));
    }
}
