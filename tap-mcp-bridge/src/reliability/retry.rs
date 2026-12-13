//! Exponential backoff retry logic for transient failures.
//!
//! This module provides retry functionality with exponential backoff
//! for handling transient network errors and temporary merchant unavailability.

use std::time::Duration;

use crate::BridgeError;

/// Configuration for retry behavior.
///
/// Defines the parameters for exponential backoff retry logic.
/// The delay between retries increases exponentially up to a maximum value.
///
/// # Examples
///
/// ```
/// use std::time::Duration;
///
/// use tap_mcp_bridge::reliability::RetryPolicy;
///
/// // Default policy: 3 attempts, 100ms initial delay, 5s max delay
/// let policy = RetryPolicy::default();
///
/// // Custom policy: more aggressive retries
/// let aggressive = RetryPolicy {
///     max_attempts: 5,
///     initial_delay: Duration::from_millis(50),
///     max_delay: Duration::from_secs(10),
///     backoff_multiplier: 2.0,
/// };
/// ```
#[derive(Debug, Clone)]
pub struct RetryPolicy {
    /// Maximum number of retry attempts (default: 3)
    pub max_attempts: u32,
    /// Initial delay between retries (default: 100ms)
    pub initial_delay: Duration,
    /// Maximum delay between retries (default: 5s)
    pub max_delay: Duration,
    /// Multiplier for exponential backoff (default: 2.0)
    pub backoff_multiplier: f64,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            initial_delay: Duration::from_millis(100),
            max_delay: Duration::from_secs(5),
            backoff_multiplier: 2.0,
        }
    }
}

impl RetryPolicy {
    /// Creates a new retry policy with default values.
    ///
    /// # Examples
    ///
    /// ```
    /// use tap_mcp_bridge::reliability::RetryPolicy;
    ///
    /// let policy = RetryPolicy::new();
    /// assert_eq!(policy.max_attempts, 3);
    /// ```
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a policy with custom maximum attempts.
    ///
    /// # Examples
    ///
    /// ```
    /// use tap_mcp_bridge::reliability::RetryPolicy;
    ///
    /// let policy = RetryPolicy::with_max_attempts(5);
    /// assert_eq!(policy.max_attempts, 5);
    /// ```
    #[must_use]
    pub fn with_max_attempts(max_attempts: u32) -> Self {
        Self { max_attempts, ..Self::default() }
    }

    /// Calculates delay for a specific attempt.
    ///
    /// Uses exponential backoff: delay = `initial_delay` * (multiplier ^ attempt)
    /// Capped at `max_delay` to prevent excessive waits.
    fn delay_for_attempt(&self, attempt: u32) -> Duration {
        #[expect(
            clippy::cast_precision_loss,
            reason = "acceptable for duration calculations"
        )]
        let delay_ms = self.initial_delay.as_millis() as f64
            * self
                .backoff_multiplier
                .powi(attempt.try_into().expect("attempt count should fit in i32"));
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "delay_ms is guaranteed to be positive and within reasonable bounds"
        )]
        let delay = Duration::from_millis(delay_ms as u64);
        delay.min(self.max_delay)
    }
}

/// Executes operation with exponential backoff retry.
///
/// Calls the operation up to `max_attempts` times, with exponentially
/// increasing delays between attempts. Only errors accepted by
/// [`is_retryable`] are retried; any other error is returned at once, so that
/// permanent failures are never repeated against a merchant.
///
/// Wrap only operations that are safe to repeat, such as reads: a state-changing request whose
/// failure is retryable may already have been applied.
///
/// # Examples
///
/// ```
/// use std::sync::atomic::{AtomicU32, Ordering};
///
/// use tap_mcp_bridge::{
///     BridgeError,
///     reliability::{RetryPolicy, retry_with_backoff},
/// };
///
/// # async fn example() -> tap_mcp_bridge::Result<()> {
/// let policy = RetryPolicy::default();
/// let calls = AtomicU32::new(0);
///
/// let result: tap_mcp_bridge::Result<()> = retry_with_backoff(&policy, || {
///     calls.fetch_add(1, Ordering::Relaxed);
///     async { Err(BridgeError::InvalidInput("permanent".to_owned())) }
/// })
/// .await;
///
/// assert!(result.is_err());
/// assert_eq!(calls.load(Ordering::Relaxed), 1);
/// # Ok(())
/// # }
/// ```
///
/// # Errors
///
/// Returns the first non-retryable error, or the last error once all attempts
/// are used up. If a later attempt yields [`BridgeError::CircuitOpen`], returns the error of the
/// attempt before it, which says why the circuit opened.
///
/// # Panics
///
/// Panics if `max_attempts` is 0 (which would be a configuration error).
/// Always configure `RetryPolicy` with at least 1 attempt.
pub async fn retry_with_backoff<F, Fut, T>(
    policy: &RetryPolicy,
    mut operation: F,
) -> Result<T, BridgeError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, BridgeError>>,
{
    assert!(policy.max_attempts > 0, "max_attempts must be at least 1");
    let mut attempt = 0;
    let mut previous = None;

    loop {
        match operation().await {
            Ok(value) => {
                if attempt > 0 {
                    tracing::info!(attempt = attempt + 1, "Operation succeeded after retry");
                }
                return Ok(value);
            }
            Err(error) => {
                if matches!(error, BridgeError::CircuitOpen)
                    && let Some(previous) = previous.take()
                {
                    return Err(previous);
                }
                if attempt + 1 >= policy.max_attempts || !is_retryable(&error) {
                    return Err(error);
                }

                let delay = policy.delay_for_attempt(attempt);
                tracing::warn!(
                    attempt = attempt + 1,
                    max_attempts = policy.max_attempts,
                    delay_ms = delay.as_millis(),
                    error = %error,
                    "Operation failed, retrying"
                );
                previous = Some(error);
                tokio::time::sleep(delay).await;
                attempt += 1;
            }
        }
    }
}

/// Determines if an error is retryable.
///
/// Returns `true` for transient network errors that might succeed on retry,
/// such as timeouts, connection failures, dropped requests, and server errors.
///
/// Returns `false` for errors that indicate permanent failures or client-side
/// issues that won't be resolved by retrying, such as validation errors,
/// authentication failures, or protocol violations.
///
/// `true` means the failure looks transient, not that repeating the request is safe. A merchant
/// may have applied a state-changing request (payment, order, cart, subscription) before the
/// timeout, dropped connection or 5xx, so repeating it can pay or order twice.
///
/// # Examples
///
/// ```
/// use tap_mcp_bridge::{BridgeError, reliability::is_retryable};
///
/// // Validation errors are not retryable
/// let error = BridgeError::InvalidMerchantUrl("http://localhost".to_string());
/// assert!(!is_retryable(&error));
///
/// // Signature errors are not retryable
/// let error = BridgeError::SignatureError("invalid key".to_string());
/// assert!(!is_retryable(&error));
/// ```
///
/// # Retryable Errors
///
/// - HTTP timeouts
/// - Connection failures
/// - Requests dropped before a response arrived
/// - Response bodies cut short or not decodable
/// - Server errors (5xx status codes), including [`BridgeError::MerchantStatus`]
///
/// # Non-Retryable Errors
///
/// - Signature/crypto errors (indicate configuration issues)
/// - Validation errors (indicate bad input)
/// - Merchant protocol errors (indicate incompatibility)
/// - Security errors (replay attacks, expired requests)
/// - [`BridgeError::OutcomeUnknown`] and [`BridgeError::AcceptedResponseUnreadable`]: a write that
///   may be in effect
#[must_use]
#[expect(
    clippy::match_same_arms,
    reason = "separate arms for clarity and future extensibility"
)]
pub fn is_retryable(error: &BridgeError) -> bool {
    match error {
        BridgeError::HttpError(e) => {
            // Retry on timeouts, connection errors, dropped requests, cut bodies or server errors
            e.is_timeout()
                || e.is_connect()
                || e.is_request()
                || e.is_body()
                || e.is_decode()
                || e.status().is_some_and(|s| s.is_server_error())
        }
        // Don't retry validation or crypto errors
        BridgeError::SignatureError(_)
        | BridgeError::CryptoError(_)
        | BridgeError::InvalidMerchantUrl(_)
        | BridgeError::InvalidConsumerId(_)
        | BridgeError::InvalidInput(_)
        | BridgeError::InvalidPlanId(_)
        | BridgeError::InvalidSubscriptionId(_) => false,
        // Don't retry merchant protocol errors
        BridgeError::MerchantError(_) => false,
        // Don't retry merchant configuration errors
        BridgeError::MerchantConfigError(_) | BridgeError::FieldMappingError(_) => false,
        // Don't retry security errors
        BridgeError::ReplayAttack
        | BridgeError::ReplayCacheSaturated
        | BridgeError::RequestTooOld(_) => false,
        // Don't retry rate limit errors (should implement backoff instead)
        BridgeError::RateLimitExceeded => false,
        // Don't retry circuit breaker open (should wait for recovery)
        BridgeError::CircuitOpen => false,
        // Don't retry transport errors (protocol-specific failures)
        BridgeError::TransportError(_) => false,
        // Don't retry unsupported protocol errors (configuration issue)
        BridgeError::UnsupportedProtocol(_) => false,
        // Don't retry subscription errors (business logic failures)
        BridgeError::SubscriptionError(_)
        | BridgeError::InvalidStateTransition { .. }
        | BridgeError::UsageError(_)
        | BridgeError::ProrationError(_)
        | BridgeError::PaymentMethodChangeError(_)
        | BridgeError::SubscriptionNotFound(_)
        | BridgeError::PlanNotFound(_) => false,
        // A client error will not change on retry, a server error may
        BridgeError::MerchantStatus { status, .. } => status.is_server_error(),
        BridgeError::ResponseTooLarge { .. } | BridgeError::AcceptedResponseUnreadable => false,
        // The write may already be in effect
        BridgeError::OutcomeUnknown { .. } => false,

        // A token failure is left to the next call; a currency mismatch repeats identically
        BridgeError::TokenEndpoint { .. } | BridgeError::CurrencyMismatch { .. } => false,
    }
}

#[cfg(test)]
#[expect(
    clippy::str_to_string,
    reason = "test code uses these patterns for readability"
)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    fn unavailable() -> BridgeError {
        BridgeError::MerchantStatus {
            status: reqwest::StatusCode::SERVICE_UNAVAILABLE,
            excerpt: String::new(),
        }
    }

    #[test]
    fn test_retry_policy_default() {
        let policy = RetryPolicy::default();
        assert_eq!(policy.max_attempts, 3);
        assert_eq!(policy.initial_delay, Duration::from_millis(100));
        assert_eq!(policy.max_delay, Duration::from_secs(5));
        assert!((policy.backoff_multiplier - 2.0).abs() < f64::EPSILON);
    }

    #[test]
    fn test_retry_policy_new() {
        let policy = RetryPolicy::new();
        assert_eq!(policy.max_attempts, 3);
    }

    #[test]
    fn test_retry_policy_with_max_attempts() {
        let policy = RetryPolicy::with_max_attempts(5);
        assert_eq!(policy.max_attempts, 5);
        assert_eq!(policy.initial_delay, Duration::from_millis(100));
    }

    #[test]
    fn test_delay_for_attempt() {
        let policy = RetryPolicy::default();

        // First retry: 100ms * 2^0 = 100ms
        assert_eq!(policy.delay_for_attempt(0), Duration::from_millis(100));

        // Second retry: 100ms * 2^1 = 200ms
        assert_eq!(policy.delay_for_attempt(1), Duration::from_millis(200));

        // Third retry: 100ms * 2^2 = 400ms
        assert_eq!(policy.delay_for_attempt(2), Duration::from_millis(400));

        // Fourth retry: 100ms * 2^3 = 800ms
        assert_eq!(policy.delay_for_attempt(3), Duration::from_millis(800));
    }

    #[test]
    fn test_delay_capped_at_max() {
        let policy = RetryPolicy {
            max_attempts: 10,
            initial_delay: Duration::from_millis(100),
            max_delay: Duration::from_secs(1),
            backoff_multiplier: 2.0,
        };

        // Large attempt number should be capped at max_delay
        let delay = policy.delay_for_attempt(10);
        assert_eq!(delay, Duration::from_secs(1));
    }

    #[tokio::test]
    async fn test_retry_with_backoff_success_first_attempt() {
        let policy = RetryPolicy::with_max_attempts(3);
        let call_count = Arc::new(Mutex::new(0));

        let count_clone = Arc::clone(&call_count);
        let result = retry_with_backoff(&policy, || {
            let count = Arc::clone(&count_clone);
            async move {
                let mut c = count.lock().unwrap();
                *c += 1;
                Ok::<i32, BridgeError>(42)
            }
        })
        .await;

        assert_eq!(result.unwrap(), 42);
        assert_eq!(*call_count.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn test_retry_with_backoff_success_after_retries() {
        let policy = RetryPolicy::with_max_attempts(3);
        let call_count = Arc::new(Mutex::new(0));

        let count_clone = Arc::clone(&call_count);
        let result = retry_with_backoff(&policy, || {
            let count = Arc::clone(&count_clone);
            async move {
                let mut c = count.lock().unwrap();
                *c += 1;
                let current = *c;
                drop(c);

                if current < 3 {
                    Err(unavailable())
                } else {
                    Ok::<i32, BridgeError>(42)
                }
            }
        })
        .await;

        assert_eq!(result.unwrap(), 42);
        assert_eq!(*call_count.lock().unwrap(), 3);
    }

    #[tokio::test]
    async fn test_retry_with_backoff_all_attempts_fail() {
        let policy = RetryPolicy::with_max_attempts(3);
        let call_count = Arc::new(Mutex::new(0));

        let count_clone = Arc::clone(&call_count);
        let result = retry_with_backoff(&policy, || {
            let count = Arc::clone(&count_clone);
            async move {
                let mut c = count.lock().unwrap();
                *c += 1;
                drop(c);
                Err::<i32, BridgeError>(unavailable())
            }
        })
        .await;

        assert!(result.is_err());
        assert_eq!(*call_count.lock().unwrap(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn test_retry_with_backoff_timing() {
        let policy = RetryPolicy {
            max_attempts: 3,
            initial_delay: Duration::from_millis(10),
            max_delay: Duration::from_secs(1),
            backoff_multiplier: 2.0,
        };
        let call_count = Arc::new(Mutex::new(0));

        let start = tokio::time::Instant::now();
        let count_clone = Arc::clone(&call_count);
        let _result = retry_with_backoff(&policy, || {
            let count = Arc::clone(&count_clone);
            async move {
                let mut c = count.lock().unwrap();
                *c += 1;
                drop(c);
                Err::<i32, BridgeError>(unavailable())
            }
        })
        .await;

        let elapsed = start.elapsed();

        // Should have delays: 10ms + 20ms = 30ms minimum
        // The paused clock makes this independent of host load
        assert!(elapsed >= Duration::from_millis(30), "Expected at least 30ms, got {elapsed:?}");
        assert_eq!(*call_count.lock().unwrap(), 3);
    }

    #[test]
    fn test_is_not_retryable_signature_error() {
        let error = BridgeError::SignatureError("invalid key".to_string());
        assert!(!is_retryable(&error));
    }

    #[test]
    fn test_is_not_retryable_crypto_error() {
        let error = BridgeError::CryptoError("hash failed".to_string());
        assert!(!is_retryable(&error));
    }

    #[test]
    fn test_is_not_retryable_invalid_url() {
        let error = BridgeError::InvalidMerchantUrl("http://localhost".to_string());
        assert!(!is_retryable(&error));
    }

    #[test]
    fn test_is_not_retryable_invalid_consumer_id() {
        let error = BridgeError::InvalidConsumerId("invalid@id".to_string());
        assert!(!is_retryable(&error));
    }

    #[test]
    fn test_is_not_retryable_merchant_error() {
        let error = BridgeError::MerchantError("protocol violation".to_string());
        assert!(!is_retryable(&error));
    }

    #[test]
    fn test_is_not_retryable_replay_attack() {
        let error = BridgeError::ReplayAttack;
        assert!(!is_retryable(&error));
    }

    #[test]
    fn test_is_not_retryable_request_too_old() {
        let error = BridgeError::RequestTooOld(std::time::SystemTime::now());
        assert!(!is_retryable(&error));
    }

    #[test]
    fn test_is_not_retryable_rate_limit_exceeded() {
        let error = BridgeError::RateLimitExceeded;
        assert!(!is_retryable(&error));
    }

    #[test]
    fn test_is_not_retryable_circuit_open() {
        let error = BridgeError::CircuitOpen;
        assert!(!is_retryable(&error));
    }

    #[tokio::test]
    async fn test_retry_with_backoff_single_attempt() {
        let policy = RetryPolicy::with_max_attempts(1);
        let call_count = Arc::new(Mutex::new(0));

        let count_clone = Arc::clone(&call_count);
        let result = retry_with_backoff(&policy, || {
            let count = Arc::clone(&count_clone);
            async move {
                let mut c = count.lock().unwrap();
                *c += 1;
                drop(c);
                Err::<i32, BridgeError>(BridgeError::SignatureError("error".to_string()))
            }
        })
        .await;

        assert!(result.is_err());
        assert_eq!(*call_count.lock().unwrap(), 1);
    }

    #[test]
    fn test_delay_for_attempt_large_values() {
        let policy = RetryPolicy {
            max_attempts: 100,
            initial_delay: Duration::from_millis(100),
            max_delay: Duration::from_mins(1),
            backoff_multiplier: 2.0,
        };

        // Very large attempt number should still be capped
        let delay = policy.delay_for_attempt(100);
        assert_eq!(delay, Duration::from_mins(1));
    }

    #[tokio::test]
    async fn test_retry_with_backoff_immediate_success() {
        let policy = RetryPolicy::with_max_attempts(5);
        let call_count = Arc::new(Mutex::new(0));

        let count_clone = Arc::clone(&call_count);
        let result = retry_with_backoff(&policy, || {
            let count = Arc::clone(&count_clone);
            async move {
                let mut c = count.lock().unwrap();
                *c += 1;
                drop(c);
                Ok::<i32, BridgeError>(42)
            }
        })
        .await;

        assert_eq!(result.unwrap(), 42);
        // Should only call once if first attempt succeeds
        assert_eq!(*call_count.lock().unwrap(), 1);
    }
}
