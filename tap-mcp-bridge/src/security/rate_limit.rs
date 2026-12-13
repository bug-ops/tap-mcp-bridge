//! Token bucket rate limiting implementation.
//!
//! Provides rate limiting to prevent abuse and `DoS` attacks against TAP operations.
//! The token bucket algorithm allows bursts while maintaining a maximum average rate.
//!
//! # Token Bucket Algorithm
//!
//! The token bucket algorithm works as follows:
//! 1. Tokens are added to the bucket at a constant rate (`requests_per_second`)
//! 2. The bucket has a maximum capacity (`burst_size`)
//! 3. Each request consumes one token
//! 4. If no tokens available, the request is either rejected or waits
//!
//! # Examples
//!
//! ## Basic Rate Limiting
//!
//! ```rust
//! use tap_mcp_bridge::security::{RateLimitConfig, RateLimiter};
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let config = RateLimitConfig::default();
//! let limiter = RateLimiter::new(config);
//!
//! // Try to acquire a token
//! match limiter.acquire().await {
//!     Ok(()) => println!("Request allowed"),
//!     Err(_) => println!("Rate limit exceeded"),
//! }
//! # Ok(())
//! # }
//! ```
//!
//! ## Rate-Limited Signer
//!
//! ```rust,no_run
//! use ed25519_dalek::SigningKey;
//! use tap_mcp_bridge::{
//!     security::{RateLimitConfig, RateLimitedSigner},
//!     tap::{InteractionType, RequestTarget, TapSigner},
//! };
//! use url::Url;
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let url = Url::parse("https://merchant.com/checkout")?;
//! let target = RequestTarget::try_from(&url)?;
//! let signing_key = SigningKey::from_bytes(&[0u8; 32]);
//! let signer = TapSigner::new(signing_key, "agent-123", "https://agent.example.com");
//!
//! let config = RateLimitConfig { requests_per_second: 10, burst_size: 5 };
//!
//! let rate_limited_signer = RateLimitedSigner::new(signer, config);
//!
//! // This will automatically rate limit
//! let signature = rate_limited_signer
//!     .sign_request("POST", &target, b"body", InteractionType::Checkout)
//!     .await?;
//! # Ok(())
//! # }
//! ```

use std::{
    num::{NonZeroU32, NonZeroUsize},
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use lru::LruCache;
use tokio::{sync::Mutex, time::Instant};
use tracing::{debug, instrument, warn};

use crate::{
    error::{BridgeError, Result},
    tap::{InteractionType, RequestTarget, TapSigner, signer::TapSignature},
};

/// Nanoseconds in which a rate of one request per second refills a thousandth of a token.
const NANOS_PER_MILLITOKEN_AT_UNIT_RATE: u128 = 1_000_000;

/// Configuration for rate limiting.
///
/// Defines the maximum request rate and burst capacity for the token bucket algorithm.
#[derive(Debug, Clone, Copy)]
pub struct RateLimitConfig {
    /// Maximum number of requests per second.
    ///
    /// This is the rate at which tokens are added to the bucket.
    /// Default: 10 requests/second
    pub requests_per_second: u32,

    /// Maximum burst size.
    ///
    /// This is the maximum number of tokens the bucket can hold,
    /// allowing short bursts above the sustained rate.
    /// Default: 5 tokens
    pub burst_size: u32,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self { requests_per_second: 10, burst_size: 5 }
    }
}

/// Token bucket rate limiter.
///
/// Thread-safe rate limiter using atomic operations for token tracking.
/// Tokens are represented as fixed-point integers (multiplied by 1000)
/// for precision in fractional token calculations.
///
/// # Thread Safety
///
/// This implementation is thread-safe:
/// - Token count uses atomic operations
/// - Last update time is protected by a mutex
/// - Safe to share across multiple threads using `Arc`
///
/// # Examples
///
/// ```rust
/// use tap_mcp_bridge::security::{RateLimitConfig, RateLimiter};
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let config = RateLimitConfig { requests_per_second: 10, burst_size: 5 };
///
/// let limiter = RateLimiter::new(config);
///
/// // Non-blocking acquire (fails if no tokens)
/// limiter.acquire().await?;
///
/// // Blocking acquire (waits until token available)
/// limiter.acquire_blocking().await;
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct RateLimiter {
    config: RateLimitConfig,
    /// Current token count multiplied by 1000 for precision.
    tokens: AtomicU64,
    /// Last time tokens were refilled.
    last_update: Mutex<Instant>,
}

impl RateLimiter {
    /// Creates a new rate limiter with the given configuration.
    ///
    /// The bucket starts full (with `burst_size` tokens available).
    ///
    /// # Examples
    ///
    /// ```rust
    /// use tap_mcp_bridge::security::{RateLimitConfig, RateLimiter};
    ///
    /// let config = RateLimitConfig::default();
    /// let limiter = RateLimiter::new(config);
    /// ```
    #[must_use]
    pub fn new(config: RateLimitConfig) -> Self {
        Self {
            config,
            // Start with full bucket (burst_size tokens * 1000 for precision)
            tokens: AtomicU64::new(u64::from(config.burst_size) * 1000),
            last_update: Mutex::new(Instant::now()),
        }
    }

    /// Attempts to acquire a token.
    ///
    /// Returns immediately with success if a token is available,
    /// or returns [`BridgeError::RateLimitExceeded`] if no tokens available.
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError::RateLimitExceeded`] if the rate limit is exceeded.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use tap_mcp_bridge::security::{RateLimitConfig, RateLimiter};
    ///
    /// # async fn example() -> tap_mcp_bridge::error::Result<()> {
    /// let limiter = RateLimiter::new(RateLimitConfig::default());
    ///
    /// match limiter.acquire().await {
    ///     Ok(()) => println!("Request allowed"),
    ///     Err(_) => println!("Rate limited"),
    /// }
    /// # Ok(())
    /// # }
    /// ```
    #[instrument(skip(self), level = "debug")]
    pub async fn acquire(&self) -> Result<()> {
        self.refill().await;

        let required_tokens = 1000; // 1 token * 1000

        // `try_update` retries lost races, so only a lack of tokens is refused.
        match self.tokens.try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
            current.checked_sub(required_tokens)
        }) {
            Ok(previous) => {
                debug!(tokens_remaining = (previous - required_tokens) / 1000, "Token acquired");
                Ok(())
            }
            Err(available) => {
                warn!(tokens_available = available / 1000, "Rate limit exceeded");
                Err(BridgeError::RateLimitExceeded)
            }
        }
    }

    /// Waits until a token is available and acquires it.
    ///
    /// Unlike [`acquire`](Self::acquire), this method blocks until a token
    /// becomes available rather than returning an error.
    ///
    /// With a `requests_per_second` of zero the bucket is never refilled, so the
    /// call does not return once the burst is used up.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use tap_mcp_bridge::security::{RateLimitConfig, RateLimiter};
    ///
    /// # async fn example() {
    /// let limiter = RateLimiter::new(RateLimitConfig::default());
    ///
    /// // This will wait if necessary
    /// limiter.acquire_blocking().await;
    /// println!("Token acquired");
    /// # }
    /// ```
    #[instrument(skip(self), level = "debug")]
    pub async fn acquire_blocking(&self) {
        loop {
            if self.acquire().await.is_ok() {
                debug!("Token acquired (blocking)");
                return;
            }

            // Calculate wait time until next token
            let Some(wait_duration) =
                Duration::from_secs(1).checked_div(self.config.requests_per_second)
            else {
                return std::future::pending().await;
            };
            debug!(?wait_duration, "Waiting for token");
            tokio::time::sleep(wait_duration).await;
        }
    }

    /// Refills tokens based on elapsed time since last update.
    ///
    /// This method is called automatically by [`acquire`](Self::acquire)
    /// and [`acquire_blocking`](Self::acquire_blocking).
    ///
    /// Tokens are added at the configured `requests_per_second` rate,
    /// up to the maximum `burst_size`.
    async fn refill(&self) {
        let Some(rate) = NonZeroU32::new(self.config.requests_per_second) else {
            return;
        };
        let rate = u128::from(rate.get());
        let max_tokens = u64::from(self.config.burst_size) * 1000;

        let mut last_update = self.last_update.lock().await;
        let now = Instant::now();
        let earned = now.duration_since(*last_update).as_nanos().saturating_mul(rate)
            / NANOS_PER_MILLITOKEN_AT_UNIT_RATE;
        let tokens_to_add = u64::try_from(earned).map_or(max_tokens, |n| n.min(max_tokens));

        let previous = self.tokens.update(Ordering::AcqRel, Ordering::Acquire, |current| {
            current.saturating_add(tokens_to_add).min(max_tokens)
        });

        if previous.saturating_add(tokens_to_add) >= max_tokens {
            // A full bucket banks no time.
            *last_update = now;
        } else {
            // Spend only the time the added tokens cost, rounded up, so no fraction is lost.
            let cost =
                (u128::from(tokens_to_add) * NANOS_PER_MILLITOKEN_AT_UNIT_RATE).div_ceil(rate);
            *last_update += Duration::from_nanos_u128(cost);
        }

        if tokens_to_add > 0 {
            debug!(
                tokens_added = tokens_to_add / 1000,
                current_tokens = self.tokens.load(Ordering::Acquire) / 1000,
                "Tokens refilled"
            );
        }
    }
}

/// Per-key token bucket rate limiter with bounded LRU eviction.
///
/// Maintains an independent [`RateLimiter`] for each distinct key (e.g. a
/// `consumer_id`), so exhausting one key's bucket does not affect other keys.
///
/// The internal map is bounded by an LRU policy: when the configured capacity
/// is reached, the least-recently-used limiter is evicted. This guarantees
/// bounded memory usage even when callers submit many distinct keys.
///
/// Each per-key limiter uses the same [`RateLimitConfig`] supplied at
/// construction time.
///
/// # Examples
///
/// ```rust
/// use std::num::NonZeroUsize;
///
/// use tap_mcp_bridge::security::{KeyedRateLimiter, RateLimitConfig};
///
/// # async fn example() -> tap_mcp_bridge::error::Result<()> {
/// let config = RateLimitConfig { requests_per_second: 1, burst_size: 2 };
/// let capacity = NonZeroUsize::new(1024).expect("non-zero");
/// let limiter = KeyedRateLimiter::new(config, capacity);
///
/// // Each key has its own bucket.
/// limiter.acquire("alice").await?;
/// limiter.acquire("bob").await?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct KeyedRateLimiter {
    config: RateLimitConfig,
    limiters: StdMutex<LruCache<String, Arc<RateLimiter>>>,
}

impl KeyedRateLimiter {
    /// Creates a new keyed rate limiter.
    ///
    /// `config` is applied to every per-key bucket; `capacity` bounds the
    /// number of distinct keys retained in the LRU map.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use std::num::NonZeroUsize;
    ///
    /// use tap_mcp_bridge::security::{KeyedRateLimiter, RateLimitConfig};
    ///
    /// let config = RateLimitConfig::default();
    /// let capacity = NonZeroUsize::new(10_000).expect("non-zero");
    /// let limiter = KeyedRateLimiter::new(config, capacity);
    /// ```
    #[must_use]
    pub fn new(config: RateLimitConfig, capacity: NonZeroUsize) -> Self {
        Self { config, limiters: StdMutex::new(LruCache::new(capacity)) }
    }

    /// Returns the per-key limiter, creating it on first access.
    ///
    /// Marks the key as most-recently-used so it is not evicted while in active
    /// use. The lock is released before the caller awaits on the returned
    /// limiter, so this method does not hold the mutex across `.await`.
    fn limiter_for(&self, key: &str) -> Arc<RateLimiter> {
        let mut cache =
            self.limiters.lock().expect("keyed rate limiter mutex should not be poisoned");
        if let Some(limiter) = cache.get(key) {
            return Arc::clone(limiter);
        }
        let limiter = Arc::new(RateLimiter::new(self.config));
        cache.put(key.to_owned(), Arc::clone(&limiter));
        limiter
    }

    /// Attempts to acquire a token for `key`.
    ///
    /// Returns immediately with success if the per-key bucket has a token,
    /// otherwise returns [`BridgeError::RateLimitExceeded`].
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError::RateLimitExceeded`] if the rate limit for `key`
    /// is exceeded.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use std::num::NonZeroUsize;
    ///
    /// use tap_mcp_bridge::security::{KeyedRateLimiter, RateLimitConfig};
    ///
    /// # async fn example() -> tap_mcp_bridge::error::Result<()> {
    /// let limiter = KeyedRateLimiter::new(
    ///     RateLimitConfig::default(),
    ///     NonZeroUsize::new(1024).expect("non-zero"),
    /// );
    /// limiter.acquire("user-123").await?;
    /// # Ok(())
    /// # }
    /// ```
    #[instrument(skip(self), fields(key), level = "debug")]
    pub async fn acquire(&self, key: &str) -> Result<()> {
        let limiter = self.limiter_for(key);
        limiter.acquire().await
    }
}

/// Rate-limited wrapper for [`TapSigner`].
///
/// Wraps a [`TapSigner`] with automatic rate limiting to prevent
/// excessive signature generation.
///
/// # Examples
///
/// ```rust,no_run
/// use ed25519_dalek::SigningKey;
/// use tap_mcp_bridge::{
///     security::{RateLimitConfig, RateLimitedSigner},
///     tap::{InteractionType, RequestTarget, TapSigner},
/// };
/// use url::Url;
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let url = Url::parse("https://merchant.com/checkout")?;
/// let target = RequestTarget::try_from(&url)?;
/// let signing_key = SigningKey::from_bytes(&[0u8; 32]);
/// let signer = TapSigner::new(signing_key, "agent-123", "https://agent.example.com");
///
/// let config = RateLimitConfig { requests_per_second: 10, burst_size: 5 };
///
/// let rate_limited = RateLimitedSigner::new(signer, config);
///
/// // Rate-limited signing
/// let signature = rate_limited
///     .sign_request("POST", &target, b"body", InteractionType::Checkout)
///     .await?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct RateLimitedSigner {
    signer: TapSigner,
    limiter: Arc<RateLimiter>,
}

impl RateLimitedSigner {
    /// Creates a new rate-limited signer.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use ed25519_dalek::SigningKey;
    /// use tap_mcp_bridge::{
    ///     security::{RateLimitConfig, RateLimitedSigner},
    ///     tap::TapSigner,
    /// };
    ///
    /// let signing_key = SigningKey::from_bytes(&[0u8; 32]);
    /// let signer = TapSigner::new(signing_key, "agent-123", "https://agent.example.com");
    /// let config = RateLimitConfig::default();
    ///
    /// let rate_limited = RateLimitedSigner::new(signer, config);
    /// ```
    #[must_use]
    pub fn new(signer: TapSigner, config: RateLimitConfig) -> Self {
        Self { signer, limiter: Arc::new(RateLimiter::new(config)) }
    }

    /// Signs an HTTP request with rate limiting.
    ///
    /// Acquires a rate limit token before generating the signature.
    /// If the rate limit is exceeded, returns [`BridgeError::RateLimitExceeded`].
    ///
    /// # Errors
    ///
    /// Returns error if rate limit is exceeded or signature generation fails.
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use ed25519_dalek::SigningKey;
    /// use tap_mcp_bridge::{
    ///     security::{RateLimitConfig, RateLimitedSigner},
    ///     tap::{InteractionType, RequestTarget, TapSigner},
    /// };
    /// use url::Url;
    ///
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let url = Url::parse("https://merchant.com/checkout")?;
    /// let target = RequestTarget::try_from(&url)?;
    /// let signing_key = SigningKey::from_bytes(&[0u8; 32]);
    /// let signer = TapSigner::new(signing_key, "agent-123", "https://agent.example.com");
    /// let rate_limited = RateLimitedSigner::new(signer, RateLimitConfig::default());
    ///
    /// let signature = rate_limited
    ///     .sign_request("POST", &target, b"body", InteractionType::Checkout)
    ///     .await?;
    /// # Ok(())
    /// # }
    /// ```
    #[instrument(skip(self, body, target), level = "debug")]
    pub async fn sign_request(
        &self,
        method: &str,
        target: &RequestTarget,
        body: &[u8],
        interaction_type: InteractionType,
    ) -> Result<TapSignature> {
        // Acquire rate limit token
        self.limiter.acquire().await?;

        debug!("Rate limit token acquired, generating signature");

        // Generate signature
        self.signer.sign_request(method, target, body, interaction_type)
    }

    /// Signs an HTTP request, blocking until rate limit allows.
    ///
    /// Unlike [`sign_request`](Self::sign_request), this method waits
    /// for a rate limit token to become available rather than returning
    /// an error if the limit is exceeded.
    ///
    /// # Errors
    ///
    /// Returns error if signature generation fails (not for rate limiting).
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use ed25519_dalek::SigningKey;
    /// use tap_mcp_bridge::{
    ///     security::{RateLimitConfig, RateLimitedSigner},
    ///     tap::{InteractionType, RequestTarget, TapSigner},
    /// };
    /// use url::Url;
    ///
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let url = Url::parse("https://merchant.com/checkout")?;
    /// let target = RequestTarget::try_from(&url)?;
    /// let signing_key = SigningKey::from_bytes(&[0u8; 32]);
    /// let signer = TapSigner::new(signing_key, "agent-123", "https://agent.example.com");
    /// let rate_limited = RateLimitedSigner::new(signer, RateLimitConfig::default());
    ///
    /// // This will wait if rate limit exceeded
    /// let signature = rate_limited
    ///     .sign_request_blocking("POST", &target, b"body", InteractionType::Checkout)
    ///     .await?;
    /// # Ok(())
    /// # }
    /// ```
    #[instrument(skip(self, body, target), level = "debug")]
    pub async fn sign_request_blocking(
        &self,
        method: &str,
        target: &RequestTarget,
        body: &[u8],
        interaction_type: InteractionType,
    ) -> Result<TapSignature> {
        // Wait for rate limit token
        self.limiter.acquire_blocking().await;

        debug!("Rate limit token acquired (blocking), generating signature");

        // Generate signature
        self.signer.sign_request(method, target, body, interaction_type)
    }
}

#[cfg(test)]
#[expect(
    clippy::panic,
    reason = "test code uses panic for assertion on unexpected errors"
)]
mod tests {
    use std::assert_matches;

    use super::*;
    use crate::tap::test_target as target;

    #[tokio::test]
    async fn test_rate_limiter_allows_requests_within_limit() {
        let config = RateLimitConfig { requests_per_second: 10, burst_size: 5 };

        let limiter = RateLimiter::new(config);

        // Should allow burst_size requests immediately
        for i in 0..config.burst_size {
            assert!(limiter.acquire().await.is_ok(), "Request {i} should be allowed");
        }
    }

    /// Concurrent callers must be refused only for lack of tokens, never for losing a race.
    #[test]
    fn test_rate_limiter_admits_the_whole_burst_under_contention() {
        const THREADS: u32 = 8;
        const CALLS: u32 = 2_000;
        const ROUNDS: u32 = 40;

        // The race is rare, so one round would often miss it.
        for round in 0..ROUNDS {
            let limiter = RateLimiter::new(RateLimitConfig {
                requests_per_second: 1,
                burst_size: THREADS * CALLS,
            });
            let start = std::sync::Barrier::new(THREADS as usize);
            let admitted: usize = std::thread::scope(|scope| {
                let callers: Vec<_> = (0..THREADS)
                    .map(|_| {
                        scope.spawn(|| {
                            let runtime = tokio::runtime::Builder::new_current_thread()
                                .build()
                                .expect("runtime");
                            start.wait();
                            runtime.block_on(async {
                                let mut admitted = 0;
                                for _ in 0..CALLS {
                                    admitted += usize::from(limiter.acquire().await.is_ok());
                                }
                                admitted
                            })
                        })
                    })
                    .collect();
                callers.into_iter().map(|caller| caller.join().expect("caller")).sum()
            });

            assert_eq!(admitted, (THREADS * CALLS) as usize, "round {round}");
        }
    }

    #[tokio::test]
    async fn test_rate_limiter_rejects_excess_requests() {
        let config = RateLimitConfig { requests_per_second: 10, burst_size: 2 };

        let limiter = RateLimiter::new(config);

        // Exhaust burst capacity
        assert!(limiter.acquire().await.is_ok());
        assert!(limiter.acquire().await.is_ok());

        // Next request should be rate limited
        assert_matches!(
            limiter.acquire().await,
            Err(BridgeError::RateLimitExceeded),
            "Should be rate limited after burst exhausted"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn test_rate_limiter_refills_over_time() {
        let config = RateLimitConfig { requests_per_second: 10, burst_size: 1 };

        let limiter = RateLimiter::new(config);

        // Consume initial token
        assert!(limiter.acquire().await.is_ok());

        // Should be rate limited immediately
        assert!(limiter.acquire().await.is_err());

        // Wait for refill (100ms = 0.1s * 10 req/s = 1 token)
        tokio::time::advance(Duration::from_millis(100)).await;

        // Should now have a token available
        assert!(limiter.acquire().await.is_ok(), "Token should be refilled after waiting");
    }

    #[tokio::test(start_paused = true)]
    async fn test_rate_limiter_caps_at_burst_size() {
        let config = RateLimitConfig { requests_per_second: 100, burst_size: 2 };

        let limiter = RateLimiter::new(config);

        // Wait long enough to generate many tokens
        tokio::time::advance(Duration::from_secs(1)).await;

        // Should only allow burst_size requests (bucket capacity)
        assert!(limiter.acquire().await.is_ok());
        assert!(limiter.acquire().await.is_ok());
        assert!(limiter.acquire().await.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn test_rate_limiter_blocking_waits() {
        let config = RateLimitConfig { requests_per_second: 10, burst_size: 1 };

        let limiter = RateLimiter::new(config);

        // Consume initial token
        assert!(limiter.acquire().await.is_ok());

        // This should block briefly then succeed
        let start = Instant::now();
        limiter.acquire_blocking().await;
        let elapsed = start.elapsed();

        // Should have waited at least some time (less than 200ms for 10 req/s)
        assert!(elapsed >= Duration::from_millis(50), "Should wait for token refill");
        assert!(elapsed < Duration::from_millis(300), "Should not wait too long");
    }

    #[tokio::test]
    async fn test_rate_limiter_concurrent_access() {
        use std::sync::Arc;

        let config = RateLimitConfig { requests_per_second: 10, burst_size: 3 };

        let limiter = Arc::new(RateLimiter::new(config));
        let mut handles = vec![];

        // Spawn 5 concurrent tasks trying to acquire tokens
        for _ in 0..5 {
            let limiter_clone = Arc::clone(&limiter);
            let handle = tokio::spawn(async move { limiter_clone.acquire().await });
            handles.push(handle);
        }

        // Collect results
        let mut successes = 0;
        let mut failures = 0;

        for handle in handles {
            match handle.await.unwrap() {
                Ok(()) => successes += 1,
                Err(BridgeError::RateLimitExceeded) => failures += 1,
                Err(e) => panic!("Unexpected error: {e:?}"),
            }
        }

        // Should allow exactly burst_size requests
        assert_eq!(successes, 3, "Should allow burst_size requests");
        assert_eq!(failures, 2, "Should reject excess requests");
    }

    #[tokio::test]
    async fn test_rate_limited_signer_enforces_limit() {
        use ed25519_dalek::SigningKey;

        let signing_key = SigningKey::from_bytes(&[0u8; 32]);
        let signer = TapSigner::new(signing_key, "agent-123", "https://agent.example.com");

        let config = RateLimitConfig { requests_per_second: 10, burst_size: 2 };

        let rate_limited = RateLimitedSigner::new(signer, config);

        // First two requests should succeed
        assert!(
            rate_limited
                .sign_request(
                    "POST",
                    &target("https://merchant.com/api"),
                    b"body",
                    InteractionType::Checkout
                )
                .await
                .is_ok()
        );
        assert!(
            rate_limited
                .sign_request(
                    "POST",
                    &target("https://merchant.com/api"),
                    b"body",
                    InteractionType::Checkout
                )
                .await
                .is_ok()
        );

        // Third should be rate limited
        assert_matches!(
            rate_limited
                .sign_request(
                    "POST",
                    &target("https://merchant.com/api"),
                    b"body",
                    InteractionType::Checkout
                )
                .await,
            Err(BridgeError::RateLimitExceeded)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn test_rate_limited_signer_blocking_waits() {
        use ed25519_dalek::SigningKey;

        let signing_key = SigningKey::from_bytes(&[0u8; 32]);
        let signer = TapSigner::new(signing_key, "agent-123", "https://agent.example.com");

        let config = RateLimitConfig { requests_per_second: 10, burst_size: 1 };

        let rate_limited = RateLimitedSigner::new(signer, config);

        // Consume initial token
        assert!(
            rate_limited
                .sign_request(
                    "POST",
                    &target("https://merchant.com/api"),
                    b"body",
                    InteractionType::Checkout
                )
                .await
                .is_ok()
        );

        // Blocking request should wait and succeed
        let start = Instant::now();
        assert!(
            rate_limited
                .sign_request_blocking(
                    "POST",
                    &target("https://merchant.com/api"),
                    b"body",
                    InteractionType::Checkout
                )
                .await
                .is_ok()
        );
        let elapsed = start.elapsed();

        assert!(elapsed >= Duration::from_millis(50), "Should wait for token");
    }

    #[test]
    fn test_rate_limit_config_default() {
        let config = RateLimitConfig::default();
        assert_eq!(config.requests_per_second, 10);
        assert_eq!(config.burst_size, 5);
    }

    #[tokio::test]
    async fn test_rate_limiter_with_burst_size_one() {
        let config = RateLimitConfig { requests_per_second: 10, burst_size: 1 };

        let limiter = RateLimiter::new(config);

        // Should allow exactly one request
        assert!(limiter.acquire().await.is_ok());

        // Second request should be rate limited
        assert_matches!(limiter.acquire().await, Err(BridgeError::RateLimitExceeded));
    }

    #[tokio::test(start_paused = true)]
    async fn test_rate_limiter_very_high_rate() {
        let config = RateLimitConfig { requests_per_second: 1000, burst_size: 10 };

        let limiter = RateLimiter::new(config);

        // Should allow burst_size requests immediately
        for i in 0..config.burst_size {
            assert!(limiter.acquire().await.is_ok(), "Request {i} should be allowed");
        }

        // Next should be rate limited
        assert_matches!(limiter.acquire().await, Err(BridgeError::RateLimitExceeded));
    }

    #[tokio::test(start_paused = true)]
    async fn test_rate_limiter_fractional_refill() {
        let config = RateLimitConfig {
            requests_per_second: 2, // 0.5 seconds per token
            burst_size: 1,
        };

        let limiter = RateLimiter::new(config);

        // Consume initial token
        assert!(limiter.acquire().await.is_ok());

        // Wait for partial refill (250ms = 0.5 tokens at 2 req/s)
        tokio::time::advance(Duration::from_millis(250)).await;

        // Should still be rate limited (need full token)
        assert_matches!(limiter.acquire().await, Err(BridgeError::RateLimitExceeded));

        // Wait another 250ms (total 500ms = 1 token)
        tokio::time::advance(Duration::from_millis(250)).await;

        // Now should have a full token
        assert!(limiter.acquire().await.is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn test_rate_limiter_precision_with_small_intervals() {
        let config = RateLimitConfig {
            requests_per_second: 100, // 10ms per token
            burst_size: 2,
        };

        let limiter = RateLimiter::new(config);

        // Use up burst
        assert!(limiter.acquire().await.is_ok());
        assert!(limiter.acquire().await.is_ok());
        assert_matches!(limiter.acquire().await, Err(BridgeError::RateLimitExceeded));

        // Wait for exactly one token refill
        tokio::time::advance(Duration::from_millis(15)).await;

        // Should have one token available
        assert!(limiter.acquire().await.is_ok());
    }

    /// Calls `acquire` every `interval` for `calls` times and counts the admitted ones.
    async fn admitted_every(limiter: &RateLimiter, interval: Duration, calls: u32) -> u32 {
        let mut admitted = 0;
        for _ in 0..calls {
            admitted += u32::from(limiter.acquire().await.is_ok());
            tokio::time::advance(interval).await;
        }
        admitted
    }

    #[tokio::test(start_paused = true)]
    async fn test_rate_limiter_keeps_the_fraction_of_each_refill() {
        // 3 req/s has no whole-nanosecond cost per millitoken, 1.9 millitokens accrue per call.
        let limiter = RateLimiter::new(RateLimitConfig { requests_per_second: 3, burst_size: 1 });

        let admitted = admitted_every(&limiter, Duration::from_micros(633), 16_000).await;

        // 10.128 simulated seconds: the burst token plus floor(3 * 10.127367) = 30 refilled ones.
        assert_eq!(admitted, 31);
    }

    #[tokio::test(start_paused = true)]
    async fn test_rate_limiter_banks_no_time_while_full() {
        let limiter = RateLimiter::new(RateLimitConfig { requests_per_second: 1, burst_size: 1 });

        // Less than a millitoken of idle time on a full bucket must not count after the burst.
        tokio::time::advance(Duration::from_micros(900)).await;
        assert!(limiter.acquire().await.is_ok());
        tokio::time::advance(Duration::from_micros(999_500)).await;

        assert_matches!(limiter.acquire().await, Err(BridgeError::RateLimitExceeded));
    }

    #[tokio::test(start_paused = true)]
    async fn test_rate_limiter_with_zero_rate_never_refills() {
        let limiter = RateLimiter::new(RateLimitConfig { requests_per_second: 0, burst_size: 1 });

        assert!(limiter.acquire().await.is_ok());
        tokio::time::advance(Duration::from_secs(3600)).await;

        assert_matches!(limiter.acquire().await, Err(BridgeError::RateLimitExceeded));
        let waited =
            tokio::time::timeout(Duration::from_secs(60), limiter.acquire_blocking()).await;
        assert!(waited.is_err(), "no token can ever arrive");
    }

    #[tokio::test]
    async fn test_rate_limited_signer_preserves_signature_correctness() {
        use ed25519_dalek::SigningKey;

        let signing_key = SigningKey::from_bytes(&[0u8; 32]);
        let signer = TapSigner::new(signing_key, "agent-123", "https://agent.example.com");

        let config = RateLimitConfig { requests_per_second: 100, burst_size: 10 };

        let rate_limited = RateLimitedSigner::new(signer, config);

        // Generate two signatures for same input
        let sig1 = rate_limited
            .sign_request(
                "POST",
                &target("https://merchant.com/api"),
                b"test body",
                InteractionType::Checkout,
            )
            .await
            .unwrap();

        let sig2 = rate_limited
            .sign_request(
                "POST",
                &target("https://merchant.com/api"),
                b"test body",
                InteractionType::Checkout,
            )
            .await
            .unwrap();

        // Signatures should be different (different nonces)
        assert_ne!(sig1.signature, sig2.signature);

        // But both should be valid signatures
        assert_ne!(sig1.signature, "");
        assert_ne!(sig2.signature, "");
    }

    #[tokio::test]
    async fn test_keyed_rate_limiter_isolates_buckets_per_key() {
        let config = RateLimitConfig { requests_per_second: 1, burst_size: 2 };
        let capacity = NonZeroUsize::new(64).expect("non-zero");
        let limiter = KeyedRateLimiter::new(config, capacity);

        // Drain alice's bucket.
        assert!(limiter.acquire("alice").await.is_ok());
        assert!(limiter.acquire("alice").await.is_ok());
        assert_matches!(limiter.acquire("alice").await, Err(BridgeError::RateLimitExceeded));

        // Bob has an independent bucket; alice's exhaustion must not throttle him.
        assert!(limiter.acquire("bob").await.is_ok());
        assert!(limiter.acquire("bob").await.is_ok());
        assert_matches!(limiter.acquire("bob").await, Err(BridgeError::RateLimitExceeded));

        // A third distinct key is also untouched by alice and bob.
        assert!(limiter.acquire("charlie").await.is_ok());
    }

    #[tokio::test]
    async fn test_keyed_rate_limiter_lru_eviction_resets_evicted_bucket() {
        let config = RateLimitConfig { requests_per_second: 1, burst_size: 1 };
        let capacity = NonZeroUsize::new(2).expect("non-zero");
        let limiter = KeyedRateLimiter::new(config, capacity);

        // Drain alice's only token; her entry is now in the LRU map.
        assert!(limiter.acquire("alice").await.is_ok());
        assert_matches!(limiter.acquire("alice").await, Err(BridgeError::RateLimitExceeded));

        // Insert two more keys to push alice out of the LRU map.
        assert!(limiter.acquire("bob").await.is_ok());
        assert!(limiter.acquire("charlie").await.is_ok());

        // Alice's bucket is recreated fresh (acceptable trade-off for bounded memory).
        assert!(limiter.acquire("alice").await.is_ok());
    }
}
