//! `OAuth2` client-credentials tokens (RFC 6749 section 4.4).
//!
//! One [`TokenCache`] per merchant fetches bearer tokens, shares them between callers and drops
//! them when they are about to expire or the merchant refuses them.

use std::{
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use base64::{Engine, engine::general_purpose::STANDARD};
use reqwest::{
    Client, Response,
    header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE},
};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Deserializer, de::Error as _};
use tokio::{sync::OnceCell, time::Instant};
use url::form_urlencoded;
use zeroize::Zeroizing;

use crate::{
    error::{BridgeError, NonSuccessStatus, Result, TokenFailure},
    merchant::config::{AuthHeader, read_secret, sensitive_header},
    serde_object::ObjectOnly,
    transport::http::body::read_bounded,
};

/// A token is replaced this long before it expires; one that lives no longer is not kept.
const EXPIRY_MARGIN_SECS: u64 = 60;

/// Identifies one issued token, so that a late refusal cannot drop its successor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TokenGeneration(u64);

/// Client credentials of one merchant and the token they last obtained.
#[derive(Debug)]
pub(crate) struct TokenCache {
    token_url: String,
    client_id: String,
    client_secret_env: String,
    scope: Option<String>,
    state: Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    /// The fetch in flight, or the token it obtained while that stays usable.
    flight: Option<Arc<Flight>>,
    issued: u64,
}

/// One token request, shared by every caller that arrives while it is in flight.
#[derive(Debug)]
struct Flight {
    generation: TokenGeneration,
    outcome: OnceCell<std::result::Result<Issued, TokenFailure>>,
}

impl Flight {
    fn is_joinable(&self) -> bool {
        match self.outcome.get() {
            None => true,
            Some(outcome) => outcome.as_ref().is_ok_and(Issued::is_fresh),
        }
    }
}

#[derive(Debug)]
struct Issued {
    token: SecretString,
    /// `None` for a token that is not kept for later callers.
    refresh_at: Option<Instant>,
}

impl Issued {
    fn is_fresh(&self) -> bool {
        self.refresh_at.is_some_and(|refresh_at| Instant::now() < refresh_at)
    }
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: SecretString,
    token_type: String,
    #[serde(default, deserialize_with = "seconds")]
    expires_in: Option<u64>,
}

/// Accepts a lifetime as a JSON number or, as some servers send it, a string of digits.
fn seconds<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<u64>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Lifetime {
        Number(u64),
        Text(String),
    }

    Option::<Lifetime>::deserialize(deserializer)?
        .map(|lifetime| match lifetime {
            Lifetime::Number(seconds) => Ok(seconds),
            Lifetime::Text(text) => text.parse().map_err(D::Error::custom),
        })
        .transpose()
}

impl TokenCache {
    pub(crate) fn new(
        token_url: String,
        client_id: String,
        client_secret_env: String,
        scope: Option<String>,
    ) -> Self {
        Self { token_url, client_id, client_secret_env, scope, state: Mutex::default() }
    }

    /// Returns the `Authorization` header, fetching a token if none is cached.
    ///
    /// Concurrent callers share one token request and its result, including a failure. A caller
    /// that is cancelled while fetching leaves the request to one of the others.
    pub(crate) async fn authorization<F>(&self, client: &Client, lookup: F) -> Result<AuthHeader>
    where
        F: Fn(&str) -> Option<String>,
    {
        let flight = self.join_flight();
        let outcome = flight
            .outcome
            .get_or_try_init(|| async {
                // A missing secret is not stored: it is found out without waiting.
                let secret = Zeroizing::new(read_secret(&self.client_secret_env, lookup)?);
                Ok::<_, BridgeError>(self.fetch(client, &secret).await)
            })
            .await?;
        if !flight.is_joinable() {
            self.forget(flight.generation);
        }
        match outcome {
            Ok(issued) => bearer(&issued.token, flight.generation),
            Err(failure) => Err(failed(*failure)),
        }
    }

    /// Drops the token identified by `generation`, unless a newer one has replaced it.
    pub(crate) fn invalidate(&self, generation: TokenGeneration) {
        self.forget(generation);
    }

    fn state(&self) -> MutexGuard<'_, State> {
        // Every update leaves the state consistent, so a poisoned lock is usable.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn join_flight(&self) -> Arc<Flight> {
        let mut state = self.state();
        if let Some(flight) = state.flight.as_ref().filter(|flight| flight.is_joinable()) {
            return Arc::clone(flight);
        }
        state.issued = state.issued.wrapping_add(1);
        let flight = Arc::new(Flight {
            generation: TokenGeneration(state.issued),
            outcome: OnceCell::new(),
        });
        state.flight = Some(Arc::clone(&flight));
        flight
    }

    fn forget(&self, generation: TokenGeneration) {
        let mut state = self.state();
        if state.flight.as_ref().is_some_and(|flight| flight.generation == generation) {
            state.flight = None;
        }
    }

    async fn fetch(
        &self,
        client: &Client,
        secret: &str,
    ) -> std::result::Result<Issued, TokenFailure> {
        let requested = Instant::now();
        let response = self.request_token(client, secret).await?;
        // Refused here, once, if it cannot be sent as a header.
        sensitive_header(response.access_token.expose_secret()).ok_or(TokenFailure::Malformed)?;
        let refresh_at = response
            .expires_in
            .and_then(|lifetime| lifetime.checked_sub(EXPIRY_MARGIN_SECS))
            .filter(|usable| *usable > 0)
            .and_then(|usable| requested.checked_add(Duration::from_secs(usable)));
        Ok(Issued { token: response.access_token, refresh_at })
    }

    // Separate because the serializer is not `Send` and must not live across an await.
    fn form(&self) -> String {
        let mut form = form_urlencoded::Serializer::new(String::new());
        form.append_pair("grant_type", "client_credentials");
        if let Some(scope) = &self.scope {
            form.append_pair("scope", scope);
        }
        form.finish()
    }

    async fn request_token(
        &self,
        client: &Client,
        secret: &str,
    ) -> std::result::Result<TokenResponse, TokenFailure> {
        // RFC 6749 section 2.3.1: id and secret are form-encoded before Basic authentication.
        let encode =
            |value: &str| form_urlencoded::byte_serialize(value.as_bytes()).collect::<String>();
        let secret = Zeroizing::new(encode(secret));
        let pair = Zeroizing::new(format!("{}:{}", encode(&self.client_id), secret.as_str()));
        let basic = Zeroizing::new(format!("Basic {}", STANDARD.encode(pair.as_bytes())));
        let basic = sensitive_header(&basic).ok_or(TokenFailure::Malformed)?;

        let response = client
            .post(&self.token_url)
            .header(AUTHORIZATION, basic)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(ACCEPT, "application/json")
            .body(self.form())
            .send()
            .await
            .map_err(|_| TokenFailure::Transport)?;
        read_token(response).await
    }
}

/// Reads the token response. Parser messages are dropped because they quote the values.
async fn read_token(response: Response) -> std::result::Result<TokenResponse, TokenFailure> {
    let status = response.status();
    if !status.is_success() {
        return Err(NonSuccessStatus::try_from(status.as_u16())
            .map_or(TokenFailure::Malformed, TokenFailure::Status));
    }
    let body = Zeroizing::new(read_bounded(response).await.map_err(|error| match error {
        BridgeError::HttpError(_) => TokenFailure::Transport,
        _ => TokenFailure::Malformed,
    })?);
    let ObjectOnly(token) = serde_json::from_slice::<ObjectOnly<TokenResponse>>(&body)
        .map_err(|_| TokenFailure::Malformed)?;
    if !token.token_type.eq_ignore_ascii_case("bearer") {
        return Err(TokenFailure::NotBearer);
    }
    if token.access_token.expose_secret().is_empty() {
        return Err(TokenFailure::Malformed);
    }
    Ok(token)
}

fn bearer(token: &SecretString, generation: TokenGeneration) -> Result<AuthHeader> {
    let text = Zeroizing::new(format!("Bearer {}", token.expose_secret()));
    let value = sensitive_header(&text).ok_or_else(|| failed(TokenFailure::Malformed))?;
    Ok(AuthHeader { name: AUTHORIZATION, value, generation: Some(generation) })
}

fn failed(failure: TokenFailure) -> BridgeError {
    BridgeError::TokenEndpoint { failure }
}

#[cfg(test)]
mod tests {
    use std::{
        assert_matches,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use serde_json::json;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    use uuid::Uuid;

    use super::*;

    /// A token endpoint that answers every request slowly with the same response.
    async fn endpoint(status: u16, body: String) -> (Arc<AtomicUsize>, TokenCache) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/token", listener.local_addr().unwrap());
        let requests = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&requests);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                let response = format!(
                    "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                tokio::spawn(async move {
                    let _request = stream.read(&mut [0; 2048]).await;
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    let _sent = stream.write_all(response.as_bytes()).await;
                });
            }
        });
        let cache = TokenCache::new(url, "client".to_owned(), "SECRET".to_owned(), None);
        (requests, cache)
    }

    fn token(expires_in: Option<&str>) -> String {
        json!({"access_token": Uuid::new_v4().to_string(), "token_type": "bearer",
               "expires_in": expires_in})
        .to_string()
    }

    fn client() -> Client {
        Client::builder().no_proxy().build().unwrap()
    }

    async fn call(cache: &TokenCache, client: &Client) -> Result<AuthHeader> {
        cache.authorization(client, |_| Some(Uuid::new_v4().to_string())).await
    }

    #[tokio::test]
    async fn test_waiters_share_the_failure_of_the_fetch_in_flight() {
        let (requests, cache) = endpoint(500, String::new()).await;
        let client = client();

        let outcomes =
            tokio::join!(call(&cache, &client), call(&cache, &client), call(&cache, &client));

        for outcome in [outcomes.0, outcomes.1, outcomes.2] {
            assert_matches!(
                outcome,
                Err(BridgeError::TokenEndpoint { failure: TokenFailure::Status(_) })
            );
        }
        assert_eq!(requests.load(Ordering::SeqCst), 1);

        assert!(call(&cache, &client).await.is_err());
        assert_eq!(requests.load(Ordering::SeqCst), 2, "a failure is not kept");
    }

    #[tokio::test]
    async fn test_waiters_share_an_uncacheable_token_and_later_callers_fetch_again() {
        let (requests, cache) = endpoint(200, token(None)).await;
        let client = client();

        let (first, second) = tokio::join!(call(&cache, &client), call(&cache, &client));
        assert!(first.is_ok() && second.is_ok());
        assert_eq!(requests.load(Ordering::SeqCst), 1);

        assert!(call(&cache, &client).await.is_ok());
        assert_eq!(requests.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn test_a_cancelled_fetch_is_taken_over_by_a_waiter() {
        let (requests, cache) = endpoint(200, token(Some("3600"))).await;
        let client = client();

        let abandoned = tokio::time::timeout(Duration::from_millis(50), call(&cache, &client));
        let (abandoned, waiter) = tokio::join!(abandoned, call(&cache, &client));

        assert!(abandoned.is_err());
        assert!(waiter.is_ok());
        assert!(call(&cache, &client).await.is_ok());
        assert_eq!(requests.load(Ordering::SeqCst), 2, "the taken over token is cached");
    }
}
