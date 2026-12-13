# Delta: OAuth2, money and payment secrets (#358, #362, #363) (015-merchant-abstraction)

**Status**: Merged into [spec](../../spec.md)
**Date**: 2026-12-13
**Branch**: `feat/362-oauth2`

## ADDED

### FR-13 to FR-17 (#362)

| FR-13 | WHEN an OAuth2 config is validated THE SYSTEM SHALL require `token_url` to satisfy FR-2 (including its loopback rule), `client_id` to be non-empty printable ASCII, `client_secret_env` to satisfy FR-5, and `scope`, if present, to be space-separated RFC 6749 scope tokens | must |
| FR-14 | WHEN a token is needed THE SYSTEM SHALL request it with the client-credentials grant (RFC 6749 section 4.4) and HTTP Basic client authentication, without following redirects, with the 30 s client timeout and the 4 MiB response limit, and SHALL accept only a 2xx bearer token response; `expires_in` may be a number or a digit string | must |
| FR-15 | WHEN callers need a token concurrently THE SYSTEM SHALL send one request and give all of them its token or failure; a token SHALL be cached only when `expires_in > 60` and replaced 60 s before expiry; a failure or uncacheable token SHALL NOT be kept; a cancelled fetch SHALL be taken over by a waiting caller | must |
| FR-16 | WHEN a merchant answers 401 to a request carrying an OAuth2 token THE SYSTEM SHALL drop that token, unless a newer one has replaced it, and SHALL NOT retry the request | must |
| FR-17 | WHEN no usable token can be obtained THE SYSTEM SHALL return `BridgeError::TokenEndpoint` with a `TokenFailure` (`Transport`, `Status(NonSuccessStatus)`, `Malformed`, `NotBearer`) that carries no response body and no secret | must |

## MODIFIED

### Status

**Old:**

````text
for the hardening batch and the merchant auth changes)
````

**New:**

````text
for the hardening batch, the merchant auth changes and OAuth2)
````

### Source list

**Old:**

````text
{mod,traits,default,config,endpoint,
````

**New:**

````text
{mod,traits,default,config,oauth2,endpoint,
````

### Data model: AuthConfig

**Old:**

````text
| `AuthConfig` | Tagged enum for auth scheme | `ApiKey{header,env_var} \| Bearer{env_var}` |
````

**New:**

````text
| `AuthConfig` | Tagged enum for auth scheme | `ApiKey{header,env_var} \| Bearer{env_var} \| OAuth2ClientCredentials{token_url,client_id,client_secret_env,scope}` (TOML type `oauth2_client_credentials`; `scope` is optional) |
````

### Data model: MerchantAuth

**Old:**

````text
| `MerchantAuth` | Configured credentials bound to `base_url`; only the crate constructs it | resolved per request, secret read from `env_var` |
````

**New:**

````text
| `MerchantAuth` | Configured credentials bound to `base_url`; only the crate constructs it | resolved per request: a static secret is read from `env_var`, an OAuth2 token comes from the merchant's token cache (shared by clones of the merchant) |
````

### FR-7

**Old:**

````text
| FR-7 | WHEN any tool request is made with a merchant that configures authentication THE SYSTEM SHALL attach the API key header or `Authorization: Bearer` value, marked sensitive | must |
````

**New:**

````text
| FR-7 | WHEN any tool request is made with a merchant that configures authentication THE SYSTEM SHALL attach the API key header, `Authorization: Bearer` value or `Authorization: Bearer` OAuth2 access token, marked sensitive | must |
````

### FR-8

**Old:**

````text
| FR-8 | WHEN the secret variable is unset or empty, or its value is not a valid header value, THE SYSTEM SHALL fail the request instead of sending it without authentication | must |
````

**New:**

````text
| FR-8 | WHEN the secret variable (`env_var` or `client_secret_env`) is unset or empty, or a static credential is not a valid header value, THE SYSTEM SHALL fail the request instead of sending it without authentication | must |
````

### FR-9

**Old:**

````text
checking the origin before the secret is read | must |
````

**New:**

````text
checking the origin before the secret is read or a token is requested | must |
````

### Edge case: OAuth2 declared

**Old:**

````text
| A TOML file declares OAuth2 authentication | Rejected at load; OAuth2 is not supported (#362) |
````

**New:**

````text
| The token endpoint fails, redirects or returns an unusable response | `BridgeError::TokenEndpoint`; the merchant request is not sent (FR-17) |
| The merchant answers 401 to a request with an OAuth2 token | The `MerchantStatus` error is returned and the token is dropped (FR-16) |
````

### Open gaps

**Old:**

````text
Open gaps tracked as issues: OAuth2 client-credentials authentication is not available (#362).
````

**New:**

````text
Open gaps: OAuth2 client authentication is HTTP Basic only (no `client_secret_post`), and refresh tokens are not used.
````

## REMOVED

None.

## Deviations

`TokenFailure::Status` carries `NonSuccessStatus`, a status that cannot be 2xx (approved by the architect).
