use openidconnect::{
    core::{
        CoreAuthDisplay, CoreAuthPrompt, CoreClaimName, CoreClaimType, CoreClientAuthMethod,
        CoreErrorResponseType, CoreGenderClaim, CoreGrantType, CoreJsonWebKey,
        CoreJweContentEncryptionAlgorithm, CoreJweKeyManagementAlgorithm, CoreJwsSigningAlgorithm,
        CoreResponseMode, CoreResponseType, CoreRevocableToken, CoreRevocationErrorResponse,
        CoreSubjectIdentifierType, CoreTokenType,
    },
    AdditionalProviderMetadata, Client, ClientId, ClientSecret, EmptyExtraTokenFields,
    EndpointMaybeSet, EndpointNotSet, EndpointSet, IdTokenFields, IssuerUrl, ProviderMetadata,
    RedirectUrl, StandardErrorResponse, StandardTokenResponse,
};
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};
use thiserror::Error;
use tokio::sync::RwLock;

use crate::config::OidcBffConfig;

// ── HTTP client constants ─────────────────────────────────────────────────────

/// Total request timeout for all HTTP calls (discovery, JWKS, token endpoint).
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);

/// TCP connection timeout; the overall [`HTTP_TIMEOUT`] still applies.
const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Minimum interval between forced JWKS refreshes triggered by validation
/// failures. Limits the DoS impact of an attacker repeatedly sending tokens
/// that fail validation.
const FORCED_REFRESH_MIN_INTERVAL: Duration = Duration::from_secs(60);

// ── DiscoveryError ────────────────────────────────────────────────────────────

/// Errors that can occur during OIDC provider discovery or metadata refresh.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DiscoveryError {
    /// The configured issuer URL could not be parsed.
    #[error("Invalid issuer URL: {0}")]
    InvalidIssuerUrl(String),

    /// The configured redirect URL could not be parsed.
    #[error("Invalid redirect URL: {0}")]
    InvalidRedirectUrl(String),

    /// Failed to build the HTTP client (e.g. TLS initialisation failure).
    #[error("HTTP client error: {0}")]
    HttpClient(String),

    /// The OIDC discovery request failed or returned an invalid document.
    #[error("OIDC discovery failed: {0}")]
    Discovery(String),

    /// The provider does not advertise any asymmetric signing algorithm in its
    /// discovery document.  Only asymmetric algorithms are accepted for
    /// ID-token validation.
    #[error("Provider advertises no supported asymmetric signing algorithm: {0}")]
    NoAsymmetricAlg(String),

    /// The provider's metadata names an endpoint whose URL scheme this
    /// deployment does not accept. The message starts with the discovery
    /// document's field name.
    ///
    /// - `authorization_endpoint`: not http(s), or not https while the
    ///   redirect URL is https. There is no opt-out.
    /// - `token_endpoint`: not https while the redirect URL is https, unless
    ///   [`allow_insecure_idp_backchannel`] is set.
    ///
    /// An unacceptable `jwks_uri` is **not** reported here: the key set is
    /// fetched as part of discovery, so the HTTP client refuses it first and
    /// it surfaces as [`Self::Discovery`], naming the refused URL.
    ///
    /// [`allow_insecure_idp_backchannel`]: crate::OidcBffConfigBuilder::allow_insecure_idp_backchannel
    #[error("Unacceptable provider endpoint: {0}")]
    InsecureEndpoint(String),
}

// ── Additional-claims type ────────────────────────────────────────────────────

/// Captures any extra claims present in the ID token via a flattened JSON map.
///
/// Only this type is ever used as the `AC` generic parameter inside the crate.
/// It is intentionally **not** exposed as a generic parameter in any public
/// handler or extractor — consumers configure which keys to persist via
/// [`OidcBffConfig::persist_claims()`].
///
/// The inner `HashMap` field uses `#[serde(flatten)]` so that, when this
/// struct is embedded inside an `IdTokenClaims<…>`, every extra key-value pair
/// from the JSON ID token is captured directly into the map rather than being
/// dropped.  `#[serde(flatten)]` is only supported on named fields (not tuple /
/// newtype structs), hence the `inner` field name.
///
/// # Example
/// ```rust
/// use actix_web_oidc_bff::oidc::BffAdditionalClaims;
/// use serde_json::json;
///
/// let json_str = r#"{"groups":["admin","users"],"amr":["pwd"]}"#;
/// let claims: BffAdditionalClaims = serde_json::from_str(json_str).unwrap();
/// assert_eq!(claims.inner["groups"], json!(["admin", "users"]));
/// let round_tripped = serde_json::to_string(&claims).unwrap();
/// let back: BffAdditionalClaims = serde_json::from_str(&round_tripped).unwrap();
/// assert_eq!(back.inner["amr"], json!(["pwd"]));
/// ```
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct BffAdditionalClaims {
    /// Every extra ID-token claim keyed by name, flattened in from the JSON
    /// payload (see the struct docs above for why `#[serde(flatten)]` needs
    /// a named field).
    #[serde(flatten)]
    pub inner: HashMap<String, serde_json::Value>,
}

impl openidconnect::AdditionalClaims for BffAdditionalClaims {}

// ── Additional provider metadata ─────────────────────────────────────────────

/// Captures optional endpoints from the discovery document that
/// `openidconnect`'s core metadata type does not expose:
/// `end_session_endpoint` (OpenID Connect RP-Initiated Logout) and
/// `revocation_endpoint` (RFC 7009, advertised per RFC 8414).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct BffExtraProviderMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_session_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_endpoint: Option<String>,
}

impl AdditionalProviderMetadata for BffExtraProviderMetadata {}

/// `CoreProviderMetadata` with [`BffExtraProviderMetadata`] grafted on.
pub(crate) type BffProviderMetadata = ProviderMetadata<
    BffExtraProviderMetadata,
    CoreAuthDisplay,
    CoreClientAuthMethod,
    CoreClaimName,
    CoreClaimType,
    CoreGrantType,
    CoreJweContentEncryptionAlgorithm,
    CoreJweKeyManagementAlgorithm,
    CoreJsonWebKey,
    CoreResponseMode,
    CoreResponseType,
    CoreSubjectIdentifierType,
>;

// ── Internal type aliases ─────────────────────────────────────────────────────
//
// These replace `CoreClient` / `CoreIdToken` etc. throughout the crate.
// They are `pub(crate)` so that callback.rs can name them; they are NOT part
// of the public API.

pub(crate) type BffIdTokenFields = IdTokenFields<
    BffAdditionalClaims,
    EmptyExtraTokenFields,
    CoreGenderClaim,
    CoreJweContentEncryptionAlgorithm,
    CoreJwsSigningAlgorithm,
>;

pub(crate) type BffTokenResponse = StandardTokenResponse<BffIdTokenFields, CoreTokenType>;

/// Typestate of the client returned by `from_provider_metadata`: the
/// authorization endpoint is required in OIDC discovery (`EndpointSet`); the
/// token/introspection/revocation/user-info endpoints are optional
/// (`EndpointMaybeSet`), so their request builders return `Result`s.
pub(crate) type BffClient = Client<
    BffAdditionalClaims,
    CoreAuthDisplay,
    CoreGenderClaim,
    CoreJweContentEncryptionAlgorithm,
    CoreJsonWebKey,
    CoreAuthPrompt,
    StandardErrorResponse<CoreErrorResponseType>,
    BffTokenResponse,
    // TokenIntrospectionResponse — same as Core (additional claims not used there)
    openidconnect::core::CoreTokenIntrospectionResponse,
    CoreRevocableToken,
    CoreRevocationErrorResponse,
    EndpointSet,      // auth URL
    EndpointNotSet,   // device auth URL
    EndpointNotSet,   // introspection URL
    EndpointNotSet,   // revocation URL
    EndpointMaybeSet, // token URL
    EndpointMaybeSet, // user-info URL
>;

// ── RpInner ───────────────────────────────────────────────────────────────────

/// Holds the cached provider metadata and the pre-built client together so that
/// a single write-lock swap replaces both atomically on JWKS refresh.
struct RpInner {
    metadata: BffProviderMetadata,
    client: Arc<BffClient>,
}

/// Build a [`BffClient`] from provider metadata and credentials.
fn build_client(
    metadata: BffProviderMetadata,
    client_id: ClientId,
    client_secret: ClientSecret,
    redirect_url: RedirectUrl,
) -> Arc<BffClient> {
    Arc::new(
        BffClient::from_provider_metadata(metadata, client_id, Some(client_secret))
            .set_redirect_uri(redirect_url),
    )
}

// ── Endpoint transport rules ─────────────────────────────────────────────────

/// Which provider endpoints must be https, fixed at startup from the config.
#[derive(Clone, Copy, Debug)]
struct EndpointPolicy {
    /// Applies to endpoints the browser is sent to (`cookie_secure`).
    browser_https: bool,
    /// Applies to endpoints the server calls
    /// ([`OidcBffConfig::idp_backchannel_requires_https`]).
    backchannel_https: bool,
}

impl EndpointPolicy {
    fn from_config(cfg: &OidcBffConfig) -> Self {
        Self {
            browser_https: cfg.cookie_secure(),
            backchannel_https: cfg.idp_backchannel_requires_https(),
        }
    }

    /// Check the endpoints login cannot do without. Runs before metadata is
    /// installed, at startup and on every refresh.
    ///
    /// `end_session_endpoint` and `revocation_endpoint` are optional and
    /// checked where logout uses them, so a bad one degrades logout instead of
    /// blocking login.
    fn validate(self, metadata: &BffProviderMetadata) -> Result<(), DiscoveryError> {
        let scheme = metadata.authorization_endpoint().url().scheme();
        if self.browser_https && scheme != "https" {
            return Err(DiscoveryError::InsecureEndpoint(format!(
                "authorization_endpoint must be https when redirect_url is https, got {scheme:?}"
            )));
        }
        if scheme != "http" && scheme != "https" {
            return Err(DiscoveryError::InsecureEndpoint(format!(
                "authorization_endpoint must be http or https, got {scheme:?}"
            )));
        }

        if let Some(token_endpoint) = metadata.token_endpoint() {
            let scheme = token_endpoint.url().scheme();
            if self.backchannel_https && scheme != "https" {
                return Err(DiscoveryError::InsecureEndpoint(format!(
                    "token_endpoint must be https when redirect_url is https, got {scheme:?} \
                     (allow_insecure_idp_backchannel() permits http on a trusted hop)"
                )));
            }
        }

        Ok(())
    }
}

/// Build the shared HTTP client for every server-to-provider call.
///
/// `https_only` is the only layer that can refuse an http `jwks_uri`:
/// `discover_async` fetches the key set before the crate sees the metadata.
fn build_http_client(
    https_only: bool,
) -> Result<openidconnect::reqwest::Client, openidconnect::reqwest::Error> {
    // Redirects MUST stay disabled: following them from the token/JWKS
    // endpoints would enable SSRF-style attacks via a malicious provider.
    openidconnect::reqwest::ClientBuilder::new()
        .redirect(openidconnect::reqwest::redirect::Policy::none())
        .https_only(https_only)
        .timeout(HTTP_TIMEOUT)
        .connect_timeout(HTTP_CONNECT_TIMEOUT)
        .build()
}

/// Fetch the discovery document and key set.
async fn fetch_metadata<C>(
    issuer: IssuerUrl,
    http_client: &C,
) -> Result<BffProviderMetadata, DiscoveryError>
where
    C: for<'c> openidconnect::AsyncHttpClient<'c>,
{
    BffProviderMetadata::discover_async(issuer, http_client)
        .await
        .map_err(|e| DiscoveryError::Discovery(describe_discovery_failure(&e)))
}

/// Text for a failed discovery. A failed request's own `Display` is just
/// "Request failed", so append its causes: they name the URL and the reason,
/// which is all an operator has to go on when an http `jwks_uri` is refused.
fn describe_discovery_failure<RE>(error: &openidconnect::DiscoveryError<RE>) -> String
where
    RE: std::error::Error + 'static,
{
    let mut text = error.to_string();
    if let openidconnect::DiscoveryError::Request(cause) = error {
        let mut cause: Option<&dyn std::error::Error> = Some(cause);
        while let Some(e) = cause {
            text.push_str(&format!(": {e}"));
            cause = e.source();
        }
    }
    text
}

// ── OidcRp ───────────────────────────────────────────────────────────────────

/// Wraps the OIDC client together with a lock-protected copy of the provider
/// metadata so that JWKS can be refreshed without restarting.
pub struct OidcRp {
    client_id: ClientId,
    client_secret: ClientSecret,
    redirect_url: RedirectUrl,
    inner: Arc<RwLock<RpInner>>,
    jwks_ttl: Duration,
    last_refresh: RwLock<Instant>,
    /// Clock for forced-refresh rate-limiting: tracks when the last forced
    /// refresh attempt was made (distinct from the ordinary TTL clock).
    last_forced_refresh: RwLock<Option<Instant>>,
    http_client: openidconnect::reqwest::Client,
    endpoint_policy: EndpointPolicy,
}

impl OidcRp {
    /// Discover the OIDC provider metadata and build an `OidcRp`.
    ///
    /// Asserts that the provider advertises at least one asymmetric signing
    /// algorithm (see [`OidcRp::allowed_algs`]). Returns a [`DiscoveryError`]
    /// if discovery fails so the caller can log + exit.
    ///
    /// When the redirect URL is https, the provider's authorization, token and
    /// key-set endpoints must be https too, or discovery fails: with
    /// [`DiscoveryError::InsecureEndpoint`] for the first two, and with
    /// [`DiscoveryError::Discovery`] for the key set. For the token and
    /// key-set endpoints this can be relaxed with
    /// [`allow_insecure_idp_backchannel`]. The same rules apply to every later
    /// metadata refresh, where a refusal keeps the previous metadata in use.
    ///
    /// [`allow_insecure_idp_backchannel`]: crate::OidcBffConfigBuilder::allow_insecure_idp_backchannel
    ///
    /// Note: PKCE S256 is enforced unconditionally at login time via
    /// `PkceCodeChallenge::new_random_sha256()`.
    pub async fn discover(cfg: &OidcBffConfig) -> Result<Self, DiscoveryError> {
        let issuer = IssuerUrl::new(cfg.issuer_url().to_owned())
            .map_err(|e| DiscoveryError::InvalidIssuerUrl(e.to_string()))?;

        let endpoint_policy = EndpointPolicy::from_config(cfg);
        let http_client = build_http_client(endpoint_policy.backchannel_https)
            .map_err(|e| DiscoveryError::HttpClient(e.to_string()))?;

        let metadata = fetch_metadata(issuer, &http_client).await?;
        endpoint_policy.validate(&metadata)?;

        // Ensure the provider supports at least one asymmetric ID-token signing alg.
        let allowed = Self::allowed_algs();
        let supported = metadata.id_token_signing_alg_values_supported();
        let has_asymmetric = supported.iter().any(|alg| allowed.contains(alg));
        if !has_asymmetric {
            return Err(DiscoveryError::NoAsymmetricAlg(format!("{supported:?}")));
        }

        let client_id = ClientId::new(cfg.client_id().to_owned());
        let client_secret = ClientSecret::new(cfg.client_secret().expose_secret().to_owned());
        let redirect_url = RedirectUrl::new(cfg.redirect_url().to_owned())
            .map_err(|e| DiscoveryError::InvalidRedirectUrl(e.to_string()))?;

        let client = build_client(
            metadata.clone(),
            client_id.clone(),
            client_secret.clone(),
            redirect_url.clone(),
        );

        Ok(OidcRp {
            client_id,
            client_secret,
            redirect_url,
            inner: Arc::new(RwLock::new(RpInner { metadata, client })),
            jwks_ttl: Duration::from_secs(cfg.jwks_ttl_secs()),
            last_refresh: RwLock::new(Instant::now()),
            last_forced_refresh: RwLock::new(None),
            http_client,
            endpoint_policy,
        })
    }

    /// The shared (redirect-disabled) HTTP client for token-endpoint calls.
    pub(crate) fn http_client(&self) -> &openidconnect::reqwest::Client {
        &self.http_client
    }

    /// Return a cached [`BffClient`] wrapped in an [`Arc`], transparently
    /// refreshing the metadata (and thus the JWKS) when it is older than
    /// `OidcBffConfig::jwks_ttl_secs()` (`pub(crate)`, not linkable from here).
    ///
    /// The returned client carries [`BffAdditionalClaims`] so that arbitrary
    /// extra ID-token claims are preserved for selective session persistence.
    /// Callers receive an `Arc` clone — no deep-clone of the client occurs.
    pub(crate) async fn client(&self) -> Arc<BffClient> {
        self.refresh_if_stale().await;
        Arc::clone(&self.inner.read().await.client)
    }

    /// Refresh the cached metadata when it is older than the JWKS TTL.
    /// Concurrent callers don't stampede: whoever holds the `last_refresh`
    /// write lock refreshes; everyone else proceeds with cached metadata.
    async fn refresh_if_stale(&self) {
        let Ok(mut last) = self.last_refresh.try_write() else {
            return;
        };
        if last.elapsed() < self.jwks_ttl {
            return;
        }
        // Reset the clock before refreshing so a failing IdP is retried once
        // per TTL window rather than on every request.
        *last = Instant::now();
        drop(last); // release the TTL lock before hitting the network
        if let Err(e) = self.refresh_metadata().await {
            log::warn!("OIDC metadata refresh failed; continuing with cached metadata: {e}");
        }
    }

    /// Re-fetch the OIDC discovery document and replace the cached metadata and
    /// the pre-built client.
    ///
    /// The network fetch is performed **before** taking the write lock on
    /// `inner` — the write lock is never held across an `await`.
    pub async fn refresh_metadata(&self) -> Result<(), DiscoveryError> {
        let issuer = self.inner.read().await.metadata.issuer().clone();

        // Fetch outside the write lock so we never hold the lock across an await.
        let new_metadata = fetch_metadata(issuer, &self.http_client).await?;
        self.install_metadata(new_metadata).await
    }

    /// Validate freshly fetched metadata and swap it in, together with a
    /// client built from it. On refusal the cached metadata stays in use.
    async fn install_metadata(
        &self,
        new_metadata: BffProviderMetadata,
    ) -> Result<(), DiscoveryError> {
        self.endpoint_policy.validate(&new_metadata)?;

        let new_client = build_client(
            new_metadata.clone(),
            self.client_id.clone(),
            self.client_secret.clone(),
            self.redirect_url.clone(),
        );

        let mut guard = self.inner.write().await;
        guard.metadata = new_metadata;
        guard.client = new_client;

        Ok(())
    }

    /// Attempt a forced JWKS refresh after an ID-token validation failure.
    ///
    /// Returns `true` when the refresh succeeded (the caller should retry
    /// validation with the freshly fetched JWKS), or `false` when:
    /// - another refresh is already in progress (stampede guard), or
    /// - the last forced refresh happened within [`FORCED_REFRESH_MIN_INTERVAL`]
    ///   (rate limit to bound worst-case DoS impact — one full retry round-trip
    ///   can take up to ~30 s with three sequential 10-second timeouts), or
    /// - the metadata fetch itself failed.
    ///
    /// On failure the existing cached metadata is retained and a `warn` is
    /// logged.
    pub(crate) async fn force_refresh_for_retry(&self) -> bool {
        // Stampede guard: only one concurrent caller proceeds.
        let Ok(mut forced_last) = self.last_forced_refresh.try_write() else {
            return false;
        };

        // Rate limit: at most one forced refresh per FORCED_REFRESH_MIN_INTERVAL.
        if let Some(last) = *forced_last {
            if last.elapsed() < FORCED_REFRESH_MIN_INTERVAL {
                return false;
            }
        }

        // Record the attempt time before hitting the network.
        *forced_last = Some(Instant::now());

        match self.refresh_metadata().await {
            Ok(()) => {
                // Reset the ordinary TTL clock so the next scheduled refresh
                // doesn't fire immediately after a forced one.
                if let Ok(mut last) = self.last_refresh.try_write() {
                    *last = Instant::now();
                }
                true
            }
            Err(e) => {
                log::warn!("Forced OIDC metadata refresh failed: {e}");
                false
            }
        }
    }

    /// The provider's `end_session_endpoint` (RP-initiated logout), if it
    /// advertises one in its discovery document.
    pub async fn end_session_endpoint(&self) -> Option<String> {
        self.inner
            .read()
            .await
            .metadata
            .additional_metadata()
            .end_session_endpoint
            .clone()
    }

    /// The provider's OAuth2 token-revocation endpoint (RFC 7009), if it
    /// advertises one in its discovery document.
    pub async fn revocation_endpoint(&self) -> Option<String> {
        self.inner
            .read()
            .await
            .metadata
            .additional_metadata()
            .revocation_endpoint
            .clone()
    }

    /// Return the allowed signing algorithms for ID-token validation.
    ///
    /// Only asymmetric algorithms are permitted. `none` and all `HS*`
    /// (symmetric) algorithms are excluded.
    #[must_use]
    pub fn allowed_algs() -> &'static [CoreJwsSigningAlgorithm] {
        use CoreJwsSigningAlgorithm::{
            EcdsaP256Sha256, EcdsaP384Sha384, EcdsaP521Sha512, RsaSsaPkcs1V15Sha256,
            RsaSsaPkcs1V15Sha384, RsaSsaPkcs1V15Sha512, RsaSsaPssSha256, RsaSsaPssSha384,
            RsaSsaPssSha512,
        };
        static ALLOWED_ALGS: [CoreJwsSigningAlgorithm; 9] = [
            RsaSsaPkcs1V15Sha256,
            RsaSsaPkcs1V15Sha384,
            RsaSsaPkcs1V15Sha512,
            RsaSsaPssSha256,
            RsaSsaPssSha384,
            RsaSsaPssSha512,
            EcdsaP256Sha256,
            EcdsaP384Sha384,
            EcdsaP521Sha512,
        ];
        &ALLOWED_ALGS
    }

    /// Construct a minimal [`BffProviderMetadata`] suitable for use in tests.
    ///
    /// `extra` controls the optional `end_session_endpoint` and
    /// `revocation_endpoint` fields; pass `BffExtraProviderMetadata::default()`
    /// for a metadata doc with neither.
    #[cfg(test)]
    pub(crate) fn test_metadata(extra: BffExtraProviderMetadata) -> BffProviderMetadata {
        let json = serde_json::json!({
            "issuer": "https://idp.example.com",
            "authorization_endpoint": "https://idp.example.com/oauth2/authorize",
            "token_endpoint": "https://idp.example.com/oauth2/token",
            "jwks_uri": "https://idp.example.com/oauth2/jwks",
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
            "end_session_endpoint": extra.end_session_endpoint,
            "revocation_endpoint": extra.revocation_endpoint,
        });
        serde_json::from_value(json).expect("test metadata must be valid")
    }

    /// Construct an [`OidcRp`] from pre-fetched metadata for use in tests.
    ///
    /// The returned instance uses a timeout-configured, redirect-disabled HTTP
    /// client and a one-hour JWKS TTL so the TTL never fires during unit tests.
    /// `last_refresh` is set to `now` so `refresh_if_stale` is a no-op for the
    /// life of the test.
    ///
    /// Deliberately permissive about URL schemes: no `https_only`, no metadata
    /// check. The in-crate mock provider is `http://127.0.0.1` while
    /// `test_config()` is an https deployment, so mirroring the production
    /// rule here would break every mock-provider test. Test the rules through
    /// [`EndpointPolicy`], [`build_http_client`] and `build()` instead.
    #[cfg(test)]
    pub(crate) fn for_tests(metadata: BffProviderMetadata) -> Self {
        let client_id = ClientId::new("test-client".to_owned());
        let client_secret = ClientSecret::new("test-secret".to_owned());
        let redirect_url =
            RedirectUrl::new("https://app.example.com/auth/callback".to_owned()).unwrap();

        let http_client = build_http_client(false).expect("test HTTP client must build");

        let client = build_client(
            metadata.clone(),
            client_id.clone(),
            client_secret.clone(),
            redirect_url.clone(),
        );

        OidcRp {
            client_id,
            client_secret,
            redirect_url,
            inner: Arc::new(RwLock::new(RpInner { metadata, client })),
            jwks_ttl: Duration::from_secs(3600),
            last_refresh: RwLock::new(Instant::now()),
            last_forced_refresh: RwLock::new(None),
            http_client,
            endpoint_policy: EndpointPolicy {
                browser_https: false,
                backchannel_https: false,
            },
        }
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // ── BffAdditionalClaims serde ─────────────────────────────────────────────

    /// `BffAdditionalClaims` must round-trip through JSON preserving all
    /// arbitrary key types, including string-array values such as `groups`.
    #[test]
    fn bff_additional_claims_serde_round_trip() {
        let json_str = r#"{"groups":["admin","users"],"amr":["pwd"],"acr":"urn:example:low"}"#;
        let claims: BffAdditionalClaims = serde_json::from_str(json_str).unwrap();

        assert_eq!(claims.inner["groups"], json!(["admin", "users"]));
        assert_eq!(claims.inner["amr"], json!(["pwd"]));
        assert_eq!(claims.inner["acr"], json!("urn:example:low"));

        // Round-trip: serialize and deserialize again.
        let serialized = serde_json::to_string(&claims).unwrap();
        let back: BffAdditionalClaims = serde_json::from_str(&serialized).unwrap();
        assert_eq!(back.inner["groups"], json!(["admin", "users"]));
        assert_eq!(back.inner["amr"], json!(["pwd"]));
        assert_eq!(back.inner["acr"], json!("urn:example:low"));
    }

    /// An empty additional-claims object must serialize to `{}` and deserialize
    /// back to an empty map (flatten semantics).
    #[test]
    fn bff_additional_claims_empty() {
        let claims: BffAdditionalClaims = serde_json::from_str("{}").unwrap();
        assert!(claims.inner.is_empty());
        let serialized = serde_json::to_string(&claims).unwrap();
        assert_eq!(serialized, "{}");
    }

    /// Numeric and boolean values must also survive the round-trip.
    #[test]
    fn bff_additional_claims_mixed_types() {
        let json_str = r#"{"count":42,"active":true,"tags":["a","b"]}"#;
        let claims: BffAdditionalClaims = serde_json::from_str(json_str).unwrap();
        assert_eq!(claims.inner["count"], json!(42));
        assert_eq!(claims.inner["active"], json!(true));
        assert_eq!(claims.inner["tags"], json!(["a", "b"]));
    }

    // ── DiscoveryError ────────────────────────────────────────────────────────

    /// Each `DiscoveryError` variant must produce a human-readable `Display`
    /// message that includes both the variant-specific context and the payload.
    #[test]
    fn discovery_error_display_messages() {
        let e = DiscoveryError::InvalidIssuerUrl("bad url".to_owned());
        assert!(e.to_string().contains("Invalid issuer URL"));
        assert!(e.to_string().contains("bad url"));

        let e = DiscoveryError::InvalidRedirectUrl("not a url".to_owned());
        assert!(e.to_string().contains("Invalid redirect URL"));
        assert!(e.to_string().contains("not a url"));

        let e = DiscoveryError::HttpClient("TLS error".to_owned());
        assert!(e.to_string().contains("HTTP client error"));
        assert!(e.to_string().contains("TLS error"));

        let e = DiscoveryError::Discovery("connection refused".to_owned());
        assert!(e.to_string().contains("OIDC discovery failed"));
        assert!(e.to_string().contains("connection refused"));

        let e = DiscoveryError::NoAsymmetricAlg("[HS256]".to_owned());
        assert!(e.to_string().contains("asymmetric"));
        assert!(e.to_string().contains("[HS256]"));

        let e = DiscoveryError::InsecureEndpoint("token_endpoint must be https".to_owned());
        assert!(e.to_string().contains("Unacceptable provider endpoint"));
        assert!(e.to_string().contains("token_endpoint"));
    }

    // ── Endpoint transport rules ──────────────────────────────────────────────

    const HTTPS_DEPLOYMENT: EndpointPolicy = EndpointPolicy {
        browser_https: true,
        backchannel_https: true,
    };
    const HTTPS_WITH_OPT_OUT: EndpointPolicy = EndpointPolicy {
        browser_https: true,
        backchannel_https: false,
    };
    const HTTP_DEPLOYMENT: EndpointPolicy = EndpointPolicy {
        browser_https: false,
        backchannel_https: false,
    };

    const HTTPS_AUTH: &str = "https://idp.example.com/authorize";
    const HTTP_AUTH: &str = "http://idp.example.com/authorize";
    const HTTPS_TOKEN: &str = "https://idp.example.com/token";
    const HTTP_TOKEN: &str = "http://idp.example.com/token";

    fn metadata_with(authorization_endpoint: &str, token_endpoint: &str) -> BffProviderMetadata {
        let auth_url = openidconnect::AuthUrl::new(authorization_endpoint.to_owned()).unwrap();
        let token_url = openidconnect::TokenUrl::new(token_endpoint.to_owned()).unwrap();
        OidcRp::test_metadata(BffExtraProviderMetadata::default())
            .set_authorization_endpoint(auth_url)
            .set_token_endpoint(Some(token_url))
    }

    #[test]
    fn endpoint_policy_follows_the_config() {
        let flags = |b: crate::OidcBffConfigBuilder| {
            let p = EndpointPolicy::from_config(&b.build().unwrap());
            (p.browser_https, p.backchannel_https)
        };
        let base = crate::config::test_config_builder;

        assert_eq!(flags(base()), (true, true));
        assert_eq!(
            flags(base().allow_insecure_idp_backchannel()),
            (true, false)
        );
        assert_eq!(
            flags(base().redirect_url("http://localhost/cb")),
            (false, false)
        );
    }

    #[test]
    fn metadata_with_an_unacceptable_endpoint_is_refused_by_name() {
        for (policy, auth, token, field) in [
            (HTTPS_DEPLOYMENT, HTTPS_AUTH, HTTP_TOKEN, "token_endpoint"),
            (
                HTTPS_DEPLOYMENT,
                HTTP_AUTH,
                HTTPS_TOKEN,
                "authorization_endpoint",
            ),
            (
                HTTPS_WITH_OPT_OUT,
                HTTP_AUTH,
                HTTPS_TOKEN,
                "authorization_endpoint",
            ),
            (
                HTTP_DEPLOYMENT,
                "javascript:alert(1)",
                HTTP_TOKEN,
                "authorization_endpoint",
            ),
        ] {
            match policy.validate(&metadata_with(auth, token)) {
                Err(DiscoveryError::InsecureEndpoint(msg)) => {
                    assert!(msg.starts_with(field), "{policy:?} {auth} {token}: {msg}");
                }
                other => panic!("{policy:?} {auth} {token}: got {other:?}"),
            }
        }
    }

    #[test]
    fn metadata_with_acceptable_endpoints_passes() {
        for (policy, auth, token) in [
            (HTTPS_DEPLOYMENT, HTTPS_AUTH, HTTPS_TOKEN),
            (HTTPS_WITH_OPT_OUT, HTTPS_AUTH, HTTP_TOKEN),
            (HTTP_DEPLOYMENT, HTTP_AUTH, HTTP_TOKEN),
            (HTTP_DEPLOYMENT, HTTPS_AUTH, HTTPS_TOKEN),
        ] {
            policy
                .validate(&metadata_with(auth, token))
                .unwrap_or_else(|e| panic!("{policy:?} {auth} {token}: {e}"));
        }
    }

    /// Startup must run the check too, not only the refresh path. On an http
    /// deployment, so that the http mock is an acceptable issuer.
    #[actix_web::test]
    async fn discover_refuses_an_unacceptable_authorization_endpoint() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        // Doubles as the key set: unknown fields are ignored in both.
        let document = json!({
            "issuer": issuer,
            "authorization_endpoint": "javascript:alert(1)",
            "token_endpoint": format!("{issuer}/token"),
            "jwks_uri": format!("{issuer}/jwks"),
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
            "keys": [],
        });
        let server = actix_web::HttpServer::new(move || {
            let document = document.clone();
            actix_web::App::new().default_service(actix_web::web::to(move || {
                let response = actix_web::HttpResponse::Ok().json(&document);
                async { response }
            }))
        })
        .workers(1)
        .listen(listener)
        .unwrap()
        .run();
        actix_web::rt::spawn(server);

        let cfg = crate::config::test_config_builder()
            .redirect_url("http://localhost/cb")
            .issuer_url(issuer)
            .build()
            .unwrap();
        match OidcRp::discover(&cfg).await.err() {
            Some(DiscoveryError::InsecureEndpoint(msg)) => {
                assert!(msg.starts_with("authorization_endpoint"), "{msg}");
            }
            other => panic!("expected InsecureEndpoint, got: {other:?}"),
        }
    }

    #[actix_web::test]
    async fn refused_metadata_leaves_the_previous_client_in_use() {
        let mut rp = OidcRp::for_tests(metadata_with(HTTPS_AUTH, HTTPS_TOKEN));
        rp.endpoint_policy = HTTPS_DEPLOYMENT;
        let before = rp.client().await;

        let err = rp
            .install_metadata(metadata_with(HTTP_AUTH, HTTPS_TOKEN))
            .await
            .expect_err("a downgraded authorization endpoint must be refused");
        assert!(matches!(err, DiscoveryError::InsecureEndpoint(_)), "{err}");
        assert!(Arc::ptr_eq(&before, &rp.client().await));

        // Acceptable metadata does get installed through the same path.
        rp.install_metadata(metadata_with(HTTPS_AUTH, "https://idp.example.com/token2"))
            .await
            .unwrap();
        assert!(!Arc::ptr_eq(&before, &rp.client().await));
    }

    /// Serve an empty key set on a loopback port, counting requests.
    async fn start_counting_jwks() -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let hits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&hits);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = actix_web::HttpServer::new(move || {
            let counter = Arc::clone(&counter);
            actix_web::App::new().default_service(actix_web::web::to(move || {
                counter.fetch_add(1, Ordering::SeqCst);
                async { actix_web::HttpResponse::Ok().json(json!({ "keys": [] })) }
            }))
        })
        .workers(1)
        .listen(listener)
        .unwrap()
        .run();
        actix_web::rt::spawn(server);
        (format!("http://{addr}/jwks"), hits)
    }

    /// Run discovery with the document answered in-process (there is no TLS
    /// mock) and every other request going through the crate's real client.
    async fn discover_with_jwks_at(
        jwks_uri: &str,
        https_only: bool,
    ) -> Result<BffProviderMetadata, DiscoveryError> {
        let issuer = "https://idp.example.com";
        let document = serde_json::to_vec(&json!({
            "issuer": issuer,
            "authorization_endpoint": HTTPS_AUTH,
            "token_endpoint": HTTPS_TOKEN,
            "jwks_uri": jwks_uri,
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
        }))
        .unwrap();
        let real = build_http_client(https_only).unwrap();
        let client = move |req: openidconnect::HttpRequest| {
            let (real, document) = (real.clone(), document.clone());
            async move {
                if req.uri().path().ends_with("/openid-configuration") {
                    return Ok(openidconnect::HttpResponse::new(document));
                }
                openidconnect::AsyncHttpClient::call(&real, req).await
            }
        };
        fetch_metadata(IssuerUrl::new(issuer.to_owned()).unwrap(), &client).await
    }

    #[actix_web::test]
    async fn http_key_set_is_never_fetched_when_https_is_required() {
        let (jwks_uri, hits) = start_counting_jwks().await;

        let err = discover_with_jwks_at(&jwks_uri, true)
            .await
            .expect_err("an http jwks_uri must fail discovery");
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);
        // The operator has to be able to tell which endpoint was refused.
        assert!(matches!(err, DiscoveryError::Discovery(_)), "{err}");
        assert!(err.to_string().contains(&jwks_uri), "{err}");
        assert!(err.to_string().contains("scheme"), "{err}");
    }

    #[actix_web::test]
    async fn http_key_set_is_fetched_when_https_is_not_required() {
        let (jwks_uri, hits) = start_counting_jwks().await;

        discover_with_jwks_at(&jwks_uri, false).await.unwrap();
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    // ── allowed_algs ─────────────────────────────────────────────────────────

    /// The allowed-algs list must contain exactly 9 entries, all asymmetric,
    /// with no symmetric (`HS*`) or `none` algorithms.
    #[test]
    fn allowed_algs_excludes_symmetric_and_none() {
        let algs = OidcRp::allowed_algs();
        assert_eq!(algs.len(), 9, "expected exactly 9 asymmetric algorithms");

        let forbidden = [
            CoreJwsSigningAlgorithm::HmacSha256,
            CoreJwsSigningAlgorithm::HmacSha384,
            CoreJwsSigningAlgorithm::HmacSha512,
            CoreJwsSigningAlgorithm::None,
        ];
        for alg in &forbidden {
            assert!(
                !algs.contains(alg),
                "symmetric/none algorithm {alg:?} must not appear in allowed_algs"
            );
        }

        // All 9 expected asymmetric variants must be present.
        let expected = [
            CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
            CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha384,
            CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha512,
            CoreJwsSigningAlgorithm::RsaSsaPssSha256,
            CoreJwsSigningAlgorithm::RsaSsaPssSha384,
            CoreJwsSigningAlgorithm::RsaSsaPssSha512,
            CoreJwsSigningAlgorithm::EcdsaP256Sha256,
            CoreJwsSigningAlgorithm::EcdsaP384Sha384,
            CoreJwsSigningAlgorithm::EcdsaP521Sha512,
        ];
        for alg in &expected {
            assert!(
                algs.contains(alg),
                "asymmetric algorithm {alg:?} is missing from allowed_algs"
            );
        }
    }

    // ── Client caching (Arc identity) ─────────────────────────────────────────

    /// Two successive calls to `client()` on a freshly constructed `OidcRp`
    /// (with a huge TTL so no refresh fires) must return `Arc`s pointing to the
    /// same allocation — no rebuild occurs between calls.
    #[actix_web::test]
    async fn client_returns_same_arc_until_refresh() {
        let metadata = OidcRp::test_metadata(BffExtraProviderMetadata::default());
        let rp = OidcRp::for_tests(metadata);

        let first = rp.client().await;
        let second = rp.client().await;

        assert!(
            Arc::ptr_eq(&first, &second),
            "client() must return the same Arc between TTL refreshes"
        );
    }

    // ── force_refresh_for_retry ───────────────────────────────────────────────

    /// Stampede guard: while another caller holds the `last_forced_refresh`
    /// write lock (i.e. a forced refresh is in flight), `force_refresh_for_retry`
    /// must return `false` immediately — `try_write` fails, so no network call
    /// is made.
    #[actix_web::test]
    async fn force_refresh_stampede_guard_returns_false_when_lock_held() {
        let metadata = OidcRp::test_metadata(BffExtraProviderMetadata::default());
        let rp = OidcRp::for_tests(metadata);

        // Simulate a concurrent forced refresh holding the guard lock.
        let _held = rp.last_forced_refresh.write().await;

        let result = rp.force_refresh_for_retry().await;
        assert!(
            !result,
            "force_refresh_for_retry must return false while the guard lock is held"
        );
    }

    /// A second forced-refresh call within 60 seconds must return `false`
    /// regardless of whether the first succeeded.
    #[actix_web::test]
    async fn second_forced_refresh_within_60s_returns_false() {
        let metadata = OidcRp::test_metadata(BffExtraProviderMetadata::default());
        let rp = OidcRp::for_tests(metadata);

        // Simulate that a forced refresh was attempted just now.
        {
            let mut guard = rp.last_forced_refresh.write().await;
            *guard = Some(Instant::now());
        }

        let result = rp.force_refresh_for_retry().await;
        assert!(
            !result,
            "second force_refresh_for_retry within 60s must return false"
        );
    }

    // ── Test constructors ─────────────────────────────────────────────────────

    /// `for_tests` must correctly expose `end_session_endpoint` and
    /// `revocation_endpoint` from the `BffExtraProviderMetadata` passed to
    /// `test_metadata`.
    #[actix_web::test]
    async fn for_tests_exposes_end_session_and_revocation_endpoints() {
        let extra = BffExtraProviderMetadata {
            end_session_endpoint: Some("https://idp.example.com/logout".to_owned()),
            revocation_endpoint: Some("https://idp.example.com/revoke".to_owned()),
        };
        let metadata = OidcRp::test_metadata(extra);
        let rp = OidcRp::for_tests(metadata);

        assert_eq!(
            rp.end_session_endpoint().await,
            Some("https://idp.example.com/logout".to_owned())
        );
        assert_eq!(
            rp.revocation_endpoint().await,
            Some("https://idp.example.com/revoke".to_owned())
        );
    }

    /// `test_metadata` with no endpoints must produce `None` for both.
    #[actix_web::test]
    async fn for_tests_with_no_extra_endpoints() {
        let metadata = OidcRp::test_metadata(BffExtraProviderMetadata::default());
        let rp = OidcRp::for_tests(metadata);

        assert_eq!(rp.end_session_endpoint().await, None);
        assert_eq!(rp.revocation_endpoint().await, None);
    }
}
