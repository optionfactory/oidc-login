//! Generic OpenID Connect browser login with PKCE (`S256`), CEL claim authorization,
//! HMAC-SHA256 signed session cookies, and optional `ureq` + `axum` integration.

#[cfg(feature = "axum")]
pub mod axum;
#[cfg(feature = "ureq")]
pub mod http;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value as JsonValue};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

const ATTEMPT_SECONDS: i64 = 600;
const CLOCK_SKEW_SECONDS: i64 = 60;
const MAX_RETURN_TO_BYTES: usize = 1024;
const MAX_USER_BYTES: usize = 256;
const MIN_SESSION_SECRET_BYTES: usize = 32;
const MAX_SESSION_HOURS: u32 = 24 * 30;
const MAX_PENDING_ATTEMPTS: usize = 4;
const MAX_COOKIE_VALUE_BYTES: usize = 3600;
const MAX_CEL_ITERATIONS: u64 = 10_000;
const SESSION_DOMAIN_PREFIX: &[u8] = b"oidc-login:session:v1:";
const LOGIN_DOMAIN_PREFIX: &[u8] = b"oidc-login:attempt:v1:";

const RESERVED_AUTH_PARAMS: [&str; 8] = [
    "response_type",
    "client_id",
    "redirect_uri",
    "scope",
    "state",
    "code_challenge",
    "code_challenge_method",
    "nonce",
];

const CORE_ID_CLAIMS: [&str; 7] = ["iss", "sub", "aud", "exp", "iat", "nbf", "nonce"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Config(String),
    Crypto(String),
    Discovery(String),
    Exchange(String),
    Token(String),
    Policy(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(msg)
            | Self::Crypto(msg)
            | Self::Discovery(msg)
            | Self::Exchange(msg)
            | Self::Token(msg)
            | Self::Policy(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for Error {}

/// Static OIDC provider endpoints, skipping runtime `.well-known/openid-configuration` discovery.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Endpoints {
    pub authorization: String,
    pub token: String,
    pub userinfo: Option<String>,
}

/// Configuration for OpenID Connect browser login.
///
/// Unknown fields are refused so a misspelled field cannot weaken or bypass authentication.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// OIDC issuer URL (discovery reads `<issuer>/.well-known/openid-configuration` unless `endpoints` is set).
    pub issuer: String,
    /// Optional explicit provider endpoints; when omitted, fetched via OIDC discovery.
    pub endpoints: Option<Endpoints>,
    pub client_id: String,
    pub client_secret: String,
    /// Public base URL of this application (for example `https://app.example.com`).
    pub public_url: String,
    #[serde(default = "default_scopes")]
    pub scopes: Vec<String>,
    /// When true, fetches `userinfo_endpoint` and merges non-core claims underneath the ID token claims.
    #[serde(default)]
    pub fetch_userinfo: bool,
    /// Extra authorization query parameters (for example `hd` or `prompt`). Reserved OAuth parameters are refused.
    #[serde(default)]
    pub auth_params: BTreeMap<String, String>,
    /// CEL expression evaluated against `claims` (must evaluate strictly to `true`).
    pub allow: String,
    /// Claim used as `Session::user`. Defaults to trying verified `email`, `preferred_username`, then `sub`.
    pub user_claim: Option<String>,
    /// Claims copied from the verified OIDC claims into the signed session cookie.
    #[serde(default)]
    pub keep_claims: Vec<String>,
    /// Session cookie lifetime in hours (default: 12, maximum: 720).
    #[serde(default = "default_session_hours")]
    pub session_hours: u32,
    /// Optional secret (at least 32 bytes) shared across replicas for stateless session signing.
    /// When omitted, a fresh random key is generated at startup.
    pub session_secret: Option<String>,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("issuer", &self.issuer)
            .field("endpoints", &self.endpoints)
            .field("client_id", &self.client_id)
            .field("client_secret", &"[REDACTED]")
            .field("public_url", &self.public_url)
            .field("scopes", &self.scopes)
            .field("fetch_userinfo", &self.fetch_userinfo)
            .field("auth_params", &self.auth_params)
            .field("allow", &self.allow)
            .field("user_claim", &self.user_claim)
            .field("keep_claims", &self.keep_claims)
            .field("session_hours", &self.session_hours)
            .field("session_secret", &self.session_secret.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl Config {
    pub fn validate(&self) -> Result<(), Error> {
        let _ = self.validate_and_compile()?;
        Ok(())
    }

    fn validate_and_compile(&self) -> Result<(Arc<cel::Env>, cel::Program, ParsedUrl), Error> {
        let issuer = parse_url(&self.issuer, true, false)
            .map_err(|msg| Error::Config(format!("invalid issuer '{}': {msg}", self.issuer)))?;
        let public = parse_url(&self.public_url, true, false)
            .map_err(|msg| Error::Config(format!("invalid public_url '{}': {msg}", self.public_url)))?;

        // An https:// issuer must never accept plaintext http:// provider endpoints, even on loopback.
        let allow_loopback_endpoints = issuer.scheme == "http";
        if let Some(ep) = &self.endpoints {
            parse_url(&ep.authorization, allow_loopback_endpoints, true)
                .map_err(|msg| Error::Config(format!("invalid endpoints.authorization: {msg}")))?;
            parse_url(&ep.token, allow_loopback_endpoints, true)
                .map_err(|msg| Error::Config(format!("invalid endpoints.token: {msg}")))?;
            if let Some(ui) = &ep.userinfo {
                parse_url(ui, allow_loopback_endpoints, true)
                    .map_err(|msg| Error::Config(format!("invalid endpoints.userinfo: {msg}")))?;
            } else if self.fetch_userinfo {
                return Err(Error::Config(
                    "fetch_userinfo is true but endpoints.userinfo is missing".into(),
                ));
            }
        }
        if self.client_id.trim().is_empty() {
            return Err(Error::Config("client_id must not be empty".into()));
        }
        if self.allow.trim().is_empty() {
            return Err(Error::Config("allow expression must not be empty".into()));
        }
        if self.session_hours == 0 || self.session_hours > MAX_SESSION_HOURS {
            return Err(Error::Config(format!(
                "session_hours must be between 1 and {MAX_SESSION_HOURS}"
            )));
        }
        if let Some(claim) = &self.user_claim
            && claim.trim().is_empty()
        {
            return Err(Error::Config("user_claim must not be empty".into()));
        }
        if let Some(secret) = &self.session_secret
            && secret.len() < MIN_SESSION_SECRET_BYTES
        {
            return Err(Error::Config(format!(
                "session_secret must be at least {MIN_SESSION_SECRET_BYTES} bytes"
            )));
        }
        for key in self.auth_params.keys() {
            if RESERVED_AUTH_PARAMS.iter().any(|r| r.eq_ignore_ascii_case(key)) {
                return Err(Error::Config(format!(
                    "auth_params cannot override reserved OAuth parameter '{key}'"
                )));
            }
        }

        let mut env = cel::Env::stdlib();
        env.set_options(cel::RuntimeOptions::default().with_max_iterations(MAX_CEL_ITERATIONS));
        let cel_env = Arc::new(env);
        let allow_program = cel_env
            .compile(&self.allow)
            .map_err(|e| Error::Config(format!("invalid CEL expression in allow: {e}")))?;

        Ok((cel_env, allow_program, public))
    }

    pub fn redirect_uri(&self) -> String {
        format!("{}/oidc/callback", self.public_url.trim_end_matches('/'))
    }
}

/// Verified user session decoded from the signed session cookie.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub user: String,
    pub expires: i64,
    pub claims: Map<String, JsonValue>,
}

/// Pending authorization attempt bound to the browser via a short-lived signed cookie.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attempt {
    pub state: String,
    pub verifier: String,
    pub nonce: String,
    pub return_to: String,
    pub expires: i64,
}

impl Attempt {
    pub fn begin(return_to: &str, now: i64) -> Result<Self, Error> {
        Ok(Self {
            state: random_b64(16)?,
            verifier: random_b64(32)?,
            nonce: random_b64(16)?,
            return_to: safe_local_path(return_to),
            expires: now.saturating_add(ATTEMPT_SECONDS),
        })
    }

    pub fn code_challenge(&self) -> String {
        URL_SAFE_NO_PAD.encode(aws_lc_rs::digest::digest(
            &aws_lc_rs::digest::SHA256,
            self.verifier.as_bytes(),
        ))
    }
}

#[derive(Serialize, Deserialize)]
struct WireSession {
    u: String,
    e: i64,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    c: Map<String, JsonValue>,
}

#[derive(Serialize, Deserialize)]
struct WireAttempt {
    s: String,
    v: String,
    n: String,
    r: String,
    e: i64,
}

/// Sans-I/O OpenID Connect client holding validated config, compiled CEL allow policy, and signing key.
pub struct Client {
    config: Config,
    signing_key: aws_lc_rs::hmac::Key,
    cel_env: Arc<cel::Env>,
    allow_program: cel::Program,
    public_origin: String,
    base_path: String,
    secure_cookies: bool,
}

impl Client {
    pub fn new(config: Config) -> Result<Self, Error> {
        let (cel_env, allow_program, public) = config.validate_and_compile()?;
        let signing_key = match &config.session_secret {
            Some(secret) => aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, secret.as_bytes()),
            None => aws_lc_rs::hmac::Key::generate(aws_lc_rs::hmac::HMAC_SHA256, &aws_lc_rs::rand::SystemRandom::new())
                .map_err(|_| Error::Crypto("no randomness available for signing key".into()))?,
        };

        Ok(Self {
            config,
            signing_key,
            cel_env,
            allow_program,
            public_origin: public.origin,
            base_path: public.path,
            secure_cookies: public.scheme == "https",
        })
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn public_origin(&self) -> &str {
        &self.public_origin
    }

    /// Path of `public_url` without its trailing `/`: empty at the root of the host, `/mail` when the application is
    /// published under `https://host/mail` by a proxy that strips that prefix.
    pub fn base_path(&self) -> &str {
        &self.base_path
    }

    pub fn secure_cookies(&self) -> bool {
        self.secure_cookies
    }

    pub fn session_ttl_seconds(&self) -> i64 {
        i64::from(self.config.session_hours) * 3600
    }

    pub fn authorization_url(&self, authorization_endpoint: &str, attempt: &Attempt) -> String {
        let mut scopes = self.config.scopes.clone();
        if !scopes.iter().any(|s| s == "openid") {
            scopes.insert(0, "openid".to_string());
        }
        let scope = scopes.join(" ");
        let redirect_uri = self.config.redirect_uri();
        let challenge = attempt.code_challenge();

        let mut params = vec![
            ("response_type", "code"),
            ("scope", scope.as_str()),
            ("client_id", self.config.client_id.as_str()),
            ("redirect_uri", redirect_uri.as_str()),
            ("state", attempt.state.as_str()),
            ("nonce", attempt.nonce.as_str()),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ];
        for (k, v) in &self.config.auth_params {
            params.push((k.as_str(), v.as_str()));
        }

        let sep = if authorization_endpoint.contains('?') { '&' } else { '?' };
        let encoded: String = params
            .into_iter()
            .map(|(k, v)| format!("{}={}", url_encode(k), url_encode(v)))
            .collect::<Vec<_>>()
            .join("&");
        format!("{authorization_endpoint}{sep}{encoded}")
    }

    /// Signs a single pending login attempt (binding `attempt.state` inside the authenticated payload).
    pub fn seal_attempt(&self, attempt: &Attempt) -> Result<String, Error> {
        self.seal_attempts(std::slice::from_ref(attempt))
    }

    /// Signs a bounded ring of up to 4 pending login attempts into one cookie value.
    pub fn seal_attempts(&self, attempts: &[Attempt]) -> Result<String, Error> {
        let start = attempts.len().saturating_sub(MAX_PENDING_ATTEMPTS);
        let mut slice: Vec<WireAttempt> = attempts[start..]
            .iter()
            .map(|a| WireAttempt {
                s: a.state.clone(),
                v: a.verifier.clone(),
                n: a.nonce.clone(),
                r: a.return_to.clone(),
                e: a.expires,
            })
            .collect();

        loop {
            let json = serde_json::to_vec(&slice).map_err(|e| Error::Crypto(e.to_string()))?;
            let sealed = sign_blob(&self.signing_key, LOGIN_DOMAIN_PREFIX, &json);
            if sealed.len() <= MAX_COOKIE_VALUE_BYTES || slice.len() <= 1 {
                if sealed.len() > MAX_COOKIE_VALUE_BYTES {
                    return Err(Error::Crypto("signed login cookie exceeds browser size limit".into()));
                }
                return Ok(sealed);
            }
            slice.remove(0);
        }
    }

    /// Verifies and decodes all unexpired login attempts from a signed login cookie.
    pub fn open_attempts(&self, cookie_value: &str, now: i64) -> Vec<Attempt> {
        let Some(json) = verify_blob(&self.signing_key, LOGIN_DOMAIN_PREFIX, cookie_value) else {
            return Vec::new();
        };
        let Ok(wires) = serde_json::from_slice::<Vec<WireAttempt>>(&json) else {
            return Vec::new();
        };
        wires
            .into_iter()
            .filter(|w| w.e > now && is_state(&w.s))
            .map(|w| Attempt {
                state: w.s,
                verifier: w.v,
                nonce: w.n,
                return_to: safe_local_path(&w.r),
                expires: w.e,
            })
            .collect()
    }

    /// Verifies a signed login cookie and returns the unexpired attempt matching `state` in constant time.
    pub fn open_attempt(&self, state: &str, cookie_value: &str, now: i64) -> Option<Attempt> {
        if !is_state(state) {
            return None;
        }
        self.open_attempts(cookie_value, now).into_iter().find(|attempt| {
            aws_lc_rs::constant_time::verify_slices_are_equal(attempt.state.as_bytes(), state.as_bytes()).is_ok()
        })
    }

    /// Signs a session for storage in the session cookie, rejecting cookies that exceed browser limits.
    pub fn seal_session(&self, session: &Session) -> Result<String, Error> {
        let wire = WireSession {
            u: session.user.clone(),
            e: session.expires,
            c: session.claims.clone(),
        };
        let json = serde_json::to_vec(&wire).map_err(|e| Error::Crypto(e.to_string()))?;
        let sealed = sign_blob(&self.signing_key, SESSION_DOMAIN_PREFIX, &json);
        if sealed.len() > MAX_COOKIE_VALUE_BYTES {
            return Err(Error::Crypto(format!(
                "signed session cookie ({} bytes) exceeds browser size limit ({MAX_COOKIE_VALUE_BYTES} bytes); reduce keep_claims",
                sealed.len()
            )));
        }
        Ok(sealed)
    }

    /// Verifies and decodes a signed session cookie against `now`.
    pub fn open_session(&self, cookie_value: &str, now: i64) -> Option<Session> {
        let json = verify_blob(&self.signing_key, SESSION_DOMAIN_PREFIX, cookie_value)?;
        let wire: WireSession = serde_json::from_slice(&json).ok()?;
        if wire.e <= now || wire.u.is_empty() {
            return None;
        }
        Some(Session {
            user: wire.u,
            expires: wire.e,
            claims: wire.c,
        })
    }

    /// Validates an ID token returned directly from the provider's token endpoint over TLS
    /// (OpenID Connect Core 1.0, 3.1.3.7).
    pub fn verify_id_token(
        &self,
        id_token: &str,
        expected_issuer: &str,
        expected_nonce: &str,
        now: i64,
    ) -> Result<Map<String, JsonValue>, Error> {
        let mut parts = id_token.split('.');
        let (Some(_), Some(payload), Some(_), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
            return Err(Error::Token("ID token does not have three segments".into()));
        };
        let bytes = URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|_| Error::Token("ID token payload is not valid base64url".into()))?;
        let claims: Map<String, JsonValue> =
            serde_json::from_slice(&bytes).map_err(|_| Error::Token("ID token payload is not a JSON object".into()))?;

        let iss = claims
            .get("iss")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| Error::Token("ID token missing iss".into()))?;
        let expected_trimmed = expected_issuer.trim_end_matches('/');
        let iss_matches = iss.trim_end_matches('/') == expected_trimmed
            || (expected_trimmed == "https://accounts.google.com" && iss == "accounts.google.com");
        if !iss_matches {
            return Err(Error::Token(format!(
                "ID token issuer '{iss}' does not match '{expected_issuer}'"
            )));
        }

        let (aud_matches, multi_aud) = match claims.get("aud") {
            Some(JsonValue::String(aud)) => (aud == &self.config.client_id, false),
            Some(JsonValue::Array(list)) => (
                list.iter().any(|v| v.as_str() == Some(self.config.client_id.as_str())),
                list.len() > 1,
            ),
            _ => (false, false),
        };
        if !aud_matches {
            return Err(Error::Token("ID token audience does not include client_id".into()));
        }
        let azp_ok = match claims.get("azp") {
            Some(v) => v.as_str() == Some(self.config.client_id.as_str()),
            None => !multi_aud,
        };
        if !azp_ok {
            return Err(Error::Token("ID token azp missing or does not match client_id".into()));
        }

        let exp = claims
            .get("exp")
            .and_then(json_timestamp_floor)
            .ok_or_else(|| Error::Token("ID token missing or invalid exp".into()))?;
        if exp <= now.saturating_sub(CLOCK_SKEW_SECONDS) {
            return Err(Error::Token("ID token is expired".into()));
        }
        if let Some(raw_nbf) = claims.get("nbf") {
            let nbf = json_timestamp_ceil(raw_nbf).ok_or_else(|| Error::Token("ID token has invalid nbf".into()))?;
            if nbf > now.saturating_add(CLOCK_SKEW_SECONDS) {
                return Err(Error::Token("ID token is not valid yet".into()));
            }
        }

        let sub = claims
            .get("sub")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::Token("ID token missing sub".into()))?;
        let _ = sub;

        let nonce = claims
            .get("nonce")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| Error::Token("ID token missing nonce".into()))?;
        if aws_lc_rs::constant_time::verify_slices_are_equal(nonce.as_bytes(), expected_nonce.as_bytes()).is_err() {
            return Err(Error::Token("ID token nonce mismatch".into()));
        }

        Ok(claims)
    }

    /// Merges UserInfo claims underneath verified ID token claims, checking `sub` equality
    /// and preventing core ID token claims from being overwritten.
    pub fn merge_userinfo(
        &self,
        claims: &mut Map<String, JsonValue>,
        userinfo: Map<String, JsonValue>,
    ) -> Result<(), Error> {
        let id_sub = claims.get("sub").and_then(JsonValue::as_str).unwrap_or("");
        let ui_sub = userinfo.get("sub").and_then(JsonValue::as_str).unwrap_or("");
        if ui_sub.is_empty() || ui_sub != id_sub {
            return Err(Error::Token("UserInfo sub does not match ID token sub".into()));
        }
        for (k, v) in userinfo {
            if !CORE_ID_CLAIMS.contains(&k.as_str()) && !claims.contains_key(&k) {
                claims.insert(k, v);
            }
        }
        Ok(())
    }

    /// Evaluates the configured CEL `allow` expression against `claims`. Fails closed on any error or non-boolean value.
    pub fn is_allowed(&self, claims: &Map<String, JsonValue>) -> Result<bool, Error> {
        let mut ctx = cel::Context::with_env(Arc::clone(&self.cel_env));
        ctx.add_variable("claims", JsonValue::Object(claims.clone()))
            .map_err(|e| Error::Policy(format!("failed to bind claims to CEL context: {e}")))?;
        match self.allow_program.execute(&ctx) {
            Ok(cel::Value::Bool(allowed)) => Ok(allowed),
            Ok(other) => Err(Error::Policy(format!(
                "allow expression returned non-boolean: {other:?}"
            ))),
            Err(e) => Err(Error::Policy(format!("allow expression error: {e}"))),
        }
    }

    /// Builds a `Session` from verified claims, validating the user identifier and keeping configured claims.
    pub fn build_session(&self, claims: &Map<String, JsonValue>, now: i64) -> Result<Session, Error> {
        let (claim_name, raw_user) = match &self.config.user_claim {
            Some(name) => (
                name.as_str(),
                claims
                    .get(name)
                    .and_then(JsonValue::as_str)
                    .ok_or_else(|| Error::Token(format!("missing user_claim '{name}'")))?,
            ),
            None => {
                let email_explicitly_unverified = claims.get("email_verified") == Some(&JsonValue::Bool(false));
                ["email", "preferred_username", "sub"]
                    .into_iter()
                    .filter(|&k| !(k == "email" && email_explicitly_unverified))
                    .find_map(|k| {
                        claims
                            .get(k)
                            .and_then(JsonValue::as_str)
                            .filter(|v| !v.trim().is_empty())
                            .map(|v| (k, v))
                    })
                    .ok_or_else(|| Error::Token("no user identifier claim present".into()))?
            }
        };
        let trimmed = raw_user.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_USER_BYTES || trimmed.chars().any(char::is_control) {
            return Err(Error::Token("invalid user identifier claim".into()));
        }
        let user = if claim_name == "email" {
            trimmed.to_ascii_lowercase()
        } else {
            trimmed.to_string()
        };

        let mut kept = Map::new();
        for name in &self.config.keep_claims {
            if let Some(val) = claims.get(name).filter(|v| !v.is_null()) {
                kept.insert(name.clone(), val.clone());
            }
        }

        Ok(Session {
            user,
            expires: now.saturating_add(self.session_ttl_seconds()),
            claims: kept,
        })
    }

    /// Checks whether a state-changing cookie-authenticated request is same-origin.
    ///
    /// When both `Sec-Fetch-Site` and `Origin` are provided, both must pass.
    pub fn check_csrf(&self, is_safe_method: bool, sec_fetch_site: Option<&str>, origin: Option<&str>) -> bool {
        if is_safe_method {
            return true;
        }
        if sec_fetch_site.is_none() && origin.is_none() {
            return false;
        }
        if let Some(site) = sec_fetch_site
            && site != "same-origin"
        {
            return false;
        }
        if let Some(orig) = origin
            && normalize_origin(orig).as_deref() != Some(self.public_origin.as_str())
        {
            return false;
        }
        true
    }
}

/// Validates that a `state` token matches the 22-character base64url shape produced by [`Attempt::begin`].
pub fn is_state(candidate: &str) -> bool {
    candidate.len() == 22
        && candidate
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Returns `path` only if it is a safe relative path on this site; otherwise returns `"/"`.
///
/// Rejects `//host`, `/\host`, control characters, spaces, and paths longer than 1024 bytes.
pub fn safe_local_path(path: &str) -> String {
    let bytes = path.as_bytes();
    let ok = bytes.first() == Some(&b'/')
        && !matches!(bytes.get(1), Some(b'/' | b'\\'))
        && !bytes.contains(&b'\\')
        && bytes.len() <= MAX_RETURN_TO_BYTES
        && bytes.iter().all(|b| (0x21..0x7f).contains(b));
    if ok { path.to_string() } else { "/".to_string() }
}

/// Constant-time check of an `Authorization` header value against `Bearer <expected>`.
///
/// Always returns `false` if `expected` is empty.
pub fn matches_bearer_header(authorization_header: &str, expected: &str) -> bool {
    if expected.is_empty() {
        return false;
    }
    let Some(provided) = authorization_header.strip_prefix("Bearer ") else {
        return false;
    };
    aws_lc_rs::constant_time::verify_slices_are_equal(provided.as_bytes(), expected.as_bytes()).is_ok()
}

pub(crate) struct ParsedUrl {
    pub scheme: &'static str,
    pub origin: String,
    /// Without its trailing `/`, so empty for the root.
    pub path: String,
}

/// Strictly validates an `https://` (or loopback `http://`, when permitted) URL without userinfo or control chars.
pub(crate) fn parse_url(
    url: &str,
    allow_loopback_http: bool,
    allow_query_or_fragment: bool,
) -> Result<ParsedUrl, &'static str> {
    if url.is_empty() || url.bytes().any(|b| !(0x21..0x7f).contains(&b)) {
        return Err("URL contains empty, whitespace, or non-ASCII bytes");
    }
    let (raw_scheme, rest) = url.split_once("://").ok_or("URL missing scheme")?;
    let scheme: &'static str = if raw_scheme.eq_ignore_ascii_case("https") {
        "https"
    } else if raw_scheme.eq_ignore_ascii_case("http") {
        "http"
    } else {
        return Err("URL scheme must be https or http");
    };

    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let tail = &rest[authority_end..];
    if !allow_query_or_fragment && (tail.contains('?') || tail.contains('#')) {
        return Err("URL must not contain a query string or fragment");
    }
    if authority.is_empty() || authority.contains('@') {
        return Err("URL authority is empty or contains userinfo");
    }

    let (host_lower, is_ipv6, port) = parse_authority(authority)?;
    let is_loopback = matches!(host_lower.as_str(), "localhost" | "127.0.0.1" | "::1");
    if scheme == "http" && !(allow_loopback_http && is_loopback) {
        return Err("plain http:// is allowed only on loopback addresses");
    }

    let default_port = if scheme == "https" { 443 } else { 80 };
    let host_display = if is_ipv6 { format!("[{host_lower}]") } else { host_lower };
    let origin = match port {
        Some(p) if p != default_port => format!("{scheme}://{host_display}:{p}"),
        _ => format!("{scheme}://{host_display}"),
    };
    let path = tail[..tail.find(['?', '#']).unwrap_or(tail.len())]
        .trim_end_matches('/')
        .to_string();
    Ok(ParsedUrl { scheme, origin, path })
}

fn parse_authority(authority: &str) -> Result<(String, bool, Option<u16>), &'static str> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6, rest)) = after_open.split_once(']') else {
            return Err("unclosed IPv6 host bracket");
        };
        if ipv6.is_empty() || !ipv6.bytes().all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.') {
            return Err("invalid IPv6 host");
        }
        let port = match rest {
            "" => None,
            _ => {
                let raw_port = rest.strip_prefix(':').ok_or("unexpected characters after IPv6 host")?;
                Some(parse_port(raw_port)?)
            }
        };
        return Ok((ipv6.to_ascii_lowercase(), true, port));
    }

    let (host, port) = match authority.split_once(':') {
        Some((h, raw_port)) => (h, Some(parse_port(raw_port)?)),
        None => (authority, None),
    };
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err("invalid host");
    }
    Ok((host.to_ascii_lowercase(), false, port))
}

fn parse_port(raw: &str) -> Result<u16, &'static str> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid port");
    }
    let port: u16 = raw.parse().map_err(|_| "port out of range")?;
    if port == 0 {
        return Err("port must be non-zero");
    }
    Ok(port)
}

/// The origin of an `Origin` header, refused when it carries a path, a query or a fragment.
fn normalize_origin(origin: &str) -> Option<String> {
    let (_, rest) = origin.split_once("://")?;
    if rest.contains(['/', '?', '#']) {
        return None;
    }
    parse_url(origin, true, false).ok().map(|p| p.origin)
}

pub(crate) fn url_encode(text: &str) -> String {
    text.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn random_b64(len: usize) -> Result<String, Error> {
    let mut bytes = vec![0u8; len];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut bytes)
        .map_err(|_| Error::Crypto("no randomness available".into()))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn sign_blob(key: &aws_lc_rs::hmac::Key, domain_prefix: &[u8], raw: &[u8]) -> String {
    let payload = URL_SAFE_NO_PAD.encode(raw);
    let mut ctx = aws_lc_rs::hmac::Context::with_key(key);
    ctx.update(domain_prefix);
    ctx.update(payload.as_bytes());
    let tag = URL_SAFE_NO_PAD.encode(ctx.sign());
    format!("{payload}.{tag}")
}

fn verify_blob(key: &aws_lc_rs::hmac::Key, domain_prefix: &[u8], signed: &str) -> Option<Vec<u8>> {
    let (payload, tag) = signed.split_once('.')?;
    let tag_bytes = URL_SAFE_NO_PAD.decode(tag).ok()?;
    let mut data = Vec::with_capacity(domain_prefix.len() + payload.len());
    data.extend_from_slice(domain_prefix);
    data.extend_from_slice(payload.as_bytes());
    aws_lc_rs::hmac::verify(key, &data, &tag_bytes).ok()?;
    URL_SAFE_NO_PAD.decode(payload).ok()
}

fn json_timestamp_floor(value: &JsonValue) -> Option<i64> {
    if let Some(i) = value.as_i64() {
        return Some(i);
    }
    if let Some(u) = value.as_u64() {
        return i64::try_from(u).ok();
    }
    let f = value.as_f64()?;
    if !f.is_finite() || f < (i64::MIN as f64) || f >= 9_223_372_036_854_775_808.0 {
        return None;
    }
    Some(f.floor() as i64)
}

fn json_timestamp_ceil(value: &JsonValue) -> Option<i64> {
    if let Some(i) = value.as_i64() {
        return Some(i);
    }
    if let Some(u) = value.as_u64() {
        return i64::try_from(u).ok();
    }
    let f = value.as_f64()?;
    if !f.is_finite() || f < (i64::MIN as f64) || f >= 9_223_372_036_854_775_808.0 {
        return None;
    }
    Some(f.ceil() as i64)
}

fn default_scopes() -> Vec<String> {
    vec!["openid".to_string(), "email".to_string()]
}

fn default_session_hours() -> u32 {
    12
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_config(allow: &str) -> Config {
        serde_json::from_value(json!({
            "issuer": "https://idp.example.com",
            "client_id": "app-client",
            "client_secret": "app-secret",
            "public_url": "https://app.example.com",
            "allow": allow,
        }))
        .unwrap()
    }

    #[test]
    fn config_rejects_unknown_fields_bad_urls_cel_syntax_weak_secret_and_redacts_debug() {
        assert!(serde_json::from_str::<Config>(r#"{"unknown": 1}"#).is_err());

        // Redacted Debug never prints secrets.
        let mut cfg = sample_config("true");
        cfg.session_secret = Some("a".repeat(32));
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("app-secret"));
        assert!(!dbg.contains(&"a".repeat(32)));
        assert!(dbg.contains("[REDACTED]"));

        // Weak session_secret rejected.
        cfg.session_secret = Some("short".into());
        assert!(cfg.validate().is_err());

        // Invalid CEL caught directly in Config::validate().
        let bad_cel = sample_config("claims.x ==");
        assert!(bad_cel.validate().is_err());

        // Reserved auth_params rejected.
        let mut reserved = sample_config("true");
        reserved.auth_params.insert("nonce".into(), "fixed".into());
        assert!(reserved.validate().is_err());

        // fetch_userinfo: true with endpoints.userinfo: None rejected.
        let mut missing_ui = sample_config("true");
        missing_ui.fetch_userinfo = true;
        missing_ui.endpoints = Some(Endpoints {
            authorization: "https://idp.example.com/auth".into(),
            token: "https://idp.example.com/token".into(),
            userinfo: None,
        });
        assert!(missing_ui.validate().is_err());

        // https:// issuer forbids http:// loopback endpoints.
        let mut downgrade = sample_config("true");
        downgrade.endpoints = Some(Endpoints {
            authorization: "https://idp.example.com/auth".into(),
            token: "http://127.0.0.1:8080/token".into(),
            userinfo: None,
        });
        assert!(downgrade.validate().is_err());
    }

    #[test]
    fn parse_url_rejects_userinfo_bypass_empty_host_and_query_on_issuer() {
        for bad in [
            "http://localhost:x@evil.example/token",
            "http://127.0.0.1:@169.254.169.254/latest",
            "http://[::1]@evil.example/token",
            "http://[::1]evil.example/token",
            "http://evil.example/token",
            "https://",
            "https://user:pass@idp.example.com",
            "https://idp.example.com\r\n",
            "ftp://idp.example.com",
        ] {
            assert!(parse_url(bad, true, true).is_err(), "should reject {bad}");
        }
        assert!(parse_url("https://idp.example.com?x=1", true, false).is_err());
        assert_eq!(
            parse_url("https://App.Example.com:443/path", true, false)
                .unwrap()
                .origin,
            "https://app.example.com"
        );
        assert_eq!(
            parse_url("http://127.0.0.1:80/path", true, false).unwrap().origin,
            "http://127.0.0.1"
        );
        assert_eq!(
            parse_url("http://[::1]:8080/path", true, false).unwrap().origin,
            "http://[::1]:8080"
        );
    }

    #[test]
    fn attempt_binds_state_and_domain_separation_blocks_session_confusion() {
        let client = Client::new(sample_config("true")).unwrap();
        let now = 1_700_000_000;
        let a1 = Attempt::begin("/first", now).unwrap();
        let a2 = Attempt::begin("/second", now).unwrap();
        let sealed = client.seal_attempts(&[a1.clone(), a2.clone()]).unwrap();

        // Login cookie cannot open as a session cookie.
        assert!(client.open_session(&sealed, now).is_none());

        // Mismatched state is refused even though it has valid 22-char shape.
        assert!(client.open_attempt("AAAAAAAAAAAAAAAAAAAAAA", &sealed, now).is_none());
        assert_eq!(client.open_attempt(&a1.state, &sealed, now), Some(a1));
        assert_eq!(client.open_attempt(&a2.state, &sealed, now), Some(a2.clone()));
        assert!(client.open_attempt(&a2.state, &sealed, now + 601).is_none());

        // Session cookie cannot open as an attempt cookie and rejects oversized cookies.
        let session = Session {
            user: "alice@example.com".into(),
            expires: now + 3600,
            claims: json!({"groups": ["devs"]}).as_object().unwrap().clone(),
        };
        let sealed_session = client.seal_session(&session).unwrap();
        assert!(client.open_attempt(&a2.state, &sealed_session, now).is_none());
        assert_eq!(client.open_session(&sealed_session, now), Some(session));
        assert!(client.open_session(&sealed_session, now + 3601).is_none());

        let huge_session = Session {
            user: "alice@example.com".into(),
            expires: now + 3600,
            claims: json!({"groups": vec!["long-group-name-0123456789"; 200]})
                .as_object()
                .unwrap()
                .clone(),
        };
        assert!(client.seal_session(&huge_session).is_err());
    }

    #[test]
    fn id_token_verification_rejects_every_malformed_or_mismatched_claim() {
        let client = Client::new(sample_config("'devs' in claims.groups")).unwrap();
        let now = 1_700_000_000;
        let jwt = |claims: JsonValue| format!("e30.{}.sig", URL_SAFE_NO_PAD.encode(claims.to_string()));

        // Not 3 segments.
        assert!(
            client
                .verify_id_token("a.b", "https://idp.example.com", "n1", now)
                .is_err()
        );
        assert!(
            client
                .verify_id_token("a.b.c.d", "https://idp.example.com", "n1", now)
                .is_err()
        );

        let base = || {
            json!({
                "iss": "https://idp.example.com",
                "sub": "u-1",
                "aud": "app-client",
                "exp": now + 300,
                "nonce": "n1",
            })
        };

        // Wrong iss, aud, missing/wrong/non-string azp, expired exp, saturated exp, future/non-numeric nbf, empty sub, wrong nonce.
        let bad_cases = [
            json!({ "iss": "https://other.example", "sub": "u-1", "aud": "app-client", "exp": now + 300, "nonce": "n1" }),
            json!({ "iss": "https://idp.example.com", "sub": "u-1", "aud": "other", "exp": now + 300, "nonce": "n1" }),
            json!({ "iss": "https://idp.example.com", "sub": "u-1", "aud": ["app-client", "other"], "exp": now + 300, "nonce": "n1" }),
            json!({ "iss": "https://idp.example.com", "sub": "u-1", "aud": "app-client", "azp": ["other"], "exp": now + 300, "nonce": "n1" }),
            json!({ "iss": "https://idp.example.com", "sub": "u-1", "aud": "app-client", "exp": now - 60, "nonce": "n1" }),
            json!({ "iss": "https://idp.example.com", "sub": "u-1", "aud": "app-client", "exp": 1e20, "nonce": "n1" }),
            json!({ "iss": "https://idp.example.com", "sub": "u-1", "aud": "app-client", "exp": now + 300, "nbf": now + 61, "nonce": "n1" }),
            json!({ "iss": "https://idp.example.com", "sub": "u-1", "aud": "app-client", "exp": now + 300, "nbf": "9999999999", "nonce": "n1" }),
            json!({ "iss": "https://idp.example.com", "sub": "", "aud": "app-client", "exp": now + 300, "nonce": "n1" }),
            json!({ "iss": "https://idp.example.com", "sub": "u-1", "aud": "app-client", "exp": now + 300, "nonce": "wrong" }),
        ];
        for bad in bad_cases {
            assert!(
                client
                    .verify_id_token(&jwt(bad.clone()), "https://idp.example.com", "n1", now)
                    .is_err(),
                "expected rejection for {bad}"
            );
        }

        // Valid token + UserInfo merge + CEL fail-closed.
        let mut claims = client
            .verify_id_token(&jwt(base()), "https://idp.example.com", "n1", now)
            .unwrap();
        // Missing groups fails closed (Err).
        assert!(client.is_allowed(&claims).is_err());

        let bad_ui = json!({ "sub": "u-2", "groups": ["devs"] }).as_object().unwrap().clone();
        assert!(client.merge_userinfo(&mut claims, bad_ui).is_err());

        let good_ui = json!({ "sub": "u-1", "iss": "https://evil.example", "groups": ["devs"] })
            .as_object()
            .unwrap()
            .clone();
        client.merge_userinfo(&mut claims, good_ui).unwrap();
        assert_eq!(claims["iss"], "https://idp.example.com");
        assert!(client.is_allowed(&claims).unwrap());
    }

    #[test]
    fn build_session_skips_empty_or_unverified_email_and_bearer_rejects_empty() {
        let client = Client::new(sample_config("true")).unwrap();
        let now = 1_700_000_000;

        let empty_email = json!({ "sub": "u-1", "email": "", "preferred_username": "ada" });
        assert_eq!(
            client
                .build_session(empty_email.as_object().unwrap(), now)
                .unwrap()
                .user,
            "ada"
        );

        let unverified = json!({
            "sub": "u-1",
            "email": "spoofed@example.com",
            "email_verified": false,
            "preferred_username": "realuser"
        });
        assert_eq!(
            client.build_session(unverified.as_object().unwrap(), now).unwrap().user,
            "realuser"
        );

        let verified = json!({ "sub": "u-1", "email": "Ada@Example.com", "email_verified": true });
        assert_eq!(
            client.build_session(verified.as_object().unwrap(), now).unwrap().user,
            "ada@example.com"
        );

        assert!(!matches_bearer_header("Bearer ", ""));
        assert!(matches_bearer_header("Bearer secret", "secret"));
        assert!(!matches_bearer_header("Bearer wrong", "secret"));
    }

    #[test]
    fn check_csrf_requires_agreement_and_normalizes_origins() {
        let mut cfg = sample_config("true");
        cfg.public_url = "https://App.Example.com:443".into();
        let client = Client::new(cfg).unwrap();

        assert!(client.check_csrf(true, None, None));
        assert!(!client.check_csrf(false, None, None));
        assert!(client.check_csrf(false, Some("same-origin"), None));
        assert!(client.check_csrf(false, None, Some("https://app.example.com")));
        assert!(client.check_csrf(false, None, Some("https://APP.EXAMPLE.COM:443")));
        assert!(!client.check_csrf(false, None, Some("https://app.example.com/")));
        assert!(!client.check_csrf(false, None, Some("https://app.example.com/path")));
        assert!(!client.check_csrf(false, Some("same-origin"), Some("https://evil.example")));
        assert!(!client.check_csrf(false, Some("cross-site"), Some("https://app.example.com")));
    }

    #[test]
    fn safe_local_path_blocks_open_redirects_and_control_chars() {
        assert_eq!(safe_local_path("/inbox?q=1"), "/inbox?q=1");
        assert_eq!(safe_local_path("//evil.example"), "/");
        assert_eq!(safe_local_path("/\\evil.example"), "/");
        assert_eq!(safe_local_path("/\t/evil.example"), "/");
        assert_eq!(safe_local_path("https://evil.example/"), "/");
        assert_eq!(safe_local_path(&format!("/{}", "a".repeat(2000))), "/");
    }
}
