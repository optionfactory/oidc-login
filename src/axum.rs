use crate::http::{DiscoveredProvider, exchange_code, fetch_discovery, fetch_userinfo};
use crate::{Attempt, Client, Config, Error, Session, is_state, matches_bearer_header};
use axum::Router;
use axum::body::Body;
use axum::extract::{FromRequestParts, OptionalFromRequestParts, Query, Request};
use axum::http::request::Parts;
use axum::http::{Extensions, HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::get;
use serde::Deserialize;
use std::convert::Infallible;
use std::sync::Arc;
use tokio::sync::OnceCell;

const MAX_LOG_ERROR_BYTES: usize = 128;

/// Stylesheet of the built-in pages, allowed by [`PAGE_CSS_HASH`] in their Content-Security-Policy rather than by
/// `'unsafe-inline'`.
const PAGE_CSS: &str = ":root{color-scheme:light dark;--bg:#f3f4f6;--card:#fff;--text:#1d2024;--muted:#60666f;\
--border:#dde0e4;--accent:#2d6bdb;--accent-text:#fff}\
@media (prefers-color-scheme:dark){:root{--bg:#14171b;--card:#1d2127;--text:#e5e7ea;--muted:#99a0aa;\
--border:#2d333b;--accent:#5d90ef;--accent-text:#0c1016}}\
*{box-sizing:border-box}\
body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:var(--bg);color:var(--text);\
font:15px/1.5 system-ui,-apple-system,\"Segoe UI\",Roboto,sans-serif}\
main{width:100%;max-width:380px;padding:28px;border:1px solid var(--border);border-radius:12px;background:var(--card)}\
header{display:flex;align-items:center;gap:10px;color:var(--muted);font-size:13px;font-weight:600}\
header img{width:24px;height:24px}\
p{margin:16px 0 24px;font-size:17px;overflow-wrap:anywhere}\
a{display:inline-block;padding:8px 18px;border-radius:8px;background:var(--accent);color:var(--accent-text);\
font-weight:600;text-decoration:none}\
a:hover{filter:brightness(1.08)}\
a:focus-visible{outline:2px solid var(--accent);outline-offset:2px}";

/// `'sha256-…'` source of [`PAGE_CSS`]; a test keeps the two in step.
const PAGE_CSS_HASH: &str = "'sha256-uaI4MFOr+FFy8Qjoe0F7BR5EI8MbpUtqfcVn0RstLbs='";

/// Error returned by a custom [`OidcAuth::authorize`] hook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    /// Access refused (`403 Forbidden`); the message is shown on browser error pages.
    Forbidden(String),
    /// Internal failure (for example an unreadable admins file); logged and returned as `500`.
    Internal(String),
}

/// Security audit events emitted by [`OidcAuth`].
#[derive(Debug, Clone, Copy)]
pub enum AuditEvent<'a> {
    SignedIn { user: &'a str },
    Refused { user: Option<&'a str>, reason: &'a str },
    Error { reason: &'a str },
}

type BypassFn = dyn Fn(&Request<Body>) -> bool + Send + Sync;
type AuthorizeFn = dyn Fn(&Session, &mut Extensions) -> Result<(), AuthError> + Send + Sync;
type RenderMessageFn = dyn Fn(StatusCode, &str) -> Response + Send + Sync;
type AuditFn = dyn Fn(AuditEvent<'_>, &Extensions) + Send + Sync;

struct Enabled {
    client: Client,
    provider: OnceCell<DiscoveredProvider>,
    cookie_prefix: String,
    api_prefixes: Vec<String>,
    title: String,
    favicon: Option<String>,
    bypass: Option<Box<BypassFn>>,
    authorize: Option<Arc<AuthorizeFn>>,
    render_message: Option<Box<RenderMessageFn>>,
    on_event: Option<Box<AuditFn>>,
}

/// Axum OpenID Connect authentication handle.
///
/// Construct from `Option<Config>`: when `None`, [`OidcAuth::routes`] is empty and
/// [`OidcAuth::protect`] leaves the router open with no middleware overhead.
#[derive(Clone)]
pub struct OidcAuth {
    inner: Option<Arc<Enabled>>,
}

impl OidcAuth {
    pub fn new(config: Option<Config>) -> Result<Self, Error> {
        let Some(config) = config else {
            return Ok(Self { inner: None });
        };
        let provider = OnceCell::new();
        if let Some(endpoints) = config.endpoints.clone() {
            let _ = provider.set(DiscoveredProvider {
                issuer: config.issuer.clone(),
                endpoints,
            });
        }
        let client = Client::new(config)?;
        Ok(Self {
            inner: Some(Arc::new(Enabled {
                client,
                provider,
                cookie_prefix: "oidc".to_string(),
                api_prefixes: Vec::new(),
                title: "Sign in".to_string(),
                favicon: None,
                bypass: None,
                authorize: None,
                render_message: None,
                on_event: None,
            })),
        })
    }

    pub fn is_enabled(&self) -> bool {
        self.inner.is_some()
    }

    /// Returns the underlying [`Client`] when login is enabled (useful for minting cookies in tests).
    pub fn client(&self) -> Option<&Client> {
        self.inner.as_deref().map(|e| &e.client)
    }

    /// Returns the resolved session cookie name when login is enabled (for example `__Host-app_session`).
    pub fn session_cookie_name(&self) -> Option<String> {
        self.inner.as_deref().map(Enabled::session_cookie_name)
    }

    fn mutate(mut self, f: impl FnOnce(&mut Enabled)) -> Self {
        if let Some(inner) = self.inner.as_mut() {
            let enabled = Arc::get_mut(inner).expect("OidcAuth builder methods must be called before cloning");
            f(enabled);
        }
        self
    }

    /// Sets the cookie prefix (default `"oidc"`). Produces `__Host-<prefix>_session` and
    /// `__Host-<prefix>_login` over HTTPS (without `__Host-` on loopback HTTP).
    pub fn cookie_prefix(self, prefix: impl Into<String>) -> Self {
        let prefix: String = prefix
            .into()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .collect();
        self.mutate(|e| {
            if !prefix.is_empty() {
                e.cookie_prefix = prefix;
            }
        })
    }

    /// Requests under `prefix` (matched on path-segment boundaries) receive `401 Unauthorized`
    /// instead of redirecting to login. Can be called multiple times.
    pub fn api_prefix(self, prefix: impl Into<String>) -> Self {
        let raw = prefix.into();
        let normalized = if raw == "/" {
            "/".to_string()
        } else {
            raw.trim_end_matches('/').to_string()
        };
        self.mutate(|e| {
            if !normalized.is_empty() {
                e.api_prefixes.push(normalized);
            }
        })
    }

    /// Page `<title>` used by the built-in error and sign-out pages.
    pub fn title(self, title: impl Into<String>) -> Self {
        let title = title.into();
        self.mutate(|e| e.title = title)
    }

    /// Optional `<link rel="icon">` href for the built-in error and sign-out pages; a path starting with `/` is a
    /// path of the application, prefixed with the path of `public_url`.
    pub fn favicon(self, href: impl Into<String>) -> Self {
        let href = href.into();
        self.mutate(|e| e.favicon = Some(href))
    }

    /// Predicate that lets matching requests bypass OIDC session cookies and CSRF checks
    /// (for example static `Authorization: Bearer <token>` on `/api/*`).
    pub fn bypass<F>(self, f: F) -> Self
    where
        F: Fn(&Request<Body>) -> bool + Send + Sync + 'static,
    {
        self.mutate(|e| e.bypass = Some(Box::new(f)))
    }

    /// Per-request and post-login authorization hook.
    ///
    /// May insert computed role/viewer data into `extensions` for downstream handlers.
    /// Returning `Err(AuthError::Forbidden(msg))` refuses login with `403` and immediately clears and
    /// refuses revoked sessions; `Err(AuthError::Internal(msg))` logs and returns `500`.
    pub fn authorize<F>(self, f: F) -> Self
    where
        F: Fn(&Session, &mut Extensions) -> Result<(), AuthError> + Send + Sync + 'static,
    {
        self.mutate(|e| e.authorize = Some(Arc::new(f)))
    }

    /// Custom HTML renderer for login error and sign-out pages.
    pub fn render_message<F>(self, f: F) -> Self
    where
        F: Fn(StatusCode, &str) -> Response + Send + Sync + 'static,
    {
        self.mutate(|e| e.render_message = Some(Box::new(f)))
    }

    /// Custom audit event callback (replaces the default `eprintln!("[Login] ...")` output).
    pub fn on_event<F>(self, f: F) -> Self
    where
        F: Fn(AuditEvent<'_>, &Extensions) + Send + Sync + 'static,
    {
        self.mutate(|e| e.on_event = Some(Box::new(f)))
    }

    /// Returns a router containing `/login`, `/oidc/callback`, and `/logout`, or an empty router when disabled.
    pub fn routes<S: Clone + Send + Sync + 'static>(&self) -> Router<S> {
        let Some(inner) = self.inner.clone() else {
            return Router::new();
        };
        let login_state = Arc::clone(&inner);
        let callback_state = Arc::clone(&inner);
        let logout_state = inner;
        Router::new()
            .route(
                "/login",
                get(move |req: Request| {
                    let state = Arc::clone(&login_state);
                    async move { state.start_login(req.headers(), req.extensions(), "/").await }
                }),
            )
            .route(
                "/oidc/callback",
                get(move |query: Query<CallbackQuery>, req: Request| {
                    let state = Arc::clone(&callback_state);
                    async move { state.callback(req.headers(), req.extensions(), query).await }
                }),
            )
            .route(
                "/logout",
                get({
                    let state = Arc::clone(&logout_state);
                    move || {
                        let state = Arc::clone(&state);
                        async move { state.sign_out() }
                    }
                })
                .post(move || {
                    let state = Arc::clone(&logout_state);
                    async move { state.sign_out() }
                }),
            )
    }

    /// Wraps `router` with session verification and same-origin CSRF enforcement on cookie-authenticated mutations.
    pub fn protect<S: Clone + Send + Sync + 'static>(&self, router: Router<S>) -> Router<S> {
        let Some(inner) = self.inner.clone() else {
            return router;
        };
        router.layer(middleware::from_fn(move |request: Request, next: Next| {
            let state = Arc::clone(&inner);
            async move { state.require_session(request, next).await }
        }))
    }
}

/// Constant-time check of `Authorization: Bearer <expected>` on Axum `HeaderMap`.
pub fn matches_bearer_token(headers: &HeaderMap, expected: &str) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|raw| matches_bearer_header(raw, expected))
}

/// Extracts the verified [`Session`], returning `401 Unauthorized` when absent
/// (including when login is disabled or a request matched [`OidcAuth::bypass`]).
/// Use `Option<Session>` on routes that must also work when login is disabled or bypassed.
impl<S: Send + Sync> FromRequestParts<S> for Session {
    type Rejection = (StatusCode, &'static str);

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<Session>()
            .cloned()
            .ok_or((StatusCode::UNAUTHORIZED, "Not signed in"))
    }
}

impl<S: Send + Sync> OptionalFromRequestParts<S> for Session {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Option<Self>, Self::Rejection> {
        Ok(parts.extensions.get::<Session>().cloned())
    }
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

impl Enabled {
    fn session_cookie_name(&self) -> String {
        if self.client.secure_cookies() {
            format!("__Host-{}_session", self.cookie_prefix)
        } else {
            format!("{}_session", self.cookie_prefix)
        }
    }

    fn login_cookie_name(&self) -> String {
        if self.client.secure_cookies() {
            format!("__Host-{}_login", self.cookie_prefix)
        } else {
            format!("{}_login", self.cookie_prefix)
        }
    }

    fn secure_attr(&self) -> &'static str {
        if self.client.secure_cookies() { "; Secure" } else { "" }
    }

    fn clear_session_cookie(&self) -> String {
        format!(
            "{}=; Path=/; Max-Age=0; HttpOnly{}; SameSite=Lax",
            self.session_cookie_name(),
            self.secure_attr(),
        )
    }

    fn clear_login_cookie(&self) -> String {
        format!(
            "{}=; Path=/; Max-Age=0; HttpOnly{}; SameSite=Lax",
            self.login_cookie_name(),
            self.secure_attr(),
        )
    }

    fn set_login_cookie(&self, value: &str) -> String {
        format!(
            "{}={value}; Path=/; Max-Age=600; HttpOnly{}; SameSite=Lax",
            self.login_cookie_name(),
            self.secure_attr(),
        )
    }

    fn is_api_path(&self, path: &str) -> bool {
        self.api_prefixes.iter().any(|prefix| {
            prefix == "/" || path == prefix || path.strip_prefix(prefix).is_some_and(|rest| rest.starts_with('/'))
        })
    }

    fn emit(&self, event: AuditEvent<'_>, extensions: &Extensions) {
        if let Some(cb) = &self.on_event {
            cb(event, extensions);
            return;
        }
        match event {
            AuditEvent::SignedIn { user } => eprintln!("[Login] {user} signed in."),
            AuditEvent::Refused {
                user: Some(user),
                reason,
            } => eprintln!("[Login] {user} refused: {reason}"),
            AuditEvent::Refused { user: None, reason } => eprintln!("[Login] Refused: {reason}"),
            AuditEvent::Error { reason } => eprintln!("[Login] Error: {reason}"),
        }
    }

    async fn provider(&self) -> Result<&DiscoveredProvider, Error> {
        self.provider
            .get_or_try_init(|| async {
                let issuer = self.client.config().issuer.clone();
                tokio::task::spawn_blocking(move || fetch_discovery(&issuer))
                    .await
                    .map_err(|e| Error::Discovery(format!("discovery task panicked: {e}")))?
            })
            .await
    }

    async fn require_session(&self, mut request: Request, next: Next) -> Response {
        if let Some(bypass) = &self.bypass
            && bypass(&request)
        {
            return next.run(request).await;
        }

        let is_api = self.is_api_path(request.uri().path());
        let now = unix_now();
        let session_cookie = self.session_cookie_name();

        if let Some(session) =
            cookie(request.headers(), &session_cookie).and_then(|val| self.client.open_session(val, now))
        {
            if let Some(check) = &self.authorize {
                let check = Arc::clone(check);
                let session_copy = session.clone();
                let outcome = tokio::task::spawn_blocking(move || {
                    let mut extra = Extensions::new();
                    check(&session_copy, &mut extra).map(|()| extra)
                })
                .await;
                match outcome {
                    Ok(Ok(extra)) => {
                        request.extensions_mut().extend(extra);
                    }
                    Ok(Err(AuthError::Forbidden(reason))) => {
                        self.emit(
                            AuditEvent::Refused {
                                user: Some(&session.user),
                                reason: &reason,
                            },
                            request.extensions(),
                        );
                        let resp = if is_api {
                            (StatusCode::FORBIDDEN, "Forbidden").into_response()
                        } else {
                            self.render(StatusCode::FORBIDDEN, &reason)
                        };
                        return with_auth_headers_and_cookies(
                            resp,
                            &[self.clear_session_cookie()],
                            self.favicon.is_some(),
                        );
                    }
                    Ok(Err(AuthError::Internal(reason))) => {
                        self.emit(AuditEvent::Error { reason: &reason }, request.extensions());
                        return with_auth_headers_and_cookies(
                            self.render(StatusCode::INTERNAL_SERVER_ERROR, "Internal authorization error."),
                            &[],
                            self.favicon.is_some(),
                        );
                    }
                    Err(e) => {
                        let reason = format!("authorization task panicked: {e}");
                        self.emit(AuditEvent::Error { reason: &reason }, request.extensions());
                        return with_auth_headers_and_cookies(
                            self.render(StatusCode::INTERNAL_SERVER_ERROR, "Internal authorization error."),
                            &[],
                            self.favicon.is_some(),
                        );
                    }
                }
            }

            if !check_request_csrf(&self.client, request.method(), request.headers()) {
                return (StatusCode::FORBIDDEN, "Cross-origin state-changing request rejected").into_response();
            }
            request.extensions_mut().insert(session);
            return next.run(request).await;
        }

        if is_api || !matches!(*request.method(), Method::GET | Method::HEAD) {
            return (StatusCode::UNAUTHORIZED, "Not signed in").into_response();
        }
        let return_to = request.uri().path_and_query().map_or("/", |pq| pq.as_str());
        self.start_login(request.headers(), request.extensions(), return_to)
            .await
    }

    async fn start_login(&self, headers: &HeaderMap, extensions: &Extensions, return_to: &str) -> Response {
        let provider = match self.provider().await {
            Ok(p) => p,
            Err(e) => {
                let reason = format!("OIDC discovery failed: {e}");
                self.emit(AuditEvent::Error { reason: &reason }, extensions);
                return self.render(
                    StatusCode::BAD_GATEWAY,
                    "The identity provider could not be reached: try again.",
                );
            }
        };

        let now = unix_now();
        let Ok(attempt) = Attempt::begin(return_to, now) else {
            return self.render(StatusCode::INTERNAL_SERVER_ERROR, "No randomness for the login.");
        };

        let login_name = self.login_cookie_name();
        let mut pending = cookie(headers, &login_name)
            .map(|raw| self.client.open_attempts(raw, now))
            .unwrap_or_default();
        pending.push(attempt.clone());

        let Ok(sealed) = self.client.seal_attempts(&pending) else {
            return self.render(StatusCode::INTERNAL_SERVER_ERROR, "Failed to prepare login cookie.");
        };

        let auth_url = self
            .client
            .authorization_url(&provider.endpoints.authorization, &attempt);
        with_auth_headers_and_cookies(
            Redirect::to(&auth_url).into_response(),
            &[self.set_login_cookie(&sealed)],
            self.favicon.is_some(),
        )
    }

    async fn callback(
        &self,
        headers: &HeaderMap,
        extensions: &Extensions,
        Query(query): Query<CallbackQuery>,
    ) -> Response {
        let now = unix_now();
        let login_name = self.login_cookie_name();
        let mut pending = cookie(headers, &login_name)
            .map(|raw| self.client.open_attempts(raw, now))
            .unwrap_or_default();

        if let Some(error) = query.error {
            let safe = sanitize_log_value(&error, MAX_LOG_ERROR_BYTES);
            let reason = format!("provider returned error: {safe}");
            self.emit(
                AuditEvent::Refused {
                    user: None,
                    reason: &reason,
                },
                extensions,
            );
            let cookies = self.consume_state_cookie(&mut pending, query.state.as_deref());
            return with_auth_headers_and_cookies(
                self.render(
                    StatusCode::BAD_REQUEST,
                    "The login was refused by the identity provider.",
                ),
                &cookies,
                self.favicon.is_some(),
            );
        }

        let Some(state) = query.state.as_deref().filter(|s| is_state(s)) else {
            return self.render(
                StatusCode::BAD_REQUEST,
                "The login was refused or did not start here: sign in again.",
            );
        };

        let pos = pending.iter().position(|a| {
            aws_lc_rs::constant_time::verify_slices_are_equal(a.state.as_bytes(), state.as_bytes()).is_ok()
        });
        let Some(idx) = pos else {
            return self.render(StatusCode::BAD_REQUEST, "The login took too long: sign in again.");
        };
        let attempt = pending.remove(idx);
        let updated_login_cookie = if pending.is_empty() {
            self.clear_login_cookie()
        } else {
            match self.client.seal_attempts(&pending) {
                Ok(sealed) => self.set_login_cookie(&sealed),
                Err(_) => self.clear_login_cookie(),
            }
        };

        let Some(code) = query.code else {
            return with_auth_headers_and_cookies(
                self.render(
                    StatusCode::BAD_REQUEST,
                    "The login was refused or did not start here: sign in again.",
                ),
                &[updated_login_cookie],
                self.favicon.is_some(),
            );
        };

        let provider = match self.provider().await {
            Ok(p) => p.clone(),
            Err(e) => {
                let reason = format!("OIDC discovery failed: {e}");
                self.emit(AuditEvent::Error { reason: &reason }, extensions);
                return with_auth_headers_and_cookies(
                    self.render(
                        StatusCode::BAD_GATEWAY,
                        "The identity provider could not be reached: sign in again.",
                    ),
                    &[updated_login_cookie],
                    self.favicon.is_some(),
                );
            }
        };

        let config = self.client.config().clone();
        let verifier = attempt.verifier.clone();
        let token_endpoint = provider.endpoints.token.clone();
        let userinfo_endpoint = provider.endpoints.userinfo.clone();
        let fetch_ui = config.fetch_userinfo;

        let exchanged = tokio::task::spawn_blocking(move || {
            let tokens = exchange_code(&config, &token_endpoint, &code, &verifier)?;
            let userinfo = if fetch_ui {
                let ui_url = userinfo_endpoint.as_deref().ok_or_else(|| {
                    Error::Exchange("fetch_userinfo is enabled but provider has no userinfo_endpoint".into())
                })?;
                let access = tokens.access_token.as_deref().ok_or_else(|| {
                    Error::Exchange("fetch_userinfo is enabled but token response has no access_token".into())
                })?;
                Some(fetch_userinfo(&config.issuer, ui_url, access)?)
            } else {
                None
            };
            Ok::<_, Error>((tokens.id_token, userinfo))
        })
        .await;

        let (id_token, userinfo) = match exchanged {
            Ok(Ok(pair)) => pair,
            Ok(Err(e)) => {
                let reason = format!("exchange failed: {e}");
                self.emit(AuditEvent::Error { reason: &reason }, extensions);
                return with_auth_headers_and_cookies(
                    self.render(
                        StatusCode::BAD_GATEWAY,
                        "The identity provider did not confirm the login: sign in again.",
                    ),
                    &[updated_login_cookie],
                    self.favicon.is_some(),
                );
            }
            Err(e) => {
                let reason = format!("exchange task panicked: {e}");
                self.emit(AuditEvent::Error { reason: &reason }, extensions);
                return with_auth_headers_and_cookies(
                    self.render(StatusCode::INTERNAL_SERVER_ERROR, "Login failed."),
                    &[updated_login_cookie],
                    self.favicon.is_some(),
                );
            }
        };

        let now = unix_now();
        let mut claims = match self
            .client
            .verify_id_token(&id_token, &provider.issuer, &attempt.nonce, now)
        {
            Ok(claims) => claims,
            Err(e) => {
                let reason = format!("ID token rejected: {e}");
                self.emit(
                    AuditEvent::Refused {
                        user: None,
                        reason: &reason,
                    },
                    extensions,
                );
                return with_auth_headers_and_cookies(
                    self.render(
                        StatusCode::BAD_GATEWAY,
                        "The identity provider did not confirm the login: sign in again.",
                    ),
                    &[updated_login_cookie],
                    self.favicon.is_some(),
                );
            }
        };
        if let Some(ui) = userinfo
            && let Err(e) = self.client.merge_userinfo(&mut claims, ui)
        {
            let reason = format!("UserInfo rejected: {e}");
            self.emit(
                AuditEvent::Refused {
                    user: None,
                    reason: &reason,
                },
                extensions,
            );
            return with_auth_headers_and_cookies(
                self.render(
                    StatusCode::BAD_GATEWAY,
                    "The identity provider did not confirm the login: sign in again.",
                ),
                &[updated_login_cookie],
                self.favicon.is_some(),
            );
        }

        let session = match self.client.build_session(&claims, now) {
            Ok(session) => session,
            Err(e) => {
                let reason = format!("session identity rejected: {e}");
                self.emit(
                    AuditEvent::Refused {
                        user: None,
                        reason: &reason,
                    },
                    extensions,
                );
                return with_auth_headers_and_cookies(
                    self.render(StatusCode::FORBIDDEN, "Your account is not allowed to sign in."),
                    &[updated_login_cookie, self.clear_session_cookie()],
                    self.favicon.is_some(),
                );
            }
        };

        match self.client.is_allowed(&claims) {
            Ok(true) => {}
            Ok(false) => {
                self.emit(
                    AuditEvent::Refused {
                        user: Some(&session.user),
                        reason: "denied by allow expression",
                    },
                    extensions,
                );
                return with_auth_headers_and_cookies(
                    self.render(StatusCode::FORBIDDEN, "Your account is not allowed to sign in."),
                    &[updated_login_cookie, self.clear_session_cookie()],
                    self.favicon.is_some(),
                );
            }
            Err(e) => {
                let reason = e.to_string();
                self.emit(
                    AuditEvent::Refused {
                        user: Some(&session.user),
                        reason: &reason,
                    },
                    extensions,
                );
                return with_auth_headers_and_cookies(
                    self.render(StatusCode::FORBIDDEN, "Your account is not allowed to sign in."),
                    &[updated_login_cookie, self.clear_session_cookie()],
                    self.favicon.is_some(),
                );
            }
        }

        if let Some(check) = &self.authorize {
            let check = Arc::clone(check);
            let session_copy = session.clone();
            match tokio::task::spawn_blocking(move || {
                let mut ignored = Extensions::new();
                check(&session_copy, &mut ignored)
            })
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(AuthError::Forbidden(reason))) => {
                    self.emit(
                        AuditEvent::Refused {
                            user: Some(&session.user),
                            reason: &reason,
                        },
                        extensions,
                    );
                    return with_auth_headers_and_cookies(
                        self.render(StatusCode::FORBIDDEN, &reason),
                        &[updated_login_cookie, self.clear_session_cookie()],
                        self.favicon.is_some(),
                    );
                }
                Ok(Err(AuthError::Internal(reason))) => {
                    self.emit(AuditEvent::Error { reason: &reason }, extensions);
                    return with_auth_headers_and_cookies(
                        self.render(StatusCode::INTERNAL_SERVER_ERROR, "Login failed."),
                        &[updated_login_cookie],
                        self.favicon.is_some(),
                    );
                }
                Err(e) => {
                    let reason = format!("authorization check panicked: {e}");
                    self.emit(AuditEvent::Error { reason: &reason }, extensions);
                    return with_auth_headers_and_cookies(
                        self.render(StatusCode::INTERNAL_SERVER_ERROR, "Login failed."),
                        &[updated_login_cookie],
                        self.favicon.is_some(),
                    );
                }
            }
        }

        let sealed_session = match self.client.seal_session(&session) {
            Ok(sealed) => sealed,
            Err(e) => {
                let reason = e.to_string();
                self.emit(AuditEvent::Error { reason: &reason }, extensions);
                return with_auth_headers_and_cookies(
                    self.render(StatusCode::INTERNAL_SERVER_ERROR, "Failed to create session."),
                    &[updated_login_cookie],
                    self.favicon.is_some(),
                );
            }
        };

        self.emit(AuditEvent::SignedIn { user: &session.user }, extensions);
        let session_cookie = format!(
            "{}={sealed_session}; Path=/; Max-Age={}; HttpOnly{}; SameSite=Lax",
            self.session_cookie_name(),
            self.client.session_ttl_seconds(),
            self.secure_attr(),
        );
        with_auth_headers_and_cookies(
            Redirect::to(&format!("{}{}", self.client.base_path(), attempt.return_to)).into_response(),
            &[session_cookie, updated_login_cookie],
            self.favicon.is_some(),
        )
    }

    fn consume_state_cookie(&self, pending: &mut Vec<Attempt>, state: Option<&str>) -> Vec<String> {
        let Some(state) = state.filter(|s| is_state(s)) else {
            return Vec::new();
        };
        let Some(pos) = pending.iter().position(|a| {
            aws_lc_rs::constant_time::verify_slices_are_equal(a.state.as_bytes(), state.as_bytes()).is_ok()
        }) else {
            return Vec::new();
        };
        pending.remove(pos);
        if pending.is_empty() {
            vec![self.clear_login_cookie()]
        } else {
            match self.client.seal_attempts(pending) {
                Ok(sealed) => vec![self.set_login_cookie(&sealed)],
                Err(_) => vec![self.clear_login_cookie()],
            }
        }
    }

    fn sign_out(&self) -> Response {
        with_auth_headers_and_cookies(
            self.render(StatusCode::OK, "Signed out."),
            &[self.clear_session_cookie()],
            self.favicon.is_some(),
        )
    }

    fn render(&self, status: StatusCode, text: &str) -> Response {
        let resp = if let Some(custom) = &self.render_message {
            custom(status, text)
        } else {
            let base = self.client.base_path();
            let (icon, logo) = self
                .favicon
                .as_deref()
                .map(|href| {
                    let href = if href.starts_with('/') && !href.starts_with("//") {
                        escape_html(&format!("{base}{href}"))
                    } else {
                        escape_html(href)
                    };
                    (
                        format!(r#"<link rel="icon" href="{href}">"#),
                        format!(r#"<img src="{href}" alt="">"#),
                    )
                })
                .unwrap_or_default();
            let title = escape_html(&self.title);
            (
                status,
                Html(format!(
                    "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
                     <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
                     <meta name=\"color-scheme\" content=\"light dark\"><title>{title}</title>{icon}\
                     <style>{PAGE_CSS}</style></head><body><main><header>{logo}<span>{title}</span></header>\
                     <p>{}</p><a href=\"{}/login\">Sign in</a></main></body></html>",
                    escape_html(text),
                    escape_html(base),
                )),
            )
                .into_response()
        };
        with_auth_headers_and_cookies(resp, &[], self.favicon.is_some())
    }
}

fn check_request_csrf(client: &Client, method: &Method, headers: &HeaderMap) -> bool {
    if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return true;
    }
    let Ok(sec_fetch_site) = single_header_str(headers, "sec-fetch-site") else {
        return false;
    };
    let Ok(origin) = single_header_str(headers, header::ORIGIN.as_str()) else {
        return false;
    };
    client.check_csrf(false, sec_fetch_site, origin)
}

fn single_header_str<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>, ()> {
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(());
    }
    first.to_str().map(Some).map_err(|_| ())
}

fn with_auth_headers_and_cookies(mut resp: Response, cookies: &[String], has_favicon: bool) -> Response {
    let headers = resp.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    let is_html = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("text/html"));
    if is_html && !headers.contains_key(header::CONTENT_SECURITY_POLICY) {
        let img_src = if has_favicon { " img-src 'self';" } else { "" };
        let csp = format!(
            "default-src 'none';{img_src} style-src {PAGE_CSS_HASH}; frame-ancestors 'none'; base-uri 'none'; \
             form-action 'none'"
        );
        if let Ok(value) = HeaderValue::from_str(&csp) {
            headers.insert(header::CONTENT_SECURITY_POLICY, value);
        }
    }
    for c in cookies {
        if let Ok(val) = c.parse() {
            headers.append(header::SET_COOKIE, val);
        }
    }
    resp
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// Parses a named cookie from raw bytes so unrelated non-ASCII cookies do not break extraction.
fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let prefix = name.as_bytes();
    headers
        .get_all(header::COOKIE)
        .iter()
        .flat_map(|v| v.as_bytes().split(|&b| b == b';'))
        .find_map(|pair| {
            let trimmed = trim_ascii_ws(pair);
            let rest = trimmed.strip_prefix(prefix)?.strip_prefix(b"=")?;
            std::str::from_utf8(rest).ok()
        })
}

fn trim_ascii_ws(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if first == b' ' || first == b'\t' {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = bytes.split_last() {
        if last == b' ' || last == b'\t' {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn sanitize_log_value(input: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    for ch in input.chars() {
        let cleaned = if ch.is_control() { ' ' } else { ch };
        if out.len() + cleaned.len_utf8() > max_bytes {
            break;
        }
        out.push(cleaned);
    }
    out
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::{delete, post};
    use axum::{Extension, Json};
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde_json::json;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU8, Ordering};

    #[derive(Clone, Debug)]
    struct Viewer {
        admin: bool,
    }

    async fn spawn_mock_idp(
        groups: Vec<&'static str>,
        include_access_token: bool,
    ) -> (String, Arc<tokio::sync::Mutex<Vec<String>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let nonces = Arc::new(tokio::sync::Mutex::new(Vec::new()));

        let iss_disc = base.clone();
        let iss_tok = base.clone();
        let nonces_tok = Arc::clone(&nonces);
        let router = Router::new()
            .route(
                "/.well-known/openid-configuration",
                get(move || {
                    let iss = iss_disc.clone();
                    async move {
                        Json(json!({
                            "issuer": iss,
                            "authorization_endpoint": format!("{iss}/auth"),
                            "token_endpoint": format!("{iss}/token"),
                            "userinfo_endpoint": format!("{iss}/userinfo"),
                        }))
                    }
                }),
            )
            .route(
                "/token",
                post(move || {
                    let iss = iss_tok.clone();
                    let nonces_tok = Arc::clone(&nonces_tok);
                    async move {
                        let nonce = nonces_tok.lock().await.remove(0);
                        let claims = json!({
                            "iss": iss,
                            "sub": "user-42",
                            "aud": "test-client",
                            "exp": unix_now() + 300,
                            "nonce": nonce,
                            "email": "ada@example.com",
                            "email_verified": true,
                        });
                        let jwt = format!("e30.{}.sig", URL_SAFE_NO_PAD.encode(claims.to_string()));
                        if include_access_token {
                            Json(json!({ "id_token": jwt, "access_token": "tok-1" }))
                        } else {
                            Json(json!({ "id_token": jwt }))
                        }
                    }
                }),
            )
            .route(
                "/userinfo",
                get(move || {
                    let groups = groups.clone();
                    async move { Json(json!({ "sub": "user-42", "groups": groups })) }
                }),
            );
        tokio::spawn(axum::serve(listener, router).into_future());
        (base, nonces)
    }

    #[tokio::test]
    async fn full_axum_flow_concurrent_tabs_csrf_extensions_revocation_and_audit() {
        let (idp_url, nonces) = spawn_mock_idp(vec!["devs"], true).await;
        // 0 = allowed, 1 = forbidden, 2 = internal error
        let auth_mode = Arc::new(AtomicU8::new(0));
        let mode_check = Arc::clone(&auth_mode);
        let audit_log = Arc::new(Mutex::new(Vec::<String>::new()));
        let audit_sink = Arc::clone(&audit_log);

        let app_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let app_url = format!("http://{}", app_listener.local_addr().unwrap());

        let config: Config = serde_json::from_value(json!({
            "issuer": idp_url,
            "client_id": "test-client",
            "client_secret": "test-secret",
            "public_url": app_url,
            "scopes": ["openid", "email", "groups"],
            "fetch_userinfo": true,
            "keep_claims": ["groups"],
            "allow": "'devs' in claims.groups",
        }))
        .unwrap();

        let auth = OidcAuth::new(Some(config))
            .unwrap()
            .cookie_prefix("app")
            .api_prefix("/api/")
            .bypass(|req| req.uri().path().starts_with("/api/") && matches_bearer_token(req.headers(), "ci-tok"))
            .authorize(move |_session, ext| match mode_check.load(Ordering::SeqCst) {
                0 => {
                    ext.insert(Viewer { admin: true });
                    Ok(())
                }
                1 => Err(AuthError::Forbidden("Revoked from admins".into())),
                _ => Err(AuthError::Internal("admins file unreadable".into())),
            })
            .on_event(move |event, _ext| {
                audit_sink.lock().unwrap().push(format!("{event:?}"));
            });

        assert_eq!(auth.session_cookie_name().as_deref(), Some("app_session"));
        assert!(auth.client().is_some());

        let protected = Router::new()
            .route(
                "/",
                get(|session: Session| async move { format!("hi {}", session.user) }),
            )
            .route("/api-docs", get(|| async { "docs" }))
            .route(
                "/api/me",
                get(
                    |session: Option<Session>, viewer: Option<Extension<Viewer>>| async move {
                        Json(json!({
                            "user": session.as_ref().map(|s| s.user.as_str()),
                            "groups": session.as_ref().and_then(|s| s.claims.get("groups")),
                            "admin": viewer.map(|Extension(v)| v.admin),
                        }))
                    },
                ),
            )
            .route("/api/item", delete(|| async { StatusCode::NO_CONTENT }))
            .route("/mutate", post(|| async { StatusCode::OK }));

        let router = Router::new()
            .route("/public", get(|| async { "ok" }))
            .merge(auth.routes())
            .merge(auth.protect(protected));
        tokio::spawn(axum::serve(app_listener, router).into_future());

        let app_base = app_url.clone();
        let mode_ref = Arc::clone(&auth_mode);
        let nonces_ref = Arc::clone(&nonces);
        let audit_ref = Arc::clone(&audit_log);

        tokio::task::spawn_blocking(move || {
            let agent: ureq::Agent = ureq::Agent::config_builder()
                .http_status_as_error(false)
                .max_redirects(0)
                .build()
                .into();

            // Path-segment boundary: /api-docs redirects (303), /api/me returns 401, unauthenticated POST returns 401.
            assert_eq!(agent.get(&format!("{app_base}/api-docs")).call().unwrap().status(), 303);
            assert_eq!(agent.get(&format!("{app_base}/api/me")).call().unwrap().status(), 401);
            assert_eq!(
                agent.post(&format!("{app_base}/mutate")).send_empty().unwrap().status(),
                401
            );

            // Bypass Bearer token accesses /api/* and DELETE without CSRF headers.
            let mut api_tok = agent
                .get(&format!("{app_base}/api/me"))
                .header("Authorization", "Bearer ci-tok")
                .call()
                .unwrap();
            assert_eq!(api_tok.status(), 200);
            let body: serde_json::Value = serde_json::from_str(&api_tok.body_mut().read_to_string().unwrap()).unwrap();
            assert!(body["user"].is_null());
            assert_eq!(
                agent
                    .delete(&format!("{app_base}/api/item"))
                    .header("Authorization", "Bearer ci-tok")
                    .call()
                    .unwrap()
                    .status(),
                204
            );

            // Two concurrent login tabs share one fixed-name login cookie.
            let tab1 = agent.get(&format!("{app_base}/")).call().unwrap();
            assert_eq!(tab1.status(), 303);
            assert_eq!(tab1.headers().get("cache-control").unwrap(), "no-store");
            let loc1 = tab1.headers().get("location").unwrap().to_str().unwrap().to_string();
            let state1 = loc1
                .split("state=")
                .nth(1)
                .unwrap()
                .split('&')
                .next()
                .unwrap()
                .to_string();
            let nonce1 = loc1
                .split("nonce=")
                .nth(1)
                .unwrap()
                .split('&')
                .next()
                .unwrap()
                .to_string();
            let cookie1 = tab1
                .headers()
                .get("set-cookie")
                .unwrap()
                .to_str()
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .to_string();
            assert!(cookie1.starts_with("app_login="));

            let tab2 = agent
                .get(&format!("{app_base}/api-docs"))
                .header("Cookie", &cookie1)
                .call()
                .unwrap();
            assert_eq!(tab2.status(), 303);
            let cookie2 = tab2
                .headers()
                .get("set-cookie")
                .unwrap()
                .to_str()
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .to_string();
            assert!(cookie2.starts_with("app_login="));

            // Tab 1 still completes using the updated ring cookie from tab 2!
            nonces_ref.blocking_lock().push(nonce1);
            let cb = agent
                .get(&format!("{app_base}/oidc/callback?code=abc&state={state1}"))
                .header("Cookie", &cookie2)
                .call()
                .unwrap();
            assert_eq!(cb.status(), 303);
            assert_eq!(cb.headers().get("cache-control").unwrap(), "no-store");
            assert_eq!(cb.headers().get("referrer-policy").unwrap(), "no-referrer");
            let session_cookie = cb
                .headers()
                .get_all("set-cookie")
                .iter()
                .map(|v| v.to_str().unwrap())
                .find(|v| v.starts_with("app_session="))
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .to_string();

            // Authenticated request receives Session + Viewer extension from authorize.
            let mut me = agent
                .get(&format!("{app_base}/api/me"))
                .header("Cookie", &session_cookie)
                .call()
                .unwrap();
            assert_eq!(me.status(), 200);
            let me_json: serde_json::Value = serde_json::from_str(&me.body_mut().read_to_string().unwrap()).unwrap();
            assert_eq!(me_json["user"], "ada@example.com");
            assert_eq!(me_json["groups"], json!(["devs"]));
            assert_eq!(me_json["admin"], true);

            // CSRF rejects cross-site, conflicting Origin, and duplicate headers; allows matching same-origin.
            assert_eq!(
                agent
                    .delete(&format!("{app_base}/api/item"))
                    .header("Cookie", &session_cookie)
                    .header("Sec-Fetch-Site", "same-origin")
                    .header("Origin", "https://evil.example")
                    .call()
                    .unwrap()
                    .status(),
                403
            );
            assert_eq!(
                agent
                    .delete(&format!("{app_base}/api/item"))
                    .header("Cookie", &session_cookie)
                    .header("Sec-Fetch-Site", "same-origin")
                    .call()
                    .unwrap()
                    .status(),
                204
            );

            // Live revocation via authorize returns 403 and clears the session cookie (no IdP loop).
            mode_ref.store(1, Ordering::SeqCst);
            let revoked = agent
                .get(&format!("{app_base}/"))
                .header("Cookie", &session_cookie)
                .call()
                .unwrap();
            assert_eq!(revoked.status(), 403);
            assert!(
                revoked
                    .headers()
                    .get("set-cookie")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .contains("app_session=; Path=/; Max-Age=0")
            );

            // Internal error in authorize returns 500.
            mode_ref.store(2, Ordering::SeqCst);
            let err500 = agent
                .get(&format!("{app_base}/"))
                .header("Cookie", &session_cookie)
                .call()
                .unwrap();
            assert_eq!(err500.status(), 500);

            // Log injection via ?error= is sanitized.
            let err_cb = agent
                .get(&format!("{app_base}/oidc/callback?error=x%0Aforged"))
                .call()
                .unwrap();
            assert_eq!(err_cb.status(), 400);
            assert_eq!(err_cb.headers().get("cache-control").unwrap(), "no-store");
            let events = audit_ref.lock().unwrap();
            assert!(events.iter().all(|e| !e.contains('\n')));

            // /logout sets no-store and clears session cookie.
            let out = agent.get(&format!("{app_base}/logout")).call().unwrap();
            assert_eq!(out.status(), 200);
            assert_eq!(out.headers().get("cache-control").unwrap(), "no-store");
            assert!(
                out.headers()
                    .get("set-cookie")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .contains("app_session=; Path=/; Max-Age=0")
            );
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn public_url_path_prefixes_the_return_after_login_and_the_page_links() {
        let (idp_url, nonces) = spawn_mock_idp(vec![], true).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let app_url = format!("http://{}", listener.local_addr().unwrap());
        // The application answers at the root, as behind a proxy that strips the `/mail` of `public_url`.
        let config: Config = serde_json::from_value(json!({
            "issuer": idp_url,
            "client_id": "test-client",
            "client_secret": "test-secret",
            "public_url": format!("{app_url}/mail/"),
            "allow": "true",
        }))
        .unwrap();
        let auth = OidcAuth::new(Some(config))
            .unwrap()
            .cookie_prefix("app")
            .favicon("/favicon.svg");
        assert_eq!(
            auth.client().unwrap().config().redirect_uri(),
            format!("{app_url}/mail/oidc/callback")
        );
        let router = Router::new()
            .merge(auth.routes())
            .merge(auth.protect(Router::new().route("/inbox", get(|| async { "ok" }))));
        tokio::spawn(axum::serve(listener, router).into_future());

        tokio::task::spawn_blocking(move || {
            let agent: ureq::Agent = ureq::Agent::config_builder()
                .http_status_as_error(false)
                .max_redirects(0)
                .build()
                .into();
            let param = |url: &str, name: &str| {
                url.split(&format!("{name}="))
                    .nth(1)
                    .unwrap()
                    .split('&')
                    .next()
                    .unwrap()
                    .to_string()
            };
            let first_cookie = |resp: &axum::http::Response<ureq::Body>| {
                resp.headers()
                    .get("set-cookie")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .split(';')
                    .next()
                    .unwrap()
                    .to_string()
            };

            let login = agent.get(&format!("{app_url}/inbox?q=1")).call().unwrap();
            assert_eq!(login.status(), 303);
            let provider_url = login.headers().get("location").unwrap().to_str().unwrap().to_string();
            nonces.blocking_lock().push(param(&provider_url, "nonce"));
            let callback = agent
                .get(&format!(
                    "{app_url}/oidc/callback?code=abc&state={}",
                    param(&provider_url, "state")
                ))
                .header("Cookie", &first_cookie(&login))
                .call()
                .unwrap();
            assert_eq!(callback.status(), 303);
            assert_eq!(callback.headers().get("location").unwrap(), "/mail/inbox?q=1");

            let page = agent
                .get(&format!("{app_url}/logout"))
                .call()
                .unwrap()
                .into_body()
                .read_to_string()
                .unwrap();
            assert!(page.contains(r#"<a href="/mail/login">"#), "{page}");
            assert!(page.contains(r#"<link rel="icon" href="/mail/favicon.svg">"#), "{page}");
        })
        .await
        .unwrap();
    }

    #[test]
    fn page_css_hash_matches_the_stylesheet() {
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, PAGE_CSS.as_bytes());
        let expected = format!("'sha256-{}'", base64::engine::general_purpose::STANDARD.encode(digest));
        assert_eq!(PAGE_CSS_HASH, expected);
    }

    #[test]
    fn cookie_parser_ignores_unrelated_non_ascii_cookies() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_bytes(b"other=caf\xc3\xa9; __Host-app_session=signed.tag").unwrap(),
        );
        assert_eq!(cookie(&headers, "__Host-app_session"), Some("signed.tag"));
    }

    #[tokio::test]
    async fn disabled_mode_passes_through_and_missing_access_token_fails_closed() {
        let open = OidcAuth::new(None).unwrap();
        assert!(!open.is_enabled());
        assert!(open.client().is_none());
        assert!(open.session_cookie_name().is_none());

        let app_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let app_url = format!("http://{}", app_listener.local_addr().unwrap());
        let router = Router::new()
            .merge(open.routes())
            .merge(open.protect(Router::new().route(
                "/",
                get(|session: Option<Session>| async move { format!("user={:?}", session) }),
            )));
        tokio::spawn(axum::serve(app_listener, router).into_future());

        let (idp_url, nonces) = spawn_mock_idp(vec!["devs"], false).await;
        let strict_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let strict_url = format!("http://{}", strict_listener.local_addr().unwrap());
        let strict_cfg: Config = serde_json::from_value(json!({
            "issuer": idp_url,
            "client_id": "test-client",
            "client_secret": "test-secret",
            "public_url": strict_url,
            "fetch_userinfo": true,
            "allow": "true",
        }))
        .unwrap();
        let strict = OidcAuth::new(Some(strict_cfg)).unwrap().cookie_prefix("s");
        let strict_router = Router::new()
            .merge(strict.routes())
            .merge(strict.protect(Router::new().route("/", get(|| async { "ok" }))));
        tokio::spawn(axum::serve(strict_listener, strict_router).into_future());

        let nonces_ref = Arc::clone(&nonces);
        tokio::task::spawn_blocking(move || {
            let agent: ureq::Agent = ureq::Agent::config_builder()
                .http_status_as_error(false)
                .max_redirects(0)
                .build()
                .into();

            let mut open_resp = agent.get(&format!("{app_url}/")).call().unwrap();
            assert_eq!(open_resp.status(), 200);
            assert_eq!(open_resp.body_mut().read_to_string().unwrap(), "user=None");

            // fetch_userinfo: true with no access_token fails closed (502).
            let start = agent.get(&format!("{strict_url}/")).call().unwrap();
            let loc = start.headers().get("location").unwrap().to_str().unwrap().to_string();
            let state = loc
                .split("state=")
                .nth(1)
                .unwrap()
                .split('&')
                .next()
                .unwrap()
                .to_string();
            let nonce = loc
                .split("nonce=")
                .nth(1)
                .unwrap()
                .split('&')
                .next()
                .unwrap()
                .to_string();
            let login_cookie = start
                .headers()
                .get("set-cookie")
                .unwrap()
                .to_str()
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .to_string();
            nonces_ref.blocking_lock().push(nonce);

            let cb = agent
                .get(&format!("{strict_url}/oidc/callback?code=abc&state={state}"))
                .header("Cookie", &login_cookie)
                .call()
                .unwrap();
            assert_eq!(cb.status(), 502);
        })
        .await
        .unwrap();
    }
}
