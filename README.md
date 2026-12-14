# oidc-login

Generic OpenID Connect browser login for Rust services: Authorization Code Flow with PKCE (`S256`), `state` and `nonce`,
CEL claim authorization, HMAC-SHA256 signed session cookies, same-origin CSRF checks, and optional `ureq` + `axum`
integration.

Uses `aws-lc-rs` as its only cryptographic library and `webpki-roots` built into the binary (no OpenSSL, no `ring`, no
system CA bundle needed). What it checks and its limits are in [SECURITY.md](SECURITY.md).

## Configuration

Embed `Option<oidc_login::Config>` in your application configuration. Unknown fields are refused. `Config::validate()`
checks all URLs, secrets, and CEL syntax up front, and `Config`'s `Debug` implementation redacts `client_secret` and
`session_secret`.

```json
{
  "issuer": "https://idp.example.com",
  "client_id": "your-client-id",
  "client_secret": "your-client-secret",
  "public_url": "https://app.example.com",
  "allow": "claims.email_verified == true && 'hd' in claims && claims.hd == 'example.com'"
}
```

Optional fields:

| Field | Default | Purpose |
| --- | --- | --- |
| `endpoints` | discovered | Explicit `{ authorization, token, userinfo }` URLs; skips `.well-known/openid-configuration` |
| `scopes` | `["openid", "email"]` | OAuth scopes (`openid` is always included) |
| `fetch_userinfo` | `false` | Fetches `userinfo_endpoint` and merges non-core claims underneath ID token claims (fails closed if endpoint or `access_token` is absent) |
| `auth_params` | `{}` | Extra authorization query parameters (`hd`, `prompt`, etc.; reserved OAuth parameters are refused) |
| `user_claim` | verified `email`, `preferred_username`, `sub` | Claim stored in `Session::user` |
| `keep_claims` | `[]` | Claims copied into the signed session cookie (`Session::claims`) |
| `session_hours` | `12` | Session lifetime in hours (`1..=720`) |
| `session_secret` | random per start | Shared secret (>= 32 bytes) for multi-instance deployments |

Examples of `allow` (compiled as [CEL](https://cel.dev/) at startup; missing claims, errors, and non-boolean results fail
closed):

- Google Workspace: `claims.email_verified == true && 'hd' in claims && claims.hd == 'optionfactory.net'`
- Keycloak realm role: `has(claims.realm_access) && 'roles' in claims.realm_access && 'admin' in claims.realm_access.roles`
- Groups: `'groups' in claims && ('devs' in claims.groups || 'qa' in claims.groups)`

Configure one authorized redirect URI on the OIDC client: `<public_url>/oidc/callback`.

The application can be published under a path, for example `https://host/mail/`, by a reverse proxy that strips the
prefix before forwarding (`location /mail/ { proxy_pass http://app/; }`): set `public_url` to `https://host/mail`. The
routes stay at the root of the application, while the redirect URI, the return after sign-in, and the links of the
built-in pages carry the prefix.

## Axum usage

```rust
use axum::{Router, routing::get};
use oidc_login::Session;
use oidc_login::axum::{AuthError, OidcAuth, matches_bearer_token};

let auth = OidcAuth::new(config.login)?
    .cookie_prefix("myapp")
    .api_prefix("/api/")
    .title("My App")
    .favicon("/favicon.svg")
    // optional: allow machine-to-machine Bearer tokens on /api/*
    .bypass(move |req| {
        req.uri().path().starts_with("/api/")
            && api_token.as_deref().is_some_and(|t| matches_bearer_token(req.headers(), t))
    })
    // optional: live per-request check; can attach computed roles/viewer structs to `ext`
    .authorize(|session, ext| {
        check_still_allowed(&session.user, ext).map_err(AuthError::Forbidden)
    })
    // optional: custom audit logger (receives AuditEvent and request Extensions)
    .on_event(|event, _ext| eprintln!("[Auth] {event:?}"));

// Extract `Option<Session>` on handlers that also run when `config.login` is `None`
// or when a request matches `.bypass(...)`. Extracting `Session` directly rejects with 401 when absent.
let private = Router::new()
    .route("/", get(|session: Option<Session>| async move { format!("hello {:?}", session.map(|s| s.user)) }))
    .route("/api/me", get(|session: Option<Session>| async move { /* ... */ }));

let app = Router::new()
    .route("/favicon.svg", get(favicon))
    .merge(auth.routes())
    .merge(auth.protect(private))
    .with_state(state);
```

When `config.login` is `None`, `auth.routes()` is empty and `auth.protect(private)` returns `private` with no
middleware. For router tests, `auth.client()` and `auth.session_cookie_name()` expose the signing client and resolved
cookie name so tests can mint signed cookies directly.

## Features

- `default = ["ureq", "axum"]`
- `ureq`: adds `oidc_login::http` (discovery, token exchange, UserInfo over HTTPS with `aws-lc-rs`, `webpki-roots`, no
  redirects, and a 256 KiB response body limit).
- `axum`: adds `oidc_login::axum` (`OidcAuth`, `/login`, `/oidc/callback`, `/logout`, middleware, `Session` extractors,
  `AuthError`, `AuditEvent`).
- `--no-default-features`: sans-I/O core (`Config`, `Client`, `Attempt`, `Session`, ID token and UserInfo validation, CEL
  evaluation, cookie signing/verification, CSRF check).

## Testing

```bash
make check
make test
```
