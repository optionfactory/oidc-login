# Security

## Reporting a vulnerability

Report it privately through GitHub: **Security -> Report a vulnerability** on this repository. Do not open a public
issue. Only the latest release is supported; fixes go into a new release.

## What the crate does, and what it assumes

`oidc-login` implements OpenID Connect browser sign-in (Authorization Code Flow with PKCE `S256`, `state`, and `nonce`)
and stateless HMAC-SHA256 signed session cookies for applications behind a TLS-terminating reverse proxy.

- The application must serve HTTPS in production (indicated by an `https://` `public_url`). Plain `http://` is rejected
  for `issuer`, `public_url`, and provider endpoints except on loopback addresses (`localhost`, `127.0.0.1`, `[::1]`)
  for local development and tests. URLs with userinfo (`@`), whitespace, or control characters are always rejected, and
  an `https://` `issuer` never permits `http://` provider endpoints (even on loopback).
- The application is responsible for keeping its configuration file private (`client_secret`, `session_secret`), setting
  security headers on its own application routes (while preserving `Cache-Control: no-store` set by `oidc-login` on
  `/login`, `/oidc/callback`, and `/logout`), and running behind a reverse proxy that terminates TLS and rate-limits
  `/login` and `/oidc/callback`.

## Protocol and cookie controls

- **Discovery and backchannel HTTP**: `<issuer>/.well-known/openid-configuration` is fetched over HTTPS (`webpki-roots`
  built into the binary) unless explicit `endpoints` are configured. The discovered `issuer` must match the configured
  `issuer`, and all returned endpoints must use HTTPS (or loopback HTTP only when `issuer` itself is loopback HTTP).
  Backchannel requests (`fetch_discovery`, `exchange_code`, `fetch_userinfo`) disable HTTP redirects (`max_redirects(0)`),
  require HTTP `200`, enforce a 15-second timeout, and cap JSON responses at 256 KiB.
- **Signed, bounded login cookie**: each login attempt creates a 128-bit `state`, 256-bit PKCE `verifier`, and 128-bit
  `nonce` with `aws-lc-rs`. Up to 4 pending attempts (so concurrent browser tabs do not break each other) are sealed
  with HMAC-SHA256 under a dedicated domain separator (`oidc-login:attempt:v1:`, with `state` authenticated inside the
  payload and verified in constant time) inside a single `__Host-<prefix>_login` cookie (`Path=/`, `Max-Age=600`,
  `HttpOnly`, `Secure`, `SameSite=Lax`). On loopback `http://`, both the `__Host-` prefix and the `Secure` attribute are
  omitted (`<prefix>_login`).
- **ID token and UserInfo verification**: the ID token is retrieved directly from `token_endpoint` over TLS (OpenID
  Connect Core 1.0, 3.1.3.7), so its JWS signature is not verified; the parser requires exactly three segments and
  checks `iss`, `aud` (string or array), `azp` (must be a string matching `client_id` whenever present, and is required
  when `aud` has more than one entry), `exp`, `nbf` (rejecting malformed or out-of-range timestamps), non-empty `sub`,
  and constant-time `nonce`. When `fetch_userinfo` is enabled, missing `userinfo_endpoint` or `access_token` fails
  closed, `userinfo.sub` must equal `id_token.sub`, and UserInfo cannot overwrite core ID token claims (`iss`, `sub`,
  `aud`, `exp`, `iat`, `nbf`, `nonce`).
- **Fail-closed CEL policy**: `allow` is compiled at config validation time with a 10,000-iteration comprehension
  budget. Claims are bound under `claims`; any missing claim, evaluation error, or non-boolean result refuses the login
  (`403 Forbidden`).
- **Signed session cookie**: sealed with HMAC-SHA256 under a distinct domain separator (`oidc-login:session:v1:`),
  preventing cross-use between login and session cookies, and rejected before redirect if the encoded value exceeds
  3,600 bytes. Sent in `__Host-<prefix>_session` (`Path=/`, `HttpOnly`, `Secure`, `SameSite=Lax`; `<prefix>_session`
  without `Secure` on loopback HTTP). When `session_secret` is omitted, a fresh random key is generated at every start;
  when provided, it must be at least 32 bytes.
- **Live revocation via `authorize`**: when a valid session cookie fails `authorize` with `AuthError::Forbidden`,
  `OidcAuth::protect` immediately clears the session cookie (`Max-Age=0`) and returns `403 Forbidden`; `AuthError::Internal`
  and panics are logged via `on_event` and return `500 Internal Server Error`.
- **User identifier and return path**: by default (`user_claim` unset), `Session::user` selects `email` (skipping empty
  strings and tokens where `email_verified` is explicitly `false`), then `preferred_username`, then `sub`, rejecting
  empty values, values over 256 bytes, or control characters. `return_to` (prefixed with the path of `public_url` when
  redirecting after sign-in) is accepted only when it begins with `/`, does not start with `//` or contain `\`, is at
  most 1,024 bytes, and contains only printable ASCII (`0x21..0x7f`).
- **Auth route headers**: all responses from `/login`, `/oidc/callback`, `/logout`, and built-in error pages carry
  `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
  and a restrictive `Content-Security-Policy` on HTML responses.
- **Same-origin CSRF check**: for cookie-authenticated non-safe methods (`POST`, `PUT`, `PATCH`, `DELETE`),
  `OidcAuth::protect` requires `Sec-Fetch-Site: same-origin` and/or a normalized `Origin` header matching `public_url`.
  Duplicate or non-UTF-8 headers, conflicting `Sec-Fetch-Site` and `Origin` values, and requests missing both headers
  are rejected with `403 Forbidden`. Unauthenticated non-`GET`/`HEAD` requests always receive `401 Unauthorized`.
  Requests matching `bypass` (for example static Bearer tokens checked with `matches_bearer_token`, which rejects empty
  secrets) skip CSRF checks and do not receive a `Session`.
- **Log hygiene**: untrusted `error` query parameters on `/oidc/callback` have control characters replaced and are
  truncated to 128 bytes before emission; `Config`'s `Debug` implementation redacts `client_secret` and
  `session_secret`.

## Known limits

- **ID token JWS signature is not checked**: relies on direct TLS certificate verification of `token_endpoint` against
  `webpki-roots` without pinning (OpenID Connect Core 1.0, 3.1.3.7).
- **Stateless sessions cannot be revoked on their own**: without an `authorize` hook, a signed session stays valid until
  `session_hours` expires (or the server restarts when using an ephemeral key). Signing out clears the cookie in that
  browser only, does not sign out of the identity provider, and `/logout` accepts `GET` links.
- **No built-in rate limiting**: rate limiting on `/login` and `/oidc/callback` must be enforced by the reverse proxy.
- **Claims in `keep_claims` travel in the cookie**: keep `keep_claims` minimal (the sealed cookie value is capped at
  3,600 bytes) and never include sensitive values that do not belong in browser cookies.
