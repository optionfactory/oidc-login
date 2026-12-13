use crate::{Config, Endpoints, Error, parse_url};
use serde::Deserialize;
use serde_json::{Map, Value as JsonValue};
use std::time::Duration;

const HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_HTTP_BODY_BYTES: u64 = 256 * 1024;

#[derive(Debug, Clone)]
pub struct DiscoveredProvider {
    pub issuer: String,
    pub endpoints: Endpoints,
}

#[derive(Debug, Deserialize)]
pub struct TokenResponse {
    pub id_token: String,
    pub access_token: Option<String>,
}

fn agent_for(url: &str, allow_loopback_http: bool) -> Result<ureq::Agent, Error> {
    let parsed = parse_url(url, allow_loopback_http, true)
        .map_err(|msg| Error::Discovery(format!("refusing OIDC endpoint '{url}': {msg}")))?;
    Ok(ureq::Agent::config_builder()
        .https_only(parsed.scheme == "https")
        .max_redirects(0)
        .timeout_global(Some(HTTP_TIMEOUT))
        .build()
        .into())
}

fn read_json_200<T: for<'de> Deserialize<'de>>(
    mut resp: ureq::http::Response<ureq::Body>,
    context: &str,
    map_err: fn(String) -> Error,
) -> Result<T, Error> {
    if resp.status() != 200 {
        return Err(map_err(format!("{context}: unexpected HTTP status {}", resp.status())));
    }
    let bytes = resp
        .body_mut()
        .with_config()
        .limit(MAX_HTTP_BODY_BYTES)
        .read_to_vec()
        .map_err(|e| map_err(format!("{context}: failed to read response body: {e}")))?;
    serde_json::from_slice(&bytes).map_err(|e| map_err(format!("{context}: invalid JSON: {e}")))
}

/// Fetches `<issuer>/.well-known/openid-configuration` and validates the issuer and endpoints.
pub fn fetch_discovery(issuer: &str) -> Result<DiscoveredProvider, Error> {
    #[derive(Deserialize)]
    struct WireDiscovery {
        issuer: String,
        authorization_endpoint: String,
        token_endpoint: String,
        userinfo_endpoint: Option<String>,
    }

    let parsed_issuer =
        parse_url(issuer, true, false).map_err(|msg| Error::Discovery(format!("invalid issuer '{issuer}': {msg}")))?;
    let allow_loopback = parsed_issuer.scheme == "http";

    let trimmed = issuer.trim_end_matches('/');
    let url = format!("{trimmed}/.well-known/openid-configuration");
    let agent = agent_for(&url, allow_loopback)?;
    let resp = agent
        .get(&url)
        .call()
        .map_err(|e| Error::Discovery(format!("failed to fetch '{url}': {e}")))?;
    let wire: WireDiscovery = read_json_200(resp, "discovery", Error::Discovery)?;

    if wire.issuer.trim_end_matches('/') != trimmed {
        return Err(Error::Discovery(format!(
            "discovery issuer '{}' does not match configured issuer '{issuer}'",
            wire.issuer
        )));
    }
    parse_url(&wire.authorization_endpoint, allow_loopback, true)
        .map_err(|msg| Error::Discovery(format!("invalid discovery authorization_endpoint: {msg}")))?;
    parse_url(&wire.token_endpoint, allow_loopback, true)
        .map_err(|msg| Error::Discovery(format!("invalid discovery token_endpoint: {msg}")))?;
    if let Some(ui) = &wire.userinfo_endpoint {
        parse_url(ui, allow_loopback, true)
            .map_err(|msg| Error::Discovery(format!("invalid discovery userinfo_endpoint: {msg}")))?;
    }

    Ok(DiscoveredProvider {
        issuer: wire.issuer,
        endpoints: Endpoints {
            authorization: wire.authorization_endpoint,
            token: wire.token_endpoint,
            userinfo: wire.userinfo_endpoint,
        },
    })
}

/// Exchanges an authorization code and PKCE verifier at `token_endpoint`.
pub fn exchange_code(
    config: &Config,
    token_endpoint: &str,
    code: &str,
    verifier: &str,
) -> Result<TokenResponse, Error> {
    let allow_loopback = parse_url(&config.issuer, true, false)
        .map(|p| p.scheme == "http")
        .unwrap_or(false);
    let agent = agent_for(token_endpoint, allow_loopback)?;
    let redirect_uri = config.redirect_uri();
    let resp = agent
        .post(token_endpoint)
        .send_form([
            ("grant_type", "authorization_code"),
            ("code", code),
            ("client_id", config.client_id.as_str()),
            ("client_secret", config.client_secret.as_str()),
            ("redirect_uri", redirect_uri.as_str()),
            ("code_verifier", verifier),
        ])
        .map_err(|e| Error::Exchange(format!("token exchange failed: {e}")))?;
    read_json_200(resp, "token exchange", Error::Exchange)
}

/// Fetches claims from `userinfo_endpoint` with an `access_token`.
pub fn fetch_userinfo(
    issuer: &str,
    userinfo_endpoint: &str,
    access_token: &str,
) -> Result<Map<String, JsonValue>, Error> {
    let allow_loopback = parse_url(issuer, true, false)
        .map(|p| p.scheme == "http")
        .unwrap_or(false);
    let agent = agent_for(userinfo_endpoint, allow_loopback)?;
    let resp = agent
        .get(userinfo_endpoint)
        .header("Authorization", &format!("Bearer {access_token}"))
        .call()
        .map_err(|e| Error::Exchange(format!("userinfo request failed: {e}")))?;
    read_json_200(resp, "userinfo", Error::Exchange)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;
    use axum::response::Redirect;
    use axum::{Json, Router, routing::get};
    use serde_json::json;

    #[tokio::test]
    async fn discovery_refuses_redirects_and_issuer_mismatch() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());

        let router = Router::new()
            .route(
                "/redir/.well-known/openid-configuration",
                get(|| async { Redirect::temporary("/real") }),
            )
            .route(
                "/real",
                get(|| async {
                    Json(json!({
                        "issuer": "http://127.0.0.1/redir",
                        "authorization_endpoint": "http://127.0.0.1/a",
                        "token_endpoint": "http://127.0.0.1/t",
                    }))
                }),
            )
            .route(
                "/mismatch/.well-known/openid-configuration",
                get(|| async {
                    Json(json!({
                        "issuer": "https://someone-else.example",
                        "authorization_endpoint": "https://someone-else.example/a",
                        "token_endpoint": "https://someone-else.example/t",
                    }))
                }),
            )
            .route(
                "/huge/.well-known/openid-configuration",
                get(|| async { (StatusCode::OK, "a".repeat(300 * 1024)) }),
            );
        tokio::spawn(axum::serve(listener, router).into_future());

        let redir_url = format!("{base}/redir");
        let mismatch_url = format!("{base}/mismatch");
        let huge_url = format!("{base}/huge");

        tokio::task::spawn_blocking(move || {
            assert!(fetch_discovery(&redir_url).is_err());
            assert!(fetch_discovery(&mismatch_url).is_err());
            assert!(fetch_discovery(&huge_url).is_err());
        })
        .await
        .unwrap();
    }
}
