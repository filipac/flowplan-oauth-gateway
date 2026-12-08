//! The token endpoint: code exchange with PKCE and refresh token rotation.

use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use laravel::axum::extract::Request as RawRequest;
use laravel::config::Section;
use laravel::http::{Json, Request, Response, header};
use laravel::rate_limit::Limit;
use serde_json::json;

use super::{FORM, body, throttle};
use crate::config::Gateway;
use crate::flowplan;
use crate::oauth::store::{self, Client, TokenPair};
use crate::oauth::{
    ACCESS_TOKEN_SECONDS, AuthMethod, OAuthError, SCOPE, Urls, now, parameters, pkce_matches, same_digest,
};

type Parameters = BTreeMap<String, String>;

pub async fn store(gateway: Section<Gateway>, raw: RawRequest) -> Response {
    exchange(&gateway, Request::from_http(raw))
        .await
        .unwrap_or_else(OAuthError::into_response)
}

async fn exchange(gateway: &Gateway, request: Request) -> Result<Response, OAuthError> {
    throttle("token", &request, Limit::per_minute(60)).await?;
    let authorization = request.header(header::AUTHORIZATION).map(str::to_owned);
    let form = parameters(&body(request, FORM).await?)?;
    let client = authenticate(&form, authorization.as_deref()).await?;
    if let Some(resource) = form.get("resource")
        && !Urls::current().accepts_resource(resource)
    {
        return Err(OAuthError::target());
    }
    store::prune_expired().await?;

    let pair = match form.get("grant_type").map(String::as_str) {
        Some("authorization_code") => exchange_code(&client, &form).await?,
        Some("refresh_token") => refresh(gateway, &client, &form).await?,
        Some(_) => return Err(OAuthError::unsupported_grant()),
        None => return Err(OAuthError::request("grant_type is required.")),
    };
    Ok(Response::new(Json(json!({
        "access_token": pair.access_token,
        "token_type": "Bearer",
        "expires_in": ACCESS_TOKEN_SECONDS,
        "refresh_token": pair.refresh_token,
        "scope": SCOPE,
    })))
    .with_header(header::CACHE_CONTROL, "no-store")
    .with_header(header::PRAGMA, "no-cache"))
}

/// Authenticate the client with the method it registered, and only that method.
async fn authenticate(form: &Parameters, authorization: Option<&str>) -> Result<Client, OAuthError> {
    let (method, id, secret) = match authorization {
        Some(authorization) => {
            if form.contains_key("client_secret") {
                return Err(OAuthError::client());
            }
            let (id, secret) = basic_credentials(authorization).ok_or_else(OAuthError::client)?;
            (AuthMethod::ClientSecretBasic, id, Some(secret))
        }
        None => {
            let id = form.get("client_id").cloned().ok_or_else(OAuthError::client)?;
            match form.get("client_secret") {
                Some(secret) => (AuthMethod::ClientSecretPost, id, Some(secret.clone())),
                None => (AuthMethod::None, id, None),
            }
        }
    };
    if form.get("client_id").is_some_and(|form_id| *form_id != id) {
        return Err(OAuthError::client());
    }
    let client = store::client(&id).await?.ok_or_else(OAuthError::client)?;
    if client.auth_method() != method {
        return Err(OAuthError::client());
    }
    if method != AuthMethod::None {
        let matches = match (secret.as_deref(), client.secret_hash.as_deref()) {
            (Some(secret), Some(hash)) => same_digest(secret, hash),
            _ => false,
        };
        if !matches {
            return Err(OAuthError::client());
        }
    }
    Ok(client)
}

/// `Authorization: Basic` credentials, form-urlencoded before base64 (RFC 6749 section 2.3.1).
fn basic_credentials(authorization: &str) -> Option<(String, String)> {
    let (scheme, encoded) = authorization.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = String::from_utf8(STANDARD.decode(encoded.trim()).ok()?).ok()?;
    let (id, secret) = decoded.split_once(':')?;
    Some((form_decode(id)?, form_decode(secret)?))
}

fn form_decode(value: &str) -> Option<String> {
    url::form_urlencoded::parse(format!("v={value}").as_bytes())
        .next()
        .map(|(_, decoded)| decoded.into_owned())
}

async fn exchange_code(client: &Client, form: &Parameters) -> Result<TokenPair, OAuthError> {
    let invalid = || OAuthError::grant("The authorization code is invalid or expired.");
    let code = form
        .get("code")
        .ok_or_else(|| OAuthError::request("code is required."))?;
    let record = store::code(code).await?.ok_or_else(invalid)?;
    if record.client_id != client.id || record.expires_at <= now() {
        return Err(invalid());
    }
    let redirect_uri = match form.get("redirect_uri") {
        Some(uri) => uri.as_str(),
        None if client.redirect_uris.len() == 1 => client.redirect_uris[0].as_str(),
        None => "",
    };
    if redirect_uri != record.redirect_uri {
        return Err(OAuthError::grant(
            "redirect_uri does not match the authorization request.",
        ));
    }
    let verifier = form.get("code_verifier").map(String::as_str).unwrap_or_default();
    if !pkce_matches(verifier, &record.code_challenge) {
        return Err(OAuthError::grant("PKCE verification failed."));
    }
    // A code used twice means it leaked: revoke everything issued from it (RFC 6749 4.1.2).
    if record.used_at.is_some() || !store::claim_code(code).await? {
        store::revoke_grant(&record.grant_id).await?;
        return Err(OAuthError::grant("The authorization code was already used."));
    }
    let grant = store::active_grant(&record.grant_id).await?.ok_or_else(invalid)?;
    Ok(store::issue_tokens(&grant.id).await?)
}

async fn refresh(gateway: &Gateway, client: &Client, form: &Parameters) -> Result<TokenPair, OAuthError> {
    let invalid = || OAuthError::grant("The refresh token is invalid or expired.");
    let refresh_token = form
        .get("refresh_token")
        .ok_or_else(|| OAuthError::request("refresh_token is required."))?;
    let token = store::token_for_refresh(refresh_token).await?.ok_or_else(invalid)?;
    let grant = store::active_grant(&token.grant_id).await?.ok_or_else(invalid)?;
    if grant.client_id != client.id {
        return Err(invalid());
    }
    // A rotated refresh token presented again means it leaked: revoke the whole grant.
    if token.rotated_at.is_some() {
        store::revoke_grant(&grant.id).await?;
        return Err(OAuthError::grant("The refresh token was already used."));
    }
    if token.refresh_expires_at <= now() {
        return Err(invalid());
    }
    // Hand out new credentials only while FlowPlan still accepts the stored token.
    match flowplan::accepts(gateway, &grant.flowplan_token()?).await {
        Ok(true) => {}
        Ok(false) => {
            store::revoke_grant(&grant.id).await?;
            return Err(OAuthError::grant("The FlowPlan token was revoked."));
        }
        Err(error) => {
            tracing::warn!(%error, "could not check a FlowPlan token");
            return Err(OAuthError::unavailable());
        }
    }
    if !store::claim_refresh(&token.id).await? {
        store::revoke_grant(&grant.id).await?;
        return Err(OAuthError::grant("The refresh token was already used."));
    }
    Ok(store::issue_tokens(&grant.id).await?)
}
