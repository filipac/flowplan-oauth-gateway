//! RFC 7591 dynamic client registration.

use laravel::axum::extract::Request as RawRequest;
use laravel::config::Section;
use laravel::http::{Json, Request, Response, StatusCode, header};
use laravel::rate_limit::Limit;
use serde::Deserialize;
use serde_json::json;

use super::{body, throttle};
use crate::config::Gateway;
use crate::oauth::store::{self, NewClient};
use crate::oauth::{AuthMethod, MAX_CLIENTS, OAuthError, now, redirect_allowed};

#[derive(Deserialize)]
struct Metadata {
    redirect_uris: Option<Vec<String>>,
    client_name: Option<String>,
    token_endpoint_auth_method: Option<String>,
    grant_types: Option<Vec<String>>,
    response_types: Option<Vec<String>>,
}

pub async fn store(gateway: Section<Gateway>, raw: RawRequest) -> Response {
    register(&gateway, Request::from_http(raw))
        .await
        .unwrap_or_else(OAuthError::into_response)
}

async fn register(gateway: &Gateway, request: Request) -> Result<Response, OAuthError> {
    throttle("register", &request, Limit::per_hour(20)).await?;
    let metadata: Metadata = serde_json::from_slice(&body(request, "application/json").await?)
        .map_err(|_| OAuthError::metadata("invalid_client_metadata", "The body must be a JSON object."))?;

    let hosts = gateway.redirect_hosts();
    let redirect_uris = metadata.redirect_uris.unwrap_or_default();
    if redirect_uris.is_empty()
        || redirect_uris.len() > 10
        || !redirect_uris.iter().all(|uri| redirect_allowed(uri, &hosts))
    {
        return Err(OAuthError::metadata(
            "invalid_redirect_uri",
            "Redirect URIs must use https on an allowed host, or http on localhost.",
        ));
    }

    // RFC 7591 section 2: the default is client_secret_basic.
    let auth_method = AuthMethod::parse(
        metadata
            .token_endpoint_auth_method
            .as_deref()
            .unwrap_or("client_secret_basic"),
    )
    .ok_or_else(|| OAuthError::metadata("invalid_client_metadata", "Unsupported token_endpoint_auth_method."))?;

    let grant_types = metadata
        .grant_types
        .unwrap_or_else(|| vec!["authorization_code".to_owned()]);
    if !grant_types
        .iter()
        .all(|grant| grant == "authorization_code" || grant == "refresh_token")
    {
        return Err(OAuthError::metadata(
            "invalid_client_metadata",
            "Unsupported grant_types.",
        ));
    }
    if metadata
        .response_types
        .is_some_and(|types| types.iter().any(|kind| kind != "code"))
    {
        return Err(OAuthError::metadata(
            "invalid_client_metadata",
            "Only the code response type is supported.",
        ));
    }

    if store::client_count().await? >= MAX_CLIENTS {
        store::prune_unused_clients().await?;
        if store::client_count().await? >= MAX_CLIENTS {
            return Err(OAuthError::metadata(
                "invalid_client_metadata",
                "Too many registered clients.",
            ));
        }
    }

    let name: String = metadata
        .client_name
        .unwrap_or_else(|| "MCP client".to_owned())
        .chars()
        .filter(|character| !character.is_control())
        .take(100)
        .collect();
    let (client_id, client_secret) = store::create_client(NewClient {
        name: &name,
        redirect_uris: &redirect_uris,
        auth_method,
    })
    .await?;
    tracing::info!(client_id, client_name = name, "registered OAuth client");

    let mut registration = json!({
        "client_id": client_id,
        "client_id_issued_at": now().as_second(),
        "client_name": name,
        "redirect_uris": redirect_uris,
        "grant_types": grant_types,
        "response_types": ["code"],
        "token_endpoint_auth_method": auth_method.name(),
    });
    if let Some(client_secret) = client_secret {
        registration["client_secret"] = json!(client_secret);
        registration["client_secret_expires_at"] = json!(0);
    }
    Ok(Response::new(Json(registration))
        .with_status(StatusCode::CREATED)
        .with_header(header::CACHE_CONTROL, "no-store"))
}
