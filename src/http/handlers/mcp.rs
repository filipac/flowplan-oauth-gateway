//! `/mcp`: check the access token, then stream the request to FlowPlan as the grant's user.

use laravel::axum::body::{Body, HttpBody, to_bytes};
use laravel::axum::extract::Request as RawRequest;
use laravel::config::Section;
use laravel::http::{Json, Method, Request, Response, StatusCode, header};
use serde_json::json;

use crate::config::Gateway;
use crate::flowplan::{self, Forwarded};
use crate::instructions;
use crate::oauth::store::{self, Grant};
use crate::oauth::{OAuthError, Urls, now};

pub async fn handle(gateway: Section<Gateway>, raw: RawRequest) -> Response {
    let request = Request::from_http(raw);
    let urls = Urls::current();
    let Some(access_token) = request.bearer_token().map(str::to_owned) else {
        return unauthorized(&urls, false);
    };
    let grant = match grant_for(&access_token, &urls).await {
        Ok(Some(grant)) => grant,
        Ok(None) => return unauthorized(&urls, true),
        Err(error) => return OAuthError::from(error).into_response(),
    };
    let flowplan_token = match grant.flowplan_token() {
        Ok(token) => token,
        Err(error) => return OAuthError::from(error).into_response(),
    };

    let client_ip = request.ip().to_string();
    let (parts, body) = request.into_http().into_parts();

    // Only an `initialize` request is rewritten, and only when it is small enough to inspect;
    // everything else streams through untouched.
    let extra = instructions::load(&gateway).await;
    let inspect = extra.is_some()
        && parts.method == Method::POST
        && body
            .size_hint()
            .upper()
            .is_some_and(|size| size <= instructions::MAX_MESSAGE_BYTES as u64);
    let (body, initialize) = if inspect {
        match to_bytes(body, instructions::MAX_MESSAGE_BYTES).await {
            Ok(bytes) => {
                let initialize = instructions::is_initialize(&bytes);
                (Body::from(bytes), initialize)
            }
            Err(_) => {
                return Response::new(Json(json!({ "error": "invalid_request" }))).with_status(StatusCode::BAD_REQUEST);
            }
        }
    } else {
        (body, false)
    };

    let forwarded = flowplan::forward(
        &gateway,
        &flowplan_token,
        parts.method,
        parts.uri.query(),
        &parts.headers,
        &client_ip,
        body,
    )
    .await;
    match forwarded {
        Ok(Forwarded::Response(response)) => match extra.as_deref() {
            Some(extra) if initialize => Response::from_http(instructions::prepend(response, extra).await),
            _ => Response::from_http(response),
        },
        Ok(Forwarded::Unauthorized) => {
            // The FlowPlan token was deleted in FlowPlan: end this grant so the client signs in again.
            if let Err(error) = store::revoke_grant(&grant.id).await {
                return OAuthError::from(error).into_response();
            }
            unauthorized(&urls, true)
        }
        Err(error) => {
            tracing::warn!(%error, "could not forward an MCP request");
            Response::new(Json(json!({ "error": "upstream_unavailable" }))).with_status(StatusCode::BAD_GATEWAY)
        }
    }
}

async fn grant_for(access_token: &str, urls: &Urls) -> laravel::Result<Option<Grant>> {
    let Some(token) = store::token_for_access(access_token).await? else {
        return Ok(None);
    };
    if token.access_expires_at <= now() {
        return Ok(None);
    }
    let grant = store::active_grant(&token.grant_id).await?;
    Ok(grant.filter(|grant| urls.accepts_resource(&grant.resource)))
}

fn unauthorized(urls: &Urls, invalid_token: bool) -> Response {
    let error = if invalid_token { "invalid_token" } else { "unauthorized" };
    Response::new(Json(json!({ "error": error })))
        .with_status(StatusCode::UNAUTHORIZED)
        .with_header(header::WWW_AUTHENTICATE, urls.challenge(invalid_token))
        .with_header(header::CACHE_CONTROL, "no-store")
}
