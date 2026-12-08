//! The authorization endpoint: the consent page where the user pastes a FlowPlan API token.

use std::collections::BTreeMap;

use laravel::axum::extract::Request as RawRequest;
use laravel::config::Section;
use laravel::http::{Redirect, Request, Response, StatusCode, header};
use laravel::rate_limit::Limit;
use url::Url;

use super::{Consent, FORM, Page, body, error_page, page, throttle};
use crate::config::Gateway;
use crate::flowplan;
use crate::oauth::store::{self, Client, PendingRequest};
use crate::oauth::{REQUEST_SECONDS, Urls, after, parameters, redirect_url, secret, valid_code_challenge};

type Parameters = BTreeMap<String, String>;

/// `GET /authorize`: validate the request and show the consent page.
pub async fn show(raw: RawRequest) -> Response {
    let request = Request::from_http(raw);
    let query = request.uri().query().unwrap_or_default().to_owned();
    let Ok(params) = parameters(query.as_bytes()) else {
        return error_page(StatusCode::BAD_REQUEST, "The authorization request is malformed.");
    };
    begin(&params).await.unwrap_or_else(server_error)
}

async fn begin(params: &Parameters) -> laravel::Result<Response> {
    let urls = Urls::current();
    let Some(client) = store::client(param(params, "client_id").unwrap_or_default()).await? else {
        return Ok(error_page(
            StatusCode::BAD_REQUEST,
            "Unknown client. Remove the connection in your app and add it again.",
        ));
    };
    let redirect_uri = match param(params, "redirect_uri") {
        Some(uri) => uri.to_owned(),
        None if client.redirect_uris.len() == 1 => client.redirect_uris[0].clone(),
        None => String::new(),
    };
    if !client.redirect_uris.contains(&redirect_uri) {
        return Ok(error_page(
            StatusCode::BAD_REQUEST,
            "This redirect address is not registered for the client.",
        ));
    }

    // From here on the redirect URI is trusted, so errors go back to the client (RFC 6749 4.1.2.1).
    let state = param(params, "state");
    let fail = |error: &str, description: &str| {
        found(redirect_url(
            &redirect_uri,
            &urls.issuer,
            &[
                ("error", Some(error)),
                ("error_description", Some(description)),
                ("state", state),
            ],
        ))
    };
    if param(params, "response_type") != Some("code") {
        return Ok(fail(
            "unsupported_response_type",
            "Only the code response type is supported.",
        ));
    }
    let challenge = param(params, "code_challenge").unwrap_or_default();
    if param(params, "code_challenge_method") != Some("S256") || !valid_code_challenge(challenge) {
        return Ok(fail("invalid_request", "PKCE with S256 is required."));
    }
    let resource = param(params, "resource").map_or_else(|| urls.resource(), str::to_owned);
    if !urls.accepts_resource(&resource) {
        return Ok(fail("invalid_target", "The resource is not served by this gateway."));
    }

    let pending = PendingRequest {
        id: secret(""),
        client_id: client.id.clone(),
        redirect_uri,
        state: state.map(str::to_owned),
        code_challenge: challenge.to_owned(),
        resource,
        expires_at: after(REQUEST_SECONDS),
    };
    store::create_request(&pending).await?;
    Ok(consent(&client, &pending, None))
}

/// `POST /authorize`: the user's decision.
pub async fn store(gateway: Section<Gateway>, raw: RawRequest) -> Response {
    let request = Request::from_http(raw);
    if let Err(error) = throttle("authorize", &request, Limit::per_minute(10)).await {
        return if error.is_limited() {
            error_page(
                StatusCode::TOO_MANY_REQUESTS,
                "Too many attempts. Wait a minute and try again.",
            )
        } else {
            error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Something went wrong. Try again from your app.",
            )
        };
    }
    let form = match body(request, FORM).await.and_then(|body| parameters(&body)) {
        Ok(form) => form,
        Err(_) => return error_page(StatusCode::BAD_REQUEST, "The form could not be read."),
    };
    decide(&gateway, &form).await.unwrap_or_else(server_error)
}

async fn decide(gateway: &Gateway, form: &Parameters) -> laravel::Result<Response> {
    let urls = Urls::current();
    let expired = || {
        error_page(
            StatusCode::BAD_REQUEST,
            "This sign-in request expired. Start again from your app.",
        )
    };
    let Some(pending) = store::request(param(form, "request").unwrap_or_default()).await? else {
        return Ok(expired());
    };
    let Some(client) = store::client(&pending.client_id).await? else {
        return Ok(expired());
    };
    let state = pending.state.as_deref();

    if param(form, "decision") != Some("allow") {
        store::forget_request(&pending.id).await?;
        return Ok(see_other(redirect_url(
            &pending.redirect_uri,
            &urls.issuer,
            &[("error", Some("access_denied")), ("state", state)],
        )));
    }

    let token = param(form, "token").unwrap_or_default().trim();
    if !looks_like_token(token) {
        return Ok(consent(
            &client,
            &pending,
            Some("That does not look like a FlowPlan API token."),
        ));
    }
    match flowplan::accepts(gateway, token).await {
        Ok(true) => {}
        Ok(false) => return Ok(consent(&client, &pending, Some("FlowPlan did not accept this token."))),
        Err(error) => {
            tracing::warn!(%error, "could not check a FlowPlan token");
            return Ok(consent(
                &client,
                &pending,
                Some("FlowPlan could not be reached. Try again in a moment."),
            ));
        }
    }

    let code = store::approve(&pending, token).await?;
    tracing::info!(client_id = client.id, "authorized OAuth client");
    Ok(see_other(redirect_url(
        &pending.redirect_uri,
        &urls.issuer,
        &[("code", Some(&code)), ("state", state)],
    )))
}

fn consent(client: &Client, pending: &PendingRequest, error: Option<&str>) -> Response {
    let target = Url::parse(&pending.redirect_uri).expect("redirect URIs are validated at registration");
    let host = target.host_str().unwrap_or_default();
    let response = page(
        Page {
            title: "Connect to FlowPlan",
            message: None,
            consent: Some(Consent {
                client_name: &client.name,
                redirect_host: host,
                request_id: &pending.id,
            }),
            error,
        },
        Some(&target.origin().ascii_serialization()),
    );
    if error.is_some() {
        response.with_status(StatusCode::BAD_REQUEST)
    } else {
        response
    }
}

fn looks_like_token(token: &str) -> bool {
    (16..=256).contains(&token.len())
        && token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-.".contains(&byte))
}

fn param<'a>(params: &'a Parameters, name: &str) -> Option<&'a str> {
    params.get(name).map(String::as_str)
}

fn found(location: String) -> Response {
    no_store(Response::new(Redirect::to(location)))
}

fn see_other(location: String) -> Response {
    no_store(Response::new(Redirect::to(location).status(StatusCode::SEE_OTHER)))
}

fn no_store(response: Response) -> Response {
    response.with_header(header::CACHE_CONTROL, "no-store")
}

fn server_error(error: laravel::Error) -> Response {
    tracing::error!(%error, "authorization request failed");
    error_page(
        StatusCode::INTERNAL_SERVER_ERROR,
        "Something went wrong. Try again from your app.",
    )
}
