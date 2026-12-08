pub mod authorization;
pub mod home;
pub mod mcp;
pub mod metadata;
pub mod registration;
pub mod token;

use std::time::Duration;

use laravel::axum::body::{Bytes, to_bytes};
use laravel::http::{Request, Response, header};
use laravel::rate_limit::{self, Limit};
use serde::Serialize;

use crate::oauth::OAuthError;

const MAX_INPUT_BYTES: usize = 16 * 1024;
pub const FORM: &str = "application/x-www-form-urlencoded";

/// Read a small request body of the given media type.
pub async fn body(request: Request, media_type: &str) -> Result<Bytes, OAuthError> {
    let matches = request.header(header::CONTENT_TYPE).is_some_and(|content_type| {
        content_type
            .split(';')
            .next()
            .is_some_and(|kind| kind.trim().eq_ignore_ascii_case(media_type))
    });
    if !matches {
        return Err(OAuthError::request("The request has an unsupported content type."));
    }
    to_bytes(request.into_http().into_body(), MAX_INPUT_BYTES)
        .await
        .map_err(|_| OAuthError::request("The request body is too large or unreadable."))
}

/// Count an attempt against a per-client-address limit.
pub async fn throttle(action: &str, request: &Request, limit: Limit) -> Result<(), OAuthError> {
    let key = format!("gateway:{action}:{}", request.ip());
    if let Err(over) = rate_limit::attempt(&key, limit).await? {
        let seconds = Duration::from(over.retry_after()).as_secs().max(1);
        return Err(OAuthError::limited(seconds));
    }
    Ok(())
}

#[derive(Serialize)]
pub struct Page<'a> {
    pub title: &'a str,
    pub message: Option<&'a str>,
    pub consent: Option<Consent<'a>>,
    pub error: Option<&'a str>,
}

#[derive(Serialize)]
pub struct Consent<'a> {
    pub client_name: &'a str,
    pub redirect_host: &'a str,
    pub request_id: &'a str,
}

/// Render an HTML page with headers that keep it out of frames, caches and referrers.
/// `form_origin` is where the consent form may send the browser after a decision.
pub fn page(page: Page<'_>, form_origin: Option<&str>) -> Response {
    let form_action = form_origin.map_or_else(|| "'self'".to_owned(), |origin| format!("'self' {origin}"));
    Response::new(laravel::view("gateway::page", page))
        .with_header(header::CACHE_CONTROL, "no-store")
        .with_header(header::X_FRAME_OPTIONS, "DENY")
        .with_header(header::REFERRER_POLICY, "no-referrer")
        .with_header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .with_header(
            header::CONTENT_SECURITY_POLICY,
            format!(
                "default-src 'none'; style-src 'unsafe-inline'; form-action {form_action}; frame-ancestors 'none'; base-uri 'none'"
            ),
        )
}

/// An error page for requests that must not be redirected back to the client.
pub fn error_page(status: laravel::http::StatusCode, message: &str) -> Response {
    page(
        Page {
            title: "Can't continue",
            message: Some(message),
            consent: None,
            error: None,
        },
        None,
    )
    .with_status(status)
}
