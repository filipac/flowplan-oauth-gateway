//! The upstream FlowPlan MCP endpoint: token checks and the streaming proxy.

use std::sync::LazyLock;
use std::time::Duration;

use laravel::axum::body::Body;
use laravel::http::client::reqwest;
use laravel::http::header::HeaderName;
use laravel::http::{HeaderMap, HeaderValue, Method, StatusCode, header};

use crate::config::Gateway;

const USER_AGENT: &str = "flowplan-oauth-gateway/0.1";

/// Request headers an MCP client may pass through to FlowPlan. Everything else, including the
/// client's own `Authorization`, cookies and forwarding headers, is dropped.
const FORWARDED_REQUEST_HEADERS: [&str; 5] = [
    "accept",
    "content-type",
    "last-event-id",
    "mcp-protocol-version",
    "mcp-session-id",
];

/// Hop-by-hop response headers, plus FlowPlan's own auth challenge (the gateway sends its own).
const DROPPED_RESPONSE_HEADERS: [&str; 6] = [
    "connection",
    "keep-alive",
    "transfer-encoding",
    "upgrade",
    "www-authenticate",
    "set-cookie",
];

static CLIENT: LazyLock<reqwest::Client> = LazyLock::new(|| {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .build()
        .expect("the HTTP client builds")
});

#[derive(Debug, thiserror::Error)]
pub enum Unreachable {
    #[error("FlowPlan could not be reached: {0}")]
    Transport(#[from] reqwest::Error),
    #[error("FlowPlan answered {0}")]
    Status(StatusCode),
}

/// Whether FlowPlan accepts this API token, judged by an MCP `initialize` request.
pub async fn accepts(gateway: &Gateway, token: &str) -> Result<bool, Unreachable> {
    let initialize = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": { "name": "flowplan-oauth-gateway", "version": "0.1" },
        },
    });
    let response = request(gateway, Method::POST, token)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .timeout(Duration::from_secs(15))
        .body(initialize.to_string())
        .send()
        .await?;
    if let Some(session) = response.headers().get("mcp-session-id").cloned() {
        close_session(gateway, token, session);
    }
    match response.status() {
        status if status.is_success() => Ok(true),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Ok(false),
        status => Err(Unreachable::Status(status)),
    }
}

fn close_session(gateway: &Gateway, token: &str, session: HeaderValue) {
    let close = request(gateway, Method::DELETE, token).header("mcp-session-id", session);
    tokio::spawn(async move {
        let _ = close.send().await;
    });
}

/// What FlowPlan answered to a forwarded request.
pub enum Forwarded {
    Response(laravel::axum::response::Response),
    /// FlowPlan rejected the stored token, e.g. because it was deleted in FlowPlan.
    Unauthorized,
}

/// Stream an MCP request to FlowPlan as the grant's FlowPlan user, and stream the answer back.
pub async fn forward(
    gateway: &Gateway,
    token: &str,
    method: Method,
    query: Option<&str>,
    headers: &HeaderMap,
    client_ip: &str,
    body: Body,
) -> Result<Forwarded, Unreachable> {
    let mut upstream = request_to(gateway, method, token, query);
    for name in FORWARDED_REQUEST_HEADERS {
        if let Some(value) = headers.get(name) {
            upstream = upstream.header(name, value);
        }
    }
    let response = upstream
        .header("x-forwarded-for", client_ip)
        .header("x-forwarded-proto", "https")
        .body(reqwest::Body::wrap_stream(body.into_data_stream()))
        .send()
        .await?;
    if response.status() == StatusCode::UNAUTHORIZED {
        return Ok(Forwarded::Unauthorized);
    }

    let mut builder = laravel::axum::response::Response::builder().status(response.status());
    for (name, value) in response.headers() {
        if !DROPPED_RESPONSE_HEADERS.contains(&name.as_str()) {
            builder = builder.header(name, value);
        }
    }
    let streamed = builder
        // Server-sent events must reach the client as they arrive.
        .header(HeaderName::from_static("x-accel-buffering"), "no")
        .body(Body::from_stream(response.bytes_stream()))
        .expect("a response built from a valid upstream response");
    Ok(Forwarded::Response(streamed))
}

fn request(gateway: &Gateway, method: Method, token: &str) -> reqwest::RequestBuilder {
    request_to(gateway, method, token, None)
}

fn request_to(gateway: &Gateway, method: Method, token: &str, query: Option<&str>) -> reqwest::RequestBuilder {
    let url = match query {
        Some(query) if !query.is_empty() => format!("{}?{query}", gateway.flowplan_mcp_url),
        _ => gateway.flowplan_mcp_url.clone(),
    };
    let mut builder = CLIENT
        .request(method, url)
        .bearer_auth(token)
        .header(header::USER_AGENT, USER_AGENT);
    if let Some(host) = gateway.flowplan_host.as_deref().filter(|host| !host.is_empty()) {
        builder = builder.header(header::HOST, host);
    }
    builder
}
