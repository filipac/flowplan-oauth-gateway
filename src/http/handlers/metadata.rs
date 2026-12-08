use laravel::http::{Json, Response, header};
use serde_json::Value;

use crate::oauth::Urls;

/// RFC 9728 protected resource metadata.
pub async fn protected_resource() -> Response {
    public(Urls::current().protected_resource())
}

/// RFC 8414 authorization server metadata.
pub async fn authorization_server() -> Response {
    public(Urls::current().authorization_server())
}

fn public(metadata: Value) -> Response {
    Response::new(Json(metadata)).with_header(header::CACHE_CONTROL, "public, max-age=300")
}
