use laravel::http::{Json, Response, StatusCode, header};
use serde_json::json;

/// An OAuth error response (RFC 6749 section 5.2).
#[derive(Debug)]
pub struct OAuthError {
    status: StatusCode,
    code: &'static str,
    description: &'static str,
    retry_after: Option<u64>,
}

impl OAuthError {
    fn new(status: StatusCode, code: &'static str, description: &'static str) -> Self {
        Self {
            status,
            code,
            description,
            retry_after: None,
        }
    }

    pub fn request(description: &'static str) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_request", description)
    }

    pub fn client() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "Client authentication failed.",
        )
    }

    pub fn grant(description: &'static str) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_grant", description)
    }

    pub fn target() -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "invalid_target",
            "The resource is not served by this gateway.",
        )
    }

    pub fn unsupported_grant() -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "Only authorization_code and refresh_token are supported.",
        )
    }

    pub fn metadata(code: &'static str, description: &'static str) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, description)
    }

    pub fn limited(retry_after: u64) -> Self {
        Self {
            retry_after: Some(retry_after),
            ..Self::new(
                StatusCode::TOO_MANY_REQUESTS,
                "slow_down",
                "Too many requests. Try again later.",
            )
        }
    }

    pub fn unavailable() -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            "FlowPlan could not be reached. Try again later.",
        )
    }

    pub fn server() -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "The gateway failed to handle the request.",
        )
    }

    pub fn is_limited(&self) -> bool {
        self.retry_after.is_some()
    }

    pub fn into_response(self) -> Response {
        let response = Response::new(Json(json!({
            "error": self.code,
            "error_description": self.description,
        })))
        .with_status(self.status)
        .with_header(header::CACHE_CONTROL, "no-store")
        .with_header(header::PRAGMA, "no-cache");
        match self.retry_after {
            Some(seconds) => response.with_header(header::RETRY_AFTER, seconds.to_string()),
            None => response,
        }
    }
}

impl From<laravel::Error> for OAuthError {
    fn from(error: laravel::Error) -> Self {
        tracing::error!(%error, "gateway request failed");
        Self::server()
    }
}
