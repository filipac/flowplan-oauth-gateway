use laravel::config;
use laravel::config::cors::{Allowed, Cors};
use laravel::http::header::{self, HeaderName};
use laravel::time::ToSpan;

// Browser-based MCP clients call discovery, registration, token and MCP endpoints cross-origin.
// No cookies are involved, so any origin may call them without credentials.
#[config::section]
fn cors() -> Cors {
    Cors {
        paths: vec![
            ".well-known/*".to_owned(),
            "register".to_owned(),
            "token".to_owned(),
            "mcp".to_owned(),
        ],
        methods: Allowed::Any,
        origins: Allowed::Any,
        origin_patterns: Vec::new(),
        headers: Allowed::Any,
        exposed_headers: vec![HeaderName::from_static("mcp-session-id"), header::WWW_AUTHENTICATE],
        max_age: Some(86400.seconds().into()),
        credentials: false,
    }
}
