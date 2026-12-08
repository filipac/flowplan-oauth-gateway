use laravel::http::middleware::{LimitBody, Timeout};
use laravel::prelude::*;

use crate::http::handlers::{authorization, home, mcp, metadata, registration, token};

pub fn routes(route: &mut Router) {
    route.get("/", home::show);

    route.get("/.well-known/oauth-protected-resource", metadata::protected_resource);
    route.get(
        "/.well-known/oauth-protected-resource/mcp",
        metadata::protected_resource,
    );
    route.get(
        "/.well-known/oauth-authorization-server",
        metadata::authorization_server,
    );

    route.post("/register", registration::store);
    route.get("/authorize", authorization::show);
    route.post("/authorize", authorization::store);
    route.post("/token", token::store);

    // MCP streams (server-sent events) stay open, and tool calls may upload files.
    route
        .any("/mcp", mcp::handle)
        .middleware(Timeout::none())
        .middleware(LimitBody::megabytes(100));

    route.fallback(async || laravel::abort(404));
}
