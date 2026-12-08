use laravel::http::Response;

use super::{Page, page};
use crate::oauth::Urls;

pub async fn show() -> Response {
    let message = format!(
        "OAuth access to FlowPlan for MCP clients. Add {} as the server URL in your app.",
        Urls::current().resource()
    );
    page(
        Page {
            title: "FlowPlan MCP gateway",
            message: Some(&message),
            consent: None,
            error: None,
        },
        None,
    )
}
