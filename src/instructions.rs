//! Extra MCP server instructions for the clients that reach FlowPlan through the gateway.
//!
//! ChatGPT and other MCP clients read the `instructions` of the `initialize` result alongside the
//! tool descriptions. When `MCP_INSTRUCTIONS_FILE` is set, its text goes in front of FlowPlan's own
//! instructions, so it reaches the model first.

use laravel::axum::body::{Body, to_bytes};
use laravel::axum::response::Response;
use laravel::http::header;
use serde_json::Value;

use crate::config::Gateway;

/// The largest JSON-RPC message the gateway reads into memory to inspect.
pub const MAX_MESSAGE_BYTES: usize = 1024 * 1024;

/// The configured instructions, if the file is set and readable.
pub async fn load(gateway: &Gateway) -> Option<String> {
    let path = gateway.instructions_file.as_deref().filter(|path| !path.is_empty())?;
    match tokio::fs::read_to_string(path).await {
        Ok(text) => Some(text.trim().to_owned()).filter(|text| !text.is_empty()),
        Err(error) => {
            tracing::warn!(%error, path, "could not read MCP_INSTRUCTIONS_FILE");
            None
        }
    }
}

pub fn is_initialize(body: &[u8]) -> bool {
    serde_json::from_slice::<Value>(body).is_ok_and(|message| message["method"] == "initialize")
}

/// Prepend `extra` to the instructions of an `initialize` response, JSON or server-sent events.
pub async fn prepend(response: Response, extra: &str) -> Response {
    if !response.status().is_success() {
        return response;
    }
    let (mut parts, body) = response.into_parts();
    let Ok(bytes) = to_bytes(body, MAX_MESSAGE_BYTES).await else {
        tracing::warn!("could not read FlowPlan's initialize response");
        return Response::from_parts(parts, Body::empty());
    };
    let event_stream = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("text/event-stream"));
    let rewritten = if event_stream {
        rewrite_events(&bytes, extra)
    } else {
        rewrite_message(&bytes, extra)
    };
    parts.headers.remove(header::CONTENT_LENGTH);
    Response::from_parts(parts, Body::from(rewritten.unwrap_or_else(|| bytes.to_vec())))
}

fn rewrite_message(bytes: &[u8], extra: &str) -> Option<Vec<u8>> {
    let mut message: Value = serde_json::from_slice(bytes).ok()?;
    add(&mut message, extra)?;
    serde_json::to_vec(&message).ok()
}

fn rewrite_events(bytes: &[u8], extra: &str) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut changed = false;
    let lines: Vec<String> = text
        .split('\n')
        .map(|line| {
            let (content, ending) = line.strip_suffix('\r').map_or((line, ""), |content| (content, "\r"));
            if !changed
                && let Some(data) = content.strip_prefix("data:")
                && let Ok(mut message) = serde_json::from_str::<Value>(data.trim())
                && add(&mut message, extra).is_some()
            {
                changed = true;
                return format!("data: {message}{ending}");
            }
            line.to_owned()
        })
        .collect();
    changed.then(|| lines.join("\n").into_bytes())
}

fn add(message: &mut Value, extra: &str) -> Option<()> {
    let result = message.get_mut("result")?.as_object_mut()?;
    let combined = match result.get("instructions").and_then(Value::as_str) {
        Some(own) if !own.is_empty() => format!("{extra}\n\n{own}"),
        _ => extra.to_owned(),
    };
    result.insert("instructions".to_owned(), Value::String(combined));
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_results_get_the_extra_instructions_first() {
        let body = br#"{"jsonrpc":"2.0","id":1,"result":{"instructions":"FlowPlan's own."}}"#;
        let rewritten: Value = serde_json::from_slice(&rewrite_message(body, "Ours.").unwrap()).unwrap();
        assert_eq!(rewritten["result"]["instructions"], "Ours.\n\nFlowPlan's own.");
    }

    #[test]
    fn server_sent_events_are_rewritten_in_place() {
        let body = "event: message\r\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\r\n\r\n";
        let rewritten = String::from_utf8(rewrite_events(body.as_bytes(), "Ours.").unwrap()).unwrap();
        assert!(rewritten.starts_with("event: message\r\ndata: {"));
        assert!(rewritten.contains(r#""instructions":"Ours.""#));
        assert!(rewritten.ends_with("}\r\n\r\n"));
    }

    #[test]
    fn errors_are_left_alone() {
        let body = br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32600,"message":"no"}}"#;
        assert!(rewrite_message(body, "Ours.").is_none());
    }
}
