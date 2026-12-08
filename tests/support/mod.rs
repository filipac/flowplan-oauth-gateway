//! A fake FlowPlan MCP endpoint and helpers that walk through the OAuth flow.

use std::sync::OnceLock;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub const FLOWPLAN_TOKEN: &str = "fp_valid_test_token_0123456789";
pub const REDIRECT_URI: &str = "https://chatgpt.com/connector_platform_oauth_redirect";
pub const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
pub const RESOURCE: &str = "https://gateway.test/mcp";
pub const ISSUER: &str = "https://gateway.test";

pub const FLOWPLAN_INSTRUCTIONS: &str = "FlowPlan's own instructions.";
pub const GATEWAY_INSTRUCTIONS: &str = "Look up shared memories first.";

/// The application, talking to the fake FlowPlan.
pub fn gateway() -> Application {
    app::testing::configure()
        .with_env("FLOWPLAN_MCP_URL", flowplan_url())
        .with_env("FLOWPLAN_HOST", "flowplan.test")
        .create()
}

/// The application with an instructions file for MCP clients.
pub fn gateway_with_instructions() -> Application {
    static FILE: OnceLock<String> = OnceLock::new();
    let path = FILE.get_or_init(|| {
        let path = std::env::temp_dir().join(format!("gateway-instructions-{}.md", std::process::id()));
        std::fs::write(&path, format!("{GATEWAY_INSTRUCTIONS}\n")).unwrap();
        path.to_string_lossy().into_owned()
    });
    app::testing::configure()
        .with_env("FLOWPLAN_MCP_URL", flowplan_url())
        .with_env("FLOWPLAN_HOST", "flowplan.test")
        .with_env("MCP_INSTRUCTIONS_FILE", path.as_str())
        .create()
}

pub async fn initialize(app: &Application, access_token: &str) -> TestResponse {
    app.post("/mcp")
        .token(access_token)
        .json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "test", "version": "1" },
            },
        }))
        .await
}

pub fn challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

pub async fn register(app: &Application, auth_method: &str) -> Value {
    app.post("/register")
        .json(json!({
            "client_name": "ChatGPT",
            "redirect_uris": [REDIRECT_URI],
            "grant_types": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_method": auth_method,
        }))
        .await
        .assert_created()
        .json()
}

pub fn authorize_url(client_id: &str, extra: &[(&str, &str)]) -> String {
    let challenge = challenge(VERIFIER);
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query
        .append_pair("response_type", "code")
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", REDIRECT_URI)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("state", "state-123")
        .append_pair("resource", RESOURCE);
    for (name, value) in extra {
        query.append_pair(name, value);
    }
    format!("/authorize?{}", query.finish())
}

/// Open the consent page and return the pending request's ID from the form.
pub async fn consent(app: &Application, client_id: &str) -> String {
    let page = app.get(authorize_url(client_id, &[])).await.assert_ok().text();
    let marker = r#"name="request" value=""#;
    let start = page.find(marker).expect("the consent form has a request field") + marker.len();
    page[start..start + page[start..].find('"').unwrap()].to_owned()
}

/// Approve with the FlowPlan token; return the redirect's query parameters.
pub async fn approve(app: &Application, request_id: &str) -> Vec<(String, String)> {
    let response = app
        .post("/authorize")
        .form([
            ("request", request_id),
            ("token", FLOWPLAN_TOKEN),
            ("decision", "allow"),
        ])
        .await;
    response.assert_status(303);
    redirect_query(response.header("location").expect("a redirect"))
}

pub fn redirect_query(location: &str) -> Vec<(String, String)> {
    let url = url::Url::parse(location).expect("an absolute redirect");
    assert!(
        location.starts_with(REDIRECT_URI),
        "redirects to the client: {location}"
    );
    url.query_pairs()
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect()
}

pub fn param<'a>(params: &'a [(String, String)], name: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

pub async fn exchange(app: &Application, client_id: &str, code: &str) -> TestResponse {
    app.post("/token")
        .form([
            ("grant_type", "authorization_code"),
            ("client_id", client_id),
            ("code", code),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", VERIFIER),
        ])
        .await
}

pub async fn refresh(app: &Application, client_id: &str, refresh_token: &str) -> TestResponse {
    app.post("/token")
        .form([
            ("grant_type", "refresh_token"),
            ("client_id", client_id),
            ("refresh_token", refresh_token),
        ])
        .await
}

/// Register a public client and run the whole flow; returns (client_id, token response).
pub async fn connect(app: &Application) -> (String, Value) {
    let client_id = register(app, "none").await["client_id"].as_str().unwrap().to_owned();
    let request_id = consent(app, &client_id).await;
    let redirect = approve(app, &request_id).await;
    let code = param(&redirect, "code").expect("a code").to_owned();
    let tokens = exchange(app, &client_id, &code).await.assert_ok().json();
    (client_id, tokens)
}

pub async fn call_mcp(app: &Application, access_token: &str) -> TestResponse {
    app.post("/mcp")
        .token(access_token)
        .header("mcp-session-id", "client-session")
        .json(json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }))
        .await
}

/// The fake FlowPlan's URL, started once per test binary.
pub fn flowplan_url() -> &'static str {
    static URL: OnceLock<String> = OnceLock::new();
    URL.get_or_init(|| {
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                sender.send(listener.local_addr().unwrap()).unwrap();
                loop {
                    let (stream, _) = listener.accept().await.unwrap();
                    tokio::spawn(answer(stream));
                }
            });
        });
        format!("http://{}/api/mcp", receiver.recv().unwrap())
    })
}

/// Answer like FlowPlan's MCP endpoint: 401 for any token but `FLOWPLAN_TOKEN`; otherwise echo
/// the request so tests can see what the gateway forwarded.
async fn answer(mut stream: TcpStream) {
    let Some((request_line, headers, body)) = read_request(&mut stream).await else {
        return;
    };
    let header = |name: &str| {
        headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.clone())
    };
    let authorized = header("authorization").as_deref() == Some(&format!("Bearer {FLOWPLAN_TOKEN}"));
    let initialize = String::from_utf8_lossy(&body).contains(r#""method":"initialize""#);
    let (status, extra, payload) = if authorized && initialize {
        let result = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "protocolVersion": "2025-06-18",
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "flowplan", "version": "test" },
                "instructions": FLOWPLAN_INSTRUCTIONS,
            },
        });
        ("200 OK", "Mcp-Session-Id: flowplan-session\r\n", result.to_string())
    } else if authorized {
        let echo = json!({
            "request": request_line,
            "authorization": header("authorization"),
            "host": header("host"),
            "x_forwarded_for": header("x-forwarded-for"),
            "mcp_session_id": header("mcp-session-id"),
            "cookie": header("cookie"),
            "body": String::from_utf8_lossy(&body),
        });
        ("200 OK", "Mcp-Session-Id: flowplan-session\r\n", echo.to_string())
    } else {
        (
            "401 Unauthorized",
            "WWW-Authenticate: Bearer realm=\"flowplan\"\r\n",
            r#"{"error":"unauthorized"}"#.to_owned(),
        )
    };
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
}

type Headers = Vec<(String, String)>;

async fn read_request(stream: &mut TcpStream) -> Option<(String, Headers, Vec<u8>)> {
    let mut buffer = Vec::new();
    let head_end = loop {
        if let Some(position) = find(&buffer, b"\r\n\r\n") {
            break position + 4;
        }
        read_more(stream, &mut buffer).await?;
    };
    let head = String::from_utf8_lossy(&buffer[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let request_line = lines.next()?.to_owned();
    let headers: Headers = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_owned()))
        .collect();
    let mut body = buffer[head_end..].to_vec();
    let length = headers
        .iter()
        .find(|(name, _)| name == "content-length")
        .and_then(|(_, value)| value.parse::<usize>().ok());
    let chunked = headers
        .iter()
        .any(|(name, value)| name == "transfer-encoding" && value.contains("chunked"));
    if let Some(length) = length {
        while body.len() < length {
            read_more(stream, &mut body).await?;
        }
    } else if chunked {
        while !body.ends_with(b"0\r\n\r\n") {
            read_more(stream, &mut body).await?;
        }
        body = dechunk(&body);
    }
    Some((request_line, headers, body))
}

async fn read_more(stream: &mut TcpStream, buffer: &mut Vec<u8>) -> Option<()> {
    let mut chunk = [0u8; 8192];
    match stream.read(&mut chunk).await {
        Ok(0) | Err(_) => None,
        Ok(read) => {
            buffer.extend_from_slice(&chunk[..read]);
            Some(())
        }
    }
}

fn dechunk(mut input: &[u8]) -> Vec<u8> {
    let mut output = Vec::new();
    while let Some(line_end) = find(input, b"\r\n") {
        let size = usize::from_str_radix(String::from_utf8_lossy(&input[..line_end]).trim(), 16).unwrap_or(0);
        if size == 0 {
            break;
        }
        let start = line_end + 2;
        output.extend_from_slice(&input[start..start + size]);
        input = &input[start + size + 2..];
    }
    output
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|window| window == needle)
}
