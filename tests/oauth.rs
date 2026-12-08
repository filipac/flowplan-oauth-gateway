mod support;

use laravel::db::{self, col};
use laravel::testing::prelude::*;
use support::*;

#[laravel::test(app = gateway)]
async fn discovery_documents_describe_the_gateway(app: Application) {
    app.get("/.well-known/oauth-protected-resource/mcp")
        .await
        .assert_ok()
        .assert_json_path("resource", RESOURCE)
        .assert_json_path("authorization_servers.0", ISSUER);

    app.get("/.well-known/oauth-authorization-server")
        .await
        .assert_ok()
        .assert_json_path("issuer", ISSUER)
        .assert_json_path("code_challenge_methods_supported", json!(["S256"]))
        .assert_json_path("authorization_response_iss_parameter_supported", true)
        .assert_json_path("registration_endpoint", "https://gateway.test/register");
}

#[laravel::test(app = gateway)]
async fn mcp_requires_an_access_token(app: Application) {
    app.post("/mcp")
        .json(json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
        .await
        .assert_status(401)
        .assert_header_contains(
            "www-authenticate",
            r#"resource_metadata="https://gateway.test/.well-known/oauth-protected-resource/mcp""#,
        );

    app.post("/mcp")
        .token("fpg_at_not-a-real-token")
        .await
        .assert_status(401)
        .assert_header_contains("www-authenticate", r#"error="invalid_token""#);
}

#[laravel::test(app = gateway)]
async fn registration_only_allows_known_redirect_hosts(app: Application) {
    for uri in [
        "https://evil.example/callback",
        "https://chatgpt.com.evil.example/callback",
        "http://chatgpt.com/callback",
        "javascript:alert(1)",
    ] {
        app.post("/register")
            .json(json!({ "redirect_uris": [uri], "token_endpoint_auth_method": "none" }))
            .await
            .assert_status(400)
            .assert_json_path("error", "invalid_redirect_uri");
    }

    app.post("/register")
        .json(json!({ "redirect_uris": ["http://localhost:6274/callback"], "token_endpoint_auth_method": "none" }))
        .await
        .assert_created();
}

#[laravel::test(app = gateway)]
async fn a_client_reaches_flowplan_with_the_flowplan_token(app: Application) {
    let (_, tokens) = connect(&app).await;
    let access_token = tokens["access_token"].as_str().unwrap();
    assert_eq!(tokens["token_type"], "Bearer");

    let response = call_mcp(&app, access_token).await;
    response.assert_ok().assert_header("mcp-session-id", "flowplan-session");
    let echo = response.json();
    assert_eq!(echo["authorization"], format!("Bearer {FLOWPLAN_TOKEN}"));
    assert_eq!(echo["host"], "flowplan.test");
    assert_eq!(echo["mcp_session_id"], "client-session");
    assert!(echo["body"].as_str().unwrap().contains("tools/list"));
    assert!(
        !echo.to_string().contains(access_token),
        "the gateway's token never reaches FlowPlan"
    );
}

#[laravel::test(app = gateway)]
async fn the_consent_page_is_locked_down(app: Application) {
    let client_id = register(&app, "none").await["client_id"].as_str().unwrap().to_owned();
    app.get(authorize_url(&client_id, &[]))
        .await
        .assert_ok()
        .assert_see("ChatGPT")
        .assert_see("chatgpt.com")
        .assert_header("x-frame-options", "DENY")
        .assert_header("cache-control", "no-store")
        .assert_header_contains("content-security-policy", "frame-ancestors 'none'")
        .assert_header_contains("content-security-policy", "form-action 'self' https://chatgpt.com");
}

#[laravel::test(app = gateway)]
async fn bad_authorization_requests_never_redirect_to_unknown_places(app: Application) {
    app.get(authorize_url("fpg_client_unknown", &[]))
        .await
        .assert_status(400)
        .assert_see("Unknown client");

    let client_id = register(&app, "none").await["client_id"].as_str().unwrap().to_owned();
    let elsewhere = authorize_url(&client_id, &[]).replace(
        "connector_platform_oauth_redirect",
        "connector_platform_oauth_redirect_evil",
    );
    app.get(&elsewhere)
        .await
        .assert_status(400)
        .assert_see("not registered");
}

#[laravel::test(app = gateway)]
async fn pkce_is_required(app: Application) {
    let client_id = register(&app, "none").await["client_id"].as_str().unwrap().to_owned();
    let without_pkce =
        authorize_url(&client_id, &[]).replace("code_challenge_method=S256", "code_challenge_method=plain");
    let response = app.get(&without_pkce).await;
    response.assert_status(302);
    let redirect = redirect_query(response.header("location").unwrap());
    assert_eq!(param(&redirect, "error"), Some("invalid_request"));
    assert_eq!(param(&redirect, "state"), Some("state-123"));
    assert_eq!(param(&redirect, "iss"), Some(ISSUER));
}

#[laravel::test(app = gateway)]
async fn a_token_flowplan_rejects_shows_the_form_again(app: Application) {
    let client_id = register(&app, "none").await["client_id"].as_str().unwrap().to_owned();
    let request_id = consent(&app, &client_id).await;
    app.post("/authorize")
        .form([
            ("request", request_id.as_str()),
            ("token", "fp_wrong_token_0123456789"),
            ("decision", "allow"),
        ])
        .await
        .assert_status(400)
        .assert_see("FlowPlan did not accept this token.");

    let redirect = approve(&app, &request_id).await;
    assert!(
        param(&redirect, "code").is_some(),
        "the same request can still be approved"
    );
}

#[laravel::test(app = gateway)]
async fn denying_tells_the_client(app: Application) {
    let client_id = register(&app, "none").await["client_id"].as_str().unwrap().to_owned();
    let request_id = consent(&app, &client_id).await;
    let response = app
        .post("/authorize")
        .form([("request", request_id.as_str()), ("decision", "deny")])
        .await;
    response.assert_status(303);
    let redirect = redirect_query(response.header("location").unwrap());
    assert_eq!(param(&redirect, "error"), Some("access_denied"));
    assert_eq!(param(&redirect, "state"), Some("state-123"));
    assert_eq!(param(&redirect, "iss"), Some(ISSUER));
    assert_eq!(param(&redirect, "code"), None);
}

#[laravel::test(app = gateway)]
async fn the_code_needs_the_right_verifier(app: Application) {
    let client_id = register(&app, "none").await["client_id"].as_str().unwrap().to_owned();
    let request_id = consent(&app, &client_id).await;
    let code = param(&approve(&app, &request_id).await, "code").unwrap().to_owned();

    app.post("/token")
        .form([
            ("grant_type", "authorization_code"),
            ("client_id", client_id.as_str()),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", "a-different-verifier-that-is-long-enough-to-be-valid"),
        ])
        .await
        .assert_status(400)
        .assert_json_path("error", "invalid_grant");

    exchange(&app, &client_id, &code).await.assert_ok();
}

#[laravel::test(app = gateway)]
async fn reusing_a_code_revokes_the_grant(app: Application) {
    let client_id = register(&app, "none").await["client_id"].as_str().unwrap().to_owned();
    let request_id = consent(&app, &client_id).await;
    let code = param(&approve(&app, &request_id).await, "code").unwrap().to_owned();
    let tokens = exchange(&app, &client_id, &code).await.assert_ok().json();

    exchange(&app, &client_id, &code)
        .await
        .assert_status(400)
        .assert_json_path("error", "invalid_grant");
    call_mcp(&app, tokens["access_token"].as_str().unwrap())
        .await
        .assert_status(401);
}

#[laravel::test(app = gateway)]
async fn refresh_tokens_rotate_and_a_replay_revokes_everything(app: Application) {
    let (client_id, first) = connect(&app).await;
    let second = refresh(&app, &client_id, first["refresh_token"].as_str().unwrap())
        .await
        .assert_ok()
        .json();
    assert_ne!(first["access_token"], second["access_token"]);
    call_mcp(&app, second["access_token"].as_str().unwrap())
        .await
        .assert_ok();

    refresh(&app, &client_id, first["refresh_token"].as_str().unwrap())
        .await
        .assert_status(400)
        .assert_json_path("error", "invalid_grant");
    call_mcp(&app, second["access_token"].as_str().unwrap())
        .await
        .assert_status(401);
    refresh(&app, &client_id, second["refresh_token"].as_str().unwrap())
        .await
        .assert_status(400);
}

#[laravel::test(app = gateway)]
async fn tokens_belong_to_the_client_they_were_issued_to(app: Application) {
    let (_, tokens) = connect(&app).await;
    let other = register(&app, "none").await["client_id"].as_str().unwrap().to_owned();
    refresh(&app, &other, tokens["refresh_token"].as_str().unwrap())
        .await
        .assert_status(400)
        .assert_json_path("error", "invalid_grant");
}

#[laravel::test(app = gateway)]
async fn confidential_clients_must_use_their_secret(app: Application) {
    let registration = register(&app, "client_secret_basic").await;
    let client_id = registration["client_id"].as_str().unwrap().to_owned();
    let secret = registration["client_secret"].as_str().expect("a secret").to_owned();
    let request_id = consent(&app, &client_id).await;
    let code = param(&approve(&app, &request_id).await, "code").unwrap().to_owned();
    let form = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", REDIRECT_URI),
        ("code_verifier", VERIFIER),
    ];
    let basic = |id: &str, secret: &str| {
        use base64::Engine;
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("{id}:{secret}"))
        )
    };

    app.post("/token")
        .header("authorization", basic(&client_id, "wrong-secret"))
        .form(form)
        .await
        .assert_status(401)
        .assert_json_path("error", "invalid_client");
    app.post("/token")
        .form(
            [("client_id", client_id.as_str()), ("client_secret", secret.as_str())]
                .into_iter()
                .chain(form)
                .collect::<Vec<_>>(),
        )
        .await
        .assert_status(401);
    app.post("/token")
        .header("authorization", basic(&client_id, &secret))
        .form(form)
        .await
        .assert_ok();
}

#[laravel::test(app = gateway)]
async fn credentials_are_not_stored_in_plain_text(app: Application) {
    let (_, tokens) = connect(&app).await;

    let stored: Vec<String> = db::table("oauth_grants")
        .select(["flowplan_token"])
        .get()
        .await
        .unwrap();
    assert_eq!(stored.len(), 1);
    assert!(!stored[0].contains(FLOWPLAN_TOKEN));

    let access_token = tokens["access_token"].as_str().unwrap();
    let plain: Vec<String> = db::table("oauth_tokens")
        .filter(col("access_hash").eq(access_token))
        .select(["id"])
        .get()
        .await
        .unwrap();
    assert!(plain.is_empty());
}

#[laravel::test(app = gateway_with_instructions)]
async fn initialize_puts_the_gateway_instructions_first(app: Application) {
    let (_, tokens) = connect(&app).await;
    let response = initialize(&app, tokens["access_token"].as_str().unwrap()).await;
    response.assert_ok().assert_header("mcp-session-id", "flowplan-session");
    assert_eq!(
        response.json()["result"]["instructions"],
        format!("{GATEWAY_INSTRUCTIONS}\n\n{FLOWPLAN_INSTRUCTIONS}")
    );
}

#[laravel::test(app = gateway_with_instructions)]
async fn other_mcp_messages_are_not_rewritten(app: Application) {
    let (_, tokens) = connect(&app).await;
    let echo = call_mcp(&app, tokens["access_token"].as_str().unwrap())
        .await
        .assert_ok()
        .json();
    assert!(echo["body"].as_str().unwrap().contains("tools/list"));
    assert!(echo.get("result").is_none());
}

#[laravel::test(app = gateway)]
async fn without_an_instructions_file_flowplans_instructions_pass_through(app: Application) {
    let (_, tokens) = connect(&app).await;
    initialize(&app, tokens["access_token"].as_str().unwrap())
        .await
        .assert_ok()
        .assert_json_path("result.instructions", FLOWPLAN_INSTRUCTIONS);
}
