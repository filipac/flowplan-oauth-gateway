# FlowPlan OAuth Gateway

A Laravel for Rust application with no frontend: an OAuth 2.1 authorization server plus a streaming MCP proxy in front of FlowPlan, so MCP clients that only support OAuth (ChatGPT) can use FlowPlan. FlowPlan itself only accepts static bearer API tokens.

## How it works

- Discovery: RFC 9728 protected resource metadata and RFC 8414 authorization server metadata; the issuer is `APP_URL`.
- Clients register dynamically (RFC 7591); redirect URIs must be https on `OAUTH_REDIRECT_HOSTS`, or http on localhost.
- `/authorize` shows a page where the user pastes a FlowPlan API token. The gateway checks it against FlowPlan and stores it encrypted with `APP_KEY` on the grant; it never stores it in plain text.
- `/token` exchanges codes (PKCE S256 only) and rotates refresh tokens; reusing a rotated refresh token or a spent code revokes the whole grant. Access and refresh tokens are random and stored only as SHA-256 hashes.
- `/mcp` checks the access token and streams the request to `FLOWPLAN_MCP_URL` with `Authorization: Bearer <FlowPlan token>`.

## Project layout

- `src/app.rs` — application configuration, migrations, routing, middleware.
- `src/routes/gateway.rs` — all routes.
- `src/http/handlers/` — request handlers, one module per endpoint.
- `src/oauth/` — OAuth domain logic and storage.
- `src/config/` — configuration sections.
- `database/migrations/` — migrations (embedded in the binary).
- `resources/views/` — MiniJinja templates (embedded in the binary).
- `tests/` — HTTP feature tests (`#[laravel::test]`).

## Commands

- Run tests: `cargo test`
- Run the server: `cargo run`; migrate first with `cargo run -- migrate`
- Lint: `cargo clippy --all-targets -- -D warnings`; format: `cargo fmt`

## Conventions

- Check the installed framework docs first (`.agents/skills/writing-laravel-rust-apps`); never guess Laravel for Rust APIs.
- Secrets come only from the environment. Never commit `.env`, tokens, keys or real server addresses; this repository is public.
- Keep handlers lean, Rust idiomatic and direct; comment only a non-obvious *why*.
- Every security property above needs a feature test.
