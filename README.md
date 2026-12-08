# FlowPlan OAuth Gateway

[FlowPlan](https://flowplan.org) exposes an MCP server that accepts static API tokens (`Authorization: Bearer fp_…`). Some MCP clients, ChatGPT on the web among them, only connect to MCP servers over OAuth. This gateway sits in front of FlowPlan and speaks OAuth 2.1 to those clients:

1. The client discovers the gateway (RFC 9728 protected resource metadata, RFC 8414 authorization server metadata) and registers itself (RFC 7591).
2. You approve the connection on the gateway's consent page by pasting a FlowPlan API token. The gateway checks the token with FlowPlan.
3. The client exchanges the code (PKCE S256) for an access token and a refresh token.
4. Every MCP request to `/mcp` is streamed to FlowPlan with your FlowPlan token.

Built with [Laravel for Rust](https://laravel.com/rust).

## Security model

- **FlowPlan tokens** are stored only encrypted with `APP_KEY`, one per connection. Deleting the token in FlowPlan ends the connection: refreshes fail and the next MCP request revokes the grant.
- **Gateway tokens** (codes, access and refresh tokens, client secrets) are random 256-bit values stored only as SHA-256 digests. Access tokens last an hour; refresh tokens 90 days and rotate on every use.
- **Replays revoke**: exchanging a code twice, or presenting a rotated refresh token, revokes the whole connection.
- **Redirects** must use https on a host in `OAUTH_REDIRECT_HOSTS` (default `chatgpt.com`, `claude.ai`, `claude.com`) or http on localhost, and must match the registration exactly. Requests with an unknown client or redirect are never redirected.
- **PKCE S256** is mandatory; authorization responses carry `iss` (RFC 9207).
- **The consent page** cannot be framed or cached and sends no referrer.
- **Rate limits** per client address: registration 20/hour, consent submissions 10/minute, token requests 60/minute. Set `TRUSTED_PROXIES` so the real client address is used behind a proxy.
- **Forwarding** passes only MCP headers (`Accept`, `Content-Type`, `Mcp-Session-Id`, `Mcp-Protocol-Version`, `Last-Event-ID`); the client's own credentials and cookies never reach FlowPlan.

## Configuration

Copy `.env.example` to `.env`. In production set at least:

| Variable | Value |
| --- | --- |
| `APP_KEY` | `base64:` and 32 random bytes: `echo "base64:$(openssl rand -base64 32)"` |
| `APP_URL` | The gateway's public https URL; it is also the OAuth issuer. Clients connect to `APP_URL/mcp`. |
| `FLOWPLAN_MCP_URL` | FlowPlan's MCP endpoint, e.g. `http://flowplan:3000/api/mcp` on FlowPlan's Docker network |
| `FLOWPLAN_HOST` | FlowPlan's public host name, sent as `Host` when `FLOWPLAN_MCP_URL` is internal |
| `TRUSTED_PROXIES` | The reverse proxy's address or network, e.g. `172.16.0.0/12` for Docker's bridge networks |

Keep `APP_KEY` stable: changing it makes stored FlowPlan tokens unreadable, so every client has to connect again.

## Deployment

With FlowPlan running from its Docker Compose file on the same host:

```sh
git clone https://github.com/filipac/flowplan-oauth-gateway.git && cd flowplan-oauth-gateway
cp .env.example .env   # then edit it
docker compose up -d --build
```

The gateway listens on `127.0.0.1:3100`. Put a TLS-terminating reverse proxy in front of it that passes `Host`, sets `X-Forwarded-For` and `X-Forwarded-Proto`, and does not buffer responses (MCP uses server-sent events). For nginx:

```nginx
location / {
    proxy_pass http://127.0.0.1:3100;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header Connection "";
    proxy_buffering off;
    proxy_request_buffering off;
    proxy_read_timeout 600s;
    client_max_body_size 100m;
}
```

Then, in ChatGPT, add an MCP server with the URL `https://your-gateway.example.com/mcp` and OAuth authentication; dynamic client registration fills in the rest.

## Instructions for MCP clients

MCP clients such as ChatGPT read the server's `instructions` alongside its tools. Set `MCP_INSTRUCTIONS_FILE` to a text file and the gateway puts its contents in front of FlowPlan's own instructions in every `initialize` response, for example to describe how you organise your workspace. With Docker, put the file in `./instructions/` (git-ignored) and point the variable at `/app/instructions/<file>`. The file is read on every `initialize`, so edits apply to new connections without a restart. Keep the most important guidance in the first 512 characters. See `instructions/example.md`.

## Development

```sh
cp .env.example .env && cargo run -- key:generate
cargo run -- migrate
cargo run            # http://127.0.0.1:8000
cargo test           # feature tests run against a fake FlowPlan
```
