//! OAuth persistence. Credentials are stored as SHA-256 digests; the FlowPlan token is stored
//! encrypted with `APP_KEY`.

use laravel::db::{self, FromRow, Json, col, values};
use laravel::time::Timestamp;

use super::{ACCESS_TOKEN_SECONDS, AuthMethod, CODE_SECONDS, REFRESH_TOKEN_SECONDS, after, digest, now, secret};

const CLIENTS: &str = "oauth_clients";
const REQUESTS: &str = "oauth_requests";
const GRANTS: &str = "oauth_grants";
const CODES: &str = "oauth_codes";
const TOKENS: &str = "oauth_tokens";

#[derive(Debug, Clone, FromRow)]
pub struct Client {
    pub id: String,
    pub name: String,
    #[db(json)]
    pub redirect_uris: Vec<String>,
    pub auth_method: String,
    pub secret_hash: Option<String>,
}

impl Client {
    pub fn auth_method(&self) -> AuthMethod {
        AuthMethod::parse(&self.auth_method).unwrap_or(AuthMethod::ClientSecretBasic)
    }
}

#[derive(Debug, Clone, FromRow)]
pub struct PendingRequest {
    pub id: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub state: Option<String>,
    pub code_challenge: String,
    pub resource: String,
    pub expires_at: Timestamp,
}

#[derive(Debug, Clone, FromRow)]
pub struct Grant {
    pub id: String,
    pub client_id: String,
    pub flowplan_token: String,
    pub resource: String,
}

impl Grant {
    pub fn flowplan_token(&self) -> laravel::Result<String> {
        laravel::crypt::decrypt_string(&self.flowplan_token)
    }
}

#[derive(Debug, Clone, FromRow)]
pub struct Code {
    pub grant_id: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub expires_at: Timestamp,
    pub used_at: Option<Timestamp>,
}

#[derive(Debug, Clone, FromRow)]
pub struct Token {
    pub id: String,
    pub grant_id: String,
    pub access_expires_at: Timestamp,
    pub refresh_expires_at: Timestamp,
    pub rotated_at: Option<Timestamp>,
}

pub struct TokenPair {
    pub access_token: String,
    pub refresh_token: String,
}

pub struct NewClient<'a> {
    pub name: &'a str,
    pub redirect_uris: &'a [String],
    pub auth_method: AuthMethod,
}

/// Register a client; returns its ID and, for confidential clients, its secret.
pub async fn create_client(client: NewClient<'_>) -> laravel::Result<(String, Option<String>)> {
    let id = secret("fpg_client_");
    let client_secret = (client.auth_method != AuthMethod::None).then(|| secret("fpg_secret_"));
    db::table(CLIENTS)
        .insert(values! {
            id: id.as_str(),
            name: client.name,
            redirect_uris: Json(client.redirect_uris),
            auth_method: client.auth_method.name(),
            secret_hash: client_secret.as_deref().map(digest),
            created_at: now(),
        })
        .await?;
    Ok((id, client_secret))
}

pub async fn client(id: &str) -> laravel::Result<Option<Client>> {
    db::table(CLIENTS).filter(col("id").eq(id)).first().await
}

pub async fn client_count() -> laravel::Result<usize> {
    let ids: Vec<String> = db::table(CLIENTS).select(["id"]).get().await?;
    Ok(ids.len())
}

/// Forget clients that registered more than a day ago and never completed an authorization.
pub async fn prune_unused_clients() -> laravel::Result<u64> {
    db::table(CLIENTS)
        .filter(col("last_used_at").is_null())
        .filter(col("created_at").lt(after(-86400)))
        .delete()
        .await
}

pub async fn create_request(request: &PendingRequest) -> laravel::Result<()> {
    db::table(REQUESTS)
        .insert(values! {
            id: request.id.as_str(),
            client_id: request.client_id.as_str(),
            redirect_uri: request.redirect_uri.as_str(),
            state: request.state.as_deref(),
            code_challenge: request.code_challenge.as_str(),
            resource: request.resource.as_str(),
            expires_at: request.expires_at,
        })
        .await?;
    Ok(())
}

pub async fn request(id: &str) -> laravel::Result<Option<PendingRequest>> {
    let request: Option<PendingRequest> = db::table(REQUESTS).filter(col("id").eq(id)).first().await?;
    Ok(request.filter(|request| request.expires_at > now()))
}

pub async fn forget_request(id: &str) -> laravel::Result<()> {
    db::table(REQUESTS).filter(col("id").eq(id)).delete().await?;
    Ok(())
}

/// Approve a pending request: create the grant holding the FlowPlan token and a one-time code.
pub async fn approve(request: &PendingRequest, flowplan_token: &str) -> laravel::Result<String> {
    let grant_id = laravel::str::ulid().to_string();
    let code = secret("fpg_code_");
    let encrypted = laravel::crypt::encrypt_string(flowplan_token)?;
    db::transaction(async |_| {
        db::table(GRANTS)
            .insert(values! {
                id: grant_id.as_str(),
                client_id: request.client_id.as_str(),
                flowplan_token: encrypted.as_str(),
                resource: request.resource.as_str(),
                created_at: now(),
            })
            .await?;
        db::table(CODES)
            .insert(values! {
                code_hash: digest(&code),
                grant_id: grant_id.as_str(),
                client_id: request.client_id.as_str(),
                redirect_uri: request.redirect_uri.as_str(),
                code_challenge: request.code_challenge.as_str(),
                expires_at: after(CODE_SECONDS),
            })
            .await?;
        db::table(REQUESTS)
            .filter(col("id").eq(request.id.as_str()))
            .delete()
            .await?;
        db::table(CLIENTS)
            .filter(col("id").eq(request.client_id.as_str()))
            .update(values! { last_used_at: now() })
            .await?;
        Ok(())
    })
    .await?;
    Ok(code)
}

pub async fn code(code: &str) -> laravel::Result<Option<Code>> {
    db::table(CODES).filter(col("code_hash").eq(digest(code))).first().await
}

/// Spend a code. Only the first caller wins; a second exchange is a replay.
pub async fn claim_code(code: &str) -> laravel::Result<bool> {
    let claimed = db::table(CODES)
        .filter(col("code_hash").eq(digest(code)))
        .filter(col("used_at").is_null())
        .update(values! { used_at: now() })
        .await?;
    Ok(claimed == 1)
}

pub async fn active_grant(id: &str) -> laravel::Result<Option<Grant>> {
    db::table(GRANTS)
        .filter(col("id").eq(id))
        .filter(col("revoked_at").is_null())
        .first()
        .await
}

pub async fn revoke_grant(id: &str) -> laravel::Result<()> {
    db::table(GRANTS)
        .filter(col("id").eq(id))
        .filter(col("revoked_at").is_null())
        .update(values! { revoked_at: now() })
        .await?;
    Ok(())
}

pub async fn issue_tokens(grant_id: &str) -> laravel::Result<TokenPair> {
    let pair = TokenPair {
        access_token: secret("fpg_at_"),
        refresh_token: secret("fpg_rt_"),
    };
    db::table(TOKENS)
        .insert(values! {
            id: laravel::str::ulid().to_string(),
            grant_id: grant_id,
            access_hash: digest(&pair.access_token),
            access_expires_at: after(ACCESS_TOKEN_SECONDS),
            refresh_hash: digest(&pair.refresh_token),
            refresh_expires_at: after(REFRESH_TOKEN_SECONDS),
            created_at: now(),
        })
        .await?;
    db::table(GRANTS)
        .filter(col("id").eq(grant_id))
        .update(values! { last_used_at: now() })
        .await?;
    Ok(pair)
}

pub async fn token_for_access(access_token: &str) -> laravel::Result<Option<Token>> {
    db::table(TOKENS)
        .filter(col("access_hash").eq(digest(access_token)))
        .first()
        .await
}

pub async fn token_for_refresh(refresh_token: &str) -> laravel::Result<Option<Token>> {
    db::table(TOKENS)
        .filter(col("refresh_hash").eq(digest(refresh_token)))
        .first()
        .await
}

/// Rotate a refresh token. Only the first caller wins; presenting it again is a replay.
pub async fn claim_refresh(token_id: &str) -> laravel::Result<bool> {
    let claimed = db::table(TOKENS)
        .filter(col("id").eq(token_id))
        .filter(col("rotated_at").is_null())
        .update(values! { rotated_at: now() })
        .await?;
    Ok(claimed == 1)
}

/// Drop expired pending requests, codes and tokens.
pub async fn prune_expired() -> laravel::Result<()> {
    let now = now();
    db::table(REQUESTS).filter(col("expires_at").lt(now)).delete().await?;
    db::table(CODES)
        .filter(col("expires_at").lt(after(-86400)))
        .delete()
        .await?;
    db::table(TOKENS)
        .filter(col("refresh_expires_at").lt(now))
        .delete()
        .await?;
    Ok(())
}
