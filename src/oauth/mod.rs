//! OAuth 2.1 authorization server for MCP clients (RFC 6749, 7636, 7591, 8414, 9207, 9728).

mod error;
pub mod store;

pub use error::OAuthError;

use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::time::Timestamp;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use url::Url;

pub const SCOPE: &str = "flowplan";
pub const ACCESS_TOKEN_SECONDS: i64 = 3600;
pub const REFRESH_TOKEN_SECONDS: i64 = 90 * 86400;
pub const CODE_SECONDS: i64 = 120;
pub const REQUEST_SECONDS: i64 = 900;
pub const MAX_CLIENTS: usize = 500;

const SECRET_LENGTH: usize = 43; // 43 random alphanumerics carry over 250 bits.

/// The issuer and protected resource, both derived from `APP_URL`.
pub struct Urls {
    pub issuer: String,
}

impl Urls {
    pub fn current() -> Self {
        Self {
            issuer: laravel::config().app.url.trim_end_matches('/').to_owned(),
        }
    }

    pub fn resource(&self) -> String {
        format!("{}/mcp", self.issuer)
    }

    pub fn resource_metadata(&self) -> String {
        format!("{}/.well-known/oauth-protected-resource/mcp", self.issuer)
    }

    /// Clients may name the resource with or without the `/mcp` path.
    pub fn accepts_resource(&self, resource: &str) -> bool {
        resource == self.resource()
            || resource == self.issuer
            || resource.strip_suffix('/') == Some(self.issuer.as_str())
    }

    pub fn protected_resource(&self) -> Value {
        json!({
            "resource": self.resource(),
            "authorization_servers": [self.issuer],
            "scopes_supported": [SCOPE],
            "bearer_methods_supported": ["header"],
            "resource_name": "FlowPlan",
        })
    }

    pub fn authorization_server(&self) -> Value {
        json!({
            "issuer": self.issuer,
            "authorization_endpoint": format!("{}/authorize", self.issuer),
            "token_endpoint": format!("{}/token", self.issuer),
            "registration_endpoint": format!("{}/register", self.issuer),
            "response_types_supported": ["code"],
            "response_modes_supported": ["query"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": AuthMethod::NAMES,
            "scopes_supported": [SCOPE],
            "authorization_response_iss_parameter_supported": true,
        })
    }

    /// The `WWW-Authenticate` challenge that points clients at the resource metadata.
    pub fn challenge(&self, invalid_token: bool) -> String {
        let mut challenge = format!(
            r#"Bearer resource_metadata="{}", scope="{SCOPE}""#,
            self.resource_metadata()
        );
        if invalid_token {
            challenge.push_str(r#", error="invalid_token""#);
        }
        challenge
    }
}

/// How a client authenticates at the token endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMethod {
    None,
    ClientSecretPost,
    ClientSecretBasic,
}

impl AuthMethod {
    pub const NAMES: [&str; 3] = ["none", "client_secret_post", "client_secret_basic"];

    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "none" => Some(Self::None),
            "client_secret_post" => Some(Self::ClientSecretPost),
            "client_secret_basic" => Some(Self::ClientSecretBasic),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::ClientSecretPost => "client_secret_post",
            Self::ClientSecretBasic => "client_secret_basic",
        }
    }
}

pub fn now() -> Timestamp {
    laravel::now().timestamp()
}

pub fn after(seconds: i64) -> Timestamp {
    now()
        .checked_add(laravel::time::SignedDuration::from_secs(seconds))
        .unwrap_or(Timestamp::MAX)
}

/// A random credential with a recognisable prefix, so leaked ones are easy to spot.
pub fn secret(prefix: &str) -> String {
    format!("{prefix}{}", laravel::str::random(SECRET_LENGTH))
}

/// Credentials are stored only as SHA-256 digests.
pub fn digest(value: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(value.as_bytes()))
}

pub fn same_digest(value: &str, digest_value: &str) -> bool {
    digest(value).as_bytes().ct_eq(digest_value.as_bytes()).into()
}

pub fn valid_code_challenge(challenge: &str) -> bool {
    challenge.len() == 43 && challenge.bytes().all(is_base64url)
}

/// PKCE S256 (RFC 7636): the verifier is 43–128 unreserved characters hashing to the challenge.
pub fn pkce_matches(verifier: &str, challenge: &str) -> bool {
    let well_formed = (43..=128).contains(&verifier.len())
        && verifier
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte));
    well_formed && same_digest(verifier, challenge)
}

fn is_base64url(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'
}

/// Redirect URIs must be https on an allowed host (or a subdomain of one), or http on loopback.
/// Every other target would let a registered client send codes anywhere.
pub fn redirect_allowed(uri: &str, allowed_hosts: &[String]) -> bool {
    let Ok(url) = Url::parse(uri) else {
        return false;
    };
    if url.fragment().is_some() || !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    let Some(host) = url.host_str().map(str::to_ascii_lowercase) else {
        return false;
    };
    match url.scheme() {
        "https" => allowed_hosts
            .iter()
            .any(|allowed| host == *allowed || host.ends_with(&format!(".{allowed}"))),
        "http" => matches!(host.as_str(), "localhost" | "127.0.0.1" | "[::1]"),
        _ => false,
    }
}

/// `application/x-www-form-urlencoded` or query parameters; a repeated parameter is an error
/// (RFC 6749 section 3.1).
pub fn parameters(input: &[u8]) -> Result<BTreeMap<String, String>, OAuthError> {
    let mut parameters = BTreeMap::new();
    for (name, value) in url::form_urlencoded::parse(input) {
        if parameters.insert(name.into_owned(), value.into_owned()).is_some() {
            return Err(OAuthError::request("A parameter appeared more than once."));
        }
    }
    Ok(parameters)
}

/// The URL a client is sent back to, always carrying `iss` (RFC 9207).
pub fn redirect_url(redirect_uri: &str, issuer: &str, params: &[(&str, Option<&str>)]) -> String {
    let mut url = Url::parse(redirect_uri).expect("redirect URIs are validated at registration");
    {
        let mut query = url.query_pairs_mut();
        for (name, value) in params {
            if let Some(value) = value {
                query.append_pair(name, value);
            }
        }
        query.append_pair("iss", issuer);
    }
    url.into()
}
