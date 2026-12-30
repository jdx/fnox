//! An in-process Azure Key Vault for unit tests. Requests go through the real
//! SDK clients and stop at the transport, so nothing leaves the process.

use async_trait::async_trait;
use azure_core::credentials::{AccessToken, TokenCredential, TokenRequestOptions};
use azure_core::http::headers::Headers;
use azure_core::http::{
    AsyncRawResponse, ClientOptions, HttpClient, Method, Request, StatusCode, Transport,
};
use azure_core::time::{Duration, OffsetDateTime};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

pub const VAULT_URL: &str = "https://stub.vault.azure.net/";
const TOKEN: &str = "stub-token";

#[derive(Debug, Default)]
struct State {
    secrets: BTreeMap<String, String>,
    encryptions: u8,
}

/// Holds secrets, and one key named `stub-key`. Every request is refused with a
/// 403 when `forbidden` is set.
#[derive(Debug, Default)]
pub struct FakeVault {
    state: Mutex<State>,
    forbidden: bool,
}

impl FakeVault {
    pub fn with_secrets(secrets: &[(&str, &str)]) -> Arc<Self> {
        let vault = Self::default();
        vault.state.lock().unwrap().secrets = secrets
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect();
        Arc::new(vault)
    }

    pub fn forbidden() -> Arc<Self> {
        Arc::new(Self {
            forbidden: true,
            ..Self::default()
        })
    }

    pub fn secret(&self, name: &str) -> Option<String> {
        self.state.lock().unwrap().secrets.get(name).cloned()
    }

    /// Client options that send every request to this vault.
    pub fn client_options(self: &Arc<Self>) -> ClientOptions {
        ClientOptions {
            transport: Some(Transport::new(self.clone())),
            ..Default::default()
        }
    }

    fn respond(&self, method: Method, path: &str, body: &Value) -> (StatusCode, Value) {
        if self.forbidden {
            return error(
                StatusCode::Forbidden,
                "Forbidden",
                "Caller is not authorized",
            );
        }
        let mut state = self.state.lock().unwrap();
        let parts: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
        match (method, parts.as_slice()) {
            (Method::Get, ["secrets", name]) => match state.secrets.get(*name) {
                Some(value) => (StatusCode::Ok, json!({ "value": value })),
                None => error(
                    StatusCode::NotFound,
                    "SecretNotFound",
                    &format!("A secret with (name/id) {name} was not found in this key vault."),
                ),
            },
            (Method::Put, ["secrets", name]) => {
                let value = body["value"].as_str().unwrap().to_string();
                state.secrets.insert(name.to_string(), value.clone());
                (StatusCode::Ok, json!({ "value": value }))
            }
            (Method::Get, ["keys", "stub-key"]) => {
                (StatusCode::Ok, json!({ "key": { "kid": "stub-key" } }))
            }
            // Not encryption: the plaintext reversed behind a counter, which
            // like RSA-OAEP gives a new ciphertext every time.
            (Method::Post, ["keys", "stub-key", "encrypt"]) => {
                assert_eq!(body["alg"], "RSA-OAEP-256");
                state.encryptions += 1;
                let mut ciphertext = vec![state.encryptions];
                ciphertext.extend(decode(body).iter().rev());
                key_result(&ciphertext)
            }
            (Method::Post, ["keys", "stub-key", "decrypt"]) => {
                assert_eq!(body["alg"], "RSA-OAEP-256");
                let ciphertext = decode(body);
                if !(1..=state.encryptions).contains(&ciphertext[0]) {
                    return error(
                        StatusCode::BadRequest,
                        "BadParameter",
                        "The parameter is incorrect.",
                    );
                }
                let plaintext: Vec<u8> = ciphertext[1..].iter().rev().copied().collect();
                key_result(&plaintext)
            }
            (_, ["keys", name, ..]) => error(
                StatusCode::NotFound,
                "KeyNotFound",
                &format!("A key with (name/id) {name} was not found in this key vault."),
            ),
            _ => panic!("unexpected request: {method:?} {path}"),
        }
    }
}

fn decode(body: &Value) -> Vec<u8> {
    URL_SAFE_NO_PAD
        .decode(body["value"].as_str().unwrap())
        .unwrap()
}

fn key_result(value: &[u8]) -> (StatusCode, Value) {
    let value = URL_SAFE_NO_PAD.encode(value);
    (StatusCode::Ok, json!({ "kid": "stub-key", "value": value }))
}

fn error(status: StatusCode, code: &str, message: &str) -> (StatusCode, Value) {
    (
        status,
        json!({ "error": { "code": code, "message": message } }),
    )
}

#[async_trait]
impl HttpClient for FakeVault {
    async fn execute_request(&self, request: &Request) -> azure_core::Result<AsyncRawResponse> {
        let mut headers = Headers::new();
        let authorization = request
            .headers()
            .get_optional_str(&azure_core::http::headers::AUTHORIZATION);
        let (status, body) = match authorization {
            // Key Vault names the tenant and resource in a challenge, and the
            // SDK sends its first request without a token to get it.
            None => {
                headers.insert(
                    "www-authenticate",
                    r#"Bearer authorization="https://login.microsoftonline.com/stub", resource="https://vault.azure.net""#,
                );
                error(StatusCode::Unauthorized, "Unauthorized", "No token")
            }
            Some(value) => {
                assert_eq!(value, format!("Bearer {TOKEN}"));
                let bytes = azure_core::Bytes::from(request.body());
                let body = if bytes.is_empty() {
                    Value::Null
                } else {
                    serde_json::from_slice(&bytes).unwrap()
                };
                self.respond(request.method(), request.url().path(), &body)
            }
        };
        Ok(AsyncRawResponse::from_bytes(
            status,
            headers,
            body.to_string(),
        ))
    }
}

#[derive(Debug)]
struct FakeCredential;

#[async_trait]
impl TokenCredential for FakeCredential {
    async fn get_token(
        &self,
        scopes: &[&str],
        _options: Option<TokenRequestOptions<'_>>,
    ) -> azure_core::Result<AccessToken> {
        assert_eq!(scopes, ["https://vault.azure.net/.default"]);
        Ok(AccessToken::new(
            TOKEN,
            OffsetDateTime::now_utc() + Duration::hours(1),
        ))
    }
}

pub fn credential() -> Arc<dyn TokenCredential> {
    Arc::new(FakeCredential)
}
