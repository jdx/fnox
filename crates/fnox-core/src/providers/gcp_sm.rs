use std::collections::HashMap;

use crate::error::{FnoxError, Result};
use async_trait::async_trait;
use bytes::Bytes;
use futures::{FutureExt, StreamExt};
use google_cloud_secretmanager_v1::{
    client::SecretManagerService,
    model::{Replication, Secret, SecretPayload, replication::Automatic},
};

pub fn env_dependencies() -> &'static [&'static str] {
    &[]
}

const URL: &str = "https://fnox.jdx.dev/providers/gcp-sm";

const PROVIDER_NAME: &str = "GCP Secret Manager";

pub struct GoogleSecretManagerProvider {
    project: String,
    prefix: Option<String>,
    /// A local server that replaces the real API. There is no setting for it: a
    /// config file could then send the user's Google token to any host.
    #[cfg(test)]
    test_endpoint: Option<String>,
}

#[derive(Clone)]
enum GoogleSecretManagerCreateClientError {
    ProviderAuthFailed { details: String },
    ProviderApiFailed { details: String },
}

impl From<GoogleSecretManagerCreateClientError> for FnoxError {
    fn from(value: GoogleSecretManagerCreateClientError) -> Self {
        match value {
            GoogleSecretManagerCreateClientError::ProviderAuthFailed { details } => {
                FnoxError::ProviderAuthFailed {
                    provider: PROVIDER_NAME.to_string(),
                    details,
                    hint: "Run 'gcloud auth application-default login' or set GOOGLE_APPLICATION_CREDENTIALS".to_string(),
                    url: URL.to_string(),
                }
            },
            GoogleSecretManagerCreateClientError::ProviderApiFailed { details } => {
                FnoxError::ProviderApiError {
                    provider: PROVIDER_NAME.to_string(),
                    details,
                    hint: "Check your GCP project configuration".to_string(),
                    url: URL.to_string(),
                }
            },
        }
    }
}

impl GoogleSecretManagerProvider {
    pub fn new(project: String, prefix: Option<String>) -> Result<Self> {
        Ok(Self {
            project,
            prefix,
            #[cfg(test)]
            test_endpoint: None,
        })
    }

    /// Build the full secret name with optional prefix
    fn build_secret_name(&self, value: &str) -> String {
        format!(
            "projects/{}/secrets/{}/versions/latest",
            self.project,
            self.get_secret_id(value)
        )
    }

    /// Create a Secret Manager client
    async fn create_client(
        &self,
    ) -> std::result::Result<SecretManagerService, GoogleSecretManagerCreateClientError> {
        let builder = SecretManagerService::builder();
        #[cfg(test)]
        let builder = match &self.test_endpoint {
            Some(endpoint) => builder.with_endpoint(endpoint).with_credentials(
                google_cloud_auth::credentials::anonymous::Builder::new().build(),
            ),
            None => builder,
        };
        builder.build().await.map_err(|e| {
            let details = e.to_string();

            if details.contains("credentials")
                || details.contains("authentication")
                || details.contains("GOOGLE_APPLICATION_CREDENTIALS")
            {
                GoogleSecretManagerCreateClientError::ProviderAuthFailed { details }
            } else {
                GoogleSecretManagerCreateClientError::ProviderApiFailed { details }
            }
        })
    }

    /// Get the secret ID (without version path)
    fn get_secret_id(&self, key: &str) -> String {
        if let Some(prefix) = &self.prefix {
            format!("{}{}", prefix, key)
        } else {
            key.to_string()
        }
    }

    /// Create or update a secret in GCP Secret Manager
    async fn put_secret_value(&self, secret_id: &str, secret_value: &str) -> Result<()> {
        let client = self.create_client().await?;

        let project = self.project.as_str();
        let parent = format!("projects/{project}");
        let name = format!("{parent}/secrets/{secret_id}");

        match add_secret_version(&client, &name, secret_value).await {
            Ok(_) => Ok(()),
            Err(e) if e.http_status_code() == Some(404) => {
                if let Err(e) = create_secret(&client, &parent, secret_id, &name).await
                    && e.http_status_code() != Some(409)
                {
                    return Err(convert_provider_error(e, "secretmanager.secrets.create"));
                }

                add_secret_version(&client, &name, secret_value)
                    .await
                    .map_err(|e| convert_provider_error(e, "secretmanager.versions.add"))
            }
            Err(e) => Err(convert_provider_error(e, "secretmanager.versions.add")),
        }
    }

    async fn access_secret(
        &self,
        client: &SecretManagerService,
        value: impl AsRef<str>,
    ) -> Result<String> {
        let value = value.as_ref();
        let secret_name = self.build_secret_name(value);

        let response = client
            .access_secret_version()
            .set_name(secret_name)
            .send()
            .await
            .map_err(|e| convert_secret_error(e, value, "secretmanager.versions.access"))?;

        // Extract the payload data
        let payload = response
            .payload
            .ok_or_else(|| FnoxError::ProviderInvalidResponse {
                provider: PROVIDER_NAME.to_string(),
                details: "Secret has no payload".to_string(),
                hint: "The secret exists but has no value".to_string(),
                url: URL.to_string(),
            })?;

        // Convert bytes to string
        String::from_utf8(payload.data.to_vec()).map_err(|e| FnoxError::ProviderInvalidResponse {
            provider: PROVIDER_NAME.to_string(),
            details: format!("Secret value is not valid UTF-8: {}", e),
            hint: "The secret contains binary data that cannot be decoded as UTF-8".to_string(),
            url: URL.to_string(),
        })
    }
}

async fn create_secret(
    client: &SecretManagerService,
    parent: &str,
    secret_id: &str,
    name: &str,
) -> google_cloud_secretmanager_v1::Result<()> {
    client
        .create_secret()
        .set_parent(parent)
        .set_secret_id(secret_id)
        .set_secret(
            Secret::new()
                .set_name(name)
                .set_replication(Replication::new().set_automatic(Automatic::new())),
        )
        .send()
        .await?;

    Ok(())
}

async fn add_secret_version(
    client: &SecretManagerService,
    qualified_secret_name: &str,
    secret_value: &str,
) -> google_cloud_secretmanager_v1::Result<()> {
    client
        .add_secret_version()
        .set_parent(qualified_secret_name)
        .set_payload(SecretPayload::new().set_data(Bytes::copy_from_slice(secret_value.as_bytes())))
        .send()
        .await?;

    Ok(())
}

fn convert_secret_error(
    e: google_cloud_secretmanager_v1::Error,
    secret_id: &str,
    permission: &str,
) -> FnoxError {
    let err_str = e.to_string();

    if err_str.contains("NOT_FOUND") || err_str.contains("not found") {
        FnoxError::ProviderSecretNotFound {
            provider: PROVIDER_NAME.to_string(),
            secret: secret_id.to_string(),
            hint: "Check that the secret exists in the GCP project".to_string(),
            url: URL.to_string(),
        }
    } else {
        convert_provider_error(e, permission)
    }
}

fn convert_provider_error(e: google_cloud_secretmanager_v1::Error, permission: &str) -> FnoxError {
    let err_str = e.to_string();

    if err_str.contains("PERMISSION_DENIED") || err_str.contains("permission") {
        FnoxError::ProviderAuthFailed {
            provider: PROVIDER_NAME.to_string(),
            details: err_str,
            hint: format!("Check IAM permissions for {permission}"),
            url: URL.to_string(),
        }
    } else {
        FnoxError::ProviderApiError {
            provider: PROVIDER_NAME.to_string(),
            details: err_str,
            hint: "Check your GCP configuration".to_string(),
            url: URL.to_string(),
        }
    }
}

#[async_trait]
impl crate::providers::Provider for GoogleSecretManagerProvider {
    fn capabilities(&self) -> Vec<crate::providers::ProviderCapability> {
        vec![crate::providers::ProviderCapability::RemoteStorage]
    }

    async fn get_secret(&self, value: &str) -> Result<String> {
        let client = self.create_client().await?;
        self.access_secret(&client, value).await
    }

    async fn get_secrets_batch(
        &self,
        secrets: &[(String, String)],
    ) -> HashMap<String, Result<String>> {
        let client = match self.create_client().await {
            Ok(client) => client,
            Err(error) => {
                return secrets
                    .iter()
                    .cloned()
                    .map(|(key, _)| (key, Err(error.clone().into())))
                    .collect();
            }
        };

        futures::stream::iter(secrets.to_vec())
            .map(|(key, value)| {
                self.access_secret(&client, value)
                    .map(|secret| (key, secret))
            })
            .buffer_unordered(10)
            .collect()
            .await
    }

    async fn test_connection(&self) -> Result<()> {
        let client = self.create_client().await?;

        // Try to list secrets to verify access
        client
            .list_secrets()
            .set_parent(format!("projects/{}", self.project))
            .send()
            .await
            .map_err(|e| {
                let err_str = e.to_string();
                if err_str.contains("PERMISSION_DENIED") || err_str.contains("permission") {
                    FnoxError::ProviderAuthFailed {
                        provider: "GCP Secret Manager".to_string(),
                        details: err_str,
                        hint: "Check IAM permissions for secretmanager.secrets.list".to_string(),
                        url: URL.to_string(),
                    }
                } else {
                    FnoxError::ProviderApiError {
                        provider: "GCP Secret Manager".to_string(),
                        details: format!(
                            "Failed to access project '{}': {}",
                            self.project, err_str
                        ),
                        hint: "Check that the project exists and you have access".to_string(),
                        url: URL.to_string(),
                    }
                }
            })?;

        Ok(())
    }

    async fn put_secret(&self, key: &str, value: &str) -> Result<String> {
        let secret_id = self.get_secret_id(key);
        self.put_secret_value(&secret_id, value).await?;
        // Return the key name (without prefix) to store in config
        Ok(key.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::Provider;
    use crate::providers::gcp_fake::{error, serve};
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use serde_json::json;
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    /// Secret IDs with their versions, oldest first.
    type Store = Arc<Mutex<BTreeMap<String, Vec<String>>>>;

    /// A provider for project `stub`, backed by a local server holding `secrets`.
    async fn provider(
        prefix: Option<&str>,
        secrets: &[(&str, &[&str])],
    ) -> (GoogleSecretManagerProvider, Store) {
        let store: Store = Arc::new(Mutex::new(
            secrets
                .iter()
                .map(|(id, versions)| {
                    let versions = versions.iter().map(|v| v.to_string()).collect();
                    (id.to_string(), versions)
                })
                .collect(),
        ));
        let served = store.clone();
        let endpoint = serve(move |method, path, body| {
            let mut store = served.lock().unwrap();
            let not_found = || error(404, "NOT_FOUND", "Secret was not found.");
            let path = path.strip_prefix("/v1/projects/stub/secrets").unwrap();
            let (path, query) = path.split_once('?').unwrap_or((path, ""));
            if let Some(id) = path.strip_suffix("/versions/latest:access") {
                assert_eq!(method, "GET");
                return match store.get(&id[1..]).and_then(|versions| versions.last()) {
                    Some(value) => (
                        200,
                        json!({ "payload": { "data": STANDARD.encode(value) } }),
                    ),
                    None => not_found(),
                };
            }
            if let Some(id) = path.strip_suffix(":addVersion") {
                assert_eq!(method, "POST");
                let data = body["payload"]["data"].as_str().unwrap();
                let value = String::from_utf8(STANDARD.decode(data).unwrap()).unwrap();
                return match store.get_mut(&id[1..]) {
                    Some(versions) => {
                        versions.push(value);
                        (200, json!({}))
                    }
                    None => not_found(),
                };
            }
            assert_eq!(path, "");
            if method == "GET" {
                return (200, json!({ "secrets": [] }));
            }
            let id = query
                .split('&')
                .find_map(|pair| pair.strip_prefix("secretId="))
                .unwrap();
            assert!(body["replication"]["automatic"].is_object());
            store.insert(id.to_string(), Vec::new());
            (200, json!({}))
        })
        .await;
        (with_endpoint(prefix, endpoint), store)
    }

    fn with_endpoint(prefix: Option<&str>, endpoint: String) -> GoogleSecretManagerProvider {
        let mut provider =
            GoogleSecretManagerProvider::new("stub".to_string(), prefix.map(String::from)).unwrap();
        provider.test_endpoint = Some(endpoint);
        provider
    }

    #[tokio::test]
    async fn get_returns_the_latest_version() {
        let (provider, _) = provider(None, &[("db", &["old", "line 1\nline 2 é"])]).await;
        assert_eq!(provider.get_secret("db").await.unwrap(), "line 1\nline 2 é");
    }

    #[tokio::test]
    async fn get_prepends_the_prefix() {
        let (provider, _) = provider(Some("app-"), &[("app-db", &["prefixed"])]).await;
        assert_eq!(provider.get_secret("db").await.unwrap(), "prefixed");
    }

    #[tokio::test]
    async fn get_reports_a_missing_secret() {
        let (provider, _) = provider(None, &[]).await;
        match provider.get_secret("nope").await.unwrap_err() {
            FnoxError::ProviderSecretNotFound { secret, .. } => assert_eq!(secret, "nope"),
            other => panic!("expected ProviderSecretNotFound, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn batch_reports_each_secret_on_its_own() {
        let (provider, _) = provider(None, &[("a", &["1"]), ("b", &["2"])]).await;
        let secrets = ["a", "b", "nope"].map(|id| (id.to_uppercase(), id.to_string()));
        let results = provider.get_secrets_batch(&secrets).await;
        assert_eq!(results["A"].as_deref().unwrap(), "1");
        assert_eq!(results["B"].as_deref().unwrap(), "2");
        assert!(matches!(
            results["NOPE"],
            Err(FnoxError::ProviderSecretNotFound { .. })
        ));
    }

    #[tokio::test]
    async fn put_creates_a_secret_and_then_adds_versions() {
        let (provider, store) = provider(Some("app-"), &[]).await;
        // The config keeps the key without the prefix.
        assert_eq!(provider.put_secret("db", "one").await.unwrap(), "db");
        provider.put_secret("db", "two").await.unwrap();
        assert_eq!(store.lock().unwrap()["app-db"], ["one", "two"]);
        assert_eq!(provider.get_secret("db").await.unwrap(), "two");
    }

    #[tokio::test]
    async fn denied_requests_name_the_missing_permission() {
        let endpoint = serve(|_, _, _| error(403, "PERMISSION_DENIED", "Denied.")).await;
        let provider = with_endpoint(None, endpoint);
        for (result, permission) in [
            (
                provider.get_secret("db").await.map(|_| ()),
                "secretmanager.versions.access",
            ),
            (
                provider.put_secret("db", "v").await.map(|_| ()),
                "secretmanager.versions.add",
            ),
            (
                provider.test_connection().await,
                "secretmanager.secrets.list",
            ),
        ] {
            match result.unwrap_err() {
                FnoxError::ProviderAuthFailed { hint, .. } => {
                    assert!(hint.contains(permission), "{hint}")
                }
                other => panic!("expected ProviderAuthFailed, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn connection_test_lists_secrets() {
        let (provider, _) = provider(None, &[]).await;
        provider.test_connection().await.unwrap();
    }
}
