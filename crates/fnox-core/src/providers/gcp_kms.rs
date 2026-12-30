use crate::error::{FnoxError, Result};
use async_trait::async_trait;
use google_cloud_kms_v1::client::KeyManagementService;

pub fn env_dependencies() -> &'static [&'static str] {
    &[]
}

const URL: &str = "https://fnox.jdx.dev/providers/gcp-kms";

const PROVIDER_NAME: &str = "GCP KMS";

pub struct GcpKmsProvider {
    project: String,
    location: String,
    keyring: String,
    key: String,
    /// A local server that replaces the real API. There is no setting for it: a
    /// config file could then send the user's Google token to any host.
    #[cfg(test)]
    test_endpoint: Option<String>,
}

impl GcpKmsProvider {
    pub fn new(project: String, location: String, keyring: String, key: String) -> Result<Self> {
        Ok(Self {
            project,
            location,
            keyring,
            key,
            #[cfg(test)]
            test_endpoint: None,
        })
    }

    /// Get the full resource name for the crypto key
    fn key_name(&self) -> String {
        format!(
            "projects/{}/locations/{}/keyRings/{}/cryptoKeys/{}",
            self.project, self.location, self.keyring, self.key
        )
    }

    /// Create a GCP KMS client.
    ///
    /// The client uses the HTTP transport, which honors the standard
    /// `HTTPS_PROXY`/`https_proxy`/`NO_PROXY` environment variables.
    async fn create_client(&self) -> Result<KeyManagementService> {
        let builder = KeyManagementService::builder();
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
                FnoxError::ProviderAuthFailed {
                    provider: PROVIDER_NAME.to_string(),
                    details,
                    hint: "Run 'gcloud auth application-default login' or set GOOGLE_APPLICATION_CREDENTIALS".to_string(),
                    url: URL.to_string(),
                }
            } else {
                FnoxError::ProviderApiError {
                    provider: PROVIDER_NAME.to_string(),
                    details,
                    hint: "Check your GCP KMS configuration".to_string(),
                    url: URL.to_string(),
                }
            }
        })
    }

    /// Map a KMS API error to a fnox error.
    ///
    /// `permission` names the IAM permission the call needs; `not_found_hint`
    /// is used when the key does not exist (`None` treats it as an API error).
    fn convert_error(
        &self,
        e: google_cloud_kms_v1::Error,
        permission: &str,
        not_found_hint: Option<&str>,
    ) -> FnoxError {
        let details = e.to_string();
        // Credential failures (e.g. a revoked ADC refresh token) happen before
        // the RPC is sent, so they carry no status code.
        if e.is_authentication() {
            return FnoxError::ProviderAuthFailed {
                provider: PROVIDER_NAME.to_string(),
                details,
                hint: "Run 'gcloud auth application-default login' or set GOOGLE_APPLICATION_CREDENTIALS".to_string(),
                url: URL.to_string(),
            };
        }
        let code = e.status().map(|s| s.code.name());
        match (code, not_found_hint) {
            (Some("PERMISSION_DENIED" | "UNAUTHENTICATED"), _) => FnoxError::ProviderAuthFailed {
                provider: PROVIDER_NAME.to_string(),
                details,
                hint: format!("Check IAM permissions for {permission}"),
                url: URL.to_string(),
            },
            (Some("NOT_FOUND"), Some(hint)) => FnoxError::ProviderSecretNotFound {
                provider: PROVIDER_NAME.to_string(),
                secret: self.key_name(),
                hint: hint.to_string(),
                url: URL.to_string(),
            },
            _ => FnoxError::ProviderApiError {
                provider: PROVIDER_NAME.to_string(),
                details,
                hint: "Check your GCP KMS configuration".to_string(),
                url: URL.to_string(),
            },
        }
    }

    /// Decrypt a ciphertext value using Cloud KMS
    async fn decrypt(&self, ciphertext_base64: &str) -> Result<String> {
        // Decode from base64 before contacting KMS
        let ciphertext_bytes = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            ciphertext_base64,
        )
        .map_err(|e| FnoxError::ProviderInvalidResponse {
            provider: PROVIDER_NAME.to_string(),
            details: format!("Failed to decode base64 ciphertext: {}", e),
            hint: "The encrypted value appears to be corrupted".to_string(),
            url: URL.to_string(),
        })?;

        let client = self.create_client().await?;
        let response = client
            .decrypt()
            .set_name(self.key_name())
            .set_ciphertext(ciphertext_bytes)
            .send()
            .await
            .map_err(|e| {
                self.convert_error(
                    e,
                    "cloudkms.cryptoKeyVersions.useToDecrypt",
                    Some("Check that the KMS key exists and is accessible"),
                )
            })?;

        // Convert bytes to string
        String::from_utf8(response.plaintext.to_vec()).map_err(|e| {
            FnoxError::ProviderInvalidResponse {
                provider: PROVIDER_NAME.to_string(),
                details: format!("Decrypted value is not valid UTF-8: {}", e),
                hint: "The decrypted value contains invalid UTF-8 characters".to_string(),
                url: URL.to_string(),
            }
        })
    }
}

#[async_trait]
impl crate::providers::Provider for GcpKmsProvider {
    fn capabilities(&self) -> Vec<crate::providers::ProviderCapability> {
        vec![crate::providers::ProviderCapability::Encryption]
    }

    async fn get_secret(&self, value: &str) -> Result<String> {
        // value contains the base64-encoded encrypted blob
        self.decrypt(value).await
    }

    async fn encrypt(&self, plaintext: &str) -> Result<String> {
        let client = self.create_client().await?;

        let response = client
            .encrypt()
            .set_name(self.key_name())
            .set_plaintext(plaintext.as_bytes().to_vec())
            .send()
            .await
            .map_err(|e| self.convert_error(e, "cloudkms.cryptoKeyVersions.useToEncrypt", None))?;

        // Encode as base64 for storage
        Ok(base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            response.ciphertext,
        ))
    }

    async fn test_connection(&self) -> Result<()> {
        let client = self.create_client().await?;

        // Try to get the key to verify access
        client
            .get_crypto_key()
            .set_name(self.key_name())
            .send()
            .await
            .map_err(|e| {
                self.convert_error(
                    e,
                    "cloudkms.cryptoKeys.get",
                    Some("Check that the KMS key exists"),
                )
            })?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::Provider;
    use crate::providers::gcp_fake::{error, serve};
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use serde_json::{Value, json};
    use std::sync::atomic::{AtomicU8, Ordering};

    const KEY: &str = "/v1/projects/stub/locations/global/keyRings/ring/cryptoKeys/key";

    /// A provider for `key`, backed by a local server that only has [`KEY`].
    async fn provider(key: &str) -> GcpKmsProvider {
        let encryptions = AtomicU8::new(0);
        let endpoint = serve(move |method, path, body| {
            let path = path.split('?').next().unwrap();
            let bytes =
                |body: &Value, field: &str| STANDARD.decode(body[field].as_str().unwrap()).unwrap();
            match (method, path.strip_prefix(KEY)) {
                ("GET", Some("")) => (200, json!({})),
                // Not encryption: the plaintext reversed behind a counter, which
                // like Cloud KMS gives a new ciphertext every time.
                ("POST", Some(":encrypt")) => {
                    let mut ciphertext = vec![encryptions.fetch_add(1, Ordering::SeqCst)];
                    ciphertext.extend(bytes(body, "plaintext").iter().rev());
                    (200, json!({ "ciphertext": STANDARD.encode(ciphertext) }))
                }
                ("POST", Some(":decrypt")) => {
                    let ciphertext = bytes(body, "ciphertext");
                    if ciphertext[0] >= encryptions.load(Ordering::SeqCst) {
                        return error(400, "INVALID_ARGUMENT", "The ciphertext is invalid.");
                    }
                    let plaintext: Vec<u8> = ciphertext[1..].iter().rev().copied().collect();
                    (200, json!({ "plaintext": STANDARD.encode(plaintext) }))
                }
                _ => error(404, "NOT_FOUND", "CryptoKey not found."),
            }
        })
        .await;
        with_endpoint(key, endpoint)
    }

    fn with_endpoint(key: &str, endpoint: String) -> GcpKmsProvider {
        let mut provider = GcpKmsProvider::new(
            "stub".to_string(),
            "global".to_string(),
            "ring".to_string(),
            key.to_string(),
        )
        .unwrap();
        provider.test_endpoint = Some(endpoint);
        provider
    }

    #[tokio::test]
    async fn encrypted_values_decrypt_to_the_original() {
        let provider = provider("key").await;
        for plaintext in ["simple", "line 1\nline 2", "p@$$ \"quoted\" é"] {
            let ciphertext = provider.encrypt(plaintext).await.unwrap();
            assert_ne!(ciphertext, plaintext);
            assert_eq!(provider.get_secret(&ciphertext).await.unwrap(), plaintext);
        }
    }

    #[tokio::test]
    async fn invalid_base64_fails_before_the_request() {
        let endpoint = serve(|_, _, _| panic!("no request expected")).await;
        let provider = with_endpoint("key", endpoint);
        match provider.get_secret("not base64!").await.unwrap_err() {
            FnoxError::ProviderInvalidResponse { details, .. } => {
                assert!(details.contains("Failed to decode base64"), "{details}")
            }
            other => panic!("expected ProviderInvalidResponse, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_ciphertext_the_key_did_not_make_is_an_api_error() {
        let provider = provider("key").await;
        match provider.get_secret("/////w==").await.unwrap_err() {
            FnoxError::ProviderApiError { details, .. } => {
                assert!(details.contains("The ciphertext is invalid"), "{details}")
            }
            other => panic!("expected ProviderApiError, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_missing_key_is_reported_by_its_full_name() {
        let provider = provider("other").await;
        for error in [
            provider.get_secret("AAAA").await.unwrap_err(),
            provider.test_connection().await.unwrap_err(),
        ] {
            match error {
                FnoxError::ProviderSecretNotFound { secret, .. } => assert_eq!(
                    secret,
                    "projects/stub/locations/global/keyRings/ring/cryptoKeys/other"
                ),
                other => panic!("expected ProviderSecretNotFound, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn denied_requests_name_the_missing_permission() {
        let endpoint = serve(|_, _, _| error(403, "PERMISSION_DENIED", "Denied.")).await;
        let provider = with_endpoint("key", endpoint);
        for (result, permission) in [
            (
                provider.encrypt("v").await.map(|_| ()),
                "cloudkms.cryptoKeyVersions.useToEncrypt",
            ),
            (
                provider.get_secret("AAAA").await.map(|_| ()),
                "cloudkms.cryptoKeyVersions.useToDecrypt",
            ),
            (provider.test_connection().await, "cloudkms.cryptoKeys.get"),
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
    async fn connection_test_reads_the_key() {
        provider("key").await.test_connection().await.unwrap();
    }
}
