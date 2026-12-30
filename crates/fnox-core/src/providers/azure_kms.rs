use crate::error::{FnoxError, Result};
use crate::providers::azure_shared::{AzureAuth, SERVICE_PRINCIPAL_ENV_VARS, is_denied};
use async_trait::async_trait;
use azure_security_keyvault_keys::{
    KeyClient,
    models::{EncryptionAlgorithm, KeyOperationParameters},
};
use tokio::sync::OnceCell;

pub fn env_dependencies() -> &'static [&'static str] {
    SERVICE_PRINCIPAL_ENV_VARS
}

const URL: &str = "https://fnox.jdx.dev/providers/azure-kms";

pub struct AzureKeyVaultProvider {
    vault_url: String,
    key_name: String,
    auth: AzureAuth,
    /// Built on first use and shared by every operation, so the client's token
    /// cache lets one token serve all of them.
    client: OnceCell<KeyClient>,
}

impl AzureKeyVaultProvider {
    pub fn new(
        vault_url: String,
        key_name: String,
        auth: Option<String>,
        managed_identity_client_id: Option<String>,
        tenant_id: Option<String>,
    ) -> Result<Self> {
        Ok(Self {
            vault_url,
            key_name,
            auth: AzureAuth::from_config(auth.as_deref(), managed_identity_client_id, tenant_id)?,
            client: OnceCell::new(),
        })
    }

    /// The Azure Key Vault key client, created on first use
    async fn client(&self) -> Result<&KeyClient> {
        self.client
            .get_or_try_init(|| async {
                let credential = self.auth.build_credential("Azure Key Vault", URL)?;

                KeyClient::new(&self.vault_url, credential, None).map_err(|e| {
                    FnoxError::ProviderApiError {
                        provider: "Azure Key Vault".to_string(),
                        details: e.to_string(),
                        hint: "Check your Azure Key Vault URL".to_string(),
                        url: URL.to_string(),
                    }
                })
            })
            .await
    }

    /// Decrypt a ciphertext value using Azure Key Vault
    async fn decrypt(&self, ciphertext_base64: &str) -> Result<String> {
        let client = self.client().await?;

        // Decode from base64
        let ciphertext_bytes = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            ciphertext_base64,
        )
        .map_err(|e| FnoxError::ProviderInvalidResponse {
            provider: "Azure Key Vault".to_string(),
            details: format!("Failed to decode base64 ciphertext: {}", e),
            hint: "The encrypted value appears to be corrupted".to_string(),
            url: URL.to_string(),
        })?;

        // Create decrypt parameters with RSA-OAEP-256 algorithm
        let params = KeyOperationParameters {
            algorithm: Some(EncryptionAlgorithm::RsaOaep256),
            value: Some(ciphertext_bytes),
            ..Default::default()
        };

        // Decrypt using Azure Key Vault
        let response = client
            .decrypt(
                &self.key_name,
                "",
                params
                    .try_into()
                    .map_err(|e| FnoxError::ProviderInvalidResponse {
                        provider: "Azure Key Vault".to_string(),
                        details: format!("Failed to create decrypt parameters: {}", e),
                        hint: "This is an unexpected error".to_string(),
                        url: URL.to_string(),
                    })?,
                None,
            )
            .await
            .map_err(|e| {
                let err_str = e.to_string();
                if err_str.contains("KeyNotFound") || err_str.contains("not found") {
                    FnoxError::ProviderSecretNotFound {
                        provider: "Azure Key Vault".to_string(),
                        secret: self.key_name.clone(),
                        hint: "Check that the key exists in the vault".to_string(),
                        url: URL.to_string(),
                    }
                } else if is_denied(&e) {
                    FnoxError::ProviderAuthFailed {
                        provider: "Azure Key Vault".to_string(),
                        details: err_str,
                        hint: "Check your Azure Key Vault access policies".to_string(),
                        url: URL.to_string(),
                    }
                } else {
                    FnoxError::ProviderApiError {
                        provider: "Azure Key Vault".to_string(),
                        details: err_str,
                        hint: "Check your Azure Key Vault configuration".to_string(),
                        url: URL.to_string(),
                    }
                }
            })?;

        let result = response
            .into_model()
            .map_err(|e| FnoxError::ProviderInvalidResponse {
                provider: "Azure Key Vault".to_string(),
                details: format!("Failed to parse decrypt response: {}", e),
                hint: "This is an unexpected error".to_string(),
                url: URL.to_string(),
            })?;

        let plaintext_bytes = result
            .result
            .ok_or_else(|| FnoxError::ProviderInvalidResponse {
                provider: "Azure Key Vault".to_string(),
                details: "Decrypt result has no value".to_string(),
                hint: "The decryption returned no plaintext".to_string(),
                url: URL.to_string(),
            })?;

        // Convert bytes to string
        String::from_utf8(plaintext_bytes).map_err(|e| FnoxError::ProviderInvalidResponse {
            provider: "Azure Key Vault".to_string(),
            details: format!("Decrypted value is not valid UTF-8: {}", e),
            hint: "The decrypted value contains invalid UTF-8 characters".to_string(),
            url: URL.to_string(),
        })
    }
}

#[async_trait]
impl crate::providers::Provider for AzureKeyVaultProvider {
    fn capabilities(&self) -> Vec<crate::providers::ProviderCapability> {
        vec![crate::providers::ProviderCapability::Encryption]
    }

    async fn get_secret(&self, value: &str) -> Result<String> {
        // value contains the base64-encoded encrypted blob
        self.decrypt(value).await
    }

    async fn encrypt(&self, plaintext: &str) -> Result<String> {
        let client = self.client().await?;

        // Create encrypt parameters with RSA-OAEP-256 algorithm
        let params = KeyOperationParameters {
            algorithm: Some(EncryptionAlgorithm::RsaOaep256),
            value: Some(plaintext.as_bytes().to_vec()),
            ..Default::default()
        };

        // Encrypt using Azure Key Vault
        let response = client
            .encrypt(
                &self.key_name,
                params
                    .try_into()
                    .map_err(|e| FnoxError::ProviderInvalidResponse {
                        provider: "Azure Key Vault".to_string(),
                        details: format!("Failed to create encrypt parameters: {}", e),
                        hint: "This is an unexpected error".to_string(),
                        url: URL.to_string(),
                    })?,
                None,
            )
            .await
            .map_err(|e| {
                let err_str = e.to_string();
                if is_denied(&e) {
                    FnoxError::ProviderAuthFailed {
                        provider: "Azure Key Vault".to_string(),
                        details: err_str,
                        hint: "Check your Azure Key Vault access policies".to_string(),
                        url: URL.to_string(),
                    }
                } else {
                    FnoxError::ProviderApiError {
                        provider: "Azure Key Vault".to_string(),
                        details: err_str,
                        hint: "Check your Azure Key Vault configuration".to_string(),
                        url: URL.to_string(),
                    }
                }
            })?;

        let result = response
            .into_model()
            .map_err(|e| FnoxError::ProviderInvalidResponse {
                provider: "Azure Key Vault".to_string(),
                details: format!("Failed to parse encrypt response: {}", e),
                hint: "This is an unexpected error".to_string(),
                url: URL.to_string(),
            })?;

        let ciphertext_bytes = result
            .result
            .ok_or_else(|| FnoxError::ProviderInvalidResponse {
                provider: "Azure Key Vault".to_string(),
                details: "Encrypt result has no value".to_string(),
                hint: "The encryption returned no ciphertext".to_string(),
                url: URL.to_string(),
            })?;

        // Encode as base64 for storage
        Ok(base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            &ciphertext_bytes,
        ))
    }

    async fn test_connection(&self) -> Result<()> {
        let client = self.client().await?;

        // Try to get the key to verify access
        client.get_key(&self.key_name, None).await.map_err(|e| {
            let err_str = e.to_string();
            if err_str.contains("KeyNotFound") || err_str.contains("not found") {
                FnoxError::ProviderSecretNotFound {
                    provider: "Azure Key Vault".to_string(),
                    secret: self.key_name.clone(),
                    hint: "Check that the key exists in the vault".to_string(),
                    url: URL.to_string(),
                }
            } else if is_denied(&e) {
                FnoxError::ProviderAuthFailed {
                    provider: "Azure Key Vault".to_string(),
                    details: err_str,
                    hint: "Check your Azure Key Vault access policies".to_string(),
                    url: URL.to_string(),
                }
            } else {
                FnoxError::ProviderApiError {
                    provider: "Azure Key Vault".to_string(),
                    details: format!("Failed to access key '{}': {}", self.key_name, err_str),
                    hint: "Check your Azure Key Vault configuration".to_string(),
                    url: URL.to_string(),
                }
            }
        })?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::Provider;
    use crate::providers::azure_fake::{FakeVault, VAULT_URL, credential};
    use azure_security_keyvault_keys::KeyClientOptions;
    use std::sync::Arc;

    fn provider(key_name: &str, vault: &Arc<FakeVault>) -> AzureKeyVaultProvider {
        let provider = AzureKeyVaultProvider::new(
            VAULT_URL.to_string(),
            key_name.to_string(),
            None,
            None,
            None,
        )
        .unwrap();
        let options = KeyClientOptions {
            client_options: vault.client_options(),
            ..Default::default()
        };
        let client = KeyClient::new(VAULT_URL, credential(), Some(options)).unwrap();
        assert!(provider.client.set(client).is_ok());
        provider
    }

    #[tokio::test]
    async fn encrypted_values_decrypt_to_the_original() {
        let provider = provider("stub-key", &Arc::default());
        for plaintext in ["simple", "line 1\nline 2", "p@$$ \"quoted\" é"] {
            let ciphertext = provider.encrypt(plaintext).await.unwrap();
            assert_ne!(ciphertext, plaintext);
            assert_eq!(provider.get_secret(&ciphertext).await.unwrap(), plaintext);
        }
    }

    #[tokio::test]
    async fn invalid_ciphertexts_are_rejected() {
        let provider = provider("stub-key", &Arc::default());
        assert!(matches!(
            provider.get_secret("not base64!").await.unwrap_err(),
            FnoxError::ProviderInvalidResponse { .. }
        ));
        assert!(matches!(
            provider.get_secret("/////w==").await.unwrap_err(),
            FnoxError::ProviderApiError { .. }
        ));
    }

    #[tokio::test]
    async fn a_missing_key_is_reported_by_name() {
        let provider = provider("other-key", &Arc::default());
        for error in [
            provider.get_secret("AAAA").await.unwrap_err(),
            provider.test_connection().await.unwrap_err(),
        ] {
            match error {
                FnoxError::ProviderSecretNotFound { secret, .. } => {
                    assert_eq!(secret, "other-key")
                }
                other => panic!("expected ProviderSecretNotFound, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn denied_requests_are_auth_failures() {
        let provider = provider("stub-key", &FakeVault::forbidden());
        for error in [
            provider.encrypt("v").await.unwrap_err(),
            provider.get_secret("AAAA").await.unwrap_err(),
            provider.test_connection().await.unwrap_err(),
        ] {
            assert!(
                matches!(error, FnoxError::ProviderAuthFailed { .. }),
                "expected ProviderAuthFailed, got {error:?}"
            );
        }
    }

    #[tokio::test]
    async fn connection_test_reads_the_key() {
        let provider = provider("stub-key", &Arc::default());
        provider.test_connection().await.unwrap();
    }
}
