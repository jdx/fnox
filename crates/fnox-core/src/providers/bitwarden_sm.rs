use crate::env;
use crate::error::{FnoxError, Result};
use async_trait::async_trait;
use std::collections::HashMap;
use tokio::process::Command;

const URL: &str = "https://fnox.jdx.dev/providers/bitwarden-sm";

pub fn env_dependencies() -> &'static [&'static str] {
    &["FNOX_BWS_ACCESS_TOKEN", "BWS_ACCESS_TOKEN"]
}

pub struct BitwardenSecretsManagerProvider {
    project_id: Option<String>,
    profile: Option<String>,
}

impl BitwardenSecretsManagerProvider {
    pub fn new(project_id: Option<String>, profile: Option<String>) -> Result<Self> {
        Ok(Self {
            project_id,
            profile,
        })
    }

    fn resolve_project_id(&self) -> Result<String> {
        self.project_id
            .clone()
            .or_else(|| env::var("BWS_PROJECT_ID").ok())
            .ok_or_else(|| FnoxError::ProviderCliFailed {
                provider: "Bitwarden Secrets Manager".to_string(),
                details: "Project ID not configured".to_string(),
                hint: "Set project_id in provider config or BWS_PROJECT_ID env var".to_string(),
                url: URL.to_string(),
            })
    }

    fn get_access_token() -> Result<String> {
        bws_access_token().ok_or_else(|| FnoxError::ProviderAuthFailed {
            provider: "Bitwarden Secrets Manager".to_string(),
            details: "Access token not found".to_string(),
            hint: "Set BWS_ACCESS_TOKEN or FNOX_BWS_ACCESS_TOKEN in the environment. A config secret with that name is loaded only by commands that resolve secrets, not by fnox set or fnox provider test"
                .to_string(),
            url: URL.to_string(),
        })
    }

    async fn execute_bws_command(&self, args: &[&str]) -> Result<String> {
        tracing::debug!("Executing bws command with args: {:?}", args);

        let token = Self::get_access_token()?;

        let mut cmd = Command::new("bws");
        cmd.env("BWS_ACCESS_TOKEN", &token);
        cmd.stdin(std::process::Stdio::null());

        if let Some(profile) = &self.profile {
            cmd.args(["--profile", profile]);
        }

        cmd.args(args);

        let output = cmd.output().await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                FnoxError::ProviderCliNotFound {
                    provider: "Bitwarden Secrets Manager".to_string(),
                    cli: "bws".to_string(),
                    install_hint: "brew install bws".to_string(),
                    url: URL.to_string(),
                }
            } else {
                FnoxError::ProviderCliFailed {
                    provider: "Bitwarden Secrets Manager".to_string(),
                    details: e.to_string(),
                    hint: "Check that bws is installed and accessible".to_string(),
                    url: URL.to_string(),
                }
            }
        })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stderr_str = stderr.trim();

            let stderr_lower = stderr_str.to_lowercase();
            if stderr_lower.contains("unauthorized")
                || stderr_lower.contains("access token")
                || stderr_lower.contains("authentication")
            {
                return Err(FnoxError::ProviderAuthFailed {
                    provider: "Bitwarden Secrets Manager".to_string(),
                    details: stderr_str.to_string(),
                    hint: "Check your BWS_ACCESS_TOKEN is valid".to_string(),
                    url: URL.to_string(),
                });
            }

            return Err(FnoxError::ProviderCliFailed {
                provider: "Bitwarden Secrets Manager".to_string(),
                details: stderr_str.to_string(),
                hint: "Check your Bitwarden Secrets Manager configuration".to_string(),
                url: URL.to_string(),
            });
        }

        let stdout =
            String::from_utf8(output.stdout).map_err(|e| FnoxError::ProviderInvalidResponse {
                provider: "Bitwarden Secrets Manager".to_string(),
                details: format!("Invalid UTF-8 in command output: {}", e),
                hint: "The secret value contains invalid UTF-8 characters".to_string(),
                url: URL.to_string(),
            })?;

        Ok(stdout.trim().to_string())
    }

    fn find_secret_by_key<'a>(
        secrets: &'a [serde_json::Value],
        key: &str,
    ) -> Result<&'a serde_json::Value> {
        secrets
            .iter()
            .find(|s| s["key"].as_str() == Some(key))
            .ok_or_else(|| FnoxError::ProviderSecretNotFound {
                provider: "Bitwarden Secrets Manager".to_string(),
                secret: key.to_string(),
                hint: "Check that the secret name exists in the project".to_string(),
                url: URL.to_string(),
            })
    }

    async fn list_secrets(&self) -> Result<Vec<serde_json::Value>> {
        let project_id = self.resolve_project_id()?;
        let json_output = self
            .execute_bws_command(&["secret", "list", &project_id, "--output", "json"])
            .await?;

        serde_json::from_str(&json_output).map_err(|e| FnoxError::ProviderInvalidResponse {
            provider: "Bitwarden Secrets Manager".to_string(),
            details: format!("Failed to parse JSON: {}", e),
            hint: "Unexpected response from bws CLI".to_string(),
            url: URL.to_string(),
        })
    }

    fn resolve_reference(secrets: &[serde_json::Value], value: &str) -> Result<String> {
        let reference = SecretReference::parse(value)?;
        let field_name = reference.field.name();

        let secret = Self::find_secret_by_key(secrets, reference.key)?;

        secret[field_name]
            .as_str()
            .map(|s| s.to_string())
            .ok_or_else(|| FnoxError::ProviderInvalidResponse {
                provider: "Bitwarden Secrets Manager".to_string(),
                details: format!("Field '{}' not found in secret", field_name),
                hint: "Supported fields: value, key, note".to_string(),
                url: URL.to_string(),
            })
    }

    /// Decides what a write to `reference` does, given the project's secrets.
    ///
    /// A write goes to the field a read of the same reference returns, so the
    /// reference kept in the config keeps naming what was just written.
    fn plan_write<'a>(
        secrets: &'a [serde_json::Value],
        reference: &'a str,
    ) -> Result<WritePlan<'a>> {
        let reference = SecretReference::parse(reference)?;

        let flag = match reference.field {
            SecretField::Value => "--value",
            SecretField::Note => "--note",
            // Setting the key renames the secret. The reference would then
            // name a secret that no longer exists, and every other reference
            // to the old name would break with it.
            SecretField::Key => {
                return Err(FnoxError::ProviderInvalidResponse {
                    provider: "Bitwarden Secrets Manager".to_string(),
                    details: format!("Cannot write the 'key' field of secret '{}'", reference.key),
                    hint: format!(
                        "Writing it would rename the secret and leave this reference pointing at a name that is gone. Reference '{key}' or '{key}/note' to write the value or note, or rename the secret with 'bws secret edit --key'",
                        key = reference.key
                    ),
                    url: URL.to_string(),
                });
            }
        };

        let Some(existing) = secrets
            .iter()
            .find(|s| s["key"].as_str() == Some(reference.key))
        else {
            return match reference.field {
                SecretField::Value => Ok(WritePlan::Create { key: reference.key }),
                // bws needs a value to create a secret, and a note is not one.
                _ => Err(FnoxError::ProviderSecretNotFound {
                    provider: "Bitwarden Secrets Manager".to_string(),
                    secret: reference.key.to_string(),
                    hint: "A note can only be written to a secret that already exists. Create the secret first, for example by setting its value".to_string(),
                    url: URL.to_string(),
                }),
            };
        };

        let id = existing["id"]
            .as_str()
            .ok_or_else(|| FnoxError::ProviderInvalidResponse {
                provider: "Bitwarden Secrets Manager".to_string(),
                details: "Secret missing 'id' field".to_string(),
                hint: "Unexpected response from bws CLI".to_string(),
                url: URL.to_string(),
            })?;

        Ok(WritePlan::Edit { id, flag })
    }
}

/// A field of a Bitwarden secret that a reference can name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SecretField {
    Value,
    Key,
    Note,
}

impl SecretField {
    /// The field's name, both in a reference and in `bws` JSON output.
    fn name(self) -> &'static str {
        match self {
            Self::Value => "value",
            Self::Key => "key",
            Self::Note => "note",
        }
    }
}

/// A secret reference as written in a secret's `value`: `name` or
/// `name/field`. Reads and writes both parse it here.
#[derive(Debug, PartialEq, Eq)]
struct SecretReference<'a> {
    /// Key name of the secret in the project.
    key: &'a str,
    /// Field of that secret. A bare `name` means its value.
    field: SecretField,
}

impl<'a> SecretReference<'a> {
    fn parse(reference: &'a str) -> Result<Self> {
        let (key, field_name) = match reference.split_once('/') {
            None => (reference, "value"),
            Some((name, field)) => (name, field),
        };

        let field = match field_name {
            "value" => SecretField::Value,
            "key" => SecretField::Key,
            "note" => SecretField::Note,
            _ => {
                return Err(FnoxError::ProviderInvalidResponse {
                    provider: "Bitwarden Secrets Manager".to_string(),
                    details: format!("Unknown field '{}' in secret reference", field_name),
                    hint: "Supported fields: value, key, note".to_string(),
                    url: URL.to_string(),
                });
            }
        };

        Ok(Self { key, field })
    }
}

/// The `bws` call a write turns into.
#[derive(Debug, PartialEq, Eq)]
enum WritePlan<'a> {
    /// `bws secret edit <id> <flag> <value>` on an existing secret.
    Edit { id: &'a str, flag: &'static str },
    /// `bws secret create <key> <value> <project_id>`.
    Create { key: &'a str },
}

#[async_trait]
impl crate::providers::Provider for BitwardenSecretsManagerProvider {
    fn capabilities(&self) -> Vec<crate::providers::ProviderCapability> {
        vec![crate::providers::ProviderCapability::RemoteStorage]
    }

    async fn get_secret(&self, value: &str) -> Result<String> {
        tracing::debug!("Getting secret '{}' from Bitwarden Secrets Manager", value);
        let secrets = self.list_secrets().await?;
        Self::resolve_reference(&secrets, value)
    }

    async fn get_secrets_batch(
        &self,
        secrets: &[(String, String)],
    ) -> HashMap<String, Result<String>> {
        if secrets.is_empty() {
            return HashMap::new();
        }

        tracing::debug!(
            "Batch fetching {} secrets from Bitwarden Secrets Manager",
            secrets.len()
        );

        // Single list call for all secrets
        let all_secrets = match self.list_secrets().await {
            Ok(s) => s,
            Err(e) => {
                // Return the same error for all secrets
                return secrets
                    .iter()
                    .map(|(key, _)| {
                        (
                            key.clone(),
                            Err(FnoxError::ProviderCliFailed {
                                provider: "Bitwarden Secrets Manager".to_string(),
                                details: e.to_string(),
                                hint: "Check your Bitwarden Secrets Manager configuration"
                                    .to_string(),
                                url: URL.to_string(),
                            }),
                        )
                    })
                    .collect();
            }
        };

        // Resolve each secret from the single listing
        secrets
            .iter()
            .map(|(key, value)| {
                let result = Self::resolve_reference(&all_secrets, value);
                (key.clone(), result)
            })
            .collect()
    }

    async fn put_secret(&self, key: &str, value: &str) -> Result<String> {
        let secrets = self.list_secrets().await?;

        match Self::plan_write(&secrets, key)? {
            WritePlan::Edit { id, flag } => {
                // Update existing secret by its UUID
                tracing::debug!("Editing existing BSM secret '{}' ({}) {}", key, id, flag);
                self.execute_bws_command(&["secret", "edit", id, flag, value])
                    .await?;
            }
            WritePlan::Create { key: secret_key } => {
                let project_id = self.resolve_project_id()?;
                tracing::debug!(
                    "Creating new BSM secret '{}' in project '{}'",
                    secret_key,
                    project_id
                );
                self.execute_bws_command(&["secret", "create", secret_key, value, &project_id])
                    .await?;
            }
        }

        // Return the reference as given, so the config keeps naming the
        // secret and field that were just written
        Ok(key.to_string())
    }

    async fn test_connection(&self) -> Result<()> {
        tracing::debug!("Testing connection to Bitwarden Secrets Manager");
        self.list_secrets().await?;
        Ok(())
    }
}

fn bws_access_token() -> Option<String> {
    env::var("FNOX_BWS_ACCESS_TOKEN")
        .or_else(|_| env::var("BWS_ACCESS_TOKEN"))
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    type Provider = BitwardenSecretsManagerProvider;

    fn project() -> Vec<serde_json::Value> {
        vec![
            json!({"id": "id-token", "key": "vault-token", "value": "old", "note": "a note"}),
            json!({"id": "id-db", "key": "database-url", "value": "postgres://", "note": ""}),
        ]
    }

    fn details(err: FnoxError) -> String {
        match err {
            FnoxError::ProviderInvalidResponse { details, .. } => details,
            other => panic!("expected ProviderInvalidResponse, got {other:?}"),
        }
    }

    #[test]
    fn parse_bare_name_means_the_value_field() {
        assert_eq!(
            SecretReference::parse("vault-token").unwrap(),
            SecretReference {
                key: "vault-token",
                field: SecretField::Value,
            }
        );
    }

    #[test]
    fn parse_reads_each_supported_field() {
        for (reference, field) in [
            ("vault-token/value", SecretField::Value),
            ("vault-token/key", SecretField::Key),
            ("vault-token/note", SecretField::Note),
        ] {
            assert_eq!(
                SecretReference::parse(reference).unwrap(),
                SecretReference {
                    key: "vault-token",
                    field,
                },
                "{reference}"
            );
        }
    }

    #[test]
    fn parse_splits_at_the_first_slash() {
        // Everything after the first slash is the field, so a second slash
        // makes an unknown field rather than a longer key name.
        assert_eq!(
            details(SecretReference::parse("app/db/value").unwrap_err()),
            "Unknown field 'db/value' in secret reference"
        );
    }

    #[test]
    fn parse_rejects_an_unknown_field() {
        assert_eq!(
            details(SecretReference::parse("vault-token/password").unwrap_err()),
            "Unknown field 'password' in secret reference"
        );
    }

    #[test]
    fn read_returns_the_referenced_field() {
        let secrets = project();
        for (reference, expected) in [
            ("vault-token", "old"),
            ("vault-token/value", "old"),
            ("vault-token/key", "vault-token"),
            ("vault-token/note", "a note"),
        ] {
            assert_eq!(
                Provider::resolve_reference(&secrets, reference).unwrap(),
                expected,
                "{reference}"
            );
        }
    }

    #[test]
    fn write_to_a_bare_name_edits_the_value_of_an_existing_secret() {
        let secrets = project();
        assert_eq!(
            Provider::plan_write(&secrets, "vault-token").unwrap(),
            WritePlan::Edit {
                id: "id-token",
                flag: "--value",
            }
        );
    }

    #[test]
    fn write_to_a_value_reference_edits_the_secret_it_names() {
        // Not a new secret keyed "vault-token/value": a read of this reference
        // returns the value of "vault-token", so that is what a write changes.
        let secrets = project();
        assert_eq!(
            Provider::plan_write(&secrets, "vault-token/value").unwrap(),
            WritePlan::Edit {
                id: "id-token",
                flag: "--value",
            }
        );
    }

    #[test]
    fn write_to_a_note_reference_edits_the_note() {
        let secrets = project();
        assert_eq!(
            Provider::plan_write(&secrets, "database-url/note").unwrap(),
            WritePlan::Edit {
                id: "id-db",
                flag: "--note",
            }
        );
    }

    #[test]
    fn write_creates_a_missing_secret_under_its_name_without_the_field() {
        let secrets = project();
        for reference in ["api-key", "api-key/value"] {
            assert_eq!(
                Provider::plan_write(&secrets, reference).unwrap(),
                WritePlan::Create { key: "api-key" },
                "{reference}"
            );
        }
    }

    #[test]
    fn write_to_the_note_of_a_missing_secret_fails() {
        let secrets = project();
        match Provider::plan_write(&secrets, "api-key/note").unwrap_err() {
            FnoxError::ProviderSecretNotFound { secret, .. } => assert_eq!(secret, "api-key"),
            other => panic!("expected ProviderSecretNotFound, got {other:?}"),
        }
    }

    #[test]
    fn write_to_a_key_reference_fails_whether_or_not_the_secret_exists() {
        let secrets = project();
        for (reference, name) in [
            ("vault-token/key", "vault-token"),
            ("api-key/key", "api-key"),
        ] {
            assert_eq!(
                details(Provider::plan_write(&secrets, reference).unwrap_err()),
                format!("Cannot write the 'key' field of secret '{name}'"),
                "{reference}"
            );
        }
    }

    #[test]
    fn write_to_an_unknown_field_fails_like_a_read() {
        let secrets = project();
        let write = details(Provider::plan_write(&secrets, "vault-token/password").unwrap_err());
        let read =
            details(Provider::resolve_reference(&secrets, "vault-token/password").unwrap_err());
        assert_eq!(write, read);
        assert_eq!(write, "Unknown field 'password' in secret reference");
    }

    #[test]
    fn write_fails_when_the_existing_secret_has_no_id() {
        let secrets = vec![json!({"key": "vault-token", "value": "old"})];
        assert_eq!(
            details(Provider::plan_write(&secrets, "vault-token").unwrap_err()),
            "Secret missing 'id' field"
        );
    }
}
