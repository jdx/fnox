use crate::error::{FnoxError, Result};
use crate::providers::WriteOptions;
use async_trait::async_trait;
use aws_sdk_ssm::Client;
use aws_sdk_ssm::operation::get_parameters::GetParametersOutput;
use aws_sdk_ssm::types::ParameterType;
use std::collections::HashMap;

pub fn env_dependencies() -> &'static [&'static str] {
    &[]
}

const URL: &str = "https://fnox.jdx.dev/providers/aws-ps";

/// Convert AWS SDK errors to structured FnoxError with appropriate hints
fn aws_ps_error_to_fnox<E, R>(
    err: &aws_sdk_ssm::error::SdkError<E, R>,
    param_name: &str,
) -> FnoxError
where
    E: std::fmt::Debug + std::fmt::Display,
    R: std::fmt::Debug,
{
    use aws_sdk_ssm::error::SdkError;

    match err {
        SdkError::ServiceError(service_err) => {
            let err_str = service_err.err().to_string();
            if err_str.contains("ParameterNotFound") {
                FnoxError::ProviderSecretNotFound {
                    provider: "AWS Parameter Store".to_string(),
                    secret: param_name.to_string(),
                    hint: "Check that the parameter exists in AWS Parameter Store".to_string(),
                    url: URL.to_string(),
                }
            } else if err_str.contains("HierarchyTypeMismatch") {
                FnoxError::ProviderApiError {
                    provider: "AWS Parameter Store".to_string(),
                    details: err_str,
                    hint: format!(
                        "Parameter Store refused to change the type of '{param_name}'. Deleting it also removes its version history, so save anything you need first. Then delete the parameter, wait at least 30 seconds, and store it again"
                    ),
                    url: URL.to_string(),
                }
            } else if err_str.contains("AccessDenied") || err_str.contains("UnauthorizedAccess") {
                FnoxError::ProviderAuthFailed {
                    provider: "AWS Parameter Store".to_string(),
                    details: err_str,
                    hint: "Check IAM permissions for ssm:GetParameter".to_string(),
                    url: URL.to_string(),
                }
            } else {
                FnoxError::ProviderApiError {
                    provider: "AWS Parameter Store".to_string(),
                    details: err_str,
                    hint: "Check AWS Parameter Store configuration".to_string(),
                    url: URL.to_string(),
                }
            }
        }
        SdkError::TimeoutError(_) => FnoxError::ProviderApiError {
            provider: "AWS Parameter Store".to_string(),
            details: "Request timed out".to_string(),
            hint: "Check network connectivity and AWS region endpoint".to_string(),
            url: URL.to_string(),
        },
        SdkError::DispatchFailure(dispatch_err) => {
            if let Some(connector_err) = dispatch_err.as_connector_error() {
                let mut error_chain = vec![connector_err.to_string()];
                let mut source = std::error::Error::source(connector_err);
                while let Some(err) = source {
                    error_chain.push(err.to_string());
                    source = std::error::Error::source(err);
                }
                let full_error = error_chain.join(": ");

                let hint = if full_error.contains("dns error")
                    || full_error.contains("failed to lookup address")
                {
                    "DNS resolution failed - check network and AWS region"
                } else if full_error.contains("connection refused") {
                    "Connection refused - check AWS endpoint accessibility"
                } else if full_error.contains("tls")
                    || full_error.contains("ssl")
                    || full_error.contains("certificate")
                {
                    "TLS/SSL error - check certificates or proxy config"
                } else if full_error.contains("timeout") {
                    "Connection timeout - check network and firewall"
                } else if full_error.contains("No credentials")
                    || full_error.contains("Unable to load credentials")
                {
                    "Run 'aws sso login' or set AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY"
                } else {
                    "Check network connectivity"
                };

                if full_error.contains("credentials") {
                    FnoxError::ProviderAuthFailed {
                        provider: "AWS Parameter Store".to_string(),
                        details: full_error,
                        hint: hint.to_string(),
                        url: URL.to_string(),
                    }
                } else {
                    FnoxError::ProviderApiError {
                        provider: "AWS Parameter Store".to_string(),
                        details: full_error,
                        hint: hint.to_string(),
                        url: URL.to_string(),
                    }
                }
            } else {
                FnoxError::ProviderApiError {
                    provider: "AWS Parameter Store".to_string(),
                    details: format!("{:?}", dispatch_err),
                    hint: "Check network connectivity".to_string(),
                    url: URL.to_string(),
                }
            }
        }
        _ => FnoxError::ProviderApiError {
            provider: "AWS Parameter Store".to_string(),
            details: err.to_string(),
            hint: "Check AWS configuration".to_string(),
            url: URL.to_string(),
        },
    }
}

/// The reference a returned parameter answers, as the caller wrote it.
///
/// A reference with a version or label, such as `/myapp/LOG_LEVEL:3`, comes back
/// from `GetParameters` named `/myapp/LOG_LEVEL`, with `:3` in its `Selector`. The
/// two together match the name that was requested.
fn requested_reference(name: &str, selector: Option<&str>) -> String {
    match selector {
        Some(selector) if selector.starts_with(':') => format!("{name}{selector}"),
        Some(selector) if !selector.is_empty() => selector.to_string(),
        _ => name.to_string(),
    }
}

/// Map a `GetParameters` response back onto the keys that asked for each parameter
fn collect_batch_results(
    param_name_to_keys: &HashMap<String, Vec<String>>,
    response: &GetParametersOutput,
    results: &mut HashMap<String, Result<String>>,
) {
    // Process successfully retrieved parameters
    for parameter in response.parameters() {
        let Some(name) = parameter.name() else {
            continue;
        };
        let reference = requested_reference(name, parameter.selector());
        let Some(keys) = param_name_to_keys.get(&reference) else {
            continue;
        };
        // Insert result for all keys that reference this parameter
        for key in keys {
            if let Some(value) = parameter.value() {
                results.insert(key.clone(), Ok(value.to_string()));
            } else {
                results.insert(
                    key.clone(),
                    Err(FnoxError::ProviderInvalidResponse {
                        provider: "AWS Parameter Store".to_string(),
                        details: format!("Parameter '{}' has no value", reference),
                        hint: "The parameter exists but has no value set".to_string(),
                        url: URL.to_string(),
                    }),
                );
            }
        }
    }

    // Handle invalid parameters (not found)
    for invalid_param in response.invalid_parameters() {
        if let Some(keys) = param_name_to_keys.get(invalid_param) {
            for key in keys {
                results.insert(
                    key.clone(),
                    Err(FnoxError::ProviderSecretNotFound {
                        provider: "AWS Parameter Store".to_string(),
                        secret: invalid_param.to_string(),
                        hint: "Check that the parameter exists".to_string(),
                        url: URL.to_string(),
                    }),
                );
            }
        }
    }

    // Check for any keys that weren't in response
    for (param_name, keys) in param_name_to_keys {
        for key in keys {
            if !results.contains_key(key) {
                results.insert(
                    key.clone(),
                    Err(FnoxError::ProviderSecretNotFound {
                        provider: "AWS Parameter Store".to_string(),
                        secret: param_name.to_string(),
                        hint: "Check that the parameter exists".to_string(),
                        url: URL.to_string(),
                    }),
                );
            }
        }
    }
}

pub struct AwsParameterStoreProvider {
    region: String,
    profile: Option<String>,
    role_arn: Option<String>,
    prefix: Option<String>,
    endpoint: Option<String>,
    non_sensitive_as_string: bool,
    kms_key_id: Option<String>,
}

impl AwsParameterStoreProvider {
    pub fn new(
        region: String,
        profile: Option<String>,
        role_arn: Option<String>,
        prefix: Option<String>,
        non_sensitive_as_string: bool,
        endpoint: Option<String>,
        kms_key_id: Option<String>,
    ) -> Result<Self> {
        Ok(Self {
            region,
            profile,
            role_arn,
            prefix,
            endpoint,
            non_sensitive_as_string,
            kms_key_id,
        })
    }

    pub fn get_parameter_name(&self, key: &str) -> String {
        match &self.prefix {
            Some(prefix) => format!("{}{}", prefix, key),
            None => key.to_string(),
        }
    }

    /// The parameter type to write for a secret declared with `sensitive`
    fn parameter_type(&self, sensitive: bool) -> ParameterType {
        if self.non_sensitive_as_string && !sensitive {
            ParameterType::String
        } else {
            ParameterType::SecureString
        }
    }

    /// Create an AWS SSM client
    async fn create_client(&self) -> Result<Client> {
        let config = super::aws_shared::load_sdk_config(
            &self.region,
            self.profile.as_deref(),
            self.role_arn.as_deref(),
            self.endpoint.as_deref(),
        )
        .await?;

        let mut ssm_config_builder = aws_sdk_ssm::config::Builder::from(&config);
        if let Some(endpoint) = &self.endpoint {
            ssm_config_builder = ssm_config_builder.endpoint_url(endpoint);
        }

        Ok(Client::from_conf(ssm_config_builder.build()))
    }

    /// Get a parameter value from AWS Systems Manager Parameter Store
    async fn get_parameter_value(&self, parameter_name: &str) -> Result<String> {
        let client = self.create_client().await?;

        let result = client
            .get_parameter()
            .name(parameter_name)
            .with_decryption(true) // Automatically decrypt SecureString parameters
            .send()
            .await
            .map_err(|e| aws_ps_error_to_fnox(&e, parameter_name))?;

        // Get the parameter value
        result
            .parameter()
            .and_then(|p| p.value())
            .ok_or_else(|| FnoxError::ProviderInvalidResponse {
                provider: "AWS Parameter Store".to_string(),
                details: format!("Parameter '{}' has no value", parameter_name),
                hint: "The parameter exists but has no value set".to_string(),
                url: URL.to_string(),
            })
            .map(|s| s.to_string())
    }

    /// Fetch a batch of parameters (up to 10) from AWS Parameter Store
    async fn fetch_batch(
        &self,
        client: &Client,
        chunk: &[(String, String)],
    ) -> HashMap<String, Result<String>> {
        // Build mapping from parameter name to original keys (multiple keys can share same param)
        let mut param_name_to_keys: HashMap<String, Vec<String>> = HashMap::new();
        let mut param_names: Vec<String> = Vec::new();
        for (key, value) in chunk {
            let param_name = self.get_parameter_name(value);
            param_name_to_keys
                .entry(param_name.clone())
                .or_default()
                .push(key.clone());
            // Only add unique parameter names to the request
            if !param_names.contains(&param_name) {
                param_names.push(param_name);
            }
        }

        let mut results = HashMap::new();
        tracing::debug!(
            "Fetching batch of {} parameters from AWS Parameter Store",
            param_names.len()
        );

        // Call GetParameters
        match client
            .get_parameters()
            .set_names(Some(param_names.clone()))
            .with_decryption(true)
            .send()
            .await
        {
            Ok(response) => collect_batch_results(&param_name_to_keys, &response, &mut results),
            Err(e) => {
                // Batch call failed entirely, return errors for all keys in this chunk
                for (param_name, keys) in &param_name_to_keys {
                    for key in keys {
                        results.insert(key.clone(), Err(aws_ps_error_to_fnox(&e, param_name)));
                    }
                }
            }
        }

        results
    }

    /// Create or update a parameter in AWS Systems Manager Parameter Store
    async fn put_parameter(
        &self,
        parameter_name: &str,
        parameter_value: &str,
        parameter_type: ParameterType,
    ) -> Result<()> {
        let client = self.create_client().await?;

        // Only SecureString takes a key. Without one, SSM uses the account's default
        let key_id = match parameter_type {
            ParameterType::SecureString => self.kms_key_id.clone(),
            _ => None,
        };

        client
            .put_parameter()
            .name(parameter_name)
            .value(parameter_value)
            .r#type(parameter_type)
            .overwrite(true) // Overwrite if exists
            .set_key_id(key_id)
            .send()
            .await
            .map_err(|e| aws_ps_error_to_fnox(&e, parameter_name))?;

        tracing::debug!(
            "Stored parameter '{}' in AWS Parameter Store",
            parameter_name
        );
        Ok(())
    }
}

#[async_trait]
impl crate::providers::Provider for AwsParameterStoreProvider {
    fn capabilities(&self) -> Vec<crate::providers::ProviderCapability> {
        vec![crate::providers::ProviderCapability::RemoteStorage]
    }

    fn auth_command(&self) -> Option<String> {
        super::aws_shared::sso_login_command(self.profile.as_deref())
    }

    async fn get_secret(&self, value: &str) -> Result<String> {
        let parameter_name = self.get_parameter_name(value);
        tracing::debug!(
            "Getting parameter '{}' from AWS Parameter Store in region '{}'",
            parameter_name,
            self.region
        );

        self.get_parameter_value(&parameter_name).await
    }

    async fn get_secrets_batch(
        &self,
        secrets: &[(String, String)],
    ) -> HashMap<String, Result<String>> {
        use futures::stream::{self, StreamExt};

        tracing::debug!(
            "Getting {} parameters from AWS Parameter Store using batch API",
            secrets.len()
        );

        // AWS SSM GetParameters supports up to 10 parameters per call
        const BATCH_SIZE: usize = 10;

        let client = match self.create_client().await {
            Ok(c) => c,
            Err(e) => {
                // If we can't create client, return errors for all secrets
                return secrets
                    .iter()
                    .map(|(key, _)| {
                        (
                            key.clone(),
                            Err(FnoxError::ProviderAuthFailed {
                                provider: "AWS Parameter Store".to_string(),
                                details: e.to_string(),
                                hint: "Run 'aws sso login' or check AWS credentials".to_string(),
                                url: URL.to_string(),
                            }),
                        )
                    })
                    .collect();
            }
        };

        // Process chunks concurrently (up to 10 concurrent batches)
        let chunks: Vec<_> = secrets.chunks(BATCH_SIZE).map(|c| c.to_vec()).collect();
        let chunk_results: Vec<_> = stream::iter(chunks)
            .map(|chunk| {
                let client = &client;
                async move { self.fetch_batch(client, &chunk).await }
            })
            .buffer_unordered(10)
            .collect()
            .await;

        // Merge all chunk results into a single HashMap
        chunk_results.into_iter().flatten().collect()
    }

    async fn test_connection(&self) -> Result<()> {
        let client = self.create_client().await?;

        // Try to describe parameters to verify connection
        client
            .describe_parameters()
            .max_results(1)
            .send()
            .await
            .map_err(|e| aws_ps_error_to_fnox(&e, "connection-test"))?;

        Ok(())
    }

    async fn put_secret(&self, key: &str, value: &str) -> Result<String> {
        // Without the secret's declaration, treat the value as sensitive
        self.put_secret_with_options(key, value, WriteOptions { sensitive: true })
            .await
    }

    async fn put_secret_with_options(
        &self,
        key: &str,
        value: &str,
        options: WriteOptions,
    ) -> Result<String> {
        let parameter_name = self.get_parameter_name(key);
        self.put_parameter(
            &parameter_name,
            value,
            self.parameter_type(options.sensitive),
        )
        .await?;
        // Return the key name (without prefix) to store in config
        Ok(key.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn provider(non_sensitive_as_string: bool) -> AwsParameterStoreProvider {
        AwsParameterStoreProvider::new(
            "us-east-1".to_string(),
            None,
            None,
            None,
            non_sensitive_as_string,
            None,
            None,
        )
        .unwrap()
    }

    #[test]
    fn writes_secure_string_unless_opted_in_and_not_sensitive() {
        for (opted_in, sensitive, expected) in [
            (false, true, ParameterType::SecureString),
            (false, false, ParameterType::SecureString),
            (true, true, ParameterType::SecureString),
            (true, false, ParameterType::String),
        ] {
            assert_eq!(provider(opted_in).parameter_type(sensitive), expected);
        }
    }

    fn batch_results(
        requested: &[(&str, &str)],
        response: GetParametersOutput,
    ) -> HashMap<String, Result<String>> {
        let mut param_name_to_keys: HashMap<String, Vec<String>> = HashMap::new();
        for (key, name) in requested {
            param_name_to_keys
                .entry(name.to_string())
                .or_default()
                .push(key.to_string());
        }
        let mut results = HashMap::new();
        collect_batch_results(&param_name_to_keys, &response, &mut results);
        results
    }

    fn param(name: &str, selector: Option<&str>, value: &str) -> aws_sdk_ssm::types::Parameter {
        aws_sdk_ssm::types::Parameter::builder()
            .name(name)
            .set_selector(selector.map(str::to_string))
            .value(value)
            .build()
    }

    #[test]
    fn batch_matches_versioned_and_labeled_references() {
        // GetParameters returns the bare name and puts the version or label in Selector
        let response = GetParametersOutput::builder()
            .parameters(param("/myapp/LOG_LEVEL", None, "info"))
            .parameters(param("/myapp/LOG_LEVEL", Some(":3"), "debug"))
            .parameters(param("/myapp/API_KEY", Some(":prod"), "secret"))
            .build();
        let results = batch_results(
            &[
                ("LATEST", "/myapp/LOG_LEVEL"),
                ("PINNED", "/myapp/LOG_LEVEL:3"),
                ("LABELED", "/myapp/API_KEY:prod"),
            ],
            response,
        );
        assert_eq!(results["LATEST"].as_ref().unwrap(), "info");
        assert_eq!(results["PINNED"].as_ref().unwrap(), "debug");
        assert_eq!(results["LABELED"].as_ref().unwrap(), "secret");
    }

    #[test]
    fn batch_reports_missing_versions_as_not_found() {
        let response = GetParametersOutput::builder()
            .invalid_parameters("/myapp/LOG_LEVEL:9")
            .build();
        let results = batch_results(&[("PINNED", "/myapp/LOG_LEVEL:9")], response);
        assert!(matches!(
            results["PINNED"],
            Err(FnoxError::ProviderSecretNotFound { ref secret, .. }) if secret == "/myapp/LOG_LEVEL:9"
        ));
    }
}
