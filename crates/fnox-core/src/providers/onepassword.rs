pub mod discovery;

use crate::env;
use crate::error::{FnoxError, Result};
use crate::providers::Provider as _;
use async_trait::async_trait;
use regex::Regex;
use std::collections::HashMap;
use std::process::Stdio;
use std::sync::{Arc, LazyLock};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::Mutex;

/// Prefix of a reference to one variable of a 1Password Environment:
/// `environment://<environment-id>/<VARIABLE>`.
const ENVIRONMENT_PREFIX: &str = "environment://";

/// Precompiled regex to remove leading error prefixes from stderr output of `op`.
/// [ERROR] YYYY/MM/DD HH:MM:SS message
static ERROR_PREFIX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^\[ERROR\] \d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2} ").unwrap());

/// A secret reference that `op` echoes back in quotes, as in `could not read secret 'op://…'`.
static QUOTED_REFERENCE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"'op://[^']*'").unwrap());

pub struct OnePasswordProvider {
    vault: Option<String>,
    account: Option<String>,
    token: Option<String>,
    /// Variables of each 1Password Environment read so far, keyed by environment ID.
    /// An environment is only readable as a whole bundle, so it is read once and
    /// every variable that references it is served from here.
    environments: Mutex<HashMap<String, Arc<HashMap<String, String>>>>,
}

impl OnePasswordProvider {
    pub fn new(
        vault: Option<String>,
        account: Option<String>,
        token: Option<String>,
    ) -> Result<Self> {
        Ok(Self {
            vault,
            account,
            token,
            environments: Mutex::new(HashMap::new()),
        })
    }

    /// Get the service account token, preferring the configured token over environment variable.
    fn get_token(&self) -> Option<String> {
        self.token
            .as_ref()
            .cloned()
            .or_else(op_service_account_token)
    }

    /// Convert a value to an op:// reference
    fn value_to_reference(&self, value: &str) -> Result<String> {
        // Check if value is already a full op:// reference
        if value.starts_with("op://") {
            return Ok(value.to_string());
        }

        if self.vault.is_none() {
            return Err(FnoxError::ProviderInvalidResponse {
                provider: "1Password".to_string(),
                details: format!("Unknown secret vault for: '{}'", value),
                hint: "Specify a vault in the provider config or use a full 'op://' reference"
                    .to_string(),
                url: "https://fnox.jdx.dev/providers/1password".to_string(),
            });
        }

        // Parse value as "item/field" or just "item"
        // Default field is "password" if not specified
        let parts: Vec<&str> = value.split('/').collect();
        match parts.len() {
            1 => Ok(format!(
                "op://{}/{}/password",
                self.vault.as_ref().unwrap(),
                parts[0]
            )),
            2 => Ok(format!(
                "op://{}/{}/{}",
                self.vault.as_ref().unwrap(),
                parts[0],
                parts[1]
            )),
            _ => Err(FnoxError::ProviderInvalidResponse {
                provider: "1Password".to_string(),
                details: format!("Invalid secret reference format: '{}'", value),
                hint: "Expected 'item', 'item/field', or 'op://vault/item/field'".to_string(),
                url: "https://fnox.jdx.dev/providers/1password".to_string(),
            }),
        }
    }

    /// Read all variables of a 1Password Environment, at most once per provider instance.
    async fn read_environment(&self, id: &str) -> Result<Arc<HashMap<String, String>>> {
        // Held across the read so concurrent lookups of one environment share a single `op` call.
        let mut cache = self.environments.lock().await;
        if let Some(vars) = cache.get(id) {
            return Ok(vars.clone());
        }

        tracing::debug!("Reading 1Password Environment '{}'", id);
        // Stable CLIs (2.42.0+) list an Environment's variables with `op environment secret
        // list`; the old betas (2.33.0-beta.02+) used `op environment read`. Try the stable
        // command first and fall back only when this CLI doesn't know it, so a real failure
        // (not signed in, no access) is never retried. The retired `read` prints help and
        // exits 0 on stable CLIs, which is why it can't be tried first.
        let output = match self
            .execute_op_command(&[
                "environment",
                "secret",
                "list",
                id,
                "--reveal",
                "--format=dotenv",
            ])
            .await
        {
            Err(FnoxError::ProviderCliFailed { details, .. }) if is_unknown_command(&details) => {
                tracing::debug!(
                    "'op environment secret list' is unavailable; trying 'op environment read'"
                );
                self.execute_op_command(&["environment", "read", id])
                    .await
                    .map_err(|e| match e {
                        FnoxError::ProviderCliFailed { details, url, .. }
                            if is_unknown_command(&details) =>
                        {
                            FnoxError::ProviderCliFailed {
                                provider: "1Password".to_string(),
                                details,
                                hint: ENVIRONMENT_CLI_HINT.to_string(),
                                url,
                            }
                        }
                        e => e,
                    })?
            }
            result => result?,
        };

        // Reject output that isn't dotenv before caching it, so a format change surfaces
        // as an error here rather than as "variable not found" for every lookup.
        let vars = parse_dotenv(&output).map_err(|problem| FnoxError::ProviderInvalidResponse {
            provider: "1Password".to_string(),
            details: format!(
                "Could not parse the output of 'op environment' for '{}': {}",
                id, problem
            ),
            hint: format!(
                "Expected dotenv-style KEY=value lines. {}",
                ENVIRONMENT_CLI_HINT
            ),
            url: "https://fnox.jdx.dev/providers/1password".to_string(),
        })?;
        let vars = Arc::new(vars);
        cache.insert(id.to_string(), vars.clone());
        Ok(vars)
    }

    /// Split `<environment-id>/<VARIABLE>` (the part after `environment://`).
    fn parse_environment_ref(spec: &str) -> Result<(&str, &str)> {
        match spec.split_once('/') {
            Some((id, name)) if !id.is_empty() && !name.is_empty() => Ok((id, name)),
            _ => Err(FnoxError::ProviderInvalidResponse {
                provider: "1Password".to_string(),
                details: format!(
                    "Invalid environment reference: '{}{}'",
                    ENVIRONMENT_PREFIX, spec
                ),
                hint: "Expected 'environment://<environment-id>/<VARIABLE>'".to_string(),
                url: "https://fnox.jdx.dev/providers/1password".to_string(),
            }),
        }
    }

    fn lookup_environment_variable(
        vars: &HashMap<String, String>,
        id: &str,
        name: &str,
    ) -> Result<String> {
        vars.get(name)
            .cloned()
            .ok_or_else(|| FnoxError::ProviderSecretNotFound {
                provider: "1Password".to_string(),
                secret: format!("{}{}/{}", ENVIRONMENT_PREFIX, id, name),
                hint: format!("Environment '{}' has no variable named '{}'", id, name),
                url: "https://fnox.jdx.dev/providers/1password".to_string(),
            })
    }

    /// Resolve `<environment-id>/<VARIABLE>` (the part after `environment://`).
    async fn get_environment_variable(&self, spec: &str) -> Result<String> {
        let (id, name) = Self::parse_environment_ref(spec)?;
        let vars = self.read_environment(id).await?;
        Self::lookup_environment_variable(&vars, id, name)
    }

    /// Resolve several `(key, <environment-id>/<VARIABLE>)` pairs. Each Environment is
    /// read once; if that read fails, every variable of it gets the same error without
    /// running `op` again. Failures are not cached, so a later batch retries.
    async fn get_environment_variables_batch(
        &self,
        refs: Vec<(String, String)>,
    ) -> HashMap<String, Result<String>> {
        let mut results = HashMap::new();
        let mut by_environment: Vec<(String, Vec<(String, String)>)> = Vec::new();

        for (key, value) in refs {
            let spec = &value[ENVIRONMENT_PREFIX.len()..];
            match Self::parse_environment_ref(spec) {
                Ok((id, name)) => {
                    match by_environment.iter_mut().find(|(env_id, _)| env_id == id) {
                        Some((_, vars)) => vars.push((key, name.to_string())),
                        None => {
                            by_environment.push((id.to_string(), vec![(key, name.to_string())]))
                        }
                    }
                }
                Err(e) => {
                    results.insert(key, Err(e));
                }
            }
        }

        for (id, wanted) in by_environment {
            match self.read_environment(&id).await {
                Ok(vars) => {
                    for (key, name) in wanted {
                        results.insert(key, Self::lookup_environment_variable(&vars, &id, &name));
                    }
                }
                Err(e) => {
                    for (key, _) in wanted {
                        let err = e.clone_provider_error().unwrap_or_else(|| {
                            FnoxError::ProviderCliFailed {
                                provider: "1Password".to_string(),
                                details: e.to_string(),
                                hint: "Check your 1Password configuration and authentication"
                                    .to_string(),
                                url: "https://fnox.jdx.dev/providers/1password".to_string(),
                            }
                        });
                        results.insert(key, Err(err));
                    }
                }
            }
        }

        results
    }

    /// Execute an op CLI command and return its output with surrounding whitespace trimmed.
    async fn execute_op_command(&self, args: &[&str]) -> Result<String> {
        Ok(self.execute_op_command_raw(args).await?.trim().to_string())
    }

    /// Execute op CLI command with proper authentication, returning stdout byte-for-byte.
    async fn execute_op_command_raw(&self, args: &[&str]) -> Result<String> {
        tracing::debug!("Executing op command with args: {:?}", args);

        let mut cmd = Command::new("op");
        // A read abandoned at the `--timeout` deadline must not leave `op`
        // waiting for an approval nobody will give.
        cmd.kill_on_drop(true);
        if let Some(token) = self.get_token() {
            tracing::debug!(
                "Setting OP_SERVICE_ACCOUNT_TOKEN (token length: {})",
                token.len()
            );
            cmd.env("OP_SERVICE_ACCOUNT_TOKEN", token);
        }
        cmd.args(args);
        if args.first() == Some(&"environment") {
            // The output is parsed as dotenv lines; don't let a user's OP_FORMAT=json change it.
            cmd.env_remove("OP_FORMAT");
        }

        // Add account flag if specified
        if let Some(account) = &self.account {
            cmd.arg("--account").arg(account);
        }

        let output = cmd.output().await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                FnoxError::ProviderCliNotFound {
                    provider: "1Password".to_string(),
                    cli: "op".to_string(),
                    install_hint: "brew install 1password-cli".to_string(),
                    url: "https://fnox.jdx.dev/providers/1password".to_string(),
                }
            } else {
                FnoxError::ProviderCliFailed {
                    provider: "1Password".to_string(),
                    details: e.to_string(),
                    hint: "Check that the 1Password CLI is installed and accessible".to_string(),
                    url: "https://fnox.jdx.dev/providers/1password".to_string(),
                }
            }
        })?;

        if !output.status.success() {
            return Err(op_failure(&output.stderr));
        }

        let stdout =
            String::from_utf8(output.stdout).map_err(|e| FnoxError::ProviderInvalidResponse {
                provider: "1Password".to_string(),
                details: format!("Invalid UTF-8 in command output: {}", e),
                hint: "The secret value contains invalid UTF-8 characters".to_string(),
                url: "https://fnox.jdx.dev/providers/1password".to_string(),
            })?;

        Ok(stdout)
    }

    /// Execute op inject command with stdin/stdout
    async fn execute_op_inject(&self, input: &str) -> Result<String> {
        tracing::debug!("Executing op inject");

        let mut cmd = Command::new("op");
        // A read abandoned at the `--timeout` deadline must not leave `op`
        // waiting for an approval nobody will give.
        cmd.kill_on_drop(true);
        if let Some(token) = self.get_token() {
            tracing::debug!(
                "Setting OP_SERVICE_ACCOUNT_TOKEN (token length: {})",
                token.len()
            );
            cmd.env("OP_SERVICE_ACCOUNT_TOKEN", token);
        }

        // Add account flag if specified
        if let Some(account) = &self.account {
            cmd.arg("--account").arg(account);
        }

        cmd.arg("inject")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                FnoxError::ProviderCliNotFound {
                    provider: "1Password".to_string(),
                    cli: "op".to_string(),
                    install_hint: "brew install 1password-cli".to_string(),
                    url: "https://fnox.jdx.dev/providers/1password".to_string(),
                }
            } else {
                FnoxError::ProviderCliFailed {
                    provider: "1Password".to_string(),
                    details: e.to_string(),
                    hint: "Check that the 1Password CLI is installed and accessible".to_string(),
                    url: "https://fnox.jdx.dev/providers/1password".to_string(),
                }
            }
        })?;

        // Write input to stdin
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(input.as_bytes())
                .await
                .map_err(|e| FnoxError::ProviderCliFailed {
                    provider: "1Password".to_string(),
                    details: format!("Failed to write to stdin: {}", e),
                    hint: "This is an internal error".to_string(),
                    url: "https://fnox.jdx.dev/providers/1password".to_string(),
                })?;
        }

        let output = child
            .wait_with_output()
            .await
            .map_err(|e| FnoxError::ProviderCliFailed {
                provider: "1Password".to_string(),
                details: format!("Failed to wait for command: {}", e),
                hint: "This is an internal error".to_string(),
                url: "https://fnox.jdx.dev/providers/1password".to_string(),
            })?;

        if !output.status.success() {
            return Err(op_failure(&output.stderr));
        }

        let stdout =
            String::from_utf8(output.stdout).map_err(|e| FnoxError::ProviderInvalidResponse {
                provider: "1Password".to_string(),
                details: format!("Invalid UTF-8 in command output: {}", e),
                hint: "The secret value contains invalid UTF-8 characters".to_string(),
                url: "https://fnox.jdx.dev/providers/1password".to_string(),
            })?;

        Ok(stdout)
    }
}

#[async_trait]
impl crate::providers::Provider for OnePasswordProvider {
    async fn discover(
        &self,
        tags: &[String],
    ) -> Result<Vec<crate::providers::discovery::DiscoveredItem>> {
        self.discover_items(tags).await
    }

    async fn get_secret(&self, value: &str) -> Result<String> {
        tracing::debug!("Getting secret '{}' from 1Password", value);

        if let Some(spec) = value.strip_prefix(ENVIRONMENT_PREFIX) {
            return self.get_environment_variable(spec).await;
        }

        let reference = self.value_to_reference(value)?;
        tracing::debug!("Reading 1Password secret: {}", reference);

        // `--no-newline` drops the newline `op read` appends, so the value keeps exactly
        // the bytes 1Password stores (e.g. the final newline of an SSH private key).
        self.execute_op_command_raw(&["read", "--no-newline", &reference])
            .await
    }

    async fn get_secrets_batch(
        &self,
        secrets: &[(String, String)],
    ) -> HashMap<String, Result<String>> {
        // Environment variables come from one `op environment secret list` per environment;
        // everything else is resolved together through `op inject`.
        let (env_refs, op_refs): (Vec<_>, Vec<_>) = secrets
            .iter()
            .cloned()
            .partition(|(_, value)| value.starts_with(ENVIRONMENT_PREFIX));

        let mut results = self.get_op_secrets_batch(&op_refs).await;
        results.extend(self.get_environment_variables_batch(env_refs).await);
        results
    }

    async fn test_connection(&self) -> Result<()> {
        tracing::debug!("Testing connection to 1Password");

        // Try to get the current user as a basic connectivity test
        let output = self.execute_op_command(&["whoami"]).await?;

        tracing::debug!("1Password whoami output: {}", output);

        Ok(())
    }
}

impl OnePasswordProvider {
    /// Resolve vault item references in one `op inject` call.
    async fn get_op_secrets_batch(
        &self,
        secrets: &[(String, String)],
    ) -> HashMap<String, Result<String>> {
        tracing::debug!(
            "Getting {} secrets from 1Password using batch mode",
            secrets.len()
        );

        if secrets.is_empty() {
            return HashMap::new();
        }

        // If only one secret, fall back to single get_secret
        if secrets.len() == 1 {
            let (key, value) = &secrets[0];
            let result = self.get_secret(value).await;
            let mut map = HashMap::new();
            map.insert(key.clone(), result);
            return map;
        }

        // Build input for op inject
        // Each reference is preceded by a marker line carrying a random nonce, so the
        // output can be split back into values without guessing where one ends.
        let nonce = format!("FNOX_OP_BATCH_{:016x}_", rand::random::<u64>());
        let mut input = String::new();
        let mut key_order = Vec::new();
        let mut results = HashMap::new();

        for (key, value) in secrets {
            match self.value_to_reference(value) {
                Ok(reference) => {
                    input.push_str(&format!(
                        "{}\n{}\n",
                        batch_marker(&nonce, key_order.len()),
                        reference
                    ));
                    key_order.push(key.clone());
                }
                Err(e) => {
                    // If we can't build a reference, add error to results
                    tracing::warn!("Failed to build reference for '{}': {}", key, e);
                    results.insert(key.clone(), Err(e));
                }
            }
        }

        // If all secrets failed to build references, return early
        if key_order.is_empty() {
            return results;
        }

        // Closing marker so the last value is delimited like the others.
        input.push_str(&batch_marker(&nonce, key_order.len()));
        input.push('\n');

        tracing::debug!("Injecting secrets with input:\n{}", input);

        // Execute op inject with stdin
        match self.execute_op_inject(&input).await {
            Ok(output) => {
                match parse_inject_output(&output, &nonce, key_order.len()) {
                    Some(values) => {
                        for (key, value) in key_order.iter().zip(values) {
                            results.insert(key.clone(), Ok(value));
                        }
                    }
                    None => {
                        // Output didn't have the shape we sent; read each secret on its own.
                        tracing::warn!(
                            "unexpected op inject output, falling back to individual calls"
                        );
                        for (key, value) in secrets {
                            if !results.contains_key(key) {
                                let result = self.get_secret(value).await;
                                results.insert(key.clone(), result);
                            }
                        }
                    }
                }

                // Check if any secrets are missing from output
                for key in key_order {
                    if !results.contains_key(&key) {
                        results.insert(
                            key.clone(),
                            Err(FnoxError::ProviderSecretNotFound {
                                provider: "1Password".to_string(),
                                secret: key.clone(),
                                hint: "Check that the secret exists in your 1Password vault"
                                    .to_string(),
                                url: "https://fnox.jdx.dev/providers/1password".to_string(),
                            }),
                        );
                    }
                }
            }
            Err(e) => {
                // If op inject failed, fall back to individual get_secret calls
                tracing::warn!("op inject failed, falling back to individual calls: {}", e);
                for (key, value) in secrets {
                    if !results.contains_key(key) {
                        let result = self.get_secret(value).await;
                        results.insert(key.clone(), result);
                    }
                }
            }
        }

        results
    }
}

const ENVIRONMENT_CLI_HINT: &str = "1Password Environments need a 1Password CLI that includes \
    'op environment secret list' (2.42.0 or later) or, on old betas, 'op environment read' \
    (2.33.0-beta.02 or later). Check 'op --version'";

/// Whether `op` rejected a command or flag because this CLI build doesn't have it.
fn is_unknown_command(details: &str) -> bool {
    details.contains("unknown command") || details.contains("unknown flag")
}

/// Parse the dotenv-style `KEY=value` lines printed by `op environment secret list --format=dotenv`
/// (or `op environment read` on old betas).
///
/// Accepts an optional `export ` prefix, blank and `#` comment lines, and single- or
/// double-quoted values (which may span lines). Unquoted values are taken verbatim.
/// Anything else (a line without `=`, an invalid variable name, an unterminated quote)
/// is an error naming the line but never echoing its content, which may be secret.
fn parse_dotenv(input: &str) -> std::result::Result<HashMap<String, String>, String> {
    let mut vars = HashMap::new();
    let mut lines = input.lines().enumerate();

    while let Some((index, line)) = lines.next() {
        let line_no = index + 1;
        let line = line.trim_start();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let Some((key, raw)) = line.split_once('=') else {
            return Err(format!("line {line_no} is not KEY=value"));
        };
        let key = key.trim();
        if !is_valid_variable_name(key) {
            return Err(format!("line {line_no} has an invalid variable name"));
        }

        let raw = raw.trim_start();
        let value = match raw.chars().next() {
            Some(quote @ ('"' | '\'')) => {
                // Quoted: read until the closing quote, continuing onto later lines.
                let mut body = raw[1..].to_string();
                let end = loop {
                    if let Some(end) = find_closing_quote(&body, quote) {
                        break end;
                    }
                    match lines.next() {
                        Some((_, next)) => {
                            body.push('\n');
                            body.push_str(next);
                        }
                        None => return Err(format!("line {line_no} has an unterminated quote")),
                    }
                };
                if quote == '"' {
                    unescape_double_quoted(&body[..end])
                } else {
                    body[..end].to_string()
                }
            }
            _ => raw.trim_end().to_string(),
        };
        vars.insert(key.to_string(), value);
    }

    Ok(vars)
}

fn is_valid_variable_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-')
}

/// Byte index of the first unescaped `quote` in `s`.
fn find_closing_quote(s: &str, quote: char) -> Option<usize> {
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        if escaped {
            escaped = false;
        } else if c == '\\' && quote == '"' {
            escaped = true;
        } else if c == quote {
            return Some(i);
        }
    }
    None
}

fn unescape_double_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some(other @ ('"' | '\\')) => out.push(other),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

/// Classify a failed `op` call from its stderr, so sign-in failures reach auth prompting.
fn op_failure(stderr: &[u8]) -> FnoxError {
    let cow = String::from_utf8_lossy(stderr);
    let replaced = ERROR_PREFIX_RE.replace_all(&cow, "");
    let details = replaced.trim().to_string();

    // Phrases op CLI v2.x prints when it has no usable session or token.
    const AUTH_PATTERNS: &[&str] = &[
        "not signed in",
        "not currently signed in",
        "signed in to an account",
        "authenticate",
        "authorization",
        "session expired",
        "invalid session",
    ];
    // Item, vault, and field names are user-chosen and must not read as an auth error.
    let message = QUOTED_REFERENCE_RE.replace_all(&details, "''");
    if AUTH_PATTERNS.iter().any(|p| message.contains(p)) {
        return FnoxError::ProviderAuthFailed {
            provider: "1Password".to_string(),
            details,
            hint: "Run 'op signin' or set OP_SERVICE_ACCOUNT_TOKEN".to_string(),
            url: "https://fnox.jdx.dev/providers/1password".to_string(),
        };
    }

    FnoxError::ProviderCliFailed {
        provider: "1Password".to_string(),
        details,
        hint: "Check your 1Password configuration and authentication".to_string(),
        url: "https://fnox.jdx.dev/providers/1password".to_string(),
    }
}

pub fn env_dependencies() -> &'static [&'static str] {
    &["OP_SERVICE_ACCOUNT_TOKEN", "FNOX_OP_SERVICE_ACCOUNT_TOKEN"]
}

fn op_service_account_token() -> Option<String> {
    env::var("FNOX_OP_SERVICE_ACCOUNT_TOKEN")
        .or_else(|_| env::var("OP_SERVICE_ACCOUNT_TOKEN"))
        .ok()
}

/// Marker line number `index` of an `op inject` batch.
fn batch_marker(nonce: &str, index: usize) -> String {
    format!("{nonce}{index}")
}

/// Split the output of an `op inject` batch into `count` values, byte-for-byte.
///
/// The input was `marker0 \n ref0 \n marker1 \n ref1 \n … marker<count> \n`, so the
/// output is the same with each reference replaced by its value. Returns `None` if
/// the markers are not found in order.
fn parse_inject_output(output: &str, nonce: &str, count: usize) -> Option<Vec<String>> {
    let first = format!("{}\n", batch_marker(nonce, 0));
    let mut cursor = output.strip_prefix(first.as_str())?;
    let mut values = Vec::with_capacity(count);
    for i in 1..=count {
        let next = format!("\n{}\n", batch_marker(nonce, i));
        let end = cursor.find(&next)?;
        values.push(cursor[..end].to_string());
        cursor = &cursor[end + next.len()..];
    }
    Some(values)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inject_output_keeps_values_byte_for_byte() {
        let n = "N_";
        let out =
            "N_0\n-----BEGIN-----\nabc\n-----END-----\n\nN_1\n\n\nline\nN_2\n\nN_3\nFOO=bar\nN_4\n";
        let values = parse_inject_output(out, n, 4).unwrap();
        assert_eq!(values[0], "-----BEGIN-----\nabc\n-----END-----\n");
        assert_eq!(values[1], "\n\nline");
        assert_eq!(values[2], "");
        assert_eq!(values[3], "FOO=bar");
    }

    #[test]
    fn inject_output_marker_prefixes_do_not_collide() {
        let out: String = (0..=11)
            .map(|i| {
                if i < 11 {
                    format!("N_{i}\nv{i}\n")
                } else {
                    format!("N_{i}\n")
                }
            })
            .collect();
        let values = parse_inject_output(&out, "N_", 11).unwrap();
        assert_eq!(values[1], "v1");
        assert_eq!(values[10], "v10");
    }

    #[test]
    fn inject_output_rejects_unexpected_shape() {
        assert!(parse_inject_output("garbage", "N_", 1).is_none());
        assert!(parse_inject_output("N_0\nv\n", "N_", 1).is_none());
    }

    #[test]
    fn parses_plain_and_exported_lines() {
        let vars = parse_dotenv("# comment\n\nA=1\nexport B=two words\nC=\n").unwrap();
        assert_eq!(vars["A"], "1");
        assert_eq!(vars["B"], "two words");
        assert_eq!(vars["C"], "");
        assert_eq!(vars.len(), 3);
    }

    #[test]
    fn keeps_equals_and_hash_in_unquoted_values() {
        let vars = parse_dotenv("URL=postgres://u:p@h/db?x=1#frag\n").unwrap();
        assert_eq!(vars["URL"], "postgres://u:p@h/db?x=1#frag");
    }

    #[test]
    fn parses_quoted_values() {
        let vars =
            parse_dotenv("A=\"say \\\"hi\\\"\\n\"\nB='raw \\n $x'\nC=\"line1\nline2\"\nD=after\n")
                .unwrap();
        assert_eq!(vars["A"], "say \"hi\"\n");
        assert_eq!(vars["B"], "raw \\n $x");
        assert_eq!(vars["C"], "line1\nline2");
        assert_eq!(vars["D"], "after");
    }

    #[test]
    fn accepts_empty_output() {
        assert!(parse_dotenv("").unwrap().is_empty());
    }

    #[test]
    fn rejects_non_dotenv_output() {
        for bad in [
            "DB_URL=\"unterminated",
            "DB_URL='unterminated\nA=1",
            "not a variable line",
            "{\"variables\": []}",
            "[{\"a\":\"b=c\"}]",
            "1BAD=x",
            "=x",
        ] {
            assert!(parse_dotenv(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn parse_errors_do_not_echo_values() {
        let err = parse_dotenv("A=1\nhunter2 secret").unwrap_err();
        assert!(err.contains("line 2"));
        assert!(!err.contains("hunter2"));
    }

    #[test]
    fn rejects_malformed_environment_references() {
        let provider = OnePasswordProvider::new(None, None, None).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        for spec in ["", "abc", "abc/", "/KEY"] {
            let err = rt.block_on(provider.get_environment_variable(spec));
            assert!(
                matches!(err, Err(FnoxError::ProviderInvalidResponse { .. })),
                "{spec:?}"
            );
        }
    }

    #[test]
    fn signed_out_error_is_auth_failure() {
        let err = op_failure(
            b"[ERROR] 2026/11/02 19:37:10 error initializing client: You are not currently signed in. Please run `op signin --help` for instructions",
        );
        assert!(err.is_auth_error());
        assert!(!err.to_string().contains("[ERROR]"));
    }

    #[test]
    fn other_op_errors_are_cli_failures() {
        let err = op_failure(
            b"[ERROR] 2026/11/02 13:44:03 error initializing client: multiple accounts found.",
        );
        assert!(matches!(err, FnoxError::ProviderCliFailed { .. }));
    }

    #[test]
    fn echoed_reference_names_do_not_look_like_auth_failures() {
        let err = op_failure(
            b"[ERROR] 2026/11/02 13:44:03 could not read secret 'op://Private/api-authorization/password': error initializing client: multiple accounts found.",
        );
        assert!(matches!(err, FnoxError::ProviderCliFailed { .. }));
        assert!(err.to_string().contains("api-authorization"));
    }
}
