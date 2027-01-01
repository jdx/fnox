//! Token creation links and instructions. These settings never create tokens.

use crate::config::SecretConfig;
use crate::expiry::{self, ExpiryStatus};
use chrono::NaiveDate;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use url::Url;

/// Where and how to create a replacement token with `fnox renew`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum RenewConfig {
    /// GitHub fine-grained personal access token form.
    Github {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_name: Option<String>,
        /// Lifetime in days (1–366), subject to the resource owner's policy.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schemars(range(min = 1, max = 366))]
        expires_in: Option<u16>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        permissions: BTreeMap<String, GithubPermission>,
    },
    /// Cloudflare general account API token form, not the R2 S3 form.
    Cloudflare {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account_id: Option<String>,
        permissions: Vec<CloudflarePermission>,
    },
    /// R2 account token form; name, permission, bucket and TTL are manual steps.
    CloudflareR2 {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account_id: Option<String>,
        bucket: String,
        permission: R2Permission,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schemars(range(min = 1))]
        ttl_days: Option<u32>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum GithubPermission {
    Read,
    Write,
    Admin,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CloudflarePermission {
    /// Cloudflare short permission key or canonical permission group ID.
    key: String,
    #[serde(rename = "type")]
    access: CloudflareAccess,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum CloudflareAccess {
    Read,
    Edit,
    Revoke,
    Run,
    Purge,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum R2Permission {
    ObjectReadWrite,
    ObjectReadOnly,
}

impl RenewConfig {
    pub fn validate(&self) -> Result<(), String> {
        let (name, account_id) = match self {
            Self::Github {
                name,
                expires_in,
                permissions,
                ..
            } => {
                if expires_in.is_some_and(|days| !(1..=366).contains(&days)) {
                    return Err("renew.expires_in must be between 1 and 366 days".into());
                }
                for key in permissions.keys() {
                    if key.is_empty()
                        || !key.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
                        || ["name", "description", "target_name", "expires_in"]
                            .contains(&key.as_str())
                    {
                        return Err(format!("invalid GitHub renewal permission: {key}"));
                    }
                }
                (name, None)
            }
            Self::Cloudflare {
                name,
                account_id,
                permissions,
            } => {
                if permissions.is_empty() || permissions.iter().any(|p| p.key.trim().is_empty()) {
                    return Err(
                        "renew.permissions must contain Cloudflare permission keys or IDs".into(),
                    );
                }
                (name, account_id.as_deref())
            }
            Self::CloudflareR2 {
                name,
                account_id,
                bucket,
                ttl_days,
                ..
            } => {
                if bucket.trim().is_empty() {
                    return Err("renew.bucket must not be empty".into());
                }
                if *ttl_days == Some(0) {
                    return Err("renew.ttl_days must be at least 1".into());
                }
                (name, account_id.as_deref())
            }
        };
        if name.trim().is_empty() {
            return Err("renew.name must not be empty".into());
        }
        if let Some(id) = account_id
            && (id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(
                "renew.account_id must be a 32-character hexadecimal Cloudflare account ID".into(),
            );
        }
        Ok(())
    }

    /// Encode metadata as query pairs, never by concatenating unescaped input.
    pub fn url(&self) -> String {
        match self {
            Self::Github {
                name,
                description,
                target_name,
                expires_in,
                permissions,
            } => {
                let mut url =
                    Url::parse("https://github.com/settings/personal-access-tokens/new").unwrap();
                let mut query = url.query_pairs_mut();
                query.append_pair("name", name);
                if let Some(description) = description {
                    query.append_pair("description", description);
                }
                if let Some(target_name) = target_name {
                    query.append_pair("target_name", target_name);
                }
                if let Some(days) = expires_in {
                    query.append_pair("expires_in", &days.to_string());
                }
                for (key, access) in permissions {
                    let access = match access {
                        GithubPermission::Read => "read",
                        GithubPermission::Write => "write",
                        GithubPermission::Admin => "admin",
                    };
                    query.append_pair(key, access);
                }
                drop(query);
                url.into()
            }
            Self::Cloudflare {
                name,
                account_id,
                permissions,
            } => {
                let mut url = cloudflare_url(account_id.as_deref(), "api-tokens");
                url.query_pairs_mut()
                    .append_pair(
                        "permissionGroupKeys",
                        &serde_json::to_string(permissions).unwrap(),
                    )
                    .append_pair("name", name);
                url.into()
            }
            Self::CloudflareR2 { account_id, .. } => {
                let mut url = cloudflare_url(account_id.as_deref(), "r2/api-tokens/create");
                url.query_pairs_mut().append_pair("type", "account");
                url.into()
            }
        }
    }

    /// R2 has no documented prefill parameters for these fields.
    pub fn instructions(&self) -> Option<String> {
        let Self::CloudflareR2 {
            name,
            bucket,
            permission,
            ttl_days,
            ..
        } = self
        else {
            return None;
        };
        let permission = match permission {
            R2Permission::ObjectReadWrite => "Object Read & Write",
            R2Permission::ObjectReadOnly => "Object Read only",
        };
        let mut instructions = format!(
            "Fill in the R2 account token form manually:\n  Name: {name}\n  Permission: {permission}\n  Apply to specific buckets only: {bucket}"
        );
        if let Some(days) = ttl_days {
            instructions.push_str(&format!("\n  TTL: {days} days"));
        }
        Some(instructions)
    }

    /// Creation forms are not the place to revoke the previous token.
    pub fn management_url(&self) -> String {
        match self {
            Self::Github { .. } => "https://github.com/settings/personal-access-tokens".into(),
            Self::Cloudflare { account_id, .. } => {
                cloudflare_url(account_id.as_deref(), "api-tokens").into()
            }
            Self::CloudflareR2 { account_id, .. } => {
                cloudflare_url(account_id.as_deref(), "r2/api-tokens").into()
            }
        }
    }

    pub(crate) fn to_toml_value(&self) -> toml_edit::Value {
        toml_edit::Value::InlineTable(
            toml_edit::ser::to_document(self)
                .unwrap()
                .into_table()
                .into_inline_table(),
        )
    }
}

fn cloudflare_url(account_id: Option<&str>, page: &str) -> Url {
    let mut url = Url::parse("https://dash.cloudflare.com/").unwrap();
    url.query_pairs_mut().append_pair(
        "to",
        &format!("/{}/{page}", account_id.unwrap_or(":account")),
    );
    url
}

/// Why a secret must be updated outside `fnox renew`.
#[derive(Debug, thiserror::Error)]
pub enum RenewalRestriction {
    #[error("it is read-only, so renew it where it is managed")]
    ReadOnly,
    #[error("its value is one part of a stored item; change that part with `fnox edit`")]
    Extracted,
    #[error("its value is a plain `default` in the config; change it there")]
    PlainDefault,
    #[error("it is cached by `fnox sync`; store the new value with `fnox set`, then sync again")]
    Synced,
}

/// The shared capability check for renewal commands and expiry warnings.
pub fn unsupported(secret: &SecretConfig) -> Option<RenewalRestriction> {
    if secret.is_read_only() {
        Some(RenewalRestriction::ReadOnly)
    } else if secret.json_path.is_some() || secret.line.is_some() {
        Some(RenewalRestriction::Extracted)
    } else if secret.default.is_some() && !secret.needs_provider() {
        Some(RenewalRestriction::PlainDefault)
    } else if secret.sync.is_some() {
        Some(RenewalRestriction::Synced)
    } else {
        None
    }
}

/// Expiry guidance uses the same capability check as the renewal command.
pub fn expiry_warning(
    name: &str,
    secret: &SecretConfig,
    flags: &str,
    today: NaiveDate,
    warn_days: u32,
) -> Option<(ExpiryStatus, String)> {
    let url = secret.renewal_url();
    let (status, message) = expiry::warning(
        name,
        secret.expires,
        url.as_deref(),
        flags,
        secret.has_value() && secret.renew.is_none(),
        today,
        warn_days,
    )?;
    let hint = match unsupported(secret) {
        Some(RenewalRestriction::Synced) => {
            let create = url
                .map(|url| format!("create a new value at {url} and "))
                .unwrap_or_default();
            let mut hint = format!(
                "{create}store the new value with `fnox{flags} set {name}`, then sync again"
            );
            if let Some(instructions) = secret.renew.as_ref().and_then(RenewConfig::instructions) {
                hint.push('\n');
                hint.push_str(&instructions);
            }
            hint
        }
        Some(RenewalRestriction::Extracted) => format!(
            "its value is one part of a stored item; change that part with `fnox{flags} edit {name}`"
        ),
        Some(reason) => reason.to_string(),
        None => return Some((status, message)),
    };
    Some((
        status,
        format!(
            "Secret '{name}' {} ({}); {reason}",
            status.describe(),
            secret.expires?,
            reason = hint,
        ),
    ))
}

pub(crate) fn deserialize<'de, D>(deserializer: D) -> Result<Option<RenewConfig>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let config = Option::<RenewConfig>::deserialize(deserializer)?;
    if let Some(config) = &config {
        config.validate().map_err(serde::de::Error::custom)?;
    }
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(settings: &str) -> SecretConfig {
        toml_edit::de::from_str(settings).unwrap()
    }

    fn query(config: &SecretConfig) -> BTreeMap<String, String> {
        Url::parse(&config.renewal_url().unwrap())
            .unwrap()
            .query_pairs()
            .into_owned()
            .collect()
    }

    #[test]
    fn github_metadata_cannot_inject_query_parameters() {
        let secret = parse(
            r#"renew = { type = "github", name = "Deploy & admin=true+#café", description = "Read + check", target_name = "example-org", expires_in = 45, permissions = { contents = "read", pull_requests = "write" } }"#,
        );
        let query = query(&secret);
        assert_eq!(query.len(), 6);
        assert_eq!(query["name"], "Deploy & admin=true+#café");
        assert_eq!(query["description"], "Read + check");
        assert_eq!(query["target_name"], "example-org");
        assert_eq!(query["expires_in"], "45");
        assert_eq!(query["contents"], "read");
        assert_eq!(query["pull_requests"], "write");
        assert!(!query.contains_key("admin"));
    }

    #[test]
    fn cloudflare_encodes_permission_groups_and_account_route() {
        let secret = parse(
            r#"renew = { type = "cloudflare", name = "Example & DNS", account_id = "00000000000000000000000000000000", permissions = [{ key = "dns", type = "edit" }, { key = "6a018a9f2fc74eb6b293b0c548f38b39", type = "read" }] }"#,
        );
        let query = query(&secret);
        assert_eq!(query.len(), 3);
        assert_eq!(query["to"], "/00000000000000000000000000000000/api-tokens");
        assert_eq!(query["name"], "Example & DNS");
        let permissions: serde_json::Value =
            serde_json::from_str(&query["permissionGroupKeys"]).unwrap();
        assert_eq!(
            permissions[0],
            serde_json::json!({ "key": "dns", "type": "edit" })
        );
        assert_eq!(permissions[1]["key"], "6a018a9f2fc74eb6b293b0c548f38b39");
    }

    #[test]
    fn r2_settings_are_instructions_not_unsupported_query_parameters() {
        let secret = parse(
            r#"renew = { type = "cloudflare-r2", name = "Example storage", account_id = "00000000000000000000000000000000", bucket = "example-assets", permission = "object-read-only", ttl_days = 90 }"#,
        );
        let query = query(&secret);
        assert_eq!(query.len(), 2);
        assert_eq!(
            query["to"],
            "/00000000000000000000000000000000/r2/api-tokens/create"
        );
        assert_eq!(query["type"], "account");
        let instructions = secret.renew.unwrap().instructions().unwrap();
        for expected in [
            "manually",
            "Example storage",
            "example-assets",
            "Object Read only",
            "90 days",
        ] {
            assert!(instructions.contains(expected), "{instructions}");
        }
    }

    #[test]
    fn creation_and_revocation_pages_have_separate_precedence() {
        let mut secret = parse(
            r#"url = "https://example.com/manage"
renew = { type = "github", name = "Example" }"#,
        );
        assert!(
            secret
                .renewal_url()
                .unwrap()
                .starts_with("https://github.com/settings/personal-access-tokens/new?")
        );
        assert_eq!(
            secret.revocation_url().unwrap(),
            "https://example.com/manage"
        );
        secret.url = None;
        assert_eq!(
            secret.revocation_url().unwrap(),
            "https://github.com/settings/personal-access-tokens"
        );
        secret.renew = None;
        assert_eq!(secret.renewal_url(), None);
    }

    #[test]
    fn reject_invalid_or_unsupported_settings() {
        for settings in [
            r#"{ type = "github", name = "test", expires_in = 0 }"#,
            r#"{ type = "github", name = "test", expires_in = 367 }"#,
            r#"{ type = "github", name = "test", permissions = { name = "read" } }"#,
            r#"{ type = "github", name = "test", permissions = { "contents&admin" = "write" } }"#,
            r#"{ type = "cloudflare", name = "test", permissions = [] }"#,
            r#"{ type = "cloudflare", name = "test", permissions = [{ key = "dns", type = "write" }] }"#,
            r#"{ type = "cloudflare", name = "test", permissions = [{ key = "dns", type = "edit" }], ttl_days = 90 }"#,
            r#"{ type = "cloudflare-r2", name = "test", account_id = "../profile", bucket = "example", permission = "object-read-only" }"#,
            r#"{ type = "cloudflare-r2", name = "test", bucket = "", permission = "object-read-only" }"#,
            r#"{ type = "cloudflare-r2", name = "test", bucket = "example", permission = "object-read-only", ttl_days = 0 }"#,
        ] {
            assert!(
                toml_edit::de::from_str::<SecretConfig>(&format!("renew = {settings}")).is_err(),
                "accepted {settings}"
            );
        }
    }

    #[test]
    fn renewal_metadata_survives_inline_and_table_updates() {
        for settings in [
            r#"{ type = "github", name = "Example", permissions = { contents = "read" } }"#,
            r#"{ type = "cloudflare", name = "Example", permissions = [{ key = "dns", type = "edit" }] }"#,
            r#"{ type = "cloudflare-r2", name = "Example", bucket = "example-assets", permission = "object-read-write", ttl_days = 90 }"#,
        ] {
            for document in [
                format!("TOKEN = {{ renew = {settings} }}"),
                format!("[TOKEN]\nrenew = {settings}"),
            ] {
                let mut document: toml_edit::DocumentMut = document.parse().unwrap();
                let mut secret = parse(&format!("renew = {settings}"));
                let before = serde_json::to_value(&secret.renew).unwrap();
                secret.expires = Some("2099-01-01".parse().unwrap());
                secret.update_toml_item(&mut document["TOKEN"]);
                let roundtrip: BTreeMap<String, SecretConfig> =
                    toml_edit::de::from_str(&document.to_string()).unwrap();
                assert_eq!(
                    serde_json::to_value(&roundtrip["TOKEN"].renew).unwrap(),
                    before
                );
                assert_eq!(roundtrip["TOKEN"].expires, secret.expires);
            }
        }
    }
}
