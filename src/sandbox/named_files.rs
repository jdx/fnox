//! The local files a fnox config names that hold credentials or secret values,
//! which the sandbox hides. The test below fails for a config field that is
//! neither handled here nor listed there as something else.

use super::expand_literal;
use crate::config::{Config, ProviderConfig, SecretConfig};
use crate::env;
use crate::error::{FnoxError, Result};
use crate::files::{FileConfig, normalize_path};
use crate::lease_backends::LeaseBackendConfig;
use indexmap::IndexMap;
use std::path::{Path, PathBuf};

/// The provider fields that name a file or directory with credentials, or the
/// secrets themselves. In a table, each string is a path.
const PROVIDER_FILES: &[(&str, &[&str])] = &[
    ("age", &["key_file", "identities"]),
    ("enpass", &["keyfile", "vault"]),
    ("foks", &["home"]),
    ("keepass", &["database", "keyfile"]),
    ("keeper-sm", &["config_file"]),
    ("kubernetes", &["kubeconfig"]),
    ("passage", &["identities_file", "store_dir"]),
    ("password-store", &["store_dir"]),
    ("plain", &["file"]),
];

/// The same for lease backends.
const LEASE_FILES: &[(&str, &[&str])] = &[
    ("github-app", &["private_key_file"]),
    ("kubernetes", &["kubeconfig"]),
];

/// The files that `profile`, which includes the inherited ones, names.
pub(super) fn of_profile(config: &Config, profile: &[String], cwd: &Path) -> Result<Vec<PathBuf>> {
    let mut files = Vec::from_iter(config.age_key_file.clone());
    for (name, provider) in &config.get_providers(profile)? {
        let source = crate::providers::path_sources(config, profile, name);
        files.extend(of_provider(name, provider, &source, cwd)?);
    }
    files.extend(of_leases(&config.get_leases(profile)?, cwd)?);
    for secret in config.get_secrets(profile)?.values() {
        files.extend(
            secret
                .source_path
                .as_deref()
                .and_then(|path| secret.source_file(path)),
        );
    }
    for entry in config.get_files(profile)? {
        files.extend(entry.config.source_file());
        files.push(entry.path);
    }
    Ok(files)
}

/// The files that the config file at `path` names, in any profile.
#[cfg(unix)]
pub(super) fn of_layer(layer: &Config, path: &Path, cwd: &Path) -> Result<Vec<PathBuf>> {
    let mut files = Vec::from_iter(layer.age_key_file.clone());
    let mut add = |providers: &IndexMap<String, ProviderConfig>,
                   leases: &IndexMap<String, LeaseBackendConfig>,
                   secrets: &IndexMap<String, SecretConfig>,
                   deployed: &IndexMap<String, FileConfig>|
     -> Result<()> {
        for (name, provider) in providers {
            let source = |_: &str, _: Option<&str>| Some(path.to_path_buf());
            files.extend(of_provider(name, provider, &source, cwd)?);
        }
        files.extend(of_leases(leases, cwd)?);
        files.extend(secrets.values().filter_map(|entry| entry.source_file(path)));
        for (key, entry) in deployed {
            files.push(normalize_path(key, None)?);
            files.extend(
                path.parent()
                    .zip(entry.source.as_ref())
                    .map(|(dir, source)| dir.join(source)),
            );
        }
        Ok(())
    };
    add(
        &layer.providers,
        &layer.leases,
        &layer.secrets,
        &layer.files,
    )?;
    for profile in layer.profiles.values() {
        add(
            &profile.providers,
            &profile.leases,
            &profile.secrets,
            &profile.files,
        )?;
    }
    Ok(files)
}

/// `source` gives the config file that declares a field, or an entry of a
/// table, which is where a relative path starts, as for the provider itself.
///
/// A field that is not a literal path, such as a reference to a secret, names a
/// file only once it is resolved, and the policy is built before any secret is.
/// That is an error rather than a file left readable.
fn of_provider(
    name: &str,
    provider: &ProviderConfig,
    source: &dyn Fn(&str, Option<&str>) -> Option<PathBuf>,
    cwd: &Path,
) -> Result<Vec<PathBuf>> {
    let entry = to_json("provider", name, provider)?;
    let mut files = Vec::new();
    let mut add = |path: &str, source: Option<PathBuf>| {
        let resolved = crate::config_path::resolve_relative_to_file(path, source.as_deref());
        files.push(expand_literal(
            &resolved.to_string_lossy(),
            &env::HOME_DIR,
            cwd,
        ));
    };
    let not_a_path = |field: &str| {
        FnoxError::Config(format!(
            "provider '{name}' sets {field} to something other than a path, \
             so the sandbox cannot tell which file to hide; use a literal path"
        ))
    };
    for field in fields_of(PROVIDER_FILES, &entry) {
        match entry.get(field) {
            None | Some(serde_json::Value::Null) => {}
            Some(serde_json::Value::String(path)) => add(path, source(field, None)),
            Some(serde_json::Value::Object(table)) if *field == "identities" => {
                for (key, value) in table {
                    match value.as_str() {
                        Some(path) => add(path, source(field, Some(key))),
                        // The identity itself comes from another provider
                        None if value.get("provider").is_some() => {}
                        None => return Err(not_a_path(&format!("{field}.{key}"))),
                    }
                }
            }
            Some(_) => return Err(not_a_path(field)),
        }
    }
    Ok(files)
}

/// Relative paths are read from the working directory, as the backends do.
fn of_leases(leases: &IndexMap<String, LeaseBackendConfig>, cwd: &Path) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for (name, lease) in leases {
        let entry = to_json("lease", name, lease)?;
        files.extend(
            fields_of(LEASE_FILES, &entry)
                .iter()
                .filter_map(|field| entry.get(field)?.as_str())
                .map(|path| expand_literal(path, &env::HOME_DIR, cwd)),
        );
    }
    Ok(files)
}

fn to_json(kind: &str, name: &str, entry: &impl serde::Serialize) -> Result<serde_json::Value> {
    serde_json::to_value(entry).map_err(|error| {
        FnoxError::Config(format!(
            "the sandbox cannot tell which files {kind} '{name}' uses: {error}"
        ))
    })
}

fn fields_of(
    table: &'static [(&str, &'static [&'static str])],
    entry: &serde_json::Value,
) -> &'static [&'static str] {
    let kind = entry.get("type").and_then(|kind| kind.as_str());
    table
        .iter()
        .find(|(name, _)| Some(*name) == kind)
        .map_or(&[], |(_, fields)| fields)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use std::collections::{BTreeMap, BTreeSet};

    /// Fields that don't name a file with credentials or secrets. `plugin` of
    /// a Lua provider is code. `path` of `vault` and `infisical` is remote, and
    /// so are the `vault` fields other than the one of `enpass`.
    const OTHER_FIELDS: &str = "
        any-provider: auth_command cache_ttl daemon_cache max_cache_ttl merge
        provider.1password: account token vault
        provider.age: default_identity identity recipients
        provider.aws-kms: endpoint key_id profile region role_arn
        provider.aws-ps: endpoint kms_key_id non_sensitive_as_string prefix profile region role_arn
        provider.aws-sm: endpoint kms_key_id prefix profile region role_arn
        provider.azure-ac: auth endpoint label managed_identity_client_id prefix tenant_id
        provider.azure-kms: auth key_name managed_identity_client_id tenant_id vault_url
        provider.azure-sm: auth managed_identity_client_id prefix tenant_id vault_url
        provider.bitwarden: backend collection folder organization_id profile writable
        provider.bitwarden-sm: profile project_id
        provider.doppler: config project token
        provider.enpass: password
        provider.fido2: credential_id pin rp_id salt
        provider.foks: bot_token host prefix team
        provider.gcp-kms: key keyring location project
        provider.gcp-sm: prefix project
        provider.gopass: mount
        provider.infisical: environment path project_id
        provider.keepass: password
        provider.keeper-sm: token
        provider.keychain: prefix service touch_id
        provider.kubernetes: context namespace prefix
        provider.lua: options plugin
        provider.passage: prefix
        provider.password-store: gpg_opts prefix
        provider.passwordstate: api_key base_url password_list_id verify_ssl
        provider.plain: format
        provider.proton-pass: agent_reason vault
        provider.vault: address credential_command namespace path token
        provider.yubikey: challenge slot
        lease.aws-sts: duration endpoint profile region role_arn
        lease.azure-token: auth duration env_var managed_identity_client_id scope tenant_id
        lease.cloudflare: account_id duration env_var policies token_type
        lease.command: create_command duration revoke_command timeout
        lease.gcp-iam: duration env_var scopes service_account_email
        lease.github-app: api_base app_id duration env_var extends installation_id permissions repositories
        lease.github-oauth: api_base auth_base client_id duration env_var keyring_cache keyring_service open_browser scope
        lease.gitlab: access_level duration env_var group project scopes url
        lease.kubernetes: audiences context duration env_var namespace service_account
        lease.oauth2-client-credentials: audience auth_method client_id duration env_var params revocation_url scope token_url
        lease.tailscale: api_base duration env_var ephemeral preauthorized reusable tags tailnet
        lease.vault: address credential_command duration env_map method namespace secret_path token
        target.azure-container-apps: app auth container managed_identity_client_id resource_group subscription tenant_id
        target.cloudflare-workers: environment worker
        target.fly: app stage
        target.forgejo-actions: org repo url
        target.github-actions: app environment org repo repos visibility
        target.gitlab-ci: description environment group hidden masked protected raw repo variable_type
        target.hcp-terraform: category description hcl organization sensitive url workspace
        target.vercel: environments git_branch scope sensitive
        secret: as_file cache_ttl daemon_cache default description env expires expires_warn_days if_missing json_path line max_cache_ttl provider push read_only renew revoke_old sensitive sync url value
        file: description provider sync value
        profile: default_provider files inherits leases providers secrets targets
        config: audit daemon default_provider env expires_warn_days files forward if_missing leases mcp plugins profiles prompt_auth providers proxy redact_exec root secrets targets
    ";

    /// The fields handled outside the tables above. `import` is with the
    /// config files.
    const OTHER_FILES: &str = "
        secret: source
        file: source
        config: age_key_file import
    ";

    fn listed(text: &str) -> BTreeMap<&str, BTreeSet<&str>> {
        text.trim()
            .lines()
            .map(|line| {
                let (name, fields) = line.trim().split_once(": ").unwrap();
                (name, fields.split(' ').collect())
            })
            .collect()
    }

    fn properties<'a>(schema: &'a Value, defs: &'a Value) -> BTreeMap<&'a str, &'a Value> {
        let mut found: BTreeMap<_, _> = schema["properties"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(name, field)| (name.as_str(), field))
            .collect();
        if let Some(name) = schema["$ref"].as_str() {
            found.extend(properties(&defs[name.rsplit('/').next().unwrap()], defs));
        }
        for part in schema["allOf"].as_array().into_iter().flatten() {
            found.extend(properties(part, defs));
        }
        found
    }

    #[test]
    fn every_config_field_is_known_to_name_a_secret_file_or_not() {
        let schema = serde_json::to_value(schemars::schema_for!(Config)).unwrap();
        let defs = &schema["$defs"];
        let mut entries: Vec<(String, BTreeMap<&str, &Value>)> = vec![
            ("config".into(), properties(&schema, defs)),
            ("profile".into(), properties(&defs["ProfileConfig"], defs)),
            ("secret".into(), properties(&defs["SecretConfig"], defs)),
            ("file".into(), properties(&defs["FileConfig"], defs)),
        ];
        for (kind, name) in [
            ("provider", "ProviderConfig"),
            ("lease", "LeaseBackendConfig"),
            ("target", "PushTargetConfig"),
        ] {
            let variants = defs[name]["oneOf"]
                .as_array()
                .or(defs[name]["anyOf"].as_array());
            for variant in variants.unwrap() {
                let mut fields = properties(variant, defs);
                let tag = fields.remove("type").unwrap()["const"].as_str().unwrap();
                entries.push((format!("{kind}.{tag}"), fields));
            }
        }

        let other = listed(OTHER_FIELDS);
        let mut expected = listed(OTHER_FILES);
        let tables = [("provider", PROVIDER_FILES), ("lease", LEASE_FILES)];
        let handled: Vec<(String, &[&str])> = tables
            .iter()
            .flat_map(|(kind, table)| {
                table
                    .iter()
                    .map(move |(tag, fields)| (format!("{kind}.{tag}"), *fields))
            })
            .collect();
        for (name, fields) in &handled {
            expected.entry(name).or_default().extend(*fields);
        }
        for (name, fields) in &other {
            let known = expected.entry(name).or_default();
            for field in fields {
                assert!(known.insert(field), "{name}.{field} is listed twice");
            }
        }
        let common = expected.remove("any-provider").unwrap();
        for (name, fields) in entries {
            let mut known = expected.remove(name.as_str()).unwrap_or_default();
            if name.starts_with("provider.") {
                known.extend(&common);
            }
            let fields: BTreeSet<&str> = fields.into_keys().collect();
            let new: Vec<_> = fields.difference(&known).collect();
            let gone: Vec<_> = known.difference(&fields).collect();
            assert!(
                new.is_empty(),
                "does {name} {new:?} name a local file with credentials or secrets? If so, add it \
                 to PROVIDER_FILES or LEASE_FILES so the sandbox hides it, and otherwise to \
                 OTHER_FIELDS"
            );
            assert!(gone.is_empty(), "{name} has no field {gone:?} any more");
        }
        assert!(
            expected.is_empty(),
            "not in the config any more: {expected:?}"
        );
    }

    fn collected(text: &str) -> Vec<PathBuf> {
        let config: Config = toml_edit::de::from_str(text).unwrap();
        of_profile(&config, &[], Path::new("/work")).unwrap()
    }

    /// Each field in the tables, set to a path, is collected.
    #[test]
    fn files_of_every_listed_field_are_collected() {
        let required = |kind: &str| match kind {
            "age" => "recipients = [\"age1example\"]",
            "github-app" => "app_id = \"1\"\ninstallation_id = \"2\"",
            _ => "",
        };
        for (section, table) in [("providers", PROVIDER_FILES), ("leases", LEASE_FILES)] {
            for (kind, fields) in table {
                let mut text = format!("[{section}.it]\ntype = \"{kind}\"\n{}\n", required(kind));
                if (section, *kind) == ("leases", "kubernetes") {
                    text += "service_account = \"it\"\n";
                }
                let mut paths = BTreeSet::new();
                for field in *fields {
                    let path = format!("/keys/{field}");
                    text += &match *field {
                        "identities" => format!("{field} = {{ first = \"{path}\" }}\n"),
                        _ => format!("{field} = \"{path}\"\n"),
                    };
                    paths.insert(PathBuf::from(path));
                }
                assert_eq!(BTreeSet::from_iter(collected(&text)), paths, "{text}");
            }
        }
    }

    #[test]
    fn relative_paths_start_at_the_config_that_declares_them() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let path = root.join("fnox.toml");
        std::fs::write(root.join("token.enc"), "ciphertext").unwrap();
        std::fs::write(
            &path,
            r#"
[providers.passage]
type = "passage"
identities_file = "keys/passage"

[providers.age]
type = "age"
recipients = ["age1example"]
identities = { first = "keys/first" }

[secrets]
TOKEN = { provider = "age", source = "token.enc" }
"#,
        )
        .unwrap();
        let expected = ["keys/first", "keys/passage", "token.enc"].map(|file| root.join(file));
        let config = Config::load(&path).unwrap();
        let mut files = of_profile(&config, &[], Path::new("/work")).unwrap();
        files.sort();
        assert_eq!(files, expected);
        #[cfg(unix)]
        {
            let mut files = of_layer(&config, &path, Path::new("/work")).unwrap();
            files.sort();
            assert_eq!(files, expected);
        }
    }

    #[test]
    fn deployed_files_are_collected() {
        assert_eq!(
            collected("[files]\n\"/deployed/token\" = { value = \"it\" }\n"),
            [PathBuf::from("/deployed/token")]
        );
    }

    #[test]
    fn a_file_that_is_not_a_path_is_an_error() {
        for (field, provider) in [
            (
                "database",
                "type = \"keepass\"\ndatabase = { secret = \"PATH\" }",
            ),
            (
                "identities.work",
                "type = \"age\"\nrecipients = [\"age1example\"]\n\
                 identities = { work = { secret = \"PATH\" } }",
            ),
        ] {
            let config: Config =
                toml_edit::de::from_str(&format!("[providers.it]\n{provider}\n")).unwrap();
            let error = of_profile(&config, &[], Path::new("/work")).unwrap_err();
            assert!(error.to_string().contains(field), "{error}");
        }
    }

    #[test]
    fn an_identity_from_a_provider_names_no_file() {
        assert!(
            collected(
                "[providers.it]\ntype = \"age\"\nrecipients = [\"age1example\"]\n\
                 identities = { work = { provider = \"keychain\", value = \"key\" } }\n"
            )
            .is_empty()
        );
    }
}
