//! Push targets: write-only secret stores that fnox copies values into.
//!
//! A target, such as GitHub Actions secrets, accepts a value but never returns
//! it, so it cannot be a provider. fnox stays the source of truth and
//! `fnox push` copies each secret's resolved value to the targets listed in its
//! `push` field.
//!
//! Each target type is one config struct that implements [`PushTarget`]. Every
//! type is documented in `docs/targets/<type>.md`; a test checks that each
//! config field appears there.

use crate::error::{FnoxError, Result};
use async_trait::async_trait;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub mod azure_container_apps;
mod cli;
pub mod cloudflare_workers;
pub mod fly;
pub mod forgejo_actions;
pub mod github_actions;
pub mod gitlab_ci;
pub mod hcp_terraform;
pub mod vercel;

/// A write-only destination for secret values
#[async_trait]
pub trait PushTarget: Send + Sync {
    /// Where a pushed value ends up, for confirmation prompts and dry runs
    fn describe(&self) -> String;

    /// Every place that a secret called `name` is written to. Two secrets that
    /// share one replace each other, so leave out settings that only change how
    /// a value is stored, and ignore case where the service does. Unlike
    /// [`describe`], this has to tell any two places apart.
    ///
    /// [`describe`]: PushTarget::describe
    fn places(&self, name: &str) -> Vec<String>;

    /// Reject a config that cannot work, before anything is pushed. Returns a
    /// message that the caller prefixes with the target name.
    fn validate(&self) -> std::result::Result<(), String> {
        Ok(())
    }

    /// Reject a secret name this target cannot store, before anything is pushed
    fn validate_name(&self, _name: &str) -> std::result::Result<(), String> {
        Ok(())
    }

    /// Store `value` under `name`, replacing any existing value
    async fn push(&self, name: &str, value: &str) -> Result<()>;

    /// Store every `(name, value)` pair, replacing existing values, and return
    /// one result per pair in the same order. `fnox push` calls this once per
    /// target, so a target where each write has a side effect (such as a new
    /// revision) can override it to write once. The default calls [`push`]
    /// for each pair.
    ///
    /// [`push`]: PushTarget::push
    async fn push_all(&self, values: &[(&str, &str)]) -> Vec<Result<()>> {
        let mut results = Vec::with_capacity(values.len());
        for (name, value) in values {
            results.push(self.push(name, value).await);
        }
        results
    }
}

/// Configuration for a push target
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum PushTargetConfig {
    /// Azure Container Apps environment variables, set through the ARM REST API
    AzureContainerApps(azure_container_apps::AzureContainerApps),
    /// Cloudflare Workers secrets, set with `wrangler secret put`
    CloudflareWorkers(cloudflare_workers::CloudflareWorkers),
    /// Fly.io app secrets, set with `fly secrets import`
    Fly(fly::Fly),
    /// Forgejo or Gitea Actions secrets, set through the REST API
    ForgejoActions(forgejo_actions::ForgejoActions),
    /// GitHub Actions, Dependabot or Codespaces secrets, set with `gh secret set`
    GithubActions(github_actions::GithubActions),
    /// GitLab CI/CD variables, set with `glab variable set`
    GitlabCi(gitlab_ci::GitlabCi),
    /// HCP Terraform or Terraform Enterprise workspace variables, set through
    /// the REST API
    HcpTerraform(hcp_terraform::HcpTerraform),
    /// Vercel environment variables, set with `vercel env add`
    Vercel(vercel::Vercel),
}

impl PushTargetConfig {
    /// The target implementation for this config
    pub fn target(&self) -> &dyn PushTarget {
        match self {
            Self::AzureContainerApps(t) => t,
            Self::CloudflareWorkers(t) => t,
            Self::Fly(t) => t,
            Self::ForgejoActions(t) => t,
            Self::GithubActions(t) => t,
            Self::GitlabCi(t) => t,
            Self::HcpTerraform(t) => t,
            Self::Vercel(t) => t,
        }
    }

    /// Check the config of the target named `name`
    pub fn validate(&self, name: &str) -> Result<()> {
        self.target()
            .validate()
            .map_err(|msg| FnoxError::Config(format!("push target '{name}': {msg}")))
    }
}

/// One entry of a secret's `push` list
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    untagged,
    expecting = "expected a target name or { target = \"<target>\", name = \"<name>\" }"
)]
pub enum PushEntry {
    /// The target's name; the secret keeps its name there
    Target(String),
    /// A target where the secret has another name
    Renamed(RenamedPush),
}

/// A push target where the secret has another name
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RenamedPush {
    /// The target's name
    pub target: String,
    /// The secret's name at the target
    pub name: String,
}

impl PushEntry {
    /// The name of the target under `[targets]`
    pub fn target(&self) -> &str {
        match self {
            Self::Target(target) => target,
            Self::Renamed(renamed) => &renamed.target,
        }
    }

    /// What the secret `key` is called at the target
    pub fn name<'a>(&'a self, key: &'a str) -> &'a str {
        match self {
            Self::Target(_) => key,
            Self::Renamed(renamed) => &renamed.name,
        }
    }

    /// Reject a `name` that targets could misread, such as one that a CLI would
    /// take for an option
    pub fn validate(&self) -> std::result::Result<(), String> {
        match self {
            Self::Renamed(RenamedPush { name, .. })
                if name.starts_with('-') || !is_path_segment(name) =>
            {
                Err(format!(
                    "the name {name:?} may only use letters, digits, `_`, `-` and `.`, and cannot start with `-`"
                ))
            }
            _ => Ok(()),
        }
    }

    /// The entry as written in a config file
    pub fn to_toml_value(&self) -> toml_edit::Value {
        match self {
            Self::Target(target) => target.as_str().into(),
            Self::Renamed(RenamedPush { target, name }) => {
                let mut table = toml_edit::InlineTable::new();
                table.insert("target", target.as_str().into());
                table.insert("name", name.as_str().into());
                table.fmt();
                table.into()
            }
        }
    }
}

/// Whether `segment` is safe to put in a URL path as one segment: a name made
/// of letters, digits, `-`, `_` and `.`, other than `.` and `..`
fn is_path_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment != "."
        && segment != ".."
        && segment
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Reject a name that isn't made of letters, digits and `_`, or that starts with
/// a digit
fn validate_identifier(name: &str) -> std::result::Result<(), String> {
    if name.starts_with(|c: char| c.is_ascii_digit())
        || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Err(format!(
            "the name {name:?} may only use letters, digits and `_`, and cannot start with a digit"
        ));
    }
    Ok(())
}

/// A base URL in one form, whatever the case of its host, a default port or a
/// slash at the end
fn normalized_url(url: &str) -> String {
    let url = reqwest::Url::parse(url).map_or_else(|_| url.to_string(), String::from);
    url.trim_end_matches('/').to_string()
}

/// Documentation URL for a target type
fn docs_url(target_type: &str) -> String {
    format!("https://fnox.jdx.dev/targets/{target_type}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// Whether secrets with these names at these targets replace each other
    fn collide(a: (&str, &str), b: (&str, &str)) -> bool {
        let places = |(config, name): (&str, &str)| {
            let config: PushTargetConfig = toml_edit::de::from_str(config).unwrap();
            config.target().places(name)
        };
        let b = places(b);
        places(a).iter().any(|place| b.contains(place))
    }

    #[test]
    fn places_ignore_settings_that_do_not_change_the_destination() {
        let gh = "type = 'github-actions'\nrepo = 'acme/api'";
        let hcp = "type = 'hcp-terraform'\norganization = 'o'\nworkspace = 'w'\ncategory = 'env'";
        let gitlab = "type = 'gitlab-ci'\nrepo = 'g/p'";
        let fly = "type = 'fly'\napp = 'a'";
        let vercel = "type = 'vercel'\nenvironments = ['production', 'preview']";
        let azure =
            "type = 'azure-container-apps'\nsubscription = 's'\nresource_group = 'rg'\napp = 'a'";
        let worker = "type = 'cloudflare-workers'\nworker = 'api-preview'";
        let forgejo =
            "type = 'forgejo-actions'\nurl = 'https://git.example.com:3000'\nrepo = 'acme/api'";
        let with = |config: &str, line: &str| format!("{config}\n{line}");

        for (a, b) in [
            (gh, with(gh, "app = 'actions'")),
            (gh, gh.replace("acme/api", "Acme/API")),
            (hcp, with(hcp, "description = 'other'\nsensitive = false")),
            (hcp, with(hcp, "url = 'https://app.terraform.io'")),
            (hcp, with(hcp, "url = 'https://App.Terraform.io:443/'")),
            (hcp, hcp.replace("'o'", "'O'")),
            (gitlab, with(gitlab, "environment = '*'\nmasked = true")),
            (gitlab, gitlab.replace("g/p", "G/P")),
            (azure, azure.replace("'rg'", "'RG'")),
            (
                worker,
                "type = 'cloudflare-workers'\nworker = 'api'\nenvironment = 'preview'".into(),
            ),
            (forgejo, forgejo.replace(":3000", ":3000/")),
            (forgejo, forgejo.replace("acme/api", "Acme/Api")),
            (fly, with(fly, "stage = true")),
            (
                vercel,
                "type = 'vercel'\nenvironments = ['preview']\nsensitive = true".into(),
            ),
            (vercel, with(vercel, "scope = 'acme'")),
        ] {
            assert!(collide((a, "TOKEN"), (&b, "TOKEN")), "{a}\n{b}");
            assert!(!collide((a, "TOKEN"), (&b, "OTHER")), "{a}\n{b}");
        }

        for (a, b) in [
            (gh, with(gh, "environment = 'production'")),
            (gh, with(gh, "app = 'dependabot'")),
            (hcp, hcp.replace("'env'", "'terraform'")),
            (hcp, with(hcp, "url = 'https://tfe.example.com'")),
            (forgejo, forgejo.replace(":3000", ":3001")),
            (forgejo, forgejo.replace(":3000", ":3000/git")),
            (azure, azure.replace("'s'", "'other'")),
            (worker, worker.replace("api-preview", "api")),
            (gitlab, with(gitlab, "environment = 'production'")),
            (
                vercel,
                "type = 'vercel'\nenvironments = ['development']".into(),
            ),
        ] {
            assert!(!collide((a, "TOKEN"), (&b, "TOKEN")), "{a}\n{b}");
        }

        // GitHub ignores case in names, GitLab does not
        assert!(collide((gh, "TOKEN"), (gh, "token")));
        assert!(!collide((gitlab, "TOKEN"), (gitlab, "token")));
    }

    /// Every target type has a page in docs/targets/ that mentions each of its
    /// config fields, so the docs cannot fall behind the schema.
    #[test]
    fn every_target_field_is_documented() {
        let schema = serde_json::to_value(schemars::schema_for!(PushTargetConfig)).unwrap();
        let docs = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/targets");
        let variants = schema["oneOf"].as_array().expect("tagged enum schema");
        assert!(!variants.is_empty());
        let overview = std::fs::read_to_string(docs.join("index.md")).unwrap();
        for variant in variants {
            let variant = resolve(&schema, variant);
            let properties = variant["properties"].as_object().unwrap();
            let target_type = properties["type"]["const"]
                .as_str()
                .or_else(|| properties["type"]["enum"][0].as_str())
                .unwrap();
            let path = docs.join(format!("{target_type}.md"));
            let page = std::fs::read_to_string(&path)
                .unwrap_or_else(|_| panic!("missing docs page {}", path.display()));
            for field in properties.keys().filter(|k| *k != "type") {
                assert!(
                    page.contains(&format!("`{field}`")),
                    "{} does not document `{field}`",
                    path.display()
                );
            }
            assert!(
                overview.contains(&format!("/targets/{target_type})")),
                "docs/targets/index.md does not link {target_type}"
            );
        }
    }

    fn resolve<'a>(root: &'a serde_json::Value, v: &'a serde_json::Value) -> &'a serde_json::Value {
        match v.get("$ref").and_then(|r| r.as_str()) {
            Some(r) => {
                let name = r.rsplit('/').next().unwrap();
                root.get("$defs")
                    .or_else(|| root.get("definitions"))
                    .and_then(|d| d.get(name))
                    .unwrap()
            }
            None => v,
        }
    }

    #[test]
    fn path_segments() {
        assert!(is_path_segment("acme-corp.io_1"));
        for bad in ["", ".", "..", "a/b", "a?b", "a#b", "a b", "a%2F"] {
            assert!(!is_path_segment(bad), "{bad}");
        }
    }

    #[test]
    fn rejects_unknown_fields() {
        let err = toml_edit::de::from_str::<PushTargetConfig>(
            "type = \"fly\"\napp = \"x\"\nrepo = \"y\"\n",
        )
        .unwrap_err();
        assert!(err.to_string().contains("repo"), "{err}");
    }
}
