use crate::env;
use crate::error::{FnoxError, Result};
use crate::providers::{Provider, ProviderCapability, WriteTarget};
use async_trait::async_trait;
use base64::Engine;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fmt;
use std::fs::File;
use std::path::Path;
use std::process::{Output, Stdio};
use tokio::process::Command;
use tokio::sync::OnceCell;

const URL: &str = "https://fnox.jdx.dev/providers/bitwarden";

/// `type` of a login item in `bw` JSON.
const LOGIN_ITEM: u64 = 1;
/// `type` of a text and a hidden custom field in `bw` JSON. The others, boolean and linked, don't
/// hold free text.
const TEXT_FIELD: u64 = 0;
const HIDDEN_FIELD: u64 = 1;

/// Held while one `bw` command runs. See [`lock_bw`].
const COMMAND_LOCK: &str = "bitwarden.lock";
/// Held from looking an item up to saving it, so two fnox processes can't both create it, or
/// undo each other's change to it. Always taken before [`COMMAND_LOCK`].
const WRITE_LOCK: &str = "bitwarden-write.lock";

/// Reads secrets from a Bitwarden vault through the `bw` or `rbw` CLI, and with `writable` set
/// also stores them there through `bw`.
pub struct BitwardenProvider {
    collection: Option<String>,
    organization_id: Option<String>,
    profile: Option<String>,
    /// Folder name or nested path (e.g. `MyApp/Production`) that scopes item lookups.
    folder: Option<String>,
    backend: BitwardenBackend,
    /// Whether `fnox set` may create and edit items.
    writable: bool,
    /// `bw` folder ID for `folder`, resolved on first use and shared by later lookups.
    folder_id: OnceCell<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum BitwardenBackend {
    Bw,
    Rbw,
}

#[derive(Debug, Deserialize)]
struct BitwardenItem {
    #[serde(default)]
    fields: Vec<BitwardenField>,
}

#[derive(Debug, Deserialize)]
struct BitwardenField {
    name: Option<String>,
    value: Option<String>,
}

/// One folder or item from `bw list` JSON output. The built-in "No Folder" entry has no `id`.
#[derive(Debug, Deserialize)]
struct BitwardenListEntry {
    id: Option<String>,
    name: String,
    #[serde(default, rename = "organizationId")]
    organization_id: Option<String>,
    #[serde(default, rename = "collectionIds")]
    collection_ids: Vec<String>,
}

impl fmt::Display for BitwardenBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BitwardenBackend::Bw => write!(f, "bw"),
            BitwardenBackend::Rbw => write!(f, "rbw"),
        }
    }
}

impl BitwardenProvider {
    fn parse_reference(value: &str) -> (&str, &str) {
        value.split_once('/').unwrap_or((value, "password"))
    }

    /// Creates a provider from its config fields; `backend` defaults to `bw`.
    pub fn new(
        collection: Option<String>,
        organization_id: Option<String>,
        profile: Option<String>,
        folder: Option<String>,
        backend: Option<BitwardenBackend>,
        writable: bool,
    ) -> Result<Self> {
        if writable && backend == Some(BitwardenBackend::Rbw) {
            return Err(FnoxError::Config(
                "Bitwarden provider: writable = true needs the bw backend; rbw is read-only in fnox"
                    .to_string(),
            ));
        }
        Ok(Self {
            collection,
            organization_id,
            profile,
            folder,
            backend: backend.unwrap_or(BitwardenBackend::Bw),
            writable,
            folder_id: OnceCell::new(),
        })
    }

    fn build_command(
        &self,
        kind: Option<&str>,
        item_name: &str,
    ) -> Result<tokio::process::Command> {
        match &self.backend {
            BitwardenBackend::Bw => self.build_bw_command(kind, item_name),
            BitwardenBackend::Rbw => self.build_rbw_command(kind, item_name),
        }
    }

    /// Builds `bw get <field> <item>`, or `bw get item <item>` for custom fields.
    ///
    /// `item_name` may be an item name or, for folder-scoped lookups, a resolved item ID.
    fn build_bw_command(
        &self,
        kind: Option<&str>,
        item_name: &str,
    ) -> Result<tokio::process::Command> {
        // Build the bw get command
        // bw get <type> <name> [--output json]
        // where type can be: item, username, password, uri, totp, notes, exposed, attachment

        let mut cmd = Command::new("bw");
        cmd.arg("get");

        // Determine the field type to retrieve
        let field_type = match kind {
            None | Some("password") => Some("password"),
            Some("username") => Some("username"),
            Some("notes") => Some("notes"),
            Some("uri") | Some("url") => Some("uri"),
            Some("totp") => Some("totp"),
            Some(_) => {
                // For custom fields, we need the full item JSON
                cmd.arg("item");
                cmd.arg(item_name);
                None // Special case handled, no field type needed
            }
        };

        // For standard field types, add the field type and item name
        if let Some(field_type) = field_type {
            cmd.arg(field_type);
            cmd.arg(item_name);
        }

        if let Some(ref org) = self.organization_id {
            cmd.args(["--organizationid", org]);
        }

        self.apply_bw_session_and_profile(&mut cmd)?;

        Ok(cmd)
    }

    /// Builds `bw list <args>` with the session token and profile applied.
    fn build_bw_list_command(&self, args: &[&str]) -> Result<tokio::process::Command> {
        self.build_bw_args_command(&[&["list"], args].concat())
    }

    /// Builds `bw <args>` with the session token and profile applied.
    fn build_bw_args_command(&self, args: &[&str]) -> Result<tokio::process::Command> {
        let mut cmd = Command::new("bw");
        cmd.args(args);
        self.apply_bw_session_and_profile(&mut cmd)?;
        Ok(cmd)
    }

    /// Passes the session from `FNOX_BW_SESSION`/`BW_SESSION` and points `bw` at the configured
    /// profile's data directory, unless `BITWARDENCLI_APPDATA_DIR` is already set.
    ///
    /// Fails with an auth error when no session token is available.
    fn apply_bw_session_and_profile(&self, cmd: &mut Command) -> Result<()> {
        // Check if session token is available
        let session_token = bw_session_token();
        let token = if let Some(token) = &session_token {
            tracing::debug!(
                "Found BW_SESSION token in environment (length: {})",
                token.len()
            );
            token
        } else {
            // BW_SESSION not found. The caller may still resolve it from config and retry,
            // so log at debug level; the returned auth error reports it if nothing recovers.
            tracing::debug!(
                "BW_SESSION token not found in environment. Set BW_SESSION=$(bw unlock --raw) or FNOX_BW_SESSION"
            );
            return Err(FnoxError::ProviderAuthFailed {
                provider: "Bitwarden".to_string(),
                details: "Session token not found".to_string(),
                hint: "Set BW_SESSION=$(bw unlock --raw) or FNOX_BW_SESSION".to_string(),
                url: "https://fnox.jdx.dev/providers/bitwarden".to_string(),
            });
        };

        set_bw_session(cmd, token);

        if let Some(profile) = &self.profile {
            match std::env::var("BITWARDENCLI_APPDATA_DIR") {
                Ok(existing_value) => {
                    tracing::warn!(
                        "BITWARDENCLI_APPDATA_DIR is already set to '{}', not overriding with profile '{}'",
                        existing_value,
                        profile
                    );
                }
                Err(_) => {
                    cmd.env(
                        "BITWARDENCLI_APPDATA_DIR",
                        format!(
                            "{}/Bitwarden CLI {}",
                            dirs::config_dir().unwrap().display(),
                            profile
                        ),
                    );
                }
            }
        }

        Ok(())
    }

    /// Builds `rbw get` (or `rbw code` for TOTP), adding `--folder` when a folder is set.
    fn build_rbw_command(
        &self,
        kind: Option<&str>,
        item_name: &str,
    ) -> Result<tokio::process::Command> {
        let mut cmd = Command::new("rbw");

        match kind {
            None | Some("password") => {
                // password is default output
                cmd.args(["get", item_name]);
            }
            Some("username") => {
                cmd.args(["get", item_name, "--field", "username"]);
            }
            Some("notes") => {
                cmd.args(["get", item_name, "--field", "notes"]);
            }
            Some("uri") | Some("url") => {
                cmd.args(["get", item_name, "--field", "uri"]);
            }
            Some("totp") => {
                // rbw uses a separate subcommand for TOTP
                cmd.args(["code", item_name]);
            }
            Some(field) => {
                cmd.args(["get", item_name, "--field", field]);
            }
        }

        if let Some(folder) = &self.folder {
            cmd.args(["--folder", folder]);
        }

        if let Some(profile) = &self.profile {
            cmd.env("RBW_PROFILE", profile);
        }

        Ok(cmd)
    }

    async fn execute_command(&self, cmd: &mut Command) -> Result<String> {
        self.execute_command_with_input(cmd, None).await
    }

    /// Runs `cmd`, writing `input` to its stdin if there is any.
    async fn execute_command_with_input(
        &self,
        cmd: &mut Command,
        input: Option<&str>,
    ) -> Result<String> {
        // Close stdin to prevent bw from prompting for passwords interactively
        // This is especially important in CI environments where there's no TTY
        cmd.stdin(Stdio::null());

        // The BW_SESSION environment variable should be set externally
        // Users should run: export BW_SESSION=$(bw unlock --raw)
        // Or they can set FNOX_BW_SESSION and we'll use that

        let cli = match self.backend {
            BitwardenBackend::Bw => "bw",
            BitwardenBackend::Rbw => "rbw",
        };
        let lock = match self.backend {
            BitwardenBackend::Bw => match lock_bw(COMMAND_LOCK, input.is_some()).await {
                Ok(lock) => Some(lock),
                // Only writes have input
                Err(e) if input.is_some() => return Err(write_lock_failed(&e)),
                Err(e) => {
                    tracing::debug!("Running bw without a lock: {e}");
                    None
                }
            },
            BitwardenBackend::Rbw => None,
        };
        // `--timeout` drops this future but leaves `bw` running. As its stdin, the (empty) lock
        // file stays open, and so locked, until `bw` exits. A Windows lock belongs to the process
        // that took it, so there it is only held while fnox waits.
        let output = match input {
            None => {
                #[cfg(unix)]
                if let Some(lock) = lock {
                    cmd.stdin(lock);
                }
                let output = cmd.output().await;
                #[cfg(unix)]
                cmd.stdin(Stdio::null()); // closes our copy of the lock file
                #[cfg(not(unix))]
                drop(lock);
                output
            }
            Some(input) => {
                // Stdin is taken, so `bw` inherits the lock file as an extra descriptor instead
                #[cfg(unix)]
                if let Some(lock) = &lock {
                    keep_open_in_child(cmd, lock);
                }
                let output = output_with_input(cmd, input).await;
                drop(lock);
                output
            }
        };
        let output = output.map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                FnoxError::ProviderCliNotFound {
                    provider: "Bitwarden".to_string(),
                    cli: cli.to_string(),
                    install_hint: match self.backend {
                        BitwardenBackend::Bw => "brew install bitwarden-cli".to_string(),
                        BitwardenBackend::Rbw => "brew install rbw".to_string(),
                    },
                    url: "https://fnox.jdx.dev/providers/bitwarden".to_string(),
                }
            } else {
                FnoxError::ProviderCliFailed {
                    provider: "Bitwarden".to_string(),
                    details: e.to_string(),
                    hint: format!("Check that {} is installed and accessible", cli),
                    url: "https://fnox.jdx.dev/providers/bitwarden".to_string(),
                }
            }
        })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stderr_str = stderr.trim();

            // Check for Bitwarden CLI auth errors (tested with bw CLI)
            // More specific patterns to avoid false positives
            if stderr_str.contains("vault is locked")
                || stderr_str.contains("You are not logged in")
                || stderr_str.contains("session key is invalid")
                || stderr_str.contains("BW_SESSION")
                || stderr_str.contains("You must login")
            {
                return Err(FnoxError::ProviderAuthFailed {
                    provider: "Bitwarden".to_string(),
                    details: stderr_str.to_string(),
                    hint: format!("Run '{cli} unlock' and set BW_SESSION or FNOX_BW_SESSION"),
                    url: "https://fnox.jdx.dev/providers/bitwarden".to_string(),
                });
            }

            return Err(FnoxError::ProviderCliFailed {
                provider: "Bitwarden".to_string(),
                details: stderr_str.to_string(),
                hint: "Check your Bitwarden configuration".to_string(),
                url: "https://fnox.jdx.dev/providers/bitwarden".to_string(),
            });
        }

        let stdout =
            String::from_utf8(output.stdout).map_err(|e| FnoxError::ProviderInvalidResponse {
                provider: "Bitwarden".to_string(),
                details: format!("Invalid UTF-8: {}", e),
                hint: "The secret value contains invalid UTF-8 characters".to_string(),
                url: "https://fnox.jdx.dev/providers/bitwarden".to_string(),
            })?;

        Ok(stdout.trim().to_string())
    }

    /// Returns the `bw` folder ID for `folder`, querying `bw list folders` only once per provider.
    async fn resolve_bw_folder_id(&self, folder: &str) -> Result<String> {
        self.folder_id
            .get_or_try_init(|| async {
                let mut cmd = self.build_bw_list_command(&["folders", "--search", folder])?;
                let output = self.execute_command(&mut cmd).await?;
                let folders = parse_list_entries("folders", &output)?;
                select_entry("folder", folder, folders)
            })
            .await
            .cloned()
    }

    /// Finds the ID of `item_name` inside `folder` that also belongs to the configured
    /// collection and organization.
    ///
    /// `bw list items` ORs its `--folderid`/`--collectionid`/`--organizationid` filters, so only
    /// the folder is passed to `bw` and the other filters are intersected locally.
    /// A missing item is reported as `<folder>/<item>` not found.
    async fn resolve_bw_item_id(&self, folder: &str, item_name: &str) -> Result<String> {
        let folder_id = self.resolve_bw_folder_id(folder).await?;
        let mut args = vec!["items", "--folderid", &folder_id];
        // An ID is matched here, against the whole folder, not left to `--search`
        if !is_item_id(item_name) {
            args.extend(["--search", item_name]);
        }
        let mut cmd = self.build_bw_list_command(&args)?;
        let output = self.execute_command(&mut cmd).await?;
        let mut items = parse_list_entries("items", &output)?;
        self.retain_in_scope(&mut items);
        select_item_by_id_or_name(item_name, items).map_err(|e| match e {
            FnoxError::ProviderSecretNotFound { hint, url, .. } => {
                FnoxError::ProviderSecretNotFound {
                    provider: "Bitwarden".to_string(),
                    secret: format!("{folder}/{item_name}"),
                    hint,
                    url,
                }
            }
            e => e,
        })
    }

    /// Finds the ID of the item that `reference` (a name or an ID) points to inside
    /// `collection`, because `bw get` cannot filter by collection itself.
    ///
    /// The organization is intersected locally, as for folders.
    async fn resolve_bw_collection_item_id(
        &self,
        collection: &str,
        reference: &str,
    ) -> Result<String> {
        let mut args = vec!["items", "--collectionid", collection];
        // An ID is matched here, against the whole collection, not left to `--search`
        if !is_item_id(reference) {
            args.extend(["--search", reference]);
        }
        let mut cmd = self.build_bw_list_command(&args)?;
        let output = self.execute_command(&mut cmd).await?;
        let mut items = parse_list_entries("items", &output)?;
        self.retain_in_scope(&mut items);
        select_item_by_id_or_name(reference, items)
    }

    /// Finds the ID of the item `item_name` when neither a folder nor a collection is set.
    ///
    /// Only for a writable provider: `bw get` fails when a name is also part of other items'
    /// names, so it could not read back an item that a write matched by its exact name.
    async fn resolve_bw_unscoped_item_id(&self, item_name: &str) -> Result<String> {
        let mut cmd = self.build_bw_list_command(&["items", "--search", item_name])?;
        let output = self.execute_command(&mut cmd).await?;
        let mut items = parse_list_entries("items", &output)?;
        self.retain_in_scope(&mut items);
        select_entry("item", item_name, items)
    }

    /// Takes the lock that a write holds from its lookup until it is saved, and updates the
    /// local copy of the vault.
    async fn begin_write(&self) -> Result<File> {
        // Without the lock, another fnox could create the item twice or lose this change
        let writing = lock_bw(WRITE_LOCK, true)
            .await
            .map_err(|e| write_lock_failed(&e))?;
        // Each command takes this lock itself, but reads go on without it if it can't be
        // taken. A write must not get as far as `bw sync` then.
        drop(
            lock_bw(COMMAND_LOCK, true)
                .await
                .map_err(|e| write_lock_failed(&e))?,
        );

        // `bw` works on a local copy of the vault. An old one would hide an item created
        // elsewhere, or bring back old values of the fields that this write leaves alone.
        self.refresh().await?;
        Ok(writing)
    }

    /// The ID of the folder that writes are limited to, if one is configured.
    async fn write_folder_id(&self) -> Result<Option<String>> {
        match &self.folder {
            Some(folder) => Ok(Some(self.exact_folder_id(folder).await?)),
            None => Ok(None),
        }
    }

    /// Returns the full JSON of the item a write to `item_name` (a name or an ID) edits, or
    /// `None` if there is no such item in the provider's scope yet.
    ///
    /// Unlike reads, this accepts only an exact name. `folder_id` is that of the configured folder.
    async fn find_item_to_edit(
        &self,
        item_name: &str,
        folder_id: Option<&str>,
    ) -> Result<Option<Value>> {
        let by_id = is_item_id(item_name);
        let json = if by_id {
            let mut cmd = self.build_bw_args_command(&["get", "item", item_name])?;
            format!("[{}]", self.execute_command(&mut cmd).await?)
        } else {
            let mut cmd = self.build_bw_list_command(&["items", "--search", item_name])?;
            self.execute_command(&mut cmd).await?
        };
        let items: Vec<Value> = parse_json("items", &json)?;
        let mut matches: Vec<_> = items
            .into_iter()
            .filter(|item| by_id || item["name"].as_str() == Some(item_name))
            .filter(|item| self.contains_item(item, folder_id))
            .collect();
        match matches.len() {
            0 if by_id => Err(FnoxError::ProviderSecretNotFound {
                provider: "Bitwarden".to_string(),
                secret: format!("item '{item_name}'"),
                hint: "The item with this ID is outside the provider's folder, collection or organization"
                    .to_string(),
                url: URL.to_string(),
            }),
            0 => Ok(None),
            1 => Ok(matches.pop()),
            n => Err(FnoxError::ProviderCliFailed {
                provider: "Bitwarden".to_string(),
                details: format!("{n} items are named '{item_name}'; not choosing one to overwrite"),
                hint: "Set the secret's value to the item's ID, or limit the provider to a folder or collection"
                    .to_string(),
                url: URL.to_string(),
            }),
        }
    }

    /// Whether `item`, as `bw` JSON, is in the configured folder, collection and organization.
    fn contains_item(&self, item: &Value, folder_id: Option<&str>) -> bool {
        folder_id.is_none_or(|id| item["folderId"] == id)
            && self.collection.as_ref().is_none_or(|collection| {
                item["collectionIds"]
                    .as_array()
                    .is_some_and(|ids| ids.iter().any(|id| id == collection))
            })
            && self
                .organization_id
                .as_ref()
                .is_none_or(|org| item["organizationId"] == org.as_str())
    }

    /// Returns the ID of the folder named exactly `folder`, for writes.
    async fn exact_folder_id(&self, folder: &str) -> Result<String> {
        let mut cmd = self.build_bw_list_command(&["folders", "--search", folder])?;
        let output = self.execute_command(&mut cmd).await?;
        let mut folders = parse_list_entries("folders", &output)?;
        folders.retain(|entry| entry.name == folder);
        select_entry("folder", folder, folders)
    }

    /// Returns the organization that a new item belongs to, or `None` for a personal item.
    async fn organization_for_new_item(&self) -> Result<Option<String>> {
        let Some(collection) = &self.collection else {
            return match &self.organization_id {
                None => Ok(None),
                Some(_) => Err(FnoxError::Config(
                    "Bitwarden provider: creating an item in an organization needs a collection; set collection next to organization_id"
                        .to_string(),
                )),
            };
        };
        if let Some(org) = &self.organization_id {
            return Ok(Some(org.clone()));
        }
        let mut cmd = self.build_bw_list_command(&["collections"])?;
        let output = self.execute_command(&mut cmd).await?;
        parse_list_entries("collections", &output)?
            .into_iter()
            .find(|entry| entry.id.as_ref() == Some(collection))
            .and_then(|entry| entry.organization_id)
            .map(Some)
            .ok_or_else(|| FnoxError::ProviderSecretNotFound {
                provider: "Bitwarden".to_string(),
                secret: format!("collection '{collection}'"),
                hint: "Set collection to an ID from 'bw list collections'".to_string(),
                url: URL.to_string(),
            })
    }

    /// Drops items outside the configured collection or organization.
    fn retain_in_scope(&self, items: &mut Vec<BitwardenListEntry>) {
        items.retain(|item| {
            self.collection
                .as_ref()
                .is_none_or(|coll| item.collection_ids.contains(coll))
                && self
                    .organization_id
                    .as_ref()
                    .is_none_or(|org| item.organization_id.as_ref() == Some(org))
        });
    }

    fn extract_custom_field(
        &self,
        item_name: &str,
        field_name: &str,
        json: &str,
    ) -> Result<String> {
        let item: BitwardenItem =
            serde_json::from_str(json).map_err(|e| FnoxError::ProviderInvalidResponse {
                provider: "Bitwarden".to_string(),
                details: format!("Failed to parse item '{}': {}", item_name, e),
                hint: "Check that the Bitwarden CLI returned a valid item".to_string(),
                url: "https://fnox.jdx.dev/providers/bitwarden".to_string(),
            })?;

        let field = item
            .fields
            .into_iter()
            .find(|field| field.name.as_deref() == Some(field_name))
            .ok_or_else(|| FnoxError::ProviderInvalidResponse {
                provider: "Bitwarden".to_string(),
                details: format!(
                    "Custom field '{}' not found in item '{}'",
                    field_name, item_name
                ),
                hint: "Check the custom field name and capitalization".to_string(),
                url: "https://fnox.jdx.dev/providers/bitwarden".to_string(),
            })?;

        field
            .value
            .ok_or_else(|| FnoxError::ProviderInvalidResponse {
                provider: "Bitwarden".to_string(),
                details: format!(
                    "Custom field '{}' in item '{}' has no value",
                    field_name, item_name
                ),
                hint: "Set a value for the custom field in Bitwarden".to_string(),
                url: "https://fnox.jdx.dev/providers/bitwarden".to_string(),
            })
    }
}

#[async_trait]
impl crate::providers::Provider for BitwardenProvider {
    fn capabilities(&self) -> Vec<ProviderCapability> {
        if self.writable {
            vec![ProviderCapability::RemoteStorage]
        } else {
            vec![ProviderCapability::RemoteRead]
        }
    }

    /// Stores `value` in the field that reading the reference `key` returns, creating the item
    /// if no item has that exact name. Returns `key`.
    async fn refresh(&self) -> Result<()> {
        let mut cmd = match self.backend {
            BitwardenBackend::Bw => self.build_bw_args_command(&["sync"])?,
            BitwardenBackend::Rbw => {
                let mut cmd = Command::new("rbw");
                cmd.arg("sync");
                if let Some(profile) = &self.profile {
                    cmd.env("RBW_PROFILE", profile);
                }
                cmd
            }
        };
        self.execute_command(&mut cmd).await?;
        Ok(())
    }

    async fn write_target(&self, key: &str) -> Result<WriteTarget> {
        let (item_name, field_name) = Self::parse_reference(key);
        check_writable_reference(key, item_name, field_name)?;
        let field = match field_name {
            "url" => "uri",
            field => field,
        };
        let _writing = self.begin_write().await?;
        let folder_id = self.write_folder_id().await?;
        let item = self
            .find_item_to_edit(item_name, folder_id.as_deref())
            .await?;
        // A name, an ID and providers with different scopes can all lead to one item
        let id = match item {
            Some(mut item) => {
                set_item_field(&mut item, item_name, field_name, "")?;
                item["id"].as_str().map(str::to_string)
            }
            None => {
                self.organization_for_new_item().await?;
                None
            }
        };
        Ok(WriteTarget {
            entry: id.unwrap_or_else(|| {
                // A new item, which each scope of each account can have
                format!(
                    "{:?}",
                    (
                        bw_session_token(),
                        &self.profile,
                        &folder_id,
                        &self.collection,
                        &self.organization_id,
                        item_name,
                    )
                )
            }),
            names_store: true,
            field: Some(field.to_string()),
        })
    }

    async fn put_secret(&self, key: &str, value: &str) -> Result<String> {
        if !self.writable {
            return Err(FnoxError::Config(
                "Bitwarden provider is read-only; set writable = true on it to store secrets"
                    .to_string(),
            ));
        }
        let (item_name, field_name) = Self::parse_reference(key);
        check_writable_reference(key, item_name, field_name)?;

        let _writing = self.begin_write().await?;
        let folder_id = self.write_folder_id().await?;
        let (args, item) = match self
            .find_item_to_edit(item_name, folder_id.as_deref())
            .await?
        {
            Some(mut item) => {
                set_item_field(&mut item, item_name, field_name, value)?;
                let id = item["id"].as_str().unwrap_or_default().to_string();
                tracing::debug!("Editing Bitwarden item '{item_name}' ({id}) field '{field_name}'");
                (vec!["edit".to_string(), "item".to_string(), id], item)
            }
            None => {
                let mut item = json!({
                    "type": LOGIN_ITEM,
                    "name": item_name,
                    "folderId": folder_id,
                    "organizationId": self.organization_for_new_item().await?,
                    "collectionIds": self.collection.iter().collect::<Vec<_>>(),
                    "login": {},
                    "fields": [],
                });
                set_item_field(&mut item, item_name, field_name, value)?;
                tracing::debug!("Creating Bitwarden item '{item_name}' with field '{field_name}'");
                (vec!["create".to_string(), "item".to_string()], item)
            }
        };

        // Through stdin, so the secret is not part of the command line
        let encoded = base64::engine::general_purpose::STANDARD.encode(item.to_string());
        let args: Vec<_> = args.iter().map(String::as_str).collect();
        let mut cmd = self.build_bw_args_command(&args)?;
        self.execute_command_with_input(&mut cmd, Some(&encoded))
            .await?;
        Ok(key.to_string())
    }

    /// Resolves an `item` or `item/field` reference; `field` defaults to `password`.
    ///
    /// With `folder` set, `rbw` filters by folder directly, while `bw` first resolves the
    /// item's ID inside that folder and fetches by ID. `bw` does the same for `collection`.
    async fn get_secret(&self, value: &str) -> Result<String> {
        tracing::debug!("Getting secret '{}' from Bitwarden", value);

        // Parse value as "item/field" or just "item"
        // Default field is "password" if not specified
        let (item_name, field_name) = Self::parse_reference(value);

        tracing::debug!(
            "Reading Bitwarden item '{}' field '{}'",
            item_name,
            field_name
        );

        let is_custom_field = !matches!(
            field_name,
            "password" | "username" | "notes" | "uri" | "url" | "totp"
        );
        let mut cmd = match (&self.backend, &self.folder) {
            (BitwardenBackend::Bw, Some(folder)) => {
                let item_id = self.resolve_bw_item_id(folder, item_name).await?;
                self.build_command(Some(field_name), &item_id)?
            }
            (BitwardenBackend::Bw, None) if self.collection.is_some() => {
                let collection = self.collection.as_deref().unwrap_or_default();
                let item_id = self
                    .resolve_bw_collection_item_id(collection, item_name)
                    .await?;
                self.build_command(Some(field_name), &item_id)?
            }
            (BitwardenBackend::Bw, None) if self.writable && !is_item_id(item_name) => {
                let item_id = self.resolve_bw_unscoped_item_id(item_name).await?;
                self.build_command(Some(field_name), &item_id)?
            }
            _ => self.build_command(Some(field_name), item_name)?,
        };
        let output = self.execute_command(&mut cmd).await?;

        if is_custom_field && self.backend == BitwardenBackend::Bw {
            self.extract_custom_field(item_name, field_name, &output)
        } else {
            Ok(output)
        }
    }

    /// Checks that the vault is unlocked: `bw status` with the session applied, or
    /// `rbw unlocked`.
    async fn test_connection(&self) -> Result<()> {
        match self.backend {
            BitwardenBackend::Bw => {
                let mut cmd = Command::new("bw");
                cmd.arg("status");
                self.apply_bw_session_and_profile(&mut cmd)?;
                let output = self.execute_command(&mut cmd).await?;
                check_bw_status(&output)
            }
            BitwardenBackend::Rbw => {
                let mut cmd = Command::new("rbw");
                cmd.arg("unlocked");
                if let Some(profile) = &self.profile {
                    cmd.env("RBW_PROFILE", profile);
                }
                self.execute_command(&mut cmd).await.map(|_| ())
            }
        }
    }
}

fn write_lock_failed(error: &std::io::Error) -> FnoxError {
    FnoxError::Config(format!(
        "Cannot lock the Bitwarden vault for writing: {error}. Check that {} is writable",
        env::DEFAULT_STATE_DIR.display()
    ))
}

/// Fails for a reference that a write can't honor.
fn check_writable_reference(key: &str, item_name: &str, field_name: &str) -> Result<()> {
    let details = if item_name.is_empty() || field_name.is_empty() {
        format!("'{key}' does not name an item and a field")
    } else if field_name == "totp" {
        // Reading it returns the current code, not the key that a write would have to store
        format!("Cannot write the 'totp' field of item '{item_name}'")
    } else {
        return Ok(());
    };
    Err(FnoxError::ProviderInvalidResponse {
        provider: "Bitwarden".to_string(),
        details,
        hint: "Use 'item' for the password, or 'item/field' with username, password, notes, uri or a custom field's name"
            .to_string(),
        url: URL.to_string(),
    })
}

/// Sets the field of `item` (`bw` JSON) that reading `<item>/<field_name>` returns, and leaves the
/// rest as it is. A custom field that doesn't exist is added as a hidden one.
fn set_item_field(item: &mut Value, item_name: &str, field_name: &str, value: &str) -> Result<()> {
    let unsupported = |details: String, hint: &str| FnoxError::ProviderInvalidResponse {
        provider: "Bitwarden".to_string(),
        details,
        hint: hint.to_string(),
        url: URL.to_string(),
    };
    match field_name {
        "notes" => item["notes"] = json!(value),
        "password" | "username" | "uri" | "url" => {
            if item["type"] != LOGIN_ITEM {
                return Err(unsupported(
                    format!("Item '{item_name}' is not a login, so it has no '{field_name}'"),
                    "Store the value in the item's notes or in a custom field instead",
                ));
            }
            let login = &mut item["login"];
            match field_name {
                // Reads return the first URI
                "uri" | "url" => match login["uris"].as_array_mut() {
                    Some(uris) if !uris.is_empty() => uris[0]["uri"] = json!(value),
                    _ => login["uris"] = json!([{ "match": null, "uri": value }]),
                },
                _ => login[field_name] = json!(value),
            }
        }
        _ => {
            if !item["fields"].is_array() {
                item["fields"] = json!([]);
            }
            let fields = item["fields"]
                .as_array_mut()
                .expect("set to an array above");
            match fields.iter_mut().find(|field| field["name"] == field_name) {
                Some(field) if field["type"] == TEXT_FIELD || field["type"] == HIDDEN_FIELD => {
                    field["value"] = json!(value);
                }
                Some(_) => {
                    return Err(unsupported(
                        format!(
                            "Custom field '{field_name}' of item '{item_name}' is not a text or hidden field"
                        ),
                        "Change checkbox and linked fields in Bitwarden",
                    ));
                }
                None => fields.push(json!({
                    "name": field_name,
                    "value": value,
                    "type": HIDDEN_FIELD,
                })),
            }
        }
    }
    Ok(())
}

/// Runs `cmd` with `input` as its stdin and collects its output.
async fn output_with_input(cmd: &mut Command, input: &str) -> std::io::Result<Output> {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let written = match child.stdin.take() {
        Some(stdin) => crate::child_stdin::write_all(stdin, input.as_bytes()).await,
        None => Ok(()),
    };
    let output = child.wait_with_output().await?;
    written.map(|()| output)
}

/// Leaves `file` open in the process that `cmd` starts, and in no other.
#[cfg(unix)]
fn keep_open_in_child(cmd: &mut Command, file: &File) {
    use std::os::fd::AsRawFd;
    let fd = file.as_raw_fd();
    // SAFETY: the closure runs between fork and exec, where only async-signal-safe calls are
    // allowed. fcntl is one, and reading errno does not allocate. The caller keeps `file` open
    // until the child has started.
    unsafe {
        cmd.pre_exec(move || match libc::fcntl(fd, libc::F_SETFD, 0) {
            -1 => Err(std::io::Error::last_os_error()),
            _ => Ok(()),
        });
    }
}

/// Waits for the lock file `name`. [`COMMAND_LOCK`] waits until no other fnox lookup, in this
/// process or another, is running `bw`.
///
/// Every `bw` command rewrites its `data.json` in place, even `bw get`. A `bw` that starts during
/// that write can read half a file, which it replaces with an empty one, logging the user out.
/// There is one lock for all accounts, because where `bw` keeps `data.json` depends on how it was
/// installed as well as on the environment. For the same reason it is in the default state
/// directory: `FNOX_STATE_DIR` can differ between two fnox processes that use the same `bw`
/// login, so it is used only when the default can't be, as with a read-only home.
///
/// If the lock can't be taken, a `bw` command runs without it, but a write fails. A write also
/// doesn't settle for `FNOX_STATE_DIR` (`for_write`), where another fnox may not look.
async fn lock_bw(name: &'static str, for_write: bool) -> std::io::Result<File> {
    let lock = tokio::task::spawn_blocking(move || {
        lock_bw_in(&env::DEFAULT_STATE_DIR, name).or_else(|e| match for_write {
            true => Err(e),
            false => lock_bw_in(&env::FNOX_STATE_DIR, name),
        })
    });
    lock.await.unwrap_or_else(|e| Err(std::io::Error::other(e)))
}

fn lock_bw_in(dir: &Path, name: &str) -> std::io::Result<File> {
    std::fs::create_dir_all(dir)?;
    let file = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join(name))?;
    file.lock()?;
    Ok(file)
}

/// Fails unless `bw status` JSON reports an unlocked vault.
fn check_bw_status(json: &str) -> Result<()> {
    #[derive(Deserialize)]
    struct Status {
        status: String,
    }
    let status: Status =
        serde_json::from_str(json).map_err(|e| FnoxError::ProviderInvalidResponse {
            provider: "Bitwarden".to_string(),
            details: format!("Failed to parse 'bw status' output: {e}"),
            hint: "Check that the Bitwarden CLI returned valid JSON".to_string(),
            url: URL.to_string(),
        })?;
    if status.status == "unlocked" {
        return Ok(());
    }
    Err(FnoxError::ProviderAuthFailed {
        provider: "Bitwarden".to_string(),
        details: format!("Vault is {}", status.status),
        hint: "Run 'bw login' and set BW_SESSION=$(bw unlock --raw) or FNOX_BW_SESSION".to_string(),
        url: URL.to_string(),
    })
}

pub fn env_dependencies() -> &'static [&'static str] {
    &["BW_SESSION", "FNOX_BW_SESSION"]
}

/// Parses `bw list <kind>` JSON output.
fn parse_list_entries(kind: &str, json: &str) -> Result<Vec<BitwardenListEntry>> {
    parse_json(kind, json)
}

fn parse_json<T: serde::de::DeserializeOwned>(kind: &str, json: &str) -> Result<T> {
    serde_json::from_str(json).map_err(|e| FnoxError::ProviderInvalidResponse {
        provider: "Bitwarden".to_string(),
        details: format!("Failed to parse the {kind} that bw returned: {e}"),
        hint: "Check that the Bitwarden CLI returned valid JSON".to_string(),
        url: URL.to_string(),
    })
}

/// Picks the single entry named `name` from `bw list --search` results and returns its ID.
///
/// Exact name matches win. Otherwise, names containing `name` (case-insensitive) are used,
/// so search hits on other fields such as usernames or URIs are ignored. Errors if nothing
/// matches or if more than one entry does.
fn select_entry(kind: &str, name: &str, entries: Vec<BitwardenListEntry>) -> Result<String> {
    let entries: Vec<_> = entries.into_iter().filter(|e| e.id.is_some()).collect();
    let exact: Vec<_> = entries.iter().filter(|e| e.name == name).collect();
    let candidates = if exact.is_empty() {
        let needle = name.to_lowercase();
        entries
            .iter()
            .filter(|e| e.name.to_lowercase().contains(&needle))
            .collect()
    } else {
        exact
    };

    match candidates.as_slice() {
        [] => Err(FnoxError::ProviderSecretNotFound {
            provider: "Bitwarden".to_string(),
            secret: format!("{kind} '{name}'"),
            hint: format!("Check that the {kind} exists and the name is spelled correctly"),
            url: URL.to_string(),
        }),
        [entry] => Ok(entry.id.clone().unwrap()),
        many => Err(FnoxError::ProviderCliFailed {
            provider: "Bitwarden".to_string(),
            details: format!(
                "{} {kind}s match '{name}': {}",
                many.len(),
                many.iter()
                    .map(|e| e.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            hint: format!("Use a unique, exact {kind} name"),
            url: URL.to_string(),
        }),
    }
}

/// Takes the entry whose ID is `reference`, or else selects one by name.
fn select_item_by_id_or_name(reference: &str, entries: Vec<BitwardenListEntry>) -> Result<String> {
    // IDs are matched in any case, as `bw get` does
    let by_id = entries
        .iter()
        .filter_map(|e| e.id.as_ref())
        .find(|id| id.eq_ignore_ascii_case(reference));
    match by_id {
        Some(id) => Ok(id.clone()),
        None => select_entry("item", reference, entries),
    }
}

/// Whether `reference` has the form of a Bitwarden item ID (a GUID).
fn is_item_id(reference: &str) -> bool {
    reference.len() == 36
        && reference.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

/// Hands `bw` the session through its environment rather than `--session`, so
/// the token is not part of the command line.
fn set_bw_session(cmd: &mut Command, token: &str) {
    cmd.env("BW_SESSION", token);
}

fn bw_session_token() -> Option<String> {
    env::var("FNOX_BW_SESSION")
        .or_else(|_| env::var("BW_SESSION"))
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn provider(backend: BitwardenBackend) -> BitwardenProvider {
        BitwardenProvider::new(None, None, None, None, Some(backend), false).unwrap()
    }

    fn provider_with_folder(backend: BitwardenBackend) -> BitwardenProvider {
        BitwardenProvider::new(
            None,
            None,
            None,
            Some("MyApp/Production".to_string()),
            Some(backend),
            false,
        )
        .unwrap()
    }

    fn rbw_args(kind: Option<&str>) -> Vec<String> {
        provider_with_folder(BitwardenBackend::Rbw)
            .build_rbw_command(kind, "Database")
            .unwrap()
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn rbw_appends_folder_flag_for_every_field_kind() {
        assert_eq!(
            rbw_args(None),
            ["get", "Database", "--folder", "MyApp/Production"]
        );
        assert_eq!(
            rbw_args(Some("username")),
            [
                "get",
                "Database",
                "--field",
                "username",
                "--folder",
                "MyApp/Production"
            ]
        );
        assert_eq!(
            rbw_args(Some("totp")),
            ["code", "Database", "--folder", "MyApp/Production"]
        );
        assert_eq!(
            rbw_args(Some("API/Key")),
            [
                "get",
                "Database",
                "--field",
                "API/Key",
                "--folder",
                "MyApp/Production"
            ]
        );
    }

    #[test]
    fn bw_session_goes_in_the_environment() {
        let mut command = Command::new("bw");
        command.args(["get", "password", "Database"]);
        set_bw_session(&mut command, "session-token");
        let std = command.as_std();
        assert!(
            std.get_args()
                .all(|a| a != "session-token" && a != "--session"),
            "{:?}",
            std.get_args().collect::<Vec<_>>()
        );
        assert!(
            std.get_envs()
                .any(|(k, v)| k == "BW_SESSION" && v.is_some_and(|v| v == "session-token"))
        );
    }

    #[test]
    fn bw_status_must_be_unlocked() {
        assert!(check_bw_status(r#"{"status":"unlocked"}"#).is_ok());
        assert!(check_bw_status(r#"{"status":"locked"}"#).is_err());
        assert!(check_bw_status(r#"{"status":"unauthenticated"}"#).is_err());
        assert!(check_bw_status("not json").is_err());
    }

    #[test]
    fn rbw_omits_folder_flag_when_unset() {
        let command = provider(BitwardenBackend::Rbw)
            .build_rbw_command(Some("totp"), "Database")
            .unwrap();
        let args: Vec<_> = command.as_std().get_args().collect();

        assert_eq!(args, ["code", "Database"]);
    }

    #[test]
    fn selects_exact_folder_name_over_partial_matches() {
        let json = r#"[
            {"object": "folder", "id": "parent-id", "name": "MyApp"},
            {"object": "folder", "id": "prod-id", "name": "MyApp/Production"},
            {"object": "folder", "id": "prod-old-id", "name": "MyApp/Production-old"}
        ]"#;

        let entries = parse_list_entries("folders", json).unwrap();
        let id = select_entry("folder", "MyApp/Production", entries).unwrap();

        assert_eq!(id, "prod-id");
    }

    #[test]
    fn falls_back_to_single_partial_match() {
        let json = r#"[{"object": "folder", "id": "prod-id", "name": "MyApp/Production"}]"#;

        let entries = parse_list_entries("folders", json).unwrap();
        let id = select_entry("folder", "production", entries).unwrap();

        assert_eq!(id, "prod-id");
    }

    #[test]
    fn ignores_search_results_matched_on_other_fields() {
        let json =
            r#"[{"id": "other-id", "name": "Unrelated", "login": {"username": "database"}}]"#;

        let entries = parse_list_entries("items", json).unwrap();
        let error = select_entry("item", "database", entries).unwrap_err();

        assert!(matches!(error, FnoxError::ProviderSecretNotFound { .. }));
    }

    #[test]
    fn folder_lookup_intersects_collection_and_organization() {
        let json = r#"[
            {"id": "in-scope", "name": "Database", "organizationId": "org-1", "collectionIds": ["coll-1"]},
            {"id": "other-org", "name": "Database", "organizationId": "org-2", "collectionIds": ["coll-1"]},
            {"id": "other-coll", "name": "Database", "organizationId": "org-1", "collectionIds": ["coll-2"]},
            {"id": "personal", "name": "Database"}
        ]"#;
        let provider = BitwardenProvider::new(
            Some("coll-1".to_string()),
            Some("org-1".to_string()),
            None,
            Some("MyApp/Production".to_string()),
            Some(BitwardenBackend::Bw),
            false,
        )
        .unwrap();

        let mut items = parse_list_entries("items", json).unwrap();
        provider.retain_in_scope(&mut items);
        let id = select_entry("item", "Database", items).unwrap();

        assert_eq!(id, "in-scope");
    }

    #[test]
    fn collection_lookup_accepts_an_item_id_or_a_name() {
        let json = r#"[{"id": "item-id", "name": "Database"}]"#;

        for reference in ["item-id", "ITEM-ID", "Database"] {
            let entries = parse_list_entries("items", json).unwrap();
            let id = select_item_by_id_or_name(reference, entries).unwrap();

            assert_eq!(id, "item-id");
        }
    }

    #[test]
    fn recognizes_item_ids() {
        assert!(is_item_id("99EE88d2-6046-4ea7-92c2-acac464b1412"));
        assert!(!is_item_id("Database"));
        assert!(!is_item_id("99ee88d2x6046-4ea7-92c2-acac464b1412"));
    }

    #[test]
    fn folder_lookup_keeps_all_items_without_scope_filters() {
        let json = r#"[{"id": "personal", "name": "Database"}]"#;

        let mut items = parse_list_entries("items", json).unwrap();
        provider_with_folder(BitwardenBackend::Bw).retain_in_scope(&mut items);

        assert_eq!(items.len(), 1);
    }

    #[test]
    fn errors_when_folder_not_found() {
        let json = r#"[{"object": "folder", "id": null, "name": "No Folder"}]"#;

        let entries = parse_list_entries("folders", json).unwrap();
        let error = select_entry("folder", "Missing", entries).unwrap_err();

        assert!(matches!(error, FnoxError::ProviderSecretNotFound { .. }));
        assert!(error.to_string().contains("folder 'Missing'"));
    }

    #[test]
    fn errors_when_match_is_ambiguous() {
        let json = r#"[
            {"id": "a", "name": "Database"},
            {"id": "b", "name": "Database"}
        ]"#;

        let entries = parse_list_entries("items", json).unwrap();
        let error = select_entry("item", "Database", entries).unwrap_err();

        assert!(error.to_string().contains("2 items match 'Database'"));
    }

    #[test]
    fn errors_on_invalid_list_json() {
        let error = parse_list_entries("folders", "not json").unwrap_err();

        assert!(matches!(error, FnoxError::ProviderInvalidResponse { .. }));
    }

    #[test]
    fn extracts_custom_field_from_bw_item() {
        let json = r#"{
            "fields": [
                {"name": "API/Key", "value": "secret-value", "type": 1},
                {"name": "Region", "value": "us-east-1", "type": 0}
            ]
        }"#;

        let value = provider(BitwardenBackend::Bw)
            .extract_custom_field("Database", "API/Key", json)
            .unwrap();

        assert_eq!(value, "secret-value");
    }

    #[test]
    fn errors_when_custom_field_is_missing() {
        let error = provider(BitwardenBackend::Bw)
            .extract_custom_field("Database", "Missing", r#"{"fields": []}"#)
            .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("Custom field 'Missing' not found")
        );
    }

    #[test]
    fn rbw_uses_field_flag_for_custom_fields() {
        let command = provider(BitwardenBackend::Rbw)
            .build_rbw_command(Some("API/Key"), "Database")
            .unwrap();
        let args: Vec<_> = command.as_std().get_args().collect();

        assert_eq!(args, ["get", "Database", "--field", "API/Key"]);
    }

    #[test]
    fn parses_custom_field_name_with_slashes() {
        assert_eq!(
            BitwardenProvider::parse_reference("Database/API/Key"),
            ("Database", "API/Key")
        );
    }

    #[test]
    fn writes_only_when_opted_in() {
        use crate::providers::Provider;
        let writable = |backend| BitwardenProvider::new(None, None, None, None, backend, true);

        assert_eq!(
            provider(BitwardenBackend::Bw).capabilities(),
            [ProviderCapability::RemoteRead]
        );
        assert_eq!(
            writable(None).unwrap().capabilities(),
            [ProviderCapability::RemoteStorage]
        );
        assert!(writable(Some(BitwardenBackend::Rbw)).is_err());
    }

    #[test]
    fn rejects_references_that_cannot_be_written() {
        for reference in ["Database/totp", "/password", "Database/", ""] {
            let (item, field) = BitwardenProvider::parse_reference(reference);
            assert!(
                check_writable_reference(reference, item, field).is_err(),
                "{reference}"
            );
        }
        assert!(check_writable_reference("Database", "Database", "password").is_ok());
    }

    #[test]
    fn setting_a_field_keeps_the_rest_of_the_item() {
        let original = json!({
            "id": "item-id",
            "type": 1,
            "name": "Database",
            "notes": "keep",
            "login": {
                "username": "app",
                "password": "old",
                "totp": "seed",
                "uris": [{"match": 3, "uri": "https://old"}, {"match": null, "uri": "https://two"}],
            },
            "fields": [{"name": "Region", "value": "old", "type": 0}],
        });

        for (field, path) in [
            ("password", "/login/password"),
            ("username", "/login/username"),
            ("notes", "/notes"),
            ("uri", "/login/uris/0/uri"),
            ("url", "/login/uris/0/uri"),
            ("Region", "/fields/0/value"),
        ] {
            let mut item = original.clone();
            set_item_field(&mut item, "Database", field, "new").unwrap();

            let mut expected = original.clone();
            *expected.pointer_mut(path).unwrap() = json!("new");
            assert_eq!(item, expected, "{field}");
        }
    }

    #[test]
    fn setting_a_new_custom_field_adds_a_hidden_one() {
        let mut item = json!({"type": 1, "login": {}, "fields": null});
        set_item_field(&mut item, "Database", "API/Key", "new").unwrap();

        assert_eq!(
            item["fields"],
            json!([{"name": "API/Key", "value": "new", "type": 1}])
        );
    }

    #[test]
    fn refuses_fields_that_the_item_cannot_hold() {
        let mut note = json!({"type": 2, "fields": [{"name": "On", "value": "true", "type": 2}]});

        assert!(set_item_field(&mut note, "Note", "password", "new").is_err());
        assert!(set_item_field(&mut note, "Note", "On", "new").is_err());
        assert!(set_item_field(&mut note, "Note", "notes", "new").is_ok());
    }
}
