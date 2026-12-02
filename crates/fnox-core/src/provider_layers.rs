//! Combining `providers.<name>` entries from several config layers.
//!
//! A later entry normally replaces an earlier one as a whole. With
//! `merge = true` the two are combined field by field instead.

use crate::config::ProviderConfig;
use crate::error::{FnoxError, Result};
use indexmap::IndexMap;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Tables whose entries are combined by name. Every other field, including
/// arrays and the `recipients` table, is replaced.
const NAMED_TABLES: [&str; 2] = ["identities", "options"];

/// What a provider entry's files actually declared. The parsed
/// [`ProviderConfig`] cannot tell an omitted field from a default one, or
/// which file a field came from once entries are combined.
#[derive(Debug, Clone, Default)]
pub struct ProviderLayer {
    fields: IndexMap<String, Field>,
    /// Every field comes from the global config
    global: bool,
    /// Some entry combined here did not set `merge = true` itself
    unshared: bool,
    /// The entries read from a file that led to this one, in order, including
    /// replaced ones. Empty if this is such an entry
    history: Vec<ProviderLayer>,
}

#[derive(Debug, Clone)]
struct Field {
    value: Value,
    source: Option<PathBuf>,
    /// Sources of the entries of a table in [`NAMED_TABLES`]
    entries: IndexMap<String, Option<PathBuf>>,
}

impl Field {
    fn new(key: &str, value: Value, source: Option<&Path>) -> Self {
        let source = source.map(Path::to_path_buf);
        let entries = match &value {
            Value::Object(table) if NAMED_TABLES.contains(&key) => table
                .keys()
                .map(|name| (name.clone(), source.clone()))
                .collect(),
            _ => IndexMap::new(),
        };
        Self {
            value,
            source,
            entries,
        }
    }
}

impl ProviderLayer {
    pub(crate) fn declared(table: Map<String, Value>, source: &Path, global: bool) -> Self {
        Self {
            unshared: table.get("merge") != Some(&Value::Bool(true)),
            fields: table
                .into_iter()
                .map(|(key, value)| {
                    let field = Field::new(&key, value, Some(source));
                    (key, field)
                })
                .collect(),
            global,
            history: Vec::new(),
        }
    }

    /// For an entry that was not read from a file, whose empty lists cannot be
    /// told from omitted ones
    fn from_config(config: &ProviderConfig, source: Option<&Path>) -> Result<Self> {
        let Value::Object(table) = serde_json::to_value(config).map_err(invalid)? else {
            return Ok(Self::default());
        };
        Ok(Self {
            fields: table
                .into_iter()
                .filter(|(_, value)| !is_empty_list(value))
                .map(|(key, value)| {
                    let field = Field::new(&key, value, source);
                    (key, field)
                })
                .collect(),
            global: false,
            unshared: config.merge() != Some(true),
            history: Vec::new(),
        })
    }

    pub(crate) fn mark_global(&mut self) {
        self.global = true;
        self.history.iter_mut().for_each(Self::mark_global);
    }

    pub(crate) fn is_global(&self) -> bool {
        self.global
    }

    /// The file that declared `field`
    pub(crate) fn field_source(&self, field: &str) -> Option<&PathBuf> {
        self.fields.get(field)?.source.as_ref()
    }

    /// The file that declared the identity `name`, which the table's other
    /// identities need not share
    pub(crate) fn identity_source(&self, name: &str) -> Option<&PathBuf> {
        self.fields.get("identities")?.entries.get(name)?.as_ref()
    }

    /// `entry`, as `own` declares it, combined with what files matching
    /// `is_outer` give this entry, or `None` if no file involved merges it.
    /// Files matching `is_override` take precedence over `entry`. What was
    /// loaded from the file matching `is_edited` is out of date
    pub(crate) fn fill(
        &self,
        entry: &ProviderConfig,
        own: Option<&ProviderLayer>,
        is_outer: &dyn Fn(&PathBuf) -> bool,
        is_override: &dyn Fn(&PathBuf) -> bool,
        is_edited: &dyn Fn(&PathBuf) -> bool,
    ) -> Result<Option<(ProviderConfig, ProviderLayer)>> {
        let outer = |part: &Self| part.field_source("type").is_some_and(is_outer);
        // Files that override the edited one, such as `fnox.local.toml`, still
        // do. They are loaded last, so their entries are the ones at the end:
        // an earlier entry from a file they also import is not one of them
        let overrides = |part: &&Self| part.field_source("type").is_some_and(is_override);
        let mut below = self.parts();
        let overriding = below.iter().rev().take_while(overrides).count();
        let above = below.split_off(below.len() - overriding);
        below.retain(outer);
        if below.is_empty() && above.is_empty() {
            return Ok(None);
        }
        let own = match own {
            Some(own) => own.parts(),
            None => vec![Self::from_config(entry, None)?],
        };
        // An override may import the edited file, and then reads it as it is now
        let edited = |part: &Self| part.field_source("type").is_some_and(is_edited);
        let above: Vec<Self> = above
            .into_iter()
            .flat_map(|part| {
                if edited(&part) {
                    own.iter().filter(|own| edited(own)).cloned().collect()
                } else {
                    vec![part]
                }
            })
            .collect();
        let parts = [below, own, above].concat();
        if !parts.iter().any(Self::opts_in) {
            return Ok(None);
        }
        replay(&parts)
    }

    /// This entry as it would be without the files `keep` rejects, or `None`
    /// if it takes nothing from them or only from them
    pub(crate) fn retaining(
        &self,
        keep: &dyn Fn(&PathBuf) -> bool,
    ) -> Result<Option<(ProviderConfig, ProviderLayer)>> {
        let mut parts = self.parts();
        let count = parts.len();
        parts.retain(|part| part.field_source("type").is_none_or(keep));
        if parts.len() == count {
            return Ok(None);
        }
        replay(&parts)
    }

    fn opts_in(&self) -> bool {
        self.fields
            .get("merge")
            .is_some_and(|field| field.value == Value::Bool(true))
    }

    /// The entries read from files that led to this one
    fn parts(&self) -> Vec<Self> {
        if self.history.is_empty() {
            vec![self.clone()]
        } else {
            self.history.clone()
        }
    }

    /// The files that contributed a field
    pub fn sources(&self) -> impl Iterator<Item = &PathBuf> {
        self.fields
            .values()
            .flat_map(|field| field.source.iter().chain(field.entries.values().flatten()))
    }

    /// Lay `overlay`'s fields over this entry's
    fn overlaid(mut self, overlay: Self) -> Self {
        self.global &= overlay.global;
        self.unshared |= overlay.unshared;
        for (key, mut field) in overlay.fields {
            let named = NAMED_TABLES.contains(&key.as_str()) && field.value.is_object();
            match self.fields.get_mut(&key) {
                Some(base) if named && base.value.is_object() => {
                    if let (Value::Object(base_table), Value::Object(table)) =
                        (&mut base.value, field.value)
                    {
                        base_table.extend(table);
                        base.entries.extend(std::mem::take(&mut field.entries));
                        base.source = field.source;
                    }
                }
                _ => {
                    self.fields.insert(key, field);
                }
            }
        }
        self
    }

    /// Build the combined entry. Relative paths are resolved against the file
    /// that declared each of them, since the entry now has more than one.
    fn to_config(&self) -> Result<ProviderConfig> {
        let kind = self
            .fields
            .get("type")
            .and_then(|field| field.value.as_str())
            .unwrap_or_default();
        let table: Map<String, Value> = self
            .fields
            .iter()
            .map(|(key, field)| {
                let mut value = field.value.clone();
                match &mut value {
                    Value::Object(table) if key == "identities" => {
                        for (name, path) in table {
                            absolutize(path, field.entries.get(name).and_then(Option::as_deref));
                        }
                    }
                    value if is_path_field(kind, key, value) => {
                        absolutize(value, field.source.as_deref())
                    }
                    _ => {}
                }
                (key.clone(), value)
            })
            .collect();
        serde_json::from_value(Value::Object(table)).map_err(invalid)
    }
}

fn is_empty_list(value: &Value) -> bool {
    value.as_array().is_some_and(Vec::is_empty)
}

fn invalid(error: serde_json::Error) -> FnoxError {
    FnoxError::Config(format!("Failed to merge provider entries: {error}"))
}

fn is_path_field(kind: &str, key: &str, value: &Value) -> bool {
    match (kind, key) {
        ("age", "key_file")
        | ("enpass", "vault" | "keyfile")
        | ("foks", "home")
        | ("keepass", "database" | "keyfile")
        | ("keeper-sm", "config_file")
        | ("kubernetes", "kubeconfig")
        | ("passage", "store_dir" | "identities_file")
        | ("password-store", "store_dir")
        | ("plain", "file") => true,
        ("lua", "plugin") => value
            .as_str()
            .is_some_and(crate::providers::lua::plugin_is_path),
        _ => false,
    }
}

/// Resolve a literal path; references to secrets are left alone
fn absolutize(value: &mut Value, source: Option<&Path>) {
    if let Value::String(path) = value {
        *path = crate::config_path::resolve_string_relative_to_file(std::mem::take(path), source);
    }
}

/// A provider map with what is known about where its entries came from
pub(crate) struct Providers<'a> {
    pub entries: &'a mut IndexMap<String, ProviderConfig>,
    pub sources: &'a mut HashMap<String, PathBuf>,
    pub layers: &'a mut HashMap<String, ProviderLayer>,
}

impl Providers<'_> {
    /// Add `overlay` as the entry for `name`, replacing or combining with an
    /// earlier one
    pub fn overlay(
        &mut self,
        name: String,
        overlay: ProviderConfig,
        source: Option<PathBuf>,
        layer: Option<ProviderLayer>,
    ) -> Result<()> {
        let history = match (self.layers.get(&name), &layer) {
            (Some(base), Some(layer)) => [base.parts(), layer.parts()].concat(),
            _ => Vec::new(),
        };
        let combined = if history.is_empty() {
            match self.entries.get(&name) {
                Some(base) => combine(
                    (base, self.sources.get(&name), self.layers.get(&name)),
                    (&overlay, source.as_ref(), layer.as_ref()),
                )?,
                None => None,
            }
        } else if history.iter().any(ProviderLayer::opts_in) {
            replay(&history)?
        } else {
            None
        };
        let (config, mut layer) = match combined {
            Some((config, layer)) => (config, Some(layer)),
            None => (overlay, layer),
        };
        if let Some(layer) = &mut layer
            && !history.is_empty()
        {
            layer.history = history;
        }
        if let Some(source) = source {
            self.sources.insert(name.clone(), source);
        }
        match layer {
            Some(layer) => self.layers.insert(name.clone(), layer),
            None => self.layers.remove(&name),
        };
        self.entries.insert(name, config);
        Ok(())
    }
}

/// The entry that results from `parts`, each as one file declares it, in order
/// of precedence. The rules are applied to those one at a time: combining
/// already combined entries would let a later opt-in undo a `merge = false`
/// between them.
fn replay(parts: &[ProviderLayer]) -> Result<Option<(ProviderConfig, ProviderLayer)>> {
    let mut result: Option<(ProviderConfig, ProviderLayer)> = None;
    for part in parts {
        let config = part.to_config()?;
        let combined = match &result {
            Some((base, layer)) => combine((base, None, Some(layer)), (&config, None, Some(part)))?,
            None => None,
        };
        result = Some(combined.unwrap_or_else(|| (config, part.clone())));
    }
    if let Some((_, layer)) = &mut result
        && parts.len() > 1
    {
        layer.history = parts.to_vec();
    }
    Ok(result)
}

type Entry<'a> = (
    &'a ProviderConfig,
    Option<&'a PathBuf>,
    Option<&'a ProviderLayer>,
);

/// The entry combining `base` and `overlay`, or `None` if `overlay` replaces it
pub(crate) fn combine(
    base: Entry<'_>,
    overlay: Entry<'_>,
) -> Result<Option<(ProviderConfig, ProviderLayer)>> {
    let (base_config, base_source, base_layer) = base;
    let (config, source, layer) = overlay;
    let wanted = match config.merge() {
        Some(merge) => merge,
        None => base_config.merge() == Some(true),
    };
    if !wanted || base_config.provider_type() != config.provider_type() {
        return Ok(None);
    }
    // Only the user can offer the fields of a global entry to other files, or a
    // project could opt in to them and, say, send a token to its own server
    let global = |layer: Option<&ProviderLayer>| layer.is_some_and(|layer| layer.global);
    let withheld = |entry: Option<&ProviderLayer>, other: Option<&ProviderLayer>| {
        entry.is_some_and(|layer| layer.global && layer.unshared) && !global(other)
    };
    // A global profile entry comes after the project's, so check both ways
    if withheld(base_layer, layer) || withheld(layer, base_layer) {
        return Ok(None);
    }
    let owned = |config, source: Option<&PathBuf>, layer: Option<&ProviderLayer>| match layer {
        Some(layer) => Ok(layer.clone()),
        None => ProviderLayer::from_config(config, source.map(PathBuf::as_path)),
    };
    let mut combined =
        owned(base_config, base_source, base_layer)?.overlaid(owned(config, source, layer)?);
    combined.fields.insert(
        "merge".to_string(),
        Field::new("merge", Value::Bool(true), source.map(PathBuf::as_path)),
    );
    Ok(Some((combined.to_config()?, combined)))
}
