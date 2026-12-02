// Code generator for providers from providers/*.toml
// Generates ProviderConfig, ResolvedProviderConfig, and all related methods

use indexmap::IndexMap;
use proc_macro2::{Ident, Span, TokenStream};
use quote::quote;
use serde::Deserialize;
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Deserialize)]
struct ProviderTomlRaw {
    display_name: String,
    serde_rename: String,
    rust_variant: String,
    #[serde(default)]
    module: Option<String>,
    #[serde(default)]
    struct_name: Option<String>,
    category: String,
    description: String,
    default_name: String,
    setup_instructions: String,
    #[serde(default)]
    auth_command: Option<String>,
    /// When true, the provider's `new()` constructor receives `provider_name: String`
    /// as its first argument, enabling per-instance caching and HKDF context scoping.
    #[serde(default)]
    pass_provider_name: bool,
    /// When true, the provider requires interactive/physical authentication (e.g. hardware key touch).
    /// Used to skip the provider in non-interactive contexts like the TUI.
    #[serde(default)]
    requires_interactive_auth: bool,
    #[serde(default)]
    requires_interactive_auth_field: Option<String>,
    /// When false, daemon memory caching is forbidden even when a provider instance
    /// explicitly sets `daemon_cache = true`.
    #[serde(default = "default_true")]
    daemon_cache_supported: bool,
    #[serde(default)]
    daemon_cache_disabled_field: Option<String>,
    /// Cargo feature of fnox-core that compiles this provider's implementation.
    /// Without it the provider type still parses, and using it fails with
    /// `FnoxError::NotInBuild`.
    #[serde(default)]
    feature: Option<String>,
    /// Extra `cfg` predicate the implementation needs besides `feature`, such
    /// as `not(target_env = "musl")`.
    #[serde(default)]
    target_cfg: Option<String>,
    #[serde(default)]
    fields: IndexMap<String, FieldDef>,
    #[serde(default)]
    wizard_fields: IndexMap<String, WizardFieldDef>,
}

/// Provider config with derived fields filled in
#[derive(Debug)]
struct ProviderToml {
    display_name: String,
    serde_rename: String,
    rust_variant: String,
    module: String,
    struct_name: String,
    category: String,
    description: String,
    default_name: String,
    setup_instructions: String,
    auth_command: Option<String>,
    pass_provider_name: bool,
    requires_interactive_auth: bool,
    requires_interactive_auth_field: Option<String>,
    daemon_cache_supported: bool,
    daemon_cache_disabled_field: Option<String>,
    feature: Option<String>,
    target_cfg: Option<String>,
    fields: IndexMap<String, FieldDef>,
    wizard_fields: IndexMap<String, WizardFieldDef>,
}

impl ProviderToml {
    /// The `cfg` predicate under which this provider's implementation is
    /// compiled, or `None` when it is always compiled.
    fn cfg(&self) -> Option<TokenStream> {
        let feature = self.feature.as_deref()?;
        Some(match &self.target_cfg {
            Some(extra) => {
                let extra: TokenStream = extra.parse().expect("target_cfg must be a cfg predicate");
                quote! { all(feature = #feature, #extra) }
            }
            None => quote! { feature = #feature },
        })
    }
}

fn default_true() -> bool {
    true
}

impl ProviderTomlRaw {
    /// Convert to ProviderToml, deriving module and struct_name if not specified
    fn into_provider(self) -> ProviderToml {
        // Derive module from serde_rename: replace `-` with `_`, handle leading digit
        let module = self.module.unwrap_or_else(|| {
            let m = self.serde_rename.replace('-', "_");
            // Handle "1password" -> "onepassword"
            if let Some(rest) = m.strip_prefix('1') {
                format!("one{rest}")
            } else {
                m
            }
        });

        // Derive struct_name from rust_variant + "Provider"
        let struct_name = self
            .struct_name
            .unwrap_or_else(|| format!("{}Provider", self.rust_variant));

        ProviderToml {
            display_name: self.display_name,
            serde_rename: self.serde_rename,
            rust_variant: self.rust_variant,
            module,
            struct_name,
            category: self.category,
            description: self.description,
            default_name: self.default_name,
            setup_instructions: self.setup_instructions,
            auth_command: self.auth_command,
            pass_provider_name: self.pass_provider_name,
            requires_interactive_auth: self.requires_interactive_auth,
            requires_interactive_auth_field: self.requires_interactive_auth_field,
            daemon_cache_supported: self.daemon_cache_supported,
            daemon_cache_disabled_field: self.daemon_cache_disabled_field,
            feature: self.feature,
            target_cfg: self.target_cfg,
            fields: self.fields,
            wizard_fields: self.wizard_fields,
        }
    }
}

#[derive(Debug, Deserialize)]
struct FieldDef {
    #[serde(rename = "type")]
    typ: String,
    #[serde(default)]
    placeholder: String,
    #[serde(default)]
    label: String,
    #[serde(default)]
    wizard: bool,
}

#[derive(Debug, Deserialize)]
struct WizardFieldDef {
    #[serde(rename = "type")]
    typ: String,
    placeholder: String,
    label: String,
}

pub fn generate() -> Result<(), Box<dyn std::error::Error>> {
    let providers = load_providers()?;

    let out_dir = PathBuf::from(std::env::var("OUT_DIR")?);
    let generated_dir = out_dir.join("generated");
    fs::create_dir_all(&generated_dir)?;

    // Generate providers_config.rs - ProviderConfig and ResolvedProviderConfig enums
    let providers_config_rs = generate_provider_config(&providers)?;
    fs::write(
        generated_dir.join("providers_config.rs"),
        providers_config_rs,
    )?;

    // Generate providers_methods.rs - has_secret_refs, try_to_resolved, from_wizard_fields
    let providers_methods_rs = generate_provider_methods(&providers)?;
    fs::write(
        generated_dir.join("providers_methods.rs"),
        providers_methods_rs,
    )?;

    // Generate providers_instantiate.rs - get_provider_from_resolved
    let providers_instantiate_rs = generate_provider_instantiate(&providers)?;
    fs::write(
        generated_dir.join("providers_instantiate.rs"),
        providers_instantiate_rs,
    )?;

    // Generate providers_resolver.rs - resolve_provider_config match
    let providers_resolver_rs = generate_provider_resolver(&providers)?;
    fs::write(
        generated_dir.join("providers_resolver.rs"),
        providers_resolver_rs,
    )?;

    // Generate providers_wizard.rs - ALL_WIZARD_INFO and WizardInfo
    let providers_wizard_rs = generate_provider_wizard(&providers)?;
    fs::write(
        generated_dir.join("providers_wizard.rs"),
        providers_wizard_rs,
    )?;

    Ok(())
}

fn load_providers() -> Result<Vec<(String, ProviderToml)>, Box<dyn std::error::Error>> {
    let providers_dir = PathBuf::from("providers");
    let mut providers = Vec::new();

    for entry in fs::read_dir(&providers_dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().is_some_and(|ext| ext == "toml") {
            let name = path.file_stem().unwrap().to_string_lossy().to_string();
            let content = fs::read_to_string(&path)?;
            let raw: ProviderTomlRaw = toml_edit::de::from_str(&content)
                .map_err(|e| format!("Failed to parse {}: {}", path.display(), e))?;
            let provider = raw.into_provider();
            providers.push((name, provider));
        }
    }

    // Sort by category, then by name. The secondary name sort is required for
    // determinism — fs::read_dir returns entries in OS-dependent order, so
    // sorting by category alone leaves within-category ordering at the mercy of
    // the filesystem, producing schema.json churn across machines/CI runs.
    providers.sort_by(|a, b| {
        let cat_order = |cat: &str| -> usize {
            match cat {
                "Local" => 0,
                "PasswordManager" => 1,
                "CloudKms" => 2,
                "CloudSecretsManager" => 3,
                "OsKeychain" => 4,
                "Plugin" => 5,
                _ => 6,
            }
        };
        cat_order(&a.1.category)
            .cmp(&cat_order(&b.1.category))
            .then_with(|| a.0.cmp(&b.0))
    });

    Ok(providers)
}

fn generate_provider_config(
    providers: &[(String, ProviderToml)],
) -> Result<String, Box<dyn std::error::Error>> {
    let mut config_variants = Vec::new();
    let mut resolved_variants = Vec::new();

    for (_name, provider) in providers {
        let variant = Ident::new(&provider.rust_variant, Span::call_site());
        let serde_rename = &provider.serde_rename;

        // Generate ProviderConfig variant (always struct, includes auth_command)
        let config_fields = generate_config_variant_fields(provider);
        let resolved_fields = generate_resolved_variant_fields(provider);

        config_variants.push(quote! {
            #[serde(rename = #serde_rename)]
            #[strum(serialize = #serde_rename)]
            #variant { #(#config_fields),* }
        });

        if resolved_fields.is_empty() {
            resolved_variants.push(quote! {
                #variant
            });
        } else {
            resolved_variants.push(quote! {
                #variant { #(#resolved_fields),* }
            });
        }
    }

    // Note: Use super::super:: because this is included inside mod generated { mod providers_config { ... } }
    let output = quote! {
        use schemars::JsonSchema;
        use serde::{Deserialize, Serialize};
        use strum::AsRefStr;
        use super::super::secret_ref::{OptionProviderSecretRef, OptionStringOrSecretRef, ResolvedStringOrProviderRef, StringOrProviderRef, StringOrSecretRef};
        use super::super::{BitwardenBackend, StringListOrMap};

        fn default_bitwarden_backend() -> Option<BitwardenBackend> {
            Some(BitwardenBackend::Bw)
        }

        fn is_default_backend(backend: &Option<BitwardenBackend>) -> bool {
            backend.as_ref().is_none_or(|b| *b == BitwardenBackend::Bw)
        }

        fn is_false(value: &bool) -> bool { !value }

        #[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, AsRefStr)]
        #[serde(tag = "type")]
        #[serde(deny_unknown_fields)]
        pub enum ProviderConfig {
            #(#config_variants),*
        }

        /// Provider configuration with all secret references resolved to actual values.
        #[derive(Debug, Clone)]
        pub enum ResolvedProviderConfig {
            #(#resolved_variants),*
        }
    };

    Ok(output.to_string())
}

fn generate_config_variant_fields(provider: &ProviderToml) -> Vec<TokenStream> {
    let mut fields = Vec::new();

    for (name, field) in &provider.fields {
        let field_name = Ident::new(name, Span::call_site());

        match field.typ.as_str() {
            "required" => {
                fields.push(quote! {
                    #field_name: StringOrSecretRef
                });
            }
            "bool" => {
                fields.push(quote! {
                    #[serde(default, skip_serializing_if = "is_false")]
                    #field_name: bool
                });
            }
            "optional" => {
                fields.push(quote! {
                    #[serde(default, skip_serializing_if = "OptionStringOrSecretRef::is_none")]
                    #field_name: OptionStringOrSecretRef
                });
            }
            "vec_string" => {
                fields.push(quote! {
                    #field_name: Vec<String>
                });
            }
            "string_list_or_map" => {
                fields.push(quote! {
                    // Absent from a partial `merge` entry; `Config::load`
                    // requires it of every other entry
                    #[serde(default)]
                    #field_name: StringListOrMap
                });
            }
            "backend_enum" => {
                fields.push(quote! {
                    #[serde(
                        default = "default_bitwarden_backend",
                        skip_serializing_if = "is_default_backend"
                    )]
                    backend: Option<BitwardenBackend>
                });
            }
            "provider_ref" => {
                fields.push(quote! {
                    #[serde(default, skip_serializing_if = "OptionProviderSecretRef::is_none")]
                    #field_name: OptionProviderSecretRef
                });
            }
            "string_map" => {
                fields.push(quote! {
                    #[serde(default, skip_serializing_if = "indexmap::IndexMap::is_empty")]
                    #field_name: indexmap::IndexMap<String, StringOrSecretRef>
                });
            }
            "string_or_provider_ref_map" => {
                fields.push(quote! {
                    #[serde(default, skip_serializing_if = "indexmap::IndexMap::is_empty")]
                    #field_name: indexmap::IndexMap<String, StringOrProviderRef>
                });
            }
            _ => {}
        }
    }

    // Every variant gets an optional auth_command override
    fields.push(quote! {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth_command: Option<String>
    });
    fields.push(quote! {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        daemon_cache: Option<bool>
    });
    fields.push(quote! {
        /// Combine this entry with same-named entries from other config
        /// files, field by field, instead of replacing them
        #[serde(default, skip_serializing_if = "Option::is_none")]
        merge: Option<bool>
    });
    fields.push(quote! {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cache_ttl: Option<String>
    });
    fields.push(quote! {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_cache_ttl: Option<String>
    });

    fields
}

fn generate_resolved_variant_fields(provider: &ProviderToml) -> Vec<TokenStream> {
    let mut fields = Vec::new();

    for (name, field) in &provider.fields {
        let field_name = Ident::new(name, Span::call_site());

        match field.typ.as_str() {
            "required" => {
                fields.push(quote! { #field_name: String });
            }
            "bool" => {
                fields.push(quote! { #field_name: bool });
            }
            "optional" => {
                fields.push(quote! { #field_name: Option<String> });
            }
            "vec_string" | "string_list_or_map" => {
                fields.push(quote! { #field_name: Vec<String> });
            }
            "backend_enum" => {
                fields.push(quote! { backend: Option<BitwardenBackend> });
            }
            "provider_ref" => {
                fields.push(quote! { #field_name: OptionProviderSecretRef });
            }
            "string_map" => {
                fields.push(quote! { #field_name: indexmap::IndexMap<String, String> });
            }
            "string_or_provider_ref_map" => {
                fields.push(
                    quote! { #field_name: indexmap::IndexMap<String, ResolvedStringOrProviderRef> },
                );
            }
            _ => {}
        }
    }

    fields
}

fn generate_provider_methods(
    providers: &[(String, ProviderToml)],
) -> Result<String, Box<dyn std::error::Error>> {
    let mut try_to_resolved_arms = Vec::new();
    let mut from_wizard_fields_arms = Vec::new();
    let mut auth_command_arms = Vec::new();
    let mut daemon_cache_arms = Vec::new();
    let mut merge_arms = Vec::new();
    let mut cache_ttl_arms = Vec::new();
    let mut env_deps_arms = Vec::new();
    let mut interactive_auth_arms = Vec::new();
    let mut in_build_checks = Vec::new();

    for (_name, provider) in providers {
        let variant = Ident::new(&provider.rust_variant, Span::call_site());
        let serde_rename = &provider.serde_rename;
        let module = Ident::new(&provider.module, Span::call_site());

        // try_to_resolved arm
        let try_resolved_body = generate_try_to_resolved_body(provider);
        if provider.fields.is_empty() {
            try_to_resolved_arms.push(quote! {
                Self::#variant { .. } => Ok(ResolvedProviderConfig::#variant)
            });
        } else {
            let field_patterns = generate_field_patterns(provider);
            try_to_resolved_arms.push(quote! {
                Self::#variant { #(#field_patterns),* , .. } => {
                    #try_resolved_body
                }
            });
        }

        // from_wizard_fields arm
        let from_wizard_body = generate_from_wizard_fields_body(provider);
        from_wizard_fields_arms.push(quote! {
            #serde_rename => { #from_wizard_body }
        });

        // auth_command arm - check instance override first, then static default
        let static_default = if let Some(ref cmd) = provider.auth_command {
            quote! { Some(#cmd) }
        } else {
            quote! { None }
        };
        auth_command_arms.push(quote! {
            Self::#variant { auth_command, .. } => match auth_command.as_deref() {
                Some("") => None,
                Some(cmd) => Some(cmd),
                None => resolved.or(#static_default),
            }
        });
        let daemon_cache_arm = if !provider.daemon_cache_supported {
            quote! { Self::#variant { .. } => false }
        } else if let Some(field) = &provider.daemon_cache_disabled_field {
            let field = Ident::new(field, Span::call_site());
            quote! { Self::#variant { daemon_cache, #field, .. } => !*#field && daemon_cache.unwrap_or(true) }
        } else {
            quote! { Self::#variant { daemon_cache, .. } => daemon_cache.unwrap_or(true) }
        };
        daemon_cache_arms.push(daemon_cache_arm);
        merge_arms.push(quote! { Self::#variant { merge, .. } => *merge });
        cache_ttl_arms.push(quote! {
            Self::#variant { cache_ttl, max_cache_ttl, .. } => (cache_ttl.as_deref(), max_cache_ttl.as_deref())
        });
        match provider.cfg() {
            Some(cfg) => env_deps_arms.push(quote! {
                #[cfg(#cfg)]
                Self::#variant { .. } => #module::env_dependencies(),
                #[cfg(not(#cfg))]
                Self::#variant { .. } => &[]
            }),
            None => env_deps_arms.push(quote! {
                Self::#variant { .. } => #module::env_dependencies()
            }),
        }
        if let Some(field) = &provider.requires_interactive_auth_field {
            let field = Ident::new(field, Span::call_site());
            interactive_auth_arms.push(quote! {
                Self::#variant { #field, .. } => *#field
            });
        } else {
            let interactive = provider.requires_interactive_auth;
            interactive_auth_arms.push(quote! {
                Self::#variant { .. } => #interactive
            });
        }

        // ensure_in_build check, only for providers behind a Cargo feature
        if let (Some(cfg), Some(feature)) = (provider.cfg(), provider.feature.as_deref()) {
            in_build_checks.push(quote! {
                #[cfg(not(#cfg))]
                if matches!(self, Self::#variant { .. }) {
                    return Err(FnoxError::not_in_build("Provider", #serde_rename, #feature));
                }
            });
        }
    }

    // Note: Use super::super:: because this is included inside mod generated { mod providers_methods { ... } }
    // Also reference providers_config module for ProviderConfig and ResolvedProviderConfig
    // Build use statements for provider modules
    let module_uses = module_uses(providers);

    let output = quote! {
        use crate::error::{FnoxError, Result};
        use super::providers_config::{ProviderConfig, ResolvedProviderConfig};
        use super::super::secret_ref::{OptionProviderSecretRef, OptionStringOrSecretRef, ResolvedStringOrProviderRef, StringOrProviderRef, StringOrSecretRef};
        use std::collections::HashMap;
        #(#module_uses)*

        impl ProviderConfig {
            /// Get the provider type name (e.g., "age", "1password", "plain")
            pub fn provider_type(&self) -> &str {
                self.as_ref()
            }

            /// Get the environment variable names this provider depends on.
            /// Used by the dependency-ordered secret resolver (Kahn's algorithm).
            pub fn env_dependencies(&self) -> &'static [&'static str] {
                match self {
                    #(#env_deps_arms),*
                }
            }

            /// Convert to ResolvedProviderConfig if all values are literals.
            pub fn try_to_resolved(&self) -> Result<ResolvedProviderConfig> {
                // Helper to extract literal from required field
                let req = |v: &StringOrSecretRef| -> Result<String> {
                    v.as_literal().map(String::from).ok_or_else(|| {
                        FnoxError::Config(
                            "Cannot resolve secret reference without config context".to_string(),
                        )
                    })
                };

                // Helper to extract literal from optional field
                let opt = |v: &OptionStringOrSecretRef| -> Result<Option<String>> {
                    match v.as_ref() {
                        None => Ok(None),
                        Some(inner) => inner
                            .as_literal()
                            .map(|s| Some(s.to_string()))
                            .ok_or_else(|| {
                                FnoxError::Config(
                                    "Cannot resolve secret reference without config context".to_string(),
                                )
                            }),
                    }
                };

                // Suppress warnings for unused helpers when no provider uses them
                let _ = &req;
                let _ = &opt;

                match self {
                    #(#try_to_resolved_arms),*
                }
            }

            /// Build a ProviderConfig from wizard field values
            pub fn from_wizard_fields(
                provider_type: &str,
                fields: &HashMap<String, String>,
            ) -> Result<Self> {
                // Helper to get a required field as StringOrSecretRef
                let get_required = |name: &str| -> Result<StringOrSecretRef> {
                    fields
                        .get(name)
                        .filter(|s| !s.is_empty())
                        .map(|s| StringOrSecretRef::Literal(s.clone()))
                        .ok_or_else(|| FnoxError::Config(format!("{} is required", name)))
                };

                // Helper to get an optional field as OptionStringOrSecretRef
                let get_optional = |name: &str| -> OptionStringOrSecretRef {
                    fields
                        .get(name)
                        .filter(|s| !s.is_empty())
                        .map(|s| OptionStringOrSecretRef::literal(s.clone()))
                        .unwrap_or_default()
                };

                // Suppress warnings for unused helpers
                let _ = &get_required;
                let _ = &get_optional;

                match provider_type {
                    #(#from_wizard_fields_arms),*
                    _ => Err(FnoxError::Config(format!(
                        "Unknown provider type: {}",
                        provider_type
                    ))),
                }
            }

            /// Whether this provider requires interactive/physical authentication
            /// (e.g. hardware key touch). Used to skip the provider in non-interactive
            /// contexts like the TUI.
            pub fn requires_interactive_auth(&self) -> bool {
                match self {
                    #(#interactive_auth_arms),*
                }
            }

            /// Fails with `NotInBuild` when this build of fnox was compiled without
            /// the provider. Check it before resolving the provider's settings or
            /// prompting for anything, so the error names the missing feature.
            pub fn ensure_in_build(&self) -> Result<()> {
                #(#in_build_checks)*
                Ok(())
            }

            /// Get the auth command for this provider.
            /// Returns the instance-level override if set, otherwise `resolved` (the command
            /// offered by the resolved provider instance), otherwise the static default.
            pub fn default_auth_command<'a>(&'a self, resolved: Option<&'a str>) -> Option<&'a str> {
                match self {
                    #(#auth_command_arms),*
                }
            }

            /// The entry's `merge` setting, if it has one
            pub fn merge(&self) -> Option<bool> {
                match self {
                    #(#merge_arms),*
                }
            }

            pub fn daemon_cache_enabled(&self) -> bool {
                match self {
                    #(#daemon_cache_arms),*
                }
            }

            /// The provider's `(cache_ttl, max_cache_ttl)` daemon cache overrides.
            pub fn daemon_cache_ttls(&self) -> (Option<&str>, Option<&str>) {
                match self {
                    #(#cache_ttl_arms),*
                }
            }
        }
    };

    Ok(output.to_string())
}

/// `use` items for every provider module, each gated like its provider
fn module_uses(providers: &[(String, ProviderToml)]) -> Vec<TokenStream> {
    providers
        .iter()
        .map(|(_name, provider)| {
            let module = Ident::new(&provider.module, Span::call_site());
            match provider.cfg() {
                Some(cfg) => quote! { #[cfg(#cfg)] use super::super::#module; },
                None => quote! { use super::super::#module; },
            }
        })
        .collect()
}

/// Reserved names that conflict with function parameters in generated code
const RESERVED_NAMES: &[&str] = &["config", "profile", "provider_name", "ctx"];

/// Get local variable name for a field, prefixing with `field_` if it conflicts with reserved names
fn local_var_name(name: &str) -> String {
    if RESERVED_NAMES.contains(&name) {
        format!("field_{}", name)
    } else {
        name.to_string()
    }
}

fn generate_field_patterns(provider: &ProviderToml) -> Vec<TokenStream> {
    provider
        .fields
        .keys()
        .map(|name| {
            let field_name = Ident::new(name, Span::call_site());
            let local_name = local_var_name(name);
            if local_name != *name {
                let local_ident = Ident::new(&local_name, Span::call_site());
                quote! { #field_name: #local_ident }
            } else {
                quote! { #field_name }
            }
        })
        .collect()
}

fn generate_try_to_resolved_body(provider: &ProviderToml) -> TokenStream {
    let variant = Ident::new(&provider.rust_variant, Span::call_site());
    let mut field_conversions = Vec::new();

    for (name, field) in &provider.fields {
        let field_name = Ident::new(name, Span::call_site());
        let local_name = local_var_name(name);
        let local_ident = Ident::new(&local_name, Span::call_site());
        match field.typ.as_str() {
            "required" => {
                field_conversions.push(quote! { #field_name: req(#local_ident)? });
            }
            "bool" => {
                field_conversions.push(quote! { #field_name: *#local_ident });
            }
            "optional" => {
                field_conversions.push(quote! { #field_name: opt(#local_ident)? });
            }
            "vec_string" => {
                field_conversions.push(quote! { #field_name: #local_ident.clone() });
            }
            "string_list_or_map" => {
                field_conversions.push(quote! { #field_name: #local_ident.to_vec() });
            }
            "backend_enum" => {
                field_conversions.push(quote! { backend: *backend });
            }
            "provider_ref" => {
                field_conversions.push(quote! { #field_name: #local_ident.clone() });
            }
            "string_map" => {
                field_conversions.push(quote! {
                    #field_name: #local_ident
                        .iter()
                        .map(|(k, v)| Ok((k.clone(), req(v)?)))
                        .collect::<Result<indexmap::IndexMap<String, String>>>()?
                });
            }
            "string_or_provider_ref_map" => {
                field_conversions.push(quote! {
                    #field_name: #local_ident
                        .iter()
                        .map(|(k, v)| {
                            let v = match v {
                                StringOrProviderRef::String(s) => ResolvedStringOrProviderRef::String(req(s)?),
                                StringOrProviderRef::Provider(p) => ResolvedStringOrProviderRef::Provider(p.clone()),
                            };
                            Ok((k.clone(), v))
                        })
                        .collect::<Result<indexmap::IndexMap<String, ResolvedStringOrProviderRef>>>()?
                });
            }
            _ => {}
        }
    }

    quote! {
        Ok(ResolvedProviderConfig::#variant {
            #(#field_conversions),*
        })
    }
}

fn generate_from_wizard_fields_body(provider: &ProviderToml) -> TokenStream {
    let variant = Ident::new(&provider.rust_variant, Span::call_site());

    if provider.fields.is_empty() {
        return quote! { Ok(ProviderConfig::#variant { auth_command: None, daemon_cache: None, merge: None, cache_ttl: None, max_cache_ttl: None }) };
    }

    // Special handling for age provider
    if provider.serde_rename == "age" {
        return quote! {
            Ok(ProviderConfig::AgeEncryption {
                recipients: vec![
                    fields
                        .get("recipient")
                        .filter(|s| !s.is_empty())
                        .cloned()
                        .ok_or_else(|| FnoxError::Config("recipient is required".to_string()))?,
                ]
                .into(),
                key_file: OptionStringOrSecretRef::none(),
                identity: OptionProviderSecretRef::none(),
                identities: Default::default(),
                default_identity: OptionStringOrSecretRef::none(),
                auth_command: None,
                daemon_cache: None,
                merge: None,
                cache_ttl: None,
                max_cache_ttl: None,
            })
        };
    }

    // Special handling for keepass provider
    if provider.serde_rename == "keepass" {
        return quote! {
            Ok(ProviderConfig::KeePass {
                database: get_required("database")?,
                keyfile: get_optional("keyfile"),
                password: OptionStringOrSecretRef::none(),
                auth_command: None,
                daemon_cache: None,
                merge: None,
                cache_ttl: None,
                max_cache_ttl: None,
            })
        };
    }

    // Special handling for password-store provider
    if provider.serde_rename == "password-store" {
        return quote! {
            Ok(ProviderConfig::PasswordStore {
                prefix: get_optional("prefix"),
                store_dir: get_optional("store_dir"),
                gpg_opts: OptionStringOrSecretRef::none(),
                auth_command: None,
                daemon_cache: None,
                merge: None,
                cache_ttl: None,
                max_cache_ttl: None,
            })
        };
    }

    // Special handling for bitwarden provider
    if provider.serde_rename == "bitwarden" {
        return quote! {
            Ok(ProviderConfig::Bitwarden {
                collection: get_optional("collection"),
                organization_id: get_optional("organization_id"),
                profile: get_optional("profile"),
                folder: get_optional("folder"),
                backend: None,
                auth_command: None,
                daemon_cache: None,
                merge: None,
                cache_ttl: None,
                max_cache_ttl: None,
            })
        };
    }

    let mut field_inits = Vec::new();
    for (name, field) in &provider.fields {
        let field_name = Ident::new(name, Span::call_site());
        let name_str = name.as_str();

        match field.typ.as_str() {
            "required" => {
                field_inits.push(quote! { #field_name: get_required(#name_str)? });
            }
            "bool" => {
                let invalid_message = format!("invalid boolean value for '{name_str}'");
                field_inits.push(quote! {
                    #field_name: fields
                        .get(#name_str)
                        .map(|value| value.parse::<bool>())
                        .transpose()
                        .map_err(|_| FnoxError::Config(#invalid_message.to_string()))?
                        .unwrap_or(false)
                });
            }
            "optional" => {
                field_inits.push(quote! { #field_name: get_optional(#name_str) });
            }
            "string_map" | "string_or_provider_ref_map" => {
                field_inits.push(quote! { #field_name: Default::default() });
            }
            "vec_string" | "string_list_or_map" | "backend_enum" => {
                // Skip - handled specially
            }
            _ => {}
        }
    }

    quote! {
        Ok(ProviderConfig::#variant {
            #(#field_inits,)*
            auth_command: None,
            daemon_cache: None,
            merge: None,
            cache_ttl: None,
            max_cache_ttl: None,
        })
    }
}

fn generate_provider_instantiate(
    providers: &[(String, ProviderToml)],
) -> Result<String, Box<dyn std::error::Error>> {
    let mut arms = Vec::new();

    for (_name, provider) in providers {
        let variant = Ident::new(&provider.rust_variant, Span::call_site());
        let module = Ident::new(&provider.module, Span::call_site());
        let struct_name = Ident::new(&provider.struct_name, Span::call_site());

        // Prepend provider_name.to_string() if the provider needs it
        let name_arg: Vec<TokenStream> = if provider.pass_provider_name {
            vec![quote! { provider_name.to_string() }]
        } else {
            vec![]
        };

        let arm = if provider.fields.is_empty() {
            quote! {
                ResolvedProviderConfig::#variant => {
                    Ok(Box::new(#module::#struct_name::new(#(#name_arg),*)?))
                }
            }
        } else {
            let field_patterns = generate_field_patterns(provider);
            let new_args = generate_new_args(provider);
            quote! {
                ResolvedProviderConfig::#variant { #(#field_patterns),* } => {
                    Ok(Box::new(#module::#struct_name::new(#(#name_arg,)* #(#new_args),*)?))
                }
            }
        };
        match (provider.cfg(), &provider.feature) {
            (Some(cfg), Some(feature)) => {
                let serde_rename = &provider.serde_rename;
                let pattern = if provider.fields.is_empty() {
                    quote! { ResolvedProviderConfig::#variant }
                } else {
                    quote! { ResolvedProviderConfig::#variant { .. } }
                };
                arms.push(quote! {
                    #[cfg(#cfg)]
                    #arm,
                    #[cfg(not(#cfg))]
                    #pattern => Err(crate::error::FnoxError::not_in_build("Provider", #serde_rename, #feature))
                });
            }
            _ => arms.push(arm),
        }
    }
    let module_uses = module_uses(providers);

    // Note: Use super::super:: because this is included inside mod generated { mod providers_instantiate { ... } }
    let output = quote! {
        use crate::error::Result;
        use super::super::Provider;
        use super::providers_config::ResolvedProviderConfig;
        #(#module_uses)*

        /// Create a provider from a resolved provider configuration.
        pub fn get_provider_from_resolved(provider_name: &str, config: &ResolvedProviderConfig) -> Result<Box<dyn Provider>> {
            match config {
                #(#arms),*
            }
        }
    };

    Ok(output.to_string())
}

fn generate_new_args(provider: &ProviderToml) -> Vec<TokenStream> {
    provider
        .fields
        .iter()
        .map(|(name, field)| {
            let local_name = local_var_name(name);
            let local_ident = Ident::new(&local_name, Span::call_site());
            match field.typ.as_str() {
                "bool" => quote! { *#local_ident },
                "backend_enum" => quote! { *backend },
                _ => quote! { #local_ident.clone() },
            }
        })
        .collect()
}

fn generate_provider_resolver(
    providers: &[(String, ProviderToml)],
) -> Result<String, Box<dyn std::error::Error>> {
    let mut arms = Vec::new();

    for (_name, provider) in providers {
        let variant = Ident::new(&provider.rust_variant, Span::call_site());

        if provider.fields.is_empty() {
            arms.push(quote! {
                ProviderConfig::#variant { .. } => Ok(ResolvedProviderConfig::#variant)
            });
        } else {
            let field_patterns = generate_field_patterns(provider);
            let resolved_fields = generate_resolver_fields(provider);
            arms.push(quote! {
                ProviderConfig::#variant { #(#field_patterns),* , .. } => {
                    Ok(ResolvedProviderConfig::#variant {
                        #(#resolved_fields),*
                    })
                }
            });
        }
    }

    // Note: Use super::super:: because this is included inside mod generated { mod providers_resolver { ... } }
    let output = quote! {
        use super::providers_config::{ProviderConfig, ResolvedProviderConfig};
        use crate::config::Config;
        use crate::error::Result;

        /// Resolve a provider config within a resolution context.
        ///
        /// This is the generated match statement for resolving provider configs.
        pub async fn resolve_provider_config_match(
            config: &Config,
            profile: &[String],
            provider_name: &str,
            provider_config: &ProviderConfig,
            ctx: &mut super::super::resolver::ResolutionContext,
        ) -> Result<ResolvedProviderConfig> {
            match provider_config {
                #(#arms),*
            }
        }
    };

    Ok(output.to_string())
}

fn generate_resolver_fields(provider: &ProviderToml) -> Vec<TokenStream> {
    provider
        .fields
        .iter()
        .map(|(name, field)| {
            let field_name = Ident::new(name, Span::call_site());
            let local_name = local_var_name(name);
            let local_ident = Ident::new(&local_name, Span::call_site());
            let name_str = name.as_str();
            match field.typ.as_str() {
                "required" => {
                    quote! {
                        #field_name: super::super::resolver::resolve_required(config, profile, provider_name, #name_str, #local_ident, ctx).await?
                    }
                }
                "bool" => {
                    quote! { #field_name: *#local_ident }
                }
                "optional" => {
                    quote! {
                        #field_name: super::super::resolver::resolve_option(config, profile, provider_name, #name_str, #local_ident, ctx).await?
                    }
                }
                "vec_string" => {
                    quote! { #field_name: #local_ident.clone() }
                }
                "string_list_or_map" => {
                    quote! { #field_name: #local_ident.to_vec() }
                }
                "backend_enum" => {
                    quote! { backend: *backend }
                }
                "provider_ref" => {
                    quote! { #field_name: #local_ident.clone() }
                }
                "string_map" => {
                    quote! {
                        #field_name: {
                            let mut resolved = indexmap::IndexMap::with_capacity(#local_ident.len());
                            for (key, value) in #local_ident {
                                let value = super::super::resolver::resolve_required(config, profile, provider_name, &format!("{}.{}", #name_str, key), value, ctx).await?;
                                resolved.insert(key.clone(), value);
                            }
                            resolved
                        }
                    }
                }
                "string_or_provider_ref_map" => {
                    quote! {
                        #field_name: {
                            let mut resolved = indexmap::IndexMap::with_capacity(#local_ident.len());
                            for (key, value) in #local_ident {
                                let value = match value {
                                    super::super::secret_ref::StringOrProviderRef::String(s) => super::super::secret_ref::ResolvedStringOrProviderRef::String(
                                        super::super::resolver::resolve_required(config, profile, provider_name, &format!("{}.{}", #name_str, key), s, ctx).await?,
                                    ),
                                    super::super::secret_ref::StringOrProviderRef::Provider(p) => super::super::secret_ref::ResolvedStringOrProviderRef::Provider(p.clone()),
                                };
                                resolved.insert(key.clone(), value);
                            }
                            resolved
                        }
                    }
                }
                _ => quote! {},
            }
        })
        .collect()
}

fn generate_provider_wizard(
    providers: &[(String, ProviderToml)],
) -> Result<String, Box<dyn std::error::Error>> {
    let mut wizard_info_entries = Vec::new();

    for (_name, provider) in providers {
        let provider_type = &provider.serde_rename;
        let display_name = &provider.display_name;
        let description = &provider.description;
        let default_name = &provider.default_name;
        let setup_instructions = &provider.setup_instructions;
        let category = match provider.category.as_str() {
            "Local" => quote! { WizardCategory::Local },
            "PasswordManager" => quote! { WizardCategory::PasswordManager },
            "CloudKms" => quote! { WizardCategory::CloudKms },
            "CloudSecretsManager" => quote! { WizardCategory::CloudSecretsManager },
            "OsKeychain" => quote! { WizardCategory::OsKeychain },
            "Plugin" => quote! { WizardCategory::Plugin },
            _ => quote! { WizardCategory::Local },
        };

        // Build wizard fields
        let mut wizard_fields = Vec::new();

        // Check for wizard_fields first (for age provider's special "recipient" field)
        for (name, wf) in &provider.wizard_fields {
            let name_str = name.as_str();
            let label = &wf.label;
            let placeholder = &wf.placeholder;
            let required = wf.typ == "required";
            wizard_fields.push(quote! {
                WizardField {
                    name: #name_str,
                    label: #label,
                    placeholder: #placeholder,
                    required: #required,
                    is_boolean: false,
                }
            });
        }

        // Then add regular fields that have wizard = true
        for (name, field) in &provider.fields {
            if field.wizard {
                let name_str = name.as_str();
                let label = &field.label;
                let placeholder = &field.placeholder;
                let required = field.typ == "required";
                let is_boolean = field.typ == "bool";
                wizard_fields.push(quote! {
                    WizardField {
                        name: #name_str,
                        label: #label,
                        placeholder: #placeholder,
                        required: #required,
                        is_boolean: #is_boolean,
                    }
                });
            }
        }

        wizard_info_entries.push(quote! {
            WizardInfo {
                provider_type: #provider_type,
                display_name: #display_name,
                description: #description,
                category: #category,
                setup_instructions: #setup_instructions,
                default_name: #default_name,
                fields: &[#(#wizard_fields),*],
            }
        });
    }

    // Note: Use super::super:: because this is included inside mod generated { mod providers_wizard { ... } }
    let output = quote! {
        use super::super::{WizardCategory, WizardField, WizardInfo};

        /// All wizard info for providers, generated from providers/*.toml
        pub static ALL_WIZARD_INFO: &[WizardInfo] = &[
            #(#wizard_info_entries),*
        ];
    };

    Ok(output.to_string())
}
