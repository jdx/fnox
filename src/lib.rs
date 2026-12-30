// Library interface for fnox
//
// The provider library, config types, and secret resolver live in the `fnox-core`
// crate (`crates/fnox-core/`). This binary crate re-exports them so existing
// `fnox::providers`, `fnox::config`, etc. paths continue to work for downstream
// consumers and for our own modules.

pub use fnox_core::{
    auth_prompt, config, config_path, env, error, files, http, lease, lease_backends, library,
    plugins, providers, push_targets, read_timeout, secret_file, secret_resolver, settings,
    source_registry, spanned, suggest, temp_file_secrets, template,
};

// CLI-only modules — depend on fnox-core for everything else.
pub mod child_env;
pub mod commands;
pub mod console;
pub mod daemon;
pub mod generate;
pub mod hook_env;
pub mod local_http;
pub mod mcp;
pub mod pending_input;
pub mod proxy;
pub mod redact;
pub mod sandbox;
pub mod secret_filter;
pub mod secret_session;
pub mod shell;
pub mod tui;

// Re-export commonly used items
pub use error::{FnoxError, Result};
pub use library::Fnox;
