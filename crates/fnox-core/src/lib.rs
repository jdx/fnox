//! Core library for fnox: provider implementations, config types, secret resolution.
//!
//! This crate is the reusable engine underneath the `fnox` binary. It contains the
//! [`Provider`](providers::Provider) trait, every provider implementation, the config
//! data types, the secret resolver, the lease backends, and the [`Fnox`](library::Fnox)
//! convenience API for downstream consumers.
//!
//! The `fnox` binary depends on this crate and adds CLI-shaped bits (commands, MCP
//! server, TUI, shell integration, hook-env machinery) on top.

pub mod audit;
pub mod auth_prompt;
pub mod browser;
pub mod child_stdin;
pub mod config;
pub mod config_path;
pub(crate) mod credential_command;
pub mod env;
pub mod error;
pub mod expiry;
pub mod files;
pub mod forward;
pub mod http;
pub(crate) mod keyring_store;
pub mod lease;
pub mod lease_backends;
pub mod library;
pub mod plugins;
pub mod provider_layers;
pub mod providers;
pub mod push_targets;
pub mod read_timeout;
pub mod renew;
pub mod secret_file;
pub mod secret_resolver;
pub mod settings;
pub mod source_registry;
pub mod spanned;
pub(crate) mod stored_secret;
pub mod suggest;
pub mod temp_file_secrets;
pub mod template;

// Re-export commonly used items
pub use error::{FnoxError, Result};
pub use library::Fnox;
