//! Reading secrets from a `fnox forward serve` on another host.
//!
//! The socket is meant to be forwarded over SSH, so the protocol is deliberately
//! small: a client sends secret names and receives values. It cannot choose the
//! serving host's directory, config, profile or environment, and cannot write.
//!
//! One request per connection, each side sending one line of JSON.

use crate::config::{Config, SecretConfig};
use crate::env;
use crate::error::{FnoxError, Result};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;

/// The variable that names the forwarded socket.
pub const SOCKET_VAR: &str = "FNOX_FORWARD_SOCK";

/// Stands in for a provider name while resolving. No configured provider can
/// collide with it.
pub(crate) const PROVIDER: &str = "\0forward";

/// The protocol version both ends must speak.
pub const PROTOCOL: u32 = 1;

/// The longest request line a server reads.
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;

/// The longest response line a client reads.
const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// How long a client waits for an answer. The serving host may be waiting for
/// someone to approve a prompt.
#[cfg(unix)]
const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub version: u32,
    pub read: Vec<String>,
}

/// What the serving host answers. No `Debug`: it holds values.
#[derive(Default, Serialize, Deserialize)]
pub struct Response {
    #[serde(default)]
    pub values: IndexMap<String, String>,
    /// Why a requested name has no value.
    #[serde(default)]
    pub errors: IndexMap<String, String>,
    /// Why the whole request failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// The forwarded socket named by `FNOX_FORWARD_SOCK`, if any.
pub fn socket() -> Option<PathBuf> {
    env::var_os(SOCKET_VAR)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn allowlist(config: &Config) -> &[String] {
    config
        .forward
        .as_ref()
        .and_then(|forward| forward.secrets.as_deref())
        .unwrap_or_default()
}

/// Stop reading from another host for the rest of this process.
///
/// For the serving host itself, and for commands that store what they read: a
/// forwarded value has already been post-processed, and must not be saved.
pub fn disable() {
    env::remove_var(SOCKET_VAR);
}

/// Whether this process reads any of `config`'s secrets from another host.
pub fn is_active(config: &Config) -> bool {
    !allowlist(config).is_empty() && socket().is_some()
}

/// Whether `key` is read from the forwarded socket instead of its provider.
///
/// Only a secret that would otherwise ask a provider (it has a `value` or a
/// synced copy), or that this host doesn't define, is forwarded; defaults and
/// environment values stay local.
pub fn forwards(config: &Config, key: &str, secret: &SecretConfig) -> bool {
    (secret.value().is_some() || secret.sync.is_some() || secret.forward_only)
        && allowlist(config).iter().any(|name| name == key)
        && socket().is_some()
}

/// The names this host reads from a forwarding host without defining them in
/// `secrets`. The forwarding host's definition is the one used, so the name
/// is enough.
pub(crate) fn undefined_forwarded(
    config: &Config,
    secrets: &IndexMap<String, SecretConfig>,
) -> Vec<String> {
    if socket().is_none() {
        return Vec::new();
    }
    allowlist(config)
        .iter()
        .filter(|name| {
            crate::config::is_valid_secret_name(name)
                && !secrets.contains_key(*name)
                // Defined at the top level but left out by `--no-defaults`
                && !config.secrets.contains_key(*name)
        })
        .cloned()
        .collect()
}

/// When this host reads from a forwarding host, say that `key` failed here
/// because it isn't listed, so an error about a missing provider CLI makes
/// sense.
pub(crate) fn explain_local_failure(config: &Config, key: &str) {
    if socket().is_some() && !allowlist(config).iter().any(|name| name == key) {
        tracing::warn!(
            "'{key}' is not in [forward] secrets, so it was resolved on this host rather than read from the forwarding host"
        );
    }
}

/// Read `names` from the forwarding host. Each name gets its value or why it
/// has none, including when the host could not be asked at all.
pub(crate) async fn read(names: &[String]) -> HashMap<String, Result<String>> {
    let answer = match socket() {
        Some(path) => exchange(&path, names).await.map_err(|reason| {
            format!(
                "Cannot read from the forwarding host at {}: {reason}",
                path.display()
            )
        }),
        None => Err(format!("{SOCKET_VAR} is not set")),
    };
    let mut response = answer.unwrap_or_else(|error| Response {
        error: Some(error),
        ..Default::default()
    });
    names
        .iter()
        .map(|name| {
            let value = response.values.swap_remove(name).ok_or_else(|| {
                FnoxError::Provider(match (&response.error, response.errors.get(name)) {
                    (Some(error), _) => error.clone(),
                    (None, Some(reason)) => format!("Forwarding host: '{name}' {reason}"),
                    (None, None) => format!("Forwarding host: '{name}' returned no value"),
                })
            });
            (name.clone(), value)
        })
        .collect()
}

#[cfg(unix)]
async fn exchange(
    path: &std::path::Path,
    names: &[String],
) -> std::result::Result<Response, String> {
    use std::os::fd::AsRawFd;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    let call = async {
        let mut stream = tokio::net::UnixStream::connect(path)
            .await
            .map_err(|e| e.to_string())?;
        // Another user's socket at this path must not supply values.
        fnox_client::peer::verify_peer(stream.as_raw_fd()).map_err(|e| e.to_string())?;
        let mut line = serde_json::to_vec(&Request {
            version: PROTOCOL,
            read: names.to_vec(),
        })
        .map_err(|e| e.to_string())?;
        line.push(b'\n');
        stream.write_all(&line).await.map_err(|e| e.to_string())?;
        let mut response = Vec::new();
        BufReader::new(stream)
            .take(MAX_RESPONSE_BYTES as u64)
            .read_until(b'\n', &mut response)
            .await
            .map_err(|e| e.to_string())?;
        if response.last() != Some(&b'\n') {
            // sshd accepts the connection even when the other end is gone.
            return Err("the connection closed without an answer".to_string());
        }
        // The decode error is dropped: it could quote a value.
        serde_json::from_slice(&response).map_err(|_| "the answer is not valid".to_string())
    };
    tokio::time::timeout(TIMEOUT, call)
        .await
        .map_err(|_| "timed out".to_string())?
}

#[cfg(not(unix))]
async fn exchange(
    _path: &std::path::Path,
    _names: &[String],
) -> std::result::Result<Response, String> {
    Err("forwarding is only supported on Unix".to_string())
}
