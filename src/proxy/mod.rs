//! The credential proxy behind `fnox proxy run`: it hands the child
//! placeholders and injects real values into approved HTTPS requests.

use crate::config::{ProxyConfig, ProxyEgress, ProxyRule};
use crate::error::{FnoxError, Result};
use base64::Engine;
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use indexmap::IndexMap;
use ipnet::IpNet;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CidrSubnet, GeneralSubtree, IsCa, Issuer,
    KeyPair, KeyUsagePurpose, NameConstraints,
};
use reqwest::Method;
use rustls::ServerConfig;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, LazyLock};
use tempfile::NamedTempFile;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;

use crate::local_http::{
    BodyFraming, BodyReader, HttpReadError, MAX_HEADER_BYTES, constant_time_eq,
    read_http_request_head, read_line_limited,
};

const DEFAULT_HEADER: &str = "authorization";
/// Clients such as git first connect without credentials and retry after a
/// 407 on the same connection; give up after this many unauthenticated tries.
const MAX_AUTH_ATTEMPTS: usize = 3;

mod basic;
mod ca;
mod destination;
#[cfg(all(test, unix))]
mod git_tests;
#[cfg(all(test, unix))]
mod github_app_tests;
mod graphql;
#[cfg(test)]
mod graphql_tests;
mod handle;
mod json;
#[cfg(test)]
mod json_tests;
mod leases;
#[cfg(unix)]
mod link;
mod plan;
mod policy;
#[cfg(unix)]
mod redirects;
#[cfg(unix)]
mod relay;
#[cfg(all(test, unix))]
mod relay_tests;
mod reload;
#[cfg(test)]
mod reload_tests;
mod remote;
#[cfg(unix)]
mod serve;
#[cfg(all(test, unix))]
mod serve_tests;
mod server;
#[cfg(test)]
mod tests;
mod upload;
#[cfg(test)]
mod upload_tests;
mod values;

use ca::*;
use destination::*;
use graphql::*;
use handle::*;
use json::*;
use leases::*;
use policy::*;
use reload::*;
use values::*;

pub use ca::write_trust_bundle;
pub use handle::{
    ClientStream, MCP_HOST, MCP_RELAY_ENV, MCP_RELAY_PROFILE_ENV, MCP_RELAY_WALK_UP_ENV,
    McpService, ProxyHandle, RuleInfo,
};
pub use leases::{LeaseSetup, lease_credential};
#[cfg(unix)]
pub use link::{Connect, Transport};
pub use plan::{ProxyPlan, deny_inspection, validate_config};
pub use policy::target_label;
#[cfg(unix)]
pub use relay::ProxyRelay;
pub use reload::{ReloadSource, Reloaded};
#[cfg(unix)]
pub use remote::RemoteLink;
pub use remote::{LINK_HOST, RemoteSandbox, RemoteSession, RemoteStart};
#[cfg(unix)]
pub use serve::{ProxyServer, configs_by_machine, greet_server};
pub use server::{ProxyEndpoint, ProxyListener, RunningProxy};

fn proxy_error(message: impl Into<String>) -> FnoxError {
    FnoxError::Config(format!("proxy: {}", message.into()))
}
