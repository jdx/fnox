//! What the two halves of `fnox proxy ssh` say to each other.
//!
//! The trusted half runs the proxy and connects to the other machine with
//! `ssh`, which forwards a Unix socket there to the proxy. The remote half,
//! `fnox proxy-remote`, runs the command. They talk twice:
//!
//! - **The start message** goes over `ssh`'s standard input, ahead of the
//!   command's own input. It holds what the command needs ([`RemoteStart`])
//!   and never a real credential.
//! - **The link** is a connection the remote half makes to [`LINK_HOST`]
//!   through the forwarded socket. The proxy sends a beat over it every
//!   second, so the remote half notices when the proxy, `ssh` or the network
//!   between them goes away, and stops the command. The remote half reports
//!   the command's exit status over it.

use super::*;
use serde::{Deserialize, Serialize};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt};

/// The CONNECT host the remote half asks for to open the link. The
/// `.invalid` top-level domain never resolves (RFC 2606).
pub const LINK_HOST: &str = "fnox-remote.invalid";

/// Changes when a half would misread what the other one sends.
const PROTOCOL: u32 = 1;

const MAGIC: &str = "fnox-proxy-remote";

/// Largest start message the remote half reads, which bounds the command line.
const MAX_START_BYTES: usize = 8 * 1024 * 1024;

const BEAT_INTERVAL: Duration = Duration::from_secs(1);

/// How long the remote half goes without a beat before it takes the proxy for
/// gone. A closed connection is noticed at once; this is for a network that
/// stops answering or a trusted machine that goes to sleep.
const BEAT_TIMEOUT: Duration = Duration::from_secs(5);

/// How long the remote half waits for the proxy to answer when it connects.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// How long the remote half waits for its exit status to be received.
const FINISH_TIMEOUT: Duration = Duration::from_secs(2);

/// Everything the remote half is given. It holds the proxy password, so it
/// has no `Debug`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteStart {
    /// The proxy password
    pub token: String,
    /// The proxy CA's certificate, as PEM, without its key
    pub ca: String,
    /// The placeholder variables
    pub env: IndexMap<String, String>,
    /// The directory to run in, from the home directory if relative
    pub dir: String,
    pub command: Vec<String>,
    /// The profiles in use, whose config files the sandbox hides
    pub profiles: Vec<String>,
    /// How to sandbox the command, or `None` to run it without a sandbox,
    /// which only `--no-sandbox` asks for
    #[serde(deserialize_with = "Option::deserialize")]
    pub sandbox: Option<RemoteSandbox>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteSandbox {
    pub backend: crate::config::SandboxBackend,
    /// Only the `sandbox_*` settings; see [`RemoteSandbox::new`]
    pub settings: ProxyConfig,
}

impl RemoteSandbox {
    /// Keeps `config`'s sandbox settings and leaves out its rules and
    /// destinations, which are the trusted half's business.
    pub fn new(config: &ProxyConfig, backend: crate::config::SandboxBackend) -> Self {
        let settings = ProxyConfig {
            egress: ProxyEgress::default(),
            audit: true,
            rules: Vec::new(),
            allow_domains: Vec::new(),
            max_body_bytes: None,
            allow_private: Vec::new(),
            // Their paths are this machine's.
            projects: Default::default(),
            ..config.clone()
        };
        Self { backend, settings }
    }
}

impl RemoteStart {
    /// The message as the remote half reads it: a line with the protocol and
    /// the length of the JSON after it.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let body = serde_json::to_vec(self)?;
        if body.len() > MAX_START_BYTES {
            return Err(proxy_error("the remote command line is too long"));
        }
        let mut message = format!("{MAGIC} {PROTOCOL} {}\n", body.len()).into_bytes();
        message.extend(body);
        Ok(message)
    }

    /// Reads the message and nothing after it: the rest of `input` belongs to
    /// the command. `input` must not be buffered.
    pub fn read_from(input: &mut impl std::io::Read) -> Result<Self> {
        let failed =
            |error: std::io::Error| proxy_error(format!("failed to read the session: {error}"));
        let mut line = Vec::new();
        loop {
            let mut byte = [0];
            input.read_exact(&mut byte).map_err(failed)?;
            if byte[0] == b'\n' {
                break;
            }
            line.push(byte[0]);
            if line.len() > 64 {
                break;
            }
        }
        let line = String::from_utf8_lossy(&line);
        let mut fields = line.split(' ');
        let (magic, version, length) = (fields.next(), fields.next(), fields.next());
        if magic != Some(MAGIC) {
            return Err(proxy_error(
                "`fnox proxy-remote` is started by `fnox proxy ssh` on another machine",
            ));
        }
        if version != Some(PROTOCOL.to_string().as_str()) {
            return Err(proxy_error(
                "the two machines run fnox versions that don't work together; use the same version on both",
            ));
        }
        let length = length
            .and_then(|length| length.parse::<usize>().ok())
            .filter(|length| *length <= MAX_START_BYTES)
            .ok_or_else(|| proxy_error("the session has an invalid length"))?;
        let mut body = vec![0; length];
        input.read_exact(&mut body).map_err(failed)?;
        // serde_json's message can quote the input, which holds the password
        serde_json::from_slice(&body).map_err(|error| {
            proxy_error(format!(
                "could not understand the session ({:?} error at column {}); use the same fnox version on both machines",
                error.classify(),
                error.column()
            ))
        })
    }
}

/// The trusted half's end of the link.
#[derive(Debug, Default)]
pub struct RemoteSession {
    /// Set by the first connection. The command knows the password too, so
    /// a later one is not the remote half.
    connected: AtomicBool,
    status: Mutex<Option<i32>>,
    closing: tokio::sync::Notify,
}

impl RemoteSession {
    /// Whether the remote half got as far as starting the command.
    pub fn connected(&self) -> bool {
        self.connected.load(Ordering::Acquire)
    }

    /// The command's exit status, once the remote half has reported it.
    pub fn status(&self) -> Option<i32> {
        *self.status.lock().unwrap()
    }

    /// Hangs up, which makes the remote half stop the command.
    pub fn close(&self) {
        self.closing.notify_one();
    }

    /// Takes the link for the caller, unless someone already has.
    pub(super) fn claim(&self) -> bool {
        !self.connected.swap(true, Ordering::AcqRel)
    }

    /// Sends beats until the remote half reports a status or either side
    /// hangs up.
    pub(super) async fn serve<S>(&self, stream: S)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let (reader, mut writer) = tokio::io::split(stream);
        let report = async {
            let mut line = String::new();
            let mut reader = BufReader::new(reader).take(64);
            let _ = reader.read_line(&mut line).await;
            line.strip_prefix("exit ")
                .and_then(|status| status.trim_end().parse::<i32>().ok())
        };
        let beats = async {
            let mut interval = tokio::time::interval(BEAT_INTERVAL);
            loop {
                interval.tick().await;
                if writer.write_all(b"\n").await.is_err() {
                    break;
                }
            }
        };
        tokio::select! {
            status = report => *self.status.lock().unwrap() = status,
            () = beats => {}
            () = self.closing.notified() => {}
        }
    }
}

/// The remote half's end of the link.
#[cfg(unix)]
pub struct RemoteLink {
    stream: tokio::net::UnixStream,
    /// Set by `lost`, so nothing waits for the proxy again
    gone: bool,
}

#[cfg(unix)]
impl RemoteLink {
    /// Opens the link through the proxy's `socket`. An error if the proxy
    /// isn't there or refuses, in which case the command must not start.
    pub async fn connect(socket: &std::path::Path, token: &str) -> Result<Self> {
        let connect = async {
            let mut stream = tokio::net::UnixStream::connect(socket).await?;
            let credentials =
                base64::engine::general_purpose::STANDARD.encode(format!("fnox:{token}"));
            let request = format!(
                "CONNECT {LINK_HOST}:1 HTTP/1.1\r\nHost: {LINK_HOST}:1\r\nProxy-Authorization: Basic {credentials}\r\n\r\n"
            );
            stream.write_all(request.as_bytes()).await?;
            // Byte by byte, so no beat after the head is taken with it
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                if head.len() >= MAX_HEADER_BYTES {
                    return Err(std::io::Error::other("oversized answer"));
                }
                head.push(stream.read_u8().await?);
            }
            let head = String::from_utf8_lossy(&head).into_owned();
            let status = head.lines().next().unwrap_or_default();
            if status.split_whitespace().nth(1) != Some("200") {
                return Err(std::io::Error::other(format!("it answered {status}")));
            }
            Ok(stream)
        };
        match tokio::time::timeout(CONNECT_TIMEOUT, connect).await {
            Ok(Ok(stream)) => Ok(Self {
                stream,
                gone: false,
            }),
            Ok(Err(error)) => Err(proxy_error(format!(
                "could not reach the proxy through the SSH connection: {error}"
            ))),
            Err(_) => Err(proxy_error(
                "the proxy did not answer through the SSH connection",
            )),
        }
    }

    /// Returns when the proxy is gone: it hung up, or its beats stopped.
    pub async fn lost(&mut self) {
        let mut beats = [0; 64];
        while !self.gone {
            self.gone = !matches!(
                tokio::time::timeout(BEAT_TIMEOUT, self.stream.read(&mut beats)).await,
                Ok(Ok(1..))
            );
        }
    }

    /// Reports the command's exit status, and waits until the proxy has it.
    pub async fn finish(mut self, status: i32) {
        if self.gone {
            return;
        }
        let _ = tokio::time::timeout(FINISH_TIMEOUT, async {
            self.stream
                .write_all(format!("exit {status}\n").as_bytes())
                .await?;
            // The proxy hangs up once it has read the status
            tokio::io::copy(&mut self.stream, &mut tokio::io::sink()).await
        })
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn start() -> RemoteStart {
        let config: ProxyConfig = toml_edit::de::from_str(
            r#"
allow_domains = ["internal.example.com"]
sandbox_deny_read = ["~/private"]
[[rules]]
secret = "TOKEN"
domain = "api.example.com"
"#,
        )
        .unwrap();
        RemoteStart {
            token: "the-password".into(),
            ca: "PEM".into(),
            env: IndexMap::from([("TOKEN".into(), "placeholder".into())]),
            dir: "src/app".into(),
            command: vec!["make".into(), "two words".into()],
            profiles: vec!["default".into()],
            sandbox: Some(RemoteSandbox::new(&config, Default::default())),
        }
    }

    #[test]
    fn the_start_message_round_trips_and_leaves_the_commands_input() {
        let mut message = start().to_bytes().unwrap();
        message.extend(b"input for the command");
        let mut input = &message[..];
        let read = RemoteStart::read_from(&mut input).unwrap();
        assert_eq!(input, b"input for the command");
        assert_eq!(read.command, ["make", "two words"]);
        assert_eq!(read.env["TOKEN"], "placeholder");
        assert_eq!(
            read.sandbox.unwrap().settings.sandbox_deny_read,
            ["~/private"]
        );
    }

    #[test]
    fn the_start_message_leaves_out_rules_and_destinations() {
        let message = String::from_utf8(start().to_bytes().unwrap()).unwrap();
        assert!(!message.contains("example.com"), "{message}");
    }

    #[test]
    fn a_message_without_a_sandbox_field_is_refused() {
        let mut value = serde_json::to_value(start()).unwrap();
        value.as_object_mut().unwrap().remove("sandbox");
        let body = value.to_string();
        let message = format!("{MAGIC} {PROTOCOL} {}\n{body}", body.len());
        let error = RemoteStart::read_from(&mut message.as_bytes())
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("same fnox version"), "{error}");
        assert!(!error.contains("the-password"), "{error}");
    }

    #[test]
    fn other_input_and_versions_are_refused() {
        for (input, expected) in [
            ("hello\n", "started by"),
            ("fnox-proxy-remote 999 2\n{}", "same version"),
            ("fnox-proxy-remote 1 99999999999\n", "invalid length"),
            ("fnox-proxy-remote 1 10\n{}", "failed to read"),
        ] {
            let error = RemoteStart::read_from(&mut input.as_bytes())
                .err()
                .unwrap()
                .to_string();
            assert!(error.contains(expected), "{input:?}: {error}");
        }
    }
}
