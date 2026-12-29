//! `fnox proxy relay`: a local socket whose requests `fnox proxy serve` makes
//! on another machine. It holds no credential.
//!
//! Programs reach the socket in one of two ways. Those that can use a Unix
//! socket in place of a network connection, such as `gh`, send it plain HTTP.
//! Those that can use a SOCKS5 proxy at a Unix socket, such as `git`, make
//! their usual TLS connection through it, which ends here: with a certificate
//! from an authority that this relay made, and that is only good for the domains
//! it serves.
//!
//! With `--allow-redirects` it also fetches what an answer redirected to, itself
//! and without a credential. See `super::redirects`.

use super::link::{Connect, Link, Tunnel, Unavailable, keep};
use super::policy::loggable_target;
use super::redirects::{Redirects, Watch};
use super::serve::{MAX_CLAIMED, MAX_CLAIMED_LENGTH};
use super::server::{method_has_response_body, write_error, write_streamed_response};
use super::*;
use hyper::header::HeaderValue;
use std::collections::BTreeMap;
use std::future::Future;
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, watch};

/// How long a program gets to set up its connection and send its request's head
pub(super) const HEAD_TIMEOUT: Duration = Duration::from_secs(30);

/// How long to keep reading after the answer. Closing with unread data can
/// reset the connection before the program has read it.
const LINGER: Duration = Duration::from_secs(5);

/// How long requests get to finish at shutdown
const DRAIN: Duration = Duration::from_secs(2);

/// Labels that the relay adds itself
const OWN_LABELS: usize = 3;

pub struct ProxyRelay {
    /// The TLS setup for each domain it takes requests for
    domains: IndexMap<String, TlsAcceptor>,
    /// Environment variables of the connecting process to pass on as labels
    labels: Vec<String>,
    /// Set if programs may follow redirects to other domains
    pub(super) redirects: Option<Redirects>,
    /// The certificate that programs using TLS must trust, as PEM
    pub ca_pem: String,
}

impl ProxyRelay {
    pub fn new(domains: &[String], labels: Vec<String>) -> Result<Self> {
        if domains.is_empty() {
            return Err(proxy_error("no domain to relay requests for"));
        }
        if labels.len() > MAX_CLAIMED - OWN_LABELS {
            return Err(proxy_error(format!(
                "at most {} labels can be passed on",
                MAX_CLAIMED - OWN_LABELS
            )));
        }
        if labels.iter().any(|label| label.len() > MAX_CLAIMED_LENGTH) {
            return Err(proxy_error(format!(
                "a label's name can have at most {MAX_CLAIMED_LENGTH} bytes"
            )));
        }
        let domains: Vec<_> = domains
            .iter()
            .map(|name| name.to_ascii_lowercase())
            .collect();
        for domain in &domains {
            if domain.contains('*') || !super::plan::is_valid_domain_pattern(domain) {
                return Err(proxy_error(format!("'{domain}' is not a valid domain")));
            }
        }
        let authority = CertificateAuthority::for_domains(&domains)?;
        let domains = domains
            .into_iter()
            .map(|domain| {
                let config = authority.server_config(&domain)?;
                Ok((domain, TlsAcceptor::from(Arc::new(config))))
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            domains,
            labels,
            redirects: None,
            ca_pem: authority.certificate.pem(),
        })
    }

    /// Lets programs fetch what an answer redirects them to, directly from this
    /// machine and without a credential.
    pub fn allow_redirects(&mut self) -> Result<()> {
        let client = Redirects::client().build().map_err(|error| {
            proxy_error(format!("failed to build the client for redirects: {error}"))
        })?;
        self.redirects = Some(Redirects::new(client));
        Ok(())
    }

    /// Relays requests until `stop` resolves, over a link that `connect` makes.
    pub async fn run(
        self,
        listener: UnixListener,
        connect: Connect,
        stop: impl Future<Output = ()>,
    ) {
        let relay = Arc::new(self);
        let (link, keep) = keep(connect);
        let (stopping, stopped) = watch::channel(false);
        // Closes once every request has dropped its sender
        let (running, mut finished) = mpsc::channel::<()>(1);
        let accept = async {
            let mut stop = std::pin::pin!(stop);
            loop {
                let stream = tokio::select! {
                    () = &mut stop => break,
                    accepted = listener.accept() => match accepted {
                        Ok((stream, _)) => stream,
                        Err(error) => {
                            tracing::warn!("relay accept failed: {error}");
                            // Errors such as EMFILE persist; back off instead of spinning.
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            continue;
                        }
                    },
                };
                let (relay, link, running) = (relay.clone(), link.clone(), running.clone());
                let mut stopped = stopped.clone();
                tokio::spawn(async move {
                    let _running = running;
                    let cut = async {
                        let _ = stopped.wait_for(|stopped| *stopped).await.is_ok();
                        tokio::time::sleep(DRAIN).await;
                    };
                    tokio::select! {
                        result = relay.serve(stream, &link) => if let Err(error) = result {
                            tracing::debug!("relayed request failed: {error}");
                        },
                        () = cut => {}
                    }
                });
            }
            drop(listener);
            drop(running);
            stopping.send_replace(true);
            let _ = finished.recv().await;
        };
        tokio::select! {
            () = accept => {}
            () = keep => {}
        }
    }

    async fn serve(&self, stream: UnixStream, link: &Link) -> Result<()> {
        let failed = |error: std::io::Error| proxy_error(format!("connection failed: {error}"));
        let peer = stream.peer_cred().map_err(failed)?;
        // SAFETY: geteuid takes no arguments and always succeeds.
        if peer.uid() != 0 && peer.uid() != unsafe { libc::geteuid() } {
            tracing::warn!("refused a connection from user {}", peer.uid());
            return Ok(());
        }
        // Read now, because the process may end before its request does
        let claimed = describe(peer.pid(), peer.uid(), &self.labels);
        let mut stream = BufReader::new(stream);
        let started = tokio::time::timeout(HEAD_TIMEOUT, stream.fill_buf()).await;
        let Ok(Ok(&[first, ..])) = started else {
            return Ok(());
        };
        if first != 5 {
            return self.relay(stream, None, claimed, link).await;
        }
        let secured = async {
            let Some((domain, acceptor)) = self.socks(&mut stream).await.map_err(failed)? else {
                return Ok(None);
            };
            let tls = acceptor.accept(stream).await.map_err(failed)?;
            Ok::<_, FnoxError>(Some((domain, tls)))
        };
        match tokio::time::timeout(HEAD_TIMEOUT, secured).await {
            Ok(Ok(Some((domain, tls)))) => self.relay(tls, Some(domain), claimed, link).await,
            Ok(Ok(None)) => Ok(()),
            Ok(Err(error)) => Err(error),
            Err(_) => Err(proxy_error("timed out")),
        }
    }

    /// Answers a SOCKS5 client (RFC 1928). It must name the domain, not an
    /// address, or there would be no telling what it wants to reach.
    async fn socks<S>(&self, stream: &mut S) -> std::io::Result<Option<(&str, &TlsAcceptor)>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        const NO_LOGIN: u8 = 0;
        const NO_METHOD: u8 = 0xff;
        const NOT_ALLOWED: u8 = 2;
        const UNSUPPORTED_COMMAND: u8 = 7;
        const UNSUPPORTED_ADDRESS: u8 = 8;
        let _version = stream.read_u8().await?;
        let mut methods = vec![0; stream.read_u8().await?.into()];
        stream.read_exact(&mut methods).await?;
        if !methods.contains(&NO_LOGIN) {
            stream.write_all(&[5, NO_METHOD]).await?;
            return Ok(None);
        }
        stream.write_all(&[5, NO_LOGIN]).await?;
        let mut request = [0; 4];
        stream.read_exact(&mut request).await?;
        let [_, command, _, kind] = request;
        let answer = match (command, kind) {
            (1, 3) => {
                let mut name = vec![0; stream.read_u8().await?.into()];
                stream.read_exact(&mut name).await?;
                let port = stream.read_u16().await?;
                let name = String::from_utf8_lossy(&name).to_ascii_lowercase();
                match self.domains.get_key_value(&name) {
                    Some(found) if port == 443 => Ok(found),
                    _ => {
                        let target = loggable_target(&format!("{name}:{port}"));
                        tracing::warn!(target: "fnox::proxy", "refused a connection to {target}, which this relay is not for");
                        Err(NOT_ALLOWED)
                    }
                }
            }
            (1, _) => Err(UNSUPPORTED_ADDRESS),
            _ => Err(UNSUPPORTED_COMMAND),
        };
        let status = answer.err().unwrap_or(0);
        stream
            .write_all(&[5, status, 0, 1, 0, 0, 0, 0, 0, 0])
            .await?;
        stream.flush().await?;
        Ok(answer.ok().map(|(domain, tls)| (domain.as_str(), tls)))
    }

    /// Relays the one request on `stream`, to `domain` or to the one it names.
    async fn relay<S>(
        &self,
        stream: S,
        domain: Option<&str>,
        claimed: Option<HeaderValue>,
        link: &Link,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let (reader, mut writer) = tokio::io::split(stream);
        let mut reader = BufReader::new(reader);
        let head = match tokio::time::timeout(HEAD_TIMEOUT, read_head(&mut reader)).await {
            Ok(Ok(Some(head))) => head,
            Ok(Ok(None)) | Err(_) => return Ok(()),
            Ok(Err(status)) => {
                let answer = write_error(&mut writer, status, "fnox: invalid request").await;
                return finish(reader, writer, answer).await;
            }
        };
        let named = domain
            .map(str::to_string)
            .or_else(|| head.host.clone())
            .unwrap_or_default();
        let redirected = self.redirects.as_ref().and_then(|redirects| {
            let url = redirects.find(head.authority.as_deref()?, &head.target)?;
            Some((redirects, url))
        });
        let opened = if head.method == "CONNECT" {
            let reason = "this socket takes plain HTTP requests or SOCKS5, not CONNECT";
            Err((403, reason.to_string()))
        } else if self.domains.contains_key(&named) {
            link.open(&named, claimed.as_ref())
                .await
                .map(Opened::Link)
                .map_err(|error| match error {
                    Unavailable::Down { since } => (
                        503,
                        format!(
                            "the credential proxy is down (no link for {}). {named} was not contacted.",
                            duration(since.elapsed())
                        ),
                    ),
                    Unavailable::Refused(reason) => (502, reason),
                })
        } else if let Some((redirects, url)) = redirected {
            // `serve` can't log this one
            let claimed = claimed
                .as_ref()
                .and_then(|claimed| claimed.to_str().ok())
                .unwrap_or("{}");
            tracing::info!(target: "fnox::proxy", "sending {} {named} {} directly, without a credential, after a redirect; client: {claimed}", head.method, url.path());
            redirects.fetch(&head, url).await.map(Opened::Direct)
        } else {
            let mut reason = format!("this relay is not for '{}'", named.escape_default());
            if self.redirects.is_some() {
                reason += ", and no recent answer redirected to this address";
            }
            Err((403, reason))
        };
        let answer = match opened {
            Ok(Opened::Link(tunnel)) => {
                let watch = self.redirects.as_ref().map(Watch::new);
                pass_on(&head.bytes, &mut reader, &mut writer, tunnel, watch).await
            }
            Ok(Opened::Direct(mut response)) => {
                let (status, headers) = (response.status(), response.headers().clone());
                let has_body = method_has_response_body(&head.method, status);
                write_streamed_response(
                    &mut writer,
                    status,
                    &headers,
                    has_body,
                    Arc::default,
                    &mut response,
                )
                .await
            }
            Err((status, reason)) => {
                let (method, target) = (&head.method, loggable_target(&head.target));
                tracing::warn!(target: "fnox::proxy", "did not send {method} {named} {target}: {reason}");
                write_error(&mut writer, status, &format!("fnox: {reason}")).await
            }
        };
        finish(reader, writer, answer).await
    }
}

/// Where a request can be made
enum Opened {
    Link(Tunnel),
    /// It was made, and this is the answer
    Direct(reqwest::Response),
}

/// Sends a request through `tunnel` and its answer back. `serve` checks both.
async fn pass_on<R, W>(
    head: &[u8],
    reader: &mut R,
    writer: &mut W,
    tunnel: Tunnel,
    mut watch: Option<Watch<'_>>,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let (mut answer, mut request) = tokio::io::split(tunnel);
    let upload = async {
        if request.write_all(head).await.is_ok() {
            let _ = tokio::io::copy(reader, &mut request).await;
        }
        let _ = request.shutdown().await;
        // The answer may still be on its way, or have arrived early
        std::future::pending::<()>().await;
    };
    let download = async {
        let mut buffer = vec![0; 64 * 1024];
        let mut started = false;
        loop {
            let read = match answer.read(&mut buffer).await {
                Ok(0) | Err(_) if !started => {
                    let reason = "fnox: lost the link to the credential proxy before an answer came. The request may have been carried out.";
                    return write_error(writer, 502, reason).await;
                }
                Ok(0) => return Ok(()),
                Ok(read) => read,
                Err(error) => {
                    return Err(proxy_error(format!("the answer was cut short: {error}")));
                }
            };
            started = true;
            if let Some(watch) = &mut watch {
                watch.see(&buffer[..read]);
            }
            let sent = async {
                writer.write_all(&buffer[..read]).await?;
                writer.flush().await
            };
            sent.await
                .map_err(|error| proxy_error(format!("the program hung up: {error}")))?;
        }
    };
    tokio::select! {
        () = upload => unreachable!("it never ends"),
        result = download => result,
    }
}

/// Closes a connection so that the program can still read what it was sent.
async fn finish<R, W>(mut reader: R, mut writer: W, answer: Result<()>) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    // Cut off instead, so that it can't be taken for the end of the answer
    answer?;
    if writer.shutdown().await.is_ok() {
        let discard = async { tokio::io::copy(&mut reader, &mut tokio::io::sink()).await };
        let _ = tokio::time::timeout(LINGER, discard).await;
    }
    Ok(())
}

pub(super) struct Head {
    pub(super) bytes: Vec<u8>,
    pub(super) method: String,
    target: String,
    /// The `Host` header
    authority: Option<String>,
    /// The domain in it
    host: Option<String>,
}

/// Reads a request up to its body, or returns the status to refuse it with.
/// `None` means that the program hung up.
async fn read_head<R>(reader: &mut R) -> std::result::Result<Option<Head>, u16>
where
    R: AsyncBufRead + Unpin,
{
    let mut bytes = Vec::new();
    let mut limited = reader.take(MAX_HEADER_BYTES as u64);
    let mut hosts = Vec::new();
    let mut first: Option<(String, String)> = None;
    loop {
        let start = bytes.len();
        match limited.read_until(b'\n', &mut bytes).await {
            Ok(0) | Err(_) if bytes.is_empty() => return Ok(None),
            Err(_) => return Err(400),
            // It ended, perhaps between two lines
            Ok(read) if read == 0 || !bytes.ends_with(b"\n") => {
                return Err(if limited.limit() == 0 { 431 } else { 400 });
            }
            Ok(_) => {}
        }
        let line = std::str::from_utf8(&bytes[start..])
            .unwrap_or_default()
            .trim_end_matches(['\r', '\n']);
        if first.is_none() {
            let mut words = line.split(' ');
            let (Some(method), Some(target), Some(_)) = (words.next(), words.next(), words.next())
            else {
                return Err(400);
            };
            first = Some((method.to_string(), target.to_string()));
        } else if bytes[start..].iter().all(|byte| b"\r\n".contains(byte)) {
            break;
        } else if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("host")
        {
            hosts.push(value.trim().to_ascii_lowercase());
        }
    }
    let (method, target) = first.expect("the first line was read");
    // Anything else in it could be part of an address, and get logged
    let authority = match &hosts[..] {
        [host] if !host.contains(['/', '\\', '?', '#', '@']) => Some(host.clone()),
        _ => None,
    };
    let host = authority.as_ref().map(|host| {
        host.strip_suffix(":443")
            .or_else(|| host.strip_suffix(":80"))
            .unwrap_or(host)
            .to_string()
    });
    Ok(Some(Head {
        bytes,
        method,
        target,
        authority,
        host,
    }))
}

/// What to say about the process that connected: the variables in `labels`, its
/// working directory and its program, where the system tells. `serve` only logs
/// it.
fn describe(pid: Option<i32>, uid: u32, labels: &[String]) -> Option<HeaderValue> {
    let mut claimed = BTreeMap::new();
    if uid == 0 {
        claimed.insert("user".to_string(), "root".to_string());
    }
    if let Some(pid) = pid {
        let process = std::path::PathBuf::from(format!("/proc/{pid}"));
        if let Ok(environment) = std::fs::read(process.join("environ")) {
            for entry in environment.split(|&byte| byte == 0) {
                let entry = String::from_utf8_lossy(entry);
                if let Some((name, value)) = entry.split_once('=')
                    && labels.iter().any(|label| label == name)
                {
                    claimed.insert(name.to_string(), value.to_string());
                }
            }
        }
        if let Ok(directory) = std::fs::read_link(process.join("cwd")) {
            claimed.insert("directory".into(), directory.to_string_lossy().into_owned());
        }
        if let Ok(program) = std::fs::read_to_string(process.join("comm")) {
            claimed.insert("program".into(), program.trim_end().to_string());
        }
    }
    for value in claimed.values_mut() {
        *value = value.replace('\u{7f}', "\u{fffd}");
        while value.len() > MAX_CLAIMED_LENGTH {
            value.pop();
        }
    }
    if claimed.is_empty() {
        return None;
    }
    HeaderValue::from_bytes(&serde_json::to_vec(&claimed).ok()?).ok()
}

fn duration(elapsed: Duration) -> String {
    match elapsed.as_secs() {
        seconds @ 0..60 => format!("{seconds}s"),
        seconds @ 60..3600 => format!("{}m", seconds / 60),
        seconds => format!("{}h", seconds / 3600),
    }
}
