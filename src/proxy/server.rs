//! Accepting client connections, CONNECT tunnels, and forwarding
//! intercepted HTTP requests.

use super::upload::*;
use super::*;
use futures::FutureExt;
use futures::future::FusedFuture;

/// Where the proxy accepts clients.
pub enum ProxyListener {
    /// A random port on `127.0.0.1`.
    Loopback,
    /// A Unix socket at this path, created with mode 0600. The path must not
    /// exist and should be in a directory only the user can enter. This lets
    /// a sandboxed process reach the proxy without sharing the host's network.
    #[cfg(unix)]
    Unix(std::path::PathBuf),
}

/// Accepts client connections for the proxy, dropping ones it must refuse.
pub(super) trait ProxyAccept: Send + 'static {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    fn accept_client(
        &self,
    ) -> impl std::future::Future<Output = std::io::Result<Option<Self::Stream>>> + Send;
}

impl ProxyAccept for TcpListener {
    type Stream = TcpStream;

    async fn accept_client(&self) -> std::io::Result<Option<TcpStream>> {
        let (stream, peer) = self.accept().await?;
        if !peer.ip().is_loopback() {
            tracing::warn!("rejected non-loopback proxy client: {peer}");
            return Ok(None);
        }
        Ok(Some(stream))
    }
}

#[cfg(unix)]
impl ProxyAccept for tokio::net::UnixListener {
    type Stream = tokio::net::UnixStream;

    async fn accept_client(&self) -> std::io::Result<Option<tokio::net::UnixStream>> {
        Ok(Some(self.accept().await?.0))
    }
}

pub(super) fn serve<L: ProxyAccept>(
    listener: L,
    policy: Arc<ProxyPolicy>,
    authority: Arc<CertificateAuthority>,
    mut shutdown: oneshot::Receiver<()>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        // Connection handlers live here so shutdown can stop them and wait
        // for them before the audit log is flushed
        let mut connections = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                // Reap finished handlers so the set does not grow
                Some(_) = connections.join_next(), if !connections.is_empty() => {}
                accepted = listener.accept_client() => {
                    let stream = match accepted {
                        Ok(Some(stream)) => stream,
                        Ok(None) => continue,
                        Err(error) => {
                            tracing::warn!("proxy accept failed: {error}");
                            // Errors such as EMFILE persist; back off instead of spinning.
                            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                            continue;
                        }
                    };
                    let policy = policy.clone();
                    let authority = authority.clone();
                    connections.spawn(async move {
                        if let Err(error) = handle_connection(stream, policy, authority).await {
                            tracing::debug!("proxy connection failed: {error}");
                        }
                    });
                }
            }
        }
        // The client is usually gone by now. Give handlers a moment to finish,
        // so they can register a minted lease for revocation and record their
        // audit entry, but never abort one: an abort between creating a lease
        // and noting it would leave a live credential nobody revokes.
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while connections.join_next().await.is_some() {}
        })
        .await;
        connections.detach_all();
    })
}

/// Removes the proxy's socket file when dropped, so a failed start or a
/// proxy dropped without `shutdown` does not leave it blocking the path.
#[cfg(unix)]
pub(super) struct SocketFile(pub(super) std::path::PathBuf);

#[cfg(unix)]
impl Drop for SocketFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// How a command reaches a running proxy, which may be on another machine.
pub struct ProxyEndpoint {
    /// The proxy password
    pub token: String,
    /// Where the proxy, or a relay to it, listens on this machine's loopback
    pub address: Option<SocketAddr>,
    /// The Unix socket of the proxy, or one forwarded to it
    pub socket: Option<std::path::PathBuf>,
    /// The CA bundle with the proxy's certificate
    pub ca: std::path::PathBuf,
}

impl ProxyEndpoint {
    /// The `HTTPS_PROXY` URL for a loopback listener, carrying the session
    /// token as the proxy password.
    pub fn proxy_url(&self) -> Option<String> {
        self.address.map(|address| self.session_url(address))
    }

    /// The `HTTPS_PROXY` URL for a client that reaches the proxy at `address`
    /// by some other route, such as a bridge in front of a Unix socket.
    pub fn session_url(&self, address: SocketAddr) -> String {
        format!("http://fnox:{}@{address}", self.token)
    }
}

pub struct RunningProxy {
    pub(super) address: Option<SocketAddr>,
    /// Removes the socket file when dropped.
    #[cfg(unix)]
    pub(super) socket_file: Option<SocketFile>,
    pub(super) token: String,
    pub(super) ca_file: NamedTempFile,
    /// The CA's certificate, as PEM
    pub(super) ca_pem: String,
    pub(super) shutdown: Option<oneshot::Sender<()>>,
    pub(super) task: tokio::task::JoinHandle<()>,
    /// Revokes the leases the proxy minted at shutdown
    pub(super) policy: Arc<ProxyPolicy>,
}

impl RunningProxy {
    pub async fn start(plan: ProxyPlan, listen: ProxyListener) -> Result<Self> {
        let authority = Arc::new(CertificateAuthority::new()?);
        let mut ca_file = tempfile::Builder::new()
            .prefix("fnox-proxy-ca-")
            .suffix(".pem")
            .tempfile()
            .map_err(|error| proxy_error(format!("failed to create CA file: {error}")))?;
        let ca_pem = authority.certificate.pem();
        write_trust_bundle(&mut ca_file, &ca_pem)?;
        ca_file
            .flush()
            .map_err(|error| proxy_error(format!("failed to flush CA file: {error}")))?;

        let policy = plan.policy;
        let token = policy.token.clone();
        let leases = policy.clone();
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let mut address = None;
        #[cfg(unix)]
        let mut socket_file = None;
        let task = match listen {
            ProxyListener::Loopback => {
                let listener = TcpListener::bind(("127.0.0.1", 0))
                    .await
                    .map_err(|error| proxy_error(format!("failed to bind listener: {error}")))?;
                address = Some(listener.local_addr().map_err(|error| {
                    proxy_error(format!("failed to read listener address: {error}"))
                })?);
                serve(listener, policy, authority, shutdown_rx)
            }
            #[cfg(unix)]
            ProxyListener::Unix(path) => {
                use std::os::unix::fs::PermissionsExt;
                let listener = tokio::net::UnixListener::bind(&path).map_err(|error| {
                    proxy_error(format!("failed to bind socket {}: {error}", path.display()))
                })?;
                let guard = SocketFile(path);
                std::fs::set_permissions(&guard.0, std::fs::Permissions::from_mode(0o600))
                    .map_err(|error| {
                        proxy_error(format!("failed to restrict proxy socket: {error}"))
                    })?;
                socket_file = Some(guard);
                serve(listener, policy, authority, shutdown_rx)
            }
        };

        Ok(Self {
            address,
            #[cfg(unix)]
            socket_file,
            token,
            ca_file,
            ca_pem,
            shutdown: Some(shutdown_tx),
            task,
            policy: leases,
        })
    }

    /// The `HTTPS_PROXY` URL for a loopback listener, carrying the session
    /// token as the proxy password.
    pub fn proxy_url(&self) -> Option<String> {
        self.endpoint().proxy_url()
    }

    /// How a command on this machine reaches the proxy.
    pub fn endpoint(&self) -> ProxyEndpoint {
        #[cfg(unix)]
        let socket = self.socket_file.as_ref().map(|file| file.0.clone());
        #[cfg(not(unix))]
        let socket = None;
        ProxyEndpoint {
            token: self.token.clone(),
            address: self.address,
            socket,
            ca: self.ca_path().to_path_buf(),
        }
    }

    /// The proxy CA's own certificate, as PEM
    pub fn ca_pem(&self) -> &str {
        &self.ca_pem
    }

    pub fn ca_path(&self) -> &std::path::Path {
        self.ca_file.path()
    }

    /// Stop accepting clients and revoke the leases the proxy minted
    pub async fn shutdown(mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        let _ = (&mut self.task).await;
        self.policy.clone().finish().await;
    }
}

/// The request line and `Proxy-Authorization` header of a request sent to
/// the proxy itself, before any tunnel is established.
pub(super) struct ProxyRequestHead {
    pub(super) method: String,
    pub(super) target: String,
    pub(super) authorization: Option<String>,
}

pub(super) async fn read_proxy_request_head<R>(reader: &mut R) -> Result<ProxyRequestHead>
where
    R: tokio::io::AsyncBufRead + Unpin,
{
    let request_line = read_line_limited(reader, MAX_HEADER_BYTES)
        .await
        .map_err(proxy_error)?;
    let mut header_bytes = request_line.len();
    let mut authorization = None;
    loop {
        let line = read_line_limited(reader, MAX_HEADER_BYTES - header_bytes)
            .await
            .map_err(proxy_error)?;
        header_bytes += line.len();
        if line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("proxy-authorization")
        {
            authorization = Some(value.trim().to_string());
        }
    }
    let mut parts = request_line.split_whitespace();
    Ok(ProxyRequestHead {
        method: parts.next().unwrap_or_default().to_string(),
        target: parts.next().unwrap_or_default().to_string(),
        authorization,
    })
}

pub(super) async fn handle_connection<S>(
    stream: S,
    policy: Arc<ProxyPolicy>,
    authority: Arc<CertificateAuthority>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut reader = BufReader::new(stream);
    let mut challenged: Option<ProxyRequestHead> = None;
    let mut attempts = 0;
    let head = loop {
        let head = match read_proxy_request_head(&mut reader).await {
            Ok(head) => head,
            Err(error) => {
                // A client that never answers the challenge was refused.
                if let Some(head) = challenged {
                    policy.audit_refused(
                        &head.method,
                        &head.target,
                        None,
                        "missing proxy credentials",
                        None,
                    );
                    return Ok(());
                }
                return Err(error);
            }
        };
        match head.authorization.as_deref() {
            Some(credentials) if policy.accepts_credentials(credentials) => break head,
            Some(_) => {
                let reason = "invalid proxy credentials";
                policy.audit_refused(&head.method, &head.target, None, reason, None);
                write_auth_required(reader.get_mut(), true).await?;
                return Ok(());
            }
            None => {}
        }
        attempts += 1;
        if attempts >= MAX_AUTH_ATTEMPTS {
            let reason = "missing proxy credentials";
            policy.audit_refused(&head.method, &head.target, None, reason, None);
            write_auth_required(reader.get_mut(), true).await?;
            return Ok(());
        }
        write_auth_required(reader.get_mut(), false).await?;
        challenged = Some(head);
    };

    let reloaded = policy.reloaded().await;
    let policy = reloaded.unwrap_or(policy);
    let mut stream = reader.into_inner();
    if head.method != "CONNECT" {
        let reason = "HTTPS CONNECT is required";
        policy.audit_refused(&head.method, &head.target, None, reason, None);
        write_error(&mut stream, 400, reason).await?;
        return Ok(());
    }
    let (domain, port) = parse_connect_target(&head.target)?;
    if domain == MCP_HOST {
        let Some(service) = policy.mcp.get() else {
            policy.audit_refused(
                "CONNECT",
                &head.target,
                None,
                "MCP is not served here",
                None,
            );
            return write_error(&mut stream, 404, "MCP is not served here").await;
        };
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .map_err(|error| proxy_error(format!("failed to open MCP connection: {error}")))?;
        (service.0)(Box::new(stream)).await;
        return Ok(());
    }
    if domain == LINK_HOST {
        // The command could ask too, so only the first connection, made
        // before the command starts, gets the link.
        let Some(session) = policy.remote.get().filter(|session| session.claim()) else {
            policy.audit_refused("CONNECT", &head.target, None, "no remote is expected", None);
            return write_error(&mut stream, 404, "no remote is expected").await;
        };
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .map_err(|error| proxy_error(format!("failed to open the remote link: {error}")))?;
        session.serve(stream).await;
        return Ok(());
    }
    let refuse = async |stream: &mut S, status: u16, reason: &str| {
        policy.audit_refused("CONNECT", &head.target, None, reason, None);
        write_error(stream, status, reason).await
    };

    if !policy.has_domain(&domain) {
        if !policy.allows_tunnel(&domain) {
            return refuse(&mut stream, 403, "destination is not allowed").await;
        }
        let addresses = match policy.destinations.resolve(&domain, port).await {
            Ok(addresses) => addresses,
            Err(error @ DestinationError::Refused) => {
                return refuse(&mut stream, 403, &error.to_string()).await;
            }
            Err(error) => {
                tracing::debug!("{domain}: {error}");
                return write_error(&mut stream, 502, "failed to resolve destination").await;
            }
        };
        let mut upstream = match TcpStream::connect(&addresses[..]).await {
            Ok(upstream) => upstream,
            Err(error) => {
                tracing::debug!("failed to connect to {domain}: {error}");
                return write_error(&mut stream, 502, "failed to connect to destination").await;
            }
        };
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .map_err(|error| proxy_error(format!("failed to establish tunnel: {error}")))?;
        tokio::io::copy_bidirectional(&mut stream, &mut upstream)
            .await
            .map_err(|error| proxy_error(format!("tunnel failed: {error}")))?;
        return Ok(());
    }
    if port != 443 {
        return refuse(&mut stream, 403, "credential injection requires port 443").await;
    }
    // The upstream client re-checks every lookup it makes, but checking here
    // first refuses IP literals (which skip DNS) and gives a clear error.
    match policy.destinations.resolve(&domain, port).await {
        Ok(_) => {}
        Err(error @ DestinationError::Refused) => {
            return refuse(&mut stream, 403, &error.to_string()).await;
        }
        Err(error) => {
            tracing::debug!("{domain}: {error}");
            return write_error(&mut stream, 502, "failed to resolve destination").await;
        }
    }

    stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .map_err(|error| proxy_error(format!("failed to establish TLS tunnel: {error}")))?;
    let acceptor = TlsAcceptor::from(Arc::new(authority.server_config(&domain)?));
    let mut tls = acceptor
        .accept(stream)
        .await
        .map_err(|error| proxy_error(format!("client TLS handshake failed: {error}")))?;
    let result = proxy_http_request(&mut tls, &domain, &policy, None).await;
    if let Err(error) = tls.shutdown().await {
        if result.is_ok() {
            return Err(proxy_error(format!(
                "failed to shut down client TLS connection: {error}"
            )));
        }
        tracing::debug!("failed to shut down client TLS connection: {error}");
    }
    result
}

pub(super) fn parse_connect_target(target: &str) -> Result<(String, u16)> {
    let (domain, port) = target
        .rsplit_once(':')
        .ok_or_else(|| proxy_error("CONNECT target must include a port"))?;
    let domain = domain.trim_matches(['[', ']']).to_ascii_lowercase();
    if domain.is_empty() {
        return Err(proxy_error("CONNECT target has an empty domain"));
    }
    let port = port
        .parse()
        .map_err(|_| proxy_error("CONNECT target has an invalid port"))?;
    Ok((domain, port))
}

pub(super) async fn proxy_http_request<S>(
    stream: &mut S,
    domain: &str,
    policy: &ProxyPolicy,
    served: Option<&fnox_core::audit::AuditClient>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (reader, mut writer) = tokio::io::split(stream);
    let mut reader = BufReader::with_capacity(16 * 1024, reader);
    let stream = &mut writer;
    let request = match read_http_request_head(&mut reader).await {
        Ok(request) => request,
        Err(error) => return write_error(stream, error.status(), &error.to_string()).await,
    };
    // The client may have connected long before it sent this request
    let connected_with = policy;
    let reloaded = policy.reloaded().await;
    let policy = reloaded.as_deref().unwrap_or(policy);
    let framing = request.framing;
    // Such a client sends its body only once it is told to
    let mut waits = framing != BodyFraming::Length(0)
        && request.headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("expect") && value.eq_ignore_ascii_case("100-continue")
        });
    let mut body = BodyReader::new(reader, framing, policy.max_body_bytes);
    if let Err(error) = body.check_length() {
        let unread = (!waits).then_some(body);
        return reject(stream, unread, error.status(), &error.to_string()).await;
    }
    let refuse = async |stream: &mut _, unread, path: &str, reason: &str| {
        policy.audit_refused(&request.method, domain, Some(path), reason, served);
        reject(stream, unread, 403, reason).await
    };
    if has_rewritable_path(&request.target) {
        let path = request.target.split('?').next().unwrap_or_default();
        let reason = "request path contains an ambiguous encoding";
        return refuse(stream, (!waits).then_some(body), path, reason).await;
    }
    let mut url = match reqwest::Url::parse(&format!("https://{domain}{}", request.target)) {
        Ok(url) => url,
        Err(error) => {
            let reason = format!("request used an invalid URL: {error}");
            return reject(stream, (!waits).then_some(body), 400, &reason).await;
        }
    };
    let path = url.path().to_string();
    if url.host_str() != Some(domain) {
        let reason = "request URL changed the approved destination";
        return refuse(stream, (!waits).then_some(body), &path, reason).await;
    }
    if !std::ptr::eq(policy, connected_with)
        && policy.has_domain(domain)
        && let Err(error @ DestinationError::Refused) =
            policy.destinations.resolve(domain, 443).await
    {
        return refuse(stream, (!waits).then_some(body), &path, &error.to_string()).await;
    }
    // Before a lease is minted or a credential is used for the request
    let limits = policy.graphql_limits(domain, &request.method, &url, &request.headers);
    let fields = policy.json_fields(
        domain,
        &request.method,
        &url,
        framing != BodyFraming::Length(0),
        &request.headers,
    );
    let holds_body = limits.is_some() || fields.is_some();
    let mut checked_body = JsonBody::default();
    let mut graphql = Vec::new();
    if holds_body {
        let head = limits
            .as_ref()
            .map_or(Ok(()), |limits| {
                limits.check_head(&request.method, &url, &request.headers)
            })
            .and_then(|()| match &fields {
                Some(fields) => fields.check_head(&request.headers, limits.is_some()),
                None => Ok(()),
            });
        if let Err(reason) = head {
            return refuse(stream, (!waits).then_some(body), &path, &reason).await;
        }
        if std::mem::take(&mut waits) {
            write_flushed(stream, b"HTTP/1.1 100 Continue\r\n\r\n").await?;
        }
        body.lower_limit(MAX_BODY_BYTES);
        let bytes = match body.read_all().await {
            Ok(bytes) => bytes,
            Err(error) => {
                let reason = match &fields {
                    Some(fields) => fields.refusal(&error.to_string()),
                    None => format!("GraphQL request can't be checked: {error}"),
                };
                policy.audit_refused(&request.method, domain, Some(&path), &reason, served);
                return reject(stream, Some(body), error.status(), &reason).await;
            }
        };
        let result = limits
            .map_or(Ok(Vec::new()), |limits| {
                limits
                    .check_body(&bytes)
                    .map(|operations| operations.labels())
            })
            .and_then(|operations| {
                let body = match &fields {
                    Some(fields) => fields.check_body(bytes)?,
                    None => JsonBody::unchanged(bytes),
                };
                Ok((body, operations))
            });
        match result {
            Ok(result) => (checked_body, graphql) = result,
            Err(reason) => return refuse(stream, (!waits).then_some(body), &path, &reason).await,
        }
    }
    let mut headers = request.headers.clone();
    let original_url = url.clone();
    policy
        .refresh_pending(domain, &request.method, &url, &headers, &checked_body)
        .await;
    // `fnox proxy serve` has no tunnels: it forwards these without credentials
    let injected = if served.is_some() && !policy.has_domain(domain) && policy.allows_tunnel(domain)
    {
        Vec::new()
    } else {
        let authorized = policy.while_current(|| {
            policy.authorize(
                domain,
                &request.method,
                &mut url,
                &mut headers,
                &mut checked_body,
            )
        });
        let Some(authorized) = authorized else {
            let reason = "the proxy's rules changed while this request waited; retry it";
            policy.audit_refused(&request.method, domain, Some(&path), reason, served);
            return reject(stream, (!waits).then_some(body), 503, reason).await;
        };
        match authorized {
            Ok(injected) => injected,
            Err(error) => {
                return refuse(stream, (!waits).then_some(body), &path, &error.to_string()).await;
            }
        }
    };

    if let Some(client) = served {
        let before = (&original_url, &request.headers[..]);
        if let Some(place) = policy.own_credential(domain, before, (&url, &headers)) {
            let reason = format!("the credential in '{place}' is not a placeholder");
            return refuse(stream, (!waits).then_some(body), &path, &reason).await;
        }
        if !policy
            .audit_served(&request.method, domain, &path, &injected, &graphql, client)
            .await
        {
            let reason = "refused because the request could not be written to the audit log";
            return reject(stream, (!waits).then_some(body), 503, reason).await;
        }
    } else {
        policy.audit_proxied(&request.method, domain, &path, &injected, &graphql, None);
    }

    let method = match Method::from_bytes(request.method.as_bytes()) {
        Ok(method) => method,
        Err(_) => {
            return reject(
                stream,
                (!waits).then_some(body),
                400,
                "request used an invalid HTTP method",
            )
            .await;
        }
    };
    let mut outbound = policy
        .client
        .request(method, url)
        .header("accept-encoding", "identity");
    for (name, value) in headers {
        if is_hop_by_hop_header(&name)
            || name.eq_ignore_ascii_case("accept-encoding")
            // Answered here, below
            || name.eq_ignore_ascii_case("expect")
        {
            continue;
        }
        outbound = outbound.header(&name, &value);
    }
    let (upstream, pieces) = streamed_body();
    outbound = if holds_body {
        // What was checked, with its length. Nothing is left in `body` to pass on.
        outbound.body(checked_body.bytes)
    } else if framing == BodyFraming::Length(0) {
        outbound.body(Vec::new())
    } else {
        // Without it the body is sent chunked
        if let BodyFraming::Length(length) = framing {
            outbound = outbound.header("content-length", length);
        }
        outbound.body(pieces)
    };
    if waits {
        write_flushed(stream, b"HTTP/1.1 100 Continue\r\n\r\n").await?;
    }
    let (progress, watching) = tokio::sync::watch::channel(Progress::Unanswered);
    let mut upload = std::pin::pin!(send_body(body, upstream, watching).fuse());
    let mut sending = std::pin::pin!(outbound.send());
    let sent = loop {
        tokio::select! {
            // The server may answer before it has the whole body
            sent = &mut sending => break sent,
            uploaded = &mut upload, if !upload.is_terminated() => {
                if let Err((error, body)) = uploaded {
                    // The upstream request fails too: its body never ends
                    tracing::debug!("request body from the client failed: {error}");
                    let unread = matches!(error, HttpReadError::BodyTooLarge { .. }).then_some(body);
                    return reject(stream, unread, error.status(), &error.to_string()).await;
                }
            }
        }
    };
    // `answer_during` must not poll it again once it has ended
    let upload = async {
        if upload.is_terminated() {
            return Ok(());
        }
        upload.await
    };
    let mut response = match sent {
        Ok(response) => response,
        Err(error) => {
            // reqwest errors embed the request URL, which can carry a query secret.
            tracing::debug!("upstream request failed: {}", error.without_url());
            let answer = write_error(stream, 502, "upstream request failed");
            return answer_during(answer, upload, &progress).await;
        }
    };
    let status = response.status();
    let response_headers = response.headers().clone();
    if response_headers
        .get("content-encoding")
        .is_some_and(|value| value != "identity")
    {
        let answer = write_error(
            stream,
            502,
            "upstream returned an encoded response that cannot be safely redacted",
        );
        return answer_during(answer, upload, &progress).await;
    }
    let has_body = method_has_response_body(&request.method, status);
    let answer = write_streamed_response(
        stream,
        status,
        &response_headers,
        has_body,
        || policy.redactions(),
        &mut response,
    );
    answer_during(answer, upload, &progress).await
}

/// Whether a response to `method` with `status` carries a body to frame.
pub(super) fn method_has_response_body(method: &str, status: reqwest::StatusCode) -> bool {
    !method.eq_ignore_ascii_case("HEAD")
        && !status.is_informational()
        && status != reqwest::StatusCode::NO_CONTENT
        && status != reqwest::StatusCode::NOT_MODIFIED
}

/// A response body read one piece at a time as the upstream sends it.
pub(super) trait BodyChunks {
    fn next_chunk(
        &mut self,
    ) -> impl std::future::Future<Output = std::result::Result<Option<Vec<u8>>, String>>;
}

impl BodyChunks for reqwest::Response {
    async fn next_chunk(&mut self) -> std::result::Result<Option<Vec<u8>>, String> {
        match self.chunk().await {
            Ok(chunk) => Ok(chunk.map(|chunk| chunk.to_vec())),
            // reqwest errors embed the request URL, which can carry a query secret.
            Err(error) => Err(error.without_url().to_string()),
        }
    }
}

/// Writes a response to the client as the upstream sends it, so streaming
/// responses such as server-sent events arrive as they are produced.
/// Redaction can change the body length, so the body is sent chunked rather
/// than with a `content-length`. Memory stays bounded by one upstream chunk
/// plus the tail held back for a match split across chunks, so a long stream
/// needs no total size limit. `redactions` is asked again for each piece, so
/// a value minted while the response is open is redacted from the rest of it.
/// Pieces already written cannot be recalled: if the upstream sent the start
/// of a value before fnox knew it, that start has already reached the client.
pub(super) async fn write_streamed_response<S, B>(
    stream: &mut S,
    status: reqwest::StatusCode,
    headers: &reqwest::header::HeaderMap,
    has_body: bool,
    redactions: impl Fn() -> Arc<Vec<Redaction>>,
    body: &mut B,
) -> Result<()>
where
    S: AsyncWrite + Unpin,
    B: BodyChunks,
{
    let header_redactions = redactions();
    // Without a body to frame it only tells the size, which is right as long
    // as redaction would not change it
    let keep_length = !has_body && header_redactions.is_empty();
    // Headers that `Connection` names are only for the proxy
    let for_proxy: Vec<_> = headers
        .get_all("connection")
        .iter()
        .filter_map(|names| names.to_str().ok())
        .flat_map(|names| names.split(',').map(str::trim))
        .collect();
    let reason = status.canonical_reason().unwrap_or("");
    let mut head = format!("HTTP/1.1 {} {}\r\n", status.as_u16(), reason);
    for (name, value) in headers {
        if is_hop_by_hop_header(name.as_str()) && !(keep_length && name == "content-length")
            || for_proxy
                .iter()
                .any(|other| name.as_str().eq_ignore_ascii_case(other))
        {
            continue;
        }
        if let Ok(value) = value.to_str() {
            let value = redact_string(value, &header_redactions);
            head.push_str(name.as_str());
            head.push_str(": ");
            head.push_str(&value);
            head.push_str("\r\n");
        }
    }
    if has_body {
        head.push_str("transfer-encoding: chunked\r\n");
    }
    head.push_str("connection: close\r\n\r\n");
    write_flushed(stream, head.as_bytes()).await?;
    if !has_body {
        return Ok(());
    }

    let mut redactor = StreamRedactor::default();
    loop {
        let chunk = match body.next_chunk().await {
            Ok(Some(chunk)) => chunk,
            Ok(None) => break,
            Err(error) => {
                // The status line is already sent. Ending without the final
                // chunk tells the client the body is incomplete.
                tracing::debug!("failed to read upstream response: {error}");
                return Err(proxy_error("failed to read upstream response"));
            }
        };
        write_chunk(stream, &redactor.push(&chunk, &redactions())).await?;
    }
    write_chunk(stream, &redactor.finish(&redactions())).await?;
    write_flushed(stream, b"0\r\n\r\n").await
}

/// Writes one chunk of a chunked body. An empty chunk would end the body, so
/// nothing is written for one.
async fn write_chunk<S>(stream: &mut S, data: &[u8]) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    if data.is_empty() {
        return Ok(());
    }
    let mut framed = format!("{:x}\r\n", data.len()).into_bytes();
    framed.extend_from_slice(data);
    framed.extend_from_slice(b"\r\n");
    write_flushed(stream, &framed).await
}

async fn write_flushed<S>(stream: &mut S, data: &[u8]) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    let write_failed =
        |error: std::io::Error| proxy_error(format!("failed to write client response: {error}"));
    stream.write_all(data).await.map_err(write_failed)?;
    stream.flush().await.map_err(write_failed)
}

pub(super) fn is_hop_by_hop_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "host"
            | "content-length"
    )
}

/// Challenges the client for proxy credentials. Unless `close` is set, the
/// connection stays open so the client can retry on it.
pub(super) async fn write_auth_required<S>(stream: &mut S, close: bool) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    let body = "proxy credentials are required\n";
    let connection = if close { "close" } else { "keep-alive" };
    let response = format!(
        "HTTP/1.1 407 Proxy Authentication Required\r\nproxy-authenticate: Basic realm=\"fnox\"\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: {connection}\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(response.as_bytes())
        .await
        .map_err(|error| proxy_error(format!("failed to write proxy error: {error}")))
}

pub(super) async fn write_error<S>(stream: &mut S, status: u16, message: &str) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    let reason = match status {
        400 => "Bad Request",
        403 => "Forbidden",
        413 => "Content Too Large",
        431 => "Request Header Fields Too Large",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let body = format!("{message}\n");
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    write_flushed(stream, response.as_bytes()).await
}
