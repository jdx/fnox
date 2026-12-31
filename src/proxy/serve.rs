//! `fnox proxy serve`: one proxy for several machines.
//!
//! A machine connects with SSH, using a key that can only run
//! `fnox proxy accept NAME`. That passes the connection on to the socket of
//! `fnox proxy serve`, after a [`Greeting`] that names the machine, so the name
//! comes from this machine's list of keys and not from the other one.
//!
//! What follows is HTTP/2, which carries any number of requests over the one
//! connection. Each is a `CONNECT host:443` whose tunnel holds one plain
//! HTTP/1.1 request, not TLS: SSH encrypts it, and `serve` makes the HTTPS
//! request. A machine only reaches the rules that name it, because its
//! [`ProxyPlan`] has no others.

use super::plan::check_machine_name;
use super::server::{proxy_http_request, write_error};
use super::*;
use fnox_core::audit::AuditClient;
use hyper::body::Incoming;
use hyper::http::{Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, watch};

/// Changes when `accept` and `serve` would misread each other
const GREETING_PROTOCOL: u32 = 1;

/// Names the version of the requests that follow, in every one of them
pub const PROTOCOL_HEADER: &str = "fnox-protocol";
pub const PROTOCOL: &str = "1";

/// What the machine says about the process a request is from, as a JSON object
/// of strings
pub const CLAIMED_HEADER: &str = "fnox-client";

/// Most entries in [`CLAIMED_HEADER`], and the longest name or value there
pub(super) const MAX_CLAIMED: usize = 8;
pub(super) const MAX_CLAIMED_LENGTH: usize = 512;

const MAX_GREETING_BYTES: u64 = 4096;
const GREETING_TIMEOUT: Duration = Duration::from_secs(10);

/// A connection that goes this long without an answer to a ping is dropped. The
/// ping can be stuck behind a large response on a slow network, so this must not
/// be short. It only clears up here: noticing a dead link soon is up to the
/// other machine.
const PING_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a connection is silent before a ping
const PING_INTERVAL: Duration = Duration::from_secs(10);

/// How much of each upload may be on its way, and of all in one connection. A
/// stalled one must not hold up the rest.
const STREAM_WINDOW: u32 = 1 << 20;
const CONNECTION_WINDOW: u32 = 64 << 20;

/// How long requests get to finish at shutdown
const DRAIN: Duration = Duration::from_secs(2);

/// What `fnox proxy accept` sends first, as one line of JSON
#[derive(Debug, Serialize, Deserialize)]
struct Greeting {
    protocol: u32,
    machine: String,
    /// Where the SSH connection came from
    #[serde(default)]
    address: String,
}

/// The part of `config` for each machine its rules name. Fails if `serve`
/// can't use the config.
pub fn configs_by_machine(config: &ProxyConfig) -> Result<IndexMap<String, ProxyConfig>> {
    validate_config(config)?;
    if config.egress == ProxyEgress::Permissive {
        return Err(proxy_error(
            "`fnox proxy serve` needs `egress = \"strict\"`: other machines must not reach any address through this one",
        ));
    }
    if !config.audit {
        return Err(proxy_error(
            "`fnox proxy serve` logs every request, so `audit` can't be false",
        ));
    }
    let mut machines = IndexMap::<String, ProxyConfig>::new();
    for rule in &config.rules {
        if rule.machines.is_empty() {
            return Err(proxy_error(format!(
                "the rule for '{}' on {} needs `machines`, the names of the machines it is for",
                rule.name(),
                rule.domain
            )));
        }
        // A generated one changes at every start, and the machines keep it
        if rule.placeholder.is_none() {
            return Err(proxy_error(format!(
                "the rule for '{}' on {} needs a `placeholder`, which the machines are set up with",
                rule.name(),
                rule.domain
            )));
        }
        // A set, in case a rule names a machine twice
        for machine in rule.machines.iter().collect::<BTreeSet<_>>() {
            let scoped = machines
                .entry(machine.clone())
                .or_insert_with(|| ProxyConfig {
                    rules: Vec::new(),
                    without_command: true,
                    ..config.clone()
                });
            scoped.rules.push(rule.clone());
        }
    }
    Ok(machines)
}

/// Takes connections from `fnox proxy accept` until dropped or shut down
pub struct ProxyServer {
    machines: IndexMap<String, Arc<ProxyPolicy>>,
    /// Users whose `fnox proxy accept` is believed about the machine
    users: Vec<u32>,
}

impl ProxyServer {
    pub fn new(plans: IndexMap<String, ProxyPlan>, users: Vec<u32>) -> Self {
        let machines = plans
            .into_iter()
            .map(|(machine, plan)| (machine, plan.policy))
            .collect();
        Self { machines, users }
    }

    /// Serves until `stop` resolves, then lets requests finish for a moment,
    /// revokes the leases and finishes the log.
    pub async fn run(self, listener: UnixListener, stop: impl Future<Output = ()>) {
        let server = Arc::new(self);
        let (stopping, stopped) = watch::channel(false);
        // Closes once every connection and request has dropped its sender
        let (running, mut finished) = mpsc::channel::<()>(1);
        let mut stop = std::pin::pin!(stop);
        loop {
            let stream = tokio::select! {
                () = &mut stop => break,
                accepted = listener.accept() => match accepted {
                    Ok((stream, _)) => stream,
                    Err(error) => {
                        tracing::warn!("proxy accept failed: {error}");
                        // Errors such as EMFILE persist; back off instead of spinning.
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                },
            };
            let connection = Connection {
                server: server.clone(),
                stopped: stopped.clone(),
                running: running.clone(),
            };
            tokio::spawn(connection.serve(stream));
        }
        drop(listener);
        stopping.send_replace(true);
        drop(running);
        let _ = tokio::time::timeout(DRAIN, finished.recv()).await;
        // All at once: a supervisor may not wait for each machine in turn
        let revoking = server
            .machines
            .values()
            .map(|policy| policy.revoke_leases());
        futures::future::join_all(revoking).await;
        // Every machine's policy has the same writer
        if let Some(policy) = server.machines.values().next() {
            policy.clone().close_log().await;
        }
    }
}

struct Connection {
    server: Arc<ProxyServer>,
    stopped: watch::Receiver<bool>,
    running: mpsc::Sender<()>,
}

impl Connection {
    async fn serve(mut self, stream: UnixStream) {
        match stream.peer_cred() {
            Ok(peer) if self.server.users.contains(&peer.uid()) => {}
            Ok(peer) => {
                tracing::warn!("refused a connection from user {}", peer.uid());
                return;
            }
            Err(error) => {
                tracing::warn!("refused a connection from an unknown user: {error}");
                return;
            }
        }
        let mut stream = BufReader::new(stream);
        let greeting = tokio::time::timeout(GREETING_TIMEOUT, self.greet(&mut stream)).await;
        let (policy, client) = match greeting {
            Ok(Ok(greeted)) => greeted,
            Ok(Err(error)) => {
                tracing::warn!("refused a connection: {error}");
                let reason = match error {
                    FnoxError::Config(reason) => reason,
                    error => error.to_string(),
                };
                let _ = stream.write_all(format!("{reason}\n").as_bytes()).await;
                return;
            }
            Err(_) => return,
        };
        if stream.write_all(b"ok\n").await.is_err() {
            return;
        }
        let from = format!("{} ({})", client.machine, or_unknown(&client.address));
        tracing::info!(target: "fnox::proxy", "{from} connected");
        let client = Arc::new(client);
        let running = self.running.clone();
        let service = hyper::service::service_fn(move |request| {
            let answer = tunnel(request, policy.clone(), client.clone(), running.clone());
            std::future::ready(Ok::<_, Infallible>(answer))
        });
        let connection = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .timer(TokioTimer::new())
            .keep_alive_interval(PING_INTERVAL)
            .keep_alive_timeout(PING_TIMEOUT)
            .initial_stream_window_size(STREAM_WINDOW)
            .initial_connection_window_size(CONNECTION_WINDOW)
            .serve_connection(TokioIo::new(stream), service);
        let mut connection = std::pin::pin!(connection);
        let stopping = async {
            // The guard this returns must not be held across an await
            let _ = self.stopped.wait_for(|stopped| *stopped).await;
        };
        let ended = tokio::select! {
            ended = &mut connection => Some(ended),
            () = stopping => None,
        };
        let ended = match ended {
            Some(ended) => ended,
            None => {
                connection.as_mut().graceful_shutdown();
                connection.await
            }
        };
        match ended {
            Ok(()) => tracing::info!(target: "fnox::proxy", "{from} disconnected"),
            Err(error) => {
                tracing::info!(target: "fnox::proxy", "lost the connection from {from}: {error}")
            }
        }
    }

    /// Reads the greeting and finds what the machine may do.
    async fn greet(
        &self,
        stream: &mut BufReader<UnixStream>,
    ) -> Result<(Arc<ProxyPolicy>, AuditClient)> {
        let mut line = String::new();
        stream
            .take(MAX_GREETING_BYTES)
            .read_line(&mut line)
            .await
            .map_err(|error| proxy_error(format!("failed to read the machine's name: {error}")))?;
        let greeting: Greeting = serde_json::from_str(&line)
            .map_err(|_| proxy_error("expected `fnox proxy accept` to connect"))?;
        if greeting.protocol != GREETING_PROTOCOL {
            return Err(proxy_error(
                "`fnox proxy accept` and `fnox proxy serve` are different versions; restart `fnox proxy serve`",
            ));
        }
        check_machine_name(&greeting.machine)?;
        let policy =
            self.server.machines.get(&greeting.machine).ok_or_else(|| {
                proxy_error(format!("no rule is for machine '{}'", greeting.machine))
            })?;
        let client = AuditClient {
            machine: greeting.machine,
            address: greeting.address,
            claimed: BTreeMap::new(),
        };
        Ok((policy.clone(), client))
    }
}

fn or_unknown(address: &str) -> &str {
    if address.is_empty() {
        "unknown address"
    } else {
        address
    }
}

/// Opens a tunnel for one request, or says why it can't.
fn tunnel(
    mut request: Request<Incoming>,
    policy: Arc<ProxyPolicy>,
    client: Arc<AuditClient>,
    running: mpsc::Sender<()>,
) -> Response<String> {
    let refuse = |status: StatusCode, reason: &str| {
        let mut response = Response::new(format!("{reason}\n"));
        *response.status_mut() = status;
        response
    };
    if request
        .headers()
        .get(PROTOCOL_HEADER)
        .is_none_or(|version| version != PROTOCOL)
    {
        return refuse(
            StatusCode::HTTP_VERSION_NOT_SUPPORTED,
            "the two machines run fnox versions that don't work together; use the same version on both",
        );
    }
    // How a relay checks that this is `serve`, and the version above
    if request.method() == hyper::Method::GET && request.uri().path() == "/" {
        return Response::new(String::new());
    }
    let host = request
        .uri()
        .authority()
        .filter(|_| request.method() == hyper::Method::CONNECT)
        .filter(|authority| authority.port_u16() == Some(443))
        .map(|authority| authority.host().to_ascii_lowercase());
    let Some(host) = host else {
        return refuse(StatusCode::BAD_REQUEST, "expected CONNECT to port 443");
    };
    let claimed = match request.headers().get(CLAIMED_HEADER).map(parse_claimed) {
        None => BTreeMap::new(),
        Some(Some(claimed)) => claimed,
        Some(None) => {
            return refuse(
                StatusCode::BAD_REQUEST,
                "the client's description is invalid",
            );
        }
    };
    let client = AuditClient {
        claimed,
        ..(*client).clone()
    };
    let upgrade = hyper::upgrade::on(&mut request);
    tokio::spawn(async move {
        let _running = running;
        let mut stream = match upgrade.await {
            Ok(stream) => TokioIo::new(stream),
            Err(error) => return tracing::debug!("proxy tunnel failed: {error}"),
        };
        let result = answer(&mut stream, &host, &policy, &client).await;
        if let Err(error) = result.and(
            stream
                .shutdown()
                .await
                .map_err(|error| proxy_error(error.to_string())),
        ) {
            tracing::debug!("proxied request failed: {error}");
        }
    });
    Response::new(String::new())
}

fn parse_claimed(header: &hyper::header::HeaderValue) -> Option<BTreeMap<String, String>> {
    let claimed: BTreeMap<String, String> = serde_json::from_slice(header.as_bytes()).ok()?;
    let short = |text: &String| text.len() <= MAX_CLAIMED_LENGTH;
    (claimed.len() <= MAX_CLAIMED && claimed.iter().all(|(k, v)| short(k) && short(v)))
        .then_some(claimed)
}

async fn answer<S>(
    stream: &mut S,
    host: &str,
    policy: &ProxyPolicy,
    client: &AuditClient,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Every lookup is checked again when connecting, but an IP address needs
    // none. A host nobody may reach is refused once its request is known.
    if (policy.has_domain(host) || policy.allows_tunnel(host))
        && let Err(error) = policy.destinations.resolve(host, 443).await
    {
        if matches!(error, DestinationError::Refused) {
            let reason = error.to_string();
            policy.audit_refused("CONNECT", host, None, &reason, Some(client));
            return write_error(stream, 403, &reason).await;
        }
        tracing::debug!("{host}: {error}");
        return write_error(stream, 502, "failed to resolve destination").await;
    }
    proxy_http_request(stream, host, policy, Some(client)).await
}

/// Connects to `fnox proxy serve` at `socket` as `machine`, for a client whose
/// connection came from `address`. Fails with its reason if it refuses.
pub async fn greet_server(
    socket: &std::path::Path,
    machine: &str,
    address: String,
) -> Result<BufReader<UnixStream>> {
    check_machine_name(machine)?;
    let connected = UnixStream::connect(socket).await;
    let mut stream = BufReader::new(connected.map_err(|error| {
        proxy_error(format!(
            "`fnox proxy serve` is not answering at {}: {error}",
            socket.display()
        ))
    })?);
    // It hangs up on a user it doesn't know, which can also show as an error
    let hung_up =
        || proxy_error("`fnox proxy serve` hung up; does it have `--allow-user` for this user?");
    let greeting = Greeting {
        protocol: GREETING_PROTOCOL,
        machine: machine.to_string(),
        address,
    };
    let mut line = serde_json::to_vec(&greeting)?;
    line.push(b'\n');
    stream.write_all(&line).await.map_err(|_| hung_up())?;
    let mut reply = String::new();
    (&mut stream)
        .take(MAX_GREETING_BYTES)
        .read_line(&mut reply)
        .await
        .map_err(|_| hung_up())?;
    match reply.trim_end() {
        "ok" => Ok(stream),
        "" => Err(hung_up()),
        reason => Err(FnoxError::Config(reason.to_string())),
    }
}
