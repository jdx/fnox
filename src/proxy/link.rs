//! The relay's connection to `fnox proxy serve`: HTTP/2 over `ssh`, made again
//! whenever it is lost.

use super::serve::{CLAIMED_HEADER, PROTOCOL, PROTOCOL_HEADER};
use super::*;
use http_body_util::BodyExt;
use hyper::client::conn::http2::SendRequest;
use hyper::http::{Request, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::ReadBuf;
use tokio::sync::{oneshot, watch};
use tokio::time::Instant;

/// How long `ssh` gets to log in and `serve` to answer
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

/// Wait before trying again, which doubles up to the longest
const FIRST_RETRY: Duration = Duration::from_secs(1);
const LONGEST_RETRY: Duration = Duration::from_secs(30);

/// How long a request waits for a link that was lost a moment ago. Once it has
/// been down for longer, requests fail at once.
const GRACE: Duration = Duration::from_secs(5);

/// How often to ask `serve` for a sign of life
const PING_INTERVAL: Duration = Duration::from_secs(2);

/// How long the link may be silent. More is allowed after sending a lot, since
/// neither the data nor the ping behind it may have got through a slow network.
const SILENCE: Duration = Duration::from_secs(5);
const LONGEST_SILENCE: Duration = Duration::from_secs(60);
const SLOWEST_NETWORK: u64 = 64 * 1024;

const STREAM_WINDOW: u32 = 1 << 20;
const CONNECTION_WINDOW: u32 = 64 << 20;

/// A connection to `fnox proxy accept`
pub trait Transport: AsyncRead + AsyncWrite + Send + Unpin + 'static {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin + 'static> Transport for T {}

/// Makes a new connection. Dropping what it returns must end the connection.
pub type Connect =
    Box<dyn Fn() -> Pin<Box<dyn Future<Output = Result<Box<dyn Transport>>> + Send>> + Send + Sync>;

pub(super) type Tunnel = TokioIo<hyper::upgrade::Upgraded>;

#[derive(Clone)]
enum State {
    Up(SendRequest<String>),
    Down { since: Instant },
}

/// Why a request could not be passed on. It was not sent in either case.
#[derive(Debug)]
pub(super) enum Unavailable {
    Down { since: Instant },
    Refused(String),
}

/// Opens tunnels over the link, waiting for it if it was lost just now
#[derive(Clone)]
pub(super) struct Link(watch::Receiver<State>);

/// Keeps a link up until the returned future is dropped
pub(super) fn keep(connect: Connect) -> (Link, impl Future<Output = ()>) {
    let since = Instant::now();
    let (state, link) = watch::channel(State::Down { since });
    let keep = async move {
        let mut retry = FIRST_RETRY;
        loop {
            let started = Instant::now();
            match establish(&connect).await {
                Ok((sender, connection)) => {
                    tracing::info!(target: "fnox::proxy", "connected to `fnox proxy serve`");
                    state.send_replace(State::Up(sender));
                    let reason = connection.await;
                    let since = Instant::now();
                    state.send_replace(State::Down { since });
                    tracing::warn!(target: "fnox::proxy", "lost the link: {reason}");
                    retry = FIRST_RETRY;
                    // One that had been up for a while is worth another try now
                    if started.elapsed() > LONGEST_RETRY {
                        continue;
                    }
                }
                Err(error) => {
                    let seconds = retry.as_secs();
                    let error = match &error {
                        FnoxError::Config(reason) => {
                            reason.trim_start_matches("proxy: ").to_string()
                        }
                        error => error.to_string(),
                    };
                    tracing::warn!(target: "fnox::proxy", "no link: {error}; trying again in {seconds}s");
                }
            }
            tokio::time::sleep(retry).await;
            retry = (retry * 2).min(LONGEST_RETRY);
        }
    };
    (Link(link), keep)
}

type Connection = Pin<Box<dyn Future<Output = String> + Send>>;

/// Connects, and checks that `serve` answers and speaks the same protocol. The
/// connection it returns resolves with the reason once the link is lost.
async fn establish(connect: &Connect) -> Result<(SendRequest<String>, Connection)> {
    let connected = async {
        let activity = Arc::new(Activity::default());
        let (keep_open, closed) = oneshot::channel();
        let stream = Watched {
            inner: connect().await?,
            activity: activity.clone(),
            closed,
        };
        let (mut sender, connection) =
            hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                .timer(TokioTimer::new())
                .keep_alive_interval(PING_INTERVAL)
                // `Activity` decides, because this doesn't count other data
                .keep_alive_timeout(LONGEST_SILENCE * 2)
                .keep_alive_while_idle(true)
                .initial_stream_window_size(STREAM_WINDOW)
                .initial_connection_window_size(CONNECTION_WINDOW)
                .handshake(TokioIo::new(stream))
                .await
                .map_err(|error| proxy_error(format!("failed to connect: {error}")))?;
        let mut connection: Connection = Box::pin(async move {
            let _keep_open: oneshot::Sender<()> = keep_open;
            tokio::select! {
                ended = connection => match ended {
                    Ok(()) => "the other machine closed it".to_string(),
                    Err(error) => error.to_string(),
                },
                silent = activity.silence() => {
                    format!("the other machine did not answer for {}s", silent.as_secs())
                }
            }
        });
        let hello = Request::get("http://fnox/")
            .header(PROTOCOL_HEADER, PROTOCOL)
            .body(String::new())
            .expect("the request is valid");
        let answer = async {
            let response = sender.send_request(hello).await.map_err(|_| None)?;
            if response.status() == StatusCode::OK {
                return Ok(());
            }
            Err(Some(reason(response).await))
        };
        tokio::select! {
            answer = answer => match answer {
                Ok(()) => Ok((sender, connection)),
                Err(Some(reason)) => Err(proxy_error(reason)),
                Err(None) => Err(not_serve()),
            },
            _ = &mut connection => Err(not_serve()),
        }
    };
    tokio::time::timeout(CONNECT_TIMEOUT, connected)
        .await
        .map_err(|_| proxy_error("timed out while connecting"))?
}

fn not_serve() -> FnoxError {
    proxy_error("the connection ended before `fnox proxy serve` answered")
}

async fn reason(response: hyper::http::Response<hyper::body::Incoming>) -> String {
    let status = response.status();
    let body = match response.into_body().collect().await {
        Ok(body) => String::from_utf8_lossy(&body.to_bytes()).trim().to_string(),
        Err(_) => String::new(),
    };
    if body.is_empty() {
        format!("`fnox proxy serve` answered {status}")
    } else {
        body
    }
}

impl Link {
    /// Opens a tunnel for one request to `domain`. `claimed` describes the
    /// process it is from.
    pub(super) async fn open(
        &self,
        domain: &str,
        claimed: Option<&hyper::header::HeaderValue>,
    ) -> std::result::Result<Tunnel, Unavailable> {
        let mut state = self.0.clone();
        // Kept if the link comes back and fails again, so that the wait ends
        let mut down_since = None;
        loop {
            let current = state.borrow_and_update().clone();
            let failed = match current {
                State::Down { since } => since,
                State::Up(mut sender) => {
                    let mut request =
                        Request::connect(format!("{domain}:443")).header(PROTOCOL_HEADER, PROTOCOL);
                    if let Some(claimed) = claimed {
                        request = request.header(CLAIMED_HEADER, claimed);
                    }
                    let request = request
                        .body(String::new())
                        .map_err(|error| Unavailable::Refused(error.to_string()))?;
                    if let Ok(mut response) = sender.send_request(request).await {
                        if response.status() != StatusCode::OK {
                            return Err(Unavailable::Refused(reason(response).await));
                        }
                        if let Ok(tunnel) = hyper::upgrade::on(&mut response).await {
                            return Ok(TokioIo::new(tunnel));
                        }
                    }
                    // The link is failing, and nothing of the request was sent
                    Instant::now()
                }
            };
            let since = *down_since.get_or_insert(failed);
            let changed = tokio::time::timeout_at(since + GRACE, state.changed()).await;
            if !matches!(changed, Ok(Ok(()))) {
                return Err(Unavailable::Down { since });
            }
        }
    }
}

/// When the link last showed a sign of life. Any data counts, not only the
/// answer to a ping, which can be stuck behind a large response.
#[derive(Default)]
struct Activity(Mutex<Option<LastRead>>);

struct LastRead {
    at: Instant,
    /// Bytes written since
    sent: u64,
}

impl Activity {
    fn read(&self) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(LastRead {
            at: Instant::now(),
            sent: 0,
        });
    }

    fn wrote(&self, bytes: usize) {
        if let Some(last) = &mut *self.0.lock().unwrap_or_else(|e| e.into_inner()) {
            last.sent += bytes as u64;
        }
    }

    /// How much longer the link may stay silent, or for how long it was if that
    /// is too long. Before the first answer, [`CONNECT_TIMEOUT`] applies.
    fn check(&self) -> std::result::Result<(), Duration> {
        let last = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let Some(last) = &*last else {
            return Ok(());
        };
        let to_send = Duration::from_secs(last.sent / SLOWEST_NETWORK);
        let silent = last.at.elapsed();
        if silent > (SILENCE + to_send).min(LONGEST_SILENCE) {
            return Err(silent);
        }
        Ok(())
    }

    /// Resolves once the link has been silent for too long
    async fn silence(&self) -> Duration {
        loop {
            tokio::time::sleep(Duration::from_millis(250)).await;
            if let Err(silent) = self.check() {
                return silent;
            }
        }
    }
}

/// Records the activity of a connection, and fails once the sender of `closed`
/// is dropped. Dropping hyper's connection is not enough: it lives on for as
/// long as requests on it do, and those would wait for ever.
struct Watched {
    inner: Box<dyn Transport>,
    activity: Arc<Activity>,
    closed: oneshot::Receiver<()>,
}

impl Watched {
    fn check_open(&mut self, cx: &mut Context<'_>) -> std::io::Result<()> {
        if self.closed.is_terminated() || Pin::new(&mut self.closed).poll(cx).is_ready() {
            return Err(std::io::ErrorKind::ConnectionAborted.into());
        }
        Ok(())
    }
}

impl AsyncRead for Watched {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.check_open(cx)?;
        let before = buf.filled().len();
        let polled = Pin::new(&mut self.inner).poll_read(cx, buf);
        if buf.filled().len() > before {
            self.activity.read();
        }
        polled
    }
}

impl AsyncWrite for Watched {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.check_open(cx)?;
        let polled = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(written)) = &polled {
            self.activity.wrote(*written);
        }
        polled
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.check_open(cx)?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.check_open(cx)?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_request_waits_no_longer_when_the_link_fails_again() {
        let since = Instant::now();
        let (state, link) = watch::channel(State::Down { since });
        let request = tokio::spawn(async move { Link(link).open("localhost", None).await });
        tokio::time::sleep(Duration::from_secs(2)).await;
        // A link that never answers, and is lost 2 s later
        let (near, far) = tokio::io::duplex(64 * 1024);
        let (sender, connection) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(near))
                .await
                .unwrap();
        tokio::spawn(connection);
        state.send_replace(State::Up(sender));
        tokio::time::sleep(Duration::from_secs(2)).await;
        drop(far);
        let Err(Unavailable::Down { since: reported }) = request.await.unwrap() else {
            panic!("the link was down");
        };
        assert_eq!(reported, since);
        let waited = since.elapsed();
        assert!(
            waited >= GRACE && waited < GRACE + Duration::from_millis(100),
            "{waited:?}"
        );
    }
}
