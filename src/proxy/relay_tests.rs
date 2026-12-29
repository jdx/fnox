//! Requests through a relay to `fnox proxy serve`, over a link that a test can
//! cut, freeze or slow down.

use super::link::{Connect, Transport};
use super::redirects::{Redirects, Watch};
use super::serve::greet_server;
use super::serve_tests::Setup;
use super::*;
use rustls::pki_types::ServerName;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;

async fn soon<F: std::future::IntoFuture>(future: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(30), future)
        .await
        .expect("timed out")
}

/// What the network between the two machines does
struct Network {
    /// Changes to cut the connections there are
    cut: watch::Sender<u32>,
    /// Bytes per second
    speed: AtomicU32,
    connections: AtomicUsize,
    /// How many of the first connections carry nothing any more
    frozen: AtomicUsize,
}

const FAST: u32 = u32::MAX;

impl Network {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            cut: watch::channel(0).0,
            speed: AtomicU32::new(FAST),
            connections: AtomicUsize::new(0),
            frozen: AtomicUsize::new(0),
        })
    }

    fn cut(&self) {
        self.cut.send_modify(|cut| *cut += 1);
    }

    fn set_speed(&self, speed: u32) {
        self.speed.store(speed, Ordering::Relaxed);
    }

    /// Freezes the connections there are
    fn freeze(&self) {
        let count = self.connections.load(Ordering::Relaxed);
        self.frozen.store(count, Ordering::Relaxed);
    }

    async fn carry(
        &self,
        number: usize,
        mut from: impl AsyncRead + Unpin,
        to: impl AsyncWrite + Unpin,
    ) {
        // As much as systems and networks hold on its way
        let (mut held, on_its_way) = tokio::io::duplex(4 << 20);
        tokio::select! {
            _ = tokio::io::copy(&mut from, &mut held) => {}
            () = self.deliver(number, on_its_way, to) => {}
        }
    }

    async fn deliver(
        &self,
        number: usize,
        mut from: impl AsyncRead + Unpin,
        mut to: impl AsyncWrite + Unpin,
    ) {
        let mut buffer = vec![0; 16 * 1024];
        while let Ok(read @ 1..) = from.read(&mut buffer).await {
            while number < self.frozen.load(Ordering::Relaxed) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let speed = self.speed.load(Ordering::Relaxed);
            if speed != FAST {
                let wait = read as f64 / f64::from(speed);
                tokio::time::sleep(Duration::from_secs_f64(wait)).await;
            }
            if to.write_all(&buffer[..read]).await.is_err() {
                return;
            }
        }
    }

    fn connect(self: &Arc<Self>, server: PathBuf) -> Connect {
        let network = self.clone();
        Box::new(move || {
            let (network, server) = (network.clone(), server.clone());
            Box::pin(async move {
                let mut cut = network.cut.subscribe();
                let stream = greet_server(&server, "one", "192.0.2.7".into()).await?;
                let number = network.connections.fetch_add(1, Ordering::Relaxed);
                let (near, far) = tokio::io::duplex(64 * 1024);
                let (from_near, to_near) = tokio::io::split(far);
                let (from_server, to_server) = tokio::io::split(stream);
                tokio::spawn(async move {
                    tokio::select! {
                        () = network.carry(number, from_near, to_server) => {}
                        () = network.carry(number, from_server, to_near) => {}
                        _ = cut.changed() => {}
                    }
                });
                Ok(Box::new(near) as Box<dyn Transport>)
            })
        })
    }
}

struct Relay {
    socket: PathBuf,
    ca_pem: String,
    task: tokio::task::JoinHandle<()>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
}

impl Relay {
    fn start(setup: &Setup, network: &Arc<Network>) -> Self {
        Self::start_with(setup, network, None)
    }

    fn start_with(setup: &Setup, network: &Arc<Network>, redirects: Option<Redirects>) -> Self {
        let mut relay = ProxyRelay::new(&["localhost".into()], vec!["PATH".into()]).unwrap();
        relay.redirects = redirects;
        let ca_pem = relay.ca_pem.clone();
        let socket = setup.dir.path().join("r");
        let listener = UnixListener::bind(&socket).unwrap();
        let connect = network.connect(setup.dir.path().join("s"));
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(relay.run(listener, connect, async {
            let _ = stopped.await;
        }));
        Self {
            socket,
            ca_pem,
            task,
            stop: Some(stop),
        }
    }

    async fn begin(&self, request: &str) -> UnixStream {
        let mut stream = UnixStream::connect(&self.socket).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        stream
    }

    async fn send(&self, request: &str) -> String {
        read_all(self.begin(request).await).await
    }

    /// Connects as `git` does, and returns the SOCKS5 status if that is refused
    async fn socks(&self, host: &str) -> std::result::Result<UnixStream, u8> {
        let mut stream = UnixStream::connect(&self.socket).await.unwrap();
        stream.write_all(&[5, 1, 0]).await.unwrap();
        let mut reply = [0; 2];
        soon(stream.read_exact(&mut reply)).await.unwrap();
        assert_eq!(reply, [5, 0]);
        let mut request = vec![5, 1, 0, 3, host.len() as u8];
        request.extend(host.as_bytes());
        request.extend(443u16.to_be_bytes());
        stream.write_all(&request).await.unwrap();
        let mut reply = [0; 10];
        soon(stream.read_exact(&mut reply)).await.unwrap();
        if reply[1] == 0 {
            Ok(stream)
        } else {
            Err(reply[1])
        }
    }
}

/// A request whose body never ends
const PARTIAL: &str = "POST /one HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer placeholder-one\r\nContent-Length: 10\r\n\r\nstart";

async fn read_all(mut stream: impl AsyncRead + Unpin) -> String {
    let mut response = String::new();
    soon(stream.read_to_string(&mut response)).await.unwrap();
    response
}

fn trusting(ca_pem: &str) -> tokio_rustls::TlsConnector {
    use rustls::pki_types::pem::PemObject;
    let mut roots = rustls::RootCertStore::empty();
    let certificate = rustls::pki_types::CertificateDer::from_pem_slice(ca_pem.as_bytes());
    roots.add(certificate.unwrap()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(config))
}

const GET: &str =
    "GET /one HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer placeholder-one\r\n\r\n";

#[tokio::test]
async fn relays_plain_requests_and_tls_through_socks() {
    let setup = Setup::start().await;
    let network = Network::new();
    let relay = Relay::start(&setup, &network);
    let reply = relay.send(GET).await;
    assert!(reply.contains("one=true"), "{reply}");

    let stream = relay.socks("LocalHost").await.unwrap();
    let name = ServerName::try_from("localhost").unwrap();
    let mut tls = soon(trusting(&relay.ca_pem).connect(name, stream))
        .await
        .unwrap();
    let body = "x".repeat(300_000);
    let post = GET.replacen("GET", "POST", 1).replacen(
        "\r\n\r\n",
        &format!("\r\nContent-Length: {}\r\n\r\n{body}", body.len()),
        1,
    );
    tls.write_all(post.as_bytes()).await.unwrap();
    tls.flush().await.unwrap();
    let reply = read_all(tls).await;
    assert!(reply.contains("one=true two=false body=300000"), "{reply}");

    assert_eq!(network.connections.load(Ordering::Relaxed), 1);
    let log = setup.log().await;
    assert_eq!(log.len(), 2);
    #[cfg(target_os = "linux")]
    for entry in log {
        let claimed = entry.client.unwrap().claimed;
        assert!(claimed.contains_key("PATH"), "{claimed:?}");
        assert!(claimed.contains_key("program"), "{claimed:?}");
        let directory = std::env::current_dir().unwrap();
        assert_eq!(claimed["directory"], directory.to_string_lossy());
    }
}

#[tokio::test]
async fn refuses_other_domains_and_unclear_requests() {
    let setup = Setup::start().await;
    let relay = Relay::start(&setup, &Network::new());
    assert_eq!(relay.socks("other.example").await.unwrap_err(), 2);
    for (from, to, status, reason) in [
        (
            "Host: localhost",
            "Host: other.example",
            403,
            "not for 'other.example'",
        ),
        ("Host: localhost\r\n", "", 403, "not for ''"),
        (
            "Host: localhost",
            "Host: localhost\r\nHost: localhost",
            403,
            "not for ''",
        ),
        ("GET /one", "CONNECT localhost:443", 403, "not CONNECT"),
        ("GET /one HTTP/1.1", "hello", 400, "invalid request"),
    ] {
        let reply = relay.send(&GET.replacen(from, to, 1)).await;
        assert!(reply.starts_with(&format!("HTTP/1.1 {status}")), "{reply}");
        assert!(reply.contains(reason), "{reply}");
    }
    // Cut off after a complete line, by the program or by the limit
    let mut stream = relay
        .begin("GET /one HTTP/1.1\r\nHost: localhost\r\n")
        .await;
    stream.shutdown().await.unwrap();
    let reply = read_all(stream).await;
    assert!(reply.starts_with("HTTP/1.1 400"), "{reply}");
    let line = "Host: localhost\n";
    let mut long = "GET /one HTTP/1.1\n".to_string();
    long += &format!(
        "A: {}\n",
        "x".repeat((MAX_HEADER_BYTES - long.len()) % line.len() + 12)
    );
    long += &line.repeat((MAX_HEADER_BYTES - long.len()) / line.len());
    assert_eq!(long.len(), MAX_HEADER_BYTES);
    let reply = relay.send(&long).await;
    assert!(reply.starts_with("HTTP/1.1 431"), "{reply}");
    assert!(setup.log().await.is_empty());
}

/// An HTTPS server at `files.example` and `other.example`, which answers with
/// the head of the request. Returns a relay's client for it.
async fn file_server() -> Redirects {
    let authority = CertificateAuthority::new().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let root = reqwest::Certificate::from_pem(authority.certificate.pem().as_bytes()).unwrap();
    let config = authority.server_config("files.example").unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let Ok(stream) = acceptor.accept(stream).await else {
                continue;
            };
            let mut stream = BufReader::new(stream);
            let mut head = String::new();
            while !head.ends_with("\r\n\r\n") {
                tokio::io::AsyncBufReadExt::read_line(&mut stream, &mut head)
                    .await
                    .unwrap();
            }
            if head.starts_with("GET /stuck") {
                // From here on time passes at once
                tokio::time::pause();
                std::future::pending::<()>().await;
            }
            let is_head = head.starts_with("HEAD");
            let size = if is_head { 12345 } else { head.len() };
            let answer = format!(
                "HTTP/1.1 200 OK\r\nContent-Encoding: x-test\r\nConnection: close, X-Hop\r\nX-Hop: 1\r\nX-Kept: 1\r\nContent-Length: {size}\r\n\r\n"
            );
            stream.write_all(answer.as_bytes()).await.unwrap();
            if !is_head {
                stream.write_all(head.as_bytes()).await.unwrap();
            }
            stream.flush().await.unwrap();
        }
    });
    let client = Redirects::client()
        .resolve("files.example", address)
        .add_root_certificate(root);
    Redirects::new(client.build().unwrap())
}

fn redirecting_to(location: &str) -> String {
    GET.replacen(
        "\r\n\r\n",
        &format!("\r\nX-Answer-Location: {location}\r\n\r\n"),
        1,
    )
}

/// As `gh` would send it, if it sent its credentials along
const DOWNLOAD: &str = "GET /log?sig=a%2Fb HTTP/1.1\r\nHost: files.example\r\nAuthorization: Bearer placeholder-one\r\nCookie: placeholder-one\r\nX-Key: placeholder-one\r\nProxy-Authorization: placeholder-one\r\nRange: bytes=0-\r\nUser-Agent: test\r\n\r\n";

#[tokio::test]
async fn fetches_what_an_answer_redirected_to_without_credentials() {
    let setup = Setup::start().await;
    let relay = Relay::start_with(&setup, &Network::new(), Some(file_server().await));
    let refused = |reply: &str| {
        assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
        assert!(reply.contains("not for 'files.example'"), "{reply}");
        assert!(reply.contains("no recent answer redirected"), "{reply}");
    };
    // Nothing redirected to it yet
    refused(&relay.send(DOWNLOAD).await);
    let to = "https://files.example/log?sig=a%2fb";
    let reply = relay.send(&redirecting_to(to)).await;
    assert!(reply.starts_with("HTTP/1.1 302"), "{reply}");
    assert!(reply.contains(&format!("location: {to}")), "{reply}");
    // The test's server lowercases what it is sent
    let download = DOWNLOAD.replacen("%2F", "%2f", 1);
    for _ in 0..2 {
        let reply = relay.send(&download).await;
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
        assert!(reply.contains("content-encoding: x-test"), "{reply}");
        assert!(reply.contains("x-kept: 1"), "{reply}");
        assert!(!reply.contains("x-hop"), "{reply}");
        assert!(reply.contains("GET /log?sig=a%2fb HTTP/1.1"), "{reply}");
        assert!(reply.contains("host: files.example"), "{reply}");
        assert!(reply.contains("range: bytes=0-"), "{reply}");
        assert!(reply.contains("user-agent: test"), "{reply}");
        assert!(!reply.contains("placeholder"), "{reply}");
    }
    let reply = relay.send(&download.replacen("GET", "HEAD", 1)).await;
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let (head, body) = reply.split_once("\r\n\r\n").unwrap();
    assert!(head.contains("content-length: 12345\r\n"), "{reply}");
    assert_eq!(body, "");
    // A header that is only for the relay
    let only_here = "Connection: close, range\r\nRange:";
    let reply = relay.send(&download.replacen("Range:", only_here, 1)).await;
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    assert!(!reply.contains("range: "), "{reply}");
    assert!(reply.contains("user-agent: test"), "{reply}");

    // Nothing else there, nor the same on another host
    for (from, to) in [
        ("/log", "/other"),
        ("a%2fb", "changed"),
        ("?sig=a%2fb", ""),
        ("Host: files.example", "Host: files.example:8443"),
        ("Host: files.example", "Host: files.example:80"),
        // The same address, but it would be logged as the host
        (
            "/log?sig=a%2fb HTTP/1.1\r\nHost: files.example",
            " HTTP/1.1\r\nHost: files.example/log?sig=a%2fb",
        ),
        (
            "/log?sig=a%2fb HTTP/1.1\r\nHost: files.example",
            "/log?sig=a%2fb HTTP/1.1\r\nHost: @files.example",
        ),
    ] {
        let reply = relay.send(&download.replacen(from, to, 1)).await;
        assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
    }
    let other = download.replacen("files.example", "other.example", 1);
    let reply = relay.send(&other).await;
    assert!(reply.contains("not for 'other.example'"), "{reply}");
    let reply = relay.send(&download.replacen("GET", "PUT", 1)).await;
    assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
    assert!(reply.contains("only GET and HEAD"), "{reply}");
    // Not over TLS, for which it has no certificate
    assert_eq!(relay.socks("files.example").await.unwrap_err(), 2);
    // Only the request with the redirect went to `serve`
    assert_eq!(setup.log().await.len(), 1);
}

#[tokio::test]
async fn a_download_that_never_answers_fails() {
    let redirects = file_server().await;
    redirects.note(b"HTTP/1.1 302 Found\r\nLocation: https://files.example/stuck");
    let setup = Setup::start().await;
    let relay = Relay::start_with(&setup, &Network::new(), Some(redirects));
    let request = "GET /stuck HTTP/1.1\r\nHost: files.example\r\n\r\n";
    let mut stream = relay.begin(request).await;
    // Without a limit of its own, which would pass at once too
    let mut reply = String::new();
    stream.read_to_string(&mut reply).await.unwrap();
    assert!(reply.starts_with("HTTP/1.1 502"), "{reply}");
    assert!(reply.contains("no answer came in time"), "{reply}");
}

#[tokio::test]
async fn does_not_follow_redirects_unless_allowed() {
    let setup = Setup::start().await;
    let relay = Relay::start(&setup, &Network::new());
    let to = "https://files.example/log?sig=a%2fb";
    let reply = relay.send(&redirecting_to(to)).await;
    assert!(reply.starts_with("HTTP/1.1 302"), "{reply}");
    let reply = relay.send(&DOWNLOAD.replacen("%2F", "%2f", 1)).await;
    assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
    assert!(reply.ends_with("not for 'files.example'\n"), "{reply}");
}

#[tokio::test]
async fn a_redirect_does_not_reach_a_private_address() {
    let setup = Setup::start().await;
    let relay = Relay {
        socket: setup.dir.path().join("r"),
        ca_pem: String::new(),
        task: {
            let mut relay = ProxyRelay::new(&["api.example".into()], vec![]).unwrap();
            relay.allow_redirects().unwrap();
            let head = b"HTTP/1.1 302 Found\r\nLocation: https://localhost/log\r\n\r\n";
            Watch::new(relay.redirects.as_ref().unwrap()).see(head);
            let listener = UnixListener::bind(setup.dir.path().join("r")).unwrap();
            let connect = Network::new().connect(setup.dir.path().join("s"));
            tokio::spawn(relay.run(listener, connect, std::future::pending()))
        },
        stop: None,
    };
    let reply = relay
        .send("GET /log HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await;
    assert!(reply.starts_with("HTTP/1.1 502"), "{reply}");
    assert!(reply.contains("a non-public address"), "{reply}");
    relay.task.abort();
}

#[test]
fn remembers_only_redirects_it_can_follow_safely() {
    let redirects = || Redirects::new(Redirects::client().build().unwrap());
    let found = |status: &str, location: &str| {
        let redirects = redirects();
        let answer = format!("HTTP/1.1 {status}\r\nX: y\r\nLOCATION: {location}\r\n\r\nbody");
        // However it is split up
        let mut watch = Watch::new(&redirects);
        for byte in answer.as_bytes() {
            watch.see(&[*byte]);
        }
        let host = location.split('/').nth(2).unwrap_or_default();
        let host = host.rsplit('@').next().unwrap();
        redirects.find(host, "/a?b=c").is_some()
    };
    for status in ["301 M", "302 F", "303 S", "307 T", "308 P"] {
        assert!(found(status, "https://files.example/a?b=c"), "{status}");
    }
    assert!(found("302", "https://files.example:443/a?b=c#d"));
    assert!(!found("200 OK", "https://files.example/a?b=c"));
    assert!(!found("201 Created", "https://files.example/a?b=c"));
    for location in [
        "http://files.example/a?b=c",
        "https://files.example:8443/a?b=c",
        "https://user@files.example/a?b=c",
        "https://user:password@files.example/a?b=c",
        "https://127.0.0.1/a?b=c",
        "https://2130706433/a?b=c",
        "https://169.254.169.254/a?b=c",
        "https://[::1]/a?b=c",
        "https://1.1.1.1/a?b=c",
        "/a?b=c",
        "//files.example/a?b=c",
        "",
    ] {
        assert!(!found("302 Found", location), "{location}");
    }

    // A redirect in the body of an answer is not one
    let seen = redirects();
    let mut watch = Watch::new(&seen);
    watch.see(b"HTTP/1.1 200 OK\r\n\r\n");
    watch.see(b"HTTP/1.1 302 Found\r\nLocation: https://files.example/a\r\n\r\n");
    assert!(seen.find("files.example", "/a").is_none());

    // One can follow an interim answer, also in the same read
    for split in [true, false] {
        let seen = redirects();
        let mut watch = Watch::new(&seen);
        let interim = "HTTP/1.1 100 Continue\r\n\r\n";
        let answer = "HTTP/1.1 302 Found\r\nLocation: https://files.example/a\r\n\r\n";
        if split {
            watch.see(interim.as_bytes());
            watch.see(answer.as_bytes());
        } else {
            watch.see(format!("{interim}{answer}").as_bytes());
        }
        assert!(seen.find("files.example", "/a").is_some(), "{split}");
    }

    // Old ones make room
    for number in 0..300 {
        let url = format!("https://files.example/{number}");
        seen.note(format!("HTTP/1.1 302 Found\r\nLocation: {url}").as_bytes());
    }
    assert!(seen.find("files.example", "/43").is_none());
    assert!(seen.find("files.example", "/44").is_some());
    seen.age(Duration::from_secs(299));
    assert!(seen.find("files.example", "/299").is_some());
    seen.age(Duration::from_secs(2));
    assert!(seen.find("files.example", "/299").is_none());
}

#[tokio::test]
async fn a_lost_link_comes_back_and_requests_wait_for_it() {
    let setup = Setup::start().await;
    let network = Network::new();
    let relay = Relay::start(&setup, &network);
    assert!(relay.send(GET).await.contains("one=true"));

    // One that is under way fails, and says so
    let started = relay.begin(PARTIAL).await;
    setup.received(2).await;
    network.cut();
    let reply = read_all(started).await;
    assert!(reply.starts_with("HTTP/1.1 502"), "{reply}");
    assert!(reply.contains("lost the link"), "{reply}");
    // The next waits for the new link
    let reply = relay.send(GET).await;
    assert!(reply.contains("one=true"), "{reply}");
    assert_eq!(network.connections.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn requests_fail_at_once_while_the_link_is_down() {
    let mut setup = Setup::start().await;
    let relay = Relay::start(&setup, &Network::new());
    assert!(relay.send(GET).await.contains("one=true"));
    setup.stop().await;
    let reply = relay.send(GET).await;
    assert!(reply.starts_with("HTTP/1.1 503"), "{reply}");
    assert!(
        reply.contains("fnox: the credential proxy is down"),
        "{reply}"
    );
    assert!(reply.contains("localhost was not contacted"), "{reply}");
    let before = Instant::now();
    let reply = relay.send(GET).await;
    assert!(reply.starts_with("HTTP/1.1 503"), "{reply}");
    assert!(before.elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn a_frozen_link_is_replaced() {
    let setup = Setup::start().await;
    let network = Network::new();
    let relay = Relay::start(&setup, &network);
    assert!(relay.send(GET).await.contains("one=true"));
    let started = relay.begin(PARTIAL).await;
    setup.received(2).await;
    network.freeze();
    let before = Instant::now();
    let (started, new) = tokio::join!(read_all(started), relay.send(GET));
    // The server may have got this one, so it is not sent again
    assert!(started.starts_with("HTTP/1.1 502"), "{started}");
    // It never got this one
    assert!(new.contains("one=true"), "{new}");
    assert!(before.elapsed() < Duration::from_secs(12));
    assert_eq!(network.connections.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn a_slow_link_is_not_taken_for_a_lost_one() {
    let setup = Setup::start().await;
    let network = Network::new();
    let relay = Relay::start(&setup, &network);
    assert!(relay.send(GET).await.contains("one=true"));
    // A megabyte on its way takes 6 s, and a ping has to wait behind it
    network.set_speed(160 * 1024);
    let size = 1_000_000;
    let big = format!("\r\nX-Answer-Bytes: {size}\r\n\r\n");
    let get = GET.replacen("\r\n\r\n", &big, 1);
    let download = relay.send(&get);
    // One at a time: traffic in the other direction would be a sign of life
    let reply = download.await;
    assert!(reply.len() > size, "{} bytes", reply.len());
    let body = "x".repeat(size);
    let post = GET.replacen("GET", "POST", 1);
    let post = post.replacen(
        "\r\n\r\n",
        &format!("\r\nContent-Length: {size}\r\n\r\n{body}"),
        1,
    );
    let reply = relay.send(&post).await;
    assert!(reply.contains(&format!("body={size}")), "{reply}");
    assert_eq!(network.connections.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn stopping_cuts_off_requests() {
    let setup = Setup::start().await;
    let mut relay = Relay::start(&setup, &Network::new());
    let _started = relay.begin(PARTIAL).await;
    setup.received(1).await;
    relay.stop.take().unwrap().send(()).unwrap();
    let before = Instant::now();
    soon(&mut relay.task).await.unwrap();
    assert!(before.elapsed() < Duration::from_secs(4));
}

#[tokio::test]
async fn its_authority_is_only_good_for_its_domains() {
    let authority = CertificateAuthority::for_domains(&["github.com".into()]).unwrap();
    let ca_pem = authority.certificate.pem();
    for (name, good) in [
        ("github.com", true),
        ("example.com", false),
        ("notgithub.com", false),
        ("127.0.0.1", false),
    ] {
        let acceptor = TlsAcceptor::from(Arc::new(authority.server_config(name).unwrap()));
        let (client, server) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move { acceptor.accept(server).await.is_ok() });
        let name = ServerName::try_from(name).unwrap();
        let connected = soon(trusting(&ca_pem).connect(name.clone(), client)).await;
        assert_eq!(connected.is_ok(), good, "{name:?}");
        drop(connected);
        let _ = server.await;
    }
}

#[test]
fn checks_its_domains_and_labels() {
    let label = |count| vec!["A".to_string(); count];
    assert!(ProxyRelay::new(&["github.com".into()], label(5)).is_ok());
    assert!(ProxyRelay::new(&["github.com".into()], label(6)).is_err());
    for (length, good) in [(512, true), (513, false)] {
        let relay = ProxyRelay::new(&["github.com".into()], vec!["A".repeat(length)]);
        assert_eq!(relay.is_ok(), good, "{length}");
    }
    assert!(ProxyRelay::new(&[], label(0)).is_err());
    for domain in ["*.github.com", "https://github.com", ""] {
        assert!(
            ProxyRelay::new(&[domain.into()], label(0)).is_err(),
            "{domain}"
        );
    }
}
