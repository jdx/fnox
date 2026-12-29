//! Request bodies on their way through the proxy to a local HTTPS server.

use super::plan::*;
use super::server::*;
use super::*;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, DuplexStream};
use tokio_rustls::server::TlsStream;

type Upstream = BufReader<TlsStream<TcpStream>>;

/// Makes `client` reach `localhost` at `address`, trusting `authority`: rules
/// only cover port 443, which a test can't listen on.
pub(super) fn connect_to(
    plan: &mut ProxyPlan,
    address: SocketAddr,
    authority: &CertificateAuthority,
) {
    let root = reqwest::Certificate::from_pem(authority.certificate.pem().as_bytes());
    Arc::get_mut(&mut plan.policy).unwrap().client = reqwest::Client::builder()
        .http1_only()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .resolve("localhost", address)
        .add_root_certificate(root.unwrap())
        .build()
        .unwrap();
}

/// A client whose requests go through the proxy, and the server they reach
struct Setup {
    client: DuplexStream,
    listener: TcpListener,
    acceptor: TlsAcceptor,
    proxy: tokio::task::JoinHandle<Result<()>>,
}

impl Setup {
    async fn start(max_body_bytes: Option<u64>) -> Self {
        let authority = CertificateAuthority::new().unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(authority.server_config("localhost").unwrap()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config: ProxyConfig = toml_edit::de::from_str(
            r#"
            audit = false
            allow_private = ["127.0.0.1", "::1"]
            [[rules]]
            secret = "TOKEN"
            placeholder = "placeholder"
            domain = "localhost"
            paths = ["/upload"]
            "#,
        )
        .unwrap();
        let config = ProxyConfig {
            max_body_bytes,
            ..config
        };
        let token = ("TOKEN".to_string(), "real-token".to_string());
        let mut plan = ProxyPlan::new(&config, &[token].into()).unwrap();
        connect_to(&mut plan, listener.local_addr().unwrap(), &authority);
        // Small, so that a side that stops reading blocks the other
        let (client, mut server) = tokio::io::duplex(1024);
        let proxy = tokio::spawn(async move {
            proxy_http_request(&mut server, "localhost", &plan.policy, None).await
        });
        Self {
            client,
            listener,
            acceptor,
            proxy,
        }
    }

    async fn send(&mut self, text: &str) {
        soon(self.client.write_all(text.as_bytes())).await.unwrap();
    }

    /// The connection the proxy makes, and the head of the request on it
    async fn upstream(&self) -> (Upstream, String) {
        let (stream, _) = soon(self.listener.accept()).await.unwrap();
        let mut upstream = BufReader::new(self.acceptor.accept(stream).await.unwrap());
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            assert_ne!(soon(upstream.read_line(&mut head)).await.unwrap(), 0);
        }
        (upstream, head.to_ascii_lowercase())
    }

    async fn response(&mut self) -> String {
        let mut response = Vec::new();
        soon(self.client.read_to_end(&mut response)).await.unwrap();
        String::from_utf8(response).unwrap()
    }

    /// Whether the proxy gave up without contacting the server
    async fn not_contacted(&self) -> bool {
        let wait = Duration::from_millis(100);
        tokio::time::timeout(wait, self.listener.accept())
            .await
            .is_err()
    }
}

async fn soon<F: std::future::IntoFuture>(future: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(20), future)
        .await
        .expect("timed out")
}

async fn read(upstream: &mut Upstream, length: usize) -> String {
    let mut bytes = vec![0; length];
    soon(upstream.read_exact(&mut bytes)).await.unwrap();
    String::from_utf8(bytes).unwrap()
}

async fn respond(upstream: &mut Upstream, status: &str, body: &str) {
    let length = body.len();
    let response = format!("HTTP/1.1 {status}\r\ncontent-length: {length}\r\n\r\n{body}");
    soon(upstream.write_all(response.as_bytes())).await.unwrap();
    soon(upstream.flush()).await.unwrap();
}

const CHUNKED: &str = "POST /upload HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer placeholder\r\ntransfer-encoding: chunked\r\n";

#[tokio::test]
async fn chunks_reach_the_server_before_the_body_is_complete() {
    let mut setup = Setup::start(None).await;
    // The size may have extensions, and the body may have trailers
    setup.send(CHUNKED).await;
    setup.send("\r\n5;name=value\r\nhello\r\n").await;
    let (mut upstream, head) = setup.upstream().await;
    assert!(head.contains("authorization: bearer real-token\r\n"));
    assert!(head.contains("transfer-encoding: chunked\r\n"), "{head}");
    assert!(!head.contains("content-length"), "{head}");
    assert_eq!(read(&mut upstream, 10).await, "5\r\nhello\r\n");
    setup
        .send("A\r\n, upstream\r\n0\r\ntrailer: dropped\r\n\r\n")
        .await;
    let rest = "A\r\n, upstream\r\n0\r\n\r\n";
    assert_eq!(read(&mut upstream, rest.len()).await, rest);
    respond(&mut upstream, "200 OK", "stored").await;
    let response = setup.response().await;
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
    assert!(response.contains("stored"), "{response}");
    setup.proxy.await.unwrap().unwrap();
}

#[tokio::test]
async fn a_body_with_a_length_keeps_it_and_is_not_held_back() {
    let mut setup = Setup::start(None).await;
    setup
        .send("PUT /upload HTTP/1.1\r\nhost: localhost\r\ncontent-length: 11\r\n\r\nhello")
        .await;
    let (mut upstream, head) = setup.upstream().await;
    assert_eq!(head.matches("content-length: 11\r\n").count(), 1, "{head}");
    assert!(!head.contains("transfer-encoding"), "{head}");
    assert_eq!(read(&mut upstream, 5).await, "hello");
    setup.send(" world").await;
    assert_eq!(read(&mut upstream, 6).await, " world");
    respond(&mut upstream, "200 OK", "stored").await;
    assert!(setup.response().await.contains("stored"));
}

#[tokio::test]
async fn an_upload_cut_short_never_looks_complete() {
    let mut setup = Setup::start(None).await;
    setup.send(CHUNKED).await;
    setup.send("\r\n5\r\nhello\r\n").await;
    let (mut upstream, _) = setup.upstream().await;
    assert_eq!(read(&mut upstream, 10).await, "5\r\nhello\r\n");
    drop(setup.client);
    let mut rest = Vec::new();
    // Closing without a TLS goodbye is an error, and as good
    let _ = soon(upstream.read_to_end(&mut rest)).await;
    assert_eq!(rest, b"", "{}", String::from_utf8_lossy(&rest));
    let _ = soon(setup.proxy).await.unwrap();
}

#[tokio::test]
async fn a_chunked_upload_over_the_limit_receives_413() {
    let mut setup = Setup::start(Some(8)).await;
    setup.send(CHUNKED).await;
    setup.send("\r\n5\r\nhello\r\n").await;
    let (mut upstream, _) = setup.upstream().await;
    assert_eq!(read(&mut upstream, 10).await, "5\r\nhello\r\n");
    // The client reads nothing until it has sent far more than the
    // connection holds
    setup
        .send(&format!("2710\r\n{}\r\n", "x".repeat(10_000)))
        .await;
    setup.send("0\r\n\r\n").await;
    let response = setup.response().await;
    assert!(
        response.starts_with("HTTP/1.1 413 Content Too Large\r\n"),
        "{response}"
    );
    assert!(response.contains("larger than the 8 byte limit"));
    let mut rest = Vec::new();
    let _ = soon(upstream.read_to_end(&mut rest)).await;
    assert_eq!(rest, b"", "{}", String::from_utf8_lossy(&rest));
}

#[tokio::test]
async fn a_chunked_upload_at_the_limit_is_passed_on() {
    let mut setup = Setup::start(Some(10)).await;
    setup.send(CHUNKED).await;
    setup
        .send("\r\n5\r\nhello\r\n5\r\nhello\r\n0\r\n\r\n")
        .await;
    let (mut upstream, _) = setup.upstream().await;
    let body = "5\r\nhello\r\n5\r\nhello\r\n0\r\n\r\n";
    assert_eq!(read(&mut upstream, body.len()).await, body);
    respond(&mut upstream, "200 OK", "stored").await;
    assert!(setup.response().await.contains("stored"));
}

#[tokio::test]
async fn an_early_answer_reaches_a_client_that_is_still_sending() {
    let mut setup = Setup::start(None).await;
    setup.send(CHUNKED).await;
    setup.send("\r\n5\r\nhello\r\n").await;
    let (mut upstream, _) = setup.upstream().await;
    // The server stops reading, but does not hang up
    // Its answer is more than the connection to the client holds
    let answer = "who are you? ".repeat(500);
    respond(&mut upstream, "401 Unauthorized", &answer).await;
    for _ in 0..20 {
        setup
            .send(&format!("3E8\r\n{}\r\n", "x".repeat(1000)))
            .await;
    }
    setup.send("0\r\n\r\n").await;
    let response = setup.response().await;
    assert!(response.starts_with("HTTP/1.1 401"), "{response}");
    assert!(response.matches("who are you? ").count() >= 490);
    assert!(response.ends_with("\r\n0\r\n\r\n"), "{response}");
}

/// The server answers and stops reading, and the client sends more than the
/// connections between them hold before it reads the answer.
async fn answer_during_an_upload_nobody_reads(answer: &str, limit: Option<u64>) {
    let mut setup = Setup::start(limit).await;
    setup.send(CHUNKED).await;
    setup.send("\r\n5\r\nhello\r\n").await;
    let (mut upstream, _) = setup.upstream().await;
    respond(&mut upstream, "401 Unauthorized", answer).await;
    // The answer has started, so from here on nothing may replace it
    let mut status = [0; 12];
    soon(setup.client.read_exact(&mut status)).await.unwrap();
    assert_eq!(&status, b"HTTP/1.1 401");
    let chunk = format!("100000\r\n{}\r\n", "x".repeat(1 << 20));
    for _ in 0..24 {
        setup.send(&chunk).await;
    }
    setup.send("0\r\n\r\n").await;
    let response = setup.response().await;
    let received = response.matches('?').count();
    assert_eq!(received, answer.len());
    assert!(response.ends_with("\r\n0\r\n\r\n"), "{response}");
}

#[tokio::test]
async fn a_short_answer_ends_an_upload_the_server_no_longer_reads() {
    answer_during_an_upload_nobody_reads("???", None).await;
}

#[tokio::test]
async fn a_long_answer_survives_an_upload_the_server_no_longer_reads() {
    answer_during_an_upload_nobody_reads(&"?".repeat(200_000), None).await;
}

#[tokio::test]
async fn a_long_answer_survives_an_upload_that_goes_over_the_limit() {
    answer_during_an_upload_nobody_reads(&"?".repeat(200_000), Some(1 << 20)).await;
}

#[tokio::test]
async fn a_refusal_reaches_a_client_that_is_still_sending() {
    let mut setup = Setup::start(None).await;
    setup.send(&CHUNKED.replace("/upload", "/other")).await;
    setup.send("\r\n").await;
    for _ in 0..20 {
        setup
            .send(&format!("3E8\r\n{}\r\n", "x".repeat(1000)))
            .await;
    }
    setup.send("0\r\n\r\n").await;
    let response = setup.response().await;
    assert!(response.starts_with("HTTP/1.1 403"), "{response}");
    assert!(setup.not_contacted().await);
}

#[tokio::test(start_paused = true)]
async fn a_refused_client_that_never_finishes_is_cut_off() {
    let mut setup = Setup::start(None).await;
    setup.send(&CHUNKED.replace("/upload", "/other")).await;
    setup.send("\r\n5\r\nhello\r\n").await;
    // Ends only when the proxy hangs up
    assert!(setup.response().await.starts_with("HTTP/1.1 403"));
}

#[tokio::test]
async fn a_client_waiting_to_send_is_told_to_continue() {
    let mut setup = Setup::start(None).await;
    setup.send(CHUNKED).await;
    setup.send("expect: 100-continue\r\n\r\n").await;
    let expected = "HTTP/1.1 100 Continue\r\n\r\n";
    let mut told = vec![0; expected.len()];
    soon(setup.client.read_exact(&mut told)).await.unwrap();
    assert_eq!(told, expected.as_bytes());
    setup.send("5\r\nhello\r\n0\r\n\r\n").await;
    let (mut upstream, head) = setup.upstream().await;
    assert!(!head.contains("expect"), "{head}");
    assert_eq!(read(&mut upstream, 15).await, "5\r\nhello\r\n0\r\n\r\n");
    respond(&mut upstream, "200 OK", "stored").await;
    assert!(setup.response().await.contains("stored"));
}

#[tokio::test]
async fn a_client_waiting_to_send_is_refused_at_once() {
    let mut setup = Setup::start(None).await;
    setup.send(&CHUNKED.replace("/upload", "/other")).await;
    setup.send("expect: 100-continue\r\n\r\n").await;
    let started = std::time::Instant::now();
    let response = setup.response().await;
    assert!(response.starts_with("HTTP/1.1 403"), "{response}");
    assert!(started.elapsed() < Duration::from_secs(4));
}

#[tokio::test]
async fn ambiguous_framing_is_refused() {
    for headers in [
        "transfer-encoding: chunked\r\ncontent-length: 5\r\n",
        "content-length: 5\r\ntransfer-encoding: chunked\r\n",
        "transfer-encoding: chunked\r\ntransfer-encoding: chunked\r\n",
        "transfer-encoding: gzip, chunked\r\n",
        "transfer-encoding: identity\r\n",
        "content-length: 5\r\ncontent-length: 5\r\n",
        "content-length: 5\r\ntransfer-encoding : chunked\r\n",
        "",
    ] {
        let mut setup = Setup::start(None).await;
        setup
            .send(&format!(
                "POST /upload HTTP/1.1\r\nhost: localhost\r\n{headers}\r\n"
            ))
            .await;
        let response = setup.response().await;
        assert!(response.starts_with("HTTP/1.1 400"), "{headers}{response}");
        assert!(setup.not_contacted().await, "{headers}");
    }
}

#[tokio::test]
async fn malformed_chunks_are_refused() {
    for chunks in [
        "+5\r\nhello\r\n0\r\n\r\n",
        "\r\nhello\r\n0\r\n\r\n",
        "0x5\r\nhello\r\n0\r\n\r\n",
        "10000000000000000\r\nhello\r\n0\r\n\r\n",
        "4\r\nhello\r\n0\r\n\r\n",
    ] {
        let mut setup = Setup::start(None).await;
        setup.send(CHUNKED).await;
        setup.send(&format!("\r\n{chunks}")).await;
        // Only the last gets far enough for the server to be contacted
        let response = setup.response().await;
        assert!(response.starts_with("HTTP/1.1 400"), "{chunks}{response}");
    }
}
