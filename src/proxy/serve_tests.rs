//! Requests that machines send to `fnox proxy serve` over one connection.

use super::plan::*;
use super::serve::*;
use super::upload_tests::connect_to;
use super::*;
use fnox_core::audit::AuditRequest;
use http_body_util::BodyExt;
use hyper::client::conn::http2::SendRequest;
use hyper::{Request, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt};
use tokio::net::UnixListener;

const RULES: &str = r#"
allow_private = ["127.0.0.1", "::1"]
allow_domains = ["127.0.0.1"]
[[rules]]
secret = "TOKEN"
placeholder = "placeholder-one"
domain = "localhost"
paths = ["/one", "/both"]
machines = ["one"]
[[rules]]
secret = "OTHER"
placeholder = "placeholder-two"
domain = "localhost"
header = "x-key"
paths = ["/two", "/both"]
machines = ["two"]
[[rules]]
secret = "TOKEN"
placeholder = "placeholder-one"
domain = "localhost"
paths = ["/graphql"]
graphql = { queries = ["*"], mutations = ["createPullRequest"] }
machines = ["graphql"]
[[rules]]
secret = "TOKEN"
placeholder = "placeholder-one"
domain = "localhost"
machines = ["graphql"]
"#;

fn config(text: &str) -> ProxyConfig {
    toml_edit::de::from_str(text).unwrap()
}

pub(super) async fn soon<F: std::future::IntoFuture>(future: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(20), future)
        .await
        .expect("timed out")
}

/// A running `serve`, and an HTTPS server that answers with what it was sent
pub(super) struct Setup {
    pub(super) dir: tempfile::TempDir,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    served: Option<tokio::task::JoinHandle<()>>,
    /// How many requests the HTTPS server has the headers of
    received: tokio::sync::watch::Receiver<usize>,
}

impl Setup {
    pub(super) async fn start() -> Self {
        Self::start_with(|dir| dir.join("audit.log"), None).await
    }

    async fn start_with(
        log: impl Fn(&std::path::Path) -> PathBuf,
        users: Option<Vec<u32>>,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let authority = CertificateAuthority::new().unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(authority.server_config("localhost").unwrap()));
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let (count, received) = tokio::sync::watch::channel(0);
        tokio::spawn(async move {
            while let Ok((stream, _)) = upstream.accept().await {
                let (acceptor, count) = (acceptor.clone(), count.clone());
                tokio::spawn(async move {
                    let mut stream = BufReader::new(acceptor.accept(stream).await.unwrap());
                    let mut head = String::new();
                    while !head.ends_with("\r\n\r\n") {
                        if stream.read_line(&mut head).await.unwrap_or(0) == 0 {
                            return;
                        }
                    }
                    count.send_modify(|count| *count += 1);
                    let head = head.to_ascii_lowercase();
                    let length = head
                        .split_once("content-length: ")
                        .map_or(0, |(_, rest)| rest.lines().next().unwrap().parse().unwrap());
                    let mut body = vec![0; length];
                    if stream.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    // Whether the real values came, which the proxy would redact
                    let one = head.contains("authorization: bearer real-one");
                    let two = head.contains("x-key: real-two");
                    let mut seen = format!("one={one} two={two} body={length}");
                    if let Some((_, rest)) = head.split_once("x-answer-bytes: ") {
                        seen = "x".repeat(rest.lines().next().unwrap().parse().unwrap());
                    }
                    let size = seen.len();
                    let mut status = "200 OK".to_string();
                    if let Some((_, rest)) = head.split_once("x-answer-location: ") {
                        let location = rest.lines().next().unwrap();
                        status = format!("302 Found\r\nlocation: {location}");
                    }
                    let _ = stream
                        .write_all(
                            format!("HTTP/1.1 {status}\r\ncontent-length: {size}\r\n\r\n{seen}")
                                .as_bytes(),
                        )
                        .await;
                    let _ = stream.flush().await;
                });
            }
        });
        let writer = Arc::new(fnox_core::audit::AuditWriter::spawn(log(dir.path())));
        let values = [
            ("TOKEN".to_string(), "real-one".to_string()),
            ("OTHER".to_string(), "real-two".to_string()),
        ];
        let plans = configs_by_machine(&config(RULES))
            .unwrap()
            .into_iter()
            .map(|(machine, config)| {
                let mut plan = ProxyPlan::new(&config, &values.clone().into()).unwrap();
                connect_to(&mut plan, address, &authority);
                plan.set_audit_log(writer.clone(), vec!["default".into()]);
                (machine, plan)
            })
            .collect();
        // SAFETY: geteuid takes no arguments and always succeeds.
        let users = users.unwrap_or_else(|| vec![unsafe { libc::geteuid() }]);
        let listener = UnixListener::bind(dir.path().join("s")).unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let served = tokio::spawn(ProxyServer::new(plans, users).run(listener, async {
            let _ = stopped.await;
        }));
        Self {
            dir,
            stop: Some(stop),
            served: Some(served),
            received,
        }
    }

    /// Waits until the HTTPS server has the headers of `count` requests
    pub(super) async fn received(&self, count: usize) {
        let mut received = self.received.clone();
        soon(received.wait_for(|received| *received >= count))
            .await
            .unwrap();
    }

    /// Connects as `fnox proxy accept MACHINE` does
    async fn connect(&self, machine: &str) -> Machine {
        Machine::connect(&self.dir.path().join("s"), machine).await
    }

    async fn refusal(&self, machine: &str) -> String {
        let socket = self.dir.path().join("s");
        let greeted = soon(greet_server(&socket, machine, String::new())).await;
        greeted.unwrap_err().to_string()
    }

    pub(super) async fn stop(&mut self) {
        let _ = self.stop.take().unwrap().send(());
        soon(self.served.take().unwrap()).await.unwrap();
    }

    /// Stops the server and reads its log
    pub(super) async fn log(mut self) -> Vec<AuditRequest> {
        self.stop().await;
        fnox_core::audit::tail(&self.dir.path().join("audit.log"), 50, |_| true)
            .unwrap()
            .into_iter()
            .map(|entry| entry.request.unwrap())
            .collect()
    }
}

#[derive(Clone)]
pub(super) struct Machine(SendRequest<String>);

type Tunnel = TokioIo<hyper::upgrade::Upgraded>;

impl Machine {
    /// Connects to `socket` as `fnox proxy accept MACHINE` does
    pub(super) async fn connect(socket: &std::path::Path, machine: &str) -> Self {
        let address = "192.0.2.7".to_string();
        let stream = soon(greet_server(socket, machine, address)).await.unwrap();
        let (sender, connection) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                .await
                .unwrap();
        tokio::spawn(connection);
        Machine(sender)
    }

    async fn open(
        &mut self,
        target: &str,
        headers: &[(&str, &str)],
    ) -> std::result::Result<Tunnel, (StatusCode, String)> {
        let mut request = Request::connect(target);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let request = request.body(String::new()).unwrap();
        let mut response = soon(self.0.send_request(request)).await.unwrap();
        let status = response.status();
        if status != StatusCode::OK {
            let body = soon(response.into_body().collect()).await.unwrap();
            let reason = String::from_utf8(body.to_bytes().to_vec()).unwrap();
            return Err((status, reason));
        }
        Ok(TokioIo::new(
            soon(hyper::upgrade::on(&mut response)).await.unwrap(),
        ))
    }

    /// Sends a request with these header lines to `host` and returns the reply
    pub(super) async fn send(&mut self, host: &str, request: &str, headers: &str) -> String {
        let protocol = [(PROTOCOL_HEADER, PROTOCOL)];
        let mut tunnel = self.open(&format!("{host}:443"), &protocol).await.unwrap();
        let text = format!("{request} HTTP/1.1\r\nhost: {host}\r\n{headers}\r\n");
        soon(tunnel.write_all(text.as_bytes())).await.unwrap();
        read_all(tunnel).await
    }
}

async fn read_all(mut tunnel: Tunnel) -> String {
    let mut response = String::new();
    soon(tunnel.read_to_string(&mut response)).await.unwrap();
    response
}

const ONE: &str = "authorization: Bearer placeholder-one\r\n";
const TWO: &str = "x-key: placeholder-two\r\n";

#[tokio::test]
async fn each_machine_uses_only_its_own_rules() {
    let setup = Setup::start().await;
    let mut one = setup.connect("one").await;
    let mut two = setup.connect("two").await;
    let reply = one.send("localhost", "GET /one", ONE).await;
    assert!(reply.contains("one=true two=false body=0\r\n"), "{reply}");
    let reply = two.send("localhost", "GET /two", TWO).await;
    assert!(reply.contains("one=false two=true body=0\r\n"), "{reply}");

    // The other machine's route, and its placeholder on a shared route
    let reply = one.send("localhost", "GET /two", TWO).await;
    assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
    let reply = one.send("localhost", "GET /both", TWO).await;
    assert!(reply.contains("one=false two=false body=0\r\n"), "{reply}");
    let reply = two.send("localhost", "GET /both", ONE).await;
    assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
    let reply = one.send("other.example", "GET /one", ONE).await;
    assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");

    let log = setup.log().await;
    let machines: Vec<_> = log
        .iter()
        .map(|entry| entry.client.as_ref().unwrap().machine.as_str())
        .collect();
    assert_eq!(machines, ["one", "two", "one", "one", "two", "one"]);
    assert_eq!(log[0].client.as_ref().unwrap().address, "192.0.2.7");
    assert_eq!(log[0].injected, ["TOKEN"]);
    let refused: Vec<_> = log.iter().map(|entry| entry.refused.is_some()).collect();
    assert_eq!(refused, [false, false, true, false, true, true]);
}

#[tokio::test]
async fn a_credential_that_is_not_the_placeholder_is_refused() {
    let setup = Setup::start().await;
    let mut one = setup.connect("one").await;
    let two = setup.connect("two").await;
    for (mut machine, headers) in [
        (one.clone(), "authorization: Bearer stray-token\r\n"),
        // Next to a placeholder that is replaced
        (
            two.clone(),
            "x-key: placeholder-two\r\nauthorization: Basic c3RyYXk=\r\n",
        ),
        (two.clone(), "X-Key: stray-token\r\n"),
    ] {
        let reply = machine.send("localhost", "GET /both", headers).await;
        assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
        assert!(reply.contains("is not a placeholder"), "{reply}");
    }
    // A password next to a placeholder username, unless it is a known constant
    for (password, refused) in [("stray-token", true), ("x-oauth-basic", false), ("", false)] {
        let login =
            base64::engine::general_purpose::STANDARD.encode(format!("placeholder-one:{password}"));
        let headers = format!("authorization: Basic {login}\r\n");
        let reply = one.send("localhost", "GET /both", &headers).await;
        assert_eq!(reply.contains("is not a placeholder"), refused, "{reply}");
        assert_eq!(reply.starts_with("HTTP/1.1 200"), !refused, "{reply}");
    }
    // A host that needs no rule gets no login either
    let stray = "authorization: Bearer stray-token\r\n";
    let reply = one.send("127.0.0.1", "GET /", stray).await;
    assert!(reply.contains("is not a placeholder"), "{reply}");

    let log = setup.log().await;
    let refused = log.iter().filter(|entry| entry.refused.is_some());
    assert_eq!((refused.count(), log.len()), (5, 7));
    assert!(!format!("{log:?}").contains("stray"));
}

#[tokio::test]
async fn graphql_operations_are_limited_and_logged() {
    let setup = Setup::start().await;
    let mut machine = setup.connect("graphql").await;
    let mut send = async |target: &str, document: &str| {
        let body = serde_json::json!({ "query": document, "variables": { "a": "private" } });
        // `send` adds a line break
        let body = format!("{body}\r\n");
        let headers = format!(
            "{ONE}content-type: application/json\r\ncontent-length: {}\r\n\r\n{}",
            body.len(),
            body.trim_end()
        );
        let request = format!("POST {target}");
        let reply = machine.send("localhost", &request, &headers).await;
        (reply, body.len())
    };
    let create = "mutation { a: createPullRequest(input: {title: \"private\"}) { id } }";
    let (reply, length) = send("/graphql", create).await;
    let expected = format!("one=true two=false body={length}\r\n");
    assert!(reply.contains(&expected), "{reply}");
    let merge = "mutation { createPullRequest: mergePullRequest(input: {}) { id } }";
    for target in ["/graphql", "/GRAPHQL"] {
        let (reply, _) = send(target, merge).await;
        assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
        assert!(reply.contains("GraphQL mutation 'mergePullRequest' is not allowed"));
    }
    setup.received(1).await;
    assert_eq!(*setup.received.borrow(), 1);

    let log = setup.log().await;
    assert!(!format!("{log:?}").contains("private"));
    let logged: Vec<_> = log
        .iter()
        .map(|entry| (entry.graphql.join(","), entry.refused.as_deref()))
        .collect();
    let refused = Some("GraphQL mutation 'mergePullRequest' is not allowed");
    assert_eq!(
        logged,
        [
            ("mutation createPullRequest".to_string(), None),
            (String::new(), refused),
            (String::new(), refused),
        ]
    );
    assert_eq!(log[0].injected, ["TOKEN"]);
}

#[tokio::test]
async fn labels_are_logged_as_claims_and_cannot_change_the_machine() {
    let setup = Setup::start().await;
    let mut one = setup.connect("one").await;
    let claimed = r#"{"session":"abc","machine":"two"}"#;
    let headers = [(PROTOCOL_HEADER, PROTOCOL), (CLAIMED_HEADER, claimed)];
    let mut tunnel = one.open("localhost:443", &headers).await.unwrap();
    let request = format!("GET /one HTTP/1.1\r\nhost: localhost\r\n{ONE}\r\n");
    tunnel.write_all(request.as_bytes()).await.unwrap();
    assert!(read_all(tunnel).await.contains("one=true"));

    let long = format!(r#"{{"session":"{}"}}"#, "x".repeat(600));
    for invalid in ["not json", r#"{"session":1}"#, &long] {
        let headers = [(PROTOCOL_HEADER, PROTOCOL), (CLAIMED_HEADER, invalid)];
        let (status, _) = one.open("localhost:443", &headers).await.unwrap_err();
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    let log = setup.log().await;
    let client = log[0].client.as_ref().unwrap();
    assert_eq!(client.machine, "one");
    assert_eq!(client.claimed["session"], "abc");
    assert_eq!(client.claimed["machine"], "two");
    assert_eq!(log.len(), 1);
}

#[tokio::test]
async fn only_known_machines_users_versions_and_https_are_accepted() {
    let setup = Setup::start().await;
    let refusal = setup.refusal("three").await;
    assert!(
        refusal.contains("no rule is for machine 'three'"),
        "{refusal}"
    );
    let refusal = setup.refusal("one\ntwo").await;
    assert!(refusal.contains("is not valid"), "{refusal}");

    let mut one = setup.connect("one").await;
    let (status, reason) = one.open("localhost:443", &[]).await.unwrap_err();
    assert_eq!(status, StatusCode::HTTP_VERSION_NOT_SUPPORTED);
    assert!(reason.contains("same version"), "{reason}");
    for target in ["localhost:22", "localhost:80"] {
        let protocol = [(PROTOCOL_HEADER, PROTOCOL)];
        let (status, _) = one.open(target, &protocol).await.unwrap_err();
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    let setup = Setup::start_with(|dir| dir.join("audit.log"), Some(vec![])).await;
    let refusal = setup.refusal("one").await;
    assert!(refusal.contains("--allow-user"), "{refusal}");
}

#[tokio::test]
async fn nothing_is_sent_when_the_log_cannot_be_written() {
    // A directory can't be appended to
    let setup = Setup::start_with(|dir| dir.to_path_buf(), None).await;
    let mut one = setup.connect("one").await;
    let reply = one.send("localhost", "GET /one", ONE).await;
    assert!(reply.starts_with("HTTP/1.1 503"), "{reply}");
    assert!(reply.contains("audit log"), "{reply}");
}

#[tokio::test]
async fn unfinished_uploads_do_not_hold_up_other_requests() {
    let setup = Setup::start().await;
    let mut one = setup.connect("one").await;
    let protocol = [(PROTOCOL_HEADER, PROTOCOL)];
    let size = 3 << 20;
    let mut stalled = Vec::new();
    for _ in 0..20 {
        let mut tunnel = one.open("localhost:443", &protocol).await.unwrap();
        let head = format!(
            "POST /one HTTP/1.1\r\nhost: localhost\r\n{ONE}content-length: {size}\r\n\r\nstart"
        );
        tunnel.write_all(head.as_bytes()).await.unwrap();
        stalled.push(tunnel);
    }
    let reply = one.send("localhost", "GET /one", ONE).await;
    assert!(reply.contains("body=0\r\n"), "{reply}");
    let mut tunnel = stalled.pop().unwrap();
    soon(tunnel.write_all(&vec![b'x'; size - 5])).await.unwrap();
    let reply = read_all(tunnel).await;
    assert!(reply.contains(&format!("body={size}\r\n")), "{reply}");
}

#[tokio::test]
async fn stopping_ends_connections_and_refuses_new_ones() {
    let mut setup = Setup::start().await;
    let mut one = setup.connect("one").await;
    // A request that never finishes must not keep the server running
    let protocol = [(PROTOCOL_HEADER, PROTOCOL)];
    let _tunnel = one.open("localhost:443", &protocol).await.unwrap();
    setup.stop().await;
    let refusal = setup.refusal("one").await;
    assert!(refusal.contains("is not answering"), "{refusal}");
}

#[test]
fn a_config_that_cannot_be_shared_is_refused() {
    let both = config(&RULES.replace(r#"["one"]"#, r#"["one", "two", "one"]"#));
    let machines = configs_by_machine(&both).unwrap();
    assert_eq!(machines["one"].rules.len(), 1);
    assert_eq!(machines["two"].rules.len(), 2);

    for (from, to, reason) in [
        (r#"machines = ["one"]"#, "", "needs `machines`"),
        (r#"["one"]"#, r#"["o ne"]"#, "is not valid"),
        (
            r#"placeholder = "placeholder-one""#,
            "",
            "needs a `placeholder`",
        ),
        (
            "allow_domains",
            "audit = false\nallow_domains",
            "`audit` can't be false",
        ),
        (
            "allow_domains",
            "egress = \"permissive\"\nallow_domains",
            "egress = \"strict\"",
        ),
    ] {
        let error = configs_by_machine(&config(&RULES.replacen(from, to, 1))).unwrap_err();
        assert!(error.to_string().contains(reason), "{error}");
    }
}
