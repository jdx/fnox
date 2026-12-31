//! `fnox proxy serve` with one GitHub App lease per repository, against a
//! stand-in for GitHub.

use super::plan::*;
use super::serve::*;
use super::serve_tests::{Machine, soon};
use super::upload_tests::connect_to;
use super::*;
use crate::config::Config;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt};
use tokio::net::UnixListener;

/// Machine `one` may use both repositories, and `two` only the first
const CONFIG: &str = r#"
[leases.github]
type = "github-app"
app_id = "12345"
installation_id = "67890"
private_key_file = "KEY_FILE"
api_base = "API_BASE"
permissions = { contents = "write", pull_requests = "write" }

[leases.app]
type = "github-app"
extends = "github"
repositories = ["app"]

[leases.web]
type = "github-app"
extends = "github"
repositories = ["web"]
permissions = { contents = "read" }

[proxy]
allow_private = ["127.0.0.1", "::1"]

[[proxy.rules]]
lease = "app"
placeholder = "placeholder-for-app"
machines = ["one", "two"]
domain = "localhost"

[[proxy.rules]]
lease = "web"
placeholder = "placeholder-for-web"
machines = ["one"]
domain = "localhost"
"#;

const APP: &str = "authorization: Bearer placeholder-for-app\r\ncontent-length: 0\r\n";
const WEB: &str = "authorization: token placeholder-for-web\r\ncontent-length: 0\r\n";

fn basic(login: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(login)
}

/// GitHub's token API
#[derive(Default)]
struct Api {
    /// How long the tokens it makes last
    lifetime_ms: AtomicI64,
    down: AtomicBool,
    /// The body of each request for a token
    requests: Mutex<Vec<serde_json::Value>>,
    revoked: Mutex<Vec<String>>,
}

impl Api {
    fn minted(&self) -> usize {
        self.requests.lock().unwrap().len()
    }

    /// The revoked tokens, sorted: they are revoked all at once
    fn revoked(&self) -> Vec<String> {
        let mut revoked = self.revoked.lock().unwrap().clone();
        revoked.sort_unstable();
        revoked
    }

    fn answer(&self, line: &str, login: &str, body: &[u8]) -> (u16, serde_json::Value) {
        if line.starts_with("DELETE /installation/token ") {
            self.revoked.lock().unwrap().push(login.to_string());
            return match login {
                "ghs_expired" => (401, serde_json::json!({"message": "Bad credentials"})),
                "ghs_broken" => (500, serde_json::json!({})),
                _ => (204, serde_json::Value::Null),
            };
        }
        assert!(
            line.starts_with("POST /app/installations/67890/access_tokens "),
            "{line}"
        );
        // A JWT, not a token
        assert_eq!(login.split('.').count(), 3, "{login}");
        let request: serde_json::Value = serde_json::from_slice(body).unwrap();
        let mut requests = self.requests.lock().unwrap();
        requests.push(request.clone());
        if self.down.load(Ordering::SeqCst) {
            return (503, serde_json::json!({"message": "Unavailable"}));
        }
        let lifetime = chrono::Duration::milliseconds(self.lifetime_ms.load(Ordering::SeqCst));
        let repository = request["repositories"][0].as_str().unwrap();
        let answer = serde_json::json!({
            "token": format!("ghs_{repository}_{}", requests.len()),
            "expires_at": (chrono::Utc::now() + lifetime).to_rfc3339(),
        });
        (201, answer)
    }
}

/// The start line, `Authorization` header and body of a request
async fn read_request<S: AsyncRead + Unpin>(
    stream: &mut BufReader<S>,
) -> Option<(String, String, Vec<u8>)> {
    let mut line = String::new();
    stream.read_line(&mut line).await.ok()?;
    let (mut login, mut length) = (String::new(), 0);
    loop {
        let mut header = String::new();
        if stream.read_line(&mut header).await.ok()? == 0 {
            return None;
        }
        match header.trim_end().split_once(": ") {
            Some((name, value)) if name.eq_ignore_ascii_case("authorization") => {
                login = value.to_string();
            }
            Some((name, value)) if name.eq_ignore_ascii_case("content-length") => {
                length = value.parse().unwrap();
            }
            Some(_) => {}
            None => break,
        }
    }
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await.ok()?;
    Some((line, login, body))
}

async fn respond<S: AsyncWrite + Unpin>(stream: &mut S, status: u16, body: &str) {
    let length = if status == 204 {
        String::new()
    } else {
        format!("content-length: {}\r\n", body.len())
    };
    let answer = format!("HTTP/1.1 {status} X\r\n{length}connection: close\r\n\r\n{body}");
    let _ = stream.write_all(answer.as_bytes()).await;
    let _ = stream.shutdown().await;
}

/// Starts the token API and returns its URL
async fn start_api(api: Arc<Api>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let api = api.clone();
            tokio::spawn(async move {
                let mut stream = BufReader::new(stream);
                let Some((line, login, body)) = read_request(&mut stream).await else {
                    return;
                };
                let login = login.strip_prefix("Bearer ").unwrap().to_string();
                let (status, answer) = api.answer(&line, &login, &body);
                respond(&mut stream, status, &answer.to_string()).await;
            });
        }
    });
    url
}

/// `serve` with [`CONFIG`], and a server that repeats the login it was sent
struct Setup {
    dir: tempfile::TempDir,
    api: Arc<Api>,
    /// The `Authorization` headers that reached the server
    logins: Arc<Mutex<Vec<String>>>,
    /// Machine `one`'s
    policy: Arc<ProxyPolicy>,
    stop: tokio::sync::oneshot::Sender<()>,
    served: tokio::task::JoinHandle<()>,
}

impl Setup {
    async fn start(lifetime: Duration) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let key_file = dir.path().join("key.pem");
        let key =
            rcgen::KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, rcgen::RsaKeySize::_2048);
        std::fs::write(&key_file, key.unwrap().serialize_pem()).unwrap();
        let api = Arc::new(Api::default());
        let lifetime = lifetime.as_millis() as i64;
        api.lifetime_ms.store(lifetime, Ordering::SeqCst);
        let api_base = start_api(api.clone()).await;
        let config = CONFIG
            .replace("KEY_FILE", key_file.to_str().unwrap())
            .replace("API_BASE", &api_base);
        let config: Config = toml_edit::de::from_str(&config).unwrap();

        let authority = CertificateAuthority::new().unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(authority.server_config("localhost").unwrap()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let logins = Arc::new(Mutex::new(Vec::new()));
        let seen = logins.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (acceptor, seen) = (acceptor.clone(), seen.clone());
                tokio::spawn(async move {
                    let mut stream = BufReader::new(acceptor.accept(stream).await.unwrap());
                    let Some((_, login, _)) = read_request(&mut stream).await else {
                        return;
                    };
                    seen.lock().unwrap().push(login.clone());
                    respond(&mut stream, 200, &format!("login: {login}")).await;
                });
            }
        });

        let leases = config.get_leases(&[]).unwrap();
        let log = dir.path().join("audit.log");
        let writer = Arc::new(fnox_core::audit::AuditWriter::spawn(log));
        let plans: IndexMap<_, _> = configs_by_machine(config.proxy.as_ref().unwrap())
            .unwrap()
            .into_iter()
            .map(|(machine, config)| {
                let setup = LeaseSetup::default();
                let mut plan =
                    ProxyPlan::with_leases(&config, &IndexMap::new(), &leases, setup).unwrap();
                connect_to(&mut plan, address, &authority);
                plan.set_audit_log(writer.clone(), vec!["default".into()]);
                (machine, plan)
            })
            .collect();
        let policy = plans["one"].policy.clone();
        // SAFETY: geteuid takes no arguments and always succeeds.
        let users = vec![unsafe { libc::geteuid() }];
        let listener = UnixListener::bind(dir.path().join("s")).unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let served = tokio::spawn(ProxyServer::new(plans, users).run(listener, async {
            let _ = stopped.await;
        }));
        Self {
            dir,
            api,
            logins,
            policy,
            stop,
            served,
        }
    }

    async fn connect(&self, machine: &str) -> Machine {
        Machine::connect(&self.dir.path().join("s"), machine).await
    }

    fn last_login(&self) -> String {
        self.logins.lock().unwrap().last().unwrap().clone()
    }

    /// Stops the server and returns what each logged request injected
    async fn stop(self) -> Vec<Vec<String>> {
        let _ = self.stop.send(());
        soon(self.served).await.unwrap();
        fnox_core::audit::tail(&self.dir.path().join("audit.log"), 50, |_| true)
            .unwrap()
            .into_iter()
            .map(|entry| entry.request.unwrap().injected)
            .collect()
    }
}

#[tokio::test]
async fn each_placeholder_gets_a_token_for_its_own_repository() {
    let setup = Setup::start(Duration::from_secs(3600)).await;
    let api = setup.api.clone();
    let mut one = setup.connect("one").await;
    let mut two = setup.connect("two").await;
    assert_eq!(api.minted(), 0);

    // GraphQL is the same path for every repository. The answer repeats the
    // token, which becomes the placeholder again.
    let reply = one.send("localhost", "POST /graphql", APP).await;
    assert!(
        reply.contains("login: Bearer placeholder-for-app\r\n"),
        "{reply}"
    );
    assert_eq!(setup.last_login(), "Bearer ghs_app_1");
    let reply = one.send("localhost", "POST /graphql", WEB).await;
    assert!(
        reply.contains("login: token placeholder-for-web\r\n"),
        "{reply}"
    );
    assert_eq!(setup.last_login(), "token ghs_web_2");
    assert_eq!(
        *api.requests.lock().unwrap(),
        [
            serde_json::json!({
                "repositories": ["app"],
                "permissions": {"contents": "write", "pull_requests": "write"},
            }),
            serde_json::json!({
                "repositories": ["web"],
                "permissions": {"contents": "read"},
            }),
        ]
    );

    // Git, with the token that is already there
    let git = "GET /example/app.git/info/refs?service=git-upload-pack";
    let login = basic("x-access-token:placeholder-for-app");
    let headers = format!("authorization: Basic {login}\r\n");
    let reply = one.send("localhost", git, &headers).await;
    let sent = basic("x-access-token:ghs_app_1");
    assert_eq!(setup.last_login(), format!("Basic {sent}"));
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    assert!(!reply.contains(&sent), "{reply}");
    assert_eq!(api.minted(), 2);

    // The other machine has a token of its own, and no rule for `web`
    two.send("localhost", "POST /graphql", APP).await;
    assert_eq!(setup.last_login(), "Bearer ghs_app_3");
    let reply = two.send("localhost", "POST /graphql", WEB).await;
    assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
    assert_eq!(api.minted(), 3);

    let injected = setup.stop().await;
    assert_eq!(
        injected,
        [
            vec!["lease:app"],
            vec!["lease:web"],
            vec!["lease:app"],
            vec!["lease:app"],
            vec![]
        ]
    );
    assert_eq!(api.revoked(), ["ghs_app_1", "ghs_app_3", "ghs_web_2"]);
}

#[tokio::test]
async fn a_token_is_renewed_early_and_used_until_it_expires_if_that_fails() {
    // Due for renewal after 3 seconds
    let setup = Setup::start(Duration::from_secs(4)).await;
    let api = setup.api.clone();
    let mut one = setup.connect("one").await;
    one.send("localhost", "GET /", APP).await;
    assert_eq!(setup.last_login(), "Bearer ghs_app_1");

    api.down.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(3100)).await;
    let reply = one.send("localhost", "GET /", APP).await;
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    assert_eq!(setup.last_login(), "Bearer ghs_app_1");
    assert_eq!(api.minted(), 2);

    tokio::time::sleep(Duration::from_millis(1100)).await;
    let reply = one.send("localhost", "GET /", APP).await;
    assert!(reply.contains("could not be minted"), "{reply}");

    // It recovers without a restart
    api.down.store(false, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let reply = one.send("localhost", "GET /", APP).await;
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    assert_eq!(
        setup.last_login(),
        format!("Bearer ghs_app_{}", api.minted())
    );
    setup.stop().await;
}

#[tokio::test]
async fn a_long_running_server_forgets_expired_tokens() {
    let setup = Setup::start(Duration::from_secs(1)).await;
    let api = setup.api.clone();
    let mut one = setup.connect("one").await;
    let redacted = |token: &str| {
        let redactions = setup.policy.redactions();
        redactions.iter().any(|r| r.value == token.as_bytes())
    };
    one.send("localhost", "GET /", APP).await;

    api.lifetime_ms.store(3000, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(800)).await;
    one.send("localhost", "GET /", APP).await;
    assert_eq!(setup.last_login(), "Bearer ghs_app_2");
    // An answer to an earlier request may still be arriving
    assert!(redacted("ghs_app_1"));

    api.lifetime_ms.store(3_600_000, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(2400)).await;
    one.send("localhost", "GET /", APP).await;
    assert_eq!(setup.last_login(), "Bearer ghs_app_3");
    assert!(!redacted("ghs_app_1"));
    assert!(redacted("ghs_app_2") && redacted("ghs_app_3"));

    setup.stop().await;
    assert_eq!(api.revoked(), ["ghs_app_2", "ghs_app_3"]);
}

#[tokio::test]
async fn a_token_that_no_longer_works_counts_as_revoked() {
    let api = Arc::new(Api::default());
    let api_base = start_api(api.clone()).await;
    let leases = format!(
        "[github]\ntype = \"github-app\"\napp_id = \"1\"\ninstallation_id = \"2\"\napi_base = \"{api_base}\"\n"
    );
    let leases: IndexMap<String, crate::lease_backends::LeaseBackendConfig> =
        toml_edit::de::from_str(&leases).unwrap();
    let backend = leases["github"].create_backend().unwrap();
    for (token, revoked) in [
        ("ghs_valid", true),
        ("ghs_expired", true),
        ("ghs_broken", false),
    ] {
        let credentials = [("GITHUB_TOKEN".to_string(), token.to_string())].into();
        let outcome = backend.revoke_lease("lease", Some(&credentials)).await;
        assert_eq!(outcome.is_ok(), revoked, "{outcome:?}");
    }
}
