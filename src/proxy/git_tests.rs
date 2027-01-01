//! Real `git` through the proxy to a local HTTPS server that asks for a login.

use super::plan::*;
use super::server::*;
use super::*;
use crate::config::ProxyRule;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Mutex;
use tokio::io::AsyncBufReadExt;

const PLACEHOLDER: &str = "placeholder-for-git";
const REAL_LOGIN: &str = "x-access-token:made-up-real-token";
const ORDINARY_HELPER: &str =
    "!f() { echo username=x-access-token; echo \"password=$FORGE_TOKEN\"; }; f";

struct Forge {
    dir: tempfile::TempDir,
    proxy: RunningProxy,
    /// The `Authorization` headers the server got
    logins: Arc<Mutex<Vec<String>>>,
}

impl Forge {
    /// A server with the repository `team/app`, behind a proxy with a rule
    /// for each of `paths`. `None` if this machine can't serve Git over HTTP.
    async fn start(paths: &[&str], max_body_bytes: Option<u64>) -> Option<Self> {
        let exec_path = std::process::Command::new("git")
            .arg("--exec-path")
            .output();
        let backend = PathBuf::from(String::from_utf8(exec_path.ok()?.stdout).ok()?.trim())
            .join("git-http-backend");
        if !backend.exists() {
            eprintln!("skipped: no git-http-backend");
            return None;
        }
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("srv/team/app.git");
        let git = |args: &[&str]| {
            let status = std::process::Command::new("git").args(args).status();
            assert!(status.unwrap().success(), "{args:?}");
        };
        let path = repo.to_str().unwrap();
        git(&["init", "-q", "--bare", "-b", "main", path]);
        git(&["-C", path, "config", "http.receivepack", "true"]);

        let authority = CertificateAuthority::new().unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(authority.server_config("localhost").unwrap()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let logins = Arc::new(Mutex::new(Vec::new()));
        let (root, seen) = (dir.path().join("srv"), logins.clone());
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let (acceptor, backend) = (acceptor.clone(), backend.clone());
                let (root, seen) = (root.clone(), seen.clone());
                tokio::spawn(async move {
                    if let Ok(tls) = acceptor.accept(stream).await {
                        serve_git(tls, &backend, &root, &seen).await;
                    }
                });
            }
        });

        let config = ProxyConfig {
            rules: vec![ProxyRule {
                machines: Vec::new(),
                optional: false,
                dormant: false,
                secret: Some("FORGE_TOKEN".to_string()),
                lease: None,
                credential: None,
                domain: "localhost".to_string(),
                env: None,
                header: None,
                query: None,
                json_pointer: None,
                json_require: Default::default(),
                methods: vec!["GET".to_string(), "POST".to_string()],
                paths: paths.iter().map(|path| path.to_string()).collect(),
                allow_encoded_slashes: false,
                graphql: None,
                placeholder: Some(PLACEHOLDER.to_string()),
            }],
            allow_private: vec!["127.0.0.1".to_string(), "::1".to_string()],
            max_body_bytes,
            audit: false,
            ..ProxyConfig::default()
        };
        let token = REAL_LOGIN.split_once(':').unwrap().1;
        let mut plan = ProxyPlan::new(
            &config,
            &[("FORGE_TOKEN".to_string(), token.to_string())].into(),
        )
        .unwrap();
        super::upload_tests::connect_to(&mut plan, address, &authority);
        let proxy = RunningProxy::start(plan, ProxyListener::Loopback)
            .await
            .unwrap();
        Some(Self { dir, proxy, logins })
    }

    /// Runs `git` in `dir` as a command behind the proxy would, and returns
    /// whether it succeeded and what it printed.
    async fn git(&self, dir: &str, helper: &str, args: &[&str]) -> (bool, String) {
        let mut git = tokio::process::Command::new("git");
        for (key, _) in crate::env::vars_os() {
            let name = key.to_string_lossy().to_ascii_lowercase();
            if name.starts_with("git_") || name.ends_with("_proxy") {
                git.env_remove(key);
            }
        }
        // An empty helper drops any that the machine configures
        git.args(["-c", "credential.helper=", "-c"])
            .arg(format!("credential.helper={helper}"))
            .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
            .args(["-c", "commit.gpgsign=false"])
            .args(args)
            .current_dir(self.dir.path().join(dir))
            .env("HOME", self.dir.path())
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("HTTPS_PROXY", self.proxy.proxy_url().unwrap())
            .env("GIT_SSL_CAINFO", self.proxy.ca_path())
            .env("FORGE_TOKEN", PLACEHOLDER)
            .env("GH_CONFIG_DIR", self.dir.path().join("gh"))
            .env("GH_ENTERPRISE_TOKEN", PLACEHOLDER)
            .stdin(Stdio::null())
            .kill_on_drop(true);
        let output = tokio::time::timeout(std::time::Duration::from_secs(60), git.output());
        let output = output.await.expect("git did not finish").unwrap();
        let text = [output.stdout, output.stderr].concat();
        let text = String::from_utf8_lossy(&text).into_owned();
        (output.status.success(), text)
    }

    /// As [`Self::git`], for commands that must work
    async fn must(&self, dir: &str, helper: &str, args: &[&str]) -> String {
        let (success, output) = self.git(dir, helper, args).await;
        assert!(success, "git {args:?}: {output}");
        output
    }

    async fn commit(&self, dir: &str, file: &str, content: &[u8]) {
        std::fs::write(self.dir.path().join(dir).join(file), content).unwrap();
        self.must(dir, "", &["add", file]).await;
        self.must(dir, "", &["commit", "-q", "-m", file]).await;
    }

    async fn clone_push_and_clone_again(&self, helper: &str, name: &str) {
        let url = "https://localhost/team/app.git";
        self.must("", helper, &["clone", "-q", url, name]).await;
        self.must(name, "", &["checkout", "-q", "-B", "main"]).await;
        self.commit(name, name, b"content").await;
        self.must(name, helper, &["push", "-q", "origin", "main"])
            .await;
        let again = format!("{name}-again");
        self.must("", helper, &["clone", "-q", url, &again]).await;
        assert!(self.dir.path().join(again).join(name).exists());
    }

    /// Pushes a new clone with a file of `size` bytes that don't compress, or
    /// returns what `git` printed.
    async fn push_random(&self, name: &str, size: usize) -> std::result::Result<(), String> {
        let url = "https://localhost/team/app.git";
        self.must("", ORDINARY_HELPER, &["clone", "-q", url, name])
            .await;
        self.must(name, "", &["checkout", "-q", "-B", "main"]).await;
        let mut content = vec![0; size];
        rand::fill(&mut content[..]);
        self.commit(name, "large", &content).await;
        let push = ["push", "-q", "origin", "main"];
        let (pushed, output) = self.git(name, ORDINARY_HELPER, &push).await;
        if pushed { Ok(()) } else { Err(output) }
    }

    fn assert_only_real_logins(&self) {
        let expected = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(REAL_LOGIN)
        );
        let logins = self.logins.lock().unwrap();
        assert!(!logins.is_empty());
        assert!(logins.iter().all(|login| *login == expected), "{logins:?}");
    }
}

/// Answers one request with `git http-backend`, if it has the login
async fn serve_git(
    stream: tokio_rustls::server::TlsStream<TcpStream>,
    backend: &Path,
    root: &Path,
    logins: &Mutex<Vec<String>>,
) {
    let mut stream = BufReader::new(stream);
    let mut line = String::new();
    stream.read_line(&mut line).await.unwrap();
    let mut parts = line.split_whitespace();
    let (Some(method), Some(target)) = (parts.next(), parts.next()) else {
        return;
    };
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut headers = HashMap::new();
    loop {
        let mut line = String::new();
        stream.read_line(&mut line).await.unwrap();
        let Some((name, value)) = line.trim().split_once(':') else {
            break;
        };
        headers.insert(name.to_ascii_lowercase(), value.trim().to_string());
    }
    let header = |name: &str| headers.get(name).cloned().unwrap_or_default();
    let framing = if header("transfer-encoding") == "chunked" {
        BodyFraming::Chunked
    } else {
        BodyFraming::Length(header("content-length").parse().unwrap_or(0))
    };
    let mut incoming = BodyReader::new(&mut stream, framing, None);
    let mut body = Vec::new();
    loop {
        match incoming.next().await {
            Ok(Some(piece)) => body.extend(piece),
            Ok(None) => break,
            // The proxy gave up on the upload
            Err(_) => return,
        }
    }

    let real = base64::engine::general_purpose::STANDARD.encode(REAL_LOGIN);
    let login = header("authorization");
    if !login.is_empty() {
        logins.lock().unwrap().push(login.clone());
    }
    let answer = if login == format!("Basic {real}") {
        let mut child = tokio::process::Command::new(backend)
            .env("GIT_PROJECT_ROOT", root)
            .env("GIT_HTTP_EXPORT_ALL", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("REMOTE_USER", "x-access-token")
            .env("REQUEST_METHOD", method)
            .env("PATH_INFO", path)
            .env("QUERY_STRING", query)
            .env("CONTENT_TYPE", header("content-type"))
            .env("CONTENT_LENGTH", body.len().to_string())
            .env("HTTP_CONTENT_ENCODING", header("content-encoding"))
            .env("GIT_PROTOCOL", header("git-protocol"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let write = async move {
            let _ = stdin.write_all(&body).await;
        };
        let (output, ()) = tokio::join!(child.wait_with_output(), write);
        let output = output.unwrap().stdout;
        // CGI gives the status in a header, and only if it isn't 200
        let status = output
            .strip_prefix(b"Status: ")
            .and_then(|rest| rest.split(|&byte| byte == b'\r').next())
            .map_or("200 OK".into(), String::from_utf8_lossy);
        [
            format!("HTTP/1.1 {status}\r\nconnection: close\r\n").as_bytes(),
            &output,
        ]
        .concat()
    } else {
        b"HTTP/1.1 401 Unauthorized\r\nwww-authenticate: Basic realm=\"forge\"\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_vec()
    };
    let _ = stream.write_all(&answer).await;
    let _ = stream.shutdown().await;
}

const EVERY_PATH: [&str; 3] = [
    "/team/app.git/info/refs",
    "/team/app.git/git-upload-pack",
    "/team/app.git/git-receive-pack",
];

#[tokio::test(flavor = "multi_thread")]
async fn git_clones_and_pushes_with_a_placeholder_password() {
    let Some(forge) = Forge::start(&EVERY_PATH, None).await else {
        return;
    };
    forge
        .clone_push_and_clone_again(ORDINARY_HELPER, "ordinary")
        .await;
    let gh = std::process::Command::new("gh").arg("--version").output();
    if gh.is_ok_and(|output| output.status.success()) {
        forge
            .clone_push_and_clone_again("!gh auth git-credential", "gh")
            .await;
    } else {
        eprintln!("skipped the gh helper: gh is not installed");
    }
    forge.assert_only_real_logins();
    forge.proxy.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn git_cannot_push_without_a_rule_for_it() {
    let Some(forge) = Forge::start(&EVERY_PATH[..2], None).await else {
        return;
    };
    let url = "https://localhost/team/app.git";
    forge
        .must("", ORDINARY_HELPER, &["clone", "-q", url, "app"])
        .await;
    forge.commit("app", "file", b"content").await;
    let push = ["push", "-q", "origin", "HEAD:main"];
    let (pushed, output) = forge.git("app", ORDINARY_HELPER, &push).await;
    assert!(!pushed && output.contains("403"), "{output}");
    forge.assert_only_real_logins();
    forge.proxy.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn git_pushes_more_than_its_buffer_holds() {
    let Some(forge) = Forge::start(&EVERY_PATH, None).await else {
        return;
    };
    forge.push_random("app", 20 << 20).await.unwrap();
    let url = "https://localhost/team/app.git";
    forge
        .must("", ORDINARY_HELPER, &["clone", "-q", url, "again"])
        .await;
    let sent = std::fs::read(forge.dir.path().join("app/large")).unwrap();
    let received = std::fs::read(forge.dir.path().join("again/large")).unwrap();
    assert!(sent == received);
    forge.assert_only_real_logins();
    forge.proxy.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn git_cannot_push_more_than_the_limit() {
    let Some(forge) = Forge::start(&EVERY_PATH, Some(3 << 20)).await else {
        return;
    };
    forge.push_random("within", 2 << 20).await.unwrap();
    let output = forge.push_random("over", 4 << 20).await.unwrap_err();
    assert!(output.contains("413"), "{output}");
    forge.proxy.shutdown().await;
}
