//! Attempts to get a GraphQL operation past a rule that doesn't allow it.

use super::plan::*;
use super::server::*;
use super::upload_tests::connect_to;
use super::*;
use serde_json::{Value, json};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt};

const RULE: &str = r#"
[[rules]]
secret = "TOKEN"
placeholder = "placeholder"
domain = "localhost"
methods = ["POST"]
paths = ["/graphql"]
graphql = { queries = ["viewer", "repository"], mutations = ["createPullRequest"] }
"#;

/// Another rule for the same credential, that allows any request
const LOOSE: &str = r#"
[[rules]]
secret = "TOKEN"
placeholder = "placeholder"
domain = "localhost"
"#;

pub(super) fn config(rules: &str) -> ProxyConfig {
    let text = format!("audit = false\nallow_private = [\"127.0.0.1\", \"::1\"]\n{rules}");
    toml_edit::de::from_str(&text).unwrap()
}

fn plan(rules: &str) -> Result<ProxyPlan> {
    let values = [("TOKEN", "real-token"), ("OTHER", "real-other")]
        .map(|(name, value)| (name.to_string(), value.to_string()));
    ProxyPlan::new(&config(rules), &values.into())
}

/// What the client got, and the head and body that reached the server, if any
pub(super) struct Outcome {
    pub(super) response: String,
    pub(super) received: Option<(String, Vec<u8>)>,
}

impl Outcome {
    #[track_caller]
    pub(super) fn refused(&self, status: u16, reason: &str) {
        let line = format!("HTTP/1.1 {status} ");
        assert!(self.response.starts_with(&line), "{}", self.response);
        assert!(self.response.contains(reason), "{}", self.response);
        assert!(self.received.is_none(), "the server was contacted");
    }

    #[track_caller]
    fn forwarded(&self, body: &[u8]) {
        assert!(self.response.contains("200 OK"), "{}", self.response);
        let (head, received) = self.received.as_ref().unwrap();
        assert!(head.contains("authorization: bearer real-token\r\n"));
        let length = format!("content-length: {}\r\n", body.len());
        assert_eq!(head.matches(&length).count(), 1, "{head}");
        assert!(!head.contains("transfer-encoding"), "{head}");
        assert_eq!(received, body);
    }
}

/// Sends `request` through a proxy with `rules`, as `fnox proxy run` does
async fn exchange(rules: &str, request: &[u8]) -> Outcome {
    exchange_with(plan(rules).unwrap(), request, |_| b"ok".to_vec()).await
}

/// Sends `request` through the proxy of `plan` to a server that answers a
/// request body with what `answer` makes of it
pub(super) async fn exchange_with(
    mut plan: ProxyPlan,
    request: &[u8],
    answer: fn(&[u8]) -> Vec<u8>,
) -> Outcome {
    let authority = CertificateAuthority::new().unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(authority.server_config("localhost").unwrap()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    connect_to(&mut plan, listener.local_addr().unwrap(), &authority);
    let mut upstream = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = BufReader::new(acceptor.accept(stream).await.unwrap());
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            assert_ne!(stream.read_line(&mut head).await.unwrap(), 0);
        }
        let head = head.to_ascii_lowercase();
        let length = head
            .split_once("content-length: ")
            .map_or(0, |(_, rest)| rest.lines().next().unwrap().parse().unwrap());
        let mut body = vec![0; length];
        stream.read_exact(&mut body).await.unwrap();
        let answer = answer(&body);
        let status = format!(
            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n",
            answer.len()
        );
        stream.write_all(status.as_bytes()).await.unwrap();
        stream.write_all(&answer).await.unwrap();
        stream.flush().await.unwrap();
        (head, body)
    });
    let (mut client, mut server) = tokio::io::duplex(4 * 1024 * 1024);
    let run = async {
        client.write_all(request).await.unwrap();
        let proxied = proxy_http_request(&mut server, "localhost", &plan.policy, None).await;
        proxied.unwrap();
        drop(server);
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        response
    };
    let response = tokio::time::timeout(Duration::from_secs(20), run)
        .await
        .expect("timed out");
    // The proxy is done, so the server has the request by now or never does
    let received = tokio::time::timeout(Duration::from_millis(20), &mut upstream);
    let received = received.await.ok().map(|received| received.unwrap());
    upstream.abort();
    Outcome { response, received }
}

fn request_to(target: &str, headers: &str, body: &[u8]) -> Vec<u8> {
    let head = format!(
        "POST {target} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer placeholder\r\n{headers}content-length: {}\r\n\r\n",
        body.len()
    );
    [head.as_bytes(), body].concat()
}

const JSON: &str = "content-type: application/json\r\n";

async fn send(rules: &str, body: &[u8]) -> Outcome {
    exchange(rules, &request_to("/graphql", JSON, body)).await
}

fn document(text: &str) -> Vec<u8> {
    json!({ "query": text }).to_string().into_bytes()
}

/// Checks a body without a connection
fn check(body: &[u8]) -> std::result::Result<Vec<String>, String> {
    let plan = plan(RULE).unwrap();
    let url = reqwest::Url::parse("https://localhost/graphql").unwrap();
    let limits = plan
        .policy
        .graphql_limits("localhost", "POST", &url, &[])
        .unwrap();
    limits
        .check_body(body)
        .map(|operations| operations.labels())
}

#[track_caller]
fn refuses(body: &[u8], reason: &str) {
    let error = check(body).unwrap_err();
    assert!(error.contains(reason), "{error}");
}

const MERGE: &str = "GraphQL mutation 'mergePullRequest' is not allowed";

#[tokio::test]
async fn an_allowed_operation_is_forwarded_byte_for_byte() {
    // Spacing and escapes that writing the JSON again would lose
    let body = br#" { "variables" : {"a":1.0,"b":"\u00e9"}, "query":"mutation M($i: I!) {\n x: createPullRequest(input: $i) { id } }" } "#;
    send(RULE, body).await.forwarded(body);

    // As chunks, from a client that waits to be told to send them
    let split = body.len() / 2;
    let mut request = format!(
        "POST /graphql HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer placeholder\r\n{JSON}expect: 100-continue\r\ntransfer-encoding: chunked\r\n\r\n"
    )
    .into_bytes();
    for piece in [&body[..split], &body[split..]] {
        request.extend(format!("{:x}\r\n", piece.len()).bytes());
        request.extend(piece);
        request.extend(b"\r\n");
    }
    request.extend(b"0\r\n\r\n");
    let outcome = exchange(RULE, &request).await;
    outcome.forwarded(body);
    assert_eq!(outcome.response.matches("100 Continue").count(), 1);
}

#[tokio::test]
async fn an_operation_that_is_not_allowed_never_reaches_the_server() {
    let merge = document("mutation { mergePullRequest(input: {}) { clientMutationId } }");
    send(RULE, &merge).await.refused(403, MERGE);
    // Nor does one hidden by a rule that allows more
    for rules in [format!("{RULE}{LOOSE}"), format!("{LOOSE}{RULE}")] {
        send(&rules, &merge).await.refused(403, MERGE);
    }
}

#[test]
fn names_and_fragments_do_not_hide_a_field() {
    for text in [
        "mutation { createPullRequest: mergePullRequest(input: {}) { id } }",
        "mutation { createPullRequest(input: {}) { id } mergePullRequest(input: {}) { id } }",
        "mutation { createPullRequest(input: {}) { id }, , mergePullRequest }",
        "mutation createPullRequest { mergePullRequest }",
        "mutation { ... { mergePullRequest } }",
        "mutation { ... on Mutation { ... @include(if: true) { mergePullRequest } } }",
        "mutation { ...a } fragment a on Mutation { ...b } fragment b on Mutation { mergePullRequest }",
        "fragment a on Mutation { ...a mergePullRequest } mutation { ...a }",
        // Used by a query first, where the name would mean something else
        "query q { ...a } mutation m { ...a } fragment a on Mutation { mergePullRequest }",
        "mutation { mergePullRequest @skip(if: true) createPullRequest }",
        "mutation($no: Boolean!) { mergePullRequest @include(if: $no) }",
        "mutation @include(if: false) { mergePullRequest }",
        "mutation { # }\n mergePullRequest }",
        "mutation { # }\r\n mergePullRequest }",
        r#"mutation { createPullRequest(a: "} #") { id } mergePullRequest }"#,
    ] {
        let error = check(&document(text)).unwrap_err();
        assert!(
            error == MERGE || error == "GraphQL query 'mergePullRequest' is not allowed",
            "{text}: {error}"
        );
    }
    let query = document("{ createPullRequest }");
    refuses(&query, "GraphQL query 'createPullRequest' is not allowed");
    refuses(&document("{ __schema { types } }"), "'__schema'");
}

#[test]
fn every_operation_in_a_document_is_judged() {
    let text = "query a { viewer { login } } mutation b { mergePullRequest }";
    for selected in ["a", "b", "neither"] {
        let body = json!({ "query": text, "operationName": selected }).to_string();
        refuses(body.as_bytes(), MERGE);
    }
    let text = "query a { viewer { login } } mutation b { createPullRequest }";
    let body = json!({ "query": text, "operationName": "a" }).to_string();
    let operations = check(body.as_bytes()).unwrap();
    assert_eq!(
        operations.iter().collect::<HashSet<_>>(),
        HashSet::from([
            &"query viewer".to_string(),
            &"mutation createPullRequest".to_string()
        ])
    );
}

#[test]
fn documents_that_servers_could_read_differently_are_refused() {
    for (text, reason) in [
        ("subscription { viewer }", "subscriptions"),
        ("{ viewer } subscription { viewer }", "subscriptions"),
        ("{ viewer } type Query { a: Int }", "other than operations"),
        ("fragment a on Query { viewer }", "no operation"),
        ("", "not valid GraphQL"),
        ("{ }", "not valid GraphQL"),
        ("{ viewer", "not valid GraphQL"),
        ("{ viewer } }", "not valid GraphQL"),
        ("{ viewer } mutation", "not valid GraphQL"),
        ("query { viewer } { mergePullRequest", "not valid GraphQL"),
        ("{ viewer ! }", "not valid GraphQL"),
        ("{ viewer ?? }", "not valid GraphQL"),
        ("{ ...missing }", "doesn't define"),
        (
            "{ ...a } fragment a on Query { viewer } fragment a on Query { other }",
            "a fragment twice",
        ),
        (r#"{ viewer(a: """x""") }"#, "block string"),
        // Older versions of graphql-ruby end the first string at `b:"`
        (
            "mutation { createPullRequest(a: \"\\\\\", b: \") { id } mergePullRequest { id } #\") { id }\n }",
            "a backslash",
        ),
        (r#"{ viewer(a: "\"") }"#, "a backslash"),
        ("{ viewer # \r mergePullRequest\n }", "unusual control"),
        (
            "{ viewer # \u{2028} mergePullRequest\n }",
            "unusual control",
        ),
        ("{ viewer # \u{85} mergePullRequest\n }", "unusual control"),
        ("{ viewer\0 }", "unusual control"),
        ("\u{feff}{ viewer }", "unusual control"),
    ] {
        let error = check(&document(text)).unwrap_err();
        assert!(error.contains(reason), "{text:?}: {error}");
    }
}

#[test]
fn only_one_plain_json_object_is_accepted() {
    let allowed = json!({ "query": "{ viewer }" });
    for body in [
        json!({ "query": "{ viewer }", "variables": null, "operationName": null }),
        json!({ "query": "{ viewer }", "variables": { "a": [1, { "b": 2 }] }, "extensions": {} }),
        allowed.clone(),
    ] {
        assert_eq!(
            check(body.to_string().as_bytes()).unwrap(),
            ["query viewer"]
        );
    }
    for (body, reason) in [
        (json!([allowed]), "not one JSON object"),
        (json!([]), "not one JSON object"),
        (json!("{ viewer }"), "not one JSON object"),
        (json!({}), "no document"),
        (json!({ "query": null }), "no document"),
        (json!({ "query": ["{ viewer }"] }), "no document"),
        // Stored on the server, and named by a hash or an ID
        (
            json!({ "extensions": { "persistedQuery": { "sha256Hash": "x" } } }),
            "`extensions`",
        ),
        (
            json!({ "query": "{ viewer }", "extensions": { "persistedQuery": {} } }),
            "`extensions`",
        ),
        (
            json!({ "query": "{ viewer }", "documentId": "1" }),
            "other than",
        ),
        // Some servers ignore the case of a key
        (
            json!({ "query": "{ viewer }", "Query": "mutation { mergePullRequest }" }),
            "other than",
        ),
        (
            json!({ "query": "{ viewer }", "variables": "{}" }),
            "other than",
        ),
    ] {
        let error = check(body.to_string().as_bytes()).unwrap_err();
        assert!(error.contains(reason), "{body}: {error}");
    }
    for body in [
        r#"{"query":"mutation{mergePullRequest}","query":"{viewer}"}"#,
        r#"{"query":"{viewer}","query":"mutation{mergePullRequest}"}"#,
        // The same key, written with an escape
        r#"{"query":"{viewer}","qu\u0065ry":"mutation{mergePullRequest}"}"#,
        r#"{"query":"{viewer}","variables":{"a":1,"a":2}}"#,
        r#"{"query":"{viewer}"}{"query":"mutation{mergePullRequest}"}"#,
        r#"{"query":"{viewer}"} x"#,
        "query=%7Bviewer%7D",
        "",
    ] {
        refuses(body.as_bytes(), "not valid JSON");
    }
    refuses(
        b"{\"query\":\"{viewer}\",\"operationName\":\"\xff\"}",
        "JSON",
    );
    // What is refused is not repeated: it can hold secrets
    let error = check(br#"{"query":{"secret-text":1}}"#).unwrap_err();
    assert!(!error.contains("secret-text"));
}

#[tokio::test]
async fn requests_in_other_forms_are_refused_before_their_body_is_read() {
    let body = document("{ viewer }");
    let json = "content-type: application/json\r\n";
    for (headers, reason) in [
        ("", "content type"),
        ("content-type: application/graphql\r\n", "content type"),
        (
            "content-type: application/x-www-form-urlencoded\r\n",
            "content type",
        ),
        (
            "content-type: multipart/form-data; boundary=x\r\n",
            "content type",
        ),
        (
            "content-type: application/json; charset=utf-16\r\n",
            "content type",
        ),
        (
            "content-type: application/json\r\ncontent-type: application/graphql\r\n",
            "content type",
        ),
        (
            "content-type: application/json\r\ncontent_type: application/graphql\r\n",
            "content type",
        ),
        (
            "content-type: application/json\r\ncontent-encoding: gzip\r\n",
            "compressed",
        ),
        (
            "content-type: application/json\r\nContent_Encoding: br\r\n",
            "compressed",
        ),
    ] {
        let request = request_to("/graphql", headers, &body);
        exchange(RULE, &request).await.refused(403, reason);
    }
    let merge = "mutation%7BmergePullRequest%7D";
    for target in [
        format!("/graphql?query={merge}"),
        "/graphql?operationName=x".to_string(),
        "/graphql?".to_string() + "a",
    ] {
        let request = request_to(&target, json, &body);
        exchange(RULE, &request).await.refused(403, "query string");
    }
    let rules = format!("{RULE}{LOOSE}");
    for method in ["GET", "HEAD", "PUT", "OPTIONS", "QUERY"] {
        let request = format!(
            "{method} /graphql?query={merge} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer placeholder\r\ncontent-length: 0\r\n\r\n"
        );
        let outcome = exchange(&rules, request.as_bytes()).await;
        outcome.refused(403, "not a POST request");
    }
}

#[tokio::test]
async fn large_and_deep_requests_are_refused() {
    let large = document(&format!("{{ viewer }} #{}", "x".repeat(1024 * 1024)));
    let outcome = send(RULE, &large).await;
    outcome.refused(413, "request body is larger than the 1 MiB limit");
    // A chunked body doesn't say how large it is
    let mut chunked = format!(
        "POST /graphql HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer placeholder\r\n{JSON}transfer-encoding: chunked\r\n\r\n"
    )
    .into_bytes();
    for piece in large.chunks(100_000) {
        chunked.extend(format!("{:x}\r\n", piece.len()).bytes());
        chunked.extend(piece);
        chunked.extend(b"\r\n");
    }
    chunked.extend(b"0\r\n\r\n");
    exchange(RULE, &chunked).await.refused(413, "1 MiB limit");
    let small = format!("max_body_bytes = 8\n{RULE}");
    let outcome = send(&small, &document("{ viewer }")).await;
    outcome.refused(413, "8 byte limit");

    for depth in [200, 100_000] {
        let nested = |open: &str, close: &str| {
            format!("{{ viewer{} }}", open.repeat(depth) + &close.repeat(depth))
        };
        for text in [
            nested(" { a", " }"),
            nested("(a: [", "])"),
            nested(" { ... {", " a } }"),
            format!(
                "{{ viewer(a: {}1{}) }}",
                "[".repeat(depth),
                "]".repeat(depth)
            ),
            format!(
                "query($a: {}A{}) {{ viewer }}",
                "[".repeat(depth),
                "]".repeat(depth)
            ),
        ] {
            refuses(&document(&text), "not valid GraphQL");
        }
        let variables = "[".repeat(depth) + &"]".repeat(depth);
        let body = format!(r#"{{"query":"{{viewer}}","variables":{{"a":{variables}}}}}"#);
        refuses(body.as_bytes(), "nested too deeply");
    }
    refuses(
        &document(&format!("{{ {} }}", "viewer ".repeat(20_000))),
        "too large",
    );
}

#[test]
fn many_fragments_are_read_quickly() {
    let mut text = "{ viewer ...f0 ...f0 }".to_string();
    for index in 0..1000 {
        let next = (index + 1) % 1000;
        text += &format!(" fragment f{index} on Query {{ ...f{next} ...f{next} }}");
    }
    assert_eq!(check(&document(&text)).unwrap(), ["query viewer"]);
}

#[tokio::test]
async fn other_spellings_of_the_endpoint_are_limited_too() {
    let rules = format!("{RULE}{LOOSE}");
    let merge = document("mutation { mergePullRequest }");
    for target in [
        "/graphql/",
        "//graphql",
        "/graphq%6C",
        "/graphq%256C",
        "/GraphQL",
        "/graphql/x",
        "/graphql.json",
        "/graphql;x=y",
        "/graphql%20",
        "/graphql%2F",
        "/x%2F..%2Fgraphql",
        // The first segment read as a host
        "//x/graphql",
        "//localhost/graphql",
        // The endpoint, or something else, removed by a dot segment
        "/graphq%6C/..;/x",
        "/graphq%6C/%252e%252e/x",
        "//graphql/..;/x",
        "/x//..;/graphql",
        "/x%5Cgraphql",
        "/graphql%23x",
        "/graphql%00x",
        "/graphql%3Bx",
    ] {
        let outcome = exchange(&rules, &request_to(target, JSON, &merge)).await;
        outcome.refused(403, MERGE);
    }
    // Others are not, and their bodies are still passed on as they arrive
    for target in [
        "/graphqlx",
        "/repos/graphql/x",
        "/",
        "/repos/a/b/",
        "/repos/a/b/compare/main...x%2Fy",
        "/repos/a/b/labels/c%23%20%3F",
    ] {
        let outcome = exchange(&rules, &request_to(target, "", b"anything")).await;
        assert_eq!(outcome.received.unwrap().1, b"anything", "{target}");
    }
    // Another operation can be in the URL, so an allowed body isn't enough
    let allowed = document("{ viewer }");
    let hidden = "query=mutation%7BmergePullRequest%7D";
    for header in ["X-Original-URL", "x_rewrite_url"] {
        let headers = format!("{JSON}{header}: /graphql?{hidden}\r\n");
        for target in ["/graphql", "/x"] {
            let request = request_to(target, &headers, &allowed);
            let outcome = exchange(&rules, &request).await;
            outcome.refused(403, "a header names another path");
        }
    }
    for mark in ["%3F", "%253f", "/%3F"] {
        let target = format!("/graphql{mark}{hidden}");
        let outcome = exchange(&rules, &request_to(&target, JSON, &allowed)).await;
        outcome.refused(403, "an encoded query string");
    }
    let target = "/%25252525252567raphql";
    let outcome = exchange(&rules, &request_to(target, JSON, &allowed)).await;
    outcome.refused(403, "encoded too many times");
    // Reading is stopped too, if only the looser rule allows the method
    let get = "GET //x/graphql?query=%7Bviewer%7D HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer placeholder\r\n\r\n";
    let outcome = exchange(&rules, get.as_bytes()).await;
    outcome.refused(403, "not a POST request");
}

#[tokio::test]
async fn every_rule_with_a_limit_has_to_allow_the_request() {
    let second = r#"
[[rules]]
secret = "TOKEN"
placeholder = "placeholder"
domain = "localhost"
paths = ["/graph*"]
graphql = { queries = ["*"], mutations = ["addComment"] }
"#;
    let rules = format!("{RULE}{second}");
    let query = document("{ viewer }");
    send(&rules, &query).await.forwarded(&query);
    for (text, field) in [
        ("{ node }", "query 'node'"),
        ("mutation { createPullRequest }", "'createPullRequest'"),
        ("mutation { addComment }", "'addComment'"),
    ] {
        let outcome = send(&rules, &document(text)).await;
        outcome.refused(403, &format!("{field} is not allowed"));
    }
}

#[tokio::test]
async fn a_limit_is_for_one_credential() {
    let other = r#"
[[rules]]
secret = "OTHER"
placeholder = "other-one"
domain = "localhost"
header = "x-key"
"#;
    let rules = format!("{RULE}{other}");
    let merge = document("mutation { mergePullRequest }");
    let with = |login: &str| {
        let request = String::from_utf8(request_to("/graphql", JSON, &merge)).unwrap();
        request
            .replace("authorization: Bearer placeholder", login)
            .into_bytes()
    };
    let outcome = exchange(&rules, &with("x-key: other-one")).await;
    let (head, _) = outcome.received.unwrap();
    assert!(head.contains("x-key: real-other"), "{head}");
    // With both credentials, or none
    let both = with("x-key: other-one\r\nauthorization: Bearer placeholder");
    exchange(&rules, &both).await.refused(403, MERGE);
    exchange(&rules, &with("x-a: b")).await.refused(403, MERGE);
}

#[tokio::test]
async fn a_credential_in_the_url_leaves_no_room_for_another_parameter() {
    let rules = RULE.replace("domain =", "query = \"key\"\ndomain =");
    let request = |target: &str| {
        let request = request_to(target, JSON, &document("{ viewer }"));
        let request = String::from_utf8(request).unwrap();
        request.replace("authorization: Bearer placeholder\r\n", "")
    };
    let outcome = exchange(&rules, request("/graphql?key=placeholder").as_bytes()).await;
    let (head, _) = outcome.received.unwrap();
    assert!(head.starts_with("post /graphql?key=real-token "), "{head}");
    for query in [
        "key=placeholder&query=mutation%7Bx%7D",
        "key=placeholder;query=mutation%7Bx%7D",
        "query=placeholder",
        "key=x",
    ] {
        let request = request(&format!("/graphql?{query}"));
        let outcome = exchange(&rules, request.as_bytes()).await;
        outcome.refused(403, "query string");
    }
}

#[test]
fn a_limit_that_cannot_work_is_an_error() {
    let error = |from: &str, to: &str| {
        assert!(RULE.contains(from));
        match toml_edit::de::from_str::<ProxyConfig>(&RULE.replace(from, to)) {
            Ok(config) => validate_config(&config).unwrap_err().to_string(),
            Err(error) => error.to_string(),
        }
    };
    let list = r#"queries = ["viewer", "repository"], mutations = ["createPullRequest"]"#;
    for (from, to, reason) in [
        ("paths = [\"/graphql\"]", "", "needs the endpoint in paths"),
        ("[\"POST\"]", "[\"GET\"]", "only POST requests"),
        (list, "", "without any queries or mutations"),
        (list, "mutation = [\"a\"]", "unknown field"),
        ("\"viewer\"", "\"get*\"", "invalid GraphQL field name"),
        ("\"viewer\"", "\"a b\"", "invalid GraphQL field name"),
        ("\"viewer\"", "\"\"", "invalid GraphQL field name"),
    ] {
        let error = error(from, to);
        assert!(error.contains(reason), "{error}");
    }
}

#[test]
fn the_log_names_a_limited_number_of_operations() {
    let rules = RULE.replace("\"viewer\"", "\"*\"");
    let plan = plan(&rules).unwrap();
    let url = reqwest::Url::parse("https://localhost/graphql").unwrap();
    let limits = plan
        .policy
        .graphql_limits("localhost", "POST", &url, &[])
        .unwrap();
    let mut text = format!("{{ {} viewer viewer ", "a".repeat(10_000));
    for index in 0..100 {
        text += &format!("f{index} ");
    }
    let labels = limits
        .check_body(&document(&(text + "}")))
        .unwrap()
        .labels();
    assert_eq!(labels[0], format!("query {}...", "a".repeat(64)));
    assert_eq!(labels[1..3], ["query viewer", "query f0"]);
    assert_eq!(labels.last().unwrap(), "82 more");
    assert_eq!(labels.len(), 21);

    // A mutation is named however many queries come with it
    text = "mutation m { createPullRequest } query q {".to_string();
    for index in 0..30 {
        text += &format!("f{index} ");
    }
    let labels = limits
        .check_body(&document(&(text + "}")))
        .unwrap()
        .labels();
    assert_eq!(labels[0], "mutation createPullRequest");
}

/// What gh 2.108.0 sent to a stand-in for GitHub
#[tokio::test]
async fn gh_can_create_and_view_a_pull_request_but_not_merge_it() {
    let rules = r#"
[[rules]]
secret = "TOKEN"
placeholder = "placeholder"
domain = "localhost"
methods = ["POST"]
paths = ["/graphql"]
graphql = { queries = ["__type", "repository"], mutations = ["createPullRequest"] }
"#;
    let mut refused = Vec::new();
    let mut commands = HashSet::new();
    for line in include_str!("testdata/gh-2.108.0.jsonl").lines() {
        let request: Value = serde_json::from_str(line).unwrap();
        let text = |key: &str| request[key].as_str().unwrap().to_string();
        let headers = format!("content-type: {}\r\n", text("content_type"));
        let body = text("body");
        let sent = request_to("/graphql", &headers, body.as_bytes());
        let outcome = exchange(rules, &sent).await;
        commands.insert(text("command"));
        if outcome.received.is_some() {
            outcome.forwarded(body.as_bytes());
        } else {
            let (_, reason) = outcome.response.split_once("\r\n\r\n").unwrap();
            refused.push((text("command"), reason.trim_end().to_string()));
        }
    }
    assert_eq!(commands.len(), 4);
    let disable = "GraphQL mutation 'disablePullRequestAutoMerge' is not allowed";
    assert_eq!(
        refused,
        [
            ("gh pr merge", MERGE),
            ("gh pr merge --disable-auto", disable)
        ]
        .map(|(command, reason)| (command.to_string(), reason.to_string()))
    );
}
