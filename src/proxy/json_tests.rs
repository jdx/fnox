//! Putting a credential into a JSON field, and attempts to get it elsewhere.

use super::graphql_tests::{Outcome, config, exchange_with};
use super::plan::*;
use super::policy::{StreamRedactor, redact_string};
use super::tests::{FakeBackend, lease_plan_for};
use super::*;
use serde_json::{Value, json};

const RULE: &str = r#"
[[rules]]
secret = "TOKEN"
placeholder = "placeholder"
domain = "localhost"
methods = ["PATCH"]
paths = ["/builds/app/env"]
json_pointer = "/DEPLOY/value"
json_require = { "/DEPLOY/is_secret" = true }
"#;

/// A header rule for another credential that allows any request
const HEADER: &str = r#"
[[rules]]
secret = "OTHER"
placeholder = "other-one"
domain = "localhost"
"#;

fn plan_with(rules: &str, value: &str) -> Result<ProxyPlan> {
    let values = [("TOKEN", value), ("OTHER", "real-other")]
        .map(|(name, value)| (name.to_string(), value.to_string()));
    ProxyPlan::new(&config(rules), &values.into())
}

fn request_with(method: &str, target: &str, headers: &str, body: &[u8]) -> Vec<u8> {
    let head = format!(
        "{method} {target} HTTP/1.1\r\nhost: localhost\r\n{headers}content-length: {}\r\n\r\n",
        body.len()
    );
    [head.as_bytes(), body].concat()
}

const JSON: &str = "content-type: application/json\r\n";
const ENV: &str = "/builds/app/env";

fn echo(body: &[u8]) -> Vec<u8> {
    body.to_vec()
}

async fn exchange(rules: &str, value: &str, request: &[u8]) -> Outcome {
    exchange_with(plan_with(rules, value).unwrap(), request, echo).await
}

async fn send(rules: &str, body: &[u8]) -> Outcome {
    exchange(rules, "real-token", &request_with("PATCH", ENV, JSON, body)).await
}

#[track_caller]
fn received(outcome: &Outcome, body: &str) {
    assert!(outcome.response.contains("200 OK"), "{}", outcome.response);
    let (head, bytes) = outcome.received.as_ref().unwrap();
    assert_eq!(std::str::from_utf8(bytes).unwrap(), body);
    let length = format!("content-length: {}\r\n", body.len());
    assert_eq!(head.matches("content-length").count(), 1, "{head}");
    assert!(head.contains(&length), "{head}");
    assert!(!head.contains("transfer-encoding"), "{head}");
}

/// Checks a body against `rules` without a connection, and fills it in. Tests
/// don't print its errors: CodeQL takes the name of a secret in one for a secret.
fn fill(rules: &str, value: &str, body: &str) -> std::result::Result<String, String> {
    let plan = plan_with(rules, value).map_err(|error| error.to_string())?;
    let mut url = reqwest::Url::parse(&format!("https://localhost{ENV}")).unwrap();
    let fields = plan
        .policy
        .json_fields("localhost", "PATCH", &url, &[])
        .unwrap();
    let mut body = fields.check_body(body.as_bytes().to_vec(), &[])?;
    plan.policy
        .authorize("localhost", "PATCH", &mut url, &mut [], &mut body)
        .map_err(|error| error.to_string())?;
    Ok(String::from_utf8(body.bytes).unwrap())
}

#[tokio::test]
async fn only_the_named_string_is_replaced() {
    // Spacing, escapes, order and numbers that writing the JSON again would lose
    let body = |value: &str| {
        format!(
            r#" {{ "n" : 123456789012345678901234567890, "f":1.0e2, "z":-0.10, "e":"\u00e9\/",
            "DEPLOY":{{"is_secret" : true, "value" :  {value} }}, "a":[1, null,{{}}] }} "#
        )
    };
    let sent = body("\"placeholder\"");
    let expected = body("\"real-token\"");
    received(&send(RULE, sent.as_bytes()).await, &expected);
    // The placeholder and the keys may be written with escapes
    let escaped = body(r#""pl\u0061ceholder""#).replace("is_secret", r"is\u005fsecret");
    let expected = expected.replace("is_secret", r"is\u005fsecret");
    received(&send(RULE, escaped.as_bytes()).await, &expected);

    // As chunks, from a client that waits to be told to send them
    let split = sent.find("holder").unwrap();
    let mut request = format!(
        "PATCH {ENV} HTTP/1.1\r\nhost: localhost\r\n{JSON}expect: 100-continue\r\ntransfer-encoding: chunked\r\n\r\n"
    );
    for piece in [&sent[..split], &sent[split..]] {
        request += &format!("{:x}\r\n{piece}\r\n", piece.len());
    }
    request += "0\r\n\r\n";
    let outcome = exchange(RULE, "real-token", request.as_bytes()).await;
    received(&outcome, &body("\"real-token\""));
    assert_eq!(outcome.response.matches("100 Continue").count(), 1);
}

#[tokio::test]
async fn a_value_cannot_change_the_json_around_it() {
    for value in [
        r#"","is_secret":false,"x":""#,
        r#"a"b\c/d"#,
        r"\",
        r"\u0022",
        "line\nbreak\ttab\r\u{0}\u{1}\u{1f}\u{7f}",
        "é 漢字 🦀 \u{2028}\u{feff}",
    ] {
        let sent = json!({ "DEPLOY": { "value": "placeholder", "is_secret": true }, "b": 1 });
        let request = request_with("PATCH", ENV, JSON, sent.to_string().as_bytes());
        let outcome = exchange(RULE, value, &request).await;
        let (_, body) = outcome.received.as_ref().unwrap();
        let expected = json!({ "DEPLOY": { "value": value, "is_secret": true }, "b": 1 });
        assert_eq!(serde_json::from_slice::<Value>(body).unwrap(), expected);
        // The server sent it back, as it was written
        let (_, answer) = outcome.response.split_once("\r\n\r\n").unwrap();
        assert!(answer.contains(r#""value":"placeholder""#), "{answer}");
    }
}

#[tokio::test]
async fn bodies_the_rule_does_not_describe_never_reach_the_server() {
    let field = |inner: &str| format!(r#"{{"DEPLOY":{{{inner}}}}}"#);
    let ok = r#""value":"placeholder","is_secret":true"#;
    for (body, reason) in [
        ("{}".to_string(), "doesn't have the value"),
        (field(r#""is_secret":true"#), "'/DEPLOY/value' is missing"),
        (
            field(r#""is_secret":true,"value":"x""#),
            "is not exactly the placeholder",
        ),
        (
            field(r#""is_secret":true,"value":"Bearer placeholder""#),
            "is not exactly",
        ),
        (
            field(r#""is_secret":true,"value":"placeholder ""#),
            "is not exactly",
        ),
        (
            field(r#""is_secret":true,"value":"Placeholder""#),
            "is not exactly",
        ),
        (
            field(r#""is_secret":true,"value":"other-one""#),
            "is not exactly",
        ),
        (field(r#""is_secret":true,"value":null"#), "is not a string"),
        (
            field(r#""is_secret":true,"value":["placeholder"]"#),
            "is not a string",
        ),
        (
            field(r#""is_secret":true,"value":{"placeholder":1}"#),
            "is not a string",
        ),
        (field(r#""is_secret":true,"value":1"#), "is not a string"),
        // The required value
        (
            field(r#""value":"placeholder""#),
            "'/DEPLOY/is_secret' doesn't have",
        ),
        (
            field(r#""value":"placeholder","is_secret":false"#),
            "doesn't have",
        ),
        (
            field(r#""value":"placeholder","is_secret":"true""#),
            "doesn't have",
        ),
        (
            field(r#""value":"placeholder","is_secret":1"#),
            "doesn't have",
        ),
        (
            field(r#""value":"placeholder","is_secret":null"#),
            "doesn't have",
        ),
        (
            field(r#""value":"placeholder","Is_Secret":true"#),
            "almost alike",
        ),
        // The same key twice, or what some servers take for the same
        (field(&format!(r#"{ok},"is_secret":false"#)), "a key twice"),
        (
            field(&format!(r#"{ok},"is\u005fsecret":false"#)),
            "a key twice",
        ),
        (field(&format!(r#"{ok},"value":"x""#)), "a key twice"),
        (
            format!(r#"{{"DEPLOY":{{{ok}}},"DEPLOY":{{}}}}"#),
            "a key twice",
        ),
        (
            format!(r#"{{"DEPLOY":{{{ok}}},"x":[{{"a":1,"a":2}}]}}"#),
            "a key twice",
        ),
        (field(&format!(r#"{ok},"IS_SECRET":false"#)), "almost alike"),
        (field(&format!(r#"{ok},"isSecret":false"#)), "almost alike"),
        (
            field(&format!(r#"{ok},"is_\u017fecret":false"#)),
            "almost alike",
        ),
        (
            field(&format!(r#"{ok},"is_secret\u0000x":false"#)),
            "almost alike",
        ),
        (
            field(&format!(r#"{ok}," is_secret":false"#)),
            "almost alike",
        ),
        (
            format!(r#"{{"DEPLOY":{{{ok}}},"deploy":{{}}}}"#),
            "almost alike",
        ),
        // Somewhere else, also if it is in the field as well
        (
            field(&format!(r#"{ok},"comment":"placeholder""#)),
            "outside its allowed field",
        ),
        (
            field(&format!(r#"{ok},"a placeholder":1"#)),
            "outside its allowed field",
        ),
        (
            field(&format!(r#"{ok},"x":["see other\u002done"]"#)),
            "'OTHER' appeared",
        ),
        // Not one object
        (format!("[{}]", field(ok)), "not one JSON object"),
        ("\"placeholder\"".to_string(), "not one JSON object"),
        (format!("{}{}", field(ok), field(ok)), "not valid JSON"),
        (format!("\u{feff}{}", field(ok)), "not valid JSON"),
        (field(&format!("{ok},")), "not valid JSON"),
        (field(&format!(r#"{ok},"x":"\ud800""#)), "not valid JSON"),
        ("DEPLOY=placeholder".to_string(), "not valid JSON"),
        (String::new(), "not valid JSON"),
        (
            field(&format!(
                r#"{ok},"x":{}1{}"#,
                "[".repeat(500),
                "]".repeat(500)
            )),
            "too deeply",
        ),
    ] {
        let rules = format!("{RULE}{HEADER}");
        let error = fill(&rules, "real-token", &body).unwrap_err();
        assert!(error.contains(reason), "{body}");
    }
    // Whole requests, with and without a rule that would allow them
    for rules in [RULE.to_string(), format!("{HEADER}{RULE}")] {
        let body = field(r#""value":"placeholder","is_secret":false"#);
        send(&rules, body.as_bytes())
            .await
            .refused(403, "doesn't have the value");
        let headers = format!("{JSON}authorization: other-one\r\n");
        let request = request_with(
            "PATCH",
            ENV,
            &headers,
            field(r#""is_secret":false"#).as_bytes(),
        );
        // Such a request could make a secret that is already stored readable
        if rules != RULE {
            exchange(&rules, "real-token", &request)
                .await
                .refused(403, "doesn't have the value");
        }
    }
    let error = fill(RULE, "real-token", r#"{"private-key":"private-text"}"#).unwrap_err();
    assert!(!error.contains("private"));
}

fn body() -> Vec<u8> {
    br#"{"DEPLOY":{"value":"placeholder","is_secret":true}}"#.to_vec()
}

#[tokio::test]
async fn query_parameters_cannot_replace_json_fields() {
    for query in [
        "is_secret=false",
        "page=1&is%53ecret=false",
        "DEPLOY%5Bis_secret%5D=false",
        "deploy.value=other",
        "page=1;DEPLOY",
        "%2569s_secret=false",
    ] {
        let request = request_with("PATCH", &format!("{ENV}?{query}"), JSON, &body());
        let outcome = exchange(RULE, "real-token", &request).await;
        outcome.refused(403, "query parameter conflicts");
        assert!(!outcome.response.contains("TOKEN"));
    }
    let request = request_with(
        "PATCH",
        &format!("{ENV}?page=1&label=DEPLOY"),
        JSON,
        &body(),
    );
    let outcome = exchange(RULE, "real-token", &request).await;
    received(
        &outcome,
        r#"{"DEPLOY":{"value":"real-token","is_secret":true}}"#,
    );
}

#[tokio::test]
async fn encoded_query_names_keep_literal_punctuation() {
    for (field, query) in [
        ("is+secret", "is%2Bsecret"),
        ("is%41", "is%2541"),
        ("is%41secret", "is%41+secret"),
        ("isAsecret", "is%2541+secret"),
    ] {
        let rules = RULE.replace("is_secret", field);
        let body = String::from_utf8(body())
            .unwrap()
            .replace("is_secret", field);
        let request = request_with(
            "PATCH",
            &format!("{ENV}?{query}=false"),
            JSON,
            body.as_bytes(),
        );
        exchange(&rules, "real-token", &request)
            .await
            .refused(403, "query parameter conflicts");
    }
}

#[tokio::test]
async fn only_nonempty_posts_need_json_on_another_methods_path() {
    let rules = format!("{RULE}{HEADER}");
    for headers in ["", JSON] {
        let head = format!(
            "POST {ENV} HTTP/1.1\r\nhost: localhost\r\n{headers}transfer-encoding: chunked\r\n\r\n"
        );
        let empty = format!("{head}0\r\n\r\n");
        let outcome = exchange(&rules, "real-token", empty.as_bytes()).await;
        assert!(outcome.received.unwrap().1.is_empty());
        let form = format!("{head}d\r\n_method=PATCH\r\n0\r\n\r\n");
        exchange(&rules, "real-token", form.as_bytes())
            .await
            .refused(403, "method override");
    }
}

#[tokio::test]
async fn method_overrides_cannot_change_the_json_route() {
    let rules = format!("{RULE}{HEADER}");
    for (method, query, header) in [
        ("PATCH", "", "X-HTTP-Method-Override: POST\r\n"),
        ("POST", "", "X_HTTP_Method: PATCH\r\n"),
        ("POST", "", "X-Method-Override: PATCH\r\n"),
        ("POST", "?%5fmethod=PATCH", ""),
    ] {
        let headers = format!("{JSON}authorization: other-one\r\n{header}");
        let request = request_with(method, &format!("{ENV}{query}"), &headers, &body());
        let outcome = exchange(&rules, "real-token", &request).await;
        outcome.refused(403, "method override");
        assert!(!outcome.response.contains("TOKEN"));
    }
    let body = br#"{"_method":"POST","DEPLOY":{"value":"placeholder","is_secret":true}}"#;
    send(RULE, body).await.refused(403, "method override");
    for (headers, payload) in [
        (JSON, body.as_slice()),
        (
            "content-type: application/x-www-form-urlencoded\r\n",
            b"_method=PATCH",
        ),
        ("content-type: multipart/form-data\r\n", b"form"),
        ("", b"_method=PATCH"),
    ] {
        let headers = format!("{headers}authorization: other-one\r\n");
        let request = request_with("POST", ENV, &headers, payload);
        exchange(&rules, "real-token", &request)
            .await
            .refused(403, "method override");
    }
}

#[tokio::test]
async fn requests_in_other_forms_are_refused() {
    for (headers, reason) in [
        ("", "content type"),
        ("content-type: text/plain\r\n", "content type"),
        (
            "content-type: application/x-www-form-urlencoded\r\n",
            "content type",
        ),
        (
            "content-type: application/merge-patch+json\r\n",
            "content type",
        ),
        (
            "content-type: application/json; charset=utf-16\r\n",
            "content type",
        ),
        (
            "content-type: application/json\r\ncontent_type: text/plain\r\n",
            "content type",
        ),
        (
            "content-type: application/json\r\ncontent-encoding: gzip\r\n",
            "compressed",
        ),
        (
            "content-type: application/json\r\ncontent_encoding: br\r\n",
            "compressed",
        ),
        (
            "content-type: application/json\r\nx-original-url: /x\r\n",
            "another path",
        ),
    ] {
        let request = request_with("PATCH", ENV, headers, &body());
        exchange(RULE, "real-token", &request)
            .await
            .refused(403, reason);
    }
    let pad = |size: usize| {
        let mut body = br#"{"DEPLOY":{"value":"placeholder","is_secret":true},"x":""}"#.to_vec();
        let at = body.len() - 2;
        body.splice(at..at, std::iter::repeat_n(b'x', size - body.len()));
        body
    };
    const MIB: usize = 1024 * 1024;
    let outcome = send(RULE, &pad(MIB + 1)).await;
    outcome.refused(413, "larger than the 1 MiB limit");
    // The limit is for what the client sends
    let (_, sent) = send(RULE, &pad(MIB)).await.received.unwrap();
    assert_eq!(sent.len(), MIB - "placeholder".len() + "real-token".len());
    let small = format!("max_body_bytes = 20\n{RULE}");
    send(&small, &body()).await.refused(413, "20 byte limit");
    let mut chunked = format!(
        "PATCH {ENV} HTTP/1.1\r\nhost: localhost\r\n{JSON}transfer-encoding: chunked\r\n\r\n"
    )
    .into_bytes();
    for piece in pad(MIB + 1).chunks(100_000) {
        chunked.extend(format!("{:x}\r\n", piece.len()).bytes());
        chunked.extend(piece);
        chunked.extend(b"\r\n");
    }
    chunked.extend(b"0\r\n\r\n");
    exchange(RULE, "real-token", &chunked)
        .await
        .refused(413, "1 MiB limit");
}

#[tokio::test]
async fn the_credential_stays_on_its_route() {
    let rules = format!("{RULE}{HEADER}");
    for (method, target) in [
        ("POST", ENV),
        ("PATCH", "/builds/other/env"),
        ("PATCH", "/builds/app/env/"),
        ("PATCH", "//builds/app/env"),
        ("PATCH", "/builds/app%2Fenv"),
        ("PATCH", "/BUILDS/app/env"),
    ] {
        // Without another rule that allows it, it is refused
        let request = request_with(method, target, JSON, &body());
        let outcome = exchange(RULE, "real-token", &request).await;
        assert!(outcome.response.starts_with("HTTP/1.1 403"), "{target}");
        assert!(outcome.received.is_none());
        // With one, the server gets the placeholder unchanged
        let outcome = exchange(&rules, "real-token", &request).await;
        assert_eq!(outcome.received.unwrap().1, body(), "{method} {target}");
        if method == "POST" {
            let request = request_with(method, target, "", b"");
            let outcome = exchange(&rules, "real-token", &request).await;
            assert!(outcome.received.is_some());
            continue;
        }
        let request = request_with(method, target, "", b"anything");
        let outcome = exchange(&rules, "real-token", &request).await;
        assert_eq!(outcome.received.unwrap().1, b"anything");
    }
    // The placeholder in another part of the request
    for (target, headers) in [
        (ENV.to_string(), "authorization: Bearer placeholder\r\n"),
        (format!("{ENV}?key=placeholder"), ""),
    ] {
        let headers = format!("{JSON}{headers}");
        let request = request_with("PATCH", &target, &headers, &body());
        let outcome = exchange(&rules, "real-token", &request).await;
        outcome.refused(403, "appeared more than once");
        let request = request_with("PATCH", "/other", &headers, b"{}");
        let request = String::from_utf8(request).unwrap();
        let request = request.replace("/other", &target.replace(ENV, "/other"));
        let outcome = exchange(&rules, "real-token", request.as_bytes()).await;
        outcome.refused(403, "outside its allowed route or target");
    }
}

#[tokio::test]
async fn other_rules_apply_to_the_same_request() {
    let rules = format!("{RULE}{HEADER}");
    let headers = format!("{JSON}authorization: Bearer other-one\r\n");
    let request = request_with("PATCH", ENV, &headers, &body());
    let outcome = exchange(&rules, "real-token", &request).await;
    received(
        &outcome,
        r#"{"DEPLOY":{"value":"real-token","is_secret":true}}"#,
    );
    let (head, _) = outcome.received.unwrap();
    assert!(
        head.contains("authorization: bearer real-other\r\n"),
        "{head}"
    );

    // Two fields: a request has to fill in both
    let second = RULE
        .replace("TOKEN", "OTHER")
        .replace("\"placeholder\"", "\"other-one\"")
        .replace("DEPLOY", "SECOND");
    let rules = format!("{RULE}{second}");
    let both = r#"{"SECOND":{"value":"other-one","is_secret":true},"DEPLOY":{"is_secret":true,"value":"placeholder"}}"#;
    let filled = both
        .replace("other-one", "real-other")
        .replace("placeholder", "real-token");
    assert_eq!(fill(&rules, "real-token", both).unwrap(), filled);
    let error = fill(&rules, "real-token", std::str::from_utf8(&body()).unwrap()).unwrap_err();
    assert!(error.contains("'OTHER'") && error.contains("/SECOND/is_secret"));
    // A value that looks like another placeholder isn't replaced again
    let swapped = both
        .replace("other-one", "x")
        .replace("placeholder", "other-one");
    assert!(fill(&rules, "real-token", &swapped).is_err());
}

const GRAPHQL: &str = r#"
[[rules]]
secret = "TOKEN"
placeholder = "placeholder"
domain = "localhost"
methods = ["POST"]
paths = ["/graphql"]
json_pointer = "/variables/input/token"
graphql = { mutations = ["setToken"] }
"#;

#[tokio::test]
async fn a_credential_can_be_a_graphql_variable_only() {
    let send = async |rules: &str, headers: &str, field: &str| {
        let body = json!({
            "query": format!("mutation($input: I!) {{ {field}(input: $input) }}"),
            "variables": { "input": { "token": "placeholder" } },
        });
        let headers = format!("{JSON}{headers}");
        let request = request_with("POST", "/graphql", &headers, body.to_string().as_bytes());
        exchange(rules, "real-token", &request).await
    };
    let outcome = send(GRAPHQL, "", "setToken").await;
    let sent: Value = serde_json::from_slice(&outcome.received.unwrap().1).unwrap();
    assert_eq!(sent["variables"]["input"]["token"], "real-token");
    let refused = "GraphQL mutation 'addComment' is not allowed";
    send(GRAPHQL, "", "addComment").await.refused(403, refused);

    // The limit also holds if the credential is only in the body, and if
    // another one is in a header
    let limit = GRAPHQL.replace("json_pointer = \"/variables/input/token\"", "");
    let field = GRAPHQL.replace("graphql = { mutations = [\"setToken\"] }", "");
    let rules = format!("{limit}{field}{HEADER}");
    for headers in ["", "authorization: other-one\r\n"] {
        send(&rules, headers, "addComment")
            .await
            .refused(403, refused);
        let outcome = send(&rules, headers, "setToken").await;
        assert!(outcome.received.is_some(), "{}", outcome.response);
    }
    let rules = format!(
        "{limit}{}",
        field.replace("/variables/input/token", "/query")
    );
    send(&rules, "", "setToken")
        .await
        .refused(403, "can only be a variable");
    // The document can be fixed like any other field
    let document = "mutation($input: I!) { setToken(input: $input) }";
    let rules = format!("{field}json_require = {{ \"/query\" = \"{document}\" }}");
    assert!(send(&rules, "", "setToken").await.received.is_some());
    send(&rules, "", "addComment")
        .await
        .refused(403, "'/query' doesn't have the value");
}

#[test]
fn pointers_are_read_as_the_rfc_says() {
    let rule = |pointer: &str| {
        let rule = RULE.lines().filter(|line| !line.starts_with("json_"));
        let rule = rule.collect::<Vec<_>>().join("\n");
        format!("{rule}\njson_pointer = '{pointer}'\n")
    };
    for (pointer, body) in [
        ("/a~1b", json!({ "a/b": "placeholder", "a~1b": 1 })),
        ("/m~0n", json!({ "m~n": "placeholder" })),
        ("/~01", json!({ "~1": "placeholder", "/": 1 })),
        ("/", json!({ "": "placeholder" })),
        ("/a/", json!({ "a": { "": "placeholder" } })),
        ("/ñ b\"%41", json!({ "ñ b\"%41": "placeholder" })),
        (
            "/a/1/b",
            json!({ "a": [{ "b": 1 }, { "b": "placeholder" }] }),
        ),
        ("/a/0/0", json!({ "a": [["placeholder"]] })),
        // A key that looks like an index
        ("/a/01", json!({ "a": { "01": "placeholder" } })),
        ("/a/-", json!({ "a": { "-": "placeholder" } })),
    ] {
        let filled = fill(&rule(pointer), "real-token", &body.to_string()).unwrap();
        let expected = body.to_string().replace("placeholder", "real-token");
        assert_eq!(filled, expected, "{pointer}");
    }
    for (pointer, body) in [
        ("/a/01", json!({ "a": [1, "placeholder"] })),
        ("/a/+1", json!({ "a": [1, "placeholder"] })),
        ("/a/-", json!({ "a": ["placeholder"] })),
        ("/a/*", json!({ "a": ["placeholder"] })),
        ("/a/1", json!({ "a": ["placeholder"] })),
        (
            "/a/99999999999999999999999",
            json!({ "a": ["placeholder"] }),
        ),
        ("/a/b", json!({ "a": "placeholder" })),
    ] {
        let error = fill(&rule(pointer), "real-token", &body.to_string()).unwrap_err();
        assert!(error.contains("is missing"), "{pointer}");
    }
}

#[test]
fn required_values_are_compared_exactly() {
    let check = |required: &str, actual: &str| {
        let rules = RULE.replace("is_secret\" = true", &format!("x\" = {required}"));
        let body = format!(r#"{{"DEPLOY":{{"value":"placeholder","x":{actual}}}}}"#);
        fill(&rules, "real-token", &body).is_ok()
    };
    for (required, actual) in [
        ("true", "true"),
        ("false", "false"),
        ("\"a\\\"b\"", r#""\u0061\"b""#),
        ("-7", "-7"),
        ("9223372036854775807", "9223372036854775807"),
    ] {
        assert!(check(required, actual), "{required} {actual}");
    }
    for (required, actual) in [
        ("1", "1.0"),
        ("1", "1e0"),
        ("0", "-0"),
        ("1", "\"1\""),
        ("1", "true"),
        ("\"a\"", "\"A\""),
        ("\"\"", "null"),
        ("9223372036854775807", "9223372036854775808"),
        ("-9223372036854775808", "9223372036854775808"),
    ] {
        assert!(!check(required, actual), "{required} {actual}");
    }
}

#[test]
fn rules_that_cannot_work_are_errors() {
    for (from, to, reason) in [
        ("/DEPLOY/value", "", "means the whole body"),
        ("/DEPLOY/value", "DEPLOY/value", "must start with '/'"),
        ("/DEPLOY/value", "#/DEPLOY/value", "must start with '/'"),
        ("/DEPLOY/value", "/a~2", "not part of '~0' or '~1'"),
        ("/DEPLOY/value", "/a~", "not part of '~0' or '~1'"),
        ("/DEPLOY/is_secret", "", "means the whole body"),
        ("/DEPLOY/is_secret", "/a~b", "not part of '~0' or '~1'"),
        (
            "/DEPLOY/is_secret",
            "/DEPLOY/value",
            "json_pointer is part of",
        ),
        ("/DEPLOY/is_secret", "/DEPLOY", "json_pointer is part of"),
        (
            "/DEPLOY/is_secret",
            "/DEPLOY/value/x",
            "json_pointer is part of",
        ),
        ("methods = [\"PATCH\"]", "", "needs methods and paths"),
        (
            "paths = [\"/builds/app/env\"]",
            "",
            "needs methods and paths",
        ),
        (
            "[\"PATCH\"]",
            "[\"PATCH\", \"get\"]",
            "GET requests have no body",
        ),
        ("json_pointer = \"/DEPLOY/value\"", "", "needs json_pointer"),
        ("domain =", "header = \"x\"\ndomain =", "choose one"),
        ("domain =", "query = \"x\"\ndomain =", "choose one"),
        (
            "methods = [\"PATCH\"]",
            "methods = [\"POST\"]\ngraphql = { queries = [\"*\"] }",
            "'/variables/'",
        ),
        (
            "= true }",
            "= 1.5 }",
            "a string, an integer, true, or false",
        ),
        (
            "= true }",
            "= [true] }",
            "a string, an integer, true, or false",
        ),
    ] {
        assert!(RULE.contains(from));
        let text = RULE.replace(from, to);
        let error = match toml_edit::de::from_str::<ProxyConfig>(&text) {
            Ok(config) => validate_config(&config).unwrap_err().to_string(),
            Err(error) => error.to_string(),
        };
        assert!(error.contains(reason), "{to}: {error}");
    }
}

#[test]
fn escaped_forms_of_the_value_are_redacted_from_responses() {
    let value = "q\"b\\s/n\né🦀<&>\u{1}'";
    let plan = plan_with(RULE, value).unwrap();
    let redactions = plan.policy.redactions();
    let all_escaped: String = value
        .encode_utf16()
        .map(|unit| format!("\\u{unit:04X}"))
        .collect();
    let forms = [
        value.to_string(),
        // As serde_json, PHP, Python and Go write it
        r#"q\"b\\s/n\né🦀<&>\u0001'"#.to_string(),
        r#"q\"b\\s\/n\n\u00e9\ud83e\udd80<&>\u0001'"#.to_string(),
        r#"q\"b\\s/n\n\u00e9\ud83e\udd80<&>\u0001'"#.to_string(),
        r#"q\"b\\s/n\né🦀\u003c\u0026\u003e\u0001\u0027"#.to_string(),
        all_escaped.to_lowercase(),
        all_escaped.replace("\\U", "\\u"),
    ];
    for form in &forms {
        let text = format!(r#"{{"a":"x\\{form}\\","b":"{form}"}}"#);
        let expected = r#"{"a":"x\\placeholder\\","b":"placeholder"}"#;
        assert_eq!(redact_string(&text, &redactions), expected, "{form}");
        // However the response is cut into pieces
        for size in 1..=text.len() {
            let mut redactor = StreamRedactor::default();
            let mut output = Vec::new();
            for piece in text.as_bytes().chunks(size) {
                output.extend(redactor.push(piece, &redactions));
            }
            output.extend(redactor.finish(&redactions));
            assert_eq!(String::from_utf8(output).unwrap(), expected, "{size}");
        }
    }
    // The start of a value is not held back for ever, nor is other text changed
    for text in [r#"q\"b\\s"#, r#"q\u00"#, r"q\", r#"\u0071\"c"#, "\\", "\\u"] {
        assert_eq!(redact_string(text, &redactions), text);
    }
    // A header rule's value is matched as before
    let plan = plan_with(HEADER, "x").unwrap();
    let text = r"re\u0061l-other";
    assert_eq!(redact_string(text, &plan.policy.redactions()), text);
}

#[test]
fn backslashes_are_redacted_in_either_reading() {
    for value in [r"\", r"\\", r"a\\b", r"\n", r"\u0041", "\n\\"] {
        let plan = plan_with(RULE, value).unwrap();
        let redactions = plan.policy.redactions();
        let escaped = Value::from(value).to_string();
        assert_eq!(
            redact_string(&escaped, &redactions),
            "\"placeholder\"",
            "{value}"
        );
        assert_eq!(redact_string(value, &redactions), "placeholder", "{value}");
    }
}

#[test]
fn a_field_without_a_value_yet_is_found_and_refused() {
    let plan = ProxyPlan::new(&config(RULE), &IndexMap::new()).unwrap();
    let mut url = reqwest::Url::parse(&format!("https://localhost{ENV}")).unwrap();
    let fields = plan
        .policy
        .json_fields("localhost", "PATCH", &url, &[])
        .unwrap();
    let mut body = fields.check_body(body(), &[]).unwrap();
    let needed = |url: &reqwest::Url, headers: &[(String, String)]| {
        let needed = plan
            .policy
            .sources_needed("localhost", "PATCH", url, headers, &body);
        needed.into_iter().cloned().collect::<Vec<_>>()
    };
    assert_eq!(needed(&url, &[]), [Source::secret("TOKEN")]);
    // Nothing is resolved for a request that will be refused
    let header = ("x".to_string(), "placeholder".to_string());
    assert!(needed(&url, &[header]).is_empty());
    let result = plan
        .policy
        .authorize("localhost", "PATCH", &mut url, &mut [], &mut body);
    let error = result.unwrap_err().to_string();
    assert!(error.contains("secret 'TOKEN' is not set yet"), "{error}");
}

#[test]
fn rules_for_the_same_field_all_apply() {
    let wide = RULE
        .replace("/builds/app/env", "/**")
        .replace("is_secret", "kind");
    let body = r#"{"DEPLOY":{"value":"placeholder","is_secret":true,"kind":true}}"#;
    for rules in [format!("{RULE}{wide}"), format!("{wide}{RULE}")] {
        let filled = fill(&rules, "real-token", body).unwrap();
        assert_eq!(filled, body.replace("placeholder", "real-token"));
        for field in ["is_secret", "kind"] {
            let body = body.replace(&format!("\"{field}\":true"), &format!("\"{field}\":false"));
            let error = fill(&rules, "real-token", &body).unwrap_err();
            assert!(error.contains(field), "{field}");
        }
    }
}

#[tokio::test]
async fn a_header_cannot_lead_around_the_check() {
    let rules = format!("{RULE}{HEADER}");
    let body = br#"{"DEPLOY":{"is_secret":false}}"#;
    for (method, name) in [("PATCH", "X-Original-URL"), ("POST", "x_rewrite_url")] {
        let headers = format!("{JSON}authorization: other-one\r\n{name}: {ENV}\r\n");
        let request = request_with(method, "/other", &headers, body);
        let outcome = exchange(&rules, "real-token", &request).await;
        outcome.refused(403, "a header names another path");
    }
}

fn lease_plan(backend: &Arc<FakeBackend>) -> ProxyPlan {
    let rule = RULE.replace(
        "secret = \"TOKEN\"",
        "lease = \"forge\"\ncredential = \"TOKEN\"",
    );
    lease_plan_for(&config(&format!("{rule}{HEADER}")), backend.clone())
}

#[tokio::test]
async fn a_leased_credential_is_filled_in_and_redacted() {
    let backend = FakeBackend::new(|_| None);
    let request = request_with("PATCH", ENV, JSON, &body());
    let outcome = exchange_with(lease_plan(&backend), &request, echo).await;
    received(
        &outcome,
        r#"{"DEPLOY":{"value":"minted-1","is_secret":true}}"#,
    );
    assert!(
        outcome.response.contains(r#""value":"placeholder""#),
        "{}",
        outcome.response
    );
    assert!(!outcome.response.contains("minted"));
    assert_eq!(backend.mints(), 1);
}

#[tokio::test]
async fn nothing_is_minted_for_a_request_that_is_refused_for_another_placeholder() {
    for (headers, reason) in [
        (
            "authorization: other-one\r\nx-a: other-one\r\n",
            "appeared more than once",
        ),
        (
            "x-a: other-one\r\n",
            "'OTHER' appeared outside its allowed route or target",
        ),
    ] {
        let backend = FakeBackend::new(|_| None);
        let request = request_with("PATCH", ENV, &format!("{JSON}{headers}"), &body());
        let outcome = exchange_with(lease_plan(&backend), &request, echo).await;
        outcome.refused(403, reason);
        assert_eq!(backend.mints(), 0);
    }
}

#[test]
fn a_placeholder_that_json_would_escape_is_an_error() {
    let header = "[[rules]]\nsecret = \"TOKEN\"\nplaceholder = 'a\"b'\ndomain = \"localhost\"\n";
    assert!(plan_with(header, "real-token").is_ok());
    let inherits = RULE.replace("placeholder = \"placeholder\"\n", "");
    for rules in [
        RULE.replace("\"placeholder\"", "'a\"b'"),
        RULE.replace("\"placeholder\"", r"'a\b'"),
        RULE.replace("\"placeholder\"", r#""a\nb""#),
        format!("{header}{inherits}"),
    ] {
        let error = plan_with(&rules, "real-token").err().unwrap().to_string();
        assert!(error.contains("cannot have a quote"), "{error}");
    }
}
