use super::plan::*;
use super::server::*;
use super::*;
use crate::config::ProxyRule;
use tokio::io::AsyncReadExt;

fn config() -> ProxyConfig {
    ProxyConfig {
        egress: ProxyEgress::Strict,
        audit: false,
        rules: vec![ProxyRule {
            machines: Vec::new(),
            optional: false,
            dormant: false,
            secret: Some("GITHUB_TOKEN".to_string()),
            lease: None,
            credential: None,
            domain: "api.github.com".to_string(),
            env: None,
            header: Some("authorization".to_string()),
            query: None,
            json_pointer: None,
            json_require: Default::default(),
            methods: vec!["GET".to_string()],
            paths: vec!["/repos/example/**".to_string()],
            allow_encoded_slashes: false,
            graphql: None,
            placeholder: Some("ghp_placeholder".to_string()),
        }],
        ..ProxyConfig::default()
    }
}

fn authorize(
    plan: &ProxyPlan,
    domain: &str,
    method: &str,
    target: &str,
    headers: &mut [(String, String)],
) -> Result<(Vec<String>, String)> {
    let mut url = reqwest::Url::parse(&format!("https://{domain}{target}")).unwrap();
    let injected =
        plan.policy
            .authorize(domain, method, &mut url, headers, &mut JsonBody::default())?;
    Ok((injected, url.to_string()))
}

fn policy() -> ProxyPlan {
    ProxyPlan::new(
        &config(),
        &[("GITHUB_TOKEN".to_string(), "real-token".to_string())]
            .into_iter()
            .collect(),
    )
    .unwrap()
}

#[tokio::test]
async fn proxy_trust_bundle_includes_native_roots_and_session_ca() {
    let running = RunningProxy::start(policy(), ProxyListener::Loopback)
        .await
        .unwrap();
    let bundle = std::fs::read_to_string(running.ca_path()).unwrap();

    assert!(
        bundle.matches("-----BEGIN CERTIFICATE-----").count() > 1,
        "trust bundle must preserve native roots and append the proxy CA"
    );

    running.shutdown().await;
}

#[tokio::test]
async fn malformed_tls_request_receives_http_error() {
    let (mut client, mut server) = tokio::io::duplex(1024);
    let policy = policy().policy;
    let task = tokio::spawn(async move {
        proxy_http_request(&mut server, "api.github.com", &policy, None).await
    });

    client
        .write_all(b"not an HTTP request\r\n\r\n")
        .await
        .unwrap();
    client.shutdown().await.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();

    task.await.unwrap().unwrap();
    assert!(
        response.starts_with(b"HTTP/1.1 400 Bad Request\r\n"),
        "malformed requests should receive a usable HTTP error"
    );
}

async fn proxy_response_to_post_with_limit(body_len: usize, limit: Option<u64>) -> Vec<u8> {
    let (mut client, mut server) = tokio::io::duplex(1024);
    let mut config = config();
    config.max_body_bytes = limit;
    let policy = ProxyPlan::new(
        &config,
        &[("GITHUB_TOKEN".to_string(), "real-token".to_string())]
            .into_iter()
            .collect(),
    )
    .unwrap()
    .policy;
    let task = tokio::spawn(async move {
        proxy_http_request(&mut server, "api.github.com", &policy, None).await
    });
    let head = format!(
        "POST /repos/example/fnox HTTP/1.1\r\nhost: api.github.com\r\ncontent-length: {body_len}\r\n\r\n"
    );
    client.write_all(head.as_bytes()).await.unwrap();
    client.shutdown().await.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    task.await.unwrap().unwrap();
    response
}

#[test]
fn substitutes_only_on_allowed_route_and_header() {
    let plan = policy();
    let mut headers = vec![(
        "Authorization".to_string(),
        "Bearer ghp_placeholder".to_string(),
    )];
    let (injected, _) = authorize(
        &plan,
        "api.github.com",
        "GET",
        "/repos/example/fnox",
        &mut headers,
    )
    .unwrap();
    assert_eq!(injected, ["GITHUB_TOKEN"]);
    assert_eq!(headers[0].1, "Bearer real-token");
}

#[test]
fn rejects_placeholder_on_wrong_method() {
    let plan = policy();
    let mut headers = vec![(
        "Authorization".to_string(),
        "Bearer ghp_placeholder".to_string(),
    )];
    assert!(
        authorize(
            &plan,
            "api.github.com",
            "DELETE",
            "/repos/example/fnox",
            &mut headers,
        )
        .is_err()
    );
}

#[test]
fn rejects_placeholder_in_another_header() {
    let plan = policy();
    let mut headers = vec![("X-Leak".to_string(), "ghp_placeholder".to_string())];
    assert!(
        authorize(
            &plan,
            "api.github.com",
            "GET",
            "/repos/example/fnox",
            &mut headers
        )
        .is_err()
    );
}

#[test]
fn redacts_reflected_values() {
    let mut body = b"token=real-token".to_vec();
    redact_values(&mut body, &policy().policy.redactions());
    assert_eq!(body, b"token=ghp_placeholder");
}

#[test]
fn redacts_overlapping_values_without_scanning_placeholders() {
    let mut config = config();
    config.rules[0].placeholder = Some("placeholder-with-token".to_string());
    config.rules.push(ProxyRule {
        machines: Vec::new(),
        optional: false,
        dormant: false,
        secret: Some("SHORT_TOKEN".to_string()),
        lease: None,
        credential: None,
        domain: "api.github.com".to_string(),
        env: None,
        header: Some("x-api-key".to_string()),
        query: None,
        json_pointer: None,
        json_require: Default::default(),
        methods: vec![],
        paths: vec![],
        allow_encoded_slashes: false,
        graphql: None,
        placeholder: Some("short-placeholder".to_string()),
    });
    let values = [
        ("GITHUB_TOKEN".to_string(), "real-token".to_string()),
        ("SHORT_TOKEN".to_string(), "token".to_string()),
    ]
    .into_iter()
    .collect();
    let plan = ProxyPlan::new(&config, &values).unwrap();
    let mut body = b"real-token token".to_vec();

    redact_values(&mut body, &plan.policy.redactions());

    assert_eq!(
        body, b"placeholder-with-token short-placeholder",
        "the longer value must match first and replacements must not be rescanned"
    );
}

#[test]
fn rejects_rewritable_paths() {
    assert!(has_rewritable_path("/repos/example/../another/private"));
    assert!(has_rewritable_path("/repos/example/%2E%2e/another/private"));
    assert!(has_rewritable_path("/repos/example\\another"));
    assert!(!has_rewritable_path("/repos/example/fnox?dot=.."));
    assert!(!has_rewritable_path("/api/v4/projects/group%2Fproject"));
}

const ENCODED_PATHS: [&str; 4] = [
    "/repos/example/group%2Fproject",
    "/repos/example/group%5cproject",
    "/repos/example/job/feat%252FABC-123/api/json",
    "/repos/example/%252e%252e/another/private",
];

fn github_headers() -> Vec<(String, String)> {
    vec![(
        "Authorization".to_string(),
        "Bearer ghp_placeholder".to_string(),
    )]
}

#[test]
fn rules_without_paths_forward_encoded_separators_unchanged() {
    let mut config = config();
    config.rules[0].paths = vec![];
    let plan = ProxyPlan::new(
        &config,
        &[("GITHUB_TOKEN".to_string(), "real-token".to_string())]
            .into_iter()
            .collect(),
    )
    .unwrap();

    for path in ENCODED_PATHS {
        let mut headers = github_headers();
        let (_, url) = authorize(&plan, "api.github.com", "GET", path, &mut headers).unwrap();

        assert_eq!(url, format!("https://api.github.com{path}"));
        assert_eq!(headers[0].1, "Bearer real-token");
    }
}

/// Sends a request that repeats the placeholder, which `authorize` refuses once
/// the path is accepted, so nothing is ever sent upstream
async fn refusal_for_repeated_placeholder(config: &ProxyConfig, target: &str) -> String {
    let (mut client, mut server) = tokio::io::duplex(1024);
    let policy = ProxyPlan::new(
        config,
        &[("GITHUB_TOKEN".to_string(), "real-token".to_string())]
            .into_iter()
            .collect(),
    )
    .unwrap()
    .policy;
    let task = tokio::spawn(async move {
        proxy_http_request(&mut server, "api.github.com", &policy, None).await
    });
    let head = format!(
        "GET {target} HTTP/1.1\r\nhost: api.github.com\r\nauthorization: ghp_placeholder ghp_placeholder\r\n\r\n"
    );
    client.write_all(head.as_bytes()).await.unwrap();
    client.shutdown().await.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    task.await.unwrap().unwrap();
    String::from_utf8(response).unwrap()
}

#[tokio::test]
async fn proxied_requests_with_encoded_separators_depend_on_rule_paths() {
    let limited = config();
    let mut open = config();
    open.rules[0].paths = vec![];
    for path in ENCODED_PATHS {
        let open = refusal_for_repeated_placeholder(&open, path).await;
        assert!(open.contains("appeared more than once"), "{path}: {open}");

        let limited = refusal_for_repeated_placeholder(&limited, path).await;
        assert!(limited.contains("ambiguous encoding"), "{path}: {limited}");
    }
}

#[test]
fn rules_with_paths_refuse_encoded_separators() {
    let plan = policy();

    for path in ENCODED_PATHS {
        for mut headers in [github_headers(), Vec::new()] {
            let error = authorize(&plan, "api.github.com", "GET", path, &mut headers).unwrap_err();

            assert!(
                error.to_string().contains("ambiguous encoding"),
                "{path}: {error}"
            );
        }
    }
}

/// A plan whose only rule sets `allow_encoded_slashes`
fn encoded_slash_plan(paths: &[&str]) -> ProxyPlan {
    let mut config = config();
    config.rules[0].methods = vec!["DELETE".to_string()];
    config.rules[0].paths = paths.iter().map(|path| path.to_string()).collect();
    config.rules[0].allow_encoded_slashes = true;
    ProxyPlan::new(
        &config,
        &[("GITHUB_TOKEN".to_string(), "real-token".to_string())]
            .into_iter()
            .collect(),
    )
    .unwrap()
}

#[test]
fn allow_encoded_slashes_accepts_a_path_allowed_in_both_readings() {
    let plan = encoded_slash_plan(&["/repos/example/app/**"]);
    for path in [
        "/repos/example/app/git/refs/heads%2Fmain",
        "/repos/example/app/git/refs/heads%2ffeat%2Flogin",
        "/repos/example/app/labels/a%20b%2Fc",
        "/repos/example/app/git/refs/heads/main",
    ] {
        let mut headers = github_headers();
        let (injected, url) =
            authorize(&plan, "api.github.com", "DELETE", path, &mut headers).unwrap();

        assert_eq!(injected, ["GITHUB_TOKEN"], "{path}");
        assert_eq!(url, format!("https://api.github.com{path}"));
        assert_eq!(headers[0].1, "Bearer real-token");
    }
}

/// The two narrow rules in the credential proxy guide
#[test]
fn allow_encoded_slashes_accepts_a_glob_for_each_form() {
    let branches = encoded_slash_plan(&[
        "/repos/example/app/git/refs/heads/**",
        "/repos/example/app/git/refs/heads%2F*",
    ]);
    let project = encoded_slash_plan(&[
        "/api/v4/projects/group%2Fapp",
        "/api/v4/projects/group%2Fapp/**",
        "/api/v4/projects/group/app",
        "/api/v4/projects/group/app/**",
    ]);
    for (plan, path, allowed) in [
        (
            &branches,
            "/repos/example/app/git/refs/heads%2Ffeat%2Flogin",
            true,
        ),
        (&branches, "/repos/example/app/git/refs/tags%2Fv1", false),
        (&project, "/api/v4/projects/group%2Fapp", true),
        (&project, "/api/v4/projects/group%2Fapp/issues", true),
        (&project, "/api/v4/projects/group%2Fother", false),
        (&project, "/api/v4/projects/group%2Fapp%2Fother", false),
    ] {
        let result = authorize(
            plan,
            "api.github.com",
            "DELETE",
            path,
            &mut github_headers(),
        );
        assert_eq!(result.is_ok(), allowed, "{path}");
    }
}

#[test]
fn allow_encoded_slashes_refuses_a_path_with_another_reading() {
    let plan = encoded_slash_plan(&["/repos/example/app/**", "/orgs/*/teams"]);
    for path in [
        // Allowed only once decoded
        "/repos/example%2Fapp/git/refs/heads%2Fmain",
        "/repos%2Fexample/app/issues",
        // Allowed only as written
        "/orgs/example%2Fother/teams",
        // Another repository in both readings
        "/repos/example/other/git/refs/heads%2Fmain",
        "/repos/example/app%2Fother",
        "/repos/example/app%2F..%2Fother/issues",
        // Dot segments that only decoding shows
        "/repos/example/app/..%2F..%2Fother/issues",
        "/repos/example/app/x%2F..%2F..%2F..%2Fother",
        "/repos/example/app/x%2f..",
        "/repos/example/app/.%2Fx",
        // Empty segments, which a server may drop
        "/repos/example/app/%2Fissues",
        "/repos/example/app/x%2F%2Fissues",
        "/repos/example/app/git/refs/heads%2F",
        // Other escapes, alone or next to an encoded slash
        "/repos/example/app/a%5Cb",
        "/repos/example/app/a%2Fb%5c..",
        "/repos/example/app/a%252Fb",
        "/repos/example/app/a%2F%252e%252e%2Fother",
    ] {
        for mut headers in [github_headers(), Vec::new()] {
            let error =
                authorize(&plan, "api.github.com", "DELETE", path, &mut headers).unwrap_err();

            assert!(
                error.to_string().contains("ambiguous encoding"),
                "{path}: {error}"
            );
            assert!(headers.iter().all(|(_, value)| !value.contains("real")));
        }
    }
}

/// The segments of a path as a server that drops empty and dot segments reads it
fn normalized(path: &str) -> Vec<&str> {
    let mut segments = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            segment => segments.push(segment),
        }
    }
    segments
}

#[test]
fn no_reading_of_an_accepted_encoded_slash_leaves_the_allowed_repository() {
    let plan = encoded_slash_plan(&["/repos/example/app/**"]);
    let rule = &plan.policy.rules[0];
    let words = ["example", "app", "other", "..", ".", ""];
    let mut accepted = 0;
    // Every path of `/repos` and four of these, joined by `/` or `%2F`
    for choice in 0..(words.len() * 2).pow(4) {
        let mut path = "/repos".to_string();
        let mut rest = choice;
        for _ in 0..4 {
            path += if rest % 2 == 0 { "/" } else { "%2F" };
            path += words[rest / 2 % words.len()];
            rest /= words.len() * 2;
        }
        if !path.contains("%2F") || !rule.route_matches("DELETE", &path) {
            continue;
        }
        accepted += 1;
        for reading in [path.clone(), path.replace("%2F", "/")] {
            assert!(
                normalized(&reading).starts_with(&["repos", "example", "app"]),
                "{path} can be read as {reading}"
            );
        }
    }
    assert!(accepted > 0);
}

#[tokio::test]
async fn proxied_requests_with_allowed_encoded_slashes_still_refuse_rewritable_paths() {
    let mut config = config();
    config.rules[0].allow_encoded_slashes = true;
    let refusal = async |target: &str| refusal_for_repeated_placeholder(&config, target).await;

    let allowed = refusal("/repos/example/app/git/refs/heads%2Fmain").await;
    assert!(allowed.contains("appeared more than once"), "{allowed}");
    for path in [
        "/repos/example/app%2F../../../other",
        "/repos/example/app%2F%2E%2e%2Fother",
        "/repos/example/app%2F..\\other",
        "/repos/example/app%2F..%2F..%2F..%2Fother",
    ] {
        let refused = refusal(path).await;
        assert!(refused.contains("ambiguous encoding"), "{path}: {refused}");
    }
}

#[test]
fn a_sibling_that_allows_encoded_slashes_does_not_lift_another_rules_restriction() {
    let mut config = config();
    let mut sibling = config.rules[0].clone();
    sibling.paths = vec!["/repos/example/app/**".to_string()];
    sibling.allow_encoded_slashes = true;
    config.rules.push(sibling);
    let mut other = config.rules[0].clone();
    other.secret = Some("OTHER_TOKEN".to_string());
    other.placeholder = Some("other_placeholder".to_string());
    config.rules.push(other);
    let plan = ProxyPlan::new(
        &config,
        &[
            ("GITHUB_TOKEN".to_string(), "real-token".to_string()),
            ("OTHER_TOKEN".to_string(), "other-token".to_string()),
        ]
        .into_iter()
        .collect(),
    )
    .unwrap();
    let get = |path: &str, headers: &mut [(String, String)]| {
        authorize(&plan, "api.github.com", "GET", path, headers).map_err(|error| error.to_string())
    };

    get("/repos/example/app/a%2Fb", &mut github_headers()).unwrap();
    let error = get("/repos/example/other/a%2Fb", &mut github_headers()).unwrap_err();
    assert!(error.contains("ambiguous encoding"), "{error}");
    let mut headers = vec![("authorization".to_string(), "other_placeholder".to_string())];
    let error = get("/repos/example/app/a%2Fb", &mut headers).unwrap_err();
    assert!(error.contains("ambiguous encoding"), "{error}");

    // The path is fine here, so the message names the real problem
    let mut headers = vec![("x-leak".to_string(), "ghp_placeholder".to_string())];
    config.rules.remove(0);
    config.rules.pop();
    let plan = ProxyPlan::new(&config, &indexmap::IndexMap::new()).unwrap();
    let error = authorize(
        &plan,
        "api.github.com",
        "GET",
        "/repos/example/app/a%2Fb",
        &mut headers,
    )
    .unwrap_err();
    assert!(
        error.to_string().contains("outside its allowed route"),
        "{error}"
    );
}

#[test]
fn another_rule_without_paths_does_not_lift_a_paths_restriction() {
    let mut config = config();
    config.rules.push(ProxyRule {
        machines: Vec::new(),
        optional: false,
        dormant: false,
        secret: Some("OTHER_TOKEN".to_string()),
        lease: None,
        credential: None,
        domain: "api.github.com".to_string(),
        env: None,
        header: Some("x-api-key".to_string()),
        query: None,
        json_pointer: None,
        json_require: Default::default(),
        methods: vec![],
        paths: vec![],
        allow_encoded_slashes: false,
        graphql: None,
        placeholder: Some("other_placeholder".to_string()),
    });
    let plan = ProxyPlan::new(
        &config,
        &[
            ("GITHUB_TOKEN".to_string(), "real-token".to_string()),
            ("OTHER_TOKEN".to_string(), "other-token".to_string()),
        ]
        .into_iter()
        .collect(),
    )
    .unwrap();
    let path = "/repos/example/group%2Fproject";

    let mut headers = vec![("x-api-key".to_string(), "other_placeholder".to_string())];
    authorize(&plan, "api.github.com", "GET", path, &mut headers).unwrap();
    assert_eq!(headers[0].1, "other-token");

    let mut headers = github_headers();
    let error = authorize(&plan, "api.github.com", "GET", path, &mut headers).unwrap_err();
    assert!(error.to_string().contains("ambiguous encoding"), "{error}");
    assert_eq!(headers[0].1, "Bearer ghp_placeholder");
}

#[test]
fn sibling_rules_allow_any_matching_route() {
    let mut config = config();
    config.rules[0].paths = vec!["/repos/example/issues/**".to_string()];
    config.rules.push(ProxyRule {
        machines: Vec::new(),
        optional: false,
        dormant: false,
        secret: Some("GITHUB_TOKEN".to_string()),
        lease: None,
        credential: None,
        domain: "api.github.com".to_string(),
        env: None,
        header: Some("authorization".to_string()),
        query: None,
        json_pointer: None,
        json_require: Default::default(),
        methods: vec!["GET".to_string()],
        paths: vec!["/repos/example/pulls/**".to_string()],
        allow_encoded_slashes: false,
        graphql: None,
        placeholder: Some("ghp_placeholder".to_string()),
    });
    let plan = ProxyPlan::new(
        &config,
        &[("GITHUB_TOKEN".to_string(), "real-token".to_string())]
            .into_iter()
            .collect(),
    )
    .unwrap();
    let mut headers = vec![(
        "Authorization".to_string(),
        "Bearer ghp_placeholder".to_string(),
    )];

    authorize(
        &plan,
        "api.github.com",
        "GET",
        "/repos/example/pulls/1",
        &mut headers,
    )
    .unwrap();

    assert_eq!(headers[0].1, "Bearer real-token");
}

#[test]
fn single_star_path_does_not_cross_directory_boundaries() {
    let paths = compile_paths(&["/repos/example/*".to_string()])
        .unwrap()
        .unwrap();

    assert!(paths.is_match("/repos/example/fnox"));
    assert!(!paths.is_match("/repos/example/team/fnox"));
}

#[tokio::test]
async fn a_body_over_the_configured_limit_receives_413() {
    let response = proxy_response_to_post_with_limit(2049, Some(2048)).await;
    let text = String::from_utf8_lossy(&response);
    assert!(
        text.starts_with("HTTP/1.1 413 Content Too Large\r\n"),
        "unexpected response: {text}"
    );
    assert!(text.contains("larger than the 2048 byte limit"), "{text}");
    assert!(!text.contains("Configuration error"));

    let response = proxy_response_to_post_with_limit((2 << 20) + 1, Some(2 << 20)).await;
    assert!(String::from_utf8_lossy(&response).contains("2 MiB limit"));
}

#[test]
fn rejects_zero_max_body_bytes() {
    let mut config = config();
    config.max_body_bytes = Some(0);
    assert!(validate_config(&config).is_err());
    config.max_body_bytes = Some(64 * 1024 * 1024);
    assert!(validate_config(&config).is_ok());
}

#[test]
fn rejects_overlapping_placeholders() {
    let mut config = config();
    config.rules.push(ProxyRule {
        machines: Vec::new(),
        optional: false,
        dormant: false,
        secret: Some("OTHER_TOKEN".to_string()),
        lease: None,
        credential: None,
        domain: "api.github.com".to_string(),
        env: None,
        header: Some("x-api-key".to_string()),
        query: None,
        json_pointer: None,
        json_require: Default::default(),
        methods: vec![],
        paths: vec![],
        allow_encoded_slashes: false,
        graphql: None,
        placeholder: Some("ghp_placeholder_suffix".to_string()),
    });
    let values = [
        ("GITHUB_TOKEN".to_string(), "real-token".to_string()),
        ("OTHER_TOKEN".to_string(), "other-token".to_string()),
    ]
    .into_iter()
    .collect();
    assert!(ProxyPlan::new(&config, &values).is_err());
}

fn plan_with(rules: Vec<ProxyRule>, value: &str) -> Result<ProxyPlan> {
    let config = ProxyConfig {
        egress: ProxyEgress::Strict,
        audit: false,
        rules,
        ..ProxyConfig::default()
    };
    ProxyPlan::new(
        &config,
        &[("API_KEY".to_string(), value.to_string())]
            .into_iter()
            .collect(),
    )
}

fn query_rule(domain: &str, query: &str) -> ProxyRule {
    ProxyRule {
        machines: Vec::new(),
        optional: false,
        dormant: false,
        secret: Some("API_KEY".to_string()),
        lease: None,
        credential: None,
        domain: domain.to_string(),
        env: None,
        header: None,
        query: Some(query.to_string()),
        json_pointer: None,
        json_require: Default::default(),
        methods: vec![],
        paths: vec![],
        allow_encoded_slashes: false,
        graphql: None,
        placeholder: Some("key_placeholder".to_string()),
    }
}

#[test]
fn substitutes_in_named_query_parameter() {
    let plan = plan_with(vec![query_rule("maps.example.com", "key")], "real-key").unwrap();
    let (injected, url) = authorize(
        &plan,
        "maps.example.com",
        "GET",
        "/geocode?q=a%20b&key=key_placeholder&z=1",
        &mut [],
    )
    .unwrap();
    assert_eq!(injected, ["API_KEY"]);
    assert_eq!(
        url,
        "https://maps.example.com/geocode?q=a%20b&key=real-key&z=1"
    );
}

#[test]
fn percent_encodes_substituted_query_value() {
    let plan = plan_with(vec![query_rule("maps.example.com", "key")], "a+b/c=d&e").unwrap();
    let (_, url) = authorize(
        &plan,
        "maps.example.com",
        "GET",
        "/?key=key_placeholder",
        &mut [],
    )
    .unwrap();
    assert_eq!(url, "https://maps.example.com/?key=a%2Bb%2Fc%3Dd%26e");
}

#[test]
fn rejects_query_placeholder_in_other_parameter_path_or_header() {
    let plan = plan_with(vec![query_rule("maps.example.com", "key")], "real-key").unwrap();
    for target in [
        "/?other=key_placeholder",
        "/?key_placeholder=1",
        "/key_placeholder?key=1",
    ] {
        assert!(
            authorize(&plan, "maps.example.com", "GET", target, &mut []).is_err(),
            "{target} must be refused"
        );
    }
    let mut headers = vec![("Authorization".to_string(), "key_placeholder".to_string())];
    assert!(authorize(&plan, "maps.example.com", "GET", "/", &mut headers).is_err());
}

#[test]
fn rejects_query_placeholder_repeated_or_in_both_places() {
    let plan = plan_with(vec![query_rule("maps.example.com", "key")], "real-key").unwrap();
    assert!(
        authorize(
            &plan,
            "maps.example.com",
            "GET",
            "/?key=key_placeholder&key=key_placeholder",
            &mut [],
        )
        .is_err()
    );
    let mut headers = vec![("X-Key".to_string(), "key_placeholder".to_string())];
    assert!(
        authorize(
            &plan,
            "maps.example.com",
            "GET",
            "/?key=key_placeholder",
            &mut headers,
        )
        .is_err()
    );
}

#[test]
fn header_rule_rejects_placeholder_in_query() {
    let plan = policy();
    assert!(
        authorize(
            &plan,
            "api.github.com",
            "GET",
            "/repos/example/fnox?token=ghp_placeholder",
            &mut [],
        )
        .is_err()
    );
}

#[test]
fn query_rule_without_placeholder_leaves_url_untouched() {
    let plan = plan_with(vec![query_rule("maps.example.com", "key")], "real-key").unwrap();
    let (injected, url) = authorize(&plan, "maps.example.com", "GET", "/?a=1&&b", &mut []).unwrap();
    assert!(injected.is_empty());
    assert_eq!(url, "https://maps.example.com/?a=1&&b");
}

#[test]
fn redacts_percent_encoded_query_secret() {
    let plan = plan_with(vec![query_rule("maps.example.com", "key")], "a b&c").unwrap();
    let mut body = b"Location: /?key=a+b%26c and a b&c".to_vec();
    redact_values(&mut body, &plan.policy.redactions());
    assert_eq!(body, b"Location: /?key=key_placeholder and key_placeholder");
}

#[test]
fn wildcard_domain_matches_exactly_one_label() {
    assert!(domain_matches("*.example.com", "a.example.com"));
    assert!(!domain_matches("*.example.com", "example.com"));
    assert!(!domain_matches("*.example.com", "a.b.example.com"));
    assert!(!domain_matches("*.example.com", "evilexample.com"));
    assert!(!domain_matches("*.example.com", ".example.com"));
    assert!(domain_matches("api.example.com", "api.example.com"));
    assert!(!domain_matches("api.example.com", "a.api.example.com"));
}

#[test]
fn wildcard_rule_authorizes_matching_subdomain_only() {
    let plan = plan_with(vec![query_rule("*.example.com", "key")], "real-key").unwrap();
    assert!(plan.policy.has_domain("maps.example.com"));
    assert!(!plan.policy.has_domain("example.com"));
    assert!(!plan.policy.has_domain("a.b.example.com"));
    let (injected, _) = authorize(
        &plan,
        "maps.example.com",
        "GET",
        "/?key=key_placeholder",
        &mut [],
    )
    .unwrap();
    assert_eq!(injected, ["API_KEY"]);
    assert!(
        authorize(
            &plan,
            "example.com",
            "GET",
            "/?key=key_placeholder",
            &mut []
        )
        .is_err()
    );
}

#[test]
fn validates_wildcard_domains() {
    for good in ["*.example.com", "*.s3.amazonaws.com"] {
        assert!(
            plan_with(vec![query_rule(good, "key")], "v").is_ok(),
            "{good} should be accepted"
        );
    }
    for bad in [
        "*",
        "*.",
        "*.com",
        "**.example.com",
        "a.*.example.com",
        "*example.com",
        "*..example.com",
        "api.*",
        "*.example.com.",
    ] {
        assert!(
            plan_with(vec![query_rule(bad, "key")], "v").is_err(),
            "{bad} should be rejected"
        );
    }
}

#[test]
fn rejects_rule_with_both_header_and_query() {
    let mut rule = query_rule("api.example.com", "key");
    rule.header = Some("x-api-key".to_string());
    assert!(plan_with(vec![rule], "v").is_err());
    assert!(plan_with(vec![query_rule("api.example.com", "")], "v").is_err());
}

#[test]
fn labels_rule_targets() {
    assert_eq!(target_label(&config().rules[0]), "header=authorization");
    assert_eq!(
        target_label(&query_rule("api.example.com", "key")),
        "query=key"
    );
}

#[test]
fn redacts_any_percent_encoding_of_query_secret() {
    let plan = plan_with(vec![query_rule("maps.example.com", "key")], "a b&c/d").unwrap();
    let mut body = b"/?k=a%20b%26c%2Fd /?k=a%20b%26c/d /?k=a+b%26c%2fd /?k=%61%20b&c/d".to_vec();
    redact_values(&mut body, &plan.policy.redactions());
    assert_eq!(
        String::from_utf8(body).unwrap(),
        "/?k=key_placeholder /?k=key_placeholder /?k=key_placeholder /?k=key_placeholder"
    );
}

#[test]
fn header_secret_redaction_stays_exact() {
    let mut body = b"token=real%2Dtoken real-token".to_vec();
    redact_values(&mut body, &policy().policy.redactions());
    assert_eq!(body, b"token=real%2Dtoken ghp_placeholder");
}

#[test]
fn rejects_percent_encoded_placeholder_in_path() {
    let plan = plan_with(vec![query_rule("maps.example.com", "key")], "real-key").unwrap();
    for target in [
        "/key%5Fplaceholder?key=key_placeholder",
        "/key_placeholder?key=key_placeholder",
    ] {
        assert!(
            authorize(&plan, "maps.example.com", "GET", target, &mut []).is_err(),
            "{target} must be refused"
        );
    }
}

#[test]
fn redacts_query_secret_containing_percent() {
    let plan = plan_with(vec![query_rule("maps.example.com", "key")], "50%off%41").unwrap();
    let mut body = b"a=50%25off%2541 b=50%off%41 c=50%25off%41 d=50%25off%2541x".to_vec();
    redact_values(&mut body, &plan.policy.redactions());
    assert_eq!(
        String::from_utf8(body).unwrap(),
        "a=key_placeholder b=key_placeholder c=key_placeholder d=key_placeholderx"
    );
}

/// Redacts `body` as the proxy does when the upstream sends it in pieces cut
/// at `cuts`.
fn redact_streamed(body: &[u8], cuts: &[usize], redactions: &[Redaction]) -> Vec<u8> {
    let mut redactor = StreamRedactor::default();
    let mut output = Vec::new();
    let mut start = 0;
    for &cut in cuts {
        output.extend(redactor.push(&body[start..cut], redactions));
        start = cut;
    }
    output.extend(redactor.push(&body[start..], redactions));
    output.extend(redactor.finish(redactions));
    output
}

#[test]
fn redacts_a_value_split_across_chunks() {
    let header = policy();
    let query = plan_with(vec![query_rule("maps.example.com", "key")], "50%off%41").unwrap();
    let spaced = plan_with(vec![query_rule("maps.example.com", "key")], "a b&c").unwrap();
    for (plan, body) in [
        (&header, &b"token=real-token real-tok real-token"[..]),
        (
            &query,
            b"a=50%25off%2541 b=50%off%41 c=50%25off%41 d=50%25off%2541x",
        ),
        (&spaced, b"q=a+b%26c r=a%20b%26c s=a+b"),
    ] {
        let redactions = plan.policy.redactions();
        let whole = redact_bytes(body, &redactions);
        let whole_text = String::from_utf8_lossy(&whole);
        assert!(!whole_text.contains("50%") && !whole_text.contains("b%26c"));
        for first in 0..=body.len() {
            for second in first..=body.len() {
                assert_eq!(
                    redact_streamed(body, &[first, second], &redactions),
                    whole,
                    "cut at {first} and {second}"
                );
            }
        }
        let every_byte: Vec<usize> = (1..body.len()).collect();
        assert_eq!(redact_streamed(body, &every_byte, &redactions), whole);
    }
}

#[test]
fn streamed_redaction_holds_back_only_a_possible_match() {
    let plan = policy();
    let redactions = plan.policy.redactions();
    let mut redactor = StreamRedactor::default();
    let mut push = |chunk: &[u8]| redactor.push(chunk, &redactions);
    assert_eq!(push(b"data: one\n\n"), b"data: one\n\n");
    assert_eq!(push(b"data: real-"), b"data: ");
    assert_eq!(push(b"token\n\n"), b"ghp_placeholder\n\n");
    assert_eq!(push(b"real"), b"");
    assert_eq!(redactor.finish(&redactions), b"real");

    // A `%` whose next digit cannot begin an escape of the value is released.
    let query = plan_with(vec![query_rule("maps.example.com", "key")], "a b&c").unwrap();
    let redactions = query.policy.redactions();
    let mut redactor = StreamRedactor::default();
    assert_eq!(redactor.push(b"100%2", &redactions), b"100%2");
    assert_eq!(redactor.push(b"x %6", &redactions), b"x ");
    assert_eq!(redactor.push(b"1+b&c", &redactions), b"key_placeholder");
}

/// An upstream body fed by the test one piece at a time.
struct ChannelBody(tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>);

impl BodyChunks for ChannelBody {
    async fn next_chunk(&mut self) -> std::result::Result<Option<Vec<u8>>, String> {
        Ok(self.0.recv().await)
    }
}

async fn read_until<S: AsyncRead + Unpin>(stream: &mut S, end: &[u8]) -> Vec<u8> {
    let mut read = Vec::new();
    let mut byte = [0u8; 1];
    while !read.ends_with(end) {
        stream.read_exact(&mut byte).await.unwrap();
        read.push(byte[0]);
    }
    read
}

async fn within<F: std::future::Future>(future: F) -> F::Output {
    tokio::time::timeout(std::time::Duration::from_secs(5), future)
        .await
        .expect("the proxy should have written by now")
}

async fn read_chunk<S: AsyncRead + Unpin>(stream: &mut S) -> Vec<u8> {
    let size = read_until(stream, b"\r\n").await;
    let size = std::str::from_utf8(&size).unwrap().trim_end();
    let mut data = vec![0; usize::from_str_radix(size, 16).unwrap() + 2];
    stream.read_exact(&mut data).await.unwrap();
    assert!(data.ends_with(b"\r\n"));
    data.truncate(data.len() - 2);
    data
}

#[tokio::test]
async fn streams_redacted_chunks_before_the_upstream_finishes() {
    let plan = policy();
    let values = plan.policy.clone();
    let (mut client, mut server) = tokio::io::duplex(4096);
    let (upstream, receiver) = tokio::sync::mpsc::unbounded_channel();
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert("content-type", "text/event-stream".parse().unwrap());
    headers.insert("content-length", "999".parse().unwrap());
    headers.insert("x-echo", "real-token".parse().unwrap());
    let writer = tokio::spawn(async move {
        let mut body = ChannelBody(receiver);
        write_streamed_response(
            &mut server,
            reqwest::StatusCode::OK,
            &headers,
            true,
            || values.redactions(),
            &mut body,
        )
        .await
    });

    let head = String::from_utf8(within(read_until(&mut client, b"\r\n\r\n")).await).unwrap();
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    assert!(head.contains("transfer-encoding: chunked\r\n"), "{head}");
    assert!(head.contains("x-echo: ghp_placeholder\r\n"), "{head}");
    assert!(!head.contains("content-length"), "{head}");

    upstream.send(b"data: one\n\ndata: real-".to_vec()).unwrap();
    let first = within(read_chunk(&mut client)).await;
    assert_eq!(first, b"data: one\n\ndata: ");
    upstream.send(b"token\n\n".to_vec()).unwrap();
    let second = within(read_chunk(&mut client)).await;
    assert_eq!(second, b"ghp_placeholder\n\n");

    // A value minted while the response is open is redacted from the rest.
    plan.policy
        .values
        .replace(&Source::secret("GITHUB_TOKEN"), "new-token".to_string())
        .unwrap();
    upstream.send(b"data: new-".to_vec()).unwrap();
    assert_eq!(within(read_chunk(&mut client)).await, b"data: ");
    upstream.send(b"token real-token\n\n".to_vec()).unwrap();
    assert_eq!(
        within(read_chunk(&mut client)).await,
        b"ghp_placeholder ghp_placeholder\n\n"
    );
    drop(upstream);
    let mut rest = Vec::new();
    within(client.read_to_end(&mut rest)).await.unwrap();
    assert_eq!(rest, b"0\r\n\r\n");
    writer.await.unwrap().unwrap();
}

#[tokio::test]
async fn a_failed_upstream_body_leaves_the_chunked_response_unterminated() {
    let redactions = policy().policy.redactions();
    let (mut client, mut server) = tokio::io::duplex(4096);
    struct Failing(bool);
    impl BodyChunks for Failing {
        async fn next_chunk(&mut self) -> std::result::Result<Option<Vec<u8>>, String> {
            if std::mem::replace(&mut self.0, true) {
                return Err("connection reset".to_string());
            }
            Ok(Some(b"partial".to_vec()))
        }
    }
    let result = write_streamed_response(
        &mut server,
        reqwest::StatusCode::OK,
        &reqwest::header::HeaderMap::new(),
        true,
        || redactions.clone(),
        &mut Failing(false),
    )
    .await;
    assert!(result.is_err());
    drop(server);
    let mut written = Vec::new();
    client.read_to_end(&mut written).await.unwrap();
    let written = String::from_utf8(written).unwrap();
    assert!(written.ends_with("\r\n\r\n7\r\npartial\r\n"), "{written}");
}

#[tokio::test]
async fn a_bodiless_response_is_not_chunked() {
    let redactions = policy().policy.redactions();
    let (mut client, mut server) = tokio::io::duplex(4096);
    let mut body = ChannelBody(tokio::sync::mpsc::unbounded_channel().1);
    write_streamed_response(
        &mut server,
        reqwest::StatusCode::NO_CONTENT,
        &reqwest::header::HeaderMap::new(),
        false,
        || redactions.clone(),
        &mut body,
    )
    .await
    .unwrap();
    drop(server);
    let mut written = Vec::new();
    client.read_to_end(&mut written).await.unwrap();
    assert_eq!(
        String::from_utf8(written).unwrap(),
        "HTTP/1.1 204 No Content\r\nconnection: close\r\n\r\n"
    );
}

#[test]
fn classifies_non_public_addresses() {
    for address in [
        "127.0.0.1",
        "10.1.2.3",
        "172.20.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.100.100.200",
        "0.0.0.0",
        "224.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "fe80::1",
        "fd00:ec2::254",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "64:ff9b::a9fe:a9fe",
        "2002:7f00:1::1",
        "2001:2::1",
        "3fff::1",
    ] {
        assert!(
            !is_public(address.parse().unwrap()),
            "{address} should not be public"
        );
    }
    for address in [
        "8.8.8.8",
        "140.82.112.6",
        "2606:4700:4700::1111",
        "64:ff9b::808:808",
    ] {
        assert!(
            is_public(address.parse().unwrap()),
            "{address} should be public"
        );
    }
}

#[test]
fn allow_private_permits_listed_networks_only() {
    let destinations = DestinationPolicy {
        allowed: vec![
            parse_allowed("10.0.0.0/8").unwrap(),
            parse_allowed("127.0.0.1").unwrap(),
        ],
    };
    assert!(destinations.permits("10.9.8.7".parse().unwrap(), 443));
    assert!(destinations.permits("::ffff:127.0.0.1".parse().unwrap(), 443));
    assert!(!destinations.permits("127.0.0.2".parse().unwrap(), 443));
    assert!(!destinations.permits("169.254.169.254".parse().unwrap(), 443));
    assert!(destinations.permits("8.8.8.8".parse().unwrap(), 443));

    // Entries written in IPv4-mapped form match like their IPv4 form.
    let mapped = DestinationPolicy {
        allowed: vec![
            parse_allowed("::ffff:127.0.0.1").unwrap(),
            parse_allowed("::ffff:10.0.0.0/104").unwrap(),
        ],
    };
    assert!(mapped.permits("127.0.0.1".parse().unwrap(), 443));
    assert!(mapped.permits("::ffff:127.0.0.1".parse().unwrap(), 443));
    assert!(mapped.permits("10.200.0.1".parse().unwrap(), 443));
    assert!(!mapped.permits("127.0.0.2".parse().unwrap(), 443));
    assert_eq!(
        parse_network("::ffff:10.0.0.0/104").unwrap(),
        parse_network("10.0.0.0/8").unwrap()
    );
}

#[test]
fn allow_private_entry_with_a_port_permits_only_that_port() {
    let destinations = DestinationPolicy {
        allowed: vec![
            parse_allowed("127.0.0.1:4790").unwrap(),
            parse_allowed("[::1]:4790").unwrap(),
            parse_allowed("10.0.0.0/8:8080").unwrap(),
            parse_allowed("[fd00::/8]:9000").unwrap(),
        ],
    };
    assert!(destinations.permits("127.0.0.1".parse().unwrap(), 4790));
    assert!(!destinations.permits("127.0.0.1".parse().unwrap(), 9242));
    assert!(destinations.permits("::ffff:127.0.0.1".parse().unwrap(), 4790));
    assert!(destinations.permits("::1".parse().unwrap(), 4790));
    assert!(!destinations.permits("::1".parse().unwrap(), 80));
    assert!(destinations.permits("10.1.2.3".parse().unwrap(), 8080));
    assert!(!destinations.permits("10.1.2.3".parse().unwrap(), 8081));
    assert!(destinations.permits("fd00::1".parse().unwrap(), 9000));
    assert!(!destinations.permits("fd00::1".parse().unwrap(), 443));
    // Public addresses never depend on the list.
    assert!(destinations.permits("8.8.8.8".parse().unwrap(), 443));

    // A port-scoped entry doesn't narrow a bare entry for the same address.
    let both = DestinationPolicy {
        allowed: vec![
            parse_allowed("127.0.0.1:4790").unwrap(),
            parse_allowed("127.0.0.1").unwrap(),
        ],
    };
    assert!(both.permits("127.0.0.1".parse().unwrap(), 9242));
}

#[tokio::test]
async fn upstream_lookups_are_checked_against_port_443() {
    use reqwest::dns::Resolve;

    // Credential injection connects to port 443, so an entry scoped to it
    // must let the upstream client's own lookups through.
    let resolver = DestinationResolver(Arc::new(DestinationPolicy {
        allowed: vec![parse_allowed("127.0.0.1:443").unwrap()],
    }));
    let name = "127.0.0.1".parse().unwrap();
    let addresses: Vec<_> = resolver.resolve(name).await.unwrap().collect();
    assert_eq!(addresses, ["127.0.0.1:443".parse().unwrap()]);

    // An entry for another port doesn't.
    let resolver = DestinationResolver(Arc::new(DestinationPolicy {
        allowed: vec![parse_allowed("127.0.0.1:4790").unwrap()],
    }));
    assert!(
        resolver
            .resolve("127.0.0.1".parse().unwrap())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn upstream_client_applies_the_destination_policy_to_its_lookups() {
    // `localhost` resolves to loopback, which an entry for another port
    // doesn't allow. The refusal comes from the destination resolver; with
    // the system resolver the request would fail on connecting instead.
    let mut config = tunnel_config(&["127.0.0.1:4790", "[::1]:4790"]);
    config.rules[0].domain = "localhost".to_string();
    let plan = plan_from(config);
    let error = plan
        .policy
        .client
        .get("https://localhost/")
        .send()
        .await
        .unwrap_err();
    let mut chain = Vec::new();
    let mut source: Option<&dyn std::error::Error> = Some(&error);
    while let Some(error) = source {
        chain.push(error.to_string());
        source = error.source();
    }
    assert!(
        chain
            .iter()
            .any(|message| message.contains("non-public address")),
        "{chain:?}"
    );
}

#[test]
fn parses_allow_private_entries() {
    let bare = parse_allowed("::1").unwrap();
    assert_eq!(bare.network, parse_network("::1").unwrap());
    assert_eq!(bare.port, None);
    assert_eq!(parse_allowed("[::1]").unwrap(), bare);
    assert_eq!(parse_allowed("fd00::/8").unwrap().port, None);
    assert_eq!(parse_allowed("127.0.0.1:4790").unwrap().port, Some(4790));
    assert_eq!(parse_allowed("[::1]:4790").unwrap().port, Some(4790));
    for invalid in [
        "127.0.0.1:",
        "127.0.0.1:0",
        "127.0.0.1:65536",
        "127.0.0.1:http",
        "[::1:4790",
        "[::1]4790",
        "[::1]:",
        "localhost:4790",
        "10.0.0.0/33:80",
    ] {
        assert!(
            parse_allowed(invalid).is_err(),
            "{invalid} should be invalid"
        );
    }
}

#[test]
fn validates_allow_lists() {
    let mut config = config();
    config.allow_domains = vec!["*.com".to_string()];
    assert!(validate_config(&config).is_err());
    config.allow_domains = vec![
        "registry.npmjs.org".to_string(),
        "*.githubusercontent.com".to_string(),
    ];
    assert!(validate_config(&config).is_ok());
    config.allow_private = vec!["10.0.0.0/33".to_string()];
    assert!(validate_config(&config).is_err());
    config.allow_private = vec!["127.0.0.1:0".to_string()];
    assert!(validate_config(&config).is_err());
    config.allow_private = vec![
        "10.0.0.0/8".to_string(),
        "fd00::/8".to_string(),
        "192.168.1.5".to_string(),
        "127.0.0.1:4790".to_string(),
        "[::1]:4790".to_string(),
    ];
    assert!(validate_config(&config).is_ok());
}

fn basic(credentials: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(credentials)
    )
}

#[test]
fn credentials_must_carry_the_session_token() {
    let plan = policy();
    let proxy = &plan.policy;
    let token = &proxy.token;
    assert_eq!(token.len(), 32);
    assert!(proxy.accepts_credentials(&basic(&format!("fnox:{token}"))));
    // The scheme is case-insensitive and the user name is ignored.
    let lowercase = basic(&format!("anyone:{token}")).replacen("Basic", "basic", 1);
    assert!(proxy.accepts_credentials(&lowercase));
    assert!(!proxy.accepts_credentials(&basic("fnox:wrong")));
    assert!(!proxy.accepts_credentials(&basic(token)));
    assert!(!proxy.accepts_credentials(&format!("Bearer {token}")));
    assert!(!proxy.accepts_credentials("Basic not-base64!"));
    assert_ne!(
        token,
        &policy().policy.token,
        "each session gets its own token"
    );
}

async fn read_response<S: AsyncRead + Unpin>(stream: &mut S) -> String {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).await.unwrap() == 0 {
            break;
        }
        head.push(byte[0]);
    }
    let head = String::from_utf8(head).unwrap();
    let length = head
        .lines()
        .find_map(|line| line.strip_prefix("content-length: "))
        .map_or(0, |length| length.trim().parse().unwrap());
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await.unwrap();
    head + &String::from_utf8(body).unwrap()
}

async fn connect<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    target: &str,
    credentials: Option<&str>,
) -> String {
    let authorization = credentials
        .map(|credentials| format!("Proxy-Authorization: {}\r\n", basic(credentials)))
        .unwrap_or_default();
    let head = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{authorization}\r\n");
    stream.write_all(head.as_bytes()).await.unwrap();
    read_response(stream).await
}

async fn echo_server() -> SocketAddr {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });
    address
}

async fn assert_echoes<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) {
    stream.write_all(b"ping").await.unwrap();
    let mut echoed = [0u8; 4];
    stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"ping");
}

fn tunnel_config(allow_private: &[&str]) -> ProxyConfig {
    let mut config = config();
    config.allow_domains = vec!["localhost".to_string()];
    config.allow_private = allow_private.iter().map(|s| s.to_string()).collect();
    config
}

fn plan_from(config: ProxyConfig) -> ProxyPlan {
    ProxyPlan::new(
        &config,
        &[("GITHUB_TOKEN".to_string(), "real-token".to_string())]
            .into_iter()
            .collect(),
    )
    .unwrap()
}

#[tokio::test]
async fn loopback_proxy_challenges_then_accepts_credentials_on_one_connection() {
    let echo = echo_server().await;
    let running = RunningProxy::start(
        plan_from(tunnel_config(&["127.0.0.1"])),
        ProxyListener::Loopback,
    )
    .await
    .unwrap();
    let url = running.proxy_url().unwrap();
    assert!(url.starts_with(&format!("http://fnox:{}@127.0.0.1:", running.token)));
    let mut stream = TcpStream::connect(running.address.unwrap()).await.unwrap();
    let target = format!("localhost:{}", echo.port());

    let challenge = connect(&mut stream, &target, None).await;
    assert!(challenge.starts_with("HTTP/1.1 407 "), "{challenge}");
    assert!(
        challenge.contains("proxy-authenticate: Basic"),
        "{challenge}"
    );
    assert!(challenge.contains("connection: keep-alive"), "{challenge}");

    let credentials = format!("fnox:{}", running.token);
    let established = connect(&mut stream, &target, Some(&credentials)).await;
    assert!(established.starts_with("HTTP/1.1 200 "), "{established}");
    assert_echoes(&mut stream).await;
    running.shutdown().await;
}

#[tokio::test]
async fn allow_private_port_opens_only_that_port_through_the_tunnel() {
    let allowed = echo_server().await;
    let other = echo_server().await;
    let entry = format!("127.0.0.1:{}", allowed.port());
    let running = RunningProxy::start(plan_from(tunnel_config(&[&entry])), ProxyListener::Loopback)
        .await
        .unwrap();
    let address = running.address.unwrap();
    let credentials = format!("fnox:{}", running.token);

    let mut stream = TcpStream::connect(address).await.unwrap();
    let established = connect(
        &mut stream,
        &format!("localhost:{}", allowed.port()),
        Some(&credentials),
    )
    .await;
    assert!(established.starts_with("HTTP/1.1 200 "), "{established}");
    assert_echoes(&mut stream).await;

    let mut stream = TcpStream::connect(address).await.unwrap();
    let refused = connect(
        &mut stream,
        &format!("localhost:{}", other.port()),
        Some(&credentials),
    )
    .await;
    assert!(refused.starts_with("HTTP/1.1 403 "), "{refused}");
    assert!(refused.contains("non-public address"), "{refused}");
    running.shutdown().await;
}

#[tokio::test]
async fn proxy_refuses_bad_credentials_and_unlisted_or_private_destinations() {
    let echo = echo_server().await;
    let mut config = tunnel_config(&[]);
    config.rules[0].domain = "localhost".to_string();
    config.allow_domains = vec!["127.0.0.1".to_string()];
    let running = RunningProxy::start(plan_from(config), ProxyListener::Loopback)
        .await
        .unwrap();
    let address = running.address.unwrap();
    let credentials = format!("fnox:{}", running.token);
    let attempt = async |target: &str, credentials: Option<&str>| {
        let mut stream = TcpStream::connect(address).await.unwrap();
        connect(&mut stream, target, credentials).await
    };

    let wrong = attempt("example.com:443", Some("fnox:wrong")).await;
    assert!(wrong.starts_with("HTTP/1.1 407 "), "{wrong}");
    assert!(wrong.contains("connection: close"), "{wrong}");

    let unlisted = attempt("example.com:443", Some(&credentials)).await;
    assert!(unlisted.starts_with("HTTP/1.1 403 "), "{unlisted}");
    assert!(
        unlisted.contains("destination is not allowed"),
        "{unlisted}"
    );

    // An allowed tunnel to a loopback address is still refused.
    let tunnel = attempt(&format!("127.0.0.1:{}", echo.port()), Some(&credentials)).await;
    assert!(tunnel.starts_with("HTTP/1.1 403 "), "{tunnel}");
    assert!(tunnel.contains("non-public address"), "{tunnel}");

    // So is a rule's domain that resolves to loopback.
    let injected = attempt("localhost:443", Some(&credentials)).await;
    assert!(injected.starts_with("HTTP/1.1 403 "), "{injected}");
    assert!(injected.contains("non-public address"), "{injected}");
    running.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn unix_socket_listener_is_private_and_removed_on_shutdown() {
    use std::os::unix::fs::PermissionsExt;
    let echo = echo_server().await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("proxy.sock");
    let running = RunningProxy::start(
        plan_from(tunnel_config(&["127.0.0.0/8"])),
        ProxyListener::Unix(path.clone()),
    )
    .await
    .unwrap();
    assert_eq!(running.proxy_url(), None);
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);

    let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
    let credentials = format!("fnox:{}", running.token);
    let established = connect(
        &mut stream,
        &format!("localhost:{}", echo.port()),
        Some(&credentials),
    )
    .await;
    assert!(established.starts_with("HTTP/1.1 200 "), "{established}");
    assert_echoes(&mut stream).await;

    running.shutdown().await;
    assert!(!path.exists());
}

#[cfg(unix)]
#[tokio::test]
async fn unix_socket_is_removed_when_proxy_is_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("proxy.sock");
    let running = RunningProxy::start(policy(), ProxyListener::Unix(path.clone()))
        .await
        .unwrap();
    assert!(path.exists());
    drop(running);
    assert!(!path.exists());
    RunningProxy::start(policy(), ProxyListener::Unix(path.clone()))
        .await
        .expect("the path is free again")
        .shutdown()
        .await;
}

#[test]
fn loggable_targets_drop_credentials_and_queries() {
    for (target, logged) in [
        (
            "http://user:pass@api.example.com/v1?token=SECRET#frag",
            "http://api.example.com/v1",
        ),
        (
            "http://api.example.com:8080/x?key=SECRET",
            "http://api.example.com:8080/x",
        ),
        ("api.example.com:443", "api.example.com:443"),
        ("user:pass@api.example.com:443", "api.example.com:443"),
        ("/path?token=SECRET", "/path"),
    ] {
        assert_eq!(loggable_target(target), logged, "{target}");
    }
}

fn pending_plan() -> ProxyPlan {
    ProxyPlan::new(&config(), &IndexMap::new()).unwrap()
}

#[test]
fn a_rule_without_a_value_is_pending_and_refused() {
    let plan = pending_plan();
    assert_eq!(plan.pending(), vec!["GITHUB_TOKEN".to_string()]);
    assert_eq!(plan.child_env["GITHUB_TOKEN"], "ghp_placeholder");

    let mut headers = vec![(
        "authorization".to_string(),
        "Bearer ghp_placeholder".to_string(),
    )];
    let error = authorize(
        &plan,
        "api.github.com",
        "GET",
        "/repos/example/fnox",
        &mut headers,
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("'GITHUB_TOKEN' is not set yet"), "{error}");
    assert_eq!(headers[0].1, "Bearer ghp_placeholder");
}

#[test]
fn a_pending_secret_is_injected_and_redacted_once_set() {
    let plan = pending_plan();
    assert!(plan.policy.redactions().is_empty());
    assert!(
        plan.policy
            .values
            .fill("GITHUB_TOKEN", "real-token".to_string(), 0)
            .unwrap()
    );
    // A refresh never replaces a value that is set
    assert!(
        !plan
            .policy
            .values
            .fill("GITHUB_TOKEN", "other-token".to_string(), 0)
            .unwrap()
    );
    assert!(plan.pending().is_empty());

    let mut headers = vec![(
        "authorization".to_string(),
        "Bearer ghp_placeholder".to_string(),
    )];
    let (injected, _) = authorize(
        &plan,
        "api.github.com",
        "GET",
        "/repos/example/fnox",
        &mut headers,
    )
    .unwrap();
    assert_eq!(injected, vec!["GITHUB_TOKEN".to_string()]);
    assert_eq!(headers[0].1, "Bearer real-token");

    let mut body = b"echo real-token".to_vec();
    redact_values(&mut body, &plan.policy.redactions());
    assert_eq!(body, b"echo ghp_placeholder");
}

#[test]
fn a_pending_secret_gets_the_startup_checks_when_set() {
    let values = &pending_plan().policy.values;
    assert!(values.fill("GITHUB_TOKEN", String::new(), 0).is_err());
    assert!(
        values
            .fill("GITHUB_TOKEN", "ghp_placeholder".to_string(), 0)
            .is_err()
    );
    assert!(
        values
            .fill("GITHUB_TOKEN", "x-ghp_placeholder-x".to_string(), 0)
            .is_err()
    );
    assert_eq!(values.pending(), vec!["GITHUB_TOKEN".to_string()]);
}

#[test]
fn a_request_refreshes_only_the_pending_secrets_it_carries() {
    let plan = pending_plan();
    let needed = |method: &str, target: &str, header: &str| {
        let url = reqwest::Url::parse(&format!("https://api.github.com{target}")).unwrap();
        let headers = vec![("authorization".to_string(), header.to_string())];
        plan.policy
            .sources_needed(
                "api.github.com",
                method,
                &url,
                &headers,
                &JsonBody::default(),
            )
            .into_iter()
            .map(|source| source.name().to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        needed("GET", "/repos/example/fnox", "Bearer ghp_placeholder"),
        vec!["GITHUB_TOKEN".to_string()]
    );
    // No placeholder, another route, or another method: nothing to resolve
    assert!(needed("GET", "/repos/example/fnox", "Bearer other").is_empty());
    assert!(needed("GET", "/user", "Bearer ghp_placeholder").is_empty());
    assert!(needed("POST", "/repos/example/fnox", "Bearer ghp_placeholder").is_empty());
    // authorize refuses a placeholder that appears twice, so no lookup either
    assert!(
        needed(
            "GET",
            "/repos/example/fnox",
            "ghp_placeholder ghp_placeholder"
        )
        .is_empty()
    );
}

#[test]
fn a_misplaced_placeholder_is_reported_before_a_missing_secret() {
    let plan = pending_plan();
    let mut headers = vec![("x-other".to_string(), "ghp_placeholder".to_string())];
    let error = authorize(
        &plan,
        "api.github.com",
        "GET",
        "/repos/example/fnox",
        &mut headers,
    )
    .unwrap_err()
    .to_string();
    assert!(
        error.contains("outside its allowed route or target"),
        "{error}"
    );
}

#[test]
fn a_pending_query_secret_is_found_in_its_decoded_parameter_only() {
    let mut config = config();
    config.rules[0].header = None;
    config.rules[0].query = Some("key".to_string());
    config.rules[0].placeholder = Some("<TOKEN>".to_string());
    let plan = ProxyPlan::new(&config, &IndexMap::new()).unwrap();
    let needed = |target: &str, headers: &[(String, String)]| {
        let url = reqwest::Url::parse(&format!("https://api.github.com{target}")).unwrap();
        plan.policy
            .sources_needed("api.github.com", "GET", &url, headers, &JsonBody::default())
            .len()
    };
    // Percent-encoded in its own parameter: authorize decodes it, so this does too
    assert_eq!(needed("/repos/example/fnox?key=%3CTOKEN%3E", &[]), 1);
    // In another parameter or a header, the rule would refuse it anyway
    assert_eq!(needed("/repos/example/fnox?other=%3CTOKEN%3E", &[]), 0);
    let header = [("authorization".to_string(), "<TOKEN>".to_string())];
    assert_eq!(needed("/repos/example/fnox", &header), 0);
}

#[test]
fn a_replaced_value_stays_redacted() {
    let plan = policy();
    plan.policy
        .values
        .replace(&Source::secret("GITHUB_TOKEN"), "new-token".to_string())
        .unwrap();
    // A response to a request sent with the old value may still echo it
    let mut body = b"old real-token, new new-token".to_vec();
    redact_values(&mut body, &plan.policy.redactions());
    assert_eq!(body, b"old ghp_placeholder, new ghp_placeholder");
}

#[test]
fn a_forgotten_value_is_pending_and_stays_redacted() {
    let plan = policy();
    plan.policy.values.forget(&Source::secret("GITHUB_TOKEN"));
    assert_eq!(
        plan.policy.values.value(&Source::secret("GITHUB_TOKEN")),
        None
    );
    assert_eq!(
        plan.policy.values.pending(),
        vec!["GITHUB_TOKEN".to_string()]
    );
    let mut body = b"old real-token".to_vec();
    redact_values(&mut body, &plan.policy.redactions());
    assert_eq!(body, b"old ghp_placeholder");
}

fn lease_rule(lease: &str, credential: Option<&str>) -> ProxyRule {
    ProxyRule {
        machines: Vec::new(),
        optional: false,
        dormant: false,
        secret: None,
        lease: Some(lease.to_string()),
        credential: credential.map(str::to_string),
        domain: "forge.example.com".to_string(),
        env: None,
        header: Some("private-token".to_string()),
        query: None,
        json_pointer: None,
        json_require: Default::default(),
        methods: vec!["POST".to_string()],
        paths: vec!["/api/v4/projects/42/merge_requests/*/notes".to_string()],
        allow_encoded_slashes: false,
        graphql: None,
        placeholder: Some("forge_placeholder".to_string()),
    }
}

fn leases(toml: &str) -> IndexMap<String, crate::lease_backends::LeaseBackendConfig> {
    toml_edit::de::from_str(toml).unwrap()
}

/// A lease backend in this process, so the tests spawn no commands: on some
/// platforms a child spawned while another test opens a socket can inherit
/// it. It mints `minted-<n>` with lease ID `lease-<n>`.
pub(super) struct FakeBackend {
    mints: std::sync::atomic::AtomicUsize,
    /// The expiry of the `n`th lease, from when it is minted
    expiry: fn(usize) -> Option<chrono::Duration>,
    fail: bool,
    revoked: std::sync::Mutex<Vec<String>>,
}

impl FakeBackend {
    pub(super) fn new(expiry: fn(usize) -> Option<chrono::Duration>) -> Arc<Self> {
        Self::with(expiry, false)
    }

    /// One whose every mint fails
    fn failing() -> Arc<Self> {
        Self::with(|_| None, true)
    }

    fn with(expiry: fn(usize) -> Option<chrono::Duration>, fail: bool) -> Arc<Self> {
        Arc::new(Self {
            mints: Default::default(),
            expiry,
            fail,
            revoked: Default::default(),
        })
    }

    pub(super) fn mints(&self) -> usize {
        self.mints.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The lease IDs revoked, sorted: leases are revoked concurrently
    fn revoked(&self) -> Vec<String> {
        let mut revoked = self.revoked.lock().unwrap().clone();
        revoked.sort_unstable();
        revoked
    }
}

#[async_trait::async_trait]
impl crate::lease_backends::LeaseBackend for FakeBackend {
    async fn create_lease(
        &self,
        _duration: std::time::Duration,
        _label: &str,
    ) -> Result<crate::lease_backends::Lease> {
        let n = self.mints.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        if self.fail {
            return Err(FnoxError::Config("parent token rejected".to_string()));
        }
        Ok(crate::lease_backends::Lease {
            credentials: [("TOKEN".to_string(), format!("minted-{n}"))]
                .into_iter()
                .collect(),
            expires_at: (self.expiry)(n).map(|after| chrono::Utc::now() + after),
            lease_id: format!("lease-{n}"),
            metadata: Default::default(),
        })
    }

    async fn revoke_lease(
        &self,
        lease_id: &str,
        _credentials: Option<&IndexMap<String, String>>,
    ) -> Result<()> {
        self.revoked.lock().unwrap().push(lease_id.to_string());
        Ok(())
    }

    fn max_lease_duration(&self) -> std::time::Duration {
        std::time::Duration::from_secs(24 * 3600)
    }
}

/// A plan whose rule injects `credential` of lease `forge`, minted by `backend`
fn lease_plan_with(credential: &str, backend: Arc<FakeBackend>) -> ProxyPlan {
    let config = ProxyConfig {
        audit: false,
        rules: vec![lease_rule("forge", Some(credential))],
        ..ProxyConfig::default()
    };
    lease_plan_for(&config, backend)
}

/// A plan for `config`, whose lease `forge` is minted by `backend`
pub(super) fn lease_plan_for(config: &ProxyConfig, backend: Arc<FakeBackend>) -> ProxyPlan {
    // A stand-in config: the backend is replaced before anything is minted
    let stand_in = leases("[forge]\ntype = \"command\"\ncreate_command = \"false\"\n");
    let mut plan =
        ProxyPlan::with_leases(config, &IndexMap::new(), &stand_in, LeaseSetup::default()).unwrap();
    let policy = Arc::get_mut(&mut plan.policy).expect("nothing else holds a new plan's policy");
    Arc::get_mut(&mut policy.leases)
        .expect("nothing else holds a new plan's leases")
        .set_backend("forge", backend);
    plan
}

fn lease_plan(backend: Arc<FakeBackend>) -> ProxyPlan {
    lease_plan_with("TOKEN", backend)
}

fn note_request() -> (reqwest::Url, Vec<(String, String)>) {
    (
        reqwest::Url::parse("https://forge.example.com/api/v4/projects/42/merge_requests/7/notes")
            .unwrap(),
        vec![("private-token".to_string(), "forge_placeholder".to_string())],
    )
}

/// Mint what a note request needs, then authorize it
async fn send_note(plan: &ProxyPlan) -> Result<(Vec<String>, String)> {
    let (url, mut headers) = note_request();
    plan.policy
        .refresh_pending(
            "forge.example.com",
            "POST",
            &url,
            &headers,
            &JsonBody::default(),
        )
        .await;
    let injected = plan.policy.authorize(
        "forge.example.com",
        "POST",
        &mut url.clone(),
        &mut headers,
        &mut JsonBody::default(),
    )?;
    Ok((injected, headers[0].1.clone()))
}

/// A first lease that lasts one second, then long ones. The first is due for
/// renewal after three quarters of a second.
fn short_then_long(n: usize) -> Option<chrono::Duration> {
    Some(if n == 1 {
        chrono::Duration::seconds(1)
    } else {
        chrono::Duration::hours(1)
    })
}

/// Past the first lease's renewal time
const PAST_RENEWAL: std::time::Duration = std::time::Duration::from_millis(850);

#[tokio::test]
async fn a_lease_is_minted_once_when_a_request_first_needs_it() {
    let backend = FakeBackend::new(|_| Some(chrono::Duration::hours(1)));
    let plan = lease_plan(backend.clone());
    assert_eq!(plan.child_env["TOKEN"], "forge_placeholder");
    assert!(
        plan.pending().is_empty(),
        "a lease is never a pending secret"
    );
    // Nothing is minted until a request carries the placeholder
    assert_eq!(backend.mints(), 0);

    // Concurrent requests share one lease
    let (first, second) = tokio::join!(send_note(&plan), send_note(&plan));
    let (injected, header) = first.unwrap();
    assert_eq!(injected, vec!["lease:forge".to_string()]);
    assert_eq!(header, "minted-1");
    assert_eq!(second.unwrap().1, "minted-1");
    assert_eq!(send_note(&plan).await.unwrap().1, "minted-1");
    assert_eq!(backend.mints(), 1);

    let mut body = b"token minted-1".to_vec();
    redact_values(&mut body, &plan.policy.redactions());
    assert_eq!(body, b"token forge_placeholder");

    // A request on another route neither mints nor injects
    let mut headers = vec![("private-token".to_string(), "forge_placeholder".to_string())];
    assert!(
        authorize(
            &plan,
            "forge.example.com",
            "GET",
            "/api/v4/user",
            &mut headers
        )
        .is_err()
    );
}

#[tokio::test]
async fn an_expiring_lease_is_replaced_and_its_old_value_stays_redacted() {
    let backend = FakeBackend::new(short_then_long);
    let plan = lease_plan(backend.clone());
    assert_eq!(send_note(&plan).await.unwrap().1, "minted-1");
    assert_eq!(send_note(&plan).await.unwrap().1, "minted-1");
    tokio::time::sleep(PAST_RENEWAL).await;
    assert_eq!(send_note(&plan).await.unwrap().1, "minted-2");
    assert_eq!(backend.mints(), 2);

    let mut body = b"old minted-1, new minted-2".to_vec();
    redact_values(&mut body, &plan.policy.redactions());
    assert_eq!(body, b"old forge_placeholder, new forge_placeholder");
}

#[tokio::test]
async fn ending_the_session_revokes_every_minted_lease_and_stops_minting() {
    let backend = FakeBackend::new(short_then_long);
    let plan = lease_plan(backend.clone());
    send_note(&plan).await.unwrap();
    tokio::time::sleep(PAST_RENEWAL).await;
    send_note(&plan).await.unwrap();

    plan.policy.leases.revoke_all(&plan.policy.values).await;
    assert_eq!(backend.revoked(), ["lease-1", "lease-2"]);

    let error = send_note(&plan).await.unwrap_err().to_string();
    assert!(error.contains("session is ending"), "{error}");
    assert_eq!(backend.mints(), 2);
}

#[tokio::test]
async fn a_lease_that_has_already_expired_is_never_injected() {
    let backend = FakeBackend::new(|_| Some(chrono::Duration::seconds(-1)));
    let plan = lease_plan(backend.clone());
    let error = send_note(&plan).await.unwrap_err().to_string();
    assert!(error.contains("could not be minted"), "{error}");
    assert_eq!(
        plan.policy.values.value(&Source::Lease {
            lease: "forge".to_string(),
            credential: "TOKEN".to_string(),
        }),
        None
    );
    // It was minted, so it is revoked at the end
    plan.policy.leases.revoke_all(&plan.policy.values).await;
    assert_eq!(backend.revoked(), ["lease-1"]);
}

#[tokio::test]
async fn a_failed_mint_refuses_the_request_with_the_reason_and_waits_to_retry() {
    let backend = FakeBackend::failing();
    let plan = lease_plan(backend.clone());
    let error = send_note(&plan).await.unwrap_err().to_string();
    assert!(
        error.contains("lease 'forge' could not be minted"),
        "{error}"
    );
    // The backend's own error can quote a parent credential, so it stays in
    // fnox's log
    assert!(!error.contains("parent token rejected"), "{error}");
    // The next request right away gets the same answer without another try
    let again = send_note(&plan).await.unwrap_err().to_string();
    assert_eq!(again, error);
    assert_eq!(backend.mints(), 1);
}

#[tokio::test]
async fn a_lease_without_the_rule_credential_is_refused() {
    let backend = FakeBackend::new(|_| None);
    let plan = lease_plan_with("OTHER", backend.clone());
    let error = send_note(&plan).await.unwrap_err().to_string();
    assert!(error.contains("the lease has no 'OTHER'"), "{error}");
    // It was minted, so it is revoked at the end
    plan.policy.leases.revoke_all(&plan.policy.values).await;
    assert_eq!(backend.revoked(), ["lease-1"]);
}

#[test]
fn a_lease_rule_defaults_its_variable_to_the_lease_credential() {
    let config = ProxyConfig {
        rules: vec![lease_rule("forge", None)],
        ..ProxyConfig::default()
    };
    let gitlab = leases(
        r#"
[forge]
type = "gitlab"
url = "https://forge.example.com"
project = "team/app"
"#,
    );
    let plan =
        ProxyPlan::with_leases(&config, &IndexMap::new(), &gitlab, LeaseSetup::default()).unwrap();
    assert_eq!(plan.child_env["GITLAB_TOKEN"], "forge_placeholder");

    let mut config = config;
    config.rules[0].env = Some("FORGE_TOKEN".to_string());
    let plan =
        ProxyPlan::with_leases(&config, &IndexMap::new(), &gitlab, LeaseSetup::default()).unwrap();
    assert_eq!(plan.child_env.keys().collect::<Vec<_>>(), ["FORGE_TOKEN"]);
}

#[test]
fn rejects_lease_rules_that_cannot_work() {
    let plan = |rule: ProxyRule, toml: &str| {
        let config = ProxyConfig {
            rules: vec![rule],
            ..ProxyConfig::default()
        };
        ProxyPlan::with_leases(
            &config,
            &IndexMap::new(),
            &leases(toml),
            LeaseSetup::default(),
        )
        .err()
        .map(|error| error.to_string())
        .unwrap_or_default()
    };
    let vault = r#"
[forge]
type = "vault"
address = "https://vault.example.com"
secret_path = "database/creds/app"
env_map = { username = "DB_USER", password = "DB_PASSWORD" }
"#;
    assert!(plan(lease_rule("forge", None), vault).contains("set `credential`"));
    assert!(plan(lease_rule("forge", Some("OTHER")), vault).contains("doesn't produce 'OTHER'"));
    // Picking one gets past the rule checks to the backend's own
    let picked = plan(lease_rule("forge", Some("DB_PASSWORD")), vault);
    assert!(
        !picked.contains("credential") && !picked.contains("produce"),
        "{picked}"
    );

    let command = "[forge]\ntype = \"command\"\ncreate_command = \"true\"\n";
    assert!(plan(lease_rule("forge", None), command).contains("needs `credential`"));

    let sts = r#"
[forge]
type = "aws-sts"
region = "us-east-1"
role_arn = "arn:aws:iam::123456789012:role/app"
"#;
    assert!(plan(lease_rule("forge", Some("AWS_SESSION_TOKEN")), sts).contains("sign requests"));
    assert!(plan(lease_rule("missing", None), command).contains("unknown lease 'missing'"));

    let mut both = lease_rule("forge", None);
    both.secret = Some("TOKEN".to_string());
    assert!(plan(both, command).contains("sets both secret and lease"));
    let mut neither = lease_rule("forge", None);
    neither.lease = None;
    assert!(plan(neither, command).contains("needs a secret or a lease"));
    assert!(plan(lease_rule("forge", Some(" ")), command).contains("empty credential"));
    let mut secret_credential = lease_rule("forge", Some("TOKEN"));
    secret_credential.lease = None;
    secret_credential.secret = Some("TOKEN".to_string());
    assert!(plan(secret_credential, command).contains("only a lease rule"));
}

/// Python 3.13+ verifies with OpenSSL's `X509_STRICT` flag by default, which
/// requires a keyUsage extension on the CA and an authority key identifier on
/// every certificate it signs (#1160).
#[test]
fn certificates_satisfy_strict_x509_verification() {
    use x509_parser::prelude::*;

    fn subject_key_id<'a>(certificate: &'a X509Certificate<'_>) -> Option<&'a [u8]> {
        certificate
            .extensions()
            .iter()
            .find_map(|extension| match extension.parsed_extension() {
                ParsedExtension::SubjectKeyIdentifier(id) => Some(id.0),
                _ => None,
            })
    }

    let authority = super::ca::CertificateAuthority::new().unwrap();
    let (host, _key) = authority.host_certificate("api.github.com").unwrap();
    let (_, ca) = X509Certificate::from_der(authority.certificate.der()).unwrap();
    let (_, host) = X509Certificate::from_der(host.der()).unwrap();

    let constraints = ca
        .basic_constraints()
        .unwrap()
        .expect("CA basicConstraints");
    assert!(constraints.critical && constraints.value.ca);
    let key_usage = ca.key_usage().unwrap().expect("CA keyUsage");
    assert!(key_usage.value.key_cert_sign());
    let ca_key_id = subject_key_id(&ca).expect("CA subject key identifier");

    let authority_key_id = host
        .extensions()
        .iter()
        .find_map(|extension| match extension.parsed_extension() {
            ParsedExtension::AuthorityKeyIdentifier(aki) => aki.key_identifier.as_ref(),
            _ => None,
        })
        .expect("host certificate authority key identifier");
    assert_eq!(authority_key_id.0, ca_key_id);
}

#[test]
fn audit_log_receives_proxied_and_refused_requests() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("audit.log");
    let mut plan = policy();
    // `policy()` hands back a sole owner, so the flag can be flipped in place
    let policy = std::sync::Arc::get_mut(&mut plan.policy).unwrap();
    policy.audit = true;
    policy
        .audit_log
        .set(super::policy::AuditSink {
            writer: Arc::new(fnox_core::audit::AuditWriter::spawn(log.clone())),
            profile: vec!["default".to_string()],
        })
        .unwrap();
    policy.audit_proxied(
        "GET",
        "api.github.com",
        "/repos/example/x",
        &["GITHUB_TOKEN".into()],
        &[],
        None,
    );
    policy.audit_refused("POST", "evil.example", Some("/x"), "no rule", None);
    policy.audit_proxied(
        "GET",
        "api.github.com",
        "/repos/example/real-token",
        &[],
        &[],
        None,
    );
    policy.audit_refused(
        "POST",
        "evil.example",
        Some("/real-token"),
        "bad real-token",
        None,
    );

    // Shutdown waits for the writer thread, which appends in the background
    policy
        .audit_log
        .get()
        .unwrap()
        .writer
        .flush(std::time::Duration::from_secs(5));
    let entries = fnox_core::audit::tail(&log, 10, |_| true).unwrap();
    assert_eq!(entries.len(), 4);
    assert!(
        !std::fs::read_to_string(&log)
            .unwrap()
            .contains("real-token"),
        "known secret values are redacted from paths and reasons"
    );
    let served = entries[0].request.as_ref().unwrap();
    assert_eq!(served.injected, ["GITHUB_TOKEN"]);
    assert!(served.refused.is_none());
    let refused = entries[1].request.as_ref().unwrap();
    assert_eq!(refused.refused.as_deref(), Some("no rule"));
    assert_eq!(refused.path, "/x");
    assert_eq!(entries[0].command, "proxy");
}

#[tokio::test]
async fn shutdown_does_not_wait_for_idle_connections_and_keeps_audit_entries() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("audit.log");
    let mut plan = policy();
    let policy_mut = std::sync::Arc::get_mut(&mut plan.policy).unwrap();
    policy_mut.audit = true;
    policy_mut
        .audit_log
        .set(super::policy::AuditSink {
            writer: Arc::new(fnox_core::audit::AuditWriter::spawn(log.clone())),
            profile: vec!["default".to_string()],
        })
        .unwrap();
    let running = RunningProxy::start(plan, ProxyListener::Loopback)
        .await
        .unwrap();
    let address = running.address.unwrap();
    // One client sits idle with its handler waiting for a request line...
    let _idle = tokio::net::TcpStream::connect(address).await.unwrap();
    // ...and another is refused for bad credentials, which is audited at once
    let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
    tokio::io::AsyncWriteExt::write_all(
        &mut client,
        b"CONNECT api.github.com:443 HTTP/1.1\r\nProxy-Authorization: Basic d3Jvbmc6d3Jvbmc=\r\n\r\n",
    )
    .await
    .unwrap();
    let mut response = [0u8; 12];
    client.read_exact(&mut response).await.unwrap();

    tokio::time::timeout(std::time::Duration::from_secs(10), running.shutdown())
        .await
        .expect("shutdown must not wait for open client connections");
    let entries = fnox_core::audit::tail(&log, 10, |_| true).unwrap();
    assert_eq!(entries.len(), 1, "the refusal is on disk after shutdown");
}

#[tokio::test]
async fn requests_after_shutdown_are_not_queued_to_the_closed_audit_log() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("audit.log");
    let mut plan = policy();
    let policy_mut = std::sync::Arc::get_mut(&mut plan.policy).unwrap();
    policy_mut.audit = true;
    policy_mut
        .audit_log
        .set(super::policy::AuditSink {
            writer: Arc::new(fnox_core::audit::AuditWriter::spawn(log.clone())),
            profile: vec!["default".to_string()],
        })
        .unwrap();
    let running = RunningProxy::start(plan, ProxyListener::Loopback)
        .await
        .unwrap();
    let policy = running.policy.clone();
    running.shutdown().await;
    // A handler that outlived the grace period records after the final flush;
    // the closed log refuses it, so it is reported on stderr, not queued
    policy.audit_refused("GET", "api.github.com:443", Some("/late"), "late", None);
    policy.audit_proxied("GET", "api.github.com", "/late", &[], &[], None);
    let sink = policy.audit_log.get().unwrap();
    assert!(!sink.record_for_test());
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(
        fnox_core::audit::tail(&log, 10, |_| true)
            .unwrap()
            .is_empty()
    );
}

/// Headers with a Basic login whose text is `login`
fn login_headers(login: &str) -> Vec<(String, String)> {
    vec![("Authorization".to_string(), basic(login))]
}

#[test]
fn substitutes_inside_a_basic_login() {
    for (login, expected) in [
        ("me:ghp_placeholder", "me:real-token"),
        ("ghp_placeholder:x-oauth-basic", "real-token:x-oauth-basic"),
    ] {
        let mut headers = login_headers(login);
        let (injected, _) = authorize(
            &policy(),
            "api.github.com",
            "GET",
            "/repos/example/fnox",
            &mut headers,
        )
        .unwrap();
        assert_eq!(injected, ["GITHUB_TOKEN"]);
        assert_eq!(headers, login_headers(expected));
    }
}

#[test]
fn a_placeholder_can_be_a_whole_encoded_login_or_header() {
    let generated = "fnox_proxy_0123456789abcdef01234567";
    // It can be decoded too, so that doesn't tell the two forms apart
    assert!(super::basic::BasicLogin::parse(&format!("Basic {generated}")).is_some());
    let login = "bWU6cmVhbA==";
    for (placeholder, value, header, expected) in [
        (
            generated,
            login,
            format!("Basic {generated}"),
            format!("Basic {login}"),
        ),
        (
            "Basic YTpi",
            "Basic bWU6cmVhbA==",
            "Basic YTpi".to_string(),
            format!("Basic {login}"),
        ),
        // `QUJD` is `ABC` encoded, so this one spells it twice, once by accident
        (
            "QUJD",
            login,
            basic("ABCQUJD:x"),
            basic(&format!("ABC{login}:x")),
        ),
    ] {
        let mut config = config();
        config.rules[0].placeholder = Some(placeholder.to_string());
        let plan = ProxyPlan::new(
            &config,
            &[("GITHUB_TOKEN".to_string(), value.to_string())]
                .into_iter()
                .collect(),
        )
        .unwrap();
        let mut headers = vec![("Authorization".to_string(), header)];
        let (injected, _) = authorize(
            &plan,
            "api.github.com",
            "GET",
            "/repos/example/fnox",
            &mut headers,
        )
        .unwrap();
        assert_eq!(injected, ["GITHUB_TOKEN"]);
        assert_eq!(headers[0].1, expected);
    }
}

#[test]
fn an_encoded_login_that_spells_a_placeholder_does_not_hold_it() {
    // `QUJD` is `ABC` encoded
    for (login, expected) in [
        ("ABC:x", "ABC:x"),
        ("ABC:ghp_placeholder", "ABC:real-token"),
    ] {
        let mut config = config();
        config.rules.push(ProxyRule {
            machines: Vec::new(),
            optional: false,
            dormant: false,
            secret: Some("OTHER".to_string()),
            allow_encoded_slashes: false,
            graphql: None,
            placeholder: Some("QUJD".to_string()),
            ..config.rules[0].clone()
        });
        for _ in 0..2 {
            config.rules.reverse();
            let plan = ProxyPlan::new(
                &config,
                &[
                    ("GITHUB_TOKEN".to_string(), "real-token".to_string()),
                    ("OTHER".to_string(), "other-real".to_string()),
                ]
                .into_iter()
                .collect(),
            )
            .unwrap();
            let mut headers = login_headers(login);
            authorize(
                &plan,
                "api.github.com",
                "GET",
                "/repos/example/fnox",
                &mut headers,
            )
            .unwrap();
            assert_eq!(headers, login_headers(expected));
        }
    }
}

#[test]
fn basic_logins_without_a_placeholder_are_unchanged() {
    for value in [
        basic("me:my-own-password")
            .trim_end_matches('=')
            .to_string(),
        "Basic not base64".to_string(),
        "basic /w==".to_string(),
        "Basic".to_string(),
    ] {
        let mut headers = vec![("authorization".to_string(), value.clone())];
        let (injected, _) = authorize(
            &policy(),
            "api.github.com",
            "GET",
            "/repos/example/fnox",
            &mut headers,
        )
        .unwrap();
        assert!(injected.is_empty());
        assert_eq!(headers[0].1, value);
    }
}

#[test]
fn a_placeholder_in_a_basic_login_gets_every_check() {
    let mut config = config();
    // An allowed route that takes no credential
    config.rules.push(ProxyRule {
        machines: Vec::new(),
        optional: false,
        dormant: false,
        secret: Some("OTHER".to_string()),
        paths: vec!["/open/**".to_string()],
        allow_encoded_slashes: false,
        graphql: None,
        placeholder: Some("other-one".to_string()),
        ..config.rules[0].clone()
    });
    let plan = ProxyPlan::new(
        &config,
        &[
            ("GITHUB_TOKEN".to_string(), "real-token".to_string()),
            ("OTHER".to_string(), "other:real".to_string()),
        ]
        .into_iter()
        .collect(),
    )
    .unwrap();
    let login = login_headers("me:ghp_placeholder");
    let refusal = |method: &str, target: &str, mut headers: Vec<(String, String)>| {
        let before = headers.clone();
        let error = authorize(&plan, "api.github.com", method, target, &mut headers).unwrap_err();
        assert_eq!(headers, before);
        error.to_string()
    };
    let outside = "outside its allowed route or target";
    let twice = "appeared more than once";
    for (method, target, headers, reason) in [
        ("GET", "/open/x", login.clone(), outside),
        (
            "POST",
            "/repos/example/fnox",
            login.clone(),
            "allowed route",
        ),
        (
            "GET",
            "/repos/example/fnox",
            vec![("x-login".to_string(), login[0].1.clone())],
            outside,
        ),
        (
            "GET",
            "/repos/example/fnox",
            login_headers("ghp_placeholder:ghp_placeholder"),
            twice,
        ),
        (
            "GET",
            "/repos/example/fnox?q=ghp_placeholder",
            login.clone(),
            twice,
        ),
        (
            "GET",
            "/repos/example/fnox",
            [login.clone(), github_headers()].concat(),
            twice,
        ),
        (
            "GET",
            "/repos/example/fnox",
            login_headers("ghp_placeholder"),
            "malformed Basic login",
        ),
        (
            "GET",
            "/open/x",
            login_headers("other-one:"),
            "the value of 'OTHER' has a colon",
        ),
    ] {
        let error = refusal(method, target, headers);
        assert!(error.contains(reason), "{method} {target}: {error}");
        assert!(!error.contains("other:real"), "{error}");
    }
}

#[test]
fn a_pending_secret_is_found_inside_a_basic_login() {
    let plan = pending_plan();
    let url = reqwest::Url::parse("https://api.github.com/repos/example/fnox").unwrap();
    let mut headers = login_headers("me:ghp_placeholder");
    let needed = plan.policy.sources_needed(
        "api.github.com",
        "GET",
        &url,
        &headers,
        &JsonBody::default(),
    );
    assert_eq!(needed, [&Source::secret("GITHUB_TOKEN")]);
    let error = authorize(
        &plan,
        "api.github.com",
        "GET",
        "/repos/example/fnox",
        &mut headers,
    )
    .unwrap_err();
    assert!(error.to_string().contains("is not set yet"), "{error}");
}

#[test]
fn redacts_an_echoed_basic_login() {
    let plan = policy();
    for login in ["me:real-token", "x-access-token:real-token", "real-token:"] {
        let echo = format!("you sent {}", basic(login));
        let redacted = redact_string(&echo, &plan.policy.redactions());
        assert!(redacted.contains("ghp_placeholder"), "{redacted}");
        assert!(!redacted.contains(&basic(login)), "{redacted}");
        let whole = redact_streamed(
            echo.as_bytes(),
            &(1..echo.len()).collect::<Vec<_>>(),
            &plan.policy.redactions(),
        );
        assert_eq!(whole, redacted.as_bytes());
    }
}

#[test]
fn encoding_a_login_again_does_not_spell_another_placeholder() {
    for basic_first in [true, false] {
        let mut config = config();
        config.rules[0].placeholder = Some("first_placeholder".to_string());
        config.rules.push(ProxyRule {
            machines: Vec::new(),
            optional: false,
            dormant: false,
            secret: Some("OTHER".to_string()),
            header: Some("x-key".to_string()),
            // How `AAA` starts a login
            allow_encoded_slashes: false,
            graphql: None,
            placeholder: Some("QUFB".to_string()),
            ..config.rules[0].clone()
        });
        if !basic_first {
            config.rules.reverse();
        }
        let values = [
            ("GITHUB_TOKEN".to_string(), "AAA".to_string()),
            ("OTHER".to_string(), "bbb".to_string()),
        ];
        let plan = ProxyPlan::new(&config, &values.into_iter().collect()).unwrap();
        let mut headers = login_headers("first_placeholder:password");
        headers.push(("x-key".to_string(), "QUFB".to_string()));
        let target = "/repos/example/fnox";
        authorize(&plan, "api.github.com", "GET", target, &mut headers).unwrap();
        assert_eq!(headers[0].1, basic("AAA:password"));
        assert_eq!(headers[1].1, "bbb");
    }
}

#[test]
fn redacts_overlapping_matches_whole() {
    let redaction = |value: &str, placeholder: &str| Redaction {
        value: value.as_bytes().to_vec(),
        placeholder: placeholder.as_bytes().to_vec(),
        lenient: false,
        json: false,
    };
    let redactions = [
        redaction("overlapped", "[A]"),
        redaction("ped-value", "[B]"),
        redaction("value-tail", "[C]"),
    ];
    let body = b"x overlapped-value-tail y ped-value overlappedoverlapped";
    let whole = redact_bytes(body, &redactions);
    assert_eq!(whole, b"x [A] y [B] [A][A]");
    for first in 0..=body.len() {
        for second in first..=body.len() {
            assert_eq!(redact_streamed(body, &[first, second], &redactions), whole);
        }
    }
}

#[test]
fn a_value_next_to_other_text_does_not_spell_another_placeholder() {
    // With `x-ab` in place of `one`, the text has `ab-cd` twice
    for one_first in [true, false] {
        let mut config = config();
        config.rules[0].placeholder = Some("one".to_string());
        config.rules.push(ProxyRule {
            machines: Vec::new(),
            optional: false,
            dormant: false,
            secret: Some("OTHER".to_string()),
            allow_encoded_slashes: false,
            graphql: None,
            placeholder: Some("ab-cd".to_string()),
            ..config.rules[0].clone()
        });
        if !one_first {
            config.rules.reverse();
        }
        let values = [
            ("GITHUB_TOKEN".to_string(), "x-ab".to_string()),
            ("OTHER".to_string(), "real".to_string()),
        ];
        let plan = ProxyPlan::new(&config, &values.into_iter().collect()).unwrap();
        let target = "/repos/example/fnox";
        for encode in [|text: &str| text.to_string(), |text: &str| basic(text)] {
            let mut headers = vec![("authorization".to_string(), encode("me:one-cd ab-cd"))];
            authorize(&plan, "api.github.com", "GET", target, &mut headers).unwrap();
            assert_eq!(headers[0].1, encode("me:x-ab-cd real"));
        }
    }
}

#[test]
fn a_query_value_next_to_other_text_does_not_spell_another_placeholder() {
    for reversed in [false, true] {
        let mut config = config();
        config.rules[0].header = None;
        config.rules[0].query = Some("q".to_string());
        config.rules[0].placeholder = Some("P1".to_string());
        config.rules.push(ProxyRule {
            machines: Vec::new(),
            optional: false,
            dormant: false,
            secret: Some("OTHER".to_string()),
            allow_encoded_slashes: false,
            graphql: None,
            placeholder: Some("abZ".to_string()),
            ..config.rules[0].clone()
        });
        if reversed {
            config.rules.reverse();
        }
        let values = [
            ("GITHUB_TOKEN".to_string(), "ab".to_string()),
            ("OTHER".to_string(), "secret b".to_string()),
        ];
        let plan = ProxyPlan::new(&config, &values.into_iter().collect()).unwrap();
        for (query, expected, count) in [("P1Z", "abZ", 1), ("P1Z-abZ", "abZ-secret+b", 2)] {
            let target = format!("/repos/example/fnox?a=%20&q={query}");
            let (injected, url) =
                authorize(&plan, "api.github.com", "GET", &target, &mut []).unwrap();
            assert_eq!(injected.len(), count);
            assert!(url.ends_with(&format!("?a=%20&q={expected}")), "{url}");
        }
    }
}

#[test]
fn redacts_long_runs_of_a_repeated_value_quickly() {
    let redactions = [Redaction {
        value: vec![b'a'; 1024],
        placeholder: b"[A]".to_vec(),
        lenient: true,
        json: false,
    }];
    let started = std::time::Instant::now();
    let redacted = redact_bytes(&vec![b'a'; 65536], &redactions);
    assert!(!redacted.contains(&b'a'));
    // Seconds more than this if every position is searched byte by byte
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
}

#[test]
fn dormant_rules_still_validate_names_and_placeholders() {
    let mut config = config();
    let rule = &mut config.rules[0];
    rule.optional = true;
    rule.dormant = true;
    rule.secret = Some("API_*".into());
    assert!(validate_rule(rule).is_err());
    rule.secret = Some("API_TOKEN".into());
    rule.placeholder = Some(String::new());
    assert!(validate_rule(rule).is_err());
    rule.placeholder = Some("valid".into());
    validate_rule(rule).unwrap();
}

#[test]
fn permissive_egress_never_tunnels_dotted_rule_hosts() {
    let mut config = config();
    config.egress = ProxyEgress::Permissive;
    for pattern in ["api.example.com", "*.example.com"] {
        config.rules[0].domain = pattern.into();
        for dormant in [true, false] {
            config.rules[0].optional = true;
            config.rules[0].dormant = dormant;
            let plan = ProxyPlan::new(&config, &IndexMap::new()).unwrap();
            let (host, _) = parse_connect_target("API.example.com.:443").unwrap();
            assert!(!plan.policy.allows_tunnel(&host));
            assert!(plan.policy.allows_tunnel("other.example.org"));
        }
    }
}
