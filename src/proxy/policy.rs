//! Request policy: which secret may be injected where, and redaction of
//! echoed values in responses.

use super::basic::{BasicLogin, Edit, Position, splice};
use super::*;
use fnox_core::audit::AuditClient;

/// What a rule injects: a secret, or one credential of a lease the proxy
/// mints
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum Source {
    Secret(String),
    Lease { lease: String, credential: String },
}

impl Source {
    pub(super) fn secret(name: &str) -> Self {
        Self::Secret(name.to_string())
    }

    /// The secret or lease name
    pub(super) fn name(&self) -> &str {
        match self {
            Self::Secret(secret) => secret,
            Self::Lease { lease, .. } => lease,
        }
    }

    /// Whether both are one secret, or credentials of one lease
    pub(super) fn is_same_credential(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Secret(a), Self::Secret(b)) => a == b,
            (Self::Lease { lease: a, .. }, Self::Lease { lease: b, .. }) => a == b,
            _ => false,
        }
    }

    /// How a `proxied request` audit line names it
    pub(super) fn label(&self) -> String {
        match self {
            Self::Secret(secret) => secret.clone(),
            Self::Lease { lease, .. } => format!("lease:{lease}"),
        }
    }
}

impl std::fmt::Display for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Secret(secret) => write!(f, "secret '{secret}'"),
            Self::Lease { lease, .. } => write!(f, "lease '{lease}'"),
        }
    }
}

/// Where in a request a rule allows its placeholder to be replaced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Target {
    /// Lowercased header name.
    Header(String),
    /// Decoded, case-sensitive query parameter name.
    Query(String),
    /// JSON Pointer to a string in the body. See `json.rs`.
    Json(String),
}

impl Target {
    pub(super) fn for_rule(rule: &ProxyRule) -> Self {
        match (&rule.query, &rule.json_pointer) {
            (Some(name), _) => Self::Query(name.clone()),
            (None, Some(pointer)) => Self::Json(pointer.clone()),
            (None, None) => Self::Header(
                rule.header
                    .as_deref()
                    .unwrap_or(DEFAULT_HEADER)
                    .to_ascii_lowercase(),
            ),
        }
    }
}

/// Describes where a rule substitutes its placeholder, such as `header=authorization`.
pub fn target_label(rule: &ProxyRule) -> String {
    match Target::for_rule(rule) {
        Target::Header(name) => format!("header={name}"),
        Target::Query(name) => format!("query={name}"),
        Target::Json(pointer) => format!("json_pointer={}", pointer.escape_debug()),
    }
}

/// Whether a rule's `domain` pattern covers a CONNECT target. A leading `*.`
/// matches exactly one subdomain label, never the apex or deeper names.
pub(super) fn domain_matches(pattern: &str, domain: &str) -> bool {
    match pattern.strip_prefix("*.") {
        Some(suffix) => domain
            .strip_suffix(suffix)
            .and_then(|label| label.strip_suffix('.'))
            .is_some_and(|label| !label.is_empty() && !label.contains('.')),
        None => pattern == domain,
    }
}

#[derive(Debug)]
pub(super) struct PreparedRule {
    pub(super) source: Source,
    pub(super) domain: String,
    pub(super) target: Target,
    pub(super) methods: HashSet<String>,
    pub(super) paths: Option<GlobSet>,
    pub(super) allow_encoded_slashes: bool,
    pub(super) graphql: Option<GraphqlLimit>,
    pub(super) json: Option<JsonField>,
    pub(super) placeholder: String,
}

impl PreparedRule {
    pub(super) fn method_matches(&self, method: &str) -> bool {
        self.methods.is_empty() || self.methods.contains(method)
    }

    /// `paths` globs are matched against the path as written, but a server
    /// may decode `%2F` and the like into separators and route the request
    /// elsewhere, so a rule with `paths` doesn't match such a path. With
    /// `allow_encoded_slashes` it can match one with `%2F`, if the globs allow
    /// it in both readings, so that the server's reading makes no difference.
    pub(super) fn route_matches(&self, method: &str, path: &str) -> bool {
        self.method_matches(method)
            && self.paths.as_ref().is_none_or(|patterns| {
                patterns.is_match(path)
                    && (!has_encoded_separator(path)
                        || self.allow_encoded_slashes
                            && decode_slashes(path).is_some_and(|path| patterns.is_match(path)))
            })
    }
}

/// Queue to the thread that appends request records to the audit log
#[derive(Debug, Clone)]
pub(super) struct AuditSink {
    pub(super) writer: Arc<fnox_core::audit::AuditWriter>,
    pub(super) profile: Vec<String>,
}

impl AuditSink {
    #[cfg(test)]
    pub(super) fn record_for_test(&self) -> bool {
        self.record(fnox_core::audit::AuditRequest {
            method: "GET".into(),
            domain: "x".into(),
            path: "/".into(),
            injected: Vec::new(),
            graphql: Vec::new(),
            refused: None,
            client: None,
        })
    }

    /// Returns false once the log is closed at shutdown, so the caller
    /// reports the request on stderr instead of queueing it where exit loses it
    fn record(&self, request: fnox_core::audit::AuditRequest) -> bool {
        self.writer
            .send(fnox_core::audit::request_entry(&self.profile, request))
    }
}

#[derive(Debug)]
pub(super) struct ProxyPolicy {
    pub(super) egress: ProxyEgress,
    pub(super) audit: bool,
    /// Where request records go when the `[audit]` log is on, and the active
    /// profiles to record with them. Unset, requests are logged through tracing.
    pub(super) audit_log: std::sync::OnceLock<AuditSink>,
    /// Largest request body accepted from a client, if there is a limit
    pub(super) max_body_bytes: Option<u64>,
    pub(super) rules: Vec<PreparedRule>,
    /// The same rules as the MCP tools describe them
    pub(super) infos: Vec<RuleInfo>,
    pub(super) allow_domains: Vec<String>,
    pub(super) destinations: Arc<DestinationPolicy>,
    /// Password clients must send in `Proxy-Authorization`. Without it, other
    /// users' processes on a shared host could have credentials injected into
    /// their requests. It is not hidden from processes of the same user, which
    /// can read it from the child's environment.
    pub(super) token: String,
    pub(super) values: Arc<SecretValues>,
    /// The leases rules name, minted when a request first needs them
    pub(super) leases: Arc<ProxyLeases>,
    /// Serves MCP to `fnox mcp` relays that CONNECT to [`MCP_HOST`]
    pub(super) mcp: std::sync::OnceLock<McpSlot>,
    /// `mcp.secrets` as a reloaded config has it. `None` before a reload.
    pub(super) mcp_secrets: Option<Option<Vec<String>>>,
    /// The link to `fnox proxy-remote`, which CONNECTs to [`LINK_HOST`]
    pub(super) remote: std::sync::OnceLock<Arc<RemoteSession>>,
    /// Replaces this policy when the config changes, with `--reload`
    pub(super) live: std::sync::OnceLock<Arc<Live>>,
    pub(super) client: reqwest::Client,
}

/// A request target that is safe to log. A client sending plain HTTP through
/// the proxy uses an absolute URL as its target, which can carry a password
/// or a secret in the query string, so keep only the scheme, host, port, and
/// path. Other targets lose any query string and anything before an `@`.
pub(super) fn loggable_target(target: &str) -> String {
    if let Ok(url) = reqwest::Url::parse(target)
        && let Some(host) = url.host_str()
    {
        let port = url
            .port()
            .map(|port| format!(":{port}"))
            .unwrap_or_default();
        return format!("{}://{host}{port}{}", url.scheme(), url.path());
    }
    let target = target.split(['?', '#']).next().unwrap_or_default();
    target
        .rsplit_once('@')
        .map_or(target, |(_, rest)| rest)
        .to_string()
}

#[derive(Debug)]
pub(super) struct Redaction {
    pub(super) value: Vec<u8>,
    pub(super) placeholder: Vec<u8>,
    /// Also match the value written with percent escapes (any hex case, any
    /// subset of bytes escaped) and `+` for a space, as a server may echo a
    /// query secret back in a `Location` header or body.
    pub(super) lenient: bool,
    /// Also match the value with any JSON escapes
    pub(super) json: bool,
}

impl Redaction {
    /// Length of the input prefix that spells this redaction's value, if any.
    pub(super) fn match_len(&self, input: &[u8]) -> Option<usize> {
        let json = match self.json.then(|| match_json(&self.value, input)) {
            Some(JsonMatch::Full(length)) => Some(length),
            _ => None,
        };
        self.match_text(input).max(json)
    }

    /// [`Self::match_len`] without JSON escapes
    fn match_text(&self, input: &[u8]) -> Option<usize> {
        let as_is = input.starts_with(&self.value).then_some(self.value.len());
        // Without a `%`, text that spells the value as it is has no other
        // reading, so the slower search is not needed.
        if !self.lenient || (as_is.is_some() && !self.value.contains(&b'%')) {
            return as_is;
        }
        Self::match_lenient(&self.value, input)
    }

    /// The most input bytes a match can span: a lenient match may write
    /// every value byte as a three-byte `%XX` escape, and JSON as `\u00XX`.
    pub(super) fn max_match_len(&self) -> usize {
        if self.json {
            self.value.len() * 6
        } else if self.lenient {
            self.value.len() * 3
        } else {
            self.value.len()
        }
    }

    /// Whether some reading of `input` as this redaction's value reaches the
    /// end of `input` before the value is complete, so more input could
    /// still decide the match.
    pub(super) fn needs_more(&self, input: &[u8]) -> bool {
        if self.json && match_json(&self.value, input) == JsonMatch::Partial {
            return true;
        }
        if !self.lenient {
            return input.len() < self.value.len() && self.value.starts_with(input);
        }
        Self::needs_more_lenient(&self.value, input)
    }

    /// [`Self::needs_more`] over the readings [`Self::match_lenient`] tries.
    fn needs_more_lenient(value: &[u8], input: &[u8]) -> bool {
        let Some((&expected, rest_value)) = value.split_first() else {
            return false;
        };
        let Some(&first) = input.first() else {
            return true;
        };
        if first == b'%' {
            if input.len() < 3 {
                // A cut-off `%XX` escape could still spell `expected` only if
                // its high digit, when present, matches the high nibble.
                if input
                    .get(1)
                    .is_none_or(|&high| decode_hex_pair(high, b'0') == Some(expected & 0xF0))
                {
                    return true;
                }
            } else if decode_hex_pair(input[1], input[2]) == Some(expected)
                && Self::needs_more_lenient(rest_value, &input[3..])
            {
                return true;
            }
        }
        (first == expected || (first == b'+' && expected == b' '))
            && Self::needs_more_lenient(rest_value, &input[1..])
    }

    /// Matches `value` against `input` where each value byte may appear
    /// literally, as `+` for a space, or as a `%XX` escape. A literal `%` in the
    /// value can be either itself or the start of `%25`, so a failed branch
    /// backtracks and tries the other reading.
    pub(super) fn match_lenient(value: &[u8], input: &[u8]) -> Option<usize> {
        let (&expected, rest_value) = match value.split_first() {
            Some(split) => split,
            None => return Some(0),
        };
        let first = *input.first()?;
        let escaped = (first == b'%' && input.len() >= 3)
            .then(|| decode_hex_pair(input[1], input[2]))
            .flatten()
            .filter(|decoded| *decoded == expected);
        if escaped.is_some()
            && let Some(rest) = Self::match_lenient(rest_value, &input[3..])
        {
            return Some(rest + 3);
        }
        if first == expected || (first == b'+' && expected == b' ') {
            return Self::match_lenient(rest_value, &input[1..]).map(|rest| rest + 1);
        }
        None
    }
}

pub(super) fn decode_hex_pair(high: u8, low: u8) -> Option<u8> {
    let digit = |byte: u8| char::from(byte).to_digit(16);
    Some((digit(high)? * 16 + digit(low)?) as u8)
}

pub(super) fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let Some(byte) = decode_hex_pair(bytes[index + 1], bytes[index + 2])
        {
            decoded.push(byte);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

impl ProxyPolicy {
    /// What to redact from responses, given the values known now
    pub(super) fn redactions(&self) -> Arc<Vec<Redaction>> {
        self.values.redactions()
    }

    /// Resolve again the pending secrets this request needs, and mint or
    /// renew the leases it needs
    pub(super) async fn refresh_pending(
        &self,
        domain: &str,
        method: &str,
        url: &reqwest::Url,
        headers: &[(String, String)],
        body: &JsonBody,
    ) {
        let mut secrets = Vec::new();
        let mut leases = Vec::new();
        for source in self.sources_needed(domain, method, url, headers, body) {
            match source {
                Source::Secret(secret) => secrets.push(secret.as_str()),
                Source::Lease { lease, .. } => leases.push(lease.as_str()),
            }
        }
        if !secrets.is_empty() {
            self.values.refresh(&secrets).await;
        }
        if !leases.is_empty() {
            self.leases.ensure(&leases, &self.values).await;
        }
    }

    /// The sources of rules whose domain and route match a request and whose
    /// placeholder it carries in the rule's own header, query parameter or field,
    /// read the way [`Self::authorize`] reads them (query values decoded)
    pub(super) fn sources_needed(
        &self,
        domain: &str,
        method: &str,
        url: &reqwest::Url,
        headers: &[(String, String)],
        body: &JsonBody,
    ) -> Vec<&Source> {
        let path = url.path();
        let query = QuerySegments::parse(url.query());
        // `authorize` refuses such a request
        if self
            .repeated_placeholder(domain, headers, path, &query, body)
            .is_some()
        {
            return Vec::new();
        }
        self.rules
            .iter()
            .filter(|rule| {
                domain_matches(&rule.domain, domain)
                    && rule.route_matches(method, path)
                    && match &rule.target {
                        Target::Header(name) => headers.iter().any(|(header, value)| {
                            header.eq_ignore_ascii_case(name)
                                && header_place(value, &rule.placeholder).is_some()
                        }),
                        Target::Query(name) => query
                            .param_containing(&rule.placeholder)
                            .is_some_and(|param| param == *name),
                        Target::Json(_) => body.occurrences(&rule.placeholder) == 1,
                    }
            })
            .map(|rule| &rule.source)
            .collect()
    }

    /// A rule for `domain` whose placeholder a request has more than once
    fn repeated_placeholder(
        &self,
        domain: &str,
        headers: &[(String, String)],
        path: &str,
        query: &QuerySegments,
        body: &JsonBody,
    ) -> Option<&PreparedRule> {
        self.rules
            .iter()
            .filter(|rule| domain_matches(&rule.domain, domain))
            .find(|rule| {
                let in_head = Occurrences::count(&rule.placeholder, headers, path, query).total;
                in_head + body.occurrences(&rule.placeholder) > 1
            })
    }

    pub(super) fn has_domain(&self, domain: &str) -> bool {
        self.rules
            .iter()
            .any(|rule| domain_matches(&rule.domain, domain))
    }

    /// Whether a destination without a rule may be tunneled uninspected.
    pub(super) fn allows_tunnel(&self, domain: &str) -> bool {
        self.egress == ProxyEgress::Permissive
            || self
                .allow_domains
                .iter()
                .any(|pattern| domain_matches(pattern, domain))
    }

    /// Checks a `Proxy-Authorization` header value. Only `Basic` is accepted;
    /// the user name is ignored and the password must be the session token.
    pub(super) fn accepts_credentials(&self, header: &str) -> bool {
        let Some((scheme, encoded)) = header.trim().split_once(' ') else {
            return false;
        };
        if !scheme.eq_ignore_ascii_case("basic") {
            return false;
        }
        let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(encoded.trim()) else {
            return false;
        };
        let password = decoded
            .iter()
            .position(|byte| *byte == b':')
            .map_or(&[][..], |colon| &decoded[colon + 1..]);
        constant_time_eq(password, self.token.as_bytes())
    }

    /// Logs a request the proxy turned away. Like `proxied request` lines,
    /// it never includes headers, bodies, or values, and the destination is
    /// stripped of user information and query strings.
    pub(super) fn audit_refused(
        &self,
        method: &str,
        destination: &str,
        path: Option<&str>,
        reason: &str,
        client: Option<&AuditClient>,
    ) {
        if !self.audit {
            return;
        }
        // A path or reason can echo a secret value the client sent unsubstituted
        let redactions = self.redactions();
        let redact = |text: &str| redact_string(text, &redactions);
        let destination = redact(&loggable_target(destination));
        let reason = redact(reason);
        let reason = reason.as_str();
        let path = path.map(redact);
        let logged_path = path.as_deref().unwrap_or("-");
        let recorded = self.audit_log.get().is_some_and(|sink| {
            sink.record(fnox_core::audit::AuditRequest {
                method: method.to_string(),
                domain: destination.to_string(),
                path: path.clone().unwrap_or_default(),
                injected: Vec::new(),
                graphql: Vec::new(),
                refused: Some(reason.to_string()),
                client: client.cloned(),
            })
        });
        if recorded {
            tracing::debug!(target: "fnox::proxy", method, destination = %destination, path = logged_path, reason, "refused request");
        } else {
            tracing::info!(target: "fnox::proxy", method, destination = %destination, path = logged_path, reason, "refused request");
        }
    }

    /// Logs a request the proxy is forwarding. With the `[audit]` log on it is
    /// appended there and kept off stderr, which a full-screen child shares.
    pub(super) fn audit_proxied(
        &self,
        method: &str,
        domain: &str,
        path: &str,
        injected: &[String],
        graphql: &[String],
        client: Option<&AuditClient>,
    ) {
        if !self.audit {
            return;
        }
        let redactions = self.redactions();
        let graphql = &self.redacted(graphql)[..];
        let path = &redact_string(path, &redactions);
        let recorded = self.audit_log.get().is_some_and(|sink| {
            sink.record(fnox_core::audit::AuditRequest {
                method: method.to_string(),
                domain: domain.to_string(),
                path: path.to_string(),
                injected: injected.to_vec(),
                graphql: graphql.to_vec(),
                refused: None,
                client: client.cloned(),
            })
        });
        // Left out of the line if no rule limits them
        let operations = (!graphql.is_empty()).then(|| tracing::field::debug(graphql));
        if recorded {
            tracing::debug!(target: "fnox::proxy", method, domain, path, injected = ?injected, graphql = operations, "proxied request");
        } else {
            tracing::info!(target: "fnox::proxy", method, domain, path, injected = ?injected, graphql = operations, "proxied request");
        }
    }

    fn redacted(&self, texts: &[String]) -> Vec<String> {
        let redactions = self.redactions();
        texts
            .iter()
            .map(|text| redact_string(text, &redactions))
            .collect()
    }

    /// As [`Self::audit_proxied`], but for a request to `fnox proxy serve`,
    /// which must not be forwarded unless this returns true.
    pub(super) async fn audit_served(
        &self,
        method: &str,
        domain: &str,
        path: &str,
        injected: &[String],
        graphql: &[String],
        client: &AuditClient,
    ) -> bool {
        let Some(sink) = self.audit_log.get() else {
            return false;
        };
        let request = fnox_core::audit::AuditRequest {
            method: method.to_string(),
            domain: domain.to_string(),
            path: redact_string(path, &self.redactions()),
            injected: injected.to_vec(),
            graphql: self.redacted(graphql),
            refused: None,
            client: Some(client.clone()),
        };
        let entry = fnox_core::audit::request_entry(&sink.profile, request);
        sink.writer.send_confirmed(entry).await
    }

    /// The header or query parameter in which a request that
    /// [`Self::authorize`] changed from `before` to `after` still has a
    /// credential of its own, where a rule for `domain` would put one.
    pub(super) fn own_credential(
        &self,
        domain: &str,
        before: (&reqwest::Url, &[(String, String)]),
        after: (&reqwest::Url, &[(String, String)]),
    ) -> Option<String> {
        let rules = || {
            self.rules
                .iter()
                .filter(|rule| domain_matches(&rule.domain, domain))
        };
        let holds = |header: &str| {
            header.eq_ignore_ascii_case(DEFAULT_HEADER)
                || rules().any(|rule| {
                    matches!(&rule.target, Target::Header(name) if header.eq_ignore_ascii_case(name))
                })
        };
        let header = before
            .1
            .iter()
            .zip(after.1)
            .find(|((name, old), (_, new))| {
                holds(name) && (old == new || keeps_password(old, new))
            });
        if let Some(((name, _), _)) = header {
            return Some(name.to_ascii_lowercase());
        }
        before
            .0
            .query_pairs()
            .zip(after.0.query_pairs())
            .find_map(|((name, old), (_, new))| {
                let holds = rules()
                    .any(|rule| matches!(&rule.target, Target::Query(target) if *target == name));
                (holds && old == new).then(|| name.into_owned())
            })
    }

    /// Revokes the leases the proxy minted and finishes writing its log
    pub(super) async fn finish(self: Arc<Self>) {
        self.revoke_leases().await;
        self.close_log().await;
    }

    pub(super) async fn revoke_leases(&self) {
        self.leases.revoke_all(&self.values).await;
    }

    /// Finishes writing the log. Policies that share a writer need only one call.
    pub(super) async fn close_log(self: Arc<Self>) {
        // The caller may `process::exit` next; queued audit records must be on disk
        if self.audit_log.get().is_some() {
            let policy = self.clone();
            let _ = tokio::task::spawn_blocking(move || {
                if let Some(sink) = policy.audit_log.get()
                    && !sink.writer.close(std::time::Duration::from_secs(3))
                {
                    tracing::warn!(
                        "fnox proxy: could not finish writing the audit log; recent request records may be missing"
                    );
                }
            })
            .await;
        }
    }

    /// Replaces the placeholders in a request, all of them or none. `body` has
    /// passed [`JsonFields::check_body`] with these rules.
    pub(super) fn authorize(
        &self,
        domain: &str,
        method: &str,
        url: &mut reqwest::Url,
        headers: &mut [(String, String)],
        body: &mut JsonBody,
    ) -> Result<Vec<String>> {
        let path = url.path().to_string();
        let domain_rules: Vec<_> = self
            .rules
            .iter()
            .filter(|rule| domain_matches(&rule.domain, domain))
            .collect();
        if domain_rules.is_empty() {
            return Err(proxy_error(format!(
                "destination '{domain}' is not allowed"
            )));
        }

        let encoded = has_encoded_separator(&path);
        let ambiguous = || {
            let opted_in = domain_rules
                .iter()
                .filter(|rule| rule.allow_encoded_slashes && rule.method_matches(method))
                .any(|rule| !rule.route_matches(method, &path));
            proxy_error(if opted_in {
                "request path contains an ambiguous encoding; rules with `allow_encoded_slashes` accept only `%2F`, in a path that `paths` allows both as written and with `%2F` decoded"
            } else {
                "request path contains an ambiguous encoding, which rules with `paths` refuse"
            })
        };
        if !domain_rules
            .iter()
            .any(|rule| rule.route_matches(method, &path))
        {
            if encoded && domain_rules.iter().any(|rule| rule.method_matches(method)) {
                return Err(ambiguous());
            }
            return Err(proxy_error(format!(
                "{method} {domain}{path} does not match an allowed route"
            )));
        }

        let mut injected = Vec::new();
        let mut checked = HashSet::new();
        // Per header, and per segment of the query. Made together at the end,
        // because a value next to other text, or a login that is encoded
        // again, can spell another placeholder.
        let mut edits: Vec<Vec<HeaderEdit>> = headers.iter().map(|_| Vec::new()).collect();
        let query = QuerySegments::parse(url.query());
        let mut query_edits: Vec<Vec<Edit>> = query.raw.iter().map(|_| Vec::new()).collect();
        let mut body_values = Vec::new();
        if let Some(rule) = self.repeated_placeholder(domain, headers, &path, &query, body) {
            return Err(proxy_error(format!(
                "placeholder for '{}' appeared more than once",
                rule.source.name()
            )));
        }
        for rule in &domain_rules {
            if !checked.insert(rule.placeholder.as_str()) {
                continue;
            }

            let Occurrences {
                in_headers,
                in_path,
                total: in_head,
            } = Occurrences::count(&rule.placeholder, headers, &path, &query);
            let in_body = body.occurrences(&rule.placeholder);
            if in_head + in_body == 0 {
                continue;
            }
            let outside = || {
                let refused_for_encoding = encoded
                    && domain_rules.iter().any(|candidate| {
                        candidate.placeholder == rule.placeholder
                            && candidate.method_matches(method)
                            && !candidate.route_matches(method, &path)
                    });
                if refused_for_encoding {
                    return ambiguous();
                }
                proxy_error(format!(
                    "placeholder for '{}' appeared outside its allowed route or target",
                    rule.source.name()
                ))
            };
            let allows = |target: &dyn Fn(&Target) -> bool| {
                domain_rules.iter().any(|candidate| {
                    candidate.placeholder == rule.placeholder
                        && candidate.route_matches(method, &path)
                        && target(&candidate.target)
                })
            };

            // Checked after the placeholder's place, so a misplaced one is
            // reported as misplaced rather than as a secret to set
            let value = || {
                self.values
                    .value(&rule.source)
                    .ok_or_else(|| match &rule.source {
                        Source::Secret(secret) => proxy_error(format!(
                            "secret '{secret}' is not set yet; set it, for example with `fnox set {secret}`, and retry"
                        )),
                        Source::Lease { lease, .. } => self.leases.unavailable(lease),
                    })
            };

            let overlap = || {
                proxy_error(format!(
                    "placeholder for '{}' overlaps another placeholder",
                    rule.source.name()
                ))
            };

            if in_path > 0 {
                return Err(outside());
            }
            if in_headers > 0 {
                let index = headers
                    .iter()
                    .position(|(_, value)| header_occurrences(value, &rule.placeholder) > 0)
                    .expect("placeholder occurrence was counted");
                let (header_name, header_value) = &headers[index];
                if !allows(
                    &|target| matches!(target, Target::Header(name) if header_name.eq_ignore_ascii_case(name)),
                ) {
                    return Err(outside());
                }
                let place = header_place(header_value, &rule.placeholder).ok_or_else(|| {
                    proxy_error(format!(
                        "placeholder for '{}' is in a malformed Basic login",
                        rule.source.name()
                    ))
                })?;
                let value = value()?;
                if matches!(place, Place::Login(Position::Username(_))) && value.contains(':') {
                    return Err(proxy_error(format!(
                        "the value of '{}' has a colon, so it can't be the username of a Basic login",
                        rule.source.name()
                    )));
                }
                let (in_login, at) = match place {
                    Place::AsWritten(at) => (false, at),
                    Place::Login(Position::Username(at) | Position::Password(at)) => (true, at),
                };
                let new = HeaderEdit {
                    in_login,
                    edit: Edit {
                        at,
                        len: rule.placeholder.len(),
                        value,
                    },
                };
                if edits[index]
                    .iter()
                    .any(|other| other.in_login != in_login || other.edit.overlaps(&new.edit))
                {
                    return Err(overlap());
                }
                edits[index].push(new);
            } else if in_body > 0 {
                body_values.push((rule.placeholder.as_str(), value()?));
            } else {
                let (index, name, at) = query.place(&rule.placeholder).ok_or_else(outside)?;
                if !allows(&|target| matches!(target, Target::Query(allowed) if *allowed == name)) {
                    return Err(outside());
                }
                let new = Edit {
                    at,
                    len: rule.placeholder.len(),
                    value: value()?,
                };
                if query_edits[index].iter().any(|other| other.overlaps(&new)) {
                    return Err(overlap());
                }
                query_edits[index].push(new);
            }
            injected.push(rule.source.label());
        }
        for ((_, value), edits) in headers.iter_mut().zip(edits) {
            let Some(first) = edits.first() else {
                continue;
            };
            let in_login = first.in_login;
            let edits = edits.into_iter().map(|edit| edit.edit).collect();
            *value = if in_login {
                BasicLogin::parse(value)
                    .expect("a placeholder was found in the login")
                    .edited(edits)
            } else {
                String::from_utf8(splice(value.as_bytes(), edits))
                    .expect("replacing whole strings preserves UTF-8")
            };
        }
        if query_edits.iter().any(|edits| !edits.is_empty()) {
            url.set_query(Some(&query.edited(query_edits)));
        }
        if !body_values.is_empty() {
            body.fill(&body_values);
        }
        Ok(injected)
    }
}

/// A request's raw query string split on `&`, keeping the original bytes of
/// every segment so that only the substituted one is re-encoded.
/// Where a placeholder appears in a request, counted the way `authorize`
/// counts it
pub(super) struct Occurrences {
    pub(super) in_headers: usize,
    pub(super) in_path: usize,
    pub(super) total: usize,
}

impl Occurrences {
    pub(super) fn count(
        placeholder: &str,
        headers: &[(String, String)],
        path: &str,
        query: &QuerySegments,
    ) -> Self {
        let in_headers: usize = headers
            .iter()
            .map(|(_, value)| header_occurrences(value, placeholder))
            .sum();
        let in_path = path
            .matches(placeholder)
            .count()
            .max(percent_decode(path).matches(placeholder).count());
        let in_query = query.occurrences(placeholder);
        Self {
            in_headers,
            in_path,
            total: in_headers + in_path + in_query,
        }
    }
}

/// The Basic login in a header value, whose decoded text is where to look for
/// the placeholder: the encoded text can spell a short one by accident. `None`
/// if the placeholder is the whole encoded login or the whole header value, for a
/// secret that holds either. Those can be decoded as well, but mean nothing.
fn login_to_search<'a>(value: &'a str, placeholder: &str) -> Option<BasicLogin<'a>> {
    BasicLogin::parse(value)
        .filter(|login| value.trim() != placeholder && !login.is_encoded_as(placeholder))
}

/// Whether two header values are Basic logins with the same password, so that
/// only the username was a placeholder. An empty password is no credential, and
/// neither is `x-oauth-basic`, which GitHub's clients send after a token.
fn keeps_password(before: &str, after: &str) -> bool {
    let (Some(before), Some(after)) = (BasicLogin::parse(before), BasicLogin::parse(after)) else {
        return false;
    };
    before.password().is_some_and(|password| {
        !password.is_empty() && password != b"x-oauth-basic" && after.password() == Some(password)
    })
}

/// How often a placeholder appears in a header value, inside a Basic login or
/// as written
fn header_occurrences(value: &str, placeholder: &str) -> usize {
    match login_to_search(value, placeholder) {
        Some(login) => login.occurrences(placeholder),
        None => value.matches(placeholder).count(),
    }
}

/// Where a header value holds a placeholder
enum Place {
    AsWritten(usize),
    Login(Position),
}

/// A value to put into a header, at a place in its text or in its Basic login
struct HeaderEdit {
    in_login: bool,
    edit: Edit,
}

/// The place for a real value in a header that holds the placeholder once.
/// `None` if that is in a login but not within one field of it.
fn header_place(value: &str, placeholder: &str) -> Option<Place> {
    match login_to_search(value, placeholder) {
        Some(login) => login.position(placeholder).map(Place::Login),
        None => value.find(placeholder).map(Place::AsWritten),
    }
}

pub(super) struct QuerySegments {
    pub(super) raw: Vec<String>,
}

impl QuerySegments {
    pub(super) fn parse(query: Option<&str>) -> Self {
        Self {
            raw: query
                .map(|query| query.split('&').map(str::to_string).collect())
                .unwrap_or_default(),
        }
    }

    pub(super) fn decoded(segment: &str) -> Option<(String, String)> {
        url::form_urlencoded::parse(segment.as_bytes())
            .next()
            .map(|(name, value)| (name.into_owned(), value.into_owned()))
    }

    pub(super) fn occurrences(&self, placeholder: &str) -> usize {
        self.raw
            .iter()
            .filter_map(|segment| Self::decoded(segment))
            .map(|(name, value)| {
                name.matches(placeholder).count() + value.matches(placeholder).count()
            })
            .sum()
    }

    /// The decoded name of the parameter whose value holds the placeholder, or
    /// `None` when the placeholder is in a parameter name instead.
    pub(super) fn param_containing(&self, placeholder: &str) -> Option<String> {
        self.place(placeholder).map(|(_, name, _)| name)
    }

    /// The segment whose value holds the placeholder, its decoded name, and
    /// where in the decoded value the placeholder starts
    fn place(&self, placeholder: &str) -> Option<(usize, String, usize)> {
        self.raw.iter().enumerate().find_map(|(index, segment)| {
            let (name, value) = Self::decoded(segment)?;
            Some((index, name, value.find(placeholder)?))
        })
    }

    /// The query with `edits`, one list per segment, made to the decoded values
    fn edited(&self, edits: Vec<Vec<Edit>>) -> String {
        self.raw
            .iter()
            .zip(edits)
            .map(|(segment, edits)| match Self::decoded(segment) {
                Some((_, value)) if !edits.is_empty() => {
                    let name = segment.split_once('=').map_or(segment.as_str(), |(n, _)| n);
                    let value = splice(value.as_bytes(), edits);
                    let encoded: String = url::form_urlencoded::byte_serialize(&value).collect();
                    format!("{name}={encoded}")
                }
                _ => segment.clone(),
            })
            .collect::<Vec<_>>()
            .join("&")
    }
}

/// The path of a request target, lowercased so percent escapes compare in
/// either hex case
fn lowercase_path(target: &str) -> String {
    target
        .split('?')
        .next()
        .unwrap_or(target)
        .to_ascii_lowercase()
}

/// Whether URL parsing could rewrite the path into a different one, through a
/// dot segment, written plainly or as `%2E`, or a backslash. No request with
/// such a path is forwarded.
pub(super) fn has_rewritable_path(target: &str) -> bool {
    let path = lowercase_path(target);
    path.contains('\\')
        || path.contains("%2e")
        || path
            .split('/')
            .any(|segment| segment == "." || segment == "..")
}

/// Whether the path holds an escaped `/`, `\` or `%`. fnox forwards these as
/// written, but a server may decode them, once or twice, into a different path.
pub(super) fn has_encoded_separator(target: &str) -> bool {
    let path = lowercase_path(target);
    ["%2f", "%5c", "%25"]
        .iter()
        .any(|escape| path.contains(escape))
}

/// The path with each `%2F` replaced by the slash it stands for. `None` if a
/// server could read the result as yet another path: it holds an escaped `\` or
/// `%`, a dot segment, or an empty segment, which some servers drop.
pub(super) fn decode_slashes(path: &str) -> Option<String> {
    let decoded = path.replace("%2F", "/").replace("%2f", "/");
    let empty_segment = decoded.contains("//") || (decoded.ends_with('/') && !path.ends_with('/'));
    (!empty_segment && !has_encoded_separator(&decoded) && !has_rewritable_path(&decoded))
        .then_some(decoded)
}

#[cfg(test)]
pub(super) fn redact_values(body: &mut Vec<u8>, redactions: &[Redaction]) {
    *body = redact_bytes(body, redactions);
}

pub(super) fn redact_string(value: &str, redactions: &[Redaction]) -> String {
    String::from_utf8(redact_bytes(value.as_bytes(), redactions))
        .expect("redacting UTF-8 values with UTF-8 placeholders preserves UTF-8")
}

pub(super) fn redact_bytes(input: &[u8], redactions: &[Redaction]) -> Vec<u8> {
    let mut output = Vec::with_capacity(input.len());
    redact_into(input, redactions, 0, &mut 0, &mut output);
    output
}

/// Redacts a body that arrives in pieces. A value split across two pieces is
/// still caught: a tail that could be the start of a match is held back until
/// the next piece arrives, and the rest is released at once, so the end of a
/// streamed event is not delayed until the next one. Each piece takes the
/// redactions known when it arrives, so a value minted while the response is
/// open is redacted from later pieces, including the held-back tail.
#[derive(Default)]
pub(super) struct StreamRedactor {
    pending: Vec<u8>,
    /// How many bytes at the start of `pending` belong to a match whose
    /// placeholder has been written
    covered: usize,
}

impl StreamRedactor {
    /// Redacts what can be decided once `chunk` is added.
    pub(super) fn push(&mut self, chunk: &[u8], redactions: &[Redaction]) -> Vec<u8> {
        // Only a tail shorter than the longest possible match can be unfinished.
        let longest = redactions
            .iter()
            .map(Redaction::max_match_len)
            .max()
            .unwrap_or(0);
        self.pending.extend_from_slice(chunk);
        let mut output = Vec::with_capacity(self.pending.len());
        let consumed = redact_into(
            &self.pending,
            redactions,
            longest,
            &mut self.covered,
            &mut output,
        );
        self.pending.drain(..consumed);
        output
    }

    /// Redacts the held-back tail at the end of the body.
    pub(super) fn finish(mut self, redactions: &[Redaction]) -> Vec<u8> {
        let mut output = Vec::with_capacity(self.pending.len());
        redact_into(&self.pending, redactions, 0, &mut self.covered, &mut output);
        output
    }
}

/// Redacts `input` into `output` and returns how many bytes it consumed. It
/// stops early at a tail shorter than `longest` that more input could still
/// turn into a match; pass 0 for input that is complete. A match never reads
/// past [`Redaction::max_match_len`] bytes, and no match path runs out of
/// input before the stop, so each decision is the one the whole body gives.
///
/// Matches that overlap are replaced as one, so that none leaves the rest of
/// another behind. `covered` is how much of `input` the matches so far take up.
fn redact_into(
    input: &[u8],
    redactions: &[Redaction],
    longest: usize,
    covered: &mut usize,
    output: &mut Vec<u8>,
) -> usize {
    let mut offset = 0;
    while offset < input.len() {
        let rest = &input[offset..];
        if rest.len() < longest
            && redactions
                .iter()
                .any(|redaction| redaction.needs_more(rest))
        {
            break;
        }
        for redaction in redactions {
            if let Some(length) = redaction.match_len(rest) {
                if *covered == 0 {
                    output.extend_from_slice(&redaction.placeholder);
                }
                *covered = length.max(*covered);
            }
        }
        if *covered == 0 {
            output.push(input[offset]);
        }
        *covered = covered.saturating_sub(1);
        offset += 1;
    }
    offset
}
