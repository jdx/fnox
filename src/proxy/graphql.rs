//! Limiting which GraphQL operations a request may contain.
//!
//! The client is hostile: it may send anything that the server reads another
//! way than fnox does. So whatever isn't plainly understood is refused, and
//! the bytes that were read here are the ones that are forwarded.

use super::policy::{Occurrences, PreparedRule, QuerySegments, Target, percent_decode};
use super::*;
use crate::config::ProxyGraphql;
use apollo_parser::cst::{CstNode, Definition, Selection, SelectionSet};
use indexmap::IndexSet;
use serde::de::{Deserialize, Deserializer, Error as _, MapAccess, SeqAccess, Visitor};

/// Largest request body that is held in memory to be checked
pub(super) const MAX_BODY_BYTES: u64 = 1024 * 1024;
/// How deep selections and values may be nested. serde_json has its own limit
/// for the JSON around them, 128.
const MAX_DEPTH: usize = 100;
/// Tokens in a document, which take far more memory than its text
const MAX_TOKENS: usize = 20_000;
/// How many operations an audit entry names, and how much of each name
const MAX_LOGGED: usize = 20;
const MAX_LOGGED_NAME: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Kind {
    Query,
    Mutation,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::Mutation => "mutation",
        }
    }
}

/// The top-level fields a request asks for, by their real names
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Operations(IndexSet<(Kind, String)>);

impl Operations {
    /// Names them for the audit log. A client chooses these names where a rule
    /// allows `*`, so their number and length are limited. Mutations come
    /// first, so that queries can't push them out.
    pub(super) fn labels(&self) -> Vec<String> {
        let of_kind = |wanted| self.0.iter().filter(move |(kind, _)| *kind == wanted);
        let mut labels: Vec<_> = of_kind(Kind::Mutation)
            .chain(of_kind(Kind::Query))
            .take(MAX_LOGGED)
            .map(|(kind, field)| format!("{} {}", kind.name(), shortened(field)))
            .collect();
        if self.0.len() > MAX_LOGGED {
            labels.push(format!("{} more", self.0.len() - MAX_LOGGED));
        }
        labels
    }
}

/// A field name, which is ASCII, cut to a length that is fit for a log
fn shortened(field: &str) -> String {
    match field.get(..MAX_LOGGED_NAME) {
        Some(start) if field.len() > MAX_LOGGED_NAME => format!("{start}..."),
        _ => field.to_string(),
    }
}

/// A rule's `graphql` setting
#[derive(Debug)]
pub(super) struct GraphqlLimit {
    queries: HashSet<String>,
    mutations: HashSet<String>,
    /// Matches every path a server may take for one in the rule's `paths`
    endpoint: GlobSet,
}

impl GraphqlLimit {
    pub(super) fn for_rule(rule: &ProxyRule) -> Result<Option<Self>> {
        let Some(graphql) = &rule.graphql else {
            return Ok(None);
        };
        validate(rule, graphql)?;
        Ok(Some(Self {
            queries: graphql.queries.iter().cloned().collect(),
            mutations: graphql.mutations.iter().cloned().collect(),
            endpoint: endpoint_globs(&rule.paths)?,
        }))
    }

    fn check(&self, operations: &Operations) -> std::result::Result<(), String> {
        for (kind, field) in &operations.0 {
            let allowed = match kind {
                Kind::Query => &self.queries,
                Kind::Mutation => &self.mutations,
            };
            if !allowed.contains("*") && !allowed.contains(field) {
                return Err(format!(
                    "GraphQL {} '{}' is not allowed",
                    kind.name(),
                    shortened(field)
                ));
            }
        }
        Ok(())
    }

    /// Whether a server may take `path` for the endpoint this limits. GitHub,
    /// for one, also answers GraphQL at `/graphq%6C`, `/GRAPHQL`, `/graphql/x`
    /// and `//x/graphql`, which a rule with wider `paths` would let through.
    fn covers(&self, path: &str) -> bool {
        self.endpoint.is_match(path)
            || canonical_path(path).is_none_or(|path| self.endpoint.is_match(path))
    }
}

fn validate(rule: &ProxyRule, graphql: &ProxyGraphql) -> Result<()> {
    let invalid = |problem: &str| Err(proxy_error(format!("rule for '{}' {problem}", rule.name())));
    if rule.paths.is_empty() {
        return invalid("sets graphql, which needs the endpoint in paths, such as [\"/graphql\"]");
    }
    if !rule.methods.is_empty()
        && !rule
            .methods
            .iter()
            .any(|method| method.eq_ignore_ascii_case("POST"))
    {
        return invalid("sets graphql, which only POST requests can pass, but not that method");
    }
    if graphql.queries.is_empty() && graphql.mutations.is_empty() {
        return invalid("sets graphql without any queries or mutations to allow");
    }
    for field in graphql.queries.iter().chain(&graphql.mutations) {
        let is_name = field.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && field
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
        if !is_name && field != "*" {
            return invalid(&format!(
                "has an invalid GraphQL field name '{}'; write one name, or \"*\" for all",
                field.escape_default()
            ));
        }
    }
    Ok(())
}

fn endpoint_globs(paths: &[String]) -> Result<GlobSet> {
    let mut builder = GlobSetBuilder::new();
    for path in paths {
        for path in [path.clone(), percent_decode(path)] {
            let path = path.trim_end_matches('/');
            let globs = if path.is_empty() {
                vec!["/".to_string()]
            } else {
                // With a format or more segments, a router may still find it
                ["", "/**", ".*", ".*/**"]
                    .map(|end| format!("{path}{end}"))
                    .into()
            };
            for glob in globs {
                builder.add(
                    GlobBuilder::new(&glob)
                        .literal_separator(true)
                        .case_insensitive(true)
                        .build()
                        .map_err(|error| {
                            proxy_error(format!("invalid path pattern '{path}': {error}"))
                        })?,
                );
            }
        }
    }
    builder
        .build()
        .map_err(|error| proxy_error(format!("invalid path patterns: {error}")))
}

/// The path that a lenient server may read `path` as: decoded, and without
/// parameters or anything else that can end a path early.
///
/// `None` if servers could disagree about which segments it has, so that any
/// endpoint may be meant: with a dot segment, an empty one or a backslash, or
/// if it is encoded too many times to tell. GitHub, for one, takes both
/// `//x/graphql` and `/graphq%6C/..;/x` for `/graphql`.
fn canonical_path(path: &str) -> Option<String> {
    let path = fully_decoded(path)?;
    if path.contains('\\') {
        return None;
    }
    let path = path.strip_prefix('/').unwrap_or(&path);
    let path = path.strip_suffix('/').unwrap_or(path);
    if path.is_empty() {
        return Some("/".to_string());
    }
    let mut segments = Vec::new();
    for segment in path.split('/') {
        let segment = segment
            .split([';', '?', '#', '\0'])
            .next()
            .unwrap_or_default()
            .trim_matches(|c: char| c.is_whitespace() || c.is_control());
        if matches!(segment, "" | "." | "..") {
            return None;
        }
        segments.push(segment);
    }
    Some(format!("/{}", segments.join("/")))
}

/// `path` without any percent-encoding, or `None` if it has too many layers
fn fully_decoded(path: &str) -> Option<String> {
    let mut path = path.to_string();
    for _ in 0..5 {
        let decoded = percent_decode(&path);
        if decoded == path {
            return Some(path);
        }
        path = decoded;
    }
    None
}

/// Whether a header names another path, which some servers use instead of the
/// one in the request
fn names_another_path(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(name, _)| {
        let name = name.replace('_', "-");
        ["x-original-url", "x-rewrite-url"]
            .iter()
            .any(|header| name.eq_ignore_ascii_case(header))
    })
}

/// The limits that apply to one request
pub(super) struct GraphqlLimits<'a>(Vec<(&'a PreparedRule, &'a GraphqlLimit)>);

impl ProxyPolicy {
    /// The limits a request to `domain` has to pass, all of them. `None` if
    /// there are none, and the request needs no check.
    ///
    /// They don't depend on the request's method, on how it writes the path,
    /// or on what other rules for the same credential allow, so that a looser
    /// rule isn't a way around them.
    pub(super) fn graphql_limits(
        &self,
        domain: &str,
        url: &reqwest::Url,
        headers: &[(String, String)],
    ) -> Option<GraphqlLimits<'_>> {
        let rules = || {
            self.rules
                .iter()
                .filter(|rule| domain_matches(&rule.domain, domain))
        };
        let mut limits: Vec<_> = rules()
            .filter_map(|rule| Some((rule, rule.graphql.as_ref()?)))
            .filter(|(_, limit)| limit.covers(url.path()) || names_another_path(headers))
            .collect();
        if limits.is_empty() {
            return None;
        }
        let query = QuerySegments::parse(url.query());
        let carried: Vec<_> = rules()
            .filter(|rule| {
                Occurrences::count(&rule.placeholder, headers, url.path(), &query).total > 0
            })
            .map(|rule| &rule.source)
            .collect();
        if !carried.is_empty() {
            limits.retain(|(rule, _)| {
                carried
                    .iter()
                    .any(|source| source.is_same_credential(&rule.source))
            });
        }
        (!limits.is_empty()).then_some(GraphqlLimits(limits))
    }
}

impl GraphqlLimits<'_> {
    /// Checks everything but the body
    pub(super) fn check_head(
        &self,
        method: &str,
        url: &reqwest::Url,
        headers: &[(String, String)],
    ) -> std::result::Result<(), String> {
        if method != "POST" {
            return Err(unreadable("it is not a POST request"));
        }
        // Servers also take `query` and other parameters from the URL
        if let Some(query) = url.query()
            && !self.is_credential(query)
        {
            return Err(unreadable("its URL has a query string"));
        }
        // A server that decodes the path before it looks for one finds it here
        match fully_decoded(url.path()) {
            None => return Err(unreadable("its path is encoded too many times")),
            Some(path) if path.contains('?') => {
                return Err(unreadable("its path has an encoded query string"));
            }
            Some(_) => {}
        }
        // The path in there can have a query string too
        if names_another_path(headers) {
            return Err(unreadable("a header names another path"));
        }
        // Some servers don't tell `_` from `-` in a header's name
        let values = |wanted: &str| {
            headers
                .iter()
                .filter(|(name, _)| name.replace('_', "-").eq_ignore_ascii_case(wanted))
                .map(|(_, value)| value.as_str())
                .collect::<Vec<_>>()
        };
        if !values("content-encoding")
            .iter()
            .all(|encoding| encoding.eq_ignore_ascii_case("identity"))
        {
            return Err(unreadable("its body is compressed"));
        }
        match values("content-type")[..] {
            [content_type] if is_json(content_type) => Ok(()),
            _ => Err(unreadable("its content type is not application/json")),
        }
    }

    /// Whether a query string is only the placeholder of a rule that puts its
    /// credential there
    fn is_credential(&self, query: &str) -> bool {
        !query.contains('&')
            && QuerySegments::decoded(query).is_some_and(|(name, value)| {
                self.0.iter().any(|(rule, _)| {
                    rule.placeholder == value
                        && matches!(&rule.target, Target::Query(target) if *target == name)
                })
            })
    }

    /// Checks the body, and returns the operations in it
    pub(super) fn check_body(&self, body: &[u8]) -> std::result::Result<Operations, String> {
        let operations = read_operations(body).map_err(unreadable)?;
        for (_, limit) in &self.0 {
            limit.check(&operations)?;
        }
        Ok(operations)
    }
}

fn unreadable(why: &str) -> String {
    format!("GraphQL request can't be checked: {why}")
}

fn is_json(content_type: &str) -> bool {
    let mut parts = content_type.split(';').map(str::trim);
    parts
        .next()
        .is_some_and(|kind| kind.eq_ignore_ascii_case("application/json"))
        && parts.all(|parameter| {
            ["charset=utf-8", "charset=\"utf-8\""]
                .iter()
                .any(|utf8| parameter.eq_ignore_ascii_case(utf8))
        })
}

/// What matters of a JSON value. Reading it fails if any object in it has the
/// same key twice, since servers differ in which one they use.
enum Json {
    Null,
    Text(String),
    Object(HashMap<String, Json>),
    Other,
}

impl<'de> Deserialize<'de> for Json {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct JsonVisitor;

        impl<'de> Visitor<'de> for JsonVisitor {
            type Value = Json;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("JSON")
            }

            fn visit_unit<E>(self) -> std::result::Result<Json, E> {
                Ok(Json::Null)
            }

            fn visit_bool<E>(self, _: bool) -> std::result::Result<Json, E> {
                Ok(Json::Other)
            }

            fn visit_i64<E>(self, _: i64) -> std::result::Result<Json, E> {
                Ok(Json::Other)
            }

            fn visit_u64<E>(self, _: u64) -> std::result::Result<Json, E> {
                Ok(Json::Other)
            }

            fn visit_f64<E>(self, _: f64) -> std::result::Result<Json, E> {
                Ok(Json::Other)
            }

            fn visit_str<E>(self, text: &str) -> std::result::Result<Json, E> {
                Ok(Json::Text(text.to_string()))
            }

            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut items: A,
            ) -> std::result::Result<Json, A::Error> {
                while items.next_element::<Json>()?.is_some() {}
                Ok(Json::Other)
            }

            fn visit_map<A: MapAccess<'de>>(
                self,
                mut members: A,
            ) -> std::result::Result<Json, A::Error> {
                let mut object = HashMap::new();
                while let Some((key, value)) = members.next_entry::<String, Json>()? {
                    if object.insert(key, value).is_some() {
                        return Err(A::Error::custom("duplicate key"));
                    }
                }
                Ok(Json::Object(object))
            }
        }

        deserializer.deserialize_any(JsonVisitor)
    }
}

/// The document in a request body. Messages here never quote the body.
fn read_document(body: &[u8]) -> std::result::Result<String, &'static str> {
    let json = serde_json::from_slice(body)
        .map_err(|_| "its body is not valid JSON, is nested too deeply, or has a key twice")?;
    let Json::Object(members) = json else {
        return Err("its body is not one JSON object");
    };
    let mut document = None;
    for (key, value) in members {
        match (key.as_str(), value) {
            ("query", Json::Text(text)) => document = Some(text),
            ("query", _) => return Err("it has no document in `query`"),
            ("operationName", Json::Text(_) | Json::Null)
            | ("variables", Json::Object(_) | Json::Null)
            | ("extensions", Json::Null) => {}
            ("extensions", Json::Object(members)) if members.is_empty() => {}
            // Such as the hash of a document that the server has stored
            ("extensions", _) => return Err("it uses `extensions`"),
            _ => {
                return Err(
                    "its body has something other than `query`, `variables` and `operationName`",
                );
            }
        }
    }
    document.ok_or("it has no document in `query`")
}

/// The top-level fields of every operation in a request, whichever of them
/// `operationName` selects and whatever directives such as `@skip` say
fn read_operations(body: &[u8]) -> std::result::Result<Operations, &'static str> {
    let document = read_document(body)?;
    // A server that ends a comment or a string elsewhere than the parser here
    // would run other operations than were checked. These are where servers
    // could differ, and clients don't need them: values belong in variables.
    let line_breaks = document.replace("\r\n", "\n");
    if line_breaks.contains(|c: char| {
        c.is_control() && !matches!(c, '\n' | '\t')
            || matches!(c, '\u{2028}' | '\u{2029}' | '\u{feff}')
    }) {
        return Err("its document has an unusual control character or line break");
    }
    if document.contains(r#"""""#) {
        return Err("its document has a block string; use a variable instead");
    }

    // Some older servers don't see that the string in `"\\"` ends there
    if document.contains('\\') {
        return Err("its document has a backslash; use a variable instead");
    }

    let tree = apollo_parser::Parser::new(&document)
        .recursion_limit(MAX_DEPTH)
        .token_limit(MAX_TOKENS)
        .parse();
    if tree.errors().len() > 0 {
        return Err("its document is too large, nested too deeply, or not valid GraphQL");
    }

    const INCOMPLETE: &str = "its document is not valid GraphQL";
    let mut roots = Vec::new();
    let mut fragments = HashMap::new();
    for definition in tree.document().definitions() {
        match definition {
            Definition::OperationDefinition(operation) => {
                let kind = match operation.operation_type() {
                    None => Kind::Query,
                    Some(kind) if kind.query_token().is_some() => Kind::Query,
                    Some(kind) if kind.mutation_token().is_some() => Kind::Mutation,
                    Some(_) => return Err("subscriptions are not supported"),
                };
                roots.push((kind, operation.selection_set().ok_or(INCOMPLETE)?));
            }
            Definition::FragmentDefinition(fragment) => {
                let name = fragment
                    .fragment_name()
                    .and_then(|name| name.name())
                    .ok_or(INCOMPLETE)?;
                let selections = fragment.selection_set().ok_or(INCOMPLETE)?;
                if fragments
                    .insert(name.text().to_string(), selections)
                    .is_some()
                {
                    return Err("its document defines a fragment twice");
                }
            }
            _ => return Err("its document has something other than operations and fragments"),
        }
    }
    if roots.is_empty() {
        return Err("its document has no operation");
    }
    root_fields(roots, &fragments)
}

fn root_fields(
    mut unread: Vec<(Kind, SelectionSet)>,
    fragments: &HashMap<String, SelectionSet>,
) -> std::result::Result<Operations, &'static str> {
    const INCOMPLETE: &str = "its document is not valid GraphQL";
    let mut fields = IndexSet::new();
    // Each fragment is read once, so a cycle or many spreads take no longer
    let mut spread = HashSet::new();
    while let Some((kind, selections)) = unread.pop() {
        let mut found = false;
        for selection in selections.selections() {
            found = true;
            match selection {
                // Its name, not the alias before it
                Selection::Field(field) => {
                    let name = field.name().ok_or(INCOMPLETE)?;
                    fields.insert((kind, name.text().to_string()));
                }
                Selection::InlineFragment(fragment) => {
                    unread.push((kind, fragment.selection_set().ok_or(INCOMPLETE)?));
                }
                Selection::FragmentSpread(fragment) => {
                    let name = fragment
                        .fragment_name()
                        .and_then(|name| name.name())
                        .ok_or(INCOMPLETE)?
                        .text()
                        .to_string();
                    let selections = fragments
                        .get(&name)
                        .ok_or("its document uses a fragment that it doesn't define")?;
                    if spread.insert((kind, name)) {
                        unread.push((kind, selections.clone()));
                    }
                }
            }
        }
        // The syntax tree is made of what the parser recognized
        if !found || selections.syntax().children().count() != selections.selections().count() {
            return Err(INCOMPLETE);
        }
    }
    Ok(Operations(fields))
}
