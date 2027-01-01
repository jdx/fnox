//! Reading JSON request bodies, and putting a credential into one field.
//!
//! The client is hostile: it may send a body that the server reads another
//! way than fnox does. So whatever isn't plainly understood is refused, and
//! all bytes but those of the replaced string are forwarded as they came.

use super::basic::{Edit, splice};
use super::policy::{PreparedRule, percent_decode};
use super::*;
use crate::config::ProxyJsonValue;
use serde::de::{Deserialize, Deserializer, Error as _, MapAccess, SeqAccess, Visitor};
use serde_json::value::RawValue;

/// Largest request body that is held in memory to be checked
pub(super) const MAX_BODY_BYTES: u64 = 1024 * 1024;

/// A JSON value. Reading it fails if any object in it has the same key twice,
/// since servers differ in which one they use.
pub(super) enum Json {
    Null,
    Bool(bool),
    Integer(i64),
    Text(String),
    Array(Vec<Json>),
    Object(HashMap<String, Json>),
    /// A number with a fraction or an exponent, or a very large one
    OtherNumber,
}

impl Json {
    /// Messages here never quote the body.
    pub(super) fn read(body: &[u8]) -> std::result::Result<Self, &'static str> {
        serde_json::from_slice(body)
            .map_err(|_| "its body is not valid JSON, is nested too deeply, or has a key twice")
    }

    /// How often `text` appears in the strings and keys
    fn occurrences(&self, text: &str) -> usize {
        match self {
            Self::Text(value) => value.matches(text).count(),
            Self::Array(items) => items.iter().map(|item| item.occurrences(text)).sum(),
            Self::Object(members) => members
                .iter()
                .map(|(key, value)| key.matches(text).count() + value.occurrences(text))
                .sum(),
            _ => 0,
        }
    }

    fn is(&self, expected: &ProxyJsonValue) -> bool {
        match (self, expected) {
            (Self::Bool(value), ProxyJsonValue::Bool(expected)) => value == expected,
            (Self::Integer(value), ProxyJsonValue::Integer(expected)) => value == expected,
            (Self::Text(value), ProxyJsonValue::Text(expected)) => value == expected,
            _ => false,
        }
    }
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

            fn visit_bool<E>(self, value: bool) -> std::result::Result<Json, E> {
                Ok(Json::Bool(value))
            }

            fn visit_i64<E>(self, value: i64) -> std::result::Result<Json, E> {
                Ok(Json::Integer(value))
            }

            fn visit_u64<E>(self, value: u64) -> std::result::Result<Json, E> {
                Ok(i64::try_from(value).map_or(Json::OtherNumber, Json::Integer))
            }

            fn visit_f64<E>(self, _: f64) -> std::result::Result<Json, E> {
                Ok(Json::OtherNumber)
            }

            fn visit_str<E>(self, text: &str) -> std::result::Result<Json, E> {
                Ok(Json::Text(text.to_string()))
            }

            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut items: A,
            ) -> std::result::Result<Json, A::Error> {
                let mut array = Vec::new();
                while let Some(item) = items.next_element()? {
                    array.push(item);
                }
                Ok(Json::Array(array))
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

/// Checks that the headers announce a plain JSON body
pub(super) fn check_json_headers(
    headers: &[(String, String)],
) -> std::result::Result<(), &'static str> {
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
        return Err("its body is compressed");
    }
    match values("content-type")[..] {
        [content_type] if is_json(content_type) => Ok(()),
        _ => Err("its content type is not application/json"),
    }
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

/// A JSON Pointer (RFC 6901) to something inside an object
#[derive(Debug, Clone)]
struct Pointer {
    text: String,
    tokens: Vec<String>,
}

impl Pointer {
    fn parse(text: &str) -> std::result::Result<Self, &'static str> {
        if text.is_empty() {
            return Err("means the whole body; name one field, such as \"/token\"");
        }
        let Some(path) = text.strip_prefix('/') else {
            return Err("must start with '/'");
        };
        let tokens = path
            .split('/')
            .map(|token| {
                let mut parts = token.split('~');
                let mut decoded = parts.next().unwrap_or_default().to_string();
                for part in parts {
                    let (escaped, rest) = match part.as_bytes().first() {
                        Some(b'0') => ('~', &part[1..]),
                        Some(b'1') => ('/', &part[1..]),
                        _ => return Err("has a '~' that is not part of '~0' or '~1'"),
                    };
                    decoded.push(escaped);
                    decoded.push_str(rest);
                }
                Ok(decoded)
            })
            .collect::<std::result::Result<_, _>>()?;
        Ok(Self {
            text: text.to_string(),
            tokens,
        })
    }

    /// Whether one of them leads to or through what the other names
    fn overlaps(&self, other: &Self) -> bool {
        self.tokens.starts_with(&other.tokens) || other.tokens.starts_with(&self.tokens)
    }

    /// The value it names. Fails if an object on the way has another key that
    /// a server could take for the one named here.
    fn find<'a>(&self, body: &'a Json) -> std::result::Result<Option<&'a Json>, &'static str> {
        let mut value = body;
        for token in &self.tokens {
            let next = match value {
                Json::Object(members) => {
                    let wanted = folded(token);
                    if members
                        .keys()
                        .any(|key| key != token && folded(key) == wanted)
                    {
                        return Err(
                            "is in an object with another key that is spelled almost alike",
                        );
                    }
                    members.get(token)
                }
                Json::Array(items) => index(token).and_then(|index| items.get(index)),
                _ => None,
            };
            let Some(next) = next else {
                return Ok(None);
            };
            value = next;
        }
        Ok(Some(value))
    }

    /// Where in `body` the value it names is written
    fn place(&self, body: &str) -> Option<std::ops::Range<usize>> {
        let mut value: &RawValue = serde_json::from_str(body).ok()?;
        for token in &self.tokens {
            let text = value.get();
            value = if text.starts_with('{') {
                serde_json::from_str::<HashMap<String, &RawValue>>(text)
                    .ok()?
                    .remove(token)?
            } else {
                let items: Vec<&RawValue> = serde_json::from_str(text).ok()?;
                items.get(index(token)?).copied()?
            };
        }
        // `value` borrows from `body`
        let start = value.get().as_ptr() as usize - body.as_ptr() as usize;
        Some(start..start + value.get().len())
    }
}

/// An array index as RFC 6901 writes it, without leading zeros. `-`, the
/// element after the last, is none that exists.
fn index(token: &str) -> Option<usize> {
    let plain = token.bytes().all(|byte| byte.is_ascii_digit())
        && (token == "0" || !token.starts_with('0'));
    plain.then(|| token.parse().ok()).flatten()
}

/// A key as the most lenient server may read it. Go's JSON package ignores
/// case, also of `ſ` and the Kelvin sign. Protobuf takes `isSecret` for
/// `is_secret`. Others trim a key or end it at a NUL.
fn folded(key: &str) -> String {
    key.split('\0')
        .next()
        .unwrap_or_default()
        .chars()
        .filter(|c| !matches!(c, '_' | '-') && !c.is_whitespace() && !c.is_control())
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
        .collect()
}

/// A rule's `json_pointer` and `json_require`
#[derive(Debug)]
pub(super) struct JsonField {
    pointer: Pointer,
    required: Vec<(Pointer, ProxyJsonValue)>,
}

impl JsonField {
    pub(super) fn for_rule(rule: &ProxyRule) -> Result<Option<Self>> {
        let invalid =
            |problem: String| Err(proxy_error(format!("rule for '{}' {problem}", rule.name())));
        let Some(pointer) = &rule.json_pointer else {
            if !rule.json_require.is_empty() {
                return invalid("sets json_require, which needs json_pointer".into());
            }
            return Ok(None);
        };
        let pointer = match Pointer::parse(pointer) {
            Ok(pointer) => pointer,
            Err(problem) => {
                let text = pointer.escape_debug();
                return invalid(format!("has a json_pointer '{text}' that {problem}"));
            }
        };
        if rule.methods.is_empty() || rule.paths.is_empty() {
            return invalid("sets json_pointer, which needs methods and paths".into());
        }
        for method in ["GET", "HEAD"] {
            if rule.methods.iter().any(|m| m.eq_ignore_ascii_case(method)) {
                return invalid(format!(
                    "sets json_pointer, but {method} requests have no body"
                ));
            }
        }
        if rule.graphql.is_some() && !is_graphql_variable(&pointer) {
            return invalid(
                "sets graphql, so its json_pointer must start with '/variables/'".into(),
            );
        }
        let mut required = Vec::new();
        for (text, value) in &rule.json_require {
            let other = match Pointer::parse(text) {
                Ok(other) => other,
                Err(problem) => {
                    let text = text.escape_debug();
                    return invalid(format!("requires a JSON field '{text}' that {problem}"));
                }
            };
            if other.overlaps(&pointer) {
                return invalid(format!(
                    "requires a value for '{}', which its json_pointer is part of",
                    text.escape_debug()
                ));
            }
            required.push((other, value.clone()));
        }
        Ok(Some(Self { pointer, required }))
    }

    /// Servers can merge query parameters into the JSON object, replacing
    /// either a field or one of its parents.
    fn conflicts(&self, names: &HashSet<String>) -> bool {
        self.required
            .iter()
            .map(|(pointer, _)| pointer)
            .chain(std::iter::once(&self.pointer))
            .flat_map(|pointer| &pointer.tokens)
            .any(|token| names.contains(&folded(token)))
    }

    /// Where the placeholder is, if the body is as the rule wants it
    fn check(
        &self,
        json: &Json,
        body: &str,
        placeholder: &str,
    ) -> std::result::Result<std::ops::Range<usize>, String> {
        let problem = |pointer: &Pointer, problem: &str| {
            format!("'{}' {problem}", pointer.text.escape_debug())
        };
        for (pointer, expected) in &self.required {
            match pointer.find(json) {
                Ok(Some(value)) if value.is(expected) => {}
                Ok(_) => {
                    return Err(problem(
                        pointer,
                        "doesn't have the value that the rule requires",
                    ));
                }
                Err(error) => return Err(problem(pointer, error)),
            }
        }
        match self.pointer.find(json) {
            Ok(Some(Json::Text(text))) if text == placeholder => {}
            Ok(Some(Json::Text(_))) => {
                return Err(problem(&self.pointer, "is not exactly the placeholder"));
            }
            Ok(Some(_)) => return Err(problem(&self.pointer, "is not a string")),
            Ok(None) => return Err(problem(&self.pointer, "is missing")),
            Err(error) => return Err(problem(&self.pointer, error)),
        }
        self.pointer
            .place(body)
            .filter(|place| {
                serde_json::from_str::<String>(&body[place.clone()])
                    .is_ok_and(|text| text == placeholder)
            })
            .ok_or_else(|| problem(&self.pointer, "could not be found again"))
    }
}

/// Anywhere else in a GraphQL request, a credential could change what it does
fn is_graphql_variable(pointer: &Pointer) -> bool {
    pointer.tokens.len() > 1 && pointer.tokens[0] == "variables"
}

/// The rules that put a credential into the body of one request. It has to be
/// as each of them wants it, whatever other rules allow: otherwise a request
/// could, for example, make a secret that was stored before readable.
pub(super) struct JsonFields<'a> {
    route_error: Option<&'static str>,
    fields: Vec<(&'a PreparedRule, &'a JsonField)>,
    /// Every placeholder for the domain, and the name of what it stands for
    placeholders: HashMap<&'a str, &'a str>,
}

fn method_override(name: &str) -> bool {
    name.trim()
        .split(['[', '.', '\0'])
        .next()
        .is_some_and(|key| key.trim().eq_ignore_ascii_case("_method"))
}

fn checked_query_names(
    url: &reqwest::Url,
    headers: &[(String, String)],
) -> std::result::Result<HashSet<String>, &'static str> {
    if names_another_path(headers) {
        return Err("a header names another path");
    }
    if headers.iter().any(|(name, _)| {
        matches!(
            folded(name).as_str(),
            "xhttpmethodoverride" | "xhttpmethod" | "xmethodoverride" | "httpmethodoverride"
        )
    }) {
        return Err("it has a method override");
    }
    if fully_decoded(url.path()).is_none_or(|path| path.contains('?')) {
        return Err("its URL may hide a query parameter");
    }
    let mut names = HashSet::new();
    let Some(query) = url.query() else {
        return Ok(names);
    };
    // Consider servers that decode before splitting parameters as well as
    // those that decode each name separately.
    // Keep each reading. A literal plus or percent escape can itself
    // be part of a protected name.
    for query in decodings(query)? {
        for pair in query.split(['&', ';']) {
            let key = pair.split('=').next().unwrap_or_default();
            for key in decodings(key)? {
                record_query_name(&mut names, &key)?;
                if key.contains('+') {
                    // Form decoding replaces plus before percent decoding.
                    for form in decodings(&key.replace('+', " "))? {
                        record_query_name(&mut names, &form)?;
                    }
                }
            }
        }
    }
    Ok(names)
}

fn decodings(value: &str) -> std::result::Result<Vec<String>, &'static str> {
    let mut readings = Vec::new();
    let mut current = value.to_owned();
    for _ in 0..5 {
        let decoded = percent_decode(&current);
        let done = decoded == current;
        readings.push(current);
        if done {
            return Ok(readings);
        }
        current = decoded;
    }
    Err("its URL may hide a query parameter")
}

fn record_query_name(
    names: &mut HashSet<String>,
    name: &str,
) -> std::result::Result<(), &'static str> {
    if method_override(name) {
        return Err("it has a method override");
    }
    names.insert(folded(name));
    names.extend(
        name.split(['.', '[', ']'])
            .filter(|part| !part.is_empty())
            .map(folded),
    );
    Ok(())
}

impl ProxyPolicy {
    /// `None` if no rule needs to see the body. If a header names another path,
    /// the server could use the route of any of these rules.
    pub(super) fn json_fields(
        &self,
        domain: &str,
        method: &str,
        url: &reqwest::Url,
        headers: &[(String, String)],
    ) -> Option<JsonFields<'_>> {
        let rules = || {
            self.rules
                .iter()
                .filter(|rule| domain_matches(&rule.domain, domain))
        };
        let another_path = names_another_path(headers);
        let candidates = rules()
            .filter(|rule| rule.json.is_some() && (another_path || rule.path_matches(url.path())));
        let mut candidates = candidates.peekable();
        candidates.peek()?;
        // Even a different method may reach this route through another rule.
        let query = checked_query_names(url, headers);
        let fields: Vec<_> = candidates
            .filter(|rule| rule.method_matches(method))
            .filter_map(|rule| Some((rule, rule.json.as_ref()?)))
            .collect();
        // Servers also accept a method override in a POST body. A broader
        // rule may allow this request without using any JSON credential.
        if fields.is_empty() && query.is_ok() && method != "POST" {
            return None;
        }
        Some(JsonFields {
            route_error: match query {
                Err(reason) => Some(reason),
                Ok(names)
                    if !names.is_empty()
                        && fields.iter().any(|(_, field)| field.conflicts(&names)) =>
                {
                    Some("a query parameter conflicts with a JSON field")
                }
                Ok(_) => None,
            },
            fields,
            placeholders: rules()
                .map(|rule| (rule.placeholder.as_str(), rule.source.name()))
                .collect(),
        })
    }
}

impl JsonFields<'_> {
    /// Checks everything but the body. `graphql` is whether the request also
    /// has to pass a limit for GraphQL.
    pub(super) fn check_head(
        &self,
        headers: &[(String, String)],
        graphql: bool,
    ) -> std::result::Result<(), String> {
        if let Some(reason) = self.route_error {
            return Err(reason.into());
        }
        // An unmatched POST may be empty, including with chunked framing.
        if self.fields.is_empty() {
            return Ok(());
        }
        if graphql
            && !self
                .fields
                .iter()
                .all(|(_, field)| is_graphql_variable(&field.pointer))
        {
            return Err(self.refusal("in a GraphQL request it can only be a variable"));
        }
        check_json_headers(headers).map_err(|why| self.refusal(why))
    }

    /// Checks the body, and returns it with the places for the credentials
    pub(super) fn check_body(
        &self,
        body: Vec<u8>,
        headers: &[(String, String)],
    ) -> std::result::Result<JsonBody, String> {
        if self.fields.is_empty() {
            if body.is_empty() {
                return Ok(JsonBody::unchanged(body));
            }
            check_json_headers(headers).map_err(|why| self.refusal(why))?;
        }
        let json = Json::read(&body).map_err(|why| self.refusal(why))?;
        if let Json::Object(members) = &json
            && members.keys().any(|key| method_override(key))
        {
            return Err("it has a method override".into());
        }
        if self.fields.is_empty() {
            return Ok(JsonBody::unchanged(body));
        }
        if !matches!(json, Json::Object(_)) {
            return Err(self.refusal("its body is not one JSON object"));
        }
        let text = std::str::from_utf8(&body).map_err(|_| self.refusal("it is not UTF-8"))?;
        let mut places = Vec::new();
        for (rule, field) in &self.fields {
            let at = field
                .check(&json, text, &rule.placeholder)
                .map_err(|why| refusal(rule.source.name(), &why))?;
            let place = JsonPlace {
                placeholder: rule.placeholder.clone(),
                at,
            };
            // Two rules can name the same field
            if !places.contains(&place) {
                places.push(place);
            }
        }
        for (placeholder, name) in &self.placeholders {
            let allowed = places
                .iter()
                .filter(|place| place.placeholder == *placeholder)
                .count();
            if json.occurrences(placeholder) != allowed {
                return Err(format!(
                    "placeholder for '{name}' appeared in the request body outside its allowed field"
                ));
            }
        }
        Ok(JsonBody {
            bytes: body,
            places,
        })
    }

    pub(super) fn refusal(&self, why: &str) -> String {
        match self.fields.first() {
            Some((rule, _)) => refusal(rule.source.name(), why),
            None => format!("cannot check POST body for a method override: {why}"),
        }
    }
}

fn refusal(name: &str, why: &str) -> String {
    format!("the JSON field for '{name}' can't be filled in: {why}")
}

#[derive(Clone, PartialEq, Eq)]
struct JsonPlace {
    placeholder: String,
    /// The string with its quotes
    at: std::ops::Range<usize>,
}

/// A request body that was checked, and where placeholders in it are. The
/// default is for a request whose body no rule looks at.
#[derive(Clone, Default)]
pub(super) struct JsonBody {
    pub(super) bytes: Vec<u8>,
    places: Vec<JsonPlace>,
}

impl JsonBody {
    /// A body without a placeholder to replace
    pub(super) fn unchanged(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            ..Self::default()
        }
    }

    pub(super) fn occurrences(&self, placeholder: &str) -> usize {
        self.places_of(placeholder).count()
    }

    fn places_of(&self, placeholder: &str) -> impl Iterator<Item = &JsonPlace> {
        self.places
            .iter()
            .filter(move |place| place.placeholder == placeholder)
    }

    /// Puts each value in place of its placeholder, as a JSON string
    pub(super) fn fill(&mut self, values: &[(&str, String)]) {
        let edits = values
            .iter()
            .flat_map(|(placeholder, value)| {
                self.places_of(placeholder).map(|place| Edit {
                    at: place.at.start,
                    len: place.at.len(),
                    value: serde_json::Value::from(value.as_str()).to_string(),
                })
            })
            .collect();
        self.bytes = splice(&self.bytes, edits);
        self.places.clear();
    }
}

/// How the start of an input compares to a value written as a JSON string
#[derive(Debug, PartialEq, Eq)]
pub(super) enum JsonMatch {
    /// It is the value, in this many bytes
    Full(usize),
    /// It is the start of the value
    Partial,
    No,
}

/// Compares `input` to `value` as it can appear inside a JSON string: any
/// character may be escaped, and those that have to be are.
pub(super) fn match_json(value: &[u8], input: &[u8]) -> JsonMatch {
    // Nearly every input ends here
    if input
        .first()
        .is_some_and(|first| *first != b'\\' && value.first() != Some(first))
    {
        return JsonMatch::No;
    }
    let Ok(value) = std::str::from_utf8(value) else {
        return JsonMatch::No;
    };
    let mut at = 0;
    for expected in value.chars() {
        let rest = &input[at..];
        let mut buffer = [0; 4];
        let literal = expected.encode_utf8(&mut buffer).as_bytes();
        let partial = |whole: &[u8]| rest.len() < whole.len() && whole.starts_with(rest);
        if rest.first() != Some(&b'\\') {
            if partial(literal) {
                return JsonMatch::Partial;
            }
            if !rest.starts_with(literal) {
                return JsonMatch::No;
            }
            at += literal.len();
            continue;
        }
        let short = match expected {
            '"' | '\\' | '/' => Some(expected as u8),
            '\u{8}' => Some(b'b'),
            '\u{c}' => Some(b'f'),
            '\n' => Some(b'n'),
            '\r' => Some(b'r'),
            '\t' => Some(b't'),
            _ => None,
        };
        match (rest.get(1), short) {
            (None, _) => return JsonMatch::Partial,
            (Some(escape), Some(short)) if *escape == short => at += 2,
            _ => {
                let mut units = [0; 2];
                let escaped: String = expected
                    .encode_utf16(&mut units)
                    .iter()
                    .map(|unit| format!("\\u{unit:04x}"))
                    .collect();
                let length = rest.len().min(escaped.len());
                // Only the digits can be in either case
                let alike = rest[..length]
                    .iter()
                    .zip(escaped.bytes())
                    .all(|(a, b)| *a == b || b != b'u' && a.to_ascii_lowercase() == b);
                if !alike {
                    return JsonMatch::No;
                }
                if length < escaped.len() {
                    return JsonMatch::Partial;
                }
                at += length;
            }
        }
    }
    JsonMatch::Full(at)
}
