//! Tera templating for config values.
//!
//! Config strings that contain a Tera delimiter (`{{`, `{%` or `{#`) are rendered with a
//! small, read-only context before use. Strings without a marker are returned
//! untouched, so existing values keep working. To write a literal marker, wrap it
//! in Tera's raw block:
//!
//! ```toml
//! [secrets]
//! TEMPLATE = { default = "{% raw %}{{ not rendered }}{% endraw %}" }
//! ```
//!
//! The context is built from the active profile selection and is never exported to
//! the process environment:
//!
//! - `fnox.profile`: the highest-priority selected profile (`default` when none)
//! - `fnox.profiles`: every selected profile, lowest priority first
//!
//! [`SecretTemplate`] is the template of `fnox render`: a whole file, whose context
//! also holds the secrets it names.

use crate::error::{FnoxError, Result};
use indexmap::IndexMap;
use std::borrow::Cow;
use std::collections::BTreeSet;
use tera::{Context, Kwargs, State, Tera, TeraResult, Value};

/// The context name that holds the profile selection. A secret of the same name
/// can't be read in a template.
const FNOX: &str = "fnox";

/// Returns true if `input` contains a Tera expression, statement or comment
/// delimiter. Any of them makes the whole string a template, so a literal
/// delimiter always needs a `{% raw %}` block.
pub fn has_marker(input: &str) -> bool {
    input.contains("{{") || input.contains("{%") || input.contains("{#")
}

fn build_context(profiles: &[String]) -> Context {
    let profile = profiles.last().map(String::as_str).unwrap_or("default");
    let profiles = if profiles.is_empty() {
        vec!["default".to_string()]
    } else {
        profiles.to_vec()
    };
    let mut context = Context::new();
    context.insert(
        FNOX,
        &serde_json::json!({ "profile": profile, "profiles": profiles }),
    );
    context
}

/// Render `input` for the given profile selection.
///
/// `field` names the config value for error messages (for example
/// `"default of secret 'AWS_PROFILE'"`).
pub fn render<'a>(input: &'a str, profiles: &[String], field: &str) -> Result<Cow<'a, str>> {
    if !has_marker(input) {
        return Ok(Cow::Borrowed(input));
    }
    Tera::one_off(input, &build_context(profiles), false)
        .map(Cow::Owned)
        .map_err(|e| {
            FnoxError::Config(format!(
                "Failed to render template in {field}: {}",
                error_chain(&e)
            ))
        })
}

/// What stands in for a secret's value while looking for an error to show.
const REDACTED: &str = "[redacted]";

/// A file template that names secrets as top-level variables, such as
/// `{{ DATABASE_URL }}`.
pub struct SecretTemplate {
    tera: Tera,
    name: String,
    /// Names the template gives a value of its own with `set`
    assigned: BTreeSet<String>,
}

impl SecretTemplate {
    /// Parse `input`. `name` stands for the template in error messages.
    pub fn parse(input: &str, name: &str) -> Result<Self> {
        let mut tera = Tera::default();
        // Escaping depends on the template's name otherwise, and HTML entities
        // would corrupt a secret
        tera.autoescape_on(Vec::<&str>::new());
        tera.register_filter("json_encode", json_encode);
        tera.add_raw_template(name, input)
            .map_err(|e| render_error(name, &error_chain(&e)))?;
        Ok(Self {
            tera,
            name: name.to_string(),
            assigned: assigned_names(input),
        })
    }

    /// The secrets the template names, sorted. Every branch counts, whether or not
    /// rendering takes it.
    ///
    /// Tera leaves out a name once any branch has `set` it, though another branch may
    /// still read the secret. Such a name counts too if `is_secret` knows it.
    pub fn secret_names(&self, is_secret: impl Fn(&str) -> bool) -> Result<Vec<String>> {
        let mut names: BTreeSet<&str> = self
            .tera
            .get_template_variables(&self.name)
            .map_err(|e| render_error(&self.name, &error_chain(&e)))?
            .into_iter()
            .collect();
        names.extend(
            self.assigned
                .iter()
                .map(String::as_str)
                .filter(|name| is_secret(name)),
        );
        names.remove(FNOX);
        Ok(names.into_iter().map(str::to_string).collect())
    }

    /// Render with `secrets`, which must hold every one of [`Self::secret_names`].
    ///
    /// An error never contains a secret's value. A Tera error can quote the value it
    /// failed on, so the error shown is the one the same template gives with
    /// placeholders for the values.
    pub fn render(
        &self,
        profiles: &[String],
        secrets: &IndexMap<String, String>,
    ) -> Result<String> {
        let render = |secrets: &mut dyn Iterator<Item = (&String, &str)>| {
            let mut context = Context::new();
            for (name, value) in secrets {
                context.insert(name.clone(), value);
            }
            context.extend(build_context(profiles));
            self.tera.render(&self.name, &context)
        };
        if let Ok(output) = render(&mut secrets.iter().map(|(k, v)| (k, v.as_str()))) {
            return Ok(output);
        }
        let details = match render(&mut secrets.keys().map(|k| (k, REDACTED))) {
            Err(e) => error_chain(&e),
            Ok(_) => "a filter, test or function does not accept the value of a secret \
                      (details withheld because they can contain the value)"
                .to_string(),
        };
        Err(render_error(&self.name, &details))
    }
}

/// The targets of `{% set NAME = .. %}` and `{% set_global NAME = .. %}`, which Tera does
/// not expose. `input` must be a template that Tera has parsed; this follows its lexer, so
/// that markers in comments, raw blocks and quoted strings are not taken for tags.
fn assigned_names(input: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let mut rest = input;
    while let Some(start) = rest
        .as_bytes()
        .windows(2)
        .position(|marker| matches!(marker, b"{{" | b"{%" | b"{#"))
    {
        let (marker, body) = rest[start..].split_at(2);
        rest = match marker {
            "{#" => body.split_once("#}").map_or("", |(_, after)| after),
            "{{" => after_expression(body, "}}"),
            _ => {
                if let Some(raw) = after_word_tag(body, "raw") {
                    raw.match_indices("{%")
                        .find_map(|(i, _)| after_word_tag(&raw[i + 2..], "endraw"))
                        .unwrap_or("")
                } else {
                    let mut words = body
                        .strip_prefix('-')
                        .unwrap_or(body)
                        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                        .filter(|word| !word.is_empty());
                    if matches!(words.next(), Some("set" | "set_global")) {
                        names.extend(words.next().map(str::to_string));
                    }
                    after_expression(body, "%}")
                }
            }
        };
    }
    names
}

/// What follows the first `close` in `body` that is not in a quoted string.
fn after_expression<'a>(body: &'a str, close: &str) -> &'a str {
    let mut quote = None;
    let mut escaped = false;
    for (i, c) in body.char_indices() {
        match quote {
            Some(_) if escaped => escaped = false,
            Some(_) if c == '\\' => escaped = true,
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if matches!(c, '"' | '\'' | '`') => quote = Some(c),
            None if body[i..].starts_with(close) => return &body[i + close.len()..],
            None => {}
        }
    }
    ""
}

/// What follows the tag if `body`, the text after its `{%`, is a tag of only `word`.
fn after_word_tag<'a>(body: &'a str, word: &str) -> Option<&'a str> {
    let body = body.strip_prefix('-').unwrap_or(body);
    let body = body
        .trim_ascii_start()
        .strip_prefix(word)?
        .trim_ascii_start();
    body.strip_prefix('-').unwrap_or(body).strip_prefix("%}")
}

/// Encode a value as JSON, quotes included. The result is also a YAML scalar.
fn json_encode(value: &Value, _: Kwargs, _: &State) -> TeraResult<String> {
    serde_json::to_string(value).map_err(|e| tera::Error::message(e.to_string()))
}

fn render_error(name: &str, details: &str) -> FnoxError {
    FnoxError::Config(format!("Failed to render template {name}: {details}"))
}

fn error_chain(error: &dyn std::error::Error) -> String {
    let mut message = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        message.push_str(": ");
        message.push_str(&cause.to_string());
        source = cause.source();
    }
    message
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profiles(names: &[&str]) -> Vec<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn plain_strings_are_untouched() {
        let out = render("postgres://${HOST}/db", &profiles(&["prod"]), "test").unwrap();
        assert!(matches!(out, Cow::Borrowed(_)));
        assert_eq!(out, "postgres://${HOST}/db");
    }

    #[test]
    fn renders_active_profile() {
        let out = render("{{ fnox.profile }}", &profiles(&["aws", "staging"]), "test").unwrap();
        assert_eq!(out, "staging");
    }

    #[test]
    fn renders_profile_list() {
        let out = render(
            "{{ fnox.profiles | join(sep=\"+\") }}",
            &profiles(&["aws", "staging"]),
            "test",
        )
        .unwrap();
        assert_eq!(out, "aws+staging");
    }

    #[test]
    fn empty_selection_is_default() {
        let out = render("{{ fnox.profile }}", &[], "test").unwrap();
        assert_eq!(out, "default");
    }

    #[test]
    fn raw_block_escapes_markers() {
        let out = render(
            "{% raw %}{{ literal }}{% endraw %}",
            &profiles(&["prod"]),
            "test",
        )
        .unwrap();
        assert_eq!(out, "{{ literal }}");
    }

    #[test]
    fn comment_delimiter_makes_a_template() {
        assert!(has_marker("pa{#ss"));
        let out = render("a{# note #}b", &profiles(&["prod"]), "test").unwrap();
        assert_eq!(out, "ab");
        assert!(render("pa{#ss", &profiles(&["prod"]), "test").is_err());
    }

    #[test]
    fn raw_block_keeps_a_literal_comment_delimiter() {
        let out = render(
            "{{ fnox.profile }}-{% raw %}pa{#ss{% endraw %}",
            &profiles(&["prod"]),
            "test",
        )
        .unwrap();
        assert_eq!(out, "prod-pa{#ss");
    }

    #[test]
    fn coexists_with_secret_interpolation() {
        let out = render(
            "{{ fnox.profile }}-${DB_HOST}",
            &profiles(&["prod"]),
            "test",
        )
        .unwrap();
        assert_eq!(out, "prod-${DB_HOST}");
    }

    #[test]
    fn undefined_variable_is_an_error_naming_the_field() {
        let err = render("{{ nope }}", &profiles(&["prod"]), "default of secret 'X'")
            .unwrap_err()
            .to_string();
        assert!(err.contains("default of secret 'X'"), "{err}");
    }

    #[test]
    fn output_is_not_html_escaped() {
        let out = render("{{ fnox.profile }}", &profiles(&["a&b"]), "test").unwrap();
        assert_eq!(out, "a&b");
    }

    fn secrets(entries: &[(&str, &str)]) -> IndexMap<String, String> {
        entries
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn render_file(input: &str, entries: &[(&str, &str)]) -> Result<String> {
        SecretTemplate::parse(input, "app.tmpl")?.render(&profiles(&["prod"]), &secrets(entries))
    }

    #[test]
    fn secret_names_come_from_every_branch() {
        let template = SecretTemplate::parse(
            "{# IN_COMMENT #}{% raw %}{{ IN_RAW }}{% endraw %}\
             {% if fnox.profile == \"prod\" %}{{ B }}{% else %}{{ A | trim }}{% endif %}\
             {% set local = C %}{{ local }}{% for p in fnox.profiles %}{{ p }}{% endfor %}\
             {{ B }}",
            "app.tmpl",
        )
        .unwrap();
        assert_eq!(template.secret_names(|_| false).unwrap(), ["A", "B", "C"]);
    }

    #[test]
    fn set_names_nothing_in_a_comment_raw_block_or_string() {
        for (input, expected) in [
            ("{# {% set A = 1 %} #}{{ B }}", vec!["B"]),
            ("{% raw %}{# {% set A = 1 %}{% endraw %}{{ B }}", vec!["B"]),
            ("{%- raw -%}{% set A = 1 %}{%- endraw -%}{{ B }}", vec!["B"]),
            (
                "{% raw %}{%\u{a0}endraw %}{% set A = 1 %}{% endraw %}{{ B }}",
                vec!["B"],
            ),
            ("{# {% raw %} #}{% set A = 1 %}{{ B }}", vec!["A", "B"]),
            (
                "{% raw %}{#{% endraw %}{% set A = 1 %}{{ B }}",
                vec!["A", "B"],
            ),
            ("{{ \"{% set A = 1 %}\" }}{{ B }}", vec!["B"]),
            ("{{ \"{#\" }}{% set A = 1 %}{{ B }}", vec!["A", "B"]),
            (
                "{{ '\\'}}{#' }}{% if `%}{#` %}{% endif %}{% set A = 1 %}{{ B }}",
                vec!["A", "B"],
            ),
            (
                "{% set C = \"{% raw %}\" %}{% set A = 1 %}{{ B }}",
                vec!["A", "B", "C"],
            ),
        ] {
            let template = SecretTemplate::parse(input, "app.tmpl").unwrap();
            assert_eq!(
                template.secret_names(|_| true).unwrap(),
                expected,
                "{input}"
            );
        }
    }

    #[test]
    fn a_secret_that_another_branch_sets_is_still_named() {
        for input in [
            "{% if fnox.profile == \"dev\" %}{% set A = \"x\" %}{% endif %}{{ A }}{{ B }}",
            "{% if fnox.profile == \"dev\" %}{%- set_global A=\"x\" -%}{% endif %}{{ A }}{{ B }}",
            "{% if fnox.profile == \"dev\" %}{% set A | trim %}x{% endset %}{% endif %}{{ A }}{{ B }}",
        ] {
            let template = SecretTemplate::parse(input, "app.tmpl").unwrap();
            let names = template.secret_names(|name| name == "A").unwrap();
            assert_eq!(names, ["A", "B"], "{input}");
            let out = render_file(input, &[("A", "1"), ("B", "2")]).unwrap();
            assert_eq!(out, "12", "{input}");
        }
    }

    #[test]
    fn file_text_is_kept_byte_for_byte() {
        let out = render_file(
            "# café\r\nurl = '{{ URL }}'\r\nshell: ${HOME}\n\n",
            &[("URL", "a<b>&\"c'")],
        )
        .unwrap();
        assert_eq!(out, "# café\r\nurl = 'a<b>&\"c''\r\nshell: ${HOME}\n\n");
    }

    #[test]
    fn values_are_not_escaped_whatever_the_file_name() {
        let out = SecretTemplate::parse("{{ A }}", "page.html")
            .unwrap()
            .render(&[], &secrets(&[("A", "<&>")]))
            .unwrap();
        assert_eq!(out, "<&>");
    }

    #[test]
    fn a_value_with_markers_is_not_a_template() {
        let out = render_file("{{ A }}", &[("A", "{{ B }}{% x")]).unwrap();
        assert_eq!(out, "{{ B }}{% x");
    }

    #[test]
    fn json_encode_quotes_a_value() {
        let out = render_file("p: {{ A | json_encode }}", &[("A", "a\"b\\c\nd")]).unwrap();
        assert_eq!(out, r#"p: "a\"b\\c\nd""#);
    }

    #[test]
    fn a_secret_cannot_replace_the_profile() {
        let out = render_file("{{ fnox.profile }}", &[("fnox", "nope")]).unwrap();
        assert_eq!(out, "prod");
    }

    #[test]
    fn parse_errors_name_the_template() {
        let err = render_file("a\n{{ A", &[]).unwrap_err().to_string();
        assert!(err.contains("app.tmpl"), "{err}");
    }

    #[test]
    fn errors_never_contain_a_value() {
        for (input, value) in [
            ("{{ throw(message=A) }}", "hunter2"),
            ("{{ A | int }}", "hunter2"),
            ("{{ A.field }}", "hunter2"),
            ("{{ A | nope }}", "hunter2"),
            // Fails only for this value, not for the placeholder
            (
                "{% if A is starting_with(\"hunter\") %}{{ throw(message=A | upper) }}{% endif %}",
                "hunter2",
            ),
        ] {
            let err = render_file(input, &[("A", value)]).unwrap_err().to_string();
            assert!(!err.to_lowercase().contains("hunter2"), "{input}: {err}");
            assert!(err.contains("app.tmpl"), "{input}: {err}");
        }
    }
}
