//! Placeholders inside HTTP Basic logins. `Basic` base64-encodes
//! `username:password`, so a placeholder in one is not in the header's text.

use base64::Engine as _;
use base64::alphabet;
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, STANDARD, URL_SAFE};

/// As forgiving as servers are, so a login they would accept is not passed on
/// without its checks
const FORGIVING: GeneralPurposeConfig = GeneralPurposeConfig::new()
    .with_decode_padding_mode(DecodePaddingMode::Indifferent)
    .with_decode_allow_trailing_bits(true);

/// A header value of the form `Basic <base64>`, decoded. The login is kept as
/// bytes because its character set is up to the server.
pub(super) struct BasicLogin<'a> {
    scheme: &'a str,
    encoded: &'a str,
    login: Vec<u8>,
}

impl<'a> BasicLogin<'a> {
    /// `None` for any other header value, including a malformed login
    pub(super) fn parse(header: &'a str) -> Option<Self> {
        let (scheme, encoded) = header.trim().split_once([' ', '\t'])?;
        if !scheme.eq_ignore_ascii_case("basic") {
            return None;
        }
        let encoded = encoded.trim();
        let login = [&alphabet::STANDARD, &alphabet::URL_SAFE]
            .into_iter()
            .find_map(|alphabet| {
                GeneralPurpose::new(alphabet, FORGIVING)
                    .decode(encoded)
                    .ok()
            })?;
        Some(Self {
            scheme,
            encoded,
            login,
        })
    }

    /// Whether the login was given as `text` before decoding
    pub(super) fn is_encoded_as(&self, text: &str) -> bool {
        self.encoded == text
    }

    /// How often `placeholder` appears anywhere in the decoded login
    pub(super) fn occurrences(&self, placeholder: &str) -> usize {
        let mut rest = &self.login[..];
        let mut count = 0;
        while let Some(at) = find(rest, placeholder.as_bytes()) {
            count += 1;
            rest = &rest[at + placeholder.len()..];
        }
        count
    }

    /// Where `placeholder` is, if that is within the username or the password.
    /// It is not when the login has no colon.
    pub(super) fn position(&self, placeholder: &str) -> Option<Position> {
        let colon = self.login.iter().position(|&byte| byte == b':')?;
        let at = find(&self.login, placeholder.as_bytes())?;
        if at > colon {
            Some(Position::Password(at))
        } else if at + placeholder.len() <= colon {
            Some(Position::Username(at))
        } else {
            None
        }
    }

    /// What follows the first colon
    pub(super) fn password(&self) -> Option<&[u8]> {
        let colon = self.login.iter().position(|&byte| byte == b':')?;
        Some(&self.login[colon + 1..])
    }

    /// The header value with `edits` made to the login, encoded again
    pub(super) fn edited(&self, edits: Vec<Edit>) -> String {
        format!(
            "{} {}",
            self.scheme,
            STANDARD.encode(splice(&self.login, edits))
        )
    }
}

/// Where in a decoded login a placeholder starts
pub(super) enum Position {
    /// A value with a colon can't go here: it would end the username early
    Username(usize),
    Password(usize),
}

/// A value to put in place of the `len` bytes at `at`
pub(super) struct Edit {
    pub(super) at: usize,
    pub(super) len: usize,
    pub(super) value: String,
}

impl Edit {
    pub(super) fn overlaps(&self, other: &Self) -> bool {
        self.at < other.at + other.len && other.at < self.at + self.len
    }
}

/// Makes `edits`, which don't overlap, all at the places they have in `text`,
/// so none is affected by the text another puts in
pub(super) fn splice(text: &[u8], mut edits: Vec<Edit>) -> Vec<u8> {
    edits.sort_by_key(|edit| edit.at);
    let mut result = Vec::with_capacity(text.len());
    let mut from = 0;
    for edit in edits {
        result.extend_from_slice(&text[from..edit.at]);
        result.extend_from_slice(edit.value.as_bytes());
        from = edit.at + edit.len;
    }
    result.extend_from_slice(&text[from..]);
    result
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// The base64 text that `value` always produces inside a longer encoded text,
/// such as a login with any username, to redact from responses. There is one
/// for each position `value` can start at within a group of three bytes, and
/// more if the URL-safe alphabet writes it differently. The characters at
/// either end that also depend on the neighboring bytes are left out; they
/// give away at most 4 bits each. A form can match unrelated text by accident,
/// which is accepted: that is rare for a value as long as a real token.
pub(super) fn encoded_forms(value: &[u8]) -> Vec<Vec<u8>> {
    /// In bytes. Shorter values would match unrelated text.
    const SHORTEST: usize = 4;
    let mut forms = Vec::new();
    if value.len() < SHORTEST {
        return forms;
    }
    for before in 0..3 {
        let mut bytes = vec![0; before];
        bytes.extend_from_slice(value);
        // Characters hold 6 bits: skip those that start before `value`, and
        // stop before the one that ends after it.
        let start = (before * 8).div_ceil(6);
        let end = bytes.len() * 8 / 6;
        for engine in [&STANDARD, &URL_SAFE] {
            let encoded = engine.encode(&bytes).into_bytes();
            let form = encoded[start.min(end)..end].to_vec();
            if !forms.contains(&form) {
                forms.push(form);
            }
        }
    }
    forms
}

#[cfg(test)]
mod tests {
    use super::*;

    fn basic(login: impl AsRef<[u8]>) -> String {
        format!("Basic {}", STANDARD.encode(login))
    }

    fn replaced(header: &str, value: &str) -> Option<String> {
        let login = BasicLogin::parse(header)?;
        let (Position::Username(at) | Position::Password(at)) = login.position("PLACEHOLDER")?;
        Some(login.edited(vec![Edit {
            at,
            len: "PLACEHOLDER".len(),
            value: value.to_string(),
        }]))
    }

    #[test]
    fn replaces_a_password_or_a_username() {
        assert_eq!(
            replaced(&basic("me:PLACEHOLDER"), "real:value"),
            Some(basic("me:real:value"))
        );
        assert_eq!(
            replaced(&basic("PLACEHOLDER:"), "real"),
            Some(basic("real:"))
        );
    }

    #[test]
    fn keeps_bytes_that_are_not_utf8() {
        let login = |password: &[u8]| basic([b"caf\xe9:".as_slice(), password].concat());
        assert_eq!(
            replaced(&login(b"PLACEHOLDER"), "real"),
            Some(login(b"real"))
        );
    }

    #[test]
    fn finds_logins_in_the_forms_servers_accept() {
        // Encodes with `+` and `/`, and with padding
        let encoded = STANDARD.encode("\u{7fb}\u{3ff}>?:PLACEHOLDER");
        assert!(encoded.contains('+') || encoded.contains('/'), "{encoded}");
        for header in [
            format!("Basic {encoded}"),
            format!("basic   {encoded} "),
            format!("BASIC\t{encoded}"),
            format!("Basic {}", encoded.trim_end_matches('=')),
            format!("Basic {}", encoded.replace('+', "-").replace('/', "_")),
        ] {
            let login = BasicLogin::parse(&header).unwrap_or_else(|| panic!("{header}"));
            assert_eq!(login.occurrences("PLACEHOLDER"), 1, "{header}");
            assert!(login.position("PLACEHOLDER").is_some(), "{header}");
        }
    }

    #[test]
    fn ignores_malformed_and_other_values() {
        for header in [
            "",
            "Basic",
            "Basic ",
            "Basic !!!",
            "Basic a",
            "Bearer YTpi",
            "YTpi",
        ] {
            assert!(
                BasicLogin::parse(header).is_none_or(|login| login.login.is_empty()),
                "{header:?}"
            );
        }
        // Without a colon there is no field to put a value in
        let header = basic("PLACEHOLDER");
        let login = BasicLogin::parse(&header).unwrap();
        assert_eq!(login.occurrences("PLACEHOLDER"), 1);
        assert!(!login.position("PLACEHOLDER").is_some());
        let header = basic("a:b");
        assert_eq!(BasicLogin::parse(&header).unwrap().occurrences("::"), 0);
    }

    #[test]
    fn encoded_forms_match_whatever_surrounds_the_value() {
        for value in ["real-token", "s3cr3t?>~\u{ff}", "abcde", "abcd"] {
            let forms = encoded_forms(value.as_bytes());
            assert!(forms.iter().all(|form| form.len() >= value.len()));
            for before in ["", "a", "ab", "abc", "user:", "me@x:"] {
                for after in ["", "z", "zz", ":x"] {
                    for engine in [&STANDARD, &URL_SAFE] {
                        let encoded = engine.encode(format!("{before}{value}{after}"));
                        assert!(
                            forms
                                .iter()
                                .any(|form| find(encoded.as_bytes(), form).is_some()),
                            "{before}{value}{after}: {encoded}"
                        );
                    }
                }
            }
        }
        assert!(encoded_forms(b"abc").is_empty());
    }
}
