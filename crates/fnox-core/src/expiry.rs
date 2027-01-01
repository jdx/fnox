//! Expiry dates on secrets.
//!
//! A secret can record the day its value stops working, such as a personal access
//! token's expiration date: `expires = 2027-03-01`. `fnox check`, `fnox list` and
//! `fnox tui` use it to warn before the value lapses, instead of the user finding
//! out when a request fails.

use chrono::NaiveDate;
use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::borrow::Cow;
use std::fmt;
use std::path::Path;
use std::str::FromStr;

/// How many days before `expires` fnox starts warning, unless the config sets
/// `expires_warn_days`
pub const DEFAULT_WARN_DAYS: u32 = 14;

/// The day a secret's value stops working
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Expires(NaiveDate);

impl Expires {
    pub fn date(self) -> NaiveDate {
        self.0
    }

    /// Where `today` falls relative to this date, warning `warn_days` ahead
    pub fn status(self, today: NaiveDate, warn_days: u32) -> ExpiryStatus {
        let days = (self.0 - today).num_days();
        match days {
            ..0 => ExpiryStatus::Expired {
                days_ago: days.unsigned_abs(),
            },
            0 => ExpiryStatus::Today,
            _ if days <= i64::from(warn_days) => ExpiryStatus::Soon {
                days_left: days.unsigned_abs(),
            },
            _ => ExpiryStatus::Later {
                days_left: days.unsigned_abs(),
            },
        }
    }

    /// The value to write into a config file: a TOML local date
    pub fn to_toml_value(self) -> toml_edit::Value {
        toml_edit::Value::from(toml_edit::Datetime {
            date: Some(toml_edit::Date {
                year: self.0.format("%Y").to_string().parse().unwrap_or_default(),
                month: self.0.format("%m").to_string().parse().unwrap_or_default(),
                day: self.0.format("%d").to_string().parse().unwrap_or_default(),
            }),
            time: None,
            offset: None,
        })
    }
}

impl fmt::Display for Expires {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0.format("%Y-%m-%d"))
    }
}

impl FromStr for Expires {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        // A full date only: a time of day would suggest a precision the
        // warnings, which count whole days, don't have
        if s.len() == 10
            && let Ok(date) = NaiveDate::parse_from_str(s, "%Y-%m-%d")
        {
            return Ok(Self(date));
        }
        Err(format!(
            "expires must be a date such as 2027-03-01, got `{s}`"
        ))
    }
}

impl Serialize for Expires {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Expires {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // A TOML local date (`expires = 2027-03-01`) or the same date as a string
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Text(String),
            Date(toml_edit::Datetime),
        }
        let text = match Raw::deserialize(deserializer)
            .map_err(|_| serde::de::Error::custom("expires must be a date such as 2027-03-01"))?
        {
            Raw::Text(text) => text,
            Raw::Date(date) => date.to_string(),
        };
        text.parse().map_err(serde::de::Error::custom)
    }
}

impl JsonSchema for Expires {
    fn schema_name() -> Cow<'static, str> {
        "Expires".into()
    }

    fn inline_schema() -> bool {
        true
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "string",
            "format": "date",
        })
    }
}

/// Where a secret stands relative to its `expires` date
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExpiryStatus {
    /// The date has passed
    Expired { days_ago: u64 },
    /// The date is today
    Today,
    /// The date is within the warning window
    Soon { days_left: u64 },
    /// The date is further away than the warning window
    Later { days_left: u64 },
}

impl ExpiryStatus {
    /// Whether fnox should warn about it
    pub fn is_due(self) -> bool {
        !matches!(self, Self::Later { .. })
    }

    pub fn is_expired(self) -> bool {
        matches!(self, Self::Expired { .. })
    }

    /// How far away the date is, such as "in 5 days" or "expired yesterday"
    pub fn describe(self) -> String {
        match self {
            Self::Expired { days_ago: 1 } => "expired yesterday".to_string(),
            Self::Expired { days_ago } => format!("expired {days_ago} days ago"),
            Self::Today => "expires today".to_string(),
            Self::Soon { days_left: 1 } | Self::Later { days_left: 1 } => {
                "expires tomorrow".to_string()
            }
            Self::Soon { days_left } | Self::Later { days_left } => {
                format!("expires in {days_left} days")
            }
        }
    }
}

/// Today's date in the local time zone
pub fn today() -> NaiveDate {
    chrono::Local::now().date_naive()
}

/// The warning for a secret whose `expires` date is due, with what to do about it.
/// It takes only the entry's date, `url` and whether to recommend `fnox set`,
/// never the entry itself, so the message can't carry the secret's value. `flags`
/// are the `command_flags` that select the entry.
pub fn warning(
    name: &str,
    expires: Option<Expires>,
    url: Option<&str>,
    flags: &str,
    use_set: bool,
    today: NaiveDate,
    warn_days: u32,
) -> Option<(ExpiryStatus, String)> {
    let expires = expires?;
    let status = expires.status(today, warn_days);
    if !status.is_due() {
        return None;
    }
    let hint = match url {
        // Use the renewal workflow for explicit token settings or when `set`
        // would start storing a value that so far lives elsewhere.
        _ if !use_set => format!("renew it with `fnox{flags} renew {name}`"),
        Some(url) => format!(
            "create a new value at {url} and store it with `fnox{flags} set {name} --open --expires <date>`"
        ),
        // `--expires` alone only changes the date; `fnox set` with no value
        // prompts for one and then reminds about the date
        None => format!("store a new value with `fnox{flags} set {name}`"),
    };
    Some((
        status,
        format!("Secret '{name}' {} ({expires}); {hint}", status.describe()),
    ))
}

/// The reminder that a secret's previous value may still work
pub fn revoke_reminder(name: &str, url: Option<&str>, flags: &str) -> String {
    let place = url.map(|url| format!(" at {url}")).unwrap_or_default();
    format!(
        "The old value of '{name}' may still work; revoke it{place}, then run `fnox{flags} renew {name} --revoked`"
    )
}

/// The flags that make a suggested command use the config file `config` (the
/// `--config` value) and `profiles`, each with a leading space
pub fn command_flags<'a>(config: &Path, profiles: impl IntoIterator<Item = &'a str>) -> String {
    let quote = |value: &str| match shlex::try_quote(value) {
        Ok(quoted) => quoted.into_owned(),
        Err(_) => value.to_string(),
    };
    let mut flags = String::new();
    if config != Path::new(crate::config::DEFAULT_CONFIG_FILENAME) {
        flags.push_str(&format!(" -c {}", quote(&config.to_string_lossy())));
    }
    let profiles: Vec<&str> = profiles.into_iter().collect();
    // Without `-P`, FNOX_PROFILE decides
    let bare = &*crate::env::FNOX_PROFILE;
    let selects_default = bare.is_empty() || *bare == ["default"];
    if profiles != ["default"] || !selects_default {
        for profile in profiles {
            flags.push_str(&format!(" -P {}", quote(profile)));
        }
    }
    flags
}

/// The `command_flags` for the entry that `source_profile` defines
pub fn entry_flags(config: &Path, source_profile: Option<&str>) -> String {
    command_flags(config, [source_profile.unwrap_or("default")])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn date(s: &str) -> NaiveDate {
        NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap()
    }

    fn expires(s: &str) -> Expires {
        s.parse().unwrap()
    }

    #[test]
    fn status_counts_whole_days_from_today() {
        let today = date("2026-12-04");
        assert_eq!(
            expires("2026-12-01").status(today, 14),
            ExpiryStatus::Expired { days_ago: 3 }
        );
        assert_eq!(expires("2026-12-04").status(today, 14), ExpiryStatus::Today);
        assert_eq!(
            expires("2026-12-18").status(today, 14),
            ExpiryStatus::Soon { days_left: 14 }
        );
        assert_eq!(
            expires("2026-12-19").status(today, 14),
            ExpiryStatus::Later { days_left: 15 }
        );
        // A window of 0 warns only from the day itself
        assert_eq!(
            expires("2026-12-05").status(today, 0),
            ExpiryStatus::Later { days_left: 1 }
        );
    }

    #[test]
    fn describe_reads_naturally() {
        assert_eq!(
            ExpiryStatus::Expired { days_ago: 1 }.describe(),
            "expired yesterday"
        );
        assert_eq!(
            ExpiryStatus::Expired { days_ago: 3 }.describe(),
            "expired 3 days ago"
        );
        assert_eq!(ExpiryStatus::Today.describe(), "expires today");
        assert_eq!(
            ExpiryStatus::Soon { days_left: 1 }.describe(),
            "expires tomorrow"
        );
        assert_eq!(
            ExpiryStatus::Soon { days_left: 5 }.describe(),
            "expires in 5 days"
        );
    }

    #[test]
    fn parses_only_full_dates() {
        assert_eq!(expires("2027-03-01").to_string(), "2027-03-01");
        for bad in [
            "2027-3-1",
            "2027-02-30",
            "2027-03-01T00:00:00Z",
            "next week",
            "",
        ] {
            assert!(bad.parse::<Expires>().is_err(), "{bad} should be rejected");
        }
    }

    #[test]
    fn reads_a_toml_date_or_a_string() {
        #[derive(Deserialize)]
        struct Doc {
            a: Expires,
            b: Expires,
        }
        let doc: Doc = toml_edit::de::from_str("a = 2027-03-01\nb = \"2027-03-02\"").unwrap();
        assert_eq!(doc.a.to_string(), "2027-03-01");
        assert_eq!(doc.b.to_string(), "2027-03-02");
        assert!(toml_edit::de::from_str::<Doc>("a = 2027-03-01T10:00:00\nb = 2027-03-02").is_err());
        assert!(toml_edit::de::from_str::<Doc>("a = 5\nb = 2027-03-02").is_err());
    }

    #[test]
    fn writes_a_toml_date() {
        assert_eq!(
            expires("2027-03-01").to_toml_value().to_string(),
            "2027-03-01"
        );
    }
}
