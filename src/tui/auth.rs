//! Signing in to providers on behalf of the dashboard, which hands the terminal
//! over first

use std::collections::{HashMap, HashSet};

use fnox_core::auth_prompt::{AuthFailure, ask_and_run_auth};

use crate::error::Result;

/// What came of prompting for a resolution's authentication failures
#[derive(Debug, Default)]
pub struct Outcome {
    /// Whether any auth command succeeded, so resolving again is worthwhile
    pub signed_in: bool,
    /// The commands the user was asked about
    pub offered: HashSet<String>,
    /// Failures that remain, to show in the dashboard
    pub errors: Vec<String>,
}

/// A failure as the dashboard shows it
pub fn describe(failure: &AuthFailure) -> String {
    format!("Provider '{}': {}", failure.provider, failure.error)
}

/// Drop the commands already offered, so their failures are only shown
pub fn withhold(failures: &mut [AuthFailure], offered: &HashSet<String>) {
    for failure in failures {
        if failure
            .command
            .as_ref()
            .is_some_and(|command| offered.contains(command))
        {
            failure.command = None;
        }
    }
}

/// Ask about each failure's auth command, once for providers that share one
pub fn prompt(failures: Vec<AuthFailure>) -> Outcome {
    prompt_with(failures, |failure, command| {
        ask_and_run_auth(&failure.provider, command, &failure.error)
    })
}

fn prompt_with(
    failures: Vec<AuthFailure>,
    mut ask: impl FnMut(&AuthFailure, &str) -> Result<bool>,
) -> Outcome {
    let mut outcome = Outcome::default();
    let mut answers: HashMap<String, bool> = HashMap::new();
    for failure in failures {
        let Some(command) = failure.command.as_deref() else {
            outcome.errors.push(describe(&failure));
            continue;
        };
        let signed_in = match answers.get(command) {
            Some(signed_in) => *signed_in,
            None => {
                let signed_in = ask(&failure, command).unwrap_or_else(|error| {
                    outcome.errors.push(error.to_string());
                    false
                });
                answers.insert(command.to_string(), signed_in);
                signed_in
            }
        };
        if signed_in {
            outcome.signed_in = true;
        } else {
            outcome.errors.push(describe(&failure));
        }
    }
    outcome.offered = answers.into_keys().collect();
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failure(provider: &str, command: Option<&str>) -> AuthFailure {
        AuthFailure {
            provider: provider.to_string(),
            command: command.map(str::to_string),
            error: "expired".to_string(),
        }
    }

    #[test]
    fn asks_once_for_a_shared_command() {
        let mut asked = 0;
        let outcome = prompt_with(
            vec![failure("a", Some("login")), failure("b", Some("login"))],
            |_, _| {
                asked += 1;
                Ok(true)
            },
        );
        assert_eq!(asked, 1);
        assert!(outcome.signed_in);
        assert!(outcome.errors.is_empty());
    }

    #[test]
    fn does_not_ask_again_alongside_a_new_failure() {
        let mut failures = vec![failure("a", Some("declined")), failure("b", Some("new"))];
        withhold(&mut failures, &HashSet::from(["declined".to_string()]));
        let mut asked = Vec::new();
        let outcome = prompt_with(failures, |_, command| {
            asked.push(command.to_string());
            Ok(true)
        });
        assert_eq!(asked, ["new"]);
        assert_eq!(outcome.errors, ["Provider 'a': expired"]);
    }

    #[test]
    fn keeps_the_errors_that_remain() {
        let outcome = prompt_with(
            vec![failure("a", Some("login")), failure("b", None)],
            |_, _| Ok(false),
        );
        assert!(!outcome.signed_in);
        assert_eq!(outcome.offered, HashSet::from(["login".to_string()]));
        assert_eq!(
            outcome.errors,
            ["Provider 'a': expired", "Provider 'b': expired"]
        );
    }
}
