//! Tracks which configured secrets a provider call is working on, so an
//! approval prompt raised deeper down (such as the Keychain read of an age
//! identity) can say what it unlocks.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::Arc;

/// Longest list of names `describe` writes out. It travels in the Touch ID
/// helper's environment, and an oversized one would keep the helper from starting.
const MAX_LIST_BYTES: usize = 16 * 1024;

/// Secret names and the provider values to be resolved for them.
type Requested = Arc<[(String, String)]>;

/// For each secret that others are waiting on, the names of those others.
type NeededBy = Arc<HashMap<String, Vec<String>>>;

tokio::task_local! {
    static UNLOCKING: Arc<[String]>;
    static REQUESTED: Requested;
    static NEEDED_BY: NeededBy;
}

/// Runs the resolution of a whole set of secrets, so that work one of them
/// shares with a secret resolved later can name both.
pub(crate) async fn for_request<F: Future>(values: Vec<(String, String)>, future: F) -> F::Output {
    REQUESTED.scope(values.into(), future).await
}

/// Every secret of the enclosing `for_request`, if any.
pub(crate) fn requested() -> Option<Requested> {
    REQUESTED.try_with(Arc::clone).ok()
}

/// Runs `future` on behalf of the named secrets. An inner call replaces the
/// names of an outer one, so the narrowest set is reported.
pub(crate) async fn for_secrets<F: Future>(
    names: impl Into<Arc<[String]>>,
    future: F,
) -> F::Output {
    UNLOCKING.scope(names.into(), future).await
}

/// Runs `future`, which reads some secrets because others need them (such as a
/// session token for another secret's provider), so that `describe` names those
/// others too. `needs` pairs each secret with what it needs, in the order the
/// names should be listed.
pub(crate) async fn for_dependents<F: Future>(
    needs: &[(&str, Vec<String>)],
    future: F,
) -> F::Output {
    let outer = NEEDED_BY.try_with(Arc::clone).unwrap_or_default();
    NEEDED_BY
        .scope(Arc::new(needed_by(needs, &outer)), future)
        .await
}

/// Extends `outer` with `needs`, naming for each needed secret everything that
/// waits on it, directly or not, and then the secret itself.
fn needed_by(needs: &[(&str, Vec<String>)], outer: &NeededBy) -> HashMap<String, Vec<String>> {
    let mut direct: HashMap<&str, Vec<&str>> = HashMap::new();
    for (secret, needed) in needs {
        for dependency in needed {
            direct.entry(dependency).or_default().push(secret);
        }
    }

    let mut all = HashMap::clone(outer);
    for &dependency in direct.keys() {
        let mut names = Vec::new();
        let mut seen = HashSet::from([dependency]);
        let mut queue = std::collections::VecDeque::from([dependency]);
        while let Some(name) = queue.pop_front() {
            for &waiting in direct.get(name).into_iter().flatten() {
                if seen.insert(waiting) {
                    names.push(waiting.to_string());
                    queue.push_back(waiting);
                }
            }
        }
        names.push(dependency.to_string());
        all.insert(dependency.to_string(), expand(&names, outer));
    }
    all
}

/// Replaces each needed secret with the ones waiting on it, without repeats.
fn expand(names: &[String], needed_by: &HashMap<String, Vec<String>>) -> Vec<String> {
    let mut seen = HashSet::new();
    names
        .iter()
        .flat_map(|name| match needed_by.get(name) {
            Some(waiting) => waiting.as_slice(),
            None => std::slice::from_ref(name),
        })
        .filter(|name| seen.insert(name.as_str()))
        .cloned()
        .collect()
}

/// One line naming the secrets being resolved, or `None` outside resolution.
/// `shown` is what the prompt already names, which is left out unless it is the
/// only name.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn describe(shown: &str) -> Option<String> {
    let names = UNLOCKING.try_with(Arc::clone).ok()?;
    let needed_by = NEEDED_BY.try_with(Arc::clone).unwrap_or_default();
    let mut names = expand(&names, &needed_by);
    if names.len() > 1 {
        names.retain(|name| name != shown);
    }
    match names.as_slice() {
        [] => None,
        [name] => Some(list(std::slice::from_ref(name))),
        names => Some(format!("{} secrets: {}", names.len(), list(names))),
    }
}

/// Joins the names, counting those that do not fit in `MAX_LIST_BYTES`.
fn list(names: &[String]) -> String {
    let mut list = String::new();
    for (listed, name) in names.iter().enumerate() {
        let separator = if listed == 0 { "" } else { ", " };
        if list.len() + separator.len() + name.len() > MAX_LIST_BYTES {
            let left = names.len() - listed;
            return format!("{list}{separator}{left} not listed");
        }
        list.push_str(separator);
        list.push_str(name);
    }
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn describes_the_innermost_secrets() {
        assert_eq!(describe(""), None);
        for_secrets(vec!["A".into(), "B".into()], async {
            assert_eq!(describe("").as_deref(), Some("2 secrets: A, B"));
            for_secrets(vec!["B".into()], async {
                assert_eq!(describe("").as_deref(), Some("B"));
            })
            .await;
        })
        .await;
        assert_eq!(describe(""), None);
    }

    #[tokio::test]
    async fn names_the_secrets_waiting_on_a_dependency() {
        // A and B need SESSION, which itself needs TOKEN
        let needs = [
            ("A", vec!["SESSION".to_string()]),
            ("B", vec!["SESSION".to_string()]),
            ("SESSION", vec!["TOKEN".to_string()]),
        ];
        for_dependents(&needs, async {
            for_secrets(vec!["SESSION".into()], async {
                assert_eq!(describe("SESSION").as_deref(), Some("2 secrets: A, B"));
                // Read through another item, such as an age identity
                assert_eq!(
                    describe("age-key").as_deref(),
                    Some("3 secrets: A, B, SESSION")
                );
            })
            .await;
            for_secrets(vec!["TOKEN".into()], async {
                assert_eq!(
                    describe("TOKEN").as_deref(),
                    Some("3 secrets: SESSION, A, B")
                );
            })
            .await;
            for_secrets(vec!["C".into()], async {
                assert_eq!(describe("C").as_deref(), Some("C"));
            })
            .await;
        })
        .await;
    }

    #[tokio::test]
    async fn carries_the_waiting_secrets_into_a_nested_resolution() {
        for_dependents(&[("ROOT", vec!["OUTER".to_string()])], async {
            for_dependents(&[("OUTER", vec!["INNER".to_string()])], async {
                for_secrets(vec!["INNER".into()], async {
                    assert_eq!(describe("INNER").as_deref(), Some("2 secrets: ROOT, OUTER"));
                })
                .await;
            })
            .await;
        })
        .await;
    }

    #[tokio::test]
    async fn bounds_a_long_list() {
        let names: Vec<_> = (0..20_000).map(|n| format!("SECRET_{n:057}")).collect();
        for_secrets(names, async {
            let description = describe("").unwrap();
            assert!(description.starts_with("20000 secrets: SECRET_"));
            assert!(description.ends_with(" not listed"));
            assert!(description.len() < MAX_LIST_BYTES + 64);
        })
        .await;
    }
}
