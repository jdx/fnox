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

/// Runs `future`, which reads some secrets only because others need them (such
/// as a session token for another secret's provider), so that `describe` names
/// the ones that need them. `needs` pairs each secret with what it needs, in the
/// order the names should be listed. A needed secret in `released` also reaches
/// the caller itself, so it stays listed beside those waiting on it.
pub(crate) async fn for_dependents<F: Future>(
    needs: &[(&str, Vec<String>)],
    released: &HashSet<&str>,
    future: F,
) -> F::Output {
    let outer = NEEDED_BY.try_with(Arc::clone).unwrap_or_default();
    NEEDED_BY
        .scope(Arc::new(needed_by(needs, released, &outer)), future)
        .await
}

/// Extends `outer` with `needs`, naming for each needed secret the ones at the
/// end of its chains: those that nothing else waits on.
fn needed_by(
    needs: &[(&str, Vec<String>)],
    released: &HashSet<&str>,
    outer: &NeededBy,
) -> HashMap<String, Vec<String>> {
    let mut direct: HashMap<&str, Vec<&str>> = HashMap::new();
    for (secret, needed) in needs {
        for dependency in needed.iter().filter(|dependency| dependency != secret) {
            direct.entry(dependency).or_default().push(secret);
        }
    }

    let mut all = HashMap::clone(outer);
    for &dependency in direct.keys() {
        let mut ends = Vec::new();
        let mut seen = HashSet::from([dependency]);
        let mut queue = std::collections::VecDeque::from([dependency]);
        while let Some(name) = queue.pop_front() {
            match direct.get(name) {
                Some(waiting) => queue.extend(waiting.iter().filter(|name| seen.insert(name))),
                None => ends.push(name.to_string()),
            }
        }
        // A cycle has no end, so such a secret keeps its own name
        if !ends.is_empty() {
            if released.contains(dependency) {
                ends.insert(0, dependency.to_string());
            }
            all.insert(dependency.to_string(), expand(&ends, outer));
        }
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
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn describe() -> Option<String> {
    let names = UNLOCKING.try_with(Arc::clone).ok()?;
    let needed_by = NEEDED_BY.try_with(Arc::clone).unwrap_or_default();
    match expand(&names, &needed_by).as_slice() {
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
        assert_eq!(describe(), None);
        for_secrets(vec!["A".into(), "B".into()], async {
            assert_eq!(describe().as_deref(), Some("2 secrets: A, B"));
            for_secrets(vec!["B".into()], async {
                assert_eq!(describe().as_deref(), Some("B"));
            })
            .await;
        })
        .await;
        assert_eq!(describe(), None);
    }

    #[tokio::test]
    async fn names_the_secrets_waiting_on_a_dependency() {
        let token = vec!["TOKEN".to_string()];
        let session = vec!["SESSION".to_string()];
        // A and B need SESSION, which itself needs TOKEN
        let needs = [("A", session.clone()), ("B", session), ("SESSION", token)];
        for_dependents(&needs, &HashSet::new(), async {
            for dependency in ["SESSION", "TOKEN"] {
                for_secrets(vec![dependency.into()], async {
                    assert_eq!(describe().as_deref(), Some("2 secrets: A, B"));
                })
                .await;
            }
            for_secrets(vec!["TOKEN".into(), "A".into(), "C".into()], async {
                assert_eq!(describe().as_deref(), Some("3 secrets: A, B, C"));
            })
            .await;
        })
        .await;
    }

    #[tokio::test]
    async fn keeps_a_released_dependency_beside_those_waiting_on_it() {
        let needs = [("A", vec!["SESSION".to_string()])];
        for_dependents(&needs, &HashSet::from(["SESSION"]), async {
            for_secrets(vec!["SESSION".into()], async {
                assert_eq!(describe().as_deref(), Some("2 secrets: SESSION, A"));
            })
            .await;
        })
        .await;
    }

    #[tokio::test]
    async fn carries_the_waiting_secrets_into_a_nested_resolution() {
        let inner = vec!["INNER".to_string()];
        let outer = vec!["OUTER".to_string()];
        for_dependents(&[("ROOT", outer)], &HashSet::new(), async {
            for_dependents(&[("OUTER", inner)], &HashSet::new(), async {
                for_secrets(vec!["INNER".into()], async {
                    assert_eq!(describe().as_deref(), Some("ROOT"));
                })
                .await;
            })
            .await;
        })
        .await;
    }

    #[tokio::test]
    async fn keeps_its_own_name_in_a_cycle() {
        let a = vec!["A".to_string()];
        let b = vec!["B".to_string()];
        for_dependents(&[("A", b), ("B", a)], &HashSet::new(), async {
            for_secrets(vec!["A".into()], async {
                assert_eq!(describe().as_deref(), Some("A"));
            })
            .await;
        })
        .await;
    }

    #[tokio::test]
    async fn bounds_a_long_list() {
        let names: Vec<_> = (0..20_000).map(|n| format!("SECRET_{n:057}")).collect();
        for_secrets(names, async {
            let description = describe().unwrap();
            assert!(description.starts_with("20000 secrets: SECRET_"));
            assert!(description.ends_with(" not listed"));
            assert!(description.len() < MAX_LIST_BYTES + 64);
        })
        .await;
    }
}
