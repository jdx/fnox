//! Tracks which configured secrets a provider call is working on, so an
//! approval prompt raised deeper down (such as the Keychain read of an age
//! identity) can say what it unlocks.

use std::future::Future;

/// Longest list of names `describe` writes out. It travels in the Touch ID
/// helper's environment, and an oversized one would keep the helper from starting.
const MAX_LIST_BYTES: usize = 16 * 1024;

tokio::task_local! {
    static UNLOCKING: Vec<String>;
}

/// Runs `future` on behalf of the named secrets. An inner call replaces the
/// names of an outer one, so the narrowest set is reported.
pub(crate) async fn for_secrets<F: Future>(names: Vec<String>, future: F) -> F::Output {
    UNLOCKING.scope(names, future).await
}

/// One line naming the secrets being resolved, or `None` outside resolution.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn describe() -> Option<String> {
    UNLOCKING
        .try_with(|names| match names.as_slice() {
            [] => None,
            [name] => Some(list(std::slice::from_ref(name))),
            names => Some(format!("{} secrets: {}", names.len(), list(names))),
        })
        .ok()
        .flatten()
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
    async fn bounds_a_long_list() {
        let names = (0..20_000).map(|n| format!("SECRET_{n:057}")).collect();
        for_secrets(names, async {
            let description = describe().unwrap();
            assert!(description.starts_with("20000 secrets: SECRET_"));
            assert!(description.ends_with(" not listed"));
            assert!(description.len() < MAX_LIST_BYTES + 64);
        })
        .await;
    }
}
