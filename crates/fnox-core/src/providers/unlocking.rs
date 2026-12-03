//! Tracks which configured secrets a provider call is working on, so an
//! approval prompt raised deeper down (such as the Keychain read of an age
//! identity) can say what it unlocks.

use std::future::Future;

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
            [name] => Some(name.clone()),
            names => Some(format!("{} secrets: {}", names.len(), names.join(", "))),
        })
        .ok()
        .flatten()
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
}
