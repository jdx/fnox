//! Deleting from `fnox tui` across the files config discovery finds. This
//! changes the working directory, so the file holds a single test.

use std::time::Duration;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use fnox::config::Config;
use fnox::daemon::ResolveContext;
use fnox::tui::{App, Event};
use tokio::sync::mpsc;

fn press(app: &mut App, code: KeyCode) {
    app.handle_key(KeyEvent::new(code, KeyModifiers::NONE));
}

fn switch_profile(app: &mut App, name: &str) {
    press(app, KeyCode::Char('P'));
    app.profile_picker_index = app
        .available_profiles
        .iter()
        .position(|profile| profile == name)
        .unwrap();
    press(app, KeyCode::Enter);
}

/// Press `d` on `key`, then `y`, and wait for the delete to finish
async fn delete(app: &mut App, rx: &mut mpsc::UnboundedReceiver<Event>, key: &str) {
    app.secret_index = app
        .filtered_secrets()
        .iter()
        .position(|name| *name == key)
        .unwrap();
    press(app, KeyCode::Char('d'));
    assert_eq!(app.error_message, None);
    press(app, KeyCode::Char('y'));
    // Switching profiles also sends resolution results; wait for the delete
    while app.pending_write().is_some() {
        let event = tokio::time::timeout(Duration::from_secs(30), rx.recv())
            .await
            .expect("the delete should finish")
            .unwrap();
        if let Event::Message(message) = event {
            app.handle_message(message);
        }
    }
}

#[tokio::test]
async fn deletes_remove_the_entry_the_active_profile_reads() {
    let dir = tempfile::tempdir().unwrap();
    let write = |name: &str, content: &str| std::fs::write(dir.path().join(name), content).unwrap();
    write(
        "fnox.toml",
        r#"root = true

[profiles.staging]
[profiles.other]
[profiles.child]
inherits = ["base"]

[secrets]
SHADOWED = { default = "hidden" }
BOTH = { default = "base" }

[profiles.other.secrets]
BOTH = { default = "fallback" }
"#,
    );
    write(
        "fnox.local.toml",
        r#"import = ["./shared.toml"]

[secrets]
LOCAL = { default = "local" }

[profiles.staging.secrets]
PERSONAL = { default = "personal" }
"#,
    );
    write(
        "fnox.other.toml",
        r#"[secrets]
OWN = { default = "own" }
BOTH = { default = "own file" }
"#,
    );
    write(
        "shared.toml",
        r#"[secrets]
SHADOWED = { default = "imported" }
"#,
    );
    // Loaded only because `child` inherits `base`
    write(
        "fnox.base.toml",
        r#"[profiles.child.secrets]
NESTED = { default = "nested" }
"#,
    );
    std::env::set_current_dir(dir.path()).unwrap();

    let profiles = vec!["staging".to_string()];
    let context = ResolveContext {
        config: "fnox.toml".into(),
        profile: profiles.clone(),
        age_key_file: None,
        if_missing: None,
        no_defaults: false,
        non_interactive: true,
        no_daemon: true,
    };
    let config = Config::load_smart_for_profiles("fnox.toml", &profiles).unwrap();
    let mut app = App::new(config, profiles.clone(), context.clone()).unwrap();
    app.initial_loading = false;
    let (tx, mut rx) = mpsc::unbounded_channel();
    app.set_event_tx(tx.clone());
    let reads = |profile: &str, key: &str| {
        let profiles = vec![profile.to_string()];
        let config = Config::load_smart_for_profiles("fnox.toml", &profiles).unwrap();
        config.get_secrets(&profiles).unwrap().contains_key(key)
    };

    // The staging entry is in the local file, not in the one `fnox remove`
    // picks
    delete(&mut app, &mut rx, "PERSONAL").await;
    assert_eq!(app.error_message, None);
    assert!(!reads("staging", "PERSONAL"));

    // A top-level entry of the local file belongs to the default profile
    press(&mut app, KeyCode::Char('d'));
    let error = app.error_message.clone().unwrap();
    assert!(error.contains("LOCAL is inherited"), "{error}");
    assert!(error.contains("fnox.local.toml"), "{error}");
    press(&mut app, KeyCode::Esc);
    switch_profile(&mut app, "default");
    delete(&mut app, &mut rx, "LOCAL").await;
    assert_eq!(app.error_message, None);
    assert!(!reads("default", "LOCAL"));

    // An import of a higher file hides the entry `fnox remove` would delete
    app.secret_index = app
        .filtered_secrets()
        .iter()
        .position(|name| *name == "SHADOWED")
        .unwrap();
    press(&mut app, KeyCode::Char('d'));
    let error = app.error_message.clone().expect("d should be refused");
    assert!(error.contains("shared.toml"), "{error}");
    press(&mut app, KeyCode::Esc);
    let main = std::fs::read_to_string("fnox.toml").unwrap();
    assert!(main.contains("SHADOWED"));

    // A profile picked while running has its own file
    switch_profile(&mut app, "other");
    delete(&mut app, &mut rx, "OWN").await;
    assert_eq!(app.error_message, None);
    assert!(!app.secrets.contains_key("OWN"));
    assert!(!reads("other", "OWN"));

    // The entry is in a file loaded through inheritance
    switch_profile(&mut app, "child");
    delete(&mut app, &mut rx, "NESTED").await;
    assert_eq!(app.error_message, None);
    assert!(!reads("child", "NESTED"));

    // `--write-profile` outside the viewed profiles deletes the entry in use for
    // it, which its own file holds
    let config = Config::load_smart_for_profiles("fnox.toml", &profiles).unwrap();
    let mut app = App::new(config, profiles.clone(), context)
        .unwrap()
        .with_write_options(Some("other".to_string()), false);
    app.initial_loading = false;
    app.set_event_tx(tx);
    delete(&mut app, &mut rx, "BOTH").await;
    let other = std::fs::read_to_string("fnox.other.toml").unwrap();
    assert!(!other.contains("BOTH"), "{other}");
    let main = std::fs::read_to_string("fnox.toml").unwrap();
    assert!(main.contains("fallback"), "{main}");
}
