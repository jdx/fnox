//! Saving from `fnox tui` across the files config discovery finds. This changes
//! the working directory, so the file holds a single test.

use std::time::Duration;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use fnox::config::Config;
use fnox::daemon::ResolveContext;
use fnox::tui::{App, Event};
use tokio::sync::mpsc;

fn press(app: &mut App, code: KeyCode) {
    app.handle_key(KeyEvent::new(code, KeyModifiers::NONE));
}

fn type_text(app: &mut App, text: &str) {
    text.chars().for_each(|c| press(app, KeyCode::Char(c)));
}

fn set(app: &mut App, key: &str, value: &str) {
    press(app, KeyCode::Char('s'));
    type_text(app, key);
    press(app, KeyCode::Tab);
    type_text(app, value);
    press(app, KeyCode::Enter);
}

async fn finish_save(app: &mut App, rx: &mut mpsc::UnboundedReceiver<Event>) {
    wait_for_save(app, rx).await;
    assert_eq!(app.error_message, None);
}

async fn wait_for_save(app: &mut App, rx: &mut mpsc::UnboundedReceiver<Event>) {
    // Switching profiles also sends resolution results; wait for the save
    while app.pending_write().is_some() {
        let event = tokio::time::timeout(Duration::from_secs(30), rx.recv())
            .await
            .expect("the save should finish")
            .unwrap();
        if let Event::Message(message) = event {
            app.handle_message(message);
        }
    }
}

#[tokio::test]
async fn saves_update_the_entry_the_active_profile_reads() {
    let dir = tempfile::tempdir().unwrap();
    let write = |name: &str, content: &str| std::fs::write(dir.path().join(name), content).unwrap();
    write(
        "fnox.toml",
        r#"root = true

[providers.one]
type = "plain"

[profiles.staging]
[profiles.other]
[profiles.child]
inherits = ["base"]
"#,
    );
    write(
        "fnox.local.toml",
        r#"[secrets]
LOCAL = { default = "local", description = "personal" }
"#,
    );
    write(
        "fnox.other.toml",
        r#"[secrets]
OWN = { provider = "one", value = "before", description = "kept" }
"#,
    );
    // Loaded only because `child` inherits `base`
    let inherited = r#"[profiles.child.secrets]
NESTED = { provider = "one", value = "before" }
"#;
    write("fnox.base.toml", inherited);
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
    let mut app = App::new(config, profiles.clone(), context).unwrap();
    app.initial_loading = false;
    let (tx, mut rx) = mpsc::unbounded_channel();
    app.set_event_tx(tx);
    let read = |profile: &str, key: &str| {
        let profiles = vec![profile.to_string()];
        let config = Config::load_smart_for_profiles("fnox.toml", &profiles).unwrap();
        config
            .get_secrets(&profiles)
            .unwrap()
            .shift_remove(key)
            .unwrap()
    };

    // A top-level entry in the local file overrides what a write to fnox.toml
    // would add, so the value goes into the local file
    set(&mut app, "LOCAL", "changed");
    finish_save(&mut app, &mut rx).await;
    let secret = read("staging", "LOCAL");
    assert_eq!(secret.value(), Some("changed"));
    assert_eq!(secret.description.as_deref(), Some("personal"));
    assert!(secret.source_path.unwrap().ends_with("fnox.local.toml"));

    // Switching profiles loads the new profile's own file, so its entry keeps
    // its settings
    press(&mut app, KeyCode::Char('P'));
    app.profile_picker_index = app
        .available_profiles
        .iter()
        .position(|profile| profile == "other")
        .unwrap();
    press(&mut app, KeyCode::Enter);
    assert!(app.secrets.contains_key("OWN"));
    set(&mut app, "OWN", "after");
    finish_save(&mut app, &mut rx).await;
    let secret = read("other", "OWN");
    assert_eq!(secret.value(), Some("after"));
    assert_eq!(secret.description.as_deref(), Some("kept"));

    // An entry in a table the writer can't update, in a file loaded through
    // inheritance, is refused before anything is written
    let main = std::fs::read_to_string("fnox.toml").unwrap();
    press(&mut app, KeyCode::Char('P'));
    app.profile_picker_index = app
        .available_profiles
        .iter()
        .position(|profile| profile == "child")
        .unwrap();
    press(&mut app, KeyCode::Enter);
    set(&mut app, "NESTED", "after");
    wait_for_save(&mut app, &mut rx).await;
    let error = app.error_message.clone().unwrap();
    assert!(error.contains("fnox.base.toml"), "{error}");
    assert_eq!(std::fs::read_to_string("fnox.toml").unwrap(), main);
    assert_eq!(
        std::fs::read_to_string("fnox.base.toml").unwrap(),
        inherited
    );
}
