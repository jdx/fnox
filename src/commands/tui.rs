//! TUI command - Interactive secrets dashboard

use std::time::Duration;

use crate::commands::Cli;
use crate::config::Config;
use crate::error::Result;
use crate::tui::terminal::install_panic_hook;
use crate::tui::ui;
use crate::tui::{App, Event, EventHandler, enter_terminal, leave_terminal};

/// Guard that ensures terminal is restored when dropped
struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        // Best-effort terminal restoration on drop
        let _ = leave_terminal();
    }
}

fn terminal_error(error: std::io::Error) -> crate::error::FnoxError {
    crate::error::FnoxError::Config(format!("Failed to initialize terminal: {}", error))
}

/// Browse secrets in an interactive terminal dashboard
///
/// Opens a full-screen view of the active profile's secrets and providers, where
/// you can filter, switch profiles, reveal values, copy them, and edit, add or
/// delete secrets. Edits are saved the way `fnox set` saves them, and deletes
/// work like `fnox remove`. Providers that need a touch or PIN are skipped.
#[derive(Debug, usage_rs::Args)]
#[usage(
    example("fnox tui", header = "Open the dashboard"),
    example("fnox -P staging tui", header = "Start in another profile"),
    after_long_help = "See also:\n- Terminal dashboard: https://fnox.jdx.dev/guide/tui"
)]
pub struct TuiCommand;

impl TuiCommand {
    pub async fn run(&self, cli: &Cli, config: Config) -> Result<()> {
        let profile = Config::get_profiles(cli.profile.as_slice());

        // Taken before the TUI marks itself non-interactive, so it keeps what
        // the user asked for: whether to prompt for authentication, and whether
        // the daemon leaves cache misses to this process, which can
        let daemon_context = crate::daemon::ResolveContext::from_cli(cli);

        // Mark as non-interactive so providers that need physical interaction are skipped
        crate::env::set_non_interactive(true);

        // Install panic hook to restore terminal on panic
        install_panic_hook();

        // Initialize terminal
        let mut terminal = enter_terminal().map_err(terminal_error)?;

        // Create guard to ensure terminal cleanup on any exit (error or success)
        let _guard = TerminalGuard;

        // Create app state
        let mut app = App::new(config, profile, daemon_context)?
            .with_write_options(cli.write_profile.clone(), cli.walk_up);

        // Create event handler
        let mut events = EventHandler::new(Duration::from_millis(250));

        // Store event tx for refresh operations
        app.set_event_tx(events.message_tx());

        // Spawn initial secret resolution
        app.spawn_resolve_secrets(events.message_tx());

        // Main event loop
        while app.running {
            // Render
            terminal
                .draw(|frame| ui::render(&mut app, frame))
                .map_err(|e| crate::error::FnoxError::Config(format!("Failed to render: {}", e)))?;

            // Handle events
            if let Some(event) = events.next().await {
                match event {
                    Event::Key(key) => app.handle_key(key),
                    Event::Mouse(mouse) => app.handle_mouse(mouse),
                    Event::Tick => {
                        // Periodic tick - could be used for animations/updates
                    }
                    Event::Message(msg) => app.handle_message(msg),
                }
            }

            if let Some(failures) = app.take_auth_request() {
                // Hand the terminal to the prompt and the auth command
                let outcome = {
                    let _paused = events.pause_input();
                    leave_terminal().map_err(terminal_error)?;
                    let outcome = crate::tui::auth::prompt(failures);
                    terminal = enter_terminal().map_err(terminal_error)?;
                    outcome
                };
                app.finish_auth(outcome);
            }

            // Resolution may have printed over the screen
            if app.take_redraw_request() {
                terminal.clear().map_err(terminal_error)?;
            }
        }

        // Guard will restore terminal when dropped
        Ok(())
    }
}
