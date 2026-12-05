//! Application state and message handling

use std::collections::HashSet;
use std::io::IsTerminal;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use indexmap::IndexMap;
use ratatui::layout::Rect;
use tokio::sync::mpsc;

use fnox_core::auth_prompt::{AuthFailure, collect_auth_failures};

use crate::config::{Config, SecretConfig};
use crate::daemon::{Purpose, ResolveContext};
use crate::error::{FnoxError, Result};
use crate::tui::auth;
use crate::tui::delete::{DeletePlan, DeleteRequest, Deleted};
use crate::tui::event::Event;
use crate::tui::save::{SaveRequest, Saved, describe};

/// Focus area in the TUI
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Focus {
    Providers,
    Secrets,
}

/// Popup/modal state
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Popup {
    None,
    Help,
    ProfilePicker,
    SecretDetail(String), // Secret key being viewed
    ConfirmDelete(DeletePlan),
    EditSecret(EditState), // Edit secret value
    SetSecret(SetState),   // Set new secret value
}

/// State for editing a secret
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditState {
    pub key: String,
    pub value: String,
    /// Value when the popup opened; saving it unchanged writes nothing
    pub original: String,
    pub cursor: usize,
}

/// State for setting a new secret
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetState {
    pub key: String,
    pub value: String,
    pub field: SetField, // Which field is being edited
    pub cursor: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetField {
    Key,
    Value,
}

/// Messages that can be sent to the app
#[derive(Debug)]
pub enum Message {
    /// Secrets have been resolved (includes resolution_id to handle race conditions)
    SecretsResolved {
        resolution_id: u64,
        resolved: IndexMap<String, Option<String>>,
    },
    /// Error occurred (includes resolution_id to handle race conditions)
    Error { resolution_id: u64, message: String },
    /// Providers failed to authenticate during a resolution
    AuthFailed {
        resolution_id: u64,
        failures: Vec<AuthFailure>,
    },
    /// A save started from the edit or set popup has finished
    SecretSaved(Box<std::result::Result<Saved, String>>),
    /// A confirmed delete has finished
    SecretDeleted(Box<std::result::Result<Deleted, String>>),
}

/// A write to the config, a save or a delete, that is still running
#[derive(Debug)]
struct PendingSave {
    key: String,
    /// "saving" or "deleting"
    action: &'static str,
    /// The popup to reopen if the write fails, so typed values are not lost
    draft: Popup,
    /// Whether quitting was already requested once during this write
    quit_requested: bool,
}

/// Main application state
pub struct App {
    /// Whether the app is running
    pub running: bool,

    /// Current focus area
    pub focus: Focus,

    /// Current popup state
    pub popup: Popup,

    /// Loaded config
    pub config: Config,

    /// Daemon resolution context from the original CLI invocation
    pub daemon_context: ResolveContext,

    /// Current profile name
    pub profile: String,

    /// Active profile overlay stack used for secret resolution.
    pub profile_stack: Vec<String>,

    /// `--write-profile`, which applies while the starting profiles are active
    write_profile: Option<String>,

    /// The profiles the dashboard started with
    initial_profile_stack: Vec<String>,

    /// `--walk-up`
    walk_up: bool,

    /// Keys whose values may be out of date after a write whose config could not
    /// be reloaded, so resolving with the old config must not show them
    stale_keys: HashSet<String>,

    /// Resolve without the daemon, since the last write could not clear it
    bypass_daemon: bool,

    /// The save or delete in progress, if any; only one runs at a time
    pending_save: Option<PendingSave>,

    /// Set by rendering when the delete confirmation does not fit, so `y`
    /// cannot confirm something unseen
    pub confirm_clipped: bool,

    /// Available profiles
    pub available_profiles: Vec<String>,

    /// Selected profile index in picker
    pub profile_picker_index: usize,

    /// Available providers
    pub providers: Vec<String>,

    /// Selected provider index
    pub provider_index: usize,

    /// Secrets from config
    pub secrets: IndexMap<String, SecretConfig>,

    /// Selected secret index
    pub secret_index: usize,

    /// Resolved secret values (key -> value)
    pub resolved_values: IndexMap<String, Option<String>>,

    /// Set of secrets currently being loaded
    pub loading_secrets: HashSet<String>,

    /// Whether initial load is in progress
    pub initial_loading: bool,

    /// Current resolution ID (incremented on each resolution to handle race conditions)
    pub current_resolution_id: u64,

    /// Current error message to display
    pub error_message: Option<String>,

    /// Temporary status message (e.g., "Copied!")
    pub status_message: Option<String>,

    /// Search filter string
    pub search_filter: String,

    /// Whether we're in search mode
    pub searching: bool,

    /// Authentication failures waiting for the terminal to be handed over
    pending_auth: Vec<AuthFailure>,

    /// Auth commands already offered since the user last asked for a refresh,
    /// so declining one, or one that doesn't help, isn't offered again
    offered_auth: HashSet<String>,

    /// Set when something may have printed over the screen
    redraw_requested: bool,

    /// Whether to show secret values in the list (instead of ******)
    pub show_values: bool,

    /// Channel sender for async operations
    pub event_tx: Option<mpsc::UnboundedSender<Event>>,

    /// Layout areas for mouse click detection
    pub providers_area: Rect,
    pub secrets_area: Rect,

    /// Scroll offsets for mouse click handling (updated during render)
    pub providers_scroll_offset: usize,
    pub secrets_scroll_offset: usize,
}

impl App {
    /// Create a new app with the given config and profile
    pub fn new(
        config: Config,
        profile_stack: Vec<String>,
        daemon_context: ResolveContext,
    ) -> Result<Self> {
        let profile = Config::display_profiles(&profile_stack);
        let providers: Vec<String> = config
            .get_providers(&profile_stack)?
            .keys()
            .cloned()
            .collect();
        let secrets = config.get_secrets(&profile_stack)?;

        let available_profiles = Self::profile_choices(&config);

        Ok(Self {
            running: true,
            focus: Focus::Secrets,
            popup: Popup::None,
            config,
            daemon_context,
            profile,
            initial_profile_stack: profile_stack.clone(),
            profile_stack,
            write_profile: None,
            walk_up: false,
            stale_keys: HashSet::new(),
            bypass_daemon: false,
            pending_save: None,
            confirm_clipped: false,
            available_profiles,
            profile_picker_index: 0,
            providers,
            provider_index: 0,
            secrets,
            secret_index: 0,
            resolved_values: IndexMap::new(),
            loading_secrets: HashSet::new(),
            initial_loading: true,
            current_resolution_id: 0,
            error_message: None,
            status_message: None,
            search_filter: String::new(),
            searching: false,
            pending_auth: Vec::new(),
            offered_auth: HashSet::new(),
            redraw_requested: false,
            show_values: false,
            event_tx: None,
            providers_area: Rect::default(),
            secrets_area: Rect::default(),
            providers_scroll_offset: 0,
            secrets_scroll_offset: 0,
        })
    }

    /// Set the flags that decide where a saved value goes, as for `fnox set`
    pub fn with_write_options(mut self, write_profile: Option<String>, walk_up: bool) -> Self {
        self.write_profile = write_profile;
        self.walk_up = walk_up;
        self
    }

    /// What is being done ("saving" or "deleting") to which secret, while a
    /// write is running
    pub fn pending_write(&self) -> Option<(&'static str, &str)> {
        self.pending_save
            .as_ref()
            .map(|save| (save.action, save.key.as_str()))
    }

    fn profile_choices(config: &Config) -> Vec<String> {
        let mut profiles = vec!["default".to_string()];
        profiles.extend(config.profiles.keys().cloned());
        profiles.sort();
        profiles.dedup();
        profiles
    }

    /// Offer the profiles `config` declares, keeping those already listed:
    /// a profile with only its own file is known just while that file is loaded
    fn add_profile_choices(&mut self, config: &Config) {
        self.available_profiles
            .extend(Self::profile_choices(config));
        self.available_profiles.sort();
        self.available_profiles.dedup();
    }

    /// Set the event channel sender
    pub fn set_event_tx(&mut self, tx: mpsc::UnboundedSender<Event>) {
        self.event_tx = Some(tx);
    }

    /// Get byte index from character index (UTF-8 safe)
    fn char_to_byte_index(s: &str, char_idx: usize) -> usize {
        s.char_indices()
            .nth(char_idx)
            .map(|(i, _)| i)
            .unwrap_or(s.len())
    }

    /// Insert a character at a character position (UTF-8 safe)
    fn insert_char_at(s: &mut String, char_idx: usize, c: char) {
        let byte_idx = Self::char_to_byte_index(s, char_idx);
        s.insert(byte_idx, c);
    }

    /// Remove a character at a character position (UTF-8 safe)
    fn remove_char_at(s: &mut String, char_idx: usize) {
        let byte_idx = Self::char_to_byte_index(s, char_idx);
        if byte_idx < s.len() {
            s.remove(byte_idx);
        }
    }

    /// Get list of secret keys, filtered by search
    pub fn filtered_secrets(&self) -> Vec<&String> {
        if self.search_filter.is_empty() {
            self.secrets.keys().collect()
        } else {
            let filter = self.search_filter.to_lowercase();
            self.secrets
                .keys()
                .filter(|k| k.to_lowercase().contains(&filter))
                .collect()
        }
    }

    /// Get the currently selected secret key
    pub fn selected_secret(&self) -> Option<&String> {
        let filtered = self.filtered_secrets();
        filtered.get(self.secret_index).copied()
    }

    /// Spawn async task to resolve all secrets
    pub fn spawn_resolve_secrets(&mut self, tx: mpsc::UnboundedSender<Event>) {
        // Increment resolution ID to invalidate any in-flight resolutions
        self.current_resolution_id = self.current_resolution_id.wrapping_add(1);
        let resolution_id = self.current_resolution_id;

        self.pending_auth.clear();

        // Clear stale resolved values to prevent showing wrong data
        self.resolved_values.clear();
        self.initial_loading = true;
        self.loading_secrets = self.secrets.keys().cloned().collect();

        let config = self.config.clone();
        let daemon_context = self.resolve_context();
        let profile_stack = self.profile_stack.clone();
        let secrets = self.secrets.clone();

        tokio::spawn(async move {
            // The TUI holds the terminal, so failures are prompted for later
            let (result, failures) =
                collect_auth_failures(crate::daemon::resolve_batch_with_context(
                    &daemon_context,
                    &config,
                    &profile_stack,
                    &secrets,
                    Purpose::Tui,
                    true,
                ))
                .await;
            let message = match result {
                Ok(resolved) => Message::SecretsResolved {
                    resolution_id,
                    resolved,
                },
                Err(e) => Message::Error {
                    resolution_id,
                    message: e.to_string(),
                },
            };
            let _ = tx.send(Event::Message(message));
            if !failures.is_empty() {
                let _ = tx.send(Event::Message(Message::AuthFailed {
                    resolution_id,
                    failures,
                }));
            }
        });
    }

    /// Offer to sign in for the failures that have a command not offered yet,
    /// and show the rest
    fn handle_auth_failures(&mut self, mut failures: Vec<AuthFailure>) {
        // One per provider, in a stable order
        failures.sort_by(|a, b| a.provider.cmp(&b.provider));
        failures.dedup_by(|a, b| a.provider == b.provider);
        self.redraw_requested = true;

        let can_prompt = !self.daemon_context.non_interactive
            && self.config.prompt_auth_enabled()
            && std::io::stdin().is_terminal();
        auth::withhold(&mut failures, &self.offered_auth);
        if can_prompt && failures.iter().any(|failure| failure.command.is_some()) {
            self.pending_auth = failures;
        } else {
            if self.only_reports(&failures) {
                self.error_message = None;
            }
            self.show_auth_errors(failures.iter().map(auth::describe).collect());
        }
    }

    /// Whether the error on screen is one of `failures`, so that showing or
    /// prompting for them loses nothing
    fn only_reports(&self, failures: &[AuthFailure]) -> bool {
        self.error_message.as_ref().is_some_and(|message| {
            failures.iter().any(|failure| {
                // A failure of a provider's whole batch comes back wrapped
                *message == failure.error
                    || *message == FnoxError::Provider(failure.error.clone()).to_string()
            })
        })
    }

    /// Add `errors` below any error still waiting to be read
    fn show_auth_errors(&mut self, errors: Vec<String>) {
        if errors.is_empty() {
            return;
        }
        let errors = self.error_message.take().into_iter().chain(errors);
        self.error_message = Some(errors.collect::<Vec<_>>().join("\n\n"));
    }

    /// The failures to prompt for, once no popup, search or write would be
    /// interrupted and any other error, such as a failed save, has been
    /// dismissed
    pub fn take_auth_request(&mut self) -> Option<Vec<AuthFailure>> {
        if self.pending_auth.is_empty()
            || self.popup != Popup::None
            || self.searching
            || self.pending_save.is_some()
            || (self.error_message.is_some() && !self.only_reports(&self.pending_auth))
        {
            return None;
        }
        // The prompt shows this failure itself
        self.error_message = None;
        Some(std::mem::take(&mut self.pending_auth))
    }

    /// Take in what came of prompting, resolving again if a sign-in worked
    pub fn finish_auth(&mut self, outcome: auth::Outcome) {
        self.redraw_requested = true;
        self.offered_auth.extend(outcome.offered);
        self.show_auth_errors(outcome.errors);
        if outcome.signed_in
            && let Some(tx) = self.event_tx.clone()
        {
            self.spawn_resolve_secrets(tx);
        }
    }

    /// Whether the screen has to be drawn again from nothing
    pub fn take_redraw_request(&mut self) -> bool {
        std::mem::take(&mut self.redraw_requested)
    }

    /// How to resolve secrets now
    fn resolve_context(&self) -> ResolveContext {
        let mut context = self.daemon_context.clone();
        context.no_daemon |= self.bypass_daemon;
        context
    }

    /// Handle an incoming message
    pub fn handle_message(&mut self, msg: Message) {
        match msg {
            Message::SecretsResolved {
                resolution_id,
                resolved,
            } => {
                // Ignore results from stale resolution tasks (e.g., after profile switch)
                if resolution_id != self.current_resolution_id {
                    return;
                }
                self.resolved_values = resolved;
                for key in &self.stale_keys {
                    self.resolved_values.insert(key.clone(), None);
                }
                self.loading_secrets.clear();
                self.initial_loading = false;
            }
            Message::Error {
                resolution_id,
                message,
            } => {
                // Ignore errors from stale resolution tasks
                if resolution_id != self.current_resolution_id {
                    return;
                }
                self.error_message = Some(message);
                self.loading_secrets.clear();
                self.initial_loading = false;
            }
            Message::AuthFailed {
                resolution_id,
                failures,
            } => {
                if resolution_id == self.current_resolution_id {
                    self.handle_auth_failures(failures);
                }
            }
            Message::SecretSaved(result) => self.finish_save(*result),
            Message::SecretDeleted(result) => self.finish_delete(*result),
        }
    }

    /// Handle a key event
    pub fn handle_key(&mut self, key: KeyEvent) {
        // Clear status message on any keypress
        self.status_message = None;

        // Clear error on any keypress. A save error sits on top of the reopened
        // popup, so the key must not reach it.
        if self.error_message.is_some() && !self.searching {
            self.error_message = None;
            return;
        }

        // Handle popup modes first
        match &self.popup {
            Popup::Help => {
                // Any key closes help
                self.popup = Popup::None;
                return;
            }
            Popup::ProfilePicker => {
                self.handle_profile_picker_key(key);
                return;
            }
            Popup::SecretDetail(secret_key) => {
                // Handle copy, otherwise close
                match key.code {
                    KeyCode::Char('c') => {
                        // Copy the secret value
                        if let Some(Some(value)) = self.resolved_values.get(secret_key) {
                            match arboard::Clipboard::new() {
                                Ok(mut clipboard) => {
                                    if let Err(e) = clipboard.set_text(value.clone()) {
                                        self.error_message = Some(format!("Failed to copy: {}", e));
                                    } else {
                                        self.status_message = Some("Copied!".to_string());
                                    }
                                }
                                Err(e) => {
                                    self.error_message =
                                        Some(format!("Clipboard not available: {}", e));
                                }
                            }
                        } else {
                            self.error_message = Some("Secret value not available".to_string());
                        }
                        self.popup = Popup::None;
                    }
                    _ => {
                        self.popup = Popup::None;
                    }
                }
                return;
            }
            Popup::ConfirmDelete(_) => {
                self.handle_confirm_delete_key(key);
                return;
            }
            Popup::EditSecret(_) => {
                self.handle_edit_secret_key(key);
                return;
            }
            Popup::SetSecret(_) => {
                self.handle_set_secret_key(key);
                return;
            }
            Popup::None => {}
        }

        // Handle search mode
        if self.searching {
            match key.code {
                KeyCode::Esc => {
                    self.searching = false;
                    self.search_filter.clear();
                    self.secret_index = 0;
                }
                KeyCode::Enter => {
                    self.searching = false;
                }
                KeyCode::Backspace => {
                    self.search_filter.pop();
                    self.secret_index = 0;
                }
                KeyCode::Char(c) => {
                    self.search_filter.push(c);
                    self.secret_index = 0;
                }
                _ => {}
            }
            return;
        }

        // Normal mode
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => {
                self.quit();
            }
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.quit();
            }
            KeyCode::Tab => {
                self.focus = match self.focus {
                    Focus::Providers => Focus::Secrets,
                    Focus::Secrets => Focus::Providers,
                };
            }
            KeyCode::Char('/') => {
                self.searching = true;
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.move_selection(1);
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.move_selection(-1);
            }
            KeyCode::Char('g') => {
                // Go to top
                match self.focus {
                    Focus::Providers => self.provider_index = 0,
                    Focus::Secrets => self.secret_index = 0,
                }
            }
            KeyCode::Char('G') => {
                // Go to bottom
                match self.focus {
                    Focus::Providers => {
                        if !self.providers.is_empty() {
                            self.provider_index = self.providers.len() - 1;
                        }
                    }
                    Focus::Secrets => {
                        let filtered = self.filtered_secrets();
                        if !filtered.is_empty() {
                            self.secret_index = filtered.len() - 1;
                        }
                    }
                }
            }
            KeyCode::Char('?') if !self.reject_while_saving() => {
                self.popup = Popup::Help;
            }
            KeyCode::Char('P') if !self.reject_while_saving() => {
                // Open profile picker
                self.profile_picker_index = self
                    .available_profiles
                    .iter()
                    .position(|p| p == &self.profile)
                    .unwrap_or(0);
                self.popup = Popup::ProfilePicker;
            }
            KeyCode::Char('r') => {
                // Refresh - reload secrets
                self.reload_stale_config_and_refresh();
            }
            KeyCode::Char('c') => {
                // Copy secret value to clipboard
                self.copy_selected_secret();
            }
            KeyCode::Enter if !self.reject_while_saving() => {
                // Show secret detail view
                if self.focus == Focus::Secrets
                    && let Some(key) = self.selected_secret()
                {
                    self.popup = Popup::SecretDetail(key.clone());
                }
            }
            KeyCode::Char('d') if !self.reject_while_saving() => {
                // Delete secret (with confirmation)
                if self.focus == Focus::Secrets {
                    self.open_confirm_delete();
                }
            }
            KeyCode::Char('e')
                // Edit selected secret value
                if self.focus == Focus::Secrets => {
                    self.open_edit_secret();
                }
            KeyCode::Char('s') if !self.reject_while_saving() => {
                // Set/create a new secret
                self.popup = Popup::SetSecret(SetState {
                    key: String::new(),
                    value: String::new(),
                    field: SetField::Key,
                    cursor: 0,
                });
            }
            KeyCode::Char('V') => {
                // Toggle showing secret values
                self.show_values = !self.show_values;
            }
            _ => {}
        }
    }

    /// Handle a mouse event
    pub fn handle_mouse(&mut self, mouse: MouseEvent) {
        // Ignore mouse events when popup is open (except for dismissing)
        if self.popup != Popup::None {
            if let MouseEventKind::Down(MouseButton::Left) = mouse.kind {
                // Click dismisses most popups
                match &self.popup {
                    Popup::Help | Popup::SecretDetail(_) => {
                        self.popup = Popup::None;
                    }
                    _ => {}
                }
            }
            return;
        }

        // Clear status message on mouse activity
        self.status_message = None;

        match mouse.kind {
            MouseEventKind::Down(MouseButton::Left) => {
                let x = mouse.column;
                let y = mouse.row;

                // Check if click is in providers area
                if self.is_in_area(x, y, self.providers_area) {
                    self.focus = Focus::Providers;
                    // Calculate which item was clicked (accounting for border and scroll)
                    let relative_y = y.saturating_sub(self.providers_area.y + 1);
                    let actual_index = self.providers_scroll_offset + relative_y as usize;
                    if actual_index < self.providers.len() {
                        self.provider_index = actual_index;
                    }
                }
                // Check if click is in secrets area
                else if self.is_in_area(x, y, self.secrets_area) {
                    self.focus = Focus::Secrets;
                    // Calculate which item was clicked (accounting for border and scroll)
                    let relative_y = y.saturating_sub(self.secrets_area.y + 1);
                    let actual_index = self.secrets_scroll_offset + relative_y as usize;
                    let filtered = self.filtered_secrets();
                    if actual_index < filtered.len() {
                        self.secret_index = actual_index;
                    }
                }
            }
            MouseEventKind::ScrollDown => {
                self.move_selection(1);
            }
            MouseEventKind::ScrollUp => {
                self.move_selection(-1);
            }
            _ => {}
        }
    }

    /// Check if coordinates are within a given area
    fn is_in_area(&self, x: u16, y: u16, area: Rect) -> bool {
        x >= area.x && x < area.x + area.width && y >= area.y && y < area.y + area.height
    }

    /// Copy selected secret value to clipboard
    fn copy_selected_secret(&mut self) {
        if self.focus != Focus::Secrets {
            return;
        }

        let Some(key) = self.selected_secret().cloned() else {
            return;
        };

        // Check if secret is resolved
        let Some(Some(value)) = self.resolved_values.get(&key) else {
            self.error_message = Some("Secret value not available".to_string());
            return;
        };

        // Copy to clipboard
        match arboard::Clipboard::new() {
            Ok(mut clipboard) => {
                if let Err(e) = clipboard.set_text(value.clone()) {
                    self.error_message = Some(format!("Failed to copy: {}", e));
                } else {
                    self.status_message = Some("Copied!".to_string());
                }
            }
            Err(e) => {
                self.error_message = Some(format!("Clipboard not available: {}", e));
            }
        }
    }

    /// Ask to confirm deleting the selected secret, or say why it can't be
    /// deleted
    fn open_confirm_delete(&mut self) {
        let Some(key) = self.selected_secret().cloned() else {
            return;
        };
        match self.delete_request(key.clone()).plan() {
            Ok(plan) => {
                self.confirm_clipped = false;
                self.popup = Popup::ConfirmDelete(plan);
            }
            Err(e) => {
                self.error_message = Some(format!("Failed to delete {key}: {}", describe(&e)));
            }
        }
    }

    /// Handle keys in confirm delete popup
    fn handle_confirm_delete_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') => {
                self.popup = Popup::None;
            }
            KeyCode::Char('y') | KeyCode::Char('Y') if !self.confirm_clipped => {
                if let Popup::ConfirmDelete(plan) = &self.popup {
                    let plan = plan.clone();
                    self.start_delete(plan);
                }
            }
            _ => {}
        }
    }

    /// Show an error and return true if `key` is read-only
    fn refuse_read_only(&mut self, key: &str) -> bool {
        let read_only = self
            .secrets
            .get(key)
            .is_some_and(SecretConfig::is_read_only);
        if read_only {
            self.error_message = Some(format!("{key} is read-only (managed outside fnox)"));
        }
        read_only
    }

    /// Quit, asking for a second keypress if a save would be cut off
    fn quit(&mut self) {
        match &mut self.pending_save {
            Some(save) if !save.quit_requested => {
                save.quit_requested = true;
                self.status_message = Some(format!(
                    "Still {} {}; press q again to quit anyway",
                    save.action, save.key
                ));
            }
            _ => self.running = false,
        }
    }

    /// Whether a running save or delete blocks starting another one
    fn reject_while_saving(&mut self) -> bool {
        let Some(save) = &self.pending_save else {
            return false;
        };
        self.status_message = Some(format!("Still {} {}", save.action, save.key));
        true
    }

    /// Open edit dialog for selected secret
    fn open_edit_secret(&mut self) {
        if self.reject_while_saving() {
            return;
        }
        let Some(key) = self.selected_secret().cloned() else {
            return;
        };
        if self.refuse_read_only(&key) {
            return;
        }

        // The popup is filled with the resolved value, which for these is only
        // part of what is stored; saving it would drop the rest
        if self
            .secrets
            .get(&key)
            .is_some_and(|secret| secret.json_path.is_some() || secret.line.is_some())
        {
            self.error_message = Some(format!(
                "{key} reads part of its stored value (json_path or line). Press s to enter the whole value, or use fnox set."
            ));
            return;
        }

        if self.initial_loading {
            self.error_message = Some("Secrets are still loading".to_string());
            return;
        }

        // An empty popup for a value that was never read would look like an
        // empty secret, and saving would replace what is stored
        let Some(Some(current_value)) = self.resolved_values.get(&key).cloned() else {
            self.error_message = Some(format!(
                "{key} has no value to edit. Press s to replace what is stored."
            ));
            return;
        };

        let cursor = current_value.chars().count();
        self.popup = Popup::EditSecret(EditState {
            key,
            original: current_value.clone(),
            value: current_value,
            cursor,
        });
    }

    /// Handle keys in edit secret popup
    fn handle_edit_secret_key(&mut self, key: KeyEvent) {
        let Popup::EditSecret(ref mut state) = self.popup else {
            return;
        };

        match key.code {
            KeyCode::Esc => {
                self.popup = Popup::None;
            }
            KeyCode::Enter => {
                // Save the edited value
                if state.value == state.original {
                    self.popup = Popup::None;
                    self.status_message = Some("No changes".to_string());
                    return;
                }
                let key = state.key.clone();
                let value = state.value.clone();
                self.start_save(key, value);
            }
            KeyCode::Backspace if state.cursor > 0 => {
                Self::remove_char_at(&mut state.value, state.cursor - 1);
                state.cursor -= 1;
            }
            KeyCode::Delete if state.cursor < state.value.chars().count() => {
                Self::remove_char_at(&mut state.value, state.cursor);
            }
            KeyCode::Left => {
                state.cursor = state.cursor.saturating_sub(1);
            }
            KeyCode::Right => {
                state.cursor = (state.cursor + 1).min(state.value.chars().count());
            }
            KeyCode::Home => {
                state.cursor = 0;
            }
            KeyCode::End => {
                state.cursor = state.value.chars().count();
            }
            KeyCode::Char(c) => {
                Self::insert_char_at(&mut state.value, state.cursor, c);
                state.cursor += 1;
            }
            _ => {}
        }
    }

    /// Handle keys in set secret popup
    fn handle_set_secret_key(&mut self, key: KeyEvent) {
        let Popup::SetSecret(ref mut state) = self.popup else {
            return;
        };

        match key.code {
            KeyCode::Esc => {
                self.popup = Popup::None;
            }
            KeyCode::Tab => {
                // Switch between key and value fields
                state.field = match state.field {
                    SetField::Key => {
                        state.cursor = state.value.chars().count();
                        SetField::Value
                    }
                    SetField::Value => {
                        state.cursor = state.key.chars().count();
                        SetField::Key
                    }
                };
            }
            KeyCode::Enter => {
                if state.key.is_empty() {
                    self.error_message = Some("Secret key cannot be empty".to_string());
                    return;
                }

                // Save the new secret
                let key = state.key.clone();
                let value = state.value.clone();
                if self.refuse_read_only(&key) {
                    return;
                }
                self.start_save(key, value);
            }
            KeyCode::Backspace if state.cursor > 0 => {
                let field = match state.field {
                    SetField::Key => &mut state.key,
                    SetField::Value => &mut state.value,
                };
                Self::remove_char_at(field, state.cursor - 1);
                state.cursor -= 1;
            }
            KeyCode::Delete => {
                let field = match state.field {
                    SetField::Key => &mut state.key,
                    SetField::Value => &mut state.value,
                };
                if state.cursor < field.chars().count() {
                    Self::remove_char_at(field, state.cursor);
                }
            }
            KeyCode::Left => {
                state.cursor = state.cursor.saturating_sub(1);
            }
            KeyCode::Right => {
                let max = match state.field {
                    SetField::Key => state.key.chars().count(),
                    SetField::Value => state.value.chars().count(),
                };
                state.cursor = (state.cursor + 1).min(max);
            }
            KeyCode::Char(c) => {
                let field = match state.field {
                    SetField::Key => &mut state.key,
                    SetField::Value => &mut state.value,
                };
                Self::insert_char_at(field, state.cursor, c);
                state.cursor += 1;
            }
            _ => {}
        }
    }

    /// `--write-profile`, while the profiles it was given with are active
    fn active_write_profile(&self) -> Option<String> {
        self.write_profile
            .clone()
            .filter(|_| self.profile_stack == self.initial_profile_stack)
    }

    /// Close the popup and store `value` in the background, since a provider
    /// can take a while
    fn start_save(&mut self, key: String, value: String) {
        let request = SaveRequest {
            context: self.daemon_context.clone(),
            profile_stack: self.profile_stack.clone(),
            write_profile: self.active_write_profile(),
            walk_up: self.walk_up,
            key: key.clone(),
            value,
        };
        let draft = self.popup.clone();
        self.start_write("saving", key, draft, request.run(), Message::SecretSaved);
    }

    fn delete_request(&self, key: String) -> DeleteRequest {
        DeleteRequest {
            context: self.daemon_context.clone(),
            profile_stack: self.profile_stack.clone(),
            write_profile: self.active_write_profile(),
            walk_up: self.walk_up,
            key,
        }
    }

    /// Close the popup and delete the secret in the background
    fn start_delete(&mut self, confirmed: DeletePlan) {
        let key = confirmed.key.clone();
        let request = self.delete_request(key.clone());
        self.start_write(
            "deleting",
            key,
            Popup::None,
            request.run(confirmed),
            Message::SecretDeleted,
        );
    }

    /// Close the popup and run `write` in the background, reporting its outcome
    /// as the message `done` makes
    fn start_write<T: Send + 'static>(
        &mut self,
        action: &'static str,
        key: String,
        draft: Popup,
        write: impl Future<Output = Result<T>> + Send + 'static,
        done: fn(Box<std::result::Result<T, String>>) -> Message,
    ) {
        let Some(tx) = self.event_tx.clone() else {
            self.error_message = Some("Cannot write: the event loop is not running".to_string());
            return;
        };
        self.popup = Popup::None;
        self.pending_save = Some(PendingSave {
            key,
            action,
            draft,
            quit_requested: false,
        });
        tokio::spawn(async move {
            // A second task, so a panic is reported instead of leaving the write
            // pending forever
            let result = match tokio::spawn(write).await {
                Ok(result) => result.map_err(|e| describe(&e)),
                Err(e) => Err(e.to_string()),
            };
            let _ = tx.send(Event::Message(done(Box::new(result))));
        });
    }

    /// Show the outcome of a save and pick up the config it wrote
    fn finish_save(&mut self, result: std::result::Result<Saved, String>) {
        let Some(pending) = self.pending_save.take() else {
            return;
        };
        let mut saved = match result {
            Ok(saved) => saved,
            Err(message) => {
                self.error_message = Some(format!("Failed to save {}: {message}", pending.key));
                // Nothing else can open a popup or switch profiles during a save
                self.searching = false;
                self.popup = pending.draft;
                return;
            }
        };

        // A later write that clears every daemon makes them safe to use again
        self.bypass_daemon = saved.daemon_stale;

        let Some(config) = saved.config.take() else {
            self.mark_values_stale(pending.key);
            self.error_message = saved.warning;
            return;
        };

        if let Err(e) = self.adopt_config(config, &pending.key) {
            self.error_message = Some(format!(
                "Saved {}, but failed to reload the config: {e}",
                pending.key
            ));
            return;
        }

        // Other values may be built from the saved one, or have changed on
        // disk, so resolve everything again
        self.refresh();

        match saved.warning {
            Some(warning) => self.error_message = Some(warning),
            None => self.status_message = Some(saved.summary),
        }
    }

    /// Show the outcome of a delete and pick up the config it wrote
    fn finish_delete(&mut self, result: std::result::Result<Deleted, String>) {
        let Some(pending) = self.pending_save.take() else {
            return;
        };
        let mut deleted = match result {
            Ok(deleted) => deleted,
            Err(message) => {
                self.show_delete_error(format!("Failed to delete {}: {message}", pending.key));
                return;
            }
        };

        self.bypass_daemon = deleted.daemon_stale;

        let Some(config) = deleted.config.take() else {
            self.mark_values_stale(pending.key);
            if let Some(warning) = deleted.warning {
                self.show_delete_error(warning);
            }
            return;
        };
        if let Err(e) = self.adopt_config(config, &pending.key) {
            self.show_delete_error(format!(
                "Deleted {}, but failed to reload the config: {e}",
                pending.key
            ));
            return;
        }

        // Other values may be built from the deleted one, and another entry may
        // apply now
        self.refresh();

        match deleted.warning {
            Some(warning) => self.show_delete_error(warning),
            None => self.status_message = Some(deleted.summary),
        }
    }

    /// Show a problem with a finished delete. Leaves search mode, which may
    /// have been entered while it ran and would keep keys from dismissing the
    /// error
    fn show_delete_error(&mut self, message: String) {
        self.searching = false;
        self.error_message = Some(message);
    }

    /// Hide the values after a write of `written` whose config could not be
    /// reloaded: that key's value is out of date, and so may be any built from
    /// it, including what a resolution with the old config still reports
    fn mark_values_stale(&mut self, written: String) {
        self.stale_keys.extend(self.secrets.keys().cloned());
        self.stale_keys.insert(written);
        for key in &self.stale_keys {
            self.resolved_values.insert(key.clone(), None);
        }
    }

    /// Show the config just written, selecting `written` if it is listed and
    /// else keeping the selection
    fn adopt_config(&mut self, config: Config, written: &str) -> Result<()> {
        let secrets = config.get_secrets(&self.profile_stack)?;
        let providers = config.get_providers(&self.profile_stack)?;

        let selected = self.selected_secret().cloned();
        self.stale_keys.clear();
        self.add_profile_choices(&config);
        self.config = config;
        self.secrets = secrets;
        self.providers = providers.keys().cloned().collect();
        self.provider_index = self
            .provider_index
            .min(self.providers.len().saturating_sub(1));

        let filtered = self.filtered_secrets();
        let index = filtered.iter().position(|key| *key == written).or_else(|| {
            filtered
                .iter()
                .position(|key| Some(*key) == selected.as_ref())
        });
        let last = filtered.len().saturating_sub(1);
        self.secret_index = index.unwrap_or_else(|| self.secret_index.min(last));
        Ok(())
    }

    /// Handle keys in profile picker popup
    fn handle_profile_picker_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') => {
                self.popup = Popup::None;
            }
            KeyCode::Enter => {
                // Select the profile
                if let Some(profile) = self.available_profiles.get(self.profile_picker_index) {
                    self.switch_profile(profile.clone());
                }
                self.popup = Popup::None;
            }
            KeyCode::Down | KeyCode::Char('j') if !self.available_profiles.is_empty() => {
                self.profile_picker_index =
                    (self.profile_picker_index + 1) % self.available_profiles.len();
            }
            KeyCode::Up | KeyCode::Char('k') if !self.available_profiles.is_empty() => {
                self.profile_picker_index = self
                    .profile_picker_index
                    .checked_sub(1)
                    .unwrap_or(self.available_profiles.len() - 1);
            }
            _ => {}
        }
    }

    /// Switch to a different profile
    fn switch_profile(&mut self, new_profile: String) {
        if new_profile == self.profile {
            return;
        }

        // Try to load secrets first before committing to the change. Reload
        // from disk, since the new profile may have files of its own.
        let profile_stack = vec![new_profile.clone()];
        let loaded = Config::load_smart_for_profiles(&self.daemon_context.config, &profile_stack)
            .and_then(|config| {
                let secrets = config.get_secrets(&profile_stack)?;
                let providers = config.get_providers(&profile_stack)?;
                Ok((config, secrets, providers))
            });
        match loaded {
            Ok((config, secrets, providers)) => {
                // Success - now update all state
                self.add_profile_choices(&config);
                self.config = config;
                self.stale_keys.clear();
                self.profile = new_profile;
                self.profile_stack = profile_stack.clone();
                self.providers = providers.keys().cloned().collect();
                self.provider_index = 0;
                self.secrets = secrets;
                self.secret_index = 0;
                self.search_filter.clear();
                self.refresh();
            }
            Err(e) => {
                // Failed - don't change anything, just show error
                self.error_message = Some(format!("Failed to load profile: {}", describe(&e)));
            }
        }
    }

    /// Refresh, first loading the config again if that failed after a write.
    /// The values stay hidden while it still fails.
    fn reload_stale_config_and_refresh(&mut self) {
        if !self.stale_keys.is_empty() {
            let reloaded =
                Config::load_smart_for_profiles(&self.daemon_context.config, &self.profile_stack)
                    .and_then(|config| self.adopt_config(config, ""));
            if let Err(e) = reloaded {
                self.error_message = Some(format!("Failed to reload the config: {}", describe(&e)));
                return;
            }
        }
        self.refresh();
    }

    /// Refresh secrets by re-resolving them
    fn refresh(&mut self) {
        self.offered_auth.clear();
        if let Some(tx) = &self.event_tx {
            self.spawn_resolve_secrets(tx.clone());
        }
    }

    fn move_selection(&mut self, delta: i32) {
        match self.focus {
            Focus::Providers => {
                if self.providers.is_empty() {
                    return;
                }
                let new_index = self.provider_index as i32 + delta;
                self.provider_index = new_index.clamp(0, self.providers.len() as i32 - 1) as usize;
            }
            Focus::Secrets => {
                let filtered = self.filtered_secrets();
                if filtered.is_empty() {
                    return;
                }
                let new_index = self.secret_index as i32 + delta;
                self.secret_index = new_index.clamp(0, filtered.len() as i32 - 1) as usize;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use std::time::Duration;

    const AGE_RECIPIENT: &str = "age1cdk0klj88zzhg0ncfhe4ul9ja5k58w2st3fpkhmy0f46vlsuh5wq0s0gr9";

    /// An app over `config`, as `fnox -c <config> tui` would start it
    fn app(config: &Path, profile: &str) -> (App, mpsc::UnboundedReceiver<Event>) {
        let context = ResolveContext {
            config: config.to_path_buf(),
            profile: vec![profile.to_string()],
            age_key_file: None,
            if_missing: None,
            no_defaults: false,
            non_interactive: true,
            no_daemon: true,
        };
        let mut app = App::new(
            Config::load_smart(config).unwrap(),
            vec![profile.to_string()],
            context,
        )
        .unwrap();
        app.initial_loading = false;
        let (tx, rx) = mpsc::unbounded_channel();
        app.set_event_tx(tx);
        (app, rx)
    }

    fn press(app: &mut App, code: KeyCode) {
        app.handle_key(KeyEvent::new(code, KeyModifiers::NONE));
    }

    fn type_text(app: &mut App, text: &str) {
        text.chars().for_each(|c| press(app, KeyCode::Char(c)));
    }

    async fn finish_save(app: &mut App, rx: &mut mpsc::UnboundedReceiver<Event>) {
        let event = tokio::time::timeout(Duration::from_secs(30), rx.recv())
            .await
            .expect("the save should finish")
            .unwrap();
        let Event::Message(message) = event else {
            panic!("unexpected event: {event:?}");
        };
        app.handle_message(message);
    }

    /// Handle the resolution a save starts
    async fn finish_loading(app: &mut App, rx: &mut mpsc::UnboundedReceiver<Event>) {
        while app.initial_loading {
            finish_save(app, rx).await;
        }
    }

    fn expired() -> AuthFailure {
        AuthFailure {
            provider: "ps".to_string(),
            command: Some("login".to_string()),
            error: "expired".to_string(),
        }
    }

    #[test]
    fn auth_prompt_waits_for_another_error_to_be_read() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("fnox.toml");
        std::fs::write(&config, "").unwrap();
        let (mut app, _rx) = app(&config, "default");

        app.pending_auth = vec![expired()];
        app.error_message = Some("Failed to save".to_string());
        assert!(app.take_auth_request().is_none());
        assert_eq!(app.error_message.as_deref(), Some("Failed to save"));
        press(&mut app, KeyCode::Char('x'));
        assert_eq!(app.take_auth_request(), Some(vec![expired()]));

        // The resolution's own error is what the prompt shows, also when it
        // failed a whole batch
        for own in [
            "expired".to_string(),
            FnoxError::Provider("expired".to_string()).to_string(),
        ] {
            app.pending_auth = vec![expired()];
            app.error_message = Some(own);
            assert!(app.take_auth_request().is_some());
            assert_eq!(app.error_message, None);
        }
    }

    #[test]
    fn auth_errors_do_not_replace_another_error() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("fnox.toml");
        std::fs::write(&config, "").unwrap();
        let (mut app, _rx) = app(&config, "default");

        app.error_message = Some("Failed to save".to_string());
        app.handle_auth_failures(vec![expired()]);
        assert_eq!(
            app.error_message.as_deref(),
            Some("Failed to save\n\nProvider 'ps': expired")
        );

        app.error_message = Some("expired".to_string());
        app.handle_auth_failures(vec![expired()]);
        assert_eq!(app.error_message.as_deref(), Some("Provider 'ps': expired"));
    }

    fn set_new(app: &mut App, key: &str, value: &str) {
        press(app, KeyCode::Char('s'));
        type_text(app, key);
        press(app, KeyCode::Tab);
        type_text(app, value);
        press(app, KeyCode::Enter);
    }

    /// Edit the first secret, whose resolved value is `current`
    fn edit_first(app: &mut App, current: &str, appended: &str) {
        let key = app.selected_secret().unwrap().clone();
        app.resolved_values.insert(key, Some(current.to_string()));
        press(app, KeyCode::Char('e'));
        type_text(app, appended);
        press(app, KeyCode::Enter);
    }

    fn write_config(content: &str) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.toml");
        std::fs::write(&path, content).unwrap();
        (dir, path)
    }

    #[tokio::test]
    async fn new_secret_is_encrypted_with_the_default_provider_and_survives_a_restart() {
        let (_dir, path) = write_config(&format!(
            r#"# keep this comment
default_provider = "age"

[providers.age]
type = "age"
recipients = ["{AGE_RECIPIENT}"]
"#
        ));
        let (mut app, mut rx) = app(&path, "default");

        set_new(&mut app, "API_TOKEN", "hunter2");
        assert_eq!(app.pending_write(), Some(("saving", "API_TOKEN")));
        finish_save(&mut app, &mut rx).await;

        assert_eq!(app.error_message, None);
        assert_eq!(app.selected_secret().unwrap(), "API_TOKEN");
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.contains("# keep this comment"));
        assert!(!content.contains("hunter2"));
        let restarted = Config::load_smart(&path).unwrap();
        let secret = &restarted.secrets["API_TOKEN"];
        assert_eq!(secret.provider(), Some("age"));
        assert!(secret.value().is_some());
    }

    #[tokio::test]
    async fn edit_keeps_the_settings_and_remote_key_name_in_the_active_profile() {
        let (dir, path) = write_config(
            r#"[providers.store]
type = "lua"
plugin = "./store.lua"

[profiles.staging.secrets]
DB = { provider = "store", value = "prod/db", description = "database", sensitive = false }
"#,
        );
        let stored = dir.path().join("stored");
        std::fs::write(
            dir.path().join("store.lua"),
            format!(
                r#"return {{
  get = function(ctx, ref)
    local file = io.open([[{0}]])
    if not file then return "old" end
    return (file:read("a"):gsub("^[^=]*=", ""))
  end,
  put = function(ctx, key, value)
    local file = assert(io.open([[{0}]], "w"))
    file:write(key, "=", value)
    file:close()
    return key
  end,
}}"#,
                stored.display()
            ),
        )
        .unwrap();
        let (mut app, mut rx) = app(&path, "staging");

        edit_first(&mut app, "old", "er");
        finish_save(&mut app, &mut rx).await;
        finish_loading(&mut app, &mut rx).await;

        assert_eq!(app.error_message, None);
        assert_eq!(std::fs::read_to_string(&stored).unwrap(), "prod/db=older");
        assert_eq!(app.resolved_values["DB"].as_deref(), Some("older"));
        let restarted = Config::load_smart(&path).unwrap();
        assert!(!restarted.secrets.contains_key("DB"));
        let secret = &restarted.profiles["staging"].secrets["DB"];
        assert_eq!(secret.provider(), Some("store"));
        assert_eq!(secret.value(), Some("prod/db"));
        assert_eq!(secret.description.as_deref(), Some("database"));
        assert_eq!(secret.sensitive, Some(false));
    }

    #[tokio::test]
    async fn a_remote_write_the_config_could_not_record_is_not_offered_again() {
        let (dir, path) = write_config(
            r#"[providers.store]
type = "lua"
plugin = "./store.lua"
"#,
        );
        // The provider takes the value, then the config can no longer be parsed
        std::fs::write(
            dir.path().join("store.lua"),
            format!(
                r#"return {{
  get = function(ctx, ref) return nil end,
  put = function(ctx, key, value)
    local file = assert(io.open([[{}]], "w"))
    file:write("not toml [")
    file:close()
    return key
  end,
}}"#,
                path.display()
            ),
        )
        .unwrap();
        let (mut app, mut rx) = app(&path, "default");

        set_new(&mut app, "TOKEN", "abc");
        finish_save(&mut app, &mut rx).await;

        let message = app.error_message.as_deref().unwrap();
        assert!(
            message.starts_with("Stored TOKEN in provider store, but failed to update the config"),
            "{message}"
        );
        assert!(matches!(app.popup, Popup::None));
    }

    #[tokio::test]
    async fn a_provider_the_active_profiles_redefine_is_warned_about() {
        let (_dir, path) = write_config(
            r#"[providers.store]
type = "plain"

[profiles.prod.secrets]
TOKEN = { provider = "store", value = "old" }

[profiles.staging.providers.store]
type = "plain"
auth_command = "true"
"#,
        );
        let context = ResolveContext {
            config: path.clone(),
            profile: vec!["prod".to_string(), "staging".to_string()],
            age_key_file: None,
            if_missing: None,
            no_defaults: false,
            non_interactive: true,
            no_daemon: true,
        };
        let saved = SaveRequest {
            profile_stack: context.profile.clone(),
            context,
            write_profile: Some("prod".to_string()),
            walk_up: false,
            key: "TOKEN".to_string(),
            value: "new".to_string(),
        }
        .run()
        .await
        .unwrap();

        let warning = saved.warning.unwrap();
        assert!(
            warning.contains("define provider store differently"),
            "{warning}"
        );
    }

    #[tokio::test]
    async fn a_read_only_secret_is_not_saved() {
        let content = "[secrets]\nKEY = { default = \"old\", read_only = true }\n";
        let (_dir, path) = write_config(content);
        let (mut app, _rx) = app(&path, "default");

        set_new(&mut app, "KEY", "new");

        assert_eq!(
            app.error_message.as_deref(),
            Some("KEY is read-only (managed outside fnox)")
        );
        assert!(app.pending_save.is_none());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), content);
    }

    #[tokio::test]
    async fn without_a_default_provider_the_value_is_saved_in_plain_text_and_said_so() {
        // With one provider fnox would pick it; with two and no default, none
        let (_dir, path) = write_config(
            r#"[providers.one]
type = "plain"

[providers.two]
type = "plain"
"#,
        );
        let (mut app, mut rx) = app(&path, "default");

        set_new(&mut app, "LOG_LEVEL", "debug");
        finish_save(&mut app, &mut rx).await;

        assert_eq!(app.error_message, None);
        assert!(
            app.status_message
                .as_deref()
                .unwrap()
                .ends_with("in plain text")
        );
        let restarted = Config::load_smart(&path).unwrap();
        assert_eq!(restarted.secrets["LOG_LEVEL"].value(), Some("debug"));
    }

    #[tokio::test]
    async fn failed_save_shows_the_error_and_keeps_the_typed_value() {
        let original = r#"[secrets]
TOKEN = { provider = "missing", value = "ref" }
"#;
        let (_dir, path) = write_config(original);
        let (mut app, mut rx) = app(&path, "default");

        edit_first(&mut app, "old", "er");
        finish_save(&mut app, &mut rx).await;

        let error = app.error_message.clone().unwrap();
        assert!(error.contains("Failed to save TOKEN"), "{error}");
        assert!(error.contains("missing"), "{error}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
        // The first key dismisses the error without touching the value
        press(&mut app, KeyCode::Char('x'));
        assert_eq!(app.error_message, None);
        let Popup::EditSecret(state) = &app.popup else {
            panic!("the edit popup should reopen");
        };
        assert_eq!(state.value, "older");
    }

    #[tokio::test]
    async fn a_value_that_was_never_read_cannot_be_edited() {
        let (_dir, path) = write_config(
            r#"[secrets]
TOKEN = { provider = "missing", value = "ref" }
"#,
        );
        let (mut app, _rx) = app(&path, "default");
        app.resolved_values.insert("TOKEN".to_string(), None);

        press(&mut app, KeyCode::Char('e'));

        assert_eq!(app.popup, Popup::None);
        assert!(app.error_message.as_deref().unwrap().contains("no value"));
    }

    #[tokio::test]
    async fn a_reload_failure_after_the_write_does_not_invite_saving_again() {
        let (dir, path) = write_config(
            r#"import = ["extra.toml"]

[providers.store]
type = "lua"
plugin = "./store.lua"
"#,
        );
        let extra = dir.path().join("extra.toml");
        std::fs::write(&extra, "").unwrap();
        // Storing the value breaks an imported file, so only the reload fails
        std::fs::write(
            dir.path().join("store.lua"),
            format!(
                r#"return {{
  get = function(ctx, ref) return nil end,
  put = function(ctx, key, value)
    local file = assert(io.open([[{}]], "w"))
    file:write("not toml [")
    file:close()
    return key
  end,
}}"#,
                extra.display()
            ),
        )
        .unwrap();
        let (mut app, mut rx) = app(&path, "default");

        set_new(&mut app, "TOKEN", "value");
        finish_save(&mut app, &mut rx).await;

        let error = app.error_message.clone().unwrap();
        assert!(
            error.starts_with("Saved TOKEN") && error.contains("failed to reload"),
            "{error}"
        );
        assert_eq!(app.popup, Popup::None);
        assert!(std::fs::read_to_string(&path).unwrap().contains("TOKEN"));
        // A resolution started with the old config must not bring a value back
        app.handle_message(Message::SecretsResolved {
            resolution_id: app.current_resolution_id,
            resolved: IndexMap::from([("TOKEN".to_string(), Some("old".to_string()))]),
        });
        assert_eq!(app.resolved_values["TOKEN"], None);
    }

    #[tokio::test]
    async fn secrets_changed_on_disk_are_resolved_again_after_a_save() {
        let (_dir, path) = write_config(
            r#"root = true

[secrets]
OTHER = { default = "before" }
"#,
        );
        let (mut app, mut rx) = app(&path, "default");
        std::fs::write(
            &path,
            "root = true\n\n[secrets]\nOTHER = { default = \"after\" }\n",
        )
        .unwrap();

        set_new(&mut app, "NEW", "value");
        finish_save(&mut app, &mut rx).await;
        finish_loading(&mut app, &mut rx).await;

        assert_eq!(app.resolved_values["OTHER"].as_deref(), Some("after"));
    }

    #[tokio::test]
    async fn secrets_are_resolved_again_when_a_provider_changed_on_disk() {
        let config = |prefix: &str| {
            format!(
                "root = true\n\n[providers.one]\ntype = \"password-store\"\nprefix = \"{prefix}\"\n\n[providers.two]\ntype = \"plain\"\n"
            )
        };
        let (_dir, path) = write_config(&config("before/"));
        let (mut app, mut rx) = app(&path, "default");
        std::fs::write(&path, config("after/")).unwrap();

        set_new(&mut app, "NEW", "value");
        finish_save(&mut app, &mut rx).await;

        assert!(app.initial_loading);
    }

    #[tokio::test]
    async fn secrets_are_resolved_again_when_the_default_provider_changed_on_disk() {
        let config = |default: &str| {
            format!(
                "root = true\ndefault_provider = \"{default}\"\n\n[providers.one]\ntype = \"plain\"\n\n[providers.two]\ntype = \"plain\"\n"
            )
        };
        let (_dir, path) = write_config(&config("one"));
        let (mut app, mut rx) = app(&path, "default");
        std::fs::write(&path, config("two")).unwrap();

        set_new(&mut app, "NEW", "value");
        finish_save(&mut app, &mut rx).await;

        assert!(app.initial_loading);
    }

    #[tokio::test]
    async fn another_profiles_file_is_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fnox.prod.toml");
        let original = "[secrets]\nTOKEN = { default = \"prod\" }\n\n[profiles.staging]\ninherits = [\"prod\"]\n";
        std::fs::write(&path, original).unwrap();
        let (mut app, mut rx) = app(&path, "staging");

        set_new(&mut app, "TOKEN", "staging");
        finish_save(&mut app, &mut rx).await;

        let error = app.error_message.clone().unwrap();
        assert!(error.contains("profile prod"), "{error}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
    }

    #[tokio::test]
    async fn a_daemon_that_could_not_be_cleared_is_not_resolved_through() {
        let (_dir, path) = write_config("[secrets]\nKEY = { default = \"old\" }\n");
        let (mut app, _rx) = app(&path, "default");
        app.daemon_context.no_daemon = false;

        for daemon_stale in [true, false] {
            app.pending_save = Some(PendingSave {
                key: "KEY".to_string(),
                action: "saving",
                draft: Popup::None,
                quit_requested: false,
            });
            app.handle_message(Message::SecretSaved(Box::new(Ok(Saved {
                config: Some(Config::load_smart(&path).unwrap()),
                summary: String::new(),
                warning: None,
                daemon_stale,
            }))));
            assert_eq!(app.resolve_context().no_daemon, daemon_stale);
            // Later saves still try to clear it
            assert!(!app.daemon_context.no_daemon);
        }

        // A delete that could not clear a daemon bypasses it too
        app.pending_save = Some(PendingSave {
            key: "KEY".to_string(),
            action: "deleting",
            draft: Popup::None,
            quit_requested: false,
        });
        app.handle_message(Message::SecretDeleted(Box::new(Ok(Deleted {
            config: Some(Config::load_smart(&path).unwrap()),
            summary: String::new(),
            warning: None,
            daemon_stale: true,
        }))));
        assert!(app.resolve_context().no_daemon);
    }

    #[tokio::test]
    async fn values_built_from_the_saved_one_are_resolved_again() {
        let (_dir, path) = write_config(
            r#"root = true

[providers.one]
type = "plain"

[secrets]
HOST = { provider = "one", value = "old" }
URL = { default = "https://${HOST}" }
"#,
        );
        let (mut app, mut rx) = app(&path, "default");

        edit_first(&mut app, "old", "er");
        finish_save(&mut app, &mut rx).await;
        finish_loading(&mut app, &mut rx).await;

        assert_eq!(app.resolved_values["URL"].as_deref(), Some("https://older"));
    }

    #[tokio::test]
    async fn unchanged_edit_writes_nothing() {
        let original = r#"[secrets]
TOKEN = { default = "fallback" }
"#;
        let (_dir, path) = write_config(original);
        let (mut app, _rx) = app(&path, "default");

        edit_first(&mut app, "fallback", "");

        assert_eq!(app.pending_write(), None);
        assert_eq!(app.popup, Popup::None);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
    }

    #[tokio::test]
    async fn json_path_secret_cannot_be_overwritten_with_its_extracted_part() {
        let original = r#"[secrets]
USER = { default = '{"user":"a","password":"b"}', json_path = "user" }
"#;
        let (_dir, path) = write_config(original);
        let (mut app, mut rx) = app(&path, "default");

        press(&mut app, KeyCode::Char('e'));
        assert_eq!(app.popup, Popup::None);
        assert!(app.error_message.as_deref().unwrap().contains("json_path"));

        press(&mut app, KeyCode::Esc);
        set_new(&mut app, "bad=name", "value");
        finish_save(&mut app, &mut rx).await;
        assert!(app.error_message.as_deref().unwrap().contains("bad=name"));

        press(&mut app, KeyCode::Esc);
        app.popup = Popup::None;
        set_new(&mut app, "USER", "not json");
        finish_save(&mut app, &mut rx).await;

        assert!(app.error_message.is_some());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
    }

    #[tokio::test]
    async fn quitting_during_a_save_takes_a_second_keypress() {
        let (_dir, path) = write_config("");
        let (mut app, mut rx) = app(&path, "default");

        set_new(&mut app, "A", "1");
        for code in [
            KeyCode::Char('s'),
            KeyCode::Char('P'),
            KeyCode::Char('?'),
            KeyCode::Enter,
        ] {
            press(&mut app, code);
            assert_eq!(app.popup, Popup::None);
        }
        press(&mut app, KeyCode::Char('q'));
        assert!(app.running);
        press(&mut app, KeyCode::Char('q'));
        assert!(!app.running);
        finish_save(&mut app, &mut rx).await;
    }

    fn delete_first(app: &mut App) {
        press(app, KeyCode::Char('d'));
        press(app, KeyCode::Char('y'));
    }

    #[tokio::test]
    async fn deleted_secret_stays_gone_after_a_restart() {
        let (_dir, path) = write_config(
            r#"[secrets]
# keep this comment
KEPT = { default = "a" }
GONE = { default = "b" }
"#,
        );
        let (mut app, mut rx) = app(&path, "default");
        app.secret_index = 1;

        press(&mut app, KeyCode::Char('d'));
        let Popup::ConfirmDelete(plan) = &app.popup else {
            panic!("expected a confirmation: {:?}", app.error_message);
        };
        assert_eq!((plan.key.as_str(), plan.target.as_path()), ("GONE", &*path));
        press(&mut app, KeyCode::Char('y'));
        assert_eq!(app.pending_write(), Some(("deleting", "GONE")));
        finish_save(&mut app, &mut rx).await;

        assert_eq!(app.error_message, None);
        assert_eq!(
            app.status_message,
            Some(format!("Deleted GONE from {}", path.display()))
        );
        assert_eq!(app.selected_secret().unwrap(), "KEPT");
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.contains("# keep this comment"));
        let restarted = Config::load_smart(&path).unwrap();
        assert_eq!(restarted.secrets.keys().collect::<Vec<_>>(), ["KEPT"]);
    }

    #[tokio::test]
    async fn cancelling_a_delete_writes_nothing() {
        let original = "[secrets]\nTOKEN = { default = \"a\" }\n";
        let (_dir, path) = write_config(original);
        let (mut app, _rx) = app(&path, "default");

        press(&mut app, KeyCode::Char('d'));
        press(&mut app, KeyCode::Char('n'));

        assert_eq!(app.popup, Popup::None);
        assert_eq!(app.pending_write(), None);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
    }

    #[tokio::test]
    async fn deleting_a_profile_entry_says_that_the_default_one_now_applies() {
        let (_dir, path) = write_config(
            r#"[secrets]
TOKEN = { default = "base" }

[profiles.staging.secrets]
TOKEN = { default = "staging" }
"#,
        );
        let (mut app, mut rx) = app(&path, "staging");

        delete_first(&mut app);
        finish_save(&mut app, &mut rx).await;

        let warning = app.error_message.clone().unwrap();
        assert!(warning.contains("still read it from"), "{warning}");
        assert!(warning.contains("(profile default)"), "{warning}");
        assert_eq!(app.secrets["TOKEN"].default.as_deref(), Some("base"));
        let restarted = Config::load_smart(&path).unwrap();
        assert_eq!(restarted.secrets["TOKEN"].default.as_deref(), Some("base"));
        assert!(
            restarted
                .profiles
                .get("staging")
                .is_none_or(|profile| profile.secrets.is_empty())
        );
    }

    #[tokio::test]
    async fn entry_inherited_from_the_default_profile_is_not_deleted() {
        let original = r#"[secrets]
TOKEN = { default = "base" }

[profiles.staging.secrets]
OTHER = { default = "x" }
"#;
        let (_dir, path) = write_config(original);
        let (mut app, _rx) = app(&path, "staging");

        press(&mut app, KeyCode::Char('d'));

        assert_eq!(app.popup, Popup::None);
        let error = app.error_message.clone().unwrap();
        assert!(error.contains("TOKEN is inherited"), "{error}");
        assert!(error.contains("(profile default)"), "{error}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
    }

    #[tokio::test]
    async fn imported_entry_is_not_deleted() {
        let (dir, path) = write_config("import = [\"./shared.toml\"]\n");
        let shared = dir.path().join("shared.toml");
        let original = "[secrets]\nTOKEN = { default = \"a\" }\n";
        std::fs::write(&shared, original).unwrap();
        let (mut app, _rx) = app(&path, "default");

        press(&mut app, KeyCode::Char('d'));

        assert_eq!(app.popup, Popup::None);
        let error = app.error_message.clone().unwrap();
        assert!(error.contains("shared.toml"), "{error}");
        assert_eq!(std::fs::read_to_string(&shared).unwrap(), original);
    }

    #[tokio::test]
    async fn delete_honors_the_write_profile_until_the_profile_is_switched() {
        let (_dir, path) = write_config(
            r#"[profiles.a.secrets]
TOKEN = { default = "a" }

[profiles.b.secrets]
TOKEN = { default = "b" }
"#,
        );
        let (app, mut rx) = app(&path, "a");
        let mut app = app.with_write_options(Some("b".to_string()), false);

        delete_first(&mut app);
        finish_save(&mut app, &mut rx).await;

        let restarted = Config::load_smart(&path).unwrap();
        assert!(restarted.profiles["a"].secrets.contains_key("TOKEN"));
        assert!(
            restarted
                .profiles
                .get("b")
                .is_none_or(|profile| profile.secrets.is_empty())
        );

        app.profile_stack = vec!["other".to_string()];
        assert_eq!(app.active_write_profile(), None);
    }

    #[tokio::test]
    async fn an_entry_other_than_the_confirmed_one_is_not_deleted() {
        let (_dir, path) = write_config("[secrets]\nTOKEN = { default = \"a\" }\n");
        let (mut app, mut rx) = app(&path, "default");

        press(&mut app, KeyCode::Char('d'));
        let Popup::ConfirmDelete(plan) = &mut app.popup else {
            panic!("expected a confirmation: {:?}", app.error_message);
        };
        // As if the files changed so that another entry is now in use
        plan.target = path.with_file_name("confirmed.toml");
        press(&mut app, KeyCode::Char('y'));
        finish_save(&mut app, &mut rx).await;

        let error = app.error_message.clone().unwrap();
        assert!(error.contains("Nothing was deleted"), "{error}");
        assert!(std::fs::read_to_string(&path).unwrap().contains("TOKEN"));
    }

    #[tokio::test]
    async fn the_nested_entry_is_kept_when_the_confirmed_root_one_disappears() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fnox.prod.toml");
        let nested = "[profiles.prod.secrets]\nTOKEN = { default = \"nested\" }\n";
        std::fs::write(
            &path,
            format!("[secrets]\nTOKEN = {{ default = \"root\" }}\n\n{nested}"),
        )
        .unwrap();
        let (mut app, mut rx) = app(&path, "prod");

        press(&mut app, KeyCode::Char('d'));
        std::fs::write(&path, nested).unwrap();
        press(&mut app, KeyCode::Char('y'));
        finish_save(&mut app, &mut rx).await;

        let error = app.error_message.clone().unwrap();
        assert!(error.contains("Nothing was deleted"), "{error}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), nested);
    }

    #[tokio::test]
    async fn a_confirmation_that_does_not_fit_cannot_be_accepted() {
        let (_dir, path) = write_config("[secrets]\nTOKEN = { default = \"a\" }\n");
        let (mut app, _rx) = app(&path, "default");
        let draw = |app: &mut App, height| {
            let backend = ratatui::backend::TestBackend::new(80, height);
            let mut terminal = ratatui::Terminal::new(backend).unwrap();
            terminal
                .draw(|frame| crate::tui::ui::render(app, frame))
                .unwrap();
        };

        press(&mut app, KeyCode::Char('d'));
        draw(&mut app, 8);
        press(&mut app, KeyCode::Char('y'));
        assert_eq!(app.pending_write(), None);
        assert!(matches!(app.popup, Popup::ConfirmDelete(_)));

        draw(&mut app, 30);
        press(&mut app, KeyCode::Char('y'));
        assert_eq!(app.pending_write(), Some(("deleting", "TOKEN")));
    }

    #[tokio::test]
    async fn refresh_loads_the_config_that_failed_to_load_after_a_write() {
        let (_dir, path) = write_config("[secrets]\nTOKEN = { default = \"a\" }\n");
        let (mut app, _rx) = app(&path, "default");
        app.mark_values_stale("TOKEN".to_string());

        std::fs::write(&path, "not toml [").unwrap();
        press(&mut app, KeyCode::Char('r'));
        assert!(app.error_message.is_some());
        assert_eq!(app.resolved_values["TOKEN"], None);

        std::fs::write(&path, "[secrets]\nOTHER = { default = \"b\" }\n").unwrap();
        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Char('r'));
        assert_eq!(app.error_message, None);
        assert_eq!(app.secrets.keys().collect::<Vec<_>>(), ["OTHER"]);
        assert!(app.stale_keys.is_empty());
    }

    #[tokio::test]
    async fn failed_delete_shows_the_error() {
        let (_dir, path) = write_config("[secrets]\nTOKEN = { default = \"a\" }\n");
        let (mut app, mut rx) = app(&path, "default");

        press(&mut app, KeyCode::Char('d'));
        // Removed elsewhere while the confirmation was open
        std::fs::write(&path, "").unwrap();
        press(&mut app, KeyCode::Char('y'));
        press(&mut app, KeyCode::Char('/'));
        finish_save(&mut app, &mut rx).await;

        let error = app.error_message.clone().unwrap();
        assert!(error.contains("Failed to delete TOKEN"), "{error}");
        // Search started during the delete must not keep the error open
        press(&mut app, KeyCode::Char('x'));
        assert_eq!(app.error_message, None);
        assert_eq!(app.search_filter, "");
    }
}
