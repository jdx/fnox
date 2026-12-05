//! Terminal User Interface module for fnox
//!
//! Provides an interactive dashboard for managing secrets.

mod app;
pub mod auth;
mod delete;
mod event;
mod save;
pub mod terminal;
pub mod ui;

pub mod components;

pub use app::App;
pub use event::{Event, EventHandler};
pub use terminal::{enter_terminal, leave_terminal};
