//! Event handling for TUI
//!
//! Handles keyboard input, mouse input, and async events using tokio channels.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use crossterm::event::{self, Event as CrosstermEvent, KeyEvent, MouseEvent};
use tokio::sync::mpsc;

use crate::tui::app::Message;

/// Events that can occur in the TUI
#[derive(Debug)]
pub enum Event {
    /// Keyboard input event
    Key(KeyEvent),
    /// Mouse input event
    Mouse(MouseEvent),
    /// Periodic tick for UI updates
    Tick,
    /// Async message from background tasks
    Message(Message),
}

/// Handles event collection from multiple sources
pub struct EventHandler {
    rx: mpsc::UnboundedReceiver<Event>,
    tx: mpsc::UnboundedSender<Event>,
    input: Arc<Input>,
}

/// Who may read the terminal
#[derive(Default)]
struct Input {
    paused: AtomicBool,
    /// Held by the reader while it polls and reads
    reading: Mutex<()>,
}

/// Keeps the event reader off the terminal until dropped
pub struct PausedInput<'a> {
    input: &'a Input,
    _reading: MutexGuard<'a, ()>,
}

impl Drop for PausedInput<'_> {
    fn drop(&mut self) {
        self.input.paused.store(false, Ordering::SeqCst);
    }
}

impl EventHandler {
    /// Create a new event handler with the specified tick rate
    pub fn new(tick_rate: Duration) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();

        // Spawn keyboard event handler
        let tx_clone = tx.clone();
        let input = Arc::new(Input::default());
        let reader = input.clone();
        tokio::spawn(async move {
            loop {
                if reader.paused.load(Ordering::SeqCst) {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    continue;
                }
                let event = {
                    let _reading = reader.reading.lock().unwrap_or_else(|e| e.into_inner());
                    // Poll for events with tick rate as timeout
                    if event::poll(tick_rate).unwrap_or(false) {
                        match event::read() {
                            Ok(CrosstermEvent::Key(key)) => Some(Event::Key(key)),
                            Ok(CrosstermEvent::Mouse(mouse)) => Some(Event::Mouse(mouse)),
                            // Terminal resize - send tick to trigger redraw
                            Ok(CrosstermEvent::Resize(_, _)) => Some(Event::Tick),
                            _ => None,
                        }
                    } else {
                        // Timeout - send tick
                        Some(Event::Tick)
                    }
                };
                if let Some(event) = event
                    && tx_clone.send(event).is_err()
                {
                    break;
                }
            }
        });

        Self { rx, tx, input }
    }

    /// Stop reading the terminal, so a prompt or another program can. Waits
    /// for a read in progress, which takes at most one tick.
    pub fn pause_input(&self) -> PausedInput<'_> {
        self.input.paused.store(true, Ordering::SeqCst);
        PausedInput {
            input: &self.input,
            _reading: self.input.reading.lock().unwrap_or_else(|e| e.into_inner()),
        }
    }

    /// Get a sender for sending messages from async tasks
    pub fn message_tx(&self) -> mpsc::UnboundedSender<Event> {
        self.tx.clone()
    }

    /// Wait for the next event
    pub async fn next(&mut self) -> Option<Event> {
        self.rx.recv().await
    }
}
