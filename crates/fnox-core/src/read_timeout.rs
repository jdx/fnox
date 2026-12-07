//! A deadline for provider reads, set by `--timeout` / `FNOX_TIMEOUT`.
//!
//! The deadline is one point in time for the whole process, not a budget per
//! read: every provider read still running when it passes fails, so a command
//! never waits on providers for longer than the timeout in total.

use crate::error::{FnoxError, Result};
use std::future::Future;
use std::sync::Mutex;
use std::time::Duration;
use tokio::time::Instant;

static DEADLINE: Mutex<Option<(Instant, Duration)>> = Mutex::new(None);

/// Fail provider reads that are still running `timeout` from now.
pub fn start(timeout: Duration) {
    *DEADLINE.lock().unwrap_or_else(|e| e.into_inner()) = Some((Instant::now() + timeout, timeout));
}

fn deadline() -> Option<(Instant, Duration)> {
    *DEADLINE.lock().unwrap_or_else(|e| e.into_inner())
}

/// Run `fut`, failing with [`FnoxError::TimedOut`] if the deadline passes first.
/// `what` names what fnox was waiting on, such as `provider 'op'`.
pub async fn bounded<T>(
    what: impl FnOnce() -> String,
    fut: impl Future<Output = Result<T>>,
) -> Result<T> {
    let Some((deadline, timeout)) = deadline() else {
        return fut.await;
    };
    match tokio::time::timeout_at(deadline, fut).await {
        Ok(result) => result,
        Err(_) => Err(FnoxError::TimedOut {
            what: what(),
            timeout: format_duration(timeout),
        }),
    }
}

fn format_duration(timeout: Duration) -> String {
    let secs = timeout.as_secs();
    if timeout.subsec_nanos() != 0 || secs == 0 {
        format!("{}ms", timeout.as_millis())
    } else {
        format!("{secs}s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_whole_seconds_and_millis() {
        assert_eq!(format_duration(Duration::from_secs(5)), "5s");
        assert_eq!(format_duration(Duration::from_millis(1500)), "1500ms");
    }
}
