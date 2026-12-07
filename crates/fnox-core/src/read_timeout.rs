//! A deadline for provider reads, set by `--timeout` / `FNOX_TIMEOUT`.
//!
//! The deadline is one point in time, not a budget per read: every provider
//! read still running when it passes fails, so a command never waits on
//! providers for longer than the timeout in total.
//!
//! A CLI command sets one deadline for the whole process with [`start`]. The
//! daemon serves many commands, so it runs each request under its own deadline
//! with [`scope`], which takes precedence over the process-wide one.

use crate::error::{FnoxError, Result};
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::Instant;

struct Deadline {
    at: Instant,
    timeout: Duration,
    /// Whether a read has failed because of this deadline.
    fired: AtomicBool,
}

impl Deadline {
    fn new(timeout: Duration) -> Result<Arc<Self>> {
        let at = Instant::now().checked_add(timeout).ok_or_else(|| {
            FnoxError::Config(format!(
                "timeout is too large: {}",
                format_duration(timeout)
            ))
        })?;
        Ok(Arc::new(Self {
            at,
            timeout,
            fired: AtomicBool::new(false),
        }))
    }
}

static PROCESS: Mutex<Option<Arc<Deadline>>> = Mutex::new(None);

tokio::task_local! {
    static SCOPED: Arc<Deadline>;
}

fn current() -> Option<Arc<Deadline>> {
    SCOPED
        .try_with(Arc::clone)
        .ok()
        .or_else(|| PROCESS.lock().unwrap_or_else(|e| e.into_inner()).clone())
}

/// Fail provider reads in this process that are still running `timeout` from now.
pub fn start(timeout: Duration) -> Result<()> {
    *PROCESS.lock().unwrap_or_else(|e| e.into_inner()) = Some(Deadline::new(timeout)?);
    Ok(())
}

/// Run `fut` with provider reads failing `timeout` from now. With `None`,
/// `fut` gets no deadline of its own and keeps whichever one is already in
/// effect, if any.
pub async fn scope<F: Future<Output = Result<T>>, T>(
    timeout: Option<Duration>,
    fut: F,
) -> Result<T> {
    match timeout {
        Some(timeout) => SCOPED.scope(Deadline::new(timeout)?, fut).await,
        None => fut.await,
    }
}

/// Time left before the deadline, if there is one. Zero once it has passed.
pub fn remaining() -> Option<Duration> {
    current().map(|deadline| deadline.at.saturating_duration_since(Instant::now()))
}

/// Whether a read has timed out under the current deadline. Values resolved
/// then may be fallbacks, such as a `default`, and must not be cached.
pub fn fired() -> bool {
    current().is_some_and(|deadline| deadline.fired.load(Ordering::Acquire))
}

/// Run `fut`, failing with [`FnoxError::TimedOut`] if the deadline passes first.
/// `what` names what fnox was waiting on, such as `provider 'op'`.
pub async fn bounded<T>(
    what: impl FnOnce() -> String,
    fut: impl Future<Output = Result<T>>,
) -> Result<T> {
    bounded_with_grace(Duration::ZERO, what, fut).await
}

/// As [`bounded`], but waits `grace` past the deadline. For waiting on the
/// daemon, which applies the deadline itself and should get to answer first.
pub async fn bounded_with_grace<T>(
    grace: Duration,
    what: impl FnOnce() -> String,
    fut: impl Future<Output = Result<T>>,
) -> Result<T> {
    bounded_at(grace, true, what, fut).await
}

/// As [`bounded_with_grace`], for a wait that is not a read, such as handing
/// resolved values to the daemon to cache. Giving up on it does not count as
/// a timed-out read for [`fired`].
pub async fn waited_with_grace<T>(
    grace: Duration,
    what: impl FnOnce() -> String,
    fut: impl Future<Output = Result<T>>,
) -> Result<T> {
    bounded_at(grace, false, what, fut).await
}

async fn bounded_at<T>(
    grace: Duration,
    is_read: bool,
    what: impl FnOnce() -> String,
    fut: impl Future<Output = Result<T>>,
) -> Result<T> {
    let Some(deadline) = current() else {
        return fut.await;
    };
    let at = deadline.at.checked_add(grace).unwrap_or(deadline.at);
    match tokio::time::timeout_at(at, fut).await {
        Ok(result) => result,
        Err(_) => {
            if is_read {
                deadline.fired.store(true, Ordering::Release);
            }
            Err(FnoxError::TimedOut {
                what: what(),
                timeout: format_duration(deadline.timeout),
            })
        }
    }
}

/// Whole seconds, as `--timeout` takes them. The daemon gets only what was left
/// of the caller's timeout, a little under it, so round to the nearest second.
fn format_duration(timeout: Duration) -> String {
    let millis = timeout.as_millis();
    if millis < 500 {
        format!("{millis}ms")
    } else {
        format!("{}s", (millis + 500) / 1000)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_rounded_seconds() {
        assert_eq!(format_duration(Duration::from_secs(5)), "5s");
        assert_eq!(format_duration(Duration::from_millis(1999)), "2s");
        assert_eq!(format_duration(Duration::from_millis(999)), "1s");
        assert_eq!(format_duration(Duration::from_millis(200)), "200ms");
    }

    #[test]
    fn rejects_a_deadline_past_the_clock_range() {
        assert!(Deadline::new(Duration::MAX).is_err());
    }

    #[tokio::test]
    async fn scoped_deadline_fails_a_slow_read_and_records_it() {
        let result = scope(Some(Duration::from_millis(50)), async {
            assert!(!fired());
            let read = bounded(|| "provider 'slow'".to_string(), async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                Ok(())
            })
            .await;
            assert!(fired());
            read
        })
        .await;
        let error = result.unwrap_err();
        assert!(matches!(error, FnoxError::TimedOut { .. }));
        assert_eq!(
            error.to_string(),
            "provider 'slow' did not answer within 50ms"
        );
        // The scope's deadline does not leak out of it (no test starts a
        // process-wide one).
        assert!(remaining().is_none());
    }

    #[tokio::test]
    async fn giving_up_on_a_wait_that_is_not_a_read_does_not_fire() {
        let result = scope(Some(Duration::from_millis(50)), async {
            let wait = waited_with_grace(Duration::ZERO, || "the fnox daemon".to_string(), async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                Ok(())
            })
            .await;
            assert!(!fired());
            wait
        })
        .await;
        assert!(matches!(result, Err(FnoxError::TimedOut { .. })));
    }

    #[tokio::test]
    async fn scoped_deadline_lets_a_fast_read_finish() {
        let value = scope(Some(Duration::from_secs(5)), async {
            bounded(|| "provider 'fast'".to_string(), async { Ok(7) }).await
        })
        .await
        .unwrap();
        assert_eq!(value, 7);
    }
}
