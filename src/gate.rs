//! Races immurok touches against the approval panel. Only a touch approves;
//! the panel and the deadline can only end the wait.

use std::future::Future;
use std::time::Duration;

use tokio::time::Instant;
use tracing::{info, warn};

use crate::panel::{self, Outcome, Panel};

// Leaves immurok a moment to reset between a failed touch and the next prompt.
const RETRY_DELAY: Duration = Duration::from_secs(1);
// imk's exit when immurok does not recognise the finger (measured with immurok 1.6.11).
const MISREAD: i32 = 77;

pub enum Gated<T> {
    Approved(T),
    Denied,
    TimedOut,
    /// imk could not be run at all; retrying would not help.
    Failed(std::io::Error),
}

/// Runs touch attempts until one approves, the panel denies, or the deadline
/// passes. A failed touch, such as a misread finger, asks for another. An
/// attempt yields `Err(exit code)` when the touch failed; dropping it kills its imk.
pub async fn gate<T, F, Fut>(
    label: &str,
    mut touch: F,
    mut panel: Option<Panel>,
    deadline: Instant,
) -> Gated<T>
where
    F: FnMut(Duration) -> Fut,
    Fut: Future<Output = std::io::Result<Result<T, Option<i32>>>>,
{
    let mut attempt = Box::pin(touch(Duration::ZERO));
    let gated = loop {
        tokio::select! {
            result = &mut attempt => match result {
                Ok(Ok(approved)) => {
                    info!(label, "approved");
                    break Gated::Approved(approved);
                }
                Ok(Err(code)) => {
                    warn!(label, ?code, "touch not accepted; waiting for another");
                    if code == Some(MISREAD)
                        && let Some(p) = panel.as_mut()
                    {
                        p.misread().await;
                    }
                    attempt = Box::pin(touch(RETRY_DELAY));
                }
                Err(e) => break Gated::Failed(e),
            },
            outcome = panel::outcome(&mut panel) => match outcome {
                Outcome::Denied => {
                    warn!(label, "denied by user");
                    return Gated::Denied;
                }
                Outcome::TimedOut => {
                    warn!(label, "timed out");
                    return Gated::TimedOut;
                }
                Outcome::Failed(code) => {
                    warn!(label, ?code, "approval panel failed; touch gate alone");
                    panel = None;
                }
            },
            _ = tokio::time::sleep_until(deadline) => {
                warn!(label, "timed out");
                break Gated::TimedOut;
            }
        }
    };
    if let Some(p) = panel {
        p.close().await;
    }
    gated
}

#[cfg(test)]
mod tests {
    use super::*;

    fn far() -> Instant {
        Instant::now() + Duration::from_secs(60)
    }

    fn panel_exiting(code: i32) -> Option<Panel> {
        let child = tokio::process::Command::new("/bin/sh")
            .args(["-c", &format!("exit {code}")])
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        Some(Panel::stub(child))
    }

    #[tokio::test]
    async fn failed_touch_waits_for_another() {
        let mut results = vec![Ok(7), Err(Some(MISREAD)), Err(Some(1))].into_iter();
        let mut calls = 0;
        let gated = gate(
            "q",
            |_| {
                calls += 1;
                let result = results.next_back().unwrap();
                async move { Ok(result) }
            },
            None,
            far(),
        )
        .await;
        assert!(matches!(gated, Gated::Approved(7)));
        assert_eq!(calls, 3);
    }

    #[tokio::test]
    async fn failed_touches_end_at_the_deadline() {
        let deadline = Instant::now() + Duration::from_millis(200);
        let gated = gate(
            "q",
            |delay| async move {
                tokio::time::sleep(delay).await;
                Ok(Err::<(), _>(Some(MISREAD)))
            },
            None,
            deadline,
        )
        .await;
        assert!(matches!(gated, Gated::TimedOut));
        assert!(Instant::now() >= deadline);
    }

    #[tokio::test]
    async fn deny_button_ends_the_wait() {
        let gated =
            gate::<(), _, _>("q", |_| std::future::pending(), panel_exiting(1), far()).await;
        assert!(matches!(gated, Gated::Denied));
    }

    #[tokio::test]
    async fn panel_countdown_ends_the_wait() {
        let gated =
            gate::<(), _, _>("q", |_| std::future::pending(), panel_exiting(2), far()).await;
        assert!(matches!(gated, Gated::TimedOut));
    }

    #[tokio::test]
    async fn no_panel_exit_approves() {
        for code in [0, 3] {
            let gated = gate(
                "q",
                |_| async {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    Ok(Ok(()))
                },
                panel_exiting(code),
                far(),
            )
            .await;
            assert!(matches!(gated, Gated::Approved(())), "panel exit {code}");
        }
    }

    #[tokio::test]
    async fn spawn_error_is_not_retried() {
        let mut calls = 0;
        let gated = gate::<(), _, _>(
            "q",
            |_| {
                calls += 1;
                async { Err(std::io::Error::other("no imk")) }
            },
            None,
            far(),
        )
        .await;
        assert!(matches!(gated, Gated::Failed(_)));
        assert_eq!(calls, 1);
    }
}
