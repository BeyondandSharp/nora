// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! In-process restart: the admin/UI "Restart" action asks the server to drain and
//! replace itself with a fresh process — same executable, arguments, environment and
//! working directory, same PID — so `config.toml` is read again without a service
//! manager. Platforms without `exec` exit normally and leave the restart to theirs.

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::Notify;

use crate::AppState;

/// The process-wide restart control shared through [`AppState`].
///
/// `request` flips the restart flag and wakes whoever waits for shutdown. The
/// serve loop selects on [`ProcessControl::wait_for_shutdown`] alongside
/// SIGTERM/SIGINT, so a restart uses the same graceful drain as a signal.
pub(crate) struct ProcessControl {
    restart: AtomicBool,
    shutdown: Notify,
}

impl ProcessControl {
    pub(crate) fn new() -> Self {
        Self {
            restart: AtomicBool::new(false),
            shutdown: Notify::new(),
        }
    }

    /// Request a restart: `true` for the first request, `false` for a repeat.
    /// Every call wakes the shutdown waiter.
    pub(crate) fn request(&self) -> bool {
        let first = !self.restart.swap(true, Ordering::SeqCst);
        self.shutdown.notify_waiters();
        first
    }

    pub(crate) fn restart_requested(&self) -> bool {
        self.restart.load(Ordering::SeqCst)
    }

    /// Resolves once a restart has been requested — immediately if it already was.
    ///
    /// CANCEL-SAFETY: each call builds a fresh `Notified`, registers it with
    /// `enable()` before checking the flag (so a request cannot slip in between
    /// the check and the await), and awaits it. Dropping the future removes the
    /// waiter without losing a signal that was already recorded in the flag.
    pub(crate) async fn wait_for_shutdown(&self) {
        let notified = self.shutdown.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.restart_requested() {
            return;
        }
        notified.await;
    }
}

impl Default for ProcessControl {
    fn default() -> Self {
        Self::new()
    }
}

/// Ask the running server to shut down and restart. Returns `true` if this was
/// the first request, `false` if a restart was already pending.
pub(crate) fn request_restart(state: &AppState) -> bool {
    let first = state.control.request();
    if first {
        tracing::info!("Restart requested");
    } else {
        tracing::info!("Restart already requested; a restart is pending");
    }
    first
}

/// The executable and arguments the in-process restart runs: this process's own
/// binary (absolute, so `exec` does not depend on `PATH`) and the arguments it
/// was started with, `argv[0]` excluded. `exec` inherits the environment and
/// working directory from the current process.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn self_command() -> std::io::Result<(PathBuf, Vec<OsString>)> {
    let exe = std::env::current_exe()?;
    let args = std::env::args_os().skip(1).collect();
    Ok((exe, args))
}

/// Replace this process with a fresh NORA: same executable, arguments,
/// environment, working directory and PID. On success this never returns.
///
/// `Err` means resolving the command or `exec` failed; the caller logs the error
/// and exits non-zero, so a service manager does not mistake the stop for a
/// clean shutdown.
#[cfg(unix)]
pub(crate) fn restart_self() -> std::io::Result<()> {
    use std::os::unix::process::CommandExt;
    let (exe, args) = self_command()?;
    let mut command = std::process::Command::new(&exe);
    command.args(&args);
    let error = command.exec();
    Err(std::io::Error::new(
        error.kind(),
        format!("exec {}: {error}", exe.display()),
    ))
}

/// Without `exec`, hand the restart to the service manager: log it and return so
/// the process exits normally and is started again.
#[cfg(not(unix))]
pub(crate) fn restart_self() -> std::io::Result<()> {
    tracing::warn!(
        pid = std::process::id(),
        "In-process restart is not supported on this platform; exiting so the service manager can restart Nora"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{self_command, ProcessControl};
    use std::ffi::OsString;
    use std::sync::Arc;
    use std::time::Duration;

    #[test]
    fn request_is_true_only_the_first_time() {
        let control = ProcessControl::new();
        assert!(!control.restart_requested());
        assert!(control.request(), "first request accepted");
        assert!(control.restart_requested());
        assert!(!control.request(), "repeat request reports pending");
    }

    #[tokio::test]
    async fn wait_for_shutdown_wakes_after_request() {
        let control = Arc::new(ProcessControl::new());
        let waiter = {
            let control = Arc::clone(&control);
            tokio::spawn(async move { control.wait_for_shutdown().await })
        };
        tokio::task::yield_now().await;
        assert!(control.request());
        tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("wait_for_shutdown is woken by request")
            .expect("waiter task completes");
    }

    #[tokio::test]
    async fn wait_for_shutdown_does_not_wake_without_request() {
        let control = ProcessControl::new();
        let waited =
            tokio::time::timeout(Duration::from_millis(50), control.wait_for_shutdown()).await;
        assert!(waited.is_err(), "no request, so the waiter stays pending");
    }

    /// A request that landed before the wait began is not lost: the flag is the
    /// record, and `wait_for_shutdown` checks it after registering.
    #[tokio::test]
    async fn request_before_wait_is_not_lost() {
        let control = ProcessControl::new();
        assert!(control.request());
        tokio::time::timeout(Duration::from_secs(1), control.wait_for_shutdown())
            .await
            .expect("a pending request returns at once");
    }

    #[test]
    fn self_command_is_this_executable_with_the_same_arguments() {
        let (exe, args) = self_command().expect("current executable is resolvable");
        assert_eq!(exe, std::env::current_exe().expect("current executable"));
        let expected: Vec<OsString> = std::env::args_os().skip(1).collect();
        assert_eq!(args, expected);
        assert!(exe.is_absolute(), "exec does not search PATH: {exe:?}");
    }
}
