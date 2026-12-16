//! Pure lifecycle state machine for `minvmd`. Every transition passes through [`next_state`],
//! which does no I/O.

use std::fmt;

use serde::{Deserialize, Serialize};

/// The lifecycle states of the `minvmd` daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Lifecycle {
    /// No state file exists; daemon has never been provisioned.
    NotProvisioned,
    /// Daemon is stopped and ready to start.
    Stopped,
    /// Daemon is in the process of starting (VM booting).
    Starting,
    /// Daemon is running and the VM is up.
    Running,
    /// Daemon is shutting down.
    Stopping,
}

impl Lifecycle {
    /// Whether this state claims a live daemon process exists.
    #[must_use]
    pub fn is_active(self) -> bool {
        matches!(self, Self::Starting | Self::Running | Self::Stopping)
    }
}

/// An action that drives a lifecycle transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Provision,
    Start,
    MarkRunning,
    Stop,
    MarkStopped,
    Fail,
}

/// Error produced by an illegal (`current`, `action`) combination.
#[derive(Debug)]
pub struct TransitionError {
    pub current: Lifecycle,
    pub action: Action,
}

impl fmt::Display for TransitionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "illegal lifecycle transition: {:?} + {:?}",
            self.current, self.action
        )
    }
}

impl std::error::Error for TransitionError {}

/// Callers persist the new state themselves.
#[must_use = "the resulting state must be persisted"]
pub fn next_state(current: Lifecycle, action: Action) -> Result<Lifecycle, TransitionError> {
    use Action::*;
    use Lifecycle::*;

    match (current, action) {
        (NotProvisioned, Provision) => Ok(Stopped),
        (Stopped, Start) => Ok(Starting),
        (Starting, MarkRunning) => Ok(Running),
        (Starting, Fail) => Ok(Stopped),
        (Running, Stop) => Ok(Stopping),
        (Running, Fail) => Ok(Stopped),
        (Stopping, MarkStopped) => Ok(Stopped),
        (Stopping, Fail) => Ok(Stopped),
        _ => Err(TransitionError { current, action }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Case {
        current: Lifecycle,
        action: Action,
        expected: Result<Lifecycle, ()>,
    }

    fn ok(s: Lifecycle) -> Result<Lifecycle, ()> {
        Ok(s)
    }
    fn err() -> Result<Lifecycle, ()> {
        Err(())
    }

    fn run(cases: &[Case]) {
        for c in cases {
            let got = next_state(c.current, c.action).map_err(|_| ());
            assert_eq!(
                got, c.expected,
                "next_state({:?}, {:?})",
                c.current, c.action
            );
        }
    }

    #[test]
    fn legal_transitions() {
        use Action::*;
        use Lifecycle::*;

        run(&[
            Case {
                current: NotProvisioned,
                action: Provision,
                expected: ok(Stopped),
            },
            Case {
                current: Stopped,
                action: Start,
                expected: ok(Starting),
            },
            Case {
                current: Starting,
                action: MarkRunning,
                expected: ok(Running),
            },
            Case {
                current: Starting,
                action: Fail,
                expected: ok(Stopped),
            },
            Case {
                current: Running,
                action: Stop,
                expected: ok(Stopping),
            },
            Case {
                current: Running,
                action: Fail,
                expected: ok(Stopped),
            },
            Case {
                current: Stopping,
                action: MarkStopped,
                expected: ok(Stopped),
            },
            Case {
                current: Stopping,
                action: Fail,
                expected: ok(Stopped),
            },
        ]);
    }

    #[test]
    fn illegal_transitions() {
        use Action::*;
        use Lifecycle::*;

        run(&[
            Case {
                current: Stopped,
                action: Provision,
                expected: err(),
            },
            Case {
                current: Starting,
                action: Provision,
                expected: err(),
            },
            Case {
                current: Running,
                action: Provision,
                expected: err(),
            },
            Case {
                current: Stopping,
                action: Provision,
                expected: err(),
            },
            Case {
                current: NotProvisioned,
                action: Start,
                expected: err(),
            },
            Case {
                current: Starting,
                action: Start,
                expected: err(),
            },
            Case {
                current: Running,
                action: Start,
                expected: err(),
            },
            Case {
                current: Stopping,
                action: Start,
                expected: err(),
            },
            Case {
                current: NotProvisioned,
                action: MarkRunning,
                expected: err(),
            },
            Case {
                current: Stopped,
                action: MarkRunning,
                expected: err(),
            },
            Case {
                current: Running,
                action: MarkRunning,
                expected: err(),
            },
            Case {
                current: Stopping,
                action: MarkRunning,
                expected: err(),
            },
            Case {
                current: NotProvisioned,
                action: Stop,
                expected: err(),
            },
            Case {
                current: Stopped,
                action: Stop,
                expected: err(),
            },
            Case {
                current: Starting,
                action: Stop,
                expected: err(),
            },
            Case {
                current: Stopping,
                action: Stop,
                expected: err(),
            },
            Case {
                current: NotProvisioned,
                action: MarkStopped,
                expected: err(),
            },
            Case {
                current: Stopped,
                action: MarkStopped,
                expected: err(),
            },
            Case {
                current: Starting,
                action: MarkStopped,
                expected: err(),
            },
            Case {
                current: Running,
                action: MarkStopped,
                expected: err(),
            },
            Case {
                current: NotProvisioned,
                action: Fail,
                expected: err(),
            },
            Case {
                current: Stopped,
                action: Fail,
                expected: err(),
            },
        ]);
    }

    #[test]
    fn transition_error_display() {
        let err = TransitionError {
            current: Lifecycle::Stopped,
            action: Action::MarkRunning,
        };
        let s = format!("{err}");
        assert!(s.contains("illegal"), "display: {s}");
        assert!(s.contains("Stopped"), "display: {s}");
        assert!(s.contains("MarkRunning"), "display: {s}");
    }
}
