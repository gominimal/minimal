//! Test doubles for the process backend and the launcher.

use super::*;

/// The test backend: a plain host [`std::process::Child`].
#[cfg(test)]
pub(crate) struct MockBackend {
    pub(super) child: std::process::Child,
}

#[cfg(test)]
impl MockBackend {
    /// Translates a plain process status into the shape `hakoniwa` reports. A signalled process
    /// has no exit code of its own and carries the container's 125, in both `code` fields.
    fn report(s: std::process::ExitStatus) -> ExitReport {
        use std::os::unix::process::ExitStatusExt;
        let code = s.code().unwrap_or(125);
        let reason = match s.signal() {
            Some(sig) => ExitReason {
                code: 125,
                exit_code: None,
                reason: format!("process(mock) received signal {sig}"),
            },
            None => ExitReason {
                code,
                exit_code: Some(code),
                reason: format!("process(mock) exited with code {code}"),
            },
        };
        ExitReport { code, reason }
    }
}

#[cfg(test)]
impl ProcessBackend for MockBackend {
    fn container_pid(&self) -> u32 {
        self.child.id()
    }

    fn try_wait(&mut self) -> io::Result<Option<ExitReport>> {
        let status = self.child.try_wait()?;
        Ok(status.map(Self::report))
    }

    fn wait(&mut self) -> io::Result<ExitReport> {
        let s = self.child.wait()?;
        Ok(Self::report(s))
    }

    fn kill(&mut self) -> io::Result<()> {
        self.child.kill()
    }
}

#[cfg(test)]
pub(crate) type MockProcess = HostProcess<MockBackend>;

/// The stdin line that makes [`MockLauncher`]'s program exit. Any other line is echoed back.
#[cfg(test)]
pub(crate) const MOCK_EXIT_LINE: &str = "quit";

/// A test [`BoxLauncher`] that wires a plain, un-sandboxed host process to a freshly opened PTY.
///
/// The launched program echoes each line of stdin back prefixed with `got:` and exits only on
/// [`MOCK_EXIT_LINE`].
#[cfg(test)]
#[derive(Default)]
pub(crate) struct MockLauncher {
    /// Attached as `Launched::net_guard` so a test can observe network teardown.
    net_guard: Option<Box<dyn sandbox::NetGuard>>,
    /// The placement outcome this mock launch reports. The mock places nothing.
    host_ip_enforcement: Option<HostIpEnforcement>,
    /// The listen plan carried in the [`Launched`]. `None` starts no watcher.
    listen_plan: Option<crate::net::listeners::ListenPlan>,
    spec: LaunchSpec,
    /// Variables for the argv entrypoint alone ([`super::AttachEnv::entrypoint`]).
    entrypoint_env: Vec<(String, String)>,
}

#[cfg(test)]
impl MockLauncher {
    pub(crate) fn with_net_guard(net_guard: Box<dyn sandbox::NetGuard>) -> Self {
        Self {
            net_guard: Some(net_guard),
            ..Default::default()
        }
    }

    pub(crate) fn with_host_ip_enforcement(host_ip_enforcement: HostIpEnforcement) -> Self {
        Self {
            host_ip_enforcement: Some(host_ip_enforcement),
            ..Default::default()
        }
    }

    pub(crate) fn and_net_guard(self, net_guard: Box<dyn sandbox::NetGuard>) -> Self {
        Self {
            net_guard: Some(net_guard),
            ..self
        }
    }

    /// The mock has no network namespace, so the watcher resolves the box's leader as the sole
    /// child of its shell and reads the daemon's own socket table.
    pub(crate) fn and_listen_plan(
        mut self,
        listen_plan: crate::net::listeners::ListenPlan,
    ) -> Self {
        self.listen_plan = Some(listen_plan);
        self
    }

    pub(crate) fn and_spec(mut self, spec: LaunchSpec) -> Self {
        self.spec = spec;
        self
    }

    /// The start directory is left out because the mock runs host-side.
    pub(crate) fn and_entrypoint_env(mut self, mut vars: Vec<(String, String)>) -> Self {
        vars.retain(|(key, _)| key != super::START_DIR_KEY);
        self.entrypoint_env = vars;
        self
    }
}

#[cfg(test)]
impl BoxLauncher for MockLauncher {
    type Process = MockProcess;
    type Guard = ();

    fn entrypoint(&self) -> io::Result<LaunchEntrypoint> {
        self.spec.entrypoint()
    }

    async fn launch(
        self,
        _guest: bool,
        _box_id: boxes::BoxId,
        _name: String,
        _username: String,
        _paths: BoxPaths,
        sz: WinSize,
    ) -> io::Result<Launched<MockProcess, ()>> {
        let entrypoint = self.entrypoint()?;
        let pty = Pty::open(sz)?;

        // The watcher resolves the box's leader as the sole child of the shell, so the script
        // runs a `sleep` beside its echo loop. The shell is not interactive, so the child
        // takes no tty foreground rights.
        let leader_child = if self.listen_plan.is_some() {
            "sleep 60 & "
        } else {
            ""
        };
        let script = format!(
            r#"{leader_child}while read line; do [ "$line" = {MOCK_EXIT_LINE} ] && exit 0; printf 'got:%s\n' "$line"; done"#
        );
        let mut command = match &entrypoint {
            LaunchEntrypoint::Shell => {
                let mut command = std::process::Command::new("/bin/sh");
                command.arg("-c").arg(&script);
                command
            }
            LaunchEntrypoint::Argv { program, args } => {
                let mut command = std::process::Command::new(program);
                command.args(args);
                command.envs(self.entrypoint_env.iter().cloned());
                command
            }
        };
        let (master, tty_path, pipes) = if self.spec.runs_on_pipes(&entrypoint) {
            let child = ChildPipes::open()?;
            command.stdin(std::process::Stdio::from(child.stdin));
            command.stdout(std::process::Stdio::from(child.stdout));
            command.stderr(std::process::Stdio::from(child.stderr));
            drop(pty);
            (
                child.stdout_reader,
                std::path::PathBuf::from("/dev/null"),
                Some(child.parent),
            )
        } else {
            command.stdin(std::process::Stdio::from(pty.dup_slave_fd()?));
            command.stdout(std::process::Stdio::from(pty.dup_slave_fd()?));
            let tty_path = pty.slave_path().to_path_buf();
            let (master, slave) = pty.into_fds();
            command.stderr(std::process::Stdio::from(slave));
            (master, tty_path, None)
        };

        let process = command.spawn()?;
        // The daemon's copies close here so the child's exit closes its pipes.
        drop(command);

        Ok(Launched {
            master,
            process: MockProcess::new(MockBackend { child: process }),
            guard: (),
            net_guard: self.net_guard,
            tty_path,
            seal_injection: false,
            leaf: None,
            host_ip_enforcement: self.host_ip_enforcement,
            listen_plan: self.listen_plan,
            start_gate: None,
            shell_held: false,
            program_gate: None,
            pipes,
        })
    }
}
