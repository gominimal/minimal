//! `minvmd run`: the foreground supervisor, and `--detach`, which re-execs it in a new session and
//! returns once the VM is serving or the timeout expires.
//!
//! Without libkrun the subcommand bails immediately.

#[cfg(minvmd_libkrun)]
use std::time::Duration;

use anyhow::{Result, bail};
// `.context()` is only called from the libkrun-gated supervisor functions; on
// the stub build the trait is unused, so scope the import to match.
#[cfg(minvmd_libkrun)]
use anyhow::Context as _;

/// Default `run --detach` timeout in seconds. It covers the alive-lock wait of the first phase
/// ([`ALIVE_LOCK_RELEASE_WAIT_SECS`]) and the boot.
pub const DEFAULT_DETACH_TIMEOUT_SECS: u64 =
    ALIVE_LOCK_RELEASE_WAIT_SECS + DETACH_BOOT_READINESS_SECS;

/// The boot-readiness share of [`DEFAULT_DETACH_TIMEOUT_SECS`].
const DETACH_BOOT_READINESS_SECS: u64 = 8;

/// How long the first phase of `minvmd run` waits, in seconds, for a just-stopped supervisor to
/// release the alive lock. The old supervisor writes `Stopped` before `min stop` returns but
/// releases the lock only at process exit. This count is not libkrun-gated, so it can feed
/// [`DEFAULT_DETACH_TIMEOUT_SECS`].
const ALIVE_LOCK_RELEASE_WAIT_SECS: u64 = 10;

/// Runs the `run` subcommand. `root` is this process's root span: a `--detach` caller holds it
/// until it returns, and the supervisor ends it once the VM is ready.
pub fn run(
    detach: bool,
    timeout_secs: Option<u64>,
    root: tracing::span::EnteredSpan,
) -> Result<()> {
    // `--timeout` only bounds the detach poll, so reject it in foreground mode instead of
    // ignoring it.
    if !detach && timeout_secs.is_some() {
        bail!("`--timeout` only applies with `--detach`");
    }
    let timeout_secs = timeout_secs.unwrap_or(DEFAULT_DETACH_TIMEOUT_SECS);

    // Only the process that supervises the VM logs the start: a `--detach` caller re-execs
    // `minvmd run` for the real start. When resolution fails the supervisor fails too, so log a
    // WARN with the reason instead of a resolved-images line with empty paths.
    if !detach {
        let switch = crate::image::resolve_gvproxy_path();
        let switch_str = if switch.exists() {
            switch.display().to_string()
        } else {
            "not found".to_string()
        };
        match crate::image::resolve_boot_images() {
            Ok((kernel, rootfs, initramfs)) => tracing::info!(
                vm = %crate::state::vm_name(),
                state_dir = %crate::state::host_dir().display(),
                kernel = %kernel.display(),
                rootfs = %rootfs.display(),
                initramfs = %initramfs.display(),
                switch = %switch_str,
                "starting VM"
            ),
            Err(e) => tracing::warn!(
                vm = %crate::state::vm_name(),
                state_dir = %crate::state::host_dir().display(),
                switch = %switch_str,
                error = %e,
                "starting VM with unresolved boot images"
            ),
        }
    }

    #[cfg(minvmd_libkrun)]
    return run_supervisor(detach, timeout_secs, root);

    #[cfg(not(minvmd_libkrun))]
    {
        let _ = (detach, timeout_secs);
        drop(root);
        bail!("`minvmd run` requires libkrun (macOS, or Linux with libkrun installed)");
    }
}

/// Reaps a stale gvproxy left by a killed supervisor before the node proxy port is drawn, and
/// returns the resolved gvproxy binary and switch socket.
///
/// The leftover gvproxy keeps the hostname proxy's default port bound, so reaping after the draw
/// would hand the proxy an ephemeral port. Runs only when a gvproxy binary is installed. The
/// alive lock, held by now, rules out a live supervisor of this VM, so a match owned by a live
/// minvmd fails the start instead of spawning a duplicate switch. The caller is the synchronous
/// supervisor thread, so the reap's bounded wait may block it.
#[cfg(minvmd_libkrun)]
fn reap_stale_gvproxy_before_port_draw() -> Result<(std::path::PathBuf, Option<std::path::PathBuf>)>
{
    let binary = crate::image::resolve_gvproxy_path();
    if !binary.exists() {
        return Ok((binary, None));
    }
    let switch_sock = crate::net::resolve_switch_sock().context("resolving switch socket")?;
    crate::net::reap_stale_gvproxy(&binary, &switch_sock).context("reaping a stale gvproxy")?;
    Ok((binary, Some(switch_sock)))
}

#[cfg(minvmd_libkrun)]
fn run_supervisor(detach: bool, timeout_secs: u64, root: tracing::span::EnteredSpan) -> Result<()> {
    // Rename a `providers/local-<N>` dir to the kind-tagged name before `local-minvmd0` is
    // resolved, so its VM state is reused.
    paths::migrate_legacy_host_dirs(&crate::state::state_base_dir());

    // Fail fast when the hypervisor backend is unavailable (Linux: /dev/kvm; macOS:
    // kern.hv_support). It runs in the foreground caller so the user sees the error under --detach.
    crate::cmd::ensure_hypervisor_accessible()?;
    // libkrun aborts on an over-long UDS path deep in the VMM child. The egress gate's socket is
    // bridged like the switch socket, so it has the same limit.
    crate::sock::check_uds_path_len(&crate::sock::resolve_uds_path()?)?;
    crate::sock::check_uds_path_len(&crate::net::resolve_switch_sock()?)?;
    crate::sock::check_uds_path_len(&crate::net::resolve_gate_sock()?)?;

    if detach {
        let result = run_detach(timeout_secs);
        drop(root);
        return result;
    }
    // A supervisor stopped by SIGTERM/SIGINT returns here after its teardown. `main` then ends the
    // process by that signal ([`crate::control::die_by_received_stop_signal`]), so the exit
    // status says what stopped it.
    run_foreground(root)
}

/// Outcome of one poll of the `--detach` readiness loop. It is separate from the loop so it can be
/// unit-tested without libkrun.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
enum DetachPoll {
    Ready,
    Keep,
    Failed(std::process::ExitStatus),
    /// The supervisor child exited but a leaked `__krun-vmm` with this pid still holds the alive
    /// lock.
    LeakedVmm(u32),
}

/// Classifies one readiness poll. A child that exits while a daemon holds the alive lock lost the
/// autospawn race to a peer that is still coming up, so the poll keeps waiting. A child exit with
/// no live daemon is a failure. If the holder is the recorded VMM pid, alive and not owned by a
/// live supervisor, it is a leaked orphan and the poll fails fast.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn classify_detach_poll(
    ready: bool,
    child_status: Option<std::process::ExitStatus>,
    daemon_alive: bool,
    vmm_pid: Option<u32>,
    vmm_owned_by_live_supervisor: bool,
) -> DetachPoll {
    if ready {
        return DetachPoll::Ready;
    }
    match child_status {
        Some(status) if !daemon_alive => DetachPoll::Failed(status),
        Some(_status) if daemon_alive => {
            if let Some(pid) = vmm_pid {
                // SAFETY: kill(pid, 0) probes for process existence without
                // delivering a signal.
                if unsafe { libc::kill(pid as libc::pid_t, 0) } == 0
                    && !vmm_owned_by_live_supervisor
                {
                    return DetachPoll::LeakedVmm(pid);
                }
            }
            DetachPoll::Keep
        }
        _ => DetachPoll::Keep,
    }
}

/// Whether `pid`'s parent is a live process other than init (pid 1). A `__krun-vmm` is reparented
/// to init when its supervisor dies. When the parent cannot be determined this returns `true`, so
/// the poll keeps waiting instead of calling a booting VMM leaked.
#[cfg(minvmd_libkrun)]
fn vmm_owned_by_live_supervisor(pid: u32) -> bool {
    let ppid = parent_pid(pid);
    let Some(ppid) = ppid else {
        return true;
    };
    // SAFETY: kill(pid, 0) probes for process existence without delivering a
    // signal.
    ppid != 1 && unsafe { libc::kill(ppid as libc::pid_t, 0) } == 0
}

/// Reads the parent pid with `proc_pidinfo`, because macOS has no `/proc`.
#[cfg(all(minvmd_libkrun, target_os = "macos"))]
fn parent_pid(pid: u32) -> Option<u32> {
    // SAFETY: the proc_bsdinfo buffer is stack-allocated and correctly sized;
    // proc_pidinfo reads process info for the given pid into it.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let ret = unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            libc::PROC_PIDTBSDINFO,
            0,
            &mut info as *mut _ as *mut libc::c_void,
            std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int,
        )
    };
    if ret <= 0 {
        return None;
    }
    Some(info.pbi_ppid)
}

#[cfg(all(minvmd_libkrun, not(target_os = "macos")))]
fn parent_pid(pid: u32) -> Option<u32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // `comm` is the parenthesised process name and can itself contain spaces
    // and ')' — split on the last ')' so the fields after it are stable. The
    // first field after comm is `state`; the second is `ppid`.
    let after_comm = stat.rsplit_once(')').map(|(_, rest)| rest).unwrap_or("");
    let mut fields = after_comm.split_whitespace();
    let _state = fields.next();
    fields.next().and_then(|s| s.parse::<u32>().ok())
}

/// Moves the supervisor log of the previous start to `run.log.old`. A missing log is not an
/// error.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn keep_previous_run_log(log: &std::path::Path) -> std::io::Result<()> {
    let mut old = log.as_os_str().to_owned();
    old.push(".old");
    match std::fs::rename(log, old) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

/// The text of `log` from byte `start` on, lossily decoded. A log shorter
/// than `start` moved aside since then ([`cap_bep_log`]), so all of it is
/// this start's. A log that cannot be read reads as empty.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn read_log_from(log: &std::path::Path, start: u64) -> String {
    let Ok(bytes) = std::fs::read(log) else {
        return String::new();
    };
    let start = usize::try_from(start)
        .ok()
        .filter(|&start| start <= bytes.len())
        .unwrap_or(0);
    String::from_utf8_lossy(&bytes[start..]).into_owned()
}

/// The most lines of the proxy's refusal that a failed start repeats.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
const BEP_REFUSAL_MAX_LINES: usize = 40;

/// The refusal `bep serve` printed over an unreadable audit log, from its
/// first line ([`bep::UNREADABLE_AUDIT_LOG_REFUSAL`]) on, when `text` holds
/// one.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn unreadable_audit_refusal(text: &str) -> Option<String> {
    let at = text.find(bep::UNREADABLE_AUDIT_LOG_REFUSAL)?;
    let refusal: Vec<&str> = text[at..].lines().take(BEP_REFUSAL_MAX_LINES).collect();
    Some(refusal.join("\n").trim_end().to_owned())
}

/// The guest's refusal of a newer box state, from the line of `text` that
/// carries it, starting at the refusal's own first word.
fn state_refusal(text: &str) -> Option<String> {
    let at = text.rfind(boxes::store::NEWER_STATE_FORMAT_LEAD)?;
    let line = text[at..].lines().next()?;
    Some(line.trim_end().to_owned())
}

/// The error of a detached start whose supervisor exited before the VM was
/// ready. When this start's proxy log or `run.log` holds the proxy's refusal
/// over an unreadable audit log, the error repeats that refusal, which names
/// `bep serve --quarantine-unreadable`.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn detach_failure_message(
    status: std::process::ExitStatus,
    run_log_path: &std::path::Path,
    run_log: &str,
    bep_log_path: Option<&std::path::Path>,
    bep_log: &str,
) -> String {
    if let Some(refusal) = state_refusal(run_log) {
        return refusal;
    }
    let head = format!(
        "the detached supervisor exited during startup ({status}). \
         Its error output is in {}.",
        run_log_path.display()
    );
    let (refusal, source) = match unreadable_audit_refusal(bep_log) {
        Some(refusal) => (refusal, bep_log_path.unwrap_or(run_log_path)),
        None => match unreadable_audit_refusal(run_log) {
            Some(refusal) => (refusal, run_log_path),
            None => return head,
        },
    };
    format!(
        "{head}\nThe Box Egress Proxy (bep) refused to start in this start. \
         It wrote this to {}:\n{refusal}",
        source.display()
    )
}

#[cfg(minvmd_libkrun)]
fn run_detach(timeout_secs: u64) -> Result<()> {
    use std::os::unix::process::CommandExt as _;

    let exe = std::env::current_exe().context("resolving current executable path")?;
    let mut cmd = std::process::Command::new(&exe);
    cmd.arg("run");
    crate::state::forward_identity(&mut cmd);
    crate::telemetry::forward_trace(&mut cmd);
    // A detached child routes tracing to the log file (`<state>/logs/minvmd.log`), not stdout.
    cmd.env(crate::DETACHED_ENV, "1");
    // The supervisor's stderr goes to a log file, not /dev/null: it carries the boot-failure
    // diagnosis that the failure messages below point at. It is truncated per attempt.
    let state_dir = crate::state::StateDir::new(crate::state::StateDir::default_path())
        .context("opening state dir")?;
    let log_path = state_dir.dir().join("run.log");
    if let Err(error) = keep_previous_run_log(&log_path) {
        tracing::warn!(log = %log_path.display(), %error, "could not keep the previous supervisor log");
    }
    // The proxy's log is appended across boots, so note where this start's bytes begin.
    let bep_log_path = crate::net::resolve_switch_sock()
        .ok()
        .map(|sock| sock.with_file_name(BEP_LOG_FILE));
    let bep_log_start = bep_log_path
        .as_deref()
        .and_then(|path| std::fs::metadata(path).ok())
        .map_or(0, |meta| meta.len());
    let log = std::fs::File::create(&log_path)
        .with_context(|| format!("creating supervisor log at {}", log_path.display()))?;
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::from(log));

    // SAFETY: setsid() is async-signal-safe. In the child, it creates a new
    // session so the supervisor is detached from the caller's controlling
    // terminal and not affected by SIGHUP when the shell exits.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = cmd
        .spawn()
        .with_context(|| format!("spawning background run supervisor: {}", exe.display()))?;

    // Ready needs the UDS connectable, a minvmd holding the alive lock and lifecycle Running. The
    // socket alone is not proof: ssh.sock is shared with native minimald, and libkrun binds it at
    // VMM start, long before the guest serves, so an early connect succeeds and then drops at ssh
    // time. Running is written only after the guest's READY marker. A child that lost the
    // autospawn race keeps waiting for the live peer.
    let uds_path = crate::sock::resolve_uds_path().context("resolving host UDS path")?;
    let deadline = std::time::Instant::now() + Duration::from_secs(timeout_secs);
    loop {
        let child_status = child.try_wait().context("polling supervisor child")?;
        let daemon_alive = state_dir.daemon_alive().context("probing alive lock")?;
        let state = state_dir.read_state().context("reading state")?;
        let ready = daemon_alive
            && std::os::unix::net::UnixStream::connect(&uds_path).is_ok()
            && state.lifecycle == crate::lifecycle::Lifecycle::Running;
        let vmm_owned = state.vmm_pid.is_some_and(vmm_owned_by_live_supervisor);
        match classify_detach_poll(ready, child_status, daemon_alive, state.vmm_pid, vmm_owned) {
            DetachPoll::Ready => return Ok(()),
            DetachPoll::Failed(status) => {
                let run_log = read_log_from(&log_path, 0);
                let bep_log = bep_log_path
                    .as_deref()
                    .map(|path| read_log_from(path, bep_log_start))
                    .unwrap_or_default();
                bail!(
                    "{}",
                    detach_failure_message(
                        status,
                        &log_path,
                        &run_log,
                        bep_log_path.as_deref(),
                        &bep_log
                    )
                )
            }
            DetachPoll::LeakedVmm(pid) => bail!(
                "the supervisor exited but a leaked __krun-vmm (pid {pid}) still holds the \
                 alive lock; run `min host stop <host>` (or `kill -9 {pid}`), then retry"
            ),
            DetachPoll::Keep => {}
        }
        if std::time::Instant::now() >= deadline {
            bail!(
                "timed out after {timeout_secs}s waiting for minvmd to become ready on {} \
                 (supervisor log: {})",
                uds_path.display(),
                log_path.display()
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The supervisor's box registry. Only this start path sets the Box Egress Proxy control socket
/// under the home directory, which receives a live box's revocation.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn supervisor_registry(
    proxy_attachments: crate::bep_attach::Attachments,
    egress_deny_all_opt_out: bool,
    registry_file: std::path::PathBuf,
) -> crate::box_registry::BoxRegistry {
    crate::box_registry::BoxRegistry::new(switch::DEFAULT_SUBNET)
        .feeding_proxy_attachments(proxy_attachments)
        .with_egress_deny_all_opt_out(egress_deny_all_opt_out)
        .with_proxy_control(crate::box_registry::home_proxy_control())
        .persisting_to(registry_file)
}

/// The bound on one forwarder exchange the node mirror's binder makes with
/// the switch: the connect, the request and the answer. A switch that
/// stalls past it fails the bind, and the guest sends the notice again.
const MIRROR_SWITCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// The largest switch answer the node mirror's binder reads. gvproxy's
/// forwarder answers are one status line and a short body.
const MIRROR_SWITCH_MAX_ANSWER: usize = 16 * 1024;

/// The body gvproxy's forwarder answers an expose with when it already
/// holds a forward at the listener: the goal state holds.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
const SWITCH_ALREADY_BOUND: &str = "proxy already running";

/// The body gvproxy's forwarder answers an unexpose with when it holds no
/// forward at the listener: the goal state holds.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
const SWITCH_NOT_BOUND: &str = "proxy not found";

/// The production binder of the node's mirrored binds: it asks gvproxy's forwarder on the switch
/// socket to listen at the node's reserved-range address and forward to the same port at the
/// guest node, and to undo it.
///
/// Each bind is noted in the egress gate's publish ledger
/// ([`crate::net::egress_gate::MirrorLedger`]) before the expose, so the gate admits the node's
/// replies. An unbind closes the listener first, then drops the note and resets the tracked
/// connections at that port only.
#[derive(Debug)]
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
struct SwitchMirrorBinder {
    /// gvproxy's `-listen` socket, which serves the forwarder verbs.
    switch_sock: std::path::PathBuf,
    /// The guest node's own switch address: where each forward dials.
    node: std::net::Ipv4Addr,
    /// The table the running egress gate leaves its ledger on.
    table: crate::box_registry::BoxTable,
}

impl crate::box_registry::MirrorBinder for SwitchMirrorBinder {
    fn bind(
        &self,
        address: std::net::Ipv4Addr,
        port: u16,
    ) -> Result<(), crate::box_registry::MirrorBindError> {
        use crate::box_registry::MirrorBindError;
        let ledger = self
            .table
            .mirror_ledger()
            .ok_or_else(|| MirrorBindError::Failed("the egress gate is not running".to_string()))?;
        let noted = ledger
            .note_bind(address, port, self.node)
            .map_err(|refused| MirrorBindError::Failed(refused.to_string()))?;
        let body = format!(
            r#"{{"local":"{address}:{port}","remote":"{}:{port}","protocol":"tcp"}}"#,
            self.node
        );
        let result = match post_switch_forwarder(&self.switch_sock, "expose", &body) {
            Ok((status, _)) if (200..300).contains(&status) => Ok(()),
            Ok((500, answer)) if answer.trim() == SWITCH_ALREADY_BOUND => Ok(()),
            Ok((_, answer)) if answer.contains("address already in use") => {
                Err(MirrorBindError::Occupied)
            }
            Ok((status, answer)) => Err(MirrorBindError::Failed(format!(
                "the switch answered the expose with HTTP {status}: {:?}",
                answer.trim()
            ))),
            Err(error) => Err(MirrorBindError::Unanswered(format!(
                "the expose went unanswered: {error}"
            ))),
        };
        // A note this bind made goes when the switch bound nothing. An
        // unanswered expose may have bound, so its note stays for the
        // mirror's retry or undo.
        if noted
            && matches!(
                result,
                Err(MirrorBindError::Occupied | MirrorBindError::Failed(_))
            )
        {
            ledger.forget_bind(address, port, self.node);
        }
        result
    }

    fn unbind(&self, address: std::net::Ipv4Addr, port: u16) -> crate::box_registry::MirrorUnbind {
        use crate::box_registry::MirrorUnbind;
        let body = format!(r#"{{"local":"{address}:{port}","protocol":"tcp"}}"#);
        match post_switch_forwarder(&self.switch_sock, "unexpose", &body) {
            Ok((status, _)) if (200..300).contains(&status) => {}
            Ok((500, answer)) if answer.trim() == SWITCH_NOT_BOUND => {}
            Ok((status, answer)) => {
                return MirrorUnbind::Refused(format!(
                    "the switch answered the unexpose with HTTP {status}: {:?}",
                    answer.trim()
                ));
            }
            Err(error) => {
                return MirrorUnbind::Unanswered(format!("the unexpose went unanswered: {error}"));
            }
        }
        // The listener is closed, so no new connection arrives after the
        // ones taken here.
        let connections_reset = self.table.mirror_ledger().map_or(0, |ledger| {
            ledger.forget_bind(address, port, self.node);
            ledger.reset_port(self.node, port)
        });
        MirrorUnbind::Undone { connections_reset }
    }
}

/// One forwarder exchange with the switch at `switch_sock`: `verb` posted
/// with the JSON `body`, answered by a status and a body, bounded by
/// [`MIRROR_SWITCH_TIMEOUT`] per read and write. Blocking: the node mirror
/// calls its binder from the report door's thread, outside every lock.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn post_switch_forwarder(
    switch_sock: &std::path::Path,
    verb: &str,
    body: &str,
) -> std::io::Result<(u16, String)> {
    let switch = std::os::unix::net::UnixStream::connect(switch_sock)?;
    exchange_switch_forwarder(switch, verb, body)
}

/// The exchange half of [`post_switch_forwarder`], on a connection that is already open. An error
/// here can come after the switch read the request, so the switch may still act on it.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn exchange_switch_forwarder(
    mut switch: std::os::unix::net::UnixStream,
    verb: &str,
    body: &str,
) -> std::io::Result<(u16, String)> {
    use std::io::{Read as _, Write as _};
    switch.set_read_timeout(Some(MIRROR_SWITCH_TIMEOUT))?;
    switch.set_write_timeout(Some(MIRROR_SWITCH_TIMEOUT))?;
    let request = switch::control::closing_request_bytes(
        &format!("/services/forwarder/{verb}"),
        body.as_bytes(),
    );
    switch.write_all(&request)?;
    let mut answer = Vec::with_capacity(256);
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(head_end) = answer
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map(|at| at + 4)
        {
            let head = String::from_utf8_lossy(answer.get(..head_end).unwrap_or_default());
            let length = head.lines().find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.trim()
                    .eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            });
            if length.is_some_and(|length| answer.len() >= head_end + length) {
                break;
            }
        }
        if answer.len() >= MIRROR_SWITCH_MAX_ANSWER {
            break;
        }
        let n = switch.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        answer.extend_from_slice(chunk.get(..n).unwrap_or_default());
    }
    let text = String::from_utf8_lossy(&answer);
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| std::io::Error::other("the switch's answer had no status line"))?;
    let body = text
        .split_once("\r\n\r\n")
        .map_or_else(String::new, |(_, body)| body.to_string());
    Ok((status, body))
}

/// The name the node's mirror address is allocated under in the machine's
/// answerer: one address per node. A box name holds no space, so no box
/// can take it.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
const NODE_MIRROR_NAME: &str = "host_ip boxes";

/// How often the host probes the whole reserved local range for the node's
/// mirror. A host that gains the range aliases after the VM booted opens
/// the mirror within one interval.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
const NODE_MIRROR_PROBE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);

/// One pass of the node mirror's upkeep: feeds the range probe's verdict to the mirror and, while
/// the range passes and the mirror has no address, opens it at the address `allocate` returns.
/// Returns the reason the mirror did not open, or `None` when it is open or the range fails.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn node_mirror_pass(
    boxes: &crate::box_registry::BoxRegistry,
    probe: &switch::loopback::RangeProbe,
    allocate: impl FnOnce() -> Result<std::net::Ipv4Addr, String>,
) -> Option<String> {
    let mirror = boxes.node_mirror();
    boxes.set_node_range_probe(probe.present());
    if !probe.present() || mirror.address().is_some() {
        return None;
    }
    let address = match allocate() {
        Ok(address) => address,
        Err(error) => return Some(error),
    };
    match boxes.open_node_mirror(address) {
        Ok(()) => {
            tracing::info!(
                node = %boxes.subnet().daemon_ip(),
                %address,
                "opened the node's mirrored binds at its reserved-range address"
            );
            None
        }
        Err(error) => Some(error.to_string()),
    }
}

/// Spawns the node mirror's upkeep thread: every [`NODE_MIRROR_PROBE_INTERVAL`] it runs
/// [`node_mirror_pass`] and logs each change of the probe's verdict and each new refusal reason.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn spawn_node_mirror(
    boxes: crate::box_registry::BoxRegistry,
    answerer: zoneanswerer::answerer::AnswererStatus,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("node-mirror".to_string())
        .spawn(move || {
            let node = boxes.subnet().daemon_ip();
            let mut last_present = None;
            let mut last_refusal: Option<String> = None;
            loop {
                let probe = switch::loopback::probe();
                if last_present != Some(probe.present()) {
                    tracing::info!(
                        %node,
                        probe = %probe.summary(),
                        range_probe_passes = probe.present(),
                        "the host's reserved local range probe changed; mirrored binds are \
                         made only while it passes"
                    );
                    last_present = Some(probe.present());
                }
                let refusal =
                    node_mirror_pass(&boxes, &probe, || answerer.allocate(NODE_MIRROR_NAME));
                if let Some(reason) = &refusal
                    && last_refusal.as_ref() != Some(reason)
                {
                    tracing::warn!(
                        %node,
                        %reason,
                        "could not open the node's mirrored binds at a reserved-range address"
                    );
                }
                last_refusal = refusal;
                std::thread::sleep(NODE_MIRROR_PROBE_INTERVAL);
            }
        })
}

#[cfg(minvmd_libkrun)]
const ALIVE_LOCK_RELEASE_WAIT: std::time::Duration =
    std::time::Duration::from_secs(ALIVE_LOCK_RELEASE_WAIT_SECS);

/// Poll interval of the alive-lock wait. Each attempt re-takes the lifecycle lock and re-reads
/// state, so a transition to Running or Starting is seen promptly.
#[cfg(any(minvmd_libkrun, test))]
const ALIVE_LOCK_RELEASE_POLL: std::time::Duration = std::time::Duration::from_millis(200);

/// Acquires the alive lock for a start, waiting while a stopped or stopping daemon holds it, then
/// rejects a live minimald and commits Stopped → Starting.
#[cfg(any(minvmd_libkrun, test))]
fn acquire_alive_lock_for_start(
    state_dir: &crate::state::StateDir,
    lock_wait: std::time::Duration,
) -> Result<crate::state::AliveLock> {
    use anyhow::Context as _;

    use crate::lifecycle::{Action, Lifecycle, next_state};
    use crate::state::State;

    let mut logged_wait = false;
    let deadline = std::time::Instant::now() + lock_wait;
    loop {
        let mut lock = state_dir
            .lifecycle_lock()
            .context("opening lifecycle lock")?;
        let _guard = lock.write().context("acquiring lifecycle write lock")?;
        let state = state_dir.read_state().context("reading state")?;

        let acquired = state_dir
            .try_acquire_alive_lock()
            .context("acquiring alive lock")?;

        let alive_lock = match acquired {
            Some(l) => l,
            None => {
                let waits = matches!(state.lifecycle, Lifecycle::Stopped | Lifecycle::Stopping);
                if !waits || std::time::Instant::now() >= deadline {
                    match state.lifecycle {
                        Lifecycle::Running => {
                            bail!("minvmd is already running (vmm_pid={:?})", state.vmm_pid)
                        }
                        Lifecycle::Starting => bail!("minvmd is already starting"),
                        Lifecycle::Stopping => {
                            bail!("minvmd is stopping; wait for it to finish before restarting")
                        }
                        _ => bail!("another minvmd (a `boot` VM?) holds the alive lock"),
                    }
                }
                drop(_guard);
                drop(lock);
                if !logged_wait {
                    logged_wait = true;
                    tracing::info!(
                        "a stopped daemon still holds the alive lock; waiting for its release"
                    );
                }
                std::thread::sleep(ALIVE_LOCK_RELEASE_POLL);
                continue;
            }
        };

        // Both backends bind the same ssh.sock; don't steal a live native
        // daemon's socket.
        if state_dir
            .minimald_alive()
            .context("probing native minimald lock")?
        {
            bail!("a native minimald is serving this instance's socket; stop it first");
        }

        // The state machine only permits Start from Stopped: provision a
        // clean install, and reclaim (via Fail) active state left behind by a
        // dead daemon — we hold the alive lock, so nothing live wrote it.
        let base = match state.lifecycle {
            Lifecycle::NotProvisioned => {
                next_state(Lifecycle::NotProvisioned, Action::Provision)
                    .map_err(|e| anyhow::anyhow!("lifecycle transition error: {e}"))?
            }
            stale if stale.is_active() => {
                tracing::warn!(?stale, "reclaiming state left by a dead daemon");
                next_state(stale, Action::Fail)
                    .map_err(|e| anyhow::anyhow!("lifecycle transition error: {e}"))?
            }
            other => other,
        };
        let starting = next_state(base, Action::Start)
            .map_err(|e| anyhow::anyhow!("lifecycle transition error: {e}"))?;
        state_dir
            .write_state(&State {
                lifecycle: starting,
                ..State::stopped()
            })
            .context("writing Starting state")?;

        return Ok(alive_lock);
    }
}

/// Foreground supervisor: boots the VM and supervises it until the VMM child exits. `root` and the
/// `supervisor.start` span under it end once the VM is ready. The rest of the VM's life runs under
/// a linked `supervisor.serve` root.
#[cfg(minvmd_libkrun)]
fn run_foreground(root: tracing::span::EnteredSpan) -> Result<()> {
    use std::io::Read as _;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use minimald_rpc::ProxyDownCause;

    use crate::cmd::MARKER_SOCK_ENV;
    use crate::image::resolve_boot_images;
    use crate::lifecycle::{Action, Lifecycle, next_state};
    use crate::state::{StartingGuard, State, StateDir};
    use zoneanswerer::answerer::DEFAULT_ANSWERER_PORT;
    // Every record the supervisor emits carries `vm` through a per-phase span, so lines in the
    // shared log stay attributable. `supervisor.start` parents the switch start and `vm.boot`,
    // and ends with the process root at READY below.
    let start_phase = crate::telemetry::SupervisorStart::enter(root);

    // Resolve paths before touching lifecycle state.
    let (_kernel, _rootfs, _initramfs) =
        resolve_boot_images().context("resolving boot image paths")?;

    let state_dir = StateDir::new(StateDir::default_path()).context("opening state dir")?;

    // ── Phase 1: Stopped → Starting (under lock) ───────────────────────────
    // The alive lock is held for the whole supervisor life and inherited by
    // the VMM child, so observers can tell a live daemon/VM from stale state.
    let alive_lock = acquire_alive_lock_for_start(&state_dir, ALIVE_LOCK_RELEASE_WAIT)?;

    // StartingGuard resets lifecycle to Stopped on drop if we bail before committing. It holds no
    // lock, so readers see the transient Starting state without contention.
    let guard = StartingGuard::new(state_dir.dir().to_path_buf());

    let nonce: u32 = {
        let mut buf = [0u8; 4];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut buf))
            .context("reading /dev/urandom for marker socket nonce")?;
        u32::from_le_bytes(buf)
    };
    let marker_sock_path = PathBuf::from(format!(
        "/tmp/minvmd-marker-{}-{nonce:08x}.sock",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&marker_sock_path);

    let listener =
        UnixListener::bind(&marker_sock_path).context("binding READY-marker unix socket")?;
    // The socket is in /tmp, which every user can search, and the bind
    // gives it the mode the umask leaves.
    crate::sock::enforce_socket_permissions(&marker_sock_path)
        .context("setting the mode of the READY-marker unix socket")?;
    listener
        .set_nonblocking(false)
        .context("setting listener to blocking")?;

    // The host-side table of published namespaces, which the egress gate decides every frame
    // leaving the VM by. It is filled in this process, never from anything the guest says. The
    // one row the host names itself is the guest node's namespace (the daemon's root-netns tap,
    // allow-all egress). Its address derives from the registry's subnet, and the switch is given
    // the same subnet below, so the row and the switch's address plan cannot drift apart. A client
    // box's row is registered over the control socket below. A frame from an address no row holds
    // is dropped, and a row with no egress section reaches nothing outside itself unless
    // `MINVMD_EGRESS_DENY_ALL_OPT_OUT` was set at start (`UNREGISTERED_SOURCE_PHASE`, egress_gate).
    //
    // The proxy's attachment table has one attachment per box, held for the VM's life. The registry
    // is its one writer: it issues an attachment before it publishes a box row and withdraws it on
    // retirement. A delivered connection is attributed only to a live box with an attachment. It
    // is filled for every boot, whatever binds at the proxy's socket.
    let proxy_attachments = crate::bep_attach::Attachments::new();
    // The operator's deny-all opt-out, read once here as the VMM child reads it: the registry
    // compiles a client box with no `egress` section by it.
    let egress_deny_all_opt_out = crate::vm::egress_deny_all_opt_out_from_env();
    tracing::info!(
        egress_deny_all_opt_out,
        "host-side egress default opt-out for undeclared boxes"
    );
    // Client box registrations persist in this VM's state dir, so a restarted supervisor reloads
    // each row detached, for the box to attach again or its creator to resume within the grace.
    let boxes = supervisor_registry(
        proxy_attachments.clone(),
        egress_deny_all_opt_out,
        state_dir.dir().join(crate::box_registry::REGISTRY_FILE),
    );
    // The node's own proxy port is resolved once before the VM boots (the operator's override
    // `MINVMD_NODE_PROXY_PORT` or the default-first probe) and written twice: passed to the guest
    // through the VMM child's env onto the kernel command line, and declared as the node row's
    // publish. The assignment owns the port's host-wide reservation for the VM's life.
    // Concurrent supervisors contend for it in the kernel, which releases it when this
    // supervisor stops, exits or crashes.
    let ports_dir = node_ports_dir().context("opening the node-port reservation directory")?;
    // A stale gvproxy from a killed supervisor keeps the hostname proxy's default port bound, so
    // the reaper runs before the port draw.
    let (gvproxy_binary, switch_sock) = reap_stale_gvproxy_before_port_draw()?;
    let mut node_port =
        assign_node_proxy_port(&ports_dir).context("assigning the node's proxy port")?;
    boxes
        .try_register_node_namespace(node_port.port)
        .context("publishing the node namespace's row")?;
    // SIGTERM or SIGINT cancels and audits every pending ask, then stops the VM as `minvmd stop`
    // does: the guest gets the Shutdown RPC so the data volume's ext4 journal stays clean, the VMM
    // child is signalled and reaped, and the main thread's teardown writes `Stopped` before `main`
    // ends the process by the signal. The stop is bounded at `SIGNAL_STOP_BOUND` from the signal's
    // arrival, and past it the watcher dies by the signal itself. A second signal ends the process
    // at once. A signal during boot aborts it: the VMM child is signalled without a guest ask, and
    // the watcher writes `Stopped` and ends the process, since the main thread is in its READY
    // wait. The watcher keeps the lifecycle write lock from that write on, and the boot forks only
    // under that lock, so no VMM is forked behind it.
    //
    // Not covered: a terminal Ctrl-C on a foreground run. The VMM child shares the foreground
    // process group, so the tty delivers SIGINT to it directly and it dies before the Shutdown RPC
    // can run, and the journal replay bounds that case. Nor a SIGKILL of the supervisor: the
    // orphaned VMM keeps the alive lock, so the VM still reads as live, and `min stop --force`
    // recovers it.
    let signal_state_dir = state_dir.dir().to_path_buf();
    if let Err(error) = crate::control::watch_stop_signals(boxes.clone(), move |signum| {
        let deadline = crate::control::stop_signal_received()
            .map_or_else(std::time::Instant::now, |(_, at)| at)
            + crate::cmd::stop::SIGNAL_STOP_BOUND;
        match crate::cmd::stop::graceful_stop_from_signal(signal_state_dir, deadline) {
            Ok(crate::cmd::stop::SignalStop::TeardownFinished) => {
                // The main thread normally ends the process by the signal
                // once its teardown returns; this is the backstop.
                tracing::info!(signum, "graceful stop after signal complete");
                std::thread::sleep(deadline.saturating_duration_since(std::time::Instant::now()));
                crate::control::die_by_signal(signum);
            }
            Ok(crate::cmd::stop::SignalStop::BootAborted) => {
                // The main thread is still waiting for READY and would not
                // return before the deadline, so the watcher ends the
                // process.
                tracing::info!(signum, "boot aborted after signal; dying by signal");
                crate::control::die_by_signal(signum);
            }
            Err(e) => {
                tracing::warn!(signum, error = %e, "graceful stop after signal failed; dying by signal");
                crate::control::die_by_signal(signum);
            }
        }
    }) {
        tracing::warn!(%error, "could not install the stop-signal handler");
    }

    // The answerer's state, created here so both halves that move it share it: the acquisition
    // loop writes it every pass, and the control socket reads it for the read-only status verb.
    // `starting` is its pre-acquisition value, which the CLI reads as nothing to say yet.
    let answerer_status = zoneanswerer::answerer::AnswererStatus::starting();
    // A box's row goes with its shuttle connection. This drainer detaches the rows of the
    // addresses a relay carried when it ends and withdraws them once their grace passes with no
    // relay carrying them. Each withdrawal hands the address back to the machine's answerer unless
    // a live row or an in-flight registration under the name owns it.
    let drainer_answerer = answerer_status.clone();
    boxes.spawn_withdrawal_drainer(move |name| drainer_answerer.release_address(name));
    // The hostname proxy's publish state: the supervisor writes a failed start's cause into it and
    // the control socket serves it, so the CLI reads from the host why the proxy is not serving.
    let proxy_publish = crate::control::ProxyPublishStatus::new();
    // Whether the Box Egress Proxy listens, which the guest report door answers the in-VM
    // daemon's read from. Empty until the proxy starts, so a boot without one answers `false` and
    // the guest's DNS gate fails steered names closed.
    let bep_listening = crate::control::BepListening::new();

    // The host-side door to the box table: the control socket on which a client registers an
    // own-address box and reads its allocated addresses and the answerer's state, with the guest
    // report door's bridge pair beside it. The answerer's state is read here, not through the
    // in-VM daemon, because a guest relaying a host fact is forgeable from inside the escape
    // boundary. Both are bound before the guest boots. A bind failure is fatal: with no control
    // socket no own-address box can register, and the gate admits no unregistered source.
    let (_control, guest_report_door) = bind_box_doors(
        &crate::control::resolve_control_sock()
            .context("resolving the box-registration control socket's path")?,
        &boxes,
        &answerer_status,
        &proxy_publish,
        &bep_listening,
    )?;

    // The guest telemetry door, bound only with telemetry on and handed to the VMM child, so
    // guest records reach this process's exporter over the vsock bridge. A bind failure is warned
    // and the guest spools alone.
    let guest_telemetry_door = if mlog::otel::telemetry_enabled() {
        crate::control::resolve_control_sock()
            .and_then(|sock_path| crate::guest_telemetry::spawn_guest_telemetry_door(&sock_path))
            .inspect_err(|error| {
                tracing::warn!(
                    %error,
                    "failed to bind the guest telemetry door; the guest daemon's telemetry \
                     stays in the guest's own spool"
                );
            })
            .ok()
    } else {
        None
    };

    // The host answerer: the box zone's answerer on the host loopback, answering from this table,
    // so the in-VM daemon starts none. The answerer is the machine's, not this VM's. This daemon
    // first connects to the answerer channel and publishes its rows there (to the installed host
    // service, or to another VM host daemon holding the port), and hosts the answerer itself only
    // when no channel socket exists and the hook port is free, so a second VM's boxes answer too.
    // It starts before the guest boots, so the node row answers from the moment the VM does. A
    // thread that could not spawn is warned and the VM still boots.
    let mirror_answerer = answerer_status.clone();
    if let Err(error) = zoneanswerer::answerer::spawn(
        std::sync::Arc::new(boxes.clone()),
        zoneanswerer::answerer::ChannelPaths::on_this_host(),
        DEFAULT_ANSWERER_PORT,
        answerer_status,
    ) {
        tracing::warn!(
            %error,
            "failed to start the zone answerer; this VM's box names answer only from \
             another VM host daemon's table, if one is running"
        );
    }

    // The node's mirrored binds: a host-address box shares the guest node's namespace, so its
    // listeners open on the host at the node's reserved-range address, allocated by the machine's
    // answerer. A thread that could not spawn is warned, and the VM boots with no host-address
    // box port opened on the host.
    if let Err(error) = spawn_node_mirror(boxes.clone(), mirror_answerer) {
        tracing::warn!(
            %error,
            "failed to start the node's mirrored binds; no port a host_ip box listens \
             on opens on this host"
        );
    }

    // The zone-table dump (`providers/local-minvmd0[/<vm>/]/zone.json`) for diagnostic bundles,
    // written at start and on every change. A failure is warned and never fails a VM.
    if let Err(error) = crate::diag::spawn(boxes.clone()) {
        tracing::warn!(
            %error,
            "failed to start the zone-table dump; a diagnostic bundle carries no \
             box-zone table for this VM"
        );
    }

    // Spawn and supervise the host gvproxy switch before the VMM child boots, so its `-listen`
    // socket exists when the gate relays into it. The switch runtime starts the gate on the socket
    // beside the switch socket, which libkrun bridges the shuttle's vsock port to, before
    // reporting ready, so the guest reaches the switch only through the gate. The handle lives for
    // the VM's life and stops gvproxy on drop, taking the gate with it.
    //
    // Best-effort: when the gvproxy binary is absent (e.g. the e2e lanes that exercise only the
    // vsock bridge) we warn and boot without egress, and the daemon has no network. The reaper
    // above decided whether the binary is installed: a switch socket comes back only when it is.
    // The Box Egress Proxy's process, when this boot started one. Declared
    // before the switch so the switch drops first: no delivery is in
    // flight when the proxy is stopped.
    let mut _bep_proxy: Option<BepProxy> = None;
    // The reclaim watcher's copy: it asks this switch to publish
    // the preferred proxy port once that port is free.
    let reclaim_switch_sock = switch_sock.clone();
    let _gvproxy = match (gvproxy_binary, switch_sock) {
        (binary, Some(switch_sock)) => {
            crate::sock::prepare_socket_dir(&switch_sock).context("preparing switch socket dir")?;
            // The stale gvproxy was reaped above, so this block only clears the sockets it left
            // behind.
            crate::sock::remove_stale_socket(&switch_sock)
                .context("removing stale switch socket")?;
            // The gate binds the socket beside the switch socket, so a stale file from a prior run
            // must go or the bind fails EEXIST.
            let gate_sock =
                crate::net::resolve_gate_sock().context("resolving egress gate socket")?;
            crate::sock::remove_stale_socket(&gate_sock)
                .context("removing stale egress gate socket")?;
            // One token per boot, minted like the marker nonce above: the proof a delivered
            // connection belongs to this boot, written ahead of every delivery's header. The peer
            // receives it in-process and the proxy on its standard input, so a same-uid host
            // process that finds the socket's path cannot hold the token.
            let token: [u8; switch::bep_host::TOKEN_LEN] = {
                let mut buf = [0u8; switch::bep_host::TOKEN_LEN];
                std::fs::File::open("/dev/urandom")
                    .and_then(|mut f| f.read_exact(&mut buf))
                    .context("reading /dev/urandom for the box egress proxy token")?;
                buf
            };
            // The proxy's unix socket, beside the switch and gate sockets: the one path every
            // delivered flow dials. When nothing listens there, nothing binds the pool either
            // (`bep_box_source` below), so a box's connection to the proxy's address is reset.
            let proxy_sock = switch_sock.with_file_name(paths::BEP_LISTENER_FILE);
            // A boot starts `bep serve` on the socket the wire names, with this boot's token on its
            // standard input, so the token reaches no file and no argv. `bep` keeps its keys in the
            // macOS Keychain, or on Linux in the TPM or Secret Service, so both hosts start it.
            // Best-effort: a boot without the proxy, or with one that refuses to start, runs boxes
            // without a credentialed lane.
            _bep_proxy = start_bep_proxy(&proxy_sock, &token, &boxes);
            // The wire the peer carries: the acceptor's socket, this boot's token, and the
            // per-source cap that is each registered box's share of the pool. The cap resolves
            // from the env override, then `config.toml`, then the default.
            let (per_box_cap, per_box_cap_source) = crate::cmd::effective_bep_per_box_cap();
            tracing::info!(
                per_box_cap,
                source = per_box_cap_source.label(),
                "Box Egress Proxy per-box connection cap"
            );
            let wire =
                switch::bep_host::BepWire::new(proxy_sock, token).with_per_source_cap(per_box_cap);
            // The proxy listens only once its watcher sees its socket, and stops with its exit.
            let proxy_listening = _bep_proxy.as_ref().map(BepProxy::listening);
            // The guest door answers the in-VM daemon's proxy-listening
            // read from the same flag the delivery wiring reads.
            if let Some(listening) = &proxy_listening {
                bep_listening.attach(std::sync::Arc::clone(listening));
            }
            let mirror_switch_sock = switch_sock.clone();
            match crate::net::HostGvproxy::spawn(
                binary,
                switch_sock,
                crate::net::DEFAULT_DATAPATH_CHECK_INTERVAL,
                &boxes,
                wire,
                bep_box_source(proxy_listening, boxes.table(), proxy_attachments.clone()),
            ) {
                Ok(gvproxy) => {
                    let subnet = boxes.subnet();
                    // The node's mirrored binds go through this switch.
                    // Every registry clone shares one mirror, so
                    // the clone the binder is set on is dropped at once.
                    drop(boxes.clone().with_mirror_binder(std::sync::Arc::new(
                        SwitchMirrorBinder {
                            switch_sock: mirror_switch_sock,
                            node: subnet.daemon_ip(),
                            table: boxes.table(),
                        },
                    )));
                    tracing::info!(
                        pid = gvproxy.pid(),
                        proxy_ip = %subnet.box_egress_proxy_address(),
                        proxy_mac = %subnet.bep_mac(),
                        "host gvproxy switch up; box egress proxy peer started",
                    );
                    Some(gvproxy)
                }
                // An own-IP VM cannot work without the switch. Fail here where the cause is. Any
                // other boot tolerates a switch that will not come up and runs without guest
                // egress.
                Err(error) if crate::cmd::own_ip_requested() => {
                    return Err(error).context("spawning host gvproxy switch");
                }
                Err(error) => {
                    tracing::warn!(
                        %error,
                        "failed to spawn host gvproxy switch; booting without \
                         guest egress"
                    );
                    None
                }
            }
        }
        (binary, None) if crate::cmd::own_ip_requested() => {
            // An own-IP VM cannot work without the switch: fail loudly rather
            // than booting a session that silently has no network.
            bail!(
                "own-IP VM requested but the gvproxy binary was not found at {}; \
                 set MINVMD_GVPROXY_BIN to the gvproxy binary",
                binary.display()
            );
        }
        (binary, None) => {
            tracing::warn!(
                path = %binary.display(),
                "gvproxy binary not found; booting without guest egress \
                 (set MINVMD_GVPROXY_BIN to enable networking)"
            );
            None
        }
    };

    // Record whether the data volume image exists before the VMM child provisions it: a later
    // boot failure keeps a pre-existing image, which may hold session data, and discards a fresh
    // one.
    let volume_path = crate::volume::resolve_data_volume_path();
    let volume_preexisted = crate::cmd::volume_preexists(&volume_path);

    // The gate over the marker socket, for the supervisor's life: the guest's boot beacon and its
    // proxy publish reports (success or the terminal address-in-use refusal) arrive there. The
    // gate owns the listener so a report after READY finds it accepting. It peeks a connection's
    // first line and hands the whole stream to `read_ready_beacon` when it is the beacon.
    let ready_timeout: Duration = crate::cmd::ready_timeout();
    let known_hosts_path = crate::cmd::default_vm_known_hosts_path();
    let marker_events = spawn_marker_gate(listener, known_hosts_path);
    // The gate keeps accepting after the first beacon, so the path is this guard's to remove at
    // every exit after the gate starts.
    let _marker_socket = MarkerSocketFile(marker_sock_path.clone());

    let exe = std::env::current_exe().context("resolving current executable path")?;
    let mut child;
    let mut child_pid;
    // How many times this start has asked the guest to publish the hostname
    // proxy: the first boot plus every redraw an address-in-use
    // publish forced. The bound is [`crate::control::PUBLISH_TRIES`], and it
    // is the loop below that counts.
    let mut publish_tries: usize = 0;
    // The port whose publish the start left unconfirmed, when it did:
    // the guest's late report, if it ever comes, confirms it after the loop.
    let mut unconfirmed_port = None;
    // Whether the start brought the VM up with its proxy down on a held
    // port: the held-port watcher then owns the publish.
    let mut proxy_down_at_start = false;
    loop {
        // This boot's publish generation: drawn fresh for every boot,
        // handed beside the port, and echoed by the guest in every publish
        // report, so a report is told apart from a killed boot's even when
        // both boots were handed the same port.
        let publish_generation = draw_publish_generation();
        tracing::info!(
            generation = publish_generation,
            "drew the boot's publish generation"
        );
        // `vm.boot`: one span per boot, from spawning the VMM child to the guest's READY beacon.
        // The child and the guest daemon inherit it as parent (`telemetry::forward_trace`), so the
        // guest's boot spans land under it.
        let boot_span = tracing::info_span!(
            "vm.boot",
            vm = %crate::state::vm_name(),
            otel.status_code = tracing::field::Empty,
        )
        .entered();
        // Every return from here to READY (the spawn's `?`, the lifecycle
        // lock, read and write `?`s, the `bail!` on a lifecycle changed
        // during spawn, a failed wait) exports `vm.boot` with an error
        // status, as `minvmd boot` does; reaching READY clears it.
        let boot_failed = crate::telemetry::ErrorUnlessOk::new(&boot_span);
        let mut cmd = std::process::Command::new(&exe);
        cmd.arg("__krun-vmm");
        crate::state::forward_identity(&mut cmd);
        crate::telemetry::forward_trace(&mut cmd);
        alive_lock.inherit_into(&mut cmd);
        // The guest report door's path travels like the marker socket's: the child owns the
        // libkrun context, so it registers the door's vsock port at
        // [`minimald_rpc::VM_HOST_BOX_REPORT_PORT`]. A redraw hands the same door to the fresh
        // boot.
        let (name, path) = &guest_report_door;
        cmd.env(name, path);
        if let Some(path) = guest_telemetry_door.as_ref() {
            cmd.env(crate::guest_telemetry::GUEST_TELEMETRY_SOCK_ENV, path);
        }
        cmd.env(MARKER_SOCK_ENV, &marker_sock_path)
            // The node's proxy port travels to the guest through the VMM child's env: its backend
            // appends it to the kernel command line, where the kernel hands unrecognized
            // `KEY=VALUE` tokens to init as env vars. The explicit `.env` shadows any inherited
            // operator override, so the child carries exactly the port the node row registered.
            // On a redraw this is the line that moves.
            .env(crate::vm::NODE_PROXY_PORT_ENV, node_port.port.to_string())
            .env(
                crate::vm::PUBLISH_GENERATION_ENV,
                publish_generation.to_string(),
            );

        // Fork the VMM child and record its pid under one hold of the lifecycle write lock, so a
        // stopper never sees a child that is not recorded. A stop signal's boot abort
        // (`stop::graceful_stop_from_signal`) takes the same lock and keeps it until it has ended
        // the process: it either reads this pid and signals it, or holds the lock first and this
        // boot never forks.
        {
            let mut lock = state_dir
                .lifecycle_lock()
                .context("opening lifecycle lock")?;
            let _guard = lock.write().context("acquiring lifecycle write lock")?;
            let state = state_dir.read_state().context("reading state")?;
            // A concurrent stop might have already reset us to Stopped; bail
            // before a child exists.
            if !matches!(state.lifecycle, Lifecycle::Starting) {
                bail!(
                    "lifecycle changed to {:?} before spawn; aborting",
                    state.lifecycle
                );
            }
            child = cmd
                .spawn()
                .with_context(|| format!("spawning VMM child: {}", exe.display()))?;
            child_pid = child.id();
            tracing::info!(pid = child_pid, "VMM child spawned");
            state_dir
                .write_state(&State {
                    lifecycle: Lifecycle::Starting,
                    vmm_pid: Some(child_pid),
                    ..State::stopped()
                })
                .context("writing Starting state with vmm_pid")?;
        }

        // Wait for the guest to write `READY\n` on the marker socket. The wait is env-configurable
        // (`MINVMD_READY_TIMEOUT_SECS`) because a cold multi-GiB VM can take 20s or more to reach
        // userspace. A publish report in the wait that carries this boot's generation is kept and
        // handed to the watch below, since nothing orders a report after READY. Any other is a
        // killed boot's straggler and is skipped.
        let early_report = match wait_boot_beacon(
            &marker_events,
            ready_timeout,
            publish_generation,
            &volume_path,
            volume_preexisted,
            // A stop signal during boot also ends the child. The signal watcher owns that exit, so
            // it reads as a live child here and the wait goes on until the watcher ends the
            // process. A failed poll reads as a live child too.
            || {
                let status = child.try_wait().ok().flatten()?;
                (!supervisor_stop_seen(status)).then_some(status)
            },
        ) {
            Ok(early_report) => early_report,
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                // A state refusal keeps the volume: a newer build's state is on it.
                if !e.is::<crate::cmd::StateRefusedError>() {
                    crate::cmd::discard_fresh_volume_image(&volume_path, volume_preexisted);
                }
                return Err(e);
                // guard drops here and StartingGuard resets state to Stopped
            }
        };
        boot_failed.ok();
        drop(boot_span);

        // Watch what became of the port this start reserved. The guest reports the publish's
        // outcome over the marker channel (served, or the terminal address-in-use refusal), and
        // the watch re-probes the report host-side before any decision reads it. A boot with no
        // host switch never publishes and its report never comes, so the watch is skipped.
        publish_tries += 1;
        let decision = if let Some(gvproxy) = &_gvproxy {
            // The processes this supervisor spawned for this VM: the switch and the VMM child. A
            // listener on the port with one of these pids is this VM's own publish, whatever the
            // report did.
            let own_pids = [gvproxy.pid(), child_pid];
            let outcome = watch_proxy_publish(
                node_port.port,
                &marker_events,
                &own_pids,
                publish_generation,
                early_report,
            );
            crate::control::decide_publish(!node_port.configured, publish_tries, outcome)
        } else {
            tracing::warn!(
                port = node_port.port,
                "no host switch: the hostname proxy cannot publish; the VM boots degraded"
            );
            crate::control::PublishDecision::Up
        };
        match decision {
            crate::control::PublishDecision::Up => break,
            crate::control::PublishDecision::UpUnconfirmed { port } => {
                // No report and no holder the host can vouch for: the VM comes up and the
                // status read says unconfirmed instead of serving.
                tracing::warn!(
                    port,
                    "the hostname proxy's publish is unconfirmed: no report from the \
                     guest and no listener this VM's own forwarder holds; the VM comes \
                     up and its publish is shown as unconfirmed until a report arrives"
                );
                proxy_publish.set_unconfirmed(port);
                unconfirmed_port = Some((port, publish_generation));
                break;
            }
            crate::control::PublishDecision::Redraw { port } => {
                // A drawn port, taken: draw again and ask the guest to publish again. The
                // decision bounds the tries.
                tracing::warn!(
                    port,
                    "the hostname proxy's publish was refused for address-in-use; \
                     redrawing the node port and asking the guest to publish again"
                );
                let _ = child.kill();
                let _ = child.wait();
                // Release this VM's own reservation before the re-draw: a
                // second open's flock contends with the held fd even in this
                // process, so the refused port, freed meanwhile, would read
                // as another VM's reservation and be skipped.
                drop(node_port);
                node_port = assign_node_proxy_port(&ports_dir)
                    .context("redrawing the node's proxy port after a refused publish")?;
                // A row the redraw cannot publish fails the start, which
                // discards a fresh volume image like every other failed boot.
                if let Err(error) = boxes.try_register_node_namespace(node_port.port) {
                    crate::cmd::discard_fresh_volume_image(&volume_path, volume_preexisted);
                    return Err(error)
                        .context("publishing the node namespace's row after a redraw");
                }
                continue;
            }
            crate::control::PublishDecision::FailStart { port, cause, .. } => {
                // A held port does not fail the start: it is a pin another program holds, or a
                // draw whose tries ran out. The VM starts with its proxy down, the cause names the
                // holder the host can see, and the held-port watcher below publishes the port once
                // it frees. The daemon stays up, so `min ls` reads the cause for as long as the
                // port stays held.
                let holder = port_holder(port).map(|(_, holder)| holder);
                let reason = match cause {
                    ProxyDownCause::RedrawsRanOut => "every drawn port was taken",
                    _ => "the port is held",
                };
                tracing::warn!(
                    port,
                    holder = holder.as_deref().unwrap_or("unnamed"),
                    reason,
                    publish_tries,
                    "the VM starts with the hostname proxy down; retrying its port while the VM runs"
                );
                proxy_publish.set_down(port, ProxyDownCause::PortHeldAfterStart { holder });
                // The watcher's check takes the reservation again when the
                // port frees. A second take in this process contends with
                // the held one, so this one goes first.
                node_port.reservation = None;
                proxy_down_at_start = true;
                break;
            }
        }
    }

    // The proxy serves on the handed port. When that port is a substitute because the preferred
    // one was held at the start, a watcher takes the preferred port back once it is free and the
    // switch then publishes both. A pinned port never moved, and a boot with no host switch
    // publishes nothing, so neither gets a watcher.
    let _proxy_reclaim = match (&_gvproxy, &reclaim_switch_sock) {
        // No port serves. The watcher retries the held port with backoff, publishes it when it
        // frees, and clears the proxy-down cause.
        (Some(_), Some(switch_sock)) if proxy_down_at_start => {
            let recorded = proxy_publish.clone();
            Some(crate::net::proxy_reclaim::spawn_held_port_watcher(
                node_port.port,
                crate::net::proxy_reclaim::HeldPortBackoff::default(),
                proxy_reclaim_check(ports_dir.clone()),
                proxy_reclaim_publisher(
                    switch_sock.clone(),
                    boxes.subnet().daemon_ip(),
                    boxes.table(),
                ),
                move |port| crate::net::proxy_reclaim::mark_serving(&recorded, port),
            ))
        }
        (Some(_), Some(switch_sock)) => {
            proxy_publish.set_serving(node_port.port);
            (node_port.port != node_port.preferred && !node_port.configured).then(|| {
                let recorded = proxy_publish.clone();
                crate::net::proxy_reclaim::spawn_reclaim_watcher(
                    node_port.preferred,
                    node_port.port,
                    crate::net::proxy_reclaim::RECLAIM_PROBE_INTERVAL,
                    crate::net::proxy_reclaim::take_while_serving(
                        proxy_publish.clone(),
                        proxy_reclaim_check(ports_dir.clone()),
                    ),
                    proxy_reclaim_publisher(
                        switch_sock.clone(),
                        boxes.subnet().daemon_ip(),
                        boxes.table(),
                    ),
                    move |preferred| recorded.add_preferred(preferred),
                )
            })
        }
        _ => None,
    };

    // An unconfirmed publish stays unconfirmed until the guest's report says otherwise. The
    // supervisor drains the marker channel from here on, so a late serving report clears the state
    // and a late refusal says the port is held. Only a report the running boot sent counts: its
    // own generation, or none. A late refusal starts the held-port watcher, as a start that found
    // the port held does. These slots hold the port's reservation and that watcher for the VM's
    // life, because the supervisor returns only when the VM stops. The report thread releases the
    // reservation first, so the watcher's check can take it again when the port frees.
    let late_reservation = std::sync::Arc::new(std::sync::Mutex::new(None));
    let late_watcher = std::sync::Arc::new(std::sync::Mutex::new(None));
    if let Some((port, generation)) = unconfirmed_port {
        let proxy_publish = proxy_publish.clone();
        *late_reservation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = node_port.reservation.take();
        let late_reservation = std::sync::Arc::clone(&late_reservation);
        let late_watcher = std::sync::Arc::clone(&late_watcher);
        let held_switch = reclaim_switch_sock
            .clone()
            .filter(|_| _gvproxy.is_some())
            .map(|switch_sock| {
                (
                    proxy_reclaim_check(ports_dir.clone()),
                    proxy_reclaim_publisher(switch_sock, boxes.subnet().daemon_ip(), boxes.table()),
                )
            });
        // The watcher's lines carry `vm` through a span of its own: it may
        // outlive READY, and keeping the start phase's span would keep that
        // phase from exporting (`telemetry::vm_task`).
        let vm_scope = crate::telemetry::vm_task("proxy.publish.watch");
        std::thread::spawn(move || {
            let _vm_scope = vm_scope.entered();
            for event in marker_events {
                if event.is_straggler_for(generation, true) {
                    continue;
                }
                match event {
                    MarkerEvent::ProxyServing(published, reported) if published == port => {
                        tracing::info!(
                            port,
                            report_generation = %report_generation_field(reported),
                            boot_generation = generation,
                            "the guest's late report confirms the hostname proxy's publish"
                        );
                        proxy_publish.confirm(port);
                        return;
                    }
                    MarkerEvent::ProxyPortHeld(held, reported) if held == port => {
                        // The VM stays up: the cause names the holder the host can see now, so the
                        // surfaces do not reuse the start failure's words for a VM that started.
                        let holder = port_holder(port).map(|(_, holder)| holder);
                        tracing::warn!(
                            port,
                            holder = holder.as_deref().unwrap_or("unnamed"),
                            report_generation = %report_generation_field(reported),
                            boot_generation = generation,
                            "the guest's late report says the hostname proxy's port is held"
                        );
                        proxy_publish.set_down(port, ProxyDownCause::PortHeldAfterStart { holder });
                        let Some((check, publisher)) = held_switch else {
                            return;
                        };
                        drop(
                            late_reservation
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .take(),
                        );
                        let recorded = proxy_publish.clone();
                        *late_watcher
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) =
                            Some(crate::net::proxy_reclaim::spawn_held_port_watcher(
                                port,
                                crate::net::proxy_reclaim::HeldPortBackoff::default(),
                                check,
                                publisher,
                                move |port| {
                                    crate::net::proxy_reclaim::mark_serving(&recorded, port)
                                },
                            ));
                        return;
                    }
                    _ => {}
                }
            }
        });
    }

    // ── Phase 2: Starting → Running (under lock) ────────────────────────────
    let started_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mark_running = (|| -> Result<()> {
        let mut lock = state_dir
            .lifecycle_lock()
            .context("opening lifecycle lock")?;
        let _guard = lock.write().context("acquiring lifecycle write lock")?;
        let state = state_dir.read_state().context("reading state")?;
        let running = next_state(state.lifecycle, Action::MarkRunning)
            .map_err(|e| anyhow::anyhow!("lifecycle transition error: {e}"))?;
        // Record the resources the running VM was booted with, resolved from a single config read
        // so the (vcpus, ram_mib) pair cannot tear. The VMM child resolves its values from the
        // inherited env and config.toml, so a `config set` landing inside the boot window can make
        // this read differ from the child's, but the recorded pair is self-consistent.
        let (booted_vcpus, booted_ram_mib) = crate::cmd::effective_resources();
        state_dir
            .write_state(&State {
                lifecycle: running,
                vmm_pid: Some(child_pid),
                started_at: Some(started_at),
                booted_vcpus: Some(booted_vcpus),
                booted_ram_mib: Some(booted_ram_mib),
            })
            .context("writing Running state")?;
        Ok(())
    })();
    if let Err(e) = mark_running {
        let _ = child.kill();
        let _ = child.wait();
        return Err(e);
        // guard drops here and StartingGuard resets state to Stopped
    }
    guard.commit();
    tracing::info!(pid = child_pid, "VM is up; supervisor is running");

    // Tighten and verify the bridge socket permissions: libkrun creates it with default perms,
    // and the shared host dir is not 0700.
    match crate::sock::resolve_uds_path() {
        Ok(uds_path) => {
            if let Err(e) = crate::sock::enforce_socket_permissions(&uds_path)
                .and_then(|()| crate::sock::verify_socket_permissions(&uds_path))
            {
                tracing::warn!(
                    path = %uds_path.display(),
                    error = %e,
                    "could not secure minimald bridge socket to 0600",
                );
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "minimald bridge socket path resolution failed");
        }
    }

    // The VM is ready: the start phase and the process root end and are flushed now, not when the
    // supervisor exits, which may be the VM's whole life later. A supervisor killed with its VM
    // never exports what is still open. Supervision runs under its own root.
    let _serve_phase = start_phase.ready();

    // ── Phase 3: Supervise until VMM child exits ─────────────────────────────
    let status = child.wait().context("waiting for VMM child")?;
    // The VM is gone, so the guest telemetry door's connection ends: let the door hand the
    // guest's last records to the host's endpoint, bounded, before this process exits. The spool
    // holds them either way.
    if guest_telemetry_door.is_some() {
        crate::guest_telemetry::drain_at_exit(crate::guest_telemetry::DRAIN_AT_EXIT);
    }
    // The VM is gone, so no answer to a pending ask can still matter: each
    // is cancelled and audited before the supervisor exits.
    crate::control::stop_pending_asks(&boxes);
    // One line per stop. The supervisor observes every stop of its VM (`min stop`, `minvmd stop`,
    // a guest poweroff, a crash) as the VMM child exiting, and it is the only witness: the
    // `minvmd stop` CLI logs none because `stop` requires the alive lock, so this supervisor is
    // alive and watching. A crash still says so, as the error below.
    crate::cmd::log_stopping_vm(state_dir.dir());

    // ── Phase 4: Running → Stopped (under lock) ─────────────────────────────
    {
        let mut lock = state_dir
            .lifecycle_lock()
            .context("opening lifecycle lock")?;
        let _guard = lock.write().context("acquiring lifecycle write lock")?;
        state_dir
            .write_state(&State::stopped())
            .context("writing Stopped state after VMM child exit")?;
    }

    if !status.success() {
        let code = status.code().unwrap_or(-1);
        // Only a real guest-workload exit code (libkrun `exit()`s the VMM child with it) suggests
        // resource exhaustion. A signal-kill (`code == None`) is `minvmd stop` terminating the
        // child, so the resource hint would mislead there.
        if status.code().is_some() {
            eprintln!(
                "minvmd: the VM exited abnormally (code {code}); if a build was killed for lack \
                 of resources, raise them with `minvmd config set --ram <size>` (such as \
                 `--ram 8GB`) / `--vcpus <n>`."
            );
        }
        bail!("VMM child exited with code {code}");
    }

    Ok(())
}

/// The override for the `bep` binary the supervisor starts. Unset, the supervisor looks beside
/// its own binary.
const BEP_BIN_ENV: &str = bep::store::PROXY_BIN_ENV;

/// The file beside the proxy's socket that holds its stdout and stderr.
/// `min bug` collects it from the host dir by the same name.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
const BEP_LOG_FILE: &str = "bep.log";

/// The size past which a start moves the proxy's log aside, to [`BEP_LOG_FILE`] with `.old`
/// added, before it opens a fresh one. The log is appended across boots, so without a cap it
/// fills the state dir.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
const BEP_LOG_CAP: u64 = 8 * 1024 * 1024;

/// Moves `log` aside to `<log>.old` when it is larger than `cap`, replacing
/// an older `.old`. A log at or under the cap, or no log, stays as it is.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn cap_bep_log(log: &std::path::Path, cap: u64) -> std::io::Result<()> {
    match std::fs::metadata(log) {
        Ok(meta) if meta.len() > cap => {
            let mut old = log.as_os_str().to_owned();
            old.push(".old");
            std::fs::rename(log, old)
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// The flag that tells `bep serve` to stop when its standard input closes. The supervisor holds
/// the pipe's write end and the kernel closes it when the supervisor exits, even by SIGKILL, so a
/// supervisor that dies without unwinding still stops its proxy. It is the only mechanism on
/// macOS, which has no parent-death signal, and it backs up `PR_SET_PDEATHSIG` on Linux
/// ([`tie_to_parent`]).
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
const BEP_LIFELINE_FLAG: &str = "--exit-on-stdin-close";

/// How often the proxy's watcher looks for an exit or a stop.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
const BEP_WATCH_INTERVAL: std::time::Duration = std::time::Duration::from_millis(200);

/// The `bep` binary to start, by the rule that `min secret` also names in
/// an item's access control (`bep::store::proxy_binary_path`): [`BEP_BIN_ENV`]
/// verbatim, else `bep` beside this process's own binary. `None` when no
/// such file exists.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn resolve_bep_binary() -> Option<std::path::PathBuf> {
    bep_binary_at(std::env::var_os(BEP_BIN_ENV).as_deref(), || {
        std::env::current_exe().ok()
    })
}

/// [`resolve_bep_binary`] with the variable and this process's binary
/// given, so a test can pass both.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn bep_binary_at(
    env: Option<&std::ffi::OsStr>,
    exe: impl FnOnce() -> Option<std::path::PathBuf>,
) -> Option<std::path::PathBuf> {
    let path = bep::store::proxy_binary_path(env, exe)?;
    path.is_file().then_some(path)
}

/// The running `bep serve` of this boot. A watcher thread owns the child: it logs a warn line
/// with the proxy's last log line when the proxy exits on its own, unless the exit was clean or
/// the supervisor's own stop, and it stops the proxy when this handle drops.
///
/// `bep` runs as minvmd's own user, which is also the user of gvproxy and the VM. They are not yet
/// split into distinct OS users.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
#[derive(Debug)]
struct BepProxy {
    pid: u32,
    /// Whether the proxy listens now: set by the watcher while the child
    /// runs and its listener socket is the one this start made, cleared
    /// when the child exits. The box source reads it at every poll.
    listening: std::sync::Arc<std::sync::atomic::AtomicBool>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    watcher: Option<std::thread::JoinHandle<()>>,
}

#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
impl BepProxy {
    /// Starts `binary serve --listener <listener> --exit-on-stdin-close`,
    /// with `token` as 64 hex digits on its standard input and its output
    /// appended to `log`. The standard input stays open after the token for
    /// as long as the child is owned here: it is the supervisor's lifeline
    /// ([`BEP_LIFELINE_FLAG`]). The watcher runs `on_listening` each time
    /// the proxy starts to listen.
    fn spawn(
        binary: &std::path::Path,
        listener: &std::path::Path,
        token: &[u8; switch::bep_host::TOKEN_LEN],
        log: &std::path::Path,
        on_listening: Option<OnListening>,
    ) -> std::io::Result<Self> {
        use std::io::Write as _;
        use std::process::{Command, Stdio};

        // The socket a previous boot left at the path, if any. `bep`
        // replaces a stale one, so only a socket that is not this one is
        // the new proxy's.
        let stale = socket_identity(listener);
        if let Err(error) = cap_bep_log(log, BEP_LOG_CAP) {
            tracing::warn!(log = %log.display(), %error, "could not move the full proxy log aside");
        }
        let out = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log)?;
        // Where this start's output begins: the log is appended across boots.
        let log_from = out.metadata().map_or(0, |meta| meta.len());
        let err = out.try_clone()?;
        let mut command = Command::new(binary);
        command
            .arg("serve")
            .arg("--listener")
            .arg(listener)
            .arg(BEP_LIFELINE_FLAG)
            .stdin(Stdio::piped())
            .stdout(Stdio::from(out))
            .stderr(Stdio::from(err));
        tie_to_parent(&mut command);
        let mut child = command.spawn()?;
        let mut line = String::with_capacity(token.len() * 2 + 1);
        for byte in token {
            line.push_str(&format!("{byte:02x}"));
        }
        line.push('\n');
        // The proxy reads one line, then waits for the end of its input.
        // Our end goes back into the child, so it closes when the watcher
        // drops the child or this process exits for any reason: a crash or
        // SIGKILL closes it too, and the proxy stops.
        let written = match child.stdin.as_mut() {
            Some(stdin) => stdin
                .write_all(line.as_bytes())
                .and_then(|()| stdin.flush()),
            None => Err(std::io::Error::other(
                "the proxy's standard input was not piped",
            )),
        };
        if let Err(error) = written {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
        let pid = child.id();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let listening = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let watcher = {
            let watch = BepWatch {
                stop: std::sync::Arc::clone(&stop),
                listening: std::sync::Arc::clone(&listening),
                listener: listener.to_path_buf(),
                stale,
                log: log.to_path_buf(),
                log_from,
                on_listening,
            };
            hand_to_watcher(child, watch, |body| {
                std::thread::Builder::new()
                    .name("bep-watch".into())
                    .spawn(body)
            })?
        };
        Ok(Self {
            pid,
            listening,
            stop,
            watcher: Some(watcher),
        })
    }

    fn pid(&self) -> u32 {
        self.pid
    }

    /// The flag the box source reads: whether the proxy listens now.
    fn listening(&self) -> std::sync::Arc<std::sync::atomic::AtomicBool> {
        std::sync::Arc::clone(&self.listening)
    }
}

/// Ties the proxy's life to the supervisor's, so a supervisor that dies
/// without unwinding (SIGKILL, a crash) does not leave `bep serve` running
/// with this boot's token and holding its socket. Linux arms
/// `PR_SET_PDEATHSIG(SIGTERM)` in the child. The signal follows the thread
/// that forks, and the supervisor's boot thread lives as long as the VM.
/// The child exits at once when the supervisor is already gone at the
/// `prctl`. macOS has no parent-death signal, so there the proxy's standard
/// input is the tie: [`BEP_LIFELINE_FLAG`].
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn tie_to_parent(command: &mut std::process::Command) {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt as _;
        // SAFETY: getpid() is called before the fork. In the child,
        // prctl, getppid and _exit are async-signal-safe, and the closure
        // allocates nothing.
        let parent = unsafe { libc::getpid() };
        unsafe {
            command.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::getppid() != parent {
                    libc::_exit(1);
                }
                Ok(())
            });
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = command;
}

/// The device, inode and change time of the socket at `path`, or `None`
/// when no socket is there. `bep` removes a stale socket before it binds,
/// so the inode alone can repeat. The change time tells the two apart.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn socket_identity(path: &std::path::Path) -> Option<SocketIdentity> {
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
    let meta = std::fs::symlink_metadata(path).ok()?;
    meta.file_type()
        .is_socket()
        .then(|| (meta.dev(), meta.ino(), meta.ctime(), meta.ctime_nsec()))
}

/// What [`socket_identity`] returns.
type SocketIdentity = (u64, u64, i64, i64);

/// What the watcher thread holds beside the child.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
struct BepWatch {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    listening: std::sync::Arc<std::sync::atomic::AtomicBool>,
    listener: std::path::PathBuf,
    /// The socket at `listener` before the start, which is not the proxy's.
    stale: Option<SocketIdentity>,
    log: std::path::PathBuf,
    /// The length of `log` before this start, so an exit's reason is a line
    /// this proxy wrote and not one an earlier boot's proxy left.
    log_from: u64,
    /// Runs each time the proxy starts to listen.
    on_listening: Option<OnListening>,
}

/// What the watcher runs when the proxy starts to listen. It gets the flag
/// that says whether the proxy still listens.
type OnListening = Box<dyn Fn(std::sync::Arc<std::sync::atomic::AtomicBool>) + Send + 'static>;

/// The hook that names the boxes of `boxes` to the proxy each time it starts
/// to listen, on a thread of its own so the watcher does
/// not wait for it. The list names `listener`, the proxy's listener, as its
/// owner, so it decides only the boxes this host registered. The
/// thread sends the list again until the proxy takes it or stops listening.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn send_live_boxes_on_listening(
    boxes: crate::box_registry::BoxRegistry,
    listener: &std::path::Path,
) -> OnListening {
    let owner = listener.to_string_lossy().into_owned();
    Box::new(move |listening| {
        let boxes = boxes.clone();
        let owner = owner.clone();
        let spawned = std::thread::Builder::new()
            .name("bep-live-boxes".into())
            .spawn(move || {
                let listening: crate::box_registry::Listening = std::sync::Arc::new(move || {
                    listening.load(std::sync::atomic::Ordering::SeqCst)
                });
                boxes.send_live_boxes(Some(&owner), &listening);
            });
        if let Err(error) = spawned {
            tracing::warn!(
                %error,
                "the Box Egress Proxy did not get the live box list: its thread did not start"
            );
        }
    })
}

#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
impl Drop for BepProxy {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(watcher) = self.watcher.take() {
            let _ = watcher.join();
        }
    }
}

/// The body a watcher thread runs.
type WatchBody = Box<dyn FnOnce() + Send + 'static>;

/// Starts the watcher through `spawn` and hands it `child`. The child
/// stays here until the thread runs, so when the thread cannot start the
/// proxy is killed and reaped, and never runs on with the token unowned.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn hand_to_watcher<S>(
    child: std::process::Child,
    watch: BepWatch,
    spawn: S,
) -> std::io::Result<std::thread::JoinHandle<()>>
where
    S: FnOnce(WatchBody) -> std::io::Result<std::thread::JoinHandle<()>>,
{
    let (send, receive) = std::sync::mpsc::channel::<std::process::Child>();
    let body: WatchBody = Box::new(move || {
        if let Ok(child) = receive.recv() {
            watch_bep(child, &watch);
        }
    });
    match spawn(body) {
        Ok(handle) => match send.send(child) {
            Ok(()) => Ok(handle),
            // The thread ended before it took the child.
            Err(std::sync::mpsc::SendError(mut child)) => {
                let _ = handle.join();
                let _ = child.kill();
                let _ = child.wait();
                Err(std::io::Error::other(
                    "the proxy's watcher ended before it took the proxy",
                ))
            }
        },
        Err(error) => {
            let mut child = child;
            let _ = child.kill();
            let _ = child.wait();
            Err(error)
        }
    }
}

/// How much of the end of the proxy's log the exit line reads for its reason.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
const BEP_REASON_WINDOW: u64 = 16 * 1024;

/// The most of one log line the exit line carries as its reason.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
const BEP_REASON_CAP: usize = 512;

/// Whether `line`, its escape sequences already removed, is one of bep's
/// tracing lines: each starts with an RFC 3339 timestamp, and the error
/// `bep serve` prints as it stops does not.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn is_bep_tracing_line(line: &str) -> bool {
    const SHAPE: &[u8] = b"dddd-dd-ddT";
    let bytes = line.as_bytes();
    bytes.len() >= SHAPE.len()
        && SHAPE.iter().zip(bytes).all(|(shape, byte)| match shape {
            b'd' => byte.is_ascii_digit(),
            other => other == byte,
        })
}

/// The error the proxy printed last to `log` at or after byte `from`.
/// `bep serve` prints the error it stops on to its standard error, which is
/// this log, just before it exits with code 1, and that error can be several
/// lines: the cause first, then what to do about it. So the reason is the
/// first line after the last tracing line, where the cause is, followed by a
/// count of the lines under it; when nothing follows the last tracing line,
/// it is that line. Lines lose their terminal escape sequences and the
/// reason is cut to [`BEP_REASON_CAP`] bytes. `None` when the proxy wrote no
/// line or the log cannot be read.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn bep_error_from_log(log: &std::path::Path, from: u64) -> Option<String> {
    use std::io::{Read as _, Seek as _};
    let mut file = std::fs::File::open(log).ok()?;
    let len = file.metadata().ok()?.len();
    let start = len.saturating_sub(BEP_REASON_WINDOW).max(from);
    file.seek(std::io::SeekFrom::Start(start)).ok()?;
    let mut tail = Vec::new();
    file.take(BEP_REASON_WINDOW).read_to_end(&mut tail).ok()?;
    let text = String::from_utf8_lossy(&tail);
    // A window that starts past `from` starts inside a line: that part of a
    // line is not read as one.
    let lines: Vec<String> = text
        .lines()
        .skip(usize::from(start > from))
        .map(|line| without_escapes(line).trim().to_owned())
        .filter(|line| !line.is_empty())
        .collect();
    let after_tracing = lines
        .iter()
        .rposition(|line| is_bep_tracing_line(line))
        .map_or(0, |last| last + 1);
    let mut printed = lines.iter().skip(after_tracing);
    let (line, under) = match printed.next() {
        Some(first) => (first, printed.count()),
        None => (lines.last()?, 0),
    };
    let mut end = line.len().min(BEP_REASON_CAP);
    while !line.is_char_boundary(end) {
        end -= 1;
    }
    let cause = &line[..end];
    Some(match under {
        0 => cause.to_owned(),
        1 => format!("{cause} (and 1 more line in the log)"),
        more => format!("{cause} (and {more} more lines in the log)"),
    })
}

/// `line` without ANSI escape sequences: bep's tracing lines share the log
/// and may carry colour codes.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn without_escapes(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c != '\u{1b}' {
            out.push(c);
        } else if chars.next() == Some('[') {
            // A control sequence ends at its first byte in '@'..='~'.
            for c in chars.by_ref() {
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
        }
    }
    out
}

/// Why the proxy ended, for the exit line. Only exit code 1 is the path
/// where `bep serve` prints its error last, so only then is the reason read
/// from the log; after any other ending the log's last lines are ordinary
/// ones that would read like a cause.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn bep_exit_reason(status: std::process::ExitStatus, log: &std::path::Path, from: u64) -> String {
    use std::os::unix::process::ExitStatusExt as _;
    match (status.code(), status.signal()) {
        (Some(1), _) => bep_error_from_log(log, from)
            .unwrap_or_else(|| "the proxy wrote no line to its log".to_owned()),
        (Some(0), _) => {
            "exit code 0: the proxy stopped serving with no error; see the log".to_owned()
        }
        (Some(code), _) => format!("exit code {code}, not the error exit; see the log"),
        (None, Some(signal)) => format!("ended by signal {signal}"),
        (None, None) => "ended with no exit code and no signal".to_owned(),
    }
}

/// How long to wait for this supervisor's stop-signal thread to record a
/// stop after a child, the VM process or the proxy, died by SIGTERM or
/// SIGINT. A stop sent to the whole process group reaches both at once, and
/// the child can be reaped before that thread has run.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
const STOP_SIGNAL_GRACE: std::time::Duration = std::time::Duration::from_millis(100);

/// Whether this supervisor has received a stop signal, checked once more
/// after [`STOP_SIGNAL_GRACE`] when the child that ended with `status` died
/// by SIGTERM or SIGINT and no stop is recorded yet. The check narrows the
/// race, it does not close it. When the thread has not run within the grace,
/// the boot wait fails with the VM process's exit, and the proxy's watcher
/// logs the proxy's exit at warn.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn supervisor_stop_seen(status: std::process::ExitStatus) -> bool {
    use std::os::unix::process::ExitStatusExt as _;
    if crate::control::stop_signal_received().is_some() {
        return true;
    }
    if !matches!(status.signal(), Some(libc::SIGTERM | libc::SIGINT)) {
        return false;
    }
    std::thread::sleep(STOP_SIGNAL_GRACE);
    crate::control::stop_signal_received().is_some()
}

/// What a proxy exit the watcher saw was. There is no clean exit here: the
/// watcher holds the proxy's standard input open, and the stop with the VM
/// goes through the watcher's own stop flag, so a proxy that ends by itself
/// with code 0 has left the boxes without their lane like any other.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BepExit {
    /// Ended with code 0, or by SIGTERM or SIGINT, while this supervisor is
    /// stopping on a stop signal: a stop sent to the whole process group or
    /// cgroup reaches the proxy too.
    StoppedWithTheSupervisor,
    /// Ended with no listener of its own ever bound: the start failed.
    NeverListened,
    /// Ended after it had listened.
    AfterListening,
}

/// Sorts a proxy exit by its `status`, whether the proxy ever listened, and
/// whether this supervisor has received a stop signal.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn classify_bep_exit(
    status: std::process::ExitStatus,
    ever_listened: bool,
    supervisor_stopping: bool,
) -> BepExit {
    use std::os::unix::process::ExitStatusExt as _;
    let by_a_stop_signal = matches!(status.signal(), Some(libc::SIGTERM | libc::SIGINT));
    if supervisor_stopping && (status.success() || by_a_stop_signal) {
        BepExit::StoppedWithTheSupervisor
    } else if ever_listened {
        BepExit::AfterListening
    } else {
        BepExit::NeverListened
    }
}

/// The watcher's loop: wait for the proxy to exit, or for a stop.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn watch_bep(mut child: std::process::Child, watch: &BepWatch) {
    use std::sync::atomic::Ordering;
    let pid = child.id();
    let log = watch.log.as_path();
    let stop = watch.stop.as_ref();
    let mut ever_listened = false;
    // `bep serve` binds its listener once its keys, audit log and root
    // certificates are ready, so a new socket at the path is the proxy
    // listening. It does not remove the socket when it exits.
    let bound_now =
        || socket_identity(&watch.listener).is_some_and(|identity| Some(identity) != watch.stale);
    loop {
        let exited = child.try_wait();
        if !matches!(exited, Ok(None)) {
            // Not running, or not knowable: no share may bind to the path.
            watch.listening.store(false, Ordering::SeqCst);
        }
        match exited {
            Ok(Some(status)) => {
                // A proxy that bound and exited between two polls was never
                // seen listening; the socket it left says it did.
                ever_listened |= bound_now();
                let reason = bep_exit_reason(status, log, watch.log_from);
                let stopping = supervisor_stop_seen(status);
                match classify_bep_exit(status, ever_listened, stopping) {
                    BepExit::StoppedWithTheSupervisor => tracing::info!(
                        pid,
                        %status,
                        %reason,
                        log = %log.display(),
                        "box egress proxy stopped by the supervisor's stop signal"
                    ),
                    BepExit::NeverListened => tracing::warn!(
                        pid,
                        %status,
                        %reason,
                        log = %log.display(),
                        "box egress proxy did not start; boxes in this VM have no credentialed \
                         lane until the next boot"
                    ),
                    BepExit::AfterListening => tracing::warn!(
                        pid,
                        %status,
                        %reason,
                        log = %log.display(),
                        "box egress proxy exited; boxes have no credentialed lane until the next boot"
                    ),
                }
                return;
            }
            Ok(None) => {
                let bound = bound_now();
                ever_listened |= bound;
                if bound != watch.listening.swap(bound, Ordering::SeqCst) {
                    tracing::debug!(pid, listening = bound, "box egress proxy listener");
                    if bound && let Some(on_listening) = &watch.on_listening {
                        on_listening(std::sync::Arc::clone(&watch.listening));
                    }
                }
            }
            Err(error) => {
                // Not knowable is not stopped: stop it here, because the
                // handle's drop can reach the child only through this loop.
                let _ = child.kill();
                let _ = child.wait();
                tracing::warn!(pid, %error, "box egress proxy could not be waited on; stopped it");
                return;
            }
        }
        if stop.load(Ordering::SeqCst) {
            watch.listening.store(false, Ordering::SeqCst);
            let _ = child.kill();
            let _ = child.wait();
            tracing::info!(pid, "box egress proxy stopped with the VM");
            return;
        }
        std::thread::sleep(BEP_WATCH_INTERVAL);
    }
}

/// Starts this boot's proxy on `listener`, its log beside it. Logs one
/// info line naming the socket and the pid, or one warn line naming why
/// the boot goes on without the proxy. Once the proxy listens, it gets the
/// box ids `boxes` holds ([`send_live_boxes_on_listening`]).
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn start_bep_proxy(
    listener: &std::path::Path,
    token: &[u8; switch::bep_host::TOKEN_LEN],
    boxes: &crate::box_registry::BoxRegistry,
) -> Option<BepProxy> {
    let Some(binary) = resolve_bep_binary() else {
        tracing::warn!(
            "box egress proxy binary not found beside minvmd; booting without \
             a credentialed lane (set MINVMD_BEP_BIN to the bep binary)"
        );
        return None;
    };
    let log = listener.with_file_name(BEP_LOG_FILE);
    let on_listening = send_live_boxes_on_listening(boxes.clone(), listener);
    match BepProxy::spawn(&binary, listener, token, &log, Some(on_listening)) {
        Ok(proxy) => {
            tracing::info!(
                pid = proxy.pid(),
                sock = %listener.display(),
                log = %log.display(),
                binary = %binary.display(),
                "box egress proxy started"
            );
            Some(proxy)
        }
        Err(error) => {
            tracing::warn!(
                %error,
                binary = %binary.display(),
                "failed to start the box egress proxy; booting without a credentialed lane"
            );
            None
        }
    }
}

/// The box source the peer's pool is partitioned by: [`CredentialedBoxes`] when an acceptor was
/// started at the wire's path, [`switch::bep_host::NoBoxes`] (no row, no share, no socket) when
/// none was.
///
/// A socket in the pool is a lane onto the host for the box whose share holds it.
/// `netcore::row::decide_row` refuses a frame to the proxy's address from a row that declared no
/// credentialed upstream, and the shares follow the same declaration. With no proxy the pool binds
/// nothing, so a box's connection to the proxy's address meets the stack's own reset. The caller
/// passes the acceptor's own `listening` flag, not whether a flag asked for one, so the pool is
/// never partitioned by a path nothing listens on.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn bep_box_source(
    listening: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    table: crate::box_registry::BoxTable,
    attachments: crate::bep_attach::Attachments,
) -> std::sync::Arc<dyn switch::bep_host::BepBoxSource> {
    match listening {
        Some(listening) => std::sync::Arc::new(CredentialedBoxes {
            boxes: crate::box_registry::RegisteredBoxes::new(table.clone(), attachments),
            table,
            listening,
        }),
        None => std::sync::Arc::new(switch::bep_host::NoBoxes),
    }
}

/// The registered box rows that declared a credentialed upstream, while
/// the acceptor listens. The pool polls the addresses every stack turn, so
/// a proxy that starts listening late grows the shares within a turn, and
/// one that exits takes them away.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
struct CredentialedBoxes {
    boxes: crate::box_registry::RegisteredBoxes,
    table: crate::box_registry::BoxTable,
    listening: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl switch::bep_host::BepBoxSource for CredentialedBoxes {
    fn box_switch_addresses(&self) -> Vec<std::net::Ipv4Addr> {
        if !self.listening.load(std::sync::atomic::Ordering::SeqCst) {
            return Vec::new();
        }
        let declared: std::collections::HashSet<std::net::Ipv4Addr> = self
            .table
            .rows()
            .iter()
            .filter(|row| row.declares_credentialed_upstream())
            .map(|row| row.switch_addr())
            .collect();
        self.boxes
            .box_switch_addresses()
            .into_iter()
            .filter(|addr| declared.contains(addr))
            .collect()
    }

    fn box_id_for_source(&self, source: std::net::Ipv4Addr) -> Option<crate::bep_attach::BoxId> {
        // The cohort's address answers the reserved cohort id only while
        // the acceptor listens and a lane member is resident.
        if self.cohort_source() == Some(source) {
            return Some(switch::bep_host::COHORT_BOX_ID);
        }
        self.boxes.box_id_for_source(source)
    }

    fn cohort_source(&self) -> Option<std::net::Ipv4Addr> {
        if !self.listening.load(std::sync::atomic::Ordering::SeqCst) {
            return None;
        }
        self.boxes.cohort_source()
    }
}

/// The default the assignment probes first. It mirrors minimald's `DEFAULT_EGRESS_PROXY_PORT`
/// (`net/proxy.rs`): `minvmd` does not depend on the daemon, so the value is pinned here.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
const NODE_DEFAULT_PROXY_PORT: u16 = 7654;

/// The bind probe refused the port: something holds it on the loopback address
/// the hostname surface is published on, or on the wildcard
/// ([`tcp_bind_probe`]).
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
const SKIP_BIND_REFUSED: &str = "bind refused";

/// A listener answered the connect probe on the loopback address although both
/// binds succeeded: the backstop behind [`tcp_bind_probe`].
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
const SKIP_LOOPBACK_ANSWERING: &str = "a listener is already answering on loopback";

/// Why a candidate the reservation could not take is skipped: another VM's
/// supervisor holds the per-port lock.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
const SKIP_RESERVED_BY_ANOTHER_VM: &str = "another VM's reservation holds it";

/// Why a candidate the node itself binds is skipped, whatever any probe
/// says about it: the node's own daemons hold these ports on every
/// VM-backed boot, so handing one to a VM publishes nothing and moves the
/// port's real holder off a port it never left.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
const SKIP_NODE_RESERVED: &str = "the node reserves it for its own daemons";

/// The ports this node itself reserves, skipped by the draw whether or not anything is bound at
/// them ([`SKIP_NODE_RESERVED`]). The zone answerer's hook port is the one port every VM-backed
/// boot binds on the host. The in-guest defaults (:7654/:7655) are not here: a VM's guest daemons
/// bind them inside the VM, not on the host.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
const NODE_RESERVED_PORTS: &[u16] = &[zoneanswerer::answerer::DEFAULT_ANSWERER_PORT];

/// The mode every ports directory is created with, and the widest mode an
/// existing one may carry: per user, so another user's VMs never hold a
/// claim on this user's reservations.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
const PORTS_DIR_MODE: u32 = 0o700;

/// The directory this user's node-port reservations live in: one per user, so a host's users
/// never arbitrate with each other (the bind probe covers that residual) while a user's own VMs
/// do, by the per-port lock ([`NodePortReservation`]). It is a runtime directory, never a cache
/// or temp directory an OS purges: a purged lock file is a lost reservation, not a released
/// one.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn node_ports_dir() -> Result<std::path::PathBuf> {
    #[cfg(target_os = "macos")]
    let base = std::env::var_os("HOME")
        .map(std::path::PathBuf::from)
        .map(|home| home.join("Library/Application Support/minimal/run"))
        .ok_or_else(|| {
            anyhow::anyhow!("HOME is not set: nowhere to keep node-port reservations")
        })?;
    #[cfg(not(target_os = "macos"))]
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|value| !value.is_empty())
        .map(std::path::PathBuf::from)
        .map(|runtime| runtime.join("minimal"))
        .unwrap_or_else(|| {
            // The fallback lives under the shared, world-writable `/tmp`, so
            // its base is created 0700 and held to the same owner/mode check
            // as the ports dir: another user who pre-created it could
            // otherwise swap the ports dir out from under this one.
            let uid = unsafe { libc::getuid() };
            std::path::PathBuf::from(format!("/tmp/minimal-{uid}"))
        });
    #[cfg(not(target_os = "macos"))]
    let base_is_shared_tmp = std::env::var_os("XDG_RUNTIME_DIR").is_none_or(|v| v.is_empty());
    #[cfg(target_os = "macos")]
    let base_is_shared_tmp = false;
    node_ports_dir_in(&base, base_is_shared_tmp)
}

/// The pure half of [`node_ports_dir`]: makes `base` and its `ports` dir
/// ready and returns the ports dir.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn node_ports_dir_in(
    base: &std::path::Path,
    base_is_shared_tmp: bool,
) -> Result<std::path::PathBuf> {
    use anyhow::Context as _;
    use std::os::unix::fs::DirBuilderExt as _;
    // The base is this user's own runtime dir: created 0700 when absent and tightened to 0700
    // when this user owns it, never refused, because the ports dir carries the claim and is the
    // one the owner/mode check refuses. The zone answerer's interim channel also binds in the
    // base and refuses a dir open to group or other, so a base created under the umask's mode
    // would leave it with no channel. The `/tmp` fallback's base is the exception, created and
    // checked like the ports dir.
    if base_is_shared_tmp {
        create_private_dir(base)?;
    } else if !base.exists() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(PORTS_DIR_MODE)
            .create(base)
            .context("creating the node-port reservation base")?;
    } else {
        // A base created under the umask's mode is tightened to 0700 when this user owns it,
        // so the interim channel binds there. One another user owns is left for the answerer to
        // refuse.
        crate::sock::restrict_owned_dir(base)
            .context("tightening the node-port reservation base")?;
    }
    let ports = base.join("ports");
    create_private_dir(&ports)?;
    Ok(ports)
}

/// Creates `dir` with [`PORTS_DIR_MODE`], or — when it already exists —
/// refuses it unless this user owns it and its mode is no wider
/// ([`verify_ports_dir`]).
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn create_private_dir(dir: &std::path::Path) -> Result<()> {
    use anyhow::Context as _;
    use std::os::unix::fs::DirBuilderExt as _;
    match std::fs::DirBuilder::new().mode(PORTS_DIR_MODE).create(dir) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => verify_ports_dir(dir),
        Err(error) => Err(error).with_context(|| {
            format!(
                "creating the node-port reservation directory {}",
                dir.display()
            )
        }),
    }
}

/// A ports directory that already exists is usable only when this user owns it and it is no
/// wider than [`PORTS_DIR_MODE`]: otherwise anyone could take or watch a claim on this user's
/// VMs' ports. The lock files are never unlinked, since a stale file holds nothing and the lock
/// is the advisory lock on it, so the directory's hygiene is the whole question.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn verify_ports_dir(ports: &std::path::Path) -> Result<()> {
    use anyhow::{Context as _, bail};
    use std::os::unix::fs::PermissionsExt as _;
    let metadata = std::fs::metadata(ports).with_context(|| {
        format!(
            "inspecting the node-port reservation directory {}",
            ports.display()
        )
    })?;
    if !metadata.is_dir() {
        bail!(
            "the node-port reservation directory {} exists and is not a directory",
            ports.display()
        );
    }
    let mode = metadata.permissions().mode() & 0o777;
    if mode & !PORTS_DIR_MODE != 0 {
        bail!(
            "the node-port reservation directory {} has mode {mode:o}, wider than {:o}: \
             refusing to share reservations through it",
            ports.display(),
            PORTS_DIR_MODE
        );
    }
    use std::os::unix::fs::MetadataExt as _;
    if metadata.uid() != unsafe { libc::getuid() } {
        bail!(
            "the node-port reservation directory {} is owned by another user (uid {}): \
             refusing to share reservations through it",
            ports.display(),
            metadata.uid()
        );
    }
    Ok(())
}

/// The host-wide reservation on one node port: an exclusive advisory lock on the port's file in
/// this user's ports directory ([`node_ports_dir`]), held as an open file description for the
/// VM's life. The kernel releases it when the supervisor stops the VM, exits or crashes. The file
/// is never unlinked, so a leftover from a dead supervisor holds nothing and the next boot's
/// `flock` takes it.
///
/// `flock`, not `fcntl`: a `flock` is held by the open file description, so two supervisors (two
/// processes, or two threads in one process during a redraw) contend for it, while an `fcntl`
/// record lock would not arbitrate two opens by the same process.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
#[derive(Debug)]
pub(crate) struct NodePortReservation {
    _lock: std::fs::File,
}

#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
impl NodePortReservation {
    /// Take the port's reservation. `Ok(None)` is the loud skip: another
    /// supervisor of this user holds the port — a VM this host is already
    /// running, or one that died mid-redraw — so the caller logs the skip
    /// ([`SKIP_RESERVED_BY_ANOTHER_VM`]) and draws its next candidate.
    #[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
    fn take(dir: &std::path::Path, port: u16) -> Result<Option<Self>> {
        use anyhow::Context as _;
        use std::os::fd::AsRawFd as _;
        let path = dir.join(format!("{port}.lock"));
        let _lock = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&path)
            .with_context(|| {
                format!("opening the node-port reservation file {}", path.display())
            })?;
        match unsafe { libc::flock(_lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } {
            0 => Ok(Some(Self { _lock })),
            _ if std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock => {
                Ok(None)
            }
            _ => Err(std::io::Error::last_os_error()).with_context(|| {
                format!("reserving the node port {port} through {}", path.display())
            }),
        }
    }
}

/// One node-port candidate's verdict ([`check_candidate`]): free — and its
/// reservation taken — skipped with the reason a candidate log line
/// carries, or the probe's own failure, which no candidate can be blamed
/// for.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
enum CandidateCheck {
    Free(NodePortReservation),
    Skip(&'static str),
    Error(anyhow::Error),
}

/// Checks one node-port candidate and, when it passes, takes its reservation: the node-reserved
/// set first ([`NODE_RESERVED_PORTS`]), then the probes (the bind on the published address with
/// the wildcard as the extra holder check, then for TCP the connect probe, since a UDP socket never
/// accepts a connection), and the reservation last. Taking the reservation inside the check makes
/// the draw atomic: the `flock` is the arbiter two concurrent boots race for.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn check_candidate(
    dir: &std::path::Path,
    port: u16,
    udp: bool,
    probe: &dyn Fn(u16) -> std::io::Result<u16>,
) -> CandidateCheck {
    let verdict = candidate_verdict(dir, port, udp, probe);
    match &verdict {
        CandidateCheck::Free(_) => log_reserved_candidate(port),
        CandidateCheck::Skip(reason) => log_skipped_candidate(port, reason),
        CandidateCheck::Error(_) => {}
    }
    verdict
}

/// [`check_candidate`]'s checks, in the same order, with no log line: the
/// reclaim watcher runs them on every probe ([`proxy_reclaim_check`]).
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn candidate_verdict(
    dir: &std::path::Path,
    port: u16,
    udp: bool,
    probe: &dyn Fn(u16) -> std::io::Result<u16>,
) -> CandidateCheck {
    use std::io::ErrorKind::AddrInUse;
    if NODE_RESERVED_PORTS.contains(&port) {
        return CandidateCheck::Skip(SKIP_NODE_RESERVED);
    }
    let refused = match probe(port) {
        Err(error) if error.kind() == AddrInUse => Some(SKIP_BIND_REFUSED),
        Err(error) => {
            return CandidateCheck::Error(
                anyhow::Error::from(error).context("probing a node-port candidate"),
            );
        }
        Ok(_) if udp => None,
        Ok(_) if loopback_answers(port) => Some(SKIP_LOOPBACK_ANSWERING),
        Ok(_) => None,
    };
    if let Some(reason) = refused {
        return CandidateCheck::Skip(reason);
    }
    match NodePortReservation::take(dir, port) {
        Ok(Some(reservation)) => CandidateCheck::Free(reservation),
        Ok(None) => CandidateCheck::Skip(SKIP_RESERVED_BY_ANOTHER_VM),
        Err(error) => CandidateCheck::Error(error),
    }
}

/// One line per skipped candidate: the port and the reason, so the log says every port a start
/// considered and why it moved on.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn log_skipped_candidate(port: u16, reason: &'static str) {
    tracing::info!(
        candidate_port = port,
        skip_reason = reason,
        "skipped a node-port candidate"
    );
}

/// One line per reserved node port: the port the supervisor holds the
/// reservation on for the VM's life, released by the kernel when the VM's
/// supervisor stops, exits or crashes.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn log_reserved_candidate(port: u16) {
    tracing::info!(reserved_port = port, "reserved the node port");
}

/// One node port's assignment: the port handed to the guest, the port preferred, and when they
/// differ, which check refused the preferred one. The assignment owns the port's reservation: the
/// supervisor holds it for the VM's life and the kernel releases it when the supervisor stops,
/// exits or crashes.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
#[derive(Debug)]
struct NodePortAssignment {
    /// The port handed to the guest: the value every consumer binds.
    port: u16,
    /// The port the assignment preferred: the default probed first, or the
    /// operator's pin.
    preferred: u16,
    /// Why `preferred` was not handed, when it was not.
    skipped: Option<&'static str>,
    /// Whether the port came from the operator's pin rather than the draw:
    /// a configured port never redraws, so a publish that finds the
    /// port taken starts the VM with its proxy down, and the held-port
    /// watcher publishes the port once it frees.
    configured: bool,
    /// The host-wide reservation this supervisor holds on `port` for the VM's life
    /// ([`NodePortReservation`]). Dropping the assignment releases it. `None` for a pin that
    /// another program or VM held at the start: the held-port watcher takes the reservation when
    /// the port frees. A start that brings the VM up with its proxy down drops it too, so the
    /// watcher's own check can take it ([`proxy_reclaim_check`]).
    reservation: Option<NodePortReservation>,
}

/// Assigns the node's hostname-proxy TCP port. The operator's override
/// ([`crate::vm::NODE_PROXY_PORT_ENV`]) wins over the draw. The one resolved port is what both the
/// guest handoff and the node row's publish are written from. The assignment logs one line
/// ([`log_node_port_assignment`]) and one line per skipped candidate ([`log_skipped_candidate`]).
/// The zone answerer's port is not the node's to hand: the host answerer serves the zone, so a
/// handed answerer port would have nothing behind it.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn assign_node_proxy_port(dir: &std::path::Path) -> Result<NodePortAssignment> {
    assign_node_proxy_port_from(dir, NODE_DEFAULT_PROXY_PORT)
}

/// [`assign_node_proxy_port`] with the preferred port passed in. The
/// supervisor passes [`NODE_DEFAULT_PROXY_PORT`]; a unit test passes a port
/// it holds itself, so the draw never binds or dials the host's real 7654,
/// which a running daemon or a session e2e beside the test may own.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn assign_node_proxy_port_from(
    dir: &std::path::Path,
    preferred: u16,
) -> Result<NodePortAssignment> {
    let proxy = match node_port_override(crate::vm::NODE_PROXY_PORT_ENV)? {
        Some(proxy) => configured_node_port(dir, proxy)?,
        None => assign_node_port(dir, preferred, false)?,
    };
    log_node_port_assignment(&proxy);
    Ok(proxy)
}

/// The operator's pin: probed and reserved like a drawn port, but never redrawn, because a start
/// that moved the surface would publish a port the operator did not pin. A pin that another
/// program or VM holds does not fail the start: the guest is handed the pin, its publish is
/// refused, and the VM starts with its proxy down until the held-port watcher publishes it. A pin
/// on a port the node keeps for its own daemons can never serve, so it fails the start.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn configured_node_port(dir: &std::path::Path, port: u16) -> Result<NodePortAssignment> {
    let probe = node_port_probe(false);
    match check_candidate(dir, port, false, &probe) {
        CandidateCheck::Free(reservation) => Ok(NodePortAssignment {
            port,
            preferred: port,
            skipped: None,
            configured: true,
            reservation: Some(reservation),
        }),
        CandidateCheck::Skip(SKIP_NODE_RESERVED) => Err(anyhow::anyhow!(
            "{} is set to {port}, a port Minimal keeps for its DNS service. Set {} to \
             another port, or unset it",
            crate::vm::NODE_PROXY_PORT_ENV,
            crate::vm::NODE_PROXY_PORT_ENV
        )),
        CandidateCheck::Skip(reason) => {
            // Held now: the start goes on without the reservation, and the
            // publish decision below records the proxy down.
            tracing::info!(
                port,
                skip_reason = reason,
                "the configured hostname proxy port is held; the VM starts on it anyway"
            );
            Ok(NodePortAssignment {
                port,
                preferred: port,
                skipped: None,
                configured: true,
                reservation: None,
            })
        }
        CandidateCheck::Error(error) => {
            Err(error.context("assigning the configured hostname-proxy port"))
        }
    }
}

/// Who listens on `port` on this host — its pid, and the holder as
/// `pid <pid> (<exe>)` — when the host lets this user see it: the
/// start failure names the holder so the operator knows what to free, and
/// the publish watch matches the pid against the processes this supervisor
/// spawned. `None` when no visible process holds it — a listener of another
/// user, or a host this cannot read.
#[cfg(target_os = "linux")]
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn port_holder(port: u16) -> Option<(u32, String)> {
    port_holder_with(std::path::Path::new("/proc"), port)
}

/// [`port_holder`] read from the procfs mounted at `proc`: a root it cannot
/// read names no holder, so a host this cannot read is `None` — the
/// unnamed holder the publish watch takes as unknown, never as foreign.
#[cfg(target_os = "linux")]
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn port_holder_with(proc: &std::path::Path, port: u16) -> Option<(u32, String)> {
    let pid = switch::sockets::tcp_loopback_listener_holder(proc, port)?;
    let dir = proc.join(pid.to_string());
    let exe = std::fs::read_link(dir.join("exe"))
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .or_else(|| {
            std::fs::read_to_string(dir.join("comm"))
                .ok()
                .map(|c| c.trim().to_string())
        });
    Some((
        pid,
        match exe {
            Some(exe) => format!("pid {pid} ({exe})"),
            None => format!("pid {pid}"),
        },
    ))
}

/// Who listens on `port` on this host (see the Linux twin): macOS has no
/// procfs, so `lsof` answers, for the processes this user may see.
#[cfg(target_os = "macos")]
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn port_holder(port: u16) -> Option<(u32, String)> {
    port_holder_with(std::path::Path::new("/usr/sbin/lsof"), port)
}

/// [`port_holder`] asked of the `lsof` at `lsof`: one that is missing or
/// fails names no holder, so the tool's failure is `None` — the unnamed
/// holder the publish watch takes as unknown, never as foreign.
#[cfg(target_os = "macos")]
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn port_holder_with(lsof: &std::path::Path, port: u16) -> Option<(u32, String)> {
    let output = std::process::Command::new(lsof)
        .args(["-nP", &format!("-iTCP:{port}"), "-sTCP:LISTEN", "-Fpc"])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    lsof_holder(&String::from_utf8_lossy(&output.stdout))
}

/// The first process in `lsof -Fpc` output: its pid, and the holder as
/// `pid <pid> (<command>)`.
#[cfg(target_os = "macos")]
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn lsof_holder(output: &str) -> Option<(u32, String)> {
    let mut pid = None;
    for line in output.lines() {
        if let Some(p) = line.strip_prefix('p') {
            pid = p.parse::<u32>().ok();
        } else if let (Some(command), Some(p)) = (line.strip_prefix('c'), pid) {
            return Some((p, format!("pid {p} ({command})")));
        }
    }
    pid.map(|p| (p, format!("pid {p}")))
}

/// No way to name a holder on this host.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn port_holder(_port: u16) -> Option<(u32, String)> {
    None
}

/// The assignment's one line, written by the hostname proxy's own log
/// ([`crate::net::proxy_reclaim::log_proxy_port_assignment`]): info when the start took the
/// preferred port, warn when it skipped it. A refusal because something holds the port names that
/// holder's pid and executable.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn log_node_port_assignment(assigned: &NodePortAssignment) {
    // The holder is looked up only for the bind-refused skip. Another skip is not a holder
    // question, and a configured port never reaches here.
    let port_holder = (assigned.skipped == Some(SKIP_BIND_REFUSED))
        .then(|| port_holder(assigned.preferred))
        .flatten()
        .map(|(_, holder)| holder);
    crate::net::proxy_reclaim::log_proxy_port_assignment(
        &crate::net::proxy_reclaim::AssignmentLine {
            preferred: assigned.preferred,
            port: assigned.port,
            configured: assigned.configured,
            skip_reason: assigned.skipped,
            port_holder,
        },
    );
}

/// Runs the checks the assignment holds the preferred port to ([`candidate_verdict`]) and returns
/// the port's reservation when they pass. It logs nothing, because the watcher runs it on every
/// probe while the port stays held.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
pub(crate) fn proxy_reclaim_check(
    dir: std::path::PathBuf,
) -> impl FnMut(u16) -> Option<NodePortReservation> + Send + 'static {
    move |port| {
        let probe = node_port_probe(false);
        match candidate_verdict(&dir, port, false, &probe) {
            CandidateCheck::Free(reservation) => Some(reservation),
            CandidateCheck::Skip(_) | CandidateCheck::Error(_) => None,
        }
    }
}

/// Asks the switch at `switch_sock` to listen on `127.0.0.1:<preferred>` and forward to the guest
/// proxy at `node`'s `<substitute>` port.
///
/// The forward is noted in the egress gate's publish ledger before the expose, so the gate tracks
/// the forward's connections from the first one. A gate that is not running, or a ledger that
/// refuses the note, publishes nothing. The switch's `proxy already running` answer counts as
/// success only when the ledger already held this same forward. A note this attempt made is
/// forgotten before the attempt returns when the switch refuses the expose, or when the switch
/// socket does not accept the connection, because then the switch never saw the request.
///
/// An expose that was sent and went unanswered may still bind the listener later. An attempt that
/// made the note then asks the switch to close the listener, and the note goes only when the switch
/// answers that it closed one. Any other answer leaves the note, because the expose may still be in
/// flight. The next attempt finds the note already held, so its expose either binds the listener or
/// takes the switch's `proxy already running` answer as this forward. An attempt that found the
/// forward already noted leaves the switch and the ledger alone, because that listener may be a
/// live forward from an earlier publish.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
pub(crate) fn proxy_reclaim_publisher(
    switch_sock: std::path::PathBuf,
    node: std::net::Ipv4Addr,
    table: crate::box_registry::BoxTable,
) -> impl FnMut(u16, u16) -> Result<(), String> + Send + 'static {
    move |preferred, substitute| {
        let listener = std::net::Ipv4Addr::LOCALHOST;
        let ledger = table
            .mirror_ledger()
            .ok_or_else(|| "the egress gate is not running".to_string())?;
        let noted = ledger
            .note_forward(listener, preferred, node, substitute)
            .map_err(|refused| refused.to_string())?;
        let body = format!(
            r#"{{"local":"{listener}:{preferred}","remote":"{node}:{substitute}","protocol":"tcp"}}"#
        );
        let switch = match std::os::unix::net::UnixStream::connect(&switch_sock) {
            Ok(switch) => switch,
            Err(error) => {
                if noted {
                    ledger.forget_bind(listener, preferred, node);
                }
                return Err(format!("the switch did not take the expose: {error}"));
            }
        };
        let (result, forget) = match exchange_switch_forwarder(switch, "expose", &body) {
            Ok((status, _)) if (200..300).contains(&status) => (Ok(()), false),
            Ok((500, answer)) if answer.trim() == SWITCH_ALREADY_BOUND && !noted => (Ok(()), false),
            Ok((status, answer)) => (
                Err(format!(
                    "the switch answered the expose with HTTP {status}: {:?}",
                    answer.trim()
                )),
                noted,
            ),
            Err(error) => (
                Err(format!("the expose went unanswered: {error}")),
                noted && proxy_reclaim_retract(&switch_sock, listener, preferred),
            ),
        };
        if forget {
            ledger.forget_bind(listener, preferred, node);
        }
        result
    }
}

/// Asks the switch at `switch_sock` to close the listener at `listener:port` after an expose went
/// unanswered. Returns whether the switch answered that it closed a listener there, which is when
/// the ledger's note for it can go. A `proxy not found` answer does not count, because the
/// unanswered expose may not have reached the switch's handler yet. Neither does a failure or a
/// retraction that also goes unanswered, so the note stays and the gate keeps tracking whatever the
/// switch may serve.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn proxy_reclaim_retract(
    switch_sock: &std::path::Path,
    listener: std::net::Ipv4Addr,
    port: u16,
) -> bool {
    let body = format!(r#"{{"local":"{listener}:{port}","protocol":"tcp"}}"#);
    match post_switch_forwarder(switch_sock, "unexpose", &body) {
        Ok((status, _)) => (200..300).contains(&status),
        Err(_) => false,
    }
}

/// Reads one operator override for a node port from the environment. `Ok(None)` when the variable
/// is absent. A value that does not parse, or is `0`, is an error naming the variable and the
/// value, because falling back to selection would publish a different pair than the one the
/// operator pinned.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn node_port_override(name: &'static str) -> Result<Option<u16>> {
    let Some(raw) = std::env::var(name).ok() else {
        return Ok(None);
    };
    match raw.trim().parse::<u16>() {
        Ok(0) => Err(anyhow::anyhow!(
            "environment variable {name} carries {raw:?}: 0 is not a port to pin; \
             unset the variable to let the assignment pick one"
        )),
        Ok(port) => Ok(Some(port)),
        Err(_) => Err(anyhow::anyhow!(
            "environment variable {name} carries {raw:?}, which is not a port"
        )),
    }
}

/// How long [`loopback_answers`] waits before deciding no listener is answering. A loopback connect
/// settles at once, so this only keeps a pathological host from stalling a boot.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
const LOOPBACK_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(500);

/// Whether a listener accepts a connection on the loopback address at `port`.
///
/// A completed connection means a live listener, because the kernel completes the handshake for a
/// listening socket before the process behind it accepts. The connection is closed as soon as it
/// is made. A refusal or the timeout means nothing is answering there.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn loopback_answers(port: u16) -> bool {
    std::net::TcpStream::connect_timeout(
        &std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port)),
        LOOPBACK_PROBE_TIMEOUT,
    )
    .is_ok()
}

/// Assigns one node port: the preferred one when it passes [`check_candidate`], otherwise one from
/// [`fallback_port`]. The probe releases its socket, so another process can take the port before
/// the guest binds it. Taking the reservation on a passing candidate keeps two VMs booting at the
/// same moment from drawing the same port: the `flock` is the arbiter, and the loser skips, logs
/// the reason, and draws again.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn assign_node_port(
    dir: &std::path::Path,
    preferred: u16,
    udp: bool,
) -> Result<NodePortAssignment> {
    use anyhow::Context as _;
    let probe = node_port_probe(udp);
    let skipped = match check_candidate(dir, preferred, udp, &probe) {
        CandidateCheck::Free(reservation) => {
            return Ok(NodePortAssignment {
                port: preferred,
                preferred,
                skipped: None,
                configured: false,
                reservation: Some(reservation),
            });
        }
        CandidateCheck::Skip(reason) => Some(reason),
        CandidateCheck::Error(error) => {
            return Err(error).context("probing the node's default port");
        }
    };
    let (port, reservation) = fallback_port(dir, || probe(0), udp)?;
    Ok(NodePortAssignment {
        port,
        preferred,
        skipped,
        configured: false,
        reservation: Some(reservation),
    })
}

/// The wildcard bind for UDP, or [`tcp_bind_probe`] for TCP. A `port` of 0 is the OS's own draw,
/// and the probe returns its number.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn node_port_probe(udp: bool) -> impl Fn(u16) -> std::io::Result<u16> {
    move |port| {
        if udp {
            let socket = std::net::UdpSocket::bind(("0.0.0.0", port))?;
            Ok(socket.local_addr()?.port())
        } else {
            tcp_bind_probe(port)
        }
    }
}

/// Binds `127.0.0.1:<port>`, then the wildcard at the same port, releasing each socket before the
/// next bind, and returns the port (the OS's draw when `port` is 0). Either bind refusing is
/// `AddrInUse`.
///
/// Both binds are needed on macOS. std sets `SO_REUSEADDR`, and there that flag lets a wildcard
/// bind succeed over a listener on `127.0.0.1:<port>`, and a loopback bind succeed over a wildcard
/// listener. It never lets a bind succeed over a listener on its own exact address. On Linux either
/// bind alone refuses both shapes. The flag stays set, because without it a `TIME_WAIT` connection
/// left by a stopped VM refuses the bind on both hosts.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn tcp_bind_probe(port: u16) -> std::io::Result<u16> {
    let loopback = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port))?;
    let port = loopback.local_addr()?.port();
    drop(loopback);
    std::net::TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, port))?;
    Ok(port)
}

/// How many candidates [`fallback_port`] draws before giving up. The OS draws from the ephemeral
/// range, so a candidate already served on loopback is rare. The bound only guards a pathological
/// host.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
const FALLBACK_PORT_ATTEMPTS: usize = 8;

/// Draws OS-assigned candidates until one passes [`check_candidate`], and returns it with its
/// reservation. The OS draws under the same `SO_REUSEADDR` semantics as the wildcard bind, so on
/// macOS it can return a port another VM's hostname surface already serves on loopback. A refused
/// candidate is logged and released. A host whose every draw is refused fails the boot naming the
/// conflict.
///
/// `next` is the candidate source so tests can supply a known sequence. Production passes the
/// port-0 bind.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn fallback_port(
    dir: &std::path::Path,
    mut next: impl FnMut() -> std::io::Result<u16>,
    udp: bool,
) -> Result<(u16, NodePortReservation)> {
    use anyhow::Context as _;
    let probe = node_port_probe(udp);
    for _ in 0..FALLBACK_PORT_ATTEMPTS {
        let port = match next() {
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => continue,
            drawn => drawn
                .context("the node's default port is held and no OS-assigned port is available")?,
        };
        match check_candidate(dir, port, udp, &probe) {
            CandidateCheck::Free(reservation) => return Ok((port, reservation)),
            CandidateCheck::Skip(_) => continue,
            CandidateCheck::Error(error) => return Err(error),
        }
    }
    Err(anyhow::anyhow!(
        "no OS-assigned port is free: every one of the {FALLBACK_PORT_ATTEMPTS} \
         candidates drawn is already held or answering on loopback"
    ))
}

/// The first line of the guest's terminal publish refusal, followed by the port that could not be
/// published. Must equal minimald's `PROXY_PORT_HELD_BEACON`.
#[cfg(any(minvmd_libkrun, test))]
const PROXY_PORT_HELD_LINE: &str = "PROXY_PORT_HELD";

/// The first line of the guest's publish report, followed by the port that is serving. Must equal
/// minimald's `PROXY_SERVING_BEACON`.
#[cfg(any(minvmd_libkrun, test))]
const PROXY_SERVING_LINE: &str = "PROXY_SERVING";

/// One classified marker-socket connection: the boot beacon or a guest publish report. A report's
/// generation is `None` from a guest too old to echo one.
#[cfg(any(minvmd_libkrun, test))]
#[derive(Debug, PartialEq, Eq)]
enum MarkerEvent {
    Beacon(Result<crate::cmd::BootBeacon, String>),
    ProxyServing(u16, Option<u64>),
    /// The guest's publish was refused for address-in-use and it has stopped retrying.
    ProxyPortHeld(u16, Option<u64>),
}

#[cfg(any(minvmd_libkrun, test))]
impl MarkerEvent {
    fn is_straggler_for(&self, boot_generation: u64, after_ready: bool) -> bool {
        match self {
            Self::Beacon(..) => false,
            Self::ProxyServing(_, reported) | Self::ProxyPortHeld(_, reported) => {
                report_fate(*reported, boot_generation, after_ready) == ReportFate::Straggler
            }
        }
    }
}

#[cfg(any(minvmd_libkrun, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReportFate {
    Keep,
    Straggler,
}

/// Decides whose report this is by the generation the guest echoed. The port cannot tell, because
/// a killed boot and the next one are often handed the same port, while the generation is drawn
/// fresh for every boot. Nothing in the marker channel orders a report after the beacon, so this
/// boot's generation is kept before or after READY. A report with no generation comes from a guest
/// too old to echo one: it is a straggler before READY and kept after it, as that guest expects.
#[cfg(any(minvmd_libkrun, test))]
fn report_fate(reported: Option<u64>, boot_generation: u64, after_ready: bool) -> ReportFate {
    match reported {
        Some(generation) if generation == boot_generation => ReportFate::Keep,
        Some(_) => ReportFate::Straggler,
        None if after_ready => ReportFate::Keep,
        None => ReportFate::Straggler,
    }
}

/// Draws a publish generation for one boot. It is a discriminator, not a secret. `RandomState`
/// seeds from the OS's randomness, and the pid and clock folded in keep two supervisors apart even
/// if their seeds met.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn draw_publish_generation() -> u64 {
    use std::hash::{BuildHasher as _, Hasher as _};
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u32(std::process::id());
    hasher.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
    );
    hasher.finish()
}

/// Binds the box-registration control socket at `control_sock_path` and the guest report door
/// beside it, and returns the control accept loop's handle and the env pair the VMM child
/// registers the door's vsock port from. Either bind failing is a startup error naming the socket
/// and the cause, because a boot without its doors has no degraded mode.
#[cfg_attr(
    not(minvmd_libkrun),
    allow(
        dead_code,
        reason = "only the libkrun boot loop binds the doors, so every other \
                  target compiles them unreached"
    )
)]
fn bind_box_doors(
    control_sock_path: &std::path::Path,
    boxes: &crate::box_registry::BoxRegistry,
    answerer: &zoneanswerer::answerer::AnswererStatus,
    proxy_publish: &crate::control::ProxyPublishStatus,
    bep_listening: &crate::control::BepListening,
) -> Result<(
    std::thread::JoinHandle<()>,
    (&'static str, std::path::PathBuf),
)> {
    use anyhow::Context as _;
    let control = crate::control::spawn(
        control_sock_path.to_path_buf(),
        boxes.clone(),
        answerer.clone(),
        proxy_publish.clone(),
    )
    .with_context(|| {
        format!(
            "binding the box-registration control socket at {}; own-address boxes cannot \
             register without it",
            control_sock_path.display()
        )
    })?;
    let guest_report_door = guest_report_door_env(
        control_sock_path,
        boxes,
        answerer,
        proxy_publish,
        bep_listening,
    )
    .with_context(|| {
        format!(
            "binding the guest report door at {}",
            control_sock_path
                .with_file_name(crate::control::GUEST_CONTROL_SOCK_FILE)
                .display()
        )
    })?;
    Ok((control, guest_report_door))
}

/// Binds the guest report door beside `control_sock_path` and returns the env pair the VMM child
/// registers the door's vsock port from ([`minimald_rpc::VM_HOST_BOX_REPORT_PORT`]). A bind failure
/// returns no env, so no boot bridges a door it did not bind.
#[cfg_attr(
    not(minvmd_libkrun),
    allow(
        dead_code,
        reason = "only the libkrun boot loop reaches the door's bind, so every other \
                  target compiles it unreached"
    )
)]
fn guest_report_door_env(
    control_sock_path: &std::path::Path,
    boxes: &crate::box_registry::BoxRegistry,
    answerer: &zoneanswerer::answerer::AnswererStatus,
    proxy_publish: &crate::control::ProxyPublishStatus,
    bep_listening: &crate::control::BepListening,
) -> std::io::Result<(&'static str, std::path::PathBuf)> {
    let door = crate::control::spawn_guest_reports_door_with_proxy(
        control_sock_path,
        boxes.clone(),
        answerer.clone(),
        proxy_publish.clone(),
        bep_listening.clone(),
    )?;
    Ok((crate::control::GUEST_REPORT_SOCK_ENV, door))
}

/// Parses a publish report's verb, port and generation. An empty generation, as a guest too old to
/// echo one leaves, is `None`. The result is `None` overall for an unknown verb, a bad port or a
/// bad generation.
#[cfg(any(minvmd_libkrun, test))]
fn parse_publish_report(verb: &str, port: &str, generation: &str) -> Option<MarkerEvent> {
    let port = port.trim().parse::<u16>().ok()?;
    let generation = match generation.trim() {
        "" => None,
        raw => Some(raw.parse::<u64>().ok()?),
    };
    match verb.trim() {
        PROXY_PORT_HELD_LINE => Some(MarkerEvent::ProxyPortHeld(port, generation)),
        PROXY_SERVING_LINE => Some(MarkerEvent::ProxyServing(port, generation)),
        _ => None,
    }
}

/// The marker socket's file, removed when the supervisor exits by any path.
#[cfg(minvmd_libkrun)]
struct MarkerSocketFile(std::path::PathBuf);

#[cfg(minvmd_libkrun)]
impl Drop for MarkerSocketFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Accepts on the marker socket for the supervisor's life and sends each connection's
/// [`MarkerEvent`] on the returned channel. A report that does not parse is warned and dropped.
#[cfg(minvmd_libkrun)]
fn spawn_marker_gate(
    listener: std::os::unix::net::UnixListener,
    known_hosts_path: std::path::PathBuf,
) -> std::sync::mpsc::Receiver<MarkerEvent> {
    let (events, events_rx) = std::sync::mpsc::channel::<MarkerEvent>();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else {
                return;
            };
            let event =
                classify_marker_connection(&mut std::io::BufReader::new(stream), &known_hosts_path);
            match event {
                Some(event) => {
                    if events.send(event).is_err() {
                        return;
                    }
                }
                None => continue,
            }
        }
    });
    events_rx
}

/// Classifies one marker connection by peeking its first line, because
/// [`crate::cmd::read_ready_beacon`] reads the beacon's first line itself. A publish report
/// consumes its lines here ([`parse_publish_report`]), and anything else is handed to the beacon
/// reader whole. `None` is a report that did not parse, warned and dropped.
#[cfg(minvmd_libkrun)]
fn classify_marker_connection(
    reader: &mut std::io::BufReader<std::os::unix::net::UnixStream>,
    known_hosts_path: &std::path::Path,
) -> Option<MarkerEvent> {
    use std::io::BufRead as _;
    let peeked = reader.fill_buf().ok()?;
    if peeked.starts_with(PROXY_PORT_HELD_LINE.as_bytes())
        || peeked.starts_with(PROXY_SERVING_LINE.as_bytes())
    {
        let mut verb = String::new();
        let mut port = String::new();
        let mut generation = String::new();
        let _ = reader.read_line(&mut verb);
        let _ = reader.read_line(&mut port);
        // The guest half-closes after its report, so an older guest's
        // two-line report ends here at EOF with the line left empty.
        let _ = reader.read_line(&mut generation);
        let event = parse_publish_report(&verb, &port, &generation);
        if event.is_none() {
            tracing::warn!(
                verb = verb.trim(),
                port = port.trim(),
                generation = generation.trim(),
                "a malformed publish report arrived on the marker socket; ignoring it"
            );
        }
        event
    } else {
        Some(MarkerEvent::Beacon(crate::cmd::read_ready_beacon(
            reader,
            known_hosts_path,
        )))
    }
}

/// Waits up to `ready_timeout` for this boot's READY beacon and returns this boot's own publish
/// report when it arrived first ([`report_fate`]). Any other boot's report is skipped with a line.
/// The wait ends early when `vmm_exit` reports that the VMM child has ended.
#[cfg(minvmd_libkrun)]
fn wait_boot_beacon(
    events: &std::sync::mpsc::Receiver<MarkerEvent>,
    ready_timeout: std::time::Duration,
    boot_generation: u64,
    volume_path: &std::path::Path,
    volume_preexisted: bool,
    vmm_exit: impl FnMut() -> Option<std::process::ExitStatus>,
) -> Result<Option<crate::control::GuestPublish>> {
    let BootBeaconWait {
        beacon,
        early_report,
    } = await_boot_beacon(events, ready_timeout, boot_generation, vmm_exit).map_err(|ended| {
        crate::cmd::no_beacon_error(&ended, ready_timeout, &crate::cmd::boot_log_path())
    })?;
    match beacon {
        Ok(crate::cmd::BootBeacon::Ready) => Ok(early_report),
        Ok(crate::cmd::BootBeacon::MountFailed { reason }) => Err(crate::cmd::mount_failed_error(
            &reason,
            volume_path,
            volume_preexisted,
        )),
        Ok(crate::cmd::BootBeacon::StateRefused { reason }) => {
            Err(crate::cmd::state_refused_error(&reason, volume_path))
        }
        Err(e) => Err(anyhow::anyhow!("boot failed: {e}")),
    }
}

/// The beacon [`await_boot_beacon`] read, and this boot's own publish report when it arrived
/// first.
#[cfg(any(minvmd_libkrun, test))]
#[derive(Debug)]
struct BootBeaconWait {
    beacon: Result<crate::cmd::BootBeacon, String>,
    early_report: Option<crate::control::GuestPublish>,
}

/// Reads events until the beacon, keeping the first report this boot sent ([`report_fate`]) and
/// skipping every straggler. `Err` when the bound expires or the VMM child ends first.
#[cfg(any(minvmd_libkrun, test))]
fn await_boot_beacon(
    events: &std::sync::mpsc::Receiver<MarkerEvent>,
    ready_timeout: std::time::Duration,
    boot_generation: u64,
    mut vmm_exit: impl FnMut() -> Option<std::process::ExitStatus>,
) -> Result<BootBeaconWait, crate::cmd::NoBeacon> {
    let deadline = std::time::Instant::now() + ready_timeout;
    let mut early_report = None;
    loop {
        match crate::cmd::recv_until_vmm_exit(events, deadline, &mut vmm_exit)? {
            MarkerEvent::Beacon(beacon) => {
                return Ok(BootBeaconWait {
                    beacon,
                    early_report,
                });
            }
            event if event.is_straggler_for(boot_generation, false) => {
                log_straggler(
                    &event,
                    boot_generation,
                    "while waiting for the READY marker",
                );
            }
            event => {
                if early_report.is_none() {
                    early_report = publish_report_of(event, boot_generation);
                }
            }
        }
    }
}

/// Logs a dropped straggler report with its port, its generation and this boot's generation.
#[cfg(any(minvmd_libkrun, test))]
fn log_straggler(event: &MarkerEvent, boot_generation: u64, when: &str) {
    if let MarkerEvent::ProxyServing(port, reported) | MarkerEvent::ProxyPortHeld(port, reported) =
        event
    {
        tracing::warn!(
            port,
            report_generation = %report_generation_field(*reported),
            boot_generation,
            when,
            "skipped a publish report another boot sent"
        );
    }
}

/// A report without a generation logs as `absent`, a word and not a number, so it cannot pass for
/// one.
#[cfg(any(minvmd_libkrun, test))]
fn report_generation_field(reported: Option<u64>) -> String {
    reported.map_or_else(|| "absent".to_owned(), |generation| generation.to_string())
}

/// Re-probes a kept publish report host-side and logs the result beside both generations, so the
/// log shows what the supervisor checked and not only what the guest claimed. `None` for a beacon.
#[cfg(any(minvmd_libkrun, test))]
fn publish_report_of(
    event: MarkerEvent,
    boot_generation: u64,
) -> Option<crate::control::GuestPublish> {
    match event {
        MarkerEvent::ProxyServing(published, reported) => {
            tracing::info!(
                port = published,
                port_answers = loopback_answers(published),
                report_generation = %report_generation_field(reported),
                boot_generation,
                "the guest published the hostname proxy; re-probed the port"
            );
            Some(crate::control::GuestPublish::Serving { port: published })
        }
        MarkerEvent::ProxyPortHeld(held, reported) => {
            tracing::info!(
                port = held,
                port_answers = loopback_answers(held),
                report_generation = %report_generation_field(reported),
                boot_generation,
                "the guest's publish was refused for address-in-use; re-probed the port"
            );
            Some(crate::control::GuestPublish::PortHeld { port: held })
        }
        MarkerEvent::Beacon(..) => None,
    }
}

/// How long the supervisor waits for the guest's publish reports after the READY beacon. A healthy
/// boot's report ends the wait early. The bound only keeps a guest that never reports from stalling
/// the start.
#[cfg(minvmd_libkrun)]
const PUBLISH_WATCH_BOUND: std::time::Duration = std::time::Duration::from_secs(5);

/// How much longer the watch waits when the bound expired with the port answering and its holder
/// unnameable. Ambiguity alone never redraws, and the report is the only thing that can settle it.
#[cfg(minvmd_libkrun)]
const NO_REPORT_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

/// Watches what became of the reserved port: this boot's guest report, or at the bound the
/// supervisor's own identification of the port's holder. A report is re-probed host-side and
/// logged. Nothing the guest says changes which port is reserved. `early_report` is the one the
/// READY wait already kept, and the watch reads it first.
///
/// With no report at the bound, the holder decides ([`crate::control::NoReportHolder`]). A listener
/// whose pid is in `own_pids`, the processes this supervisor spawned for this VM, is this VM's own
/// late publish. Any other named pid is another process holding the port. A listener the host will
/// not name earns a short grace ([`NO_REPORT_GRACE`]) for the report before the watch calls it
/// unknown.
#[cfg(minvmd_libkrun)]
fn watch_proxy_publish(
    port: u16,
    events: &std::sync::mpsc::Receiver<MarkerEvent>,
    own_pids: &[u32],
    boot_generation: u64,
    early_report: Option<crate::control::GuestPublish>,
) -> crate::control::GuestPublish {
    use crate::control::{GuestPublish, NoReportHolder, classify_no_report_holder};
    if let Some(reported) = early_report {
        return reported;
    }
    if let Some(reported) = await_publish_report(events, PUBLISH_WATCH_BOUND, boot_generation) {
        return reported;
    }
    let port_answers = loopback_answers(port);
    let holder_found = if port_answers {
        port_holder(port)
    } else {
        None
    };
    let holder = classify_no_report_holder(
        port_answers,
        holder_found.as_ref().map(|(pid, _)| *pid),
        own_pids,
    );
    let holder_named = holder_found.as_ref().map(|(_, named)| named.as_str());
    match holder {
        NoReportHolder::OwnForwarder => tracing::warn!(
            port,
            holder = holder_named.unwrap_or(""),
            "the guest's publish report was late: this VM's own forwarder holds \
             the port, so the publish landed"
        ),
        NoReportHolder::Foreign => tracing::warn!(
            port,
            holder = holder_named.unwrap_or(""),
            "the publish watch expired without the guest's report and another \
             process holds the port"
        ),
        NoReportHolder::NotAnswering => tracing::warn!(
            port,
            "the publish watch expired without the guest's report and nothing \
             answers on the port"
        ),
        NoReportHolder::Unknown => {
            tracing::warn!(
                port,
                grace_secs = NO_REPORT_GRACE.as_secs(),
                "the publish watch expired without the guest's report and the \
                 port's holder cannot be named; waiting a short grace for the report"
            );
            if let Some(reported) = await_publish_report(events, NO_REPORT_GRACE, boot_generation) {
                return reported;
            }
        }
    }
    GuestPublish::NoReport { port, holder }
}

/// Returns the guest's publish report if one arrives within `bound`, re-probed and logged
/// ([`publish_report_of`]). A report another boot sent ([`report_fate`]) is skipped with a line,
/// and so is a beacon, which is a straggler because this boot's beacon is already read. `None` at
/// the bound.
#[cfg(any(minvmd_libkrun, test))]
fn await_publish_report(
    events: &std::sync::mpsc::Receiver<MarkerEvent>,
    bound: std::time::Duration,
    boot_generation: u64,
) -> Option<crate::control::GuestPublish> {
    let deadline = std::time::Instant::now() + bound;
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        match events.recv_timeout(remaining) {
            Ok(MarkerEvent::Beacon(..)) => continue,
            Ok(event) if event.is_straggler_for(boot_generation, true) => {
                log_straggler(&event, boot_generation, "while watching the publish");
            }
            Ok(event) => return publish_report_of(event, boot_generation),
            Err(_) => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn supervisor_registry_sends_revocations_to_the_home_proxy() {
        let dir = tempfile::tempdir().unwrap();
        let registry = super::supervisor_registry(
            crate::bep_attach::Attachments::new(),
            false,
            dir.path().join("registry.json"),
        );
        assert_eq!(
            registry.proxy_control(),
            crate::box_registry::home_proxy_control().as_deref()
        );
        assert!(registry.proxy_control().is_some());
    }

    #[cfg(not(minvmd_libkrun))]
    use super::*;

    #[test]
    fn minvmd_and_min_secret_resolve_the_same_proxy_binary() {
        let dir = tempfile::tempdir().unwrap();
        let minvmd = dir.path().join("minvmd");
        let bep = dir.path().join("bep");
        let other = dir.path().join("other-bep");
        for file in [&minvmd, &bep, &other] {
            std::fs::write(file, b"").unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&minvmd, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let bep = std::fs::canonicalize(&bep).unwrap();
        let other = std::fs::canonicalize(&other).unwrap();
        // `exe` is the path autospawn's `minvmd` gets from its own `current_exe()`.
        let empty = tempfile::tempdir().unwrap();
        let path = std::env::join_paths([empty.path(), dir.path()]).unwrap();
        let started = std::fs::canonicalize(&minvmd).unwrap();
        let exe = || Some(started.clone());
        for env in [None, Some(""), Some(other.to_str().unwrap())] {
            let env = env.map(std::ffi::OsStr::new);
            let min_secret = ::bep::store::proxy_binary_on_path(env, Some(&path)).unwrap();
            assert_eq!(super::bep_binary_at(env, exe), Some(min_secret), "{env:?}");
        }
        assert_eq!(super::bep_binary_at(None, exe), Some(bep.clone()));
        assert_eq!(
            super::bep_binary_at(Some(other.as_os_str()), exe),
            Some(other.clone())
        );

        // PATH that reaches `minvmd` through a link: on Linux both take the
        // `bep` beside the real `minvmd`.
        #[cfg(target_os = "linux")]
        {
            let links = tempfile::tempdir().unwrap();
            std::os::unix::fs::symlink(&minvmd, links.path().join("minvmd")).unwrap();
            std::fs::write(links.path().join("bep"), b"").unwrap();
            let linked = std::env::join_paths([links.path()]).unwrap();
            assert_eq!(
                super::bep_binary_at(None, exe),
                Some(::bep::store::proxy_binary_on_path(None, Some(&linked)).unwrap())
            );
        }

        // A relative variable or a relative PATH entry names no proxy for
        // `min secret`, so it never trusts a program the daemon cannot find.
        assert_eq!(
            ::bep::store::proxy_binary_on_path(Some(std::ffi::OsStr::new("bep")), Some(&path)),
            Err(::bep::store::ProxyLookupError::RelativeEnv("bep".into()))
        );
        assert_eq!(
            ::bep::store::proxy_binary_on_path(None, Some(std::ffi::OsStr::new("bin"))),
            Err(::bep::store::ProxyLookupError::NoMinvmd)
        );

        std::fs::remove_file(&bep).unwrap();
        assert_eq!(super::bep_binary_at(None, exe), None);
        assert_eq!(super::bep_binary_at(None, || None), None);
    }

    #[cfg(not(minvmd_libkrun))]
    #[test]
    fn run_bails_without_libkrun() {
        let err = run(false, None, tracing::Span::none().entered()).unwrap_err();
        assert!(
            err.to_string().contains("requires libkrun"),
            "expected libkrun-required message, got: {err}"
        );
    }

    #[cfg(not(minvmd_libkrun))]
    #[test]
    fn run_rejects_timeout_without_detach() {
        let err = run(false, Some(5), tracing::Span::none().entered()).unwrap_err();
        assert!(
            err.to_string()
                .contains("`--timeout` only applies with `--detach`"),
            "expected --timeout guard message, got: {err}"
        );
    }

    fn exited(code: i32) -> std::process::ExitStatus {
        use std::os::unix::process::ExitStatusExt as _;
        std::process::ExitStatus::from_raw(code << 8)
    }

    /// A channel with every event already sent and the sender dropped, so a wait reads them in
    /// order and then ends.
    fn marker_channel(
        events: Vec<super::MarkerEvent>,
    ) -> std::sync::mpsc::Receiver<super::MarkerEvent> {
        let (tx, rx) = std::sync::mpsc::channel();
        for event in events {
            tx.send(event).unwrap();
        }
        rx
    }

    fn ready() -> super::MarkerEvent {
        super::MarkerEvent::Beacon(Ok(crate::cmd::BootBeacon::Ready))
    }

    const WAIT: std::time::Duration = std::time::Duration::from_millis(200);

    #[test]
    fn a_publish_refusal_before_ready_is_not_dropped() {
        // The guest's publish drive runs beside its boot path, so this boot's refusal can reach the
        // marker channel before READY.
        let (port, generation) = (7654, 41);
        let events = marker_channel(vec![
            super::MarkerEvent::ProxyPortHeld(port, Some(generation)),
            ready(),
        ]);
        let wait = super::await_boot_beacon(&events, WAIT, generation, || None).unwrap();
        assert_eq!(wait.beacon, Ok(crate::cmd::BootBeacon::Ready));
        let outcome = wait.early_report;
        assert_eq!(
            outcome,
            Some(crate::control::GuestPublish::PortHeld { port })
        );
        assert_eq!(
            crate::control::decide_publish(true, 1, outcome.unwrap()),
            crate::control::PublishDecision::Redraw { port },
            "a drawn port the guest found taken is redrawn"
        );
    }

    #[test]
    fn a_killed_boots_report_with_the_same_port_is_dropped() {
        // A killed boot and the next one are often handed the same port, so only the generation
        // tells them apart.
        let (port, killed, current) = (7654, 7, 8);
        let events = marker_channel(vec![
            super::MarkerEvent::ProxyPortHeld(port, Some(killed)),
            ready(),
            super::MarkerEvent::ProxyPortHeld(port, Some(killed)),
            super::MarkerEvent::ProxyServing(port, Some(current)),
        ]);
        let wait = super::await_boot_beacon(&events, WAIT, current, || None).unwrap();
        assert_eq!(wait.beacon, Ok(crate::cmd::BootBeacon::Ready));
        assert_eq!(
            wait.early_report, None,
            "the killed boot's report is dropped"
        );
        assert_eq!(
            super::await_publish_report(&events, WAIT, current),
            Some(crate::control::GuestPublish::Serving { port }),
            "the watch skips the straggler and reads this boot's report"
        );
    }

    #[test]
    fn an_older_guests_tokenless_report_counts_only_after_ready() {
        // A guest too old to echo a generation: its report is a straggler before READY and the
        // running boot's after it.
        let port = 7654;
        let events = marker_channel(vec![
            super::MarkerEvent::ProxyServing(port, None),
            ready(),
            super::MarkerEvent::ProxyPortHeld(port, None),
        ]);
        let wait = super::await_boot_beacon(&events, WAIT, 3, || None).unwrap();
        assert_eq!(wait.early_report, None);
        assert_eq!(
            super::await_publish_report(&events, WAIT, 3),
            Some(crate::control::GuestPublish::PortHeld { port })
        );
    }

    /// Far past what any of these waits may take, so a wait that ignores the exit fails the test.
    const LONG_WAIT: std::time::Duration = std::time::Duration::from_secs(60);

    #[test]
    fn a_dead_vmm_ends_the_ready_wait() {
        // The sender stays alive, as the marker gate's does, so only the exit can end the wait.
        let (_gate, events) = std::sync::mpsc::channel();
        let started = std::time::Instant::now();
        let ended = super::await_boot_beacon(&events, LONG_WAIT, 1, || Some(exited(1)));
        assert_eq!(
            ended.unwrap_err(),
            crate::cmd::NoBeacon::VmmExited(exited(1))
        );
        assert!(started.elapsed() < LONG_WAIT / 2);
    }

    #[test]
    fn a_beacon_behind_the_vmms_exit_is_still_read() {
        // The guest says why it cannot boot and powers off: the exit is seen first.
        let (gate, events) = std::sync::mpsc::channel();
        let refused = || {
            Ok(crate::cmd::BootBeacon::MountFailed {
                reason: "bad superblock".to_owned(),
            })
        };
        let wait = super::await_boot_beacon(&events, LONG_WAIT, 1, || {
            gate.send(super::MarkerEvent::Beacon(refused())).unwrap();
            Some(exited(0))
        });
        assert_eq!(wait.unwrap().beacon, refused());
    }

    #[test]
    fn a_live_vmm_that_never_reports_times_out() {
        let (_gate, events) = std::sync::mpsc::channel();
        let ended = super::await_boot_beacon(&events, WAIT, 1, || None);
        assert_eq!(ended.unwrap_err(), crate::cmd::NoBeacon::TimedOut);
    }

    #[test]
    fn a_stopped_listener_is_not_reported_as_a_timeout() {
        let (gate, events) = std::sync::mpsc::channel();
        drop(gate);
        let ended = super::await_boot_beacon(&events, LONG_WAIT, 1, || None).unwrap_err();
        assert_eq!(ended, crate::cmd::NoBeacon::ListenerStopped);
        let log = std::path::Path::new("/state/boot.log");
        let error = crate::cmd::no_beacon_error(&ended, LONG_WAIT, log).to_string();
        assert!(!error.contains("timed out"), "{error}");
        assert!(error.contains("/state/boot.log"), "{error}");
    }

    #[test]
    fn a_boot_without_a_beacon_says_how_it_ended_and_where_the_console_is() {
        let log = std::path::Path::new("/state/boot.log");
        let died = crate::cmd::NoBeacon::VmmExited(exited(1));
        let died = crate::cmd::no_beacon_error(&died, LONG_WAIT, log).to_string();
        assert!(died.contains("exit status: 1"), "{died}");
        assert!(died.contains("/state/boot.log"), "{died}");
        assert!(!died.contains("timed out"), "{died}");
        let late = crate::cmd::NoBeacon::TimedOut;
        let late = crate::cmd::no_beacon_error(&late, LONG_WAIT, log).to_string();
        assert!(late.contains("timed out"), "{late}");
        assert!(late.contains("after 60 s"), "{late}");
        assert!(late.contains("/state/boot.log"), "{late}");
    }

    #[test]
    fn report_fate_keeps_only_the_running_boots_reports() {
        use super::{ReportFate, report_fate};
        assert_eq!(report_fate(Some(5), 5, false), ReportFate::Keep);
        assert_eq!(report_fate(Some(5), 5, true), ReportFate::Keep);
        assert_eq!(report_fate(Some(4), 5, false), ReportFate::Straggler);
        assert_eq!(report_fate(Some(4), 5, true), ReportFate::Straggler);
        assert_eq!(report_fate(None, 5, false), ReportFate::Straggler);
        assert_eq!(report_fate(None, 5, true), ReportFate::Keep);
    }

    #[test]
    fn a_publish_report_parses_with_its_generation() {
        assert_eq!(
            super::parse_publish_report("PROXY_PORT_HELD\n", "7654\n", "123\n"),
            Some(super::MarkerEvent::ProxyPortHeld(7654, Some(123)))
        );
        assert_eq!(
            super::parse_publish_report("PROXY_SERVING\n", "7654\n", "123\n"),
            Some(super::MarkerEvent::ProxyServing(7654, Some(123)))
        );
    }

    #[test]
    fn a_publish_report_without_a_generation_still_parses() {
        // An older guest's two-line report: the third read meets EOF.
        assert_eq!(
            super::parse_publish_report("PROXY_PORT_HELD\n", "7654\n", ""),
            Some(super::MarkerEvent::ProxyPortHeld(7654, None))
        );
        assert_eq!(
            super::parse_publish_report("PROXY_SERVING\n", "7654\n", ""),
            Some(super::MarkerEvent::ProxyServing(7654, None))
        );
    }

    #[test]
    fn a_malformed_publish_report_is_rejected() {
        assert_eq!(super::parse_publish_report("PROXY_SERVING", "x", ""), None);
        assert_eq!(
            super::parse_publish_report("PROXY_SERVING", "7654", "x"),
            None
        );
        assert_eq!(super::parse_publish_report("PROXY_ELSE", "7654", ""), None);
    }

    #[test]
    fn a_report_generation_logs_as_its_number_or_absent() {
        assert_eq!(super::report_generation_field(Some(41)), "41");
        assert_eq!(
            super::report_generation_field(Some(u64::MAX)),
            u64::MAX.to_string()
        );
        assert_eq!(super::report_generation_field(None), "absent");
    }

    #[test]
    fn every_boot_draws_its_own_publish_generation() {
        assert_ne!(
            super::draw_publish_generation(),
            super::draw_publish_generation()
        );
    }

    #[test]
    fn detach_failure_names_quarantine_unreadable() {
        let dir = tempfile::tempdir().unwrap();
        let bep_log = dir.path().join(super::BEP_LOG_FILE);
        std::fs::write(&bep_log, "an earlier boot's line\n").unwrap();
        let start = std::fs::metadata(&bep_log).unwrap().len();
        let refusal = format!(
            "{}\nThe audit log has 1 line that bep cannot read, in:\n  /a/audit-0.jsonl\n\
             To move that segment into /a/quarantine and start, \
             run `bep serve` again with `--quarantine-unreadable`.\n",
            bep::UNREADABLE_AUDIT_LOG_REFUSAL
        );
        let mut text = std::fs::read_to_string(&bep_log).unwrap();
        text.push_str("ERROR refused the start\n");
        text.push_str(&refusal);
        std::fs::write(&bep_log, text).unwrap();
        let run_log = dir.path().join("run.log");

        let this_start = super::read_log_from(&bep_log, start);
        assert!(!this_start.contains("an earlier boot"), "{this_start}");
        let message =
            super::detach_failure_message(exited(1), &run_log, "", Some(&bep_log), &this_start);
        assert!(
            message.contains(&run_log.display().to_string()),
            "{message}"
        );
        assert!(message.contains("refused to start"), "{message}");
        assert!(
            message.contains(bep::UNREADABLE_AUDIT_LOG_REFUSAL),
            "{message}"
        );
        assert!(message.contains("`bep serve`"), "{message}");
        assert!(message.contains("--quarantine-unreadable"), "{message}");
        assert!(
            message.contains(&bep_log.display().to_string()),
            "{message}"
        );

        let from_run = super::detach_failure_message(exited(1), &run_log, &refusal, None, "");
        assert!(from_run.contains("--quarantine-unreadable"), "{from_run}");

        let state = format!(
            "{}/var/lib/minimal. That state has format version 2. Install the newer min, \
             then run your command again. That state is on the data volume /h/data.ext4.",
            boxes::store::NEWER_STATE_FORMAT_LEAD
        );
        let from_state = super::detach_failure_message(
            exited(1),
            &run_log,
            &format!("Error: {state}\n"),
            None,
            "",
        );
        assert_eq!(from_state, state);

        let plain = super::detach_failure_message(exited(1), &run_log, "boom", Some(&bep_log), "");
        assert!(!plain.contains("quarantine"), "{plain}");
        assert!(plain.contains("exited during startup"), "{plain}");

        // A log shorter than its start offset moved aside: all of it counts.
        assert_eq!(
            super::read_log_from(&bep_log, u64::MAX).len(),
            std::fs::metadata(&bep_log).unwrap().len() as usize
        );
    }

    #[test]
    fn detach_start_keeps_previous_run_log() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("run.log");
        super::keep_previous_run_log(&log).expect("no log is not an error");
        assert!(!dir.path().join("run.log.old").exists());
        std::fs::write(&log, "the previous start").unwrap();
        super::keep_previous_run_log(&log).unwrap();
        assert!(!log.exists());
        assert_eq!(
            std::fs::read_to_string(dir.path().join("run.log.old")).unwrap(),
            "the previous start"
        );
        std::fs::write(&log, "the next start").unwrap();
        super::keep_previous_run_log(&log).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.path().join("run.log.old")).unwrap(),
            "the next start"
        );
    }

    #[test]
    fn detach_poll_ready_predicate_wins_over_child_exit() {
        assert!(matches!(
            super::classify_detach_poll(true, Some(exited(1)), true, None, false),
            super::DetachPoll::Ready
        ));
    }

    #[test]
    fn detach_poll_lost_race_keeps_waiting() {
        assert!(matches!(
            super::classify_detach_poll(false, Some(exited(1)), true, None, false),
            super::DetachPoll::Keep
        ));
    }

    #[test]
    fn detach_poll_child_exit_without_daemon_is_failure() {
        assert!(matches!(
            super::classify_detach_poll(false, Some(exited(1)), false, None, false),
            super::DetachPoll::Failed(_)
        ));
    }

    #[test]
    fn detach_poll_leaked_vmm_detected() {
        let my_pid = std::process::id();
        assert!(matches!(
            super::classify_detach_poll(false, Some(exited(1)), true, Some(my_pid), false),
            super::DetachPoll::LeakedVmm(pid) if pid == my_pid
        ));
    }

    #[test]
    fn detach_poll_competing_supervisor_vmm_is_not_a_leak() {
        let my_pid = std::process::id();
        assert!(matches!(
            super::classify_detach_poll(false, Some(exited(1)), true, Some(my_pid), true),
            super::DetachPoll::Keep
        ));
    }

    #[test]
    fn detach_poll_dead_vmm_pid_is_not_a_leak() {
        // `u32::MAX` would wrap to -1 as `pid_t`, which `kill(-1, 0)` treats as "all processes" and
        // would wrongly report alive. `i32::MAX` stays positive and is above any real `pid_max`.
        assert!(matches!(
            super::classify_detach_poll(false, Some(exited(1)), true, Some(i32::MAX as u32), false),
            super::DetachPoll::Keep
        ));
    }

    #[cfg(minvmd_libkrun)]
    #[test]
    fn detach_poll_cannot_determine_owner_keeps_waiting() {
        // When ownership cannot be determined (no /proc/<pid>/stat on macOS, or a failed lookup),
        // the function returns `true`, so a healthy booting VMM is not classified as leaked. A pid
        // that does not exist makes the parent-pid lookup fail.
        let nonexistent = i32::MAX as u32;
        assert!(
            super::vmm_owned_by_live_supervisor(nonexistent),
            "cannot-determine-owner must return true (keep waiting)"
        );
    }

    #[cfg(minvmd_libkrun)]
    #[test]
    fn vmm_with_live_non_init_parent_is_owned() {
        // The test runner is a live parent that is not init, so this process counts as owned on
        // every platform. On macOS that needs the proc_pidinfo lookup, since /proc does not exist
        // there.
        // SAFETY: getppid() has no preconditions and cannot fail.
        if unsafe { libc::getppid() } == 1 {
            // Running as a direct child of init (e.g. a container pid-1
            // runner): the premise does not hold.
            return;
        }
        assert!(super::vmm_owned_by_live_supervisor(std::process::id()));
    }

    #[cfg(minvmd_libkrun)]
    #[test]
    fn parent_pid_of_own_process_is_consistent() {
        // Exercises the platform's parent-pid path (proc_pidinfo on macOS, /proc/<pid>/stat on
        // Linux).
        // SAFETY: getppid() has no preconditions and cannot fail.
        let expected = unsafe { libc::getppid() } as u32;
        assert_eq!(super::parent_pid(std::process::id()), Some(expected));
    }

    #[test]
    fn node_port_probe_skips_a_port_served_on_loopback() {
        // Its own reservation dir: no test takes a flock in the real one.
        let ports = tempfile::tempdir().expect("a test reservation dir");
        // Hold the port as the real holder does, on the loopback address alone and not the
        // wildcard, because minimald's proxy binds `127.0.0.1:<port>`.
        let held = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let served = held.local_addr().unwrap().port();
        assert!(
            super::loopback_answers(served),
            "the loopback probe sees the listener on 127.0.0.1:{served}"
        );
        let assigned = super::assign_node_port(ports.path(), served, false).unwrap();
        assert_ne!(
            assigned.port, served,
            "a port another VM is serving on loopback is not handed as-is"
        );
        assert!(
            matches!(
                assigned.skipped,
                Some(super::SKIP_BIND_REFUSED) | Some(super::SKIP_LOOPBACK_ANSWERING)
            ),
            "the skip names the probe that refused it, got: {:?}",
            assigned.skipped
        );
    }

    #[test]
    fn node_port_bind_probe_refuses_a_port_held_on_loopback() {
        // Its own reservation dir: no test takes a flock in the real one.
        let ports = tempfile::tempdir().expect("a test reservation dir");
        // std's SO_REUSEADDR lets a macOS wildcard bind succeed over a listener on `127.0.0.1`, so
        // the probe binds the loopback address itself, where the flag masks nothing.
        let held = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let served = held.local_addr().unwrap().port();
        let refused = super::tcp_bind_probe(served).unwrap_err();
        assert_eq!(
            refused.kind(),
            std::io::ErrorKind::AddrInUse,
            "the bind probe reports 127.0.0.1:{served} as taken"
        );
        let assigned = super::assign_node_port(ports.path(), served, false).unwrap();
        assert_ne!(assigned.port, served, "the served port is not handed");
        assert_eq!(
            assigned.skipped,
            Some(super::SKIP_BIND_REFUSED),
            "the bind probe, not the connect backstop, refuses it"
        );

        // A wildcard holder is taken too: on macOS a loopback bind with
        // SO_REUSEADDR succeeds over it, which the wildcard half catches.
        let held_any = std::net::TcpListener::bind(("0.0.0.0", 0)).unwrap();
        let served_any = held_any.local_addr().unwrap().port();
        let refused_any = super::tcp_bind_probe(served_any).unwrap_err();
        assert_eq!(
            refused_any.kind(),
            std::io::ErrorKind::AddrInUse,
            "the bind probe reports a wildcard holder of {served_any} as taken"
        );
    }

    #[test]
    fn node_port_probe_keeps_a_free_preferred_port() {
        // Its own reservation dir: no test takes a flock in the real one.
        let ports = tempfile::tempdir().expect("a test reservation dir");
        // A lone VM must still land on the default proxy port, which the session e2e's hardcoded
        // 7654 depends on. The port is released before the draw probes it, so another process can
        // take it in between. A skip is that lost race only while the port is held again, so the
        // draw asks for a fresh port then, and a skip of a port nothing holds fails at once.
        let mut handed = None;
        for _ in 0..NODE_PORT_RACE_ATTEMPTS {
            let freed = std::net::TcpListener::bind(("0.0.0.0", 0)).unwrap();
            let free = freed.local_addr().unwrap().port();
            drop(freed);
            let assigned = super::assign_node_port(ports.path(), free, false).unwrap();
            if assigned.port == free || super::tcp_bind_probe(free).is_ok() {
                handed = Some((free, assigned));
                break;
            }
        }
        let (free, assigned) = handed.expect("a released port stays free for one draw");
        assert!(
            !super::loopback_answers(free),
            "the loopback probe leaves a free port alone"
        );
        assert_eq!(
            assigned.port, free,
            "a free preferred port is handed unchanged"
        );
        assert_eq!(
            assigned.preferred, free,
            "the preferred port is the one the assignment was asked for"
        );
        assert_eq!(
            assigned.skipped, None,
            "a free port is not skipped, and says so"
        );

        // A free UDP port is handed as asked, under the same race.
        let mut handed_udp = None;
        for _ in 0..NODE_PORT_RACE_ATTEMPTS {
            let freed_udp = std::net::UdpSocket::bind(("0.0.0.0", 0)).unwrap();
            let free_udp = freed_udp.local_addr().unwrap().port();
            drop(freed_udp);
            let assigned_udp = super::assign_node_port(ports.path(), free_udp, true).unwrap();
            if assigned_udp.port == free_udp
                || std::net::UdpSocket::bind(("0.0.0.0", free_udp)).is_ok()
            {
                handed_udp = Some((free_udp, assigned_udp));
                break;
            }
        }
        let (free_udp, assigned_udp) =
            handed_udp.expect("a released UDP port stays free for one draw");
        assert_eq!(
            assigned_udp.port, free_udp,
            "a free UDP preferred port is handed unchanged"
        );
    }

    #[test]
    fn node_port_fallback_skips_a_candidate_served_on_loopback() {
        // Its own reservation dir: no test takes a flock in the real one.
        let ports = tempfile::tempdir().expect("a test reservation dir");
        // The candidate source is injected because the OS cannot be asked for a particular draw.
        // The sequence is one served draw before a free one.
        let held = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let served = held.local_addr().unwrap().port();
        assert!(
            super::loopback_answers(served),
            "the loopback probe sees the listener on 127.0.0.1:{served}"
        );
        // A candidate no listener answers at, drawn from the OS and released before use, and
        // redrawn when the draw lands on the port this test holds.
        let free = (0..16)
            .map(|_| {
                let draw = std::net::TcpListener::bind(("0.0.0.0", 0)).unwrap();
                let port = draw.local_addr().unwrap().port();
                drop(draw);
                port
            })
            .find(|port| *port != served && !super::loopback_answers(*port))
            .expect("a candidate with no listener answering on loopback");
        let candidates = [served, free];
        let mut drawn = candidates.into_iter();
        let (handed, _reservation) =
            super::fallback_port(ports.path(), || Ok(drawn.next().unwrap()), false).unwrap();
        assert_eq!(
            handed, free,
            "the fallback hands the first candidate no listener answers on"
        );
    }

    #[test]
    fn node_port_fallback_fails_when_every_drawn_candidate_is_served() {
        // Its own reservation dir: no test takes a flock in the real one.
        let ports = tempfile::tempdir().expect("a test reservation dir");
        // A host whose every draw lands on a served port fails the boot naming the conflict, within
        // a bounded number of draws.
        let held = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let served = held.local_addr().unwrap().port();
        let mut drawn = 0usize;
        let err = super::fallback_port(
            ports.path(),
            || {
                drawn += 1;
                Ok(served)
            },
            false,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("answering on loopback"),
            "the refusal names the conflict, got: {err}"
        );
        assert_eq!(
            drawn,
            super::FALLBACK_PORT_ATTEMPTS,
            "the fallback gives up after its bounded attempts, it does not spin"
        );
    }

    #[test]
    fn node_port_fallback_hands_udp_candidates_without_the_loopback_probe() {
        // Its own reservation dir: no test takes a flock in the real one.
        let ports = tempfile::tempdir().expect("a test reservation dir");
        // A UDP socket never accepts a connection, so a listener answering TCP on the loopback
        // address is no conflict for it and the first candidate drawn is handed as drawn.
        let held = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let served = held.local_addr().unwrap().port();
        assert!(
            super::loopback_answers(served),
            "the loopback probe sees the listener on 127.0.0.1:{served}"
        );
        let mut drawn = 0usize;
        let (handed, _reservation) = super::fallback_port(
            ports.path(),
            || {
                drawn += 1;
                Ok(served)
            },
            true,
        )
        .unwrap();
        assert_eq!(handed, served, "the UDP fallback hands the first draw");
        assert_eq!(drawn, 1, "one candidate drawn, no TCP probe applied to it");
    }

    /// How many times a step that releases a port asks for it again when
    /// another test in the process took it first.
    const NODE_PORT_RACE_ATTEMPTS: usize = 16;

    #[test]
    fn node_port_assigned_on_host_and_handed_to_daemon() {
        // Its own reservation dir: no test takes a flock in the real one.
        let ports = tempfile::tempdir().expect("a test reservation dir");
        // The hold is on the wildcard address the assigner probes, because a specific-address hold
        // collides with a wildcard probe on Linux and not everywhere else.
        let held = std::net::TcpListener::bind(("0.0.0.0", 0)).unwrap();
        let busy = held.local_addr().unwrap().port();
        let assigned = super::assign_node_port(ports.path(), busy, false).unwrap();
        assert_ne!(assigned.port, busy, "a held port is not assigned as-is");
        assert!(assigned.port != 0, "the fallback is a real port");

        // Another test in the process can take the released port before the probe runs. That is a
        // lost race, not a wrong answer, so a skipped preferred port releases a fresh one and asks
        // again. A probe that refuses every free port still fails after the last attempt.
        let mut handed_as_asked = None;
        for _ in 0..NODE_PORT_RACE_ATTEMPTS {
            let freed = std::net::TcpListener::bind(("0.0.0.0", 0)).unwrap();
            let free = freed.local_addr().unwrap().port();
            drop(freed);
            let assigned = super::assign_node_port(ports.path(), free, false).unwrap();
            if assigned.port == free {
                handed_as_asked = Some(assigned);
                break;
            }
        }
        let handed_as_asked = handed_as_asked.expect("a free port is assigned as asked");
        assert!(handed_as_asked.skipped.is_none(), "nothing skipped");
        drop(handed_as_asked);

        // Prefer the port this test still holds, never the real default: a running daemon or a
        // session e2e may own 7654 on this host, and the draw's probes would bind and dial it.
        let assigned = super::assign_node_proxy_port_from(ports.path(), busy).unwrap();
        assert!(assigned.port != 0, "the node's proxy port is assigned");
        assert_ne!(
            assigned.port, busy,
            "the proxy assignment skips a held preferred port like any draw"
        );

        let held_udp = std::net::UdpSocket::bind(("0.0.0.0", 0)).unwrap();
        let busy_udp = held_udp.local_addr().unwrap().port();
        let assigned_udp = super::assign_node_port(ports.path(), busy_udp, true).unwrap();
        assert_ne!(
            assigned_udp.port, busy_udp,
            "a held UDP port is not assigned as-is"
        );

        // Pin a port this test knows is free, because a pin is held to the same checks a drawn port
        // is.
        let previous = std::env::var(crate::vm::NODE_PROXY_PORT_ENV).ok();
        // A pin another test took fails the start, so release a fresh one and pin again.
        let mut last_refusal = None;
        let mut resolved = None;
        for _ in 0..NODE_PORT_RACE_ATTEMPTS {
            let freed_pin = std::net::TcpListener::bind(("0.0.0.0", 0)).unwrap();
            let pin = freed_pin.local_addr().unwrap().port();
            drop(freed_pin);
            unsafe { std::env::set_var(crate::vm::NODE_PROXY_PORT_ENV, pin.to_string()) };
            match super::assign_node_proxy_port(ports.path()) {
                Ok(pinned) => {
                    resolved = Some((pin, pinned));
                    break;
                }
                Err(error) => last_refusal = Some(error.to_string()),
            }
        }
        let (pin, pinned) = resolved
            .unwrap_or_else(|| panic!("a free pin resolves, last refusal: {last_refusal:?}"));
        assert_eq!(pinned.port, pin, "the override is the resolution");
        assert!(
            pinned.configured,
            "the assignment says the port came from the pin"
        );
        let registry = crate::box_registry::BoxRegistry::new(switch::DEFAULT_SUBNET);
        let node = registry.register_node_namespace(pinned.port);
        assert_eq!(
            node.admitted_ports(),
            [pin],
            "the row publishes the port the guest is handed — the hostname \
             proxy only, the answerer is not the node's to admit (NET-138)"
        );

        unsafe { std::env::set_var(crate::vm::NODE_PROXY_PORT_ENV, "no-port-here") };
        let err = super::assign_node_proxy_port(ports.path())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("MINVMD_NODE_PROXY_PORT") && err.contains("no-port-here"),
            "an undecodable override names the variable and the value, got: {err}"
        );
        unsafe { std::env::set_var(crate::vm::NODE_PROXY_PORT_ENV, "0") };
        let err = super::assign_node_proxy_port(ports.path())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("not a port to pin"),
            "a zero override is refused, got: {err}"
        );
        match &previous {
            Some(previous) => unsafe {
                std::env::set_var(crate::vm::NODE_PROXY_PORT_ENV, previous)
            },
            None => unsafe { std::env::remove_var(crate::vm::NODE_PROXY_PORT_ENV) },
        }
    }

    #[test]
    fn held_configured_port_starts_the_vm_with_the_proxy_down() {
        let ports = tempfile::tempdir().expect("a test reservation dir");
        let held = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let pin = held.local_addr().unwrap().port();
        let assigned =
            super::configured_node_port(ports.path(), pin).expect("a held pin starts the VM");
        assert_eq!(assigned.port, pin, "the guest is handed the pin");
        assert_eq!(assigned.preferred, pin);
        assert!(assigned.configured);
        assert!(
            assigned.skipped.is_none(),
            "a held pin is not a substitute port"
        );
        assert!(
            assigned.reservation.is_none(),
            "the watcher takes the reservation when the port frees"
        );
        assert!(matches!(
            crate::control::decide_publish(
                false,
                1,
                crate::control::GuestPublish::PortHeld { port: pin }
            ),
            crate::control::PublishDecision::FailStart { port, .. } if port == pin
        ));
        // The check folds every refusal into `None`, so a retry waits for the pin's own verdict to
        // name the race. Another test in the process can take the released pin before the check
        // probes it, and only then does the test fall back to fresh freed ports. A bind refusal or
        // a loopback answer is that race. Any other verdict is a regression no fresh port may paper
        // over.
        drop(held);
        let check = |port| super::proxy_reclaim_check(ports.path().to_path_buf())(port);
        let mut reclaimed = check(pin);
        let mut fresh_attempts = 0;
        while reclaimed.is_none() && fresh_attempts < NODE_PORT_RACE_ATTEMPTS {
            match super::candidate_verdict(ports.path(), pin, false, &super::node_port_probe(false))
            {
                // A parallel test holds the freed pin, so ask a fresh port instead.
                super::CandidateCheck::Skip(super::SKIP_BIND_REFUSED)
                | super::CandidateCheck::Skip(super::SKIP_LOOPBACK_ANSWERING) => {}
                // A parallel test released the pin between the check's probe and this one. Ask the
                // check again, so only a reservation the check took satisfies the assertion. The
                // verdict's own reservation is dropped first, because its flock is the one the
                // retry's take contends with. The verdict never stands in for the check's answer,
                // or a check that always fails would pass.
                super::CandidateCheck::Free(reservation) => {
                    drop(reservation);
                    reclaimed = check(pin);
                    if reclaimed.is_some() {
                        break;
                    }
                }
                super::CandidateCheck::Skip(reason) => {
                    panic!("the released pin {pin} was not reclaimed: {reason}")
                }
                super::CandidateCheck::Error(error) => {
                    panic!("probing the released pin {pin} errored: {error:#}")
                }
            }
            fresh_attempts += 1;
            let freed = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let free = freed.local_addr().unwrap().port();
            drop(freed);
            reclaimed = check(free);
        }
        assert!(
            reclaimed.is_some(),
            "the watcher takes neither the released pin {pin} (another test took it in \
             the window) nor any of {fresh_attempts} fresh freed ports after it"
        );

        let reserved = zoneanswerer::answerer::DEFAULT_ANSWERER_PORT;
        let err = super::configured_node_port(ports.path(), reserved)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains(crate::vm::NODE_PROXY_PORT_ENV)
                && err.contains(&reserved.to_string())
                && err.contains("DNS service"),
            "a pin on the reserved port names the variable, got: {err}"
        );
    }

    /// The order of the reap and the draw in `run_foreground` needs a real VM and only the e2e
    /// lanes check it. This test pins the draw's half: a held port is skipped with `bind refused`
    /// and handed back once released.
    #[test]
    fn node_port_draw_skips_a_held_preferred_port_and_hands_it_back_once_released() {
        let ports = tempfile::tempdir().expect("a test reservation dir");
        // A second draw that skips a port something holds again lost the race for the released
        // port, so the whole round runs again on a fresh port. A skip of a port nothing holds fails
        // at once.
        let mut handed_back = None;
        for _ in 0..NODE_PORT_RACE_ATTEMPTS {
            let stale = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let default = stale.local_addr().unwrap().port();
            let drawn_before = super::assign_node_port(ports.path(), default, false).unwrap();
            assert_eq!(drawn_before.preferred, default);
            assert_eq!(drawn_before.skipped, Some(super::SKIP_BIND_REFUSED));
            assert_ne!(
                drawn_before.port, default,
                "the held default is not handed to the proxy"
            );

            drop(stale);
            let drawn_after = super::assign_node_port(ports.path(), default, false).unwrap();
            if drawn_after.port == default || super::tcp_bind_probe(default).is_ok() {
                handed_back = Some((default, drawn_after));
                break;
            }
        }
        let (default, drawn_after) =
            handed_back.expect("a released preferred port stays free for one draw");
        assert_eq!(drawn_after.port, default);
        assert_eq!(drawn_after.skipped, None);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn port_holder_identifies_a_child_listener_pid() {
        use std::io::BufRead;
        // The child prints its own pid, not the spawned one, because a python3 shim may re-exec. It
        // exits when its stdin closes.
        let mut child = std::process::Command::new("python3")
            .args([
                "-c",
                "import os, socket, sys\n\
                 s = socket.socket()\n\
                 s.bind(('127.0.0.1', 0))\n\
                 s.listen()\n\
                 print(os.getpid(), s.getsockname()[1], flush=True)\n\
                 sys.stdin.read()\n",
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("python3 runs the child listener");
        let mut line = String::new();
        std::io::BufReader::new(child.stdout.take().expect("the child's stdout"))
            .read_line(&mut line)
            .expect("the child prints its pid and port");
        let mut fields = line.split_whitespace();
        let pid: u32 = fields
            .next()
            .and_then(|f| f.parse().ok())
            .expect("the child's pid");
        let port: u16 = fields
            .next()
            .and_then(|f| f.parse().ok())
            .expect("the child's port");
        let holder = super::port_holder(port);
        let _ = child.kill();
        let _ = child.wait();
        let (holder_pid, text) = holder.expect("the child's listener has a visible holder");
        assert_eq!(
            holder_pid, pid,
            "the holder is the child that listens on 127.0.0.1:{port}"
        );
        assert!(
            text.starts_with(&format!("pid {pid} (")) && text.ends_with(')'),
            "the holder reads `pid <pid> (<exe>)`: {text}"
        );
    }

    /// A lookup tool that is missing or fails names no holder. The publish watch classifies `None`
    /// as unknown, never as foreign.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn port_holder_is_none_when_the_lookup_fails() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("a listener");
        let port = listener.local_addr().expect("its address").port();
        let missing = std::path::Path::new("/nonexistent/port-holder-tool");
        assert_eq!(
            super::port_holder_with(missing, port),
            None,
            "a missing lookup tool names no holder"
        );
        #[cfg(target_os = "macos")]
        assert_eq!(
            super::port_holder_with(std::path::Path::new("/usr/bin/false"), port),
            None,
            "a failing lsof names no holder"
        );
        #[cfg(target_os = "linux")]
        {
            // A minimal box's procfs has no `/proc/net/tcp`, so the fake
            // procfs below cannot copy the real socket table.
            if std::env::var_os("MINIMAL_SESSION_NAME").is_some() {
                eprintln!(
                    "skipping the procfs half of port_holder_is_none_when_the_lookup_fails: \
                     this suite runs inside a minimal box, which has no /proc/net/tcp"
                );
                return;
            }
            // The listener is visible in the tables, but no process's fds
            // are readable: the host would not name the holder.
            let proc = tempfile::tempdir().expect("a fake procfs");
            std::fs::create_dir(proc.path().join("net")).expect("its net dir");
            for table in ["tcp", "tcp6"] {
                std::fs::copy(
                    std::path::Path::new("/proc/net").join(table),
                    proc.path().join("net").join(table),
                )
                .expect("the real socket table");
            }
            assert_eq!(
                super::port_holder_with(proc.path(), port),
                None,
                "a listener whose holder the host will not show names no holder"
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn lsof_output_names_the_holder() {
        assert_eq!(
            super::lsof_holder("p4242\ncpython3\nf3\n"),
            Some((4242, "pid 4242 (python3)".to_string()))
        );
        assert_eq!(super::lsof_holder(""), None);
    }

    #[test]
    fn an_absent_ports_base_is_created_private() {
        use std::os::unix::fs::PermissionsExt as _;
        // The zone answerer's interim channel binds in this base and refuses a dir open to group or
        // other, so a base created under the umask's mode (0755) would leave it with no channel.
        let root = tempfile::tempdir().expect("a test runtime dir");
        let base = root.path().join("minimal");
        let ports = super::node_ports_dir_in(&base, false).expect("the ports dir is made");
        assert_eq!(ports, base.join("ports"));
        for dir in [&base, &ports] {
            let mode = std::fs::metadata(dir)
                .expect("the dir exists")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o700, "{} is created 0700", dir.display());
        }
    }

    #[test]
    fn an_owned_wide_ports_base_is_tightened() {
        use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
        // A base left at the umask's mode keeps the interim channel from binding.
        let root = tempfile::tempdir().expect("a test runtime dir");
        let base = root.path().join("minimal");
        std::fs::DirBuilder::new()
            .mode(0o755)
            .create(&base)
            .expect("a wide base");
        super::node_ports_dir_in(&base, false).expect("the ports dir is made");
        let mode = std::fs::metadata(&base)
            .expect("the base exists")
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o777,
            0o700,
            "{} is tightened to 0700",
            base.display()
        );
    }

    #[test]
    fn concurrent_boots_never_draw_the_same_proxy_port() {
        // Its own reservation dir: no test takes a flock in the real one.
        let ports = tempfile::tempdir().expect("a test reservation dir");
        // The flock is held by the open file description, so the second draw, another thread here
        // and another process in production, finds the first's reservation held, skips the port
        // with its reason, and draws again.
        let freed = std::net::TcpListener::bind(("0.0.0.0", 0)).unwrap();
        let preferred = freed.local_addr().unwrap().port();
        drop(freed);

        // One shared dir, as two supervisors of one user share theirs.
        let (dir_a, dir_b) = (ports.path().to_path_buf(), ports.path().to_path_buf());
        let first =
            std::thread::spawn(move || super::assign_node_port(&dir_a, preferred, false).unwrap());
        let second =
            std::thread::spawn(move || super::assign_node_port(&dir_b, preferred, false).unwrap());
        let first = first.join().expect("the first draw finishes");
        let second = second.join().expect("the second draw finishes");

        assert_ne!(
            first.port, second.port,
            "two boots drawing at the same moment never take the same port"
        );
        assert!(
            (first.port == preferred) != (second.port == preferred),
            "exactly one draw lands on the preferred port — the reservation, not \
             the probes, is the arbiter (first {}, second {preferred})",
            first.port
        );
        let loser = if first.port == preferred {
            &second
        } else {
            &first
        };
        // The loser's skip reason is whichever check it lost to: the reservation, a bind probe that
        // collided with the winner's own momentary probe, or the loopback probe finding the
        // winner's listener answering in that window.
        assert!(
            matches!(
                loser.skipped,
                Some(super::SKIP_RESERVED_BY_ANOTHER_VM)
                    | Some(super::SKIP_BIND_REFUSED)
                    | Some(super::SKIP_LOOPBACK_ANSWERING)
            ),
            "the draw that moved on says why, got {:?}",
            loser.skipped
        );
    }

    #[test]
    fn reservation_is_released_when_the_vm_stops() {
        // Its own reservation dir: no test takes a flock in the real one.
        let ports = tempfile::tempdir().expect("a test reservation dir");
        // The reservation is the supervisor's open file. A second take is refused while it is held
        // and succeeds once it is dropped, whether the VM stopped, the supervisor exited, or it
        // crashed and the kernel closed the fd. The lock file stays, because the lock is the flock
        // on it and minimal never unlinks one: a file no process holds a lock on reserves nothing.
        let freed = std::net::TcpListener::bind(("0.0.0.0", 0)).unwrap();
        let port = freed.local_addr().unwrap().port();
        drop(freed);

        let held = super::NodePortReservation::take(ports.path(), port)
            .unwrap()
            .expect("a free port's reservation is taken");
        assert!(
            super::NodePortReservation::take(ports.path(), port)
                .unwrap()
                .is_none(),
            "a second supervisor's reservation of the held port is refused"
        );
        drop(held);
        assert!(
            super::NodePortReservation::take(ports.path(), port)
                .unwrap()
                .is_some(),
            "the kernel released the reservation with the fd: the next boot \
             takes the same port"
        );
        let lock_file = ports.path().join(format!("{port}.lock"));
        assert!(
            lock_file.exists(),
            "the lock file is never unlinked, and holds nothing a take does not prove"
        );
    }

    #[test]
    fn draw_skips_the_answerer_hook_port_while_free() {
        // Its own reservation dir: no test takes a flock in the real one.
        let ports = tempfile::tempdir().expect("a test reservation dir");
        // The hook port is the node's own whatever any probe says, so the draw never hands it even
        // while nothing binds it. A VM handed it would publish on the port the host's zone answerer
        // serves from.
        let hook = zoneanswerer::answerer::DEFAULT_ANSWERER_PORT;
        assert!(
            !super::loopback_answers(hook),
            "nothing binds the answerer's hook port while this test runs"
        );
        assert!(
            super::NODE_RESERVED_PORTS.contains(&hook),
            "the node-reserved set names the answerer's hook port"
        );
        let assigned = super::assign_node_port(ports.path(), hook, false).unwrap();
        assert_ne!(
            assigned.port, hook,
            "the draw never hands the node's own port, even with it free"
        );
        assert_eq!(
            assigned.skipped,
            Some(super::SKIP_NODE_RESERVED),
            "the skip names the reservation's reason, not a probe's"
        );
    }

    #[tokio::test]
    async fn production_wiring_leaves_pool_len_zero_with_rows_registered() {
        let subnet = switch::SwitchSubnet::default();
        let attachments = crate::bep_attach::Attachments::new();
        let registry = crate::box_registry::BoxRegistry::new(subnet)
            .feeding_proxy_attachments(attachments.clone());
        registry.register_node_namespace(7654);
        registry
            .register_client_box(crate::box_registry::ClientBoxSpec {
                name: "box-a".to_string(),
                ingress_ports: Vec::new(),
                egress: None,
                credentialed_upstream: Some(boxes::CredentialedUpstream::default()),
                dynamic_ingress: None,
                dynamic_allowed_range: None,
            })
            .expect("the plan has a switch address to hand out");
        // A box with no credentialed lane: the gate refuses its frames to
        // the proxy's address, so it holds no share either.
        registry
            .register_client_box(crate::box_registry::ClientBoxSpec {
                name: "box-b".to_string(),
                ingress_ports: Vec::new(),
                egress: None,
                credentialed_upstream: None,
                dynamic_ingress: None,
                dynamic_allowed_range: None,
            })
            .expect("the plan has a switch address to hand out");

        let dir = tempfile::tempdir().expect("tempdir");
        let wire = switch::bep_host::BepWire::new(
            dir.path().join("proxy.sock"),
            [0u8; switch::bep_host::TOKEN_LEN],
        )
        .with_per_source_cap(switch::bep_host::DEFAULT_PER_SOURCE_CAP);

        let mut lane = switch::bep_host::test_util::TestLane::new(
            subnet,
            wire.clone(),
            super::bep_box_source(None, registry.table(), attachments.clone()),
        );
        for _ in 0..2 {
            lane.step().await;
        }
        assert_eq!(
            lane.pool_len(),
            0,
            "a production boot binds no pool socket, rows registered or not"
        );

        let listening = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut acceptor_lane = switch::bep_host::test_util::TestLane::new(
            subnet,
            wire,
            super::bep_box_source(
                Some(std::sync::Arc::clone(&listening)),
                registry.table(),
                attachments,
            ),
        );
        for _ in 0..2 {
            acceptor_lane.step().await;
        }
        assert_eq!(
            acceptor_lane.pool_len(),
            0,
            "no share binds to a path nothing listens on"
        );

        listening.store(true, std::sync::atomic::Ordering::SeqCst);
        for _ in 0..2 {
            acceptor_lane.step().await;
        }
        assert_eq!(
            acceptor_lane.pool_len(),
            switch::bep_host::DEFAULT_PER_SOURCE_CAP,
            "a listening acceptor registers the declared boxes' shares, and \
             only theirs"
        );

        listening.store(false, std::sync::atomic::Ordering::SeqCst);
        for _ in 0..2 {
            acceptor_lane.step().await;
        }
        assert_eq!(
            acceptor_lane.pool_len(),
            0,
            "the shares go when the acceptor stops listening"
        );
    }

    /// A registry with one box that declares a credentialed upstream and
    /// one that does not, and the [`super::CredentialedBoxes`] source over it.
    fn credentialed_boxes_with_two_rows(
        listening: bool,
    ) -> (
        super::CredentialedBoxes,
        std::net::Ipv4Addr,
        std::net::Ipv4Addr,
        std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) {
        let attachments = crate::bep_attach::Attachments::new();
        let registry = crate::box_registry::BoxRegistry::new(switch::SwitchSubnet::default())
            .feeding_proxy_attachments(attachments.clone());
        let spec = |name: &str, credentialed: bool| crate::box_registry::ClientBoxSpec {
            name: name.to_string(),
            ingress_ports: Vec::new(),
            egress: None,
            credentialed_upstream: credentialed.then(boxes::CredentialedUpstream::default),
            dynamic_ingress: None,
            dynamic_allowed_range: None,
        };
        let declared = registry
            .register_client_box(spec("box-lane", true))
            .expect("the plan has a switch address to hand out")
            .switch_addr();
        let undeclared = registry
            .register_client_box(spec("box-no-lane", false))
            .expect("the plan has a switch address to hand out")
            .switch_addr();
        let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(listening));
        let table = registry.table();
        let source = super::CredentialedBoxes {
            boxes: crate::box_registry::RegisteredBoxes::new(table.clone(), attachments),
            table,
            listening: std::sync::Arc::clone(&flag),
        };
        (source, declared, undeclared, flag)
    }

    #[test]
    fn credentialed_boxes_skip_a_row_without_a_credentialed_upstream() {
        use switch::bep_host::BepBoxSource as _;
        let (source, _declared, undeclared, _flag) = credentialed_boxes_with_two_rows(true);
        assert!(
            !source.box_switch_addresses().contains(&undeclared),
            "a row with no credentialed upstream holds no share"
        );
    }

    #[test]
    fn credentialed_boxes_share_a_row_with_a_credentialed_upstream() {
        use switch::bep_host::BepBoxSource as _;
        let (source, declared, _undeclared, _flag) = credentialed_boxes_with_two_rows(true);
        assert_eq!(
            source.box_switch_addresses(),
            vec![declared],
            "the declared row gets its share, and only it"
        );
    }

    #[test]
    fn credentialed_boxes_share_nothing_while_not_listening() {
        use switch::bep_host::BepBoxSource as _;
        let (source, declared, _undeclared, flag) = credentialed_boxes_with_two_rows(false);
        assert!(
            source.box_switch_addresses().is_empty(),
            "no row holds a share while nothing listens"
        );
        flag.store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(source.box_switch_addresses(), vec![declared]);
        flag.store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(
            source.box_switch_addresses().is_empty(),
            "the shares go when the proxy stops listening"
        );
    }

    #[test]
    fn guest_report_door_bound_only_behind_its_bridge() {
        let dir = tempfile::tempdir().expect("tempdir");
        let control_sock = dir.path().join(crate::control::CONTROL_SOCK_FILE);
        let boxes = crate::box_registry::BoxRegistry::new(switch::DEFAULT_SUBNET);
        let answerer = zoneanswerer::answerer::AnswererStatus::starting();
        let proxy_publish = crate::control::ProxyPublishStatus::new();

        let (name, door) = super::guest_report_door_env(
            &control_sock,
            &boxes,
            &answerer,
            &proxy_publish,
            &Default::default(),
        )
        .expect("the guest report door binds beside the control socket");
        assert_eq!(
            name,
            crate::control::GUEST_REPORT_SOCK_ENV,
            "the env the child registers the door's vsock port from is the \
             report door's own name"
        );
        assert_eq!(
            door,
            control_sock.with_file_name(crate::control::GUEST_CONTROL_SOCK_FILE),
            "the env names the guest door's own socket beside the control socket"
        );
        assert!(
            std::os::unix::net::UnixStream::connect(&door).is_ok(),
            "the door the env names is a live socket the child can register: {}",
            door.display()
        );

        let blocked = tempfile::tempdir().expect("tempdir");
        let blocked_sock = blocked.path().join(crate::control::CONTROL_SOCK_FILE);
        std::fs::write(
            blocked_sock.with_file_name(crate::control::GUEST_CONTROL_SOCK_FILE),
            "not a socket",
        )
        .expect("seeding the blocking file");
        assert!(
            super::guest_report_door_env(
                &blocked_sock,
                &boxes,
                &answerer,
                &proxy_publish,
                &Default::default()
            )
            .is_err(),
            "a guest-door path held by a non-socket file refuses the bind, and \
             the env the child would register it from"
        );
    }

    #[test]
    fn box_door_bind_failure_is_a_startup_error() {
        let boxes = crate::box_registry::BoxRegistry::new(switch::DEFAULT_SUBNET);
        let answerer = zoneanswerer::answerer::AnswererStatus::starting();
        let proxy_publish = crate::control::ProxyPublishStatus::new();

        let dir = tempfile::tempdir().expect("tempdir");
        let control_sock = dir.path().join(crate::control::CONTROL_SOCK_FILE);
        std::fs::write(&control_sock, "not a socket").expect("seeding the blocking file");
        let error = super::bind_box_doors(
            &control_sock,
            &boxes,
            &answerer,
            &proxy_publish,
            &Default::default(),
        )
        .expect_err("a control socket path held by a non-socket file fails the startup");
        let message = format!("{error:#}");
        assert!(
            message.contains(&format!(
                "binding the box-registration control socket at {}",
                control_sock.display()
            )) && message.contains("is not a socket"),
            "the error names the control socket and the cause: {message}"
        );

        let dir = tempfile::tempdir().expect("tempdir");
        let control_sock = dir.path().join(crate::control::CONTROL_SOCK_FILE);
        let door = control_sock.with_file_name(crate::control::GUEST_CONTROL_SOCK_FILE);
        std::fs::write(&door, "not a socket").expect("seeding the blocking file");
        let error = super::bind_box_doors(
            &control_sock,
            &boxes,
            &answerer,
            &proxy_publish,
            &Default::default(),
        )
        .expect_err("a guest door path held by a non-socket file fails the startup");
        let message = format!("{error:#}");
        assert!(
            message.contains(&format!(
                "binding the guest report door at {}",
                door.display()
            )),
            "the error names the guest report door: {message}"
        );

        let dir = tempfile::tempdir().expect("tempdir");
        let control_sock = dir.path().join(crate::control::CONTROL_SOCK_FILE);
        let (_control, (name, door)) = super::bind_box_doors(
            &control_sock,
            &boxes,
            &answerer,
            &proxy_publish,
            &Default::default(),
        )
        .expect("both doors bind on a clear path");
        assert_eq!(name, crate::control::GUEST_REPORT_SOCK_ENV);
        assert!(
            std::os::unix::net::UnixStream::connect(&control_sock).is_ok()
                && std::os::unix::net::UnixStream::connect(&door).is_ok(),
            "both doors are live sockets once the startup binds them"
        );
    }

    #[test]
    fn daemon_ignores_the_stand_in_variable() {
        use std::os::unix::fs::PermissionsExt as _;

        const STAND_IN_VAR: &str = "MINVMD_BEP_STUB";
        let source = include_str!("run.rs");
        let production = source
            .split_once("#[cfg(test)]\nmod tests {")
            .map_or(source, |(production, _)| production);
        assert!(
            !production.contains(STAND_IN_VAR),
            "the daemon's boot reads no stand-in variable"
        );

        let dir = tempfile::tempdir().expect("tempdir");
        let seen = dir.path().join("seen");
        let bin = dir.path().join("bep");
        std::fs::write(
            &bin,
            format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$*\" > '{seen}'\n\
                 exec sleep 30\n",
                seen = seen.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let listener = dir.path().join("gvproxy-bep.sock");
        let token = [7u8; switch::bep_host::TOKEN_LEN];
        let boxes = crate::box_registry::BoxRegistry::new(switch::DEFAULT_SUBNET);

        let previous = (
            std::env::var_os(STAND_IN_VAR),
            std::env::var_os(super::BEP_BIN_ENV),
        );
        // SAFETY: no other test in this crate reads or writes these two variables.
        unsafe {
            std::env::set_var(STAND_IN_VAR, "1");
            std::env::set_var(super::BEP_BIN_ENV, &bin);
        }
        let proxy = super::start_bep_proxy(&listener, &token, &boxes);
        // SAFETY: as above.
        unsafe {
            for (name, value) in [(STAND_IN_VAR, previous.0), (super::BEP_BIN_ENV, previous.1)] {
                match value {
                    Some(value) => std::env::set_var(name, value),
                    None => std::env::remove_var(name),
                }
            }
        }

        let proxy = proxy.expect("the real proxy starts with the variable set");
        assert_ne!(proxy.pid(), 0);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !std::fs::read_to_string(&seen).is_ok_and(|args| args.ends_with('\n')) {
            assert!(
                std::time::Instant::now() < deadline,
                "the real proxy never ran"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(
            std::fs::read_to_string(&seen)
                .unwrap()
                .starts_with(&format!("serve --listener {}", listener.display())),
            "the real proxy is started on the boot's socket"
        );
        assert!(
            std::os::unix::net::UnixStream::connect(&listener).is_err(),
            "no stand-in listens on the proxy's socket"
        );
        drop(proxy);
    }

    #[test]
    fn proxy_is_started_with_the_per_boot_token() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let seen = dir.path().join("seen");
        let bin = dir.path().join("bep");
        std::fs::write(
            &bin,
            format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$*\" > '{seen}.args'\n\
                 IFS= read -r token\n\
                 printf '%s' \"$token\" > '{seen}.token'\n\
                 echo 'the proxy is serving' >&2\n\
                 exec sleep 30\n",
                seen = seen.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let listener = dir.path().join("gvproxy-bep.sock");
        let stale = std::os::unix::net::UnixListener::bind(&listener).expect("stale socket");
        let log = listener.with_file_name(super::BEP_LOG_FILE);
        let mut token = [0u8; switch::bep_host::TOKEN_LEN];
        for (i, byte) in token.iter_mut().enumerate() {
            *byte = u8::try_from(i * 7 + 1).unwrap();
        }
        let proxy = super::BepProxy::spawn(&bin, &listener, &token, &log, None).expect("spawn");
        assert_ne!(proxy.pid(), 0);

        let token_file = seen.with_extension("token");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !(token_file.exists()
            && std::fs::read_to_string(&log).is_ok_and(|l| l.contains("serving")))
        {
            assert!(
                std::time::Instant::now() < deadline,
                "the proxy never read its token"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }

        let hex: String = token.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex.len(), 64);
        assert_eq!(std::fs::read_to_string(&token_file).unwrap(), hex);
        let args = std::fs::read_to_string(seen.with_extension("args")).unwrap();
        assert_eq!(
            args.trim_end(),
            format!(
                "serve --listener {} {}",
                listener.display(),
                super::BEP_LIFELINE_FLAG
            )
        );
        assert!(!args.contains(&hex), "the token never rides in argv");
        assert!(
            std::fs::read_to_string(&log)
                .unwrap()
                .contains("the proxy is serving"),
            "the proxy's output lands in the log beside its socket"
        );

        let listening = proxy.listening();
        std::thread::sleep(super::BEP_WATCH_INTERVAL * 3);
        assert!(
            !listening.load(std::sync::atomic::Ordering::SeqCst),
            "a stale socket at the path is not the proxy listening"
        );
        // The proxy binds its own socket over the stale one, as `bep`
        // does: bound at a staging path, then renamed onto the path.
        let staging = dir.path().join("staging.sock");
        let _bound = std::os::unix::net::UnixListener::bind(&staging).expect("bind");
        std::fs::rename(&staging, &listener).unwrap();
        drop(stale);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !listening.load(std::sync::atomic::Ordering::SeqCst) {
            assert!(
                std::time::Instant::now() < deadline,
                "the watcher never saw the proxy's socket"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }

        let pid = proxy.pid();
        drop(proxy);
        assert!(
            !listening.load(std::sync::atomic::Ordering::SeqCst),
            "a stopped proxy is not listening"
        );
        // The watcher reaped the child, so the pid names no process of ours.
        let alive = std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .status()
            .unwrap()
            .success();
        assert!(!alive, "dropping the handle stops the proxy");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn proxy_is_started_with_the_per_boot_token_and_stops_when_its_parent_dies() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let bin = dir.path().join("bep");
        std::fs::write(&bin, "#!/bin/sh\nIFS= read -r token\nexec sleep 30\n").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let listener = dir.path().join("gvproxy-bep.sock");
        let log = listener.with_file_name(super::BEP_LOG_FILE);
        let token = [7u8; switch::bep_host::TOKEN_LEN];

        let proxy = std::thread::spawn({
            let (bin, listener, log) = (bin.clone(), listener.clone(), log.clone());
            move || super::BepProxy::spawn(&bin, &listener, &token, &log, None).expect("spawn")
        })
        .join()
        .expect("the starting thread");
        let pid = libc::pid_t::try_from(proxy.pid()).unwrap();

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        // SAFETY: kill with signal 0 only probes whether the pid exists.
        while unsafe { libc::kill(pid, 0) } == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "the proxy outlived the thread that started it"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        drop(proxy);
    }

    #[test]
    fn proxy_is_started_with_the_per_boot_token_and_a_lifeline_on_its_input() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let eof = dir.path().join("eof");
        let bin = dir.path().join("bep");
        // A reader in the background holds the input past the token, as
        // `bep serve` does, and records the end of input. An asynchronous
        // list's input is /dev/null unless redirected, hence fd 3.
        std::fs::write(
            &bin,
            format!(
                "#!/bin/sh\n\
                 IFS= read -r token\n\
                 exec 3<&0\n\
                 ( cat <&3 >/dev/null; echo closed > '{eof}' ) &\n\
                 exec sleep 30\n",
                eof = eof.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let listener = dir.path().join("gvproxy-bep.sock");
        let log = listener.with_file_name(super::BEP_LOG_FILE);
        let token = [9u8; switch::bep_host::TOKEN_LEN];

        let proxy = super::BepProxy::spawn(&bin, &listener, &token, &log, None).expect("spawn");
        std::thread::sleep(super::BEP_WATCH_INTERVAL * 3);
        assert!(
            !eof.exists(),
            "the input stays open after the token while the supervisor lives"
        );

        drop(proxy);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !eof.exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "the input never closed when the supervisor let go"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    #[test]
    fn proxy_is_started_with_the_per_boot_token_and_a_full_log_moves_aside() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log = dir.path().join(super::BEP_LOG_FILE);
        let old = dir.path().join(format!("{}.old", super::BEP_LOG_FILE));

        super::cap_bep_log(&log, 4).expect("no log is not an error");
        assert!(!log.exists() && !old.exists());

        std::fs::write(&log, b"1234").unwrap();
        super::cap_bep_log(&log, 4).unwrap();
        assert_eq!(
            std::fs::read(&log).unwrap(),
            b"1234",
            "a log at the cap stays"
        );
        assert!(!old.exists());

        std::fs::write(&old, b"older").unwrap();
        std::fs::write(&log, b"12345").unwrap();
        super::cap_bep_log(&log, 4).unwrap();
        assert!(!log.exists(), "a log past the cap moves aside");
        assert_eq!(
            std::fs::read(&old).unwrap(),
            b"12345",
            "and replaces the older copy"
        );
    }

    #[test]
    fn proxy_is_started_with_the_per_boot_token_and_stopped_when_no_watcher_starts() {
        let dir = tempfile::tempdir().expect("tempdir");
        let child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        let pid = child.id();
        let watch = super::BepWatch {
            stop: std::sync::Arc::default(),
            listening: std::sync::Arc::default(),
            listener: dir.path().join("gvproxy-bep.sock"),
            stale: None,
            log: dir.path().join(super::BEP_LOG_FILE),
            log_from: 0,
            on_listening: None,
        };
        let error = super::hand_to_watcher(child, watch, |_body| {
            Err(std::io::Error::other("no thread for the watcher"))
        })
        .expect_err("a watcher that cannot start fails the start");
        assert_eq!(error.to_string(), "no thread for the watcher");
        let alive = std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .status()
            .unwrap()
            .success();
        assert!(!alive, "the proxy does not outlive a failed watcher start");
    }

    /// Runs `f` under a subscriber that records every info line and above.
    fn bep_watch_lines<T>(f: impl FnOnce() -> T) -> (T, String) {
        #[derive(Clone, Default)]
        struct Buf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Buf {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Buf {
            type Writer = Self;
            fn make_writer(&'a self) -> Self {
                self.clone()
            }
        }
        let buf = Buf::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(buf.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .finish();
        let out = tracing::subscriber::with_default(subscriber, f);
        let log = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        (out, log)
    }

    /// Watches a stand-in proxy, `sh -c script` with its output in the log
    /// beside `listener`, until it exits, and returns what the watcher logged.
    /// The log holds an earlier boot's line before the start.
    fn watch_a_proxy_that_exits(dir: &std::path::Path, script: &str) -> String {
        watch_a_proxy_after(dir, script, std::time::Duration::ZERO)
    }

    /// [`watch_a_proxy_that_exits`], with the watcher started `settle` after
    /// the proxy: long enough, and the proxy has exited before the watcher's
    /// first look.
    fn watch_a_proxy_after(
        dir: &std::path::Path,
        script: &str,
        settle: std::time::Duration,
    ) -> String {
        let listener = dir.join("gvproxy-bep.sock");
        let log = dir.join(super::BEP_LOG_FILE);
        std::fs::write(&log, "an earlier boot's proxy line\n").unwrap();
        let log_from = std::fs::metadata(&log).unwrap().len();
        let out = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
        let err = out.try_clone().unwrap();
        let child = std::process::Command::new("sh")
            .args(["-c", script])
            .stdout(std::process::Stdio::from(out))
            .stderr(std::process::Stdio::from(err))
            .spawn()
            .expect("spawn sh");
        std::thread::sleep(settle);
        let watch = super::BepWatch {
            stop: std::sync::Arc::default(),
            listening: std::sync::Arc::default(),
            listener,
            stale: None,
            log,
            log_from,
            on_listening: None,
        };
        let ((), lines) = bep_watch_lines(|| super::watch_bep(child, &watch));
        lines
    }

    #[test]
    fn proxy_exit_before_listening_is_a_failed_start_with_its_reason() {
        let dir = tempfile::tempdir().expect("tempdir");
        let lines = watch_a_proxy_that_exits(
            dir.path(),
            "echo 'audit directory /x is held by another bep serve' >&2; exit 1",
        );
        assert!(lines.contains("WARN"), "{lines}");
        assert!(lines.contains("box egress proxy did not start"), "{lines}");
        assert!(
            lines.contains("reason=audit directory /x is held by another bep serve"),
            "{lines}"
        );
        assert!(lines.contains("status=exit status: 1"), "{lines}");
        assert!(!lines.contains("earlier boot"), "{lines}");
    }

    #[test]
    fn proxy_exit_after_listening_warns_with_its_reason() {
        let dir = tempfile::tempdir().expect("tempdir");
        let _bound = std::os::unix::net::UnixListener::bind(dir.path().join("gvproxy-bep.sock"))
            .expect("bind");
        let lines = watch_a_proxy_that_exits(
            dir.path(),
            "sleep 1; echo 'bep stopped serving: boom' >&2; exit 1",
        );
        assert!(lines.contains("WARN"), "{lines}");
        assert!(
            lines.contains("box egress proxy exited; boxes have no credentialed lane"),
            "{lines}"
        );
        assert!(
            lines.contains("reason=bep stopped serving: boom"),
            "{lines}"
        );
    }

    #[test]
    fn proxy_exit_by_a_signal_names_the_signal_not_the_last_log_line() {
        let dir = tempfile::tempdir().expect("tempdir");
        let lines = watch_a_proxy_that_exits(
            dir.path(),
            "echo 'INFO an ordinary tracing line' >&2; kill -9 $$",
        );
        assert!(lines.contains("WARN"), "{lines}");
        assert!(lines.contains("reason=ended by signal 9"), "{lines}");
        assert!(!lines.contains("ordinary tracing line"), "{lines}");
    }

    #[test]
    fn proxy_exit_reason_reads_the_log_only_for_the_error_exit() {
        use std::os::unix::process::ExitStatusExt as _;
        let dir = tempfile::tempdir().expect("tempdir");
        let log = dir.path().join(super::BEP_LOG_FILE);
        std::fs::write(&log, "\u{1b}[31mERROR\u{1b}[0m bep failed: boom\n").unwrap();
        let code = |c: i32| std::process::ExitStatus::from_raw(c << 8);
        assert_eq!(
            super::bep_exit_reason(code(1), &log, 0),
            "ERROR bep failed: boom"
        );
        let other = super::bep_exit_reason(code(2), &log, 0);
        assert!(!other.contains("boom"), "{other}");
        let by_signal = std::process::ExitStatus::from_raw(libc::SIGTERM);
        assert_eq!(
            super::bep_exit_reason(by_signal, &log, 0),
            format!("ended by signal {}", libc::SIGTERM)
        );
    }

    #[test]
    fn proxy_exit_between_two_looks_is_not_a_failed_start() {
        let dir = tempfile::tempdir().expect("tempdir");
        let _bound = std::os::unix::net::UnixListener::bind(dir.path().join("gvproxy-bep.sock"))
            .expect("bind");
        let lines = watch_a_proxy_after(
            dir.path(),
            "echo 'bep stopped serving: boom' >&2; exit 1",
            std::time::Duration::from_secs(1),
        );
        assert!(
            lines.contains("box egress proxy exited; boxes have no credentialed lane"),
            "{lines}"
        );
        assert!(!lines.contains("did not start"), "{lines}");
    }

    #[test]
    fn proxy_exit_with_code_zero_is_still_a_lost_lane() {
        let dir = tempfile::tempdir().expect("tempdir");
        let _bound = std::os::unix::net::UnixListener::bind(dir.path().join("gvproxy-bep.sock"))
            .expect("bind");
        let lines = watch_a_proxy_that_exits(dir.path(), "echo 'INFO a last line' >&2; exit 0");
        assert!(lines.contains("WARN"), "{lines}");
        assert!(
            lines.contains("box egress proxy exited; boxes have no credentialed lane"),
            "{lines}"
        );
        assert!(lines.contains("reason=exit code 0"), "{lines}");
        assert!(!lines.contains("a last line"), "{lines}");
    }

    #[test]
    fn proxy_exit_by_the_supervisors_stop_signal_is_a_stop() {
        use super::BepExit;
        use std::os::unix::process::ExitStatusExt as _;
        let by = std::process::ExitStatus::from_raw;
        let code = |c: i32| std::process::ExitStatus::from_raw(c << 8);
        assert_eq!(
            super::classify_bep_exit(code(0), true, true),
            BepExit::StoppedWithTheSupervisor
        );
        assert_eq!(
            super::classify_bep_exit(code(0), true, false),
            BepExit::AfterListening
        );
        assert_eq!(
            super::classify_bep_exit(code(0), false, false),
            BepExit::NeverListened
        );
        for signal in [libc::SIGTERM, libc::SIGINT] {
            assert_eq!(
                super::classify_bep_exit(by(signal), true, true),
                BepExit::StoppedWithTheSupervisor
            );
            assert_eq!(
                super::classify_bep_exit(by(signal), true, false),
                BepExit::AfterListening
            );
        }
        assert_eq!(
            super::classify_bep_exit(by(libc::SIGKILL), true, true),
            BepExit::AfterListening
        );
        assert_eq!(
            super::classify_bep_exit(code(1), false, true),
            BepExit::NeverListened
        );
        assert_eq!(
            super::classify_bep_exit(code(1), true, false),
            BepExit::AfterListening
        );
    }

    #[test]
    fn proxy_exit_reason_is_the_cause_of_an_error_of_several_lines() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log = dir.path().join(super::BEP_LOG_FILE);
        let refused = "2026-12-01T10:00:00.000001Z ERROR bep: refused the start: the audit \
            log has another writer audit=/x/audit error=would block";
        let error = "bep did not start. Another `bep serve` writes the audit log in /x/audit.\n\
            Only one `bep serve` can write the audit log at a time.\n\
            Stop the other `bep serve`, then run `bep serve` again.\n";
        let cause = "bep did not start. Another `bep serve` writes the audit log in /x/audit. \
            (and 2 more lines in the log)";
        std::fs::write(&log, format!("{refused}\n{error}")).unwrap();
        assert_eq!(super::bep_error_from_log(&log, 0).as_deref(), Some(cause));
        let coloured =
            "\u{1b}[2m2026-12-01T10:00:00.000001Z\u{1b}[0m \u{1b}[31mERROR\u{1b}[0m bep: refused";
        std::fs::write(&log, format!("{coloured}\n{error}")).unwrap();
        assert_eq!(super::bep_error_from_log(&log, 0).as_deref(), Some(cause));
        std::fs::write(&log, format!("{refused}\nthe cause\nwhat to do\n")).unwrap();
        assert_eq!(
            super::bep_error_from_log(&log, 0).as_deref(),
            Some("the cause (and 1 more line in the log)")
        );
        std::fs::write(&log, format!("{refused}\nthe cause\n")).unwrap();
        assert_eq!(
            super::bep_error_from_log(&log, 0).as_deref(),
            Some("the cause")
        );
        std::fs::write(&log, format!("{refused}\n")).unwrap();
        assert_eq!(super::bep_error_from_log(&log, 0).as_deref(), Some(refused));
    }

    #[test]
    fn proxy_exit_reason_is_read_from_what_this_start_wrote() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log = dir.path().join(super::BEP_LOG_FILE);
        std::fs::write(&log, "an earlier boot's line\n").unwrap();
        let from = std::fs::metadata(&log).unwrap().len();
        assert_eq!(super::bep_error_from_log(&log, from), None);
        assert_eq!(
            super::bep_error_from_log(&log, 0).as_deref(),
            Some("an earlier boot's line")
        );
        let long = "é".repeat(super::BEP_REASON_CAP);
        std::fs::write(&log, format!("old\n{long}\n\n")).unwrap();
        let reason = super::bep_error_from_log(&log, 4).unwrap();
        assert!(reason.len() <= super::BEP_REASON_CAP);
        assert!(long.starts_with(&reason) && !reason.is_empty());
        assert_eq!(super::bep_error_from_log(&dir.path().join("none"), 0), None);
    }

    #[test]
    fn proxy_gets_the_live_box_ids_when_it_starts_to_listen() {
        use std::io::{BufRead as _, Write as _};

        let dir = tempfile::tempdir().expect("tempdir");
        let control = dir.path().join("control.sock");
        let registry = crate::box_registry::BoxRegistry::new(switch::SwitchSubnet::default());
        for name in ["box-a", "box-b"] {
            registry
                .register_client_box(crate::box_registry::ClientBoxSpec {
                    name: name.to_string(),
                    ingress_ports: Vec::new(),
                    egress: None,
                    credentialed_upstream: Some(boxes::CredentialedUpstream::default()),
                    dynamic_ingress: None,
                    dynamic_allowed_range: None,
                })
                .expect("the plan has a switch address to hand out");
        }
        let expected = registry.live_box_ids();
        assert_eq!(expected.len(), 2);
        let registry = registry.with_proxy_control(Some(control.clone()));

        let child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        let listener = dir.path().join("gvproxy-bep.sock");
        let watch = super::BepWatch {
            stop: std::sync::Arc::default(),
            listening: std::sync::Arc::default(),
            listener: listener.clone(),
            stale: None,
            log: dir.path().join(super::BEP_LOG_FILE),
            log_from: 0,
            on_listening: Some(super::send_live_boxes_on_listening(registry, &listener)),
        };
        let stop = std::sync::Arc::clone(&watch.stop);
        let watcher =
            super::hand_to_watcher(child, watch, |body| std::thread::Builder::new().spawn(body))
                .expect("the watcher starts");

        // The proxy binds its listener, then its control socket.
        let _listening = std::os::unix::net::UnixListener::bind(&listener).unwrap();
        let control = std::os::unix::net::UnixListener::bind(&control).unwrap();
        let (stream, _) = control.accept().unwrap();
        let mut line = String::new();
        std::io::BufReader::new(stream.try_clone().unwrap())
            .read_line(&mut line)
            .unwrap();
        (&stream).write_all(b"{\"ok\":true}\n").unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&line).unwrap(),
            serde_json::json!({
                "op": "live_boxes",
                "box_ids": expected,
                "owner": listener.to_string_lossy(),
            })
        );

        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        watcher.join().unwrap();
    }

    /// A stand-in switch: answers each forwarder request on `sock` with the
    /// next of `answers` (status, body), and sends every request it read,
    /// head and body, on the returned channel.
    fn fake_switch(
        sock: &std::path::Path,
        answers: Vec<(u16, &'static str)>,
    ) -> std::sync::mpsc::Receiver<String> {
        use std::io::{Read as _, Write as _};
        let listener = std::os::unix::net::UnixListener::bind(sock).expect("bind the fake switch");
        let (sent, requests) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for (status, body) in answers {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut request = Vec::new();
                let mut chunk = [0u8; 1024];
                loop {
                    let n = stream.read(&mut chunk).expect("read the request");
                    request.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&request);
                    if let Some((head, rest)) = text.split_once("\r\n\r\n") {
                        let length: usize = head
                            .lines()
                            .find_map(|line| line.strip_prefix("Content-Length: "))
                            .and_then(|value| value.parse().ok())
                            .unwrap_or(0);
                        if rest.len() >= length {
                            break;
                        }
                    }
                    if n == 0 {
                        break;
                    }
                }
                sent.send(String::from_utf8_lossy(&request).into_owned())
                    .expect("send the request");
                let answer = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(answer.as_bytes()).expect("answer");
            }
        });
        requests
    }

    #[test]
    fn switch_mirror_binder_exposes_at_the_node_address_only() {
        use crate::box_registry::{MirrorBindError, MirrorBinder as _};
        let dir = tempfile::tempdir().expect("a temp dir");
        let sock = dir.path().join("switch.sock");
        let requests = fake_switch(
            &sock,
            vec![
                (200, ""),
                (
                    500,
                    "listen tcp 127.0.64.9:8080: bind: address already in use\n",
                ),
                (500, "proxy already running\n"),
                (200, ""),
            ],
        );
        let runtime = tokio::runtime::Runtime::new().expect("a runtime");
        let _entered = runtime.enter();
        let registry = crate::box_registry::BoxRegistry::new(switch::DEFAULT_SUBNET);
        let node = std::net::Ipv4Addr::new(192, 168, 127, 2);
        let binder = super::SwitchMirrorBinder {
            switch_sock: sock.clone(),
            node,
            table: registry.table(),
        };
        let address = std::net::Ipv4Addr::new(127, 0, 64, 9);
        assert!(
            binder.bind(address, 8080).is_err(),
            "no bind is made while no egress gate tracks its connections"
        );
        let ledger =
            crate::net::egress_gate::TestMirrorLedger::attach(&registry.table(), sock.clone());
        assert_eq!(binder.bind(address, 8080), Ok(()));
        assert_eq!(
            ledger.dials(address, 8080),
            Some(node),
            "the bind is noted in the gate's ledger at the node's switch address"
        );
        let expose = requests.recv().expect("the expose");
        assert!(expose.starts_with("POST /services/forwarder/expose HTTP/1.1\r\n"));
        assert!(expose.ends_with(
            r#"{"local":"127.0.64.9:8080","remote":"192.168.127.2:8080","protocol":"tcp"}"#
        ));
        assert_eq!(binder.bind(address, 8080), Err(MirrorBindError::Occupied));
        requests.recv().expect("the second expose");
        assert_eq!(
            binder.bind(address, 8080),
            Ok(()),
            "a forward the switch already holds is the goal state"
        );
        requests.recv().expect("the third expose");
        assert_eq!(
            binder.unbind(address, 8080),
            crate::box_registry::MirrorUnbind::Undone {
                connections_reset: 0
            }
        );
        let unexpose = requests.recv().expect("the unexpose");
        assert!(unexpose.starts_with("POST /services/forwarder/unexpose HTTP/1.1\r\n"));
        assert!(unexpose.ends_with(r#"{"local":"127.0.64.9:8080","protocol":"tcp"}"#));
        assert_eq!(
            ledger.dials(address, 8080),
            None,
            "the unbind drops the note"
        );
    }

    #[test]
    fn node_mirror_opens_at_the_allocated_address_once_the_range_passes() {
        let boxes = crate::box_registry::BoxRegistry::new(switch::DEFAULT_SUBNET);
        let absent = switch::loopback::RangeProbe::failed_to_run();
        let present = switch::loopback::RangeProbe {
            bound: 1,
            probed: 1,
            first_failure: None,
        };
        let address = std::net::Ipv4Addr::new(127, 0, 64, 40);
        assert_eq!(
            super::node_mirror_pass(&boxes, &absent, || panic!("no allocation while absent")),
            None
        );
        assert_eq!(boxes.node_mirror().address(), None);
        assert!(
            super::node_mirror_pass(&boxes, &present, || Ok(std::net::Ipv4Addr::LOCALHOST))
                .is_some(),
            "the 127.0.0.1 interim is refused"
        );
        assert_eq!(boxes.node_mirror().address(), None);
        assert_eq!(
            super::node_mirror_pass(&boxes, &present, || Ok(address)),
            None
        );
        assert_eq!(boxes.node_mirror().address(), Some(address));
        assert_eq!(
            super::node_mirror_pass(&boxes, &present, || panic!(
                "an open mirror allocates nothing"
            )),
            None
        );
    }

    /// The alive lock is released at process exit, after the `Stopped` state write that `min stop`
    /// returns on, so a start right after `min stop` races it and must wait for the release.
    #[test]
    fn start_waits_for_a_stopped_daemons_alive_lock() {
        let tmp = tempfile::tempdir().unwrap();
        let sd = crate::state::StateDir::new(tmp.path().to_path_buf()).unwrap();
        sd.write_state(&crate::state::State::stopped()).unwrap();
        let held = sd.try_acquire_alive_lock().unwrap().expect("acquire");

        let releaser = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(300));
            drop(held);
        });

        let _alive =
            super::acquire_alive_lock_for_start(&sd, std::time::Duration::from_secs(5)).unwrap();
        assert_eq!(
            sd.read_state().unwrap().lifecycle,
            crate::lifecycle::Lifecycle::Starting
        );
        releaser.join().expect("releaser");
    }

    #[test]
    fn start_stops_waiting_for_an_alive_lock_that_never_frees() {
        let tmp = tempfile::tempdir().unwrap();
        let sd = crate::state::StateDir::new(tmp.path().to_path_buf()).unwrap();
        sd.write_state(&crate::state::State::stopped()).unwrap();
        let _held = sd.try_acquire_alive_lock().unwrap().expect("acquire");

        let err = super::acquire_alive_lock_for_start(&sd, std::time::Duration::from_millis(200))
            .err()
            .expect("a Stopped daemon that never frees the lock must refuse the start");
        assert!(
            err.to_string()
                .contains("another minvmd (a `boot` VM?) holds the alive lock"),
            "got: {err}"
        );
    }

    #[test]
    fn start_stops_waiting_for_a_stopping_daemon() {
        let tmp = tempfile::tempdir().unwrap();
        let sd = crate::state::StateDir::new(tmp.path().to_path_buf()).unwrap();
        sd.write_state(&crate::state::State {
            lifecycle: crate::lifecycle::Lifecycle::Stopping,
            vmm_pid: Some(999_999_999),
            ..crate::state::State::stopped()
        })
        .unwrap();
        let _held = sd.try_acquire_alive_lock().unwrap().expect("acquire");

        let err = super::acquire_alive_lock_for_start(&sd, std::time::Duration::from_millis(200))
            .err()
            .expect("a Stopping daemon that never frees the lock must refuse the start");
        assert!(
            err.to_string()
                .contains("minvmd is stopping; wait for it to finish before restarting"),
            "got: {err}"
        );
    }

    #[test]
    fn start_does_not_wait_for_a_running_daemon() {
        let tmp = tempfile::tempdir().unwrap();
        let sd = crate::state::StateDir::new(tmp.path().to_path_buf()).unwrap();
        sd.write_state(&crate::state::State {
            lifecycle: crate::lifecycle::Lifecycle::Running,
            vmm_pid: Some(42),
            started_at: Some(0),
            ..crate::state::State::stopped()
        })
        .unwrap();
        let _held = sd.try_acquire_alive_lock().unwrap().expect("acquire");

        let started = std::time::Instant::now();
        let err = super::acquire_alive_lock_for_start(&sd, std::time::Duration::from_secs(5))
            .err()
            .expect("a Running daemon must refuse the start");
        assert!(
            err.to_string().contains("minvmd is already running"),
            "got: {err}"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(4),
            "a Running daemon must not be waited for"
        );
    }

    /// The default detach budget must cover the alive-lock wait a start after `min stop` can spend
    /// in phase 1, plus the boot-readiness allowance. A shorter default lets the parent report a
    /// timeout while the child still waits on the lock, after which the child boots the VM the
    /// caller was told failed.
    #[test]
    fn default_detach_budget_covers_the_alive_lock_wait_plus_boot() {
        let default = super::DEFAULT_DETACH_TIMEOUT_SECS;
        let lock_wait = super::ALIVE_LOCK_RELEASE_WAIT_SECS;
        let boot_readiness = super::DETACH_BOOT_READINESS_SECS;
        assert!(
            default > lock_wait,
            "the default detach budget ({default}) must exceed the alive-lock wait \
             ({lock_wait}) so a delayed release cannot outlast it"
        );
        assert_eq!(
            default,
            lock_wait + boot_readiness,
            "the default detach budget must be the alive-lock wait plus the \
             boot-readiness allowance"
        );
    }
}
