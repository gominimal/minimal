//! `minvmd __krun-vmm` hidden subcommand: the VMM child spawned by `minvmd boot`. It configures a
//! libkrun context from the `MINVMD_*` environment and calls `krun_start_enter`, which exits the
//! process with the guest workload's exit code.
//!
//! Without libkrun this subcommand bails immediately with a "no libkrun" error.

use anyhow::{Result, bail};

/// Run the `__krun-vmm` subcommand.
pub fn run() -> Result<()> {
    #[cfg(minvmd_libkrun)]
    return run_vmm();

    #[cfg(not(minvmd_libkrun))]
    bail!("`minvmd __krun-vmm` requires libkrun (macOS, or Linux with libkrun installed)");
}

#[cfg(minvmd_libkrun)]
fn run_vmm() -> Result<()> {
    use anyhow::Context as _;

    use crate::cmd::{MARKER_SOCK_ENV, VSOCK_MARKER_PORT};
    use crate::image::resolve_boot_images;
    use crate::krun::Context;
    use crate::vm::VmConfig;

    // Best-effort: a VM that boots with the inherited limit beats one that does not boot.
    if let Err(e) = raise_nofile_limit(DEFAULT_VMM_NOFILE_LIMIT) {
        tracing::warn!(error = %e, "cannot raise RLIMIT_NOFILE; the VM keeps its inherited limit");
    }

    let (kernel, rootfs, initramfs) =
        resolve_boot_images().context("resolving boot image paths")?;
    let marker_sock = std::env::var(MARKER_SOCK_ENV).with_context(|| {
        format!("reading {MARKER_SOCK_ENV}: VMM child must be spawned by `minvmd boot`")
    })?;

    let mut ctx = Context::create().context("krun_create_ctx")?;
    let mut cfg = VmConfig::new(
        crate::cmd::effective_vcpus(),
        crate::cmd::effective_ram_mib(),
        kernel,
        rootfs,
        initramfs,
    );
    // The parent supervisor spawns the host gvproxy from the same env var, so both sides agree.
    if crate::cmd::own_ip_requested() {
        cfg = cfg.with_network_mode(minimald_rpc::NetworkMode::OwnIp);
    }

    // The data volume attaches as /dev/vdb. It is provisioned at the literal resolved path so a
    // MINVMD_DATA_VOLUME_PATH override is honoured verbatim.
    let data_volume_path = crate::volume::resolve_data_volume_path();
    crate::volume::ensure_sparse_raw(&data_volume_path, crate::volume::volume_bytes())
        .context("provisioning writable data volume")?;
    cfg = cfg.with_data_volume(data_volume_path);

    cfg.apply(&mut ctx)
        .context("applying VmConfig to krun context")?;

    // The console (hvc0) goes to `MINVMD_BOOT_LOG`, default `<host dir>/boot.log`.
    let boot_log = std::env::var_os("MINVMD_BOOT_LOG")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| crate::state::host_dir().join("boot.log"));
    // A capture failure warns and boots on. The log is 0640 so the login can read it through the
    // `minimal-vmm` group for `min diag`.
    match create_boot_log(&boot_log).and_then(crate::console::pipe_to_log) {
        Ok(console) => {
            if let Err(e) = ctx.set_console_output(&console) {
                tracing::warn!(path = %boot_log.display(), error = %e, "cannot wire console to boot log; console discarded");
            }
        }
        Err(e) => {
            tracing::warn!(path = %boot_log.display(), error = %e, "cannot set up the boot log; console discarded");
        }
    }

    // The plain `krun_add_vsock_port` is `krun_add_vsock_port2(.., listen=false)`: the parent
    // listens on `marker_sock` and libkrun bridges the guest's connection to it.
    ctx.add_vsock_port(VSOCK_MARKER_PORT, &marker_sock)
        .context("registering READY-marker vsock port")?;

    // Registered only when the parent bound the door and set the env. Without it the guest's
    // runtime publishes fail their reports.
    if let Some(guest_report_sock) =
        std::env::var_os(crate::control::GUEST_REPORT_SOCK_ENV).filter(|path| !path.is_empty())
    {
        ctx.add_vsock_port(minimald_rpc::VM_HOST_BOX_REPORT_PORT, &guest_report_sock)
            .context("registering the guest report door's vsock port")?;
    }

    // Registered only when the supervisor bound the door and set the env.
    if let Some(guest_telemetry_sock) =
        std::env::var_os(crate::guest_telemetry::GUEST_TELEMETRY_SOCK_ENV).filter(|p| !p.is_empty())
    {
        ctx.add_vsock_port(
            crate::guest_telemetry::VSOCK_TELEMETRY_PORT,
            &guest_telemetry_sock,
        )
        .context("registering the guest telemetry door's vsock port")?;
    }

    // Best-effort: a VM that boots with a drifting clock beats one that does not boot.
    if cfg!(target_os = "macos")
        && let Err(e) = start_timekeep(&mut ctx)
    {
        tracing::warn!(error = %e, "host time updates unavailable; the guest clock will drift");
    }

    tracing::info!(
        port = VSOCK_MARKER_PORT,
        sock = %marker_sock,
        "initramfs boot + READY-marker vsock port set; calling krun_start_enter"
    );

    // On success libkrun exit()s the process and never returns.
    let err = ctx.start_enter();
    bail!("krun_start_enter returned unexpectedly: {err}");
}

/// The child inherits a 256-fd soft limit, but each `min session exec` opens a vsock connection
/// that libkrun holds ~5 s after close, so a burst exhausts the limit and every exec fails.
#[cfg(minvmd_libkrun)]
const DEFAULT_VMM_NOFILE_LIMIT: u64 = 65536;

/// Returns the soft limit in force afterwards, which can be below `limit`.
#[cfg(minvmd_libkrun)]
fn raise_nofile_limit(limit: u64) -> std::io::Result<u64> {
    let current = get_nofile_limit()?;
    let target = limit as libc::rlim_t;
    if current.rlim_cur >= target {
        return Ok(current.rlim_cur);
    }

    // The kernel rejects a hard limit above `fs.nr_open` instead of clamping. Falling back to the
    // current hard limit needs no privilege.
    if set_nofile_limit(target, target).is_err() {
        set_nofile_limit(current.rlim_max, current.rlim_max)?;
    }

    Ok(get_nofile_limit()?.rlim_cur)
}

#[cfg(minvmd_libkrun)]
fn get_nofile_limit() -> std::io::Result<libc::rlimit> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a live `rlimit`, which is exactly what the kernel
    // writes through the pointer.
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) };
    (rc == 0)
        .then_some(limit)
        .ok_or_else(std::io::Error::last_os_error)
}

#[cfg(minvmd_libkrun)]
fn set_nofile_limit(soft: libc::rlim_t, hard: libc::rlim_t) -> std::io::Result<()> {
    let limit = libc::rlimit {
        rlim_cur: soft,
        rlim_max: hard,
    };
    // SAFETY: `limit` is a live `rlimit` the kernel only reads from.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const limit) };
    (rc == 0)
        .then_some(())
        .ok_or_else(std::io::Error::last_os_error)
}

/// The sender starts before `start_enter`, which never returns. It dials a socket that libkrun
/// has not bound yet and retries.
#[cfg(minvmd_libkrun)]
fn start_timekeep(ctx: &mut crate::krun::Context) -> Result<()> {
    use anyhow::Context as _;

    let sock =
        crate::timekeep::resolve_timekeep_sock().context("resolving the timekeep socket path")?;
    // libkrun aborts the process on an over-long socket path instead of returning an error.
    crate::sock::check_uds_path_len(&sock)?;
    crate::sock::prepare_socket_dir(&sock)?;
    // libkrun's listen-bind fails with EEXIST on a stale socket.
    crate::sock::remove_stale_socket(&sock)?;

    ctx.add_vsock_port2(crate::timekeep::VSOCK_TIMEKEEP_PORT, &sock, true)
        .context("registering the timekeep vsock port")?;
    // Detached: libkrun `exit()`s the process when the guest ends.
    let _sender = crate::timekeep::spawn(sock.clone()).context("spawning the timekeep sender")?;

    tracing::info!(
        port = crate::timekeep::VSOCK_TIMEKEEP_PORT,
        sock = %sock.display(),
        "registered host→guest timekeep bridge",
    );
    Ok(())
}

/// The mode is set on the descriptor too, because the umask narrows `mode` and an existing log
/// keeps its own.
#[cfg(any(minvmd_libkrun, test))]
fn create_boot_log(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o640)
        .open(path)?;
    file.set_permissions(std::fs::Permissions::from_mode(0o640))?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    #[test]
    fn boot_log_is_created_0640() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::tempdir().unwrap();
        let log = tmp.path().join("boot.log");
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        super::create_boot_log(&log).unwrap();
        assert_eq!(mode(&log), 0o640);
        std::fs::write(&log, b"old boot").unwrap();
        std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o666)).unwrap();
        super::create_boot_log(&log).unwrap();
        assert_eq!(mode(&log), 0o640);
        assert_eq!(
            std::fs::metadata(&log).unwrap().len(),
            0,
            "truncated each boot"
        );
    }
}
