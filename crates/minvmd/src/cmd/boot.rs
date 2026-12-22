//! `minvmd boot` subcommand: spawns the `__krun-vmm` child and waits for the guest to write
//! `READY\n` on a marker socket, then prints `vm-up`. With `--foreground` it stays alive until the
//! VMM child exits and propagates its exit code.
//!
//! Without libkrun this subcommand bails immediately, so Linux CI without libkrun stays green.

use anyhow::{Result, bail};

/// With `foreground`, blocks until the VMM child exits after the VM is up.
pub fn run(foreground: bool) -> Result<()> {
    tracing::info!(
        vm = %crate::state::vm_name(),
        state_dir = %crate::state::host_dir().display(),
        "starting VM"
    );

    #[cfg(minvmd_libkrun)]
    return run_boot(foreground);

    #[cfg(not(minvmd_libkrun))]
    {
        let _ = foreground;
        bail!("`minvmd boot` requires libkrun (macOS, or Linux with libkrun installed)");
    }
}

#[cfg(minvmd_libkrun)]
fn run_boot(foreground: bool) -> Result<()> {
    use std::io::BufReader;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::time::Duration;

    use anyhow::Context as _;

    use crate::cmd::MARKER_SOCK_ENV;
    use crate::image::resolve_boot_images;
    use crate::state::StateDir;

    // Linux needs /dev/kvm and macOS needs kern.hv_support.
    crate::cmd::ensure_hypervisor_accessible()?;

    // The UDS length checks catch sun_path overflows here instead of as a libkrun abort in the
    // VMM child after the READY timeout.
    let (_kernel, _rootfs, _initramfs) =
        resolve_boot_images().context("resolving boot image paths")?;
    crate::sock::check_uds_path_len(&crate::sock::resolve_uds_path()?)?;
    crate::sock::check_uds_path_len(&crate::net::resolve_switch_sock()?)?;

    // `boot` binds the shared ssh.sock, so it must hold the alive lock and must not steal a native
    // daemon's socket. The VMM child inherits the lock, which outlives this parent in a
    // non-foreground boot.
    let state_dir = StateDir::new(StateDir::default_path()).context("opening state dir")?;
    let alive_lock = state_dir
        .try_acquire_alive_lock()
        .context("acquiring alive lock")?
        .ok_or_else(|| {
            anyhow::anyhow!("minvmd is already running (or another boot VM is up); stop it first")
        })?;
    if state_dir
        .minimald_alive()
        .context("probing native minimald lock")?
    {
        bail!("a native minimald is serving this instance's socket; stop it first");
    }

    // The PID and random nonce make the path unpredictable, against local TOCTOU attacks.
    let nonce: u32 = {
        use std::io::Read as _;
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

    // Must be read before the VMM child provisions the image. A boot failure is fatal for a
    // pre-existing image, which may hold session data, and recoverable for a fresh one.
    let volume_path = crate::volume::resolve_data_volume_path();
    let volume_preexisted = crate::cmd::volume_preexists(&volume_path);

    // The VMM child and the guest daemon inherit this span as their parent through
    // `telemetry::forward_trace`.
    let boot_span = tracing::info_span!(
        "vm.boot",
        vm = %crate::state::vm_name(),
        otel.status_code = tracing::field::Empty,
    )
    .entered();
    // Every return before READY exports `vm.boot` with an error status.
    let boot_failed = crate::telemetry::ErrorUnlessOk::new(&boot_span);
    let exe = std::env::current_exe().context("resolving current executable path")?;
    let mut cmd = std::process::Command::new(&exe);
    cmd.arg("__krun-vmm");
    // A detached supervisor carries MINVMD_DETACHED. The child must not inherit it, or a second
    // appender on `minvmd.log` would interleave with the supervisor's.
    cmd.env_remove(crate::DETACHED_ENV);
    crate::state::forward_identity(&mut cmd);
    crate::telemetry::forward_trace(&mut cmd);
    alive_lock.inherit_into(&mut cmd);
    let mut child = cmd
        .env(MARKER_SOCK_ENV, &marker_sock_path)
        .spawn()
        .with_context(|| format!("spawning VMM child: {}", exe.display()))?;

    let child_pid = child.id();
    tracing::info!(pid = child_pid, "VMM child spawned");

    let ready_timeout: Duration = crate::cmd::ready_timeout();

    let known_hosts_path = crate::cmd::default_vm_known_hosts_path();

    // A thread lets the wait use a wall-clock timeout without platform-specific socket options.
    let (tx, rx) = std::sync::mpsc::channel::<Result<crate::cmd::BootBeacon, String>>();
    let sock_path_clone = marker_sock_path.clone();
    std::thread::spawn(move || {
        let result = (|| -> Result<crate::cmd::BootBeacon, String> {
            let (stream, _) = listener
                .accept()
                .map_err(|e| format!("accept on READY-marker socket: {e}"))?;
            let mut reader = BufReader::new(stream);
            crate::cmd::read_ready_beacon(&mut reader, &known_hosts_path)
        })();
        let _ = tx.send(result);
        let _ = std::fs::remove_file(&sock_path_clone);
    });

    let deadline = std::time::Instant::now() + ready_timeout;
    // A failed poll reads as a live child, so the wait still ends at the deadline.
    let vmm_exit = || child.try_wait().ok().flatten();
    match crate::cmd::recv_until_vmm_exit(&rx, deadline, vmm_exit) {
        Ok(Ok(crate::cmd::BootBeacon::Ready)) => {
            println!("vm-up");
            // By READY, libkrun has created the bridge socket, with default permissions.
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
                    tracing::warn!(
                        error = %e,
                        "minimald bridge socket path resolution failed; skipping permission check",
                    );
                }
            }
        }
        Ok(Ok(crate::cmd::BootBeacon::MountFailed { reason })) => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = std::fs::remove_file(&marker_sock_path);
            crate::cmd::discard_fresh_volume_image(&volume_path, volume_preexisted);
            return Err(crate::cmd::mount_failed_error(
                &reason,
                &volume_path,
                volume_preexisted,
            ));
        }
        Ok(Ok(crate::cmd::BootBeacon::StateRefused { reason })) => {
            // A newer build's state is on the volume, so the image is kept as it is.
            let _ = child.kill();
            let _ = child.wait();
            let _ = std::fs::remove_file(&marker_sock_path);
            return Err(crate::cmd::state_refused_error(&reason, &volume_path));
        }
        Ok(Err(e)) => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = std::fs::remove_file(&marker_sock_path);
            crate::cmd::discard_fresh_volume_image(&volume_path, volume_preexisted);
            bail!("boot failed: {e}");
        }
        Err(ended) => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = std::fs::remove_file(&marker_sock_path);
            crate::cmd::discard_fresh_volume_image(&volume_path, volume_preexisted);
            return Err(crate::cmd::no_beacon_error(
                &ended,
                ready_timeout,
                &crate::cmd::boot_log_path(),
            ));
        }
    }

    boot_failed.ok();
    drop(boot_span);

    if foreground {
        let status = child.wait().context("waiting for VMM child")?;
        crate::cmd::log_stopping_vm(state_dir.dir());
        if !status.success() {
            let code = status.code().unwrap_or(-1);
            tracing::error!(
                code,
                vm = %crate::state::vm_name(),
                "the VMM child exited after READY; a foreground boot fails with it"
            );
            bail!("VMM child exited with code {code}");
        }
    }

    Ok(())
}
