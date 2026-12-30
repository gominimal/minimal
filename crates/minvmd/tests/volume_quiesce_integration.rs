//! Data-volume end-to-end tests: stopping the VM leaves the ext4 image cleanly unmounted, and an
//! unmountable volume fails the boot.
//!
//! Gated like `boot_integration.rs`: `#[cfg(minvmd_libkrun)]`, `#[ignore]`, and `MINVMD_E2E=1` with
//! `MINVMD_KERNEL_PATH`, `MINVMD_ROOTFS_PATH` and `MINVMD_INITRAMFS` set.

#![cfg(minvmd_libkrun)]

mod common;

use serial_test::serial;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

/// ext4 superblock: `s_state` (u16 LE) at byte 1024 + 58. Bit 0x0001
/// (`EXT4_VALID_FS`) is set on clean unmount and cleared while mounted.
const EXT4_S_STATE_OFFSET: u64 = 1024 + 58;
const EXT4_VALID_FS: u16 = 0x0001;

/// ext4 superblock: `s_feature_incompat` (u32 LE) at byte 1024 + 96. Bit
/// 0x0004 (`INCOMPAT_RECOVER`) is set while the journal needs replay and
/// cleared by a clean unmount.
const EXT4_S_FEATURE_INCOMPAT_OFFSET: u64 = 1024 + 96;
const EXT4_INCOMPAT_RECOVER: u32 = 0x0004;

/// ext4 superblock magic (`0xEF53` LE) at byte offset 1080.
const EXT4_MAGIC_OFFSET: u64 = 1080;

fn e2e_enabled(test: &str) -> bool {
    if !common::e2e() {
        common::skip_or_fail(test, "MINVMD_E2E != 1");
        return false;
    }
    for var in &[
        "MINVMD_KERNEL_PATH",
        "MINVMD_ROOTFS_PATH",
        "MINVMD_INITRAMFS",
    ] {
        assert!(
            std::env::var(var).is_ok(),
            "{test}: {var} must be set when MINVMD_E2E=1"
        );
    }
    true
}

/// The state dir sits under `/tmp` because the bridge UDS lives inside it and must fit `sun_path`.
struct TestEnv {
    _state: tempfile::TempDir,
    state_home: PathBuf,
}

impl TestEnv {
    fn new() -> Self {
        let state = tempfile::Builder::new()
            .prefix("mnl")
            .tempdir_in("/tmp")
            .expect("state tempdir");
        Self {
            state_home: state.path().to_path_buf(),
            _state: state,
        }
    }

    fn command(&self, args: &[&str]) -> Command {
        let bin =
            std::env::var_os("MINVMD_BIN").unwrap_or_else(|| env!("CARGO_BIN_EXE_minvmd").into());
        let mut cmd = Command::new(bin);
        // HOME too, because a `dirs`-based fallback that ignores XDG on macOS must also land in
        // the tempdir.
        cmd.args(args)
            .env("HOME", &self.state_home)
            .env("XDG_STATE_HOME", &self.state_home);
        cmd
    }

    fn volume_path(&self) -> PathBuf {
        self.state_home
            .join("minimal/providers/local-minvmd0/data-vol.raw")
    }
}

fn read_le_u16(path: &Path, offset: u64) -> u16 {
    let mut f = std::fs::File::open(path).expect("open volume image");
    f.seek(SeekFrom::Start(offset)).unwrap();
    let mut buf = [0u8; 2];
    f.read_exact(&mut buf).unwrap();
    u16::from_le_bytes(buf)
}

fn read_le_u32(path: &Path, offset: u64) -> u32 {
    let mut f = std::fs::File::open(path).expect("open volume image");
    f.seek(SeekFrom::Start(offset)).unwrap();
    let mut buf = [0u8; 4];
    f.read_exact(&mut buf).unwrap();
    u32::from_le_bytes(buf)
}

/// `run --detach` returns once the bridge UDS accepts, which can precede the Running state write.
fn wait_until_running(env: &TestEnv, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        let out = env
            .command(&["status", "--json"])
            .output()
            .expect("running minvmd status");
        if String::from_utf8_lossy(&out.stdout).contains("running") {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "VM did not reach Running within {timeout:?}"
        );
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// Stops the VM on drop. It must be declared after the [`TestEnv`] it borrows so the VM stops
/// before the tempdirs go.
struct StopOnDrop<'a>(&'a TestEnv);

impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        let _ = self.0.command(&["stop"]).status();
    }
}

#[test]
#[serial]
#[ignore = "gated MINVMD_E2E=1; requires Mac with libkrun, kernel, rootfs, initramfs"]
fn stop_quiesces_volume_leaving_clean_ext4_journal() {
    if !e2e_enabled("volume_quiesce_integration") {
        return;
    }
    let env = TestEnv::new();

    let status = env
        .command(&["run", "--detach", "--timeout", "120"])
        .env("MINVMD_VOLUME_BYTES", "1073741824") // 1 GiB
        .status()
        .expect("spawning minvmd run --detach");
    assert!(status.success(), "minvmd run --detach failed: {status}");
    let _teardown = StopOnDrop(&env);
    wait_until_running(&env, Duration::from_secs(60));

    let volume = env.volume_path();
    assert!(volume.exists(), "volume image must exist after boot");

    let status = env
        .command(&["stop"])
        .status()
        .expect("running minvmd stop");
    assert!(status.success(), "minvmd stop failed: {status}");

    assert_eq!(
        read_le_u16(&volume, EXT4_MAGIC_OFFSET),
        0xEF53,
        "volume image must carry an ext4 superblock"
    );
    let s_state = read_le_u16(&volume, EXT4_S_STATE_OFFSET);
    assert_ne!(
        s_state & EXT4_VALID_FS,
        0,
        "s_state ({s_state:#06x}) must have EXT4_VALID_FS set after a clean stop"
    );
    let incompat = read_le_u32(&volume, EXT4_S_FEATURE_INCOMPAT_OFFSET);
    assert_eq!(
        incompat & EXT4_INCOMPAT_RECOVER,
        0,
        "s_feature_incompat ({incompat:#010x}) must not need journal recovery after a clean stop"
    );
}

#[test]
#[serial]
#[ignore = "gated MINVMD_E2E=1; requires Mac with libkrun, kernel, rootfs, initramfs"]
fn sigterm_to_supervisor_quiesces_volume() {
    signal_to_supervisor_quiesces_volume(libc::SIGTERM, "SIGTERM");
}

/// This is not a terminal Ctrl-C: the tty delivers that to the whole foreground process group,
/// the VMM child included, and the graceful stop does not cover it.
#[test]
#[serial]
#[ignore = "gated MINVMD_E2E=1; requires Mac with libkrun, kernel, rootfs, initramfs"]
fn sigint_to_supervisor_quiesces_volume() {
    signal_to_supervisor_quiesces_volume(libc::SIGINT, "SIGINT");
}

fn signal_to_supervisor_quiesces_volume(signum: libc::c_int, name: &str) {
    if !e2e_enabled("volume_quiesce_integration") {
        return;
    }
    let env = TestEnv::new();

    // `--timeout` is rejected for foreground runs.
    let mut supervisor = env
        .command(&["run"])
        .env("MINVMD_VOLUME_BYTES", "1073741824") // 1 GiB
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawning foreground minvmd run");
    let pid = supervisor.id();
    let _teardown = StopOnDrop(&env);

    wait_until_running(&env, Duration::from_secs(60));
    let volume = env.volume_path();
    assert!(volume.exists(), "volume image must exist after boot");

    // SAFETY: kill(2) on the supervisor child this test spawned.
    let r = unsafe { libc::kill(pid as libc::pid_t, signum) };
    assert_eq!(r, 0, "{name} to supervisor pid {pid} must be deliverable");

    // The signal-stop bound is 15 s, under launchd's 20 s ExitTimeOut. The wait is looser so a
    // slow host fails the assertion below instead of hanging.
    let signalled_at = Instant::now();
    let deadline = signalled_at + Duration::from_secs(60);
    let status = loop {
        match supervisor.try_wait().expect("polling supervisor exit") {
            Some(status) => break status,
            None => {
                assert!(
                    Instant::now() < deadline,
                    "supervisor did not exit within 60s of {name}"
                );
                std::thread::sleep(Duration::from_millis(250));
            }
        }
    };
    assert!(
        signalled_at.elapsed() < Duration::from_secs(20),
        "the signal stop must finish inside a service manager's stop timeout; took {:?}",
        signalled_at.elapsed()
    );
    {
        use std::os::unix::process::ExitStatusExt as _;
        assert_eq!(
            status.signal(),
            Some(signum),
            "the supervisor must end by the signal that stopped it; got {status:?}"
        );
    }

    let out = env
        .command(&["status", "--json"])
        .output()
        .expect("running minvmd status");
    let status = String::from_utf8_lossy(&out.stdout);
    assert!(
        status.contains("stopped"),
        "state must be Stopped after {name}; status: {status}"
    );

    assert_eq!(
        read_le_u16(&volume, EXT4_MAGIC_OFFSET),
        0xEF53,
        "volume image must carry an ext4 superblock"
    );
    let s_state = read_le_u16(&volume, EXT4_S_STATE_OFFSET);
    assert_ne!(
        s_state & EXT4_VALID_FS,
        0,
        "s_state ({s_state:#06x}) must have EXT4_VALID_FS set after {name} stop"
    );
    let incompat = read_le_u32(&volume, EXT4_S_FEATURE_INCOMPAT_OFFSET);
    assert_eq!(
        incompat & EXT4_INCOMPAT_RECOVER,
        0,
        "s_feature_incompat ({incompat:#010x}) must not need journal recovery after {name} stop"
    );
}

#[test]
#[serial]
#[ignore = "gated MINVMD_E2E=1; requires Mac with libkrun, kernel, rootfs, initramfs"]
fn boot_fails_loudly_on_unformattable_fresh_volume() {
    if !e2e_enabled("volume_quiesce_integration") {
        return;
    }
    let env = TestEnv::new();

    // 1 MiB is below the guest's 16 MiB mkfs floor.
    let out = env
        .command(&["boot"])
        .env("MINVMD_VOLUME_BYTES", "1048576")
        .output()
        .expect("running minvmd boot");
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);

    assert!(
        !out.status.success(),
        "boot must fail; stdout: {stdout}, stderr: {stderr}"
    );
    assert!(
        !stdout.contains("vm-up"),
        "no vm-up may be printed on mount failure (ghost READY); stdout: {stdout}"
    );
    assert!(
        stderr.contains("freshly provisioned"),
        "error must name the fresh-volume case; stderr: {stderr}"
    );
    assert!(
        !env.volume_path().exists(),
        "freshly provisioned image must be removed after MOUNT_FAILED"
    );
}

#[test]
#[serial]
#[ignore = "gated MINVMD_E2E=1; requires Mac with libkrun, kernel, rootfs, initramfs"]
fn boot_fails_fatally_on_unmountable_preexisting_volume() {
    if !e2e_enabled("volume_quiesce_integration") {
        return;
    }
    let env = TestEnv::new();

    // The ext4 magic is present so the guest does not reformat, but the rest is garbage.
    let volume = env.volume_path();
    std::fs::create_dir_all(volume.parent().unwrap()).unwrap();
    {
        let mut f = std::fs::File::create(&volume).unwrap();
        f.write_all(&[0xAA; 4096 * 8]).unwrap();
        f.seek(SeekFrom::Start(EXT4_MAGIC_OFFSET)).unwrap();
        f.write_all(&[0x53, 0xEF]).unwrap();
        f.set_len(64 * 1024 * 1024).unwrap();
    }

    let out = env
        .command(&["boot"])
        .output()
        .expect("running minvmd boot");
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);

    assert!(
        !out.status.success(),
        "boot must fail; stdout: {stdout}, stderr: {stderr}"
    );
    assert!(
        !stdout.contains("vm-up"),
        "no vm-up may be printed on mount failure (ghost READY); stdout: {stdout}"
    );
    assert!(
        stderr.contains("pre-exists"),
        "error must name the pre-existing-image (fatal) case; stderr: {stderr}"
    );
    assert!(
        volume.exists(),
        "a pre-existing image may hold session data and must never be removed"
    );
}
