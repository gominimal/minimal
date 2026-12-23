//! The real `minimald` binary started by a caller that ignores `SIGCHLD`.
#![cfg(target_os = "linux")]
// The `MINIMAL_ANSWERER_*` path overrides set below are honoured by debug builds only.
// A release `minimald` would ignore them and register with the machine-global answerer.
#![cfg(debug_assertions)]
#![expect(
    clippy::unwrap_used,
    reason = "test helpers: a failed spawn or read must fail the test loudly"
)]

use std::os::unix::process::CommandExt as _;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Whether `pid` ignores `SIGCHLD`, from the `SigIgn` mask the kernel reports.
fn ignores_sigchld(pid: u32) -> bool {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let mask = status
        .lines()
        .find_map(|line| line.strip_prefix("SigIgn:"))
        .expect("the kernel reports the ignored signals");
    let mask = u64::from_str_radix(mask.trim(), 16).unwrap();
    mask & (1 << (libc::SIGCHLD - 1)) != 0
}

struct Killed(Child);

impl Drop for Killed {
    fn drop(&mut self) {
        // Already gone after a failed start: then both fail, and that is fine.
        drop(self.0.kill());
        drop(self.0.wait());
    }
}

#[test]
fn a_daemon_whose_caller_ignores_sigchld_does_not() {
    let dir = tempfile::Builder::new()
        .prefix("mdsc")
        .tempdir_in("/tmp")
        .unwrap();
    // Held, so the daemon neither hosts the interim answerer nor takes the default proxy port.
    let hook_port = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let hook = hook_port.local_addr().unwrap().port().to_string();
    let mut command = Command::new(env!("CARGO_BIN_EXE_minimald"));
    command
        .arg("--minimal-state-dir")
        .arg(dir.path().join("s"))
        .arg("--minimal-cache-dir")
        .arg(dir.path().join("c"))
        .arg("run")
        .args(["--hostname-proxy-port", "0", "--zone-answerer-port", &hook]);
    // What the developer's shell sets must not reach this daemon.
    for (key, _) in std::env::vars_os() {
        let name = key.to_string_lossy();
        if name.starts_with("OTEL_") || name.starts_with("MINIMAL_") || name == "RUST_LOG" {
            command.env_remove(&key);
        }
    }
    command
        .env("DO_NOT_TRACK", "1")
        .env(
            "MINIMAL_ANSWERER_CHANNEL_SOCK",
            dir.path().join("answerer.sock"),
        )
        .env(
            "MINIMAL_ANSWERER_INSTALL_MARKER",
            dir.path().join("no-minzoned.socket"),
        )
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: `signal` is async-signal-safe, and nothing else runs between the fork and the exec.
    unsafe {
        command.pre_exec(|| {
            libc::signal(libc::SIGCHLD, libc::SIG_IGN);
            Ok(())
        });
    }
    let mut daemon = Killed(command.spawn().unwrap());

    // The socket is up well after the start of `main`, so what holds now holds for every box.
    let sock = dir.path().join("s/providers/local-minimald0/ssh.sock");
    let deadline = Instant::now() + Duration::from_secs(20);
    while std::os::unix::net::UnixStream::connect(&sock).is_err() {
        assert!(
            daemon.0.try_wait().unwrap().is_none(),
            "minimald exited before listening"
        );
        assert!(Instant::now() < deadline, "minimald never listened");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(!ignores_sigchld(daemon.0.id()));
}
