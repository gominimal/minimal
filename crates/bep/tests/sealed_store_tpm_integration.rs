//! Minimal's sealed store against a TPM, through `tss-esapi`.
//!
//! Each test starts an `swtpm` of its own, so it needs `swtpm` on `PATH`
//! and the `tpm2-tss` libraries with their `swtpm` TCTI. No test needs
//! `tpm2-tools`. The tests are ignored by default, and this file builds
//! only with the `tpm-seal` feature. `just test-tpm-seal` runs them.
//!
//! * `the_tpm_seals_the_store_key_and_opens_it_after_a_restart` stores an
//!   item, and reads it from a second store over the same files, before
//!   and after the TPM restarts.
//! * `a_copy_of_the_store_does_not_open_on_another_tpm` reads the same
//!   files against a second TPM, and checks that the read fails, that the
//!   key file stays, and that the setting for a key in a file changes
//!   nothing.

#![cfg(target_os = "linux")]

use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use bep::sealed_items::{
    FILE_KEY_FILE, HostKeys, KEY_LEN, SealedItems, TPM_KEY_FILE, TpmSeal as _,
};
use bep::sealed_tpm::HostTpm;
use bep::secret_items::{Cause, Items as _, Place};
use tempfile::TempDir;

const ITEM: [(&str, &str); 2] = [("service", "dev.minimal.test"), ("account", "item")];

/// An `swtpm` that only one test uses. Dropping it stops the `swtpm`.
struct OwnTpm {
    child: Child,
    state: PathBuf,
    port: u16,
}

impl OwnTpm {
    /// Starts an `swtpm` over the state in `state`, and waits until it
    /// seals a key.
    fn start(state: &Path) -> Self {
        let port = free_port_pair();
        let child = Command::new("swtpm")
            .arg("socket")
            .arg("--tpm2")
            .arg("--tpmstate")
            .arg(format!("dir={}", state.display()))
            .arg("--server")
            .arg(format!("type=tcp,port={port}"))
            .arg("--ctrl")
            .arg(format!("type=tcp,port={}", port + 1))
            // The TPM starts up itself, as a booted host's TPM does.
            .args(["--flags", "not-need-init,startup-clear"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("start swtpm: it must be on PATH");
        let mut tpm = Self {
            child,
            state: state.to_owned(),
            port,
        };
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = tpm.child.try_wait().expect("wait for swtpm") {
                panic!("swtpm on port {port} exited before it answered: {status}");
            }
            match tpm.tpm().seal(&[0; KEY_LEN]) {
                Ok(_) => return tpm,
                Err(err) => assert!(
                    Instant::now() < deadline,
                    "swtpm at {} sealed no key in 30 s: {err:?}",
                    tpm.tcti()
                ),
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn tcti(&self) -> String {
        format!("swtpm:host=localhost,port={}", self.port)
    }

    fn tpm(&self) -> HostTpm {
        HostTpm::at(self.tcti())
    }

    /// Stops this `swtpm`, and starts one over the same state, as a host
    /// that restarts does to its TPM.
    fn restart(mut self) -> Self {
        let state = self.state.clone();
        self.stop();
        Self::start(&state)
    }

    fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for OwnTpm {
    fn drop(&mut self) {
        self.stop();
    }
}

/// A free local port whose next port is free too, for the `swtpm` server
/// and control channels.
fn free_port_pair() -> u16 {
    for _ in 0..100 {
        let first = TcpListener::bind(("127.0.0.1", 0)).expect("bind a local port");
        let port = first.local_addr().expect("local address").port();
        if port < u16::MAX && TcpListener::bind(("127.0.0.1", port + 1)).is_ok() {
            return port;
        }
    }
    panic!("no two free local ports in a row");
}

/// One host: the directory of the sealed store, and a client configuration.
struct Host {
    dir: TempDir,
}

impl Host {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().expect("tempdir"),
        }
    }

    fn secrets(&self) -> PathBuf {
        self.dir.path().join("secrets")
    }

    fn config(&self) -> PathBuf {
        self.dir.path().join("config.toml")
    }

    fn tpm_state(&self, name: &str) -> PathBuf {
        let state = self.dir.path().join(name);
        fs::create_dir_all(&state).expect("mkdir");
        state
    }

    /// A store over this host's files and `tpm`, as a new process has.
    fn store(&self, tpm: &OwnTpm) -> SealedItems<HostKeys<HostTpm>> {
        SealedItems::new(
            self.secrets(),
            HostKeys::new(self.secrets(), tpm.tpm(), self.config()),
        )
    }
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).expect("metadata").permissions().mode() & 0o777
}

#[test]
#[ignore = "needs swtpm on PATH: run `just test-tpm-seal`"]
fn the_tpm_seals_the_store_key_and_opens_it_after_a_restart() {
    let host = Host::new();
    let tpm = OwnTpm::start(&host.tpm_state("tpm"));

    host.store(&tpm)
        .store("an item", &ITEM, b"value")
        .expect("store");
    let key_file = host.secrets().join(TPM_KEY_FILE);
    assert_eq!(mode(&host.secrets()), 0o700);
    assert_eq!(mode(&key_file), 0o600);
    assert!(
        !host.secrets().join(FILE_KEY_FILE).exists(),
        "a key in a file was made on a host with a TPM"
    );

    // A second process finds the item, and names where it is.
    let second = host.store(&tpm);
    assert_eq!(
        second
            .lookup(&ITEM)
            .expect("lookup")
            .expect("item")
            .as_slice(),
        b"value"
    );
    assert_eq!(second.place(&ITEM).expect("place"), Some(Place::SealedTpm));

    // The sealed key is an object of the TPM's owner hierarchy, so the
    // same TPM opens it after a restart.
    let sealed = fs::read(&key_file).expect("read the key file");
    let tpm = tpm.restart();
    assert_eq!(
        host.store(&tpm)
            .lookup(&ITEM)
            .expect("lookup after the restart")
            .expect("item")
            .as_slice(),
        b"value"
    );
    assert_eq!(fs::read(&key_file).expect("read the key file"), sealed);
}

#[test]
#[ignore = "needs swtpm on PATH: run `just test-tpm-seal`"]
fn a_copy_of_the_store_does_not_open_on_another_tpm() {
    let host = Host::new();
    let tpm = OwnTpm::start(&host.tpm_state("tpm"));
    host.store(&tpm)
        .store("an item", &ITEM, b"value")
        .expect("store");
    let key_file = host.secrets().join(TPM_KEY_FILE);
    let sealed = fs::read(&key_file).expect("read the key file");

    // The same files, as a copied home directory has them, on a machine
    // with another TPM.
    let other = OwnTpm::start(&host.tpm_state("other-tpm"));
    let refused = |store: &SealedItems<HostKeys<HostTpm>>| match store.lookup(&ITEM) {
        Err(Cause::Sealed(detail)) => detail,
        other => panic!("the copy opened, or failed another way: {other:?}"),
    };
    let detail = refused(&host.store(&other));
    assert!(
        detail.contains("the TPM did not unseal the key of Minimal's sealed store")
            && detail.ends_with("The key is kept"),
        "{detail}"
    );

    // The setting for a key in a file does not replace a key that a TPM
    // sealed.
    fs::write(host.config(), "[secrets]\nunprotected_key_file = true\n").expect("write config");
    refused(&host.store(&other));
    assert!(matches!(
        host.store(&other).store("an item", &ITEM, b"other"),
        Err(Cause::Sealed(_))
    ));
    assert_eq!(fs::read(&key_file).expect("read the key file"), sealed);
    assert!(!host.secrets().join(FILE_KEY_FILE).exists());

    // The first TPM still opens it.
    assert_eq!(
        host.store(&tpm)
            .lookup(&ITEM)
            .expect("lookup")
            .expect("item")
            .as_slice(),
        b"value"
    );
}
