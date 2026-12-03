//! Minimal's encrypted file store against a TPM.
//!
//! Each test starts an `swtpm` of its own, so it needs `swtpm` on `PATH`.
//! No test needs `tpm2-tools` or the `tpm2-tss` libraries. The tests are
//! ignored by default. `just test-tpm-seal` runs them.
//!
//! * `the_tpm_seals_the_store_key_and_opens_it_after_a_restart` stores an
//!   item, and reads it from a second store over the same files, before
//!   and after the TPM restarts.
//! * `a_tpm_with_an_owner_password_is_one_minimal_cannot_use` gives the
//!   TPM an owner password, and checks that a new store keeps its key in a
//!   file and that a store with a sealed key is refused.
//! * `a_copy_of_the_store_does_not_open_on_another_tpm` reads the same
//!   files against a second TPM, and checks that the read fails, that the
//!   key file stays, and that no key in a file is made.

#![cfg(target_os = "linux")]

use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use bep::file_items::{FILE_KEY_FILE, FileItems, HostKeys, TPM_KEY_FILE, TpmFailure, TpmSeal as _};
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
            match tpm.tpm().seal(&[0; 32]) {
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

    /// Gives the owner hierarchy of this TPM a password, as an
    /// administrator who takes ownership does. The command is
    /// `TPM2_HierarchyChangeAuth`, written out as its bytes.
    fn set_owner_password(&self, password: &[u8]) {
        use std::io::{Read as _, Write as _};

        let mut command = vec![0x80, 0x02, 0, 0, 0, 0];
        // TPM_CC_HierarchyChangeAuth on TPM_RH_OWNER.
        command.extend_from_slice(&[0x00, 0x00, 0x01, 0x29, 0x40, 0x00, 0x00, 0x01]);
        // One password session with the empty password that the owner
        // hierarchy has until now.
        command.extend_from_slice(&[0, 0, 0, 9, 0x40, 0x00, 0x00, 0x09, 0, 0, 0, 0, 0]);
        command.extend_from_slice(&u16::try_from(password.len()).unwrap().to_be_bytes());
        command.extend_from_slice(password);
        let size = u32::try_from(command.len()).unwrap().to_be_bytes();
        command[2..6].copy_from_slice(&size);

        let mut stream =
            std::net::TcpStream::connect(("localhost", self.port)).expect("connect to swtpm");
        stream.write_all(&command).expect("send the command");
        let mut header = [0u8; 10];
        stream.read_exact(&mut header).expect("read the response");
        assert_eq!(
            header[6..10],
            [0, 0, 0, 0],
            "the TPM did not take the owner password"
        );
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

/// One host: the directory of the file store, and the files beside it.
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

    /// The file beside the store whose name ends in `suffix`.
    fn key_file(&self, suffix: &str) -> PathBuf {
        self.dir.path().join(format!("secrets{suffix}"))
    }

    fn tpm_state(&self, name: &str) -> PathBuf {
        let state = self.dir.path().join(name);
        fs::create_dir_all(&state).expect("mkdir");
        state
    }

    /// A store over this host's files and `tpm`, as a new process has.
    fn store(&self, tpm: &OwnTpm) -> FileItems<HostKeys<HostTpm>> {
        FileItems::new(self.secrets(), HostKeys::new(&self.secrets(), tpm.tpm()))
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
    let key_file = host.key_file(TPM_KEY_FILE);
    assert_eq!(mode(&host.secrets()), 0o700);
    assert_eq!(mode(&key_file), 0o600);
    assert!(
        !host.key_file(FILE_KEY_FILE).exists(),
        "a key in a file was made on a host with a TPM"
    );
    let sealed = fs::read(&key_file).expect("read the key file");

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
    assert_eq!(
        second.place(&ITEM).expect("place"),
        Some(Place::FileStoreTpm)
    );

    // The sealed key is an object of the TPM's owner hierarchy, so the
    // same TPM opens it after a restart.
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
    let key_file = host.key_file(TPM_KEY_FILE);
    let sealed = fs::read(&key_file).expect("read the key file");

    // The same files, as a copied home directory has them, on a machine
    // with another TPM.
    let other = OwnTpm::start(&host.tpm_state("other-tpm"));
    let detail = match host.store(&other).lookup(&ITEM) {
        Err(Cause::Files(detail)) => detail,
        other => panic!("the copy opened, or failed another way: {other:?}"),
    };
    assert!(
        detail.starts_with("the TPM did not unseal the key of the encrypted file store, in ")
            && detail.ends_with(&format!(
                "Minimal keeps the file and makes no other key. If the TPM was cleared or replaced, the items are lost: run `rm '{}'` and `rm -r '{}'`, then `min auth login`, and `min secret set <name>` for each secret",
                key_file.display(),
                host.secrets().display()
            )),
        "{detail}"
    );

    // A write does not replace the key that the first TPM sealed, and
    // makes no key in a file.
    assert!(matches!(
        host.store(&other).store("an item", &ITEM, b"other"),
        Err(Cause::Files(_))
    ));
    assert_eq!(fs::read(&key_file).expect("read the key file"), sealed);
    assert!(!host.key_file(FILE_KEY_FILE).exists());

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

// A TPM whose owner hierarchy has a password refuses the storage key that
// Minimal asks for with the empty password. That TPM is one Minimal cannot
// use, as an absent one is: a new store keeps its key in a file. A store
// whose key the TPM sealed before does not fall back, and keeps its key.
#[test]
#[ignore = "needs swtpm on PATH: run `just test-tpm-seal`"]
fn a_tpm_with_an_owner_password_is_one_minimal_cannot_use() {
    let sealed_before = Host::new();
    let tpm = OwnTpm::start(&sealed_before.tpm_state("tpm"));
    sealed_before
        .store(&tpm)
        .store("an item", &ITEM, b"value")
        .expect("store");
    let sealed = fs::read(sealed_before.key_file(TPM_KEY_FILE)).expect("read the key file");

    tpm.set_owner_password(b"an owner password");

    // The response code is the one the store reads: TPM_RC_BAD_AUTH for
    // the first session, and nothing else.
    assert_eq!(
        tpm.tpm().seal(&[0; 32]),
        Err(TpmFailure::Absent(
            "The owner hierarchy of this host's TPM has a password, which Minimal does not have"
                .into()
        ))
    );

    // A new store on this host keeps its key in a file.
    let new = Host::new();
    new.store(&tpm)
        .store("an item", &ITEM, b"value")
        .expect("store with the key in a file");
    assert!(new.key_file(FILE_KEY_FILE).exists());
    assert!(!new.key_file(TPM_KEY_FILE).exists());
    assert_eq!(
        new.store(&tpm).place(&ITEM).expect("place"),
        Some(Place::FileStoreFile)
    );

    // The store whose key the TPM sealed is refused, and keeps its key.
    let detail = match sealed_before.store(&tpm).lookup(&ITEM) {
        Err(Cause::Files(detail)) => detail,
        other => panic!("the store opened, or failed another way: {other:?}"),
    };
    assert!(
        detail.starts_with(
            "The owner hierarchy of this host's TPM has a password, which Minimal does not have, and a TPM seals the key of the encrypted file store, in "
        ),
        "{detail}"
    );
    assert!(matches!(
        sealed_before.store(&tpm).store("an item", &ITEM, b"other"),
        Err(Cause::Files(_))
    ));
    assert_eq!(
        fs::read(sealed_before.key_file(TPM_KEY_FILE)).expect("read the key file"),
        sealed
    );
    assert!(!sealed_before.key_file(FILE_KEY_FILE).exists());
}
