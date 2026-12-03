//! The `bep` binary on a Linux host with no TPM and no Secret Service
//! (BEP-088).
//!
//! `bep_on_a_host_with_no_tpm_and_no_secret_service_keeps_its_keys_in_the_file_store`
//! starts `bep` twice with no TPM tools on `PATH` and a session bus address
//! that nothing listens on, as on a headless host without a TPM. Both
//! starts must publish the same keys, each named as a key of the encrypted
//! file store with its key in a file.
//!
//! `bep_with_a_published_key_that_no_store_in_reach_holds_keeps_it` starts
//! `bep` on the same host after a start that published keys which the file
//! store does not hold, as when a desktop keyring out of reach holds them.
//! The start must refuse, name no replacement and make no key.
//!
//! `bep_with_no_bus_address_uses_the_bus_in_the_runtime_dir` starts `bep`
//! with no bus address in its environment, and checks where it looks.

#![cfg(target_os = "linux")]

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

/// The directories of one host.
struct Host {
    _dir: tempfile::TempDir,
    home: std::path::PathBuf,
    config: std::path::PathBuf,
    bin: std::path::PathBuf,
}

impl Host {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let host = Self {
            home: dir.path().join("home"),
            config: dir.path().join("config"),
            bin: dir.path().join("bin"),
            _dir: dir,
        };
        for d in [&host.home, &host.config, &host.bin] {
            fs::create_dir_all(d).expect("mkdir");
        }
        host
    }

    /// Starts `bep`. No `tpm2-tools` are on `PATH`, and no TPM device is
    /// at `/dev/tpmrm0` where these tests run, so no TPM makes or seals a
    /// key. Nothing listens on the session bus address, so no Secret
    /// Service answers.
    fn start(&self) -> (Output, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_bep"))
            .env_clear()
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", &self.config)
            .env("PATH", &self.bin)
            .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent/bus")
            .env("RUST_LOG", "info")
            .output()
            .expect("run bep");
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        // The `bep` output, for whoever reads a failure.
        eprintln!("bep exit: {:?}\nbep stderr:\n{stderr}", out.status.code());
        (out, stderr)
    }

    fn identity(&self) -> std::path::PathBuf {
        self.home.join(".minimal/bep/identity.json")
    }

    fn data(&self) -> std::path::PathBuf {
        self.home.join(".local/share/minimal")
    }
}

fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;
    fs::metadata(path).expect("metadata").permissions().mode() & 0o777
}

// BEP-088
#[test]
fn bep_on_a_host_with_no_tpm_and_no_secret_service_keeps_its_keys_in_the_file_store() {
    if Path::new("/dev/tpmrm0").exists() {
        eprintln!("skipped: this host has a TPM device, so the file store's key is not in a file");
        return;
    }
    let host = Host::new();
    let start = || {
        let (out, stderr) = host.start();
        assert!(out.status.success(), "bep did not start:\n{stderr}");
        let identity =
            bep::publish::Identity::read(&host.identity()).expect("the published identity");
        let keys: Vec<_> = [identity.sealing, identity.root, identity.signing]
            .into_iter()
            .map(|key| key.expect("a published key"))
            .collect();
        (keys, stderr)
    };

    let (made, stderr) = start();
    for key in &made {
        assert_eq!(key.store.as_deref(), Some("file-store-file"));
    }
    assert!(
        !stderr.contains("only on macOS"),
        "the start names the wrong host:\n{stderr}"
    );
    // Each process that uses the key from the file says so in the log.
    assert!(
        stderr.contains("the encrypted file store used its key from a file"),
        "no warning in:\n{stderr}"
    );
    let secrets = host.data().join("secrets");
    assert_eq!(mode(&secrets), 0o700);
    let mut items = 0;
    for entry in fs::read_dir(&secrets).expect("read the file store") {
        let path = entry.expect("entry").path();
        assert_eq!(mode(&path), 0o600);
        let item = fs::read(&path).expect("read an item");
        assert!(
            item.starts_with(bep::file_items::MAGIC),
            "{} is not an item of the encrypted file store",
            path.display()
        );
        items += 1;
    }
    assert_eq!(items, 3, "one item for each proxy key");
    let key = host.data().join("secrets-key.txt");
    assert_eq!(mode(&key), 0o600);
    assert!(!host.data().join("secrets-key.tpm").exists());

    // A second start reads the same keys back.
    let (kept, _) = start();
    for (kept, made) in kept.iter().zip(&made) {
        assert!(
            kept.same_key(made),
            "the second start published another key"
        );
        assert_eq!(kept.store.as_deref(), Some("file-store-file"));
    }
}

// BEP-089: a session bus that nothing answers on does not prove that no
// keyring holds the keys. The same user can have a desktop session whose
// keyring holds them, and reach the host over SSH.
#[test]
fn bep_with_a_published_key_that_no_store_in_reach_holds_keeps_it() {
    // The first start makes the keys in the file store, and the TPM of a
    // host that has one would seal its key. The TPM proofs run apart.
    if Path::new("/dev/tpmrm0").exists() {
        eprintln!("skipped: this host has a TPM device, which the file store would use");
        return;
    }
    let host = Host::new();
    let (out, stderr) = host.start();
    assert!(out.status.success(), "bep did not start:\n{stderr}");
    let published = fs::read(host.identity()).expect("the published identity");
    // The published keys are now in no store that this session reaches.
    fs::remove_dir_all(host.data()).expect("remove the file store");

    let (out, stderr) = host.start();
    assert!(!out.status.success(), "bep started:\n{stderr}");
    assert!(
        stderr.contains("Secret Service cannot be reached"),
        "the refusal does not name the store that did not answer:\n{stderr}"
    );
    assert!(
        !stderr.contains("--replace-key"),
        "the refusal names a replacement:\n{stderr}"
    );
    assert!(
        !host.data().join("secrets").exists(),
        "the refused start made a key"
    );
    assert_eq!(
        fs::read(host.identity()).expect("the published identity"),
        published
    );
}

// A proxy that inherits no `DBUS_SESSION_BUS_ADDRESS`, as one that a daemon
// started outside a desktop session does, still looks for Secret Service:
// on the user's bus, at `$XDG_RUNTIME_DIR/bus`.
#[test]
fn bep_with_no_bus_address_uses_the_bus_in_the_runtime_dir() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let config = dir.path().join("config");
    let bin = dir.path().join("bin");
    let runtime = dir.path().join("runtime");
    for d in [&home, &config, &bin, &runtime] {
        fs::create_dir_all(d).expect("mkdir");
    }
    let bus = std::os::unix::net::UnixListener::bind(runtime.join("bus")).expect("bind");
    bus.set_nonblocking(true).expect("nonblocking");
    let mut bep = Command::new(env!("CARGO_BIN_EXE_bep"))
        .env_clear()
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &config)
        .env("PATH", &bin)
        .env("XDG_RUNTIME_DIR", &runtime)
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("run bep");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let connected = loop {
        if bus.accept().is_ok() {
            break true;
        }
        if std::time::Instant::now() > deadline {
            break false;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    // The bus here says nothing, so the proxy would wait on it.
    bep.kill().expect("stop bep");
    bep.wait().expect("reap bep");
    assert!(
        connected,
        "bep did not connect to the bus in XDG_RUNTIME_DIR"
    );
}
