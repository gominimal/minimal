//! Minimal's encrypted file store against a TPM.
//!
//! Each test starts its own `swtpm`, so `swtpm` must be on `PATH`. The tests are ignored by
//! default and `just test-tpm-seal` runs them. The two process tests run this test binary again
//! as the writers.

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
use tpm2_protocol::TpmWriter;
use tpm2_protocol::basic::{TpmHandle, TpmUint16};
use tpm2_protocol::constant::TPM_MAX_COMMAND_SIZE;
use tpm2_protocol::data::{
    Tpm2bEccParameter, TpmAlgId, TpmEccCurve, TpmRc, TpmRcBase, TpmRh, TpmSt, TpmaObject,
    TpmsAuthCommand, TpmsEccParms, TpmsEccPoint, TpmtPublic, TpmtSymDefObject, TpmuPublicId,
    TpmuPublicParms, TpmuSymKeyBits, TpmuSymMode,
};
use tpm2_protocol::frame::{
    TpmCreatePrimaryCommand, TpmCreatePrimaryResponse, TpmEvictControlCommand,
    TpmEvictControlResponse, TpmFlushContextCommand, TpmFlushContextResponse, TpmFrame,
    TpmResponse, TpmUnmarshalBody, tpm_marshal_command,
};

const ITEM: [(&str, &str); 2] = [("service", "dev.minimal.test"), ("account", "item")];

const PERSISTENT: u32 = bep::sealed_tpm::PERSISTENT_STORAGE;

/// The start of a sealed key in the format that records its parent, and
/// the byte after it for each parent.
const MAGIC: &[u8] = b"MINSEAL2";
const DERIVED: u8 = 0;
const PERSISTENT_PARENT: u8 = 1;

struct OwnTpm {
    child: Child,
    state: PathBuf,
    port: u16,
}

impl OwnTpm {
    /// Starts an `swtpm` over the state in `state`, and waits until it seals a key. The ports are
    /// free when they are chosen and another test can take one before `swtpm` binds it, so an
    /// `swtpm` that exits before it answers is started again on other ports.
    fn start(state: &Path) -> Self {
        const ATTEMPTS: usize = 5;
        for attempt in 1..=ATTEMPTS {
            match Self::try_start(state) {
                Some(tpm) => return tpm,
                None => eprintln!("swtpm exited before it answered, attempt {attempt}"),
            }
        }
        panic!("swtpm exited before it answered, {ATTEMPTS} times");
    }

    fn try_start(state: &Path) -> Option<Self> {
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
                eprintln!("swtpm on port {port} exited before it answered: {status}");
                return None;
            }
            match tpm.tpm().seal(&[0; 32]) {
                Ok(_) => return Some(tpm),
                Err(err) => assert!(
                    Instant::now() < deadline,
                    "swtpm at {} sealed no key in 30 s: {err:?}",
                    tpm.tcti()
                ),
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Gives the owner hierarchy of this TPM a password by sending `TPM2_HierarchyChangeAuth`,
    /// written out as its bytes.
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
        // An swtpm that stops answering fails the test, and does not hold it.
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .and_then(|()| stream.set_write_timeout(Some(Duration::from_secs(30))))
            .expect("bound the wait for swtpm");
        stream.write_all(&command).expect("send the command");
        let mut header = [0u8; 10];
        stream.read_exact(&mut header).expect("read the response");
        assert_eq!(
            header[6..10],
            [0, 0, 0, 0],
            "the TPM did not take the owner password"
        );
    }

    /// Runs `command` on this TPM, with the empty password for its first
    /// handle when `owner` is set, and gives the body of the response.
    fn run<C: TpmFrame, R: TpmUnmarshalBody>(&self, command: &C, owner: bool) -> R {
        use std::io::{Read as _, Write as _};

        let sessions = if owner {
            vec![TpmsAuthCommand {
                session_handle: TpmHandle::new(TpmRh::Pw.value()),
                ..TpmsAuthCommand::default()
            }]
        } else {
            Vec::new()
        };
        let tag = if owner {
            TpmSt::Sessions
        } else {
            TpmSt::NoSessions
        };
        let mut frame = vec![0u8; TPM_MAX_COMMAND_SIZE];
        let mut writer = TpmWriter::new(&mut frame);
        tpm_marshal_command(command, tag, &sessions, &mut writer).expect("encode the command");
        let mut stream =
            std::net::TcpStream::connect(("localhost", self.port)).expect("connect to swtpm");
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .and_then(|()| stream.set_write_timeout(Some(Duration::from_secs(30))))
            .expect("bound the wait for swtpm");
        stream
            .write_all(writer.as_bytes())
            .expect("send the command");
        let mut response = vec![0u8; 10];
        stream.read_exact(&mut response).expect("read the response");
        let size = u32::from_be_bytes(response[2..6].try_into().unwrap()) as usize;
        response.resize(size, 0);
        stream
            .read_exact(&mut response[10..])
            .expect("read the response");
        let response = TpmResponse::cast(&response).expect("a response");
        let rc = response.rc().expect("a response code");
        assert_eq!(rc, TpmRc::Fmt0(TpmRcBase::Success), "the TPM refused");
        response.unmarshal().expect("decode the response")
    }

    /// Makes a storage key under the owner hierarchy and keeps it at the
    /// persistent handle, as `systemd` or an administrator does. A key
    /// made from another `seed` is another key.
    fn persist_storage_key(&self, seed: u8) {
        let template = TpmtPublic {
            object_type: TpmAlgId::Ecc,
            name_alg: TpmAlgId::Sha256,
            object_attributes: TpmaObject::FIXED_TPM
                | TpmaObject::FIXED_PARENT
                | TpmaObject::SENSITIVE_DATA_ORIGIN
                | TpmaObject::USER_WITH_AUTH
                | TpmaObject::NO_DA
                | TpmaObject::RESTRICTED
                | TpmaObject::DECRYPT,
            parameters: TpmuPublicParms::Ecc(TpmsEccParms {
                symmetric: TpmtSymDefObject {
                    algorithm: TpmAlgId::Aes,
                    key_bits: TpmuSymKeyBits::Aes(TpmUint16::new(128)),
                    mode: TpmuSymMode::Aes(TpmAlgId::Cfb),
                },
                curve_id: TpmEccCurve::NistP256,
                ..TpmsEccParms::default()
            }),
            unique: TpmuPublicId::Ecc(TpmsEccPoint {
                x: Tpm2bEccParameter::try_from(&[seed; 32][..]).unwrap(),
                y: Tpm2bEccParameter::try_from(&[seed; 32][..]).unwrap(),
            }),
            ..TpmtPublic::default()
        };
        let made: TpmCreatePrimaryResponse = self.run(
            &TpmCreatePrimaryCommand {
                handles: [TpmHandle::new(TpmRh::Owner.value())],
                in_public: template.into(),
                ..TpmCreatePrimaryCommand::default()
            },
            true,
        );
        let [transient] = made.handles;
        let _: TpmEvictControlResponse = self.run(
            &TpmEvictControlCommand {
                handles: [TpmHandle::new(TpmRh::Owner.value()), transient],
                persistent_handle: TpmHandle::new(PERSISTENT),
            },
            true,
        );
        let _: TpmFlushContextResponse = self.run(
            &TpmFlushContextCommand {
                handles: [],
                flush_handle: transient,
            },
            false,
        );
    }

    fn evict_storage_key(&self) {
        let _: TpmEvictControlResponse = self.run(
            &TpmEvictControlCommand {
                handles: [
                    TpmHandle::new(TpmRh::Owner.value()),
                    TpmHandle::new(PERSISTENT),
                ],
                persistent_handle: TpmHandle::new(PERSISTENT),
            },
            true,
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

    assert!(matches!(
        host.store(&other).store("an item", &ITEM, b"other"),
        Err(Cause::Files(_))
    ));
    assert_eq!(fs::read(&key_file).expect("read the key file"), sealed);
    assert!(!host.key_file(FILE_KEY_FILE).exists());

    assert_eq!(
        host.store(&tpm)
            .lookup(&ITEM)
            .expect("lookup")
            .expect("item")
            .as_slice(),
        b"value"
    );
}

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
    assert_eq!(tpm.tpm().seal(&[0; 32]), Err(TpmFailure::OwnerPassword));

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

    let detail = match sealed_before.store(&tpm).lookup(&ITEM) {
        Err(Cause::Files(detail)) => detail,
        other => panic!("the store opened, or failed another way: {other:?}"),
    };
    assert!(
        detail.starts_with(
            "The owner hierarchy of this host's TPM has a password, which Minimal does not have, and a TPM seals the key of the encrypted file store, in "
        ) && detail.ends_with(
            ". Minimal keeps the file and makes no other key. The store opens again once the owner hierarchy of the TPM has no password"
        ),
        "{detail}"
    );
    // The store is not lost, so the refusal removes nothing.
    assert!(!detail.contains("rm "), "{detail}");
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

// Using the persistent storage key needs no owner authorization, so the store still opens, and
// a new one is still sealed, once the owner hierarchy has a password.
#[test]
#[ignore = "needs swtpm on PATH: run `just test-tpm-seal`"]
fn a_persistent_storage_key_seals_the_store_key_with_an_owner_password() {
    let host = Host::new();
    let tpm = OwnTpm::start(&host.tpm_state("tpm"));
    tpm.persist_storage_key(1);
    host.store(&tpm)
        .store("an item", &ITEM, b"value")
        .expect("store");
    let sealed = fs::read(host.key_file(TPM_KEY_FILE)).expect("read the key file");
    assert!(sealed.starts_with(MAGIC));
    assert_eq!(sealed[MAGIC.len()], PERSISTENT_PARENT);
    assert!(!host.key_file(FILE_KEY_FILE).exists());

    let tpm = tpm.restart();
    let read = |host: &Host, tpm: &OwnTpm| {
        host.store(tpm)
            .lookup(&ITEM)
            .expect("lookup")
            .expect("item")
            .to_vec()
    };
    assert_eq!(read(&host, &tpm), b"value");

    tpm.set_owner_password(b"an owner password");
    assert_eq!(read(&host, &tpm), b"value");
    let new = Host::new();
    new.store(&tpm)
        .store("an item", &ITEM, b"new")
        .expect("store under the persistent key");
    assert!(new.key_file(TPM_KEY_FILE).exists());
    assert!(!new.key_file(FILE_KEY_FILE).exists());
    assert_eq!(read(&new, &tpm), b"new");
}

#[test]
#[ignore = "needs swtpm on PATH: run `just test-tpm-seal`"]
fn a_store_whose_persistent_parent_is_gone_or_changed_is_refused() {
    let host = Host::new();
    let tpm = OwnTpm::start(&host.tpm_state("tpm"));
    tpm.persist_storage_key(1);
    host.store(&tpm)
        .store("an item", &ITEM, b"value")
        .expect("store");
    let key_file = host.key_file(TPM_KEY_FILE);
    let sealed = fs::read(&key_file).expect("read the key file");
    let refusal = |why: &str| {
        format!(
            "{why}, so the TPM cannot unseal the key of the encrypted file store, in {}. Minimal keeps the file and makes no other key. The store opens again once that storage key is back at its handle. The TPM makes the same key again under the owner hierarchy from the template that made it, unless someone cleared the TPM since, so whoever made that key can put it back. If it does not come back, the items are lost: run `rm '{}'` and `rm -r '{}'`, then `min auth login`, and `min secret set <name>` for each secret",
            key_file.display(),
            key_file.display(),
            host.secrets().display()
        )
    };
    let refused = |host: &Host, tpm: &OwnTpm| match host.store(tpm).lookup(&ITEM) {
        Err(Cause::Files(detail)) => detail,
        other => panic!("the store opened, or failed another way: {other:?}"),
    };

    tpm.evict_storage_key();
    assert_eq!(
        refused(&host, &tpm),
        refusal(
            "The TPM no longer holds the storage key at handle 0x81000001 that sealed this key"
        )
    );
    assert!(matches!(
        host.store(&tpm).store("an item", &ITEM, b"other"),
        Err(Cause::Files(_))
    ));

    tpm.persist_storage_key(2);
    assert_eq!(
        refused(&host, &tpm),
        refusal(
            "The TPM holds another storage key at handle 0x81000001 than the one that sealed this key"
        )
    );
    assert_eq!(fs::read(&key_file).expect("read the key file"), sealed);
    assert!(!host.key_file(FILE_KEY_FILE).exists());

    // The same template under the same owner seed is the same key.
    tpm.evict_storage_key();
    tpm.persist_storage_key(1);
    assert_eq!(
        host.store(&tpm)
            .lookup(&ITEM)
            .expect("lookup")
            .expect("item")
            .as_slice(),
        b"value"
    );
}

#[test]
#[ignore = "needs swtpm on PATH: run `just test-tpm-seal`"]
fn a_key_sealed_before_its_parent_was_recorded_still_opens() {
    let host = Host::new();
    let tpm = OwnTpm::start(&host.tpm_state("tpm"));
    host.store(&tpm)
        .store("an item", &ITEM, b"value")
        .expect("store");
    let key_file = host.key_file(TPM_KEY_FILE);
    let sealed = fs::read(&key_file).expect("read the key file");
    assert!(sealed.starts_with(MAGIC));
    assert_eq!(sealed[MAGIC.len()], DERIVED);
    // The earlier format is this one without its first nine bytes.
    fs::write(&key_file, &sealed[MAGIC.len() + 1..]).expect("write the earlier format");

    let read = || {
        host.store(&tpm)
            .lookup(&ITEM)
            .expect("lookup")
            .expect("item")
            .to_vec()
    };
    assert_eq!(read(), b"value");
    tpm.persist_storage_key(1);
    assert_eq!(read(), b"value");
}

/// The variable that makes this test binary a writer for
/// [`processes_that_write_at_once_make_one_key`]: the store's directory,
/// the TPM's TCTI, the go file and the item's account, with a line feed
/// between them.
const WRITER: &str = "BEP_FILE_STORE_WRITER";

const RACE: &str = "processes_that_write_at_once_make_one_key";

/// The TCTI of a TPM device that no host has.
const NO_TPM: &str = "device:/nonexistent/tpmrm0";

const VALUE_LEN: usize = 4096;

/// The account of a writer that writes until it is killed.
const KILLED: &str = "killed";

/// A writer: waits for the go file, writes its own item, and exits. A
/// failure exits with status 1 and says why.
fn write_as_a_process(spec: &str) {
    let [dir, tcti, go, account] = spec.split('\n').collect::<Vec<_>>()[..] else {
        panic!("not a writer's spec: {spec:?}");
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    while !Path::new(go).exists() {
        assert!(Instant::now() < deadline, "no go file in 30 s");
        std::thread::yield_now();
    }
    let dir = PathBuf::from(dir);
    let store = FileItems::new(dir.clone(), HostKeys::new(&dir, HostTpm::at(tcti)));
    let attributes = [("service", "dev.minimal.test"), ("account", account)];
    if account == KILLED {
        for round in 0u64.. {
            // A fixed width, so a part of one round's value is never a
            // whole value of another.
            let value = format!("{round:08}").repeat(VALUE_LEN / 8);
            if let Err(cause) = store.store("an item", &attributes, value.as_bytes()) {
                eprintln!("the writer failed: {cause}");
                std::process::exit(1);
            }
        }
    }
    if let Err(cause) = store.store("an item", &attributes, account.as_bytes()) {
        eprintln!("writer {account} failed: {cause}");
        std::process::exit(1);
    }
}

// `min` and the proxy are separate processes that share one store, and either can make its key.
// The lock is `flock`, so the test uses separate processes.
#[test]
#[ignore = "needs swtpm on PATH: run `just test-tpm-seal`"]
fn processes_that_write_at_once_make_one_key() {
    if let Ok(spec) = std::env::var(WRITER) {
        write_as_a_process(&spec);
        return;
    }
    const ROUNDS: usize = 5;
    const WRITERS: usize = 8;
    let host = Host::new();
    let tpm = OwnTpm::start(&host.tpm_state("tpm"));
    let mut sealed = 0;
    for round in 0..ROUNDS {
        let dir = host.dir.path().join(format!("round-{round}"));
        fs::create_dir(&dir).expect("mkdir");
        let secrets = dir.join("secrets");
        let go = dir.join("go");
        let writers: Vec<_> = (0..WRITERS)
            .map(|writer| {
                let tcti = if writer % 2 == 0 {
                    tpm.tcti()
                } else {
                    NO_TPM.to_owned()
                };
                let spec = format!("{}\n{tcti}\n{}\n{writer}", secrets.display(), go.display());
                Command::new(std::env::current_exe().expect("this test binary"))
                    .args(["--exact", RACE, "--include-ignored", "--nocapture"])
                    .env(WRITER, spec)
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    .spawn()
                    .expect("start a writer")
            })
            .collect();
        fs::write(&go, b"").expect("write the go file");
        // Every writer ends before a check, so none is still writing when
        // a failed check removes the directory.
        let ended: Vec<_> = writers
            .into_iter()
            .map(|writer| writer.wait_with_output().expect("wait for a writer"))
            .collect();

        let tpm_key = dir.join(format!("secrets{TPM_KEY_FILE}"));
        let file_key = dir.join(format!("secrets{FILE_KEY_FILE}"));
        assert!(
            tpm_key.exists() != file_key.exists(),
            "round {round}: not one key: {:?}",
            fs::read_dir(&dir).map(|entries| entries.count())
        );
        let tpm_won = tpm_key.exists();
        sealed += usize::from(tpm_won);
        // When the TPM sealed the key, a writer with no TPM cannot open it
        // and makes no key of its own. Every other writer wrote its item.
        let mut written = Vec::new();
        for (writer, output) in ended.iter().enumerate() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if tpm_won && writer % 2 == 1 {
                assert!(
                    !output.status.success(),
                    "round {round}: writer {writer} wrote"
                );
                assert!(
                    stderr.contains(&format!(
                        "writer {writer} failed: This host has no TPM device at /nonexistent/tpmrm0, and a TPM seals the key of the encrypted file store"
                    )),
                    "round {round}: {stderr}"
                );
            } else {
                assert!(output.status.success(), "round {round}: {stderr}");
                written.push(writer);
            }
        }
        let store = FileItems::new(secrets.clone(), HostKeys::new(&secrets, tpm.tpm()));
        for &writer in &written {
            let account = writer.to_string();
            let attributes = [
                ("service", "dev.minimal.test"),
                ("account", account.as_str()),
            ];
            assert_eq!(
                store
                    .lookup(&attributes)
                    .expect("lookup")
                    .expect("the writer's item")
                    .as_slice(),
                account.as_bytes(),
                "round {round}"
            );
        }
        let items = fs::read_dir(&secrets)
            .expect("read the store")
            .filter(|entry| {
                entry
                    .as_ref()
                    .is_ok_and(|entry| entry.path().extension().is_some_and(|ext| ext == "item"))
            })
            .count();
        assert_eq!(items, written.len(), "round {round}");
    }
    eprintln!("{sealed} of {ROUNDS} rounds sealed the key with the TPM");
}

// This kills the process. It does not cut the power, which the syncs are for.
#[test]
#[ignore = "needs swtpm on PATH: run `just test-tpm-seal`"]
fn a_writer_killed_at_any_moment_leaves_a_store_that_reads() {
    if let Ok(spec) = std::env::var(WRITER) {
        write_as_a_process(&spec);
        return;
    }
    const KILLS: u64 = 20;
    let host = Host::new();
    let mut tpm = OwnTpm::start(&host.tpm_state("tpm"));
    for kill in 0..KILLS {
        // Half the stores are new, so some kills land while the key is
        // made. The others go on from the store before.
        let dir = host.dir.path().join(format!("store-{}", kill / 2));
        fs::create_dir_all(&dir).expect("mkdir");
        let secrets = dir.join("secrets");
        let go = dir.join("go");
        fs::write(&go, b"").expect("write the go file");
        // The two kills of one store use the same TPM, or the same lack of
        // one, so the key that one of them made opens for the other.
        let with_tpm = kill % 4 < 2;
        let tcti = if with_tpm {
            tpm.tcti()
        } else {
            NO_TPM.to_owned()
        };
        let mut writer = Command::new(std::env::current_exe().expect("this test binary"))
            .args([
                "--exact",
                "a_writer_killed_at_any_moment_leaves_a_store_that_reads",
                "--include-ignored",
                "--nocapture",
            ])
            .env(
                WRITER,
                format!("{}\n{tcti}\n{}\n{KILLED}", secrets.display(), go.display()),
            )
            .stdout(Stdio::null())
            .spawn()
            .expect("start the writer");
        std::thread::sleep(Duration::from_millis(5 + 7 * kill));
        writer.kill().expect("kill the writer");
        // A writer that stopped on its own did not prove anything.
        let status = writer.wait().expect("reap the writer");
        assert_eq!(
            std::os::unix::process::ExitStatusExt::signal(&status),
            Some(libc::SIGKILL),
            "kill {kill}: the writer ended before the kill: {status}"
        );
        // The kernel's resource manager flushes what a dead process left
        // in the TPM. An `swtpm` over TCP has none, so it restarts.
        tpm = tpm.restart();

        // The check reads the store as the writer did: with the TPM, now on
        // the port of the restarted `swtpm`, or with none.
        let reader = if with_tpm {
            tpm.tpm()
        } else {
            HostTpm::at(NO_TPM)
        };
        let store = FileItems::new(secrets.clone(), HostKeys::new(&secrets, reader));
        let attributes = [("service", "dev.minimal.test"), ("account", KILLED)];
        match store.lookup(&attributes) {
            // Only the first kill of a store can leave no item. The second
            // replaces the item that the write after the first one made.
            Ok(None) if kill % 2 == 0 => {}
            Ok(None) => panic!("kill {kill}: the item that the store held is gone"),
            // The write after the kill before, or a whole value of the
            // writer: one round's number in eight digits, again and again.
            Ok(Some(value)) if value.as_slice() == b"after" => {}
            Ok(Some(value)) => {
                assert!(
                    value.len() == VALUE_LEN
                        && value[..8].iter().all(u8::is_ascii_digit)
                        && value.chunks(8).all(|chunk| chunk == &value[..8]),
                    "kill {kill}: a part of a value, {} bytes",
                    value.len()
                );
            }
            Err(cause) => panic!("kill {kill}: the store does not read: {cause}"),
        }
        store
            .store("an item", &attributes, b"after")
            .unwrap_or_else(|cause| panic!("kill {kill}: no write after the kill: {cause}"));
    }
}
