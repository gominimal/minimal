//! The TPM that seals the key of Minimal's encrypted file store
//! ([`file_items`](crate::file_items)).
//!
//! [`HostTpm`] speaks to the TPM itself, in the process that needs the key:
//! it writes each TPM 2.0 command to the device and reads the response. The
//! `tpm2-protocol` crate encodes the commands and decodes the responses. No
//! system library and no `tpm2-tools` command is involved, so every build
//! has this backend.
//!
//! The key is the data of a sealed data object under a storage key of the
//! owner hierarchy. The parent is the persistent storage key at
//! [`PERSISTENT_STORAGE`] when the TPM keeps a usable one there, as a
//! TPM that `systemd` or an administrator set up does. Otherwise it is the
//! ECC storage key that Minimal derives with `TPM2_CreatePrimary`, the
//! parent that the proxy's own TPM keys have ([`tpm`](crate::tpm)). Using
//! a persistent key takes no owner authorization, so a TPM whose owner
//! hierarchy has a password still seals and unseals under it. Deriving a
//! key takes the owner's password, which Minimal does not have. The blob
//! records which parent sealed the key, and the persistent key's name, so
//! the key is unsealed under the same parent. The object is `fixedTPM`
//! and `fixedParent`, so only the TPM that made it loads it, under that
//! parent alone, and `noDA`. A sealed data object
//! takes at most [`SEALED_MAX`] bytes, and the key is shorter. Like each
//! proxy key, it
//! has its own authorization value of 256 bits, so a member of the group
//! that owns the TPM device who cannot read the store's files cannot
//! unseal the key. The blob that [`TpmSeal::seal`] gives holds that value
//! and the object's public and private parts.
//!
//! Each command is authorized with a password session: the authorization
//! value goes to the TPM as it is, with no session key. The commands and
//! the responses, the key among them, cross to the TPM in the clear, as
//! they do for any local caller without an encrypted session.
//!
//! The device is the kernel's resource manager, `/dev/tpmrm0`. Linux
//! distributions give it to root and to one group, often `tss`, so a user
//! outside that group has no TPM here.

use std::io::{Read as _, Write as _};

use tpm2_protocol::basic::{TpmHandle, TpmUint16};
use tpm2_protocol::constant::TPM_MAX_COMMAND_SIZE;
use tpm2_protocol::data::{
    Tpm2bAuth, Tpm2bData, Tpm2bDigest, Tpm2bPrivate, Tpm2bSensitiveCreate, Tpm2bSensitiveData,
    TpmAlgId, TpmEccCurve, TpmRc, TpmRcBase, TpmRh, TpmSt, TpmaObject, TpmlPcrSelection,
    TpmsAuthCommand, TpmsEccParms, TpmsEccPoint, TpmsKeyedhashParms, TpmsSensitiveCreate,
    TpmtPublic, TpmtSymDefObject, TpmuPublicId, TpmuPublicParms, TpmuSymKeyBits, TpmuSymMode,
};
use tpm2_protocol::frame::{
    TpmCreateCommand, TpmCreatePrimaryCommand, TpmCreatePrimaryResponse, TpmCreateResponse,
    TpmFlushContextCommand, TpmFlushContextResponse, TpmFrame, TpmLoadCommand, TpmLoadResponse,
    TpmReadPublicCommand, TpmReadPublicResponse, TpmResponse, TpmUnmarshalBody, TpmUnsealCommand,
    TpmUnsealResponse, tpm_marshal_command,
};
use tpm2_protocol::{TpmMarshal as _, TpmUnmarshal as _, TpmWriter};
use zeroize::Zeroizing;

use crate::file_items::{SEALED_MAX, TpmFailure, TpmSeal};

/// The length of the sealed object's authorization value: the digest
/// length of its name algorithm, SHA-256.
const AUTH_LEN: usize = 32;

/// The length of the header of a TPM response: its tag, its size and its
/// response code.
const HEADER_LEN: usize = 10;

/// The handle of the owner hierarchy's persistent storage key, where the
/// TCG's provisioning guidance and `systemd` keep it.
pub const PERSISTENT_STORAGE: u32 = 0x8100_0001;

/// The start of a blob that records its parent. A blob without it is one
/// that an earlier Minimal sealed under the derived storage key: it starts
/// with a random authorization value, and its rest does not parse as this
/// format.
const BLOB_MAGIC: &[u8; 8] = b"MINSEAL2";

/// The parent of a blob sealed under the derived storage key.
const PARENT_DERIVED: u8 = 0;

/// The parent of a blob sealed under the persistent storage key. The
/// key's name follows, as a length of two bytes and the name.
const PARENT_PERSISTENT: u8 = 1;

/// The TPM of this host.
#[derive(Debug, Clone)]
pub struct HostTpm {
    /// Where the TPM is, as `tpm2-tss` names it: `device:` and a path, or
    /// `swtpm:host=` and a host, `,port=` and a port.
    tcti: String,
}

impl HostTpm {
    /// The TPM behind the kernel's resource manager.
    #[must_use]
    pub fn device() -> Self {
        Self::at(crate::tpm::DEVICE_TCTI)
    }

    /// The TPM at `tcti`. A test names a software TPM.
    #[must_use]
    pub fn at(tcti: impl Into<String>) -> Self {
        Self { tcti: tcti.into() }
    }
}

/// The failure for a TPM device that did not open.
fn device_failure(device: &str, err: &std::io::Error) -> TpmFailure {
    match err.kind() {
        std::io::ErrorKind::NotFound => {
            TpmFailure::Absent(format!("This host has no TPM device at {device}"))
        }
        std::io::ErrorKind::PermissionDenied => TpmFailure::Denied(format!(
            "This user cannot open the TPM device {device}, which belongs to another user and group"
        )),
        _ => TpmFailure::Failed(format!("the TPM device {device} did not open: {err}")),
    }
}

fn failed(action: &str, err: impl std::fmt::Display) -> TpmFailure {
    TpmFailure::Failed(format!("the TPM did not {action}: {err}"))
}

fn not_a_blob() -> TpmFailure {
    TpmFailure::Failed("the file is not a key that a TPM sealed for Minimal".into())
}

/// The longest wait for one read from, or one write to, an `swtpm`.
const SWTPM_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// The byte stream to a TPM.
enum Transport {
    /// A TPM character device. One write is one command, and one read is
    /// its whole response.
    Device(std::fs::File),
    /// The command channel of an `swtpm`, which takes the same bytes.
    Swtpm(std::net::TcpStream),
}

impl Transport {
    fn open(tcti: &str) -> Result<Self, TpmFailure> {
        if let Some(device) = tcti.strip_prefix("device:") {
            return std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(device)
                .map(Self::Device)
                .map_err(|err| device_failure(device, &err));
        }
        let Some(conf) = tcti.strip_prefix("swtpm:") else {
            return Err(failed("take its TCTI", tcti));
        };
        let mut host = "localhost";
        let mut port: u16 = 2321;
        for (name, value) in conf.split(',').filter_map(|pair| pair.split_once('=')) {
            match name {
                "host" => host = value,
                "port" => port = value.parse().map_err(|err| failed("take its TCTI", err))?,
                _ => {}
            }
        }
        let stream =
            std::net::TcpStream::connect((host, port)).map_err(|err| failed("answer", err))?;
        // A simulator that takes the connection and sends nothing must not
        // hold the caller for ever.
        stream
            .set_read_timeout(Some(SWTPM_TIMEOUT))
            .and_then(|()| stream.set_write_timeout(Some(SWTPM_TIMEOUT)))
            .map_err(|err| failed("answer", err))?;
        Ok(Self::Swtpm(stream))
    }

    /// Sends one command, and gives the response to it.
    fn transmit(&mut self, command: &[u8]) -> std::io::Result<Zeroizing<Vec<u8>>> {
        let mut response = Zeroizing::new(vec![0u8; TPM_MAX_COMMAND_SIZE]);
        let len = match self {
            Self::Device(device) => {
                device.write_all(command)?;
                device.read(&mut response)?
            }
            Self::Swtpm(stream) => {
                stream.write_all(command)?;
                let mut header = [0u8; HEADER_LEN];
                stream.read_exact(&mut header)?;
                let [_, _, s0, s1, s2, s3, ..] = header;
                let size = u32::from_be_bytes([s0, s1, s2, s3]);
                let (head, body) = response.split_at_mut(HEADER_LEN);
                head.copy_from_slice(&header);
                let body = usize::try_from(size)
                    .ok()
                    .and_then(|size| size.checked_sub(HEADER_LEN))
                    .and_then(|len| body.get_mut(..len))
                    .ok_or(std::io::ErrorKind::InvalidData)?;
                stream.read_exact(body)?;
                HEADER_LEN + body.len()
            }
        };
        response.truncate(len);
        Ok(response)
    }

    /// Runs `command`, and gives the body of the response. `auth` is the
    /// authorization value of the command's one handle that needs it, sent
    /// in a password session.
    fn run<C: TpmFrame, R: TpmUnmarshalBody>(
        &mut self,
        action: &str,
        command: &C,
        auth: Option<&[u8]>,
    ) -> Result<R, TpmFailure> {
        self.answer(action, command, auth)?
            .map_err(|rc| failed(action, rc))
    }

    /// As [`run`](Self::run), with the response code of a command that
    /// the TPM refused, for a caller that reads it.
    fn answer<C: TpmFrame, R: TpmUnmarshalBody>(
        &mut self,
        action: &str,
        command: &C,
        auth: Option<&[u8]>,
    ) -> Result<Result<R, TpmRc>, TpmFailure> {
        let failed = |err: &dyn std::fmt::Display| failed(action, err);
        let sessions = match auth {
            Some(auth) => vec![TpmsAuthCommand {
                session_handle: TpmHandle::new(TpmRh::Pw.value()),
                hmac: Tpm2bAuth::try_from(auth).map_err(|err| failed(&err))?,
                ..TpmsAuthCommand::default()
            }],
            None => Vec::new(),
        };
        let tag = if sessions.is_empty() {
            TpmSt::NoSessions
        } else {
            TpmSt::Sessions
        };
        let mut frame = Zeroizing::new([0u8; TPM_MAX_COMMAND_SIZE]);
        let mut writer = TpmWriter::new(frame.as_mut_slice());
        tpm_marshal_command(command, tag, &sessions, &mut writer).map_err(|err| failed(&err))?;
        let response = self
            .transmit(writer.as_bytes())
            .map_err(|err| failed(&err))?;
        let response = TpmResponse::cast(&response).map_err(|err| failed(&err))?;
        let rc = response.rc().map_err(|err| failed(&err))?;
        if rc != TpmRc::Fmt0(TpmRcBase::Success) {
            return Ok(Err(rc));
        }
        response.unmarshal().map(Ok).map_err(|err| failed(&err))
    }
}

/// Whether `rc` is the TPM's answer to the empty owner password when the
/// owner hierarchy has one: `TPM_RC_BAD_AUTH`. The owner hierarchy is
/// exempt from dictionary-attack lockout, so a TPM answers a wrong owner
/// password with this code and never with `TPM_RC_AUTH_FAIL`.
fn owner_has_password(rc: TpmRc) -> bool {
    rc.base() == TpmRcBase::BadAuth
}

/// The owner hierarchy's ECC storage key.
fn storage_template() -> TpmtPublic {
    TpmtPublic {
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
        unique: TpmuPublicId::Ecc(TpmsEccPoint::default()),
        ..TpmtPublic::default()
    }
}

/// Whether `public` is a storage key that the sealed data object can have
/// as its parent, used with the empty password: a restricted decryption
/// key of this TPM, with a symmetric AES scheme for its children, that
/// takes a password and is exempt from dictionary-attack lockout, so a
/// wrong password never counts toward a lockout.
fn usable_storage(public: &TpmtPublic) -> bool {
    let needed = TpmaObject::FIXED_TPM
        | TpmaObject::FIXED_PARENT
        | TpmaObject::USER_WITH_AUTH
        | TpmaObject::NO_DA
        | TpmaObject::RESTRICTED
        | TpmaObject::DECRYPT;
    let symmetric = match &public.parameters {
        TpmuPublicParms::Ecc(parms) => parms.symmetric.algorithm,
        TpmuPublicParms::Rsa(parms) => parms.symmetric.algorithm,
        _ => return false,
    };
    public.object_attributes.contains(needed)
        && !public.object_attributes.contains(TpmaObject::SIGN_ENCRYPT)
        && symmetric == TpmAlgId::Aes
}

/// The storage key that seals, or sealed, a key.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Parent {
    /// The key that Minimal derives under the owner hierarchy.
    Derived,
    /// The persistent storage key, with its name when it sealed the key.
    Persistent(Vec<u8>),
}

/// A sealed key as its file holds it.
struct Blob<'a> {
    parent: Parent,
    auth: &'a [u8],
    public: TpmtPublic,
    private: Tpm2bPrivate,
}

impl<'a> Blob<'a> {
    /// The blob in `bytes`, in the format that records its parent or in
    /// the earlier one.
    fn parse(bytes: &'a [u8]) -> Result<Self, TpmFailure> {
        if let Some(blob) = bytes
            .strip_prefix(BLOB_MAGIC.as_slice())
            .and_then(Self::parse_recorded)
        {
            return Ok(blob);
        }
        Self::parse_object(Parent::Derived, bytes).ok_or_else(not_a_blob)
    }

    fn parse_recorded(bytes: &'a [u8]) -> Option<Self> {
        let (&kind, rest) = bytes.split_first()?;
        match kind {
            PARENT_DERIVED => Self::parse_object(Parent::Derived, rest),
            PARENT_PERSISTENT => {
                let (name, rest) = take_sized(rest)?;
                Self::parse_object(Parent::Persistent(name.to_vec()), rest)
            }
            _ => None,
        }
    }

    /// The authorization value, the public part and the private part.
    fn parse_object(parent: Parent, bytes: &'a [u8]) -> Option<Self> {
        let (auth, rest) = bytes.split_at_checked(AUTH_LEN)?;
        let (public, private) = take_sized(rest)?;
        let (public, rest) = TpmtPublic::unmarshal(public).ok()?;
        if !rest.is_empty() {
            return None;
        }
        let private = Tpm2bPrivate::try_from(private).ok()?;
        Some(Self {
            parent,
            auth,
            public,
            private,
        })
    }
}

/// A length of two bytes and that many bytes, and what follows them.
fn take_sized(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len, rest) = bytes.split_at_checked(2)?;
    let len = usize::from(u16::from_be_bytes(len.try_into().ok()?));
    rest.split_at_checked(len)
}

/// Appends `bytes` with its length of two bytes.
fn put_sized(blob: &mut Vec<u8>, bytes: &[u8]) -> Result<(), TpmFailure> {
    let len = u16::try_from(bytes.len()).ok().ok_or_else(not_a_blob)?;
    blob.extend_from_slice(&len.to_be_bytes());
    blob.extend_from_slice(bytes);
    Ok(())
}

/// A sealed data object that cannot leave this TPM or its parent.
fn sealed_template() -> TpmtPublic {
    TpmtPublic {
        object_type: TpmAlgId::KeyedHash,
        name_alg: TpmAlgId::Sha256,
        object_attributes: TpmaObject::FIXED_TPM
            | TpmaObject::FIXED_PARENT
            | TpmaObject::USER_WITH_AUTH
            | TpmaObject::NO_DA,
        parameters: TpmuPublicParms::KeyedHash(TpmsKeyedhashParms::default()),
        unique: TpmuPublicId::KeyedHash(Tpm2bDigest::default()),
        ..TpmtPublic::default()
    }
}

/// A TPM with its storage key loaded. A derived storage key is flushed
/// when this drops, because a TPM with no resource manager keeps what a
/// caller leaves. The persistent one stays.
struct Session {
    tpm: Transport,
    storage: TpmHandle,
    derived: bool,
}

/// What the TPM holds at [`PERSISTENT_STORAGE`].
enum Persistent {
    /// Nothing.
    Absent,
    /// A key with this name, and whether it is a usable storage key
    /// ([`usable_storage`]).
    Key { usable: bool, name: Vec<u8> },
}

/// Reads the public area of what the TPM holds at [`PERSISTENT_STORAGE`].
fn read_persistent(tpm: &mut Transport) -> Result<Persistent, TpmFailure> {
    let command = TpmReadPublicCommand {
        handles: [TpmHandle::new(PERSISTENT_STORAGE)],
    };
    let action = "read its persistent storage key";
    match tpm.answer::<_, TpmReadPublicResponse>(action, &command, None)? {
        Ok(read) => Ok(Persistent::Key {
            usable: usable_storage(&read.out_public.inner),
            name: read.name.to_vec(),
        }),
        Err(rc) if rc.base() == TpmRcBase::Handle => Ok(Persistent::Absent),
        Err(rc) => Err(failed(action, rc)),
    }
}

impl Session {
    /// A session under the persistent storage key.
    fn persistent(tpm: Transport) -> Self {
        Self {
            tpm,
            storage: TpmHandle::new(PERSISTENT_STORAGE),
            derived: false,
        }
    }

    /// A session under the storage key that Minimal derives.
    fn open(mut tpm: Transport) -> Result<Self, TpmFailure> {
        let command = TpmCreatePrimaryCommand {
            handles: [TpmHandle::new(TpmRh::Owner.value())],
            in_public: storage_template().into(),
            ..TpmCreatePrimaryCommand::default()
        };
        let action = "make its storage key";
        let made: TpmCreatePrimaryResponse = match tpm.answer(action, &command, Some(&[]))? {
            Ok(made) => made,
            // The owner hierarchy has a password. Minimal has none to
            // give, so this TPM is one it cannot use, as an absent one is.
            // Every other refusal is a failure of a TPM that is there.
            Err(rc) if owner_has_password(rc) => {
                return Err(TpmFailure::OwnerPassword);
            }
            Err(rc) => return Err(failed(action, rc)),
        };
        let [storage] = made.handles;
        Ok(Self {
            tpm,
            storage,
            derived: true,
        })
    }

    fn flush(&mut self, handle: TpmHandle) {
        let command = TpmFlushContextCommand {
            handles: [],
            flush_handle: handle,
        };
        let flushed: Result<TpmFlushContextResponse, _> =
            self.tpm.run("flush what it loaded", &command, None);
        if let Err(err) = flushed {
            tracing::debug!(?err, "the TPM kept an object of the encrypted file store");
        }
    }

    /// The data of the sealed object in `public` and `private`.
    fn unseal(
        &mut self,
        auth: &[u8],
        public: TpmtPublic,
        private: Tpm2bPrivate,
    ) -> Result<Zeroizing<Vec<u8>>, TpmFailure> {
        let command = TpmLoadCommand {
            handles: [self.storage],
            in_private: private,
            in_public: public.into(),
        };
        let loaded: TpmLoadResponse = self.tpm.run("load the sealed key", &command, Some(&[]))?;
        let [object] = loaded.handles;
        let command = TpmUnsealCommand { handles: [object] };
        let unsealed: Result<TpmUnsealResponse, _> =
            self.tpm.run("unseal the key", &command, Some(auth));
        self.flush(object);
        Ok(Zeroizing::new(unsealed?.out_data.to_vec()))
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if self.derived {
            self.flush(self.storage);
        }
    }
}

/// Whether `rc` refuses the empty password of a key that has another one.
/// The persistent key is `noDA`, so a TPM answers with
/// `TPM_RC_BAD_AUTH`.
fn wrong_password(rc: TpmRc) -> bool {
    rc.base() == TpmRcBase::BadAuth
}

impl Session {
    /// Creates the sealed data object of `key` under this session's
    /// storage key, or gives the TPM's refusal.
    fn create(
        &mut self,
        auth: &[u8],
        key: &[u8],
    ) -> Result<Result<TpmCreateResponse, TpmRc>, TpmFailure> {
        let command = TpmCreateCommand {
            handles: [self.storage],
            in_sensitive: Tpm2bSensitiveCreate::from(TpmsSensitiveCreate {
                user_auth: Tpm2bAuth::try_from(auth)
                    .map_err(|err| failed("take the authorization", err))?,
                data: Tpm2bSensitiveData::try_from(key)
                    .map_err(|err| failed("take the key", err))?,
            }),
            in_public: sealed_template().into(),
            outside_info: Tpm2bData::default(),
            creation_pcr: TpmlPcrSelection::default(),
        };
        self.tpm.answer(SEAL, &command, Some(&[]))
    }
}

const SEAL: &str = "seal the key";

impl HostTpm {
    /// Seals `key` under the persistent storage key when the TPM keeps a
    /// usable one, and under the derived one otherwise. A persistent key
    /// whose password is not empty is passed over.
    fn create(
        &self,
        auth: &[u8],
        key: &[u8],
    ) -> Result<(Session, Parent, TpmCreateResponse), TpmFailure> {
        let mut tpm = Transport::open(&self.tcti)?;
        if let Persistent::Key { usable: true, name } = read_persistent(&mut tpm)? {
            let mut session = Session::persistent(tpm);
            match session.create(auth, key)? {
                // The name recorded is the one the TPM gives for the parent
                // that sealed the object, in its creation data. Another
                // client can replace the key at the handle after the read,
                // and then nothing is recorded.
                Ok(created) => {
                    let sealed_by = created.creation_data.inner.parent_name.to_vec();
                    if sealed_by != name {
                        return Err(failed(
                            SEAL,
                            "the persistent storage key changed while the key was sealed",
                        ));
                    }
                    return Ok((session, Parent::Persistent(name), created));
                }
                Err(rc) if wrong_password(rc) => tracing::info!(
                    "the TPM's persistent storage key has a password, so Minimal derives its own"
                ),
                Err(rc) => return Err(failed(SEAL, rc)),
            }
            drop(session);
            tpm = Transport::open(&self.tcti)?;
        }
        let mut session = Session::open(tpm)?;
        let created = session.create(auth, key)?.map_err(|rc| failed(SEAL, rc))?;
        Ok((session, Parent::Derived, created))
    }
}

impl TpmSeal for HostTpm {
    fn seal(&self, key: &[u8]) -> Result<Vec<u8>, TpmFailure> {
        if key.len() > SEALED_MAX {
            return Err(TpmFailure::Failed(format!(
                "a TPM seals at most {SEALED_MAX} bytes, and the key has {}",
                key.len()
            )));
        }
        let mut auth = Zeroizing::new([0u8; AUTH_LEN]);
        getrandom::fill(auth.as_mut())
            .map_err(|err| TpmFailure::Failed(format!("the random source failed: {err}")))?;

        let (mut session, parent, created) = self.create(auth.as_slice(), key)?;
        // The TPM is usable when it also loads and unseals what it made.
        let opened = session.unseal(
            auth.as_slice(),
            created.out_public.inner.clone(),
            created.out_private,
        )?;
        if opened.as_slice() != key {
            return Err(TpmFailure::Failed(
                "the TPM unsealed another key than the one it sealed".into(),
            ));
        }

        let mut public = [0u8; TPM_MAX_COMMAND_SIZE];
        let mut writer = TpmWriter::new(&mut public);
        created
            .out_public
            .inner
            .marshal(&mut writer)
            .map_err(|err| failed("encode the sealed key", err))?;
        let mut blob = BLOB_MAGIC.to_vec();
        match &parent {
            Parent::Derived => blob.push(PARENT_DERIVED),
            Parent::Persistent(name) => {
                blob.push(PARENT_PERSISTENT);
                put_sized(&mut blob, name)?;
            }
        }
        blob.extend_from_slice(auth.as_slice());
        put_sized(&mut blob, writer.as_bytes())?;
        blob.extend_from_slice(&created.out_private);
        Ok(blob)
    }

    fn unseal(&self, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmFailure> {
        // A host with no TPM says so, whatever the file holds.
        let mut tpm = Transport::open(&self.tcti)?;
        let blob = Blob::parse(blob)?;
        let mut session = match &blob.parent {
            Parent::Derived => Session::open(tpm)?,
            Parent::Persistent(sealed_by) => {
                let handle = format!("{PERSISTENT_STORAGE:#010x}");
                match read_persistent(&mut tpm)? {
                    Persistent::Key { name, .. } if &name == sealed_by => Session::persistent(tpm),
                    Persistent::Key { .. } => {
                        return Err(TpmFailure::Parent(format!(
                            "The TPM holds another storage key at handle {handle} than the one that sealed this key"
                        )));
                    }
                    Persistent::Absent => {
                        return Err(TpmFailure::Parent(format!(
                            "The TPM no longer holds the storage key at handle {handle} that sealed this key"
                        )));
                    }
                }
            }
        };
        session.unseal(blob.auth, blob.public, blob.private)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tpm_device_that_does_not_open_says_why() {
        let missing = std::io::Error::from(std::io::ErrorKind::NotFound);
        assert_eq!(
            device_failure("/dev/tpmrm0", &missing),
            TpmFailure::Absent("This host has no TPM device at /dev/tpmrm0".into())
        );
        let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        assert_eq!(
            device_failure("/dev/tpmrm0", &denied),
            TpmFailure::Denied(
                "This user cannot open the TPM device /dev/tpmrm0, which belongs to another user and group".into()
            )
        );
        // A device that is there and fails is not a host with no TPM.
        let busy = std::io::Error::from(std::io::ErrorKind::ResourceBusy);
        assert!(matches!(
            device_failure("/dev/tpmrm0", &busy),
            TpmFailure::Failed(_)
        ));
    }

    /// The parts of a blob after its parent, as every format has them.
    fn object() -> Vec<u8> {
        let mut public = [0u8; TPM_MAX_COMMAND_SIZE];
        let mut writer = TpmWriter::new(&mut public);
        sealed_template().marshal(&mut writer).unwrap();
        let mut object = vec![7u8; AUTH_LEN];
        put_sized(&mut object, writer.as_bytes()).unwrap();
        object.extend_from_slice(&[0, 3, 1, 2, 3]);
        object
    }

    // A blob that an earlier Minimal sealed has no parent recorded, and
    // its parent is the derived storage key. A blob in this format names
    // its parent, and the persistent key's name with it.
    #[test]
    fn a_blob_names_the_parent_that_sealed_it() {
        let old = object();
        let parsed = Blob::parse(&old).unwrap();
        assert_eq!(parsed.parent, Parent::Derived);
        assert_eq!(parsed.auth, [7u8; AUTH_LEN]);
        assert_eq!(parsed.public, sealed_template());

        let mut derived = BLOB_MAGIC.to_vec();
        derived.push(PARENT_DERIVED);
        derived.extend_from_slice(&old);
        assert_eq!(Blob::parse(&derived).unwrap().parent, Parent::Derived);

        let mut persistent = BLOB_MAGIC.to_vec();
        persistent.push(PARENT_PERSISTENT);
        put_sized(&mut persistent, b"a name").unwrap();
        persistent.extend_from_slice(&old);
        assert_eq!(
            Blob::parse(&persistent).unwrap().parent,
            Parent::Persistent(b"a name".to_vec())
        );

        // An unknown parent, a cut blob and bytes after the public part
        // are not a blob.
        let mut unknown = BLOB_MAGIC.to_vec();
        unknown.push(9);
        unknown.extend_from_slice(&old);
        for bytes in [
            &unknown[..],
            &persistent[..persistent.len() - old.len() + 10],
            &old[..AUTH_LEN + 1],
            &[][..],
        ] {
            assert_eq!(Blob::parse(bytes).err(), Some(not_a_blob()));
        }
    }

    // The persistent key is a parent only when it is a restricted
    // decryption key of this TPM that takes the empty password with no
    // lockout, and has an AES scheme for its children.
    #[test]
    fn only_a_storage_key_is_a_usable_parent() {
        assert!(usable_storage(&storage_template()));
        let without = |attribute: TpmaObject| {
            let mut public = storage_template();
            public.object_attributes &= !attribute;
            public
        };
        for attribute in [
            TpmaObject::FIXED_TPM,
            TpmaObject::FIXED_PARENT,
            TpmaObject::USER_WITH_AUTH,
            TpmaObject::NO_DA,
            TpmaObject::RESTRICTED,
            TpmaObject::DECRYPT,
        ] {
            assert!(!usable_storage(&without(attribute)), "{attribute:?}");
        }
        let mut signing = storage_template();
        signing.object_attributes |= TpmaObject::SIGN_ENCRYPT;
        assert!(!usable_storage(&signing));
        let mut no_scheme = storage_template();
        if let TpmuPublicParms::Ecc(parms) = &mut no_scheme.parameters {
            parms.symmetric.algorithm = TpmAlgId::Null;
        }
        assert!(!usable_storage(&no_scheme));
        assert!(!usable_storage(&sealed_template()));
    }

    #[test]
    fn a_host_with_no_tpm_device_has_no_tpm() {
        let tpm = HostTpm::at("device:/nonexistent/tpmrm0");
        let absent =
            TpmFailure::Absent("This host has no TPM device at /nonexistent/tpmrm0".into());
        assert_eq!(tpm.seal(&[0; 32]), Err(absent.clone()));
        // A key that no sealed data object takes is not a host with no TPM.
        assert!(matches!(
            tpm.seal(&[0; SEALED_MAX + 1]),
            Err(TpmFailure::Failed(_))
        ));
        assert_eq!(tpm.unseal(&[]).map(|_| ()), Err(absent));
    }
}
