//! The TPM that seals the key of Minimal's sealed store
//! ([`sealed_items`](crate::sealed_items)).
//!
//! [`HostTpm`] reaches the TPM through the `tss-esapi` crate, in the process
//! that needs the key. It runs no `tpm2-tools` command. The crate links the
//! system's `tpm2-tss` libraries, which the static release build does not
//! have, so the code is behind the `tpm-seal` cargo feature. A build
//! without the feature has no TPM for the sealed store, and says so.
//!
//! The key is the data of a sealed data object under the owner hierarchy's
//! ECC storage key, the parent that the proxy's own TPM keys have
//! ([`tpm`](crate::tpm)). The object is `fixedTPM` and `fixedParent`, so
//! only the TPM that made it loads it, and `noDA`. Like each proxy key, it
//! has its own authorization value of 256 bits, so a member of the group
//! that owns the TPM device who cannot read the store's files cannot
//! unseal the key. The blob that [`TpmSeal::seal`] gives holds that value
//! and the object's public and private parts.
//!
//! The device is the kernel's resource manager, `/dev/tpmrm0`. Linux
//! distributions give it to root and to one group, often `tss`, so a user
//! outside that group has no TPM here.

use crate::sealed_items::{KEY_LEN, Key, TpmFailure, TpmSeal};

/// The TPM device that a host's store uses.
#[cfg_attr(
    not(any(feature = "tpm-seal", test)),
    expect(dead_code, reason = "only a build with `tpm-seal` asks the device")
)]
const DEVICE: &str = "/dev/tpmrm0";

/// The TPM of this host.
#[derive(Debug, Clone)]
pub struct HostTpm {
    /// The TCTI, as `tpm2-tss` names it.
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

    /// Why this process has no TPM device to use, or `None` when it opens
    /// the device. A TCTI that is not the device is not checked here.
    #[cfg_attr(
        not(feature = "tpm-seal"),
        expect(dead_code, reason = "only a build with `tpm-seal` asks the device")
    )]
    fn absent(&self) -> Option<TpmFailure> {
        if self.tcti != crate::tpm::DEVICE_TCTI {
            return None;
        }
        let opened = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(DEVICE);
        match opened {
            Ok(_) => None,
            Err(err) => Some(device_failure(&err)),
        }
    }
}

/// The failure for a TPM device that did not open.
#[cfg_attr(
    not(any(feature = "tpm-seal", test)),
    expect(dead_code, reason = "only a build with `tpm-seal` asks the device")
)]
fn device_failure(err: &std::io::Error) -> TpmFailure {
    match err.kind() {
        std::io::ErrorKind::NotFound => {
            TpmFailure::Absent(format!("This host has no TPM device at {DEVICE}"))
        }
        std::io::ErrorKind::PermissionDenied => TpmFailure::Absent(format!(
            "This user cannot open the TPM device {DEVICE}, which belongs to another user and group"
        )),
        _ => TpmFailure::Failed(format!("the TPM device {DEVICE} did not open: {err}")),
    }
}

#[cfg(not(feature = "tpm-seal"))]
impl TpmSeal for HostTpm {
    fn seal(&self, _key: &[u8; KEY_LEN]) -> Result<Vec<u8>, TpmFailure> {
        Err(not_built())
    }

    fn unseal(&self, _blob: &[u8]) -> Result<Key, TpmFailure> {
        Err(not_built())
    }
}

#[cfg(not(feature = "tpm-seal"))]
fn not_built() -> TpmFailure {
    TpmFailure::Absent("This build of Minimal does not use a TPM for its sealed store".into())
}

#[cfg(feature = "tpm-seal")]
impl TpmSeal for HostTpm {
    fn seal(&self, key: &[u8; KEY_LEN]) -> Result<Vec<u8>, TpmFailure> {
        if let Some(absent) = self.absent() {
            return Err(absent);
        }
        esapi::seal(&self.tcti, key)
    }

    fn unseal(&self, blob: &[u8]) -> Result<Key, TpmFailure> {
        if let Some(absent) = self.absent() {
            return Err(absent);
        }
        esapi::unseal(&self.tcti, blob)
    }
}

#[cfg(feature = "tpm-seal")]
mod esapi {
    use std::str::FromStr as _;

    use tss_esapi::attributes::ObjectAttributesBuilder;
    use tss_esapi::handles::{KeyHandle, ObjectHandle};
    use tss_esapi::interface_types::algorithm::{HashingAlgorithm, PublicAlgorithm};
    use tss_esapi::interface_types::ecc::EccCurve;
    use tss_esapi::interface_types::resource_handles::Hierarchy;
    use tss_esapi::interface_types::session_handles::AuthSession;
    use tss_esapi::structures::{
        Auth, Digest, EccPoint, KeyedHashScheme, Private, Public, PublicBuilder,
        PublicEccParametersBuilder, PublicKeyedHashParameters, SensitiveData,
        SymmetricDefinitionObject,
    };
    use tss_esapi::traits::{Marshall as _, UnMarshall as _};
    use tss_esapi::{Context, TctiNameConf};
    use zeroize::Zeroizing;

    use super::{KEY_LEN, Key, TpmFailure};

    /// The length of the object's authorization value: the digest length
    /// of its name algorithm, SHA-256.
    const AUTH_LEN: usize = 32;

    fn failed(action: &str, err: impl std::fmt::Display) -> TpmFailure {
        TpmFailure::Failed(format!("the TPM did not {action}: {err}"))
    }

    /// The owner hierarchy's ECC storage key.
    fn storage_template() -> Result<Public, TpmFailure> {
        let attributes = ObjectAttributesBuilder::new()
            .with_fixed_tpm(true)
            .with_fixed_parent(true)
            .with_sensitive_data_origin(true)
            .with_user_with_auth(true)
            .with_no_da(true)
            .with_restricted(true)
            .with_decrypt(true)
            .build()
            .map_err(|err| failed("take the storage key template", err))?;
        let parameters = PublicEccParametersBuilder::new_restricted_decryption_key(
            SymmetricDefinitionObject::AES_128_CFB,
            EccCurve::NistP256,
        )
        .build()
        .map_err(|err| failed("take the storage key template", err))?;
        PublicBuilder::new()
            .with_public_algorithm(PublicAlgorithm::Ecc)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(attributes)
            .with_ecc_parameters(parameters)
            .with_ecc_unique_identifier(EccPoint::default())
            .build()
            .map_err(|err| failed("take the storage key template", err))
    }

    /// A sealed data object that cannot leave this TPM or its parent.
    fn sealed_template() -> Result<Public, TpmFailure> {
        let attributes = ObjectAttributesBuilder::new()
            .with_fixed_tpm(true)
            .with_fixed_parent(true)
            .with_user_with_auth(true)
            .with_no_da(true)
            .build()
            .map_err(|err| failed("take the sealed object template", err))?;
        PublicBuilder::new()
            .with_public_algorithm(PublicAlgorithm::KeyedHash)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(attributes)
            .with_keyed_hash_parameters(PublicKeyedHashParameters::new(KeyedHashScheme::Null))
            .with_keyed_hash_unique_identifier(Digest::default())
            .build()
            .map_err(|err| failed("take the sealed object template", err))
    }

    /// A context on the TPM, with its storage key loaded. The storage key
    /// is flushed when this drops, because a TPM with no resource manager
    /// keeps what a context leaves.
    struct Session {
        context: Context,
        storage: KeyHandle,
    }

    impl Session {
        fn open(tcti: &str) -> Result<Self, TpmFailure> {
            let conf = TctiNameConf::from_str(tcti).map_err(|err| failed("take its TCTI", err))?;
            let mut context = Context::new(conf).map_err(|err| failed("answer", err))?;
            context.set_sessions((Some(AuthSession::Password), None, None));
            let storage = context
                .create_primary(
                    Hierarchy::Owner,
                    storage_template()?,
                    None,
                    None,
                    None,
                    None,
                )
                .map_err(|err| failed("make its storage key", err))?
                .key_handle;
            Ok(Self { context, storage })
        }

        /// The data of the sealed object in `public` and `private`.
        fn unseal(
            &mut self,
            auth: &Auth,
            public: Public,
            private: Private,
        ) -> Result<Key, TpmFailure> {
            let object = self
                .context
                .load(self.storage, private, public)
                .map_err(|err| failed("load the sealed key", err))?;
            let handle = ObjectHandle::from(object);
            let unsealed = self
                .context
                .tr_set_auth(handle, auth.clone())
                .and_then(|()| self.context.unseal(handle));
            let _ = self.context.flush_context(handle);
            let data: SensitiveData = unsealed.map_err(|err| failed("unseal the key", err))?;
            let data = Zeroizing::new(data.value().to_vec());
            let key: [u8; KEY_LEN] = data.as_slice().try_into().map_err(|_| {
                TpmFailure::Failed("the TPM unsealed data that is not the store's key".into())
            })?;
            Ok(Zeroizing::new(key))
        }
    }

    impl Drop for Session {
        fn drop(&mut self) {
            let _ = self.context.flush_context(self.storage.into());
        }
    }

    fn not_a_blob() -> TpmFailure {
        TpmFailure::Failed("the file is not a key that a TPM sealed for Minimal".into())
    }

    pub(super) fn seal(tcti: &str, key: &[u8; KEY_LEN]) -> Result<Vec<u8>, TpmFailure> {
        let mut auth_value = Zeroizing::new([0u8; AUTH_LEN]);
        getrandom::fill(auth_value.as_mut())
            .map_err(|err| TpmFailure::Failed(format!("the random source failed: {err}")))?;
        let auth = Auth::try_from(auth_value.to_vec())
            .map_err(|err| failed("take the authorization", err))?;
        let data =
            SensitiveData::try_from(key.to_vec()).map_err(|err| failed("take the key", err))?;

        let mut session = Session::open(tcti)?;
        let created = session
            .context
            .create(
                session.storage,
                sealed_template()?,
                Some(auth.clone()),
                Some(data),
                None,
                None,
            )
            .map_err(|err| failed("seal the key", err))?;
        // The TPM is usable when it also loads and unseals what it made.
        let opened = session.unseal(
            &auth,
            created.out_public.clone(),
            created.out_private.clone(),
        )?;
        if opened.as_slice() != key.as_slice() {
            return Err(TpmFailure::Failed(
                "the TPM unsealed another key than the one it sealed".into(),
            ));
        }

        let public = created
            .out_public
            .marshall()
            .map_err(|err| failed("encode the sealed key", err))?;
        let public_len = u16::try_from(public.len()).map_err(|_| not_a_blob())?;
        let mut blob = auth_value.to_vec();
        blob.extend_from_slice(&public_len.to_be_bytes());
        blob.extend_from_slice(&public);
        blob.extend_from_slice(created.out_private.value());
        Ok(blob)
    }

    pub(super) fn unseal(tcti: &str, blob: &[u8]) -> Result<Key, TpmFailure> {
        let (auth, rest) = blob.split_at_checked(AUTH_LEN).ok_or_else(not_a_blob)?;
        let (len, rest) = rest.split_at_checked(2).ok_or_else(not_a_blob)?;
        let len = usize::from(u16::from_be_bytes([len[0], len[1]]));
        let (public, private) = rest.split_at_checked(len).ok_or_else(not_a_blob)?;
        let auth = Auth::try_from(auth.to_vec()).map_err(|_| not_a_blob())?;
        let public = Public::unmarshall(public).map_err(|_| not_a_blob())?;
        let private = Private::try_from(private.to_vec()).map_err(|_| not_a_blob())?;
        Session::open(tcti)?.unseal(&auth, public, private)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tpm_device_that_does_not_open_says_why() {
        let missing = std::io::Error::from(std::io::ErrorKind::NotFound);
        assert_eq!(
            device_failure(&missing),
            TpmFailure::Absent("This host has no TPM device at /dev/tpmrm0".into())
        );
        let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        assert_eq!(
            device_failure(&denied),
            TpmFailure::Absent(
                "This user cannot open the TPM device /dev/tpmrm0, which belongs to another user and group".into()
            )
        );
        // A device that is there and fails is not a host with no TPM.
        let busy = std::io::Error::from(std::io::ErrorKind::ResourceBusy);
        assert!(matches!(device_failure(&busy), TpmFailure::Failed(_)));
    }

    #[cfg(not(feature = "tpm-seal"))]
    #[test]
    fn a_build_without_the_tpm_backend_says_so() {
        let tpm = HostTpm::device();
        let absent = TpmFailure::Absent(
            "This build of Minimal does not use a TPM for its sealed store".into(),
        );
        assert_eq!(tpm.seal(&[0; KEY_LEN]), Err(absent.clone()));
        assert_eq!(tpm.unseal(&[]).map(|_| ()), Err(absent));
    }
}
