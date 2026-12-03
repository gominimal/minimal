//! The items of this host: the user's Secret Service where there is one,
//! and Minimal's encrypted file store where there is none.
//!
//! A desktop session has a Secret Service with a default collection, and
//! every item goes there, as before. A host with no Secret Service, such as
//! a server reached over SSH, keeps its items in the encrypted file store
//! ([`age_items`](crate::age_items)). [`HostItems`] is both, behind
//! [`Items`], and `bep` and `min` use it for every item they keep.
//!
//! Secret Service is absent when this process reaches no session bus
//! ([`Cause::Unreachable`]), when the bus has no Secret Service
//! ([`Cause::NoProvider`]), and, for a write, when Secret Service has no
//! default collection to take the item ([`Cause::NoCollection`]). A locked
//! keyring, and a Secret Service that does not answer or fails, are not
//! absent: their errors stand, and nothing moves to the file store.
//!
//! * A write goes to Secret Service, and to the file store only when
//!   Secret Service is absent. No setting is needed, and the command that
//!   wrote says which store took the item.
//! * A read asks Secret Service first. It asks the file store when Secret
//!   Service is absent or holds no such item, because a host can lose its
//!   Secret Service, or gain one, after an item was stored.
//! * A removal removes the item from both.
//!
//! [`Items::place`] names the store that holds an item, so a message never
//! names a store that the item is not in.
//!
//! A session bus that this process cannot reach does not prove that the
//! host has no keyring: the same user can have a desktop session whose
//! keyring holds items, and reach the host over SSH.
//! [`Items::lookup_everywhere`] is for the caller that must tell the two
//! apart. It answers "no item" only when Secret Service said so.

use std::path::Path;
use std::time::Duration;

use zeroize::Zeroizing;

use crate::age_items::{AgeItems, HostKeys, KeySource};
use crate::sealed_tpm::HostTpm;
use crate::secret_items::{Cause, Items, Place, SessionItems};

/// The directory of the encrypted file store, inside Minimal's data
/// directory.
const FILES_DIR: &str = "secrets";

/// The encrypted file store of this host, or `None` when no home directory
/// names its place.
fn host_files() -> Option<AgeItems<HostKeys<HostTpm>>> {
    let dir = paths::try_minimal_data_dir()?
        .as_utf8_path()
        .as_std_path()
        .join(FILES_DIR);
    let keys = HostKeys::new(&dir, HostTpm::device());
    Some(AgeItems::new(dir, keys))
}

/// Secret Service, and the encrypted file store where Secret Service is
/// absent.
#[derive(Debug, Clone)]
pub struct HostItems<P = SessionItems, K = HostKeys<HostTpm>> {
    service: P,
    files: Option<AgeItems<K>>,
}

impl Default for HostItems {
    fn default() -> Self {
        Self::new()
    }
}

impl HostItems {
    /// The items of this host, with
    /// [`TIMEOUT`](crate::secret_items::TIMEOUT) for each Secret Service
    /// call.
    #[must_use]
    pub fn new() -> Self {
        Self::over(SessionItems::new(), host_files())
    }

    /// The items of this host, with `timeout` for each Secret Service call.
    #[must_use]
    pub fn within(timeout: Duration) -> Self {
        Self::over(SessionItems::within(timeout), host_files())
    }
}

/// An attribute that no item carries. A search for it is one call that a
/// Secret Service that runs answers with no match.
const PROBE: &str = "dev.minimal.secret.probe";

/// Whether `cause` says that this host has no Secret Service to ask.
const fn absent(cause: &Cause) -> bool {
    matches!(cause, Cause::Unreachable(_) | Cause::NoProvider(_))
}

impl<P: Items, K: KeySource> HostItems<P, K> {
    /// The items in `service`, and in `files` where `service` is absent.
    pub fn over(service: P, files: Option<AgeItems<K>>) -> Self {
        Self { service, files }
    }

    /// The directory of the encrypted file store, or `None` on a host with
    /// no home directory.
    pub fn files_dir(&self) -> Option<&Path> {
        self.files.as_ref().map(AgeItems::dir)
    }

    /// `place` as a message names it after "in" or "from", with the
    /// directory of the encrypted file store when the place is that store.
    pub fn named(&self, place: Place) -> String {
        match self.files_dir() {
            Some(dir) => place.in_dir(dir),
            None => place.to_string(),
        }
    }

    /// Checks that a write has a store to go to: Secret Service when it
    /// answers, and otherwise the encrypted file store, whose key is made
    /// now when it has none. A command asks before a person types a secret
    /// or signs in.
    ///
    /// # Errors
    ///
    /// Any error of Secret Service that does not say it is absent, and any
    /// error of the file store.
    pub fn ready(&self) -> Result<(), Cause> {
        match self.service.attribute_values(&[(PROBE, "absent")], PROBE) {
            Ok(_) => Ok(()),
            Err(cause) if absent(&cause) => self.files_after(cause)?.ready().map(|_| ()),
            Err(cause) => Err(cause),
        }
    }

    /// The store that a listing with no items names, after "in": Secret
    /// Service when it answers, and otherwise the encrypted file store
    /// with its directory.
    ///
    /// # Errors
    ///
    /// Any error of Secret Service that does not say it is absent.
    pub fn searched(&self) -> Result<String, Cause> {
        match self.service.attribute_values(&[(PROBE, "absent")], PROBE) {
            Ok(_) => Ok(Place::SecretService.to_string()),
            Err(cause) if absent(&cause) => Ok(format!(
                "the encrypted file store in {}",
                self.files_after(cause)?.dir().display()
            )),
            Err(cause) => Err(cause),
        }
    }

    /// The file store, for a call that Secret Service did not take because
    /// of `cause`. With no file store, `cause` is the answer.
    fn files_after(&self, cause: Cause) -> Result<&AgeItems<K>, Cause> {
        match &self.files {
            Some(files) => {
                tracing::debug!(
                    cause = %cause,
                    store = %files.dir().display(),
                    "Secret Service is absent, so the item is in the encrypted file store"
                );
                Ok(files)
            }
            None => Err(cause),
        }
    }
}

impl<P: Items, K: KeySource> Items for HostItems<P, K> {
    fn lookup(&self, attributes: &[(&str, &str)]) -> Result<Option<Zeroizing<Vec<u8>>>, Cause> {
        match self.service.lookup(attributes) {
            Ok(Some(secret)) => Ok(Some(secret)),
            Ok(None) => match &self.files {
                Some(files) => files.lookup(attributes),
                None => Ok(None),
            },
            Err(cause) if absent(&cause) => self.files_after(cause)?.lookup(attributes),
            Err(cause) => Err(cause),
        }
    }

    fn lookup_everywhere(
        &self,
        attributes: &[(&str, &str)],
    ) -> Result<Option<Zeroizing<Vec<u8>>>, Cause> {
        match self.service.lookup(attributes) {
            Err(cause) if absent(&cause) => {
                // The file store holds none, and a keyring that this
                // session cannot reach can hold it. So the absence is the
                // answer, and never "no item".
                match self.files_after(cause.clone())?.lookup(attributes)? {
                    Some(secret) => Ok(Some(secret)),
                    None => Err(cause),
                }
            }
            _ => self.lookup(attributes),
        }
    }

    fn store(&self, label: &str, attributes: &[(&str, &str)], secret: &[u8]) -> Result<(), Cause> {
        match self.service.store(label, attributes, secret) {
            Ok(()) => {
                // An older copy in the file store would outlive a later
                // removal by a session that sees Secret Service alone.
                if let Some(files) = &self.files
                    && let Err(cause) = files.clear(attributes)
                {
                    tracing::warn!(
                        cause = %cause,
                        "Secret Service took an item, and the encrypted file store did not remove its older copy"
                    );
                }
                Ok(())
            }
            Err(cause) if absent(&cause) || matches!(cause, Cause::NoCollection(_)) => {
                self.files_after(cause)?.store(label, attributes, secret)
            }
            Err(cause) => Err(cause),
        }
    }

    fn clear(&self, attributes: &[(&str, &str)]) -> Result<usize, Cause> {
        // Secret Service first: a locked keyring then stops the removal
        // before the file store loses its copy.
        let removed = match self.service.clear(attributes) {
            Ok(removed) => removed,
            Err(cause) if absent(&cause) => {
                self.files_after(cause)?;
                0
            }
            Err(cause) => return Err(cause),
        };
        match &self.files {
            Some(files) => Ok(removed + files.clear(attributes)?),
            None => Ok(removed),
        }
    }

    fn attribute_values(
        &self,
        attributes: &[(&str, &str)],
        key: &str,
    ) -> Result<Vec<String>, Cause> {
        let mut values = match self.service.attribute_values(attributes, key) {
            Ok(values) => values,
            Err(cause) if absent(&cause) => {
                self.files_after(cause)?;
                Vec::new()
            }
            Err(cause) => return Err(cause),
        };
        if let Some(files) = &self.files {
            values.extend(files.attribute_values(attributes, key)?);
            values.sort();
        }
        Ok(values)
    }

    fn place(&self, attributes: &[(&str, &str)]) -> Result<Option<Place>, Cause> {
        match self.service.place(attributes) {
            Ok(Some(place)) => return Ok(Some(place)),
            Ok(None) => {}
            Err(cause) if absent(&cause) => {
                self.files_after(cause)?;
            }
            Err(cause) => return Err(cause),
        }
        match &self.files {
            Some(files) => files.place(attributes),
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::age_items::testing::MemoryKeys;
    use crate::secret_items::MemoryItems;

    const A: [(&str, &str); 1] = [("service", "a")];

    struct Host {
        _dir: tempfile::TempDir,
        service: MemoryItems,
        files: AgeItems<MemoryKeys>,
        items: HostItems<MemoryItems, MemoryKeys>,
    }

    fn host() -> Host {
        let dir = tempfile::tempdir().unwrap();
        let service = MemoryItems::default();
        let files = AgeItems::new(dir.path().join("secrets"), MemoryKeys::default());
        Host {
            items: HostItems::over(service.clone(), Some(files.clone())),
            _dir: dir,
            service,
            files,
        }
    }

    fn unreachable() -> Cause {
        Cause::Unreachable("no session bus answered".into())
    }

    fn no_provider() -> Cause {
        Cause::NoProvider("the session bus has no Secret Service".into())
    }

    #[test]
    fn a_host_with_secret_service_keeps_its_items_there() {
        let host = host();
        host.items.store("l", &A, b"value").unwrap();
        assert_eq!(host.service.len(), 1);
        assert!(!host.files.dir().exists(), "the file store was made");
        assert_eq!(host.items.lookup(&A).unwrap().unwrap().as_slice(), b"value");
        assert_eq!(host.items.place(&A).unwrap(), Some(Place::SecretService));
        assert_eq!(host.items.attribute_values(&A, "service").unwrap(), ["a"]);
        assert_eq!(host.items.clear(&A).unwrap(), 1);
        assert_eq!(host.items.lookup(&A).unwrap(), None);
        assert_eq!(host.items.place(&A).unwrap(), None);
    }

    #[test]
    fn a_host_with_no_secret_service_keeps_its_items_in_the_file_store() {
        for absence in [unreachable(), no_provider()] {
            let host = host();
            host.service.set_failure(Some(absence));
            host.items.store("l", &A, b"value").unwrap();
            assert_eq!(host.service.len(), 0);
            assert_eq!(host.items.lookup(&A).unwrap().unwrap().as_slice(), b"value");
            assert_eq!(host.items.place(&A).unwrap(), Some(Place::FileStoreTpm));
            assert_eq!(host.items.attribute_values(&A, "service").unwrap(), ["a"]);
            assert_eq!(host.items.clear(&A).unwrap(), 1);
            assert_eq!(host.items.lookup(&A).unwrap(), None);
        }
    }

    /// A Secret Service that answers and has no default collection.
    #[derive(Clone)]
    struct NoCollection(MemoryItems);

    impl Items for NoCollection {
        fn lookup(&self, attributes: &[(&str, &str)]) -> Result<Option<Zeroizing<Vec<u8>>>, Cause> {
            self.0.lookup(attributes)
        }
        fn store(&self, _: &str, _: &[(&str, &str)], _: &[u8]) -> Result<(), Cause> {
            Err(Cause::NoCollection(
                "Secret Service has no default collection".into(),
            ))
        }
        fn clear(&self, attributes: &[(&str, &str)]) -> Result<usize, Cause> {
            self.0.clear(attributes)
        }
        fn attribute_values(
            &self,
            attributes: &[(&str, &str)],
            key: &str,
        ) -> Result<Vec<String>, Cause> {
            self.0.attribute_values(attributes, key)
        }
    }

    #[test]
    fn a_secret_service_with_no_default_collection_sends_a_write_to_the_file_store() {
        let dir = tempfile::tempdir().unwrap();
        let files = AgeItems::new(dir.path().join("secrets"), MemoryKeys::default());
        let items = HostItems::over(NoCollection(MemoryItems::default()), Some(files));
        items.store("l", &A, b"value").unwrap();
        // Secret Service answers the read with no item, and the file
        // store holds it.
        assert_eq!(items.lookup(&A).unwrap().unwrap().as_slice(), b"value");
        assert_eq!(items.place(&A).unwrap(), Some(Place::FileStoreTpm));
        assert_eq!(items.clear(&A).unwrap(), 1);
    }

    #[test]
    fn a_secret_service_that_is_locked_or_fails_stays_an_error() {
        for cause in [
            Cause::Locked("the default collection is locked".into()),
            Cause::NoAnswer(Duration::from_secs(60)),
            Cause::Unsettled("the answer did not arrive".into()),
            Cause::Other("the session bus refused the connection".into()),
        ] {
            let host = host();
            host.service.set_failure(Some(cause.clone()));
            assert_eq!(host.items.store("l", &A, b"v"), Err(cause.clone()));
            assert_eq!(host.items.lookup(&A), Err(cause.clone()));
            assert_eq!(host.items.clear(&A), Err(cause.clone()));
            assert_eq!(
                host.items.attribute_values(&A, "service"),
                Err(cause.clone())
            );
            assert_eq!(host.items.place(&A), Err(cause));
            assert!(!host.files.dir().exists(), "the file store was used");
        }
    }

    #[test]
    fn a_locked_keyring_stops_a_removal_before_the_file_store_loses_its_copy() {
        let host = host();
        host.service.set_failure(Some(unreachable()));
        host.items.store("l", &A, b"value").unwrap();
        host.service
            .set_failure(Some(Cause::Locked("a matching item is locked".into())));
        assert!(matches!(host.items.clear(&A), Err(Cause::Locked(_))));
        host.service.set_failure(Some(unreachable()));
        assert!(host.items.lookup(&A).unwrap().is_some());
    }

    #[test]
    fn an_item_is_found_in_the_store_that_holds_it_when_secret_service_comes_and_goes() {
        let host = host();
        // Stored over SSH, with no Secret Service.
        host.service.set_failure(Some(unreachable()));
        host.items.store("l", &A, b"in a file").unwrap();

        // Read from a desktop session: Secret Service answers and holds
        // no such item.
        host.service.set_failure(None);
        assert_eq!(
            host.items.lookup(&A).unwrap().unwrap().as_slice(),
            b"in a file"
        );
        assert_eq!(host.items.place(&A).unwrap(), Some(Place::FileStoreTpm));

        // Stored again there: Secret Service takes it, and the copy in the file
        // store goes.
        host.items.store("l", &A, b"service").unwrap();
        assert_eq!(host.items.place(&A).unwrap(), Some(Place::SecretService));
        assert_eq!(host.files.lookup(&A).unwrap(), None);
        assert_eq!(
            host.items.lookup(&A).unwrap().unwrap().as_slice(),
            b"service"
        );

        // A removal removes the item from both stores.
        host.files.store("l", &A, b"stale").unwrap();
        assert_eq!(host.items.clear(&A).unwrap(), 2);
        assert_eq!(host.items.lookup(&A).unwrap(), None);
    }

    // No setting chooses the file store: a host with no Secret Service and
    // no TPM keeps the item under a key in a file, and names that place.
    #[test]
    fn a_host_with_no_secret_service_and_no_tpm_needs_no_setting() {
        use crate::age_items::testing::MemoryTpm;
        use crate::age_items::{HostKeys, TpmFailure};

        let dir = tempfile::tempdir().unwrap();
        let secrets = dir.path().join("secrets");
        let tpm = MemoryTpm::failing(TpmFailure::Absent(
            "This host has no TPM device at /dev/tpmrm0".into(),
        ));
        let service = MemoryItems::default();
        service.set_failure(Some(unreachable()));
        let items = HostItems::over(
            service,
            Some(AgeItems::new(secrets.clone(), HostKeys::new(&secrets, tpm))),
        );
        assert_eq!(items.lookup(&A).unwrap(), None);
        items.ready().expect("the file store takes a write");
        items.store("l", &A, b"value").unwrap();
        assert_eq!(items.lookup(&A).unwrap().unwrap().as_slice(), b"value");
        let place = items.place(&A).unwrap().unwrap();
        assert_eq!(place, Place::FileStoreFile);
        assert_eq!(
            items.named(place),
            format!(
                "the encrypted file store in {}, with its key in a file beside it",
                secrets.display()
            )
        );
        assert_eq!(items.named(Place::SecretService), "Secret Service");
        assert_eq!(
            items.named(Place::FileStoreTpm),
            format!(
                "the encrypted file store in {}, with its key sealed by the TPM",
                secrets.display()
            )
        );
    }

    // The proxy's key store asks with `lookup_everywhere`. A keyring that
    // this session cannot reach can hold the key, so "no item" is not the
    // answer unless the file store holds it or Secret Service said so.
    #[test]
    fn a_lookup_everywhere_does_not_take_an_absent_secret_service_for_no_item() {
        for absence in [unreachable(), no_provider()] {
            let host = host();
            assert_eq!(host.items.lookup_everywhere(&A).unwrap(), None);

            host.service.set_failure(Some(absence.clone()));
            assert_eq!(host.items.lookup(&A).unwrap(), None);
            assert_eq!(host.items.lookup_everywhere(&A), Err(absence.clone()));

            // An item that the file store holds is found.
            host.items.store("l", &A, b"value").unwrap();
            assert_eq!(
                host.items
                    .lookup_everywhere(&A)
                    .unwrap()
                    .unwrap()
                    .as_slice(),
                b"value"
            );

            // A Secret Service that answers and holds none is "no item".
            host.service.set_failure(None);
            host.items.clear(&A).unwrap();
            assert_eq!(host.items.lookup_everywhere(&A).unwrap(), None);

            let locked = Cause::Locked("the default collection is locked".into());
            host.service.set_failure(Some(locked.clone()));
            assert_eq!(host.items.lookup_everywhere(&A), Err(locked));
        }
    }

    #[test]
    fn a_write_is_checked_before_a_person_gives_a_secret() {
        let host = host();
        host.items.ready().expect("Secret Service answers");
        assert_eq!(host.items.searched().unwrap(), "Secret Service");
        assert!(!host.files.dir().exists());

        host.service.set_failure(Some(no_provider()));
        host.items.ready().expect("the file store has a key");
        assert_eq!(
            host.items.searched().unwrap(),
            format!("the encrypted file store in {}", host.files.dir().display())
        );

        let locked = Cause::Locked("Secret Service says it is locked".into());
        host.service.set_failure(Some(locked.clone()));
        assert_eq!(host.items.ready(), Err(locked.clone()));
        assert_eq!(host.items.searched(), Err(locked));
    }

    #[test]
    fn a_host_with_no_home_directory_reports_secret_service_as_it_is() {
        let service = MemoryItems::default();
        service.set_failure(Some(unreachable()));
        let items: HostItems<MemoryItems, MemoryKeys> = HostItems::over(service, None);
        assert_eq!(items.store("l", &A, b"v"), Err(unreachable()));
        assert_eq!(items.lookup(&A), Err(unreachable()));
        assert_eq!(items.lookup_everywhere(&A), Err(unreachable()));
        assert_eq!(items.files_dir(), None);
        assert_eq!(
            items.named(Place::FileStoreTpm),
            "the encrypted file store, with its key sealed by the TPM"
        );
    }
}
