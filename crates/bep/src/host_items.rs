//! The items of this host: Secret Service, and private files where the
//! host has no Secret Service.
//!
//! [`HostItems`] asks Secret Service first. A write goes to
//! [`FileItems`] only when Secret Service is absent, which
//! [`falls_back`] decides: no session bus, no Secret Service on the bus, or
//! a Secret Service with no default collection to write to. A locked
//! keyring, a Secret Service that does not answer, and every other failure
//! stay errors, so a locked desktop keyring never sends a secret to a file.
//!
//! A read asks both. An item that Secret Service does not list is looked
//! for in the files, so an item that was saved with no Secret Service is
//! still found after one appears. When both hold an item under the same
//! attributes, Secret Service is the one that is read. A write that Secret
//! Service takes removes the copy in the files, so the two do not drift. A
//! clear removes from both.

use std::path::PathBuf;
use std::time::Duration;

use zeroize::Zeroizing;

use crate::file_items::FileItems;
use crate::secret_items::{Cause, Items, SessionItems, TIMEOUT};

/// Where an item is held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// In Secret Service.
    SecretService,
    /// In a private file ([`FileItems`]).
    Files,
}

/// Whether a call that Secret Service failed with `cause` goes to the
/// private files: only when the cause says that no Secret Service is there
/// to hold the item.
#[must_use]
pub fn falls_back(cause: &Cause) -> bool {
    matches!(
        cause,
        Cause::Unreachable(_) | Cause::NoProvider(_) | Cause::NoCollection(_)
    )
}

/// The answer of Secret Service, or `None` when it is absent.
fn present<T>(answer: Result<T, Cause>) -> Result<Option<T>, Cause> {
    match answer {
        Ok(value) => Ok(Some(value)),
        Err(cause) if falls_back(&cause) => {
            tracing::debug!(%cause, "Secret Service is absent, so the private files answer");
            Ok(None)
        }
        Err(cause) => Err(cause),
    }
}

/// Secret Service, and the private files for a host with none.
#[derive(Debug, Clone)]
pub struct HostItems<S = SessionItems, F = FileItems> {
    service: S,
    files: F,
}

impl Default for HostItems {
    fn default() -> Self {
        Self::new()
    }
}

impl HostItems {
    /// The user's Secret Service and private files, with [`TIMEOUT`] for
    /// each call to Secret Service.
    #[must_use]
    pub fn new() -> Self {
        Self::within(TIMEOUT)
    }

    /// The same, with `timeout` for each call to Secret Service.
    #[must_use]
    pub fn within(timeout: Duration) -> Self {
        Self::over(SessionItems::within(timeout), FileItems::at_home())
    }
}

impl<S: Items> HostItems<S, FileItems> {
    /// The directory of the private files, when a file there holds the
    /// item under `attributes` and Secret Service lists none. Reads no
    /// secret.
    ///
    /// # Errors
    ///
    /// As [`HostItems::place_of`].
    pub fn file_dir_of(&self, attributes: &[(&str, &str)]) -> Result<Option<PathBuf>, Cause> {
        match self.place_of(attributes)? {
            Some(Place::Files) => self.files.dir().map(|dir| Some(dir.to_owned())),
            _ => Ok(None),
        }
    }
}

impl<S: Items, F: Items> HostItems<S, F> {
    /// The items over `service` and `files`.
    pub fn over(service: S, files: F) -> Self {
        Self { service, files }
    }

    /// Where the item under `attributes` is held, or `None` when no item
    /// matches. Secret Service is named when it lists the item, locked or
    /// not, because that is the item a read gives. Reads no secret.
    ///
    /// # Errors
    ///
    /// When Secret Service is there and does not answer the search, or the
    /// private files are refused.
    pub fn place_of(&self, attributes: &[(&str, &str)]) -> Result<Option<Place>, Cause> {
        let Some((key, _)) = attributes.first() else {
            return Ok(None);
        };
        let listed = present(self.service.attribute_values(attributes, key))?;
        if listed.is_some_and(|values| !values.is_empty()) {
            return Ok(Some(Place::SecretService));
        }
        let in_files = !self.files.attribute_values(attributes, key)?.is_empty();
        Ok(in_files.then_some(Place::Files))
    }
}

impl<S: Items, F: Items> Items for HostItems<S, F> {
    fn lookup(&self, attributes: &[(&str, &str)]) -> Result<Option<Zeroizing<Vec<u8>>>, Cause> {
        match present(self.service.lookup(attributes))?.flatten() {
            Some(secret) => Ok(Some(secret)),
            None => self.files.lookup(attributes),
        }
    }

    fn store(&self, label: &str, attributes: &[(&str, &str)], secret: &[u8]) -> Result<(), Cause> {
        match present(self.service.store(label, attributes, secret))? {
            // Secret Service has the item now, and it is the one a read
            // gives. An older copy in the files would be read again when
            // Secret Service is absent, so it goes.
            Some(()) => self.files.clear(attributes).map(|_| ()).map_err(|cause| {
                Cause::Unsettled(format!(
                    "Secret Service stored the item, and an older copy of it in a private file was not removed: {cause}"
                ))
            }),
            None => self.files.store(label, attributes, secret),
        }
    }

    fn clear(&self, attributes: &[(&str, &str)]) -> Result<usize, Cause> {
        let in_service = present(self.service.clear(attributes))?.unwrap_or(0);
        match self.files.clear(attributes) {
            Ok(in_files) => Ok(in_service + in_files),
            // Nothing was removed.
            Err(cause) if in_service == 0 => Err(cause),
            Err(cause) => Err(Cause::Unsettled(format!(
                "Secret Service removed {in_service} matching items, and a copy in a private file was not removed: {cause}"
            ))),
        }
    }

    fn attribute_values(
        &self,
        attributes: &[(&str, &str)],
        key: &str,
    ) -> Result<Vec<String>, Cause> {
        let mut values =
            present(self.service.attribute_values(attributes, key))?.unwrap_or_default();
        values.extend(self.files.attribute_values(attributes, key)?);
        values.sort();
        Ok(values)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret_items::MemoryItems;

    const ONE: &[(&str, &str)] = &[("service", "dev.minimal.test"), ("id", "one")];
    const SERVICE: &[(&str, &str)] = &[("service", "dev.minimal.test")];

    fn absent() -> [Cause; 3] {
        [
            Cause::Unreachable("no session bus answered".into()),
            Cause::NoProvider("the session bus has no Secret Service".into()),
            Cause::NoCollection("Secret Service has no default collection".into()),
        ]
    }

    fn present_and_failing() -> [Cause; 5] {
        [
            Cause::Locked("the default collection is locked".into()),
            Cause::NoAnswer(Duration::from_secs(60)),
            Cause::Unsettled("the answer from Secret Service did not arrive".into()),
            Cause::Other("org.freedesktop.DBus.Error.Failed".into()),
            Cause::Files("did not read /home/u/.local/share/minimal/secrets".into()),
        ]
    }

    /// Secret Service and the files, each held in memory.
    fn host() -> (
        MemoryItems,
        MemoryItems,
        HostItems<MemoryItems, MemoryItems>,
    ) {
        let service = MemoryItems::default();
        let files = MemoryItems::default();
        let host = HostItems::over(service.clone(), files.clone());
        (service, files, host)
    }

    // Each cause in, and whether the private files take the call. Only a
    // Secret Service that is not there falls back.
    #[test]
    fn only_an_absent_secret_service_falls_back() {
        for cause in absent() {
            assert!(falls_back(&cause), "{cause:?}");
        }
        for cause in present_and_failing() {
            assert!(!falls_back(&cause), "{cause:?}");
        }
    }

    // With Secret Service there, every item is in it and no file is made.
    #[test]
    fn a_secret_service_that_answers_holds_every_item() {
        let (service, files, host) = host();
        host.store("one", ONE, b"v").unwrap();
        assert_eq!((service.len(), files.len()), (1, 0));
        assert_eq!(host.place_of(ONE).unwrap(), Some(Place::SecretService));
        assert_eq!(host.lookup(ONE).unwrap().unwrap().as_slice(), b"v");
        assert_eq!(host.attribute_values(SERVICE, "id").unwrap(), vec!["one"]);
        assert_eq!(host.clear(ONE).unwrap(), 1);
        assert_eq!(host.place_of(ONE).unwrap(), None);
        assert_eq!(host.lookup(ONE).unwrap(), None);
    }

    // With no Secret Service, every call goes to the files and none fails.
    #[test]
    fn an_absent_secret_service_sends_every_call_to_the_files() {
        for cause in absent() {
            let (service, files, host) = host();
            service.set_failure(Some(cause));
            assert_eq!(host.lookup(ONE).unwrap(), None);
            host.store("one", ONE, b"v").unwrap();
            assert_eq!(files.len(), 1);
            assert_eq!(host.place_of(ONE).unwrap(), Some(Place::Files));
            assert_eq!(host.lookup(ONE).unwrap().unwrap().as_slice(), b"v");
            assert_eq!(host.attribute_values(SERVICE, "id").unwrap(), vec!["one"]);
            assert_eq!(host.clear(ONE).unwrap(), 1);
            assert!(files.is_empty());
            service.set_failure(None);
            assert!(service.is_empty());
        }
    }

    // A Secret Service that is there and fails is an error for every call,
    // and nothing goes to a file or is read from one.
    #[test]
    fn a_secret_service_that_fails_never_falls_back() {
        for cause in present_and_failing() {
            let (service, files, host) = host();
            files.store("one", ONE, b"in a file").unwrap();
            service.set_failure(Some(cause.clone()));
            assert_eq!(host.lookup(ONE), Err(cause.clone()));
            assert_eq!(host.store("one", ONE, b"new"), Err(cause.clone()));
            assert_eq!(host.clear(ONE), Err(cause.clone()));
            assert_eq!(host.attribute_values(SERVICE, "id"), Err(cause.clone()));
            assert_eq!(host.place_of(ONE), Err(cause));
            assert_eq!(files.lookup(ONE).unwrap().unwrap().as_slice(), b"in a file");
        }
        // A locked keyring that lists no such item still takes no write.
        let (service, files, host) = host();
        service.set_locked(true);
        assert!(matches!(
            host.store("one", ONE, b"v"),
            Err(Cause::Locked(_))
        ));
        assert!(files.is_empty());
    }

    // An item saved with no Secret Service is found after one appears. A
    // search lists the items of both.
    #[test]
    fn a_read_finds_an_item_in_the_files_after_a_secret_service_appears() {
        let (service, files, host) = host();
        service.set_failure(Some(Cause::NoProvider("none".into())));
        host.store("one", ONE, b"saved over ssh").unwrap();
        service.set_failure(None);
        let two = [("service", "dev.minimal.test"), ("id", "two")];
        host.store("two", &two, b"saved at the desk").unwrap();
        assert_eq!((service.len(), files.len()), (1, 1));

        assert_eq!(
            host.lookup(ONE).unwrap().unwrap().as_slice(),
            b"saved over ssh"
        );
        assert_eq!(host.place_of(ONE).unwrap(), Some(Place::Files));
        assert_eq!(host.place_of(&two).unwrap(), Some(Place::SecretService));
        assert_eq!(
            host.attribute_values(SERVICE, "id").unwrap(),
            vec!["one", "two"]
        );
        // A clear removes from both.
        assert_eq!(host.clear(SERVICE).unwrap(), 2);
        assert!(service.is_empty() && files.is_empty());
    }

    // When both hold an item, Secret Service is the one that is read. A
    // write that Secret Service takes removes the copy in the files.
    #[test]
    fn secret_service_is_read_ahead_of_the_files() {
        let (service, files, host) = host();
        files.store("one", ONE, b"in a file").unwrap();
        service.store("one", ONE, b"in secret service").unwrap();
        assert_eq!(
            host.lookup(ONE).unwrap().unwrap().as_slice(),
            b"in secret service"
        );
        assert_eq!(host.place_of(ONE).unwrap(), Some(Place::SecretService));
        // A locked keyring that lists the item is an error, and the copy
        // in the files is not read in its place.
        service.set_locked(true);
        assert!(matches!(host.lookup(ONE), Err(Cause::Locked(_))));
        assert_eq!(host.place_of(ONE).unwrap(), Some(Place::SecretService));
        service.set_locked(false);

        host.store("one", ONE, b"new").unwrap();
        assert_eq!((service.len(), files.len()), (1, 0));
        assert_eq!(host.lookup(ONE).unwrap().unwrap().as_slice(), b"new");
    }

    // A change that Secret Service made and the files refused is not
    // settled, and the error says which part was made.
    #[test]
    fn a_change_that_the_files_refuse_after_secret_service_made_it_is_unsettled() {
        let (service, files, host) = host();
        service.store("one", ONE, b"v").unwrap();
        files.set_failure(Some(Cause::Files("refused".into())));
        assert_eq!(
            host.store("one", ONE, b"new"),
            Err(Cause::Unsettled(
                "Secret Service stored the item, and an older copy of it in a private file was not removed: refused".into()
            ))
        );
        assert_eq!(
            host.clear(ONE),
            Err(Cause::Unsettled(
                "Secret Service removed 1 matching items, and a copy in a private file was not removed: refused".into()
            ))
        );
        // With nothing removed, the refusal is the error as it is.
        assert_eq!(host.clear(ONE), Err(Cause::Files("refused".into())));
    }

    // The directory is named only for an item that a file holds.
    #[test]
    fn the_directory_is_named_for_an_item_in_a_file() {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join("secrets");
        let service = MemoryItems::default();
        let host = HostItems::over(service.clone(), FileItems::at(&dir));
        assert_eq!(host.file_dir_of(ONE).unwrap(), None);
        host.store("one", ONE, b"v").unwrap();
        assert_eq!(host.file_dir_of(ONE).unwrap(), None);
        assert!(
            !dir.exists(),
            "no directory is made while Secret Service answers"
        );

        service.set_failure(Some(Cause::Unreachable("no bus".into())));
        assert_eq!(host.file_dir_of(ONE).unwrap(), None);
        host.store("one", ONE, b"v").unwrap();
        assert_eq!(host.file_dir_of(ONE).unwrap(), Some(dir));
    }
}
