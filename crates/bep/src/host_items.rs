//! The items of this host: the user's Secret Service where there is one,
//! and Minimal's sealed store where there is none.
//!
//! A desktop session has a Secret Service with a default collection, and
//! every item goes there, as before. A host with no Secret Service, such as
//! a server reached over SSH, keeps its items in the sealed store
//! ([`sealed_items`](crate::sealed_items)). [`HostItems`] is both, behind
//! [`Items`], and `bep` and `min` use it for every item they keep.
//!
//! Secret Service is absent when this process reaches no session bus
//! ([`Cause::Unreachable`]), when the bus has no Secret Service
//! ([`Cause::NoProvider`]), and, for a write, when Secret Service has no
//! default collection to take the item ([`Cause::NoCollection`]). A locked
//! keyring, and a Secret Service that does not answer or fails, are not
//! absent: their errors stand, and nothing moves to the sealed store.
//!
//! * A write goes to Secret Service, and to the sealed store only when
//!   Secret Service is absent.
//! * A read asks Secret Service first. It asks the sealed store when Secret
//!   Service is absent or holds no such item, because a host can lose its
//!   Secret Service, or gain one, after an item was stored.
//! * A removal removes the item from both.
//!
//! [`Items::place`] names the store that holds an item, so a message never
//! names a store that the item is not in.

use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

use zeroize::Zeroizing;

use crate::sealed_items::{HostKeys, KeySource, SealedItems};
use crate::sealed_tpm::HostTpm;
use crate::secret_items::{Cause, Items, Place, SessionItems};

/// The directory of the sealed store, inside Minimal's data directory.
const SEALED_DIR: &str = "secrets";

/// The client configuration that a `--config-dir` names.
static CLIENT_CONFIG: OnceLock<PathBuf> = OnceLock::new();

/// Names the client's `config.toml` for this process, in place of the one
/// in the default config directory. `min` calls it once, before any command
/// runs, with the file that `--config-dir` resolves to. Later calls change
/// nothing.
pub fn set_client_config(path: PathBuf) {
    if CLIENT_CONFIG.set(path).is_err() {
        tracing::debug!("the client configuration was named before, and stays");
    }
}

fn client_config() -> Option<PathBuf> {
    CLIENT_CONFIG.get().cloned().or_else(|| {
        paths::try_minimal_config_dir_with_override(None).map(|dir| dir.join("config.toml"))
    })
}

/// The sealed store of this host, or `None` when no home directory names
/// its place.
fn host_sealed() -> Option<SealedItems<HostKeys<HostTpm>>> {
    let dir = paths::try_minimal_data_dir()?
        .as_utf8_path()
        .as_std_path()
        .join(SEALED_DIR);
    let keys = HostKeys::new(dir.clone(), HostTpm::device(), client_config()?);
    Some(SealedItems::new(dir, keys))
}

/// Secret Service, and the sealed store where Secret Service is absent.
#[derive(Debug, Clone)]
pub struct HostItems<P = SessionItems, K = HostKeys<HostTpm>> {
    service: P,
    sealed: Option<SealedItems<K>>,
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
        Self::over(SessionItems::new(), host_sealed())
    }

    /// The items of this host, with `timeout` for each Secret Service call.
    #[must_use]
    pub fn within(timeout: Duration) -> Self {
        Self::over(SessionItems::within(timeout), host_sealed())
    }
}

/// An attribute that no item carries. A search for it is one call that a
/// Secret Service that runs answers with no match.
const PROBE: &str = "dev.minimal.secret.probe";

/// The store that answers a search on this host now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Searched {
    /// The user's Secret Service.
    SecretService,
    /// Minimal's sealed store, because Secret Service is absent.
    Sealed,
}

/// The store as a message for a person names it, after "in".
impl std::fmt::Display for Searched {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::SecretService => "Secret Service",
            Self::Sealed => "the Minimal sealed store",
        })
    }
}

/// Whether `cause` says that this host has no Secret Service to ask.
const fn absent(cause: &Cause) -> bool {
    matches!(cause, Cause::Unreachable(_) | Cause::NoProvider(_))
}

impl<P: Items, K: KeySource> HostItems<P, K> {
    /// The items in `service`, and in `sealed` where `service` is absent.
    pub fn over(service: P, sealed: Option<SealedItems<K>>) -> Self {
        Self { service, sealed }
    }

    /// Checks that a write has a store to go to: Secret Service when it
    /// answers, and otherwise the sealed store with a key it may use. A
    /// command asks before a person types a secret or signs in.
    ///
    /// # Errors
    ///
    /// [`Cause::NoStore`] when Secret Service is absent and the sealed
    /// store has no key it may use, and any error of Secret Service that
    /// does not say it is absent.
    pub fn ready(&self) -> Result<(), Cause> {
        match self.service.attribute_values(&[(PROBE, "absent")], PROBE) {
            Ok(_) => Ok(()),
            Err(cause) if absent(&cause) => {
                let (sealed, cause) = self.sealed_after(cause)?;
                sealed
                    .ready()
                    .map(|_| ())
                    .map_err(|refusal| with_absence(&cause, refusal))
            }
            Err(cause) => Err(cause),
        }
    }

    /// The store that a listing with no items names: Secret Service when
    /// it answers, and otherwise the sealed store.
    ///
    /// # Errors
    ///
    /// Any error of Secret Service that does not say it is absent.
    pub fn searched(&self) -> Result<Searched, Cause> {
        match self.service.attribute_values(&[(PROBE, "absent")], PROBE) {
            Ok(_) => Ok(Searched::SecretService),
            Err(cause) if absent(&cause) => {
                self.sealed_after(cause)?;
                Ok(Searched::Sealed)
            }
            Err(cause) => Err(cause),
        }
    }

    /// The sealed store, for a call that Secret Service did not take
    /// because of `cause`. With no sealed store, `cause` is the answer.
    fn sealed_after(&self, cause: Cause) -> Result<(&SealedItems<K>, Cause), Cause> {
        match &self.sealed {
            Some(sealed) => {
                tracing::debug!(
                    cause = %cause,
                    store = %sealed.dir().display(),
                    "Secret Service is absent, so the item is in Minimal's sealed store"
                );
                Ok((sealed, cause))
            }
            None => Err(cause),
        }
    }
}

/// The refusal of the sealed store, after why Secret Service did not take
/// the call.
fn with_absence(absence: &Cause, refusal: Cause) -> Cause {
    match refusal {
        Cause::NoStore(detail) => Cause::NoStore(format!(
            "Secret Service is not available: {absence}. {detail}"
        )),
        refusal => refusal,
    }
}

impl<P: Items, K: KeySource> Items for HostItems<P, K> {
    fn lookup(&self, attributes: &[(&str, &str)]) -> Result<Option<Zeroizing<Vec<u8>>>, Cause> {
        match self.service.lookup(attributes) {
            Ok(Some(secret)) => Ok(Some(secret)),
            Ok(None) => match &self.sealed {
                Some(sealed) => sealed.lookup(attributes),
                None => Ok(None),
            },
            Err(cause) if absent(&cause) => {
                let (sealed, cause) = self.sealed_after(cause)?;
                sealed
                    .lookup(attributes)
                    .map_err(|refusal| with_absence(&cause, refusal))
            }
            Err(cause) => Err(cause),
        }
    }

    fn store(&self, label: &str, attributes: &[(&str, &str)], secret: &[u8]) -> Result<(), Cause> {
        match self.service.store(label, attributes, secret) {
            Ok(()) => {
                // An older copy in the sealed store would outlive a later
                // removal by a session that sees Secret Service alone.
                if let Some(sealed) = &self.sealed
                    && let Err(cause) = sealed.clear(attributes)
                {
                    tracing::warn!(
                        cause = %cause,
                        "Secret Service took an item, and Minimal's sealed store did not remove its older copy"
                    );
                }
                Ok(())
            }
            Err(cause) if absent(&cause) || matches!(cause, Cause::NoCollection(_)) => {
                let (sealed, cause) = self.sealed_after(cause)?;
                sealed
                    .store(label, attributes, secret)
                    .map_err(|refusal| with_absence(&cause, refusal))
            }
            Err(cause) => Err(cause),
        }
    }

    fn clear(&self, attributes: &[(&str, &str)]) -> Result<usize, Cause> {
        // Secret Service first: a locked keyring then stops the removal
        // before the sealed store loses its copy.
        let removed = match self.service.clear(attributes) {
            Ok(removed) => removed,
            Err(cause) if absent(&cause) => {
                self.sealed_after(cause)?;
                0
            }
            Err(cause) => return Err(cause),
        };
        match &self.sealed {
            Some(sealed) => Ok(removed + sealed.clear(attributes)?),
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
                self.sealed_after(cause)?;
                Vec::new()
            }
            Err(cause) => return Err(cause),
        };
        if let Some(sealed) = &self.sealed {
            values.extend(sealed.attribute_values(attributes, key)?);
            values.sort();
        }
        Ok(values)
    }

    fn place(&self, attributes: &[(&str, &str)]) -> Result<Option<Place>, Cause> {
        match self.service.place(attributes) {
            Ok(Some(place)) => return Ok(Some(place)),
            Ok(None) => {}
            Err(cause) if absent(&cause) => {
                self.sealed_after(cause)?;
            }
            Err(cause) => return Err(cause),
        }
        match &self.sealed {
            Some(sealed) => sealed.place(attributes),
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sealed_items::testing::MemoryKeys;
    use crate::secret_items::MemoryItems;

    const A: [(&str, &str); 1] = [("service", "a")];

    struct Host {
        _dir: tempfile::TempDir,
        service: MemoryItems,
        sealed: SealedItems<MemoryKeys>,
        items: HostItems<MemoryItems, MemoryKeys>,
    }

    fn host() -> Host {
        let dir = tempfile::tempdir().unwrap();
        let service = MemoryItems::default();
        let sealed = SealedItems::new(dir.path().join("secrets"), MemoryKeys::default());
        Host {
            items: HostItems::over(service.clone(), Some(sealed.clone())),
            _dir: dir,
            service,
            sealed,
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
        assert!(!host.sealed.dir().exists(), "the sealed store was made");
        assert_eq!(host.items.lookup(&A).unwrap().unwrap().as_slice(), b"value");
        assert_eq!(host.items.place(&A).unwrap(), Some(Place::SecretService));
        assert_eq!(host.items.attribute_values(&A, "service").unwrap(), ["a"]);
        assert_eq!(host.items.clear(&A).unwrap(), 1);
        assert_eq!(host.items.lookup(&A).unwrap(), None);
        assert_eq!(host.items.place(&A).unwrap(), None);
    }

    #[test]
    fn a_host_with_no_secret_service_keeps_its_items_in_the_sealed_store() {
        for absence in [unreachable(), no_provider()] {
            let host = host();
            host.service.set_failure(Some(absence));
            host.items.store("l", &A, b"value").unwrap();
            assert_eq!(host.service.len(), 0);
            assert_eq!(host.items.lookup(&A).unwrap().unwrap().as_slice(), b"value");
            assert_eq!(host.items.place(&A).unwrap(), Some(Place::SealedTpm));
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
    fn a_secret_service_with_no_default_collection_sends_a_write_to_the_sealed_store() {
        let dir = tempfile::tempdir().unwrap();
        let sealed = SealedItems::new(dir.path().join("secrets"), MemoryKeys::default());
        let items = HostItems::over(NoCollection(MemoryItems::default()), Some(sealed));
        items.store("l", &A, b"value").unwrap();
        // Secret Service answers the read with no item, and the sealed
        // store holds it.
        assert_eq!(items.lookup(&A).unwrap().unwrap().as_slice(), b"value");
        assert_eq!(items.place(&A).unwrap(), Some(Place::SealedTpm));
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
            assert!(!host.sealed.dir().exists(), "the sealed store was used");
        }
    }

    #[test]
    fn a_locked_keyring_stops_a_removal_before_the_sealed_store_loses_its_copy() {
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
        host.items.store("l", &A, b"sealed").unwrap();

        // Read from a desktop session: Secret Service answers and holds
        // no such item.
        host.service.set_failure(None);
        assert_eq!(
            host.items.lookup(&A).unwrap().unwrap().as_slice(),
            b"sealed"
        );
        assert_eq!(host.items.place(&A).unwrap(), Some(Place::SealedTpm));

        // Stored again there: Secret Service takes it, and the sealed copy
        // goes.
        host.items.store("l", &A, b"service").unwrap();
        assert_eq!(host.items.place(&A).unwrap(), Some(Place::SecretService));
        assert_eq!(host.sealed.lookup(&A).unwrap(), None);
        assert_eq!(
            host.items.lookup(&A).unwrap().unwrap().as_slice(),
            b"service"
        );

        // A removal removes the item from both stores.
        host.sealed.store("l", &A, b"stale").unwrap();
        assert_eq!(host.items.clear(&A).unwrap(), 2);
        assert_eq!(host.items.lookup(&A).unwrap(), None);
    }

    #[test]
    fn the_refusal_of_the_sealed_store_says_why_secret_service_did_not_take_the_item() {
        use crate::sealed_items::TpmFailure;
        use crate::sealed_items::testing::MemoryTpm;

        let dir = tempfile::tempdir().unwrap();
        let secrets = dir.path().join("secrets");
        let config = dir.path().join("config.toml");
        let tpm = MemoryTpm::failing(TpmFailure::Absent(
            "This host has no TPM device at /dev/tpmrm0".into(),
        ));
        let service = MemoryItems::default();
        service.set_failure(Some(unreachable()));
        let items = HostItems::over(
            service,
            Some(SealedItems::new(
                secrets.clone(),
                HostKeys::new(secrets, tpm, config.clone()),
            )),
        );
        // A read of a host that holds nothing is not refused.
        assert_eq!(items.lookup(&A).unwrap(), None);
        assert_eq!(
            items.store("l", &A, b"value"),
            Err(Cause::NoStore(format!(
                "Secret Service is not available: no session bus answered. This host has no TPM device at /dev/tpmrm0, so Minimal has no protected place to keep its secrets. To keep them in files that only your user can read, under a key in a file beside them, set `unprotected_key_file = true` under `[secrets]` in {}, then run the command again. With that setting, nothing protects those secrets from a program running as your user, or from anyone who reads your files or a copy of them",
                config.display()
            )))
        );
    }

    #[test]
    fn a_write_is_checked_before_a_person_gives_a_secret() {
        let host = host();
        host.items.ready().expect("Secret Service answers");
        assert_eq!(host.items.searched().unwrap(), Searched::SecretService);
        assert!(!host.sealed.dir().exists());

        host.service.set_failure(Some(no_provider()));
        host.items.ready().expect("the sealed store has a key");
        assert_eq!(host.items.searched().unwrap(), Searched::Sealed);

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
    }
}
