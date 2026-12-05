//! The items of this host: the user's Secret Service where there is one,
//! and Minimal's encrypted file store where there is none.
//!
//! A desktop session has a Secret Service with a default collection, and
//! every item goes there, as before. A host with no Secret Service, such as
//! a server reached over SSH, keeps its items in the encrypted file store
//! ([`file_items`](crate::file_items)). [`HostItems`] is both, behind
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
//! # A user who has used Secret Service
//!
//! The first time Secret Service takes an item, or shows one that it
//! holds, [`HostItems`] writes a marker file, [`MARKER_FILE`], in Minimal's
//! data directory. The marker says that this user's keyring has held
//! secrets on this machine. While it exists, an absent Secret Service is a
//! keyring that this session cannot reach, such as the desktop keyring
//! seen from an SSH session, and not a host with none. So nothing moves to
//! the file store ([`when_absent`]): a write, a removal and a listing are
//! refused with [`Cause::Elsewhere`], and a read is refused unless the file
//! store holds the item. An item that is in hand needs no refusal, and
//! Secret Service removes the file store's copy whenever it takes a newer
//! one. The refusal names the command that removes the marker, for a
//! machine that no longer has the keyring.
//!
//! A session bus that this process cannot reach does not prove that the
//! host has no keyring: the same user can have a desktop session whose
//! keyring holds items, and reach the host over SSH.
//! [`Items::lookup_everywhere`] is for the caller that must tell the two
//! apart. It answers "no item" only when Secret Service said so.

use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use zeroize::Zeroizing;

use crate::file_items::{FileItems, HostKeys, Keeping, Kept, KeySource};
use crate::sealed_tpm::HostTpm;
use crate::secret_items::{Cause, Items, Place, SessionItems};

/// The directory of the encrypted file store, inside Minimal's data
/// directory.
const FILES_DIR: &str = "secrets";

/// The marker file, inside Minimal's data directory: Secret Service has
/// held an item for this user.
pub const MARKER_FILE: &str = "secret-service-used";

/// What the marker file holds. Nothing reads it but a person.
const MARKER_TEXT: &str = "Minimal has kept a secret for this user in a Secret Service keyring.\nWhile this file exists, a session that cannot reach Secret Service does not use Minimal's encrypted file store.\n";

/// Where this process keeps the key that the TPM unsealed for the
/// encrypted file store, once [`keep_store_key`] asked for that.
static KEPT: Mutex<Option<Kept>> = Mutex::new(None);

/// Keeps the store's unsealed key in this process's memory until it drops.
#[derive(Debug)]
#[must_use = "the key is kept only while this is held"]
pub struct KeptStoreKey(());

impl Drop for KeptStoreKey {
    fn drop(&mut self) {
        if let Some(kept) = KEPT.lock().unwrap_or_else(PoisonError::into_inner).take() {
            // Zeroes the key, and keeps nothing more, whoever else still
            // holds the place.
            crate::file_items::close(&kept);
        }
    }
}

/// From now on, every [`HostItems`] of this process asks the TPM for the
/// key of the encrypted file store once, and keeps the answer in memory
/// until the returned value drops, when the key is zeroed. The proxy asks
/// for this: it reads items at each request, and a TPM is slow and serves
/// one caller at a time. A command that runs once does not, so its key
/// leaves memory with each call.
///
/// The key file is still read at each call. A file with other bytes is
/// unsealed again, and a file that is removed is a store with no key.
pub fn keep_store_key() -> KeptStoreKey {
    KEPT.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get_or_insert_with(Kept::default);
    KeptStoreKey(())
}

/// The encrypted file store of this host and the marker beside it, or
/// `None` when no home directory names their place.
fn host_files() -> Option<(FileItems<HostKeys<Keeping<HostTpm>>>, PathBuf)> {
    let data = paths::try_minimal_data_dir()?;
    let data = data.as_utf8_path().as_std_path();
    let dir = data.join(FILES_DIR);
    let kept = KEPT.lock().unwrap_or_else(PoisonError::into_inner).clone();
    let keys = HostKeys::new(&dir, Keeping::new(HostTpm::device(), kept.as_ref()));
    Some((FileItems::new(dir, keys), data.join(MARKER_FILE)))
}

/// A call that Secret Service did not take because it is absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Call {
    /// A lookup of one item, or of the store that holds it.
    Read,
    /// A store of an item, or the check before one.
    Write,
    /// A removal.
    Remove,
    /// A listing of the items that match.
    List,
}

/// Where a call goes when Secret Service is absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Absent {
    /// To the encrypted file store.
    Files,
    /// To the encrypted file store, and the call is refused when the
    /// store does not hold the item.
    HeldOrRefuse,
    /// Nowhere: the call is refused.
    Refuse,
}

/// Where `call` goes when Secret Service is absent. `marked` says that the
/// marker exists: Secret Service has held an item for this user.
#[must_use]
pub const fn when_absent(call: Call, marked: bool) -> Absent {
    match (marked, call) {
        (false, _) => Absent::Files,
        (true, Call::Read) => Absent::HeldOrRefuse,
        (true, Call::Write | Call::Remove | Call::List) => Absent::Refuse,
    }
}

/// The refusal for a call that Secret Service did not take because of
/// `cause`, on a host whose `marker` exists.
fn elsewhere(cause: &Cause, marker: &Path) -> Cause {
    Cause::Elsewhere(format!(
        "a Secret Service keyring has held this user's secrets on this machine, and this session cannot reach it: {cause}. Run the command again from the desktop session. If this machine no longer has that keyring, run `rm {}`, and Minimal then keeps secrets in its encrypted file store",
        crate::file_items::quoted(marker)
    ))
}

/// Writes the marker at `path`: mode 0600, through a temporary file and a
/// rename, and syncs its directory, so the marker is on disk when this
/// returns.
fn write_marker(path: &Path) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    crate::file_items::make_dirs(dir)?;
    // A random name: two threads of one process can write the marker at
    // once, and neither removes the other's file.
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).map_err(|err| std::io::Error::other(err.to_string()))?;
    let temp = dir.join(format!(
        ".{MARKER_FILE}.{:016x}.tmp",
        u64::from_le_bytes(random)
    ));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)?;
    let written = file
        .write_all(MARKER_TEXT.as_bytes())
        .and_then(|()| file.sync_all())
        .and_then(|()| std::fs::rename(&temp, path));
    if written.is_err() {
        // Best effort: this call made the temporary file.
        drop(std::fs::remove_file(&temp));
    }
    written?;
    crate::file_items::sync_dir(dir)
}

/// The failure of a write that Secret Service took, when the file store's
/// older copy of the item was not removed for certain. A copy that was
/// removed and whose removal was not synced is told apart from one that
/// stays.
fn stale_copy(cause: &Cause) -> Cause {
    Cause::Unsettled(match cause {
        Cause::Unsettled(_) => format!(
            "Secret Service holds the new value, and the older copy is gone from the encrypted file store, though its removal may not be on disk yet: {cause}"
        ),
        _ => format!(
            "Secret Service holds the new value, and the encrypted file store still holds an older copy: {cause}"
        ),
    })
}

/// Secret Service, and the encrypted file store where Secret Service is
/// absent.
#[derive(Debug, Clone)]
pub struct HostItems<P = SessionItems, K = HostKeys<Keeping<HostTpm>>> {
    service: P,
    files: Option<FileItems<K>>,
    marker: Option<PathBuf>,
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
        Self::host(SessionItems::new())
    }

    /// The items of this host, with `timeout` for each Secret Service call.
    #[must_use]
    pub fn within(timeout: Duration) -> Self {
        Self::host(SessionItems::within(timeout))
    }

    fn host(service: SessionItems) -> Self {
        match host_files() {
            Some((files, marker)) => Self::over(service, Some(files)).marked_at(marker),
            None => Self::over(service, None),
        }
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
    /// No marker is kept, so an absent Secret Service always sends a call
    /// to `files`.
    pub fn over(service: P, files: Option<FileItems<K>>) -> Self {
        Self {
            service,
            files,
            marker: None,
        }
    }

    /// The same items, with the marker file at `marker`.
    #[must_use]
    pub fn marked_at(mut self, marker: PathBuf) -> Self {
        self.marker = Some(marker);
        self
    }

    /// Records that Secret Service has held an item for this user. A
    /// marker that is not written is logged, and the call that found the
    /// item goes on.
    fn mark(&self) {
        // Once for each process: a marker that is there can have been
        // written by a process that stopped before its directory's sync.
        // The lock is held across the sync, so a call that comes at the
        // same time waits for it.
        static SYNCED: Mutex<bool> = Mutex::new(false);
        let Some(marker) = &self.marker else { return };
        if marker.symlink_metadata().is_ok() {
            let mut synced = SYNCED.lock().unwrap_or_else(PoisonError::into_inner);
            if !*synced {
                let dir = marker.parent().unwrap_or_else(|| Path::new("."));
                match crate::file_items::make_dirs(dir)
                    .and_then(|()| crate::file_items::sync_dir(dir))
                {
                    Ok(()) => *synced = true,
                    Err(err) => tracing::warn!(
                        marker = %marker.display(),
                        error = %err,
                        "the file that records Secret Service was not synced to disk"
                    ),
                }
            }
            return;
        }
        if let Err(err) = write_marker(marker) {
            tracing::warn!(
                marker = %marker.display(),
                error = %err,
                "Secret Service holds an item, and the file that records it was not written"
            );
        }
    }

    /// The marker, when it exists.
    fn marked(&self) -> Option<&Path> {
        self.marker
            .as_deref()
            .filter(|marker| marker.symlink_metadata().is_ok())
    }

    /// The directory of the encrypted file store, or `None` on a host with
    /// no home directory.
    pub fn files_dir(&self) -> Option<&Path> {
        self.files.as_ref().map(FileItems::dir)
    }

    /// `place` as a message names it after "in" or "from", with the
    /// directory of the encrypted file store when the place is that store.
    pub fn named(&self, place: Place) -> String {
        match self.files_dir() {
            Some(dir) => place.in_dir(dir),
            None => place.to_string(),
        }
    }

    /// Checks that a write has a store to go to, as [`store`](Items::store)
    /// chooses it: the default collection of Secret Service when it takes
    /// a write, and otherwise the encrypted file store, whose key is made
    /// now when it has none. A command asks before a person types a secret
    /// or signs in.
    ///
    /// # Errors
    ///
    /// Any error of Secret Service that does not say it is absent or has
    /// no default collection, a locked one among them, and any error of
    /// the file store.
    pub fn ready(&self) -> Result<(), Cause> {
        match self.service.writable() {
            Ok(()) => Ok(()),
            Err(cause) if absent(&cause) => {
                self.files_after(Call::Write, cause)?.ready().map(|_| ())
            }
            Err(cause @ Cause::NoCollection(_)) => match &self.files {
                Some(files) => files.ready().map(|_| ()),
                None => Err(cause),
            },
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
                self.files_after(Call::List, cause)?.dir().display()
            )),
            Err(cause) => Err(cause),
        }
    }

    /// The answer to a read that Secret Service did not take because of
    /// `cause`, where the file store answered `held`. With the marker, "no
    /// item" is not an answer: the keyring out of reach can hold it.
    fn held_or_refused<T>(&self, held: Option<T>, cause: &Cause) -> Result<Option<T>, Cause> {
        match (held, self.marked()) {
            (None, Some(marker)) => Err(elsewhere(cause, marker)),
            (held, _) => Ok(held),
        }
    }

    /// The file store, for a `call` that Secret Service did not take
    /// because of `cause`. With no file store, `cause` is the answer. With
    /// the marker, a call that [`when_absent`] refuses is refused here.
    fn files_after(&self, call: Call, cause: Cause) -> Result<&FileItems<K>, Cause> {
        if let Some(marker) = self.marked()
            && self.files.is_some()
            && when_absent(call, true) == Absent::Refuse
        {
            return Err(elsewhere(&cause, marker));
        }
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
            Ok(Some(secret)) => {
                self.mark();
                Ok(Some(secret))
            }
            Ok(None) => match &self.files {
                Some(files) => files.lookup(attributes),
                None => Ok(None),
            },
            Err(cause) if absent(&cause) => {
                let held = self
                    .files_after(Call::Read, cause.clone())?
                    .lookup(attributes)?;
                self.held_or_refused(held, &cause)
            }
            Err(cause) => Err(cause),
        }
    }

    /// Every match in Secret Service and then every match in the file
    /// store. When Secret Service is out of reach, the file store's
    /// matches answer, and none is the absence, as for
    /// [`lookup`](Items::lookup).
    fn lookup_all(&self, attributes: &[(&str, &str)]) -> Result<Vec<Zeroizing<Vec<u8>>>, Cause> {
        match self.service.lookup_all(attributes) {
            Ok(mut found) => {
                if !found.is_empty() {
                    self.mark();
                }
                if let Some(files) = &self.files {
                    found.extend(files.lookup_all(attributes)?);
                }
                Ok(found)
            }
            Err(cause) if absent(&cause) => {
                let held = self
                    .files_after(Call::Read, cause.clone())?
                    .lookup_all(attributes)?;
                if held.is_empty() {
                    Err(cause)
                } else {
                    Ok(held)
                }
            }
            Err(cause) => Err(cause),
        }
    }

    fn lookup_everywhere(
        &self,
        attributes: &[(&str, &str)],
    ) -> Result<Option<Zeroizing<Vec<u8>>>, Cause> {
        match self.service.lookup(attributes) {
            Ok(Some(secret)) => {
                self.mark();
                Ok(Some(secret))
            }
            Ok(None) => match &self.files {
                Some(files) => files.lookup(attributes),
                None => Ok(None),
            },
            Err(cause) if absent(&cause) => {
                // The file store holds none, and a keyring that this
                // session cannot reach can hold it. So the absence is the
                // answer, and never "no item".
                match self
                    .files_after(Call::Read, cause.clone())?
                    .lookup(attributes)?
                {
                    Some(secret) => Ok(Some(secret)),
                    None => Err(cause),
                }
            }
            Err(cause) => Err(cause),
        }
    }

    fn store(&self, label: &str, attributes: &[(&str, &str)], secret: &[u8]) -> Result<(), Cause> {
        match self.service.store(label, attributes, secret) {
            Ok(()) => {
                self.mark();
                // An older copy in the file store would outlive a later
                // removal by a session that sees Secret Service alone, and
                // a session that cannot reach Secret Service would read it.
                // So a copy that stays is an error, though Secret Service
                // holds the new value. The copy is one file under the
                // item's own name, and its removal reads no other file.
                match &self.files {
                    Some(files) => files.forget(attributes).map_err(|cause| stale_copy(&cause)),
                    None => Ok(()),
                }
            }
            Err(cause) if absent(&cause) => {
                let files = self.files_after(Call::Write, cause.clone())?;
                // A desktop session can take a newer value into Secret
                // Service, write the marker and remove the file store's
                // copy while this write is under way. A marker that is
                // there just before the file goes in place refuses the
                // write, and the item held stays as it was.
                let published = files.publish(label, attributes, secret, || {
                    self.marked()
                        .map_or(Ok(()), |marker| Err(elsewhere(&cause, marker)))
                })?;
                // The marker comes before the desktop's removal, so a
                // marker that is there now means this copy can be older,
                // and it goes, also when the directory's sync failed. A
                // file that another write published since is not this
                // copy, and it stays.
                if let Some(marker) = self.marked() {
                    files.forget_written(attributes, &published.bytes)?;
                    return Err(elsewhere(&cause, marker));
                }
                published.settled
            }
            // Secret Service answers and has nowhere to put the item, so
            // it is not a keyring out of reach, and the marker says
            // nothing about it.
            Err(cause @ Cause::NoCollection(_)) => {
                let Some(files) = &self.files else {
                    return Err(cause);
                };
                // A read asks Secret Service first. An item that it still
                // holds, in a collection that is not the default one,
                // would hide the value written to the file store. So the
                // write is refused, and so is one whose check fails.
                if self.service.lookup(attributes)?.is_some() {
                    return Err(cause);
                }
                let published = files.publish(label, attributes, secret, || Ok(()))?;
                // Another session can store the item in Secret Service
                // while this write is under way. A read would then never
                // reach this copy, so it goes, and the write is refused as
                // above. This runs whether the directory's sync worked or
                // not. A failed question leaves the copy, which can be the
                // only one, and says that it is written.
                match self.service.lookup(attributes) {
                    Ok(Some(_)) => {
                        files.forget_written(attributes, &published.bytes)?;
                        Err(cause)
                    }
                    Ok(None) => published.settled,
                    Err(asked) => Err(Cause::Unsettled(format!(
                        "the encrypted file store holds the new value, and Secret Service did not say whether it holds the item too: {asked}"
                    ))),
                }
            }
            Err(cause) => Err(cause),
        }
    }

    fn writable(&self) -> Result<(), Cause> {
        self.ready()
    }

    fn clear(&self, attributes: &[(&str, &str)]) -> Result<usize, Cause> {
        // Secret Service first: a locked keyring then stops the removal
        // before the file store loses its copy.
        let removed = match self.service.clear(attributes) {
            Ok(removed) => removed,
            Err(cause) if absent(&cause) => {
                self.files_after(Call::Remove, cause)?;
                0
            }
            Err(cause) => return Err(cause),
        };
        match &self.files {
            Some(files) => match files.clear(attributes) {
                Ok(cleared) => Ok(removed + cleared),
                // The caller learns that Secret Service removed its items.
                Err(cause) if removed > 0 => Err(Cause::Unsettled(format!(
                    "Secret Service removed {removed} matching items, and then the encrypted file store failed: {cause}"
                ))),
                Err(cause) => Err(cause),
            },
            None => Ok(removed),
        }
    }

    fn attribute_values(
        &self,
        attributes: &[(&str, &str)],
        key: &str,
    ) -> Result<Vec<String>, Cause> {
        let mut values = match self.service.attribute_values(attributes, key) {
            Ok(values) => {
                if !values.is_empty() {
                    self.mark();
                }
                values
            }
            Err(cause) if absent(&cause) => {
                self.files_after(Call::List, cause)?;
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
                let held = self
                    .files_after(Call::Read, cause.clone())?
                    .place(attributes)?;
                return self.held_or_refused(held, &cause);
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
    use crate::file_items::testing::MemoryKeys;
    use crate::secret_items::MemoryItems;

    const A: [(&str, &str); 1] = [("service", "a")];
    const B_ITEM: [(&str, &str); 1] = [("service", "b-item")];

    struct Host {
        _dir: tempfile::TempDir,
        service: MemoryItems,
        files: FileItems<MemoryKeys>,
        items: HostItems<MemoryItems, MemoryKeys>,
    }

    fn host() -> Host {
        let dir = tempfile::tempdir().unwrap();
        let service = MemoryItems::default();
        let files = FileItems::new(dir.path().join("secrets"), MemoryKeys::default());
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
        fn lookup_all(
            &self,
            attributes: &[(&str, &str)],
        ) -> Result<Vec<Zeroizing<Vec<u8>>>, Cause> {
            self.0.lookup_all(attributes)
        }
        fn store(&self, _: &str, _: &[(&str, &str)], _: &[u8]) -> Result<(), Cause> {
            self.writable()
        }
        fn writable(&self) -> Result<(), Cause> {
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
        let files = FileItems::new(dir.path().join("secrets"), MemoryKeys::default());
        let items = HostItems::over(NoCollection(MemoryItems::default()), Some(files));
        items.store("l", &A, b"value").unwrap();
        // Secret Service answers the read with no item, and the file
        // store holds it.
        assert_eq!(items.lookup(&A).unwrap().unwrap().as_slice(), b"value");
        assert_eq!(items.place(&A).unwrap(), Some(Place::FileStoreTpm));
        assert_eq!(items.clear(&A).unwrap(), 1);
    }

    // A Secret Service with no default collection can still hold the item
    // in another collection. A read asks it first, so a write to the file
    // store would be hidden, and it is refused.
    #[test]
    fn a_write_that_secret_service_would_hide_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let files = FileItems::new(dir.path().join("secrets"), MemoryKeys::default());
        let service = MemoryItems::default();
        service.store("l", &A, b"held elsewhere").unwrap();
        let items = HostItems::over(NoCollection(service), Some(files.clone()));
        assert!(matches!(
            items.store("l", &A, b"new"),
            Err(Cause::NoCollection(_))
        ));
        assert!(!files.dir().exists(), "the hidden value was written");
        assert_eq!(
            items.lookup(&A).unwrap().unwrap().as_slice(),
            b"held elsewhere"
        );
    }

    // Secret Service takes the new value. A copy in the file store that
    // does not go is an error, because a session that cannot reach Secret
    // Service would read it. A damaged file of another item does not stop
    // the removal.
    #[test]
    fn an_older_copy_that_stays_in_the_file_store_is_an_error() {
        use std::os::unix::fs::PermissionsExt as _;
        const B: [(&str, &str); 1] = [("service", "b")];

        let host = host();
        host.files.store("l", &A, b"old").unwrap();
        host.files.store("l", &B, b"other").unwrap();
        std::fs::write(
            host.files.dir().join(
                std::fs::read_dir(host.files.dir())
                    .unwrap()
                    .map(|entry| entry.unwrap().file_name())
                    .max()
                    .unwrap(),
            ),
            b"damaged",
        )
        .unwrap();
        let open = std::fs::Permissions::from_mode(0o755);
        std::fs::set_permissions(host.files.dir(), open).unwrap();
        match host.items.store("l", &A, b"new") {
            Err(Cause::Unsettled(detail)) => assert!(
                detail.starts_with(
                    "Secret Service holds the new value, and the encrypted file store still holds an older copy: other users can read or write "
                ),
                "{detail}"
            ),
            other => panic!("the copy stayed without an error: {other:?}"),
        }
        assert_eq!(host.service.lookup(&A).unwrap().unwrap().as_slice(), b"new");

        // With the directory closed again the write removes the copy,
        // whichever of the two files is the damaged one.
        let closed = std::fs::Permissions::from_mode(0o700);
        std::fs::set_permissions(host.files.dir(), closed).unwrap();
        host.items.store("l", &B, b"new").unwrap();
        host.items.store("l", &A, b"new").unwrap();
        assert_eq!(std::fs::read_dir(host.files.dir()).unwrap().count(), 0);
    }

    // A copy whose removal is not yet synced is gone from the directory,
    // and the message says so rather than that the copy stays.
    #[test]
    fn a_removed_copy_that_is_not_synced_is_not_called_a_copy_that_stays() {
        let unsynced = Cause::Unsettled(
            "the item is removed, and /s was not synced to disk: I/O error".into(),
        );
        assert_eq!(
            stale_copy(&unsynced).to_string(),
            Cause::Unsettled(
                "Secret Service holds the new value, and the older copy is gone from the encrypted file store, though its removal may not be on disk yet: the item is removed, and /s was not synced to disk: I/O error".into()
            )
            .to_string()
        );
        let stays = Cause::Files("the encrypted file store did not remove /s/x.item: busy".into());
        assert_eq!(
            stale_copy(&stays).to_string(),
            Cause::Unsettled(
                "Secret Service holds the new value, and the encrypted file store still holds an older copy: the encrypted file store did not remove /s/x.item: busy".into()
            )
            .to_string()
        );
    }

    // A removal that Secret Service made is reported when the file store
    // then fails, so the caller knows that the keyring's copy is gone.
    #[test]
    fn a_removal_that_secret_service_made_is_reported_when_the_file_store_fails() {
        use std::os::unix::fs::PermissionsExt as _;

        let host = host();
        host.files.store("l", &A, b"old").unwrap();
        host.service.store("l", &A, b"new").unwrap();
        std::fs::set_permissions(host.files.dir(), std::fs::Permissions::from_mode(0o755)).unwrap();
        match host.items.clear(&A) {
            Err(Cause::Unsettled(detail)) => assert!(
                detail.starts_with(
                    "Secret Service removed 1 matching items, and then the encrypted file store failed: other users can read or write "
                ),
                "{detail}"
            ),
            other => panic!("not reported as a removal half made: {other:?}"),
        }
        assert_eq!(host.service.len(), 0);
        // With nothing removed from Secret Service, the file store's error
        // is the answer as it is.
        assert!(matches!(host.items.clear(&A), Err(Cause::Files(_))));
    }

    /// A key source that writes the marker while a write gets its key, as
    /// a desktop session that takes a newer value at that moment does.
    #[derive(Debug, Clone)]
    struct MarkingKeys(MemoryKeys, PathBuf);

    impl KeySource for MarkingKeys {
        fn held(&self) -> Result<Option<crate::file_items::Backend>, Cause> {
            self.0.held()
        }
        fn open(
            &self,
        ) -> Result<Option<(crate::file_items::Key, crate::file_items::Backend)>, Cause> {
            self.0.open()
        }
        fn open_or_create(
            &self,
        ) -> Result<(crate::file_items::Key, crate::file_items::Backend), Cause> {
            write_marker(&self.1).unwrap();
            self.0.open_or_create()
        }
        fn files(&self) -> Vec<PathBuf> {
            self.0.files()
        }
    }

    // A write that goes to the file store while a desktop session writes
    // the marker is refused before it replaces the item held, and leaves
    // no copy of its own, which can be older than the one in Secret
    // Service.
    #[test]
    fn a_write_to_the_file_store_that_meets_a_new_marker_leaves_no_copy() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join(MARKER_FILE);
        let service = MemoryItems::default();
        service.set_failure(Some(unreachable()));
        let keys = MemoryKeys::default();
        let secrets = dir.path().join("secrets");
        FileItems::new(secrets.clone(), keys.clone())
            .store("l", &B_ITEM, b"held")
            .unwrap();
        let files = FileItems::new(secrets, MarkingKeys(keys, marker.clone()));
        let items = HostItems::over(service, Some(files.clone())).marked_at(marker.clone());
        assert_eq!(
            items.store("l", &A, b"older"),
            Err(refusal(&unreachable(), &marker))
        );
        assert_eq!(files.lookup(&A).unwrap(), None);

        // The item that the file store held is not replaced.
        std::fs::remove_file(&marker).unwrap();
        assert_eq!(
            items.store("l", &B_ITEM, b"new"),
            Err(refusal(&unreachable(), &marker))
        );
        assert_eq!(files.lookup(&B_ITEM).unwrap().unwrap().as_slice(), b"held");
    }

    /// A key source that stores the item in Secret Service while a write
    /// gets its key, as another session that writes at that moment does.
    #[derive(Debug, Clone)]
    struct StoringKeys(MemoryKeys, MemoryItems);

    impl KeySource for StoringKeys {
        fn held(&self) -> Result<Option<crate::file_items::Backend>, Cause> {
            self.0.held()
        }
        fn open(
            &self,
        ) -> Result<Option<(crate::file_items::Key, crate::file_items::Backend)>, Cause> {
            self.0.open()
        }
        fn open_or_create(
            &self,
        ) -> Result<(crate::file_items::Key, crate::file_items::Backend), Cause> {
            self.1.store("l", &A, b"desktop").unwrap();
            self.0.open_or_create()
        }
        fn files(&self) -> Vec<PathBuf> {
            self.0.files()
        }
    }

    // A write to the file store, past a Secret Service with no default
    // collection, that another session's write to Secret Service overtakes
    // leaves no copy that a read would never reach, and is refused.
    #[test]
    fn a_write_past_no_default_collection_that_secret_service_overtakes_leaves_no_copy() {
        let dir = tempfile::tempdir().unwrap();
        let held = MemoryItems::default();
        let files = FileItems::new(
            dir.path().join("secrets"),
            StoringKeys(MemoryKeys::default(), held.clone()),
        );
        let items = HostItems::over(NoCollection(held), Some(files.clone()));
        assert!(matches!(
            items.store("l", &A, b"fallback"),
            Err(Cause::NoCollection(_))
        ));
        assert_eq!(files.lookup(&A).unwrap(), None);
        assert_eq!(items.lookup(&A).unwrap().unwrap().as_slice(), b"desktop");
    }

    // Two threads of one process that write the marker at once each use a
    // temporary file of their own, and both succeed.
    #[test]
    fn the_marker_is_written_by_threads_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("data/minimal").join(MARKER_FILE);
        std::thread::scope(|scope| {
            let writers: Vec<_> = (0..8)
                .map(|_| scope.spawn(|| write_marker(&marker)))
                .collect();
            for writer in writers {
                writer.join().unwrap().unwrap();
            }
        });
        assert_eq!(std::fs::read_to_string(&marker).unwrap(), MARKER_TEXT);
        let names: Vec<_> = std::fs::read_dir(marker.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, [MARKER_FILE], "a temporary file stayed");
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
        use crate::file_items::testing::MemoryTpm;
        use crate::file_items::{HostKeys, TpmFailure};

        let dir = tempfile::tempdir().unwrap();
        let secrets = dir.path().join("secrets");
        let tpm = MemoryTpm::failing(TpmFailure::Absent(
            "This host has no TPM device at /dev/tpmrm0".into(),
        ));
        let service = MemoryItems::default();
        service.set_failure(Some(unreachable()));
        let items = HostItems::over(
            service,
            Some(FileItems::new(
                secrets.clone(),
                HostKeys::new(&secrets, tpm),
            )),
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
                "the encrypted file store in {}, whose key is in a file that lets any program running as this user read every item",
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
    fn the_marker_decides_where_a_call_goes_when_secret_service_is_absent() {
        let table = [
            (Call::Read, false, Absent::Files),
            (Call::Write, false, Absent::Files),
            (Call::Remove, false, Absent::Files),
            (Call::List, false, Absent::Files),
            (Call::Read, true, Absent::HeldOrRefuse),
            (Call::Write, true, Absent::Refuse),
            (Call::Remove, true, Absent::Refuse),
            (Call::List, true, Absent::Refuse),
        ];
        for (call, marked, goes) in table {
            assert_eq!(when_absent(call, marked), goes, "{call:?}, marked {marked}");
        }
    }

    /// A host whose marker is kept in its temporary directory.
    fn marked_host() -> (Host, PathBuf) {
        let mut host = host();
        let marker = host._dir.path().join(MARKER_FILE);
        host.items = host.items.marked_at(marker.clone());
        (host, marker)
    }

    fn refusal(absence: &Cause, marker: &Path) -> Cause {
        Cause::Elsewhere(format!(
            "a Secret Service keyring has held this user's secrets on this machine, and this session cannot reach it: {absence}. Run the command again from the desktop session. If this machine no longer has that keyring, run `rm '{}'`, and Minimal then keeps secrets in its encrypted file store",
            marker.display()
        ))
    }

    // A home directory with an apostrophe stays one word of the `rm`.
    #[test]
    fn the_refusal_quotes_an_apostrophe_in_the_marker_path() {
        let marker = Path::new("/home/o'neil/.local/share/minimal/secret-service-used");
        assert_eq!(
            elsewhere(&unreachable(), marker).to_string(),
            refusal(&unreachable(), marker)
                .to_string()
                .replace("o'neil", "o'\\''neil")
        );
    }

    #[test]
    fn a_user_who_has_used_secret_service_gets_no_file_store_when_it_is_absent() {
        const B: [(&str, &str); 1] = [("service", "b")];
        for absence in [unreachable(), no_provider()] {
            let (host, marker) = marked_host();
            // An item from before, stored with no Secret Service and no
            // marker.
            host.service.set_failure(Some(absence.clone()));
            host.items.store("l", &B, b"from before").unwrap();
            assert!(!marker.exists(), "the file store wrote the marker");

            // Secret Service takes an item, and the marker is written.
            host.service.set_failure(None);
            host.items.store("l", &A, b"value").unwrap();
            let mode = {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::metadata(&marker).unwrap().permissions().mode() & 0o777
            };
            assert_eq!(mode, 0o600);
            assert_eq!(std::fs::read_to_string(&marker).unwrap(), MARKER_TEXT);

            // Secret Service is absent: nothing goes to the file store.
            host.service.set_failure(Some(absence.clone()));
            let refused = refusal(&absence, &marker);
            assert_eq!(host.items.lookup(&A), Err(refused.clone()));
            assert_eq!(host.items.place(&A), Err(refused.clone()));
            assert_eq!(host.items.store("l", &A, b"new"), Err(refused.clone()));
            assert_eq!(host.items.clear(&A), Err(refused.clone()));
            assert_eq!(host.items.clear(&B), Err(refused.clone()));
            assert_eq!(
                host.items.attribute_values(&[], "service"),
                Err(refused.clone())
            );
            assert_eq!(host.items.ready(), Err(refused.clone()));
            assert_eq!(host.items.searched(), Err(refused));
            // The proxy's own guard still sees the absence itself.
            assert_eq!(host.items.lookup_everywhere(&A), Err(absence.clone()));

            // The item that the file store holds is read, and not removed.
            assert_eq!(
                host.items.lookup(&B).unwrap().unwrap().as_slice(),
                b"from before"
            );
            assert_eq!(host.items.place(&B).unwrap(), Some(Place::FileStoreTpm));
            assert_eq!(
                host.items
                    .lookup_everywhere(&B)
                    .unwrap()
                    .unwrap()
                    .as_slice(),
                b"from before"
            );

            // With the marker removed, the file store is used again.
            std::fs::remove_file(&marker).unwrap();
            host.items.store("l", &A, b"in a file").unwrap();
            assert_eq!(
                host.items.lookup(&A).unwrap().unwrap().as_slice(),
                b"in a file"
            );
            assert!(!marker.exists());
        }
    }

    #[test]
    fn an_item_that_secret_service_shows_writes_the_marker() {
        // A keyring that an older `min` filled: no store ever ran here.
        let (host, marker) = marked_host();
        host.service.store("l", &A, b"value").unwrap();
        assert_eq!(host.items.lookup(&[("service", "none")]).unwrap(), None);
        assert_eq!(
            host.items
                .attribute_values(&[("service", "none")], "service")
                .unwrap(),
            Vec::<String>::new()
        );
        assert!(!marker.exists(), "an empty answer wrote the marker");
        assert!(host.items.lookup(&A).unwrap().is_some());
        assert!(marker.exists());

        std::fs::remove_file(&marker).unwrap();
        assert_eq!(host.items.attribute_values(&A, "service").unwrap(), ["a"]);
        assert!(marker.exists());
    }

    #[test]
    fn a_secret_service_with_no_default_collection_is_not_a_keyring_out_of_reach() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join(MARKER_FILE);
        std::fs::write(&marker, MARKER_TEXT).unwrap();
        let files = FileItems::new(dir.path().join("secrets"), MemoryKeys::default());
        let items =
            HostItems::over(NoCollection(MemoryItems::default()), Some(files)).marked_at(marker);
        items.store("l", &A, b"value").unwrap();
        assert_eq!(items.lookup(&A).unwrap().unwrap().as_slice(), b"value");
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

    // A search finds locked items too, so it does not show that the
    // default collection takes a write. The check asks the collection, as
    // the write does.
    #[test]
    fn a_locked_default_collection_fails_the_check_before_a_write() {
        let host = host();
        host.service.set_locked(true);
        assert_eq!(
            host.items.ready(),
            Err(Cause::Locked("the default collection is locked".into()))
        );
        assert!(!host.files.dir().exists());
        assert_eq!(
            host.files.backend().unwrap(),
            None,
            "the file store made a key"
        );
    }

    // A Secret Service with no default collection sends the write to the
    // file store, so the check is the file store's.
    #[test]
    fn a_secret_service_with_no_default_collection_checks_the_file_store() {
        use std::os::unix::fs::DirBuilderExt as _;

        let dir = tempfile::tempdir().unwrap();
        let files = FileItems::new(dir.path().join("secrets"), MemoryKeys::default());
        let items = HostItems::over(NoCollection(MemoryItems::default()), Some(files.clone()));
        items.ready().expect("the file store takes a write");
        assert!(files.backend().unwrap().is_some(), "no key was made");

        // A store that holds items without their key is refused before a
        // person gives a secret.
        let dir = tempfile::tempdir().unwrap();
        let secrets = dir.path().join("secrets");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&secrets)
            .unwrap();
        std::fs::write(secrets.join(format!("{}.item", "0".repeat(64))), b"x").unwrap();
        let items = HostItems::over(
            NoCollection(MemoryItems::default()),
            Some(FileItems::new(secrets, MemoryKeys::default())),
        );
        assert!(
            matches!(items.ready(), Err(Cause::Files(ref text)) if text.contains("holds items, and the key")),
            "{:?}",
            items.ready()
        );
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
