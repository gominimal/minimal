//! Implementations of the local cache: storing artifacts keyed by [SpecHash].

use common::SpecHash;
#[cfg(target_os = "linux")]
use common::renameat2::{AT_FDCWD, RENAME_EXCHANGE, renameat2};

use std::io;

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

mod fs;
pub use fs::FSError;
pub use fs::FileSystem;
pub use fs::LocalDir;

pub(crate) mod entry_meta;
pub use entry_meta::{EntryMeta, MetaInner};

mod read_tracker;
pub use read_tracker::ReadSnapshot;
use read_tracker::ReadTracker;

mod tree_digest;
pub use tree_digest::{RECORD_TREE_DIGEST_ENV, tree_digest};

/// A directory tree in the cache you can read or write.
#[derive(Debug, Clone)]
#[cfg_attr(not(test), allow(dead_code))]
pub struct DirCacheEntry<FS: FileSystem> {
    hash: SpecHash,
    tree: FS::Subtree,
}

impl DirCacheEntry<LocalDir> {
    /// The path on the filesystem representing this cache entry.
    pub fn path(&self) -> &Path {
        self.tree.path()
    }
}

impl<FS: FileSystem<Subtree = ST>, ST: FileSystem> FileSystem for DirCacheEntry<FS> {
    type File = ST::File;
    type DirEntry = ST::DirEntry;
    type Subtree = ST::Subtree;

    fn open_read<P: AsRef<Path>>(&self, path: P) -> Result<Self::File, FSError> {
        self.tree.open_read(path)
    }
    fn open_write<P: AsRef<Path>>(&self, path: P) -> Result<Self::File, FSError> {
        self.tree.open_write(path)
    }

    fn read_dir<P: AsRef<Path>>(&self, path: P) -> Result<Vec<Self::DirEntry>, FSError> {
        self.tree.read_dir(path)
    }

    fn mkdir<P: AsRef<Path>>(&self, path: P) -> Result<(), FSError> {
        self.tree.mkdir(path)
    }

    fn subtree<P: AsRef<Path>>(&self, path: P) -> Result<Self::Subtree, FSError> {
        self.tree.subtree(path)
    }
    fn remove_file<P: AsRef<Path>>(&self, _: P) -> Result<(), std::io::Error> {
        todo!()
    }
    fn remove_dir<P: AsRef<Path>>(&self, _: P) -> Result<(), std::io::Error> {
        todo!()
    }
}

/// A writeable directory that will end up in the cache when finalized.
#[derive(Debug)]
pub struct PendingDir {
    c: Cache<LocalDir>,
    hash: SpecHash,
    tempdir: tempfile::TempDir,
    temp_tree: LocalDir,
}

impl PendingDir {
    /// The path on the filesystem representing this pending cache entry.
    pub fn path(&self) -> &Path {
        self.tempdir.path()
    }

    /// This entry, finalized under `hash` instead of the hash it was
    /// allocated for.
    #[must_use]
    pub fn retarget(mut self, hash: SpecHash) -> Self {
        self.hash = hash;
        self
    }

    /// The hash this entry is finalized under.
    pub fn hash(&self) -> &SpecHash {
        &self.hash
    }

    /// Moves this entry into the cache under its hash and writes `meta` for it.
    ///
    /// When [RECORD_TREE_DIGEST_ENV] is `1` and `meta` has no tree digest yet, the digest of
    /// the entry's tree is computed and recorded in `meta` first.
    pub fn finalize(self, meta: EntryMeta) -> Result<(), CacheErr> {
        let record = tree_digest::record_tree_digest_enabled();
        self.finalize_with(meta, record)
    }

    fn finalize_with(self, mut meta: EntryMeta, record_digest: bool) -> Result<(), CacheErr> {
        if record_digest {
            fill_tree_digest(&mut meta, self.tempdir.path());
        }

        let hash_hex = self.hash.0.to_hex();
        let subpath: PathBuf = [&hash_hex.as_str()[0..2], &hash_hex.as_str()[2..]]
            .iter()
            .collect();

        let inner = self.c.inner();
        inner.fs.mkdir(&subpath)?;

        let st = inner.fs.subtree(&subpath)?;
        let (from, to) = (self.tempdir.keep(), st.path());
        let from_path = from.as_path();

        #[cfg(target_os = "linux")]
        {
            renameat2(AT_FDCWD, from_path, AT_FDCWD, to, RENAME_EXCHANGE).map_err(CacheErr::IO)?;
            std::fs::remove_dir_all(from)?;
        }
        #[cfg(not(target_os = "linux"))]
        {
            if to.exists() {
                std::fs::remove_dir_all(to).map_err(CacheErr::IO)?;
            }
            std::fs::rename(from_path, to).map_err(CacheErr::IO)?;
        }

        // The rename keeps the temp dir's mtime, which can predate this finalize by the whole
        // build. The cache clean reads it as the write time of an entry nobody has read yet, so
        // stamp it now. A failure is only logged because the entry is already in place.
        if let Err(err) =
            std::fs::File::open(to).and_then(|d| d.set_modified(std::time::SystemTime::now()))
        {
            tracing::warn!(
                path = %to.display(),
                error = %err,
                "could not stamp the cache entry's write time"
            );
        }

        drop(st);

        meta.write(&inner.fs, &self.hash)?;
        Ok(())
    }
}

impl FileSystem for PendingDir {
    type File = <LocalDir as fs::FileSystem>::File;
    type DirEntry = <LocalDir as fs::FileSystem>::DirEntry;
    type Subtree = <LocalDir as fs::FileSystem>::Subtree;

    fn open_read<P: AsRef<Path>>(&self, path: P) -> Result<Self::File, FSError> {
        self.temp_tree.open_read(path)
    }
    fn open_write<P: AsRef<Path>>(&self, path: P) -> Result<Self::File, FSError> {
        self.temp_tree.open_write(path)
    }

    fn read_dir<P: AsRef<Path>>(&self, path: P) -> Result<Vec<Self::DirEntry>, FSError> {
        self.temp_tree.read_dir(path)
    }

    fn mkdir<P: AsRef<Path>>(&self, path: P) -> Result<(), FSError> {
        self.temp_tree.mkdir(path)
    }

    fn subtree<P: AsRef<Path>>(&self, path: P) -> Result<Self::Subtree, FSError> {
        self.temp_tree.subtree(path)
    }
    fn remove_file<P: AsRef<Path>>(&self, _: P) -> Result<(), std::io::Error> {
        todo!()
    }
    fn remove_dir<P: AsRef<Path>>(&self, _: P) -> Result<(), std::io::Error> {
        todo!()
    }
}

/// Records the digest of the tree at `root` in `meta`, unless `meta` already has one. A
/// failure is logged and leaves `meta` as it was: the digest is not needed to use the entry.
fn fill_tree_digest(meta: &mut EntryMeta, root: &Path) {
    if meta.tree_digest.is_some() {
        return;
    }
    match tree_digest(root) {
        Ok(digest) => meta.tree_digest = Some(digest),
        Err(err) => tracing::warn!(
            path = %root.display(),
            error = %err,
            "could not compute the cache entry's tree digest"
        ),
    }
}

/// The implementation of [Cache].
#[derive(Debug, Clone)]
struct CacheInner<FS: FileSystem> {
    fs: FS,
    read_tracker: Option<Arc<Mutex<ReadTracker>>>,
}

impl<FS: FileSystem> CacheInner<FS> {
    fn ensure_hash_dir_exists(&mut self, hash_prefix: u8) -> Result<(), CacheErr> {
        self.fs.mkdir(format!("{:02x}", hash_prefix)).ok();
        Ok(())
    }

    fn dir(&self, hash: &SpecHash) -> Result<FS::Subtree, CacheErr> {
        let hash_hex = hash.0.to_hex();
        let subpath: PathBuf = [&hash_hex.as_str()[0..2], &hash_hex.as_str()[2..]]
            .iter()
            .collect();

        self.fs.subtree(subpath).map_err(|e| {
            if let std::io::ErrorKind::NotFound = e.kind() {
                CacheErr::NotFound
            } else {
                e.into()
            }
        })
    }
    fn record_access(&self, hash: &SpecHash) {
        if let Some(t) = &self.read_tracker
            && let Err(e) = t.as_ref().lock().unwrap().record_read(hash)
        {
            tracing::warn!("Error flushing read tracker: {}", e);
        }
    }
}

/// Errors when interacting with the cache.
#[derive(Debug)]
pub enum CacheErr {
    NotFound,
    IO(FSError),
}

impl From<FSError> for CacheErr {
    fn from(fse: FSError) -> Self {
        CacheErr::IO(fse)
    }
}

impl fmt::Display for CacheErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CacheErr::IO(e) => write!(f, "i/o error: {}", e),
            CacheErr::NotFound => write!(f, "not found"),
        }
    }
}

/// The i/o error is in `Display`, so it is not also the `source()`: a
/// printer that walks the chain (`{:#}` on an `anyhow::Error`) would print
/// it twice. `Display` keeps it because most callers print with `{}`.
impl std::error::Error for CacheErr {}

/// Storage for inter-build artifacts.
///
/// Cache is thread-safe and copyable, implemented using interior mutability.
#[derive(Debug)]
pub struct Cache<FS: FileSystem> {
    inner: Arc<Mutex<CacheInner<FS>>>,
}

impl<FS: FileSystem> Clone for Cache<FS> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl Cache<LocalDir> {
    /// Constructs a local cache that uses the given directory for storage.
    pub fn at_dir<P: AsRef<Path>>(p: P) -> Result<Self, std::io::Error> {
        let fs = LocalDir::with_base(p)?;

        for dir in &["temp", "meta", "alog", "notices"] {
            match fs.mkdir(dir) {
                Ok(()) => Ok(()),
                Err(e) => {
                    if let std::io::ErrorKind::AlreadyExists = e.kind() {
                        Ok(())
                    } else {
                        Err(e)
                    }
                }
            }?;
        }

        // Read trackers are optional, so give up if no file can be locked after 32 attempts.
        let read_tracker = {
            let mut attempts = 0;
            let mut n = std::process::id() % 32;
            loop {
                if attempts > 32 {
                    break None;
                } else if let Ok(tracker) =
                    ReadTracker::at_path(&fs.path().join("alog").join(format!("{}.v1", n)))
                {
                    break Some(tracker);
                } else {
                    attempts += 1;
                    n += 1;
                }
            }
        }
        .map(|t| Arc::new(Mutex::new(t)));

        let inner = CacheInner { fs, read_tracker };

        Ok(Self {
            inner: Arc::new(Mutex::new(inner)),
        })
    }

    /// The path on the filesystem where the entry with `hash` lives, whether
    /// or not it exists yet.
    pub fn entry_path(&self, hash: &SpecHash) -> PathBuf {
        let hash_hex = hash.0.to_hex();
        let subpath: PathBuf = [&hash_hex.as_str()[0..2], &hash_hex.as_str()[2..]]
            .iter()
            .collect();
        self.inner().fs.path().join(subpath)
    }

    /// The tree digest of the entry cached as `hash` (see [tree_digest()]): the one recorded in
    /// its metadata, or else one computed now from its tree and then recorded, so a later call
    /// reads it instead of walking the tree again.
    ///
    /// A failure to record the computed digest is logged, and the digest is still returned.
    ///
    /// # Errors
    ///
    /// The entry or its metadata is missing, its tree cannot be walked, or the entry was replaced
    /// during each of a few walks.
    pub fn tree_digest_of(&self, hash: &SpecHash) -> Result<String, CacheErr> {
        self.tree_digest_of_with(hash, tree_digest)
    }

    fn tree_digest_of_with(
        &self,
        hash: &SpecHash,
        walk: impl Fn(&Path) -> Result<String, io::Error>,
    ) -> Result<String, CacheErr> {
        for _ in 0..3 {
            let meta = self.read_meta(hash)?;
            if let Some(digest) = meta.tree_digest {
                return Ok(digest);
            }
            let digest = walk(&self.entry_path(hash))?;
            match self.record_tree_digest(hash, &meta, &digest) {
                Ok(true) => return Ok(digest),
                // The entry was replaced during the walk, so the digest may be of the old tree.
                Ok(false) => {}
                Err(err) => {
                    tracing::warn!(
                        hash = %hash.0.to_hex(),
                        error = %err,
                        "could not record the cache entry's tree digest"
                    );
                    return Ok(digest);
                }
            }
        }
        Err(CacheErr::IO(io::Error::other(
            "the cache entry was replaced each time its tree was walked",
        )))
    }

    /// Records `digest` in the metadata of the entry cached as `hash`, if that metadata is still
    /// `walked`, which was read before the walk that gave the digest. Returns whether it was.
    ///
    /// The entry is in use, so its metadata file is replaced and never rewritten: a reader, or a
    /// later run after this process is killed, finds the old metadata or the new. The cache's lock
    /// is held throughout, which keeps out [PendingDir::finalize] in this process. A finalize in
    /// another process can still land between the comparison and the rename.
    fn record_tree_digest(
        &self,
        hash: &SpecHash,
        walked: &EntryMeta,
        digest: &str,
    ) -> Result<bool, CacheErr> {
        let inner = self.inner();
        if EntryMeta::read(&inner.fs, hash)? != *walked {
            return Ok(false);
        }
        let mut meta = walked.clone();
        meta.tree_digest = Some(digest.to_string());

        let path = inner.fs.path().join(EntryMeta::path(hash));
        // Staged outside `meta`, where every file is read as an entry's metadata.
        let staged = tempfile::NamedTempFile::new_in(inner.fs.path().join("temp"))?;
        serde_json_lenient::to_writer(staged.as_file(), &meta).map_err(io::Error::from)?;
        staged
            .as_file()
            .set_permissions(std::fs::metadata(&path)?.permissions())?;
        staged.as_file().sync_all()?;
        staged.persist(&path).map_err(|err| err.error)?;
        Ok(true)
    }

    /// Invalidates (deletes) a directory cache entry with the given spec hash.
    pub fn invalidate_dir(&self, hash: &SpecHash) -> Result<(), CacheErr> {
        let p = self.entry_path(hash);
        std::fs::remove_dir_all(p).map_err(CacheErr::from)
    }

    /// Where upstream attribution files captured from extracted sources
    /// live: `<cache>/notices/<source-sha256>.json`.
    pub fn notices_dir(&self) -> PathBuf {
        self.inner().fs.path().join("notices")
    }

    /// Allocates a temporary directory in the same filesystem as the rest of the cache.
    pub fn temp_dir(&self) -> Result<tempfile::TempDir, std::io::Error> {
        let inner = self.inner();
        tempfile::TempDir::with_suffix_in(
            format!("-{}", std::process::id()),
            inner.fs.path().join("temp"),
        )
    }

    /// Iterates all cached entries, yielding each spec hash.
    ///
    /// Entries are discovered lazily, one bucket directory at a time.
    pub fn iter_entries(&self) -> impl Iterator<Item = SpecHash> {
        let base = self.inner().fs.path().to_path_buf();

        (0u8..=255).flat_map(move |prefix| {
            let bucket_dir = base.join(format!("{:02x}", prefix));
            let prefix_hex = format!("{:02x}", prefix);

            std::fs::read_dir(&bucket_dir)
                .into_iter()
                .flatten()
                .filter_map(move |entry| {
                    let entry = entry.ok()?;
                    if !entry.file_type().ok()?.is_dir() {
                        return None;
                    }
                    let name = entry.file_name().into_string().ok()?;
                    let full_hex = format!("{}{}", prefix_hex, name);
                    let hash = SpecHash::from_hex(&full_hex).ok()?;

                    Some(hash)
                })
        })
    }

    /// Returns a type that can be used to check the last time a cache entry was used.
    pub fn atimes(&self) -> Result<ReadSnapshot, io::Error> {
        ReadSnapshot::load_dir(&self.inner().fs.path().join("alog"))
    }

    /// Allocates a directory for writing into the cache as the given spec_hash when finalized.
    ///
    /// Call `finalize` on the [PendingDir] once it is populated to have it show up in the cache.
    pub fn write_dir(&self, hash: &SpecHash) -> Result<PendingDir, CacheErr> {
        let tempdir = self.temp_dir()?;

        let mut inner = self.inner();
        inner.ensure_hash_dir_exists(hash.as_bytes()[0])?;

        Ok(PendingDir {
            c: self.clone(),
            temp_tree: LocalDir::with_base(tempdir.path())?,
            tempdir,
            hash: hash.clone(),
        })
    }
}

impl<FS: FileSystem> Cache<FS> {
    fn inner(&'_ self) -> MutexGuard<'_, CacheInner<FS>> {
        self.inner.lock().unwrap()
    }

    /// Releases the read tracker, closing its locked `alog/<n>.v1` file.
    ///
    /// A daemon about to unmount the filesystem holding the cache calls this so the tracker's
    /// open fd does not pin the mount busy. Later reads are not recorded.
    pub fn release_read_tracker(&self) {
        self.inner().read_tracker = None;
    }

    /// Reads a directory cached as the given spec hash.
    pub fn read_dir(&self, hash: &SpecHash) -> Result<DirCacheEntry<FS>, CacheErr> {
        let i = self.inner();
        i.record_access(hash);
        Ok(DirCacheEntry {
            tree: i.dir(hash)?,
            hash: hash.clone(),
        })
    }

    /// Reads the metadata associated with the given spec hash.
    pub fn read_meta(&self, hash: &SpecHash) -> Result<EntryMeta, CacheErr> {
        EntryMeta::read(&self.inner().fs, hash)
    }

    /// Returns the cache entry that was most recently generated by a spec of the given name.
    ///
    /// This breaks the caching model.
    pub fn unsafe_get_build_by_name(&self, name: &str) -> Result<DirCacheEntry<FS>, CacheErr> {
        let candidates = {
            let inner = self.inner();
            EntryMeta::find_build_by_name(&inner.fs, name)?
        };

        if let Some((spec_hash_hex, _)) = candidates.first() {
            self.read_dir(&SpecHash::from_hex(spec_hash_hex).unwrap())
        } else {
            Err(CacheErr::NotFound)
        }
    }
}

/// An adapter that lets you use a [Cache] as a [graph::BinProvider].
#[derive(Debug, Clone)]
pub struct CacheBinProvider<'a> {
    graph: &'a graph::Graph,
    cache: Cache<LocalDir>,
}

impl<'a> CacheBinProvider<'a> {
    pub fn new(graph: &'a graph::Graph, cache: Cache<LocalDir>) -> Self {
        Self { graph, cache }
    }
}

impl<'a> graph::BinProvider for CacheBinProvider<'a> {
    fn exists(&self, bsr: &graph::BuildSpecRef) -> bool {
        self.cache.read_dir(&self.graph.spec_hash(bsr)).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use crate::entry_meta::MetaInner;

    use super::*;
    use tempfile::TempDir;

    fn pending_with_file(cache: &Cache<LocalDir>, key: &SpecHash) -> PendingDir {
        use std::io::Write;
        let w = cache.write_dir(key).unwrap();
        w.open_write("file_name")
            .unwrap()
            .write_all(b"contents")
            .unwrap();
        w
    }

    #[test]
    fn finalize_records_the_tree_digest_of_the_stored_entry() {
        let tmp_dir = TempDir::new().unwrap();
        let cache = Cache::at_dir(tmp_dir.path()).unwrap();
        let key = SpecHash(blake3::hash(b"digest"));

        pending_with_file(&cache, &key)
            .finalize_with(EntryMeta::default(), true)
            .unwrap();

        let meta = EntryMeta::read(&cache.inner().fs, &key).unwrap();
        let stored = cache.read_dir(&key).unwrap();
        // The digest taken before the move matches the tree as it sits in the cache.
        assert_eq!(meta.tree_digest, Some(tree_digest(stored.path()).unwrap()));
    }

    #[test]
    fn finalize_leaves_the_tree_digest_out_when_not_asked() {
        let tmp_dir = TempDir::new().unwrap();
        let cache = Cache::at_dir(tmp_dir.path()).unwrap();
        let key = SpecHash(blake3::hash(b"no digest"));

        pending_with_file(&cache, &key)
            .finalize_with(EntryMeta::default(), false)
            .unwrap();

        let meta = EntryMeta::read(&cache.inner().fs, &key).unwrap();
        assert_eq!(meta.tree_digest, None);
    }

    #[test]
    fn finalize_keeps_a_tree_digest_the_caller_set() {
        let tmp_dir = TempDir::new().unwrap();
        let cache = Cache::at_dir(tmp_dir.path()).unwrap();
        let key = SpecHash(blake3::hash(b"preset digest"));

        pending_with_file(&cache, &key)
            .finalize_with(
                EntryMeta {
                    tree_digest: Some("v1:preset".to_string()),
                    ..Default::default()
                },
                true,
            )
            .unwrap();

        let meta = EntryMeta::read(&cache.inner().fs, &key).unwrap();
        assert_eq!(meta.tree_digest.as_deref(), Some("v1:preset"));
    }

    #[test]
    fn tree_digest_of_computes_a_missing_digest_once_and_records_it() {
        let tmp_dir = TempDir::new().unwrap();
        let cache = Cache::at_dir(tmp_dir.path()).unwrap();
        let key = SpecHash(blake3::hash(b"digest on demand"));
        pending_with_file(&cache, &key)
            .finalize_with(EntryMeta::default(), false)
            .unwrap();
        assert_eq!(cache.read_meta(&key).unwrap().tree_digest, None);

        let digest = cache.tree_digest_of(&key).unwrap();
        assert_eq!(
            digest,
            tree_digest(cache.read_dir(&key).unwrap().path()).unwrap()
        );
        assert_eq!(cache.read_meta(&key).unwrap().tree_digest, Some(digest));
    }

    #[test]
    fn tree_digest_of_replaces_the_metadata_file_and_leaves_nothing_behind() {
        use std::io::Read as _;
        let tmp_dir = TempDir::new().unwrap();
        let cache = Cache::at_dir(tmp_dir.path()).unwrap();
        let key = SpecHash(blake3::hash(b"digest on demand"));
        pending_with_file(&cache, &key)
            .finalize_with(EntryMeta::default(), false)
            .unwrap();
        let before = cache.read_meta(&key).unwrap();
        let path = cache.inner().fs.path().join(EntryMeta::path(&key));
        let mode = std::fs::metadata(&path).unwrap().permissions();
        // A reader that opened the file before the digest was recorded.
        let mut open = std::fs::File::open(&path).unwrap();

        let digest = cache.tree_digest_of(&key).unwrap();

        let mut read = String::new();
        open.read_to_string(&mut read).unwrap();
        assert_eq!(
            serde_json_lenient::from_str::<EntryMeta>(&read).unwrap(),
            before
        );
        assert_eq!(
            cache.read_meta(&key).unwrap(),
            EntryMeta {
                tree_digest: Some(digest),
                ..before
            }
        );
        assert_eq!(std::fs::metadata(&path).unwrap().permissions(), mode);
        assert_eq!(
            std::fs::read_dir(cache.inner().fs.path().join("temp"))
                .unwrap()
                .count(),
            0
        );
    }

    #[test]
    fn tree_digest_of_an_entry_replaced_during_the_walk_is_of_the_new_tree() {
        use std::io::Write as _;
        let tmp_dir = TempDir::new().unwrap();
        let cache = Cache::at_dir(tmp_dir.path()).unwrap();
        let key = SpecHash(blake3::hash(b"digest on demand"));
        let finalize = |pending: PendingDir, name: &str| {
            let meta = EntryMeta {
                inner: MetaInner::Spec(name.to_string()),
                ..Default::default()
            };
            pending.finalize_with(meta, false).unwrap();
        };
        finalize(pending_with_file(&cache, &key), "old");

        let walks = std::cell::Cell::new(0);
        let digest = cache
            .tree_digest_of_with(&key, |root| {
                let digest = tree_digest(root);
                walks.set(walks.get() + 1);
                if walks.get() == 1 {
                    let new = cache.write_dir(&key).unwrap();
                    new.open_write("file_name")
                        .unwrap()
                        .write_all(b"other contents")
                        .unwrap();
                    finalize(new, "new");
                }
                digest
            })
            .unwrap();

        assert_eq!(walks.get(), 2);
        assert_eq!(digest, tree_digest(&cache.entry_path(&key)).unwrap());
        let meta = cache.read_meta(&key).unwrap();
        assert_eq!(meta.inner, MetaInner::Spec("new".to_string()));
        assert_eq!(meta.tree_digest, Some(digest));
    }

    #[test]
    fn tree_digest_of_a_missing_entry_is_an_error() {
        let tmp_dir = TempDir::new().unwrap();
        let cache = Cache::at_dir(tmp_dir.path()).unwrap();
        assert!(
            cache
                .tree_digest_of(&SpecHash(blake3::hash(b"absent")))
                .is_err()
        );
    }

    #[test]
    fn finalize_stores_the_entry_without_a_digest_when_the_walk_fails() {
        use std::os::unix::fs::PermissionsExt as _;
        // Root reads a mode 0o000 file, so the walk would not fail there.
        // SAFETY: geteuid has no preconditions and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipped: running as root, which can read a mode 0o000 file");
            return;
        }
        let tmp_dir = TempDir::new().unwrap();
        let cache = Cache::at_dir(tmp_dir.path()).unwrap();
        let key = SpecHash(blake3::hash(b"unreadable"));

        let w = pending_with_file(&cache, &key);
        std::fs::set_permissions(
            w.path().join("file_name"),
            std::fs::Permissions::from_mode(0o000),
        )
        .unwrap();
        w.finalize_with(EntryMeta::default(), true).unwrap();

        let meta = EntryMeta::read(&cache.inner().fs, &key).unwrap();
        assert_eq!(meta.tree_digest, None);
        assert!(
            cache
                .read_dir(&key)
                .unwrap()
                .path()
                .join("file_name")
                .exists()
        );
    }

    #[test]
    fn a_failed_walk_leaves_the_meta_without_a_digest() {
        // The same branch as above, reached as any user: the root to walk is missing.
        let tmp_dir = TempDir::new().unwrap();
        let mut meta = EntryMeta::default();
        fill_tree_digest(&mut meta, &tmp_dir.path().join("absent"));
        assert_eq!(meta.tree_digest, None);
    }

    #[test]
    fn an_io_error_prints_once_in_the_chain() {
        let err = CacheErr::IO(std::io::Error::from_raw_os_error(13));
        let mut printed = err.to_string();
        let mut next = std::error::Error::source(&err);
        while let Some(cause) = next {
            printed.push_str(&format!(": {cause}"));
            next = cause.source();
        }
        let io = std::io::Error::from_raw_os_error(13);
        assert_eq!(printed, format!("i/o error: {io}"));
    }

    #[test]
    fn smoketest_folder() {
        let tmp_dir = TempDir::new().unwrap();

        let cache = Cache::at_dir(tmp_dir.path()).unwrap();
        let test_key = SpecHash(blake3::hash("direct-tory".as_bytes()));

        let w = cache.write_dir(&test_key).unwrap();
        use std::io::Write;
        w.open_write("file_name")
            .unwrap()
            .write_all("uwu".as_bytes())
            .unwrap();
        w.finalize(EntryMeta {
            inner: MetaInner::Spec("some spec huh".to_string()),
            fetched: false,
            ..Default::default()
        })
        .unwrap();

        let meta = EntryMeta::read(&cache.inner().fs, &test_key).unwrap();
        assert!(!meta.fetched);
        assert_eq!(meta.inner.spec_name(), Some(&"some spec huh".to_string()));

        let r = cache
            .read_dir(&test_key)
            .unwrap()
            .open_read("file_name")
            .unwrap();
        assert_eq!("uwu", std::io::read_to_string(r).unwrap());
    }

    #[test]
    fn unfinalized_pending_doesnt_writeback() {
        use std::io::Write;
        let tmp_dir = TempDir::new().unwrap();

        let cache = Cache::at_dir(tmp_dir.path()).unwrap();
        let test_key = SpecHash(blake3::hash("direct-tory".as_bytes()));

        let w = cache.write_dir(&test_key).unwrap();
        w.open_write("file_name")
            .unwrap()
            .write_all("uwu".as_bytes())
            .unwrap();
        w.finalize(EntryMeta {
            inner: MetaInner::Spec("old name".to_string()),
            fetched: false,
            ..Default::default()
        })
        .unwrap();

        let w = cache.write_dir(&test_key).unwrap();
        w.open_write("file_name")
            .unwrap()
            .write_all("new data".as_bytes())
            .unwrap();
        drop(w);

        let r = cache
            .read_dir(&test_key)
            .unwrap()
            .open_read("file_name")
            .unwrap();
        assert_eq!("uwu", std::io::read_to_string(r).unwrap());
        let meta = EntryMeta::read(&cache.inner().fs, &test_key).unwrap();
        assert_eq!(meta.inner.spec_name(), Some(&"old name".to_string()));
    }

    #[test]
    fn writeback_dir_overwrites_fine() {
        use std::io::Write;
        let tmp_dir = TempDir::new().unwrap();

        let cache = Cache::at_dir(tmp_dir.path()).unwrap();
        let test_key = SpecHash(blake3::hash("direct-tory".as_bytes()));

        let w = cache.write_dir(&test_key).unwrap();
        w.open_write("file_name")
            .unwrap()
            .write_all("bad data".as_bytes())
            .unwrap();
        w.finalize(EntryMeta {
            inner: MetaInner::Spec("old".to_string()),
            fetched: false,
            ..Default::default()
        })
        .unwrap();

        let w = cache.write_dir(&test_key).unwrap();
        w.open_write("file_name")
            .unwrap()
            .write_all("good data".as_bytes())
            .unwrap();
        w.finalize(EntryMeta {
            inner: MetaInner::Spec("new".to_string()),
            fetched: false,
            ..Default::default()
        })
        .unwrap();

        let r = cache
            .read_dir(&test_key)
            .unwrap()
            .open_read("file_name")
            .unwrap();
        assert_eq!("good data", std::io::read_to_string(r).unwrap());
        let meta = EntryMeta::read(&cache.inner().fs, &test_key).unwrap();
        assert_eq!(meta.inner.spec_name(), Some(&"new".to_string()));
    }

    #[test]
    fn iter_entries_lists_all() {
        use std::io::Write;
        let tmp_dir = TempDir::new().unwrap();
        let cache = Cache::at_dir(tmp_dir.path()).unwrap();

        let keys: Vec<SpecHash> = (0..5)
            .map(|i| SpecHash(blake3::hash(format!("key-{}", i).as_bytes())))
            .collect();

        for key in &keys {
            let w = cache.write_dir(key).unwrap();
            w.open_write("f").unwrap().write_all(b"x").unwrap();
            w.finalize(EntryMeta {
                inner: MetaInner::Spec("s".to_string()),
                fetched: false,
                ..Default::default()
            })
            .unwrap();
        }

        let mut found: Vec<SpecHash> = cache.iter_entries().collect();
        found.sort();
        let mut expected = keys.clone();
        expected.sort();
        assert_eq!(found, expected);
    }

    #[test]
    fn unsafe_get_by_name() {
        use std::io::Write;
        let tmp_dir = TempDir::new().unwrap();

        let cache = Cache::at_dir(tmp_dir.path()).unwrap();
        let key1 = SpecHash(blake3::hash("key1".as_bytes()));
        let key2 = SpecHash(blake3::hash("key2".as_bytes()));

        let w = cache.write_dir(&key1).unwrap();
        let m = EntryMeta {
            inner: MetaInner::Spec("spec".to_string()),
            fetched: false,
            ..Default::default()
        };
        w.open_write("file_name")
            .unwrap()
            .write_all("old data".as_bytes())
            .unwrap();
        w.finalize(m.clone()).unwrap();

        let w = cache.write_dir(&key2).unwrap();
        w.open_write("file_name")
            .unwrap()
            .write_all("new data".as_bytes())
            .unwrap();
        w.finalize(EntryMeta {
            inner: MetaInner::Spec("spec".to_string()),
            fetched: true,
            epoch_millis: m.epoch_millis + 1000,
            ..Default::default()
        })
        .unwrap();

        let dir = cache.unsafe_get_build_by_name("spec").unwrap();
        let r = dir.open_read("file_name").unwrap();
        assert_eq!("new data", std::io::read_to_string(r).unwrap());
        assert_eq!(dir.hash, key2);
    }
}
