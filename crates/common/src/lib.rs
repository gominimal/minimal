//! Common types and utilities used across the minimal codebase.

pub mod archive;
pub mod fetchers;
pub mod file_cache;
pub mod fuzzy_search;
pub mod jq;
mod remote_storage;
pub use remote_storage::{
    GCS_HOST, NO_NETWORK, RULES_REFUSE, RemoteStorage, fetch_to_file, gcs_object_url, source_hosts,
    strip_urls, stripped_url,
};

pub mod read_while_writing;
#[cfg(target_os = "linux")]
pub mod renameat2;

pub mod repo_spec;
mod report;
pub use report::report_to_stderr;
mod spec_hash;
pub use spec_hash::SpecHash;
mod subsets;
pub use subsets::SubsetSpec;
pub mod target;
pub use target::Target;
pub mod ncl_eval;
pub mod walk;

use std::{
    env, fmt,
    hash::Hash,
    io::{self, ErrorKind, Write},
    path::{Path, PathBuf},
};
use tracing::warn;

/// Describes where a build-spec came from.
#[derive(Debug, Default, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub enum SpecOrigin {
    /// Filetree of nickel came from a path on the filesystem, not necessarily under VCS.
    LocalDir { given: PathBuf, absolute: PathBuf },
    /// Filetree came from a checkout of a VCS repo.
    Repo(repo_spec::Repo),
    /// Nickel was given inline and cannot be attributed to somewhere - usually for tests.
    #[default]
    Inline,
}

impl SpecOrigin {
    /// Constructs a [SpecOrigin] from the given directory on the system. Do not use this
    /// if the directory represents a checked-out pristine repo, for that case,
    /// use [SpecOrigin::Repo] instead.
    pub fn from_dir<P: AsRef<Path>>(p: P) -> Self {
        let p = p.as_ref();
        match p.is_absolute() {
            true => SpecOrigin::LocalDir {
                given: p.to_path_buf(),
                absolute: p.to_path_buf(),
            },
            false => SpecOrigin::LocalDir {
                given: p.to_path_buf(),
                absolute: env::current_dir().unwrap().join(p).canonicalize().unwrap(),
            },
        }
    }

    pub fn as_repo(&self) -> Option<&repo_spec::Repo> {
        if let SpecOrigin::Repo(r) = self {
            Some(r)
        } else {
            None
        }
    }
}

impl Hash for SpecOrigin {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        match self {
            Self::Inline => state.write_u8(0), // type marker: 0 == Inline
            Self::LocalDir { given, absolute } => {
                state.write_u8(1); // type marker: 1 == LocalDir
                state.write(given.as_os_str().as_encoded_bytes());
                state.write_u8(b',');
                state.write(absolute.as_os_str().as_encoded_bytes());
            }
            Self::Repo(r) => {
                state.write_u8(2); // type marker: 2 == Repo
                match r {
                    repo_spec::Repo::Git { url, rev, tracking } => {
                        state.write(url.as_bytes());
                        state.write_u8(b',');
                        state.write(rev.as_bytes());
                        state.write_u8(b',');
                        match tracking {
                            Some(repo_spec::GitRef::Branch(b)) => {
                                state.write(b.as_bytes());
                            }
                            Some(repo_spec::GitRef::Tag(t)) => {
                                state.write_u8(b't');
                                state.write(t.as_bytes());
                            }
                            None => {}
                        }
                    }
                }
            }
        }
    }
}

/// Implements [Write], mirroring all writes to two underlying writers.
#[derive(Debug)]
pub struct Tee<W1: Write, W2: Write> {
    writer1: W1,
    writer2: W2,
}

impl<W1: Write, W2: Write> Tee<W1, W2> {
    /// Creates a new tee, where all writes are mirrorred to both given writers.
    pub fn new(writer1: W1, writer2: W2) -> Self {
        Tee { writer1, writer2 }
    }

    /// Deconstructs the [Tee], returning the two internal writers.
    pub fn into_inner(self) -> (W1, W2) {
        (self.writer1, self.writer2)
    }
}

impl<W1: Write, W2: Write> Write for Tee<W1, W2> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.writer1.write_all(buf)?;
        self.writer2.write_all(buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.writer1.flush()?;
        self.writer2.flush()?;
        Ok(())
    }
}

/// Wrapper that implements [Write] for types implementing [sha2::Digest],
/// since `digest` 0.11 no longer provides a blanket `std::io::Write` impl.
pub struct HashWriter<D: sha2::Digest>(pub D);

impl<D: sha2::Digest> Write for HashWriter<D> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        sha2::Digest::update(&mut self.0, buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The error produced by calls to [hardlink_dir_contents].
#[derive(Debug)]
pub enum HardlinkError {
    IO(&'static str, PathBuf, std::io::Error),
    HardlinkFailed(PathBuf, PathBuf, std::io::Error),
}

impl fmt::Display for HardlinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HardlinkError::IO(ctx, path, e) => {
                write!(f, "{} I/O error at path {}: {}", ctx, path.display(), e)
            }
            HardlinkError::HardlinkFailed(from, to, e) => write!(
                f,
                "failed to hardlink {} to {}: {}",
                from.display(),
                to.display(),
                e
            ),
        }
    }
}

impl std::error::Error for HardlinkError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            HardlinkError::IO(_, _, e) => Some(e),
            HardlinkError::HardlinkFailed(_, _, e) => Some(e),
        }
    }
}

/// Why a path that two layers both ship was not linked twice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkCollision {
    /// The destination is the same inode, or a regular file with the same bytes.
    Same,
    /// Two regular files of equal size, too large to compare cheaply
    /// ([`COLLISION_COMPARE_MAX`]). Never called the same.
    Unchecked,
    /// The destination differs in a way worth a WARN per file.
    Differs(&'static str),
}

impl LinkCollision {
    /// The note a log line puts after "already exists".
    #[must_use]
    pub fn note(self) -> &'static str {
        match self {
            Self::Same => "same file",
            Self::Unchecked => "same size, too large to compare",
            Self::Differs(why) => why,
        }
    }
}

/// One path two layers ship with different contents, as [`LinkCollisions`] records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DifferingPath {
    /// The path, relative to every layer's root.
    pub rel: PathBuf,
    /// The layer whose copy was not linked.
    pub loser: PathBuf,
    /// The note [`LinkCollision::note`] gives for the difference.
    pub why: &'static str,
}

/// How many differing paths [`LinkCollisions`] keeps by name. Past this they are only counted.
pub const DIFFERING_KEPT: usize = 64;

/// The collisions one or more [`hardlink_dir_contents_counted`] calls found,
/// by kind, and the first [`DIFFERING_KEPT`] differing paths by name.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct LinkCollisions {
    /// Same inode, same bytes, or a symlink to the same target.
    pub same: u64,
    /// Equal-size regular files too large to compare.
    pub unchecked: u64,
    /// Files or symlinks that differ.
    pub differ: u64,
    /// The differing paths, up to [`DIFFERING_KEPT`], in the order found.
    pub differing: Vec<DifferingPath>,
    /// Whether the caller names both layers of a differing path itself, so
    /// the per-file line here stays at debug.
    recording: bool,
}

impl LinkCollisions {
    /// A record for a caller that will name both layers of each differing
    /// path from [`Self::differing`]: the per-file line stays at debug.
    #[must_use]
    pub fn recording() -> Self {
        Self {
            recording: true,
            ..Self::default()
        }
    }

    fn add(&mut self, collision: LinkCollision, rel: &Path, loser: &Path) {
        let n = match collision {
            LinkCollision::Same => &mut self.same,
            LinkCollision::Unchecked => &mut self.unchecked,
            LinkCollision::Differs(why) => {
                if self.differing.len() < DIFFERING_KEPT {
                    self.differing.push(DifferingPath {
                        rel: rel.to_path_buf(),
                        loser: loser.to_path_buf(),
                        why,
                    });
                }
                &mut self.differ
            }
        };
        *n = n.saturating_add(1);
    }

    /// Every collision counted, of any kind.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.same
            .saturating_add(self.unchecked)
            .saturating_add(self.differ)
    }
}

/// Equal-size collisions up to this size are compared byte for byte. A
/// version-string bump keeps the size and changes the bytes, so size alone
/// cannot call two files the same; above this, reading both would cost
/// more than the link it replaced.
const COLLISION_COMPARE_MAX: u64 = 4 << 20;

fn hardlink_collision(src: &Path, src_meta: &std::fs::Metadata, dst: &Path) -> LinkCollision {
    use std::os::unix::fs::MetadataExt as _;
    match std::fs::symlink_metadata(dst) {
        Ok(d) if d.dev() == src_meta.dev() && d.ino() == src_meta.ino() => LinkCollision::Same,
        Ok(d) if !d.is_file() => LinkCollision::Differs("not a regular file"),
        Ok(d) if d.len() != src_meta.len() => LinkCollision::Differs("different size"),
        Ok(d) if d.len() > COLLISION_COMPARE_MAX => LinkCollision::Unchecked,
        Ok(_) => match (std::fs::read(src), std::fs::read(dst)) {
            (Ok(a), Ok(b)) if a == b => LinkCollision::Same,
            (Ok(_), Ok(_)) => LinkCollision::Differs("different content"),
            _ => LinkCollision::Differs("unreadable"),
        },
        Err(_) => LinkCollision::Differs("unreadable"),
    }
}

/// How the file at `src` compares with the one already at `dst`, by the
/// rule [`hardlink_dir_contents`] uses.
#[must_use]
pub fn link_collision(src: &Path, dst: &Path) -> LinkCollision {
    match std::fs::metadata(src) {
        Ok(src_meta) => hardlink_collision(src, &src_meta, dst),
        Err(_) => LinkCollision::Differs("unreadable"),
    }
}

/// Copies `src` (whose metadata is `meta`) to `dst` and gives the copy the source's modification
/// time, as a hard link would. `fs::copy` stamps the copy with now, so a source tree copied that
/// way gets its files' order of copying as their age, and an autotools build regenerates
/// `configure` (`make` sees it older than `configure.ac`) and dies in `missing autoconf`. The copy
/// is opened for reading because a tarball's `0444` refuses a write open, and `futimens` needs
/// only the file's owner, which this process is.
///
/// A copy that fails removes what it wrote. The caller found no file at `dst`, and a later call
/// keeps a file it finds there, so a partial copy left in place would stand for the whole file.
fn copy_keeping_mtime(src: &Path, meta: &std::fs::Metadata, dst: &Path) -> std::io::Result<()> {
    let copied = std::fs::copy(src, dst).and_then(|_| {
        let mtime = meta.modified()?;
        std::fs::File::open(dst)?.set_times(std::fs::FileTimes::new().set_modified(mtime))
    });
    if copied.is_err() {
        let _ = std::fs::remove_file(dst);
    }
    copied
}

/// Creates a hardlink farm in dst representing files in src, recursively.
pub fn hardlink_dir_contents(src: &Path, dst: &Path) -> Result<(), HardlinkError> {
    hardlink_dir_contents_counted(src, dst, &mut LinkCollisions::default())
}

/// [`hardlink_dir_contents`], adding each path already in place at `dst`
/// to `counts`. `src` is the layer's root: a differing path is recorded relative to it, with
/// `src` as the layer that lost.
pub fn hardlink_dir_contents_counted(
    src: &Path,
    dst: &Path,
    counts: &mut LinkCollisions,
) -> Result<(), HardlinkError> {
    hardlink_layer_contents(src, src, dst, counts)
}

/// The recursion of [`hardlink_dir_contents_counted`]: `layer` is the root
/// the call started from, `src` the directory under it being linked now.
fn hardlink_layer_contents(
    layer: &Path,
    src: &Path,
    dst: &Path,
    counts: &mut LinkCollisions,
) -> Result<(), HardlinkError> {
    use std::fs;

    for entry in
        fs::read_dir(src).map_err(|e| HardlinkError::IO("read directory", src.to_path_buf(), e))?
    {
        let entry =
            entry.map_err(|e| HardlinkError::IO("read directory entry", src.to_path_buf(), e))?;

        let path = entry.path();
        let file_name = entry.file_name();
        let dst_path = dst.join(&file_name);

        let metadata = entry
            .metadata()
            .map_err(|e| HardlinkError::IO("get metadata", path.to_path_buf(), e))?;

        if metadata.is_dir() {
            fs::create_dir_all(&dst_path)
                .map_err(|e| HardlinkError::IO("create directory", dst_path.clone(), e))?;
            hardlink_layer_contents(layer, &path, &dst_path, counts)?;
        } else if metadata.is_file() {
            match fs::hard_link(&path, &dst_path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let collision = hardlink_collision(&path, &metadata, &dst_path);
                    let rel = path.strip_prefix(layer).unwrap_or(path.as_path());
                    counts.add(collision, rel, layer);
                    match collision {
                        LinkCollision::Same | LinkCollision::Unchecked => tracing::debug!(
                            "Not linking {} => {}, already exists ({})",
                            path.display(),
                            dst_path.display(),
                            collision.note()
                        ),
                        LinkCollision::Differs(why) if counts.recording => tracing::debug!(
                            "Not linking {} => {}, already exists ({why}; the first-linked file stays)",
                            path.display(),
                            dst_path.display()
                        ),
                        LinkCollision::Differs(why) => warn!(
                            "Not linking {} => {}, already exists ({why}; the first-linked file stays)",
                            path.display(),
                            dst_path.display()
                        ),
                    }
                    Ok(())
                }
                // The cache and destination can be on different filesystems, where hardlinks are
                // impossible (`EXDEV`). Fall back to a copy.
                Err(e) if e.kind() == std::io::ErrorKind::CrossesDevices => {
                    // Every file in a cross-device tree hits EXDEV, so warn once per process.
                    use std::sync::atomic::{AtomicBool, Ordering};
                    static WARNED: AtomicBool = AtomicBool::new(false);
                    if !WARNED.swap(true, Ordering::Relaxed) {
                        warn!(
                            "Copying instead of hardlinking: cache and \
                             destination are on different filesystems; further \
                             cross-device copies this run are silent (first: {} \
                             => {})",
                            path.display(),
                            dst_path.display()
                        );
                    }
                    copy_keeping_mtime(&path, &metadata, &dst_path)
                }
                Err(e) => Err(e),
            }
            .map_err(|e| HardlinkError::HardlinkFailed(path.to_path_buf(), dst_path, e))?;
        } else if metadata.is_symlink() {
            use std::os::unix::fs::symlink;

            let target = fs::read_link(&path)
                .map_err(|e| HardlinkError::IO("read symlink", path.to_path_buf(), e))?;
            match symlink(&target, &dst_path) {
                Ok(v) => Ok(v),
                Err(e) => {
                    if e.kind() == std::io::ErrorKind::AlreadyExists {
                        let rel = path.strip_prefix(layer).unwrap_or(path.as_path());
                        match fs::read_link(&dst_path) {
                            Ok(existing) if existing == target => {
                                counts.add(LinkCollision::Same, rel, layer);
                                tracing::debug!(
                                    "Not symlinking {} => {}, already exists (same target)",
                                    path.display(),
                                    dst_path.display()
                                );
                            }
                            existing => {
                                // what stands there: a symlink elsewhere, or
                                // a file or directory an earlier layer put
                                // at the path, which has no target to name
                                let why = if existing.is_ok() {
                                    "another target"
                                } else {
                                    "not a symlink"
                                };
                                counts.add(LinkCollision::Differs(why), rel, layer);
                                if counts.recording {
                                    tracing::debug!(
                                        "Not symlinking {} => {}, already exists ({why}; the first stays)",
                                        path.display(),
                                        dst_path.display()
                                    );
                                } else {
                                    warn!(
                                        "Not symlinking {} => {}, already exists ({why}; the first stays)",
                                        path.display(),
                                        dst_path.display()
                                    );
                                }
                            }
                        }
                        Ok(())
                    } else {
                        Err(HardlinkError::IO("create symlink", dst_path, e))
                    }
                }
            }?;
        }
    }

    Ok(())
}

#[derive(Debug)]
pub enum GlobError {
    IO(std::io::Error),
    Glob(globset::Error),
}

impl fmt::Display for GlobError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GlobError::IO(e) => {
                write!(f, "I/O error: {}", e)
            }
            GlobError::Glob(e) => write!(f, "glob error: {}", e),
        }
    }
}

impl std::error::Error for GlobError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            GlobError::IO(e) => Some(e),
            GlobError::Glob(e) => Some(e),
        }
    }
}

impl From<globset::Error> for GlobError {
    fn from(e: globset::Error) -> Self {
        GlobError::Glob(e)
    }
}

impl From<std::io::Error> for GlobError {
    fn from(e: std::io::Error) -> Self {
        GlobError::IO(e)
    }
}

/// The device and inode of the directory at `path`, through any link.
fn dir_id(path: &Path) -> std::io::Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt as _;
    let m = std::fs::metadata(path)?;
    Ok((m.dev(), m.ino()))
}

/// Compiles an output glob: `*` stays within one directory, and `{a,}` may be empty.
pub fn output_glob(glob: &str) -> Result<globset::GlobMatcher, GlobError> {
    Ok(globset::GlobBuilder::new(glob)
        .literal_separator(true)
        .empty_alternates(true)
        .build()?
        .compile_matcher())
}

/// Enumerates files which match the given glob within the given directory. A symlinked directory
/// is not entered. A symlinked file matches.
pub fn match_files_for_glob_no_follow(dir: &Path, glob: &str) -> Result<Vec<PathBuf>, GlobError> {
    // A walk that enters no link cannot loop.
    fn walk_dir(
        dir: &Path,
        root_dir: &Path,
        matcher: &globset::GlobMatcher,
        results: &mut Vec<PathBuf>,
    ) -> Result<(), GlobError> {
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if entry.file_type()?.is_dir() {
                walk_dir(&path, root_dir, matcher, results)?;
            } else if path.is_file() && matcher.is_match(path.strip_prefix(root_dir).unwrap()) {
                results.push(path);
            }
        }
        Ok(())
    }

    let mut results = Vec::new();
    walk_dir(dir, dir, &output_glob(glob)?, &mut results)?;
    Ok(results)
}

/// A path [`subset_entries`] takes from a package.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum SubsetEntry {
    /// The contents of the file at this path, read through a link if it is one.
    File(PathBuf),
    /// The symlink at this path, with the target it has.
    Link(PathBuf),
}

/// What a subset with these output `globs` takes from the package tree at `package`, sorted: each
/// regular file and each symlink whose path (relative to `package`) a glob matches.
///
/// A symlink is taken as a link, whatever it points at: a file, a directory, a path outside the
/// package (absolute or `../`), or nothing. Its target is kept verbatim, so a link to a file the
/// subset leaves out, or to one outside the package, resolves in a box only if another layer
/// ships the target, as the same link in the package's full layer does. Nothing outside the
/// package is read, so a link to the host's `/usr/lib` cannot pull host files into the subset.
/// `op::SubsetBuild` warns of each link to a file of the package that the subset leaves out.
///
/// A real directory is walked. A link to a directory whose own path no glob matches is walked
/// through as well, so a glob naming files beneath `lib64 -> lib` still takes them (as copies
/// under `lib64/`), but only when the link resolves to a directory inside `package`; one pointing
/// outside the package is skipped. A directory link back to a directory the walk is already
/// inside is not entered again.
///
/// The subset holds a real directory where the package has the walked-through link, so a relative
/// link beneath it can lead somewhere else: `usr/lib/cpp -> ../bin/cpp`, reached through
/// `lib64 -> usr/lib`, is `usr/bin/cpp` in the package and would be `bin/cpp` at `lib64/cpp`. The
/// file such a link means is taken instead of the link. For a directory, everything in it is.
pub fn subset_entries(package: &Path, globs: &[&str]) -> Result<Vec<SubsetEntry>, GlobError> {
    struct Walk<'a> {
        root: &'a Path,
        root_canonical: PathBuf,
        matchers: Vec<globset::GlobMatcher>,
        /// The directories from the root down to the one being walked, by device and inode.
        inside: Vec<(u64, u64)>,
        /// Whether the walk is in a directory taken in place of a link that a glob matched, so
        /// everything in it is taken.
        whole: bool,
        found: Vec<SubsetEntry>,
    }

    impl Walk<'_> {
        fn matches(&self, path: &Path) -> bool {
            let rel = path.strip_prefix(self.root).unwrap();
            self.whole || self.matchers.iter().any(|m| m.is_match(rel))
        }

        /// Whether the link at `path`, which means `target` in the package, means it too in a tree
        /// where every directory above `path` is a real one.
        fn link_holds_in_subset(&self, path: &Path, target: &Path) -> std::io::Result<bool> {
            let written = std::fs::read_link(path)?;
            if written.is_absolute() {
                return Ok(true);
            }
            let mut from_subset = path.parent().unwrap().to_path_buf();
            for part in written.components() {
                match part {
                    std::path::Component::ParentDir if from_subset == self.root => {
                        return Ok(false);
                    }
                    std::path::Component::ParentDir => {
                        from_subset.pop();
                    }
                    part => from_subset.push(part),
                }
            }
            Ok(std::fs::canonicalize(from_subset).is_ok_and(|to| to == target))
        }

        fn enter(&mut self, dir: &Path, through_link: bool) -> std::io::Result<()> {
            let id = dir_id(dir)?;
            if self.inside.contains(&id) {
                return Ok(());
            }
            self.inside.push(id);
            let walked = self.walk(dir, through_link);
            self.inside.pop();
            walked
        }

        fn walk(&mut self, dir: &Path, through_link: bool) -> std::io::Result<()> {
            for entry in std::fs::read_dir(dir)? {
                let entry = entry?;
                let path = entry.path();
                let kind = entry.file_type()?;
                if kind.is_dir() {
                    self.enter(&path, through_link)?;
                } else if kind.is_symlink() {
                    let target = std::fs::canonicalize(&path)
                        .ok()
                        .filter(|target| target.starts_with(&self.root_canonical));
                    let matched = self.matches(&path);
                    match target {
                        Some(target)
                            if !matched
                                || through_link
                                    && !self.link_holds_in_subset(&path, &target)? =>
                        {
                            if target.is_dir() {
                                let whole = std::mem::replace(&mut self.whole, matched);
                                let walked = self.enter(&path, true);
                                self.whole = whole;
                                walked?;
                            } else if matched && target.is_file() {
                                self.found.push(SubsetEntry::File(path));
                            }
                        }
                        _ if matched => self.found.push(SubsetEntry::Link(path)),
                        _ => {}
                    }
                } else if kind.is_file() && self.matches(&path) {
                    self.found.push(SubsetEntry::File(path));
                }
            }
            Ok(())
        }
    }

    let mut walk = Walk {
        root: package,
        root_canonical: std::fs::canonicalize(package)?,
        matchers: globs
            .iter()
            .map(|glob| output_glob(glob))
            .collect::<Result<_, _>>()?,
        inside: Vec::new(),
        whole: false,
        found: Vec::new(),
    };
    walk.enter(package, false)?;
    walk.found.sort();
    Ok(walk.found)
}

pub fn synth_dns_config(p: &Path) -> Result<(), io::Error> {
    let conf = if let Ok(c) = std::fs::read_to_string("/etc/resolv.conf") {
        match resolv_conf::Config::parse(c) {
            Ok(c) => Some(c),
            Err(e) => {
                warn!(
                    "Failed parsing /etc/resolv.conf, falling back to quad-8. Error: {}",
                    e
                );
                None
            }
        }
    } else {
        None
    };
    let conf = match conf {
        Some(c) => c,
        None => {
            let mut config = resolv_conf::Config::new();
            config
                .nameservers
                .push(resolv_conf::ScopedIp::V4(std::net::Ipv4Addr::new(
                    8, 8, 8, 8,
                )));
            config
        }
    };

    std::fs::create_dir_all(p.join("etc"))?;
    std::fs::write(p.join("etc").join("resolv.conf"), format!("{}", conf))
}

pub fn synth_user_group_config(p: &Path, username: &str, home: &str) -> Result<(), io::Error> {
    std::fs::create_dir_all(p.join("etc"))?;
    std::fs::write(
        p.join("etc").join("passwd"),
        format!(
            "root:x:0:0:root:/root:/usr/bin/bash\n{}:x:1000:1000:User,,,:{}:/bin/bash",
            username, home
        ),
    )?;
    std::fs::write(
        p.join("etc").join("group"),
        format!(
            "root:x:0:\nusers:x:100:{}\nnogroup:x:65534:\n{}:x:1000:\n",
            username, username
        ),
    )
}

pub fn random_alphanumeric(length: usize) -> String {
    use rand::RngExt;
    let mut rng = rand::rng();

    (0..length)
        .map(|_| {
            let idx = rng.random_range(0..36);
            if idx < 10 {
                (b'0' + idx) as char
            } else {
                (b'a' + idx - 10) as char
            }
        })
        .collect()
}

/// Recursively copies a directory from one path to another.
pub fn copy_directory<Q: AsRef<Path>, P: AsRef<Path>>(from: P, to: Q) -> Result<(), io::Error> {
    copy_dir::copy_dir(from, to)?;
    Ok(())
}

/// Returns true if the specified command exists in a directory configured by the PATH variable.
pub fn command_exists(command: &str) -> Result<bool, io::Error> {
    let path_var = match env::var_os("PATH") {
        Some(p) => p,
        None => return Ok(false),
    };

    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(command);

        let candidates = vec![candidate];
        for path in candidates {
            match std::fs::metadata(&path) {
                Ok(metadata) => {
                    if metadata.is_file() {
                        return Ok(true);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            }
        }
    }

    Ok(false)
}

/// An [`tokio::io::AsyncWrite`] implementation that emits complete lines as tracing events.
///
/// Stdout lines are emitted at `INFO` level, stderr lines at `WARN` level.
/// Events are emitted with no parent span (`parent: tracing::Span::none()`) so
/// they don't inherit noisy span context from the caller.
pub struct TracingWriter {
    buf: Vec<u8>,
    is_stderr: bool,
    target: Option<String>,
}

impl TracingWriter {
    /// Creates a writer that emits lines at `INFO` level.
    pub fn stdout() -> Self {
        Self {
            buf: Vec::new(),
            is_stderr: false,
            target: None,
        }
    }

    /// Creates a writer that emits lines at `WARN` level.
    pub fn stderr() -> Self {
        Self {
            buf: Vec::new(),
            is_stderr: true,
            target: None,
        }
    }

    /// Sets the tracing target for emitted log lines (e.g. a package name).
    pub fn with_target(mut self, target: impl Into<String>) -> Self {
        self.target = Some(target.into());
        self
    }

    fn emit_line(&self, line: &str) {
        match (&self.target, self.is_stderr) {
            (Some(t), true) => tracing::warn!(parent: tracing::Span::none(), "{}: {}", t, line),
            (Some(t), false) => tracing::info!(parent: tracing::Span::none(), "{}: {}", t, line),
            (None, true) => tracing::warn!(parent: tracing::Span::none(), "{}", line),
            (None, false) => tracing::info!(parent: tracing::Span::none(), "{}", line),
        }
    }

    fn emit_lines(&mut self) {
        while let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
            let line = String::from_utf8_lossy(&self.buf[..pos]).into_owned();
            self.emit_line(&line);
            self.buf.drain(..=pos);
        }
    }

    fn emit_remaining(&mut self) {
        if !self.buf.is_empty() {
            let line = String::from_utf8_lossy(&self.buf).into_owned();
            self.emit_line(&line);
            self.buf.clear();
        }
    }
}

impl tokio::io::AsyncWrite for TracingWriter {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<Result<usize, io::Error>> {
        self.buf.extend_from_slice(buf);
        self.emit_lines();
        std::task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), io::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), io::Error>> {
        self.emit_remaining();
        std::task::Poll::Ready(Ok(()))
    }
}

impl Drop for TracingWriter {
    fn drop(&mut self) {
        self.emit_remaining();
    }
}

/// Describes a file or directory mapped from the host to the sandbox.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FsMapping {
    /// The path on the host which will be mapped into the sandbox.
    pub host_path: String,
    /// The path within the sandbox which will point to the host path.
    ///
    /// If unset, the path in the sandbox is the same as the host.
    pub sandbox_path: Option<String>,
    /// If set, the path is read-only within the sandbox.
    pub read_only: bool,

    /// The path represents a file, not a directory.
    pub is_file: bool,
    /// Create the file or directory if it does not exist.
    pub create_if_missing: bool,
}

impl FsMapping {
    pub fn path_in_sandbox(&self) -> String {
        match &self.sandbox_path {
            Some(p) => p.clone(),
            None => match std::env::var("MINIMAL_INTERNAL_PATCH_STRIP") {
                Err(_) => self.host_path.clone(),
                Ok(prefix) => match self.host_path.strip_prefix(&prefix) {
                    Some(stripped) => stripped.to_string(),
                    None => self.host_path.clone(),
                },
            },
        }
    }
}

fn get_cgroup_limit_gb() -> Option<f64> {
    // cgroup v2
    if let Ok(content) = std::fs::read_to_string("/sys/fs/cgroup/memory.max") {
        let trimmed = content.trim();
        if trimmed != "max"
            && let Ok(bytes) = trimmed.parse::<u64>()
        {
            return Some(bytes as f64 / 1_073_741_824.0);
        }
    }

    // cgroup v1
    if let Ok(content) = std::fs::read_to_string("/sys/fs/cgroup/memory/memory.limit_in_bytes")
        && let Ok(bytes) = content.trim().parse::<u64>()
    {
        // v1 reports a huge sentinel value (near u64::MAX) when unlimited
        if bytes < u64::MAX / 2 {
            return Some(bytes as f64 / 1_073_741_824.0);
        }
    }

    None
}

fn get_physical_ram_gb() -> Option<f64> {
    let content = std::fs::read_to_string("/proc/meminfo").ok()?;

    for line in content.lines() {
        if line.starts_with("MemTotal:") {
            let kb: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
            return Some(kb as f64 / 1_048_576.0);
        }
    }

    None
}

/// Returns the amount of RAM in gigabytes available on the system to this process.
fn get_available_ram_gb() -> Option<u64> {
    let cgroup = get_cgroup_limit_gb();
    let physical = get_physical_ram_gb();

    match (cgroup, physical) {
        // Take whichever is smaller — cgroup can't exceed physical
        (Some(c), Some(p)) => Some(c.min(p)),
        (Some(c), None) => Some(c),
        (None, Some(p)) => Some(p),
        (None, None) => None,
    }
    .map(|v| v.floor() as u64)
}

/// Recursively removes the given directory, including setting permissions as writeable where needed.
///
/// Same as [std::fs::remove_dir_all] except it can also handle Golang cache directories.
pub fn remove_dir_all<P: AsRef<Path>>(dir: P) -> Result<(), std::io::Error> {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    match fs::remove_dir_all(&dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            // Go's module cache has non-writable directories, which fail remove_dir_all. Make
            // them writable, as `go clean -modcache` does.
            // https://cs.opensource.google/go/go/+/refs/tags/go1.25.7:src/cmd/go/internal/modfetch/fetch.go;l=426-438
            for entry in walk::new(&dir) {
                if let Ok(entry) = entry
                    && entry.file_type().is_dir()
                {
                    fs::set_permissions(entry.path(), fs::Permissions::from_mode(0o777)).ok();
                }
            }
            fs::remove_dir_all(dir)
        }
        Err(e) => Err(e),
    }
}

/// Returns the suggested number of parallel builds to run based on the number of cores and system memory.
pub fn default_parallelism() -> usize {
    let rough_threadcount = std::thread::available_parallelism().unwrap().get();
    let para_by_cpu = match rough_threadcount {
        0..=3 => 1,
        4..=7 => 3,
        8..=11 => 5,
        12..=14 => 7,
        15..=18 => 9,
        19..=21 => 11,
        22..=24 => 13,
        _ => (rough_threadcount - 24) / 3 + 15,
    };

    let para_by_mem = get_available_ram_gb().map(|gbs| match gbs {
        0..=6 => 1,
        7..=12 => 2,
        13..=19 => 3,
        _ => gbs / 5,
    });

    para_by_mem
        .map(|m| (m as usize).min(para_by_cpu))
        .unwrap_or(para_by_cpu)
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_cross_device_copy_keeps_the_sources_mtime() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("configure");
        let dst = dir.path().join("copy").join("configure");
        std::fs::create_dir_all(dst.parent().unwrap()).unwrap();
        std::fs::write(&src, "#!/bin/sh\n").unwrap();
        let old = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        std::fs::File::options()
            .write(true)
            .open(&src)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(old))
            .unwrap();
        let meta = std::fs::metadata(&src).unwrap();
        super::copy_keeping_mtime(&src, &meta, &dst).unwrap();
        assert_eq!(std::fs::metadata(&dst).unwrap().modified().unwrap(), old);
        assert_eq!(std::fs::read(&dst).unwrap(), b"#!/bin/sh\n");
    }

    #[test]
    fn a_read_only_source_copies_with_its_mtime() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("configure");
        let dst = dir.path().join("copy").join("configure");
        std::fs::create_dir_all(dst.parent().unwrap()).unwrap();
        std::fs::write(&src, "#!/bin/sh\n").unwrap();
        let old = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        std::fs::File::options()
            .write(true)
            .open(&src)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(old))
            .unwrap();
        std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o444)).unwrap();
        let meta = std::fs::metadata(&src).unwrap();
        super::copy_keeping_mtime(&src, &meta, &dst).unwrap();
        let copied = std::fs::metadata(&dst).unwrap();
        assert_eq!(copied.permissions().mode() & 0o777, 0o444);
        assert_eq!(copied.modified().unwrap(), old);
    }

    /// A cross-device copy that fails part-way leaves no file at the destination, so the next
    /// call copies the whole file. A file left there would be kept as it is. The source is
    /// `/proc/self/mem`: it opens as a regular file and its first read fails, after the copy
    /// has created the destination.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_cross_device_copy_that_fails_leaves_no_file() {
        let dir = tempfile::tempdir().unwrap();
        let dst = dir.path().join("lib.so");
        let broken = Path::new("/proc/self/mem");
        let meta = std::fs::metadata(broken).unwrap();
        super::copy_keeping_mtime(broken, &meta, &dst).unwrap_err();
        assert!(!dst.exists(), "the failed copy left a file behind");

        let src = dir.path().join("whole");
        std::fs::write(&src, "whole").unwrap();
        let meta = std::fs::metadata(&src).unwrap();
        super::copy_keeping_mtime(&src, &meta, &dst).unwrap();
        assert_eq!(std::fs::read(&dst).unwrap(), b"whole");
    }

    /// Go's module cache marks its directories 0555: the files in them
    /// cannot be unlinked until the directory is writable again.
    #[test]
    fn remove_dir_all_removes_a_read_only_directory_and_its_file() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("cache");
        let ro = root.join("mod@v1.0.0");
        std::fs::create_dir_all(&ro).unwrap();
        std::fs::write(ro.join("go.mod"), "module m\n").unwrap();
        std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o555)).unwrap();
        let removed = super::remove_dir_all(&root);
        if ro.exists() {
            std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        removed.unwrap();
        assert!(!root.exists());
    }

    /// A directory with no read bit is made readable when the walk yields it,
    /// before the walk opens it, so its contents are reached and removed too.
    /// Skipped when the process reads it anyway (it runs as root).
    #[test]
    fn remove_dir_all_removes_an_unreadable_directory_and_its_file() {
        use std::os::unix::fs::PermissionsExt as _;
        for mode in [0o000, 0o300] {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path().join("cache");
            let locked = root.join("locked");
            std::fs::create_dir_all(&locked).unwrap();
            std::fs::write(locked.join("file"), "x").unwrap();
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(mode)).unwrap();
            if std::fs::read_dir(&locked).is_ok() {
                std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
                return;
            }
            let removed = super::remove_dir_all(&root);
            if locked.exists() {
                std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            removed.unwrap_or_else(|e| panic!("mode {mode:o}: {e}"));
            assert!(!root.exists(), "mode {mode:o}");
        }
    }

    use super::*;

    /// Without the loop check, `loop -> .` and `bin/up -> ..` double the walk at each level up to
    /// the kernel's 40-link limit.
    #[test]
    fn the_subset_walk_goes_through_sibling_links_and_ends_a_loop() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path();
        std::fs::create_dir_all(r.join("usr/lib")).unwrap();
        std::fs::create_dir_all(r.join("bin")).unwrap();
        std::fs::write(r.join("usr/lib/libfoo.so.1"), b"elf").unwrap();
        std::fs::write(r.join("bin/x"), b"x").unwrap();
        std::os::unix::fs::symlink("lib", r.join("usr/lib64")).unwrap();
        std::os::unix::fs::symlink(".", r.join("loop")).unwrap();
        std::os::unix::fs::symlink("..", r.join("bin/up")).unwrap();
        // a glob that names no link, so the walk goes through each of them
        let got = subset_entries(r, &["{bin,loop/bin,bin/up/bin}/x", "**/libfoo.so.1"]).unwrap();
        assert_eq!(
            got,
            ["bin/x", "usr/lib/libfoo.so.1", "usr/lib64/libfoo.so.1",]
                .map(|p| SubsetEntry::File(r.join(p)))
        );
    }

    #[test]
    fn the_no_follow_walk_ignores_a_symlink_loop() {
        let t = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(t.path().join("bin")).unwrap();
        std::fs::write(t.path().join("bin/x"), b"x").unwrap();
        std::os::unix::fs::symlink(".", t.path().join("a")).unwrap();
        std::os::unix::fs::symlink("bin/x", t.path().join("y")).unwrap();
        let mut got = match_files_for_glob_no_follow(t.path(), "**/*").unwrap();
        got.sort();
        assert_eq!(got, vec![t.path().join("bin/x"), t.path().join("y")]);
    }

    #[test]
    fn a_second_layer_shipping_the_same_path_is_counted_not_warned_unless_it_differs() {
        let tmp = tempfile::tempdir().unwrap();
        let (a, b, dst) = (
            tmp.path().join("a"),
            tmp.path().join("b"),
            tmp.path().join("rootfs"),
        );
        for d in [&a, &b, &dst] {
            std::fs::create_dir_all(d.join("usr/lib")).unwrap();
        }
        std::fs::write(a.join("usr/lib/same.txt"), b"same bytes").unwrap();
        std::fs::write(b.join("usr/lib/same.txt"), b"same bytes").unwrap();
        std::fs::write(a.join("usr/lib/bumped.txt"), b"v1.0.1").unwrap();
        std::fs::write(b.join("usr/lib/bumped.txt"), b"v1.0.2").unwrap(); // equal size, other bytes
        std::fs::write(a.join("usr/lib/differs.txt"), b"short").unwrap();
        std::fs::write(b.join("usr/lib/differs.txt"), b"rather longer").unwrap();
        std::os::unix::fs::symlink("target", a.join("usr/lib/link")).unwrap();
        std::os::unix::fs::symlink("other", b.join("usr/lib/link")).unwrap();
        // A symlink in place whose target holds the same bytes: compared
        // through the target it would pass as the same file.
        std::os::unix::fs::symlink("same.txt", a.join("usr/lib/alias")).unwrap();
        std::fs::write(b.join("usr/lib/alias"), b"same bytes").unwrap();
        let big = usize::try_from(COLLISION_COMPARE_MAX + 1).unwrap();
        std::fs::write(a.join("usr/lib/big.bin"), vec![0u8; big]).unwrap();
        std::fs::write(b.join("usr/lib/big.bin"), vec![1u8; big]).unwrap();

        let mut counts = LinkCollisions::recording();
        hardlink_dir_contents_counted(&a, &dst, &mut counts).unwrap();
        assert_eq!(
            (
                counts.same,
                counts.unchecked,
                counts.differ,
                counts.differing.len()
            ),
            (0, 0, 0, 0),
            "the first layer collides with nothing"
        );
        hardlink_dir_contents_counted(&b, &dst, &mut counts).unwrap();
        assert_eq!(
            (counts.same, counts.unchecked, counts.differ),
            (1, 1, 4),
            "same bytes; an unchecked large file; other bytes, another size, \
             a differing symlink and a symlink destination"
        );
        assert_eq!(counts.total(), 6);
        let mut differing: Vec<(String, &str)> = counts
            .differing
            .iter()
            .map(|d| {
                assert_eq!(d.loser, b, "the second layer lost every one: {d:?}");
                (d.rel.to_string_lossy().into_owned(), d.why)
            })
            .collect();
        differing.sort();
        assert_eq!(
            differing,
            [
                ("usr/lib/alias".to_string(), "not a regular file"),
                ("usr/lib/bumped.txt".to_string(), "different content"),
                ("usr/lib/differs.txt".to_string(), "different size"),
                ("usr/lib/link".to_string(), "another target"),
            ]
        );
        assert_eq!(
            std::fs::read(dst.join("usr/lib/differs.txt")).unwrap(),
            b"short"
        );
        assert_eq!(
            std::fs::read(dst.join("usr/lib/bumped.txt")).unwrap(),
            b"v1.0.1"
        );
        assert_eq!(
            std::fs::read_link(dst.join("usr/lib/link"))
                .unwrap()
                .to_str(),
            Some("target")
        );
        assert_eq!(
            link_collision(
                &b.join("usr/lib/bumped.txt"),
                &dst.join("usr/lib/bumped.txt")
            ),
            LinkCollision::Differs("different content")
        );
        assert_eq!(
            link_collision(&b.join("usr/lib/alias"), &dst.join("usr/lib/alias")),
            LinkCollision::Differs("not a regular file")
        );
        assert_eq!(
            link_collision(&b.join("usr/lib/same.txt"), &dst.join("usr/lib/same.txt")),
            LinkCollision::Same
        );
        let big_collision =
            link_collision(&b.join("usr/lib/big.bin"), &dst.join("usr/lib/big.bin"));
        assert_eq!(big_collision, LinkCollision::Unchecked);
        assert_eq!(big_collision.note(), "same size, too large to compare");
        let src = a.join("usr/lib/same.txt");
        let m = std::fs::metadata(&src).unwrap();
        assert_eq!(
            hardlink_collision(&src, &m, &dst.join("usr/lib/same.txt")),
            LinkCollision::Same
        );
    }

    #[test]
    fn synth_user_group_config_sets_home_on_uid_1000() {
        let tmp = tempfile::tempdir().unwrap();
        synth_user_group_config(tmp.path(), "build", "/host/Users/bryan").unwrap();

        let passwd = std::fs::read_to_string(tmp.path().join("etc/passwd")).unwrap();
        // uid 1000 (the runtime uid) gets the passed-in home so user.Current()
        // returns a path that matches the HOME env var.
        assert!(
            passwd.contains("build:x:1000:1000:User,,,:/host/Users/bryan:"),
            "build line missing or wrong: {}",
            passwd
        );
    }
}
