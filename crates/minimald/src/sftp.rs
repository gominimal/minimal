//! SFTP subsystem handler.
//!
//! Serves a session's working tree at [`env::WORKSPACE_ROOT`] and its home at
//! [`env::HOME_ROOT`] below a synthetic root. Relative paths resolve against the home directory.
//! Every client path goes through [`SftpSession::resolve`], which rejects anything outside the
//! two exports, whether spelled with `..` or reached through a symlink.

use std::collections::HashMap;
use std::io::SeekFrom;

use boxes::SessionId;
use camino::{Utf8Path, Utf8PathBuf};
use paths::{DaemonAbsPath, DaemonRelPath};
use russh::ChannelId;
use russh::server::Session;
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, Status, StatusCode,
};
use russh_sftp::server::StatusReply;
use tokio::fs::{self, OpenOptions};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

// Every task this module spawns carries the caller's span. The crate's clippy
// `disallowed-methods` names tokio's own spawn.
use crate::traced::spawn;

use crate::box_manager::BoxKeyPredicate;
use crate::connection::{ConnectionError, ConnectionHandle};
use crate::server::ServerStateHandle;
use crate::{MINIMAL_SESSION_ID_ENV, env};

/// The SSH subsystem name used to negotiate an SFTP channel.
pub const SUBSYSTEM_NAME: &str = "sftp";

/// Cap on directory entries per `readdir` call, to keep packets within typical SFTP size limits.
const READDIR_BATCH: usize = 100;

const MAX_READ_LEN: usize = 128 * 1024;

/// Error returned by SFTP handler methods. The wire carries only a status code, and the enum
/// keeps the cause for logs.
///
/// The `StatusReply` message is left unset, because an `Io` variant's message can embed host
/// paths that must not cross the export boundary.
#[derive(Debug)]
pub enum SftpError {
    Io(std::io::Error),
    /// The path resolved outside the exports, or named the synthetic root in a request that can
    /// only act on a real file.
    PathTraversal,
    UnknownHandle,
    /// A handle of the wrong kind, such as `read` on a dir.
    WrongHandleType,
    Eof,
    Unsupported,
    /// A mutating request on a stopped or exited box, whose files are served for retrieval only.
    ReadOnly,
}

impl From<std::io::Error> for SftpError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<SftpError> for StatusCode {
    fn from(e: SftpError) -> StatusCode {
        use std::io::ErrorKind;
        match e {
            SftpError::Io(io) => match io.kind() {
                ErrorKind::NotFound => StatusCode::NoSuchFile,
                ErrorKind::PermissionDenied => StatusCode::PermissionDenied,
                ErrorKind::UnexpectedEof => StatusCode::Eof,
                _ => StatusCode::Failure,
            },
            SftpError::PathTraversal | SftpError::ReadOnly => StatusCode::PermissionDenied,
            SftpError::UnknownHandle | SftpError::WrongHandleType => StatusCode::Failure,
            SftpError::Eof => StatusCode::Eof,
            SftpError::Unsupported => StatusCode::OpUnsupported,
        }
    }
}

impl From<SftpError> for StatusReply {
    fn from(e: SftpError) -> StatusReply {
        StatusReply::new(e.into())
    }
}

enum OpenHandle {
    File(fs::File),
    /// Remaining unread directory entries.
    Dir(Vec<File>),
}

/// What a client-supplied path resolved to.
enum Target {
    /// The synthetic root, which has no daemon path of its own.
    Root,
    /// Already proven to be contained.
    Real(DaemonAbsPath),
}

impl Target {
    /// The daemon path this names. The synthetic root has nothing on disk to act on, so naming it
    /// is refused like any other path outside the exports.
    fn real(self) -> Result<DaemonAbsPath, SftpError> {
        match self {
            Target::Real(path) => Ok(path),
            Target::Root => Err(SftpError::PathTraversal),
        }
    }
}

/// Per-channel SFTP server scoped to a single session's directories.
pub struct SftpSession {
    /// Presented at [`env::WORKSPACE_ROOT`]. Canonical and cached at construction, because both
    /// directories are stable for the session lifetime.
    workspace: DaemonAbsPath,
    /// Presented at [`env::HOME_ROOT`]. Canonical, like [`SftpSession::workspace`].
    home: DaemonAbsPath,
    handles: HashMap<String, OpenHandle>,
    next_handle_id: u64,
    /// Set for a stopped or exited box, whose files are kept for a later resume.
    read_only: bool,
}

impl SftpSession {
    /// Constructs a handler scoped to one session's working tree and home.
    ///
    /// Both are canonicalized here because containment compares a canonicalized path against
    /// these roots, and a root reached through a symlink (`/var` -> `/private/var`) would fail
    /// that comparison for every path under it.
    ///
    /// # Errors
    ///
    /// Returns the underlying [`std::io::Error`] if either directory cannot be canonicalized.
    pub async fn new(
        workspace: DaemonAbsPath,
        home: DaemonAbsPath,
    ) -> Result<Self, std::io::Error> {
        Ok(Self {
            workspace: canonicalize(&workspace).await?,
            home: canonicalize(&home).await?,
            handles: HashMap::new(),
            next_handle_id: 0,
            read_only: false,
        })
    }

    /// Makes this session refuse every mutating request with `SSH_FX_PERMISSION_DENIED`. Reads,
    /// stats, listings and path lookups still work.
    #[must_use]
    pub fn read_only(mut self) -> Self {
        self.read_only = true;
        self
    }

    fn ensure_writable(&self, op: &'static str) -> Result<(), SftpError> {
        if self.read_only {
            tracing::debug!(op, "sftp: refused a mutating request on an ended box");
            return Err(SftpError::ReadOnly);
        }
        Ok(())
    }

    /// The exported directories, each paired with its client-facing root.
    fn exports(&self) -> [(&'static str, &DaemonAbsPath); 2] {
        [
            (env::WORKSPACE_ROOT, &self.workspace),
            (env::HOME_ROOT, &self.home),
        ]
    }

    /// Resolves a client-supplied SFTP path to something on the daemon, rejecting anything
    /// outside the exports.
    ///
    /// Normalization happens in the client's namespace before the mapping, so `..` is spent
    /// against the client-facing root and never against the daemon's filesystem. The containment
    /// check afterwards is about symlinks, which normalization cannot see.
    async fn resolve(&self, sftp_path: &str) -> Result<Target, SftpError> {
        // SFTP and SCP start a client at `$HOME`, which the sandbox points at `HOME_ROOT`. The
        // attach shell's initial cwd is the working tree instead.
        let requested = if sftp_path.starts_with('/') {
            Utf8PathBuf::from(sftp_path)
        } else {
            Utf8Path::new(env::HOME_ROOT).join(sftp_path)
        };
        let requested = env::normalize_absolute(&requested);

        if requested == Utf8Path::new("/") {
            return Ok(Target::Root);
        }

        // `strip_prefix` matches whole components, so `/workbenchevil` is not
        // under `/workbench`.
        let Some((base, rel)) = self
            .exports()
            .into_iter()
            .find_map(|(root, base)| Some((base, requested.strip_prefix(root).ok()?)))
        else {
            return Err(SftpError::PathTraversal);
        };

        let dest = if rel.as_str().is_empty() {
            base.clone()
        } else {
            // `join` takes a `DaemonRelPath` because joining a raw string could replace the
            // root outright. `try_new` re-checks the remainder is relative and `..`-free.
            let rel = DaemonRelPath::try_new(rel).map_err(|_| SftpError::PathTraversal)?;
            base.join(&rel)
        };
        contained(dest, base).await.map(Target::Real)
    }

    /// Resolves a path that a request is about to unlink or move over, refusing the export roots
    /// themselves. The daemon and the sandbox expect them to stay in place, and an empty one
    /// would otherwise be a successful `rmdir` or `rename` away from taking the session with it.
    async fn resolve_below_export(&self, sftp_path: &str) -> Result<DaemonAbsPath, SftpError> {
        let path = self.resolve(sftp_path).await?.real()?;
        if self.exports().iter().any(|(_, base)| **base == path) {
            return Err(SftpError::PathTraversal);
        }
        Ok(path)
    }

    fn client_path(&self, target: &Target) -> String {
        let Target::Real(host) = target else {
            return "/".to_string();
        };
        for (root, base) in self.exports() {
            let Ok(rel) = host.strip_prefix(base) else {
                continue;
            };
            return if rel.as_str().is_empty() {
                root.to_string()
            } else {
                format!("{root}/{rel}")
            };
        }
        // Unreachable: `resolve` only hands back paths under an export.
        "/".to_string()
    }

    fn mint_handle(&mut self, h: OpenHandle) -> String {
        let id = self.next_handle_id;
        self.next_handle_id += 1;
        let key = id.to_string();
        self.handles.insert(key.clone(), h);
        key
    }

    fn file_mut(&mut self, h: &str) -> Result<&mut fs::File, SftpError> {
        match self.handles.get_mut(h) {
            Some(OpenHandle::File(f)) => Ok(f),
            Some(_) => Err(SftpError::WrongHandleType),
            None => Err(SftpError::UnknownHandle),
        }
    }

    fn dir_mut(&mut self, h: &str) -> Result<&mut Vec<File>, SftpError> {
        match self.handles.get_mut(h) {
            Some(OpenHandle::Dir(entries)) => Ok(entries),
            Some(_) => Err(SftpError::WrongHandleType),
            None => Err(SftpError::UnknownHandle),
        }
    }
}

/// Proves `dest` lives under `base`, and returns it with every symlink on the way resolved.
///
/// `dest` need not exist, because `open` with `CREATE` names a file that does not. So the check
/// walks up to the deepest existing ancestor, canonicalizes that, and re-appends the missing
/// tail. A symlinked parent is refused before anything is created through it.
///
/// `base` is canonical (see [`SftpSession::new`]). The walk terminates because `base` exists: it
/// finds an existing ancestor at or below `base`, or walks past it and is refused.
async fn contained(dest: DaemonAbsPath, base: &DaemonAbsPath) -> Result<DaemonAbsPath, SftpError> {
    let mut probe = dest;
    let mut missing: Vec<String> = Vec::new();
    loop {
        match canonicalize(&probe).await {
            Ok(real) => {
                if !real.starts_with(base) {
                    return Err(SftpError::PathTraversal);
                }
                // `missing` was pushed leaf-last on the way up.
                return Ok(missing
                    .iter()
                    .rev()
                    .fold(real, |path, name| path.sub_path_unchecked(name)));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // A dangling symlink canonicalizes to `NotFound` while still being a directory
                // entry. Reading it as "does not exist yet" would hand back the link's own path,
                // and `open` with `CREATE` would follow it and create the file it points at,
                // outside `base`.
                if fs::symlink_metadata(probe.as_str()).await.is_ok() {
                    return Err(SftpError::PathTraversal);
                }
                let (Some(name), Some(parent)) = (probe.file_name(), probe.parent()) else {
                    // Only reachable above `base`, which exists.
                    return Err(SftpError::PathTraversal);
                };
                missing.push(name.to_string());
                probe = parent;
            }
            Err(e) => return Err(SftpError::Io(e)),
        }
    }
}

/// [`tokio::fs::canonicalize`], keeping the path typed and UTF-8.
async fn canonicalize(path: &DaemonAbsPath) -> Result<DaemonAbsPath, std::io::Error> {
    let canonical = fs::canonicalize(path.as_str()).await?;
    let canonical = Utf8PathBuf::from_path_buf(canonical)
        .map_err(|p| std::io::Error::other(format!("path is not utf-8: {}", p.display())))?;
    // `canonicalize` returns an absolute path by construction.
    Ok(DaemonAbsPath::new_unchecked(canonical))
}

/// Attributes reported for the synthetic root, a read-only directory.
///
/// It has no inode, so only the mode is stated. The other fields stay unset, which SFTP's
/// per-field flags send as absent rather than zero. `set_dir` writes `S_IFDIR` into the mode so a
/// client's `stat("/")` reports a directory.
fn root_attrs() -> FileAttributes {
    let mut attrs = FileAttributes {
        permissions: Some(0o555),
        ..FileAttributes::default()
    };
    attrs.set_dir(true);
    attrs
}

impl russh_sftp::server::Handler for SftpSession {
    type Error = SftpError;

    fn unimplemented(&self) -> Self::Error {
        SftpError::Unsupported
    }

    async fn realpath(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        let target = self.resolve(&path).await?;
        Ok(Name {
            id,
            files: vec![File::dummy(self.client_path(&target))],
        })
    }

    async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let attrs = match self.resolve(&path).await? {
            Target::Root => root_attrs(),
            Target::Real(host) => FileAttributes::from(&fs::metadata(host.as_str()).await?),
        };
        Ok(Attrs { id, attrs })
    }

    async fn lstat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        // `resolve` follows links to decide containment, so this reports the target, as
        // `readdir` does.
        let attrs = match self.resolve(&path).await? {
            Target::Root => root_attrs(),
            Target::Real(host) => FileAttributes::from(&fs::symlink_metadata(host.as_str()).await?),
        };
        Ok(Attrs { id, attrs })
    }

    async fn fstat(&mut self, id: u32, handle: String) -> Result<Attrs, Self::Error> {
        let f = self.file_mut(&handle)?;
        let m = f.metadata().await?;
        Ok(Attrs {
            id,
            attrs: FileAttributes::from(&m),
        })
    }

    async fn open(
        &mut self,
        id: u32,
        filename: String,
        pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let mutating = OpenFlags::WRITE
            | OpenFlags::APPEND
            | OpenFlags::CREATE
            | OpenFlags::TRUNCATE
            | OpenFlags::EXCLUDE;
        if pflags.intersects(mutating) {
            self.ensure_writable("open")?;
        }
        let host = self.resolve(&filename).await?.real()?;
        let mut opts = OpenOptions::new();
        // `resolve` proved a path, but this opens a name, and the two differ if something
        // rewrites the leaf. Both exports are bind-mounted read-write into the sandbox, so an
        // in-session process can swap the leaf for a symlink until an open lands on it, and the
        // daemon, which is not confined to the sandbox, would follow it. `O_NOFOLLOW` refuses
        // that leaf. `resolve` returns a canonical path, so no legitimate link is left to
        // refuse. A swap higher up the path is not covered here, and the ancestor walk in
        // `contained` narrows it.
        opts.custom_flags(libc::O_NOFOLLOW);
        opts.read(pflags.contains(OpenFlags::READ))
            .write(pflags.contains(OpenFlags::WRITE))
            .append(pflags.contains(OpenFlags::APPEND))
            .truncate(pflags.contains(OpenFlags::TRUNCATE));
        // EXCLUDE implies CREATE per SFTP semantics, and `create_new` covers both.
        if pflags.contains(OpenFlags::EXCLUDE) {
            opts.create_new(true);
        } else if pflags.contains(OpenFlags::CREATE) {
            opts.create(true);
        }
        let f = opts.open(host.as_str()).await?;
        let handle = self.mint_handle(OpenHandle::File(f));
        Ok(Handle { id, handle })
    }

    async fn close(&mut self, id: u32, handle: String) -> Result<Status, Self::Error> {
        self.handles
            .remove(&handle)
            .ok_or(SftpError::UnknownHandle)?;
        Ok(ok_status(id))
    }

    async fn read(
        &mut self,
        id: u32,
        handle: String,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let f = self.file_mut(&handle)?;
        f.seek(SeekFrom::Start(offset)).await?;
        let mut buf = vec![0u8; (len as usize).min(MAX_READ_LEN)];
        let n = f.read(&mut buf).await?;
        if n == 0 {
            return Err(SftpError::Eof);
        }
        buf.truncate(n);
        Ok(Data { id, data: buf })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: String,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        self.ensure_writable("write")?;
        let f = self.file_mut(&handle)?;
        f.seek(SeekFrom::Start(offset)).await?;
        f.write_all(&data).await?;
        Ok(ok_status(id))
    }

    async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Self::Error> {
        let host = match self.resolve(&path).await? {
            // No "..", since nothing is above the synthetic root.
            Target::Root => {
                let mut entries = vec![File::new(".".to_string(), root_attrs())];
                for (root, base) in self.exports() {
                    let m = fs::metadata(base.as_str()).await?;
                    let name = root.trim_start_matches('/').to_string();
                    entries.push(File::new(name, FileAttributes::from(&m)));
                }
                let handle = self.mint_handle(OpenHandle::Dir(entries));
                return Ok(Handle { id, handle });
            }
            Target::Real(host) => host,
        };
        let mut entries = Vec::new();

        let m = fs::metadata(host.as_str()).await?;
        entries.push(File::new(".".to_string(), FileAttributes::from(&m)));
        // At an export root the parent on disk is a daemon directory the client must not see, so
        // ".." there is the synthetic root.
        let parent = host
            .parent()
            .filter(|p| p.starts_with(&self.workspace) || p.starts_with(&self.home));
        let parent_attrs = match parent {
            Some(parent) => FileAttributes::from(&fs::metadata(parent.as_str()).await?),
            None => root_attrs(),
        };
        entries.push(File::new("..".to_string(), parent_attrs));

        let mut read = fs::read_dir(host.as_str()).await?;
        while let Some(e) = read.next_entry().await? {
            let em = e.metadata().await?;
            let name = e.file_name().to_string_lossy().into_owned();
            entries.push(File::new(name, FileAttributes::from(&em)));
        }

        let handle = self.mint_handle(OpenHandle::Dir(entries));
        Ok(Handle { id, handle })
    }

    async fn readdir(&mut self, id: u32, handle: String) -> Result<Name, Self::Error> {
        let entries = self.dir_mut(&handle)?;
        if entries.is_empty() {
            return Err(SftpError::Eof);
        }
        let take = entries.len().min(READDIR_BATCH);
        let files = entries.drain(..take).collect();
        Ok(Name { id, files })
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: String,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        self.ensure_writable("mkdir")?;
        let host = self.resolve(&path).await?.real()?;
        fs::create_dir(host.as_str()).await?;
        Ok(ok_status(id))
    }

    async fn rmdir(&mut self, id: u32, path: String) -> Result<Status, Self::Error> {
        self.ensure_writable("rmdir")?;
        let host = self.resolve_below_export(&path).await?;
        fs::remove_dir(host.as_str()).await?;
        Ok(ok_status(id))
    }

    async fn remove(&mut self, id: u32, filename: String) -> Result<Status, Self::Error> {
        self.ensure_writable("remove")?;
        let host = self.resolve_below_export(&filename).await?;
        fs::remove_file(host.as_str()).await?;
        Ok(ok_status(id))
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: String,
        newpath: String,
    ) -> Result<Status, Self::Error> {
        self.ensure_writable("rename")?;
        let from = self.resolve_below_export(&oldpath).await?;
        let to = self.resolve_below_export(&newpath).await?;
        fs::rename(from.as_str(), to.as_str()).await?;
        Ok(ok_status(id))
    }

    async fn setstat(
        &mut self,
        id: u32,
        path: String,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        self.ensure_writable("setstat")?;
        let host = self.resolve(&path).await?.real()?;
        if let Some(perms) = perm_from_mode(attrs.permissions) {
            // `chmod` follows symlinks, so like `open` it re-resolves the leaf by name and a link
            // swapped in after the check would be followed out of the export. `mkdir`, `rmdir`,
            // `unlink` and `rename` act on the link itself and need no such care.
            //
            // `fchmod` through an `O_NOFOLLOW` handle refuses that leaf as `open` does.
            // `O_NONBLOCK` because this open is all that stands between a fifo planted in the
            // workspace and a wedged dispatch loop.
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(host.as_str())
                .await?;
            // The handle's own `fstat` describes exactly the object about to be chmodded.
            let is_dir = file.metadata().await?.is_dir();
            file.set_permissions(keep_owner_access(perms, is_dir))
                .await?;
        }
        Ok(ok_status(id))
    }

    async fn fsetstat(
        &mut self,
        id: u32,
        handle: String,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        self.ensure_writable("fsetstat")?;
        if let Some(perms) = perm_from_mode(attrs.permissions) {
            self.file_mut(&handle)?.set_permissions(perms).await?;
        }
        Ok(ok_status(id))
    }

    /// Not served: a read-only session refuses it as a mutation, and any other session reports it
    /// unsupported.
    async fn symlink(
        &mut self,
        _id: u32,
        _linkpath: String,
        _targetpath: String,
    ) -> Result<Status, Self::Error> {
        self.ensure_writable("symlink")?;
        Err(SftpError::Unsupported)
    }
}

/// Strips the file-type bits from an SFTP permissions field. Returns `None` when the client
/// omitted permissions, so callers leave the attribute untouched.
fn perm_from_mode(mode: Option<u32>) -> Option<std::fs::Permissions> {
    use std::os::unix::fs::PermissionsExt;
    mode.map(|m| std::fs::Permissions::from_mode(m & 0o7777))
}

/// Floors a client's mode at owner `r-x` for directories, `r--` otherwise.
///
/// Without it `chmod 000` is irreversible, because `setstat` chmods through an open handle and a
/// file the owner cannot read cannot be opened to chmod back. Owner write is not forced, since
/// read-only stays undoable.
fn keep_owner_access(perms: std::fs::Permissions, is_dir: bool) -> std::fs::Permissions {
    use std::os::unix::fs::PermissionsExt;
    let floor = if is_dir { 0o500 } else { 0o400 };
    std::fs::Permissions::from_mode(perms.mode() | floor)
}

fn ok_status(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: String::new(),
        language_tag: String::from("en-US"),
    }
}

/// Handles an `sftp` subsystem request on an SSH channel, for the session named by the
/// `MINIMAL_SESSION_ID` env var the client set on it.
pub(crate) async fn handle_sftp_subsystem(
    s: ServerStateHandle,
    c: ConnectionHandle,
    id: ChannelId,
    session: &mut Session,
) -> Result<(), ConnectionError> {
    let mut conn_lock = c.lock().await;
    let Some((channel, config)) = conn_lock.take(id) else {
        session.channel_failure(id)?;
        return Ok(());
    };
    drop(conn_lock);

    let Some(session_id_str) = config.env_vars.get(MINIMAL_SESSION_ID_ENV) else {
        tracing::warn!("sftp subsystem rejected on channel {id}: missing {MINIMAL_SESSION_ID_ENV}",);
        session.channel_failure(id)?;
        return Ok(());
    };
    let Ok(session_id) = SessionId::parse_str(session_id_str) else {
        tracing::warn!(
            value = %session_id_str,
            "sftp subsystem rejected on channel {id}: {MINIMAL_SESSION_ID_ENV} is not a uuid",
        );
        session.channel_failure(id)?;
        return Ok(());
    };

    let span = tracing::info_span!(
        "sftp.subsystem",
        %session_id,
        ended = tracing::field::Empty,
    );
    tracing::Instrument::instrument(serve_box_files(s, channel, id, session, session_id), span)
        .await
}

/// Opens the SFTP conversation on `channel` against the directories of the box `session_id`.
///
/// A stopped or exited box is served read-only from the directories in its record, with no actor
/// started. Any other box is served through its actor, which the lookup starts when it is idle.
async fn serve_box_files(
    s: ServerStateHandle,
    channel: russh::Channel<russh::server::Msg>,
    id: ChannelId,
    session: &mut Session,
    session_id: SessionId,
) -> Result<(), ConnectionError> {
    let mngr = s.sessions_manager().await;
    let ended = match mngr.ended_box(session_id).await {
        Ok(ended) => ended,
        Err(e) => {
            tracing::warn!(%session_id, error = %e, "sftp subsystem rejected: lookup failed");
            session.channel_failure(id)?;
            return Ok(());
        }
    };
    tracing::Span::current().record("ended", ended.is_some());
    let read_only = ended.is_some();
    let paths = if let Some(ended) = ended {
        tracing::info!(
            %session_id,
            state = ended.state.name(),
            "sftp: serving the retained files of an ended box, read-only, with no actor"
        );
        ended.paths
    } else {
        let session_handle = match mngr.get_session(BoxKeyPredicate::Id(session_id)).await {
            Ok(Some(h)) => h,
            Ok(None) => {
                tracing::warn!(%session_id, "sftp subsystem rejected: unknown session");
                session.channel_failure(id)?;
                return Ok(());
            }
            Err(e) => {
                tracing::warn!(%session_id, error = %e, "sftp subsystem rejected: lookup failed");
                session.channel_failure(id)?;
                return Ok(());
            }
        };
        match session_handle.paths().await {
            Ok(paths) => paths,
            // The actor died between the lookup and this call, so the session no longer exists.
            Err(e) => {
                tracing::warn!(%session_id, error = %e, "sftp subsystem rejected: session is gone");
                session.channel_failure(id)?;
                return Ok(());
            }
        }
    };

    // A session whose directories are gone cannot serve any request, so this is checked before
    // the channel is accepted.
    let sftp = match SftpSession::new(paths.working, paths.home).await {
        // A write would change the state a later resume restarts from.
        Ok(sftp) if read_only => sftp.read_only(),
        Ok(sftp) => sftp,
        Err(e) => {
            tracing::warn!(%session_id, error = %e, "sftp subsystem rejected: session directories are unusable");
            session.channel_failure(id)?;
            return Ok(());
        }
    };

    session.channel_success(id)?;
    spawn(russh_sftp::server::run(channel.into_stream(), sftp));

    Ok(())
}

#[cfg(test)]
mod tests {
    use boxes::SessionId;
    use russh_sftp::client::SftpSession as SftpClient;
    use russh_sftp::client::error::Error as SftpClientError;
    use russh_sftp::protocol::{OpenFlags, StatusCode};
    use std::os::unix::fs::PermissionsExt;

    use tokio::io::AsyncWriteExt;

    use crate::box_actor::BoxPaths;
    use crate::box_manager::BoxKeyPredicate;
    use crate::env;
    use crate::test_harness::TestServer;

    async fn fresh_session(client: &mut crate::test_harness::TestClient) -> SessionId {
        crate::test_harness::create_configured_session(client, "sftp-test", "/tmp").await
    }

    /// The daemon-side directories behind a session, to check where a write landed.
    async fn session_paths(server: &TestServer, id: SessionId) -> BoxPaths {
        let mngr = server.state.sessions_manager().await;
        mngr.get_session(BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .expect("session was just created")
            .paths()
            .await
            .unwrap()
    }

    async fn write(sftp: &SftpClient, path: &str, payload: &[u8]) {
        let mut file = sftp.create(path).await.unwrap();
        file.write_all(payload).await.unwrap();
        file.shutdown().await.unwrap();
    }

    fn assert_denied<T>(result: Result<T, SftpClientError>) {
        match result {
            Err(SftpClientError::Status(s)) => {
                assert_eq!(s.status_code, StatusCode::PermissionDenied);
            }
            Err(e) => panic!("expected PermissionDenied, got error {e:?}"),
            Ok(_) => panic!("expected PermissionDenied, but the request succeeded"),
        }
    }

    #[tokio::test]
    async fn sftp_write_then_read_round_trips() {
        let server = TestServer::new().await;
        let mut client = server.connect().await;
        let session_id = fresh_session(&mut client).await;

        let sftp = client.open_sftp(session_id).await;

        let payload: &[u8] = b"hello from sftp";
        write(&sftp, "hello.txt", payload).await;

        let read_back = sftp.read("hello.txt").await.unwrap();
        assert_eq!(read_back, payload);

        let paths = session_paths(&server, session_id).await;
        let on_disk = tokio::fs::read(paths.home.sub_path_unchecked("hello.txt").as_str())
            .await
            .unwrap();
        assert_eq!(on_disk, payload);
        assert!(
            !tokio::fs::try_exists(paths.working.sub_path_unchecked("hello.txt").as_str())
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn stopped_box_filesystem_served_by_cp() {
        use boxes::core::record::RecordState;

        let server = TestServer::new().await;
        let mut client = server.connect().await;
        let session_id = fresh_session(&mut client).await;

        let payload: &[u8] = b"kept after the stop";
        {
            let sftp = client.open_sftp(session_id).await;
            write(&sftp, "kept.txt", payload).await;
            write(&sftp, &format!("{}/tree.txt", env::WORKSPACE_ROOT), payload).await;
        }

        let mngr = server.state.sessions_manager().await;
        mngr.stop_box_with_grace(session_id, false, std::time::Duration::from_secs(5))
            .await
            .expect("the stop succeeds");
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while mngr.running_count().await != 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the stopped box's actor did not end"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }

        let sftp = client.open_sftp(session_id).await;
        assert_eq!(sftp.read("kept.txt").await.unwrap(), payload);
        assert_eq!(
            sftp.read(&format!("{}/tree.txt", env::WORKSPACE_ROOT))
                .await
                .unwrap(),
            payload
        );
        let listed: Vec<String> = sftp
            .read_dir(env::WORKSPACE_ROOT)
            .await
            .unwrap()
            .map(|e| e.file_name())
            .collect();
        assert!(listed.contains(&"tree.txt".to_string()), "{listed:?}");
        assert!(sftp.metadata("kept.txt").await.unwrap().is_regular());

        assert_denied(sftp.create("kept.txt").await);
        assert_denied(sftp.open_with_flags("kept.txt", OpenFlags::WRITE).await);
        assert_denied(sftp.open_with_flags("kept.txt", OpenFlags::APPEND).await);
        assert_denied(sftp.create("new.txt").await);
        assert_denied(sftp.remove_file("kept.txt").await);
        assert_denied(sftp.rename("kept.txt", "moved.txt").await);
        assert_denied(sftp.create_dir("made").await);
        assert_denied(sftp.remove_dir(env::WORKSPACE_ROOT).await);
        assert_denied(sftp.symlink("link", "kept.txt").await);
        let mut attrs = russh_sftp::protocol::FileAttributes::empty();
        attrs.permissions = Some(0o600);
        assert_denied(sftp.set_metadata("kept.txt", attrs).await);
        assert_eq!(sftp.read("kept.txt").await.unwrap(), payload);

        let paths = mngr
            .ended_box(session_id)
            .await
            .unwrap()
            .expect("the box is still ended")
            .paths;
        let on_disk = tokio::fs::read(paths.home.sub_path_unchecked("kept.txt").as_str())
            .await
            .unwrap();
        assert_eq!(
            on_disk, payload,
            "the refused requests left the file unchanged"
        );
        for absent in ["new.txt", "moved.txt", "made", "link"] {
            assert!(
                !tokio::fs::try_exists(paths.home.sub_path_unchecked(absent).as_str())
                    .await
                    .unwrap(),
                "{absent} was not created"
            );
        }

        assert_eq!(
            mngr.running_count().await,
            0,
            "serving the files started no actor for the stopped box"
        );
        let record = mngr
            .get_record(BoxKeyPredicate::Id(session_id))
            .await
            .unwrap()
            .expect("a stopped box keeps its record");
        assert!(
            matches!(record.state().unwrap(), RecordState::Stopped(_)),
            "the box is still stopped"
        );
    }

    #[tokio::test]
    async fn sftp_presents_the_working_tree_and_home_side_by_side() {
        let server = TestServer::new().await;
        let mut client = server.connect().await;
        let session_id = fresh_session(&mut client).await;

        let sftp = client.open_sftp(session_id).await;

        assert_eq!(env::WORKSPACE_ROOT, "/workbench");
        assert_eq!(env::HOME_ROOT, "/home");

        write(&sftp, "/workbench/note.txt", b"in the workbench").await;
        write(&sftp, "/home/note.txt", b"in the home").await;

        assert_eq!(
            sftp.read("/workbench/note.txt").await.unwrap(),
            b"in the workbench"
        );
        assert_eq!(sftp.read("/home/note.txt").await.unwrap(), b"in the home");

        let paths = session_paths(&server, session_id).await;
        let working = tokio::fs::read(paths.working.sub_path_unchecked("note.txt").as_str())
            .await
            .unwrap();
        assert_eq!(working, b"in the workbench");
        let home = tokio::fs::read(paths.home.sub_path_unchecked("note.txt").as_str())
            .await
            .unwrap();
        assert_eq!(home, b"in the home");
    }

    #[tokio::test]
    async fn sftp_root_lists_exactly_the_two_exports() {
        let server = TestServer::new().await;
        let mut client = server.connect().await;
        let session_id = fresh_session(&mut client).await;

        let sftp = client.open_sftp(session_id).await;

        let mut names: Vec<String> = sftp
            .read_dir("/")
            .await
            .unwrap()
            .map(|e| e.file_name())
            .collect();
        names.sort();
        assert_eq!(names, vec!["home".to_string(), "workbench".to_string()]);

        assert!(sftp.metadata("/").await.unwrap().is_dir());
    }

    #[tokio::test]
    async fn sftp_root_states_only_its_mode() {
        let server = TestServer::new().await;
        let mut client = server.connect().await;
        let session_id = fresh_session(&mut client).await;

        let sftp = client.open_sftp(session_id).await;
        let attrs = sftp.metadata("/").await.unwrap();

        // The fields other than mode stay absent rather than zero.
        assert!(attrs.is_dir());
        assert_eq!(attrs.permissions.unwrap() & 0o7777, 0o555);
        assert_eq!(attrs.size, None);
        assert_eq!(attrs.uid, None);
        assert_eq!(attrs.gid, None);
        assert_eq!(attrs.atime, None);
        assert_eq!(attrs.mtime, None);
    }

    #[tokio::test]
    async fn sftp_realpath_reports_client_facing_paths() {
        let server = TestServer::new().await;
        let mut client = server.connect().await;
        let session_id = fresh_session(&mut client).await;

        let sftp = client.open_sftp(session_id).await;

        assert_eq!(sftp.canonicalize(".").await.unwrap(), env::HOME_ROOT);
        assert_eq!(sftp.canonicalize("/").await.unwrap(), "/");
        assert_eq!(sftp.canonicalize("sub/..").await.unwrap(), env::HOME_ROOT);
        assert_eq!(
            sftp.canonicalize("/workbench/../home").await.unwrap(),
            env::HOME_ROOT
        );
        assert_eq!(sftp.canonicalize("/home/../..").await.unwrap(), "/");
    }

    #[tokio::test]
    async fn sftp_rejects_paths_outside_the_exports() {
        let server = TestServer::new().await;
        let mut client = server.connect().await;
        let session_id = fresh_session(&mut client).await;

        let sftp = client.open_sftp(session_id).await;

        assert_denied(
            sftp.open_with_flags(
                "../escape.txt",
                OpenFlags::CREATE | OpenFlags::WRITE | OpenFlags::TRUNCATE,
            )
            .await,
        );
        assert_denied(sftp.read("/etc/passwd").await);
        assert_denied(sftp.read("/workbenchevil/loot.txt").await);
        assert_denied(sftp.remove_dir("/").await);
        assert_denied(sftp.rename("/workbench", "/elsewhere").await);
    }

    #[tokio::test]
    async fn sftp_refuses_to_unlink_or_move_the_exports_themselves() {
        let server = TestServer::new().await;
        let mut client = server.connect().await;
        let session_id = fresh_session(&mut client).await;

        let sftp = client.open_sftp(session_id).await;

        assert_denied(sftp.remove_dir("/workbench").await);
        assert_denied(sftp.remove_dir("/home").await);
        assert_denied(sftp.remove_file("/home").await);
        assert_denied(sftp.rename("/workbench", "/home").await);

        sftp.create_dir("/workbench/scratch").await.unwrap();
        sftp.remove_dir("/workbench/scratch").await.unwrap();

        let paths = session_paths(&server, session_id).await;
        assert!(tokio::fs::try_exists(paths.working.as_str()).await.unwrap());
        assert!(tokio::fs::try_exists(paths.home.as_str()).await.unwrap());
    }

    #[tokio::test]
    async fn sftp_rejects_paths_leaving_an_export_through_a_symlink() {
        let server = TestServer::new().await;
        let mut client = server.connect().await;
        let session_id = fresh_session(&mut client).await;
        let paths = session_paths(&server, session_id).await;

        let outside = paths
            .working
            .parent()
            .unwrap()
            .sub_path_unchecked("outside");
        tokio::fs::create_dir_all(outside.as_str()).await.unwrap();
        tokio::fs::write(outside.sub_path_unchecked("secret.txt").as_str(), b"secret")
            .await
            .unwrap();
        std::os::unix::fs::symlink(
            outside.as_str(),
            paths.working.sub_path_unchecked("escape").as_str(),
        )
        .unwrap();

        let sftp = client.open_sftp(session_id).await;

        assert_denied(sftp.read("/workbench/escape/secret.txt").await);
        // Canonicalizing the target alone would miss a create through the link, because the
        // target does not exist yet.
        assert_denied(
            sftp.open_with_flags(
                "/workbench/escape/planted.txt",
                OpenFlags::CREATE | OpenFlags::WRITE | OpenFlags::TRUNCATE,
            )
            .await,
        );
        assert!(
            !tokio::fs::try_exists(outside.sub_path_unchecked("planted.txt").as_str())
                .await
                .unwrap()
        );
    }

    /// `O_NOFOLLOW` on the final open guards the swap-the-leaf race, not links as such: `resolve`
    /// already resolved a link inside an export.
    #[tokio::test]
    async fn sftp_follows_symlinks_that_stay_inside_an_export() {
        let server = TestServer::new().await;
        let mut client = server.connect().await;
        let session_id = fresh_session(&mut client).await;
        let paths = session_paths(&server, session_id).await;

        tokio::fs::write(
            paths.working.sub_path_unchecked("target.txt").as_str(),
            b"through the link",
        )
        .await
        .unwrap();
        std::os::unix::fs::symlink(
            "target.txt",
            paths.working.sub_path_unchecked("link.txt").as_str(),
        )
        .unwrap();

        let sftp = client.open_sftp(session_id).await;

        assert_eq!(
            sftp.read("/workbench/link.txt").await.unwrap(),
            b"through the link"
        );
        assert_eq!(
            sftp.canonicalize("/workbench/link.txt").await.unwrap(),
            "/workbench/target.txt"
        );

        let attrs = russh_sftp::protocol::FileAttributes {
            permissions: Some(0o640),
            ..Default::default()
        };
        sftp.set_metadata("/workbench/link.txt", attrs)
            .await
            .unwrap();
        let mode = tokio::fs::metadata(paths.working.sub_path_unchecked("target.txt").as_str())
            .await
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o640);
    }

    #[tokio::test]
    async fn sftp_setstat_leaves_the_owner_able_to_reach_what_it_chmodded() {
        let server = TestServer::new().await;
        let mut client = server.connect().await;
        let session_id = fresh_session(&mut client).await;
        let paths = session_paths(&server, session_id).await;

        let sftp = client.open_sftp(session_id).await;
        write(&sftp, "/workbench/locked.txt", b"still readable").await;
        sftp.create_dir("/workbench/locked").await.unwrap();

        let chmod = async |path: &str, mode: u32| {
            let attrs = russh_sftp::protocol::FileAttributes {
                permissions: Some(mode),
                ..Default::default()
            };
            sftp.set_metadata(path, attrs).await.unwrap();
        };
        let mode_of = async |path: &paths::DaemonAbsPath| {
            tokio::fs::metadata(path.as_str())
                .await
                .unwrap()
                .permissions()
                .mode()
                & 0o7777
        };

        chmod("/workbench/locked.txt", 0o000).await;
        let file = paths.working.sub_path_unchecked("locked.txt");
        assert_eq!(mode_of(&file).await, 0o400);
        chmod("/workbench/locked", 0o000).await;
        let dir = paths.working.sub_path_unchecked("locked");
        assert_eq!(mode_of(&dir).await, 0o500);

        chmod("/workbench/locked.txt", 0o644).await;
        assert_eq!(mode_of(&file).await, 0o644);
        assert_eq!(
            sftp.read("/workbench/locked.txt").await.unwrap(),
            b"still readable"
        );

        chmod("/workbench/locked.txt", 0o751).await;
        assert_eq!(mode_of(&file).await, 0o751);
        chmod("/workbench/locked.txt", 0o444).await;
        assert_eq!(mode_of(&file).await, 0o444);
    }

    #[tokio::test]
    async fn sftp_rejects_creation_through_a_dangling_symlink() {
        let server = TestServer::new().await;
        let mut client = server.connect().await;
        let session_id = fresh_session(&mut client).await;
        let paths = session_paths(&server, session_id).await;

        // The target does not exist, so the refusal has to come from the link itself.
        let target = paths
            .working
            .parent()
            .unwrap()
            .sub_path_unchecked("not-there.txt");
        std::os::unix::fs::symlink(
            target.as_str(),
            paths.working.sub_path_unchecked("dangling").as_str(),
        )
        .unwrap();

        let sftp = client.open_sftp(session_id).await;

        assert_denied(
            sftp.open_with_flags(
                "/workbench/dangling",
                OpenFlags::CREATE | OpenFlags::WRITE | OpenFlags::TRUNCATE,
            )
            .await,
        );
        assert!(!tokio::fs::try_exists(target.as_str()).await.unwrap());
    }
}
