//! The checks and the posture every unix socket the name service binds gets: the path-length
//! check, the removal of a stale socket file, and owner-only permissions.

use std::io;
use std::path::Path;

/// Usable bytes in `sockaddr_un.sun_path` (excluding the NUL terminator).
#[cfg(target_os = "macos")]
const SUN_PATH_MAX: usize = 103;
#[cfg(not(target_os = "macos"))]
const SUN_PATH_MAX: usize = 107;

/// Refuses a socket path longer than a unix socket address holds. libkrun aborts the process
/// (panic in a nounwind FFI frame) on `ENAMETOOLONG` instead of returning an error, so every
/// socket path is checked before it is bound or handed on.
///
/// # Errors
///
/// Returns `InvalidInput` when `path` is over the limit.
pub fn check_uds_path_len(path: &Path) -> io::Result<()> {
    let len = path.as_os_str().as_encoded_bytes().len();
    if len > SUN_PATH_MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "socket path {} is {len} bytes, over the {SUN_PATH_MAX}-byte unix socket \
                 limit; use a shorter state dir (--minimal-state-dir / XDG_STATE_HOME)",
                path.display(),
            ),
        ));
    }
    Ok(())
}

/// Removes a socket file left at `socket_path` by an earlier process. A bind, and
/// `krun_add_vsock_port2(listen=true)`, fail with `EEXIST` while the file exists, as on a
/// persistent runner where the socket file outlives the process. Any other file type is refused
/// so an unrelated path is never clobbered.
///
/// # Errors
///
/// Returns `AlreadyExists` when the path is not a socket, or the OS error of the read or the
/// removal.
pub fn remove_stale_socket(socket_path: &Path) -> io::Result<()> {
    use std::os::unix::fs::FileTypeExt as _;
    match std::fs::symlink_metadata(socket_path) {
        Ok(meta) if meta.file_type().is_socket() => std::fs::remove_file(socket_path),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "{} exists and is not a socket; refusing to remove",
                socket_path.display(),
            ),
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Sets the socket at `socket_path` to mode 0600, so only its owner connects. A listening socket
/// is created with the process's default mode, so the owner sets it once the socket exists.
///
/// # Errors
///
/// Returns the OS error of the mode change.
pub fn enforce_socket_permissions(socket_path: &Path) -> io::Result<()> {
    set_socket_access(socket_path, 0o600, None)
}

/// Sets the socket at `socket_path` to `mode`, and to group `gid` when one is given.
///
/// # Errors
///
/// Returns the OS error of the group or the mode change.
pub fn set_socket_access(socket_path: &Path, mode: u32, gid: Option<u32>) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    if let Some(gid) = gid {
        std::os::unix::fs::chown(socket_path, None, Some(gid))?;
    }
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(mode))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_uds_path_len_accepts_short_and_rejects_long() {
        check_uds_path_len(Path::new("/tmp/x/ssh.sock")).unwrap();

        let long = format!("/tmp/{}/ssh.sock", "x".repeat(SUN_PATH_MAX));
        let err = check_uds_path_len(Path::new(&long)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("unix socket limit"), "{err}");
    }

    #[test]
    fn remove_stale_socket_missing_is_ok() {
        let tmp = tempfile::tempdir().unwrap();
        remove_stale_socket(&tmp.path().join("absent.sock")).unwrap();
    }

    #[test]
    fn remove_stale_socket_unlinks_socket() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("live.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        assert!(path.exists());
        remove_stale_socket(&path).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn remove_stale_socket_refuses_non_socket() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("regular");
        std::fs::File::create(&path).unwrap();
        let err = remove_stale_socket(&path).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert!(path.exists(), "non-socket must be left in place");
    }
}
