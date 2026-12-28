//! A content digest of a directory tree, recorded with each cache entry.
//!
//! The digest identifies what a box sees when it mounts the entry: the names, types, file
//! contents, executable bits, symlink targets and device numbers of everything under the root.
//! It covers only what survives the cache archive, so an entry has the same digest where it is
//! built and where it is fetched. Two trees with the same digest present the same content to a
//! build, apart from what the "Not included" list below names.
//!
//! The encoding (version `v1`) walks the tree without following symlinks and visits the
//! children of each directory sorted by the bytes of their names. For each entry it feeds a keyed
//! BLAKE3 hasher the entry's path relative to the root (components joined by `/`, prefixed by
//! its length as a little-endian u64), then a type tag and that type's fields:
//!
//! - `f`, a regular file: one byte, `1` if the owner execute bit is set and `0` if not, then
//!   its size (u64 LE) and the BLAKE3 hash of its contents.
//! - `d`, a directory: its children, then `e` to close it, so a directory's contents are
//!   delimited and an empty directory still counts.
//! - `l`, a symlink: its target, length-prefixed. The link's own mode is left out, since Linux
//!   ignores it.
//! - `o`, anything else (a fifo, socket or device node): its file-type bits (`mode & 0o170000`,
//!   u32 LE) and its device number (`rdev`, u64 LE), so two device nodes that read different
//!   bytes differ.
//!
//! The root directory contributes only its contents. The result is `v1:` followed by the hex
//! hash.
//!
//! Not included:
//!
//! - Permission bits other than a file's owner execute bit. The cache archive is written with
//!   deterministic modes (`0o755` for a directory or an executable file, `0o644` for any other
//!   file), so a fetched entry does not keep them. A `0o444` file and a `0o644` file with the
//!   same contents have the same digest, as do a setuid binary and the same binary without the
//!   bit. Git tree hashes record only the execute bit for the same reason.
//! - Extended attributes, which carry file capabilities. The cache archive does not keep them
//!   either.
//! - Modification times, which are not part of the content a build sees and differ between a
//!   build and a fetch of the same output; owner and group; inode numbers.
//! - Which files are hardlinks of each other. Hardlinks are hashed as independent files, so two
//!   trees that differ only in which files share an inode have the same digest.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

/// The environment variable that turns on recording a tree digest when a cache entry is
/// written. Recording is on only when it is set to `1`.
pub const RECORD_TREE_DIGEST_ENV: &str = "MINIMAL_RECORD_TREE_DIGEST";

const DERIVE_KEY_CONTEXT: &str = "minimal tree digest v1";
const VERSION_PREFIX: &str = "v1:";

/// Whether [RECORD_TREE_DIGEST_ENV] asks for tree digests to be recorded.
pub(crate) fn record_tree_digest_enabled() -> bool {
    std::env::var(RECORD_TREE_DIGEST_ENV).is_ok_and(|v| v == "1")
}

/// The content digest of the directory tree at `root`, as `v1:<blake3 hex>`.
///
/// See the module documentation for what the digest covers.
pub fn tree_digest(root: &Path) -> io::Result<String> {
    let mut hasher = blake3::Hasher::new_derive_key(DERIVE_KEY_CONTEXT);
    hash_dir_contents(&mut hasher, root, &[])?;
    Ok(format!("{VERSION_PREFIX}{}", hasher.finalize().to_hex()))
}

fn put_bytes(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

fn hash_dir_contents(hasher: &mut blake3::Hasher, dir: &Path, rel: &[u8]) -> io::Result<()> {
    let mut names: Vec<OsString> = fs::read_dir(dir)?
        .map(|e| e.map(|e| e.file_name()))
        .collect::<io::Result<_>>()?;
    names.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));

    for name in names {
        let path = dir.join(&name);
        let mut child_rel = Vec::with_capacity(rel.len() + 1 + name.len());
        if !rel.is_empty() {
            child_rel.extend_from_slice(rel);
            child_rel.push(b'/');
        }
        child_rel.extend_from_slice(&name.into_vec());

        let meta = fs::symlink_metadata(&path)?;
        let ft = meta.file_type();
        put_bytes(hasher, &child_rel);
        if ft.is_file() {
            hasher.update(b"f");
            hasher.update(&[u8::from(meta.mode() & 0o100 != 0)]);
            hasher.update(&meta.len().to_le_bytes());
            let mut content = blake3::Hasher::new();
            content.update_reader(File::open(&path)?)?;
            hasher.update(content.finalize().as_bytes());
        } else if ft.is_dir() {
            hasher.update(b"d");
            hash_dir_contents(hasher, &path, &child_rel)?;
            hasher.update(b"e");
        } else if ft.is_symlink() {
            hasher.update(b"l");
            put_bytes(hasher, fs::read_link(&path)?.as_os_str().as_bytes());
        } else {
            hash_other(hasher, &meta);
        }
    }
    Ok(())
}

/// The `o` record of a fifo, socket or device node: its file-type bits and its device number.
fn hash_other(hasher: &mut blake3::Hasher, meta: &fs::Metadata) {
    hasher.update(b"o");
    hasher.update(&(meta.mode() & 0o170000).to_le_bytes());
    hasher.update(&meta.rdev().to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use tempfile::TempDir;

    fn write(root: &Path, rel: &str, content: &[u8]) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, content).unwrap();
    }

    fn digest(t: &TempDir) -> String {
        tree_digest(t.path()).unwrap()
    }

    /// A small tree with a nested file, an executable and a symlink.
    fn sample() -> TempDir {
        let t = TempDir::new().unwrap();
        write(t.path(), "bin/tool", b"#!/bin/sh\necho hi\n");
        fs::set_permissions(t.path().join("bin/tool"), fs::Permissions::from_mode(0o755)).unwrap();
        write(t.path(), "lib/libx.so.1", b"\x7fELF fake");
        symlink("libx.so.1", t.path().join("lib/libx.so")).unwrap();
        write(t.path(), "share/doc/README", b"docs");
        t
    }

    #[test]
    fn digest_is_versioned_hex() {
        let d = digest(&sample());
        let hex = d.strip_prefix("v1:").expect("v1 prefix");
        assert_eq!(hex.len(), 64);
        assert!(hex.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn creation_order_does_not_matter() {
        let a = sample();

        let b = TempDir::new().unwrap();
        write(b.path(), "share/doc/README", b"docs");
        write(b.path(), "lib/libx.so.1", b"\x7fELF fake");
        symlink("libx.so.1", b.path().join("lib/libx.so")).unwrap();
        write(b.path(), "bin/tool", b"#!/bin/sh\necho hi\n");
        fs::set_permissions(b.path().join("bin/tool"), fs::Permissions::from_mode(0o755)).unwrap();

        assert_eq!(digest(&a), digest(&b));
    }

    #[test]
    fn one_byte_of_content_changes_it() {
        let a = sample();
        let b = sample();
        write(b.path(), "share/doc/README", b"docS");
        assert_ne!(digest(&a), digest(&b));
    }

    #[test]
    fn exec_bit_changes_it() {
        let a = sample();
        let b = sample();
        fs::set_permissions(b.path().join("bin/tool"), fs::Permissions::from_mode(0o644)).unwrap();
        assert_ne!(digest(&a), digest(&b));
    }

    #[test]
    fn symlink_target_changes_it() {
        let a = sample();
        let b = sample();
        fs::remove_file(b.path().join("lib/libx.so")).unwrap();
        symlink("libx.so.2", b.path().join("lib/libx.so")).unwrap();
        assert_ne!(digest(&a), digest(&b));
    }

    #[test]
    fn symlink_is_not_followed() {
        // A link and a regular file with the link target's content are different trees.
        let a = TempDir::new().unwrap();
        write(a.path(), "target", b"x");
        symlink("target", a.path().join("link")).unwrap();
        let b = TempDir::new().unwrap();
        write(b.path(), "target", b"x");
        write(b.path(), "link", b"x");
        assert_ne!(digest(&a), digest(&b));
    }

    #[test]
    fn path_framing_separates_names() {
        let a = TempDir::new().unwrap();
        write(a.path(), "a/bc", b"x");
        let b = TempDir::new().unwrap();
        write(b.path(), "ab/c", b"x");
        assert_ne!(digest(&a), digest(&b));

        let c = TempDir::new().unwrap();
        write(c.path(), "ab", b"x");
        let d = TempDir::new().unwrap();
        write(d.path(), "a/b", b"x");
        assert_ne!(digest(&c), digest(&d));
    }

    #[test]
    fn directory_end_is_delimited() {
        // `d/x` then `y` against `d/x` then `d/y`: only the directory end marker and the
        // paths tell them apart.
        let a = TempDir::new().unwrap();
        write(a.path(), "d/x", b"1");
        write(a.path(), "y", b"2");
        let b = TempDir::new().unwrap();
        write(b.path(), "d/x", b"1");
        write(b.path(), "d/y", b"2");
        assert_ne!(digest(&a), digest(&b));
    }

    #[test]
    fn empty_subdirectory_counts() {
        let a = sample();
        let b = sample();
        fs::create_dir(b.path().join("empty")).unwrap();
        assert_ne!(digest(&a), digest(&b));
    }

    #[test]
    fn rename_changes_it() {
        let a = sample();
        let b = sample();
        fs::rename(
            b.path().join("share/doc/README"),
            b.path().join("share/doc/README.md"),
        )
        .unwrap();
        assert_ne!(digest(&a), digest(&b));
    }

    #[test]
    fn mtime_does_not_change_it() {
        let t = sample();
        let before = digest(&t);
        let old = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000);
        File::options()
            .write(true)
            .open(t.path().join("share/doc/README"))
            .unwrap()
            .set_modified(old)
            .unwrap();
        File::open(t.path().join("share"))
            .unwrap()
            .set_modified(old)
            .unwrap();
        assert_eq!(before, digest(&t));
    }

    #[test]
    fn root_itself_is_not_hashed() {
        // Two trees with the same contents under roots with different modes and names.
        let a = sample();
        let b = sample();
        fs::set_permissions(a.path(), fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(b.path(), fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(digest(&a), digest(&b));
    }

    #[test]
    fn other_permission_bits_do_not_change_it() {
        // The cache archive keeps only the owner execute bit of a file and no directory mode.
        let a = sample();
        let b = sample();
        fs::set_permissions(
            b.path().join("share/doc/README"),
            fs::Permissions::from_mode(0o444),
        )
        .unwrap();
        fs::set_permissions(
            b.path().join("bin/tool"),
            fs::Permissions::from_mode(0o4711),
        )
        .unwrap();
        fs::set_permissions(
            b.path().join("share/doc"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        assert_eq!(digest(&a), digest(&b));
    }

    #[test]
    fn the_cache_archive_keeps_the_digest() {
        // A built entry and the same entry fetched from the remote cache have one digest. The
        // tree uses the modes the archive does not keep.
        let built = sample();
        fs::set_permissions(
            built.path().join("share/doc/README"),
            fs::Permissions::from_mode(0o444),
        )
        .unwrap();
        fs::set_permissions(
            built.path().join("bin/tool"),
            fs::Permissions::from_mode(0o555),
        )
        .unwrap();
        fs::set_permissions(built.path().join("lib"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir(built.path().join("empty")).unwrap();
        symlink("lib", built.path().join("lib64")).unwrap();

        let (archive, _) = common::archive::compress_dir(built.path(), None, &None).unwrap();
        let fetched = TempDir::new().unwrap();
        common::archive::extract_compressed_tar(
            archive,
            common::archive::Compression::Zstd,
            fetched.path(),
            None,
        )
        .unwrap();

        assert_eq!(digest(&built), digest(&fetched));
    }

    #[test]
    fn device_number_changes_it() {
        // Making a device node needs privilege, so this feeds the `o` record two character
        // devices the system already has, which differ in their device numbers only.
        let (Ok(null), Ok(zero)) = (
            fs::symlink_metadata("/dev/null"),
            fs::symlink_metadata("/dev/zero"),
        ) else {
            return;
        };
        assert_ne!(null.rdev(), zero.rdev());
        let mut a = blake3::Hasher::new_derive_key(DERIVE_KEY_CONTEXT);
        let mut b = blake3::Hasher::new_derive_key(DERIVE_KEY_CONTEXT);
        hash_other(&mut a, &null);
        hash_other(&mut b, &zero);
        assert_ne!(a.finalize(), b.finalize());
    }

    #[test]
    fn missing_root_is_an_error() {
        let t = TempDir::new().unwrap();
        assert!(tree_digest(&t.path().join("absent")).is_err());
    }
}
