#![no_main]

//! Fuzz `archive::extract_compressed_tar`. A malformed archive must return an `ArchiveError`, never
//! panic, and never write outside `dest_dir`.
//!
//! The harness asserts containment after every extraction, because a successful extract that
//! escaped the root trips neither a panic nor a sanitizer.
//!
//! # Input layout
//!
//! A seed is two control bytes prepended to a real tarball, so `cat` can build it. An unseeded byte
//! fuzzer burns about 10^7 executions before it finds a valid ustar header.
//!
//! ```text
//! byte 0   compression selector (mod 5)
//! byte 1   strip_prefix selector (mod 4)
//! byte 2.. the archive body, fed to the selected decompressor
//! ```

use std::path::Path;

use libfuzzer_sys::fuzz_target;

use common::archive::{extract_compressed_tar, Compression};

/// Cap on the archive body: decompressors amplify their input, and an unbounded body turns into a
/// disk-fill. The RSS cap covers memory.
const MAX_BODY: usize = 64 * 1024;

const PREFIXES: [Option<&str>; 4] = [None, Some("."), Some("pkg"), Some("..")];

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 {
        return;
    }
    let (control, body) = data.split_at(2);

    if body.len() > MAX_BODY {
        return;
    }

    let compression = match control[0] % 5 {
        0 => Compression::None,
        1 => Compression::Gzip,
        2 => Compression::Zstd,
        3 => Compression::Xz,
        _ => Compression::Bz2,
    };
    // xz is skipped because `lzma_rs` panics on some malformed streams (`backward_size + 1`
    // overflows in its footer check). `extract_compressed_tar` contains that with `catch_unwind`,
    // but `libfuzzer-sys` installs a panic hook that aborts before unwinding, so every mutation of
    // an xz seed would halt the run. `extract_xz_panic_is_contained` covers the guard.
    if matches!(compression, Compression::Xz) {
        return;
    }

    let strip = PREFIXES[usize::from(control[1] % 4)].map(str::to_owned);

    // Sandbox under the fuzz target dir rather than `/tmp`: hard links cannot cross devices. A tar
    // hardlink target is resolved against the process CWD by `tar::Entry::unpack`, which is the
    // crate root here, so a `/tmp` destination on another mount turns every inode escape into a
    // silent EXDEV instead of a finding.
    let sandbox = match tempfile::tempdir_in("fuzz/target") {
        Ok(d) => d,
        // Before the first build there is no fuzz/target.
        Err(_) => match tempfile::tempdir() {
            Ok(d) => d,
            Err(_) => return,
        },
    };
    let dest = sandbox.path().join("dest");
    if std::fs::create_dir(&dest).is_err() {
        return;
    }

    // A file outside the destination on the same device: nothing inside may share its inode.
    let sentinel = sandbox.path().join("sentinel");
    if std::fs::write(&sentinel, b"sentinel").is_err() {
        return;
    }
    let Ok(sentinel_meta) = std::fs::metadata(&sentinel) else {
        return;
    };

    let _ = extract_compressed_tar(body, compression, &dest, strip.as_ref());

    // A partial extraction on the error path must obey containment too.
    assert_contained(&dest);
    assert_no_inode_escape(&dest, &sentinel_meta);
});

/// Fails if anything extracted shares an inode with a file outside the destination.
///
/// [`assert_contained`] is a path oracle and cannot see this: a hardlink's path is inside the tree,
/// and the escape is by identity. `tar::Entry::unpack` validates a hardlink target only when given
/// a `target_base`, which a per-entry call does not supply, so a relative target resolves against
/// the process CWD.
fn assert_no_inode_escape(root: &Path, sentinel: &std::fs::Metadata) {
    use std::os::unix::fs::MetadataExt;

    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_symlink() {
                continue; // assert_contained's job
            }
            if kind.is_dir() {
                stack.push(path);
                continue;
            }
            let Ok(meta) = std::fs::metadata(&path) else {
                continue;
            };
            assert!(
                !(meta.ino() == sentinel.ino() && meta.dev() == sentinel.dev()),
                "inode escape: {} is a hardlink to a file outside the destination",
                path.display(),
            );
        }
    }
}

/// Walks the extracted tree and fails if any entry, including a symlink target, resolves outside
/// `root`. Symlinks are checked without following them: a link pointing outside the root is itself
/// the escape.
fn assert_contained(root: &Path) {
    let Ok(canonical_root) = root.canonicalize() else {
        return;
    };

    // Seed from the canonical root: on macOS the tempdir `/var/folders/...` canonicalizes to
    // `/private/var/folders/...`, and descending from the non-canonical form makes `escapes()` fire
    // on in-tree symlinks.
    let mut stack = vec![canonical_root.clone()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(kind) = entry.file_type() else {
                continue;
            };

            if kind.is_symlink() {
                if let Ok(target) = std::fs::read_link(&path) {
                    let resolved = if target.is_absolute() {
                        target
                    } else {
                        dir.join(target)
                    };
                    // Lexical, not canonical: the target may not exist, and canonicalize() would
                    // follow the very link being judged.
                    assert!(
                        !escapes(&resolved, &canonical_root),
                        "symlink {} points outside root: {}",
                        path.display(),
                        resolved.display(),
                    );
                }
                continue;
            }

            if let Ok(real) = path.canonicalize() {
                assert!(
                    real.starts_with(&canonical_root),
                    "extracted entry escaped root: {}",
                    real.display(),
                );
            }

            if kind.is_dir() {
                stack.push(path);
            }
        }
    }
}

/// Lexically normalizes `path` (resolving `..` without touching the
/// filesystem) and reports whether it leaves `root`.
fn escapes(path: &Path, root: &Path) -> bool {
    use std::path::{Component, PathBuf};

    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    !out.starts_with(root)
}
