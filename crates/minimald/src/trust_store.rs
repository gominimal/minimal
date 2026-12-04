//! The one writer of the CAs a box trusts (BEP-011): the box's
//! `trusted_cas`, then the `infrastructure_cas` its host added, written into
//! the trust store of the box's rootfs in one pass. The same writer adds a
//! box's `trusted_cas` to a microVM's own trust store, at the rootfs `/`.
//!
//! A store gets, for each certificate, once whatever list names it:
//!
//! - its own file, `minimal-box-ca-<16 hex digits of its SHA-256>.pem`, in
//!   [`BOX_CA_DIR`], with a link `<subject hash>.<n>` to it, the name
//!   OpenSSL looks a certificate up by in a hashed directory;
//! - its place in the combined file [`BOX_CAS`], which holds every added
//!   certificate, for `NODE_EXTRA_CA_CERTS`;
//! - its place in the CA bundle at [`BOX_CA_BUNDLE`], the bundle the store
//!   already holds with the certificate appended. A store with no bundle
//!   gets none: a bundle with the added CAs alone would replace the public
//!   roots for a tool that reads it.
//!
//! Every write adds, and none removes: a certificate already in a file is
//! not written again, so a second pass with the same list changes nothing.
//!
//! [`BOX_CA_DIR`]: crate::box_runtime::BOX_CA_DIR
//! [`BOX_CAS`]: crate::box_runtime::BOX_CAS
//! [`BOX_CA_BUNDLE`]: crate::box_runtime::BOX_CA_BUNDLE

use std::path::{Path, PathBuf};

use sha2::{Digest as _, Sha256};

/// What [`install_trust_cas`] wrote into a trust store.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct TrustInstall {
    /// The name of each certificate's link in the hashed directory, in the
    /// order of the certificates, each certificate once.
    pub(crate) links: Vec<String>,
    /// Whether the store has a CA bundle with the certificates in it. False
    /// when the store has no bundle, so it still has none.
    pub(crate) bundle: bool,
}

/// Adds each certificate of `pems`, PEM-encoded, to the trust store of the
/// rootfs at `rootfs`, as the module says. A certificate that two items
/// name is written once.
///
/// The rootfs of a box is hardlinked from the package store, so a file it
/// holds can be the store's own. Each file is written as a new file in
/// place of the one it replaces, and never through it, so no other box
/// built from the same packages sees the certificates. A link in the rootfs
/// resolves inside the rootfs, never on the daemon's side.
///
/// # Errors
///
/// `InvalidData` when an item is not one certificate block, before anything
/// is written; the error of a read or write of the store otherwise.
pub(crate) fn install_trust_cas(rootfs: &Path, pems: &[String]) -> std::io::Result<TrustInstall> {
    use crate::box_runtime::{BOX_CA_BUNDLE, BOX_CA_DIR, BOX_CAS};
    // Only the one certificate block of each item reaches the store: text
    // around it, or a second block, would add trust no check read.
    let mut certs: Vec<(Vec<u8>, u32)> = Vec::new();
    for pem in pems {
        let der = certificate_block(pem)
            .and_then(certificate_der)
            .filter(|der| !der.is_empty())
            .ok_or_else(not_a_certificate)?;
        let hash = openssl_hash::subject_hash(&der).ok_or_else(not_a_certificate)?;
        if !certs.iter().any(|(seen, _)| *seen == der) {
            certs.push((der, hash));
        }
    }
    if certs.is_empty() {
        return Ok(TrustInstall::default());
    }
    let ders: Vec<&[u8]> = certs.iter().map(|(der, _)| der.as_slice()).collect();

    let dir = resolve_in_rootfs(rootfs, Path::new(BOX_CA_DIR), true)?
        .expect("a created directory resolves");
    // The files below are read only as regular files at their own names: a
    // link a package ships there would otherwise lead the read to a file
    // on the daemon's side, and its bytes into the box.
    let combined = dir.join(file_name(BOX_CAS));
    let held = read_regular(&combined)?.unwrap_or_default();
    if let Some(added) = with_missing(held, &ders) {
        replace_file(&combined, &added)?;
    }

    // The bundle path resolves inside the rootfs, so a link the packages
    // ship there leads to the rootfs's own file.
    let shipped = match resolve_in_rootfs(rootfs, Path::new(BOX_CA_BUNDLE), false)? {
        Some(path) => read_regular(&path)?,
        None => None,
    };
    let bundle = match shipped {
        Some(held) => {
            // Read once, and written once with every certificate it lacks.
            if let Some(added) = with_missing(held, &ders) {
                replace_file(&dir.join(file_name(BOX_CA_BUNDLE)), &added)?;
            }
            true
        }
        None => false,
    };

    let mut links = Vec::with_capacity(certs.len());
    for (der, hash) in &certs {
        let name = single_file_name(der);
        let path = dir.join(&name);
        let text = mfile::trusted_ca::canonical_pem(der);
        if read_regular(&path)?.as_deref() != Some(text.as_bytes()) {
            replace_file(&path, text.as_bytes())?;
        }
        links.push(link_by_hash(&dir, *hash, &name)?);
    }
    Ok(TrustInstall { links, bundle })
}

/// The error of an item that is not one certificate.
fn not_a_certificate() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "a CA the box trusts is not a valid certificate",
    )
}

/// The file name of the store path `path`.
fn file_name(path: &str) -> std::ffi::OsString {
    Path::new(path)
        .file_name()
        .expect("a trust-store path names a file")
        .to_owned()
}

/// The name of the file that holds the certificate `der` alone:
/// `minimal-box-ca-` and the first 16 hex digits of its SHA-256.
fn single_file_name(der: &[u8]) -> String {
    let digest = Sha256::digest(der);
    let hex: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
    format!("minimal-box-ca-{hex}.pem")
}

/// The link `<hash>.<n>` in `dir` to the file `target`: the one that
/// already points at it, or else the first free `n`, as `c_rehash`
/// numbers a collision with a certificate of the same subject hash.
fn link_by_hash(dir: &Path, hash: u32, target: &str) -> std::io::Result<String> {
    for n in 0u32.. {
        let name = format!("{hash:08x}.{n}");
        let link = dir.join(&name);
        match std::fs::symlink_metadata(&link) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::os::unix::fs::symlink(target, &link)?;
                return Ok(name);
            }
            Err(e) => return Err(e),
            Ok(_) if std::fs::read_link(&link).is_ok_and(|to| to == Path::new(target)) => {
                return Ok(name);
            }
            Ok(_) => {}
        }
    }
    unreachable!("a directory cannot hold a link for every suffix")
}

/// `held`, the bytes of a PEM file, with each certificate of `ders` it
/// does not hold appended in canonical PEM. `None` when it holds them all.
fn with_missing(mut held: Vec<u8>, ders: &[&[u8]]) -> Option<Vec<u8>> {
    let present = certificate_ders(&String::from_utf8_lossy(&held));
    let missing: Vec<&[u8]> = ders
        .iter()
        .copied()
        .filter(|der| !present.iter().any(|p| p.as_slice() == *der))
        .collect();
    if missing.is_empty() {
        return None;
    }
    if !held.is_empty() && !held.ends_with(b"\n") {
        held.push(b'\n');
    }
    for der in missing {
        held.extend_from_slice(mfile::trusted_ca::canonical_pem(der).as_bytes());
    }
    Some(held)
}

/// The DER of each certificate block of `text`, in order. A block whose
/// body is not base64 is left out.
fn certificate_ders(text: &str) -> Vec<Vec<u8>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut out = Vec::new();
    let mut rest = text;
    while let Some((_, after)) = rest.split_once(BEGIN) {
        let Some((body, tail)) = after.split_once(END) else {
            break;
        };
        if let Some(der) = openssl_hash::base64_decode(body) {
            out.push(der);
        }
        rest = tail;
    }
    out
}

/// Serializes the additions to the microVM's own trust store: concurrent
/// creates read, append and replace the same bundle.
static VM_STORE: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Adds `pems`, a box's `trusted_cas`, to the trust store of the system
/// whose root is `root`: the microVM's own store, at `/`, so the daemon's
/// fetches for the box, and every process that reads the system store,
/// trust them from their next connection. One addition at a time, for the
/// whole process. Additive and idempotent, as the module says; nothing is
/// ever removed.
///
/// # Errors
///
/// As [`install_trust_cas`].
pub(crate) fn add_to_system_store(root: &Path, pems: &[String]) -> std::io::Result<TrustInstall> {
    let _one_at_a_time = VM_STORE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    install_trust_cas(root, pems)
}

/// How deep [`copy_dereferenced`] goes into directories below the one it
/// copies, so a link that leads back up cannot make it copy forever.
const COPY_DEPTH: usize = 8;

/// Copies each file of the directory `from` into `to`, which it creates,
/// following every link, so `to` holds plain files a later write can
/// replace. A directory is copied the same way, its files and directories
/// with it, down to [`COPY_DEPTH`] levels, so a tool that reads a
/// directory of the store (`java/cacerts`, say) still finds it. A link that
/// leads nowhere, and anything that is neither a file nor a directory, is
/// left out. Returns how many files it copied.
///
/// # Errors
///
/// The error of a read of `from` or a write into `to`.
pub(crate) fn copy_dereferenced(from: &Path, to: &Path) -> std::io::Result<usize> {
    copy_dereferenced_to_depth(from, to, COPY_DEPTH)
}

/// [`copy_dereferenced`], into at most `depth` more directory levels.
fn copy_dereferenced_to_depth(from: &Path, to: &Path, depth: usize) -> std::io::Result<usize> {
    std::fs::create_dir_all(to)?;
    let mut copied = 0;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let path = entry.path();
        match std::fs::metadata(&path) {
            Ok(meta) if meta.is_file() => {
                std::fs::copy(&path, to.join(entry.file_name()))?;
                copied += 1;
            }
            Ok(meta) if meta.is_dir() && depth > 0 => {
                copied +=
                    copy_dereferenced_to_depth(&path, &to.join(entry.file_name()), depth - 1)?;
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(copied)
}

/// Whether the packages in `layers`, the directories a box's rootfs is
/// built from, ship a CA bundle at [`BOX_CA_BUNDLE`]. Read before the
/// rootfs exists, because the box's variables are fixed when it is built.
/// A link resolves inside the layer that holds it. A bundle that the store
/// write would not read, one that is not a regular file or is over 16 MiB,
/// counts as none, so the bundle variables never name a bundle that holds
/// no added CA.
///
/// [`BOX_CA_BUNDLE`]: crate::box_runtime::BOX_CA_BUNDLE
pub(crate) fn layers_ship_ca_bundle<'a>(layers: impl IntoIterator<Item = &'a Path>) -> bool {
    let bundle = Path::new(crate::box_runtime::BOX_CA_BUNDLE);
    layers.into_iter().any(|layer| {
        resolve_in_rootfs(layer, bundle, false)
            .ok()
            .flatten()
            .is_some_and(|path| read_regular(&path).is_ok_and(|held| held.is_some()))
    })
}

/// Writes `bytes` to `path` as a new file, in place of what `path` held. A
/// hardlink to the package store, or a link to another file, loses only
/// its name in this rootfs, and its target stays unchanged.
///
/// The new file is written whole under a temporary name in the same
/// directory and then renamed over `path`, so a process that reads `path`
/// meanwhile, in a store other processes share, reads the old file or the
/// new one, never no file or half of one.
fn replace_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let name = path
        .file_name()
        .ok_or_else(|| std::io::Error::other("a trust-store path names a file"))?;
    let mut temp_name = std::ffi::OsString::from(".");
    temp_name.push(name);
    temp_name.push(format!(
        ".minimal-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let temp = path.with_file_name(temp_name);
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&temp)
        .and_then(|mut file| file.write_all(bytes));
    let renamed = written.and_then(|()| std::fs::rename(&temp, path));
    if renamed.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    renamed
}

/// The largest file [`read_regular`] reads. A CA bundle is a few hundred
/// kilobytes.
const MAX_STORE_FILE: u64 = 16 * 1024 * 1024;

/// The bytes of the regular file at `path`, never following a link at
/// `path` itself. `None` when there is no file there, or what is there is
/// a link, a directory, a device, a FIFO or larger than
/// [`MAX_STORE_FILE`]: none of those is a file of the store, and the
/// caller writes a file of its own in its place. The file is opened without
/// blocking, so a FIFO cannot stall the read.
///
/// # Errors
///
/// The error of a read that fails otherwise.
fn read_regular(path: &Path) -> std::io::Result<Option<Vec<u8>>> {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    // A device is never opened: opening one can act on it.
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => return Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    }
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        // ELOOP: the name is a link.
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::ENXIO) => return Ok(None),
        Err(e) => return Err(e),
    };
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > MAX_STORE_FILE {
        return Ok(None);
    }
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(MAX_STORE_FILE + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_STORE_FILE {
        return Ok(None);
    }
    Ok(Some(bytes))
}

/// Resolves the box path `box_path` to its file on the daemon's side of
/// `rootfs`, as the box sees it: every link resolves inside `rootfs`, and a
/// `..` stops at its root. A missing component is created as a directory
/// when `create` is true. Otherwise the path resolves to `None`.
fn resolve_in_rootfs(
    rootfs: &Path,
    box_path: &Path,
    create: bool,
) -> std::io::Result<Option<PathBuf>> {
    use std::path::Component;
    fn push_components(stack: &mut Vec<std::ffi::OsString>, path: &Path) {
        for component in path.components().rev() {
            match component {
                Component::Normal(name) => stack.push(name.to_owned()),
                Component::ParentDir => stack.push("..".into()),
                Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
            }
        }
    }
    let mut stack = Vec::new();
    push_components(&mut stack, box_path);
    let mut current = rootfs.to_path_buf();
    let mut hops = 0u32;
    while let Some(name) = stack.pop() {
        if name == ".." {
            if current != rootfs {
                current.pop();
            }
            continue;
        }
        let next = current.join(&name);
        match std::fs::symlink_metadata(&next) {
            Ok(meta) if meta.file_type().is_symlink() => {
                hops += 1;
                if hops > 40 {
                    return Err(std::io::Error::other(format!(
                        "too many links in {} inside the box",
                        box_path.display()
                    )));
                }
                let target = std::fs::read_link(&next)?;
                if target.is_absolute() {
                    current = rootfs.to_path_buf();
                }
                push_components(&mut stack, &target);
            }
            Ok(_) => current = next,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && create => {
                std::fs::create_dir(&next)?;
                current = next;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        }
    }
    Ok(Some(current))
}

/// The text of the one certificate block in `pem`, from its `BEGIN` line
/// through its `END` line, or `None` when `pem` holds no block or more
/// than one.
fn certificate_block(pem: &str) -> Option<&str> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    if pem.matches(BEGIN).count() != 1 {
        return None;
    }
    let start = pem.find(BEGIN)?;
    let end = start + pem[start..].find(END)? + END.len();
    Some(&pem[start..end])
}

/// Whether `pem` holds exactly one certificate block with a base64 body
/// that is not empty. The create gate of a brokered secret reads this
/// (BOX-081), so an empty or malformed value does not count as the
/// proxy's root certificate.
pub(crate) fn is_one_certificate(pem: &str) -> bool {
    certificate_block(pem)
        .and_then(certificate_der)
        .is_some_and(|der| !der.is_empty())
}

/// The DER bytes of the first certificate in `pem`, or `None` when `pem`
/// holds no certificate block or its body is not base64.
fn certificate_der(pem: &str) -> Option<Vec<u8>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let body = pem.split_once(BEGIN)?.1.split_once(END)?.0;
    openssl_hash::base64_decode(body)
}

/// The pieces of OpenSSL's hashed-directory lookup that [`install_trust_cas`]
/// needs: the subject hash of a certificate, as `openssl x509 -subject_hash`
/// prints it. The hash is SHA-1 over OpenSSL's canonical form of the
/// subject (each string value lowercased, whitespace collapsed and
/// re-encoded as UTF8String), which no X.509 crate in the tree computes, so
/// the reading is local and small. A hash it gets wrong names a link that
/// OpenSSL never opens; the bundle still holds the CA.
mod openssl_hash {
    /// One DER element: its tag, its content, and the bytes after it.
    fn element(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
        let (&tag, rest) = input.split_first()?;
        if tag & 0x1f == 0x1f {
            return None;
        }
        let (&first, rest) = rest.split_first()?;
        let (len, rest) = if first < 0x80 {
            (usize::from(first), rest)
        } else {
            let count = usize::from(first & 0x7f);
            if count == 0 || count > 4 || rest.len() < count {
                return None;
            }
            let (bytes, rest) = rest.split_at(count);
            (
                bytes
                    .iter()
                    .fold(0usize, |len, &b| (len << 8) | usize::from(b)),
                rest,
            )
        };
        if rest.len() < len {
            return None;
        }
        let (content, rest) = rest.split_at(len);
        Some((tag, content, rest))
    }

    /// The DER encoding of one element with `tag` and `content`.
    fn encode(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = content.len();
        if len < 0x80 {
            out.push(u8::try_from(len).expect("checked above"));
        } else {
            let bytes: Vec<u8> = len
                .to_be_bytes()
                .into_iter()
                .skip_while(|&b| b == 0)
                .collect();
            out.push(0x80 | u8::try_from(bytes.len()).expect("a length has at most 8 bytes"));
            out.extend(bytes);
        }
        out.extend_from_slice(content);
        out
    }

    /// The content of the certificate's subject `Name`.
    fn subject(der: &[u8]) -> Option<&[u8]> {
        const SEQUENCE: u8 = 0x30;
        let (SEQUENCE, certificate, _) = element(der)? else {
            return None;
        };
        let (SEQUENCE, tbs, _) = element(certificate)? else {
            return None;
        };
        let mut rest = tbs;
        // The explicit version is optional; then the serial, the signature
        // algorithm, the issuer and the validity come before the subject.
        if rest.first() == Some(&0xa0) {
            rest = element(rest)?.2;
        }
        for _ in 0..4 {
            rest = element(rest)?.2;
        }
        let (SEQUENCE, subject, _) = element(rest)? else {
            return None;
        };
        Some(subject)
    }

    /// An attribute value in OpenSSL's canonical form: a string type is
    /// re-encoded as a `UTF8String` with ASCII letters lowercased, leading
    /// and trailing whitespace removed and each inner run of whitespace
    /// made one space. Any other type keeps its encoding.
    fn canonical_value(tag: u8, content: &[u8], whole: &[u8]) -> Option<Vec<u8>> {
        let text: String = match tag {
            // UTF8String
            0x0c => std::str::from_utf8(content).ok()?.to_string(),
            // BMPString
            0x1e => content
                .chunks(2)
                .map(|c| match c {
                    [hi, lo] => char::from_u32(u32::from(u16::from_be_bytes([*hi, *lo]))),
                    _ => None,
                })
                .collect::<Option<String>>()?,
            // UniversalString
            0x1c => content
                .chunks(4)
                .map(|c| {
                    <[u8; 4]>::try_from(c)
                        .ok()
                        .and_then(|b| char::from_u32(u32::from_be_bytes(b)))
                })
                .collect::<Option<String>>()?,
            // PrintableString, T61String, IA5String, VisibleString: one
            // byte for one character.
            0x13 | 0x14 | 0x16 | 0x1a => content.iter().map(|&b| char::from(b)).collect(),
            _ => return Some(whole.to_vec()),
        };
        let space = |b: &u8| matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r');
        let bytes = text.as_bytes();
        let start = bytes.iter().position(|b| !space(b)).unwrap_or(bytes.len());
        let end = bytes
            .iter()
            .rposition(|b| !space(b))
            .map_or(start, |i| i + 1);
        let mut out = Vec::with_capacity(end - start);
        let mut in_space = false;
        for b in &bytes[start..end] {
            if space(b) {
                if !in_space {
                    out.push(b' ');
                }
                in_space = true;
            } else {
                out.push(b.to_ascii_lowercase());
                in_space = false;
            }
        }
        Some(encode(0x0c, &out))
    }

    /// The canonical encoding of a subject's content, as OpenSSL hashes it:
    /// each relative distinguished name as a DER `SET` of canonical
    /// attributes, in order, with no outer `SEQUENCE`.
    fn canonical_name(mut name: &[u8]) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        while !name.is_empty() {
            let (0x31, mut set, rest) = element(name)? else {
                return None;
            };
            name = rest;
            let mut attributes = Vec::new();
            while !set.is_empty() {
                let (0x30, attribute, rest) = element(set)? else {
                    return None;
                };
                set = rest;
                let (0x06, _, value) = element(attribute)? else {
                    return None;
                };
                let oid = &attribute[..attribute.len() - value.len()];
                let (tag, content, tail) = element(value)?;
                if !tail.is_empty() {
                    return None;
                }
                let mut encoded = oid.to_vec();
                encoded.extend(canonical_value(tag, content, value)?);
                attributes.push(encode(0x30, &encoded));
            }
            // DER orders a SET OF by its members' encodings.
            attributes.sort();
            out.extend(encode(0x31, &attributes.concat()));
        }
        Some(out)
    }

    /// The subject hash of the DER certificate `der`: the first four bytes
    /// of the SHA-1 of its canonical subject, read little-endian. `None`
    /// when `der` is not a certificate this can read.
    pub(super) fn subject_hash(der: &[u8]) -> Option<u32> {
        let digest = sha1(&canonical_name(subject(der)?)?);
        Some(u32::from_le_bytes([
            digest[0], digest[1], digest[2], digest[3],
        ]))
    }

    /// SHA-1 (FIPS 180-4). Used only to name a link, never to check one.
    fn sha1(data: &[u8]) -> [u8; 20] {
        let mut h: [u32; 5] = [
            0x6745_2301,
            0xefcd_ab89,
            0x98ba_dcfe,
            0x1032_5476,
            0xc3d2_e1f0,
        ];
        let mut message = data.to_vec();
        let bits = u64::try_from(data.len()).expect("a length fits in 64 bits") * 8;
        message.push(0x80);
        while message.len() % 64 != 56 {
            message.push(0);
        }
        message.extend(bits.to_be_bytes());
        for block in message.chunks(64) {
            let mut w = [0u32; 80];
            for (i, word) in block.chunks(4).enumerate() {
                w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
            }
            for i in 16..80 {
                w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
            }
            let [mut a, mut b, mut c, mut d, mut e] = h;
            for (i, word) in w.iter().enumerate() {
                let (f, k) = match i {
                    0..=19 => ((b & c) | (!b & d), 0x5a82_7999),
                    20..=39 => (b ^ c ^ d, 0x6ed9_eba1),
                    40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                    _ => (b ^ c ^ d, 0xca62_c1d6),
                };
                let t = a
                    .rotate_left(5)
                    .wrapping_add(f)
                    .wrapping_add(e)
                    .wrapping_add(k)
                    .wrapping_add(*word);
                e = d;
                d = c;
                c = b.rotate_left(30);
                b = a;
                a = t;
            }
            for (state, value) in h.iter_mut().zip([a, b, c, d, e]) {
                *state = state.wrapping_add(value);
            }
        }
        let mut out = [0u8; 20];
        for (chunk, word) in out.chunks_mut(4).zip(h) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    /// Standard base64, padding optional, whitespace ignored. `None` for
    /// any other character.
    pub(super) fn base64_decode(text: &str) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        let mut acc = 0u32;
        let mut bits = 0u32;
        for b in text.bytes() {
            let value = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                b'=' => break,
                b' ' | b'\t' | b'\r' | b'\n' => continue,
                _ => return None,
            };
            acc = (acc << 6) | u32::from(value);
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push(u8::try_from((acc >> bits) & 0xff).expect("masked to a byte"));
            }
        }
        Some(out)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn sha1_matches_the_standard_vectors() {
            assert_eq!(
                hex::encode(sha1(b"abc")),
                "a9993e364706816aba3e25717850c26c9cd0d89d"
            );
            assert_eq!(
                hex::encode(sha1(b"")),
                "da39a3ee5e6b4b0d3255bfef95601890afd80709"
            );
            assert_eq!(
                hex::encode(sha1(
                    b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
                )),
                "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
            );
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const ROOT_FIXTURE: &str = "-----BEGIN CERTIFICATE-----
MIIB6TCCAY+gAwIBAgIUKEyk5XE1f8EVhMjyqFOVAARndXswCgYIKoZIzj0EAwIw
OzEQMA4GA1UECgwHTWluaW1hbDEnMCUGA1UEAwweTWluaW1hbCBCb3ggRWdyZXNz
IFByb3h5ICBSb290MB4XDTI2MTAyMjIzNDU1NFoXDTM2MTAxOTIzNDU1NFowOzEQ
MA4GA1UECgwHTWluaW1hbDEnMCUGA1UEAwweTWluaW1hbCBCb3ggRWdyZXNzIFBy
b3h5ICBSb290MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAExUC2b3xiCEX0LCqy
sX0SMiHE0w+BRLrWRcgXH3TYrLnnvIODSgyYXivXAf938svi3if2u9dz4vLa2xFe
7A9aLKNxMG8wHQYDVR0OBBYEFIgMZA34w+lLInVQsCRYuhrFh28UMB8GA1UdIwQY
MBaAFIgMZA34w+lLInVQsCRYuhrFh28UMA8GA1UdEwEB/wQFMAMBAf8wHAYDVR0e
AQH/BBIwEKAOMAyCCmdpdGh1Yi5jb20wCgYIKoZIzj0EAwIDSAAwRQIgHh0/64gR
ThgYRM6y+810FiKt1tE5xHpfzExZsodENtECIQD0rmeyrbOA0ieA96kOppfKC0hK
HXlvsoVB14bgb2892g==
-----END CERTIFICATE-----\n";
    pub(crate) const ROOT_FIXTURE_HASH: u32 = 0x75ba_e43c;
    pub(crate) const ROOT_FIXTURE_MIXED: &str = "-----BEGIN CERTIFICATE-----
MIIB3jCCAYWgAwIBAgIUJTs63lHvmaKP6+0zeiJcEqmcMEcwCgYIKoZIzj0EAwIw
RTELMAkGA1UEBhMCVVMxGDAWBgNVBAoMDyAgTWluaW1hbHRDb3JwIDEcMAsGA1UE
AwwEUm9vdDANBgNVBAsMBkVncmVzczAeFw0yNjEwMjIyMzQ2MDFaFw0zNjEwMTky
MzQ2MDFaMEUxCzAJBgNVBAYTAlVTMRgwFgYDVQQKDA8gIE1pbmltYWx0Q29ycCAx
HDALBgNVBAMMBFJvb3QwDQYDVQQLDAZFZ3Jlc3MwWTATBgcqhkjOPQIBBggqhkjO
PQMBBwNCAAT2BZlyD4iot8ZEN8nWDeFUrSTPNjWVnwvTKXVQ9pSNBooOKADDTelx
i3DPaOjeBqN4rbdyBsezCfBTN0Zbq7Vno1MwUTAdBgNVHQ4EFgQU1qntUuFHdvTi
EaXbONzaxV3n8VQwHwYDVR0jBBgwFoAU1qntUuFHdvTiEaXbONzaxV3n8VQwDwYD
VR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNHADBEAiAdxfdz9bZjCvywfPZdGrNy
5AtB0aBLEzU4X+WJQNBCOQIgHA2qJyucOi4ZJc3KkPluYSaqzqvgMfalICgLj9mo
06M=
-----END CERTIFICATE-----\n";
    pub(crate) const ROOT_FIXTURE_MIXED_HASH: u32 = 0x1313_be68;

    /// Subject `C=DE, O=Größe  Ünïcode GmbH, CN=Wurzel Ä`, UTF8String
    /// values with non-ASCII letters and a doubled space.
    const NON_ASCII: &str = "-----BEGIN CERTIFICATE-----
MIIB6zCCAZGgAwIBAgIUZg7HuROZkUY/vrE1CxVQ6DdxgZgwCgYIKoZIzj0EAwIw
QzELMAkGA1UEBhMCREUxIDAeBgNVBAoMF0dyw7bDn2UgIMOcbsOvY29kZSBHbWJI
MRIwEAYDVQQDDAlXdXJ6ZWwgw4QwHhcNMjYxMjA0MDMyOTUxWhcNMzYxMjAxMDMy
OTUxWjBDMQswCQYDVQQGEwJERTEgMB4GA1UECgwXR3LDtsOfZSAgw5xuw69jb2Rl
IEdtYkgxEjAQBgNVBAMMCVd1cnplbCDDhDBZMBMGByqGSM49AgEGCCqGSM49AwEH
A0IABC0CQDbJUQhE/9vfv+/9idiQr0I2hrJLulRdthoU+ylRmbHaDPZLToJvy7OQ
5VArpVjXLEd+S9N11J1y/z/A1XujYzBhMB0GA1UdDgQWBBTeE95TUmmltqzbDkXm
wYEvrMlqCDAfBgNVHSMEGDAWgBTeE95TUmmltqzbDkXmwYEvrMlqCDAPBgNVHRMB
Af8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAKBggqhkjOPQQDAgNIADBFAiEAuced
gPrVJhg7WL63lT+VtBaKxPcFDI2FEWw2qIVFLUUCICYJqbBXToFkJDsgpSjNTc+H
F//p2mrVAok5gIfCau3V
-----END CERTIFICATE-----\n";
    /// Subject `O=Multi Corp, CN=Root+OU=Egress Team`, whose second RDN
    /// holds two values.
    const MULTI_VALUED: &str = "-----BEGIN CERTIFICATE-----
MIIB1TCCAXugAwIBAgIUOE9ICdyeNqRJhlS7Eoaqa1X6MwYwCgYIKoZIzj0EAwIw
ODETMBEGA1UECgwKTXVsdGkgQ29ycDEhMAsGA1UEAwwEUm9vdDASBgNVBAsMC0Vn
cmVzcyBUZWFtMB4XDTI2MTIwNDAzMjk1MVoXDTM2MTIwMTAzMjk1MVowODETMBEG
A1UECgwKTXVsdGkgQ29ycDEhMAsGA1UEAwwEUm9vdDASBgNVBAsMC0VncmVzcyBU
ZWFtMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEns4gr7pWmAQWrdiW2BHwO7yT
0u0uwjjRHoj4RXAqlE4yKHzuHQSjFQwGbREshVjR1uNmMPjNd01iui3FHA2a8KNj
MGEwHQYDVR0OBBYEFOTFLChiMScgZaK60IB6HLtMH/QbMB8GA1UdIwQYMBaAFOTF
LChiMScgZaK60IB6HLtMH/QbMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQD
AgEGMAoGCCqGSM49BAMCA0gAMEUCIQDbhCWAar2xMywzx+i1dbLTyzlQ0SySCvQV
5HjUOZy5EAIgEk25JgB7UFw5TwcBj/13nOqo3BIbR6PP+MyA5PfHGJk=
-----END CERTIFICATE-----\n";

    /// Each hash is what `openssl x509 -subject_hash` (OpenSSL 3.0)
    /// prints for the certificate.
    #[test]
    fn subject_hash_matches_openssl() {
        for (pem, hash) in [
            (ROOT_FIXTURE, ROOT_FIXTURE_HASH),
            (ROOT_FIXTURE_MIXED, ROOT_FIXTURE_MIXED_HASH),
            (NON_ASCII, 0x2e63_d26b),
            (MULTI_VALUED, 0xe927_65e5),
        ] {
            let der = certificate_der(pem).expect("a PEM certificate");
            assert_eq!(openssl_hash::subject_hash(&der), Some(hash), "{pem}");
        }
        assert_eq!(certificate_der("not a certificate"), None);
    }

    fn pems(items: &[&str]) -> Vec<String> {
        items.iter().map(|pem| (*pem).to_owned()).collect()
    }

    /// The name of the file that holds `pem` alone.
    fn single(pem: &str) -> String {
        single_file_name(&certificate_der(pem).unwrap())
    }

    /// Every entry of `dir`, with the target of each link, in name order.
    fn listing(dir: &Path) -> Vec<(String, Option<PathBuf>)> {
        let mut out: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                (
                    e.file_name().to_string_lossy().into_owned(),
                    std::fs::read_link(e.path()).ok(),
                )
            })
            .collect();
        out.sort();
        out
    }

    /// BEP-011: the CA lands in the box's own bundle copy, its own file,
    /// the combined file and the hashed directory, and the package store's
    /// bundle keeps its bytes.
    #[test]
    fn a_ca_goes_into_the_box_copy_never_the_store() {
        let store = tempfile::tempdir().unwrap();
        let store_bundle = store.path().join("ca-certificates.crt");
        let system_roots = "-----BEGIN CERTIFICATE-----\nU1lTVEVN\n-----END CERTIFICATE-----";
        std::fs::write(&store_bundle, system_roots).unwrap();
        let rootfs = tempfile::tempdir().unwrap();
        let certs = rootfs.path().join("etc/ssl/certs");
        std::fs::create_dir_all(&certs).unwrap();
        std::fs::hard_link(&store_bundle, certs.join("ca-certificates.crt")).unwrap();
        // A system root that holds the same subject hash keeps its link.
        std::fs::write(certs.join("other.pem"), "other").unwrap();
        std::os::unix::fs::symlink("other.pem", certs.join("75bae43c.0")).unwrap();

        let installed = install_trust_cas(rootfs.path(), &pems(&[ROOT_FIXTURE])).unwrap();

        assert_eq!(
            installed,
            TrustInstall {
                links: vec!["75bae43c.1".to_string()],
                bundle: true
            }
        );
        assert!(layers_ship_ca_bundle([store.path(), rootfs.path()]));
        assert_eq!(
            std::fs::read_to_string(&store_bundle).unwrap(),
            system_roots
        );
        let bundle = std::fs::read_to_string(certs.join("ca-certificates.crt")).unwrap();
        assert_eq!(bundle, format!("{system_roots}\n{ROOT_FIXTURE}"));
        assert_eq!(
            std::fs::read_to_string(certs.join("minimal-box-cas.pem")).unwrap(),
            ROOT_FIXTURE
        );
        let single = single(ROOT_FIXTURE);
        assert!(
            single.starts_with("minimal-box-ca-") && single.len() == 35,
            "{single}"
        );
        assert_eq!(
            std::fs::read_to_string(certs.join(&single)).unwrap(),
            ROOT_FIXTURE
        );
        assert_eq!(
            std::fs::read_link(certs.join("75bae43c.1")).unwrap(),
            Path::new(&single)
        );
        assert_eq!(
            std::fs::read_link(certs.join("75bae43c.0")).unwrap(),
            Path::new("other.pem")
        );
    }

    /// A link or a FIFO a package ships at the name of the combined file or
    /// of a CA's own file is never read through: the daemon-side file it
    /// leads to stays out of the box and unchanged, the write does not
    /// block, and each name then holds a plain file of the CAs. No
    /// temporary file is left beside them.
    #[test]
    fn a_shipped_link_at_a_store_name_is_not_read() {
        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("secret");
        std::fs::write(&secret, "daemon secret\n").unwrap();
        let rootfs = tempfile::tempdir().unwrap();
        let certs = rootfs.path().join("etc/ssl/certs");
        std::fs::create_dir_all(&certs).unwrap();
        std::os::unix::fs::symlink(&secret, certs.join("minimal-box-cas.pem")).unwrap();
        let single = single(ROOT_FIXTURE);
        let fifo =
            std::ffi::CString::new(certs.join(&single).into_os_string().into_encoded_bytes())
                .unwrap();
        // SAFETY: a valid C path and a plain mode.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o644) }, 0);

        install_trust_cas(rootfs.path(), &pems(&[ROOT_FIXTURE])).unwrap();

        let combined = certs.join("minimal-box-cas.pem");
        assert!(!combined.is_symlink());
        assert_eq!(std::fs::read_to_string(&combined).unwrap(), ROOT_FIXTURE);
        assert_eq!(
            std::fs::read_to_string(certs.join(&single)).unwrap(),
            ROOT_FIXTURE
        );
        assert_eq!(std::fs::read_to_string(&secret).unwrap(), "daemon secret\n");
        assert!(
            listing(&certs)
                .iter()
                .all(|(name, _)| !name.starts_with('.')),
            "{:?}",
            listing(&certs)
        );
    }

    /// Several CAs, one named twice: each is written once, with a file and
    /// a link of its own, and the combined file and bundle hold each once,
    /// in order.
    #[test]
    fn several_cas_are_each_written_once() {
        let rootfs = tempfile::tempdir().unwrap();
        let certs = rootfs.path().join("etc/ssl/certs");
        std::fs::create_dir_all(&certs).unwrap();
        // The bundle already holds the second CA: it is not appended again.
        std::fs::write(certs.join("ca-certificates.crt"), ROOT_FIXTURE_MIXED).unwrap();

        let installed = install_trust_cas(
            rootfs.path(),
            &pems(&[ROOT_FIXTURE, ROOT_FIXTURE_MIXED, ROOT_FIXTURE]),
        )
        .unwrap();

        assert_eq!(
            installed,
            TrustInstall {
                links: vec!["75bae43c.0".to_string(), "1313be68.0".to_string()],
                bundle: true
            }
        );
        assert_eq!(
            std::fs::read_to_string(certs.join("minimal-box-cas.pem")).unwrap(),
            format!("{ROOT_FIXTURE}{ROOT_FIXTURE_MIXED}")
        );
        assert_eq!(
            std::fs::read_to_string(certs.join("ca-certificates.crt")).unwrap(),
            format!("{ROOT_FIXTURE_MIXED}{ROOT_FIXTURE}")
        );
        for (link, pem) in [
            ("75bae43c.0", ROOT_FIXTURE),
            ("1313be68.0", ROOT_FIXTURE_MIXED),
        ] {
            assert_eq!(
                std::fs::read_link(certs.join(link)).unwrap(),
                Path::new(&single(pem))
            );
            assert_eq!(std::fs::read_to_string(certs.join(link)).unwrap(), pem);
        }
    }

    /// The microVM's store: a second pass with the same CAs changes
    /// nothing, and a pass with another CA only adds it.
    #[test]
    fn the_system_store_writer_is_idempotent_and_additive() {
        let root = tempfile::tempdir().unwrap();
        let certs = root.path().join("etc/ssl/certs");
        std::fs::create_dir_all(&certs).unwrap();
        let system_roots = "-----BEGIN CERTIFICATE-----\nU1lTVEVN\n-----END CERTIFICATE-----\n";
        std::fs::write(certs.join("ca-certificates.crt"), system_roots).unwrap();

        let first = add_to_system_store(root.path(), &pems(&[ROOT_FIXTURE])).unwrap();
        let bundle = std::fs::read(certs.join("ca-certificates.crt")).unwrap();
        let entries = listing(&certs);
        let again = add_to_system_store(root.path(), &pems(&[ROOT_FIXTURE])).unwrap();

        assert_eq!(first, again);
        assert_eq!(
            std::fs::read(certs.join("ca-certificates.crt")).unwrap(),
            bundle
        );
        assert_eq!(listing(&certs), entries);

        add_to_system_store(root.path(), &pems(&[ROOT_FIXTURE_MIXED])).unwrap();
        assert_eq!(
            std::fs::read_to_string(certs.join("ca-certificates.crt")).unwrap(),
            format!("{system_roots}{ROOT_FIXTURE}{ROOT_FIXTURE_MIXED}")
        );
        assert_eq!(
            std::fs::read_to_string(certs.join("minimal-box-cas.pem")).unwrap(),
            format!("{ROOT_FIXTURE}{ROOT_FIXTURE_MIXED}")
        );
        assert_eq!(listing(&certs).len(), entries.len() + 2);
    }

    /// BEP-011: a link in the rootfs resolves inside the rootfs, so an
    /// absolute link never sends a write to the daemon's own `/etc`. With
    /// no bundle shipped, no bundle is written.
    #[test]
    fn a_ca_follows_links_inside_the_rootfs() {
        let rootfs = tempfile::tempdir().unwrap();
        let real = rootfs.path().join("etc/pki/tls/certs");
        std::fs::create_dir_all(&real).unwrap();
        std::os::unix::fs::symlink("/etc/pki/tls", rootfs.path().join("etc/ssl")).unwrap();

        assert!(!layers_ship_ca_bundle([rootfs.path()]));

        let installed = install_trust_cas(rootfs.path(), &pems(&[ROOT_FIXTURE])).unwrap();

        assert_eq!(
            installed,
            TrustInstall {
                links: vec!["75bae43c.0".to_string()],
                bundle: false
            }
        );
        assert!(
            !real.join("ca-certificates.crt").exists(),
            "with no system bundle the box gets no bundle"
        );
        assert_eq!(
            std::fs::read_to_string(real.join("minimal-box-cas.pem")).unwrap(),
            ROOT_FIXTURE
        );
        assert!(real.join("75bae43c.0").is_symlink());
    }

    #[test]
    fn an_item_that_is_not_a_certificate_is_refused_before_any_write() {
        let rootfs = tempfile::tempdir().unwrap();
        let error =
            install_trust_cas(rootfs.path(), &pems(&[ROOT_FIXTURE, "garbage"])).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(!rootfs.path().join("etc/ssl/certs").exists());
    }

    /// BEP-011: an item with a second certificate block is refused, so no
    /// trust anchor beyond the item's one reaches the box.
    #[test]
    fn an_item_with_two_blocks_is_refused() {
        let rootfs = tempfile::tempdir().unwrap();
        let two = format!("{ROOT_FIXTURE}{ROOT_FIXTURE_MIXED}");
        let error = install_trust_cas(rootfs.path(), &[two]).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(!rootfs.path().join("etc/ssl/certs").exists());
    }

    /// BEP-011: text around the one block never reaches the store.
    #[test]
    fn text_outside_the_block_is_dropped() {
        let rootfs = tempfile::tempdir().unwrap();
        let pem = format!("note before\n{ROOT_FIXTURE}trailing text\n");
        install_trust_cas(rootfs.path(), &[pem]).unwrap();
        let certs = rootfs.path().join("etc/ssl/certs");
        assert_eq!(
            std::fs::read_to_string(certs.join(single(ROOT_FIXTURE))).unwrap(),
            ROOT_FIXTURE
        );
        assert_eq!(
            std::fs::read_to_string(certs.join("minimal-box-cas.pem")).unwrap(),
            ROOT_FIXTURE
        );
    }

    #[test]
    fn no_ca_writes_nothing() {
        let rootfs = tempfile::tempdir().unwrap();
        assert_eq!(
            install_trust_cas(rootfs.path(), &[]).unwrap(),
            TrustInstall::default()
        );
        assert!(!rootfs.path().join("etc").exists());
    }

    /// The guest's boot copy of its store: every file, each link followed,
    /// as a plain file, and every directory with its files; a dangling
    /// link is left out.
    #[test]
    fn the_boot_copy_follows_links() {
        let from = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        std::fs::write(elsewhere.path().join("bundle"), "roots").unwrap();
        std::os::unix::fs::symlink(
            elsewhere.path().join("bundle"),
            from.path().join("ca-certificates.crt"),
        )
        .unwrap();
        std::fs::write(from.path().join("a.pem"), "a").unwrap();
        std::os::unix::fs::symlink("a.pem", from.path().join("12345678.0")).unwrap();
        std::os::unix::fs::symlink("missing.pem", from.path().join("87654321.0")).unwrap();
        std::fs::create_dir(from.path().join("java")).unwrap();
        std::fs::write(from.path().join("java").join("cacerts"), "keystore").unwrap();
        let to = tempfile::tempdir().unwrap();
        let to = to.path().join("certs");

        assert_eq!(copy_dereferenced(from.path(), &to).unwrap(), 4);

        let entries = listing(&to);
        assert_eq!(
            entries,
            vec![
                ("12345678.0".to_string(), None),
                ("a.pem".to_string(), None),
                ("ca-certificates.crt".to_string(), None),
                ("java".to_string(), None),
            ]
        );
        assert_eq!(
            std::fs::read_to_string(to.join("ca-certificates.crt")).unwrap(),
            "roots"
        );
        assert_eq!(
            std::fs::read_to_string(to.join("java").join("cacerts")).unwrap(),
            "keystore"
        );
    }

    /// A link that leads back up the store does not make the boot copy go
    /// on forever: it stops [`COPY_DEPTH`] levels down.
    #[test]
    fn the_boot_copy_stops_at_a_link_loop() {
        let from = tempfile::tempdir().unwrap();
        std::fs::write(from.path().join("a.pem"), "a").unwrap();
        std::os::unix::fs::symlink(".", from.path().join("again")).unwrap();
        let to = tempfile::tempdir().unwrap();

        let copied = copy_dereferenced(from.path(), &to.path().join("certs")).unwrap();

        assert_eq!(copied, COPY_DEPTH + 1);
    }
}
