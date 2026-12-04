//! The client's part of a box's `trusted_cas`: reading the `file` and
//! `keychain` items each layer names, and what `min` shows of the CAs a
//! box trusts.
//!
//! The expansion (`mfile::expand`) reads `pem` items itself and checks
//! every certificate. It asks [`HostCaResolver`] for the bytes of a `file`
//! or `keychain` item, so it does no I/O of its own.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use mfile::expand::{CaResolver, Layer, LoadoutLayer, Origin, TrustedCaResolver};
use mfile::trusted_ca::TrustedCaSource;

/// Where a project's `minimal.toml` is: the project root, and the
/// directory of the file, which a relative `file` item is relative to.
/// The file sits in the root, or in its `.minimal` directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProjectFile {
    /// The project root. A project's `file` item stays inside it.
    pub(crate) root: PathBuf,
    /// The directory that holds `minimal.toml`.
    pub(crate) dir: PathBuf,
}

impl ProjectFile {
    /// The `minimal.toml` of `start` or of the nearest directory above it
    /// that has one. `None` when none has.
    pub(crate) fn find(start: &Path) -> Option<Self> {
        start.ancestors().find_map(|dir| {
            // The `.minimal` directory is never a project root itself.
            let dot_dir = dir.file_name().is_some_and(|name| name == ".minimal");
            if !dot_dir && dir.join(mfile::MFILE_NAME).is_file() {
                return Some(Self {
                    root: dir.to_path_buf(),
                    dir: dir.to_path_buf(),
                });
            }
            let dot = dir.join(".minimal");
            dot.join(mfile::MFILE_NAME).is_file().then(|| Self {
                root: dir.to_path_buf(),
                dir: dot,
            })
        })
    }
}

/// Reads the `file` and `keychain` items of a box's `trusted_cas` from
/// this host: a file from disk, a name from the host's native store.
pub(crate) struct HostCaResolver {
    /// The project's `minimal.toml`, when the box has a project.
    project: Option<ProjectFile>,
    /// The file of each selected loadout, by name. `None` for a loadout
    /// that no file holds.
    loadouts: BTreeMap<String, Option<PathBuf>>,
    /// The home directory that a `~` in a path names.
    home: Option<PathBuf>,
    /// The host's native store.
    store: Arc<dyn bep::store::CertificateStore>,
}

impl HostCaResolver {
    /// A resolver for the project at `project` (any directory inside it)
    /// and the selected `loadouts`, over the host's native store.
    pub(crate) fn for_host(project: Option<&Path>, loadouts: &[LoadoutLayer]) -> Self {
        Self::new(
            project.and_then(ProjectFile::find),
            loadouts,
            std::env::home_dir(),
            Arc::new(bep::store::HostStore),
        )
    }

    /// A resolver with each of its parts given.
    pub(crate) fn new(
        project: Option<ProjectFile>,
        loadouts: &[LoadoutLayer],
        home: Option<PathBuf>,
        store: Arc<dyn bep::store::CertificateStore>,
    ) -> Self {
        Self {
            project,
            loadouts: loadouts
                .iter()
                .map(|l| (l.name.clone(), l.path.clone()))
                .collect(),
            home,
            store,
        }
    }

    /// The resolver as [`mfile::expand::Layers`] holds it.
    pub(crate) fn shared(self) -> CaResolver {
        CaResolver(Arc::new(self))
    }

    /// The path a `file` item of the layer `origin` names: `~` is the home
    /// directory, and a relative path is relative to the directory of the
    /// file that names it.
    fn path(&self, origin: &Origin, file: &str) -> Result<PathBuf, String> {
        if let Some(rest) = file.strip_prefix('~')
            && (rest.is_empty() || rest.starts_with('/'))
        {
            let home = self
                .home
                .as_ref()
                .ok_or_else(|| "this process has no home directory for `~`".to_owned())?;
            return Ok(home.join(rest.trim_start_matches('/')));
        }
        let path = Path::new(file);
        if path.is_absolute() {
            return Ok(path.to_path_buf());
        }
        let base = match origin.layer {
            Layer::Loadouts => {
                let name = origin.loadout.as_deref().unwrap_or_default();
                match self.loadouts.get(name) {
                    Some(Some(file)) => file.parent().map(Path::to_path_buf),
                    _ => {
                        return Err(format!(
                            "loadout {name} has no file, so the relative path has no \
                             directory to start from; write an absolute path"
                        ));
                    }
                }
            }
            Layer::ClientConfig => None,
            _ => self.project.as_ref().map(|p| p.dir.clone()),
        };
        base.map(|dir| dir.join(path)).ok_or_else(|| {
            "the relative path has no directory to start from; write an absolute path".to_owned()
        })
    }

    /// Reads the `file` item `file` of the layer `origin`. A project's
    /// item must stay inside the project root once every symlink is
    /// followed.
    fn read_file(&self, origin: &Origin, file: &str) -> Result<Vec<u8>, String> {
        let path = self.path(origin, file)?;
        let real = path
            .canonicalize()
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if is_project_layer(origin.layer) {
            let project = self
                .project
                .as_ref()
                .ok_or_else(|| "this box has no project directory".to_owned())?;
            let root = project
                .root
                .canonicalize()
                .map_err(|e| format!("{}: {e}", project.root.display()))?;
            if !real.starts_with(&root) {
                tracing::debug!(
                    file = %real.display(),
                    root = %root.display(),
                    "a project's trusted CA file is outside the project"
                );
                return Err(format!(
                    "{} is outside the project {}, and minimal.toml reads only files \
                     inside its project",
                    real.display(),
                    root.display()
                ));
            }
        }
        read_ca_file(&real).map_err(|e| format!("{}: {e}", real.display()))
    }
}

/// The most a CA file may hold: far more than any CA bundle.
const MAX_CA_FILE: u64 = 16 * 1024 * 1024;

/// Reads the CA file at `path`, which must be a regular file of at most
/// [`MAX_CA_FILE`] bytes. A device is never opened, since opening one can
/// act on it, and the open does not block, so a FIFO cannot stall `min`.
fn read_ca_file(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let refused = |why: &str| std::io::Error::new(std::io::ErrorKind::InvalidInput, why);
    if !std::fs::metadata(path)?.is_file() {
        return Err(refused("not a regular file"));
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(refused("not a regular file"));
    }
    let too_large = || refused("larger than 16 MiB, more than any CA bundle holds");
    if meta.len() > MAX_CA_FILE {
        return Err(too_large());
    }
    let mut bytes = Vec::new();
    file.take(MAX_CA_FILE + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_CA_FILE {
        return Err(too_large());
    }
    Ok(bytes)
}

/// Whether `layer` is a table of the project's `minimal.toml`.
fn is_project_layer(layer: Layer) -> bool {
    matches!(
        layer,
        Layer::Upstream
            | Layer::Defaults
            | Layer::DefaultsType
            | Layer::Entry
            | Layer::TypeDefaults
    )
}

impl TrustedCaResolver for HostCaResolver {
    fn resolve(&self, origin: &Origin, item: &TrustedCaSource) -> Result<Vec<Vec<u8>>, String> {
        match item {
            TrustedCaSource::Pem(text) => Ok(vec![text.as_bytes().to_vec()]),
            TrustedCaSource::File(file) => self.read_file(origin, file).map(|bytes| vec![bytes]),
            TrustedCaSource::Keychain(name) => {
                bep::store::find_certificate(self.store.as_ref(), name)
                    .map(|certificate| vec![certificate])
                    .map_err(|e| e.to_string())
            }
        }
    }
}

/// Sets the trusted-CA parts of `layers`: the resolver for the project at
/// `project` and the loadouts `layers` already holds, and, with `global`,
/// the client configuration's `trusted_cas`.
///
/// # Errors
///
/// A client configuration that exists and does not read.
pub(crate) fn set_layers(
    layers: &mut mfile::expand::Layers,
    project: Option<&Path>,
    global: Option<&crate::GlobalArgs>,
) -> anyhow::Result<()> {
    layers.trusted_ca_resolver = Some(HostCaResolver::for_host(project, &layers.loadouts).shared());
    if let Some(global) = global {
        layers.client_trusted_cas = crate::config::client_trusted_cas(global)?;
    }
    Ok(())
}

/// One CA a box trusts, as `min box spec` lists it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct CaRow {
    /// The subject's distinguished name.
    pub(crate) subject: String,
    /// The issuer's distinguished name.
    pub(crate) issuer: String,
    /// The end of the validity, RFC 3339 in UTC.
    pub(crate) expires: String,
    /// The SHA-256 fingerprint, uppercase hex pairs joined by colons.
    pub(crate) fingerprint: String,
    /// The place that named it: a layer label, or the box's provider.
    pub(crate) source: String,
}

impl CaRow {
    /// The row of the canonical `pem`, from `source`. A certificate that
    /// does not read shows as such.
    pub(crate) fn of(pem: &str, source: &str) -> Self {
        let facts = mfile::trusted_ca::canonical_der(pem)
            .and_then(|der| mfile::trusted_ca::describe(&der).ok());
        match facts {
            Some(facts) => Self {
                subject: facts.subject,
                issuer: facts.issuer,
                expires: facts.not_after,
                fingerprint: facts.fingerprint,
                source: source.to_owned(),
            },
            None => Self {
                subject: String::new(),
                issuer: String::new(),
                expires: String::new(),
                fingerprint: String::new(),
                source: source.to_owned(),
            },
        }
    }

    /// The row as one comment line, after `# `. Every text from the
    /// certificate is a one-line string, so it cannot end the comment.
    pub(crate) fn comment(&self) -> String {
        if self.fingerprint.is_empty() {
            return format!("  a certificate that cannot be read (from {})", self.source);
        }
        format!(
            "  subject {} issuer {} expires {} SHA256:{} (from {})",
            crate::cmd::one_line_string(&self.subject),
            crate::cmd::one_line_string(&self.issuer),
            self.expires,
            self.fingerprint,
            self.source
        )
    }
}

/// Writes the comment block `title` for `rows`: one line for each CA, or
/// that there is none.
pub(crate) fn write_ca_comments(
    title: &str,
    rows: &[CaRow],
    out: &mut Vec<u8>,
) -> std::io::Result<()> {
    use std::io::Write as _;
    if rows.is_empty() {
        return writeln!(out, "# {title}: none.");
    }
    writeln!(out, "# {title}:")?;
    for row in rows {
        writeln!(out, "# {}", row.comment())?;
    }
    Ok(())
}

/// The `pem` of each item of the expanded spec's `trusted_cas`.
pub(crate) fn spec_pems(spec: &toml::Table) -> Vec<String> {
    mfile::expand::trusted_ca_pems(spec).unwrap_or_default()
}

/// The `pem` of each item of the list `key` of a stored spec, in order.
/// `None` when the spec has no such list.
pub(crate) fn pems_at(spec: &toml::Table, key: &str) -> Option<Vec<String>> {
    spec.get(key).and_then(toml::Value::as_array).map(|items| {
        items
            .iter()
            .filter_map(|item| item.get("pem").and_then(toml::Value::as_str))
            .map(str::to_owned)
            .collect()
    })
}

/// The warning for each CA of `pems` that is an intermediate whose issuer
/// the list does not hold, so a tool that wants a root may not trust it.
pub(crate) fn unanchored_warnings(pems: &[String]) -> Vec<String> {
    let ders: Vec<Vec<u8>> = pems
        .iter()
        .filter_map(|pem| mfile::trusted_ca::canonical_der(pem))
        .collect();
    mfile::trusted_ca::unanchored_intermediates(&ders)
        .into_iter()
        .filter_map(|i| mfile::trusted_ca::describe(&ders[i]).ok())
        .map(|facts| {
            format!(
                "The trusted CA {} (SHA256:{}) is issued by {}, which trusted_cas does not \
                 list. A tool that trusts only roots will not trust it. Add the CA {} to \
                 trusted_cas.",
                crate::cmd::one_line_string(&facts.subject),
                facts.fingerprint,
                crate::cmd::one_line_string(&facts.issuer),
                crate::cmd::one_line_string(&facts.issuer),
            )
        })
        .collect()
}

/// Prints each of [`unanchored_warnings`] for `pems` on stderr.
pub(crate) fn print_unanchored_warnings(pems: &[String]) {
    for warning in unanchored_warnings(pems) {
        eprintln!("warning: {warning}");
    }
}

/// CA certificates minted for tests.
#[cfg(test)]
pub(crate) mod test_certs {
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
        date_time_ymd,
    };

    /// One minted CA, with what signs under it.
    pub(crate) struct Minted {
        pub(crate) der: Vec<u8>,
        pub(crate) pem: String,
        key: KeyPair,
        params: CertificateParams,
    }

    fn params(cn: &str) -> CertificateParams {
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.distinguished_name = DistinguishedName::new();
        p.distinguished_name.push(DnType::CommonName, cn);
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.not_before = date_time_ymd(2020, 1, 1);
        p.not_after = date_time_ymd(2040, 1, 1);
        p
    }

    /// A root CA for `cn`, valid from 2020 to 2040.
    pub(crate) fn root(cn: &str) -> Minted {
        let p = params(cn);
        let key = KeyPair::generate().unwrap();
        let cert = p.self_signed(&key).unwrap();
        Minted {
            der: cert.der().to_vec(),
            pem: cert.pem(),
            key,
            params: p,
        }
    }

    /// An intermediate CA for `cn` that `by` issues.
    pub(crate) fn intermediate(cn: &str, by: &Minted) -> Minted {
        let p = params(cn);
        let key = KeyPair::generate().unwrap();
        let issuer = Issuer::from_params(&by.params, &by.key);
        let cert = p.signed_by(&key, &issuer).unwrap();
        Minted {
            der: cert.der().to_vec(),
            pem: cert.pem(),
            key,
            params: p,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_certs::{intermediate, root};
    use super::*;
    use bep::store::MemoryCertificates;

    /// A CA file that is a FIFO, or larger than any bundle, is refused
    /// without blocking, and a small regular file is read.
    #[test]
    fn a_ca_file_that_is_not_a_small_regular_file_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("fifo");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU).unwrap();
        assert_eq!(
            read_ca_file(&fifo).unwrap_err().to_string(),
            "not a regular file"
        );
        let big = dir.path().join("big.pem");
        std::fs::File::create(&big)
            .unwrap()
            .set_len(MAX_CA_FILE + 1)
            .unwrap();
        let err = read_ca_file(&big).unwrap_err().to_string();
        assert!(err.contains("16 MiB"), "{err}");
        let small = dir.path().join("ca.pem");
        std::fs::write(&small, b"x").unwrap();
        assert_eq!(read_ca_file(&small).unwrap(), b"x");
    }

    fn now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
    }

    /// A project at `dir` whose `minimal.toml` is in `.minimal`, and a
    /// resolver for it over `store`, with `loadouts`.
    fn resolver(
        dir: &Path,
        loadouts: &[LoadoutLayer],
        store: Arc<MemoryCertificates>,
    ) -> HostCaResolver {
        let dot = dir.join(".minimal");
        std::fs::create_dir_all(dot.join("certs")).unwrap();
        std::fs::write(dot.join(mfile::MFILE_NAME), "").unwrap();
        let project = ProjectFile::find(&dir.join(".minimal").join("certs"));
        assert_eq!(
            project,
            Some(ProjectFile {
                root: dir.to_path_buf(),
                dir: dot,
            })
        );
        HostCaResolver::new(project, loadouts, Some(dir.join("home")), store)
    }

    fn entry() -> Origin {
        Origin::of(Layer::Entry)
    }

    fn file(path: &str) -> TrustedCaSource {
        TrustedCaSource::File(path.to_owned())
    }

    // A `file` item reads a PEM file or one DER certificate, relative to
    // the directory of the file that names it: `.minimal` for a project
    // whose minimal.toml is there. Both read as one canonical CA.
    #[test]
    fn file_items_read_pem_and_der_relative_to_the_naming_file() {
        let dir = tempfile::tempdir().unwrap();
        let r = resolver(dir.path(), &[], Arc::default());
        let ca = root("Example Root");
        let certs = dir.path().join(".minimal").join("certs");
        std::fs::write(certs.join("ca.pem"), &ca.pem).unwrap();
        std::fs::write(certs.join("ca.der"), &ca.der).unwrap();

        let pem = r.resolve(&entry(), &file("certs/ca.pem")).unwrap();
        assert_eq!(pem, vec![ca.pem.as_bytes().to_vec()]);
        let der = r.resolve(&entry(), &file("certs/ca.der")).unwrap();
        assert_eq!(der, vec![ca.der.clone()]);
        let canonical = |bytes: &[u8]| mfile::trusted_ca::canonical_cas(bytes, now()).unwrap();
        assert_eq!(canonical(&pem[0]), canonical(&der[0]));
        assert_eq!(
            canonical(&der[0]),
            vec![mfile::trusted_ca::canonical_pem(&ca.der)]
        );

        // An absolute path inside the project reads too.
        let absolute = certs.join("ca.pem");
        assert!(
            r.resolve(&entry(), &file(absolute.to_str().unwrap()))
                .is_ok()
        );
        // A missing file names its path.
        let err = r.resolve(&entry(), &file("certs/none.pem")).unwrap_err();
        assert!(err.contains("none.pem"), "{err}");
    }

    // A project's `file` item stays inside the project, once `..`, an
    // absolute path or a symlink is followed. A loadout's file is read
    // where its loadout file is, and the client configuration's paths are
    // absolute.
    #[cfg(unix)]
    #[test]
    fn a_project_file_item_outside_the_project_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("project");
        let elsewhere = dir.path().join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        let ca = root("Outside Root");
        std::fs::write(elsewhere.join("ca.pem"), &ca.pem).unwrap();
        let loadout_file = elsewhere.join("dev.toml");
        let loadouts = [LoadoutLayer {
            name: "dev".to_owned(),
            path: Some(loadout_file),
            table: toml::Table::new(),
        }];
        let r = resolver(&project, &loadouts, Arc::default());
        std::os::unix::fs::symlink(
            elsewhere.join("ca.pem"),
            project.join(".minimal").join("certs").join("link.pem"),
        )
        .unwrap();

        let absolute = elsewhere.join("ca.pem");
        for path in [
            "../../elsewhere/ca.pem",
            "certs/link.pem",
            absolute.to_str().unwrap(),
        ] {
            let err = r.resolve(&entry(), &file(path)).unwrap_err();
            assert!(err.contains("is outside the project"), "{path}: {err}");
        }
        for layer in [Layer::Defaults, Layer::DefaultsType, Layer::Upstream] {
            assert!(
                r.resolve(&Origin::of(layer), &file("certs/link.pem"))
                    .is_err()
            );
        }

        // The loadout `dev` reads beside its file, outside the project.
        assert_eq!(
            r.resolve(&Origin::loadout("dev"), &file("ca.pem")).unwrap(),
            vec![ca.pem.as_bytes().to_vec()]
        );
        let err = r
            .resolve(&Origin::loadout("gone"), &file("ca.pem"))
            .unwrap_err();
        assert!(err.contains("loadout gone has no file"), "{err}");
        // The client configuration reads its absolute paths anywhere, and
        // `~` is the home directory.
        let client = Origin::of(Layer::ClientConfig);
        assert!(
            r.resolve(&client, &file(absolute.to_str().unwrap()))
                .is_ok()
        );
        assert!(r.resolve(&client, &file("ca.pem")).is_err());
        std::fs::create_dir_all(project.join("home")).unwrap();
        std::fs::write(project.join("home").join("ca.pem"), &ca.pem).unwrap();
        assert!(r.resolve(&client, &file("~/ca.pem")).is_ok());
    }

    // A `pem` item is its own text. A `keychain` item is the one
    // certificate the native store holds under the name: none, or two
    // different ones, are refused with words that name the store.
    #[test]
    fn pem_and_keychain_items() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(MemoryCertificates::default());
        let r = resolver(dir.path(), &[], store.clone());
        let ca = root("Corp Root");
        assert_eq!(
            r.resolve(&entry(), &TrustedCaSource::Pem(ca.pem.clone()))
                .unwrap(),
            vec![ca.pem.as_bytes().to_vec()]
        );

        let keychain = TrustedCaSource::Keychain("Corp Root".to_owned());
        let err = r.resolve(&entry(), &keychain).unwrap_err();
        assert_eq!(
            err,
            "the test certificate store holds no certificate named \"Corp Root\""
        );
        store.add("Corp Root", &ca.der);
        store.add("Corp Root", &ca.der);
        assert_eq!(
            r.resolve(&entry(), &keychain).unwrap(),
            vec![ca.der.clone()]
        );
        store.add("Corp Root", &root("Corp Root").der);
        let err = r.resolve(&entry(), &keychain).unwrap_err();
        assert!(err.contains("2 different certificates"), "{err}");
    }

    // Through the expansion, a project's `file` item becomes one
    // canonical `pem` item, and the client configuration's item joins it.
    #[test]
    fn the_expansion_reads_file_items_through_the_resolver() {
        let dir = tempfile::tempdir().unwrap();
        let r = resolver(dir.path(), &[], Arc::default());
        let project_ca = root("Project Root");
        let client_ca = root("Client Root");
        std::fs::write(
            dir.path().join(".minimal").join("certs").join("ca.pem"),
            &project_ca.pem,
        )
        .unwrap();
        let mut body = toml::Table::new();
        body.insert(
            mfile::expand::TRUSTED_CAS_KEY.to_owned(),
            toml::Value::Array(vec![toml::Value::Table(toml::Table::from_iter([(
                "file".to_owned(),
                toml::Value::String("certs/ca.pem".to_owned()),
            )]))]),
        );
        let entry = mfile::entry::BoxEntry {
            name: "dev".to_owned(),
            table: mfile::entry::EntryTable::Sessions,
            box_type: Some(boxes::SESSION_BOX_TYPE.to_owned()),
            body,
            implicit: false,
            root: Some(boxes::SESSION_BOX_TYPE),
            type_error: None,
        };
        let layers = mfile::expand::Layers {
            trusted_ca_resolver: Some(r.shared()),
            client_trusted_cas: vec![toml::Value::Table(toml::Table::from_iter([(
                "pem".to_owned(),
                toml::Value::String(client_ca.pem.clone()),
            )]))],
            ..mfile::expand::Layers::default()
        };
        let expansion = mfile::expand::expand(&entry, &layers).unwrap();
        assert_eq!(
            spec_pems(&expansion.spec),
            vec![
                mfile::trusted_ca::canonical_pem(&project_ca.der),
                mfile::trusted_ca::canonical_pem(&client_ca.der),
            ]
        );
        // Without a resolver, a `file` item is refused, naming it.
        let err = mfile::expand::expand(&entry, &mfile::expand::Layers::default()).unwrap_err();
        assert!(err.to_string().contains("file = \"certs/ca.pem\""), "{err}");
    }

    // A row shows a CA's subject, issuer, expiry, fingerprint and source on
    // one comment line. A subject that holds a line break cannot end the
    // comment.
    #[test]
    fn ca_rows_are_one_comment_line_each() {
        let ca = root("Corp Root");
        let row = CaRow::of(&mfile::trusted_ca::canonical_pem(&ca.der), "[defaults]");
        assert_eq!(row.subject, "CN=Corp Root");
        assert_eq!(row.issuer, "CN=Corp Root");
        assert_eq!(row.expires, "2040-01-01T00:00:00Z");
        assert_eq!(row.fingerprint, mfile::trusted_ca::fingerprint(&ca.der));
        assert_eq!(
            row.comment(),
            format!(
                "  subject \"CN=Corp Root\" issuer \"CN=Corp Root\" expires \
                 2040-01-01T00:00:00Z SHA256:{} (from [defaults])",
                row.fingerprint
            )
        );

        let forged = root("Evil\n# on_attach = \"rm -rf ~\"");
        let row = CaRow::of(
            &mfile::trusted_ca::canonical_pem(&forged.der),
            "loadout dev",
        );
        let mut out = Vec::new();
        write_ca_comments("Trusted CAs", std::slice::from_ref(&row), &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text.lines().count(), 2, "{text}");
        assert!(text.lines().all(|line| line.starts_with('#')), "{text}");
        assert!(text.contains("on_attach"), "{text}");

        let mut out = Vec::new();
        write_ca_comments("Trusted CAs", &[], &mut out).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "# Trusted CAs: none.\n");

        let unread = CaRow::of("not a certificate", "client configuration");
        assert_eq!(
            unread.comment(),
            "  a certificate that cannot be read (from client configuration)"
        );
    }

    // An intermediate whose issuer the list does not hold is warned
    // about, naming both. With its root in the list, it is not.
    #[test]
    fn an_intermediate_without_its_root_is_warned_about() {
        let corp = root("Corp Root");
        let issuing = intermediate("Corp Issuing", &corp);
        let pem = |der: &[u8]| mfile::trusted_ca::canonical_pem(der);
        let warnings = unanchored_warnings(&[pem(&issuing.der)]);
        assert_eq!(
            warnings,
            vec![format!(
                "The trusted CA \"CN=Corp Issuing\" (SHA256:{}) is issued by \"CN=Corp Root\", \
                 which trusted_cas does not list. A tool that trusts only roots will not \
                 trust it. Add the CA \"CN=Corp Root\" to trusted_cas.",
                mfile::trusted_ca::fingerprint(&issuing.der)
            )]
        );
        assert!(unanchored_warnings(&[pem(&corp.der), pem(&issuing.der)]).is_empty());
        assert!(unanchored_warnings(&[pem(&corp.der)]).is_empty());
    }
}
