use std::path::{Path, PathBuf};

use crate::{Error, Options, Runnable};
use graph::SubsetInput;
use lcache::PendingDir;

/// Constructs a subset, storing the resulting object in the cache.
pub struct SubsetBuild<'a> {
    pub subset: &'a SubsetInput,
    pub from_dir: Option<PathBuf>,
}

impl<'a> Runnable for SubsetBuild<'a> {
    type Result = PendingDir;

    async fn run<'b>(&mut self, opts: &Options<'b>) -> Result<Self::Result, Error> {
        let build = opts.graph.get(&self.subset.from).unwrap();
        let build_hash = opts.graph.spec_hash(&self.subset.from);
        let subset_hash = opts.graph.subset_hash(self.subset);

        let build_dir = match &self.from_dir {
            None => opts.cache.read_dir(&build_hash)?.path().to_path_buf(),
            Some(dir) => dir.clone(),
        };
        let out = opts.cache.write_dir(&subset_hash).unwrap();

        let globs = self
            .subset
            .outputs
            .iter()
            .map(|output_name| build.outputs.get(output_name).unwrap().glob().as_str())
            .collect::<Vec<_>>();
        let mut files = subset_entries(&build_dir, &globs)?;
        files.sort();
        files.dedup();

        let out_base = out.path();
        for file in files.into_iter() {
            let trimmed = file.strip_prefix(&build_dir).unwrap();
            if let Some(parent) = trimmed.parent() {
                std::fs::create_dir_all(out_base.join(parent))?;
            }
            // A symlink is made anew with the target it has in the package, as box assembly
            // (`common::hardlink_dir_contents`) places it from the package's own layer. A copy
            // through it would turn `libfoo.so -> libfoo.so.1` into a second copy of the library,
            // which then collides with the package's link when a box holds both.
            if std::fs::symlink_metadata(&file)?.file_type().is_symlink() {
                std::os::unix::fs::symlink(std::fs::read_link(&file)?, out_base.join(trimmed))?;
            } else {
                std::fs::copy(&file, out_base.join(trimmed))?;
            }
        }

        Ok(out)
    }
}

/// The paths under `build_dir` a subset with these output `globs` takes: each regular file and
/// each symlink whose path (relative to `build_dir`) a glob matches.
///
/// A symlink is taken as a link, whatever it points at: a file, a directory, a path outside the
/// package (absolute or `../`), or nothing. Its target is kept verbatim, so a link to a file the
/// subset leaves out, or to one outside the package, resolves in a box only if another layer
/// ships the target, as the same link in the package's full layer does. Nothing is read through a
/// link, so a link to the host's `/usr/lib` cannot pull host files into the subset.
///
/// A real directory is walked. A link to a directory whose own path no glob matches is walked
/// through as well, so a glob naming files beneath `lib64 -> lib` still takes them (as copies
/// under `lib64/`, with any links among them kept as links), but only when the link resolves to a
/// directory inside `build_dir`; one pointing outside the package is skipped. A directory link
/// back to a directory the walk is already inside is not entered again.
fn subset_entries(build_dir: &Path, globs: &[&str]) -> Result<Vec<PathBuf>, Error> {
    use std::os::unix::fs::MetadataExt as _;

    let matchers = globs
        .iter()
        .map(|glob| {
            globset::GlobBuilder::new(glob)
                .literal_separator(true)
                .empty_alternates(true)
                .build()
                .map(|g| g.compile_matcher())
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(anyhow::Error::from)?;

    struct Walk<'a> {
        root: &'a Path,
        root_canonical: PathBuf,
        matchers: Vec<globset::GlobMatcher>,
        /// The directories from the root down to the one being walked, by device and inode.
        inside: Vec<(u64, u64)>,
        found: Vec<PathBuf>,
    }

    impl Walk<'_> {
        fn matches(&self, path: &Path) -> bool {
            let rel = path.strip_prefix(self.root).unwrap();
            self.matchers.iter().any(|m| m.is_match(rel))
        }

        fn enter(&mut self, dir: &Path) -> std::io::Result<()> {
            let meta = std::fs::metadata(dir)?;
            let id = (meta.dev(), meta.ino());
            if self.inside.contains(&id) {
                return Ok(());
            }
            self.inside.push(id);
            let walked = self.walk(dir);
            self.inside.pop();
            walked
        }

        fn walk(&mut self, dir: &Path) -> std::io::Result<()> {
            for entry in std::fs::read_dir(dir)? {
                let entry = entry?;
                let path = entry.path();
                let kind = entry.file_type()?;
                if kind.is_dir() {
                    self.enter(&path)?;
                } else if kind.is_symlink() {
                    if self.matches(&path) {
                        self.found.push(path);
                    } else if std::fs::canonicalize(&path).is_ok_and(|target| {
                        target.starts_with(&self.root_canonical) && target.is_dir()
                    }) {
                        self.enter(&path)?;
                    }
                } else if kind.is_file() && self.matches(&path) {
                    self.found.push(path);
                }
            }
            Ok(())
        }
    }

    let mut walk = Walk {
        root: build_dir,
        root_canonical: std::fs::canonicalize(build_dir)?,
        matchers,
        inside: Vec::new(),
        found: Vec::new(),
    };
    walk.enter(build_dir)?;
    Ok(walk.found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use decode::Layer;
    use graph::Graph;
    use indoc::indoc;
    use lcache::{Cache, EntryMeta, MetaInner};
    use smallvec::smallvec;
    use tempfile::TempDir;

    #[test]
    fn run() {
        let tmp_dir = TempDir::new().unwrap();
        let cache = Cache::at_dir(tmp_dir.path()).unwrap();

        let dg = Graph::new()
            .ingest(
                Layer::new_for_test(
                    indoc! {
                        "
                let {BuildSpec, Source, OutputData, ..} = import \"minimal.ncl\" in
                {
                    name = \"fake build\",
                    build_deps = [],
                    cmd = \"\",
                    outputs = {
                    a = {glob = \"a\"} | OutputData,
                    b = {glob = \"b\"} | OutputData,
                    c = {glob = \"c\"} | OutputData,
                    },
                } | BuildSpec"
                    }
                    .to_string(),
                )
                .unwrap(),
            )
            .unwrap();
        let build_hash = dg.spec_hash(dg.by_name("fake build").unwrap());
        let build_files_dir = cache.write_dir(&build_hash).unwrap();
        for letter in &["a", "b", "c"] {
            std::fs::write(
                build_files_dir.path().join(letter),
                "some data".to_string().as_bytes(),
            )
            .unwrap();
        }
        build_files_dir
            .finalize(EntryMeta {
                inner: MetaInner::Spec("fake build".to_string()),
                ..Default::default()
            })
            .unwrap();

        let mut sb = SubsetBuild {
            subset: &SubsetInput {
                from: *dg.by_name("fake build").unwrap(),
                outputs: smallvec!["a".to_string(), "c".to_string()],
            },
            from_dir: None,
        };
        let run_opts = &Options {
            cache: cache.clone(),
            graph: &dg,
            exec_base: "/not-exists".into(),
            ot: None,
            daemon_id: None,
        };
        let pending_dir = futures::executor::block_on(sb.run(run_opts)).unwrap();
        pending_dir
            .finalize(lcache::EntryMeta {
                inner: MetaInner::Subset(sb.subset.as_spec(&dg)),
                fetched: false,
                origin: Some(
                    dg.get(dg.by_name("fake build").unwrap())
                        .unwrap()
                        .from
                        .as_ref()
                        .clone(),
                ),
                ..Default::default()
            })
            .unwrap();

        let out_dir = cache.read_dir(&dg.subset_hash(sb.subset)).unwrap();
        assert!(out_dir.path().join("a").exists());
        assert!(!out_dir.path().join("b").exists());
        assert!(out_dir.path().join("c").exists());
    }

    /// A graph holding one package, "pkg", whose outputs are the given `(name, glob)` pairs.
    fn one_package(outputs: &[(&str, &str)]) -> Graph {
        let outputs = outputs
            .iter()
            .map(|(name, glob)| format!("{name} = {{glob = \"{glob}\"}} | OutputData,"))
            .collect::<String>();
        Graph::new()
            .ingest(
                Layer::new_for_test(format!(
                    "let {{BuildSpec, OutputData, ..}} = import \"minimal.ncl\" in
                    {{ name = \"pkg\", build_deps = [], cmd = \"\", outputs = {{ {outputs} }} }}
                    | BuildSpec"
                ))
                .unwrap(),
            )
            .unwrap()
    }

    /// Builds the subset of "pkg" with `outputs` from the package tree at `from`.
    fn build_subset(dg: &Graph, from: &Path, outputs: &[&str]) -> (TempDir, PendingDir) {
        let cache_dir = TempDir::new().unwrap();
        let cache = Cache::at_dir(cache_dir.path()).unwrap();
        let subset = SubsetInput {
            from: *dg.by_name("pkg").unwrap(),
            outputs: outputs.iter().map(|o| o.to_string()).collect(),
        };
        let mut sb = SubsetBuild {
            subset: &subset,
            from_dir: Some(from.to_path_buf()),
        };
        let opts = Options {
            cache,
            graph: dg,
            exec_base: "/not-exists".into(),
            ot: None,
            daemon_id: None,
        };
        let out = futures::executor::block_on(sb.run(&opts)).unwrap();
        (cache_dir, out)
    }

    #[test]
    fn keeps_a_relative_symlink_as_a_symlink() {
        let pkg = TempDir::new().unwrap();
        std::fs::create_dir(pkg.path().join("lib")).unwrap();
        std::fs::write(pkg.path().join("lib/libfoo.so.1"), b"ELF").unwrap();
        std::os::unix::fs::symlink("libfoo.so.1", pkg.path().join("lib/libfoo.so")).unwrap();

        let dg = one_package(&[("lib", "lib/*")]);
        let (_cache, out) = build_subset(&dg, pkg.path(), &["lib"]);

        let link = out.path().join("lib/libfoo.so");
        assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!(std::fs::read_link(&link).unwrap(), Path::new("libfoo.so.1"));
        let lib = std::fs::symlink_metadata(out.path().join("lib/libfoo.so.1")).unwrap();
        assert!(lib.is_file());
        assert_eq!(std::fs::read(&link).unwrap(), b"ELF");
    }

    #[test]
    fn keeps_dangling_absolute_and_directory_links_and_reads_nothing_outside() {
        let pkg = TempDir::new().unwrap();
        let p = pkg.path();
        std::fs::create_dir(p.join("lib")).unwrap();
        std::fs::write(p.join("lib/libfoo.so.1"), b"ELF").unwrap();
        std::os::unix::fs::symlink("libfoo.so.1", p.join("lib/libfoo.so")).unwrap();
        std::os::unix::fs::symlink("not-there", p.join("lib/dangling")).unwrap();
        // exists on the machine running the test, so a copy through it would read a host file
        std::os::unix::fs::symlink("/bin/sh", p.join("lib/host-sh")).unwrap();
        std::os::unix::fs::symlink("lib", p.join("lib64")).unwrap();
        std::fs::create_dir(p.join("share")).unwrap();
        std::os::unix::fs::symlink("../lib", p.join("share/lib-dir")).unwrap();
        std::os::unix::fs::symlink("/", p.join("escape")).unwrap();

        let dg = one_package(&[
            ("lib", "lib/*"),
            ("lib64", "lib64/*"),
            ("share", "share/*"),
            ("escape", "escape/*"),
        ]);
        let (_cache, out) = build_subset(&dg, p, &["lib", "lib64", "share", "escape"]);
        let o = out.path();
        let link_to = |rel: &str| {
            assert!(
                std::fs::symlink_metadata(o.join(rel)).unwrap().is_symlink(),
                "{rel} is not a symlink"
            );
            std::fs::read_link(o.join(rel)).unwrap()
        };

        assert_eq!(link_to("lib/dangling"), Path::new("not-there"));
        assert_eq!(link_to("lib/host-sh"), Path::new("/bin/sh"));
        // a directory link the glob names is kept as a link, not walked
        assert_eq!(link_to("share/lib-dir"), Path::new("../lib"));
        // `lib64` itself matches no glob, so the walk goes through it to the files `lib64/*` names
        assert!(std::fs::symlink_metadata(o.join("lib64")).unwrap().is_dir());
        assert!(
            std::fs::symlink_metadata(o.join("lib64/libfoo.so.1"))
                .unwrap()
                .is_file()
        );
        assert_eq!(link_to("lib64/libfoo.so"), Path::new("libfoo.so.1"));
        // a directory link out of the package is never walked
        assert!(std::fs::symlink_metadata(o.join("escape")).is_err());
    }
}
