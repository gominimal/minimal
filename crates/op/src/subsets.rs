use std::path::{Path, PathBuf};

use crate::{Error, Options, Runnable};
use common::{GlobError, SubsetEntry};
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
            .map(|output_name| build.outputs.get(output_name).unwrap().glob().to_string())
            .collect::<Vec<_>>();

        // The walk and the copies block, so they leave the async worker.
        let written = tokio::task::spawn_blocking(move || {
            write_subset(&build_dir, &globs, out.path()).map(|left_out| (out, left_out))
        })
        .await
        .map_err(anyhow::Error::from)?;
        let (out, left_out) = match written {
            Ok(written) => written,
            Err(GlobError::IO(e)) => return Err(e.into()),
            Err(e) => return Err(anyhow::Error::from(e).into()),
        };
        for LeftOut { link, target } in left_out {
            let held_by = build
                .outputs
                .iter()
                .filter(|(_, output)| {
                    common::output_glob(output.glob()).is_ok_and(|glob| glob.is_match(&target))
                })
                .map(|(name, _)| name.as_str())
                .collect::<Vec<_>>();
            tracing::warn!(
                package = %build.name,
                subset = %self.subset.outputs.join(","),
                link = %link.display(),
                target = %target.display(),
                outputs_with_target = %held_by.join(","),
                "the subset has a link to a file it leaves out: the link leads nowhere in a box \
                 unless another layer has the file"
            );
        }
        Ok(out)
    }
}

/// A link in a subset to something in the package that the subset does not hold. Both paths are
/// relative to the package.
#[derive(Debug, PartialEq, Eq)]
struct LeftOut {
    link: PathBuf,
    target: PathBuf,
}

/// Fills `out` with what `globs` select from the package tree at `build_dir`. Returns the links
/// it wrote that lead to a file in the package and to nothing in `out`.
fn write_subset(build_dir: &Path, globs: &[String], out: &Path) -> Result<Vec<LeftOut>, GlobError> {
    let globs = globs.iter().map(String::as_str).collect::<Vec<_>>();
    let entries = common::subset_entries(build_dir, &globs)?;
    for entry in &entries {
        let (SubsetEntry::File(path) | SubsetEntry::Link(path)) = entry;
        let to = out.join(path.strip_prefix(build_dir).unwrap());
        if let Some(parent) = to.parent() {
            std::fs::create_dir_all(parent)?;
        }
        match entry {
            SubsetEntry::File(path) => {
                std::fs::copy(path, to)?;
            }
            // Made anew with the target it has in the package, as box assembly
            // (`common::hardlink_dir_contents`) places it from the package's own layer. A copy
            // through it would turn `libfoo.so -> libfoo.so.1` into a second copy of the library,
            // which then collides with the package's link when a box holds both.
            SubsetEntry::Link(path) => std::os::unix::fs::symlink(std::fs::read_link(path)?, to)?,
        }
    }
    // A copy is stamped with the time it was made, which would differ from one subset of the same
    // package to the next.
    common::archive::settle_tree(out)?;

    // Only once everything is written, since a link can come before its target.
    let package = std::fs::canonicalize(build_dir)?;
    let mut left_out = Vec::new();
    for entry in &entries {
        let SubsetEntry::Link(path) = entry else {
            continue;
        };
        // A link to nothing, or out of the package, leads nowhere in the package either.
        let Ok(target) = std::fs::canonicalize(path) else {
            continue;
        };
        let Ok(target) = target.strip_prefix(&package) else {
            continue;
        };
        let link = path.strip_prefix(build_dir).unwrap();
        if std::fs::metadata(out.join(link)).is_err() {
            left_out.push(LeftOut {
                link: link.to_path_buf(),
                target: target.to_path_buf(),
            });
        }
    }
    Ok(left_out)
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
        let pending_dir = block_on(sb.run(run_opts)).unwrap();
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

    /// Runs `f` on a tokio runtime, which `SubsetBuild` needs for its blocking work.
    fn block_on<F: Future>(f: F) -> F::Output {
        tokio::runtime::Runtime::new().unwrap().block_on(f)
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
        let out = block_on(sb.run(&opts)).unwrap();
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
    fn reports_a_link_to_a_file_the_subset_leaves_out() {
        let pkg = TempDir::new().unwrap();
        let p = pkg.path();
        for dir in ["bin", "lib", "libexec"] {
            std::fs::create_dir(p.join(dir)).unwrap();
        }
        std::fs::write(p.join("libexec/cc1"), b"cc1").unwrap();
        std::fs::write(p.join("bin/tool"), b"tool").unwrap();
        let link = |target: &str, at: &str| std::os::unix::fs::symlink(target, p.join(at)).unwrap();
        link("../libexec/cc1", "bin/cc");
        // leads out of the subset through a link the subset holds
        link("cc", "bin/c99");
        link("../libexec", "bin/helpers");
        // these lead to the same place as in the package, or to nothing in either
        link("tool", "bin/alias");
        link("gone", "bin/dangling");
        link("/bin/sh", "bin/host-sh");

        let subset = |globs: &[&str]| {
            let out = TempDir::new().unwrap();
            let globs = globs.iter().map(|g| g.to_string()).collect::<Vec<_>>();
            let left_out = write_subset(p, &globs, out.path()).unwrap();
            assert_eq!(
                std::fs::read_link(out.path().join("bin/cc")).unwrap(),
                Path::new("../libexec/cc1")
            );
            left_out
        };
        let left_out = |link: &str, target: &str| LeftOut {
            link: link.into(),
            target: target.into(),
        };

        assert_eq!(
            subset(&["bin/*"]),
            [
                left_out("bin/c99", "libexec/cc1"),
                left_out("bin/cc", "libexec/cc1"),
                left_out("bin/helpers", "libexec"),
            ]
        );
        assert_eq!(subset(&["bin/*", "libexec/*"]), []);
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

    /// `lib64` is a link in the package and a directory in the subset, so a `../` link beneath it
    /// would lead elsewhere.
    #[test]
    fn a_link_beneath_a_walked_through_link_still_means_the_same_file() {
        let pkg = TempDir::new().unwrap();
        let p = pkg.path();
        for dir in ["usr/lib/plugins", "usr/bin", "usr/share/data"] {
            std::fs::create_dir_all(p.join(dir)).unwrap();
        }
        std::fs::write(p.join("usr/bin/cpp"), b"cpp").unwrap();
        std::fs::write(p.join("usr/lib/libfoo.so.1"), b"ELF").unwrap();
        std::fs::write(p.join("usr/share/data/d"), b"data").unwrap();
        let link = |target: &str, at: &str| std::os::unix::fs::symlink(target, p.join(at)).unwrap();
        link("usr/lib", "lib64");
        link("../bin/cpp", "usr/lib/cpp");
        link("libfoo.so.1", "usr/lib/libfoo.so");
        link("../libfoo.so.1", "usr/lib/plugins/libfoo.so");
        link("../share/data", "usr/lib/data");
        link("../../gone", "usr/lib/dangling");

        let dg = one_package(&[("lib64", "lib64/**"), ("lib", "usr/lib/*")]);
        let (_cache, out) = build_subset(&dg, p, &["lib64", "lib"]);
        let o = out.path();
        let target = |rel: &str| std::fs::read_link(o.join(rel)).ok();

        // the link means `usr/bin/cpp`, which it would not from `lib64/`: the file is copied
        assert_eq!(target("lib64/cpp"), None);
        assert_eq!(std::fs::read(o.join("lib64/cpp")).unwrap(), b"cpp");
        assert_eq!(target("lib64/data"), None);
        assert_eq!(std::fs::read(o.join("lib64/data/d")).unwrap(), b"data");
        // these mean the same file from `lib64/`, and one that means nothing has no file to copy
        assert_eq!(target("lib64/libfoo.so").unwrap(), Path::new("libfoo.so.1"));
        assert_eq!(
            target("lib64/plugins/libfoo.so").unwrap(),
            Path::new("../libfoo.so.1")
        );
        assert_eq!(target("lib64/dangling").unwrap(), Path::new("../../gone"));
        // at its own path the link is kept, though the subset leaves its target out
        assert_eq!(target("usr/lib/cpp").unwrap(), Path::new("../bin/cpp"));
    }

    /// The glob matches the link and nothing beneath it, and the link would lead elsewhere from
    /// `lib64/`, so the subset takes the whole directory it means.
    #[test]
    fn a_directory_link_that_is_not_kept_brings_the_whole_directory() {
        let pkg = TempDir::new().unwrap();
        let p = pkg.path();
        for dir in ["usr/lib", "usr/share/data/sub"] {
            std::fs::create_dir_all(p.join(dir)).unwrap();
        }
        std::fs::write(p.join("usr/share/data/d"), b"data").unwrap();
        std::fs::write(p.join("usr/share/data/sub/e"), b"deep").unwrap();
        std::fs::write(p.join("usr/share/other"), b"other").unwrap();
        let link = |target: &str, at: &str| std::os::unix::fs::symlink(target, p.join(at)).unwrap();
        link("usr/lib", "lib64");
        link("../share/data", "usr/lib/data");
        link("d", "usr/share/data/near");
        link("../other", "usr/share/data/far");

        let dg = one_package(&[("lib64", "lib64/*")]);
        let (_cache, out) = build_subset(&dg, p, &["lib64"]);
        let data = out.path().join("lib64/data");

        assert_eq!(std::fs::read(data.join("d")).unwrap(), b"data");
        assert_eq!(std::fs::read(data.join("sub/e")).unwrap(), b"deep");
        assert_eq!(
            std::fs::read_link(data.join("near")).unwrap(),
            Path::new("d")
        );
        // out of the directory, `../other` would mean `lib64/other`
        assert!(
            std::fs::symlink_metadata(data.join("far"))
                .unwrap()
                .is_file()
        );
        assert_eq!(std::fs::read(data.join("far")).unwrap(), b"other");
        // nothing the link does not mean comes along
        assert!(!out.path().join("lib64/other").exists());
        assert!(!out.path().join("usr").exists());
    }
}
