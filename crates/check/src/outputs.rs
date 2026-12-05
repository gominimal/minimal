use std::{
    collections::{BTreeSet, HashMap, HashSet},
    path::{Path, PathBuf},
};

use super::Error;
use crate::{CheckCache, CheckCtx, CheckResult, CheckVerdict};
use anyhow::anyhow;
use common::target::Arch;
use graph::{BuildOutput, BuildSpecRef, Graph, Transitives};
use lcache::{Cache, CacheErr, DirCacheEntry, LocalDir};
use object::Object;
use ot::OpTracker;
use tokio::sync::RwLockReadGuard;

pub(crate) struct OutputTypesValid;

impl crate::GraphBasedChecker for OutputTypesValid {
    async fn check(
        self,
        ctx: &CheckCtx,
        pkg: String,
        _package_dir: &Path,
        graph: RwLockReadGuard<'_, Graph>,
        _ot: Option<OpTracker>,
    ) -> Result<CheckResult, Error> {
        let cache = ctx.cache.clone();
        let result = CheckResult {
            verdict: CheckVerdict::Skip,
            check: "output types valid".into(),
            err: vec![],
        };
        if ctx
            .skip_checkers
            .contains(&"output types valid".to_string())
        {
            return Ok(result);
        }

        let bsr = match graph.by_name(&pkg) {
            Some(b) => *b,
            None => {
                return Ok(result); // skip, we need the build
            }
        };
        // Copy out what the walk needs, so the guard drops before it.
        let scan = OutputTypesScan {
            outputs: graph
                .get(&bsr)
                .unwrap()
                .outputs
                .iter()
                .map(|(name, output)| (name.clone(), output.clone()))
                .collect(),
            arch: graph.target().arch().clone(),
            spec_hash: graph.spec_hash(&bsr),
            cache,
            check_cache: ctx.check_cache.clone(),
            cancel: ctx.cancel.clone(),
        };
        drop(graph);
        let span = tracing::Span::current();
        // The closure's error is a `String`: `Error` is not `Send`, and a
        // blocking task's result must be, as `MissingRuntimeDeps` does it.
        crate::poll_timing::spawn_blocking(move || {
            let _enter = span.enter();
            scan.verdict(result).map_err(|e| format!("{e}"))
        })
        .await
        .map_err(|e| Error::Other(anyhow!(e)))?
        .map_err(|e| Error::Other(anyhow!(e)))
    }
}

/// One package's output-types walk: its outputs in declaration order, the
/// target arch, what names its cached build, the cache, the check cache and
/// the cancel token. Built under the graph's guard, run on the blocking pool
/// without it: the walk opens and ELF-parses every output file (about half a
/// millisecond each from a cold page cache), which inline held the thread
/// that polls every in-flight package's checkers.
struct OutputTypesScan {
    outputs: Vec<(String, BuildOutput)>,
    arch: Arch,
    spec_hash: common::SpecHash,
    cache: Cache<LocalDir>,
    check_cache: std::sync::Arc<CheckCache>,
    cancel: tokio_util::sync::CancellationToken,
}

impl OutputTypesScan {
    /// Skip for a package with no cached build; otherwise pass, or fail
    /// naming every output file whose type its output does not allow.
    /// `Error::Cancelled` once the cancel token fires, before the cache is
    /// read or before any output file: a cancelled walk never passes.
    fn verdict(&self, result: CheckResult) -> Result<CheckResult, Error> {
        self.walk(result, &|| self.cancel.is_cancelled())
    }

    /// [`Self::verdict`], asking `stop` before the cache is read and before
    /// each output file, so a test can fire the token partway through.
    fn walk(&self, mut result: CheckResult, stop: &dyn Fn() -> bool) -> Result<CheckResult, Error> {
        if stop() {
            return Err(Error::Cancelled);
        }
        let cached_build = if let Ok(cached_build) = self.cache.read_dir(&self.spec_hash) {
            cached_build
        } else {
            return Ok(result); // skip, we need the cached build
        };

        result.verdict = CheckVerdict::Pass;
        for (name, output) in &self.outputs {
            let glob = output.glob();
            for path in self
                .check_cache
                .match_files_for_glob(cached_build.path(), glob)?
                .iter()
            {
                if stop() {
                    return Err(Error::Cancelled);
                }
                let data = crate::open_output(path)
                    .map_err(|e| Error::IO("reading output file", path.to_path_buf(), e))?;
                match (object::File::parse(&data), output) {
                    (Ok(f), BuildOutput::Binary { .. } | BuildOutput::Library { .. }) => {
                        match (f.architecture(), &self.arch) {
                            (object::Architecture::Aarch64, Arch::Arm64) => {}
                            (object::Architecture::X86_64, Arch::Amd64) => {}
                            (elf_arch, graph_arch) => {
                                result.verdict = CheckVerdict::Fail;
                                result.err.push(format!(
                                    "output \"{}\": {} has an ELF arch of {:?}, expected {:?}",
                                    name,
                                    path.strip_prefix(cached_build.path()).unwrap().display(),
                                    elf_arch,
                                    graph_arch,
                                ));
                            }
                        };
                    }
                    (Err(_), BuildOutput::Data { .. }) => {}
                    (
                        Ok(_),
                        BuildOutput::Data {
                            allow_executable: true,
                            ..
                        },
                    ) => {}
                    (Ok(_), BuildOutput::Data { .. }) => {
                        result.verdict = CheckVerdict::Fail;
                        result.err.push(format!(
                            "data output \"{}\" matched binary/library file {}",
                            name,
                            path.strip_prefix(cached_build.path()).unwrap().display()
                        ));
                    }
                    (
                        Err(e),
                        BuildOutput::Library {
                            allow_data: true, ..
                        },
                    ) if format!("{}", e) == "Unknown file magic"
                        || format!("{}", e) == "Could not read file magic" => {}
                    (Err(e), BuildOutput::Binary { .. } | BuildOutput::Library { .. }) => {
                        if matches!(output, BuildOutput::Binary { .. }) && is_script(&data) {
                            // Special case for binaries - its valid for it to be a #! executable.
                        } else if matches!(output, BuildOutput::Library { .. })
                            && object::read::archive::ArchiveFile::parse(&data).is_ok()
                        {
                            // Special case for libraries - its valid for it to be a .a archive object.
                        } else {
                            result.verdict = CheckVerdict::Fail;
                            result.err.push(format!(
                                "executable output \"{}\": {} is malformed (parsing error: {})",
                                name,
                                path.strip_prefix(cached_build.path()).unwrap().display(),
                                e,
                            ));
                        }
                    }
                }
            }
        }

        Ok(result)
    }
}

pub(crate) struct MissingRuntimeDeps;

impl crate::GraphBasedChecker for MissingRuntimeDeps {
    async fn check(
        self,
        ctx: &CheckCtx,
        pkg: String,
        _package_dir: &Path,
        graph: RwLockReadGuard<'_, Graph>,
        _ot: Option<OpTracker>,
    ) -> Result<CheckResult, Error> {
        let check_cache = ctx.check_cache.clone();
        let cache = ctx.cache.clone();
        let mut result = CheckResult {
            verdict: CheckVerdict::Skip,
            check: "missing runtime_deps".into(),
            err: vec![],
        };
        if ctx
            .skip_checkers
            .contains(&"missing runtime_deps".to_string())
        {
            return Ok(result);
        }

        let bsr = match graph.by_name(&pkg) {
            Some(b) => *b,
            None => {
                return Ok(result); // skip, we need the build
            }
        };

        // Clone the graph and release the read lock so other checkers can proceed.
        let graph = std::ops::Deref::deref(&graph).clone();
        let cancel = ctx.cancel.clone();
        let span = tracing::Span::current();

        crate::poll_timing::spawn_blocking(move || {
            let _enter = span.enter();
            (move || -> Result<CheckResult, Error> {
            crate::bail_if_cancelled(&cancel)?;
            let build = graph.get(&bsr).unwrap();
            let spec_hash = graph.spec_hash(&bsr);
            let cached_build = if let Ok(cached_build) = cache.read_dir(&spec_hash) {
                cached_build
            } else {
                return Ok(result); // skip, we need the cached build
            };

            // We also need the builds of all the runtime_deps
            let transitives = Transitives::new(&graph, &bsr, false)
                .transitive_runtime_deps
                .keys()
                .to_owned()
                .map(|dep| Ok::<_, CacheErr>((*dep, cache.read_dir(&graph.spec_hash(dep))?)))
                .collect::<Result<Vec<_>, _>>();
            let deps: Vec<(BuildSpecRef, DirCacheEntry<LocalDir>)> = match transitives {
                Ok(mut t) => {
                    // We need to consider imports from libraries in the current package as well
                    t.push((bsr, cache.read_dir(&spec_hash).unwrap()));
                    t
                }
                Err(_) => {
                    return Ok(result); // skip, we need the cached build of all runtime_deps
                }
            };

            result.verdict = CheckVerdict::Pass;

            // Collect:
            //  - the ELF imports that each file in each bin/lib output wants.
            //  - the interpreter of any executable scripts
            let mut all_imports: HashMap<String, HashMap<(&String, PathBuf), HashSet<String>>> =
                HashMap::with_capacity(1024);
            let mut script_interpreters: HashMap<PathBuf, (String, String)> =
                HashMap::with_capacity(32);
            for (name, output) in &build.outputs {
                let glob = output.glob();
                for path in check_cache.match_files_for_glob(cached_build.path(), glob)?.iter() {
                    // Every output file gets read and ELF-parsed below, so this
                    // is where a large package spends its time.
                    crate::bail_if_cancelled(&cancel)?;
                    let data = crate::open_output(path)
                        .map_err(|e| Error::IO("reading output file", path.to_path_buf(), e))?;
                    if let (Ok(elf), BuildOutput::Binary { .. } | BuildOutput::Library { .. }) =
                        (object::File::parse(&data), output)
                        && let Ok(imports) = elf.imports()
                    {
                        let path_in_build = path.strip_prefix(cached_build.path()).unwrap();
                        // `imports()` is a lazy iterator that reports per-import
                        // parse errors as items. A malformed entry only costs us
                        // one symbol's worth of coverage, so — like the
                        // unparseable-import-table case above — skip it and keep
                        // scanning rather than failing the whole check.
                        for import in imports {
                            let import = match import {
                                Ok(import) => import,
                                Err(e) => {
                                    tracing::warn!(
                                        path = %path.display(),
                                        "skipping unparseable import: {e}"
                                    );
                                    continue;
                                }
                            };
                            // `name()` is a name-or-ordinal: importing by ordinal
                            // is a PE concept, and there is no symbol name for
                            // us to resolve against a dependency's exports.
                            let Some(symbol_name) = import.name().into_name() else {
                                continue;
                            };
                            let lib = String::from_utf8(import.library().to_vec())
                                .map_err(|e| Error::Other(e.into()))?;
                            let symbol = String::from_utf8(symbol_name.to_vec())
                                .map_err(|e| Error::Other(e.into()))?;
                            if lib.is_empty() {
                                continue;
                            }

                            match all_imports.get_mut(&lib) {
                                None => {
                                    all_imports.insert(
                                        lib,
                                        HashMap::from_iter(
                                            [(
                                                (name, path_in_build.to_path_buf()),
                                                [symbol].into(),
                                            )],
                                        ),
                                    );
                                }
                                Some(syms_by_output_files) => {
                                    let k = (name, path_in_build.to_path_buf());
                                    match syms_by_output_files.get_mut(&k) {
                                        None => {
                                            syms_by_output_files.insert(k, [symbol].into());
                                        }
                                        Some(syms) => {
                                            syms.insert(symbol);
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if let BuildOutput::Binary {
                        glob: _,
                        allow_missing_interpreter: false,
                    } = output
                        && let Some(line) = shebang(&data)
                    {
                        // NOTE: most Linux kernels (and many Unix systems) treat everything after #!
                        // up to the first space as the interpreter, and everything after the first space
                        // as a single argument. So we just collect everything after the shebang up to
                        // the first space (or, newline).
                        let interpreter = String::from_utf8(line.to_vec())
                            .map_err(|e| Error::Other(e.into()))?
                            .trim_start()
                            .split(" ")
                            .next()
                            .unwrap()
                            .to_string();
                        script_interpreters.insert(
                            path.strip_prefix(cached_build.path())
                                .unwrap()
                                .to_path_buf(),
                            (name.clone(), interpreter),
                        );
                    }
                }
            }
            for (needed_lib, outputs) in &all_imports {
                // Resolving a lib reads and parses it for its symbol table.
                crate::bail_if_cancelled(&cancel)?;
                match find_lib_in_deps(&check_cache, needed_lib, &deps)? {
                    Some((idx, lib_path)) => {
                        // There was a library, check that all the symbols we need are present.
                        match check_cache.lib_symbols(deps[idx].0, deps[idx].1.path(), &lib_path) {
                            Ok(avail_symbols) => {
                                let missing_symbols: Vec<&String> = outputs
                                    .values()
                                    .flatten()
                                    .filter(|sym| !avail_symbols.contains(*sym))
                                    .collect();

                                if !missing_symbols.is_empty() {
                                    result.err.push(format!(
                                        "executable dependency '{}' at {}:{} missing symbols: {}. Needed by {}",
                                        needed_lib,
                                        graph.get(&deps[idx].0).unwrap().name,
                                        lib_path.display(),
                                        missing_symbols.into_iter().cloned().collect::<Vec<_>>().join(", "),
                                        outputs
                                            .keys()
                                            .map(|(_output, path)| path.display().to_string())
                                            .collect::<Vec<_>>()
                                            .join(", ")
                                    ));
                                    result.verdict = CheckVerdict::Fail;
                                }
                            }
                            Err(e) => {
                                result.err.push(format!(
                                    "executable dependency '{}' mapped to invalid executable {}:{} ({}). Needed by {}",
                                    needed_lib,
                                    graph.get(&deps[idx].0).unwrap().name,
                                    lib_path.display(),
                                    e,
                                    outputs
                                        .keys()
                                        .map(|(_output, path)| path.display().to_string())
                                        .collect::<Vec<_>>()
                                        .join(", ")
                                ));
                                result.verdict = CheckVerdict::Fail;
                            }
                        }
                    }
                    None => {
                        result.err.push(format!(
                            "executable dependency '{}' not in runtime deps, needed by {}",
                            needed_lib,
                            outputs
                                .keys()
                                .map(|(_output, path)| path.display().to_string())
                                .collect::<Vec<_>>()
                                .join(", ")
                        ));
                        result.verdict = CheckVerdict::Fail;
                    }
                }
            }

            // Lets also check that all binary outputs which are scripts (i.e. start with a shebang) declare a runtime
            // dep providing the interpreter.
            for (bin_path, (output_name, interpreter)) in script_interpreters.into_iter() {
                let interpreter = interpreter.trim_start_matches("/");

                let satisfied = deps.iter().any(|(_bsr, cache_dir)| {
                    if cache_dir.path().join(interpreter).exists() {
                        return true;
                    }
                    if let Some(rest) = interpreter.strip_prefix("bin/")
                        && cache_dir.path().join("usr/bin").join(rest).exists()
                    {
                        return true;
                    }

                    false
                });

                if !satisfied {
                    result.err.push(format!(
                        "interpreter '{}' not in runtime deps, needed by script {} (output {})",
                        interpreter,
                        bin_path.display(),
                        output_name,
                    ));
                    result.verdict = CheckVerdict::Fail;
                }
            }

            Ok(result)
            })().map_err(|e| format!("{e}"))
        })
        .await
        .map_err(|e| Error::Other(anyhow!(e)))?
        .map_err(|e| Error::Other(anyhow!(e)))
    }
}

/// `libdetbuild.so` (gominimal/pkgs#884) is the `LD_PRELOAD` shim that makes
/// a build's entropy a fixed-seed stream and pins `uname`. Anything that
/// captures the preload into what it ships (a libtool wrapper, `config.status`,
/// a `.pc` or cmake file, a script that re-execs with the build's environment)
/// carries it to users, whose processes would then draw guessable keys. So no
/// output may mention it, by the byte string `libdetbuild`. The `detbuild`
/// package, which ships the library itself, is the one exemption (#2489).
pub(crate) struct OutputsFreeOfDetbuild;

/// The name this check reports under, and the one `skip_checkers` takes.
const NO_DETBUILD_CHECK: &str = "no libdetbuild in outputs";
/// What no output may contain.
const DETBUILD_NEEDLE: &[u8] = b"libdetbuild";
/// The package that legitimately ships the library.
const DETBUILD_PACKAGE: &str = "detbuild";

impl crate::GraphBasedChecker for OutputsFreeOfDetbuild {
    async fn check(
        self,
        ctx: &CheckCtx,
        pkg: String,
        _package_dir: &Path,
        graph: RwLockReadGuard<'_, Graph>,
        _ot: Option<OpTracker>,
    ) -> Result<CheckResult, Error> {
        let cache = ctx.cache.clone();
        let result = CheckResult {
            verdict: CheckVerdict::Skip,
            check: NO_DETBUILD_CHECK.into(),
            err: vec![],
        };
        if ctx.skip_checkers.contains(&NO_DETBUILD_CHECK.to_string()) {
            return Ok(result);
        }
        let bsr = match graph.by_name(&pkg) {
            Some(b) => *b,
            None => return Ok(result), // skip: nothing to check against
        };
        // Copy out what the scan needs, so the guard drops before the scan.
        let scan = DetbuildScan {
            name: graph.get(&bsr).unwrap().name.clone(),
            globs: graph
                .get(&bsr)
                .unwrap()
                .outputs
                .values()
                .map(|o| o.glob().clone())
                .collect(),
            spec_hash: graph.spec_hash(&bsr),
            cache,
            check_cache: ctx.check_cache.clone(),
            cancel: ctx.cancel.clone(),
        };
        drop(graph);
        let span = tracing::Span::current();
        // The closure's error is a `String`: `Error` is not `Send`, and a
        // blocking task's result must be, as `MissingRuntimeDeps` does it.
        crate::poll_timing::spawn_blocking(move || {
            let _enter = span.enter();
            scan.verdict(result).map_err(|e| format!("{e}"))
        })
        .await
        .map_err(|e| Error::Other(anyhow!(e)))?
        .map_err(|e| Error::Other(anyhow!(e)))
    }
}

/// One package's scan: what names its cached build, its name and output
/// globs, the cache, the check cache the other output checkers walk
/// through, and the cancel token. Built under the graph's guard, run on the
/// blocking pool without it.
struct DetbuildScan {
    name: String,
    globs: Vec<String>,
    spec_hash: common::SpecHash,
    cache: Cache<LocalDir>,
    check_cache: std::sync::Arc<CheckCache>,
    cancel: tokio_util::sync::CancellationToken,
}

impl DetbuildScan {
    /// Skip for the exempt package, without reading anything, and for a
    /// package with no cached build; otherwise pass, or fail naming every
    /// output that contains the needle.
    fn verdict(&self, mut result: CheckResult) -> Result<CheckResult, Error> {
        crate::bail_if_cancelled(&self.cancel)?;
        if self.name == DETBUILD_PACKAGE {
            return Ok(result);
        }
        // No cached build is a skip; a cache that cannot be read is an
        // error, never a silent pass over an output that exists.
        let cached_build = match self.cache.read_dir(&self.spec_hash) {
            Ok(c) => c,
            Err(lcache::CacheErr::NotFound) => return Ok(result),
            Err(e) => {
                return Err(Error::Other(
                    anyhow::Error::from(e)
                        .context(format!("reading the cached build of {}", self.name)),
                ));
            }
        };
        result.verdict = CheckVerdict::Pass;
        let root = cached_build.path();
        for path in self.files_naming_detbuild(self.output_files(root)?)? {
            result.verdict = CheckVerdict::Fail;
            result.err.push(format!(
                "{} contains the text `libdetbuild`.",
                path.strip_prefix(root).unwrap_or(&path).display()
            ));
        }
        if !result.err.is_empty() {
            result.err.push(DETBUILD_LEAK_EXPLANATION.into());
        }
        Ok(result)
    }

    /// The output files under every output glob: each file once, however
    /// many globs name it, in path order. The walk is the check cache's, so
    /// a `(root, glob)` the other output checkers already walked is not
    /// walked again, and it does not follow a symlinked directory.
    fn output_files(&self, root: &Path) -> Result<BTreeSet<PathBuf>, Error> {
        let mut files = BTreeSet::new();
        for glob in &self.globs {
            crate::bail_if_cancelled(&self.cancel)?;
            let matched = self.check_cache.match_files_for_glob(root, glob)?;
            files.extend(matched.iter().cloned());
        }
        Ok(files)
    }

    /// The files among `files` that contain the needle. A read that stops
    /// for a cancellation is `Error::Cancelled`, never a clean file.
    fn files_naming_detbuild(&self, files: BTreeSet<PathBuf>) -> Result<Vec<PathBuf>, Error> {
        let stop = || self.cancel.is_cancelled();
        files
            .into_iter()
            .map(|path| match file_contains(&path, DETBUILD_NEEDLE, &stop) {
                Ok(Some(true)) => Ok(Some(path)),
                Ok(Some(false)) => Ok(None),
                Ok(None) => {
                    crate::bail_if_cancelled(&self.cancel)?;
                    Err(Error::Other(anyhow!(
                        "the scan of {} stopped without a cancellation",
                        path.display()
                    )))
                }
                Err(e) => Err(Error::IO("reading output file", path, e)),
            })
            .filter_map(Result::transpose)
            .collect()
    }
}

/// What a package author reads once, after the line for each output that
/// names the shim: what the leak does to the people who run the package, and
/// the fix. It names no skip flag: the `detbuild` package is exempt in code,
/// and skipping this check for any other package ships the leak.
const DETBUILD_LEAK_EXPLANATION: &str = "The build wrote the name of its build-time preload \
    library into the outputs above. A program started through one of them can load that \
    library, and then its random numbers come from a fixed seed, so any key it makes can be \
    guessed. Rebuilding with a fix does not change a key made before it. Change the package's \
    build so that no output names the library.";

/// Whether `path` contains `needle`: the file read in 64 KiB chunks, each
/// searched with `memmem`, with `needle.len() - 1` bytes carried between
/// chunks so a match that straddles a boundary is seen. `stop` is asked
/// before every chunk; once it returns true the read ends with `None`.
fn file_contains(
    path: &Path,
    needle: &[u8],
    stop: &dyn Fn() -> bool,
) -> std::io::Result<Option<bool>> {
    use std::io::Read as _;
    let finder = memchr::memmem::Finder::new(needle);
    let mut file = std::fs::File::open(path)?;
    let keep = needle.len().saturating_sub(1);
    let mut chunk = vec![0u8; 1 << 16];
    let mut window: Vec<u8> = Vec::with_capacity(keep + chunk.len());
    loop {
        if stop() {
            return Ok(None);
        }
        let n = file.read(&mut chunk)?;
        if n == 0 {
            return Ok(Some(false));
        }
        window.extend_from_slice(&chunk[..n]);
        if finder.find(&window).is_some() {
            return Ok(Some(true));
        }
        let start = window.len().saturating_sub(keep);
        window.drain(..start);
    }
}

fn find_lib_in_deps(
    check_cache: &CheckCache,
    lib: &str,
    deps: &[(BuildSpecRef, DirCacheEntry<LocalDir>)],
) -> Result<Option<(usize, PathBuf)>, Error> {
    let glob = if lib.starts_with("/") {
        lib.to_string()
    } else {
        String::from("**/") + lib
    };

    for (i, (_bsr, dep_files)) in deps.iter().enumerate() {
        let base = dep_files.path();

        if let Some(candidate) = check_cache
            .match_files_for_glob(dep_files.path(), &glob)?
            .first()
        {
            return Ok(Some((
                i,
                candidate.strip_prefix(base).unwrap().to_path_buf(),
            )));
        }
    }

    Ok(None)
}

/// Whether `data` starts with `#!`.
fn is_script<'a, R: object::ReadRef<'a>>(data: R) -> bool {
    data.read_bytes_at(0, 2).is_ok_and(|b| b == b"#!")
}

/// What follows `#!` up to the first newline: `None` if `data` is not a
/// script, or is one with no newline (which names no interpreter).
fn shebang<'a, R: object::ReadRef<'a>>(data: R) -> Option<&'a [u8]> {
    if !is_script(data) {
        return None;
    }
    let len = data.len().ok()?;
    data.read_bytes_at_until(2..len, b'\n').ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shebang_reads_through_a_read_cache() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("s");
        std::fs::write(&script, b"#! /usr/bin/env python3 -u\nprint(1)\n").unwrap();
        let cache = crate::open_output(&script).unwrap();
        assert!(is_script(&cache));
        assert_eq!(shebang(&cache), Some(&b" /usr/bin/env python3 -u"[..]));
        let no_newline = dir.path().join("n");
        std::fs::write(&no_newline, b"#!/bin/sh").unwrap();
        assert_eq!(shebang(&crate::open_output(&no_newline).unwrap()), None);
        let elf_ish = dir.path().join("e");
        std::fs::write(&elf_ish, b"\x7fELF").unwrap();
        assert!(!is_script(&crate::open_output(&elf_ish).unwrap()));
    }
    use crate::{CheckCtx, CheckVerdict, GraphBasedChecker};
    use decode::Layer;
    use graph::Graph;
    use lcache::{Cache, EntryMeta, MetaInner};
    use std::path::PathBuf;
    use std::sync::Arc;
    use tokio::sync::RwLock;

    /// Builds a minimal `CheckCtx` backed by a real `Cache<LocalDir>` rooted at
    /// `cache_dir`.  The directory must already exist before calling this helper.
    fn make_ctx(cache_dir: &std::path::Path, skip_checkers: Vec<String>) -> CheckCtx {
        let cache = Cache::at_dir(cache_dir).expect("Cache::at_dir");
        CheckCtx::new(
            vec![],
            skip_checkers,
            false,
            None,
            cache_dir.to_path_buf(),
            cache,
            None,
            None,
        )
    }

    /// Returns a unique temporary directory path under the system temp dir,
    /// creating it on disk so that `Cache::at_dir` (which calls `canonicalize`)
    /// succeeds.
    fn make_tmp_dir(suffix: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "check_outputs_test_{}_{suffix}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create test tmp dir");
        dir
    }

    /// When "missing runtime_deps" appears in `skip_checkers`, the checker must
    /// return `CheckVerdict::Skip` immediately without inspecting the graph or
    /// the cache.
    #[tokio::test]
    async fn missing_runtime_deps_skip_via_skip_checkers() {
        let tmpdir = make_tmp_dir("skip_checkers");
        let ctx = make_ctx(&tmpdir, vec!["missing runtime_deps".to_string()]);

        let graph = Arc::new(RwLock::new(Graph::new()));
        let guard = graph.read().await;
        let result = MissingRuntimeDeps
            .check(&ctx, "any-pkg".to_string(), &tmpdir, guard, None)
            .await
            .expect("check should not error");

        assert!(
            matches!(result.verdict, CheckVerdict::Skip),
            "expected Skip when checker is in skip_checkers, got {:?}",
            result.verdict
        );

        std::fs::remove_dir_all(&tmpdir).expect("cleanup test tmp dir");
    }

    /// When the package name is not present in the graph, the checker must
    /// return `CheckVerdict::Skip` (it has nothing to check against).
    #[tokio::test]
    async fn missing_runtime_deps_skip_package_not_in_graph() {
        let tmpdir = make_tmp_dir("no_pkg");
        let ctx = make_ctx(&tmpdir, vec![]);

        let graph = Arc::new(RwLock::new(Graph::new()));
        let guard = graph.read().await;
        let result = MissingRuntimeDeps
            .check(
                &ctx,
                "nonexistent-package".to_string(),
                &tmpdir,
                guard,
                None,
            )
            .await
            .expect("check should not error");

        assert!(
            matches!(result.verdict, CheckVerdict::Skip),
            "expected Skip when package is absent from graph, got {:?}",
            result.verdict
        );

        std::fs::remove_dir_all(&tmpdir).expect("cleanup test tmp dir");
    }

    /// Serializes the `CARGO_MANIFEST_DIR` redirect in `graph_with_pkg` so
    /// concurrent ingesting tests never race on the process environment.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Stage one finalized build with one file in its `bin/` output.
    async fn staged_build_with_file(
        ctx: &CheckCtx,
        graph: &Arc<RwLock<Graph>>,
        pkg: &str,
        file: &str,
        contents: &[u8],
    ) {
        staged_build(ctx, graph, pkg, |root| {
            std::fs::write(root.join(file), contents).expect("write output file");
        })
        .await;
    }

    /// Stage one finalized build: a `bin/` directory, then whatever `fill`
    /// writes under the build's root.
    async fn staged_build(
        ctx: &CheckCtx,
        graph: &Arc<RwLock<Graph>>,
        pkg: &str,
        fill: impl FnOnce(&std::path::Path),
    ) {
        let spec_hash = {
            let g = graph.read().await;
            g.spec_hash(g.by_name(pkg).expect("pkg in graph"))
        };
        let pending = ctx.cache.write_dir(&spec_hash).expect("write cache dir");
        std::fs::create_dir_all(pending.path().join("bin")).expect("bin dir");
        fill(pending.path());
        pending
            .finalize(EntryMeta {
                inner: MetaInner::Spec(pkg.to_string()),
                ..Default::default()
            })
            .expect("finalize cache entry");
    }

    fn pkg_with_bin_output(name: &str) -> Arc<RwLock<Graph>> {
        graph_with_pkg(&format!(
            r#"
            let {{BuildSpec, OutputData, ..}} = import "minimal.ncl" in
            {{
                name = "{name}",
                build_deps = [],
                cmd = "",
                outputs = {{ bin = {{glob = "bin/*"}} | OutputData }},
            }} | BuildSpec
            "#
        ))
    }

    /// #2489: outputs that name `libdetbuild` (here a libtool-style wrapper
    /// that recorded the build's `LD_PRELOAD`, and a libtool `.la`) fail the
    /// check: one short line names each file, then one explanation follows.
    #[tokio::test]
    async fn no_detbuild_fails_when_an_output_names_it() {
        let tmpdir = make_tmp_dir("detbuild_leak");
        let ctx = make_ctx(&tmpdir, vec![]);
        let graph = pkg_with_bin_output("wrapped");
        staged_build(&ctx, &graph, "wrapped", |root| {
            std::fs::write(
                root.join("bin/wrapped"),
                b"#!/bin/sh\nLD_PRELOAD=/usr/lib/minimal/libdetbuild.so exec /usr/bin/real \"$@\"\n",
            )
            .expect("write wrapper");
            std::fs::write(
                root.join("bin/wrapped.la"),
                b"dependency_libs=' /usr/lib/minimal/libdetbuild.so'\n",
            )
            .expect("write libtool archive");
            std::fs::write(root.join("bin/clean"), b"#!/bin/sh\nexec /usr/bin/real\n")
                .expect("write clean file");
        })
        .await;

        let guard = graph.read().await;
        let result = OutputsFreeOfDetbuild
            .check(&ctx, "wrapped".to_string(), &tmpdir, guard, None)
            .await
            .expect("check should not error");
        assert!(
            matches!(result.verdict, CheckVerdict::Fail),
            "a leaked preload must fail, got {:?}",
            result.verdict
        );
        assert_eq!(
            result.err[..2],
            [
                "bin/wrapped contains the text `libdetbuild`.",
                "bin/wrapped.la contains the text `libdetbuild`.",
            ],
            "one line per leaking file, in path order: {:?}",
            result.err
        );
        assert_eq!(
            result.err.len(),
            3,
            "then one explanation: {:?}",
            result.err
        );
        let explanation = &result.err[2];
        assert!(
            explanation.contains("any key it makes can be guessed"),
            "the explanation says what the leak does: {explanation:?}"
        );
        assert!(
            explanation
                .ends_with("Change the package's build so that no output names the library."),
            "the explanation ends on the fix: {explanation:?}"
        );
        // `min check` refuses the flag, and skipping ships the leak.
        assert!(
            !explanation.contains("--skip"),
            "the explanation names no skip flag: {explanation:?}"
        );

        std::fs::remove_dir_all(&tmpdir).expect("cleanup test tmp dir");
    }

    /// An output with no mention of the shim passes with no errors, including
    /// a file larger than one read chunk whose only near-miss straddles the
    /// chunk boundary.
    #[tokio::test]
    async fn no_detbuild_passes_a_clean_output() {
        let tmpdir = make_tmp_dir("detbuild_clean");
        let ctx = make_ctx(&tmpdir, vec![]);
        let graph = pkg_with_bin_output("clean");
        let mut big = vec![b'x'; (1 << 16) - 5];
        big.extend_from_slice(b"libdet-build"); // not the needle, across the boundary
        big.extend(std::iter::repeat_n(b'y', 1000));
        staged_build_with_file(&ctx, &graph, "clean", "bin/clean", &big).await;

        let guard = graph.read().await;
        let result = OutputsFreeOfDetbuild
            .check(&ctx, "clean".to_string(), &tmpdir, guard, None)
            .await
            .expect("check should not error");
        assert!(
            matches!(result.verdict, CheckVerdict::Pass),
            "got {:?} {:?}",
            result.verdict,
            result.err
        );
        assert!(result.err.is_empty());

        std::fs::remove_dir_all(&tmpdir).expect("cleanup test tmp dir");
    }

    /// The needle straddling a chunk boundary is still found.
    #[tokio::test]
    async fn no_detbuild_sees_a_match_across_a_chunk_boundary() {
        let tmpdir = make_tmp_dir("detbuild_boundary");
        let ctx = make_ctx(&tmpdir, vec![]);
        let graph = pkg_with_bin_output("split");
        let mut big = vec![b'x'; (1 << 16) - 4];
        big.extend_from_slice(b"libdetbuild.so");
        staged_build_with_file(&ctx, &graph, "split", "bin/split", &big).await;

        let guard = graph.read().await;
        let result = OutputsFreeOfDetbuild
            .check(&ctx, "split".to_string(), &tmpdir, guard, None)
            .await
            .expect("check should not error");
        assert!(
            matches!(result.verdict, CheckVerdict::Fail),
            "got {:?}",
            result.verdict
        );

        std::fs::remove_dir_all(&tmpdir).expect("cleanup test tmp dir");
    }

    /// The `detbuild` package ships the library itself and is exempt: the
    /// check skips it without reading its output.
    #[tokio::test]
    async fn no_detbuild_exempts_the_detbuild_package() {
        let tmpdir = make_tmp_dir("detbuild_self");
        let ctx = make_ctx(&tmpdir, vec![]);
        let graph = pkg_with_bin_output("detbuild");
        staged_build_with_file(
            &ctx,
            &graph,
            "detbuild",
            "bin/libdetbuild.so",
            b"libdetbuild",
        )
        .await;

        let guard = graph.read().await;
        let result = OutputsFreeOfDetbuild
            .check(&ctx, "detbuild".to_string(), &tmpdir, guard, None)
            .await
            .expect("check should not error");
        assert!(
            matches!(result.verdict, CheckVerdict::Skip),
            "got {:?}",
            result.verdict
        );

        std::fs::remove_dir_all(&tmpdir).expect("cleanup test tmp dir");
    }

    /// A cancelled check never reports a file it stopped reading as clean:
    /// the files are listed, the token fires, and the reads end in
    /// `Error::Cancelled`, not in an empty list of leaks.
    #[tokio::test]
    async fn no_detbuild_a_cancelled_read_is_never_clean() {
        let tmpdir = make_tmp_dir("detbuild_cancel");
        let ctx = make_ctx(&tmpdir, vec![]);
        let graph = pkg_with_bin_output("cancelled");
        staged_build_with_file(&ctx, &graph, "cancelled", "bin/x", b"libdetbuild").await;
        let scan = {
            let g = graph.read().await;
            DetbuildScan {
                name: "cancelled".into(),
                globs: vec!["bin/*".into()],
                spec_hash: g.spec_hash(g.by_name("cancelled").unwrap()),
                cache: ctx.cache.clone(),
                check_cache: ctx.check_cache.clone(),
                cancel: tokio_util::sync::CancellationToken::new(),
            }
        };
        let root = scan.cache.read_dir(&scan.spec_hash).expect("cached build");
        let files = scan.output_files(root.path()).expect("walk");
        assert_eq!(files.len(), 1, "{files:?}");
        // The walk went through the check cache the sibling checkers share.
        assert!(
            ctx.check_cache
                .glob_cache
                .contains_key(&(root.path().to_path_buf(), "bin/*".to_string())),
            "the scan walked outside the check cache"
        );

        scan.cancel.cancel();
        let got = scan.files_naming_detbuild(files);
        assert!(matches!(got, Err(Error::Cancelled)), "got {got:?}");

        std::fs::remove_dir_all(&tmpdir).expect("cleanup test tmp dir");
    }

    /// A read that `stop` ends after the first chunk returns `None`, even
    /// though the needle sits in the second chunk.
    #[test]
    fn file_contains_stops_between_chunks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("big");
        let mut bytes = vec![b'x'; 1 << 16];
        bytes.extend_from_slice(b"libdetbuild");
        std::fs::write(&path, &bytes).unwrap();
        let asked = std::cell::Cell::new(0);
        let stop = || {
            asked.set(asked.get() + 1);
            asked.get() > 1
        };
        assert_eq!(file_contains(&path, DETBUILD_NEEDLE, &stop).unwrap(), None);
        assert_eq!(
            file_contains(&path, DETBUILD_NEEDLE, &|| false).unwrap(),
            Some(true)
        );
    }

    /// A cache that fails to read for a reason other than a missing entry is
    /// an error that names the package and prints the cause once.
    #[tokio::test]
    async fn no_detbuild_reports_a_cache_read_error_with_its_cause() {
        let tmpdir = make_tmp_dir("detbuild_cache_err");
        let ctx = make_ctx(&tmpdir, vec![]);
        let graph = pkg_with_bin_output("unreadable");
        let hex = {
            let g = graph.read().await;
            g.spec_hash(g.by_name("unreadable").unwrap()).0.to_hex()
        };
        // Entries live at <cache>/<first two hex digits>/<rest>: a file where
        // that first directory belongs fails the read with ENOTDIR.
        let blocker = tmpdir.join(&hex.as_str()[..2]);
        std::fs::write(&blocker, b"").expect("write blocker");
        let cause = std::fs::canonicalize(blocker.join(&hex.as_str()[2..])).unwrap_err();

        let guard = graph.read().await;
        let err = OutputsFreeOfDetbuild
            .check(&ctx, "unreadable".to_string(), &tmpdir, guard, None)
            .await
            .expect_err("an unreadable cache is an error, never a skip");
        assert_eq!(
            err.to_string(),
            format!("reading the cached build of unreadable: i/o error: {cause}")
        );

        std::fs::remove_dir_all(&tmpdir).expect("cleanup test tmp dir");
    }

    /// Two output globs that both name a leaking file report it once, and a
    /// symlink loop in the output (`loop -> .`, `bin/up -> ..`) ends the walk
    /// instead of descending until the kernel's link limit.
    #[tokio::test]
    async fn no_detbuild_reports_each_file_once_across_a_symlink_loop() {
        let tmpdir = make_tmp_dir("detbuild_loop");
        let ctx = make_ctx(&tmpdir, vec![]);
        let graph = graph_with_pkg(
            r#"
            let {BuildSpec, OutputData, ..} = import "minimal.ncl" in
            {
                name = "looped",
                build_deps = [],
                cmd = "",
                outputs = {
                    bin = {glob = "bin/*"} | OutputData,
                    all = {glob = "**/*"} | OutputData,
                },
            } | BuildSpec
            "#,
        );
        staged_build(&ctx, &graph, "looped", |root| {
            std::fs::write(root.join("bin/wrapped"), b"LD_PRELOAD=libdetbuild.so")
                .expect("write output file");
            std::os::unix::fs::symlink(".", root.join("loop")).expect("loop link");
            std::os::unix::fs::symlink("..", root.join("bin/up")).expect("up link");
        })
        .await;

        let guard = graph.read().await;
        let result = OutputsFreeOfDetbuild
            .check(&ctx, "looped".to_string(), &tmpdir, guard, None)
            .await
            .expect("check should not error");
        assert!(
            matches!(result.verdict, CheckVerdict::Fail),
            "{:?}",
            result.verdict
        );
        assert_eq!(
            result.err[0], "bin/wrapped contains the text `libdetbuild`.",
            "{:?}",
            result.err
        );
        assert_eq!(
            result.err.len(),
            2,
            "one file, one line, one explanation: {:?}",
            result.err
        );

        std::fs::remove_dir_all(&tmpdir).expect("cleanup test tmp dir");
    }

    /// The walk every glob-reading checker shares does not follow a symlinked
    /// directory: a loop (`loop -> .`) adds no paths, and a library under
    /// `usr/lib` is found once by `**/` even with `usr/lib64 -> lib` beside it.
    #[test]
    fn the_check_cache_walk_follows_no_symlinked_directory() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path();
        std::fs::create_dir_all(root.join("usr/lib")).unwrap();
        std::fs::write(root.join("usr/lib/libfoo.so.1"), b"elf").unwrap();
        std::os::unix::fs::symlink("lib", root.join("usr/lib64")).unwrap();
        std::os::unix::fs::symlink(".", root.join("loop")).unwrap();
        let check_cache = crate::CheckCache::new();
        let all = check_cache.match_files_for_glob(root, "**/*").unwrap();
        assert_eq!(*all, vec![root.join("usr/lib/libfoo.so.1")]);
        let lib = check_cache
            .match_files_for_glob(root, "**/libfoo.so.1")
            .unwrap();
        assert_eq!(*lib, vec![root.join("usr/lib/libfoo.so.1")]);
    }

    /// `output types valid` ends over an output with two links back to its
    /// root (`loop -> .`, `bin/up -> ..`), which a following walk descends
    /// about 2^40 times.
    #[tokio::test]
    async fn output_types_valid_ends_across_a_symlink_loop() {
        let tmpdir = make_tmp_dir("types_loop");
        let ctx = make_ctx(&tmpdir, vec![]);
        let graph = pkg_with_bin_output("looped");
        staged_build(&ctx, &graph, "looped", |root| {
            std::fs::write(root.join("bin/data"), b"data").expect("write output file");
            std::os::unix::fs::symlink(".", root.join("loop")).expect("loop link");
            std::os::unix::fs::symlink("..", root.join("bin/up")).expect("up link");
        })
        .await;

        let guard = graph.read().await;
        let result = OutputTypesValid
            .check(&ctx, "looped".to_string(), &tmpdir, guard, None)
            .await
            .expect("check should not error");
        assert!(
            matches!(result.verdict, CheckVerdict::Pass),
            "{:?} {:?}",
            result.verdict,
            result.err
        );

        std::fs::remove_dir_all(&tmpdir).expect("cleanup test tmp dir");
    }

    /// A binary output that is neither an ELF file nor a `#!` script fails
    /// `output types valid`, naming the file, while a script beside it passes.
    /// The walk that reads them runs on the blocking pool, so a measured
    /// check counts it as offloaded work rather than as time it held the
    /// polling thread.
    #[tokio::test]
    async fn output_types_valid_fails_a_malformed_binary_off_the_polling_thread() {
        let tmpdir = make_tmp_dir("types_malformed");
        let ctx = make_ctx(&tmpdir, vec![]);
        let graph = graph_with_pkg(
            r#"
            let {BuildSpec, OutputBin, ..} = import "minimal.ncl" in
            {
                name = "malformed",
                build_deps = [],
                cmd = "",
                outputs = {
                    bin = {glob = "bin/*", allow_missing_interpreter = false} | OutputBin,
                },
            } | BuildSpec
            "#,
        );
        staged_build(&ctx, &graph, "malformed", |root| {
            std::fs::write(root.join("bin/tool"), b"not an executable")
                .expect("write malformed binary");
            std::fs::write(root.join("bin/run"), b"#!/bin/sh\necho hi\n").expect("write script");
        })
        .await;

        let guard = graph.read().await;
        let (result, timing) = crate::poll_timing::poll_timed(
            true,
            OutputTypesValid.check(&ctx, "malformed".to_string(), &tmpdir, guard, None),
        )
        .await;
        let result = result.expect("check should not error");
        assert!(
            matches!(result.verdict, CheckVerdict::Fail),
            "{:?} {:?}",
            result.verdict,
            result.err
        );
        assert_eq!(
            result.err.len(),
            1,
            "only bin/tool is malformed: {:?}",
            result.err
        );
        assert!(
            result.err[0].contains("bin/tool") && result.err[0].contains("is malformed"),
            "{:?}",
            result.err
        );
        assert!(
            timing.offloaded.wall > std::time::Duration::ZERO,
            "the walk ran on the blocking pool: {timing:?}"
        );

        std::fs::remove_dir_all(&tmpdir).expect("cleanup test tmp dir");
    }

    /// A package with one binary output, `bin/*`, for the output-types tests.
    fn pkg_with_binary_output(name: &str) -> Arc<RwLock<Graph>> {
        graph_with_pkg(&format!(
            r#"
            let {{BuildSpec, OutputBin, ..}} = import "minimal.ncl" in
            {{
                name = "{name}",
                build_deps = [],
                cmd = "",
                outputs = {{
                    bin = {{glob = "bin/*", allow_missing_interpreter = false}} | OutputBin,
                }},
            }} | BuildSpec
            "#
        ))
    }

    /// The output-types walk `OutputTypesValid` would run for `pkg`, with a
    /// fresh cancel token of its own.
    async fn output_types_scan(
        ctx: &CheckCtx,
        graph: &Arc<RwLock<Graph>>,
        pkg: &str,
    ) -> OutputTypesScan {
        let g = graph.read().await;
        let bsr = *g.by_name(pkg).expect("pkg in graph");
        OutputTypesScan {
            outputs: g
                .get(&bsr)
                .unwrap()
                .outputs
                .iter()
                .map(|(name, output)| (name.clone(), output.clone()))
                .collect(),
            arch: g.target().arch().clone(),
            spec_hash: g.spec_hash(&bsr),
            cache: ctx.cache.clone(),
            check_cache: ctx.check_cache.clone(),
            cancel: tokio_util::sync::CancellationToken::new(),
        }
    }

    fn output_types_result() -> CheckResult {
        CheckResult {
            verdict: CheckVerdict::Skip,
            check: "output types valid".into(),
            err: vec![],
        }
    }

    /// A token that has fired before the walk starts ends it in
    /// `Error::Cancelled`, even for a cached build with no output files,
    /// which uncancelled passes.
    #[tokio::test]
    async fn output_types_valid_cancelled_before_the_cache_read_never_passes() {
        let tmpdir = make_tmp_dir("types_cancel_first");
        let ctx = make_ctx(&tmpdir, vec![]);
        let graph = pkg_with_binary_output("empty");
        staged_build(&ctx, &graph, "empty", |_| {}).await;
        let scan = output_types_scan(&ctx, &graph, "empty").await;

        let open = scan
            .verdict(output_types_result())
            .expect("uncancelled walk");
        assert!(
            matches!(open.verdict, CheckVerdict::Pass),
            "{:?}",
            open.verdict
        );

        scan.cancel.cancel();
        let got = scan.verdict(output_types_result());
        assert!(matches!(got, Err(Error::Cancelled)), "got {got:?}");

        std::fs::remove_dir_all(&tmpdir).expect("cleanup test tmp dir");
    }

    /// A token that fires after the first of two output files has been read
    /// ends the walk in `Error::Cancelled` before the second is read, never
    /// in the `Pass` the two scripts earn uncancelled.
    #[tokio::test]
    async fn output_types_valid_cancelled_mid_walk_never_passes() {
        let tmpdir = make_tmp_dir("types_cancel_mid");
        let ctx = make_ctx(&tmpdir, vec![]);
        let graph = pkg_with_binary_output("two");
        staged_build(&ctx, &graph, "two", |root| {
            std::fs::write(root.join("bin/a"), b"#!/bin/sh\necho a\n").expect("write a");
            std::fs::write(root.join("bin/b"), b"#!/bin/sh\necho b\n").expect("write b");
        })
        .await;
        let scan = output_types_scan(&ctx, &graph, "two").await;

        let open = scan
            .verdict(output_types_result())
            .expect("uncancelled walk");
        assert!(
            matches!(open.verdict, CheckVerdict::Pass),
            "{:?} {:?}",
            open.verdict,
            open.err
        );

        // Asked once before the cache read, then once per file: the third
        // ask, before the second file, fires the token.
        let asked = std::cell::Cell::new(0);
        let stop = || {
            asked.set(asked.get() + 1);
            if asked.get() == 3 {
                scan.cancel.cancel();
            }
            scan.cancel.is_cancelled()
        };
        let got = scan.walk(output_types_result(), &stop);
        assert!(matches!(got, Err(Error::Cancelled)), "got {got:?}");
        assert_eq!(asked.get(), 3, "the walk went on after the token fired");

        std::fs::remove_dir_all(&tmpdir).expect("cleanup test tmp dir");
    }

    /// Named in `skip_checkers`, or with no cached build, the check skips.
    #[tokio::test]
    async fn no_detbuild_skips_when_asked_or_uncached() {
        let tmpdir = make_tmp_dir("detbuild_skip");
        let ctx = make_ctx(&tmpdir, vec![NO_DETBUILD_CHECK.to_string()]);
        let graph = pkg_with_bin_output("anything");
        let guard = graph.read().await;
        let result = OutputsFreeOfDetbuild
            .check(&ctx, "anything".to_string(), &tmpdir, guard, None)
            .await
            .expect("check should not error");
        assert!(matches!(result.verdict, CheckVerdict::Skip));

        let ctx = make_ctx(&tmpdir, vec![]);
        let guard = graph.read().await;
        let result = OutputsFreeOfDetbuild
            .check(&ctx, "anything".to_string(), &tmpdir, guard, None)
            .await
            .expect("check should not error");
        assert!(
            matches!(result.verdict, CheckVerdict::Skip),
            "uncached: {:?}",
            result.verdict
        );

        std::fs::remove_dir_all(&tmpdir).expect("cleanup test tmp dir");
    }

    /// Ingests a single inline-Nickel package into a fresh graph and returns it
    /// wrapped for the checker. The package declares no runtime deps, so its
    /// transitive runtime-dep set is empty.
    ///
    /// `Layer::new_for_test` resolves `import "minimal.ncl"` relative to
    /// `CARGO_MANIFEST_DIR/minimal-ncl`, a directory the `check` crate does not
    /// ship. We point the variable at the `stdlib` crate (which owns the
    /// canonical `minimal-ncl`) for the duration of the parse, mirroring the
    /// redirect used by the `minimal` crate's tests.
    fn graph_with_pkg(nickel: &str) -> Arc<RwLock<Graph>> {
        let stdlib = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../stdlib")
            .canonicalize()
            .expect("stdlib crate dir must exist");
        let layer = {
            let _guard = ENV_LOCK.lock().expect("env lock");
            let prev_manifest_dir = std::env::var_os("CARGO_MANIFEST_DIR");
            // SAFETY: every test that mutates CARGO_MANIFEST_DIR does so while
            // holding ENV_LOCK, and no other code in this test binary reads the
            // variable, so this set never races with another thread's access.
            unsafe {
                std::env::set_var("CARGO_MANIFEST_DIR", &stdlib);
            }
            let parsed = Layer::new_for_test(nickel.to_string());
            // Restore the prior value before releasing ENV_LOCK so the redirect
            // cannot leak into later tests and make them order-dependent.
            // SAFETY: same invariant as the set above — still under ENV_LOCK.
            unsafe {
                match prev_manifest_dir {
                    Some(v) => std::env::set_var("CARGO_MANIFEST_DIR", v),
                    None => std::env::remove_var("CARGO_MANIFEST_DIR"),
                }
            }
            parsed.expect("parse test layer")
        };
        let graph = Graph::new().ingest(layer).expect("ingest test layer");
        Arc::new(RwLock::new(graph))
    }

    /// When the package exists in the graph but its build artifacts were never
    /// committed to the cache, the checker has nothing to inspect and must
    /// return `Skip` rather than erroring or failing.
    #[tokio::test]
    async fn missing_runtime_deps_skip_when_build_not_cached() {
        let tmpdir = make_tmp_dir("no_cached_build");
        let ctx = make_ctx(&tmpdir, vec![]);

        let graph = graph_with_pkg(
            r#"
            let {BuildSpec, OutputData, ..} = import "minimal.ncl" in
            {
                name = "uncached",
                build_deps = [],
                cmd = "",
                outputs = { out = {glob = "out"} | OutputData },
            } | BuildSpec
            "#,
        );
        let guard = graph.read().await;
        let result = MissingRuntimeDeps
            .check(&ctx, "uncached".to_string(), &tmpdir, guard, None)
            .await
            .expect("check should not error when the build is uncached");

        assert!(
            matches!(result.verdict, CheckVerdict::Skip),
            "expected Skip when the package build is absent from the cache, got {:?}",
            result.verdict
        );

        std::fs::remove_dir_all(&tmpdir).expect("cleanup test tmp dir");
    }

    /// A package whose only output is plain data (not an ELF object) imports no
    /// executable dependency, so the checker must report `Pass` with no errors.
    #[tokio::test]
    async fn missing_runtime_deps_pass_when_outputs_have_no_elf_imports() {
        let tmpdir = make_tmp_dir("pass_no_imports");
        let ctx = make_ctx(&tmpdir, vec![]);

        let graph = graph_with_pkg(
            r#"
            let {BuildSpec, OutputData, ..} = import "minimal.ncl" in
            {
                name = "datapkg",
                build_deps = [],
                cmd = "",
                outputs = { doc = {glob = "readme.txt"} | OutputData },
            } | BuildSpec
            "#,
        );

        // Fake a completed build: a single non-ELF data file. The checker should
        // collect no imports and no script interpreters from it.
        let spec_hash = {
            let g = graph.read().await;
            g.spec_hash(g.by_name("datapkg").expect("pkg in graph"))
        };
        let pending = ctx.cache.write_dir(&spec_hash).expect("write cache dir");
        std::fs::write(
            pending.path().join("readme.txt"),
            b"just some text, not an ELF binary",
        )
        .expect("write output file");
        pending
            .finalize(EntryMeta {
                inner: MetaInner::Spec("datapkg".to_string()),
                ..Default::default()
            })
            .expect("finalize cache entry");

        let guard = graph.read().await;
        let result = MissingRuntimeDeps
            .check(&ctx, "datapkg".to_string(), &tmpdir, guard, None)
            .await
            .expect("check should not error");

        assert!(
            matches!(result.verdict, CheckVerdict::Pass),
            "expected Pass when no output imports an executable dependency, got {:?} (errors: {:?})",
            result.verdict,
            result.err
        );
        assert!(
            result.err.is_empty(),
            "expected no errors on the Pass path, got {:?}",
            result.err
        );

        std::fs::remove_dir_all(&tmpdir).expect("cleanup test tmp dir");
    }

    /// A binary output that is a shebang script must declare a runtime dep that
    /// provides its interpreter. When no dep does, the checker must `Fail` and
    /// name the missing interpreter.
    #[tokio::test]
    async fn missing_runtime_deps_fails_when_script_interpreter_absent() {
        let tmpdir = make_tmp_dir("missing_interp");
        let ctx = make_ctx(&tmpdir, vec![]);

        let graph = graph_with_pkg(
            r#"
            let {BuildSpec, OutputBin, ..} = import "minimal.ncl" in
            {
                name = "scriptpkg",
                build_deps = [],
                cmd = "",
                outputs = {
                    bin = {glob = "run.sh", allow_missing_interpreter = false} | OutputBin,
                },
            } | BuildSpec
            "#,
        );

        // Fake a completed build whose only output is a shebang script whose
        // interpreter (/bin/sh) is provided by no runtime dependency.
        let spec_hash = {
            let g = graph.read().await;
            g.spec_hash(g.by_name("scriptpkg").expect("pkg in graph"))
        };
        let pending = ctx.cache.write_dir(&spec_hash).expect("write cache dir");
        std::fs::write(pending.path().join("run.sh"), b"#!/bin/sh\necho hi\n")
            .expect("write output file");
        pending
            .finalize(EntryMeta {
                inner: MetaInner::Spec("scriptpkg".to_string()),
                ..Default::default()
            })
            .expect("finalize cache entry");

        let guard = graph.read().await;
        let result = MissingRuntimeDeps
            .check(&ctx, "scriptpkg".to_string(), &tmpdir, guard, None)
            .await
            .expect("check should not error");

        assert!(
            matches!(result.verdict, CheckVerdict::Fail),
            "expected Fail when a script interpreter is not in runtime deps, got {:?}",
            result.verdict
        );
        assert!(
            result
                .err
                .iter()
                .any(|e| e.contains("interpreter") && e.contains("bin/sh")),
            "expected an error naming the missing interpreter, got {:?}",
            result.err
        );

        std::fs::remove_dir_all(&tmpdir).expect("cleanup test tmp dir");
    }

    /// When a binary output is a shebang script whose interpreter IS provided by
    /// a declared runtime dependency, the checker must resolve it through that
    /// dependency's cached build and report `Pass` with no errors. This exercises
    /// the satisfied branch of the interpreter check together with the
    /// transitive-runtime-dep collection — a path the other tests, which all use
    /// dependency-free packages, never reach.
    #[tokio::test]
    async fn missing_runtime_deps_pass_when_interpreter_provided_by_runtime_dep() {
        let tmpdir = make_tmp_dir("interp_satisfied");
        let ctx = make_ctx(&tmpdir, vec![]);

        // graph_with_pkg ingests the whole layer; `app` (the BuildSpec the
        // expression evaluates to) becomes the top-level build, and its declared
        // runtime dependency `shprovider` is ingested alongside it. This gives the
        // checker a non-empty transitive runtime-dep set — a path the other tests,
        // which all use dependency-free packages, never reach.
        let graph = graph_with_pkg(
            r#"
            let {BuildSpec, OutputBin, OutputData, ..} = import "minimal.ncl" in
            let shprovider = {
                name = "shprovider",
                build_deps = [],
                cmd = "",
                outputs = { interp = {glob = "bin/sh"} | OutputData },
            } | BuildSpec
            in
            {
                name = "app",
                build_deps = [],
                runtime_deps = [shprovider],
                cmd = "",
                outputs = {
                    bin = {glob = "run.sh", allow_missing_interpreter = false} | OutputBin,
                },
            } | BuildSpec
            "#,
        );

        let (app_hash, dep_hash) = {
            let g = graph.read().await;
            (
                g.spec_hash(g.by_name("app").expect("app in graph")),
                g.spec_hash(g.by_name("shprovider").expect("shprovider in graph")),
            )
        };

        // Fake the runtime dependency's completed build: it ships the interpreter
        // at `bin/sh`, the path the shebang in `app` resolves to.
        let dep_pending = ctx.cache.write_dir(&dep_hash).expect("write dep cache dir");
        std::fs::create_dir_all(dep_pending.path().join("bin")).expect("create dep bin dir");
        std::fs::write(dep_pending.path().join("bin/sh"), b"#!/bin/sh\n")
            .expect("write interpreter file");
        dep_pending
            .finalize(EntryMeta {
                inner: MetaInner::Spec("shprovider".to_string()),
                ..Default::default()
            })
            .expect("finalize dep cache entry");

        // Fake `app`'s completed build: a single shebang script whose interpreter
        // (/bin/sh) is satisfied only by the runtime dependency above.
        let app_pending = ctx.cache.write_dir(&app_hash).expect("write app cache dir");
        std::fs::write(app_pending.path().join("run.sh"), b"#!/bin/sh\necho hi\n")
            .expect("write output file");
        app_pending
            .finalize(EntryMeta {
                inner: MetaInner::Spec("app".to_string()),
                ..Default::default()
            })
            .expect("finalize app cache entry");

        let guard = graph.read().await;
        let result = MissingRuntimeDeps
            .check(&ctx, "app".to_string(), &tmpdir, guard, None)
            .await
            .expect("check should not error");

        assert!(
            matches!(result.verdict, CheckVerdict::Pass),
            "expected Pass when the script interpreter is provided by a runtime dep, got {:?} (errors: {:?})",
            result.verdict,
            result.err
        );
        assert!(
            result.err.is_empty(),
            "expected no errors when the interpreter is satisfied, got {:?}",
            result.err
        );

        std::fs::remove_dir_all(&tmpdir).expect("cleanup test tmp dir");
    }

    /// A binary output that is a shebang script but declares
    /// `allow_missing_interpreter = true` must not fail even when no runtime
    /// dependency provides its interpreter. This exercises the
    /// `allow_missing_interpreter: false` guard: the interpreter collection is
    /// skipped entirely, so the checker reports `Pass`.
    #[tokio::test]
    async fn missing_runtime_deps_pass_when_interpreter_allowed_missing() {
        let tmpdir = make_tmp_dir("interp_allowed_missing");
        let ctx = make_ctx(&tmpdir, vec![]);

        let graph = graph_with_pkg(
            r#"
            let {BuildSpec, OutputBin, ..} = import "minimal.ncl" in
            {
                name = "scriptpkg",
                build_deps = [],
                cmd = "",
                outputs = {
                    bin = {glob = "run.sh", allow_missing_interpreter = true} | OutputBin,
                },
            } | BuildSpec
            "#,
        );

        // Fake a completed build whose only output is a shebang script whose
        // interpreter (/bin/sh) is provided by no runtime dependency. Because
        // the output opts out of the interpreter check, this must still pass.
        let spec_hash = {
            let g = graph.read().await;
            g.spec_hash(g.by_name("scriptpkg").expect("pkg in graph"))
        };
        let pending = ctx.cache.write_dir(&spec_hash).expect("write cache dir");
        std::fs::write(pending.path().join("run.sh"), b"#!/bin/sh\necho hi\n")
            .expect("write output file");
        pending
            .finalize(EntryMeta {
                inner: MetaInner::Spec("scriptpkg".to_string()),
                ..Default::default()
            })
            .expect("finalize cache entry");

        let guard = graph.read().await;
        let result = MissingRuntimeDeps
            .check(&ctx, "scriptpkg".to_string(), &tmpdir, guard, None)
            .await
            .expect("check should not error");

        assert!(
            matches!(result.verdict, CheckVerdict::Pass),
            "expected Pass when the interpreter check is opted out, got {:?} (errors: {:?})",
            result.verdict,
            result.err
        );
        assert!(
            result.err.is_empty(),
            "expected no errors when allow_missing_interpreter is set, got {:?}",
            result.err
        );

        std::fs::remove_dir_all(&tmpdir).expect("cleanup test tmp dir");
    }

    /// When the package's own build is cached but a declared runtime dependency's
    /// build is not, the checker cannot resolve the transitive runtime-dep set
    /// and must return `Skip` rather than erroring or failing.
    #[tokio::test]
    async fn missing_runtime_deps_skip_when_runtime_dep_not_cached() {
        let tmpdir = make_tmp_dir("dep_not_cached");
        let ctx = make_ctx(&tmpdir, vec![]);

        let graph = graph_with_pkg(
            r#"
            let {BuildSpec, OutputData, ..} = import "minimal.ncl" in
            let shprovider = {
                name = "shprovider",
                build_deps = [],
                cmd = "",
                outputs = { interp = {glob = "bin/sh"} | OutputData },
            } | BuildSpec
            in
            {
                name = "app",
                build_deps = [],
                runtime_deps = [shprovider],
                cmd = "",
                outputs = { doc = {glob = "readme.txt"} | OutputData },
            } | BuildSpec
            "#,
        );

        // Cache only `app`'s build; leave `shprovider`'s build uncached so the
        // transitive runtime-dep collection fails and the checker skips.
        let app_hash = {
            let g = graph.read().await;
            g.spec_hash(g.by_name("app").expect("app in graph"))
        };
        let pending = ctx.cache.write_dir(&app_hash).expect("write app cache dir");
        std::fs::write(pending.path().join("readme.txt"), b"not an ELF binary")
            .expect("write output file");
        pending
            .finalize(EntryMeta {
                inner: MetaInner::Spec("app".to_string()),
                ..Default::default()
            })
            .expect("finalize app cache entry");

        let guard = graph.read().await;
        let result = MissingRuntimeDeps
            .check(&ctx, "app".to_string(), &tmpdir, guard, None)
            .await
            .expect("check should not error when a runtime dep is uncached");

        assert!(
            matches!(result.verdict, CheckVerdict::Skip),
            "expected Skip when a runtime dep's build is absent from the cache, got {:?}",
            result.verdict
        );

        std::fs::remove_dir_all(&tmpdir).expect("cleanup test tmp dir");
    }

    /// When a shebang script's interpreter is provided by a runtime dependency
    /// under `usr/bin` (rather than the top-level `bin`), the checker must
    /// resolve it through the `usr/bin` fallback and report `Pass`. This
    /// exercises the second branch of the interpreter-satisfaction check.
    #[tokio::test]
    async fn missing_runtime_deps_pass_when_interpreter_in_usr_bin() {
        let tmpdir = make_tmp_dir("interp_usr_bin");
        let ctx = make_ctx(&tmpdir, vec![]);

        let graph = graph_with_pkg(
            r#"
            let {BuildSpec, OutputBin, OutputData, ..} = import "minimal.ncl" in
            let shprovider = {
                name = "shprovider",
                build_deps = [],
                cmd = "",
                outputs = { interp = {glob = "usr/bin/sh"} | OutputData },
            } | BuildSpec
            in
            {
                name = "app",
                build_deps = [],
                runtime_deps = [shprovider],
                cmd = "",
                outputs = {
                    bin = {glob = "run.sh", allow_missing_interpreter = false} | OutputBin,
                },
            } | BuildSpec
            "#,
        );

        let (app_hash, dep_hash) = {
            let g = graph.read().await;
            (
                g.spec_hash(g.by_name("app").expect("app in graph")),
                g.spec_hash(g.by_name("shprovider").expect("shprovider in graph")),
            )
        };

        // Fake the runtime dependency's completed build: it ships the
        // interpreter at `usr/bin/sh`, which the `bin/` → `usr/bin/` fallback
        // in the checker resolves for the `#!/bin/sh` shebang.
        let dep_pending = ctx.cache.write_dir(&dep_hash).expect("write dep cache dir");
        std::fs::create_dir_all(dep_pending.path().join("usr/bin"))
            .expect("create dep usr/bin dir");
        std::fs::write(dep_pending.path().join("usr/bin/sh"), b"#!/bin/sh\n")
            .expect("write interpreter file");
        dep_pending
            .finalize(EntryMeta {
                inner: MetaInner::Spec("shprovider".to_string()),
                ..Default::default()
            })
            .expect("finalize dep cache entry");

        // Fake `app`'s completed build: a single shebang script whose
        // interpreter (/bin/sh) is satisfied only via the `usr/bin` fallback.
        let app_pending = ctx.cache.write_dir(&app_hash).expect("write app cache dir");
        std::fs::write(app_pending.path().join("run.sh"), b"#!/bin/sh\necho hi\n")
            .expect("write output file");
        app_pending
            .finalize(EntryMeta {
                inner: MetaInner::Spec("app".to_string()),
                ..Default::default()
            })
            .expect("finalize app cache entry");

        let guard = graph.read().await;
        let result = MissingRuntimeDeps
            .check(&ctx, "app".to_string(), &tmpdir, guard, None)
            .await
            .expect("check should not error");

        assert!(
            matches!(result.verdict, CheckVerdict::Pass),
            "expected Pass when the interpreter is provided under usr/bin, got {:?} (errors: {:?})",
            result.verdict,
            result.err
        );
        assert!(
            result.err.is_empty(),
            "expected no errors when the interpreter is satisfied via usr/bin, got {:?}",
            result.err
        );

        std::fs::remove_dir_all(&tmpdir).expect("cleanup test tmp dir");
    }
}
