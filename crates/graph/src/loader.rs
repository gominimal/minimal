//! Construction of a [Graph] from decoded [Layer]s.
//!
//! This module owns the "how do I turn nickel output into a graph" half of the crate:
//! the [SourceProvider] / [LayerCache] abstractions that feed layers in, the
//! [ChainLoader] that walks an upstream chain, the internal `Loader` that hydrates
//! a single layer's build declarations into [`BuildSpec`]s, and the [`Graph::ingest`]
//! / [`Graph::new_from_chain`] entry points on [Graph] itself.
//!
//! [Graph]'s query / mutation surface lives in `graph.rs`; this file only adds
//! construction methods.

#![allow(clippy::result_large_err)]
#![allow(clippy::single_match)]

use common::repo_spec::Repo;
use common::{SpecOrigin, Target};
use decode::builds::BuildRef;
use decode::{Layer, LoadOptions, builds};
use mfile::{LinkConfig, Upstream};
use nickel_lang_core::term::IndexMap;

use smallvec::SmallVec;
use std::cell::RefCell;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use crate::builds::*;
use crate::confine::Bound;
use crate::{BoxScope, BuildSpecRef, Error, Graph};

/// Manages loading a [Layer] into a [Graph].
struct Loader {
    from: Layer,
    origin: Arc<SpecOrigin>,
    into_graph: RefCell<Graph>,
    resolved: RefCell<HashMap<generational_arena::Index, BuildSpecRef>>,
    /// The target the containing graph is being constructed for. Used to hydrate
    /// any [`decode::builds::BuildDecl::target`] that was left `None` by the
    /// decoder (i.e. no explicit target in the NCL).
    for_target: Target,
}

impl Loader {
    /// upserts the specified build ref, returning the new or already-existing BSR.
    #[tracing::instrument(level = "debug", skip_all, err(Debug))]
    fn load(&self, br: &builds::BuildRef) -> Result<BuildSpecRef, Error> {
        if let BuildRef::Upstream { name } = br {
            return match self.into_graph.borrow().by_name(name) {
                Some(bsr) => Ok(*bsr),
                None => Err(Error::NoSuchPkg { name: name.clone() }),
            };
        }

        let idx = self.from.resolve(br).unwrap();
        self.load_idx(idx)
    }

    /// upserts the specified layer idx, returning the new or already-existing BSR.
    #[tracing::instrument(level = "debug", skip_all, err(Debug))]
    fn load_idx(&self, idx: &generational_arena::Index) -> Result<BuildSpecRef, Error> {
        // Fast path: already loaded.
        if let Some(bsr) = self.resolved.borrow().get(idx) {
            return Ok(*bsr);
        }

        let decl = self.from.get(*idx).unwrap();

        // Insert a placeholder that can be used in the short-circuit path in the case of cycles.
        let bsr = BuildSpecRef(
            self.into_graph
                .borrow_mut()
                .builds
                .insert(BuildSpec::default()),
        );
        self.resolved.borrow_mut().insert(*idx, bsr);

        // Decode the build-spec and write it back to the allocated position.
        let build = BuildSpec::from_decoded(decl, self)?;
        *self.into_graph.borrow_mut().builds.get_mut(bsr.0).unwrap() = build;

        Ok(bsr)
    }

    #[tracing::instrument(level = "info", skip_all, err(Debug))]
    fn load_toplevels(&mut self) -> Result<Vec<BuildSpecRef>, Error> {
        self.from
            .top_levels
            .clone()
            .iter()
            .map(|idx| self.load_idx(idx))
            .collect::<Result<Vec<_>, _>>()
    }
}

impl SubsetInput {
    fn from_decoded(si: &builds::SubsetInput, loader: &Loader) -> Result<Self, Error> {
        Ok(Self {
            from: loader.load(&si.from)?,
            outputs: si.outputs.clone(),
        })
    }
}

impl BuildDep {
    fn from_decoded(i: &builds::BuildDep, loader: &Loader) -> Result<Self, Error> {
        Ok(match i {
            builds::BuildDep::Build(br) => Self::Build(loader.load(br)?),
            builds::BuildDep::Source(s) => Self::Source(s.clone().into()),
            builds::BuildDep::Local {
                full_path,
                filename,
                file_hash,
            } => Self::Local {
                full_path: full_path.clone(),
                filename: filename.clone(),
                file_hash: *file_hash,
            },
            builds::BuildDep::Subset(si) => Self::Subset(SubsetInput::from_decoded(si, loader)?),
        })
    }
}

impl BuildOutput {
    fn from_decoded(bd: &builds::BuildOutput) -> Self {
        match bd.clone() {
            builds::BuildOutput::Binary {
                glob,
                allow_missing_interpreter,
            } => Self::Binary {
                glob,
                allow_missing_interpreter,
            },
            builds::BuildOutput::Data {
                glob,
                allow_executable,
            } => Self::Data {
                glob,
                allow_executable,
            },
            builds::BuildOutput::Library { glob, allow_data } => Self::Library { glob, allow_data },
        }
    }
}

impl RuntimeDep {
    fn from_decoded(d: &builds::RuntimeDep, loader: &Loader) -> Result<Self, Error> {
        Ok(match d {
            builds::RuntimeDep::Build(br) => Self::Build(loader.load(br)?),
            builds::RuntimeDep::Subset(si) => Self::Subset(SubsetInput::from_decoded(si, loader)?),
        })
    }
}

impl SpecTest {
    fn from_decoded(t: &decode::Test, loader: &Loader) -> Result<Self, Error> {
        Ok(Self {
            build_test: t.build_test,
            deps: match &t.deps {
                None => None,
                Some(deps) => Some(
                    deps.iter()
                        .map(|d| loader.load(d))
                        .collect::<Result<SmallVec<_>, _>>()?,
                ),
            },
            cmds: t.cmds.clone(),
        })
    }
}

impl BuildSpec {
    fn from_decoded(bd: &builds::BuildDecl, loader: &Loader) -> Result<Self, Error> {
        Ok(Self {
            name: bd.name.clone(),
            // If the NCL didn't explicitly set a target, inherit from the
            // graph's target. This is how a graph constructed on amd64 for
            // arm64 execution (e.g. buildbot dispatching to res-server-arm64)
            // produces specs that match the destination host.
            target: bd
                .target
                .clone()
                .unwrap_or_else(|| loader.for_target.clone()),
            prebuilt: bd.prebuilt,
            cmds: bd.cmds.clone(),
            build_args: bd.build_args.clone(),

            build_deps: bd
                .build_deps
                .iter()
                .map(|i| BuildDep::from_decoded(i, loader))
                .collect::<Result<SmallVec<_>, _>>()?,
            runtime_deps: bd
                .runtime_deps
                .iter()
                .map(|d| RuntimeDep::from_decoded(d, loader))
                .collect::<Result<SmallVec<_>, _>>()?,
            abstract_deps: bd
                .abstract_deps
                .as_ref()
                .cloned()
                .unwrap_or(IndexMap::new()),

            outputs: bd
                .outputs
                .iter()
                .map(|(k, v)| (k.clone(), BuildOutput::from_decoded(v)))
                .collect(),
            replace_on_cycle: match &bd.replace_on_cycle {
                Some(br) => Some(loader.load(br)?),
                None => None,
            },

            attrs: bd.attrs.as_ref().cloned().unwrap_or(IndexMap::new()),

            tests: match &bd.tests {
                None => None,
                Some(tests) => Some(
                    tests
                        .iter()
                        .map(|(n, t)| match SpecTest::from_decoded(t, loader) {
                            Ok(t) => Ok((n.clone(), t)),
                            Err(e) => Err(e),
                        })
                        .collect::<Result<IndexMap<String, SpecTest>, _>>()?,
                ),
            },

            from: loader.origin.clone(),
        })
    }
}

/// Describes something that can resolve the upstream a layer declares it chains from, into the
/// source tree on disk it represents.
pub trait SourceProvider {
    type Error: std::fmt::Debug + std::error::Error;

    fn checkout_of(&mut self, upstream: &LinkConfig) -> Result<PathBuf, Self::Error>;
}

impl SourceProvider for checkouts::ManagerHandle {
    type Error = checkouts::Error;

    fn checkout_of(&mut self, upstream: &LinkConfig) -> Result<PathBuf, Self::Error> {
        match upstream {
            LinkConfig::Dir { dir } => Ok(dir.into()),
            LinkConfig::Git {
                repo,
                branch: _,
                locked_commit,
            } => {
                let (path, _hash) = checkouts::ManagerHandle::checkout_of(
                    self,
                    repo,
                    checkouts::GitRef::Commit(locked_commit.clone().unwrap()),
                )?;
                Ok(path)
            }
        }
    }
}

/// Describes something that can cache a [Layer], that is, the result of parsing/eval of nickel.
pub trait LayerCache {
    type Error: std::fmt::Debug;

    fn insert(&mut self, lo: LoadOptions, layer: &Layer) -> Result<(), Self::Error>;
    fn get(&mut self, lo: &LoadOptions) -> Result<Option<Layer>, Self::Error>;

    /// [`Self::insert`] for a layer a load made on a box's behalf read
    /// beneath its own directory ([`Layer::new_within`]). Kept apart from
    /// the entries of [`Self::insert`]: a load not made for a box follows
    /// every link a layer holds, so what it cached is never handed to a box.
    /// `read_at` is the directory the layer was read from: the links a layer
    /// names are kept joined onto it, so an entry answers only for a layer
    /// read at the same directory (a pinned commit's checkout can move to
    /// another one). The default caches nothing.
    fn insert_within(
        &mut self,
        _lo: LoadOptions,
        _read_at: &std::path::Path,
        _layer: &Layer,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
    /// The entry [`Self::insert_within`] made for `lo` read at `read_at`, if
    /// any. The default has none.
    fn get_within(
        &mut self,
        _lo: &LoadOptions,
        _read_at: &std::path::Path,
    ) -> Result<Option<Layer>, Self::Error> {
        Ok(None)
    }
}

impl LayerCache for () {
    type Error = ();

    fn insert(&mut self, _lo: LoadOptions, _layer: &Layer) -> Result<(), Self::Error> {
        Ok(())
    }
    fn get(&mut self, _lo: &LoadOptions) -> Result<Option<Layer>, Self::Error> {
        Ok(None)
    }
}

/// Schema version of the on-disk layer-cache entries. Bump this for any change to
/// the serialized shape of [Layer], so entries written by one build are never
/// handed to another build's deserializer.
//
// Version 1: `Layer` as of the removal of profiles support.
const CACHE_FORMAT_VERSION: u32 = 1;

/// A layer cache which serializes layers in the given directory.
pub struct LayerCacheDir(pub PathBuf);

impl LayerCacheDir {
    /// Path of the cache entry for `lo`, under the [CACHE_FORMAT_VERSION] namespace.
    fn entry_path(&self, lo: &LoadOptions) -> PathBuf {
        self.0
            .join(format!("v{CACHE_FORMAT_VERSION}"))
            .join(lo.input_hash().to_hex().as_ref())
    }

    /// Path of the entry for `lo` a load made on a box's behalf wrote
    /// ([`LayerCache::insert_within`]) for the layer read at `read_at`, in a
    /// namespace of its own beside [`Self::entry_path`]'s. The name is a hash
    /// of the load's inputs and of that directory.
    fn entry_path_within(&self, lo: &LoadOptions, read_at: &std::path::Path) -> PathBuf {
        let mut name = blake3::Hasher::new();
        name.update(lo.input_hash().as_bytes());
        name.update(read_at.as_os_str().as_encoded_bytes());
        self.0
            .join(format!("v{CACHE_FORMAT_VERSION}-within"))
            .join(name.finalize().to_hex().as_ref())
    }
}

/// How much of a poisoned layer-cache entry to quote into the warning that precedes
/// deleting it.
const ENTRY_HEAD_BYTES: usize = 200;

/// Renders the head of a layer-cache entry for a diagnostic, escaped so it stays on one
/// log line. Truncated to [ENTRY_HEAD_BYTES], which is plenty: an entry we cannot parse
/// is almost always JSON from another build's schema, and its first field names say so.
fn entry_head(bytes: &[u8]) -> String {
    let head = &bytes[..bytes.len().min(ENTRY_HEAD_BYTES)];
    match std::str::from_utf8(head) {
        Ok(s) => format!("{s:?}"),
        // A multi-byte char cut in half by the truncation is not corruption: quote the
        // valid prefix rather than writing the whole entry off as binary.
        Err(e) if e.valid_up_to() > 0 => {
            let valid = std::str::from_utf8(&head[..e.valid_up_to()]).expect("valid prefix");
            format!("{valid:?}")
        }
        Err(_) => "<not valid UTF-8>".to_string(),
    }
}

impl LayerCacheDir {
    fn insert_at(&mut self, p: PathBuf, lo: LoadOptions, layer: &Layer) -> Result<(), ()> {
        // Its only safe to cache stuff that is pinned to a hash
        if !matches!(lo.from, SpecOrigin::Repo(_)) {
            return Ok(());
        }

        if std::fs::exists(&p).unwrap_or(false) {
            return Ok(());
        }

        // Only the cache root is created for us; the version namespace under it is ours to make.
        if let Some(dir) = p.parent() {
            std::fs::create_dir_all(dir).map_err(|e| {
                tracing::warn!("LayerCacheDir::insert failed to create dir: {}", e);
            })?;
        }

        let f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&p)
            .map_err(|e| {
                tracing::warn!("LayerCacheDir::insert failed open: {}", e);
            })?;
        serde_json_lenient::to_writer(f, layer).map_err(|e| {
            tracing::warn!("LayerCacheDir::insert failed to serialize layer: {}", e);
            std::fs::remove_file(p).ok(); // best effort
        })?;

        Ok(())
    }

    fn get_at(&mut self, p: PathBuf, lo: &LoadOptions) -> Result<Option<Layer>, ()> {
        if let Ok(bytes) = std::fs::read(&p) {
            // An entry we can't parse is a miss, not a failure: drop it and let the
            // caller re-evaluate from source. Propagating here would fail the whole
            // graph load over a single poisoned file.
            let layer: Layer = match serde_json_lenient::from_slice(&bytes) {
                Ok(layer) => layer,
                Err(e) => {
                    // The entry is about to be unlinked, so this warning is the only
                    // record that will survive it. Say which file, which cache key, how
                    // big it was, and what it actually held -- the head of the JSON is
                    // what tells you which build's schema wrote it.
                    tracing::warn!(
                        "LayerCacheDir::get failed to deserialize {} (input_hash {}, {} bytes): {}; \
                         discarding the entry, the layer will be re-evaluated from source. Head: {}",
                        p.display(),
                        lo.input_hash().to_hex(),
                        bytes.len(),
                        e,
                        entry_head(&bytes),
                    );
                    std::fs::remove_file(&p).ok(); // best effort, delete broken file
                    return Ok(None);
                }
            };

            // Local BuildDeps point to the file they represent by path, typically a VCS checkout.
            // As a quick correctness check, spot-check a few local files to make sure the path
            // they reference exists, and the hashes match.
            for (lp, hash) in layer
                .builds
                .iter()
                .flat_map(|(_, b)| &b.build_deps)
                .filter_map(|d| {
                    if let decode::builds::BuildDep::Local {
                        full_path,
                        file_hash,
                        ..
                    } = d
                    {
                        Some((full_path, file_hash))
                    } else {
                        None
                    }
                })
                .take(5)
            {
                if !lp.exists() || hash != &blake3::hash(&std::fs::read(lp).unwrap()) {
                    tracing::warn!(
                        "Skipping layer-cache entry, {} not found or hash mismatch",
                        lp.display()
                    );
                    if let Err(e) = std::fs::remove_file(p) {
                        // best effort
                        tracing::warn!("Failed to clean up layer-cache entry: {}", e);
                    }
                    return Ok(None);
                }
            }

            Ok(Some(layer))
        } else {
            Ok(None)
        }
    }
}

impl LayerCache for LayerCacheDir {
    type Error = ();

    fn insert(&mut self, lo: LoadOptions, layer: &Layer) -> Result<(), Self::Error> {
        let p = self.entry_path(&lo);
        self.insert_at(p, lo, layer)
    }
    fn get(&mut self, lo: &LoadOptions) -> Result<Option<Layer>, Self::Error> {
        let p = self.entry_path(lo);
        self.get_at(p, lo)
    }
    fn insert_within(
        &mut self,
        lo: LoadOptions,
        read_at: &std::path::Path,
        layer: &Layer,
    ) -> Result<(), Self::Error> {
        let p = self.entry_path_within(&lo, read_at);
        self.insert_at(p, lo, layer)
    }
    fn get_within(
        &mut self,
        lo: &LoadOptions,
        read_at: &std::path::Path,
    ) -> Result<Option<Layer>, Self::Error> {
        let p = self.entry_path_within(lo, read_at);
        self.get_at(p, lo)
    }
}

/// Loads layers from source with caching, and assembles them into a [Graph].
///
/// This struct encapsulates the infrastructure needed for chain loading: source resolution
/// via [SourceProvider] and parsed-layer caching via [LayerCache]. The traversal logic
/// (following upstream links, loading sideloads) is implemented as methods, making it
/// easy to reuse `load_layer` for both upstream and sideload loading.
pub struct ChainLoader<'lc, SP: SourceProvider, LC: LayerCache> {
    sp: SP,
    lc: &'lc mut LC,
    minimal_lib_path: PathBuf,
    for_target: Target,
    /// Set for a load made on a box's behalf ([`Self::within`]).
    scope: Option<BoxScope>,
}

impl<'lc, SP: SourceProvider, LC: LayerCache> ChainLoader<'lc, SP, LC> {
    pub fn new(sp: SP, lc: &'lc mut LC, minimal_lib_path: PathBuf, for_target: Target) -> Self {
        Self {
            sp,
            lc,
            minimal_lib_path,
            for_target,
            scope: None,
        }
    }

    /// Loads the chain on behalf of the box `scope` names (inbox#1258):
    /// every link a layer names is judged by [`BoxScope::check_link`] before
    /// anything at it is resolved or read, and every layer is read beneath a
    /// directory the daemon trusts ([`Layer::new_within`]): the box's
    /// workspace for a layer of the project, the checkout for a repository's
    /// layer and a directory it names, wherever the checkout is.
    #[must_use]
    pub fn within(mut self, scope: BoxScope) -> Self {
        self.scope = Some(scope);
        self
    }

    /// Resolves a [SpecOrigin] to a filesystem path using the [SourceProvider].
    fn resolve_source(&mut self, origin: &SpecOrigin) -> Result<PathBuf, Error> {
        match origin {
            SpecOrigin::Inline => {
                unreachable!()
            }
            SpecOrigin::Repo(Repo::Git { url, rev, tracking }) => self
                .sp
                .checkout_of(&LinkConfig::Git {
                    repo: url.clone(),
                    branch: tracking.as_ref().and_then(|b| match b {
                        common::repo_spec::GitRef::Branch(b) => Some(b.clone()),
                        common::repo_spec::GitRef::Tag(_t) => None,
                    }),
                    locked_commit: Some(rev.clone()),
                })
                .map_err(|e| Error::Fetch(e.to_string())),
            SpecOrigin::LocalDir { absolute, .. } => Ok(absolute.clone()),
        }
    }

    /// Loads a single layer from the given origin, using the cache where possible.
    /// `declared_in` is the bound the layer that names `upstream` was read
    /// beneath (`None` for the leaf), and `declared_by` that layer's origin,
    /// which a refusal of the link names when it is a repository. Gives back
    /// the layer and its own bound (none for a load not made for a box).
    fn load_layer(
        &mut self,
        upstream: &Upstream,
        params: Option<HashMap<String, args::DiskArg>>,
        declared_in: Option<&Bound>,
        declared_by: Option<&SpecOrigin>,
    ) -> Result<(Layer, Option<Bound>), Error> {
        // For a box, the link as the scope resolves it (`..` resolved by
        // name), judged before anything at it is resolved or read.
        let link = match &self.scope {
            Some(scope) => scope
                .resolve_link_from(&upstream.link, declared_in)
                .map_err(|refusal| named_by(refusal, declared_by))?,
            None => upstream.link.clone(),
        };
        let origin = link.as_spec_origin().unwrap();
        let src_path = self.resolve_source(&origin)?;
        // The directory the daemon trusts that this layer is read beneath.
        let bound = self
            .scope
            .as_ref()
            .map(|scope| scope.bound_for(&link, &src_path, declared_in));
        let load_opts = LoadOptions {
            minimal_lib_path: self.minimal_lib_path.clone(),
            from: origin.clone(),
            target: self.for_target.clone(),
            params,
            confine_to: None,
        };

        // Which entries this load may use. A load for a box takes only an
        // entry a load for a box wrote, and only for a layer read beneath its
        // own directory (a checkout outside the workspace), whose entry
        // depends on nothing but the layer's own files
        // ([`BoxScope::caches_within`]). An entry a load not made for a box
        // wrote followed every link the layer holds, a `minimal.toml` that
        // links out of the checkout included, so it is never handed to a box.
        enum Entries {
            Host,
            ForBox,
            Skip,
        }
        // A scope that follows local links reads as a host-side load does,
        // so what it reads is neither taken from the box's entries nor kept
        // among them.
        let confined = self
            .scope
            .as_ref()
            .is_some_and(|scope| !scope.follows_local_links());
        let entries = match (&self.scope, &bound) {
            (Some(scope), Some(bound)) if confined && scope.caches_within(bound, &src_path) => {
                Entries::ForBox
            }
            (Some(_), _) => Entries::Skip,
            (None, _) => Entries::Host,
        };
        let cached = match entries {
            Entries::Host => self.lc.get(&load_opts),
            Entries::ForBox => self.lc.get_within(&load_opts, &src_path),
            Entries::Skip => Ok(None),
        }
        .map_err(|e| Error::Fetch(format!("layer-cache fetch: {:?}", e)))?;
        if let Some(layer) = cached {
            return Ok((layer, bound));
        }
        // A refusal of the layer's directory names the daemon's bound: for a
        // box it is said by the link under the project or the repository.
        let layer = match &bound {
            Some(bound) if confined => Layer::new_within(bound.path(), &src_path, &load_opts)
                .map_err(|e| named_by(bound.refusal_of(e), declared_by))?,
            _ => Layer::new(&src_path, &load_opts).map_err(Error::Decode)?,
        };
        let stored = match entries {
            Entries::Host => self.lc.insert(load_opts, &layer),
            Entries::ForBox => self.lc.insert_within(load_opts, &src_path, &layer),
            Entries::Skip => Ok(()),
        };
        if let Err(e) = stored {
            tracing::warn!("Failed to cache layer for origin {:?}: {:?}", origin, e);
        }
        Ok((layer, bound))
    }

    /// Validates a layer's upstream reference and returns the next [Upstream] to load,
    /// or `None` if this layer is the root of the chain.
    fn next_upstream(
        layer: &Layer,
        current_origin: &SpecOrigin,
    ) -> Result<Option<Upstream>, Error> {
        let Some(next_upstream) = layer.upstream() else {
            return Ok(None);
        };

        match &next_upstream.link {
            LinkConfig::Git {
                repo,
                branch: _,
                locked_commit,
            } => {
                if current_origin
                    .as_repo()
                    .is_some_and(|r| matches!(r, Repo::Git { url, ..} if url == repo))
                {
                    return Err(Error::Fetch(format!(
                        "layer at {} defines an upstream that points to itself",
                        repo.clone(),
                    )));
                }
                if locked_commit.is_none() {
                    return Err(Error::UpstreamNotPinned {
                        upstream: repo.to_string(),
                        at_layer: layer.origin.clone(),
                    });
                }
            }
            LinkConfig::Dir { .. } => {}
        };

        Ok(Some(next_upstream.clone()))
    }

    /// Loads the full layer chain starting from a leaf, including any sideloads
    /// declared by layers in the chain, and assembles them into a [Graph].
    pub fn load_chain(&mut self, leaf: LinkConfig) -> Result<Graph, Error> {
        let mut layers = Vec::with_capacity(6);
        let mut cursor = Some(Upstream::from_link(leaf));
        // The bound of the layer that named `cursor` and its sideloads, and
        // that layer's origin.
        let mut declared_in: Option<Bound> = None;
        let mut declared_by: Option<SpecOrigin> = None;

        while let Some(upstream) = cursor.take() {
            // Load sideloads declared by this layer. They are pushed before
            // the declaring layer so they can depend on packages from the upstream.
            for sideload in upstream.sideloads().iter().rev() {
                let (layer, _) = self.load_layer(
                    &Upstream::from_link(sideload.link().clone()),
                    sideload.params().cloned(),
                    declared_in.as_ref(),
                    declared_by.as_ref(),
                )?;
                layers.push(layer);
            }

            let (layer, bound) =
                self.load_layer(&upstream, None, declared_in.as_ref(), declared_by.as_ref())?;
            declared_in = bound;
            let origin = upstream.link.as_spec_origin().unwrap();
            cursor = Self::next_upstream(&layer, &origin)?;
            declared_by = Some(origin);
            layers.push(layer);
        }

        let mut out = Graph::new();
        out.target = self.for_target.clone();
        for layer in layers.into_iter().rev() {
            out = out.ingest(layer)?;
        }
        Ok(out)
    }
}

/// `refusal` of a link, naming the repository whose layer names the link when
/// `declared_by` is one: a project with an upstream chain and sideloads has
/// several, and the reason alone says only "that repository".
fn named_by(refusal: Error, declared_by: Option<&SpecOrigin>) -> Error {
    match (refusal, declared_by) {
        (
            Error::LinkRefused { link, reason },
            Some(SpecOrigin::Repo(Repo::Git { url, rev, .. })),
        ) => Error::LinkRefused {
            link,
            reason: format!(
                "{reason} The link is in the repository {} at rev {rev}.",
                decode::without_credentials(url)
            ),
        },
        (refusal, _) => refusal,
    }
}

// =============================================================================
// Graph construction entry points.
// =============================================================================

impl Graph {
    /// Constructs a dependency graph using the given origin to load the leaf layer,
    /// and resolving the files for upstream layers using the given implementation of [SourceProvider].
    ///
    /// This is a convenience wrapper around [ChainLoader]. For more control over the
    /// loading process (e.g. loading individual layers), construct a [ChainLoader] directly.
    pub fn new_from_chain<SP: SourceProvider, LC: LayerCache>(
        sp: SP,
        lc: &mut LC,
        leaf: LinkConfig,
        minimal_lib_path: PathBuf,
        for_target: Target,
    ) -> Result<Self, Error> {
        ChainLoader::new(sp, lc, minimal_lib_path, for_target).load_chain(leaf)
    }

    /// [`Graph::new_from_chain`] on behalf of a box ([`ChainLoader::within`]).
    pub fn new_from_chain_within<SP: SourceProvider, LC: LayerCache>(
        sp: SP,
        lc: &mut LC,
        leaf: LinkConfig,
        minimal_lib_path: PathBuf,
        for_target: Target,
        scope: BoxScope,
    ) -> Result<Self, Error> {
        ChainLoader::new(sp, lc, minimal_lib_path, for_target)
            .within(scope)
            .load_chain(leaf)
    }

    /// Loads build declarations in from the given layer.
    pub fn ingest(self, layer: Layer) -> Result<Self, Error> {
        // Capture the target before self moves into the Loader. Set by
        // `new_from_chain` (`out.target = for_target`) prior to ingesting layers.
        let for_target = self.target.clone();
        let mut loader = Loader {
            origin: Arc::new(layer.origin.clone()),
            from: layer,
            into_graph: RefCell::new(self),
            resolved: RefCell::new(HashMap::with_capacity(1024)),
            for_target,
        };
        let new_toplevels = loader.load_toplevels()?;

        let mut slf = loader.into_graph.into_inner();
        slf.top_levels.extend(new_toplevels);
        slf.supply_chain.push(loader.origin.as_ref().clone());

        // Iterate all the builds that were just added.
        for (bsr, b) in slf
            .builds
            .iter()
            .filter(|(_bsr, b)| b.from.as_ref() == &loader.from.origin)
        {
            // Subsets reference outputs by name. Validate for these new
            // build-specs that any subsets reference outputs that exist.
            for subset in b
                .build_deps
                .iter()
                .filter_map(|input| {
                    if let BuildDep::Subset(s) = input {
                        Some(s)
                    } else {
                        None
                    }
                })
                .chain(b.runtime_deps.iter().filter_map(|rd| {
                    if let RuntimeDep::Subset(s) = rd {
                        Some(s)
                    } else {
                        None
                    }
                }))
            {
                let build = slf.builds.get(subset.from.0).unwrap();
                for output in &subset.outputs {
                    if !build.outputs.contains_key(output) {
                        return Err(Error::NoSuchOutput {
                            from: (subset.from, build.name.clone()),
                            build: (BuildSpecRef(bsr), b.name.clone()),
                            output: output.clone(),
                        });
                    }
                }
            }

            // Add new builds by name to the name index. Error out if there are duplicates - thats illegal for now.
            if let Some(exists) = slf.by_name.insert(b.name.clone(), BuildSpecRef(bsr)) {
                return Err(Error::ConflictingPackage {
                    from: (exists, b.name.clone()),
                    build: (BuildSpecRef(bsr), b.name.clone()),
                });
            }
        }

        // Load stacks
        for (name, stack) in loader.from.stacks {
            // Verify all packages exist
            for pkg in &stack.build_packages {
                if slf.by_name(pkg).is_none() {
                    return Err(Error::NoSuchPkg { name: pkg.clone() });
                }
            }
            for pkg in &stack.runtime_packages {
                if slf.by_name(pkg).is_none() {
                    return Err(Error::NoSuchPkg { name: pkg.clone() });
                }
            }

            if slf.stacks.contains_key(&name) {
                // Its illegal to shadow a stack of the same name from upstream.
                return Err(Error::ConflictingStack { name });
            }
            slf.stacks.insert(name, stack);
        }

        // Load containers
        for (name, container) in loader.from.containers {
            // Verify all packages exist
            for pkg in &container.packages {
                if slf.by_name(pkg).is_none() {
                    return Err(Error::NoSuchPkg { name: pkg.clone() });
                }
            }

            if slf.containers.contains_key(&name) {
                // Its illegal to shadow a container of the same name from upstream.
                return Err(Error::ConflictingContainer { name });
            }
            slf.containers.insert(name, container);
        }

        Ok(slf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use decode::{Layer, LoadOptions};
    use indoc::indoc;
    use mfile::MFILE_NAME;
    use tempfile::TempDir;

    #[test]
    fn spec_hash_doesnt_explode_on_cycles() {
        let layer = Layer::new_for_test(
            indoc! {
                "
                let {BuildSpec, Source, ..} = import \"minimal.ncl\" in

                let rec b1 = {
                    name = \"b1\",
                    build_deps = [
                        b2,
                    ],
                    cmd = \"\",
                } | BuildSpec,
                b2 = {
                    name = \"b2\",
                    build_deps = [
                        b1,
                    ],
                    cmd = \"\",
                } | BuildSpec,
                in
                b1"
            }
            .to_string(),
        )
        .unwrap_or_else(|e| {
            e.report_to_stderr();
            panic!("spec parsing failed");
        });

        let dp = Graph::new().ingest(layer).unwrap();
        assert!(dp.spec_hash(dp.by_name("b1").unwrap()) != dp.spec_hash(dp.by_name("b2").unwrap()),);
    }

    #[test]
    fn circular_ref_doesnt_crash() {
        let layer = Layer::new_for_test(
            indoc! {
                "
                let {BuildSpec, ..} = import \"minimal.ncl\" in

                let rec b1 = {
                    name = \"build 1\",
                    build_deps = [b2],
                    cmd = \"\",
                } | BuildSpec,
                b2 = {
                    name = \"build 2\",
                    build_deps = [b1],
                    cmd = \"\",
                } | BuildSpec,
                in
                b1
                "
            }
            .to_string(),
        )
        .unwrap_or_else(|e| {
            e.report_to_stderr();
            panic!("spec parsing failed");
        });

        let dp = Graph::new().ingest(layer).unwrap();
        // We expect two buildspecs
        assert_eq!(
            vec!["build 1".to_string(), "build 2".to_string(),],
            dp.builds
                .into_iter()
                .map(|b| b.name)
                .collect::<Vec<String>>()
        );
    }

    #[test]
    fn ingest_stack() {
        let layer = Layer::new_for_test(
            indoc! {
                "
                let {layer, stack, ..} = import \"minimal.ncl\" in

                layer {
                  builds = [],
                  stacks = [
                    stack {
                      name = \"stack 1\",
                      build_cmd = \"beep boop\",
                    }
                  ],
                }
                "
            }
            .to_string(),
        )
        .unwrap_or_else(|e| {
            e.report_to_stderr();
            panic!("spec parsing failed");
        });

        let dp = Graph::new().ingest(layer).unwrap();
        assert_eq!(
            dp.stacks.get("stack 1"),
            Some(&decode::Stack {
                name: "stack 1".to_string(),
                build_cmds: Some(vec![vec!["beep".to_string(), "boop".to_string()]]),
                ..Default::default()
            })
        );
    }

    #[test]
    fn iter_stacks_yields_name_order() {
        // `min init` picks a stack via a stable sort by priority, which keeps the
        // iteration order for stacks of equal priority. That order must therefore
        // be deterministic and not depend on how the stacks were declared.
        let layer = Layer::new_for_test(
            indoc! {
                "
                let {layer, stack, ..} = import \"minimal.ncl\" in

                layer {
                  builds = [],
                  stacks = [
                    stack { name = \"rust\", build_cmd = \"x\" },
                    stack { name = \"go\", build_cmd = \"x\" },
                    stack { name = \"python\", build_cmd = \"x\" },
                  ],
                }
                "
            }
            .to_string(),
        )
        .unwrap_or_else(|e| {
            e.report_to_stderr();
            panic!("spec parsing failed");
        });

        let dp = Graph::new().ingest(layer).unwrap();
        assert_eq!(
            dp.iter_stacks()
                .map(|(name, _)| name.clone())
                .collect::<Vec<_>>(),
            vec!["go".to_string(), "python".to_string(), "rust".to_string()],
        );
    }

    #[test]
    fn ingest_container() {
        let layer = Layer::new_for_test(
            indoc! {
                "
                let {build, layer, container, ..} = import \"minimal.ncl\" in

                layer {
                  builds = [
                    build {
                        name = \"beepboop\",
                        build_deps = [],
                        cmd = \"\",
                    }
                  ],
                  containers = [
                    container {
                      name = \"container1\",
                      packages = [\"beepboop\"],
                    }
                  ],
                }
                "
            }
            .to_string(),
        )
        .unwrap_or_else(|e| {
            e.report_to_stderr();
            panic!("spec parsing failed");
        });

        let dp = Graph::new().ingest(layer).unwrap();
        assert_eq!(
            dp.containers.get("container1"),
            Some(&decode::Container {
                name: "container1".to_string(),
                packages: vec!["beepboop".to_string()],
                ..Default::default()
            })
        );
    }

    #[test]
    fn iter_containers_yields_name_order() {
        // The wire writers serialise containers in `iter_containers` order, so
        // hash order would make the bytes for one graph differ between runs.
        let layer = Layer::new_for_test(
            indoc! {
                "
                let {build, layer, container, ..} = import \"minimal.ncl\" in

                layer {
                  builds = [
                    build {
                        name = \"beepboop\",
                        build_deps = [],
                        cmd = \"\",
                    }
                  ],
                  containers = [
                    container { name = \"web\", packages = [\"beepboop\"] },
                    container { name = \"api\", packages = [\"beepboop\"] },
                    container { name = \"jobs\", packages = [\"beepboop\"] },
                  ],
                }
                "
            }
            .to_string(),
        )
        .unwrap_or_else(|e| {
            e.report_to_stderr();
            panic!("spec parsing failed");
        });

        let dp = Graph::new().ingest(layer).unwrap();
        assert_eq!(
            dp.iter_containers()
                .map(|(name, _)| name.clone())
                .collect::<Vec<_>>(),
            vec!["api".to_string(), "jobs".to_string(), "web".to_string()],
        );
    }

    struct SourceProviderFake(HashMap<LinkConfig, TempDir>);

    impl SourceProvider for &mut SourceProviderFake {
        type Error = std::io::Error;

        fn checkout_of(&mut self, upstream: &LinkConfig) -> Result<PathBuf, Self::Error> {
            match self.0.get(upstream) {
                None => Err(std::io::Error::other("not found")),
                Some(td) => Ok(td.path().to_path_buf()),
            }
        }
    }

    #[test]
    fn basic_chain() {
        let apex = TempDir::new().unwrap();
        std::fs::create_dir_all(apex.path().join("packages").join("top")).unwrap();
        std::fs::write(
            apex.path().join("packages").join("top").join("build.ncl"),
            indoc! {
            "
            let {build, ..} = import \"minimal.ncl\" in

            build {
                name = \"top\",
                build_deps = [],
                cmd = \"\",
            }"
            },
        )
        .unwrap();
        let apex_repo = LinkConfig::Git {
            repo: "git@fakehub.com:minimal/apex.git".to_string(),
            locked_commit: Some("abc123".to_string()),
            branch: None,
        };

        let middle = TempDir::new().unwrap();
        std::fs::write(
            middle.path().join(MFILE_NAME),
            indoc! {
            "
            [upstream]
            repo = \"git@fakehub.com:minimal/apex.git\"
            locked_commit = \"abc123\"
            "
            },
        )
        .unwrap();
        std::fs::create_dir_all(middle.path().join("packages").join("middle")).unwrap();
        std::fs::write(
            middle
                .path()
                .join("packages")
                .join("middle")
                .join("build.ncl"),
            indoc! {
            "
            let {build, upstream, ..} = import \"minimal.ncl\" in

            build {
                name = \"middle\",
                build_deps = [upstream \"top\"],
                cmd = \"\",
            }"
            },
        )
        .unwrap();
        let middle_repo = LinkConfig::Git {
            repo: "git@fakehub.com:minimal/middle.git".to_string(),
            locked_commit: Some("abc123".to_string()),
            branch: None,
        };

        let mut sp = SourceProviderFake(HashMap::from_iter([
            (apex_repo.clone(), apex),
            (middle_repo.clone(), middle),
        ]));
        let graph = Graph::new_from_chain(
            &mut sp,
            &mut (),
            middle_repo.clone(),
            LoadOptions::for_test().minimal_lib_path,
            Target::default(),
        )
        .unwrap();

        // Make sure the build from both layers is present
        assert_eq!(
            graph
                .builds
                .iter()
                .map(|(_, b)| &b.name)
                .collect::<Vec<_>>(),
            vec!["top", "middle"]
        );
        // Make sure the middle reference to the upstream package is well formed
        let m = graph.get(graph.by_name("middle").unwrap()).unwrap();
        assert_eq!(
            m.build_deps[0].as_build().unwrap(),
            graph.by_name("top").unwrap()
        );

        // Make sure the supply chain was tracked in the correct order
        assert_eq!(
            graph.software_supply_chain(),
            &vec![
                apex_repo.as_spec_origin().unwrap(),
                middle_repo.as_spec_origin().unwrap(),
            ],
        )
    }

    /// Collects every file below `dir`, recursively.
    fn files_under(dir: &std::path::Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                out.extend(files_under(&path));
            } else {
                out.push(path);
            }
        }
        out
    }

    #[test]
    fn poisoned_layer_cache_entry_is_a_miss() {
        let apex = TempDir::new().unwrap();
        std::fs::create_dir_all(apex.path().join("packages").join("top")).unwrap();
        std::fs::write(
            apex.path().join("packages").join("top").join("build.ncl"),
            indoc! {
            "
            let {build, ..} = import \"minimal.ncl\" in

            build {
                name = \"top\",
                build_deps = [],
                cmd = \"\",
            }"
            },
        )
        .unwrap();
        let apex_repo = LinkConfig::Git {
            repo: "git@fakehub.com:minimal/apex.git".to_string(),
            locked_commit: Some("abc123".to_string()),
            branch: None,
        };
        let mut sp = SourceProviderFake(HashMap::from_iter([(apex_repo.clone(), apex)]));

        let cache_dir = TempDir::new().unwrap();
        let mut lc = LayerCacheDir(cache_dir.path().to_path_buf());

        let load = |sp: &mut SourceProviderFake, lc: &mut LayerCacheDir| {
            Graph::new_from_chain(
                sp,
                lc,
                apex_repo.clone(),
                LoadOptions::for_test().minimal_lib_path,
                Target::default(),
            )
        };

        // Warm the cache.
        let graph = load(&mut sp, &mut lc).unwrap();
        assert_eq!(
            graph
                .builds
                .iter()
                .map(|(_, b)| &b.name)
                .collect::<Vec<_>>(),
            vec!["top"]
        );

        // Poison every entry, as a build whose `Layer` schema no longer matches would.
        let entries = files_under(cache_dir.path());
        assert!(
            !entries.is_empty(),
            "expected the load to populate the cache"
        );
        for e in &entries {
            std::fs::write(e, "{\"not\": \"a layer\"}").unwrap();
        }

        // The poisoned entries are a miss, not an error: the layers are re-evaluated
        // from source and the graph comes out whole.
        let graph = load(&mut sp, &mut lc).unwrap();
        assert_eq!(
            graph
                .builds
                .iter()
                .map(|(_, b)| &b.name)
                .collect::<Vec<_>>(),
            vec!["top"]
        );

        // ...and the broken entries were dropped and rewritten, so the next load hits.
        for e in files_under(cache_dir.path()) {
            let f = std::fs::File::open(&e).unwrap();
            serde_json_lenient::from_reader::<_, Layer>(f)
                .unwrap_or_else(|e| panic!("cache entry not re-written: {e}"));
        }
    }

    /// A poisoned entry is deleted, not set aside: a `.corrupt` sidecar would grow the
    /// cache by one file per poisoned key with nothing to ever collect it, and the
    /// schema-change failure this guards against poisons every key at once. The warning
    /// carries the evidence instead, which [entry_head] is the interesting half of.
    #[test]
    fn poisoned_layer_cache_entry_is_deleted_leaving_nothing_behind() {
        let cache_dir = TempDir::new().unwrap();
        let mut lc = LayerCacheDir(cache_dir.path().to_path_buf());

        let lo = LoadOptions {
            // Only `SpecOrigin::Repo` entries are cached at all.
            from: SpecOrigin::Repo(Repo::Git {
                url: "git@fakehub.com:minimal/apex.git".to_string(),
                rev: "abc123".to_string(),
                tracking: None,
            }),
            ..LoadOptions::for_test()
        };

        let entry = lc.entry_path(&lo);
        std::fs::create_dir_all(entry.parent().unwrap()).unwrap();
        std::fs::write(&entry, "{\"not\": \"a layer\"}").unwrap();

        // Unparseable is a miss, not an error.
        assert!(lc.get(&lo).unwrap().is_none());

        // The entry is gone, and nothing was left in its place -- no sidecar, no
        // rename-aside -- so a repeatedly poisoned cache cannot grow without bound.
        assert!(!entry.exists(), "poisoned entry should have been deleted");
        assert_eq!(
            files_under(cache_dir.path()),
            Vec::<PathBuf>::new(),
            "nothing should be left behind for the poisoned entry"
        );

        // A missing entry is still just a miss.
        assert!(lc.get(&lo).unwrap().is_none());
    }

    #[test]
    fn entry_head_quotes_content_for_the_warning() {
        // The common case: JSON from another build's schema, quoted and escaped so a
        // newline in the entry cannot break the log line.
        assert_eq!(
            entry_head(b"{\"profiles\": {},\n \"builds\": {}}"),
            r#""{\"profiles\": {},\n \"builds\": {}}""#
        );

        // Long entries are truncated to the head.
        let long = vec![b'a'; ENTRY_HEAD_BYTES * 2];
        assert_eq!(entry_head(&long).len(), ENTRY_HEAD_BYTES + 2); // + the quotes

        // Truncation landing mid-char keeps the valid prefix rather than giving up.
        let mut split = vec![b'a'; ENTRY_HEAD_BYTES - 1];
        split.extend_from_slice("\u{00e9}".as_bytes());
        assert_eq!(
            entry_head(&split),
            format!("{:?}", "a".repeat(ENTRY_HEAD_BYTES - 1))
        );

        // Genuinely binary content is reported as such, not mangled.
        assert_eq!(entry_head(&[0xff, 0xfe, 0xfd]), "<not valid UTF-8>");
    }

    #[test]
    fn sideload_chain() {
        let apex = TempDir::new().unwrap();
        std::fs::create_dir_all(apex.path().join("packages").join("top")).unwrap();
        std::fs::write(
            apex.path().join("packages").join("top").join("build.ncl"),
            indoc! {
            "
            let {build, ..} = import \"minimal.ncl\" in

            build {
                name = \"top\",
                build_deps = [],
                cmd = \"\",
            }"
            },
        )
        .unwrap();
        let apex_repo = LinkConfig::Git {
            repo: "git@fakehub.com:minimal/apex.git".to_string(),
            locked_commit: Some("abc123".to_string()),
            branch: None,
        };

        let root = TempDir::new().unwrap();
        std::fs::write(
            root.path().join(MFILE_NAME),
            indoc! {
            "
            [upstream]
            repo = \"git@fakehub.com:minimal/apex.git\"
            locked_commit = \"abc123\"

            [[upstream.sideload]]
            repo = \"git@fakehub.com:minimal/sideload-noparams.git\"
            locked_commit = \"def\"

            [[upstream.sideload]]
            repo = \"git@fakehub.com:minimal/sideload-params.git\"
            locked_commit = \"def\"
            params.enum = \"a\"
            "
            },
        )
        .unwrap();
        std::fs::create_dir_all(root.path().join("packages").join("root")).unwrap();
        std::fs::write(
            root.path().join("packages").join("root").join("build.ncl"),
            indoc! {
            "
            let {build, upstream, ..} = import \"minimal.ncl\" in

            build {
                name = \"root\",
                build_deps = [upstream \"top\"],
                cmd = \"\",
            }"
            },
        )
        .unwrap();
        let root_repo = LinkConfig::Git {
            repo: "git@fakehub.com:minimal/root.git".to_string(),
            locked_commit: Some("abc123".to_string()),
            branch: None,
        };

        let sideload_noparams = TempDir::new().unwrap();
        std::fs::write(
            sideload_noparams.path().join(MFILE_NAME),
            indoc! {
            "
            [upstream]
            repo = \"git@fakehub.com:minimal/apex.git\"
            locked_commit = \"abc123\"
            "
            },
        )
        .unwrap();
        std::fs::create_dir_all(
            sideload_noparams
                .path()
                .join("packages")
                .join("sideload-noparams"),
        )
        .unwrap();
        std::fs::write(
            sideload_noparams
                .path()
                .join("packages")
                .join("sideload-noparams")
                .join("build.ncl"),
            indoc! {
            "
            let {build, upstream, ..} = import \"minimal.ncl\" in

            build {
                name = \"sideload-noparams\",
                build_deps = [upstream \"top\"],
                cmd = \"\",
            }"
            },
        )
        .unwrap();
        let sideload_noparams_repo = LinkConfig::Git {
            repo: "git@fakehub.com:minimal/sideload-noparams.git".to_string(),
            locked_commit: Some("def".to_string()),
            branch: None,
        };
        let sideload_params = TempDir::new().unwrap();
        std::fs::write(
            sideload_params.path().join(MFILE_NAME),
            indoc! {
            "
            [upstream]
            repo = \"git@fakehub.com:minimal/apex.git\"
            locked_commit = \"abc123\"

            [params]
            enum = {type = \"[\\\"a\\\", \\\"b\\\"]\", default =\"b\"}
            cmd = {type = \"string\", default =\"tar\"}
            "
            },
        )
        .unwrap();
        std::fs::create_dir_all(
            sideload_params
                .path()
                .join("packages")
                .join("sideload-params"),
        )
        .unwrap();
        std::fs::write(
            sideload_params
                .path()
                .join("packages")
                .join("sideload-params")
                .join("build.ncl"),
            indoc! {
            "
            let {build, upstream, ..} = import \"minimal.ncl\" in
            let {param, ..} = import \"config.ncl\" in

            build {
                name = \"sideload-params\",
                build_deps = [upstream \"top\"],
                cmd = param \"cmd\",
                attrs.upstream_version = param \"enum\",
            }"
            },
        )
        .unwrap();
        let sideload_params_repo = LinkConfig::Git {
            repo: "git@fakehub.com:minimal/sideload-params.git".to_string(),
            locked_commit: Some("def".to_string()),
            branch: None,
        };

        let mut sp = SourceProviderFake(HashMap::from_iter([
            (apex_repo.clone(), apex),
            (root_repo.clone(), root),
            (sideload_noparams_repo.clone(), sideload_noparams),
            (sideload_params_repo.clone(), sideload_params),
        ]));
        let graph = Graph::new_from_chain(
            &mut sp,
            &mut (),
            root_repo.clone(),
            LoadOptions::for_test().minimal_lib_path,
            Target::default(),
        )
        .unwrap();

        // Make sure the build from both apex, middle, & sideloads are present
        assert_eq!(
            graph
                .builds
                .iter()
                .map(|(_, b)| &b.name)
                .collect::<Vec<_>>(),
            vec!["top", "sideload-noparams", "sideload-params", "root"]
        );

        // Check the parameterization that set on sideload-params
        // Param 'cmd' should have gotten default 'tar'.
        assert_eq!(
            graph
                .get(graph.by_name("sideload-params").unwrap())
                .unwrap()
                .cmds,
            vec![vec!["tar".to_string()]]
        );
        // Param 'enum' should have gotten defined value (not default) 'a'.
        // We stuffed it into upstream_version.
        assert_eq!(
            graph
                .get(graph.by_name("sideload-params").unwrap())
                .unwrap()
                .upstream_version(),
            Some(&"a".to_string()),
        );

        // Make sure the supply chain was tracked in the correct order
        assert_eq!(
            graph.software_supply_chain(),
            &vec![
                apex_repo.as_spec_origin().unwrap(),
                sideload_noparams_repo.as_spec_origin().unwrap(),
                sideload_params_repo.as_spec_origin().unwrap(),
                root_repo.as_spec_origin().unwrap(),
            ],
        )
    }

    #[test]
    fn ingest_test() {
        let layer = Layer::new_for_test(
            indoc! {
                "
                let {standaloneTest, BuildSpec, ..} = import \"minimal.ncl\" in

                let
                    b1 = {
                        name = \"build 1\",
                        build_deps = [],
                        cmd = \"\",
                    } | BuildSpec,
                    b2 = {
                        name = \"build 2\",
                        build_deps = [],
                        tests.smoketest = standaloneTest \"some_cmd\",
                        cmd = \"\",
                    } | BuildSpec,
                in
                b2
                "
            }
            .to_string(),
        )
        .unwrap_or_else(|e| {
            e.report_to_stderr();
            panic!("spec parsing failed");
        });

        let dp = Graph::new().ingest(layer).unwrap();
        let build = dp.get(dp.by_name("build 2").unwrap()).unwrap();
        assert_eq!(
            build.tests,
            Some(
                [(
                    "smoketest".to_string(),
                    SpecTest {
                        build_test: false,
                        deps: None,
                        cmds: vec![vec!["some_cmd".to_string()]],
                    }
                )]
                .into()
            )
        );
    }

    #[test]
    fn conditional_on_config() {
        let layer = Layer::new_for_test(
            indoc! {
                "
                let {BuildSpec, ..} = import \"minimal.ncl\" in
                let {target, ..} = import \"config.ncl\" in

                {
                    name = \"build 1\",
                    build_deps = [],
                    cmd = match {
                      {arch = 'Amd64, ..} => \"good\",
                      _ => \"bad\",
                    } target,
                } | BuildSpec
                "
            }
            .to_string(),
        )
        .unwrap_or_else(|e| {
            e.report_to_stderr();
            panic!("spec parsing failed");
        });

        let dp = Graph::new().ingest(layer).unwrap();
        // We expect the singular buildspec to have a command 'good', because
        // the default target (used in tests) is amd64/linux.
        assert_eq!(
            Some(vec![vec!["good".to_string()]]),
            dp.builds.into_iter().map(|b| b.cmds).next()
        );
    }

    // inbox#1258: a chain loaded on a box's behalf.

    /// Writes a package `name` with no inputs into the layer at `dir`.
    fn write_package(dir: &std::path::Path, name: &str) {
        let pkg = dir.join("packages").join(name);
        std::fs::create_dir_all(&pkg).unwrap();
        std::fs::write(
            pkg.join("build.ncl"),
            format!(
                "let {{build, ..}} = import \"minimal.ncl\" in\n\n\
                 build {{\n  name = \"{name}\",\n  build_deps = [],\n  cmd = \"\",\n}}\n"
            ),
        )
        .unwrap();
    }

    fn dir_link(dir: &std::path::Path) -> LinkConfig {
        LinkConfig::Dir {
            dir: dir.to_str().unwrap().to_string(),
        }
    }

    fn load_for_box(sp: &mut SourceProviderFake, ws: &std::path::Path) -> Result<Graph, Error> {
        Graph::new_from_chain_within(
            sp,
            &mut (),
            dir_link(ws),
            LoadOptions::for_test().minimal_lib_path,
            Target::default(),
            BoxScope::new(ws.to_path_buf(), crate::LocalLinks::Refuse),
        )
    }

    fn load_on_host(sp: &mut SourceProviderFake, ws: &std::path::Path) -> Result<Graph, Error> {
        Graph::new_from_chain(
            sp,
            &mut (),
            dir_link(ws),
            LoadOptions::for_test().minimal_lib_path,
            Target::default(),
        )
    }

    fn package_names(graph: &Graph) -> Vec<String> {
        graph.builds.iter().map(|(_, b)| b.name.clone()).collect()
    }

    /// A project in a workspace beside an `outside` directory that holds a
    /// layer with the package `outside-only`.
    fn workspace_beside_a_layer() -> (TempDir, PathBuf, PathBuf) {
        let dir = TempDir::new().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir(&ws).unwrap();
        write_package(&ws, "mine");
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        write_package(&outside, "outside-only");
        (dir, ws, outside)
    }

    /// The load was refused as a link the box may not follow, and nothing
    /// of the layer it names is in the error.
    fn assert_link_refused(result: Result<Graph, Error>) -> (String, String) {
        let err = result.expect_err("the load must be refused");
        let shown = format!("{err:?}");
        assert!(
            !shown.contains("outside-only") && !shown.contains("outside-secret"),
            "the refusal carries content from outside the workspace: {shown}"
        );
        match err {
            Error::LinkRefused { link, reason } => (link, reason),
            other => panic!("not a link refusal: {other:?}"),
        }
    }

    #[test]
    fn box_chain_follows_an_upstream_directory_inside_the_workspace() {
        let (_dir, ws, _) = workspace_beside_a_layer();
        std::fs::create_dir_all(ws.join("vendor").join("pkgs")).unwrap();
        write_package(&ws.join("vendor").join("pkgs"), "vendored");
        std::fs::write(ws.join(MFILE_NAME), "[upstream]\ndir = \"vendor/pkgs\"\n").unwrap();

        let graph = load_for_box(&mut SourceProviderFake(HashMap::new()), &ws).unwrap();

        assert_eq!(package_names(&graph), vec!["vendored", "mine"]);
    }

    #[test]
    fn box_chain_refuses_an_upstream_directory_outside_the_workspace() {
        let (_dir, ws, outside) = workspace_beside_a_layer();
        std::fs::write(
            ws.join(MFILE_NAME),
            format!("[upstream]\ndir = {:?}\n", outside.to_str().unwrap()),
        )
        .unwrap();

        let (link, reason) =
            assert_link_refused(load_for_box(&mut SourceProviderFake(HashMap::new()), &ws));

        assert_eq!(link, outside.display().to_string());
        assert!(reason.contains("only inside the project"), "{reason}");
        // The negative control: on the host the same project loads the layer.
        let host = load_on_host(&mut SourceProviderFake(HashMap::new()), &ws).unwrap();
        assert_eq!(package_names(&host), vec!["outside-only", "mine"]);
    }

    #[test]
    fn box_chain_refuses_an_upstream_directory_reached_through_dot_dot() {
        let (_dir, ws, _) = workspace_beside_a_layer();
        std::fs::write(ws.join(MFILE_NAME), "[upstream]\ndir = \"../outside\"\n").unwrap();

        let (link, reason) =
            assert_link_refused(load_for_box(&mut SourceProviderFake(HashMap::new()), &ws));

        assert_eq!(
            link,
            std::path::Path::new("..")
                .join("outside")
                .display()
                .to_string()
        );
        assert!(reason.contains("`..`"), "{reason}");
        let host = load_on_host(&mut SourceProviderFake(HashMap::new()), &ws).unwrap();
        assert_eq!(package_names(&host), vec!["outside-only", "mine"]);
    }

    /// The `.minimal/` layout names a directory beside it with `..`: one
    /// that stays inside the workspace loads, one that climbs out of it is
    /// refused.
    #[test]
    fn box_chain_resolves_dot_dot_from_the_dot_minimal_layout() {
        let (_dir, ws, _) = workspace_beside_a_layer();
        std::fs::create_dir_all(ws.join(".minimal")).unwrap();
        std::fs::create_dir_all(ws.join("pkgs")).unwrap();
        write_package(&ws.join("pkgs"), "vendored");
        let mfile = ws.join(".minimal").join(MFILE_NAME);
        std::fs::write(&mfile, "[upstream]\ndir = \"../pkgs\"\n").unwrap();

        let graph = load_for_box(&mut SourceProviderFake(HashMap::new()), &ws).unwrap();
        assert!(
            package_names(&graph).contains(&"vendored".to_string()),
            "{:?}",
            package_names(&graph)
        );

        std::fs::write(&mfile, "[upstream]\ndir = \"../../outside\"\n").unwrap();
        let (link, reason) =
            assert_link_refused(load_for_box(&mut SourceProviderFake(HashMap::new()), &ws));
        assert_eq!(
            link,
            std::path::Path::new(".minimal/../../outside")
                .display()
                .to_string()
        );
        assert!(reason.contains("`..`"), "{reason}");
        // The negative control: on the host the same file loads the layer
        // outside.
        let host = load_on_host(&mut SourceProviderFake(HashMap::new()), &ws).unwrap();
        assert!(package_names(&host).contains(&"outside-only".to_string()));
    }

    #[test]
    fn box_chain_refuses_an_upstream_directory_that_is_a_symlink_out() {
        let (_dir, ws, outside) = workspace_beside_a_layer();
        std::os::unix::fs::symlink(&outside, ws.join("pkgs")).unwrap();
        std::fs::write(ws.join(MFILE_NAME), "[upstream]\ndir = \"pkgs\"\n").unwrap();

        let (link, reason) =
            assert_link_refused(load_for_box(&mut SourceProviderFake(HashMap::new()), &ws));

        assert_eq!(link, "pkgs");
        assert!(reason.contains("symlink"), "{reason}");
        let host = load_on_host(&mut SourceProviderFake(HashMap::new()), &ws).unwrap();
        assert_eq!(package_names(&host), vec!["outside-only", "mine"]);
    }

    #[test]
    fn box_chain_refuses_a_sideload_directory_outside_the_workspace() {
        let (_dir, ws, outside) = workspace_beside_a_layer();
        std::fs::create_dir_all(ws.join("vendor")).unwrap();
        write_package(&ws.join("vendor"), "vendored");
        std::fs::write(
            ws.join(MFILE_NAME),
            format!(
                "[upstream]\ndir = \"vendor\"\n\n[[upstream.sideload]]\ndir = {:?}\n",
                outside.to_str().unwrap()
            ),
        )
        .unwrap();

        let (link, _) =
            assert_link_refused(load_for_box(&mut SourceProviderFake(HashMap::new()), &ws));

        assert_eq!(link, outside.display().to_string());
    }

    #[test]
    fn box_chain_refuses_a_repository_on_this_machine() {
        let (_dir, ws, _) = workspace_beside_a_layer();
        let checkout = TempDir::new().unwrap();
        write_package(checkout.path(), "outside-only");
        let local = LinkConfig::Git {
            repo: "/srv/repos/pkgs".to_string(),
            branch: None,
            locked_commit: Some("abc123".to_string()),
        };
        std::fs::write(
            ws.join(MFILE_NAME),
            "[upstream]\nrepo = \"/srv/repos/pkgs\"\nlocked_commit = \"abc123\"\n",
        )
        .unwrap();
        let mut sp = SourceProviderFake(HashMap::from_iter([(local, checkout)]));

        let (link, reason) = assert_link_refused(load_for_box(&mut sp, &ws));

        assert_eq!(link, "/srv/repos/pkgs");
        assert!(
            reason.contains("only from an https, http, ssh or git URL"),
            "{reason}"
        );
        let host = load_on_host(&mut sp, &ws).unwrap();
        assert_eq!(package_names(&host), vec!["outside-only", "mine"]);
    }

    /// A repository by a network URL is followed, and its checkout's
    /// `minimal.toml` is read beneath the checkout: one that is a link out
    /// of it is refused, with nothing of the file it leads to.
    #[test]
    fn box_chain_reads_a_checkouts_minimal_toml_beneath_the_checkout() {
        let (dir, ws, _) = workspace_beside_a_layer();
        let remote = LinkConfig::Git {
            repo: "https://example.com/pkgs.git".to_string(),
            branch: None,
            locked_commit: Some("abc123".to_string()),
        };
        std::fs::write(
            ws.join(MFILE_NAME),
            "[upstream]\nrepo = \"https://example.com/pkgs.git\"\nlocked_commit = \"abc123\"\n",
        )
        .unwrap();
        let checkout = TempDir::new().unwrap();
        write_package(checkout.path(), "upstream-pkg");
        let mut sp = SourceProviderFake(HashMap::from_iter([(remote, checkout)]));

        let graph = load_for_box(&mut sp, &ws).unwrap();
        assert_eq!(package_names(&graph), vec!["upstream-pkg", "mine"]);

        let secret = dir.path().join("secret.toml");
        std::fs::write(&secret, "outside-secret = = 1\n").unwrap();
        let checkout_path = sp.0.values().next().unwrap().path().to_path_buf();
        std::os::unix::fs::symlink(&secret, checkout_path.join(MFILE_NAME)).unwrap();
        let err = load_for_box(&mut sp, &ws).expect_err("the link out is refused");
        let shown = format!("{err:?}");
        assert!(matches!(err, Error::Decode(_)), "error: {shown}");
        assert!(!shown.contains("outside-secret"), "error: {shown}");
    }

    /// A checkout's layer that names a directory beside it by a relative
    /// `dir` is refused, and the refusal shows the `dir` as the layer wrote
    /// it, not the daemon's path to its checkout.
    #[test]
    fn box_chain_shows_a_checkouts_relative_dir_as_written() {
        let (_dir, ws, _) = workspace_beside_a_layer();
        let remote = LinkConfig::Git {
            repo: "https://example.com/pkgs.git".to_string(),
            branch: None,
            locked_commit: Some("abc123".to_string()),
        };
        std::fs::write(
            ws.join(MFILE_NAME),
            "[upstream]\nrepo = \"https://example.com/pkgs.git\"\nlocked_commit = \"abc123\"\n",
        )
        .unwrap();
        let checkout = TempDir::new().unwrap();
        write_package(checkout.path(), "upstream-pkg");
        std::fs::write(
            checkout.path().join(MFILE_NAME),
            "[upstream]\ndir = \"../elsewhere\"\n",
        )
        .unwrap();
        let checkout_path = checkout.path().display().to_string();
        let mut sp = SourceProviderFake(HashMap::from_iter([(remote, checkout)]));

        let (link, reason) = assert_link_refused(load_for_box(&mut sp, &ws));

        assert_eq!(
            link,
            std::path::Path::new("..")
                .join("elsewhere")
                .display()
                .to_string()
        );
        assert!(!reason.contains(&checkout_path), "{reason}");
        assert!(reason.contains("`..`"), "{reason}");
        assert!(reason.contains("only inside that repository"), "{reason}");
        // The refusal names the repository whose layer names the link.
        assert!(
            reason.contains("in the repository https://example.com/pkgs.git at rev abc123"),
            "{reason}"
        );
    }

    /// A checkout whose layer names a directory in its own repository.
    /// `extras` holds the package `extra-pkg`.
    fn workspace_on_a_checkout_naming(
        dir: &str,
    ) -> (TempDir, PathBuf, PathBuf, SourceProviderFake) {
        let (tmp, ws, _) = workspace_beside_a_layer();
        let remote = LinkConfig::Git {
            repo: "https://example.com/pkgs.git".to_string(),
            branch: None,
            locked_commit: Some("abc123".to_string()),
        };
        std::fs::write(
            ws.join(MFILE_NAME),
            "[upstream]\nrepo = \"https://example.com/pkgs.git\"\nlocked_commit = \"abc123\"\n",
        )
        .unwrap();
        let checkout = TempDir::new().unwrap();
        write_package(checkout.path(), "upstream-pkg");
        std::fs::create_dir(checkout.path().join("extras")).unwrap();
        write_package(&checkout.path().join("extras"), "extra-pkg");
        std::fs::write(
            checkout.path().join(MFILE_NAME),
            format!("[upstream]\ndir = {dir:?}\n"),
        )
        .unwrap();
        let checkout_path = checkout.path().to_path_buf();
        let sp = SourceProviderFake(HashMap::from_iter([(remote, checkout)]));
        (tmp, ws, checkout_path, sp)
    }

    /// A checkout's layer that names a directory in its own repository is
    /// followed beneath the checkout, `..` that stays inside it included.
    #[test]
    fn box_chain_follows_a_dir_in_the_upstream_repository() {
        for dir in ["extras", ".minimal/../extras"] {
            let (_tmp, ws, _checkout, mut sp) = workspace_on_a_checkout_naming(dir);

            let graph = load_for_box(&mut sp, &ws)
                .unwrap_or_else(|e| panic!("{dir}: a dir in the repository loads: {e:?}"));

            assert_eq!(
                package_names(&graph),
                vec!["extra-pkg", "upstream-pkg", "mine"],
                "{dir}"
            );
        }
    }

    /// A directory in the checkout that is a symlink out of it is refused,
    /// naming the directory as the layer wrote it and that the repository
    /// must change. On the host the same chain follows the link (the
    /// negative control).
    #[test]
    fn box_chain_refuses_a_dir_in_the_upstream_repository_that_is_a_symlink() {
        let (_tmp, ws, checkout, mut sp) = workspace_on_a_checkout_naming("linked");
        let outside = ws.parent().unwrap().join("outside");
        std::os::unix::fs::symlink(&outside, checkout.join("linked")).unwrap();

        let (link, reason) = assert_link_refused(load_for_box(&mut sp, &ws));

        assert_eq!(link, "linked");
        assert!(reason.contains("symlink"), "{reason}");
        assert!(reason.contains("The repository must"), "{reason}");
        assert!(
            !reason.contains(&checkout.display().to_string()),
            "{reason}"
        );
        let host = load_on_host(&mut sp, &ws).unwrap();
        assert!(package_names(&host).contains(&"outside-only".to_string()));
    }

    /// An absolute `dir` in a checkout's layer, outside the checkout, is
    /// refused as written, saying the repository must change.
    #[test]
    fn box_chain_refuses_an_absolute_dir_outside_the_upstream_repository() {
        let (_tmp, ws, _checkout, mut sp) = workspace_on_a_checkout_naming("/srv/pkgs");

        let (link, reason) = assert_link_refused(load_for_box(&mut sp, &ws));

        assert_eq!(link, "/srv/pkgs");
        assert!(reason.contains("only inside that repository"), "{reason}");
    }

    /// The leaf's own `minimal.toml` is read beneath the workspace too: one
    /// swapped for a link out after the box's context read it is refused.
    #[test]
    fn box_chain_refuses_a_leaf_minimal_toml_that_links_out() {
        let (dir, ws, outside) = workspace_beside_a_layer();
        let elsewhere = dir.path().join("elsewhere.toml");
        std::fs::write(
            &elsewhere,
            format!("[upstream]\ndir = {:?}\n", outside.to_str().unwrap()),
        )
        .unwrap();
        std::os::unix::fs::symlink(&elsewhere, ws.join(MFILE_NAME)).unwrap();

        let err = load_for_box(&mut SourceProviderFake(HashMap::new()), &ws)
            .expect_err("the link out is refused");

        let shown = format!("{err:?}");
        assert!(matches!(err, Error::Decode(_)), "error: {shown}");
        assert!(!shown.contains("outside-only"), "error: {shown}");
        let host = load_on_host(&mut SourceProviderFake(HashMap::new()), &ws).unwrap();
        assert_eq!(package_names(&host), vec!["outside-only", "mine"]);
    }

    /// A checkout whose `minimal.toml` is a link to `elsewhere.toml` beside
    /// the workspace, a file the load for a box must not read.
    fn workspace_on_a_checkout_whose_minimal_toml_links_out()
    -> (TempDir, PathBuf, SourceProviderFake) {
        let (dir, ws, _) = workspace_beside_a_layer();
        let remote = LinkConfig::Git {
            repo: "https://example.com/pkgs.git".to_string(),
            branch: None,
            locked_commit: Some("abc123".to_string()),
        };
        std::fs::write(
            ws.join(MFILE_NAME),
            "[upstream]\nrepo = \"https://example.com/pkgs.git\"\nlocked_commit = \"abc123\"\n",
        )
        .unwrap();
        let checkout = TempDir::new().unwrap();
        write_package(checkout.path(), "upstream-pkg");
        let elsewhere = dir.path().join("elsewhere.toml");
        std::fs::write(&elsewhere, "# outside-secret\n").unwrap();
        std::os::unix::fs::symlink(&elsewhere, checkout.path().join(MFILE_NAME)).unwrap();
        let sp = SourceProviderFake(HashMap::from_iter([(remote, checkout)]));
        (dir, ws, sp)
    }

    fn load_for_box_cached(
        sp: &mut SourceProviderFake,
        lc: &mut LayerCacheDir,
        ws: &std::path::Path,
    ) -> Result<Graph, Error> {
        Graph::new_from_chain_within(
            sp,
            lc,
            dir_link(ws),
            LoadOptions::for_test().minimal_lib_path,
            Target::default(),
            BoxScope::new(ws.to_path_buf(), crate::LocalLinks::Refuse),
        )
    }

    /// A layer a load not made for a box cached is never handed to a load
    /// for a box: the host load follows the checkout's `minimal.toml` out of
    /// the checkout and caches the layer, and the box's load, on the same
    /// cache, still reads the file beneath the checkout and is refused.
    #[test]
    fn box_chain_never_takes_a_layer_a_host_load_cached() {
        let (_dir, ws, mut sp) = workspace_on_a_checkout_whose_minimal_toml_links_out();
        let cache_dir = TempDir::new().unwrap();
        let mut lc = LayerCacheDir(cache_dir.path().to_path_buf());

        // The negative control: on the host the link is followed and the
        // checkout's layer cached.
        let host = Graph::new_from_chain(
            &mut sp,
            &mut lc,
            dir_link(&ws),
            LoadOptions::for_test().minimal_lib_path,
            Target::default(),
        )
        .unwrap();
        assert_eq!(package_names(&host), vec!["upstream-pkg", "mine"]);
        assert!(
            !files_under(cache_dir.path()).is_empty(),
            "expected the host load to cache the checkout's layer"
        );

        let err = load_for_box_cached(&mut sp, &mut lc, &ws)
            .expect_err("the box's load reads the link out and refuses it");

        let shown = format!("{err:?}");
        assert!(matches!(err, Error::Decode(_)), "error: {shown}");
        assert!(!shown.contains("outside-secret"), "error: {shown}");
    }

    /// A load for a box still caches a checkout's layer it read beneath the
    /// checkout, for the next load for a box, in a namespace of its own that
    /// a load not made for a box never reads.
    #[test]
    fn box_chain_caches_a_checkouts_layer_for_the_next_box() {
        let (_dir, ws, _) = workspace_beside_a_layer();
        let remote = LinkConfig::Git {
            repo: "https://example.com/pkgs.git".to_string(),
            branch: None,
            locked_commit: Some("abc123".to_string()),
        };
        std::fs::write(
            ws.join(MFILE_NAME),
            "[upstream]\nrepo = \"https://example.com/pkgs.git\"\nlocked_commit = \"abc123\"\n",
        )
        .unwrap();
        let checkout = TempDir::new().unwrap();
        write_package(checkout.path(), "upstream-pkg");
        let mut sp = SourceProviderFake(HashMap::from_iter([(remote, checkout)]));
        let cache_dir = TempDir::new().unwrap();
        let mut lc = LayerCacheDir(cache_dir.path().to_path_buf());

        let graph = load_for_box_cached(&mut sp, &mut lc, &ws).unwrap();
        assert_eq!(package_names(&graph), vec!["upstream-pkg", "mine"]);

        let entries = files_under(cache_dir.path());
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(
            entries[0].parent().unwrap().file_name().unwrap(),
            format!("v{CACHE_FORMAT_VERSION}-within").as_str()
        );
        // The next load for a box takes the entry: with the checkout's
        // package made unreadable as Nickel, the cached layer still names it.
        let checkout_path = sp.0.values().next().unwrap().path().to_path_buf();
        std::fs::write(
            checkout_path
                .join("packages")
                .join("upstream-pkg")
                .join("build.ncl"),
            "not nickel",
        )
        .unwrap();
        let graph = load_for_box_cached(&mut sp, &mut lc, &ws).unwrap();
        assert_eq!(package_names(&graph), vec!["upstream-pkg", "mine"]);
    }

    /// An entry answers only for the directory its layer was read at. The
    /// same pin read from another checkout directory is read afresh, so the
    /// links a cached layer names never point into a checkout this load does
    /// not use.
    #[test]
    fn box_chain_reads_a_pin_afresh_from_another_checkout_directory() {
        let (_dir, ws, _) = workspace_beside_a_layer();
        let remote = LinkConfig::Git {
            repo: "https://example.com/pkgs.git".to_string(),
            branch: None,
            locked_commit: Some("abc123".to_string()),
        };
        std::fs::write(
            ws.join(MFILE_NAME),
            "[upstream]\nrepo = \"https://example.com/pkgs.git\"\nlocked_commit = \"abc123\"\n",
        )
        .unwrap();
        let first = TempDir::new().unwrap();
        write_package(first.path(), "upstream-pkg");
        let mut sp = SourceProviderFake(HashMap::from_iter([(remote.clone(), first)]));
        let cache_dir = TempDir::new().unwrap();
        let mut lc = LayerCacheDir(cache_dir.path().to_path_buf());

        let graph = load_for_box_cached(&mut sp, &mut lc, &ws).unwrap();
        assert_eq!(package_names(&graph), vec!["upstream-pkg", "mine"]);

        // The same pin, now checked out at another directory that holds
        // another package: the entry of the first directory is not taken.
        let second = TempDir::new().unwrap();
        write_package(second.path(), "moved-pkg");
        sp.0.insert(remote, second);
        let graph = load_for_box_cached(&mut sp, &mut lc, &ws).unwrap();
        assert_eq!(package_names(&graph), vec!["moved-pkg", "mine"]);
        assert_eq!(files_under(cache_dir.path()).len(), 2);
    }

    /// A project whose upstream is a repository the source provider checks
    /// out beneath the workspace, a placement the daemon's own provider never
    /// makes. The checkout's `minimal.toml` is `mfile`, its own package is
    /// `upstream-pkg`, and its `extras` holds the package `extra-pkg`. Beside
    /// the checkout, in the workspace, `private-layer` holds `outside-only`.
    fn workspace_holding_a_checkout(
        mfile: &str,
    ) -> (TempDir, PathBuf, PathBuf, SourceProviderFake) {
        let (tmp, ws, _) = workspace_beside_a_layer();
        let remote = LinkConfig::Git {
            repo: "https://example.com/pkgs.git".to_string(),
            branch: None,
            locked_commit: Some("abc123".to_string()),
        };
        std::fs::write(
            ws.join(MFILE_NAME),
            "[upstream]\nrepo = \"https://example.com/pkgs.git\"\nlocked_commit = \"abc123\"\n",
        )
        .unwrap();
        write_package(&ws.join("private-layer"), "outside-only");
        let checkout = TempDir::new_in(&ws).unwrap();
        write_package(checkout.path(), "upstream-pkg");
        write_package(&checkout.path().join("extras"), "extra-pkg");
        std::fs::write(checkout.path().join(MFILE_NAME), mfile).unwrap();
        let checkout_path = checkout.path().to_path_buf();
        assert!(checkout_path.starts_with(&ws));
        let sp = SourceProviderFake(HashMap::from_iter([(remote, checkout)]));
        (tmp, ws, checkout_path, sp)
    }

    /// The link that named a layer decides what holds it, not where the layer
    /// is: a checkout beneath the workspace is still the repository's, and a
    /// `dir` its layer names elsewhere in the workspace is refused as one
    /// outside the repository. On the host the same chain follows it (the
    /// negative control).
    #[test]
    fn box_chain_holds_a_checkout_beneath_the_workspace_to_the_checkout() {
        let (_tmp, ws, checkout, mut sp) =
            workspace_holding_a_checkout("[upstream]\ndir = \"../private-layer\"\n");

        let (link, reason) = assert_link_refused(load_for_box(&mut sp, &ws));

        assert_eq!(
            link,
            std::path::Path::new("..")
                .join("private-layer")
                .display()
                .to_string()
        );
        assert!(reason.contains("only inside that repository"), "{reason}");
        assert!(
            reason.contains("in the repository https://example.com/pkgs.git at rev abc123"),
            "{reason}"
        );
        assert!(
            !reason.contains(&checkout.display().to_string()),
            "{reason}"
        );
        let host = load_on_host(&mut sp, &ws).unwrap();
        assert!(package_names(&host).contains(&"outside-only".to_string()));
    }

    /// A `dir` inside a checkout beneath the workspace is followed, and the
    /// layer it leads to is read beneath the checkout, not the workspace: its
    /// `minimal.toml` made a relative link to a file elsewhere in the
    /// workspace is refused, with nothing of that file.
    #[test]
    fn box_chain_reads_a_dir_in_a_checkout_beneath_the_workspace_beneath_the_checkout() {
        let (_tmp, ws, checkout, mut sp) =
            workspace_holding_a_checkout("[upstream]\ndir = \"extras\"\n");

        let graph = load_for_box(&mut sp, &ws).unwrap();
        assert_eq!(
            package_names(&graph),
            vec!["extra-pkg", "upstream-pkg", "mine"]
        );

        // A relative link: one by an absolute path is refused beneath any
        // directory, so it would not tell the checkout from the workspace.
        std::fs::write(ws.join("elsewhere.toml"), "# outside-secret\n").unwrap();
        let up_to_the_workspace = std::path::Path::new("..").join("..").join("elsewhere.toml");
        std::os::unix::fs::symlink(
            &up_to_the_workspace,
            checkout.join("extras").join(MFILE_NAME),
        )
        .unwrap();
        let err = load_for_box(&mut sp, &ws).expect_err("the link out of the checkout is refused");
        let shown = format!("{err:?}");
        assert!(matches!(err, Error::Decode(_)), "error: {shown}");
        assert!(!shown.contains("outside-secret"), "error: {shown}");
    }

    /// The cache entries of a load for a box are still named by the checkout
    /// each layer was read at, and only a checkout outside the workspace gets
    /// one: a checkout beneath it holds files the box can write, so its layer
    /// is read afresh on every load.
    #[test]
    fn box_chain_caches_a_checkout_outside_the_workspace_and_not_one_beneath_it() {
        let (_tmp, ws, beneath, mut sp) = workspace_holding_a_checkout(
            "[upstream]\nrepo = \"https://example.com/base.git\"\nlocked_commit = \"def456\"\n",
        );
        let base = TempDir::new().unwrap();
        write_package(base.path(), "base-pkg");
        let base_path = base.path().to_path_buf();
        sp.0.insert(
            LinkConfig::Git {
                repo: "https://example.com/base.git".to_string(),
                branch: None,
                locked_commit: Some("def456".to_string()),
            },
            base,
        );
        let cache_dir = TempDir::new().unwrap();
        let mut lc = LayerCacheDir(cache_dir.path().to_path_buf());

        let graph = load_for_box_cached(&mut sp, &mut lc, &ws).unwrap();
        assert_eq!(
            package_names(&graph),
            vec!["base-pkg", "upstream-pkg", "mine"]
        );

        let pinned = |url: &str, rev: &str| LoadOptions {
            from: SpecOrigin::Repo(Repo::Git {
                url: url.to_string(),
                rev: rev.to_string(),
                tracking: None,
            }),
            ..LoadOptions::for_test()
        };
        assert_eq!(
            files_under(cache_dir.path()),
            vec![lc.entry_path_within(
                &pinned("https://example.com/base.git", "def456"),
                &base_path
            )]
        );

        // The next load takes the entry of the checkout outside the
        // workspace (its package, made unreadable as Nickel, is still named)
        // and reads the one beneath it afresh (its new package is named).
        std::fs::write(
            base_path
                .join("packages")
                .join("base-pkg")
                .join("build.ncl"),
            "not nickel",
        )
        .unwrap();
        write_package(&beneath, "added-pkg");
        let names = package_names(&load_for_box_cached(&mut sp, &mut lc, &ws).unwrap());
        for name in ["base-pkg", "upstream-pkg", "added-pkg", "mine"] {
            assert!(names.contains(&name.to_string()), "{name}: {names:?}");
        }
    }

    /// A scope that follows local links reads as a host-side load does: a
    /// relative `dir` that climbs out of the workspace through `..` loads.
    #[test]
    fn box_chain_that_follows_local_links_reads_a_dir_through_dotdot() {
        let (_dir, ws, _) = workspace_beside_a_layer();
        std::fs::write(ws.join(MFILE_NAME), "[upstream]\ndir = \"../outside\"\n").unwrap();

        let graph = Graph::new_from_chain_within(
            &mut SourceProviderFake(HashMap::new()),
            &mut (),
            dir_link(&ws),
            LoadOptions::for_test().minimal_lib_path,
            Target::default(),
            BoxScope::new(ws.to_path_buf(), crate::LocalLinks::Follow),
        )
        .unwrap();

        assert_eq!(package_names(&graph), vec!["outside-only", "mine"]);
    }
}
