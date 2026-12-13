//! Decodes a layer in the software supply chain.
//!
//! Concretely, this means walking the codebase which declares the layer to enumerate
//! packages/profiles/stacks, then evaluating the resulting Nickel to decode them
//! into in-memory structures.

use common::{SpecOrigin, Target, repo_spec::Repo};
use generational_arena::Arena;
use mfile::{EnvVarValue, Upstream};
use nickel_lang_core::eval::value::{NickelValue, RecordData};
use nickel_lang_core::identifier::LocIdent;
use nickel_lang_core::position::TermPos;
use nickel_lang_core::term::{IndexMap, RuntimeContract};
use nickel_lang_core::{
    eval::{Closure, cache::CacheImpl},
    program::Program,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;

mod load;
pub use load::{Confinement, LoadOptions, build_decls_in_dir};

mod error;
pub use error::{Error, LocalInputWhy};

pub mod attrs;
pub use attrs::AttrValue;
pub mod builds;
use builds::BuildDecl;
mod decl_tests;
pub use decl_tests::Test;
mod stacks;
pub use stacks::{PackageMatcherPredicate, Stack, StackMatcher};
mod container;
pub use container::{Container, ExposedPort, ExposedPortProto};

// Increment for any big change to the format of build specs / stacks, so that hash
// keys get invalidated.
//
// Also increment it when evaluating the same inputs can give a different result, since
// the layer cache serves a layer by this hash and never evaluates it again.
//
// Version 1: Switch from harnesses/ to stacks/.
// Version 2: (main only) BuildSpec's `attrs` and `needs` contracts are applied. Skipped on
//            this line: a host's layer cache can hold entries main wrote at 2, which were
//            evaluated without the confinement below.
// Version 3: Package reads and imports confined to the package and its layer, so a layer
//            cached before the confinement is evaluated again under it.
const FORMAT_VERSION: u8 = 3;

/// The start and end bytes where a string was defined.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct StrPos {
    pub start_offset: usize,
    pub end_offset: usize,
}

impl TryFrom<TermPos> for StrPos {
    type Error = ();
    fn try_from(value: TermPos) -> Result<Self, Self::Error> {
        match value {
            TermPos::None => Err(()),
            TermPos::Original(p) | TermPos::Inherited(p) => Ok(Self {
                start_offset: p.start.to_usize(),
                end_offset: p.end.to_usize(),
            }),
        }
    }
}

/// A collection of nickel objects, defined together in a single codebase.
#[derive(Debug, Serialize, Deserialize)]
pub struct Layer {
    upstream: Option<Upstream>,
    pub origin: SpecOrigin,
    pub for_target: Target,

    pub builds: Arena<BuildDecl>,
    pub top_levels: Vec<generational_arena::Index>,

    pub stacks: BTreeMap<String, Stack>,
    pub containers: BTreeMap<String, Container>,

    read_ids: HashMap<u64, generational_arena::Index>,
}

/// Drops the userinfo (`user:token@`), query string and fragment from a
/// repository URL, so an error that names the repository does not repeat
/// credentials carried in any of them.
pub fn without_credentials(url: &str) -> String {
    let url = &url[..url.find(['?', '#']).unwrap_or(url.len())];
    if let Some((scheme, rest)) = url.split_once("://") {
        let authority = &rest[..rest.find('/').unwrap_or(rest.len())];
        if let Some(at) = authority.rfind('@') {
            return format!("{scheme}://{}", &rest[at + 1..]);
        }
    }
    url.to_string()
}

/// Refuses `layer_dir` when it resolves, links followed, outside `root`
/// (see [`Layer::new_within`]): an [`Error::LinkOutside`] that names the
/// directory by its path under `root`, never what it leads to. A directory
/// that does not exist is left to the load, which reads nothing there.
fn refuse_outside(root: &Path, layer_dir: &Path) -> Result<(), Error> {
    let root_real = root.canonicalize()?;
    match layer_dir.canonicalize() {
        Ok(real) if real.starts_with(&root_real) => Ok(()),
        Ok(_) => Err(Error::LinkOutside {
            link: layer_dir
                .strip_prefix(root)
                .unwrap_or(layer_dir)
                .to_path_buf(),
            root: root.to_path_buf(),
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

impl Layer {
    /// Fetches a build-decl by reference.
    pub fn get(&self, idx: generational_arena::Index) -> Option<&BuildDecl> {
        self.builds.get(idx)
    }
    /// Resolves a [builds::BuildRef].
    pub fn resolve(&self, br: &builds::BuildRef) -> Option<&generational_arena::Index> {
        match br {
            builds::BuildRef::Local {
                annotated_id,
                name: _,
            } => self.read_ids.get(annotated_id),
            builds::BuildRef::Upstream { .. } => None,
        }
    }

    /// Returns an iterator over all build-spec references with the given name.
    pub fn by_name<S: AsRef<str>>(
        &self,
        name: S,
    ) -> impl Iterator<Item = generational_arena::Index> + use<'_, S> {
        self.builds.iter().filter_map(move |(br, b)| {
            if b.name == name.as_ref() {
                Some(br)
            } else {
                None
            }
        })
    }

    /// Returns the upstream layer this layer depends on, if any.
    pub fn upstream(&self) -> Option<&Upstream> {
        self.upstream.as_ref()
    }

    /// Simple builder of literal nickel for a test.
    pub fn new_for_test(s: String) -> Result<Self, Error> {
        Self::new_for_test_with(s, &load::LoadOptions::for_test())
    }

    /// Like [`Layer::new_for_test`], but with explicit [`LoadOptions`].
    pub fn new_for_test_with(s: String, opts: &LoadOptions) -> Result<Self, Error> {
        let l = load::Loader::new(s, None, opts)?;
        Self::from_loader(l, None)
    }

    /// Loads all objects in the given directory following the standard directory layout.
    pub fn new<P: AsRef<Path>>(layer_dir: P, opts: &LoadOptions) -> Result<Self, Error> {
<<<<<<< HEAD
        let (upstream, params, config_dir) = match mfile::File::from_dir(layer_dir.as_ref()) {
=======
        Self::load(layer_dir.as_ref(), opts, None)
    }

    /// [`Layer::new`] for a layer the daemon loads on a box's behalf
    /// (inbox#1258): `layer_dir` is `root` or a directory beneath it, where
    /// `root` is a directory the daemon trusts (the box's workspace, or a
    /// checkout the daemon made). The layer's `minimal.toml` is read beneath
    /// `root` ([`mfile::File::from_dir_within_for_graph`]), and a layer
    /// directory that resolves outside `root` is refused before any of its
    /// files is read.
    ///
    /// The layer's Nickel files are then confined to the layer as
    /// [`Layer::new`] confines them, with the layer directory as resolved
    /// when that confinement is made, which must itself be beneath `root`:
    /// a layer directory swapped for a link out of `root` after the first
    /// check is refused there. Each file is checked before Nickel reads it
    /// and again after, but Nickel opens it by path, so a link swapped into
    /// the layer between a check and the read is caught only by the check
    /// after loading.
    pub fn new_within<R: AsRef<Path>, P: AsRef<Path>>(
        root: R,
        layer_dir: P,
        opts: &LoadOptions,
    ) -> Result<Self, Error> {
        Self::load(layer_dir.as_ref(), opts, Some(root.as_ref()))
    }

    fn load(layer_dir: &Path, opts: &LoadOptions, within: Option<&Path>) -> Result<Self, Error> {
        if let Some(root) = within {
            refuse_outside(root, layer_dir)?;
        }
        // As the graph reads a layer: its tasks never run here.
        let loaded = match within {
            Some(root) => mfile::File::from_dir_within_for_graph(root, layer_dir),
            None => mfile::File::from_dir_for_graph(layer_dir),
        };
        let (upstream, params, config_dir) = match loaded {
>>>>>>> 5816388 (fix(graph,mctx): load a box's package graph only from links it may follow (#4000))
            Ok(mfile) => {
                if let Some(min_vers) = &mfile.stdlib.minimum_version
                    && stdlib::outdated(min_vers)
                {
                    return Err(Error::StdlibOutdated {
                        need_version: min_vers.to_string(),
                        needed_by: layer_dir.to_str().unwrap().to_string(),
                        current_version: stdlib::VERSION.to_string(),
                    });
                }

                (
                    mfile.upstream.clone(),
                    mfile.params.clone(),
                    mfile.dir_path().map(|p| p.to_path_buf()),
                )
            }
            // Beneath a root a missing file is `NotFound`; an I/O error
            // there is a refusal (a link out, or one that dangles) and its
            // message names the file in the layer.
            Err(mfile::Error::IO(_, _, e))
                if within.is_none() && e.kind() == std::io::ErrorKind::NotFound =>
            {
                (None, None, None)
            }
            Err(mfile::Error::NotFound) => (None, None, None),
            Err(e @ mfile::Error::IO(..)) if within.is_some() => {
                // The refusal speaks of the file's workspace. For a layer
                // from a repository that is the daemon's checkout, and the
                // file is not the project's own: name the repository.
                let mut msg = e.to_string();
                if let SpecOrigin::Repo(Repo::Git { url, rev, .. }) = &opts.from {
                    let url = without_credentials(url);
                    msg.push_str(&format!(
                        " (this `minimal.toml` is in the repository {url} at rev {rev}, not \
                         in your project: the repository must change it)"
                    ));
                }
                return Err(Error::Other(msg));
            }
            Err(mfile::Error::IO(_, _, e)) => return Err(Error::IO(e)),
            Err(e @ mfile::Error::HarnessTable(_)) => {
                // The mfile error already names the offending file. When
                // the layer was fetched from a repository, that file is not
                // on the user's disk by that name — name its source too,
                // and what to do about it, instead of leaving the user to
                // hunt through candidate local paths.
                let mut msg = e.to_string();
                if let SpecOrigin::Repo(Repo::Git { url, rev, .. }) = &opts.from {
                    let url = without_credentials(url);
                    msg.push_str(&format!(
                        " (the layer's `minimal.toml` comes from {url} at rev \
                         {rev}: update or re-pin this layer)"
                    ));
                }
                return Err(Error::Other(msg));
            }
            Err(e) => return Err(Error::Other(e.to_string())),
        };

        let args = match params {
            Some(schema) => Some(
                // TODO: Make own error for bad parameters
                schema
                    .from_deserialized(&opts.params.clone().unwrap_or_default())
                    .map_err(|e| Error::Other(format!("bad parameters: {e}")))?,
            ),
            None => None,
        };
        let config_dir = config_dir.unwrap_or_else(|| layer_dir.to_path_buf());
        // Beneath a root the confinement itself is bounded by the root: the
        // check above canonicalized `layer_dir` once, and a directory swapped
        // for a link out of the root since then must not become the root the
        // layer's files are confined to.
        let loader = match within {
            Some(root) => {
                load::Loader::new_with_all_pkgs_within(root, &config_dir, args.as_ref(), opts)?
            }
            None => load::Loader::new_with_all_pkgs(config_dir, args.as_ref(), opts)?,
        };
        Self::from_loader(loader, upstream)
    }

    fn from_loader(loader: load::Loader, upstream: Option<Upstream>) -> Result<Self, Error> {
        let (ncl_tree, mut program, origin, for_target) = loader.finish()?;
        let mut layer = Self {
            origin,
            upstream,
            for_target,
            top_levels: Vec::new(),
            builds: Arena::with_capacity(512),
            read_ids: HashMap::with_capacity(512),

            stacks: BTreeMap::new(),
            containers: BTreeMap::new(),
        };

        // The top-level of the nickel tree can either evaluate to:
        //  - A build-spec to ingest
        //  - An array of build-specs to ingest
        //  - A Layer object, containing arrays of all the objects to ingest

        let ncl_tree = eval_if_closure(&ncl_tree, &mut program)?;
        layer.top_levels = if let Some(a) = ncl_tree.as_array() {
            a.iter()
                .map(|bs| layer.ingest_buildspec(bs, &mut program))
                .collect::<Result<Vec<_>, Error>>()?
        } else {
            let ty = read_ty(&ncl_tree, &mut program)?;
            match ty {
                ObjTy::Builder => vec![layer.ingest_buildspec(&ncl_tree, &mut program)?],
                ObjTy::Layer => {
                    let record = ncl_tree
                        .as_record()
                        .expect("Layer must be a record")
                        .into_opt()
                        .expect("Layer record must not be empty");

                    if let Ok(Some(rt)) = record.get_value_with_ctrs(&LocIdent::new("stacks")) {
                        let rt = eval_if_closure(&rt, &mut program)?;
                        if let Some(a) = rt.as_array() {
                            layer.stacks = BTreeMap::from_iter(
                                a.iter()
                                    .map(|p| layer.ingest_stack(p, &mut program))
                                    .collect::<Result<Vec<_>, Error>>()?
                                    .into_iter()
                                    .map(|p| (p.name.clone(), p)),
                            );
                        }
                    };
                    if let Ok(Some(rt)) = record.get_value_with_ctrs(&LocIdent::new("containers")) {
                        let rt = eval_if_closure(&rt, &mut program)?;
                        if let Some(a) = rt.as_array() {
                            layer.containers = BTreeMap::from_iter(
                                a.iter()
                                    .map(|c| layer.ingest_container(c, &mut program))
                                    .collect::<Result<Vec<_>, Error>>()?
                                    .into_iter()
                                    .map(|c| (c.name.clone(), c)),
                            );
                        }
                    };
                    if let Ok(Some(rt)) = record.get_value_with_ctrs(&LocIdent::new("builds")) {
                        let rt = eval_if_closure(&rt, &mut program)?;
                        if let Some(a) = rt.as_array() {
                            a.iter()
                                .map(|bs| layer.ingest_buildspec(bs, &mut program))
                                .collect::<Result<Vec<_>, Error>>()?
                        } else {
                            unreachable!(); // validation for Layer should ensure its an array
                        }
                    } else {
                        vec![]
                    }
                }
                _ => {
                    return Err(Error::UnexpectedObject {
                        files: program.files(),
                        got: ty,
                        want: ObjTy::Builder,
                        pos: ncl_tree.pos(program.pos_table()),
                    });
                }
            }
        };

        Ok(layer)
    }

    fn ingest_buildspec(
        &mut self,
        rt: &NickelValue,
        program: &mut Program<CacheImpl>,
    ) -> Result<generational_arena::Index, Error> {
        let id = match builds::BuildRef::from_term(rt, program, self)? {
            builds::BuildRef::Local {
                annotated_id,
                name: _,
            } => annotated_id,
            builds::BuildRef::Upstream { name } => {
                return Err(Error::Other(format!(
                    "expected build, found upstream '{}'",
                    name
                )));
            }
        };

        // Thanks to [DeclAccumulator], all transitive builds would have been ingested
        Ok(self.read_ids[&id])
    }

    fn ingest_stack(
        &mut self,
        rt: &NickelValue,
        program: &mut Program<CacheImpl>,
    ) -> Result<Stack, Error> {
        Stack::from_term(rt, program)
    }

    fn ingest_container(
        &mut self,
        rt: &NickelValue,
        program: &mut Program<CacheImpl>,
    ) -> Result<Container, Error> {
        Container::from_term(rt, program)
    }
}

impl DeclAccumulator for Layer {
    fn maybe_decode(
        &mut self,
        spec_id: &u64,
        rt: &NickelValue,
        program: &mut Program<CacheImpl>,
    ) -> Result<(), Error> {
        if self.read_ids.contains_key(spec_id) {
            return Ok(());
        }

        // Allocate a ref
        let build_ref = self.builds.insert(BuildDecl::default());
        self.read_ids.insert(*spec_id, build_ref);

        let decl = BuildDecl::from_term(rt, program, self)?;
        *self.builds.get_mut(build_ref).unwrap() = decl;

        Ok(())
    }
}

// Types which can learn about and store build declarations through recursion.
trait DeclAccumulator {
    fn maybe_decode(
        &mut self,
        spec_id: &u64,
        rt: &NickelValue,
        program: &mut Program<CacheImpl>,
    ) -> Result<(), Error>;
}

#[cfg(test)]
impl DeclAccumulator for () {
    fn maybe_decode(
        &mut self,
        _spec_id: &u64,
        _rt: &NickelValue,
        _program: &mut Program<CacheImpl>,
    ) -> Result<(), Error> {
        Ok(())
    }
}

/// Markers for the various objects that are being generated in Nickel.
#[derive(Debug, Clone, Deserialize, PartialEq)]
pub enum ObjTy {
    Builder,
    OutputLib,
    OutputBin,
    OutputData,
    Source,
    Local,
    Subset,
    Profile,
    Layer,
    Upstream,
    Test,
    Stack,
    Container,
}

pub(crate) fn read_ty(val: &NickelValue, program: &mut Program<CacheImpl>) -> Result<ObjTy, Error> {
    let record = val
        .as_record()
        .expect("read_ty: expected record")
        .into_opt()
        .expect("read_ty: expected non-empty record");
    if let Ok(Some(rt)) = record.get_value_with_ctrs(&LocIdent::new("ty")) {
        deserialize_field("`ty` annotation", "a known object type", &rt, program)
    } else {
        Err(Error::MissingTy(
            program.files(),
            val.pos(program.pos_table()),
        ))
    }
}

pub(crate) fn eval_if_closure(
    val: &NickelValue,
    program: &'_ mut Program<CacheImpl>,
) -> Result<NickelValue, Error> {
    if !val.is_whnf() {
        program
            .eval_closure(Closure::from(val.clone()))
            .map_err(|e| {
                Error::Nickel(Box::new((
                    program.files(),
                    nickel_lang_core::error::Error::EvalError(e),
                )))
            })
    } else {
        Ok(val.clone())
    }
}

/// Word-splits the shell form of a command field into exec form.
///
/// There is no shell downstream to hand an unbalanced quote to, so a string
/// that does not lex is an error rather than a silently dropped word.
pub(crate) fn shell_split(what: &str, s: &str) -> Result<Vec<String>, Error> {
    shlex::split(s)
        .ok_or_else(|| Error::Other(format!("{what} is not a valid shell word list: {s:?}")))
}

/// Evaluates a field's value and deserializes it into `T`.
///
/// The shape of most fields is pinned by a contract in `minimal.ncl`, but not
/// all of them are: `Dyn`-annotated fields, elements under an `any_of`, and
/// fields read before their contract is applied all arrive here unchecked. So
/// a failure is a wrong-shaped value rather than a decoder bug, and it is
/// reported as one — `what` names the field and `want` its shape, as in
/// [Error::unexpected_type].
pub(crate) fn deserialize_field<T: serde::de::DeserializeOwned, S: Into<String>>(
    what: S,
    want: &'static str,
    val: &NickelValue,
    program: &mut Program<CacheImpl>,
) -> Result<T, Error> {
    let val = eval_if_closure(val, program)?;
    T::deserialize(val.clone()).map_err(|_| Error::unexpected_type(what, want, &val, program))
}

pub(crate) fn record_data_from_val(
    val: &NickelValue,
) -> Option<&nickel_lang_core::term::record::RecordData> {
    val.as_record().and_then(|c| c.into_opt())
}

/// Returns true if the value is a record (including an empty one).
pub(crate) fn is_record(val: &NickelValue) -> bool {
    val.as_record().is_some()
}

pub(crate) fn env_vars_from_term(
    r: &RecordData,
    program: &mut Program<CacheImpl>,
) -> Result<IndexMap<String, EnvVarValue>, Error> {
    r.fields
        .iter()
        // A field can carry an annotation and no value (`FOO | String`), which
        // declares the name without setting anything.
        .filter_map(|(ident_and_loc, field)| Some((ident_and_loc, field.value.as_ref()?)))
        .map(
            |(ident_and_loc, value)| -> Result<(String, EnvVarValue), Error> {
                Ok((
                    ident_and_loc.label().to_string(),
                    EnvVarValue::Value(deserialize_field(
                        format!("env var `{}`", ident_and_loc.label()),
                        "a string",
                        value,
                        program,
                    )?),
                ))
            },
        )
        .collect::<Result<IndexMap<_, _>, Error>>()
}

pub(crate) fn packages_array_from_term(
    field: &'static str,
    rt: &NickelValue,
    program: &mut Program<CacheImpl>,
) -> Result<Vec<String>, Error> {
    let packages_rt = eval_if_closure(rt, program)?;

    if let Some(a) = packages_rt.as_array() {
        // Element contracts are pending on the array; without applying them a
        // non-string entry reaches `String::deserialize` and panics.
        let pending = a.iter_pending_contracts().cloned().collect::<Vec<_>>();
        a.iter()
            .map(|input| {
                let input = RuntimeContract::apply_all(
                    input.clone(),
                    pending.iter().cloned(),
                    input.pos_idx(),
                );
                let input = eval_if_closure(&input, program)?;
                String::deserialize(input)
                    .map_err(|_| Error::Other(format!("`{field}` must be a list of package names")))
            })
            .collect::<Result<Vec<_>, Error>>()
    } else {
        Err(Error::unexpected_type(
            format!("`{field}`"),
            "an array of package names",
            &packages_rt,
            program,
        ))
    }
}

/// Parses a nickel tree representing a single command, in shell or exec form.
///
/// `what` names the field being read, for the error when it is neither.
pub(crate) fn cmds_from_cmd_term(
    what: &str,
    rt: &NickelValue,
    program: &mut Program<CacheImpl>,
) -> Result<Vec<Vec<String>>, Error> {
    let rt = eval_if_closure(rt, program)?;
    if let Some(s) = rt.as_string() {
        Ok(vec![shell_split(what, s.as_ref())?])
    } else if let Some(a) = rt.as_array() {
        Ok(vec![
            a.iter()
                .map(|rt| deserialize_field(format!("{what} entry"), "a string", rt, program))
                .collect::<Result<Vec<_>, Error>>()?,
        ])
    } else {
        Err(Error::unexpected_type(
            what,
            "a string or an array of strings",
            &rt,
            program,
        ))
    }
}

/// Parses a nickel tree representing a list of commands, each in shell or exec
/// form.
///
/// `what` names the field being read, for the errors when it is not.
pub(crate) fn cmds_from_cmds_term(
    what: &str,
    rt: &NickelValue,
    program: &mut Program<CacheImpl>,
) -> Result<Vec<Vec<String>>, Error> {
    let rt = eval_if_closure(rt, program)?;
    if let Some(cmds_rt) = rt.as_array() {
        Ok(cmds_rt
            .iter()
            .map(|rt| {
                let rt = eval_if_closure(rt, program)?;
                if let Some(a) = rt.as_array() {
                    Ok::<_, Error>(
                        a.iter()
                            .map(|rt| {
                                deserialize_field(format!("{what} entry"), "a string", rt, program)
                            })
                            .collect::<Result<Vec<_>, Error>>()?,
                    )
                } else if let Some(s) = rt.as_string() {
                    Ok::<_, Error>(shell_split(&format!("{what} entry"), s.as_ref())?)
                } else {
                    Err(Error::unexpected_type(
                        format!("{what} entry"),
                        "a string or an array of strings",
                        &rt,
                        program,
                    ))
                }
            })
            .collect::<Result<Vec<_>, _>>()?)
    } else {
        Err(Error::unexpected_type(
            what,
            "an array of commands",
            &rt,
            program,
        ))
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        builds::BuildRef,
        load::{LoadOptions, Loader},
    };

    use super::*;
    use indoc::indoc;
    use mfile::EnvVarValue;
    use nickel_lang_core::term::IndexMap;

    /// A field whose value is the wrong shape must decode to an error, not
    /// abort the process. Nickel's contracts catch most of these first, but
    /// the fields below are annotated loosely enough that the value reaches
    /// the decoder as-is — where it used to hit a `todo!()`.
    #[test]
    fn wrong_shaped_field_errors_rather_than_panicking() {
        // (offending field, what the diagnostic must name it, wanted shape)
        let cases = [
            (
                "build_deps = 1",
                "builder `build_deps`",
                "an array of build dependencies",
            ),
            (
                "runtime_deps = 1",
                "builder `runtime_deps`",
                "an array of runtime dependencies",
            ),
            (
                "build_args = 1",
                "builder `build_args`",
                "a record of strings",
            ),
            ("attrs = 1", "builder `attrs`", "a record of attributes"),
            ("needs = 1", "builder `needs`", "a record of attributes"),
            ("tests = 1", "builder `tests`", "a record of tests"),
            ("cmds = 1", "builder `cmds`", "an array of commands"),
            (
                "cmds = [1]",
                "builder `cmds` entry",
                "a string or an array of strings",
            ),
            // Values the contracts let through, which used to reach a
            // `deserialize(..).unwrap()`.
            (
                "build_args = { a = 1 }",
                "builder `build_args.a`",
                "a string",
            ),
            ("cmds = [[1]]", "builder `cmds` entry", "a string"),
            ("target = 1", "builder `target`", "a string"),
            ("prebuilt = 1", "builder `prebuilt`", "a boolean"),
        ];

        for (body, what, want) in cases {
            // `build_deps` is required, so it is in the fixture unless the
            // case is the one supplying it.
            let base = if body.starts_with("build_deps") {
                "name = \"n\", cmd = \"x\""
            } else {
                "name = \"n\", cmd = \"x\", build_deps = []"
            };
            let src = format!(
                "let {{BuildSpec, ..}} = import \"minimal.ncl\" in\n\
                 {{ {base}, {body} }} | BuildSpec"
            );
            let err = crate::Layer::new_for_test(src)
                .err()
                .unwrap_or_else(|| panic!("expected `{body}` to be rejected"));

            let Error::UnexpectedType { pos, .. } = &err else {
                panic!("expected Error::UnexpectedType for `{body}`, got {err:?}");
            };
            assert!(
                pos.into_opt().is_some(),
                "expected `{body}` to carry the offending value's position, got {pos:?}"
            );

            let msg = err.to_string();
            assert!(
                msg.contains(what) && msg.contains(want) && msg.contains("Number"),
                "unexpected message for `{body}`: {msg}"
            );
        }
    }

    /// An unbalanced quote in a shell-form command has no shell downstream to
    /// receive it, and used to panic in `shlex::split(..).unwrap()`.
    #[test]
    fn unbalanced_quote_in_cmd_errors_rather_than_panicking() {
        let src = "let {BuildSpec, ..} = import \"minimal.ncl\" in\n\
                   { name = \"n\", build_deps = [], cmd = \"echo '\" } | BuildSpec"
            .to_string();
        let err =
            crate::Layer::new_for_test(src).expect_err("an unbalanced quote should be rejected");
        let msg = err.to_string();
        assert!(
            msg.contains("builder `cmd`") && msg.contains("not a valid shell word list"),
            "unexpected message: {msg}"
        );
    }

    #[test]
    fn simple_buildspec() {
        let l = Loader::new(
            indoc! {
                "
                let {BuildSpec, Source, OutputLib, ..} = import \"minimal.ncl\" in
                {
        			name = \"single buildspec\",
        			build_deps = [
                        {url = \"http://uwu.com\", sha256 = \"abcdef\"} | Source,
                    ],
                    outputs = {
                        something = { glob = \"/usr/lib/something.*.so\" } | OutputLib,
                    },
        			cmd = \"./build.sh\",
                    build_args = {
                        fish = \"swiggity swooty\",
                    },
        		} | BuildSpec"
            }
            .to_string(),
            None,
            &LoadOptions::for_test(),
        )
        .unwrap_or_else(|e| {
            e.report_to_stderr();
            panic!("spec parsing failed");
        });

        let l = Layer::from_loader(l, Default::default()).unwrap();
        // We expect a single buildspec with a known name
        assert_eq!(
            vec!["single buildspec".to_string()],
            l.builds
                .iter()
                .map(|b| b.1.name.clone())
                .collect::<Vec<String>>()
        );
        // We expect that buildspec to have one Source input
        assert!(matches!(
            l.builds.iter().next().unwrap().1.build_deps[0],
            builds::BuildDep::Source(_)
        ));

        assert_eq!(
            l.builds.iter().next().unwrap().1.cmds,
            vec![vec!["./build.sh"]]
        );
        assert_eq!(
            l.builds
                .iter()
                .next()
                .unwrap()
                .1
                .build_args
                .clone()
                .unwrap()
                .get("fish")
                .to_owned(),
            Some("swiggity swooty".to_string()).as_ref(),
        );
    }

    #[test]
    fn shared_spec_not_duplicated() {
        let l = Loader::new(
            indoc! {
                "
                let {BuildSpec, ..} = import \"minimal.ncl\" in

                let shared = {
        			name = \"sharing is caringgggg\",
        			build_deps = [],
        			cmd = \"\",
        		} | BuildSpec
        		in

                {
        			name = \"top build\",
        			build_deps = [
						{
		        			name = \"nested build\",
		        			build_deps = [shared],
		        			cmd = \"\",
		        		} | BuildSpec,
		        		shared,
        			],
        			cmd = \"\",
        		} | BuildSpec"
            }
            .to_string(),
            None,
            &LoadOptions::for_test(),
        )
        .unwrap_or_else(|e| {
            e.report_to_stderr();
            panic!("spec parsing failed");
        });

        let l = Layer::from_loader(l, Default::default()).unwrap();
        // We expect three buildspecs - four buildspecs would mean that `shared` (referenced twice) was duplicated
        assert_eq!(
            vec![
                "top build".to_string(),
                "nested build".to_string(),
                "sharing is caringgggg".to_string(),
            ],
            l.builds
                .into_iter()
                .map(|b| b.name)
                .collect::<Vec<String>>()
        );
    }

    #[test]
    fn one_nested() {
        let l = Loader::new(
            indoc! {
                "
                let {BuildSpec, ..} = import \"minimal.ncl\" in
                {
        			name = \"top build\",
        			build_deps = [
						{
		        			name = \"nested build\",
		        			build_deps = [],
		        			cmd = \"\",
		        		} | BuildSpec
        			],
        			cmd = \"\",
        		} | BuildSpec"
            }
            .to_string(),
            None,
            &LoadOptions::for_test(),
        )
        .unwrap_or_else(|e| {
            e.report_to_stderr();
            panic!("spec parsing failed");
        });

        let l = Layer::from_loader(l, Default::default()).unwrap();
        // We expect two buildspecs - shallow first
        assert_eq!(
            vec!["top build".to_string(), "nested build".to_string(),],
            l.builds
                .into_iter()
                .map(|b| b.name)
                .collect::<Vec<String>>()
        );
    }

    #[test]
    fn runtime_deps() {
        let l = Loader::new(
            indoc! {
                "
                let {BuildSpec, OutputData, Subset, build, subsetOf, ..} = import \"minimal.ncl\" in
                let our_runtime_dep = build {
                    name = \"runtime dep\",
                    build_deps = [],
                    cmd = \"\",
                    outputs = {
                        some_data = { glob = \"usr/*\"} | OutputData,
                    }
                } in
                {
                    name = \"top build\",
                    build_deps = [our_runtime_dep],
                    runtime_deps = [
                        our_runtime_dep,
                        subsetOf our_runtime_dep [\"some_data\"],
                    ],
                    cmd = \"\",
                } | BuildSpec"
            }
            .to_string(),
            None,
            &LoadOptions::for_test(),
        )
        .unwrap_or_else(|e| {
            e.report_to_stderr();
            panic!("spec parsing failed");
        });
        let l = Layer::from_loader(l, Default::default())
            .map_err(|e| {
                e.report_to_stderr();
                Err::<Layer, ()>(())
            })
            .unwrap();

        // We expect two buildspecs - shallow first
        assert_eq!(
            vec!["top build".to_string(), "runtime dep".to_string()],
            l.builds
                .iter()
                .map(|b| b.1.name.clone())
                .collect::<Vec<String>>()
        );

        // We expect the runtime_dep to be the same as the input
        assert_eq!(
            l.builds
                .iter()
                .map(|b| b.1.clone())
                .collect::<Vec<BuildDecl>>()[0]
                .build_deps[0]
                .as_build()
                .unwrap(),
            l.builds
                .iter()
                .map(|b| b.1.clone())
                .collect::<Vec<BuildDecl>>()[0]
                .runtime_deps[0]
                .bsr()
        );
        // Lets check the subset
        assert!(matches!(
            &l.get(l.by_name("top build").next().unwrap()).unwrap().runtime_deps[1].clone(),
            builds::RuntimeDep::Subset(builds::SubsetInput {
                from: BuildRef::Local {  name, .. },
                outputs,
            }) if name == "runtime dep" && outputs.to_vec() == vec!["some_data"],
        ));
    }

    #[test]
    fn circular_ref_doesnt_crash() {
        Layer::new_for_test(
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
    }

    #[test]
    fn load_layer() {
        let layer = Layer::new_for_test(
            indoc! {
                "
                let {layer, stack, container, BuildSpec, ..} = import \"minimal.ncl\" in

                layer {
                  builds = [
                    {
                        name = \"build\",
                        build_deps = [],
                        cmd = \"\",
                    } | BuildSpec,
                  ],

                  stacks = [
                    stack {
                        name = \"uwu\",
                        runtime_packages = [\"glibc\"],
                        build_packages = [\"gcc\", \"rust\"],
                        build_env_vars = {
                            CC = \"gcc\",
                        },

                        build_cmd = [\"uwu\", \"build\"],
                    }
                  ],

                  containers = [
                    container {
                        name = \"owo\",
                        packages = [\"glibc\", \"nginx\"],

                        entrypoint = \"/usr/bin/nginx\",
                        exposed_ports = [{ port = 80 }],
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

        assert_eq!(
            layer
                .get(layer.by_name("build").next().unwrap())
                .unwrap()
                .name,
            "build",
        );
        assert_eq!(
            layer.stacks.get("uwu"),
            Some(&Stack {
                name: "uwu".to_string(),
                runtime_packages: vec!["glibc".to_string()],
                build_packages: vec!["gcc".to_string(), "rust".to_string()],
                build_env_vars: IndexMap::from_iter([(
                    "CC".to_string(),
                    EnvVarValue::Value("gcc".to_string())
                )]),
                build_cmds_cmd: None,
                build_cmds: Some(vec![vec!["uwu".to_string(), "build".to_string()]]),
                matches_project_if_any: None,
                matches_project_priority: 0,
            }),
        );
        assert_eq!(
            layer.containers.get("owo"),
            Some(&Container {
                name: "owo".to_string(),
                packages: vec!["glibc".to_string(), "nginx".to_string()],
                entrypoint: Some(vec!["/usr/bin/nginx".to_string()]),
                exposed_ports: vec![ExposedPort {
                    proto: ExposedPortProto::Tcp,
                    port: 80
                }],
                ..Default::default()
            }),
        );
    }

    /// A layer whose `minimal.toml` still names the pre-v0.5.0 `harness` key
    /// is refused at load; when that layer was fetched from a repository,
    /// the refusal must say which file, which repo, which rev — not just a
    /// bare key name that gives nothing to go re-pin.
    #[test]
    fn harness_key_in_repo_layer_names_file_and_source() {
        let dir = tempfile::tempdir().unwrap();
        let mfile = dir.path().join("minimal.toml");
        std::fs::write(&mfile, "[harness]\nuse = \"rust\"\n").unwrap();

        let opts = LoadOptions {
            from: SpecOrigin::Repo(Repo::Git {
                url: "https://example.com/upstream/layer.git".to_string(),
                rev: "abcd1234".to_string(),
                tracking: None,
            }),
            ..LoadOptions::for_test()
        };
        let err = crate::Layer::new(dir.path(), &opts)
            .err()
            .unwrap_or_else(|| panic!("`harness` layer must be refused"));

        let Error::Other(msg) = &err else {
            panic!("expected Error::Other for a `harness` layer, got {err:?}");
        };
        assert!(msg.contains("the `harness` key"), "{msg}");
        assert!(msg.contains(&mfile.display().to_string()), "{msg}");
        assert!(
            msg.contains("https://example.com/upstream/layer.git at rev abcd1234"),
            "{msg}"
        );
        assert!(msg.contains("update or re-pin this layer"), "{msg}");
    }

    /// A layer URL may carry credentials (`https://user:token@host/…`); the
    /// refusal names the repository without repeating them.
    #[test]
    fn harness_key_in_repo_layer_omits_url_credentials() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("minimal.toml"), "harness = \"rust\"\n").unwrap();

        let opts = LoadOptions {
            from: SpecOrigin::Repo(Repo::Git {
                url: "https://robot:s3cret@example.com/upstream/layer.git".to_string(),
                rev: "abcd1234".to_string(),
                tracking: None,
            }),
            ..LoadOptions::for_test()
        };
        let err = crate::Layer::new(dir.path(), &opts)
            .err()
            .unwrap_or_else(|| panic!("`harness` layer must be refused"));

        let Error::Other(msg) = &err else {
            panic!("expected Error::Other for a `harness` layer, got {err:?}");
        };
        assert!(
            msg.contains("from https://example.com/upstream/layer.git at rev abcd1234"),
            "{msg}"
        );
        assert!(!msg.contains("s3cret"), "{msg}");
        assert!(!msg.contains("robot:"), "{msg}");
    }

    /// Userinfo, query string and fragment are all dropped, wherever the
    /// authority ends; a URL carrying none of them passes through unchanged.
    #[test]
    fn without_credentials_drops_userinfo_query_and_fragment() {
        for (url, want) in [
            (
                "https://u:tok@host/org/repo.git",
                "https://host/org/repo.git",
            ),
            (
                "https://host/org/repo.git?token=tok",
                "https://host/org/repo.git",
            ),
            ("https://host/org/repo.git#tok", "https://host/org/repo.git"),
            ("https://host?x=a@b", "https://host"),
            ("https://u:tok@host?x=a@b#c", "https://host"),
            ("https://host/org/repo.git", "https://host/org/repo.git"),
            ("git@host:org/repo.git", "git@host:org/repo.git"),
        ] {
            assert_eq!(without_credentials(url), want, "{url}");
        }
    }

    /// The same refusal for a layer loaded from a local directory stays
    /// path-only: no repo URL, since there is none to name.
    #[test]
    fn harness_key_in_local_layer_names_file_only() {
        let dir = tempfile::tempdir().unwrap();
        let mfile = dir.path().join("minimal.toml");
        std::fs::write(&mfile, "harness = \"rust\"\n").unwrap();

        let opts = LoadOptions {
            from: SpecOrigin::LocalDir {
                given: dir.path().to_path_buf(),
                absolute: dir.path().canonicalize().unwrap(),
            },
            ..LoadOptions::for_test()
        };
        let err = crate::Layer::new(dir.path(), &opts)
            .err()
            .unwrap_or_else(|| panic!("`harness` layer must be refused"));

        let Error::Other(msg) = &err else {
            panic!("expected Error::Other for a `harness` layer, got {err:?}");
        };
        assert!(msg.contains(&mfile.display().to_string()), "{msg}");
        assert!(!msg.contains("update or re-pin this layer"), "{msg}");
    }

    /// Not TOML and not Nickel, so a parse of it would quote it back: a
    /// refusal must not.
    const OUTSIDE_SECRET: &str = "outside-secret = = 1\n";

    /// A workspace `ws` and, beside it, a directory `outside` holding a
    /// layer whose `minimal.toml` and package are [`OUTSIDE_SECRET`].
    fn workspace_and_outside_layer() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf)
    {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("ws");
        std::fs::create_dir(&root).unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(outside.join("packages").join("leak")).unwrap();
        std::fs::write(outside.join("minimal.toml"), OUTSIDE_SECRET).unwrap();
        std::fs::write(
            outside.join("packages").join("leak").join("build.ncl"),
            OUTSIDE_SECRET,
        )
        .unwrap();
        (dir, root, outside)
    }

    fn assert_no_outside_content(err: &Error) {
        let shown = format!("{err} {err:?}");
        assert!(
            !shown.contains("outside-secret"),
            "the refusal carries content from outside the workspace: {shown}"
        );
    }

    /// inbox#1258: a layer in a directory beneath the root loads.
    #[test]
    fn new_within_loads_a_layer_beneath_the_root() {
        let (_dir, root, _) = workspace_and_outside_layer();
        let layer_dir = root.join("vendor").join("pkgs");
        std::fs::create_dir_all(&layer_dir).unwrap();
        std::fs::write(layer_dir.join("minimal.toml"), "").unwrap();

        let layer = crate::Layer::new_within(&root, &layer_dir, &LoadOptions::for_test())
            .unwrap_or_else(|e| panic!("a layer beneath the root loads: {e}"));

        assert!(layer.upstream().is_none());
    }

    /// inbox#1258: a layer directory beneath the root that is a link out of
    /// it is refused before anything there is read. The same directory
    /// loaded by plain path is read (the negative control).
    #[test]
    fn new_within_refuses_a_layer_directory_that_links_out() {
        let (_dir, root, outside) = workspace_and_outside_layer();
        let link = root.join("pkgs");
        std::os::unix::fs::symlink(&outside, &link).unwrap();

        let err = crate::Layer::new_within(&root, &link, &LoadOptions::for_test())
            .err()
            .unwrap_or_else(|| panic!("a layer directory that links out must be refused"));

        assert!(
            matches!(&err, Error::LinkOutside { link, .. } if link == std::path::Path::new("pkgs")),
            "error: {err:?}"
        );
        assert_no_outside_content(&err);
        // By plain path the file outside is read, and does not parse.
        let plain = crate::Layer::new(&link, &LoadOptions::for_test()).err();
        assert!(
            matches!(plain, Some(Error::Other(_))),
            "plain load: {plain:?}"
        );
    }

    /// inbox#1258: the root's own `minimal.toml` as a link out of the root
    /// is refused, naming the file and nothing of what it leads to.
    #[test]
    fn new_within_refuses_a_minimal_toml_that_links_out() {
        let (_dir, root, outside) = workspace_and_outside_layer();
        std::os::unix::fs::symlink(outside.join("minimal.toml"), root.join("minimal.toml"))
            .unwrap();

        let err = crate::Layer::new_within(&root, &root, &LoadOptions::for_test())
            .err()
            .unwrap_or_else(|| panic!("a minimal.toml that links out must be refused"));

        let Error::Other(msg) = &err else {
            panic!("expected the read's refusal, got {err:?}");
        };
        assert!(msg.contains("minimal.toml"), "{msg}");
        assert_no_outside_content(&err);
    }

    /// inbox#1258: beneath a root, a `minimal.toml` that is a link to
    /// nothing is refused, not taken as a layer without a file. Loaded by
    /// plain path it is taken as absent (the control).
    #[test]
    fn new_within_refuses_a_dangling_minimal_toml() {
        let (_dir, root, _) = workspace_and_outside_layer();
        std::os::unix::fs::symlink("missing.toml", root.join("minimal.toml")).unwrap();

        let err = crate::Layer::new_within(&root, &root, &LoadOptions::for_test())
            .err()
            .unwrap_or_else(|| panic!("a dangling minimal.toml must be refused"));

        assert!(matches!(&err, Error::Other(_)), "error: {err:?}");
        crate::Layer::new(&root, &LoadOptions::for_test())
            .unwrap_or_else(|e| panic!("by plain path a dangling file is absent: {e}"));
    }
}
