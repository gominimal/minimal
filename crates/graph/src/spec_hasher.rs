use crate::{
    BuildDep, BuildOutput, BuildSpec, BuildSpecRef, Error, Graph, RuntimeDep, SourceFetch, SpecHash,
};
use blake3::Hasher;
use common::{SubsetSpec, Target, target};
use decode::{AttrValue, Container};
use nickel_lang_core::term::IndexMap;
use smallvec::SmallVec;
use std::collections::HashMap;
use std::io::Write;

type Edges = SmallVec<[Edge; 12]>;

/// The byte-encoding primitives the spec-hash serializer emits through.
trait SpecEncoder {
    /// A fixed structural marker (e.g. `b"src"`, `b"i"`, `b"-outputs"`).
    fn tag(&mut self, tag: &[u8]);
    /// Variable content (a name, glob, url, sha, ...).
    fn bytes(&mut self, bytes: &[u8]);
    /// A discovery/traversal index.
    fn index(&mut self, idx: usize);
    fn number(&mut self, n: f64);
    fn target(&mut self, target: &Target);
    /// Ends a variable-length group: one command's argv, a list or a map. The legacy encoding
    /// writes nothing here, which is why it cannot tell `[[a, b], [c]]` from `[[a], [b, c]]`.
    fn close(&mut self) {}
    fn finish(self) -> SpecHash;
}

/// Its output must not change: these bytes are the live cache keyspace. Indices are hashed as
/// platform-width little-endian `usize`.
struct LegacyEncoder {
    h: Hasher,
}

impl LegacyEncoder {
    fn new() -> Self {
        Self { h: Hasher::new() }
    }
}

impl SpecEncoder for LegacyEncoder {
    fn tag(&mut self, tag: &[u8]) {
        self.h.write_all(tag).unwrap();
    }
    fn bytes(&mut self, bytes: &[u8]) {
        self.h.write_all(bytes).unwrap();
    }
    fn index(&mut self, idx: usize) {
        self.h.write_all(&idx.to_le_bytes()).unwrap();
    }
    fn number(&mut self, n: f64) {
        self.h.write_all(&n.to_le_bytes()).unwrap();
    }
    fn target(&mut self, target: &Target) {
        target.hash_to(&mut self.h);
    }
    fn finish(self) -> SpecHash {
        SpecHash(self.h.finalize())
    }
}

/// Frames every call: a one-byte kind, then the length of the content as a u64 LE, then the
/// content, and writes group ends. No two different sequences of calls give the same bytes.
struct FramedEncoder {
    h: Hasher,
}

impl FramedEncoder {
    fn new(context: &str) -> Self {
        Self {
            h: Hasher::new_derive_key(context),
        }
    }

    fn framed(&mut self, kind: u8, content: &[u8]) {
        self.h.update(&[kind]);
        self.h.update(&(content.len() as u64).to_le_bytes());
        self.h.update(content);
    }
}

impl SpecEncoder for FramedEncoder {
    fn tag(&mut self, tag: &[u8]) {
        self.framed(b't', tag);
    }
    fn bytes(&mut self, bytes: &[u8]) {
        self.framed(b'b', bytes);
    }
    fn index(&mut self, idx: usize) {
        self.framed(b'i', &(idx as u64).to_le_bytes());
    }
    fn number(&mut self, n: f64) {
        self.framed(b'n', &n.to_le_bytes());
    }
    fn target(&mut self, target: &Target) {
        let mut h = Hasher::new();
        target.hash_to(&mut h);
        self.framed(b'T', h.finalize().as_bytes());
    }
    fn close(&mut self) {
        self.h.update(b".");
    }
    fn finish(self) -> SpecHash {
        SpecHash(self.h.finalize())
    }
}

/// The digest of a build spec's own fields, with every field framed.
///
/// It covers what [SpecHasher::hash] encodes for the spec itself (name, commands, build args,
/// sources and local files, outputs, target, needs) and the names of its runtime dependencies,
/// with the outputs of a subset. It does not walk the spec's dependencies or include their spec
/// hashes, so a change to a dependency's recipe leaves it unchanged. An action key pairs it with
/// the content of what the build box mounts.
///
/// `None` when `bsr` or one of its runtime dependencies is not in `graph`.
pub fn own_spec_digest(graph: &Graph, bsr: &BuildSpecRef) -> Option<blake3::Hash> {
    let spec = graph.get(bsr)?;
    let mut enc = FramedEncoder::new("minimal own spec digest v1");
    build_attrs_hash(spec, &mut enc);

    enc.tag(b"-runtime deps");
    for dep in spec.runtime_deps.iter() {
        let (from, outputs) = match dep {
            RuntimeDep::Build(bsr) => (bsr, None),
            RuntimeDep::Subset(si) => (&si.from, Some(&si.outputs)),
        };
        enc.bytes(graph.get(from)?.name.as_bytes());
        if let Some(outputs) = outputs {
            enc.tag(b"ss");
            outputs.iter().for_each(|o| enc.bytes(o.as_bytes()));
            enc.close();
        }
    }
    enc.close();
    Some(enc.finish().0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SpecIndex(usize);

#[derive(Debug, Clone, PartialEq, Eq)]
struct SubsetInfo(SmallVec<[String; 4]>);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Edge {
    BuildInput(SpecIndex, Option<SubsetInfo>),
    RuntimeDep(SpecIndex, Option<SubsetInfo>),
    ReplaceOnCycle(SpecIndex),
}

/// Computes the [SpecHash] for a build spec.
pub struct SpecHasher<'a> {
    graph: &'a Graph,
    specs: Vec<(BuildSpecRef, Option<Edges>)>,
    spec_idx: HashMap<BuildSpecRef, SpecIndex>,
}

impl<'a> SpecHasher<'a> {
    pub fn hash(graph: &'a Graph, bsr: &'a BuildSpecRef) -> SpecHash {
        let mut sh = SpecHasher {
            graph,
            specs: Vec::with_capacity(2048),
            spec_idx: HashMap::with_capacity(2048),
        };
        sh.process(bsr);
        sh.encode(LegacyEncoder::new())
    }

    fn encode<E: SpecEncoder>(self, mut enc: E) -> SpecHash {
        let SpecHasher { graph, specs, .. } = self;
        for (i, (bsr, edges)) in specs.into_iter().enumerate() {
            let build = graph.get(&bsr).unwrap();

            enc.index(i);
            build_attrs_hash(build, &mut enc);

            for edge in edges.unwrap().into_iter() {
                use Edge::*;
                match edge {
                    BuildInput(input_idx, subset_info) => {
                        enc.tag(b"i");
                        enc.index(input_idx.0);
                        encode_subset_info(subset_info.as_ref(), &mut enc);
                    }
                    RuntimeDep(dep_idx, subset_info) => {
                        enc.tag(b"r");
                        enc.index(dep_idx.0);
                        encode_subset_info(subset_info.as_ref(), &mut enc);
                    }
                    ReplaceOnCycle(r_idx) => {
                        enc.tag(b"c");
                        enc.index(r_idx.0);
                    }
                }
            }
        }

        enc.finish()
    }

    fn process(&mut self, bsr: &BuildSpecRef) -> SpecIndex {
        if let Some(idx) = self.spec_idx.get(bsr) {
            return *idx;
        }
        let build = self.graph.get(bsr).unwrap();

        let idx = SpecIndex(self.specs.len());
        self.specs.push((*bsr, None));
        self.spec_idx.insert(*bsr, idx);

        // Recursion order assigns the discovery indices, which are hashed.
        let mut edges = Edges::new();
        for (bsr, subset_info) in build.build_deps.iter().filter_map(|i| match i {
            BuildDep::Build(bsr) => Some((bsr, None)),
            BuildDep::Subset(si) => Some((&si.from, Some(SubsetInfo(si.outputs.clone())))),
            _ => None,
        }) {
            edges.push(Edge::BuildInput(self.process(bsr), subset_info));
        }
        for d in build.runtime_deps.iter() {
            match d {
                RuntimeDep::Build(bsr) => edges.push(Edge::RuntimeDep(self.process(bsr), None)),
                RuntimeDep::Subset(si) => edges.push(Edge::RuntimeDep(
                    self.process(&si.from),
                    Some(SubsetInfo(si.outputs.clone())),
                )),
            }
        }
        if let Some(replace_on_cycle) = build.replace_on_cycle.as_ref() {
            edges.push(Edge::ReplaceOnCycle(self.process(replace_on_cycle)));
        }

        self.specs[idx.0].1 = Some(edges);

        idx
    }
}

fn encode_subset_info<E: SpecEncoder>(subset_info: Option<&SubsetInfo>, enc: &mut E) {
    if let Some(SubsetInfo(outputs)) = subset_info {
        enc.tag(b"ss");
        for output in outputs {
            enc.bytes(output.as_bytes());
            enc.tag(b",");
        }
        enc.tag(b"l"); // TODO: Remove the next time we break spec-hash values
    }
}

fn build_output_hash<E: SpecEncoder>(output: &BuildOutput, enc: &mut E) {
    use BuildOutput::*;
    match output {
        Library { glob, allow_data } => {
            enc.tag(b"lib");
            enc.bytes(glob.as_bytes());
            if *allow_data {
                enc.tag(b"-allow_data");
            }
        }
        Data {
            glob,
            allow_executable,
        } => {
            enc.tag(b"data");
            enc.bytes(glob.as_bytes());
            if *allow_executable {
                enc.tag(b"-allow_exec");
            }
        }
        Binary {
            glob,
            allow_missing_interpreter,
        } => {
            enc.tag(b"bin");
            enc.bytes(glob.as_bytes());
            if *allow_missing_interpreter {
                enc.tag(b"-allow_missing_interp");
            }
        }
    }
}

fn build_input_hash<E: SpecEncoder>(input: &BuildDep, enc: &mut E) {
    use BuildDep::*;
    match input {
        Build(_) | Subset(_) => {
            unreachable!();
        }
        Source(s) => {
            enc.tag(b"src");
            match &s.from {
                SourceFetch::Web {
                    url,
                    sha256,
                    url_pos: _,
                    sha256_pos: _,
                } => {
                    enc.tag(b"url");
                    enc.bytes(url.as_bytes());
                    enc.bytes(sha256.as_bytes());
                }
                SourceFetch::Local {
                    filename,
                    file_hash,
                    full_path: _,
                } => {
                    enc.tag(b"local source");
                    enc.bytes(filename.as_bytes());
                    enc.bytes(file_hash.as_bytes());
                }
            };
            if s.extract {
                enc.tag(b"ext");
            }
            if let Some(prefix) = &s.strip_prefix {
                enc.tag(b"strip_prefix");
                enc.bytes(prefix.as_bytes());
            }
        }
        Local {
            full_path: _,
            filename,
            file_hash,
        } => {
            enc.tag(b"local");
            enc.bytes(filename.as_bytes());
            enc.bytes(file_hash.as_bytes());
        }
    }
}

// NB: 'attrs' in this context means the fields of the build, not
// literally attributes defined on the build (those are not part of the hash).
fn build_attrs_hash<E: SpecEncoder>(spec: &BuildSpec, enc: &mut E) {
    enc.tag(b"build spec");
    enc.bytes(spec.name.as_bytes());
    if spec.prebuilt {
        enc.tag(b"-prebuilt");
    }
    for cmd in &spec.cmds {
        cmd.iter().for_each(|e| enc.bytes(e.as_bytes()));
        enc.close();
    }
    if let Some(build_args) = &spec.build_args
        && !build_args.is_empty()
    {
        enc.tag(b"-build args");
        for (name, value) in build_args.iter() {
            enc.tag(b"k");
            enc.bytes(name.as_bytes());
            enc.tag(b"v");
            enc.bytes(value.as_bytes());
        }
    }

    enc.tag(b"-inputs");
    // Build and Subset deps are hashed as edges in SpecHasher::encode, and
    // build_input_hash treats both as `unreachable!()`.
    spec.build_deps
        .iter()
        .filter(|i| !matches!(i, BuildDep::Build(_) | BuildDep::Subset(_)))
        .for_each(|i| build_input_hash(i, enc));

    enc.tag(b"-outputs");
    for (name, output) in spec.outputs.iter() {
        enc.bytes(name.as_bytes());
        build_output_hash(output, enc);
    }

    if spec.target != Target::new(target::Arch::Amd64, target::OS::Linux) {
        enc.tag(b"-target");
        enc.target(&spec.target);
    }

    if !spec.abstract_deps.is_empty() {
        enc.tag(b"-needs");
        for (name, v) in spec.abstract_deps.iter() {
            enc.tag(b"k");
            enc.bytes(name.as_bytes());
            enc.tag(b"v");
            build_attrvalue_hash(v, enc);
        }
    }
}

fn build_attrvalue_hash<E: SpecEncoder>(v: &AttrValue, enc: &mut E) {
    match v {
        AttrValue::Bool(b) => {
            enc.tag(b"b");
            enc.tag(if *b { b"1" } else { b"0" });
        }
        AttrValue::String(s, _str_pos) => {
            enc.tag(b"s");
            enc.bytes(s.as_bytes());
        }
        AttrValue::Number(n) => {
            enc.tag(b"n");
            enc.number(*n);
        }

        AttrValue::List(v) => {
            enc.tag(b"v");
            if !v.is_empty() {
                v.iter().for_each(|av| build_attrvalue_hash(av, enc));
            }
            enc.close();
        }
        AttrValue::Map(m) => {
            enc.tag(b"m");
            if !m.is_empty() {
                m.iter().for_each(|(k, av)| {
                    enc.bytes(k.as_bytes());
                    build_attrvalue_hash(av, enc);
                });
            }
            enc.close();
        }
        AttrValue::EnumVariant(name, v) => {
            enc.tag(b"ev");
            enc.bytes(name.as_bytes());
            build_attrvalue_hash(v, enc);
        }
    }
}

/// Computes the [SpecHash] for a subset.
pub struct SubsetHasher;

impl SubsetHasher {
    /// Computes the [SpecHash] of a subset of outputs from the given [BuildSpecRef].
    pub fn hash_single<'a, S: Into<String>>(
        graph: &'a Graph,
        bsr: &'a BuildSpecRef,
        outputs: Vec<S>,
    ) -> SpecHash {
        let build = graph.get(bsr).unwrap();
        let outputs: Vec<_> = outputs.into_iter().map(|s| s.into()).collect();
        for output in outputs.iter() {
            if build.outputs.get(output).is_none() {
                panic!(
                    "consistency check: cannot form subset over non-existent output {}",
                    output
                );
            }
        }

        let subset_spec = SubsetSpec::new_single(&graph.spec_hash(bsr), outputs);
        Self::hash(&subset_spec)
    }

    /// Computes the [SpecHash] of the given [SubsetSpec].
    pub fn hash(subset_spec: &SubsetSpec) -> SpecHash {
        let mut enc = LegacyEncoder::new();
        // Subset hashes name entries of the local cache only and enter no spec hash. Change this
        // tag whenever a subset's contents change for the same package, so each is cut again.
        enc.tag(b"subset, links kept");
        for (spec, sorted_outputs) in subset_spec.iter_components() {
            enc.bytes(spec.as_bytes());
            for output in sorted_outputs {
                enc.tag(b"-output");
                enc.bytes(output.as_bytes());
            }
        }

        enc.finish()
    }
}

/// Computes the [SpecHash] for a container.
///
/// Packages are hashed by their [SpecHash], not their name, so an image changes when its contents
/// do. A package's [SpecHash] already covers its runtime closure, so the closure is not walked
/// here.
pub struct ContainerHasher;

impl ContainerHasher {
    /// Computes the [SpecHash] of `container` against the packages in `graph`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoSuchPkg`] if a named package is not in the graph.
    pub fn hash(graph: &Graph, container: &Container) -> Result<SpecHash, Error> {
        let mut enc = LegacyEncoder::new();
        Self::encode(graph, container, &mut enc)?;
        Ok(enc.finish())
    }

    fn encode<E: SpecEncoder>(
        graph: &Graph,
        container: &Container,
        enc: &mut E,
    ) -> Result<(), Error> {
        // Exhaustive, so a new Container field fails to compile here instead of going unhashed.
        let Container {
            name,
            packages,
            entrypoint,
            cmd,
            arch,
            working_dir,
            env_vars,
            exposed_ports,
            volumes,
            user,
            stop_signal,
            labels,
            config,
        } = container;

        enc.tag(b"container");
        enc.bytes(name.as_bytes());

        // A set of content hashes: order and repeats do not change the image.
        enc.tag(b"-packages");
        let mut package_hashes = Vec::with_capacity(packages.len());
        for pkg in packages {
            let bsr = graph.by_name(pkg).ok_or_else(|| Error::NoSuchPkg {
                name: pkg.to_string(),
            })?;
            package_hashes.push(graph.spec_hash(bsr));
        }
        package_hashes.sort_unstable();
        package_hashes.dedup();
        enc.index(package_hashes.len());
        for hash in &package_hashes {
            enc.bytes(hash.as_bytes());
        }

        enc.tag(b"-entrypoint");
        encode_opt_argv(entrypoint.as_deref(), enc);
        enc.tag(b"-cmd");
        encode_opt_argv(cmd.as_deref(), enc);

        enc.tag(b"-arch");
        encode_opt_bytes(arch.as_ref().map(|a| a.as_nickel_str()), enc);
        enc.tag(b"-working_dir");
        encode_opt_bytes(working_dir.as_deref(), enc);
        enc.tag(b"-user");
        encode_opt_bytes(user.as_deref(), enc);
        enc.tag(b"-stop_signal");
        encode_opt_bytes(stop_signal.as_deref(), enc);

        enc.tag(b"-env_vars");
        encode_string_map(env_vars, enc);

        // Both are keys of a JSON object in the image config, so both are sets.
        enc.tag(b"-exposed_ports");
        encode_string_set(
            exposed_ports
                .iter()
                .map(|p| format!("{}/{}", p.port, p.proto))
                .collect(),
            enc,
        );

        enc.tag(b"-volumes");
        encode_string_set(volumes.iter().map(String::as_str).collect(), enc);

        enc.tag(b"-labels");
        encode_string_map(labels, enc);
        enc.tag(b"-config");
        encode_string_map(config, enc);

        Ok(())
    }
}

/// An absent field carries a marker because skipping it would let "unset" alias the next field's
/// value.
fn encode_opt_bytes<E: SpecEncoder>(value: Option<&str>, enc: &mut E) {
    match value {
        Some(v) => {
            enc.tag(b"some");
            enc.bytes(v.as_bytes());
        }
        None => enc.tag(b"none"),
    }
}

fn encode_opt_argv<E: SpecEncoder>(argv: Option<&[String]>, enc: &mut E) {
    match argv {
        Some(argv) => {
            enc.tag(b"some");
            enc.index(argv.len());
            for arg in argv {
                enc.bytes(arg.as_bytes());
            }
        }
        None => enc.tag(b"none"),
    }
}

/// Sorted by key because the map becomes an unordered image-config object. Keys are unique, so no
/// dedup is needed. Without the `k`/`v` markers `{AB: "C"}` and `{A: "BC"}` are the same bytes.
fn encode_string_map<E: SpecEncoder>(map: &IndexMap<String, String>, enc: &mut E) {
    let mut entries: Vec<(&String, &String)> = map.iter().collect();
    entries.sort_unstable_by_key(|(key, _)| *key);

    enc.index(entries.len());
    for (key, value) in entries {
        enc.tag(b"k");
        enc.bytes(key.as_bytes());
        enc.tag(b"v");
        enc.bytes(value.as_bytes());
    }
}

/// Sorted and deduplicated because the collection is a set in the image config.
fn encode_string_set<E: SpecEncoder, S: AsRef<str> + Ord>(mut values: Vec<S>, enc: &mut E) {
    values.sort_unstable();
    values.dedup();

    enc.index(values.len());
    for value in &values {
        enc.bytes(value.as_ref().as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use decode::Layer;
    use indoc::indoc;

    /// Expected hash values differ by architecture because the nickel stdlib
    /// evaluation is sensitive to the target config injected at load time.
    macro_rules! arch_hash {
        ($amd64:expr, $arm64:expr) => {{
            #[cfg(target_arch = "x86_64")]
            {
                $amd64
            }
            #[cfg(target_arch = "aarch64")]
            {
                $arm64
            }
        }};
    }

    #[test]
    fn subset_build_dep_does_not_panic() {
        use crate::SubsetInput;
        let mut g = Graph::new();
        let b = g.insert_build(BuildSpec {
            name: "b".into(),
            ..Default::default()
        });
        let a = g.insert_build(BuildSpec {
            name: "a".into(),
            build_deps: [BuildDep::Subset(SubsetInput {
                from: b,
                outputs: ["out".into()].into_iter().collect(),
            })]
            .into_iter()
            .collect(),
            ..Default::default()
        });
        let _ = SpecHasher::hash(&g, &a);
    }

    /// Built in Rust rather than Nickel, because Nickel stdlib evaluation differs by host and
    /// would make the golden hash architecture-dependent.
    fn representative_spec(g: &mut Graph) -> BuildSpecRef {
        use crate::SourceInput;
        g.insert_build(BuildSpec {
            name: "single buildspec".into(),
            cmds: vec![vec!["something".into()]],
            build_deps: [BuildDep::Source(SourceInput {
                from: SourceFetch::Web {
                    url: "http://uwu.com".into(),
                    sha256: "abcdef".into(),
                    url_pos: None,
                    sha256_pos: None,
                },
                extract: false,
                strip_prefix: None,
            })]
            .into_iter()
            .collect(),
            outputs: [
                (
                    "something".to_string(),
                    BuildOutput::Library {
                        glob: "/usr/lib/something.*.so".into(),
                        allow_data: false,
                    },
                ),
                (
                    "uwu_tool".to_string(),
                    BuildOutput::Binary {
                        glob: "/bin/uwu".into(),
                        allow_missing_interpreter: false,
                    },
                ),
                (
                    "some_data".to_string(),
                    BuildOutput::Data {
                        glob: "/data/locale/*".into(),
                        allow_executable: false,
                    },
                ),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        })
    }

    #[test]
    fn attrs_hash() {
        let mut g = Graph::new();
        let a = representative_spec(&mut g);

        // println!("{}", SpecHasher::hash(&g, &a).0.to_hex());
        assert_eq!(
            SpecHasher::hash(&g, &a),
            SpecHash::from_hex("a806fdf8423fc0dd9d7109814a08ea7f82a77407b22d4f596e3961bc8f61d31d")
                .unwrap(),
        );
    }

    #[test]
    fn abstract_deps_hashed() {
        let layer = Layer::new_for_test(
            indoc! {
                "
                let {Needs, BuildSpec, ..} = import \"minimal.ncl\" in
                {
                    name = \"single buildspec\",
                    build_deps = [],
                    cmd = \"something\",
                    needs = {
                        dns = {},
                    } | Needs,
                } | BuildSpec"
            }
            .to_string(),
        )
        .unwrap_or_else(|e| {
            e.report_to_stderr();
            panic!("spec parsing failed");
        });

        let dp = Graph::new().ingest(layer).unwrap();

        assert_eq!(
            SpecHasher::hash(&dp, &dp.top_levels[0]),
            SpecHash::from_hex(arch_hash!(
                "619459fa530bedc77f035ab942ef45e8e08a9f10407333a64a2e0367869fb197",
                "dfd836d397a534735e55c8507a654366ee8ef803b8220a06fd13ab92eb4b1850"
            ))
            .unwrap(),
        );

        assert_ne!(SpecHasher::hash(&dp, &dp.top_levels[0]), {
            let layer = Layer::new_for_test(
                indoc! {
                    "
                        let {Needs, BuildSpec, ..} = import \"minimal.ncl\" in
                        {
                            name = \"single buildspec\",
                            build_deps = [],
                            cmd = \"something\",
                        } | BuildSpec"
                }
                .to_string(),
            )
            .unwrap_or_else(|e| {
                e.report_to_stderr();
                panic!("spec parsing failed");
            });
            let dp = Graph::new().ingest(layer).unwrap();
            SpecHasher::hash(&dp, &dp.top_levels[0])
        });
    }

    /// Changing a development dependency must not rebuild the package.
    #[test]
    fn dev_deps_are_not_hashed() {
        let digests = |attrs: &str| {
            let layer = Layer::new_for_test(format!(
                "let {{BuildSpec, ..}} = import \"minimal.ncl\" in
                {{ name = \"p\", build_deps = [], cmd = \"\", attrs = {{{attrs}}} }} | BuildSpec"
            ))
            .unwrap_or_else(|e| {
                e.report_to_stderr();
                panic!("spec parsing failed");
            });
            let g = Graph::new().ingest(layer).unwrap();
            let p = g.top_levels[0];
            assert_eq!(
                g.get(&p).unwrap().attrs.len(),
                usize::from(!attrs.is_empty())
            );
            (SpecHasher::hash(&g, &p), own_spec_digest(&g, &p))
        };
        assert_eq!(digests(""), digests("dev_deps = [\"flex\"]"));
    }

    #[test]
    fn spec_tree() {
        let layer = Layer::new_for_test(
            indoc! {
                "
                let {BuildSpec, Source, OutputLib, OutputBin, OutputData, ..} = import \"minimal.ncl\" in
                {
                    name = \"top\",
                    build_deps = [
                        {url = \"http://uwu.com\", sha256 = \"abcdef\"} | Source,
                        {
                            name = \"nested input\",
                            build_deps = [],
                            cmd = \"\",
                        } | BuildSpec
                    ],
                    runtime_deps = [
                        {
                            name = \"nested runtime dep\",
                            build_deps = [],
                            cmd = \"\",
                        } | BuildSpec
                    ],
                    cmd = \"\",
                } | BuildSpec"
            }
            .to_string(),
        )
        .unwrap_or_else(|e| {
            e.report_to_stderr();
            panic!("spec parsing failed");
        });

        let dp = Graph::new().ingest(layer).unwrap();

        // println!("{}", SpecHasher::hash(&dp, &dp.top_levels[0]).0.to_hex());
        assert_eq!(
            SpecHasher::hash(&dp, &dp.top_levels[0]),
            SpecHash::from_hex(arch_hash!(
                "f804bd63f9f0f86e675561d73c72c3e76feaae4d874b9c5ab730def9c5d822f3",
                "08bdd0ff44ac171cfde13d461473e71bf36c446f08ccc0a7e7ac49f43304db82"
            ))
            .unwrap(),
        );
    }

    #[test]
    fn cycle() {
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

        // println!("{}", SpecHasher::hash(&dp, &dp.top_levels[0]).0.to_hex());
        assert_eq!(
            SpecHasher::hash(&dp, &dp.top_levels[0]),
            SpecHash::from_hex(arch_hash!(
                "e9bc6fb92d25f8c86d83a132d7bc5121a4571a7117554cf59169d2010a695e86",
                "86349cc737dac5a7532b8271cb6a84c476dcca8238e63774a07dc4b7c96405a4"
            ))
            .unwrap(),
        );
    }

    /// A graph with `top`, which builds with `dep` and runs with `rt`. `dep` runs `dep_cmd`.
    fn top_with_deps(dep_cmd: &str, rt_name: &str) -> (Graph, BuildSpecRef) {
        let mut g = Graph::new();
        let dep = g.insert_build(BuildSpec {
            name: "dep".into(),
            cmds: vec![vec![dep_cmd.into()]],
            ..Default::default()
        });
        let rt = g.insert_build(BuildSpec {
            name: rt_name.into(),
            ..Default::default()
        });
        let top = g.insert_build(BuildSpec {
            name: "top".into(),
            cmds: vec![vec!["make".into(), "install".into()]],
            build_deps: [BuildDep::Build(dep)].into_iter().collect(),
            runtime_deps: [RuntimeDep::Build(rt)].into_iter().collect(),
            ..Default::default()
        });
        (g, top)
    }

    #[test]
    fn own_spec_digest_ignores_a_dependency_recipe_change() {
        let (g1, top1) = top_with_deps("./configure", "rt");
        let (g2, top2) = top_with_deps("./configure --fast", "rt");

        assert_ne!(SpecHasher::hash(&g1, &top1), SpecHasher::hash(&g2, &top2));
        assert_eq!(
            own_spec_digest(&g1, &top1).unwrap(),
            own_spec_digest(&g2, &top2).unwrap()
        );
    }

    #[test]
    fn own_spec_digest_names_runtime_deps() {
        let (g1, top1) = top_with_deps("./configure", "rt");
        let (g2, top2) = top_with_deps("./configure", "other-rt");
        assert_ne!(
            own_spec_digest(&g1, &top1).unwrap(),
            own_spec_digest(&g2, &top2).unwrap()
        );
    }

    #[test]
    fn own_spec_digest_changes_with_the_spec_itself() {
        let mut g = Graph::new();
        let a = representative_spec(&mut g);
        let mut changed = g.get(&a).unwrap().clone();
        changed.cmds = vec![vec!["something".into(), "else".into()]];
        let b = g.insert_build(changed);
        assert_ne!(
            own_spec_digest(&g, &a).unwrap(),
            own_spec_digest(&g, &b).unwrap()
        );
        // Stable for the same spec.
        assert_eq!(
            own_spec_digest(&g, &a).unwrap(),
            own_spec_digest(&g, &a).unwrap()
        );
    }

    #[test]
    fn own_spec_digest_frames_command_boundaries() {
        let mut g = Graph::new();
        let split_after_b = g.insert_build(BuildSpec {
            name: "x".into(),
            cmds: vec![vec!["a".into(), "b".into()], vec!["c".into()]],
            ..Default::default()
        });
        let split_after_a = g.insert_build(BuildSpec {
            name: "x".into(),
            cmds: vec![vec!["a".into()], vec!["b".into(), "c".into()]],
            ..Default::default()
        });
        let joined = g.insert_build(BuildSpec {
            name: "x".into(),
            cmds: vec![vec!["ab".into(), "c".into()]],
            ..Default::default()
        });
        let digests =
            [split_after_b, split_after_a, joined].map(|s| own_spec_digest(&g, &s).unwrap());
        assert_ne!(digests[0], digests[1]);
        assert_ne!(digests[0], digests[2]);
        assert_ne!(digests[1], digests[2]);
    }

    #[test]
    fn subset_hash() {
        let mut g = Graph::new();
        let a = representative_spec(&mut g);

        // println!("{}", SubsetHasher::hash_single(&g, &a, vec!["uwu_tool", "something"]).0.to_hex());
        assert_eq!(
            SubsetHasher::hash_single(&g, &a, vec!["uwu_tool", "something"]),
            SpecHash::from_hex("f3a0667023378c8d1bfcd26b000d5ea7dd6ad7f3c41a18398ce62a137a0e6b36")
                .unwrap(),
        );
    }

    fn container_fixture() -> (Graph, Container) {
        use decode::{ExposedPort, ExposedPortProto};

        let mut g = Graph::new();
        g.insert_build(BuildSpec {
            name: "glibc".into(),
            cmds: vec![vec!["make".into()]],
            ..Default::default()
        });
        g.insert_build(BuildSpec {
            name: "nginx".into(),
            cmds: vec![vec!["configure".into()]],
            ..Default::default()
        });

        let container = Container {
            name: "web".into(),
            packages: vec!["glibc".into(), "nginx".into()],
            entrypoint: Some(vec!["/usr/bin/nginx".into(), "-g".into()]),
            cmd: Some(vec!["-c".into(), "/etc/nginx/nginx.conf".into()]),
            arch: Some(target::Arch::Amd64),
            working_dir: Some("/srv".into()),
            env_vars: IndexMap::from_iter([("PORT".to_string(), "8080".to_string())]),
            exposed_ports: vec![
                ExposedPort {
                    proto: ExposedPortProto::Tcp,
                    port: 80,
                },
                ExposedPort {
                    proto: ExposedPortProto::Udp,
                    port: 443,
                },
            ],
            volumes: vec!["/var/lib/nginx".into()],
            user: Some("nginx".into()),
            stop_signal: Some("SIGQUIT".into()),
            labels: IndexMap::from_iter([(
                "org.opencontainers.image.title".to_string(),
                "web".to_string(),
            )]),
            config: IndexMap::from_iter([("StopTimeout".to_string(), "30".to_string())]),
        };
        (g, container)
    }

    #[test]
    fn container_hash() {
        let (g, c) = container_fixture();

        // println!("{}", ContainerHasher::hash(&g, &c).unwrap().0.to_hex());
        assert_eq!(
            ContainerHasher::hash(&g, &c).unwrap(),
            SpecHash::from_hex("ddaa6e2ea3b3921d2c977bb6ff34597a762de4686503c1bb2020fd42a66f87dc")
                .unwrap(),
        );
    }

    #[test]
    fn container_hash_tracks_package_contents() {
        let (g, c) = container_fixture();
        let before = ContainerHasher::hash(&g, &c).unwrap();

        let mut g2 = Graph::new();
        g2.insert_build(BuildSpec {
            name: "glibc".into(),
            cmds: vec![vec!["make".into()]],
            ..Default::default()
        });
        g2.insert_build(BuildSpec {
            name: "nginx".into(),
            cmds: vec![vec!["configure".into(), "--with-http_v3_module".into()]],
            ..Default::default()
        });

        assert_ne!(
            before,
            ContainerHasher::hash(&g2, &c).unwrap(),
            "a package rebuild must change the hash of the image embedding it"
        );
    }

    #[test]
    fn container_hash_separates_string_boundaries() {
        let (g, base) = container_fixture();

        let ab_c = Container {
            env_vars: IndexMap::from_iter([("AB".to_string(), "C".to_string())]),
            ..base.clone()
        };
        let a_bc = Container {
            env_vars: IndexMap::from_iter([("A".to_string(), "BC".to_string())]),
            ..base.clone()
        };
        assert_ne!(
            ContainerHasher::hash(&g, &ab_c).unwrap(),
            ContainerHasher::hash(&g, &a_bc).unwrap(),
            "key/value boundary must be part of the hash"
        );

        let split = Container {
            volumes: vec!["/a".into(), "/b".into()],
            ..base.clone()
        };
        let joined = Container {
            volumes: vec!["/a/b".into()],
            ..base
        };
        assert_ne!(
            ContainerHasher::hash(&g, &split).unwrap(),
            ContainerHasher::hash(&g, &joined).unwrap(),
            "element boundaries must be part of the hash"
        );
    }

    /// The markers are in-band, so `Av` + `B` and `A` + `vB` both encode to `kAvvB`. Flip this to
    /// `assert_ne!` when the encoding gains framing.
    #[test]
    fn container_hash_marker_aliasing_is_a_known_legacy_gap() {
        let (g, base) = container_fixture();

        let key_holds_marker = Container {
            env_vars: IndexMap::from_iter([("Av".to_string(), "B".to_string())]),
            ..base.clone()
        };
        let value_holds_marker = Container {
            env_vars: IndexMap::from_iter([("A".to_string(), "vB".to_string())]),
            ..base
        };

        assert_eq!(
            ContainerHasher::hash(&g, &key_holds_marker).unwrap(),
            ContainerHasher::hash(&g, &value_holds_marker).unwrap(),
            "if this now differs, the encoder gained framing: flip to assert_ne"
        );
    }

    #[test]
    fn container_hash_distinguishes_absent_from_empty() {
        let (g, base) = container_fixture();

        let unset = Container {
            user: None,
            cmd: None,
            ..base.clone()
        };
        let empty = Container {
            user: Some(String::new()),
            cmd: Some(Vec::new()),
            ..base
        };
        assert_ne!(
            ContainerHasher::hash(&g, &unset).unwrap(),
            ContainerHasher::hash(&g, &empty).unwrap(),
        );
    }

    #[test]
    fn container_hash_ignores_collection_order() {
        use decode::{ExposedPort, ExposedPortProto};

        let (g, base) = container_fixture();
        let baseline = ContainerHasher::hash(&g, &base).unwrap();

        let reordered = Container {
            packages: vec!["nginx".into(), "glibc".into()],
            exposed_ports: vec![
                ExposedPort {
                    proto: ExposedPortProto::Udp,
                    port: 443,
                },
                ExposedPort {
                    proto: ExposedPortProto::Tcp,
                    port: 80,
                },
            ],
            ..base.clone()
        };
        assert_eq!(
            baseline,
            ContainerHasher::hash(&g, &reordered).unwrap(),
            "packages and ports are sets, not sequences"
        );

        let pairs = [
            ("A".to_string(), "1".to_string()),
            ("B".to_string(), "2".to_string()),
        ];
        let reversed: Vec<_> = pairs.iter().rev().cloned().collect();
        let declared = Container {
            env_vars: IndexMap::from_iter(pairs.clone()),
            labels: IndexMap::from_iter(pairs.clone()),
            config: IndexMap::from_iter(pairs),
            ..base.clone()
        };
        let declared_reversed = Container {
            env_vars: IndexMap::from_iter(reversed.clone()),
            labels: IndexMap::from_iter(reversed.clone()),
            config: IndexMap::from_iter(reversed),
            ..base.clone()
        };
        assert_eq!(
            ContainerHasher::hash(&g, &declared).unwrap(),
            ContainerHasher::hash(&g, &declared_reversed).unwrap(),
            "env_vars, labels and config are unordered in an image config"
        );

        let flipped_argv = Container {
            cmd: Some(vec!["/etc/nginx/nginx.conf".into(), "-c".into()]),
            ..base
        };
        assert_ne!(
            baseline,
            ContainerHasher::hash(&g, &flipped_argv).unwrap(),
            "cmd is a sequence"
        );
    }

    #[test]
    fn container_hash_ignores_duplicate_set_entries() {
        let (g, base) = container_fixture();
        let baseline = ContainerHasher::hash(&g, &base).unwrap();

        let with_repeats = Container {
            packages: vec!["glibc".into(), "nginx".into(), "glibc".into()],
            volumes: vec!["/var/lib/nginx".into(), "/var/lib/nginx".into()],
            ..base
        };
        assert_eq!(baseline, ContainerHasher::hash(&g, &with_repeats).unwrap());
    }

    #[test]
    fn container_hash_tracks_set_membership() {
        let (g, base) = container_fixture();
        let baseline = ContainerHasher::hash(&g, &base).unwrap();

        let dropped_package = Container {
            packages: vec!["glibc".into()],
            ..base.clone()
        };
        assert_ne!(
            baseline,
            ContainerHasher::hash(&g, &dropped_package).unwrap()
        );

        let extra_env = Container {
            env_vars: IndexMap::from_iter([
                ("PORT".to_string(), "8080".to_string()),
                ("TZ".to_string(), "UTC".to_string()),
            ]),
            ..base
        };
        assert_ne!(baseline, ContainerHasher::hash(&g, &extra_env).unwrap());
    }

    /// A container decoded off the wire is not validated, so an unknown package is an error, not a
    /// panic.
    #[test]
    fn container_hash_rejects_unknown_package() {
        let (g, base) = container_fixture();
        let c = Container {
            packages: vec!["glibc".into(), "not-in-this-graph".into()],
            ..base
        };

        let err = ContainerHasher::hash(&g, &c).unwrap_err();
        assert!(
            matches!(err, Error::NoSuchPkg { ref name } if name == "not-in-this-graph"),
            "got {err:?}"
        );
    }

    #[test]
    fn container_hash_does_not_alias_spec_hash() {
        let mut g = Graph::new();
        let pkg = g.insert_build(BuildSpec {
            name: "solo".into(),
            ..Default::default()
        });
        let c = Container {
            name: "solo".into(),
            packages: vec!["solo".into()],
            ..Default::default()
        };

        assert_ne!(ContainerHasher::hash(&g, &c).unwrap(), g.spec_hash(&pkg));
    }
}
