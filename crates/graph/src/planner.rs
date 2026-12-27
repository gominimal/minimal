use crate::{BinProvider, BuildDep, BuildSpecRef, Graph, SubsetInput, Transitives, transitives};
use nickel_lang_core::term::IndexMap;
use petgraph::{algo::kosaraju_scc, graphmap::DiGraphMap};
use std::{
    collections::{HashMap, HashSet},
    env,
};

#[derive(Debug, Default, Clone, Ord, PartialOrd, PartialEq, Eq)]
enum BuildState {
    #[default]
    NotBuilt,
    /// Available for use but must be rebuilt without the cycle breakers.
    BuiltUsingBreakers,
    FullyBuilt,
    /// Available from a cache without building.
    Fetched,
}

impl BuildState {
    fn is_built(&self) -> bool {
        use BuildState::*;
        match self {
            NotBuilt => false,
            BuiltUsingBreakers | FullyBuilt | Fetched => true,
        }
    }
    fn is_fully_built(&self) -> bool {
        use BuildState::*;
        match self {
            NotBuilt | BuiltUsingBreakers => false,
            FullyBuilt | Fetched => true,
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq)]
struct BuildInfo {
    state: BuildState,

    /// The build-spec this build was brought in to break the cycle of.
    cycle_breaker_of: Option<BuildSpecRef>,

    cycle_breaker: Option<BuildSpecRef>,
}

impl BuildInfo {
    fn union(&mut self, other: Self) {
        if other.state > self.state {
            self.state = other.state;
        }
        match (self.cycle_breaker_of, other.cycle_breaker_of) {
            (None, None) => {}
            (Some(_), None) => {}
            (None, Some(cbo)) => {
                self.cycle_breaker_of = Some(cbo);
            }
            (Some(cbo1), Some(cbo2)) => {
                if cbo1 != cbo2 {
                    panic!(
                        "union with differing cycle_breaker_of: {:?}, {:?}",
                        cbo1, cbo2
                    );
                }
            }
        }
        match (self.cycle_breaker, other.cycle_breaker) {
            (None, None) => {}
            (Some(_), None) => {}
            (None, Some(cbo)) => {
                self.cycle_breaker = Some(cbo);
            }
            (Some(cbo1), Some(cbo2)) => {
                if cbo1 != cbo2 {
                    panic!("union with differing cycle_breaker: {:?}, {:?}", cbo1, cbo2);
                }
            }
        }
    }

    fn default_fetched() -> Self {
        Self {
            state: BuildState::Fetched,
            ..Default::default()
        }
    }
    fn default_not_built() -> Self {
        Self {
            state: BuildState::NotBuilt,
            ..Default::default()
        }
    }
}

/// Describes a specific dependency that should be wired into a build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dep {
    /// Use the cached build artifacts corresponding to the given bsr.
    Cached {
        bsr: BuildSpecRef,
        /// If the dependency is a cycle-breaker substitution.
        cycle_breaker_for: Option<BuildSpecRef>,
        /// Specific outputs to use instead of the whole build
        outputs: Option<HashSet<String>>,
    },
    /// Use the previously-built artifacts specified as a dependency.
    Built {
        bsr: BuildSpecRef,
        /// If the dependency is a cycle-breaker substitution.
        cycle_breaker_for: Option<BuildSpecRef>,
        /// If the build is impure: that is it was built with cycle-breakers.
        built_with_breakers: bool,
        /// Specific outputs to use instead of the whole build
        outputs: Option<HashSet<String>>,
    },
}

impl Dep {
    /// Returns false if this dependency is a cycle breaker, meaning the build its part of will eventually
    /// need to be rebuilt.
    pub fn fully_built(&self) -> bool {
        use Dep::*;
        match self {
            Cached {
                cycle_breaker_for, ..
            }
            | Built {
                cycle_breaker_for, ..
            } => !cycle_breaker_for.is_some(),
        }
    }

    fn bsr(&self) -> &BuildSpecRef {
        use Dep::*;
        match self {
            Cached { bsr, .. } => bsr,
            Built { bsr, .. } => bsr,
        }
    }

    pub fn cycle_breaker(&self) -> &Option<BuildSpecRef> {
        use Dep::*;
        match self {
            Cached {
                cycle_breaker_for, ..
            } => cycle_breaker_for,
            Built {
                cycle_breaker_for, ..
            } => cycle_breaker_for,
        }
    }

    fn with_outputs(mut self, new_outputs: Option<HashSet<String>>) -> Self {
        match &mut self {
            Dep::Built { outputs, .. } | Dep::Cached { outputs, .. } => {
                *outputs = new_outputs;
            }
        }
        self
    }

    fn with_breaker_for(mut self, new_cycle_breaker_for: Option<BuildSpecRef>) -> Self {
        match &mut self {
            Dep::Built {
                cycle_breaker_for, ..
            }
            | Dep::Cached {
                cycle_breaker_for, ..
            } => {
                *cycle_breaker_for = new_cycle_breaker_for;
            }
        }
        self
    }
}

/// Describes the ordered set of builds required to materialize some top-level build specs.
///
/// When multiple build specs are yielded in one iteration, these builds may be executed in parallel.
#[derive(Debug)]
pub struct ExecPlan<'a, BP: BinProvider> {
    graph: &'a Graph,
    bin_provider: BP,

    toplevels: Vec<BuildSpecRef>,

    // all build-specs and their state which are relevant to this execution plan.
    // All transitive dependencies of toplevel, along with any cycle-breakers that were included,
    // should be enumerated here.
    builds: IndexMap<BuildSpecRef, BuildInfo>,

    // The dependency cycle each build-spec belongs to, see [cycle_components].
    components: HashMap<BuildSpecRef, usize>,
}

/// The specs that must be buildable before the given spec can have its final build.
///
/// These are its build deps, its runtime deps, and its replace_on_cycle spec. A prebuilt
/// replace_on_cycle spec is left out: it only downloads and unpacks, so it waits for nothing.
fn needed_to_build(bsr: &BuildSpecRef, graph: &Graph) -> Vec<BuildSpecRef> {
    let build = graph.get(bsr).unwrap();
    build
        .build_deps
        .iter()
        .filter_map(|dep| match dep {
            BuildDep::Build(bsr) | BuildDep::Subset(SubsetInput { from: bsr, .. }) => Some(*bsr),
            BuildDep::Source(_) | BuildDep::Local { .. } => None,
        })
        .chain(build.runtime_deps.iter().map(|dep| *dep.bsr()))
        .chain(
            build
                .replace_on_cycle
                .filter(|breaker| !graph.get(breaker).unwrap().is_pure_prebuilt()),
        )
        .collect()
}

/// Numbers the strongly connected components of the given specs and everything they need, over
/// [needed_to_build]. Two specs have the same number exactly when each needs the other.
fn cycle_components(
    graph: &Graph,
    specs: impl IntoIterator<Item = BuildSpecRef>,
) -> HashMap<BuildSpecRef, usize> {
    let mut needs: DiGraphMap<BuildSpecRef, ()> = DiGraphMap::new();
    let mut todo: Vec<BuildSpecRef> = specs.into_iter().collect();
    let mut seen: HashSet<BuildSpecRef> = HashSet::with_capacity(todo.len());
    while let Some(bsr) = todo.pop() {
        if !seen.insert(bsr) {
            continue;
        }
        needs.add_node(bsr);
        for need in needed_to_build(&bsr, graph) {
            needs.add_edge(bsr, need, ());
            todo.push(need);
        }
    }

    kosaraju_scc(&needs)
        .into_iter()
        .enumerate()
        .flat_map(|(component, specs)| specs.into_iter().map(move |bsr| (bsr, component)))
        .collect()
}

/// ensures the given build-spec is represented in the builds map, including all necessary transitive
/// dependencies.
fn make_reachable<BP: BinProvider>(
    bsr: &BuildSpecRef,
    graph: &Graph,
    bin_provider: &mut BP,
    builds: &mut IndexMap<BuildSpecRef, BuildInfo>,
    path: &mut Vec<BuildSpecRef>,
) -> Result<(), ()> {
    let mut upsert = |bsr: &BuildSpecRef, info: BuildInfo| -> bool {
        if let Some(stored_info) = builds.get_mut(bsr) {
            stored_info.union(info);
            true
        } else {
            builds.insert(*bsr, info);
            false
        }
    };

    let build = graph.get(bsr).unwrap();
    if bin_provider.exists(bsr) {
        let seen_before = upsert(
            bsr,
            BuildInfo {
                cycle_breaker: build.replace_on_cycle.to_owned(),
                ..BuildInfo::default_fetched()
            },
        );
        // We have access to a build of this build-spec, so all we need
        // is the runtime deps.
        if !seen_before {
            for runtime_dep in &build.runtime_deps {
                path.push(*bsr);
                let result = make_reachable(runtime_dep.bsr(), graph, bin_provider, builds, path);
                path.pop();
                result?;
            }
        }
        Ok(())
    } else {
        let seen_before = upsert(
            bsr,
            BuildInfo {
                cycle_breaker: build.replace_on_cycle.to_owned(),
                ..BuildInfo::default_not_built()
            },
        );
        if path.contains(bsr) {
            // We've found a cycle! eagerly bring in cycle breaker if there is one.
            if let Some(cycle_breaker) = build.replace_on_cycle
                && !builds.contains_key(&cycle_breaker)
            {
                path.push(*bsr);
                let result = make_reachable(&cycle_breaker, graph, bin_provider, builds, path);
                path.pop();
                result?;
            }
        }

        // To build it we need its build_deps as well as its runtime deps.
        if !seen_before {
            for bsr in build
                .build_deps
                .iter()
                .filter_map(|i| match i {
                    BuildDep::Build(bsr) | BuildDep::Subset(SubsetInput { from: bsr, .. }) => {
                        Some(bsr)
                    }
                    _ => None,
                })
                .chain(build.runtime_deps.iter().map(|dep| dep.bsr()))
            {
                path.push(*bsr);
                let result = make_reachable(bsr, graph, bin_provider, builds, path);
                path.pop();
                result?;
            }
        }
        Ok(())
    }
}

impl<'a> ExecPlan<'a, ()> {
    /// Initializes a new execution plan to materialize the top levels of the given dependency graph.
    #[tracing::instrument]
    pub fn new(dep_graph: &'a Graph) -> Self {
        ExecPlan::with_toplevels((), dep_graph, &dep_graph.top_levels)
    }
}

impl<'a, BP: BinProvider> ExecPlan<'a, BP> {
    /// Initializes a new execution plan to materialize the top levels of the given dependency graph,
    /// leveraging the provided bin provider to know which dependencies are already available.
    #[tracing::instrument]
    pub fn new_with_bin_provider(dep_graph: &'a Graph, bin_provider: BP) -> ExecPlan<'a, BP> {
        ExecPlan::with_toplevels(bin_provider, dep_graph, &dep_graph.top_levels)
    }

    /// Initializes a new execution plan to materialize the specified deps within the given dependency graph.
    pub fn with_toplevels(
        mut bin_provider: BP,
        graph: &'a Graph,
        toplevels: &[BuildSpecRef],
    ) -> ExecPlan<'a, BP> {
        let mut toplevels = toplevels.to_owned();

        // HACK: We bring in any packages that are needed to satisfy a needs.internet, irrespective of
        // whether anything needs it. We should instead detect if needs.internet is set on any build we
        // landed on during make_reachable(), at which point we know if we need internet-providing packages or not.
        toplevels.extend(
            graph
                .iter()
                .filter(|(_bsr, b)| b.attrs.contains_key("needed_for_internet"))
                .map(|(bsr, _b)| bsr),
        );

        toplevels.sort();
        toplevels.dedup();

        let mut builds: IndexMap<_, _> = IndexMap::with_capacity(4096);
        let mut path = Vec::with_capacity(64);
        for bsr in toplevels.iter() {
            path.clear();
            make_reachable(bsr, graph, &mut bin_provider, &mut builds, &mut path).unwrap();
        }

        let components = cycle_components(graph, builds.keys().copied());

        Self {
            bin_provider,
            graph,
            toplevels,
            builds,
            components,
        }
    }

    /// Returns true if the given dependency should be considered built in an earlier phase.
    fn is_built(&self, dependency: &BuildSpecRef, cycle_breakers_allowed: bool) -> bool {
        self.dep_candidate(dependency, cycle_breakers_allowed)
            .is_some()
    }

    /// Returns something that can be used to satisfy the requested dependency, if possible.
    ///
    /// While [Dep] can encode subsets, it is never set here.
    fn dep_candidate(
        &self,
        dependency: &BuildSpecRef,
        cycle_breakers_allowed: bool,
    ) -> Option<Dep> {
        if self.bin_provider.exists(dependency) {
            return Some(Dep::Cached {
                bsr: *dependency,
                cycle_breaker_for: None,
                outputs: None,
            });
        }

        match self.builds.get(dependency) {
            None => {
                // A cycle breaker not yet made reachable has no entry, and is not built.
                None
            }
            Some(info) => {
                if info.state.is_built() {
                    if matches!(info.state, BuildState::Fetched) {
                        return Some(Dep::Cached {
                            bsr: *dependency,
                            outputs: None,
                            cycle_breaker_for: None,
                        });
                    }
                    return Some(Dep::Built {
                        bsr: *dependency,
                        cycle_breaker_for: None,
                        built_with_breakers: info.state == BuildState::BuiltUsingBreakers,
                        outputs: None,
                    });
                }

                if cycle_breakers_allowed && let Some(cycle_breaker) = info.cycle_breaker.as_ref() {
                    // NOTE: For a cycle breaker that wasn't reached in make_reachable,
                    // there may not be an entry in self.builds - so we can't just consult that.
                    if let Some(res) = self.dep_candidate(cycle_breaker, cycle_breakers_allowed) {
                        return Some(res.with_breaker_for(Some(*dependency)));
                    }
                }
                None
            }
        }
    }

    /// Returns something that can be put in the build box of `candidate` for `dependency`, if
    /// possible.
    ///
    /// Inside a cycle a build has to make do with a cycle-breaker or a first build, because the
    /// final build of the dependency may itself need `candidate`. Outside of it nothing forces
    /// that, so `candidate` waits for the final build. Otherwise it would be built from bytes
    /// that differ from the ones the cache ends up holding for the dependency.
    ///
    /// Waiting cannot block the plan: the dependency does not need `candidate`, so all waits point
    /// one way along a graph of components, which has no cycles.
    fn dep_for(&self, candidate: &BuildSpecRef, dependency: &BuildSpecRef) -> Option<Dep> {
        if self.components.get(candidate) == self.components.get(dependency) {
            return self.dep_candidate(dependency, true);
        }
        self.dep_candidate(dependency, false).filter(|dep| {
            !matches!(
                dep,
                Dep::Built {
                    built_with_breakers: true,
                    ..
                }
            )
        })
    }

    /// Returns true when the build plan is complete.
    pub fn finished(&self) -> bool {
        // fast path: If the top level itself isnt satisfied, then we are definitely not done.
        let tops_sat = self.toplevels.iter().all(|bsr| {
            matches!(
                self.builds.get(bsr).unwrap().state,
                BuildState::FullyBuilt | BuildState::Fetched
            )
        });
        if !tops_sat {
            return false;
        }

        // If all the top levels are satisfied, we could still have some work to do if a transitive
        // dep isn't satisfied.
        fn check_runtime_deps_recursive(
            bsr: &BuildSpecRef,
            graph: &Graph,
            builds: &IndexMap<BuildSpecRef, BuildInfo>,
            seen: &mut HashMap<BuildSpecRef, ()>,
        ) -> bool {
            let self_satisfied = matches!(
                builds.get(bsr).unwrap().state,
                BuildState::FullyBuilt | BuildState::Fetched
            );

            if seen.contains_key(bsr) {
                return self_satisfied;
            }
            seen.insert(*bsr, ());

            let build = graph.get(bsr).unwrap();
            build
                .runtime_deps
                .iter()
                .map(|dep| dep.bsr())
                .all(|bsr| check_runtime_deps_recursive(bsr, graph, builds, seen))
                && self_satisfied
        }

        let mut seen: HashMap<BuildSpecRef, ()> = HashMap::with_capacity(5 * self.toplevels.len());
        self.toplevels
            .iter()
            .all(|bsr| check_runtime_deps_recursive(bsr, self.graph, &self.builds, &mut seen))
    }

    fn find_cycles(&mut self) -> Vec<Vec<BuildSpecRef>> {
        let mut cycles: Vec<Vec<BuildSpecRef>> = Vec::with_capacity(32);

        let mut path: Vec<BuildSpecRef> = Vec::with_capacity(self.builds.len() + 256);
        let mut seen: HashMap<BuildSpecRef, ()> = HashMap::with_capacity(self.builds.len());

        for cursor in self.builds.keys() {
            if self.is_built(cursor, false) {
                continue;
            }
            seen.clear();

            path.clear();
            path.push(*cursor);
            if let Some(paths) = Self::dfs_iter(self.graph, cursor, &mut path, &mut seen) {
                cycles.extend(paths);
            }
        }

        cycles.sort();
        cycles.dedup();
        cycles
    }

    fn dfs_iter(
        g: &Graph,
        cursor: &BuildSpecRef,
        path: &mut Vec<BuildSpecRef>,
        seen: &mut HashMap<BuildSpecRef, ()>,
    ) -> Option<Vec<Vec<BuildSpecRef>>> {
        if seen.contains_key(cursor) {
            return None;
        }
        let bs = g.get(cursor).unwrap();

        let mut out: Option<Vec<Vec<BuildSpecRef>>> = None;

        let mut process = |bsr,
                           seen: &mut HashMap<BuildSpecRef, ()>,
                           out: &mut Option<Vec<Vec<BuildSpecRef>>>| {
            // We've seen this build-spec before, therefore theres a cycle in our path.
            if path.contains(bsr) {
                // Trim off path so its just representative of the cycle (and not the path to get to the cycle)
                let mut out_path = path.clone();
                let cycle_start_idx = out_path.iter().position(|x| x == bsr).unwrap();
                out_path.drain(..cycle_start_idx);
                match out {
                    None => {
                        *out = Some(vec![out_path]);
                    }
                    Some(l) => {
                        l.push(out_path);
                    }
                };
            } else {
                let bsr = *bsr;
                path.push(bsr);
                let paths = Self::dfs_iter(g, &bsr, path, seen);
                path.pop();
                if let Some(new_paths) = paths {
                    match out {
                        None => {
                            *out = Some(new_paths);
                        }
                        Some(out) => {
                            out.extend(new_paths);
                        }
                    }
                }
            }
        };

        for input in bs.build_deps.iter() {
            use BuildDep::*;
            match input {
                Build(bsr) | Subset(SubsetInput { from: bsr, .. }) => {
                    process(bsr, seen, &mut out);
                }
                Source(_) | Local { .. } => {}
            }
        }
        for dep in bs.runtime_deps.iter() {
            process(dep.bsr(), seen, &mut out);
        }

        seen.insert(*cursor, ());
        out
    }
}

/// Errors that can occur when planning an execution.
#[derive(Debug, Clone, PartialEq)]
pub enum PlanErr {
    Cycles(Vec<Vec<BuildSpecRef>>),
}

impl std::fmt::Display for PlanErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PlanErr::Cycles(c) => write!(f, "PlanErr::Cycles({:?})", c),
        }
    }
}

impl std::error::Error for PlanErr {}

/// Describes a build which should be performed using a given set of dependencies as part of a build plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Build {
    pub spec: BuildSpecRef,
    pub with_deps: Vec<Dep>,
}

impl Build {
    fn new(bsr: BuildSpecRef, deps: Vec<(Option<Dep>, transitives::Dep)>) -> Self {
        let mut deps = deps
            .into_iter()
            .map(|(dep, info)| dep.unwrap().with_outputs(info.outputs))
            .collect::<Vec<_>>();
        deps.sort_by(|a, b| a.bsr().cmp(b.bsr()));

        Self {
            spec: bsr,
            with_deps: deps,
        }
    }

    /// Returns false if any cycle breakers were used as a dependency.
    pub fn full_build(&self) -> bool {
        self.with_deps.iter().all(|d| d.fully_built())
    }
}

/// The set of build-specs which can be built in parallel with all deps satisfied by
/// the planners' associated [BinProvider], or built in a preceeding phase.
#[derive(Debug, Clone, PartialEq)]
pub struct BuildPhase {
    pub builds: Vec<Build>,
}

impl<'a, BP: BinProvider> Iterator for ExecPlan<'a, BP> {
    type Item = Result<BuildPhase, PlanErr>;

    fn next(&mut self) -> Option<Self::Item> {
        let unsafe_skip_double_builds = env::var("MINIMAL_SCIENCE_MODE")
            .is_ok_and(|v| v.eq("yeppers"))
            && env::var("UNSAFE_SKIP_DOUBLE_BUILDS").is_ok_and(|v| v.eq("1") || v.eq("true"));
        if self.finished() {
            return None;
        }

        // (bsr, used_breakers)
        let mut built_this_phase: HashMap<BuildSpecRef, bool> = HashMap::with_capacity(32);
        let mut met: Vec<Build> = Vec::with_capacity(32);

        for (candidate, info) in self.builds.iter().filter_map(|(candidate, info)| {
            if info.state.is_fully_built() {
                None
            } else {
                Some((candidate, info))
            }
        }) {
            // This build-spec is either not built at all, or built using cycle breakers.
            let cycle_breakers_allowed = info.state != BuildState::BuiltUsingBreakers;

            // Something is ready to be built if all its build deps are built, and all its transitive
            // runtime deps (and the transitive runtime deps of its build deps) are built.
            let mut deps: Vec<(Option<Dep>, transitives::Dep)> =
                Transitives::new(self.graph, candidate, true)
                    .transitive_runtime_deps
                    .into_iter()
                    .map(|(bsr, info)| (self.dep_for(candidate, &bsr), info))
                    .collect();

            // Determine if all deps are satisfied somehow (can_build_breakers=true), as well
            // as determine if all deps are satisfied without cycle-breakers (can_build_full=true).
            let (mut can_build_full, can_build_breakers) =
                deps.iter()
                    .fold((true, true), |acc, (built_candidate, _info)| {
                        (
                            acc.0
                                & built_candidate
                                    .as_ref()
                                    .map(|d| d.fully_built())
                                    .unwrap_or(false),
                            acc.1 & built_candidate.is_some(),
                        )
                    });

            let build = self.graph.get(candidate).unwrap();

            // Prebuilts can form cycles among themselves through runtime_deps, which would block
            // progress. A prebuilt only downloads and unpacks, so it does not need its runtime_deps
            // built.
            if build.is_pure_prebuilt() {
                can_build_full = true;
                deps.clear();
            }

            // Prefer a full build if all the deps have been fully built. If deps are satisfied
            // by cycle breakers, we can do a cycle-breaker build.
            match (can_build_full, can_build_breakers, cycle_breakers_allowed) {
                (true, _, _) => {
                    built_this_phase.insert(*candidate, false);
                    met.push(Build::new(*candidate, deps));
                }
                (false, true, true) => {
                    let consider_built_with_breakers = {
                        // true = mark candidate as built with breakers, false = fully built
                        //
                        // We typically return true here as it WAS built with breakers,
                        // but we do consider a spec fully-built in the following cases:
                        // - Prebuilts - stuff thats just a fetch, so wont change with a rebuild
                        // - Collections - stuff thats just a rollup of runtime deps, so wont change with a rebuild
                        // - Configuration - When the unsafe configuration skip_double_builds is set

                        !(build.is_pure_prebuilt()
                            || build.is_pure_collection()
                            || unsafe_skip_double_builds)
                    };

                    built_this_phase.insert(*candidate, consider_built_with_breakers);
                    met.push(Build::new(*candidate, deps));
                }
                _ => {}
            }
        }

        if met.is_empty() {
            // Filter chains where both ends are already built
            let cycles = self
                .find_cycles()
                .into_iter()
                .collect::<Vec<_>>()
                .into_iter()
                .filter(|bsrs| {
                    let (first, last) = (bsrs.first().unwrap(), bsrs.last().unwrap());

                    ![first, last]
                        .into_iter()
                        .all(|bsr| self.is_built(bsr, true))
                })
                .collect::<Vec<_>>();

            let mut added_cycle_breaker = false;
            for path in &cycles {
                let (first, last) = (path.first().unwrap(), path.last().unwrap());
                for cycle in &[first, last] {
                    if let Some(cycle_breaker) = self.graph.get(cycle).unwrap().replace_on_cycle
                        && !self.builds.contains_key(&cycle_breaker)
                    {
                        let mut path = Vec::new();
                        make_reachable(
                            &cycle_breaker,
                            self.graph,
                            &mut self.bin_provider,
                            &mut self.builds,
                            &mut path,
                        )
                        .unwrap();
                        added_cycle_breaker = true;
                    }
                }
            }
            if !added_cycle_breaker {
                return Some(Err(PlanErr::Cycles(cycles)));
            } else {
                // A cycle-breaker brings in what it needs, which can be new to the plan.
                self.components = cycle_components(self.graph, self.builds.keys().copied());
                return self.next();
            }
        }

        let out = BuildPhase { builds: met };
        for (bsr, used_breakers) in built_this_phase.into_iter() {
            self.builds.get_mut(&bsr).unwrap().state = if used_breakers {
                BuildState::BuiltUsingBreakers
            } else {
                BuildState::FullyBuilt
            };
        }
        Some(Ok(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use decode::Layer;
    use indoc::indoc;
    use proptest::prelude::*;

    #[test]
    fn build_deps_and_runtime_deps_reachable_when_not_built() {
        let layer = Layer::new_for_test(
            indoc! {
                "
                let {BuildSpec, OutputLib, ..} = import \"minimal.ncl\" in

                let no_deps_spec = {
        			name = \"no deps\",
        			build_deps = [],
        			cmd = \"\",
        		} | BuildSpec
        		in
                let no_deps_spec2 = {
        			name = \"no deps 2\",
        			build_deps = [],
        			cmd = \"\",
        		} | BuildSpec
        		in

        		{
        			name = \"top\",
        			build_deps = [no_deps_spec],
        			runtime_deps = [no_deps_spec2],
        			cmd = \"\",
        		} | BuildSpec
        		"
            }
            .to_string(),
        );
        // So we can see the actual error when parsing fails
        if let Some(e) = layer.as_ref().err().into_iter().next() {
            e.report_to_stderr();
            panic!("spec parsing failed");
        };
        let layer = layer.unwrap();

        let dp = Graph::new().ingest(layer).unwrap();
        let planner: ExecPlan<()> = ExecPlan::new(&dp);

        assert_eq!(
            planner
                .builds
                .into_iter()
                .collect::<Vec<(BuildSpecRef, BuildInfo)>>(),
            vec![
                (*dp.by_name("top").unwrap(), BuildInfo::default_not_built()),
                (
                    *dp.by_name("no deps").unwrap(),
                    BuildInfo::default_not_built()
                ),
                (
                    *dp.by_name("no deps 2").unwrap(),
                    BuildInfo::default_not_built()
                ),
            ],
        );
    }

    #[test]
    fn input_chain() {
        let layer = Layer::new_for_test(
            indoc! {
                "
                let {BuildSpec, ..} = import \"minimal.ncl\" in

                let rec nested_dep = {
                    name = \"nested dep\",
                    build_deps = [],
                    cmd = \"\",
                } | BuildSpec,
                dep = {
                    name = \"dep\",
                    build_deps = [nested_dep],
                    cmd = \"\",
                } | BuildSpec,
                top = {
                    name = \"top\",
                    build_deps = [dep],
                    cmd = \"\",
                } | BuildSpec,
                in
                top
                "
            }
            .to_string(),
        );
        // So we can see the actual error when parsing fails
        if let Some(e) = layer.as_ref().err().into_iter().next() {
            e.report_to_stderr();
            panic!("spec parsing failed");
        };
        let layer = layer.unwrap();

        let dp = Graph::new().ingest(layer).unwrap();
        let planner: ExecPlan<()> = ExecPlan::new(&dp);

        assert_eq!(
            planner.collect::<Result<Vec<_>, _>>().unwrap(),
            vec![
                BuildPhase {
                    builds: vec![Build {
                        spec: *dp.by_name("nested dep").unwrap(),
                        with_deps: vec![],
                    },],
                },
                BuildPhase {
                    builds: vec![Build {
                        spec: *dp.by_name("dep").unwrap(),
                        with_deps: vec![Dep::Built {
                            bsr: *dp.by_name("nested dep").unwrap(),
                            cycle_breaker_for: None,
                            built_with_breakers: false,
                            outputs: None
                        },],
                    },],
                },
                BuildPhase {
                    builds: vec![Build {
                        spec: *dp.by_name("top").unwrap(),
                        with_deps: vec![Dep::Built {
                            bsr: *dp.by_name("dep").unwrap(),
                            cycle_breaker_for: None,
                            built_with_breakers: false,
                            outputs: None
                        },],
                    },],
                },
            ],
        );
    }

    #[test]
    fn find_cycles_easy() {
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
        );
        // So we can see the actual error when parsing fails
        if let Some(e) = layer.as_ref().err().into_iter().next() {
            e.report_to_stderr();
            panic!("spec parsing failed");
        };
        let layer = layer.unwrap();

        let dp = Graph::new().ingest(layer).unwrap();
        let mut cycles = ExecPlan::new(&dp)
            .find_cycles()
            .into_iter()
            .map(|c| {
                c.into_iter()
                    .map(|bsr| dp.get(&bsr).unwrap().name.clone())
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        cycles.sort();

        assert_eq!(
            cycles,
            vec![vec!["build 1", "build 2"], vec!["build 2", "build 1"]],
        );
    }

    #[test]
    fn cycle_breaking_easy() {
        let layer = Layer::new_for_test(
            indoc! {
                "
                let {BuildSpec, ..} = import \"minimal.ncl\" in

                let rec self_ref = {
                    name = \"self ref\",
                    build_deps = [self_ref],
                    cmd = \"\",
                    replace_on_cycle = {
                        name = \"breaker\",
                        build_deps = [breaker_dep],
                        cmd = \"\",
                    } | BuildSpec,
                } | BuildSpec,
                breaker_dep = {
                    name = \"breaker dep\",
                    build_deps = [],
                    cmd = \"\",
                } | BuildSpec,
                top = {
                    name = \"top\",
                    build_deps = [self_ref],
                    cmd = \"\",
                } | BuildSpec,
                in
                top
                "
            }
            .to_string(),
        );
        // So we can see the actual error when parsing fails
        if let Some(e) = layer.as_ref().err().into_iter().next() {
            e.report_to_stderr();
            panic!("spec parsing failed");
        };
        let layer = layer.unwrap();

        let dp = Graph::new().ingest(layer).unwrap();
        let plan: Vec<BuildPhase> = ExecPlan::new(&dp).collect::<Result<_, _>>().unwrap();

        assert_eq!(
            plan,
            vec![
                BuildPhase {
                    builds: vec![Build {
                        spec: *dp.by_name("breaker dep").unwrap(),
                        with_deps: vec![],
                    },],
                },
                BuildPhase {
                    builds: vec![Build {
                        spec: *dp.by_name("breaker").unwrap(),
                        with_deps: vec![Dep::Built {
                            bsr: *dp.by_name("breaker dep").unwrap(),
                            cycle_breaker_for: None,
                            built_with_breakers: false,
                            outputs: None
                        },],
                    },],
                },
                BuildPhase {
                    builds: vec![Build {
                        spec: *dp.by_name("self ref").unwrap(),
                        with_deps: vec![Dep::Built {
                            bsr: *dp.by_name("breaker").unwrap(),
                            cycle_breaker_for: Some(*dp.by_name("self ref").unwrap()),
                            built_with_breakers: false,
                            outputs: None
                        },],
                    },],
                },
                BuildPhase {
                    builds: vec![Build {
                        spec: *dp.by_name("self ref").unwrap(),
                        with_deps: vec![Dep::Built {
                            bsr: *dp.by_name("self ref").unwrap(),
                            cycle_breaker_for: None,
                            built_with_breakers: true,
                            outputs: None
                        },],
                    },],
                },
                // "top" is not part of the cycle, so it is built once, from the final build.
                BuildPhase {
                    builds: vec![Build {
                        spec: *dp.by_name("top").unwrap(),
                        with_deps: vec![Dep::Built {
                            bsr: *dp.by_name("self ref").unwrap(),
                            cycle_breaker_for: None,
                            built_with_breakers: false,
                            outputs: None
                        },],
                    },],
                },
            ],
        );
    }

    #[derive(Debug)]
    struct BinProviderFake(HashMap<BuildSpecRef, ()>);

    impl BinProvider for BinProviderFake {
        fn exists(&self, bsr: &BuildSpecRef) -> bool {
            self.0.contains_key(bsr)
        }
    }

    impl From<HashMap<BuildSpecRef, ()>> for BinProviderFake {
        fn from(hm: HashMap<BuildSpecRef, ()>) -> Self {
            BinProviderFake(hm)
        }
    }

    #[test]
    fn bin_provider_elludes_present() {
        let layer = Layer::new_for_test(
            indoc! {
                "
                let {BuildSpec, ..} = import \"minimal.ncl\" in

                let rec nested_dep = {
                    name = \"nested dep\",
                    build_deps = [],
                    cmd = \"\",
                } | BuildSpec,
                dep = {
                    name = \"dep\",
                    build_deps = [nested_dep],
                    cmd = \"\",
                } | BuildSpec,
                top = {
                    name = \"top\",
                    build_deps = [dep],
                    cmd = \"\",
                } | BuildSpec,
                in
                top
                "
            }
            .to_string(),
        );
        // So we can see the actual error when parsing fails
        if let Some(e) = layer.as_ref().err().into_iter().next() {
            e.report_to_stderr();
            panic!("spec parsing failed");
        };
        let layer = layer.unwrap();

        let dp = Graph::new().ingest(layer).unwrap();

        let bin_provider: BinProviderFake =
            HashMap::from([(*dp.by_name("nested dep").unwrap(), ())]).into();

        let planner: ExecPlan<BinProviderFake> = ExecPlan::new_with_bin_provider(&dp, bin_provider);

        assert_eq!(
            planner.collect::<Result<Vec<_>, _>>().unwrap(),
            vec![
                BuildPhase {
                    builds: vec![Build {
                        spec: *dp.by_name("dep").unwrap(),
                        with_deps: vec![Dep::Cached {
                            bsr: *dp.by_name("nested dep").unwrap(),
                            outputs: None,
                            cycle_breaker_for: None
                        },],
                    },],
                },
                BuildPhase {
                    builds: vec![Build {
                        spec: *dp.by_name("top").unwrap(),
                        with_deps: vec![Dep::Built {
                            bsr: *dp.by_name("dep").unwrap(),
                            cycle_breaker_for: None,
                            built_with_breakers: false,
                            outputs: None
                        },],
                    },],
                },
            ],
        );
    }

    #[test]
    fn bin_provider_not_ellude_runtime_dep() {
        let layer = Layer::new_for_test(
            indoc! {
                "
                let {BuildSpec, ..} = import \"minimal.ncl\" in

                let rec nested_deeper_dep = {
                    name = \"nested deeper dep\",
                    build_deps = [],
                    cmd = \"\",
                } | BuildSpec,
                nested_dep = {
                    name = \"nested dep\",
                    build_deps = [],
                    runtime_deps = [nested_deeper_dep],
                    cmd = \"\",
                } | BuildSpec,
                dep = {
                    name = \"dep\",
                    build_deps = [],
                    runtime_deps = [nested_dep],
                    cmd = \"\",
                } | BuildSpec,
                top = {
                    name = \"top\",
                    build_deps = [],
                    runtime_deps = [dep],
                    cmd = \"\",
                } | BuildSpec,
                in
                top
                "
            }
            .to_string(),
        );
        // So we can see the actual error when parsing fails
        if let Some(e) = layer.as_ref().err().into_iter().next() {
            e.report_to_stderr();
            panic!("spec parsing failed");
        };
        let layer = layer.unwrap();

        let dp = Graph::new().ingest(layer).unwrap();

        let bin_provider: BinProviderFake = HashMap::from([
            (*dp.by_name("top").unwrap(), ()),
            (*dp.by_name("nested dep").unwrap(), ()),
        ])
        .into();

        let planner: ExecPlan<BinProviderFake> = ExecPlan::new_with_bin_provider(&dp, bin_provider);

        // "dep" and its transitive runtime dep "nested deeper dep" are built even though "top" is
        // cached. A dep is not considered satisfied until its runtime deps are, so they take two
        // phases.
        assert_eq!(
            planner.collect::<Result<Vec<_>, _>>().unwrap(),
            vec![
                BuildPhase {
                    builds: vec![Build {
                        spec: *dp.by_name("nested deeper dep").unwrap(),
                        with_deps: vec![],
                    },],
                },
                BuildPhase {
                    builds: vec![Build {
                        spec: *dp.by_name("dep").unwrap(),
                        with_deps: vec![
                            Dep::Cached {
                                bsr: *dp.by_name("nested dep").unwrap(),
                                outputs: None,
                                cycle_breaker_for: None
                            },
                            Dep::Built {
                                bsr: *dp.by_name("nested deeper dep").unwrap(),
                                cycle_breaker_for: None,
                                built_with_breakers: false,
                                outputs: None
                            },
                        ],
                    },],
                },
            ],
        );
    }

    #[test]
    fn cached_cycle_breaker_is_cached_dep() {
        let layer = Layer::new_for_test(
            indoc! {
                "
                let {BuildSpec, ..} = import \"minimal.ncl\" in

                let rec self_ref = {
                    name = \"self ref\",
                    build_deps = [self_ref],
                    cmd = \"\",
                    replace_on_cycle = {
                        name = \"breaker\",
                        build_deps = [],
                        cmd = \"\",
                    } | BuildSpec,
                } | BuildSpec,
                in
                self_ref
                "
            }
            .to_string(),
        );
        // So we can see the actual error when parsing fails
        if let Some(e) = layer.as_ref().err().into_iter().next() {
            e.report_to_stderr();
            panic!("spec parsing failed");
        };
        let layer = layer.unwrap();

        let dp = Graph::new().ingest(layer).unwrap();
        let bp: BinProviderFake = HashMap::from([(*dp.by_name("breaker").unwrap(), ())]).into();
        let plan: Vec<BuildPhase> = ExecPlan::new_with_bin_provider(&dp, bp)
            .collect::<Result<_, _>>()
            .unwrap();

        assert_eq!(
            plan,
            vec![
                BuildPhase {
                    builds: vec![Build {
                        spec: *dp.by_name("self ref").unwrap(),
                        with_deps: vec![Dep::Cached {
                            bsr: *dp.by_name("breaker").unwrap(),
                            cycle_breaker_for: Some(*dp.by_name("self ref").unwrap()),
                            outputs: None
                        },],
                    },]
                },
                BuildPhase {
                    builds: vec![Build {
                        spec: *dp.by_name("self ref").unwrap(),
                        with_deps: vec![Dep::Built {
                            bsr: *dp.by_name("self ref").unwrap(),
                            cycle_breaker_for: None,
                            built_with_breakers: true,
                            outputs: None
                        },],
                    },]
                },
            ],
        );
    }

    /// A cycle of the packages "a" and "b", and a package "c" that needs "a" to build. "a" and
    /// "c" each have an inline prebuilt replace_on_cycle spec. The runtime_deps of package "a"
    /// name "d" and never "c". The two arguments are the Nickel text of the runtime_deps lists
    /// of the two inline specs, so a test chooses what the inline specs name.
    fn breaker_runtime_deps_graph(a_breaker_deps: &str, c_breaker_deps: &str) -> Graph {
        let src = indoc! {r#"
            let {BuildSpec, Source, ..} = import "minimal.ncl" in

            let rec a = {
                name = "a",
                build_deps = [b],
                runtime_deps = [d],
                cmd = "",
                replace_on_cycle = {
                    name = "a (prebuilt)",
                    prebuilt = true,
                    build_deps = [
                        {url = "http://uwu.com/a", sha256 = "aaaaaa"} | Source,
                    ],
                    runtime_deps = [A_BREAKER_DEPS],
                } | BuildSpec,
            } | BuildSpec,
            b = {
                name = "b",
                build_deps = [a],
                cmd = "",
            } | BuildSpec,
            c = {
                name = "c",
                build_deps = [a],
                cmd = "",
                replace_on_cycle = {
                    name = "c (prebuilt)",
                    prebuilt = true,
                    build_deps = [
                        {url = "http://uwu.com/c", sha256 = "cccccc"} | Source,
                    ],
                    runtime_deps = [C_BREAKER_DEPS],
                } | BuildSpec,
            } | BuildSpec,
            d = {
                name = "d",
                build_deps = [],
                cmd = "",
            } | BuildSpec,
            in
            b
        "#}
        .replace("A_BREAKER_DEPS", a_breaker_deps)
        .replace("C_BREAKER_DEPS", c_breaker_deps);

        let layer = Layer::new_for_test(src).unwrap_or_else(|e| {
            e.report_to_stderr();
            panic!("spec parsing failed");
        });
        Graph::new().ingest(layer).unwrap()
    }

    /// Plans the build of "b" with nothing in any cache, and renders the plan by name: one
    /// entry for each phase, and in it one sorted line for each build, "spec <- its build box".
    /// A member of a box that stands in for a package says so, and so does a member that is a
    /// first build (a build that itself had a replace_on_cycle spec in its box).
    fn breaker_runtime_deps_plan(dp: &Graph) -> Vec<Vec<String>> {
        plan_by_name(dp, (), "b")
    }

    /// Plans the build of `top`, and renders the plan as [breaker_runtime_deps_plan] says.
    fn plan_by_name(dp: &Graph, bin_provider: impl BinProvider, top: &str) -> Vec<Vec<String>> {
        let name = |bsr: &BuildSpecRef| dp.get(bsr).unwrap().name.clone();
        let top = *dp.by_name(top).unwrap();
        let plan: Vec<BuildPhase> = ExecPlan::with_toplevels(bin_provider, dp, &[top])
            .collect::<Result<_, _>>()
            .unwrap();

        plan.iter()
            .map(|phase| {
                let mut builds: Vec<String> = phase
                    .builds
                    .iter()
                    .map(|build| {
                        let mut build_box: Vec<String> = build
                            .with_deps
                            .iter()
                            .map(|dep| {
                                let stands_in = match dep.cycle_breaker() {
                                    Some(pkg) => format!(" [in place of {}]", name(pkg)),
                                    None => String::new(),
                                };
                                let first_build = match dep {
                                    Dep::Built {
                                        built_with_breakers: true,
                                        ..
                                    } => " [first build]",
                                    _ => "",
                                };
                                format!("{}{stands_in}{first_build}", name(dep.bsr()))
                            })
                            .collect();
                        build_box.sort();
                        if build_box.is_empty() {
                            build_box.push("(nothing)".to_string());
                        }
                        format!("{} <- {}", name(&build.spec), build_box.join(", "))
                    })
                    .collect();
                builds.sort();
                builds
            })
            .collect()
    }

    /// The line of the earliest build of the given spec in a rendered plan. For a package of a
    /// cycle that is its first build.
    fn earliest_build_of<'p>(plan: &'p [Vec<String>], spec: &str) -> &'p str {
        let prefix = format!("{spec} <- ");
        plan.iter()
            .flatten()
            .find(|line| line.starts_with(&prefix))
            .unwrap_or_else(|| panic!("no build of {spec} in {plan:?}"))
    }

    /// An inline prebuilt replace_on_cycle spec may declare runtime_deps, kept apart from the
    /// package's own list.
    #[test]
    fn breaker_runtime_deps_are_accepted_and_kept_apart_from_the_package() {
        let dp = breaker_runtime_deps_graph("c", "");
        let names = |bsr: &BuildSpecRef| -> Vec<String> {
            dp.get(bsr)
                .unwrap()
                .runtime_deps
                .iter()
                .map(|dep| dp.get(dep.bsr()).unwrap().name.clone())
                .collect()
        };

        let a = dp.by_name("a").unwrap();
        let a_breaker = dp.by_name("a (prebuilt)").unwrap();
        assert_eq!(dp.get(a).unwrap().replace_on_cycle, Some(*a_breaker));
        assert!(dp.get(a_breaker).unwrap().is_pure_prebuilt());

        assert_eq!(names(a_breaker), vec!["c"]);
        assert_eq!(names(a), vec!["d"]);

        let plan = breaker_runtime_deps_plan(&dp);
        assert_eq!(*plan.last().unwrap(), ["b <- a, d", "c <- a, d"]);
    }

    /// The build box of a first build comes from the PACKAGES' runtime_deps, with the
    /// replace_on_cycle spec of "a" put in the place of "a". The runtime_deps of the
    /// replace_on_cycle spec add nothing to the box, whatever the inline spec names.
    #[test]
    fn first_build_box_takes_the_package_runtime_deps_not_the_breaker_runtime_deps() {
        // The inline spec of "a" names nothing, the package "c", or the replace_on_cycle spec of
        // "c".
        for a_breaker_deps in ["", "c", "c.replace_on_cycle"] {
            let dp = breaker_runtime_deps_graph(a_breaker_deps, "");
            let plan = breaker_runtime_deps_plan(&dp);

            assert_eq!(
                earliest_build_of(&plan, "b"),
                "b <- a (prebuilt) [in place of a], d",
                "inline spec of a has runtime_deps = [{a_breaker_deps}]",
            );
        }
    }

    /// "z" is cached and needs "x" at run time, so the plan learns only once it is stuck that "x"
    /// needs its cycle-breaker, and through that "p" and "q". Those two are in no cycle, so "q"
    /// waits for "p" as it would have from the start.
    #[test]
    fn specs_a_late_breaker_brings_in_are_not_taken_for_a_cycle() {
        let layer = Layer::new_for_test(
            indoc! {r#"
                let {BuildSpec, Source, ..} = import "minimal.ncl" in

                let rec x = {
                    name = "x",
                    build_deps = [z],
                    cmd = "",
                    replace_on_cycle = {
                        name = "x (prebuilt)",
                        prebuilt = true,
                        build_deps = [
                            {url = "http://uwu.com/x", sha256 = "aaaaaa"} | Source,
                        ],
                        runtime_deps = [p, q],
                    } | BuildSpec,
                } | BuildSpec,
                z = {
                    name = "z",
                    build_deps = [],
                    runtime_deps = [x],
                    cmd = "",
                } | BuildSpec,
                p = {
                    name = "p",
                    build_deps = [d],
                    cmd = "",
                    replace_on_cycle = {
                        name = "p (prebuilt)",
                        prebuilt = true,
                        build_deps = [
                            {url = "http://uwu.com/p", sha256 = "cccccc"} | Source,
                        ],
                    } | BuildSpec,
                } | BuildSpec,
                q = {
                    name = "q",
                    build_deps = [p],
                    cmd = "",
                } | BuildSpec,
                d = {
                    name = "d",
                    build_deps = [],
                    cmd = "",
                } | BuildSpec,
                in
                z
            "#}
            .to_string(),
        )
        .unwrap_or_else(|e| {
            e.report_to_stderr();
            panic!("spec parsing failed");
        });
        let dp = Graph::new().ingest(layer).unwrap();
        let cached = BinProviderFake::from(HashMap::from([(*dp.by_name("z").unwrap(), ())]));

        let plan = plan_by_name(&dp, cached, "z");

        assert_eq!(
            earliest_build_of(&plan, "p (prebuilt)"),
            "p (prebuilt) <- (nothing)"
        );
        assert_eq!(earliest_build_of(&plan, "p"), "p <- d");
        assert!(
            !plan
                .iter()
                .flatten()
                .any(|line| line.contains("[in place of p]")),
            "{plan:?}"
        );
    }

    /// The planner reads the runtime_deps of a replace_on_cycle spec only to find what to build.
    /// Package "c" is reachable from "b" through the inline spec of "a" alone. With the list, the
    /// plan builds "c" once, because "c" is outside the cycle, and fetches "c (prebuilt)". No build
    /// box of "a" or of "b" holds either. Without the list, the plan has no "c" and each box is the
    /// same.
    #[test]
    fn breaker_runtime_deps_add_builds_to_the_plan_but_nothing_to_a_build_box() {
        let with_list = breaker_runtime_deps_plan(&breaker_runtime_deps_graph("c", ""));
        assert_eq!(
            with_list,
            vec![
                vec![
                    "a (prebuilt) <- (nothing)",
                    "c (prebuilt) <- (nothing)",
                    "d <- (nothing)",
                ],
                vec!["b <- a (prebuilt) [in place of a], d"],
                vec!["a <- b [first build], d"],
                vec!["b <- a, d", "c <- a, d"],
            ],
        );

        let without_list = breaker_runtime_deps_plan(&breaker_runtime_deps_graph("", ""));
        assert_eq!(
            without_list,
            vec![
                vec!["a (prebuilt) <- (nothing)", "d <- (nothing)"],
                vec!["b <- a (prebuilt) [in place of a], d"],
                vec!["a <- b [first build], d"],
                vec!["b <- a, d"],
            ],
        );
    }

    /// A loop of inline prebuilt specs through runtime_deps plans to the end. A prebuilt is ready
    /// at once and its box is empty, so the loop cannot block. The loop is written two ways: each
    /// inline spec names the PACKAGE of the other, or the inline spec of the other.
    #[test]
    fn loop_of_prebuilt_breakers_through_runtime_deps_plans_to_the_end() {
        // "a (prebuilt)" -> package "c" (-> "c (prebuilt)") -> package "a" (-> "a (prebuilt)").
        let by_package = breaker_runtime_deps_plan(&breaker_runtime_deps_graph("c", "a"));
        assert_eq!(
            by_package,
            vec![
                vec![
                    "a (prebuilt) <- (nothing)",
                    "c (prebuilt) <- (nothing)",
                    "d <- (nothing)",
                ],
                vec!["b <- a (prebuilt) [in place of a], d"],
                vec!["a <- b [first build], d"],
                vec!["b <- a, d", "c <- a, d"],
            ],
        );

        // "a (prebuilt)" -> "c (prebuilt)" -> "a (prebuilt)". Nothing names the package "c".
        let by_breaker = breaker_runtime_deps_plan(&breaker_runtime_deps_graph(
            "c.replace_on_cycle",
            "a.replace_on_cycle",
        ));
        assert_eq!(
            by_breaker,
            vec![
                vec![
                    "a (prebuilt) <- (nothing)",
                    "c (prebuilt) <- (nothing)",
                    "d <- (nothing)",
                ],
                vec!["b <- a (prebuilt) [in place of a], d"],
                vec!["a <- b [first build], d"],
                vec!["b <- a, d"],
            ],
        );
    }

    /// The runtime_deps of a replace_on_cycle spec are in the spec hash of each spec that reaches
    /// it. A change to the list of the inline spec of "a" changes the hash of "a" and of its
    /// dependent "b", and so does a change one step further, to the list of the inline spec of
    /// "c". The hash of "d", which reaches neither, stays.
    #[test]
    fn breaker_runtime_deps_are_in_the_spec_hash_of_a_dependent() {
        let hash_of = |dp: &Graph, name: &str| dp.spec_hash(dp.by_name(name).unwrap());

        let no_list = breaker_runtime_deps_graph("", "");
        let names_c = breaker_runtime_deps_graph("c", "");
        let c_names_d = breaker_runtime_deps_graph("c", "d");

        for dependent in ["a (prebuilt)", "a", "b"] {
            assert_ne!(
                hash_of(&no_list, dependent),
                hash_of(&names_c, dependent),
                "{dependent}: the inline spec of a gains a runtime dep",
            );
            assert_ne!(
                hash_of(&names_c, dependent),
                hash_of(&c_names_d, dependent),
                "{dependent}: the inline spec of c gains a runtime dep",
            );
        }

        assert_eq!(hash_of(&no_list, "d"), hash_of(&names_c, "d"));
        assert_eq!(hash_of(&names_c, "d"), hash_of(&c_names_d, "d"));
    }

    fn ingest(src: String) -> Graph {
        let layer = Layer::new_for_test(src).unwrap_or_else(|e| {
            e.report_to_stderr();
            panic!("spec parsing failed");
        });
        Graph::new().ingest(layer).unwrap()
    }

    /// Package "f" can only be bootstrapped by a replace_on_cycle spec that is itself built, with
    /// "c", which needs "d", which needs "f" by way of "e". So "c" has to take the first build of
    /// "d": the final one waits for "c". Only the replace_on_cycle spec of "f" closes that loop.
    #[test]
    fn a_loop_through_a_built_breaker_takes_a_first_build() {
        let dp = ingest(
            indoc! {r#"
                let {BuildSpec, Source, ..} = import "minimal.ncl" in

                let rec c = {name = "c", build_deps = [d], cmd = ""} | BuildSpec,
                d = {name = "d", build_deps = [e], cmd = ""} | BuildSpec,
                e = {
                    name = "e",
                    build_deps = [e, f],
                    cmd = "",
                    replace_on_cycle = {
                        name = "e (prebuilt)",
                        prebuilt = true,
                        build_deps = [
                            {url = "http://uwu.com/e", sha256 = "eeeeee"} | Source,
                        ],
                    } | BuildSpec,
                } | BuildSpec,
                f = {
                    name = "f",
                    build_deps = [f],
                    cmd = "",
                    replace_on_cycle = {
                        name = "f (bootstrap)",
                        build_deps = [c],
                        cmd = "",
                    } | BuildSpec,
                } | BuildSpec,
                in
                d
            "#}
            .to_string(),
        );
        let plan: Vec<BuildPhase> = ExecPlan::new(&dp).collect::<Result<_, _>>().unwrap();

        let c = *dp.by_name("c").unwrap();
        let first_c = plan
            .iter()
            .flat_map(|phase| &phase.builds)
            .find(|build| build.spec == c)
            .unwrap();
        assert_eq!(
            first_c.with_deps,
            vec![Dep::Built {
                bsr: *dp.by_name("d").unwrap(),
                cycle_breaker_for: None,
                built_with_breakers: true,
                outputs: None
            }],
        );
    }

    /// How a random package can be bootstrapped.
    #[derive(Debug, Clone)]
    enum Breaker {
        None,
        Prebuilt,
        /// Built, with the packages of the given numbers.
        Built(Vec<usize>),
    }

    #[derive(Debug, Clone)]
    struct Package {
        build_deps: Vec<usize>,
        runtime_deps: Vec<usize>,
        breaker: Breaker,
    }

    fn some_of(count: usize) -> impl Strategy<Value = Vec<usize>> {
        proptest::collection::btree_set(0..count, 0..3).prop_map(|set| set.into_iter().collect())
    }

    fn packages() -> impl Strategy<Value = Vec<Package>> {
        (2..7usize).prop_flat_map(|count| {
            let breaker = prop_oneof![
                1 => Just(Breaker::None),
                4 => Just(Breaker::Prebuilt),
                2 => some_of(count).prop_map(Breaker::Built),
            ];
            let package = (some_of(count), some_of(count), breaker).prop_map(
                |(build_deps, runtime_deps, breaker)| Package {
                    build_deps,
                    runtime_deps,
                    breaker,
                },
            );
            proptest::collection::vec(package, count)
        })
    }

    /// The packages "p0", "p1", ... and a package "top" that needs all of them to build.
    fn graph_of(packages: &[Package]) -> Graph {
        let list = |numbers: &[usize]| {
            let names: Vec<String> = numbers.iter().map(|n| format!("p{n}")).collect();
            names.join(", ")
        };
        let mut src =
            String::from("let {BuildSpec, Source, ..} = import \"minimal.ncl\" in\nlet rec\n");
        for (n, package) in packages.iter().enumerate() {
            let breaker = match &package.breaker {
                Breaker::None => String::new(),
                Breaker::Prebuilt => format!(
                    "replace_on_cycle = {{name = \"p{n} (prebuilt)\", prebuilt = true, build_deps = \
                     [{{url = \"http://uwu.com/{n}\", sha256 = \"aaaaa{n}\"}} | Source]}} | BuildSpec,"
                ),
                Breaker::Built(deps) => format!(
                    "replace_on_cycle = {{name = \"p{n} (bootstrap)\", build_deps = [{}], \
                     cmd = \"\"}} | BuildSpec,",
                    list(deps)
                ),
            };
            src.push_str(&format!(
                "p{n} = {{name = \"p{n}\", build_deps = [{}], runtime_deps = [{}], cmd = \"\", \
                 {breaker}}} | BuildSpec,\n",
                list(&package.build_deps),
                list(&package.runtime_deps),
            ));
        }
        let all: Vec<usize> = (0..packages.len()).collect();
        src.push_str(&format!(
            "top = {{name = \"top\", build_deps = [{}], cmd = \"\"}} | BuildSpec,\nin\ntop\n",
            list(&all)
        ));
        ingest(src)
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]

        /// Waiting for final builds never makes a plan fail, and a build is only ever given a
        /// cycle-breaker or a first build of a dependency that is in a cycle with it.
        #[test]
        fn only_a_cycle_uses_a_build_that_is_not_final(packages in packages()) {
            let dp = graph_of(&packages);

            // With every spec in one component, nothing waits for a final build.
            let mut without_waiting = ExecPlan::new(&dp);
            for component in without_waiting.components.values_mut() {
                *component = 0;
            }
            let without_waiting: Result<Vec<BuildPhase>, _> = without_waiting.take(100).collect();
            prop_assume!(without_waiting.is_ok());

            let mut planner = ExecPlan::new(&dp);
            let components = planner.components.clone();
            let plan: Result<Vec<BuildPhase>, _> = planner.by_ref().take(100).collect();
            prop_assert!(plan.is_ok(), "{plan:?}");
            prop_assert!(planner.finished());

            for build in plan.unwrap().iter().flat_map(|phase| &phase.builds) {
                for dep in &build.with_deps {
                    let wanted = dep.cycle_breaker().unwrap_or(*dep.bsr());
                    let first_build = matches!(dep, Dep::Built { built_with_breakers: true, .. });
                    if first_build || dep.cycle_breaker().is_some() {
                        prop_assert_eq!(components[&build.spec], components[&wanted]);
                    }
                }
            }
        }
    }
}
