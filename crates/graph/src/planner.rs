use crate::{BinProvider, BuildDep, BuildSpecRef, Graph, SubsetInput, Transitives, transitives};
use nickel_lang_core::term::IndexMap;
use std::{
    collections::{HashMap, HashSet},
    env,
};

/// The status of a build spec / dependency at some moment during planning.
#[derive(Debug, Default, Clone, Ord, PartialOrd, PartialEq, Eq)]
enum BuildState {
    /// The dep has not been built - not available.
    #[default]
    NotBuilt,
    /// The dep has been built using cycle breakers - its available for use but should be
    /// rebuilt.
    BuiltUsingBreakers,
    /// The dep has been built without cycle breakers.
    FullyBuilt,
    /// The dep is available without building, i.e. available in a cache.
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

/// The internal state of a build spec / dependency at some moment during planning.
#[derive(Debug, Default, Clone, PartialEq)]
struct BuildInfo {
    state: BuildState,

    /// The build-spec this build was brought in to break the cycle of,
    /// if any.
    cycle_breaker_of: Option<BuildSpecRef>,

    /// A cycle-breaker declared on this build-spec, if any
    cycle_breaker: Option<BuildSpecRef>,
}

impl BuildInfo {
    /// combines build information into a single instance of [BuildInfo].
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
/// Users should iterate this plan to get the ordering that build specs must be built.
/// When multiple build specs are yielded in one iteration, these builds may be executed in parallel.
#[derive(Debug)]
pub struct ExecPlan<'a, BP: BinProvider> {
    graph: &'a Graph,
    bin_provider: BP,

    // the apex of the build graph - the set of build-specs we want compiled.
    toplevels: Vec<BuildSpecRef>,

    // all build-specs and their state which are relevant to this execution plan.
    // All transitive dependencies of toplevel, along with any cycle-breakers that were included,
    // should be enumerated here.
    builds: IndexMap<BuildSpecRef, BuildInfo>,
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
    // println!(
    //     "{}: {} (cached={})",
    //     path.iter()
    //         .map(|bsr| graph.get(bsr).unwrap().name.clone())
    //         .collect::<Vec<_>>()
    //         .join(","),
    //     graph.get(bsr).unwrap().name,
    //     bin_provider.exists(bsr)
    // );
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

        // We need to build this build-spec. Bring in not only its runtime deps,
        // but its build_deps as well (so we can do da build).
        if !seen_before {
            for dep in build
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
                let result = make_reachable(dep, graph, bin_provider, builds, path);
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

        Self {
            bin_provider,
            graph,
            toplevels,
            builds,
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
                // queried dependency was not in .builds, this can happen for cycle breakers
                // which have not been added in to be reachable. Obviously not built in that case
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

            // If we've already recursed, return early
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
        // println!(
        //     "dfs_iter(): {}, {:?}",
        //     bs.name,
        //     path.iter()
        //         .map(|bsr| g.get(bsr).unwrap().name.clone())
        //         .collect::<Vec<_>>()
        // );

        let mut out: Option<Vec<Vec<BuildSpecRef>>> = None;

        // Look at a node which is a dependency of cursor.
        let mut process = |bsr,
                           seen: &mut HashMap<BuildSpecRef, ()>,
                           out: &mut Option<Vec<Vec<BuildSpecRef>>>| {
            // println!("-process: {}", g.get(bsr).unwrap().name.clone());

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

        // Search through all build deps and runtime deps.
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
        // println!("iteration:");
        // for (candidate, info) in self.builds.iter() {
        //     println!("\t{}: {:?}", self.graph.get(candidate).unwrap().name, info);
        // }

        // (bsr, used_breakers)
        let mut built_this_phase: HashMap<BuildSpecRef, bool> = HashMap::with_capacity(32);
        // (bsr, full_build)
        let mut met: Vec<Build> = Vec::with_capacity(32);

        // Iterate all reachable builds which have not been fully built.
        for (candidate, info) in self.builds.iter().filter_map(|(candidate, info)| {
            if info.state.is_fully_built() {
                None // Ignore fully-built or fetched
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
                    .map(|(bsr, info)| (self.dep_candidate(&bsr, true), info))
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

            // Special case: Prebuilts can form cycles amongst themselves through runtime_deps,
            // and these cycles can lead to situations where its impossible to progress. Fortunately
            // prebuilts don't actually need their runtime_deps at 'build' time, as for a prebuilt
            // that just means download+unpack, so we magically consider a package ready to be built
            // if its a prebuilt.
            if build.is_pure_prebuilt() {
                can_build_full = true;
                deps.clear();
            }

            // Prefer a full build if all the deps have been fully built. If deps are satisfied
            // by cycle breakers, we can do a cycle-breaker build.
            match (can_build_full, can_build_breakers, cycle_breakers_allowed) {
                // All deps are fully satisfied, so we can fully build candidate
                (true, _, _) => {
                    built_this_phase.insert(*candidate, false);
                    met.push(Build::new(*candidate, deps));
                }
                // All deps are satisfied by fully-builts or cycle-breakers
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
                        // We found a new cycle breaker we haven't brought into the fray yet.
                        make_reachable(
                            &cycle_breaker,
                            self.graph,
                            &mut self.bin_provider,
                            &mut self.builds,
                            &mut path,
                        )
                        .unwrap();
                        // self.builds
                        //     .get_mut(&cycle_breaker)
                        //     .unwrap()
                        //     .cycle_breaker_of = Some(**cycle);
                        added_cycle_breaker = true;
                    }
                }
            }
            if !added_cycle_breaker {
                return Some(Err(PlanErr::Cycles(cycles)));
            } else {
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

        // true = all builds without cycle-breakers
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
                    builds: vec![
                        Build {
                            spec: *dp.by_name("top").unwrap(),
                            with_deps: vec![Dep::Built {
                                bsr: *dp.by_name("breaker").unwrap(),
                                cycle_breaker_for: Some(*dp.by_name("self ref").unwrap()),
                                built_with_breakers: false,
                                outputs: None
                            },],
                        },
                        Build {
                            spec: *dp.by_name("self ref").unwrap(),
                            with_deps: vec![Dep::Built {
                                bsr: *dp.by_name("breaker").unwrap(),
                                cycle_breaker_for: Some(*dp.by_name("self ref").unwrap()),
                                built_with_breakers: false,
                                outputs: None
                            },],
                        },
                    ]
                },
                BuildPhase {
                    builds: vec![
                        Build {
                            spec: *dp.by_name("top").unwrap(),
                            with_deps: vec![Dep::Built {
                                bsr: *dp.by_name("self ref").unwrap(),
                                cycle_breaker_for: None,
                                built_with_breakers: true,
                                outputs: None
                            },],
                        },
                        Build {
                            spec: *dp.by_name("self ref").unwrap(),
                            with_deps: vec![Dep::Built {
                                bsr: *dp.by_name("self ref").unwrap(),
                                cycle_breaker_for: None,
                                built_with_breakers: true,
                                outputs: None
                            },],
                        },
                    ]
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

        // BinProvider declares "nested dep" exists, so it shouldn't be part of the build plan
        // true = all builds without cycle-breakers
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

        // BinProvider declares "top" exists, but its runtime dep "dep" is missing so should be built,
        // as well as the transitive runtime dep "nested deeper dep".
        //
        // Theres no interdependency between those two so they could be built in the same cycle, but the
        // current implementation wont consider dep satisfied till its runtime deps are.
        //
        // true = all builds without cycle-breakers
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
        // Pretend that the breaker is in the local cache.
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
                        // We expect this to be Dep::Cached because the breaker
                        // build is in the cache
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

    // ---------------------------------------------------------------------------------------
    // runtime_deps on an inline prebuilt replace_on_cycle spec (a "breaker").
    //
    // These tests pin what the planner of today does with such a list. They answer a question
    // of gominimal/arch#206: "Do runtime_deps in a replace_on_cycle spec work in the tool of
    // today?" The rule the registry proposal wants is another one (arch specs/registry
    // decisions.md D-29 and OQ-63, owner ruling of 2026-11-28; build-specs.md §7): in the build
    // box of a first build, a replace_on_cycle spec brings the closure of its OWN runtime_deps,
    // and not that of its package, and a name in an inline spec means the replace_on_cycle spec
    // of that package.
    //
    // Each test says which of its assertions the planner of D-29 is expected to flip. An
    // implementer of D-29 changes those assertions; the others should hold.
    // ---------------------------------------------------------------------------------------

    /// A cycle of the packages "a" and "b", and a package "c" that needs "a" to build. "a" and
    /// "c" each have an inline prebuilt replace_on_cycle spec. The runtime_deps of package "a"
    /// name "d" and never "c". The two arguments are the Nickel text of the runtime_deps lists
    /// of the two inline specs, so a test chooses what the inline specs name.
    ///
    /// The source goes through the Nickel evaluation of the BuildSpec contract, the decoder and
    /// the loader, as a spec of a package tree does.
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
        let name = |bsr: &BuildSpecRef| dp.get(bsr).unwrap().name.clone();
        let top = *dp.by_name("b").unwrap();
        let plan: Vec<BuildPhase> = ExecPlan::with_toplevels((), dp, &[top])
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

    /// Today: an inline prebuilt replace_on_cycle spec may declare runtime_deps. The contract,
    /// the decoder and the loader accept the list and keep it apart from the list of the
    /// package, and the graph plans to the end.
    ///
    /// D-29 is not expected to flip this test. (Under D-29 the name "c" in the inline spec
    /// means the replace_on_cycle spec of "c", so the first assertion on the list may then
    /// read "c (prebuilt)".)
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

        // The plan ends without an error, and its last phase is the full build of "b".
        let plan = breaker_runtime_deps_plan(&dp);
        assert_eq!(*plan.last().unwrap(), ["b <- a, d", "c <- a, d"]);
    }

    /// Today: the build box of a first build comes from the lists of the PACKAGES. The planner
    /// takes the build_deps of "b" and the closure of their runtime_deps ("a", and "d" from
    /// package "a"), and then puts the replace_on_cycle spec of "a" in the place of "a", one
    /// for one. The runtime_deps of the replace_on_cycle spec bring nothing into the box: "c"
    /// and "c (prebuilt)" are never in it, whatever the inline spec names.
    ///
    /// D-29 / OQ-63 flips this test. Under that rule the first build of "b" gets
    /// "a (prebuilt)" and the closure of ITS list, "c (prebuilt)", and does not get "d".
    #[test]
    fn first_build_box_takes_the_package_runtime_deps_not_the_breaker_runtime_deps() {
        // The inline spec of "a" names: nothing; the package "c"; the replace_on_cycle spec of
        // "c" itself (which is what D-29 says the name "c" means).
        for a_breaker_deps in ["", "c", "c.replace_on_cycle"] {
            let dp = breaker_runtime_deps_graph(a_breaker_deps, "");
            let plan = breaker_runtime_deps_plan(&dp);

            // D-29 flips this to "b <- a (prebuilt) [in place of a], c (prebuilt)" for the
            // two lists that name "c".
            assert_eq!(
                earliest_build_of(&plan, "b"),
                "b <- a (prebuilt) [in place of a], d",
                "inline spec of a has runtime_deps = [{a_breaker_deps}]",
            );
        }
    }

    /// Today: the planner does read the runtime_deps of a replace_on_cycle spec, but only to
    /// find what to build. Package "c" is reachable from "b" through the inline spec of "a"
    /// alone. With the list, the plan builds "c" two times, and no build box of "a" or of "b"
    /// holds it. Without the list, the plan has no "c" at all and each build box of "a" and of
    /// "b" is the same. (Before the fix of the path shadowing in make_reachable, both plans
    /// also brought in the replace_on_cycle specs in their first phase, and the plan with the
    /// list fetched "c (prebuilt)", which no box used. The boxes are the same either way.)
    ///
    /// D-29 / OQ-63 flips the first plan. Under that rule the name "c" in the inline spec means
    /// "c (prebuilt)", so the package "c" is not built for it, and "c (prebuilt)" is in the box
    /// of the first build of "b" in the place of "d".
    #[test]
    fn breaker_runtime_deps_add_builds_to_the_plan_but_nothing_to_a_build_box() {
        let with_list = breaker_runtime_deps_plan(&breaker_runtime_deps_graph("c", ""));
        assert_eq!(
            with_list,
            vec![
                vec!["d <- (nothing)"],
                vec!["a (prebuilt) <- (nothing)"],
                vec![
                    "b <- a (prebuilt) [in place of a], d",
                    "c <- a (prebuilt) [in place of a], d",
                ],
                vec!["a <- b [first build], d"],
                vec!["b <- a, d", "c <- a, d"],
            ],
        );

        let without_list = breaker_runtime_deps_plan(&breaker_runtime_deps_graph("", ""));
        assert_eq!(
            without_list,
            vec![
                vec!["d <- (nothing)"],
                vec!["a (prebuilt) <- (nothing)"],
                vec!["b <- a (prebuilt) [in place of a], d"],
                vec!["a <- b [first build], d"],
                vec!["b <- a, d"],
            ],
        );
    }

    /// Today: a loop of inline prebuilt specs through runtime_deps plans to the end. A prebuilt
    /// is ready at once and its box is empty, so the loop cannot block. The loop is written in
    /// the two ways a package tree can write it: each inline spec names the PACKAGE of the
    /// other (as gominimal/pkgs writes a list today), and each inline spec names the inline
    /// spec of the other.
    ///
    /// D-29 is not expected to make either loop an error: build-specs.md §7 hashes such a loop
    /// as one unit. It flips the boxes of the first builds, as in the tests above, and with the
    /// first way of writing it the plan no longer builds "c".
    #[test]
    fn loop_of_prebuilt_breakers_through_runtime_deps_plans_to_the_end() {
        // "a (prebuilt)" -> package "c" (-> "c (prebuilt)") -> package "a" (-> "a (prebuilt)").
        //
        // Since the fix of the path shadowing in make_reachable, "c (prebuilt)" never enters
        // this plan: nothing is a cycle through "c", so this half no longer plans the loop of
        // prebuilts. The second half does.
        let by_package = breaker_runtime_deps_plan(&breaker_runtime_deps_graph("c", "a"));
        assert_eq!(
            by_package,
            vec![
                vec!["d <- (nothing)"],
                vec!["a (prebuilt) <- (nothing)"],
                vec![
                    "b <- a (prebuilt) [in place of a], d",
                    "c <- a (prebuilt) [in place of a], d",
                ],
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
                vec!["d <- (nothing)"],
                vec!["a (prebuilt) <- (nothing)", "c (prebuilt) <- (nothing)"],
                vec!["b <- a (prebuilt) [in place of a], d"],
                vec!["a <- b [first build], d"],
                vec!["b <- a, d"],
            ],
        );
    }

    /// Today: the runtime_deps of a replace_on_cycle spec are in the spec hash of each spec
    /// that reaches it. A change to the list of the inline spec of "a" changes the hash of "a"
    /// and of its dependent "b", and so does a change one step further, to the list of the
    /// inline spec of "c". The hash of "d", which reaches neither, stays.
    ///
    /// D-29 is not expected to flip this test: the lists stay in the hash (decisions.md, the
    /// conditions of epoch 1: "a later change to a list changes each hash"). The encoding of a
    /// cycle is the business of gominimal/minimal#1305, and this test pins no hash value.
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

    // ---------------------------------------------------------------------------------------
    // EXPERIMENT (draft PR, not for merge): which replace_on_cycle specs make_reachable brings
    // into a plan, cycle or not.
    //
    // Before the fix in make_reachable, in the branch for a spec that is not cached, the loop
    // over build_deps and runtime_deps pushed the CHILD onto `path` before it recursed into
    // the child. The child then found itself in `path`, so its "We've found a cycle!" check
    // was true for every uncached child reached from an uncached parent, and its
    // replace_on_cycle spec was brought in whether a cycle existed or not. The branch for a
    // cached spec pushed the parent, and with the fix both branches push the parent.
    //
    // Each test prints one line that starts with "SHADOW-EXP" (the nextest ci profile shows
    // the output of these tests) and asserts the plan with the fix:
    //   breakers       replace_on_cycle specs in the plan when it ends
    //   eager_breakers replace_on_cycle specs make_reachable brought in, before the first phase
    //   used           replace_on_cycle specs that stand in for a package in some build box
    //   builds         builds in all phases (a prebuilt that is not cached is a build)
    //   first_builds   builds with a replace_on_cycle spec in the box (!Build::full_build)
    //   built_on_first builds with a dependency that was itself built with breakers
    //   extras         per first build: packages in the box beyond what the rule of D-29
    //                  (gominimal/arch decisions.md, OQ-63) gives it, as min..max
    // ---------------------------------------------------------------------------------------

    /// A package of an experiment fixture: its name, build_deps, runtime_deps, and the
    /// runtime_deps of its inline prebuilt replace_on_cycle spec (None: it has no such spec).
    type ShadowPkg = (
        &'static str,
        &'static [&'static str],
        &'static [&'static str],
        Option<&'static [&'static str]>,
    );

    /// Writes the fixture as Nickel and loads it as a package tree is loaded. The last
    /// package is the value of the file. A replace_on_cycle spec is named "<package>
    /// (prebuilt)".
    fn shadow_graph(pkgs: &[ShadowPkg]) -> Graph {
        let ident = |name: &str| name.replace('-', "_");
        let list = |names: &[&str]| {
            names
                .iter()
                .map(|name| ident(name))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let mut src =
            String::from("let {BuildSpec, Source, ..} = import \"minimal.ncl\" in\nlet rec\n");
        for (name, build_deps, runtime_deps, breaker) in pkgs {
            let breaker = match breaker {
                Some(deps) => format!(
                    "replace_on_cycle = {{ name = \"{name} (prebuilt)\", prebuilt = true, build_deps = [{{ url = \"http://uwu.com/{name}\", sha256 = \"aaaaaa\" }} | Source], runtime_deps = [{}] }} | BuildSpec,",
                    list(deps)
                ),
                None => String::new(),
            };
            src.push_str(&format!(
                "{} = {{ name = \"{name}\", build_deps = [{}], runtime_deps = [{}], cmd = \"\", {breaker} }} | BuildSpec,\n",
                ident(name),
                list(build_deps),
                list(runtime_deps),
            ));
        }
        src.push_str(&format!("in {}\n", ident(pkgs.last().unwrap().0)));

        let layer = Layer::new_for_test(src).unwrap_or_else(|e| {
            e.report_to_stderr();
            panic!("spec parsing failed");
        });
        Graph::new().ingest(layer).unwrap()
    }

    /// What one plan of an experiment fixture did.
    struct ShadowRun {
        eager_breakers: usize,
        breakers: usize,
        used: usize,
        builds: usize,
        first_builds: usize,
        built_on_first: usize,
        extras: Vec<usize>,
        /// The plan rendered as breaker_runtime_deps_plan renders it, or the planning error.
        plan: Result<Vec<Vec<String>>, String>,
    }

    /// OQ-63: how many packages the box of a first build holds beyond what the rule of D-29
    /// gives it. Under that rule a package that stands in as its replace_on_cycle spec brings
    /// the closure of that spec's own runtime_deps, a name in such a list means the
    /// replace_on_cycle spec of that package when it has one, and a package that was really
    /// built brings its own runtime_deps.
    fn oq63_extras(dp: &Graph, build: &Build) -> usize {
        let stands_in: HashSet<BuildSpecRef> = build
            .with_deps
            .iter()
            .filter_map(|dep| *dep.cycle_breaker())
            .collect();
        let in_box: HashSet<BuildSpecRef> = build
            .with_deps
            .iter()
            .map(|dep| dep.cycle_breaker().unwrap_or(*dep.bsr()))
            .collect();
        let mut rule: HashSet<BuildSpecRef> = HashSet::new();
        let mut todo: Vec<(BuildSpecRef, bool)> = dp
            .get(&build.spec)
            .unwrap()
            .build_deps
            .iter()
            .filter_map(|dep| match dep {
                BuildDep::Build(bsr) | BuildDep::Subset(SubsetInput { from: bsr, .. }) => {
                    Some((*bsr, false))
                }
                _ => None,
            })
            .collect();
        while let Some((pkg, via_breaker)) = todo.pop() {
            if !rule.insert(pkg) {
                continue;
            }
            let spec = dp.get(&pkg).unwrap();
            let breaker = spec
                .replace_on_cycle
                .filter(|_| via_breaker || stands_in.contains(&pkg));
            let lists = breaker.map(|b| dp.get(&b).unwrap()).unwrap_or(spec);
            todo.extend(
                lists
                    .runtime_deps
                    .iter()
                    .map(|dep| (*dep.bsr(), breaker.is_some())),
            );
        }
        in_box.difference(&rule).count()
    }

    /// Plans `top` with the given specs in the cache, prints the SHADOW-EXP line of `case`,
    /// and returns what the plan did.
    fn shadow_run(case: &str, dp: &Graph, top: &str, cached: &[BuildSpecRef]) -> ShadowRun {
        let name = |bsr: &BuildSpecRef| dp.get(bsr).unwrap().name.clone();
        let breaker_specs: HashSet<BuildSpecRef> = dp
            .iter()
            .filter_map(|(_, spec)| spec.replace_on_cycle)
            .collect();
        let count_breakers = |builds: &IndexMap<BuildSpecRef, BuildInfo>| {
            builds
                .keys()
                .filter(|bsr| breaker_specs.contains(bsr))
                .count()
        };

        let bp: BinProviderFake = cached
            .iter()
            .map(|bsr| (*bsr, ()))
            .collect::<HashMap<_, _>>()
            .into();
        let top = *dp.by_name(top).unwrap();
        let mut plan = ExecPlan::with_toplevels(bp, dp, &[top]);
        let eager_breakers = count_breakers(&plan.builds);
        let phases: Result<Vec<BuildPhase>, PlanErr> = plan.by_ref().collect();
        let breakers = count_breakers(&plan.builds);

        let all: Vec<&Build> = phases
            .iter()
            .flatten()
            .flat_map(|phase| &phase.builds)
            .collect();
        let used = all
            .iter()
            .flat_map(|build| &build.with_deps)
            .filter(|dep| dep.cycle_breaker().is_some())
            .map(|dep| *dep.bsr())
            .collect::<HashSet<_>>()
            .len();
        let first: Vec<&&Build> = all.iter().filter(|build| !build.full_build()).collect();
        let built_on_first = all
            .iter()
            .filter(|build| {
                build.with_deps.iter().any(|dep| {
                    matches!(
                        dep,
                        Dep::Built {
                            built_with_breakers: true,
                            ..
                        }
                    )
                })
            })
            .count();
        let extras: Vec<usize> = first.iter().map(|build| oq63_extras(dp, build)).collect();
        let builds = all.len();
        let first_builds = first.len();

        let plan = phases
            .map(|phases| {
                phases
                    .iter()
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
            })
            .map_err(|e| e.to_string());

        let run = ShadowRun {
            eager_breakers,
            breakers,
            used,
            builds,
            first_builds,
            built_on_first,
            extras,
            plan,
        };
        let extras = match (run.extras.iter().min(), run.extras.iter().max()) {
            (Some(min), Some(max)) => format!("{min}..{max}"),
            _ => "-".to_string(),
        };
        let result = match &run.plan {
            Ok(phases) => format!("ok phases={}", phases.len()),
            Err(e) => format!("error {e}"),
        };
        eprintln!(
            "SHADOW-EXP {case} breakers={} builds={} first_builds={} eager_breakers={} used={} built_on_first={} extras={extras} result={result}",
            run.breakers,
            run.builds,
            run.first_builds,
            run.eager_breakers,
            run.used,
            run.built_on_first,
        );
        if let Ok(phases) = &run.plan {
            for (i, phase) in phases.iter().enumerate() {
                eprintln!("SHADOW-EXP-PLAN {case} phase {i}: {}", phase.join(" | "));
            }
        }
        run
    }

    /// No cycle: "p" needs "c", and "c" has a replace_on_cycle spec.
    const SHADOW_ACYCLIC: &[ShadowPkg] = &[("c", &[], &[], Some(&[])), ("p", &["c"], &[], None)];

    /// No cycle, one level deeper: "top" -> "x" -> "y", and "y" has a replace_on_cycle spec.
    const SHADOW_CHAIN3: &[ShadowPkg] = &[
        ("y", &[], &[], Some(&[])),
        ("x", &["y"], &[], None),
        ("top", &["x"], &[], None),
    ];

    /// No cycle: "top" -> "x" -> "y" -> "z", and "y" has a replace_on_cycle spec. "y" cannot
    /// build in the first phase, so its replace_on_cycle spec is ready before it.
    const SHADOW_CHAIN4: &[ShadowPkg] = &[
        ("z", &[], &[], None),
        ("y", &["z"], &[], Some(&[])),
        ("x", &["y"], &[], None),
        ("top", &["x"], &[], None),
    ];

    /// A real cycle: "a" <-> "b", each with a replace_on_cycle spec, and "t" needs "a".
    const SHADOW_TWO_CYCLE: &[ShadowPkg] = &[
        ("a", &["b"], &[], Some(&[])),
        ("b", &["a"], &[], Some(&[])),
        ("t", &["a"], &[], None),
    ];

    #[test]
    fn shadow_exp_acyclic_child_with_breaker() {
        let dp = shadow_graph(SHADOW_ACYCLIC);
        let run = shadow_run("acyclic", &dp, "p", &[]);

        // With the fix: no cycle, no replace_on_cycle spec.
        assert_eq!(run.eager_breakers, 0);
        assert_eq!(run.used, 0);
        assert_eq!(
            run.plan.unwrap(),
            vec![vec!["c <- (nothing)"], vec!["p <- c"]],
        );
    }

    #[test]
    fn shadow_exp_chain3_no_cycle() {
        let dp = shadow_graph(SHADOW_CHAIN3);
        let run = shadow_run("chain3", &dp, "top", &[]);

        // With the fix: no cycle, no replace_on_cycle spec.
        assert_eq!(run.eager_breakers, 0);
        assert_eq!(run.used, 0);
        assert_eq!(
            run.plan.unwrap(),
            vec![vec!["y <- (nothing)"], vec!["x <- y"], vec!["top <- x"]],
        );
    }

    #[test]
    fn shadow_exp_chain4_no_cycle() {
        let dp = shadow_graph(SHADOW_CHAIN4);
        let run = shadow_run("chain4", &dp, "top", &[]);

        // Before the fix: the replace_on_cycle spec of "y" was ready one phase before "y", so
        // "x" got a first build with it in the place of "y", and "top" was built once, on that
        // first build of "x". No cycle exists.
        //
        // With the fix: no replace_on_cycle spec, no first build, and four plain builds.
        assert_eq!(run.eager_breakers, 0);
        assert_eq!(run.used, 0);
        assert_eq!(run.first_builds, 0);
        assert_eq!(run.built_on_first, 0);
        assert_eq!(
            run.plan.unwrap(),
            vec![
                vec!["z <- (nothing)"],
                vec!["y <- z"],
                vec!["x <- y"],
                vec!["top <- x"],
            ],
        );
    }

    #[test]
    fn shadow_exp_chain4_no_cycle_breaker_cached() {
        let dp = shadow_graph(SHADOW_CHAIN4);
        let cached = [*dp.by_name("y (prebuilt)").unwrap()];
        let run = shadow_run("chain4-breaker-cached", &dp, "top", &cached);

        // Today: with the replace_on_cycle spec of "y" in the cache, dep_candidate takes it in
        // the place of "y" whether make_reachable brought it in or not, so "x" gets a first
        // build in the first phase. "top" is then built on that first build of "x", and the
        // plan ends without a second build of "x": finished() looks only at the top-levels
        // and their runtime_deps, and "x" is a build_dep.
        //
        // With the fix: make_reachable no longer brings it in, and the plan is the same.
        assert_eq!(run.eager_breakers, 0);
        assert_eq!(run.used, 1);
        assert_eq!(run.first_builds, 1);
        assert_eq!(
            run.plan.unwrap(),
            vec![
                vec!["x <- y (prebuilt) [in place of y]", "z <- (nothing)"],
                vec!["top <- x [first build]", "y <- z"],
            ],
        );
    }

    #[test]
    fn shadow_exp_two_cycle() {
        let dp = shadow_graph(SHADOW_TWO_CYCLE);
        let run = shadow_run("two-cycle", &dp, "t", &[]);

        // With the fix: only the replace_on_cycle spec of "a", where the walk from "t" closes
        // the cycle, is brought in. "a" is built once, on the first build of "b"; "b" and "t"
        // are built two times, and the plan takes one phase more.
        assert_eq!(run.eager_breakers, 1);
        assert_eq!(
            run.plan.unwrap(),
            vec![
                vec!["a (prebuilt) <- (nothing)"],
                vec![
                    "b <- a (prebuilt) [in place of a]",
                    "t <- a (prebuilt) [in place of a]",
                ],
                vec!["a <- b [first build]"],
                vec!["b <- a", "t <- a"],
            ],
        );
    }

    /// An approximation of the bootstrap cycle of gominimal/pkgs at origin/main of
    /// 2026-12-02: the 29 packages with a replace_on_cycle spec and the 20 packages they reach,
    /// with the names in build_deps and runtime_deps read from the text of each build.ncl
    /// (outputs and subsets dropped, both arms of an arch match kept), and the runtime_deps of
    /// each inline replace_on_cycle spec. "leaf" needs the 29.
    const SHADOW_BOOTSTRAP: &[ShadowPkg] = &[
        (
            "acl",
            &[
                "bash-bootstrap",
                "binutils",
                "coreutils",
                "gawk-bootstrap",
                "gcc",
                "grep",
                "make",
                "linux_headers",
                "sed",
            ],
            &["attr", "glibc"],
            Some(&[]),
        ),
        (
            "attr",
            &[
                "bash-bootstrap",
                "binutils",
                "coreutils",
                "gawk-bootstrap",
                "gcc",
                "glibc",
                "grep",
                "make",
                "linux_headers",
                "sed",
            ],
            &["glibc"],
            Some(&[]),
        ),
        (
            "bash-bootstrap",
            &[
                "bash-bootstrap",
                "coreutils",
                "gawk-bootstrap",
                "grep",
                "make",
                "sed",
                "binutils",
                "gcc",
                "linux_headers",
            ],
            &["glibc"],
            Some(&["glibc"]),
        ),
        (
            "binutils",
            &[
                "bash-bootstrap",
                "coreutils",
                "diffutils",
                "gawk-bootstrap",
                "grep",
                "make",
                "perl",
                "sed",
                "binutils",
                "gcc",
                "linux_headers",
            ],
            &["glibc", "zlib", "gcc"],
            Some(&["zlib"]),
        ),
        (
            "bison",
            &["base", "make", "flex", "m4", "patch", "toolchain"],
            &["bash", "glibc"],
            Some(&[]),
        ),
        (
            "bzip2",
            &["base-bootstrap", "make", "patch", "toolchain"],
            &["glibc"],
            Some(&[]),
        ),
        (
            "coreutils",
            &[
                "bash-bootstrap",
                "bzip2",
                "coreutils",
                "diffutils",
                "file",
                "findutils",
                "gawk-bootstrap",
                "grep",
                "gzip",
                "make",
                "perl",
                "sed",
                "tar",
                "xz",
                "binutils",
                "gcc",
                "glibc",
                "linux_headers",
                "attr",
                "libcap",
            ],
            &["acl", "glibc", "gmp", "libcap"],
            Some(&["acl", "glibc", "gmp", "libcap"]),
        ),
        (
            "diffutils",
            &[
                "bash-bootstrap",
                "binutils",
                "coreutils",
                "diffutils",
                "gawk-bootstrap",
                "gcc",
                "glibc",
                "grep",
                "make",
                "linux_headers",
                "sed",
                "tar",
            ],
            &["glibc"],
            Some(&[]),
        ),
        (
            "file",
            &[
                "bash-bootstrap",
                "tar",
                "make",
                "sed",
                "gawk-bootstrap",
                "grep",
                "coreutils",
                "toolchain",
                "bzip2",
            ],
            &["glibc", "lz4", "xz", "zlib", "zstd", "bzip2"],
            Some(&[]),
        ),
        (
            "findutils",
            &[
                "bash-bootstrap",
                "binutils",
                "coreutils",
                "diffutils",
                "gawk-bootstrap",
                "gcc",
                "glibc",
                "grep",
                "make",
                "linux_headers",
                "sed",
                "tar",
            ],
            &["glibc"],
            Some(&[]),
        ),
        (
            "gawk-bootstrap",
            &["base-bootstrap", "make", "toolchain"],
            &["glibc", "mpfr"],
            Some(&[]),
        ),
        (
            "gcc",
            &[
                "bash-bootstrap",
                "bzip2",
                "coreutils",
                "diffutils",
                "file",
                "findutils",
                "gawk-bootstrap",
                "grep",
                "gzip",
                "make",
                "perl",
                "sed",
                "tar",
                "xz",
                "binutils",
                "gcc",
                "glibc",
                "linux_headers",
                "gmp",
                "mpc",
                "mpfr",
                "zlib",
                "zstd",
            ],
            &["gmp", "mpc", "mpfr", "zlib", "zstd"],
            Some(&["gmp", "mpc", "mpfr", "zlib", "zstd"]),
        ),
        (
            "glibc",
            &[
                "bash",
                "bzip2",
                "coreutils",
                "diffutils",
                "file",
                "findutils",
                "gawk",
                "grep",
                "gzip",
                "make",
                "perl",
                "sed",
                "tar",
                "xz",
                "binutils",
                "gcc",
                "glibc",
                "linux_headers",
                "bison",
                "m4",
                "patch",
                "python",
            ],
            &[],
            Some(&[]),
        ),
        (
            "gmp",
            &[
                "bash-bootstrap",
                "bzip2",
                "coreutils",
                "diffutils",
                "file",
                "findutils",
                "gawk-bootstrap",
                "grep",
                "gzip",
                "make",
                "perl",
                "sed",
                "tar",
                "xz",
                "binutils",
                "gcc",
                "linux_headers",
                "m4",
            ],
            &["glibc", "gcc"],
            Some(&[]),
        ),
        (
            "grep",
            &[
                "bash-bootstrap",
                "bzip2",
                "coreutils",
                "diffutils",
                "file",
                "findutils",
                "gawk-bootstrap",
                "grep",
                "gzip",
                "make",
                "perl",
                "sed",
                "tar",
                "xz",
                "binutils",
                "gcc",
                "linux_headers",
            ],
            &["pcre2", "glibc"],
            Some(&["pcre2"]),
        ),
        (
            "gzip",
            &["base-bootstrap", "make", "toolchain"],
            &["glibc"],
            Some(&[]),
        ),
        (
            "libcap",
            &[
                "bash-bootstrap",
                "diffutils",
                "grep",
                "make",
                "sed",
                "linux_headers",
                "coreutils",
                "toolchain",
            ],
            &["glibc"],
            Some(&[]),
        ),
        (
            "linux_headers",
            &[
                "bash-bootstrap",
                "coreutils",
                "findutils",
                "grep",
                "make",
                "sed",
                "tar",
                "xz",
                "binutils",
                "gcc",
                "glibc",
                "linux_headers",
            ],
            &[],
            Some(&[]),
        ),
        (
            "lz4",
            &[
                "bash-bootstrap",
                "tar",
                "make",
                "sed",
                "grep",
                "coreutils",
                "diffutils",
                "findutils",
                "toolchain",
            ],
            &["glibc"],
            Some(&[]),
        ),
        (
            "m4",
            &["base-bootstrap", "make", "toolchain"],
            &["glibc"],
            Some(&[]),
        ),
        (
            "make",
            &[
                "bash-bootstrap",
                "bzip2",
                "coreutils",
                "diffutils",
                "file",
                "findutils",
                "gawk-bootstrap",
                "grep",
                "gzip",
                "make",
                "perl",
                "sed",
                "tar",
                "xz",
                "binutils",
                "gcc",
                "linux_headers",
            ],
            &["glibc"],
            Some(&[]),
        ),
        (
            "mpc",
            &[
                "bash-bootstrap",
                "bzip2",
                "coreutils",
                "diffutils",
                "file",
                "findutils",
                "gawk-bootstrap",
                "grep",
                "gzip",
                "make",
                "perl",
                "sed",
                "tar",
                "xz",
                "binutils",
                "gcc",
                "glibc",
                "linux_headers",
            ],
            &["glibc", "gmp", "mpfr"],
            Some(&[]),
        ),
        (
            "mpfr",
            &[
                "bash-bootstrap",
                "bzip2",
                "coreutils",
                "diffutils",
                "file",
                "findutils",
                "gawk-bootstrap",
                "grep",
                "gzip",
                "make",
                "perl",
                "sed",
                "tar",
                "xz",
                "binutils",
                "gcc",
                "glibc",
                "linux_headers",
                "m4",
            ],
            &["glibc", "gmp"],
            Some(&[]),
        ),
        (
            "pcre2",
            &[
                "bash-bootstrap",
                "bzip2",
                "coreutils",
                "diffutils",
                "file",
                "findutils",
                "gawk-bootstrap",
                "grep",
                "gzip",
                "make",
                "perl",
                "sed",
                "tar",
                "xz",
                "binutils",
                "gcc",
                "linux_headers",
                "zlib",
            ],
            &["glibc", "bzip2", "zlib"],
            Some(&[]),
        ),
        (
            "sed",
            &[
                "acl",
                "bash-bootstrap",
                "binutils",
                "coreutils",
                "findutils",
                "gawk-bootstrap",
                "gcc",
                "glibc",
                "grep",
                "linux_headers",
                "make",
                "sed",
                "tar",
            ],
            &["acl"],
            Some(&[]),
        ),
        (
            "tar",
            &["base-bootstrap", "make", "patch", "toolchain"],
            &["acl", "glibc", "gzip", "xz"],
            Some(&["acl", "glibc", "gzip", "xz"]),
        ),
        (
            "xz",
            &["base-bootstrap", "make", "toolchain"],
            &["glibc"],
            Some(&[]),
        ),
        (
            "zlib",
            &[
                "bash-bootstrap",
                "make",
                "sed",
                "tar",
                "coreutils",
                "toolchain",
            ],
            &["glibc"],
            Some(&[]),
        ),
        (
            "zstd",
            &[
                "bash-bootstrap",
                "coreutils",
                "diffutils",
                "file",
                "sed",
                "grep",
                "make",
                "binutils",
                "gcc",
                "linux_headers",
                "zlib",
            ],
            &["glibc", "lz4", "xz", "zlib"],
            Some(&[]),
        ),
        (
            "perl",
            &[
                "bash-bootstrap",
                "bzip2",
                "coreutils",
                "diffutils",
                "file",
                "findutils",
                "gawk-bootstrap",
                "grep",
                "gzip",
                "make",
                "sed",
                "tar",
                "xz",
                "binutils",
                "gcc",
                "linux_headers",
            ],
            &["glibc", "zlib"],
            None,
        ),
        (
            "base",
            &[],
            &[
                "bash",
                "bzip2",
                "coreutils",
                "diffutils",
                "file",
                "findutils",
                "gawk",
                "grep",
                "gzip",
                "os-release",
                "sed",
                "tar",
                "tzdata",
                "xz",
            ],
            None,
        ),
        (
            "flex",
            &["base-bootstrap", "m4", "make", "toolchain"],
            &["glibc"],
            None,
        ),
        ("patch", &["base", "make", "toolchain"], &["attr"], None),
        (
            "toolchain",
            &[],
            &["binutils", "gcc", "glibc", "linux_headers"],
            None,
        ),
        (
            "bash",
            &[
                "bash-bootstrap",
                "coreutils",
                "gawk",
                "grep",
                "make",
                "sed",
                "binutils",
                "gcc",
                "linux_headers",
            ],
            &["glibc", "ncurses", "readline"],
            None,
        ),
        (
            "base-bootstrap",
            &[],
            &[
                "bash-bootstrap",
                "bzip2",
                "coreutils",
                "diffutils",
                "file",
                "findutils",
                "gawk-bootstrap",
                "grep",
                "gzip",
                "sed",
                "tar",
                "xz",
            ],
            None,
        ),
        (
            "gawk",
            &["base-bootstrap", "make", "toolchain"],
            &["glibc", "mpfr", "readline"],
            None,
        ),
        (
            "python",
            &[
                "base",
                "make",
                "gdbm",
                "ncurses",
                "pkgconf",
                "sqlite",
                "patch",
                "toolchain",
                "util-linux",
            ],
            &[
                "bash",
                "libffi",
                "expat",
                "openssl",
                "glibc",
                "zlib",
                "bzip2",
                "util-linux",
                "xz",
            ],
            None,
        ),
        ("os-release", &["bash-bootstrap", "coreutils"], &[], None),
        (
            "tzdata",
            &["bash-bootstrap", "coreutils", "glibc"],
            &[],
            None,
        ),
        (
            "ncurses",
            &["base-bootstrap", "make", "toolchain"],
            &["attr", "gcc"],
            None,
        ),
        (
            "readline",
            &["base-bootstrap", "make", "toolchain"],
            &["ncurses"],
            None,
        ),
        (
            "gdbm",
            &["base-bootstrap", "make", "toolchain"],
            &["glibc"],
            None,
        ),
        (
            "pkgconf",
            &["base-bootstrap", "make", "toolchain"],
            &["glibc"],
            None,
        ),
        (
            "sqlite",
            &["base-bootstrap", "make", "patch", "toolchain"],
            &["glibc", "zlib"],
            None,
        ),
        (
            "util-linux",
            &["base-bootstrap", "make", "toolchain"],
            &["glibc"],
            None,
        ),
        (
            "libffi",
            &["base-bootstrap", "make", "toolchain"],
            &["glibc"],
            None,
        ),
        (
            "expat",
            &["base-bootstrap", "make", "toolchain"],
            &["glibc"],
            None,
        ),
        (
            "openssl",
            &["base-bootstrap", "perl", "make", "toolchain"],
            &["glibc"],
            None,
        ),
        (
            "leaf",
            &[
                "acl",
                "attr",
                "bash-bootstrap",
                "binutils",
                "bison",
                "bzip2",
                "coreutils",
                "diffutils",
                "file",
                "findutils",
                "gawk-bootstrap",
                "gcc",
                "glibc",
                "gmp",
                "grep",
                "gzip",
                "libcap",
                "linux_headers",
                "lz4",
                "m4",
                "make",
                "mpc",
                "mpfr",
                "pcre2",
                "sed",
                "tar",
                "xz",
                "zlib",
                "zstd",
            ],
            &[],
            None,
        ),
    ];

    /// The fixture's specs reach each other in deep recursion, so its load and plans run on
    /// a thread with a large stack, as the evaluation of a package tree does
    /// (EVALUATION_STACK in crates/minimal/src/cmd/boxes/build_boxes.rs).
    #[test]
    fn shadow_exp_bootstrap_fixture() {
        std::thread::Builder::new()
            .stack_size(128 * 1024 * 1024)
            .spawn(shadow_exp_bootstrap_fixture_body)
            .unwrap()
            .join()
            .unwrap();
    }

    fn shadow_exp_bootstrap_fixture_body() {
        let dp = shadow_graph(SHADOW_BOOTSTRAP);
        let pkgs: Vec<BuildSpecRef> = SHADOW_BOOTSTRAP
            .iter()
            .filter(|pkg| pkg.0 != "leaf")
            .map(|pkg| *dp.by_name(pkg.0).unwrap())
            .collect();
        let breakers: Vec<BuildSpecRef> = dp
            .iter()
            .filter_map(|(_, spec)| spec.replace_on_cycle)
            .collect();
        assert_eq!(pkgs.len(), 49);
        assert_eq!(breakers.len(), 29);

        // Nothing cached. With the fix make_reachable brings in 19 of the 29, and the other 10
        // come in through the cycles that next() finds when no build is ready. The plan must
        // still finish: a cycle whose two ends have no replace_on_cycle spec would end it in
        // PlanErr::Cycles, which the eager pull before the fix never reached.
        let cold = shadow_run("bootstrap-cold", &dp, "leaf", &[]);
        assert_eq!(cold.eager_breakers, 19);
        assert!(cold.plan.is_ok(), "bootstrap-cold: {:?}", cold.plan);
        assert_eq!(cold.breakers, 29);
        assert_eq!(cold.used, 29);

        // Only the 29 replace_on_cycle specs cached.
        let seeds = shadow_run("bootstrap-cold-seeds-cached", &dp, "leaf", &breakers);
        assert_eq!(seeds.eager_breakers, 19);
        assert!(
            seeds.plan.is_ok(),
            "bootstrap-cold-seeds-cached: {:?}",
            seeds.plan
        );
        assert_eq!(seeds.used, 29);

        // With the fix, the replace_on_cycle spec of the one package that is not cached is
        // brought in only when that package reaches itself through the cached packages.
        let reaches_itself = [
            "acl",
            "bash-bootstrap",
            "binutils",
            "bzip2",
            "coreutils",
            "diffutils",
            "gawk-bootstrap",
            "gcc",
            "glibc",
            "gmp",
            "grep",
            "gzip",
            "linux_headers",
            "make",
            "mpfr",
            "sed",
            "tar",
            "xz",
            "zlib",
            "zstd",
        ];

        // Everything cached but one package with a replace_on_cycle spec.
        for (name, ..) in SHADOW_BOOTSTRAP.iter().filter(|pkg| pkg.3.is_some()) {
            let expected = usize::from(reaches_itself.contains(name));
            let missing = *dp.by_name(name).unwrap();
            let rest: Vec<BuildSpecRef> = pkgs.iter().copied().filter(|b| *b != missing).collect();
            let run = shadow_run(&format!("bootstrap-all-but-{name}"), &dp, "leaf", &rest);
            assert_eq!(run.eager_breakers, expected, "{name}");
            assert!(run.plan.is_ok(), "bootstrap-all-but-{name}: {:?}", run.plan);

            let with_seeds: Vec<BuildSpecRef> = rest.iter().chain(&breakers).copied().collect();
            let run = shadow_run(
                &format!("bootstrap-all-but-{name}-seeds-cached"),
                &dp,
                "leaf",
                &with_seeds,
            );
            assert_eq!(run.eager_breakers, expected, "{name}");
            assert!(
                run.plan.is_ok(),
                "bootstrap-all-but-{name}-seeds-cached: {:?}",
                run.plan
            );
        }
    }
}
