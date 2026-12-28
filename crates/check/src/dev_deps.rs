use std::path::Path;

use super::Error;
use crate::{CheckCtx, CheckResult, CheckVerdict};
use decode::AttrValue;
use graph::Graph;
use ot::OpTracker;
use tokio::sync::RwLockReadGuard;

const CHECK: &str = "dev deps exist";

/// Validates that each name in a package's `attrs.dev_deps` is a package. The names are not edges
/// of the graph, so loading it does not catch one that is wrong.
pub(crate) struct DevDepsExist;

impl crate::GraphBasedChecker for DevDepsExist {
    async fn check(
        self,
        ctx: &CheckCtx,
        pkg: String,
        _package_dir: &Path,
        graph: RwLockReadGuard<'_, Graph>,
        _ot: Option<OpTracker>,
    ) -> Result<CheckResult, Error> {
        let mut result = CheckResult {
            verdict: CheckVerdict::Skip,
            check: CHECK.into(),
            err: vec![],
        };
        if ctx.skip_checkers.iter().any(|c| c == CHECK) {
            return Ok(result);
        }
        let Some(bsr) = graph.by_name(&pkg) else {
            return Ok(result);
        };
        let build = graph.get(bsr).unwrap();

        result.verdict = CheckVerdict::Pass;
        let Some(AttrValue::List(names)) = build.attrs.get("dev_deps") else {
            return Ok(result);
        };
        for name in names {
            if let AttrValue::String(name, _) = name
                && graph.by_name(name).is_none()
            {
                result.verdict = CheckVerdict::Fail;
                result
                    .err
                    .push(format!("dev_deps names '{name}', which is not a package"));
            }
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::GraphBasedChecker;
    use lcache::Cache;
    use tokio::sync::RwLock;

    /// Checks package `p`, whose `dev_deps` is `dev_deps`, in a graph that also holds `tool`.
    async fn check(dev_deps: &str) -> CheckResult {
        let stdlib = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../stdlib/minimal-ncl")
            .canonicalize()
            .expect("the stdlib crate ships minimal-ncl");
        let layer = decode::Layer::new_for_test_with(
            format!(
                "let {{ BuildSpec, .. }} = import \"minimal.ncl\" in\n\
                 let tool = {{ name = \"tool\", build_deps = [], cmd = \"\" }} | BuildSpec in\n\
                 {{ name = \"p\", build_deps = [tool], cmd = \"\", \
                 attrs.dev_deps = {dev_deps} }} | BuildSpec\n"
            ),
            &decode::LoadOptions {
                minimal_lib_path: stdlib.clone(),
                from: common::SpecOrigin::Inline,
                target: common::Target::default(),
                params: None,
                confine_to: None,
            },
        )
        .expect("parse the packages");
        let graph = RwLock::new(Graph::new().ingest(layer).expect("ingest the packages"));
        let dir = tempfile::tempdir().unwrap();
        let ctx = CheckCtx::new(
            vec![],
            vec![],
            false,
            None,
            stdlib,
            Cache::at_dir(dir.path()).expect("Cache::at_dir"),
            None,
            None,
        );
        DevDepsExist
            .check(&ctx, "p".into(), Path::new("."), graph.read().await, None)
            .await
            .expect("the check runs")
    }

    #[tokio::test]
    async fn a_dev_dep_that_is_a_package_passes() {
        let result = check("[\"tool\"]").await;
        assert!(
            matches!(result.verdict, CheckVerdict::Pass),
            "{:?}",
            result.err
        );
    }

    #[tokio::test]
    async fn a_dev_dep_that_is_no_package_is_named() {
        let result = check("[\"tool\", \"tol\"]").await;
        assert!(matches!(result.verdict, CheckVerdict::Fail));
        assert_eq!(result.err, ["dev_deps names 'tol', which is not a package"]);
    }
}
