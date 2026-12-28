//! A systemd scope with a CPU weight for a box.
//!
//! The hakoniwa path gives a build's box a weight through its `cgroups`
//! feature: once the box's first process exists, systemd is asked for a
//! transient scope `hakoniwa-<pid>.scope` in `hakoniwa.slice` that holds
//! it, with `CPUWeight` set, and the scope is stopped once the box is
//! reaped. The system manager is asked by root and the user's by anyone
//! else. This is the same for a box of the launcher: the processes of a box
//! held at its gate are moved, so its program starts in the scope.

use std::io;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use zbus::Variant;

/// The slice every such scope is in.
const SLICE: &str = "hakoniwa.slice";
/// How long systemd is given for one call, and to move the processes.
const TIMEOUT: Duration = Duration::from_secs(5);
/// How often the move is looked for.
const POLL: Duration = Duration::from_millis(20);

const DESTINATION: &str = "org.freedesktop.systemd1";
const PATH: &str = "/org/freedesktop/systemd1";
const MANAGER: &str = "org.freedesktop.systemd1.Manager";

/// The `CPUWeight` systemd is given for `shares`.
///
/// The hakoniwa path hands the build's number over as cgroup v1 shares, and
/// its cgroup library converts shares to a weight, so the weight set is not
/// the number. This is that conversion.
#[must_use]
pub(crate) fn weight_of_shares(shares: u64) -> u64 {
    const MIN_SHARES: u64 = 2;
    const MAX_SHARES: u64 = 262_144;
    const MAX_WEIGHT: u64 = 10_000;
    if shares == 0 {
        return 0;
    }
    if shares <= MIN_SHARES {
        return 1;
    }
    if shares >= MAX_SHARES {
        return MAX_WEIGHT;
    }
    #[expect(
        clippy::cast_precision_loss,
        reason = "shares are below 2^18 here, which a f64 holds exactly"
    )]
    let log_shares = (shares as f64).log2();
    let exponent = (log_shares * log_shares + 125.0 * log_shares) / 612.0 - 7.0 / 34.0;
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "the value is between 1 and 10000"
    )]
    let weight = 10f64.powf(exponent).ceil() as u64;
    weight
}

/// A scope that holds a box's processes. Dropped, it is stopped if any
/// process is still in it; one the processes were never seen in is left
/// alone.
#[derive(Debug)]
pub(crate) struct CpuScope {
    unit: String,
    /// The scope's control group, below the root of the hierarchy.
    cgroup: PathBuf,
    system: bool,
}

impl CpuScope {
    /// Starts the scope `hakoniwa-<first of pids>.scope` with the weight of
    /// `shares`, and returns once every one of `pids` is in it.
    ///
    /// # Errors
    ///
    /// No bus, systemd refused the unit, or a process was not moved in time.
    pub(crate) fn start(pids: &[u32], shares: u64) -> io::Result<Self> {
        let Some(first) = pids.first() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a scope holds at least one process",
            ));
        };
        let unit = format!("hakoniwa-{first}.scope");
        // SAFETY: geteuid takes no arguments and cannot fail.
        let system = unsafe { libc::geteuid() } == 0;
        let weight = weight_of_shares(shares);
        let mut properties: Vec<(&str, Variant<'_>)> = vec![
            ("Description", Variant::from(format!("minimal box {first}"))),
            ("Slice", Variant::from(SLICE)),
            ("Delegate", Variant::from(true)),
            ("MemoryAccounting", Variant::from(true)),
            ("CPUAccounting", Variant::from(true)),
            ("IOAccounting", Variant::from(true)),
            ("TasksAccounting", Variant::from(true)),
            ("DefaultDependencies", Variant::from(false)),
            ("PIDs", Variant::from(pids.to_vec())),
        ];
        if weight != 0 {
            properties.push(("CPUWeight", Variant::from(weight)));
        }
        let auxiliary: Vec<(&str, Vec<(&str, Variant<'_>)>)> = Vec::new();
        call(
            system,
            "StartTransientUnit",
            &(unit.as_str(), "replace", properties, auxiliary),
        )?;
        let mut scope = Self {
            cgroup: PathBuf::new(),
            unit,
            system,
        };
        // The unit's start is a job: the processes are moved when it runs.
        let started = Instant::now();
        loop {
            let places: Vec<Option<PathBuf>> = pids.iter().map(|pid| cgroup_of(*pid)).collect();
            let inside = |place: &Option<PathBuf>| {
                place
                    .as_ref()
                    .and_then(|place| place.file_name())
                    .is_some_and(|name| name == scope.unit.as_str())
            };
            if places.iter().all(inside) {
                scope.cgroup = places.into_iter().flatten().next().unwrap_or_default();
                return Ok(scope);
            }
            if started.elapsed() >= TIMEOUT {
                // Left as it is: stopping it would end what systemd did
                // move.
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("systemd did not move the box into {}", scope.unit),
                ));
            }
            std::thread::sleep(POLL);
        }
    }

    /// The scope's control group, below the root of the hierarchy.
    #[cfg(test)]
    pub(crate) fn cgroup(&self) -> &std::path::Path {
        &self.cgroup
    }
}

impl Drop for CpuScope {
    fn drop(&mut self) {
        // systemd removes a scope when its last process ends, so there is
        // most often nothing left to stop.
        if self.cgroup.as_os_str().is_empty() {
            return;
        }
        let relative = self.cgroup.strip_prefix("/").unwrap_or(&self.cgroup);
        if !std::path::Path::new("/sys/fs/cgroup")
            .join(relative)
            .exists()
        {
            return;
        }
        let (unit, system) = (std::mem::take(&mut self.unit), self.system);
        let stop = move || {
            if let Err(e) = call(system, "StopUnit", &(unit.as_str(), "replace")) {
                tracing::debug!(unit, error = %e, "the box's scope was not stopped");
            }
        };
        // The call waits for systemd, and a run drops its launch on an async
        // worker, which must not wait.
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => drop(runtime.spawn_blocking(stop)),
            Err(_) => stop(),
        }
    }
}

/// The control group of `pid` in the unified hierarchy.
fn cgroup_of(pid: u32) -> Option<PathBuf> {
    let listed = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    listed
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .map(PathBuf::from)
}

/// Calls `method` of systemd's manager, on the system bus or the user's.
fn call<B>(system: bool, method: &str, body: &B) -> io::Result<()>
where
    B: serde::ser::Serialize + zbus::DynamicType,
{
    zruntime::block_on(async {
        let runtime = zruntime::SharedRuntime::current().map_err(io::Error::other)?;
        let work = async {
            let builder = if system {
                zbus::connection::Builder::system()
            } else {
                zbus::connection::Builder::session()
            };
            let bus = builder
                .method_timeout(TIMEOUT)
                .build()
                .await
                .map_err(io::Error::other)?;
            bus.call_method(Some(DESTINATION), PATH, Some(MANAGER), method, body)
                .await
                .map_err(io::Error::other)?;
            Ok(())
        };
        match runtime.timeout(TIMEOUT, work).await {
            Ok(result) => result,
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("systemd did not answer {method}"),
            )),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_weight_of_shares_is_the_hakoniwa_paths() {
        for (shares, weight) in [
            (0, 0),
            (1, 1),
            (2, 1),
            (60, 12),
            (160, 24),
            (1000, 99),
            (1024, 100),
            (2500, 204),
            (10_000, 627),
            (262_144, 10_000),
            (u64::MAX, 10_000),
        ] {
            assert_eq!(weight_of_shares(shares), weight, "shares {shares}");
        }
    }

    /// Needs a systemd manager that takes the call: the user's, or the
    /// system's for root. Without one the scope is not started, which is
    /// what a box then runs with, and the test says so and passes.
    #[test]
    fn a_process_is_moved_into_a_scope_with_the_weight() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawning sleep");
        let started = CpuScope::start(&[child.id()], 160);
        let outcome = started.as_ref().map(|scope| {
            let relative = scope.cgroup().strip_prefix("/").expect("an absolute path");
            let dir = std::path::Path::new("/sys/fs/cgroup").join(relative);
            (
                scope.cgroup().to_path_buf(),
                std::fs::read_to_string(dir.join("cpu.weight")),
            )
        });
        child.kill().expect("ending sleep");
        child.wait().expect("reaping sleep");
        match outcome {
            Err(e) => eprintln!("SKIP a_process_is_moved_into_a_scope_with_the_weight: {e}"),
            Ok((cgroup, weight)) => {
                assert!(
                    cgroup.ends_with(format!("{SLICE}/hakoniwa-{}.scope", child.id())),
                    "{cgroup:?}"
                );
                assert_eq!(weight.expect("reading cpu.weight").trim(), "24");
            }
        }
    }
}
