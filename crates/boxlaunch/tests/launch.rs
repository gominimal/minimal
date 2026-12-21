//! The launcher against the prototype's recorded runs, and its tie to the
//! daemon.
//!
//! * The recorded runs: `crates/boxplan/axioms/proto/traces/outside-*.log`
//!   are the runs of the C prototype (`launch_proto.c`) on a real kernel as
//!   an ordinary user, and the protocol model is replayed against them. Each
//!   case here drives a real launch and requires the same event lines,
//!   comments ignored, the reading the kernel gives them, and the
//!   supervisor's exit the trace records in its last comment.
//! * The tie, beyond what the prototype records: once the daemon's end of
//!   the lifeline closes, the supervisor and every process of the box are
//!   gone within two seconds. A box does not outlive its daemon.
//! * No process of ours is in the box's pid namespace: the program is its
//!   first process, and the supervisor is in the daemon's.
//! * The descriptors a running box's supervisor and program hold, as
//!   `/proc` shows them, are the ones the kernel's table plans, with a
//!   descriptor of the daemon's that is not close-on-exec open at the time.
//! * A box given a root sees that root and nothing else: its binds where
//!   the plan put them, read-only where the plan said so, a procfs that
//!   lists only the box's own processes, and nothing of the daemon's root.
//! * A launch dropped before its gate leaves no process.
//! * A box's network is what was asked for and nothing else: the host's
//!   untouched; loopback alone, up; or one tap with its address and route,
//!   whose only descriptor the daemon holds, so that what the box sends
//!   comes out of that descriptor and, with IPv6 off, holds no IPv6 frame.
//!   The launch does not pass its gate until the daemon says it is attached.
//! * A program is given nothing of the daemon's by accident: no ignored or
//!   blocked signal, the box's own limits, mask, session, session keyring
//!   and working directory.
//! * A program's standard streams are the three the daemon gave the box and
//!   never the daemon's own: the null device when it gave nothing. The far
//!   end of a pipe among them reads as closed once the box is gone, and a
//!   pipe made for a box with a range of ids is the box user's to open
//!   again.
//! * A command joins a running box as one of its processes: in each of the
//!   box's namespaces and in its cgroup, as the box user under the same
//!   drop, with streams, a terminal and an exit of its own. Ending it ends
//!   its process group and never the box.
//! * A box given a cgroup is born in it, supervisor and all, and ending the
//!   box through the cgroup ends every process in it at once.
//! * Launched from many threads at once, beside threads that allocate, each
//!   box works with its own streams; and a launch that works or fails, at
//!   any stage, leaves no process and no descriptor behind.
//! * A box whose streams are a terminal has one of its own: made by the
//!   launch, the box user's, the program's controlling terminal, with the
//!   window asked for, and in a root of the box's own the first terminal of
//!   that root. The daemon is handed its master before the gate opens and
//!   holds the only one.
//! * A box given a range of ids, as a daemon with privilege gives one, runs
//!   as ids of its own that are not the daemon's: its supervisor is the
//!   range's root, its program the box user with no group and no capability.
//!   These tests need a process that may write such a map. As root they run
//!   as they are; as an ordinary user each runs itself again as the root of
//!   a user namespace made from the user's subordinate ids.
//! * What a real launch says through `tracing`: a span for each stage in
//!   the kernel's order, no error, and a line after the exec whose ids,
//!   capability sets and seals are the ones `/proc` shows for the program.
//!
//! These launch real boxes as an ordinary user, which needs unprivileged user
//! namespaces. A host that refuses them (a sysctl, Ubuntu's restriction for
//! unconfined processes, or `clone3` failing with `EPERM`, `ENOSPC` or
//! `ENOSYS`), or a run as root, which cannot self-map a box, says why in a
//! line `SKIP: <test>: <why>` and skips the test body; it never passes a
//! body that did not run without that line. A test that joins a command to
//! a box skips the same way on a machine that does not scope ptrace to a
//! process's descendants. With `BOXLAUNCH_NO_SKIP` set, a
//! skip is a failure: for a host that is meant to run every body. With
//! `BOXLAUNCH_REQUIRE_AUTOKILL` set, a kernel that refuses the auto-kill
//! flags is a failure and not a skip: for a host whose kernel has them, where
//! the refusal can only mean the launcher asked for the wrong flags.
#![cfg(target_os = "linux")]

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::io::{self, Read as _, Write as _};
use std::net::Ipv4Addr;
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use boxlaunch::protocol::{EXIT_LIFELINE_CLOSED, FirstExit};
use boxlaunch::telemetry::{Telemetry, stage_word};
use boxlaunch::{
    BoxRoot, Confinement, DaemonIds, EventSink, Fault, IdsRefused, Instruction, LaunchSpec,
    Launching, Limit, Network, Note, PipeEnds, Resource, Stream, Streams, Tap, WindowSize, spawn,
};
use boxplan::creds::{CredState, StartsAs, drop_plan};
use boxplan::fds::{FdState, Held, fd_plan};
use boxplan::ids::IdError;
use boxplan::mounts::{DEVICE_LINKS, DEVICE_NODES, LinkRequest, MountKind, MountRequest, SourceId};
use boxplan::net::Ipv6;
use boxplan::path::BoxPath;
use boxplan::status::{Launch, Stage, StatusRecord};
use tracing::field::{Field, Visit};
use tracing_subscriber::layer::{Context, Layer, SubscriberExt as _};

/// The box user and group inside the box, as in the prototype.
const BOX_ID: u32 = 1000;

/// The record a launch writes once the daemon has released its gate.
const GATE_PASSED: StatusRecord = StatusRecord {
    stage: Stage::GateOpen,
    errno: 0,
};

/// The capabilities no box may hold, by number: `CAP_NET_RAW` and
/// `CAP_NET_ADMIN`, the daemon's list today.
const FORBIDDEN: [u32; 2] = [13, 12];

/// Classic BPF: load the 32-bit word at an offset of the system call's data.
const LOAD_WORD: u16 = 0x20;
/// Classic BPF: skip `jt` instructions when the loaded word equals `k`.
const JUMP_IF_EQUAL: u16 = 0x15;
/// Classic BPF: return `k` as the filter's verdict.
const RETURN: u16 = 0x06;
/// The verdict that lets a system call through.
const ALLOW: u32 = 0x7fff_0000;
/// The verdict that fails a system call with the error number in its low
/// bits.
const FAIL_WITH: u32 = 0x0005_0000;

/// A filter that lets every system call through but those numbered in
/// `denied`, which fail with `EACCES`.
fn filter_denying(denied: &[u32]) -> Vec<Instruction> {
    let mut filter = vec![Instruction {
        code: LOAD_WORD,
        jt: 0,
        jf: 0,
        k: 0,
    }];
    for (index, number) in denied.iter().enumerate() {
        // To the deny verdict: over the comparisons still to come and the
        // allow verdict.
        let to_the_denial = u8::try_from(denied.len() - index).unwrap();
        filter.push(Instruction {
            code: JUMP_IF_EQUAL,
            jt: to_the_denial,
            jf: 0,
            k: *number,
        });
    }
    filter.push(Instruction {
        code: RETURN,
        jt: 0,
        jf: 0,
        k: ALLOW,
    });
    filter.push(Instruction {
        code: RETURN,
        jt: 0,
        jf: 0,
        k: FAIL_WITH | u32::try_from(libc::EACCES).unwrap(),
    });
    filter
}

/// The confinement of a box whose filter lets everything through.
fn confined() -> Confinement {
    Confinement::new(&FORBIDDEN, &filter_denying(&[])).unwrap()
}

/// How long the daemon gives a box to end once its supervisor is gone, as
/// in the prototype.
const AFTER_SUPERVISOR: Duration = Duration::from_secs(2);

/// How the supervisor ended, as a trace's `# supervisor exit:` comment says.
#[derive(Debug, PartialEq, Eq)]
enum SupervisorExit {
    Status(i32),
    Signal(i32),
}

/// A recorded run: its event lines and the supervisor's exit.
struct Recorded {
    events: Vec<String>,
    exit: SupervisorExit,
}

/// The crate's directory: where the test runner says it is now, which is
/// not where it was built when the tests run from an archive on another
/// machine; else where it was built.
fn crate_directory() -> PathBuf {
    std::env::var_os("CARGO_MANIFEST_DIR")
        .map_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")), PathBuf::from)
}

/// Says that `test` did not run its body on this host, and why, in the one
/// form a harness can count: `SKIP: <test>: <why>`. A run told that no test
/// may skip (`BOXLAUNCH_NO_SKIP` set and not empty) fails here instead, so
/// a host that is meant to run every body cannot pass by running none.
fn skip(test: &str, why: &str) {
    let may_skip = std::env::var_os("BOXLAUNCH_NO_SKIP").is_none_or(|value| value.is_empty());
    assert!(
        may_skip,
        "{test} would skip where no test may (BOXLAUNCH_NO_SKIP): {why}"
    );
    eprintln!("SKIP: {test}: {why}");
}

fn recorded(name: &str) -> Recorded {
    let path = crate_directory()
        .join("../boxplan/axioms/proto/traces")
        .join(format!("{name}.log"));
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    let mut exit = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("# supervisor exit: ") {
            let (kind, number) = rest.split_once(' ').unwrap();
            let number: i32 = number.parse().unwrap();
            exit = Some(match kind {
                "status" => SupervisorExit::Status(number),
                "signal" => SupervisorExit::Signal(number),
                other => panic!("{name}: an exit of an unknown kind: {other}"),
            });
        }
    }
    Recorded {
        events: events_only(text.lines()),
        exit: exit.unwrap_or_else(|| panic!("{name}: the trace records no exit")),
    }
}

/// The event lines: comments and blank lines dropped.
fn events_only<'a>(lines: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    lines
        .into_iter()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_owned)
        .collect()
}

fn supervisor_exit(status: ExitStatus) -> SupervisorExit {
    match (status.code(), status.signal()) {
        (Some(code), _) => SupervisorExit::Status(code),
        (None, Some(signal)) => SupervisorExit::Signal(signal),
        (None, None) => panic!("an exit with neither a code nor a signal: {status:?}"),
    }
}

/// `CAP_DAC_OVERRIDE`, by its number.
const CAP_DAC_OVERRIDE: u32 = 1;
/// `CAP_SYS_ADMIN`, by its number.
const CAP_SYS_ADMIN: u32 = 21;
/// `CAP_SYS_RESOURCE`, by its number.
const CAP_SYS_RESOURCE: u32 = 24;

/// This process's readings of the kernel: the ones its launches are planned
/// from.
fn readings() -> &'static DaemonIds {
    boxlaunch::daemon_ids().unwrap()
}

/// The planner's refusal of a box mapped onto this process's own ids, where
/// it refuses one.
fn self_map_refused() -> Option<IdsRefused> {
    readings()
        .plan(readings().self_mapped(BOX_ID, BOX_ID))
        .err()
}

/// Whether a box this process launches has a range of ids of its own
/// ([`with_an_identity_of_ours`]): the planner maps none onto this process's
/// own ids.
fn ranged() -> bool {
    self_map_refused().is_some()
}

/// Why this host cannot run a launch as this user, if it cannot. The same
/// sysctls the sandbox tests read.
fn host_refuses() -> Option<String> {
    if let Some(refused) = self_map_refused() {
        return Some(format!(
            "this launch self-maps the box onto the caller's ids, and {refused}"
        ));
    }
    let read = |path: &str| {
        std::fs::read_to_string(path)
            .ok()
            .map(|text| text.trim().trim_end_matches('\0').to_owned())
    };
    if read("/proc/sys/user/max_user_namespaces").as_deref() == Some("0") {
        return Some("user.max_user_namespaces is 0".to_owned());
    }
    if read("/proc/sys/kernel/unprivileged_userns_clone").as_deref() == Some("0") {
        return Some("kernel.unprivileged_userns_clone is 0".to_owned());
    }
    let restricted =
        read("/proc/sys/kernel/apparmor_restrict_unprivileged_userns").as_deref() == Some("1");
    let unconfined = read("/proc/self/attr/current").is_none_or(|label| label == "unconfined");
    if restricted && unconfined {
        return Some(
            "AppArmor restricts unprivileged user namespaces for unconfined processes".to_owned(),
        );
    }
    None
}

/// Why `error` is this host refusing the spawn, if it is that.
fn clone_refused(error: &io::Error) -> Option<String> {
    matches!(
        error.raw_os_error(),
        Some(libc::EPERM | libc::ENOSPC | libc::ENOSYS)
    )
    .then(|| format!("this host refuses clone3 with a new user namespace: {error}"))
}

/// The launch, or `None` after saying why this host refused it.
fn launched_or_skip(test: &str, launched: io::Result<Launching>) -> Option<Launching> {
    match launched {
        Ok(launching) => Some(launching),
        Err(error) => match clone_refused(&error) {
            Some(why) => {
                skip(test, &why);
                None
            }
            None => panic!("{test}: the launch could not be created: {error}"),
        },
    }
}

/// Why this host refuses to spawn a box its sysctls allow, if it does: what
/// one spawn of `spec` met, tried once for the whole run. Any other error is
/// left for the test's own spawn to meet.
fn spawn_refused(spec: &LaunchSpec) -> Option<String> {
    static REFUSED: OnceLock<Option<String>> = OnceLock::new();
    REFUSED
        .get_or_init(|| match spawn(spec, no_streams()) {
            Ok(launching) => {
                drop(launching);
                None
            }
            Err(error) => clone_refused(&error),
        })
        .clone()
}

/// The streams of a box with nothing to read and nobody to hear it: the null
/// device, three times.
fn no_streams() -> Streams {
    Streams::null().unwrap()
}

/// Spawns `spec`, or says why this host cannot and returns `None`.
fn start(test: &str, spec: &LaunchSpec) -> Option<Launching> {
    if let Some(why) = host_refuses() {
        skip(test, &why);
        return None;
    }
    launched_or_skip(test, spawn(spec, no_streams()))
}

/// The signals a box's program finds ignored and blocked at its first
/// instruction, as `identity` makes the box: (ignored, blocked). `grep`
/// says it of itself, from its own `/proc` status, through its output: a
/// program that leaves its signals as it found them. Read from outside a
/// running program, the masks are what the program has made of them since.
/// The runtime of a program written in Rust ignores `SIGPIPE` before the
/// program's own code runs (the `sleep` of Ubuntu 26.04 is one, and puts
/// the default back a moment later), and a shell ignores `SIGQUIT`.
fn signals_a_program_starts_with(
    test: &str,
    identity: impl FnOnce(LaunchSpec) -> LaunchSpec,
) -> Option<(u64, u64)> {
    let grep = if Path::new("/usr/bin/grep").exists() {
        "/usr/bin/grep"
    } else {
        "/bin/grep"
    };
    let spec = identity(
        LaunchSpec::new(
            OsStr::new(grep),
            &[
                OsStr::new("grep"),
                OsStr::new("-E"),
                OsStr::new("^Sig(Blk|Ign):"),
                OsStr::new("/proc/self/status"),
            ],
            &[],
            BOX_ID,
            BOX_ID,
            confined(),
        )
        .unwrap(),
    );
    let (streams, ends) = Streams::pipes().unwrap();
    let mut launching = launched_or_skip(test, spawn(&spec, streams))?;
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let exit = launching.wait().unwrap();
    let said = read_to_the_end(ends.output);
    assert!(exit.success(), "{exit:?}: {said:?}");
    let mask = |field: &str| {
        let line = said
            .lines()
            .find_map(|line| line.strip_prefix(field))
            .unwrap_or_else(|| panic!("no {field} in what the program said: {said:?}"));
        u64::from_str_radix(line.trim(), 16).unwrap()
    };
    Some((mask("SigIgn:"), mask("SigBlk:")))
}

/// Whether the launch failed because this kernel has no auto-kill flag:
/// then the supervisor's `clone3` is refused with `EINVAL`, reported under
/// the map stage. Says so when it did.
///
/// The refusal reads the same whether the kernel lacks the flags or the
/// launcher asked for flags no kernel takes. A host whose kernel is known
/// to have them sets `BOXLAUNCH_REQUIRE_AUTOKILL`, and the refusal is then a
/// failure, not a skip.
fn kernel_has_no_autokill(test: &str, reading: Launch) -> bool {
    let refused = reading
        == Launch::Failed {
            stage: Stage::Mapped,
            errno: libc::EINVAL,
        };
    if refused {
        let required =
            std::env::var_os("BOXLAUNCH_REQUIRE_AUTOKILL").is_some_and(|value| !value.is_empty());
        assert!(
            !required,
            "{test}: clone3 refused the auto-kill flags (EINVAL) where this kernel is said to \
             have them (BOXLAUNCH_REQUIRE_AUTOKILL)"
        );
        skip(test, "this kernel has no auto-kill flag for clone3");
    }
    refused
}

fn sleep_binary() -> &'static str {
    if Path::new("/bin/sleep").exists() {
        "/bin/sleep"
    } else {
        "/usr/bin/sleep"
    }
}

/// The prototype's program: `sleep <seconds>`, with an empty environment.
fn sleep_spec(seconds: &str) -> LaunchSpec {
    LaunchSpec::new(
        OsStr::new(sleep_binary()),
        &[OsStr::new("sleep"), OsStr::new(seconds)],
        &[],
        BOX_ID,
        BOX_ID,
        confined(),
    )
    .unwrap()
}

/// Kills the supervisor from outside the box, as nothing of ours ever does,
/// and says `supgone`.
fn kill_supervisor(launching: &Launching, events: &mut Vec<String>) {
    // SAFETY: kill with the pid of this process's own child, which it has
    // not reaped yet, so the pid names that child.
    let killed = unsafe { libc::kill(launching.pid(), libc::SIGKILL) };
    assert_eq!(killed, 0, "{}", io::Error::last_os_error());
    events.push(Note::Supgone.to_string());
}

/// Drives `spec` to the close and holds it to the recorded run `name`.
fn run_recorded(test: &str, name: &str, spec: &LaunchSpec, expected: Launch) {
    run_recorded_on(test, name, spec, expected, false);
}

/// The daemon's notes that say the box was gone before the daemon could
/// say its next word to it. The recorded runs compare the event lines with
/// the comments dropped, and these are comments: a run whose box lived
/// through every word the daemon said must have none of them.
fn gone_notes(notes: &[Note]) -> Vec<Note> {
    notes
        .iter()
        .copied()
        .filter(|note| {
            matches!(
                note,
                Note::GoneBeforeMaps | Note::GoneBeforeGate | Note::GoneBeforeBinds
            )
        })
        .collect()
}

/// As [`run_recorded`]; with `autokill`, a kernel that has no such flag
/// skips the comparison.
///
/// The run is heard by two sinks at once, the event lines and the notes
/// themselves: the two say the same, and the notes, comments among them,
/// hold no word the box was gone for. In every recorded run the box is
/// there when the daemon writes its maps and opens its gate.
fn run_recorded_on(test: &str, name: &str, spec: &LaunchSpec, expected: Launch, autokill: bool) {
    let want = recorded(name);
    let Some(mut launching) = start(test, spec) else {
        return;
    };
    let mut heard = (Vec::<String>::new(), Vec::<Note>::new());
    let reading = launching.drive(&mut heard).unwrap();
    if autokill && kernel_has_no_autokill(test, reading) {
        return;
    }
    let (events, notes) = heard;
    let exit = launching.wait().unwrap();
    assert_eq!(
        notes.iter().map(ToString::to_string).collect::<Vec<_>>(),
        events,
        "{name}: the two sinks heard different notes"
    );
    assert_eq!(
        gone_notes(&notes),
        Vec::<Note>::new(),
        "{name}: the daemon found the box gone before it said a word: {events:?}"
    );
    assert_eq!(
        events_only(events.iter().map(String::as_str)),
        want.events,
        "{name}: the events are not the recorded run's"
    );
    assert_eq!(reading, expected, "{name}: the reading");
    assert_eq!(
        supervisor_exit(exit),
        want.exit,
        "{name}: the supervisor's exit"
    );
}

#[test]
fn ok_is_the_recorded_run() {
    run_recorded(
        "ok_is_the_recorded_run",
        "outside-ok",
        &sleep_spec("0.3"),
        Launch::Started,
    );
}

#[test]
fn ok_with_the_kernels_auto_kill_is_the_recorded_run() {
    run_recorded_on(
        "ok_with_the_kernels_auto_kill_is_the_recorded_run",
        "outside-autokill-ok",
        &sleep_spec("0.3").with_autokill(),
        Launch::Started,
        true,
    );
}

#[test]
fn a_failed_exec_is_the_recorded_run() {
    let spec = LaunchSpec::new(
        OsStr::new("/nonexistent/program"),
        &[OsStr::new("program")],
        &[],
        BOX_ID,
        BOX_ID,
        confined(),
    )
    .unwrap();
    run_recorded(
        "a_failed_exec_is_the_recorded_run",
        "outside-exec-fails",
        &spec,
        Launch::Failed {
            stage: Stage::Exec,
            errno: libc::ENOENT,
        },
    );
}

#[test]
fn a_failure_at_mapped_is_the_recorded_run() {
    run_recorded(
        "a_failure_at_mapped_is_the_recorded_run",
        "outside-fail-mapped",
        &sleep_spec("0.3").with_fault(Fault::FailStage(Stage::Mapped)),
        Launch::Failed {
            stage: Stage::Mapped,
            errno: libc::EIO,
        },
    );
}

#[test]
fn a_failure_at_the_network_stage_is_the_recorded_run() {
    run_recorded(
        "a_failure_at_the_network_stage_is_the_recorded_run",
        "outside-fail-network",
        &sleep_spec("0.3").with_fault(Fault::FailStage(Stage::NetworkReady)),
        Launch::Failed {
            stage: Stage::NetworkReady,
            errno: libc::EIO,
        },
    );
}

#[test]
fn a_failure_at_the_gate_is_the_recorded_run() {
    run_recorded(
        "a_failure_at_the_gate_is_the_recorded_run",
        "outside-fail-gate",
        &sleep_spec("0.3").with_fault(Fault::FailStage(Stage::GateOpen)),
        Launch::Failed {
            stage: Stage::GateOpen,
            errno: libc::EIO,
        },
    );
}

/// The prototype's run of this name sends the launch `SIGKILL` from itself.
/// The first process of a pid namespace cannot be killed from inside it, so
/// nothing happens and the program runs: the recorded run is a plain launch,
/// and so is this one. The next test ends the launch from outside.
///
/// What the test cannot show is that the signal was sent at all: the kernel
/// drops a signal the first process of a pid namespace sends itself without
/// a handler before it is ever pending, so nothing in `/proc` or in the run
/// tells a sent kill from none. A launch without the fault runs this same
/// recorded run, which is the point the trace makes.
#[test]
fn a_kill_from_inside_before_the_exec_is_the_recorded_run() {
    run_recorded(
        "a_kill_from_inside_before_the_exec_is_the_recorded_run",
        "outside-killed-before-exec",
        &sleep_spec("0.3").with_fault(Fault::KillBeforeExec),
        Launch::Started,
    );
}

/// The pipe cannot tell an exec from a death after the last record: a launch
/// killed there reads as started, with the events of a launch that ran, and
/// the supervisor's exit tells the two apart. That the kill lands before the
/// exec is checked as it is sent: the process killed does not have the
/// program's name yet.
#[test]
fn a_launch_ended_before_its_exec_reads_as_started() {
    let name = "a_launch_ended_before_its_exec_reads_as_started";
    let want = recorded("outside-ok");
    let spec = sleep_spec("0.3").with_fault(Fault::HoldBeforeExec);
    let Some(mut launching) = start(name, &spec) else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    let mut killed = false;
    while launching.step(&mut events).unwrap() {
        if !killed && launching.reading() == Launch::Ready {
            let first = launching.first_pid().expect("the box has a first process");
            // The fault holds the launch between its last record and its
            // exec for longer than this wait: what is killed has not become
            // the program yet. Its name is still this process's thread's,
            // which is never the program's. Without the hold the exec would
            // be long done by now.
            std::thread::sleep(Duration::from_millis(150));
            let name_now = std::fs::read_to_string(format!("/proc/{first}/comm")).unwrap();
            assert_ne!(
                name_now.trim_end(),
                "sleep",
                "{name}: the launch had exec'd its program before it was killed"
            );
            // SAFETY: kill with the pid of the box's first process, which
            // is held before its exec and whose parent has not reaped it.
            let sent = unsafe { libc::kill(first, libc::SIGKILL) };
            assert_eq!(sent, 0, "{}", io::Error::last_os_error());
            killed = true;
        }
    }
    assert!(killed, "the launch never reported its drop: {events:?}");
    let exit = launching.wait().unwrap();
    assert_eq!(
        events_only(events.iter().map(String::as_str)),
        want.events,
        "{name}: the events are those of a launch that ran"
    );
    assert_eq!(launching.reading(), Launch::Started, "{name}: the reading");
    assert_eq!(
        supervisor_exit(exit),
        SupervisorExit::Status(128 + libc::SIGKILL),
        "{name}: the supervisor's exit says the box's first process was killed"
    );
}

/// Lets the thread that created the box exit once the first record is read,
/// and says `thread` when it has, before anything else happens: where the
/// prototype says it.
struct ThreadSink {
    events: Vec<String>,
    creator: Option<(mpsc::Sender<()>, JoinHandle<()>)>,
}

impl EventSink for ThreadSink {
    fn note(&mut self, note: Note) {
        self.events.push(note.to_string());
        if matches!(note, Note::Read(_))
            && let Some((release, creator)) = self.creator.take()
        {
            release.send(()).unwrap();
            creator.join().unwrap();
            self.events.push(Note::Thread.to_string());
        }
    }
}

/// A box created from a thread that then exits lives on: a parent-death
/// signal to the daemon would have killed it with the thread, the lifeline
/// does not.
#[test]
fn a_box_outlives_the_thread_that_created_it() {
    let test = "a_box_outlives_the_thread_that_created_it";
    let name = "outside-thread-exits";
    let want = recorded(name);
    if let Some(why) = host_refuses() {
        skip(test, &why);
        return;
    }
    let spec = sleep_spec("0.3");
    let (give, take) = mpsc::channel();
    let (release, hold) = mpsc::channel::<()>();
    let creator = std::thread::spawn(move || {
        give.send(spawn(&spec, no_streams())).unwrap();
        // Alive until the daemon has read the first record, as the
        // prototype's creating thread is.
        hold.recv().unwrap_or(());
    });
    let Some(mut launching) = launched_or_skip(test, take.recv().unwrap()) else {
        return;
    };
    let mut sink = ThreadSink {
        events: Vec::new(),
        creator: Some((release, creator)),
    };
    let reading = launching.drive(&mut sink).unwrap();
    let exit = launching.wait().unwrap();
    assert!(sink.creator.is_none(), "the creating thread never exited");
    assert_eq!(
        events_only(sink.events.iter().map(String::as_str)),
        want.events,
        "{name}: the events are not the recorded run's"
    );
    assert_eq!(reading, Launch::Started, "{name}: the reading");
    assert_eq!(
        supervisor_exit(exit),
        want.exit,
        "{name}: the supervisor's exit"
    );
}

/// The daemon ends the box once it reads the gate's record. The launch may
/// or may not have written its next record by then: the recorded run has it,
/// and a run without it is as much a run of the design. With it the launch
/// reads as started, which only the supervisor's exit corrects; without it,
/// as broken while the drop was expected.
#[test]
fn the_daemon_ending_the_box_is_the_recorded_run() {
    let name = "outside-daemon-ends";
    let want = recorded(name);
    let test = "the_daemon_ending_the_box_is_the_recorded_run";
    let Some(mut launching) = start(test, &sleep_spec("0.3")) else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    let mut ended = false;
    while launching.step(&mut events).unwrap() {
        if !ended && launching.reading() == Launch::Expecting(Stage::Dropped) {
            launching.end(&mut events).unwrap();
            ended = true;
        }
    }
    let exit = launching.wait().unwrap();
    let events = events_only(events.iter().map(String::as_str));
    let dropped = "read 7 0";
    assert!(want.events.iter().any(|line| line == dropped));
    if events.iter().any(|line| line == dropped) {
        assert_eq!(events, want.events, "{name}: the events");
        assert_eq!(launching.reading(), Launch::Started, "{name}: the reading");
    } else {
        let without: Vec<String> = want
            .events
            .iter()
            .filter(|line| *line != dropped)
            .cloned()
            .collect();
        assert_eq!(events, without, "{name}: the events");
        assert_eq!(
            launching.reading(),
            Launch::Broken {
                expecting: Some(Stage::Dropped)
            },
            "{name}: the reading"
        );
    }
    assert_eq!(
        supervisor_exit(exit),
        want.exit,
        "{name}: the supervisor's exit"
    );
}

/// A launch that reaches its exec with a long-running program; then the
/// supervisor is killed from outside, `said_first` having been said, and the
/// daemon does what it does once its supervisor is gone.
///
/// With `autokill`, a kernel that has no such flag skips the comparison.
fn run_supervisor_killed(
    test: &str,
    name: &str,
    spec: &LaunchSpec,
    said_first: Option<Note>,
    autokill: bool,
) {
    let want = recorded(name);
    let Some(mut launching) = start(test, spec) else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    let reading = launching.drive(&mut events).unwrap();
    if autokill && kernel_has_no_autokill(test, reading) {
        return;
    }
    assert_eq!(reading, Launch::Started, "{name}: {events:?}");
    // The program is running, as in the prototype.
    std::thread::sleep(Duration::from_millis(300));
    if let Some(note) = said_first {
        events.push(note.to_string());
    }
    kill_supervisor(&launching, &mut events);
    launching
        .after_supervisor(&mut events, AFTER_SUPERVISOR)
        .unwrap();
    let exit = launching.wait().unwrap();
    assert_eq!(
        events_only(events.iter().map(String::as_str)),
        want.events,
        "{name}: the events are not the recorded run's"
    );
    assert_eq!(
        supervisor_exit(exit),
        want.exit,
        "{name}: the supervisor's exit"
    );
}

/// The second part of the tie: a box whose supervisor is killed is ended by
/// its own parent-death signal, which reaches the first process of the pid
/// namespace from outside it.
#[test]
fn a_box_ends_with_its_killed_supervisor() {
    run_supervisor_killed(
        "a_box_ends_with_its_killed_supervisor",
        "outside-supervisor-killed",
        &sleep_spec("30"),
        None,
        false,
    );
}

/// What is left of the design's gap, in running code: a program that
/// disarmed its own signal outlives its killed supervisor, and the daemon
/// ends it.
#[test]
fn a_disarmed_box_outlives_its_killed_supervisor_until_the_daemon_ends_it() {
    run_supervisor_killed(
        "a_disarmed_box_outlives_its_killed_supervisor_until_the_daemon_ends_it",
        "outside-supervisor-killed-disarmed",
        &sleep_spec("30").with_fault(Fault::Disarm),
        Some(Note::Disarm),
        false,
    );
}

/// Where the kernel closes the gap: with its auto-kill, a program that
/// disarmed its own signal ends with its killed supervisor all the same.
#[test]
fn with_the_kernels_auto_kill_a_disarmed_box_ends_with_its_supervisor() {
    run_supervisor_killed(
        "with_the_kernels_auto_kill_a_disarmed_box_ends_with_its_supervisor",
        "outside-autokill-supervisor-killed-disarmed",
        &sleep_spec("30").with_autokill().with_fault(Fault::Disarm),
        Some(Note::Disarm),
        true,
    );
}

/// Kills the supervisor a tenth of a second after the gate's record is
/// read, and says `supgone`: the launch is then between clearing its signal
/// and arming it again.
struct WindowSink {
    events: Vec<String>,
    supervisor: libc::pid_t,
    killed: bool,
}

impl EventSink for WindowSink {
    fn note(&mut self, note: Note) {
        self.events.push(note.to_string());
        if note == Note::Read(GATE_PASSED) && !self.killed {
            std::thread::sleep(Duration::from_millis(100));
            // SAFETY: kill with the pid of this process's own child, which
            // it has not reaped yet, so the pid names that child.
            let sent = unsafe { libc::kill(self.supervisor, libc::SIGKILL) };
            assert_eq!(sent, 0, "{}", io::Error::last_os_error());
            self.events.push(Note::Supgone.to_string());
            self.killed = true;
        }
    }
}

/// The look after the re-arm: a supervisor killed while the launch's signal
/// was cleared is seen when the launch looks, and the launch does not go on
/// to run the program.
#[test]
fn a_launch_whose_supervisor_died_in_the_window_does_not_go_on() {
    let test = "a_launch_whose_supervisor_died_in_the_window_does_not_go_on";
    let name = "outside-supervisor-killed-in-window";
    let want = recorded(name);
    let spec = sleep_spec("30").with_fault(Fault::Window);
    let Some(mut launching) = start(test, &spec) else {
        return;
    };
    let mut sink = WindowSink {
        events: Vec::new(),
        supervisor: launching.pid(),
        killed: false,
    };
    let reading = launching.drive(&mut sink).unwrap();
    assert!(
        sink.killed,
        "the gate's record was never read: {:?}",
        sink.events
    );
    launching
        .after_supervisor(&mut sink.events, AFTER_SUPERVISOR)
        .unwrap();
    let exit = launching.wait().unwrap();
    assert_eq!(
        events_only(sink.events.iter().map(String::as_str)),
        want.events,
        "{name}: the events are not the recorded run's"
    );
    assert_eq!(
        reading,
        Launch::Broken {
            expecting: Some(Stage::Dropped)
        },
        "{name}: the program was never run"
    );
    assert_eq!(
        supervisor_exit(exit),
        want.exit,
        "{name}: the supervisor's exit"
    );
}

/// Asks, a tenth of a second after the gate's record is read, to list the
/// descriptors of the supervisor's child, the launch: with the window's
/// fault the launch is then past the step that clears its capability sets,
/// and waiting. `listed` stays `None` where the kernel names no children.
struct DescriptorsSink {
    supervisor: libc::pid_t,
    asked: bool,
    listed: Option<Result<(), io::ErrorKind>>,
}

impl EventSink for DescriptorsSink {
    fn note(&mut self, note: Note) {
        if note == Note::Read(GATE_PASSED) && !self.asked {
            self.asked = true;
            std::thread::sleep(Duration::from_millis(100));
            let children =
                std::fs::read_to_string(format!("/proc/{0}/task/{0}/children", self.supervisor))
                    .unwrap_or_default();
            let launch = children
                .split_whitespace()
                .next()
                .and_then(|pid| pid.parse::<u32>().ok());
            self.listed = launch.map(|launch| {
                std::fs::read_dir(format!("/proc/{launch}/fd"))
                    .map(|_| ())
                    .map_err(|refused| refused.kind())
            });
        }
    }
}

/// C7 at the kernel: a launch that has cleared its capability sets is not
/// dumpable, so a process with its ids and no capability over it does not
/// list its descriptors. Asked from this process, which has the launch's
/// ids where it is not root and the box is mapped onto them.
#[test]
fn a_launch_past_its_capabilities_keeps_its_descriptors_from_its_own_id() {
    let test = "a_launch_past_its_capabilities_keeps_its_descriptors_from_its_own_id";
    // SAFETY: geteuid has no preconditions and cannot fail.
    if unsafe { libc::geteuid() } == 0 {
        skip(test, "root lists the descriptors of any process");
        return;
    }
    let spec = shell_spec("exit 0").with_fault(Fault::Window);
    let Some(mut launching) = start(test, &spec) else {
        return;
    };
    let mut sink = DescriptorsSink {
        supervisor: launching.pid(),
        asked: false,
        listed: None,
    };
    assert_eq!(launching.drive(&mut sink).unwrap(), Launch::Started);
    assert!(launching.wait().unwrap().success());
    assert!(sink.asked, "the gate's record was never read");
    match sink.listed {
        Some(listed) => assert_eq!(listed, Err(io::ErrorKind::PermissionDenied)),
        None => skip(test, "the kernel names no children of the supervisor"),
    }
}

/// The pid namespace of `pid`, as its `/proc` link names it.
fn pid_namespace(pid: libc::pid_t) -> PathBuf {
    std::fs::read_link(format!("/proc/{pid}/ns/pid")).unwrap()
}

/// The pid namespace of `pid`, as its `/proc` link names it, and the
/// namespace held open. The name is a number the kernel gives to another
/// namespace as soon as this one is gone: a test that only kept the name
/// would, a moment after its box ended, find the processes of some other
/// test's box under it. Held open, the namespace keeps its number, and its
/// processes still end.
fn held_pid_namespace(pid: libc::pid_t) -> (PathBuf, std::fs::File) {
    let held = std::fs::File::open(format!("/proc/{pid}/ns/pid")).unwrap();
    (pid_namespace(pid), held)
}

/// The pids, in this namespace, of every process in `namespace`.
fn processes_in(namespace: &Path) -> Vec<u32> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir("/proc").unwrap().flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        if std::fs::read_link(entry.path().join("ns/pid")).is_ok_and(|link| link == namespace) {
            found.push(pid);
        }
    }
    found
}

/// The processes still in `namespace` once they are all gone or `limit` has
/// passed.
fn remaining_after(namespace: &Path, limit: Duration) -> Vec<u32> {
    let started = Instant::now();
    loop {
        let left = processes_in(namespace);
        if left.is_empty() || started.elapsed() >= limit {
            return left;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The program is the first process of the box's pid namespace: it reads
/// its own pid as 1, and says so in its exit status, which the supervisor
/// passes on.
#[test]
fn the_program_is_the_first_process_of_its_box() {
    let name = "the_program_is_the_first_process_of_its_box";
    let spec = LaunchSpec::new(
        OsStr::new("/bin/sh"),
        &[
            OsStr::new("sh"),
            OsStr::new("-c"),
            OsStr::new("exit $(($$ + 40))"),
        ],
        &[],
        BOX_ID,
        BOX_ID,
        confined(),
    )
    .unwrap();
    let Some(mut launching) = start(name, &spec) else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let exit = launching.wait().unwrap();
    assert_eq!(exit.code(), Some(41), "the program's pid plus 40: {exit:?}");
}

/// A directory of `test`'s own for an init's reports, which any id may
/// write: a box with a range of ids opens its report as an id of the range.
fn reports_directory(test: &str) -> PathBuf {
    let directory = std::env::temp_dir().join(format!("boxlaunch-{}-{test}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o777)).unwrap();
    directory
}

/// Drives `launching` to its program and waits for the box to end: how the
/// supervisor ended, and what it said of the box's first process.
fn run_to_its_end(launching: &mut Launching) -> (ExitStatus, Option<FirstExit>) {
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let exit = launching.wait().unwrap();
    (exit, launching.first_exit())
}

/// Under an init the program is not the first process of its box: it reads
/// its own pid as 2, where the same program with no init reads 1.
#[test]
fn a_program_under_an_init_is_not_the_first_process_of_its_box() {
    let name = "a_program_under_an_init_is_not_the_first_process_of_its_box";
    let spec = shell_spec("exit $(($$ + 40))").with_init(None).unwrap();
    let Some(mut launching) = start(name, &spec) else {
        return;
    };
    let (exit, first) = run_to_its_end(&mut launching);
    assert_eq!(exit.code(), Some(42), "the program's pid plus 40: {exit:?}");
    assert_eq!(first, Some(FirstExit::Code(42)));
}

/// Under an init the box's first process runs the init's own program, with
/// no environment: nothing of the launch is read from it.
#[test]
fn the_first_process_under_an_init_runs_the_inits_own_program() {
    let name = "the_first_process_under_an_init_runs_the_inits_own_program";
    let spec = shell_spec("sleep 2").with_init(None).unwrap();
    let Some(mut launching) = start(name, &spec) else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let init = launching.first_pid().expect("the box's first process");
    let program = std::fs::read_link(format!("/proc/{init}/exe")).unwrap();
    let environment = std::fs::read(format!("/proc/{init}/environ")).unwrap();
    launching.wait().unwrap();
    assert!(
        program.to_string_lossy().starts_with("/memfd:box-init"),
        "{program:?}"
    );
    assert_eq!(environment, b"", "the init has no environment");
}

/// A signal with nothing set for it ends a program under an init, whoever
/// sent it: the program itself here. The init then exits with 128 plus the
/// signal and its report names the signal. The same program with no init is
/// its box's first process, the kernel drops the signal, and it runs on to
/// its own exit.
#[test]
fn a_signal_ends_a_program_under_an_init_and_the_report_names_it() {
    let name = "a_signal_ends_a_program_under_an_init_and_the_report_names_it";
    let reports = reports_directory(name);
    for (word, signal) in [
        ("TERM", libc::SIGTERM),
        ("ABRT", libc::SIGABRT),
        ("INT", libc::SIGINT),
    ] {
        let script = format!("kill -{word} $$; sleep 0.3; exit 7");
        let Some(mut first) = start(name, &shell_spec(&script)) else {
            return;
        };
        let (exit, said) = run_to_its_end(&mut first);
        // A shell given a command may catch INT itself and exit on it (dash
        // does), so only the other two say what the kernel did.
        if signal != libc::SIGINT {
            assert_eq!(exit.code(), Some(7), "{word} with no init: {exit:?}");
            assert_eq!(said, Some(FirstExit::Code(7)), "{word} with no init");
        }

        let report = reports.join(word);
        let spec = shell_spec(&script)
            .with_init(Some(report.as_os_str()))
            .unwrap();
        let Some(mut under) = start(name, &spec) else {
            return;
        };
        let (exit, said) = run_to_its_end(&mut under);
        assert_eq!(exit.code(), Some(128 + signal), "{word}: {exit:?}");
        assert_eq!(said, Some(FirstExit::Code(128 + signal)), "{word}");
        assert_eq!(
            std::fs::read_to_string(&report).unwrap(),
            format!("signal {signal}\n"),
            "{word}"
        );
    }
}

/// A program that exits by itself under an init leaves an empty report,
/// whatever its code: 143 is then the program's own.
#[test]
fn a_program_that_exits_under_an_init_leaves_an_empty_report() {
    let name = "a_program_that_exits_under_an_init_leaves_an_empty_report";
    let reports = reports_directory(name);
    let report = reports.join("report");
    std::fs::write(&report, "signal 9\n").unwrap();
    std::fs::set_permissions(&report, std::fs::Permissions::from_mode(0o666)).unwrap();
    let spec = shell_spec("exit 143")
        .with_init(Some(report.as_os_str()))
        .unwrap();
    let Some(mut launching) = start(name, &spec) else {
        return;
    };
    let (exit, first) = run_to_its_end(&mut launching);
    assert_eq!(exit.code(), Some(143), "{exit:?}");
    assert_eq!(first, Some(FirstExit::Code(143)));
    assert_eq!(std::fs::read_to_string(&report).unwrap(), "");
}

/// The init passes a signal sent to it from inside the box on to the
/// program: `kill -TERM 1` in the box ends a program with nothing set for
/// the signal.
#[test]
fn an_init_passes_on_a_signal_sent_to_it_from_inside_the_box() {
    let name = "an_init_passes_on_a_signal_sent_to_it_from_inside_the_box";
    let spec = shell_spec("kill -TERM 1; sleep 5; exit 7")
        .with_init(None)
        .unwrap();
    let Some(mut launching) = start(name, &spec) else {
        return;
    };
    let started = Instant::now();
    let (exit, _) = run_to_its_end(&mut launching);
    assert_eq!(exit.code(), Some(128 + libc::SIGTERM), "{exit:?}");
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "{:?}",
        started.elapsed()
    );
}

/// A signal from outside the box is the sender's to deliver: the init does
/// not pass it on. Sent to the init alone, it leaves the program running.
#[test]
fn an_init_does_not_pass_on_a_signal_from_outside_the_box() {
    let name = "an_init_does_not_pass_on_a_signal_from_outside_the_box";
    let spec = shell_spec("sleep 0.6; exit 7").with_init(None).unwrap();
    let Some(mut launching) = start(name, &spec) else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let init = launching.first_pid().expect("the box's first process");
    // SAFETY: kill with a pid and a signal touches no memory.
    assert_eq!(unsafe { libc::kill(init, libc::SIGTERM) }, 0);
    let exit = launching.wait().unwrap();
    assert_eq!(exit.code(), Some(7), "{exit:?}");
}

/// The init holds nothing: its standard streams and every descriptor of
/// the launch are closed, and its report is all it keeps. The program's
/// output reads as closed when the program closes it, with the init still
/// there.
#[test]
fn an_init_holds_no_descriptor_but_its_report() {
    let name = "an_init_holds_no_descriptor_but_its_report";
    if let Some(why) = host_refuses() {
        skip(name, &why);
        return;
    }
    let reports = reports_directory(name);
    let report = reports.join("report");
    let spec = shell_spec("echo up; exec > /dev/null 2>&1 < /dev/null; sleep 2")
        .with_init(Some(report.as_os_str()))
        .unwrap();
    let (streams, ends) = Streams::pipes().unwrap();
    let Some(mut launching) = launched_or_skip(name, spawn(&spec, streams)) else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    drop(ends.input);
    // The program has closed its ends and still runs: only the init could
    // hold the pipe open.
    assert_eq!(read_to_the_end(ends.output), "up\n");
    let init = launching.first_pid().expect("the box's first process");
    let held: Vec<String> = std::fs::read_dir(format!("/proc/{init}/fd"))
        .unwrap()
        .flatten()
        .filter_map(|entry| std::fs::read_link(entry.path()).ok())
        .map(|target| target.to_string_lossy().into_owned())
        .collect();
    assert_eq!(held, [report.to_string_lossy().into_owned()]);
    let exit = launching.wait().unwrap();
    assert!(exit.success(), "{exit:?}");
}

/// The init reaps the box's orphans: a process whose parent ended is the
/// init's child, and is gone from the box once it has ended, while the
/// program, which waits for nothing, still runs.
#[test]
fn an_init_reaps_the_orphans_of_its_box() {
    let name = "an_init_reaps_the_orphans_of_its_box";
    let spec = shell_spec("( sleep 0.3 & ); exec sleep 2")
        .with_init(None)
        .unwrap();
    let Some(mut launching) = start(name, &spec) else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let init = launching.first_pid().expect("the box's first process");
    let (namespace, _held) = held_pid_namespace(init);
    let started = Instant::now();
    let mut left = processes_in(&namespace);
    while left.len() != 2 && started.elapsed() < Duration::from_millis(1500) {
        std::thread::sleep(Duration::from_millis(20));
        left = processes_in(&namespace);
    }
    assert_eq!(left.len(), 2, "the init and the program: {left:?}");
    let exit = launching.wait().unwrap();
    assert!(exit.success(), "{exit:?}");
}

/// On a terminal, the interrupt character ends a program under an init that
/// has nothing set for it, as it ends any foreground process. The same
/// program with no init is its box's first process: the kernel drops the
/// signal and it runs on. The program handles no signal at any point: a
/// shell that waits for a child handles this one.
#[test]
fn the_interrupt_character_ends_a_program_under_an_init() {
    let name = "the_interrupt_character_ends_a_program_under_an_init";
    if let Some(why) = host_refuses() {
        skip(name, &why);
        return;
    }
    let script = "echo ready; exec sleep 2";
    for under_init in [false, true] {
        let spec = shell_spec(script);
        let spec = if under_init {
            spec.with_init(None).unwrap()
        } else {
            spec
        };
        let Some(mut launching) =
            launched_or_skip(name, spawn(&spec, Streams::terminal(WINDOW).unwrap()))
        else {
            return;
        };
        let mut events: Vec<String> = Vec::new();
        assert_eq!(
            launching.drive(&mut events).unwrap(),
            Launch::Started,
            "{events:?}"
        );
        let master = launching
            .take_terminal()
            .expect("the daemon holds the master");
        read_terminal_until(&master, "ready");
        let program = launching.first_pid().expect("the box's first process");
        program_has_execed(program, "sleep");
        let mut typed = std::fs::File::from(master.try_clone().unwrap());
        typed.write_all(b"\x03").unwrap();
        drop(typed);
        let exit = launching.wait().unwrap();
        let said = read_terminal(master);
        if under_init {
            assert_eq!(exit.code(), Some(128 + libc::SIGINT), "{exit:?}: {said:?}");
        } else {
            assert!(exit.success(), "{exit:?}: {said:?}");
        }
    }
}

/// A box does not outlive its daemon, and nothing of ours is inside it. With
/// the program running, the supervisor is in the daemon's pid namespace and
/// the box's namespace holds the program alone; closing the daemon's end of
/// the lifeline then ends the supervisor within two seconds, and with it
/// every process of the box.
#[test]
fn a_box_does_not_outlive_its_lifeline() {
    let name = "a_box_does_not_outlive_its_lifeline";
    let Some(mut launching) = start(name, &sleep_spec("30")) else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let first = launching.first_pid().expect("the box has a first process");
    let (namespace, _held) = held_pid_namespace(first);
    let ours = pid_namespace(libc::pid_t::try_from(std::process::id()).unwrap());
    assert_ne!(namespace, ours, "the box has a pid namespace of its own");
    assert_eq!(
        pid_namespace(launching.pid()),
        ours,
        "the supervisor is outside the box's pid namespace"
    );
    let running = processes_in(&namespace);
    assert_eq!(
        running,
        [u32::try_from(first).unwrap()],
        "the box's pid namespace holds its program and nothing of ours"
    );

    // The daemon holds the only copy of the write end: the supervisor closed
    // every descriptor it did not need, the launch closed its copy of the
    // read end, and the program's copies of the pipes closed at its exec.
    assert!(
        !launching.exited_within(Duration::from_millis(200)).unwrap(),
        "the supervisor ended with its lifeline open"
    );
    launching.cut_lifeline();
    let deadline = Instant::now() + Duration::from_secs(2);
    assert!(
        launching
            .exited_within(deadline.saturating_duration_since(Instant::now()))
            .unwrap(),
        "the supervisor outlived its lifeline by two seconds"
    );
    let left = remaining_after(
        &namespace,
        deadline.saturating_duration_since(Instant::now()),
    );
    assert!(left.is_empty(), "processes of the box remain: {left:?}");
    let exit = launching.wait().unwrap();
    assert_eq!(
        exit.code(),
        Some(EXIT_LIFELINE_CLOSED),
        "the supervisor ended for its lifeline: {exit:?}"
    );
}

/// A launch dropped before its gate leaves no process: the drop closes the
/// lifeline, on which the supervisor ends the box, and the control pipe the
/// launch is waiting on, and reaps the supervisor.
#[test]
fn a_dropped_launch_leaves_no_process() {
    let name = "a_dropped_launch_leaves_no_process";
    let Some(mut launching) = start(name, &sleep_spec("30")) else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    while launching.reading() != Launch::Expecting(Stage::NetworkReady) {
        assert!(
            launching.step(&mut events).unwrap(),
            "the launch ended before its network stage: {events:?}"
        );
    }
    let supervisor = launching.pid();
    let first = launching.first_pid().expect("the box has a first process");
    let (namespace, _held) = held_pid_namespace(first);
    let dropped_at = Instant::now();
    drop(launching);
    let took = dropped_at.elapsed();
    assert!(
        took < Duration::from_secs(2),
        "the drop took {took:?} to end the box"
    );
    assert!(
        !Path::new(&format!("/proc/{supervisor}")).exists(),
        "the supervisor's pid {supervisor} is still there"
    );
    let left = remaining_after(&namespace, Duration::from_secs(2));
    assert!(left.is_empty(), "processes of the box remain: {left:?}");
}

/// What a process holds beyond its standard streams, as `/proc` shows it:
/// how many ends of pipes and of sockets (the control channel and the
/// lifeline are socket pairs), how many pidfds, and whatever else.
fn held_beyond_stdio(pid: libc::pid_t) -> (usize, usize, Vec<String>) {
    let mut pipes = 0;
    let mut pidfds = 0;
    let mut others = Vec::new();
    for entry in std::fs::read_dir(format!("/proc/{pid}/fd"))
        .unwrap()
        .flatten()
    {
        let number: u32 = entry.file_name().to_str().unwrap().parse().unwrap();
        if number <= 2 {
            continue;
        }
        // A descriptor closed between the listing and the read is gone.
        let Ok(target) = std::fs::read_link(entry.path()) else {
            continue;
        };
        let target = target.to_string_lossy().into_owned();
        if target.starts_with("pipe:") || target.starts_with("socket:") {
            pipes += 1;
        } else if target.starts_with("pidfd:") || target.starts_with("anon_inode:[pidfd]") {
            pidfds += 1;
        } else {
            others.push(target);
        }
    }
    (pipes, pidfds, others)
}

/// What `pid` holds beyond its standard streams once that is `want`, or
/// what it holds after two seconds if it never is.
fn settled(pid: libc::pid_t, want: &(usize, usize, Vec<String>)) -> (usize, usize, Vec<String>) {
    let started = Instant::now();
    loop {
        let held = held_beyond_stdio(pid);
        if held == *want || started.elapsed() >= Duration::from_secs(2) {
            return held;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// What a process has as its standard streams, as `/proc` names them, once
/// that is `want`, or what it has after two seconds if it never is. A
/// stream that is closed is left out.
fn streams_settled(pid: libc::pid_t, want: &[&str]) -> Vec<String> {
    let started = Instant::now();
    loop {
        let streams: Vec<String> = (0..3)
            .filter_map(|number| std::fs::read_link(format!("/proc/{pid}/fd/{number}")).ok())
            .map(|target| target.to_string_lossy().into_owned())
            .collect();
        if streams == want || started.elapsed() >= Duration::from_secs(2) {
            return streams;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The same for a row of the kernel's table.
fn planned_beyond_stdio(held: Held) -> (usize, usize, Vec<String>) {
    let pipes = [
        held.status_read,
        held.status_write,
        held.control_read,
        held.control_write,
        held.lifeline_read,
        held.lifeline_write,
        held.info_read,
        held.info_write,
        held.alive_read,
        held.alive_write,
    ];
    let pidfds = [held.supervisor_pidfd, held.launch_pidfd];
    let others = if held.other {
        vec!["something the daemon had open".to_owned()]
    } else {
        Vec::new()
    };
    (
        pipes.iter().filter(|held| **held).count(),
        pidfds.iter().filter(|held| **held).count(),
        others,
    )
}

/// D1 to D4 and D6 in running code. The daemon here holds a descriptor that
/// is not close-on-exec when it creates the box: a program would inherit it
/// through two clones and an exec. With the program running, the supervisor
/// holds exactly what the kernel's table plans for it (its lifeline, the
/// pipe the launch looked at, and the box's first process) and no standard
/// stream at all, and the program holds nothing but its standard streams,
/// which are the three it was given and not this process's own.
#[test]
fn a_running_box_holds_the_descriptors_the_kernel_plans() {
    let name = "a_running_box_holds_the_descriptors_the_kernel_plans";
    let stray = std::fs::File::open("/proc/self/status").unwrap();
    {
        use std::os::fd::AsRawFd as _;
        // SAFETY: fcntl on a descriptor this test owns, clearing its
        // close-on-exec flag; it touches no memory.
        let cleared = unsafe { libc::fcntl(stray.as_raw_fd(), libc::F_SETFD, 0) };
        assert_eq!(cleared, 0, "{}", io::Error::last_os_error());
    }
    let Some(mut launching) = start(name, &sleep_spec("30")) else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let planned = boxplan::fds::run(FdState::initial(true, false), fd_plan(false, false)).unwrap();
    assert!(planned.as_planned(false));
    let first = launching.first_pid().expect("the box has a first process");

    // Neither table is settled the moment the status pipe reads as closed:
    // the supervisor closes the last of the launch's ends just after, and
    // the program's loader holds its libraries open while it maps them.
    assert_eq!(
        settled(launching.pid(), &planned_beyond_stdio(planned.supervisor)),
        planned_beyond_stdio(planned.supervisor),
        "the supervisor's descriptors"
    );
    assert_eq!(
        settled(first, &planned_beyond_stdio(planned.launch)),
        planned_beyond_stdio(planned.launch),
        "the program's descriptors"
    );
    assert_eq!(planned.launch, Held::only_the_streams());
    assert!(!planned.supervisor.box_streams && !planned.supervisor.daemon_streams);
    assert_eq!(
        streams_settled(launching.pid(), &[]),
        Vec::<String>::new(),
        "the supervisor's standard streams"
    );
    assert_eq!(
        streams_settled(first, &["/dev/null"; 3]),
        ["/dev/null"; 3],
        "the program's standard streams"
    );
    drop(stray);
}

/// D8 in running code. The daemon here holds the lock of a slot's file and
/// gives it to the launch: with the program running the supervisor holds
/// the file and the program does not, and with this process's own copy
/// closed the file stays locked until the box has ended.
#[test]
fn a_slots_lock_is_the_supervisors_for_as_long_as_the_box_runs() {
    use std::os::fd::{AsFd as _, AsRawFd as _};
    let name = "a_slots_lock_is_the_supervisors_for_as_long_as_the_box_runs";
    let path = std::env::temp_dir().join(format!("boxlaunch-{}-slot", std::process::id()));
    let locked_by_another = || {
        let file = std::fs::File::create(&path).unwrap();
        // SAFETY: flock on a descriptor this closure owns; it touches no
        // memory.
        unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) != 0 }
    };
    let lock = std::fs::File::create(&path).unwrap();
    // SAFETY: flock on a descriptor this test owns; it touches no memory.
    assert_eq!(
        unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    let spec = sleep_spec("30").with_slot_lock(lock.as_fd()).unwrap();
    let Some(mut launching) = start(name, &spec) else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let planned = boxplan::fds::run(FdState::initial(true, true), fd_plan(false, false)).unwrap();
    assert!(planned.as_planned(false));
    assert!(planned.supervisor.slot_lock && !planned.launch.slot_lock);
    let first = launching.first_pid().expect("the box has a first process");
    let (pipes, pidfds, _) = planned_beyond_stdio(planned.supervisor);
    let with_the_lock = (pipes, pidfds, vec![path.to_string_lossy().into_owned()]);
    assert_eq!(
        settled(launching.pid(), &with_the_lock),
        with_the_lock,
        "the supervisor's descriptors"
    );
    assert_eq!(
        settled(first, &planned_beyond_stdio(planned.launch)),
        planned_beyond_stdio(planned.launch),
        "the program's descriptors"
    );
    drop(spec);
    drop(lock);
    assert!(locked_by_another(), "the supervisor holds the lock");
    drop(launching);
    let started = Instant::now();
    while locked_by_another() && started.elapsed() < Duration::from_secs(2) {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!locked_by_another(), "the lock outlived the box");
    let _ = std::fs::remove_file(&path);
}

/// A program that reads a line and says it on both of its outputs, then
/// opens its output again by name, as a program does that writes to
/// `/dev/stdout`: it says `again` through that when it may open it, and
/// `refused` on the stream it was born with when it may not.
fn echo_spec() -> LaunchSpec {
    let script = "read line; echo \"out:$line\"; echo \"err:$line\" >&2; \
        ( echo again > /proc/self/fd/1 ) 2> /dev/null || echo refused";
    LaunchSpec::new(
        OsStr::new("/bin/sh"),
        &[OsStr::new("sh"), OsStr::new("-c"), OsStr::new(script)],
        &[],
        BOX_ID,
        BOX_ID,
        confined(),
    )
    .unwrap()
}

/// Everything written to the other side of `end`, read to the end of the
/// stream. The end must come within two seconds: it comes when no process
/// holds the other side any more.
fn read_to_the_end(end: OwnedFd) -> String {
    use std::os::fd::AsRawFd as _;
    let mut end = std::fs::File::from(end);
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut read = Vec::new();
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let mut watched = libc::pollfd {
            fd: end.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll reads and writes one pollfd on this stack, which
        // outlives the call.
        let ready = unsafe {
            libc::poll(
                &raw mut watched,
                1,
                libc::c_int::try_from(left.as_millis()).unwrap(),
            )
        };
        if ready == -1 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        assert!(
            ready > 0,
            "the stream did not end: something still holds its other side (read so far: {:?})",
            String::from_utf8_lossy(&read)
        );
        let mut chunk = [0_u8; 4096];
        let count = end.read(&mut chunk).unwrap();
        if count == 0 {
            return String::from_utf8(read).unwrap();
        }
        read.extend_from_slice(&chunk[..count]);
    }
}

/// Drives the launch of [`echo_spec`] to its program, gives it `line` to
/// read, waits for the box to end, and returns what the program wrote to its
/// output and to its error stream, each read to its end.
fn converse(launching: &mut Launching, ends: PipeEnds, line: &str) -> (String, String) {
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let mut input = std::fs::File::from(ends.input);
    writeln!(input, "{line}").unwrap();
    drop(input);
    let exit = launching.wait().unwrap();
    assert!(exit.success(), "{exit:?}");
    (read_to_the_end(ends.output), read_to_the_end(ends.error))
}

/// D6 in running code, with pipes. The program reads what the daemon wrote
/// to its end of the input, and what the program writes comes out of the
/// daemon's ends of the other two and nowhere else. Each of those reads as
/// closed once the box has ended: the daemon and the supervisor closed
/// their copies of the box's ends, so the program's were the last. And a
/// pipe the daemon made is the box user's to open again, here because the
/// box user is mapped onto the daemon's own id.
#[test]
fn a_box_reads_and_writes_the_streams_it_is_given() {
    let name = "a_box_reads_and_writes_the_streams_it_is_given";
    if let Some(why) = host_refuses() {
        skip(name, &why);
        return;
    }
    let (streams, ends) = Streams::pipes().unwrap();
    let Some(mut launching) = launched_or_skip(name, spawn(&echo_spec(), streams)) else {
        return;
    };
    let (output, error) = converse(&mut launching, ends, "hello");
    assert_eq!(output, "out:hello\nagain\n");
    assert_eq!(error, "err:hello\n");
}

/// The same for a box with a range of ids, whose user is not the id that
/// made the pipes. A stream made for the box is given to the box user before
/// the launch: the pipe's owner is the box user's kernel id, and the program
/// opens it again. A stream that is only given stays its maker's: the
/// program reads and writes the descriptor it was born with, and may not
/// open it again.
#[test]
fn a_box_with_an_id_range_owns_the_streams_made_for_it() {
    use std::os::fd::AsRawFd as _;
    let name = "a_box_with_an_id_range_owns_the_streams_made_for_it";
    let Some((base, len)) = range_or_rerun(name) else {
        return;
    };
    let spec = echo_spec().with_id_range(base, len);

    let (streams, ends) = Streams::pipes().unwrap();
    let Some(mut launching) = launched_or_skip(name, spawn(&spec, streams)) else {
        return;
    };
    for end in [&ends.input, &ends.output, &ends.error] {
        // SAFETY: an all-zero `stat` is a valid one to overwrite.
        let mut found: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: fstat writes one `stat`, which outlives the call.
        let read = unsafe { libc::fstat(end.as_raw_fd(), &raw mut found) };
        assert_eq!(read, 0, "{}", io::Error::last_os_error());
        assert_eq!((found.st_uid, found.st_gid), (base + BOX_ID, base + BOX_ID));
    }
    let (output, error) = converse(&mut launching, ends, "hello");
    assert_eq!(output, "out:hello\nagain\n");
    assert_eq!(error, "err:hello\n");

    let (input_read, input_write) = io::pipe().unwrap();
    let (output_read, output_write) = io::pipe().unwrap();
    let (error_read, error_write) = io::pipe().unwrap();
    let only_given = Streams::new(
        Stream::given(input_read.into()),
        Stream::given(output_write.into()),
        Stream::given(error_write.into()),
    );
    let ends = PipeEnds {
        input: input_write.into(),
        output: output_read.into(),
        error: error_read.into(),
    };
    let mut launching = spawn(&spec, only_given).unwrap();
    let (output, error) = converse(&mut launching, ends, "hello");
    assert_eq!(output, "out:hello\nrefused\n");
    assert_eq!(error, "err:hello\n");
}

/// `spec` with an identity this process may give a box: the box mapped onto
/// this process's own ids where the planner plans that, and a range of ids
/// otherwise. `None`, after saying why, where neither can be or this host
/// refuses the spawn.
fn with_an_identity_of_ours(test: &str, spec: LaunchSpec) -> Option<LaunchSpec> {
    if let Some(refused) = self_map_refused() {
        let Some((base, len)) = id_range() else {
            skip(
                test,
                &format!("{refused}, and this process has no range of ids to give a box"),
            );
            return None;
        };
        let spec = spec.with_id_range(base, len);
        if let Some(why) = spawn_refused(&spec) {
            skip(test, &why);
            return None;
        }
        return Some(spec);
    }
    if let Some(why) = host_refuses().or_else(|| spawn_refused(&spec)) {
        skip(test, &why);
        return None;
    }
    Some(spec)
}

/// How many descriptors this process holds, when the test has a process of
/// its own to count them in: `None` under a runner that shares one process
/// among tests, where another test's descriptors come and go.
fn descriptors_of_this_process() -> Option<usize> {
    std::env::var_os("NEXTEST")?;
    Some(std::fs::read_dir("/proc/self/fd").unwrap().count())
}

/// Whether the process `pid` is gone within two seconds: reaped, so that
/// `/proc` no longer lists it.
fn gone_within_two_seconds(pid: libc::pid_t) -> bool {
    let started = Instant::now();
    while Path::new(&format!("/proc/{pid}")).exists() {
        if started.elapsed() >= Duration::from_secs(2) {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    true
}

/// A daemon is a program with many threads, and every launch is a copy of
/// it made while the others run. Eight threads launch six boxes each, at
/// once, while four more allocate without pause: a supervisor or a launch
/// that took the allocator's lock after its clone would wait for a thread
/// its copy does not have. Each box reads its own line and says it back
/// through its own pipes, which read as closed once it is gone, so no box
/// holds another's streams. At the end no process of any box is left, and
/// this process holds no descriptor it did not hold before.
#[test]
fn boxes_launched_from_many_threads_at_once_each_work_and_leave_nothing() {
    use std::sync::atomic::{AtomicBool, Ordering};
    const THREADS: usize = 8;
    const BOXES_EACH: usize = 6;
    let name = "boxes_launched_from_many_threads_at_once_each_work_and_leave_nothing";
    let Some(spec) = with_an_identity_of_ours(name, echo_spec()) else {
        return;
    };
    let held_before = descriptors_of_this_process();
    let stop = Arc::new(AtomicBool::new(false));
    let allocators: Vec<JoinHandle<()>> = (0..4)
        .map(|_| {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let held: Vec<Vec<u8>> = (0..64).map(|more| vec![0_u8; 64 + more]).collect();
                    std::hint::black_box(held);
                }
            })
        })
        .collect();
    let launchers: Vec<JoinHandle<Vec<libc::pid_t>>> = (0..THREADS)
        .map(|thread| {
            let spec = spec.clone();
            std::thread::spawn(move || {
                let mut processes = Vec::new();
                for number in 0..BOXES_EACH {
                    let line = format!("thread {thread} box {number}");
                    let (streams, ends) = Streams::pipes().unwrap();
                    let mut launching = spawn(&spec, streams).unwrap();
                    let (output, error) = converse(&mut launching, ends, &line);
                    assert_eq!(output, format!("out:{line}\nagain\n"));
                    assert_eq!(error, format!("err:{line}\n"));
                    processes.push(launching.pid());
                    processes.extend(launching.first_pid());
                }
                processes
            })
        })
        .collect();
    let mut processes = Vec::new();
    for launcher in launchers {
        processes.extend(launcher.join().expect("a launching thread panicked"));
    }
    stop.store(true, Ordering::Relaxed);
    for allocator in allocators {
        allocator.join().unwrap();
    }
    assert_eq!(processes.len(), THREADS * BOXES_EACH * 2);
    for pid in processes {
        assert!(
            gone_within_two_seconds(pid),
            "process {pid} of a box is left"
        );
    }
    assert_eq!(descriptors_of_this_process(), held_before, "descriptors");
}

/// A launch that fails leaves what a launch that works leaves: nothing.
/// Failed on purpose at each stage in turn, the launch is read as failed at
/// that stage, its supervisor ends and is reaped, the box's streams read as
/// closed with nothing said, so no process holds them, and this process
/// holds no descriptor it did not hold before.
#[test]
fn a_launch_that_fails_at_any_stage_leaves_nothing_behind() {
    let name = "a_launch_that_fails_at_any_stage_leaves_nothing_behind";
    let Some(spec) = with_an_identity_of_ours(name, echo_spec()) else {
        return;
    };
    let held_before = descriptors_of_this_process();
    for stage in [
        Stage::Cloned,
        Stage::Mapped,
        Stage::NetworkReady,
        Stage::Mounted,
        Stage::Pivoted,
        Stage::GateOpen,
        Stage::Dropped,
    ] {
        let spec = spec.clone().with_fault(Fault::FailStage(stage));
        let (streams, ends) = Streams::pipes().unwrap();
        let mut launching = spawn(&spec, streams).unwrap();
        let mut events: Vec<String> = Vec::new();
        assert_eq!(
            launching.drive(&mut events).unwrap(),
            Launch::Failed {
                stage,
                errno: libc::EIO
            },
            "{stage:?}: {events:?}"
        );
        let exit = launching.wait().unwrap();
        assert!(!exit.success(), "{stage:?}: {exit:?}");
        drop(ends.input);
        assert_eq!(read_to_the_end(ends.output), "", "{stage:?}: output");
        assert_eq!(read_to_the_end(ends.error), "", "{stage:?}: error stream");
        let processes = [Some(launching.pid()), launching.first_pid()];
        drop(launching);
        for pid in processes.into_iter().flatten() {
            assert!(
                gone_within_two_seconds(pid),
                "{stage:?}: process {pid} is left"
            );
        }
    }
    assert_eq!(descriptors_of_this_process(), held_before, "descriptors");
}

/// A cgroup of a test's own, just below the one this process is in.
struct Leaf {
    path: PathBuf,
    directory: OwnedFd,
}

impl Leaf {
    /// Makes the leaf, or says why this process cannot and returns `None`:
    /// its own cgroup is not delegated to it, as a login session's is not.
    fn new(test: &str) -> Option<Self> {
        let ours = std::fs::read_to_string("/proc/self/cgroup").unwrap();
        let Some(ours) = ours.lines().find_map(|line| line.strip_prefix("0::")) else {
            skip(
                test,
                "this process is in no cgroup of the unified hierarchy",
            );
            return None;
        };
        let path = PathBuf::from(format!("/sys/fs/cgroup{ours}"))
            .join(format!("boxlaunch-{}-{test:.40}", std::process::id()));
        if let Err(refused) = std::fs::create_dir(&path) {
            skip(
                test,
                &format!("this process may not make a cgroup below its own: {refused}"),
            );
            return None;
        }
        let directory = OwnedFd::from(std::fs::File::open(&path).unwrap());
        Some(Self { path, directory })
    }

    /// The processes in the leaf, as this process names them.
    fn processes(&self) -> Vec<libc::pid_t> {
        std::fs::read_to_string(self.path.join("cgroup.procs"))
            .unwrap()
            .lines()
            .map(|pid| pid.parse().unwrap())
            .collect()
    }

    /// The processes in the leaf once `settled` says so of them, or after
    /// two seconds whatever they are.
    fn processes_once(&self, settled: impl Fn(&[libc::pid_t]) -> bool) -> Vec<libc::pid_t> {
        let started = Instant::now();
        loop {
            let processes = self.processes();
            if settled(&processes) || started.elapsed() >= Duration::from_secs(2) {
                return processes;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The line `/proc/<pid>/cgroup` holds for a process in the leaf.
    fn as_proc_says(&self) -> String {
        let below_the_mount = self.path.strip_prefix("/sys/fs/cgroup").unwrap();
        format!("0::/{}", below_the_mount.display())
    }

    /// Removes the leaf, which the kernel allows only once it is empty. The
    /// kernel counts a process of a cgroup until it has let the process go,
    /// which is a moment after its exit was collected and after the leaf's
    /// own list stopped naming it: until then the leaf is busy. So a busy
    /// leaf is tried again, for two seconds. (A daemon waits for
    /// `populated 0` in the leaf's `cgroup.events`.)
    fn remove(self) {
        let started = Instant::now();
        loop {
            match std::fs::remove_dir(&self.path) {
                Ok(()) => return,
                Err(busy)
                    if busy.raw_os_error() == Some(libc::EBUSY)
                        && started.elapsed() < Duration::from_secs(2) =>
                {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(left) => panic!("the leaf is not empty: {left}"),
            }
        }
    }
}

/// The cgroup `/proc` says the process `pid` is in.
fn cgroup_of(pid: libc::pid_t) -> String {
    std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .unwrap()
        .trim()
        .to_owned()
}

/// A33 and A12 in running code. A box given a cgroup is born in it: with
/// its program and the two processes the program started all running, the
/// supervisor, the box's first process and those two are in the leaf, by
/// `/proc` and by the leaf's own list, and this process is not. Ending the
/// box then ends every one of them at once, the supervisor by that signal,
/// and the leaf is empty: the kernel lets it be removed.
#[test]
fn a_box_given_a_cgroup_is_born_in_it_and_ends_with_it() {
    use std::os::fd::AsFd as _;
    let name = "a_box_given_a_cgroup_is_born_in_it_and_ends_with_it";
    let program = LaunchSpec::new(
        OsStr::new("/bin/sh"),
        &[
            OsStr::new("sh"),
            OsStr::new("-c"),
            OsStr::new("sleep 30 & sleep 30 & wait"),
        ],
        &[],
        BOX_ID,
        BOX_ID,
        confined(),
    )
    .unwrap();
    let Some(spec) = with_an_identity_of_ours(name, program) else {
        return;
    };
    let Some(leaf) = Leaf::new(name) else {
        return;
    };
    let spec = spec.with_cgroup(leaf.directory.as_fd()).unwrap();
    let mut launching = spawn(&spec, no_streams()).unwrap();
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let supervisor = launching.pid();
    let first = launching.first_pid().expect("the box has a first process");

    assert_eq!(cgroup_of(supervisor), leaf.as_proc_says(), "the supervisor");
    assert_eq!(cgroup_of(first), leaf.as_proc_says(), "the program");
    let ours = libc::pid_t::try_from(std::process::id()).unwrap();
    assert_ne!(cgroup_of(ours), leaf.as_proc_says(), "this process");
    let inside = leaf.processes_once(|processes| processes.len() >= 4);
    assert_eq!(inside.len(), 4, "{inside:?}");
    assert!(inside.contains(&supervisor) && inside.contains(&first));
    assert!(!inside.contains(&ours), "{inside:?}");

    launching.end(&mut events).unwrap();
    let left = leaf.processes_once(<[libc::pid_t]>::is_empty);
    assert!(left.is_empty(), "processes of the box remain: {left:?}");
    let exit = launching.wait().unwrap();
    assert_eq!(exit.signal(), Some(libc::SIGKILL), "{exit:?}");
    drop(launching);
    leaf.remove();
}

/// A root with the system's programs, a procfs and the box's own cgroup at
/// the usual place, for a box with a range of ids (`sent`) or without one.
fn root_that_shows_its_cgroup(staging: &Path, sent: bool) -> BoxRoot {
    use std::os::fd::AsFd as _;

    let mut opened = vec![("/usr".to_owned(), std::fs::File::open("/usr").unwrap())];
    for libraries in ["/lib", "/lib64"] {
        if let Ok(real) = std::fs::canonicalize(libraries) {
            opened.push((libraries.to_owned(), std::fs::File::open(real).unwrap()));
        }
    }
    let sources: Vec<_> = opened.iter().map(|(_, file)| file.as_fd()).collect();
    let mut requests: Vec<MountRequest> = opened
        .iter()
        .enumerate()
        .map(|(index, (target, _))| at(target, bind(u32::try_from(index).unwrap(), true)))
        .collect();
    requests.push(at("/proc", MountKind::Proc));
    requests.push(at("/sys/fs/cgroup", MountKind::Cgroup));
    if sent {
        BoxRoot::with_sent_binds(staging, requests, &sources).unwrap()
    } else {
        BoxRoot::new(staging, requests, &sources).unwrap()
    }
}

/// A box born in a leaf sees that leaf, and nothing else of the cgroup
/// tree, at the usual place: its own processes are listed there, its own
/// cgroup is the root of what it sees, and it can neither write there nor
/// make a cgroup below. So a program reads its own limits where a runtime
/// looks for them, and has no path to any other cgroup to move to.
/// Both are refused for the view being mounted read-only, as the box's own
/// mount table says it is.
#[test]
fn a_box_in_a_leaf_sees_its_own_cgroup_read_only_and_no_other() {
    use std::os::fd::AsFd as _;
    let name = "a_box_in_a_leaf_sees_its_own_cgroup_read_only_and_no_other";
    let script = format!(
        "cd /sys/fs/cgroup && echo \"listing:$(echo *)\" && \
         echo \"processes:$(tr '\\n' ' ' < cgroup.procs)\" && \
         echo \"own:$(cat /proc/self/cgroup)\" && \
         {{ moving=$( ( echo 1 > cgroup.procs ) 2>&1 ) && echo moved || echo not-moved; }} && \
         {{ making=$( mkdir below 2>&1 ) && echo made || echo not-made; }} && \
         echo \"moving:$moving\" && echo \"making:$making\" && {MOUNT_TABLE}"
    );
    let shell = std::fs::canonicalize("/bin/sh").unwrap();
    let program = LaunchSpec::new(
        shell.as_os_str(),
        &[OsStr::new("sh"), OsStr::new("-c"), OsStr::new(&script)],
        &[],
        BOX_ID,
        BOX_ID,
        confined(),
    )
    .unwrap();
    let Some(spec) = with_an_identity_of_ours(name, program) else {
        return;
    };
    let Some(leaf) = Leaf::new(name) else {
        return;
    };
    let staging = std::env::temp_dir().join(format!("boxlaunch-{}-cgview", std::process::id()));
    std::fs::create_dir_all(&staging).unwrap();
    let ranged = ranged();
    let spec = spec.with_root(root_that_shows_its_cgroup(&staging, ranged));

    // A box that is given no cgroup of its own would be shown the daemon's.
    let refused = spawn(&spec, no_streams()).unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::InvalidInput, "{refused}");

    let spec = spec.with_cgroup(leaf.directory.as_fd()).unwrap();
    let (streams, ends) = Streams::pipes().unwrap();
    let mut launching = spawn(&spec, streams).unwrap();
    let mut events: Vec<String> = Vec::new();
    let reading = launching.drive(&mut events).unwrap();
    let exit = launching.wait();
    drop(launching);
    leaf.remove();
    std::fs::remove_dir_all(&staging).unwrap();
    assert_eq!(reading, Launch::Started, "{events:?}");
    assert!(exit.unwrap().success(), "the shell in the box");

    let said = read_to_the_end(ends.output);
    let line = |start: &str| {
        said.lines()
            .find_map(|line| line.strip_prefix(start))
            .unwrap_or_else(|| panic!("no {start} line: {said:?}"))
            .to_owned()
    };
    let listing = line("listing:");
    assert!(listing.contains("cgroup.procs"), "{listing}");
    assert!(
        !listing.contains("boxlaunch-"),
        "a cgroup beside the box's own is in its sight: {listing}"
    );
    // The program is the first process of its pid namespace, and is listed.
    let processes = line("processes:");
    assert!(
        processes.split(' ').any(|pid| pid == "1"),
        "the program is not in the cgroup it sees: {processes}"
    );
    assert_eq!(line("own:"), "0::/");
    assert!(said.contains("not-moved\n"), "{said:?}");
    assert!(said.contains("not-made\n"), "{said:?}");
    // Refused for the mount being read-only, and not for want of a right:
    // the box user owns the leaf, and might otherwise have done both.
    for refused in [line("moving:"), line("making:")] {
        assert!(refused.contains(READ_ONLY_FILE_SYSTEM), "{refused:?}");
    }
    assert_mount(
        &mounts_of(&said),
        "/sys/fs/cgroup",
        &["ro", "nosuid", "nodev", "noexec"],
        &[],
    );
}

/// A launch whose cgroup is not one is refused when it is spawned, by the
/// kernel, and nothing is left of it.
#[test]
fn a_launch_into_what_is_no_cgroup_is_refused() {
    use std::os::fd::AsFd as _;
    let name = "a_launch_into_what_is_no_cgroup_is_refused";
    let Some(spec) = with_an_identity_of_ours(name, sleep_spec("30")) else {
        return;
    };
    let held_before = descriptors_of_this_process();
    let not_a_cgroup = std::fs::File::open(std::env::temp_dir()).unwrap();
    let spec = spec.with_cgroup(not_a_cgroup.as_fd()).unwrap();
    let refused = spawn(&spec, no_streams()).unwrap_err();
    assert_eq!(refused.raw_os_error(), Some(libc::EBADF), "{refused}");
    drop((spec, not_a_cgroup));
    assert_eq!(descriptors_of_this_process(), held_before, "descriptors");
}

/// The window of a test's terminal: a size no terminal has by default.
const WINDOW: WindowSize = WindowSize {
    rows: 33,
    columns: 101,
};

/// A program on a terminal: it names its terminal, says the terminal's
/// owner and mode, its window, whether it is the controlling terminal
/// (`/dev/tty` opens only for a process that has one), and then what it
/// read. The name is read from `/proc` and not asked of `tty`: one distro's
/// `tty` (uutils coreutils 0.10.0, Ubuntu 26.04) does not end its line on a
/// terminal.
fn terminal_spec(shell: &Path) -> LaunchSpec {
    let script = "readlink /proc/self/fd/0; stat -L -c %u:%g:%a /proc/self/fd/0; stty size; \
        ( : > /dev/tty ) 2> /dev/null && echo controlling; \
        read line; echo \"got:$line\"";
    LaunchSpec::new(
        shell.as_os_str(),
        &[OsStr::new("sh"), OsStr::new("-c"), OsStr::new(script)],
        &[],
        BOX_ID,
        BOX_ID,
        confined(),
    )
    .unwrap()
}

/// Everything that comes out of a terminal's master until its other side
/// is closed, which must happen within two seconds. A master whose slave is
/// closed reads what is left and then fails with `EIO`.
fn read_terminal(master: OwnedFd) -> String {
    use std::os::fd::AsRawFd as _;
    let mut master = std::fs::File::from(master);
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut read = Vec::new();
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let mut watched = libc::pollfd {
            fd: master.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll reads and writes one pollfd on this stack, which
        // outlives the call.
        let ready = unsafe {
            libc::poll(
                &raw mut watched,
                1,
                libc::c_int::try_from(left.as_millis()).unwrap(),
            )
        };
        if ready == -1 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        assert!(
            ready > 0,
            "the terminal's other side is still open (read so far: {:?})",
            String::from_utf8_lossy(&read)
        );
        let mut chunk = [0_u8; 4096];
        match master.read(&mut chunk) {
            Ok(0) => break,
            Ok(count) => read.extend_from_slice(&chunk[..count]),
            Err(closed) if closed.raw_os_error() == Some(libc::EIO) => break,
            Err(error) => panic!("reading the terminal's master: {error}"),
        }
    }
    String::from_utf8(read).unwrap()
}

/// Drives a launch of [`terminal_spec`] to its program, takes the
/// terminal's master, types `hello` into it, waits for the box to end, and
/// returns the lines that came out of the master, the terminal's echo of
/// what was typed among them. The master is handed over before the gate
/// opens, once.
fn converse_on_a_terminal(launching: &mut Launching) -> Vec<String> {
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let at = |note: Note| events.iter().position(|line| *line == note.to_string());
    let handed_over = at(Note::Terminal).expect("the launch handed over its terminal's master");
    assert!(handed_over < at(Note::Gate).unwrap(), "{events:?}");
    let master = launching
        .take_terminal()
        .expect("the daemon holds the master");
    assert!(launching.take_terminal().is_none());
    let mut typed = std::fs::File::from(master.try_clone().unwrap());
    typed.write_all(b"hello\n").unwrap();
    drop(typed);
    let exit = launching.wait().unwrap();
    let said = read_terminal(master);
    assert!(exit.success(), "{exit:?}: {said:?}");
    said.lines().map(str::to_owned).collect()
}

/// A box whose streams are a terminal of its own. The launch makes the
/// terminal, the daemon is handed its master before the gate opens, and the
/// program finds a terminal that is its controlling terminal, with the
/// window it was asked for. What the daemon writes to the master the
/// program reads, and what the program writes comes out of the master,
/// which reads as closed once the box is gone.
#[test]
fn a_box_with_a_terminal_talks_through_the_master_the_daemon_holds() {
    let name = "a_box_with_a_terminal_talks_through_the_master_the_daemon_holds";
    if let Some(why) = host_refuses() {
        skip(name, &why);
        return;
    }
    let spec = terminal_spec(Path::new("/bin/sh"));
    let streams = Streams::terminal(WINDOW).unwrap();
    let Some(mut launching) = launched_or_skip(name, spawn(&spec, streams)) else {
        return;
    };
    let said = converse_on_a_terminal(&mut launching);
    assert!(
        said.iter().any(|told| told.starts_with("/dev/pts/")),
        "{said:?}"
    );
    for line in ["33 101", "controlling", "got:hello"] {
        assert!(said.iter().any(|told| told == line), "{line}: {said:?}");
    }
}

/// What comes out of a terminal's master until `needle` has, within two
/// Waits until `sleep` runs in the box of `first`: `first` itself, or the
/// child the init runs it as. Until then the shell that execs it still
/// holds the terminal and handles its interrupt.
fn program_has_execed(first: libc::pid_t, program: &str) {
    let (namespace, _held) = held_pid_namespace(first);
    let deadline = Instant::now() + Duration::from_secs(2);
    let running = || {
        processes_in(&namespace).iter().any(|pid| {
            std::fs::read_to_string(format!("/proc/{pid}/comm"))
                .is_ok_and(|comm| comm.trim_end() == program)
        })
    };
    while !running() {
        assert!(Instant::now() < deadline, "{program} never ran in the box");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// seconds: everything read so far.
fn read_terminal_until(master: &OwnedFd, needle: &str) -> String {
    use std::os::fd::AsRawFd as _;
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut read = Vec::new();
    while !String::from_utf8_lossy(&read).contains(needle) {
        let left = deadline.saturating_duration_since(Instant::now());
        let mut watched = libc::pollfd {
            fd: master.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll reads and writes one pollfd on this stack, which
        // outlives the call.
        let ready = unsafe {
            libc::poll(
                &raw mut watched,
                1,
                libc::c_int::try_from(left.as_millis()).unwrap(),
            )
        };
        if ready == -1 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        assert!(
            ready > 0,
            "the terminal never said {needle:?} (read so far: {:?})",
            String::from_utf8_lossy(&read)
        );
        let mut chunk = [0_u8; 4096];
        // SAFETY: read into a buffer on this stack of the length given.
        let count =
            unsafe { libc::read(master.as_raw_fd(), chunk.as_mut_ptr().cast(), chunk.len()) };
        assert!(count > 0, "the terminal closed before it said {needle:?}");
        read.extend_from_slice(&chunk[..usize::try_from(count).unwrap()]);
    }
    String::from_utf8(read).unwrap()
}

/// The window of a box's terminal is the daemon's to change, through the
/// master it holds, at any time: the terminal takes the new size, and the
/// kernel tells the program's process group so (`SIGWINCH`), as it does
/// when a person resizes a window. Nothing of the launcher is involved
/// after the hand-over: this is what a daemon relays from its client.
#[test]
fn the_daemon_resizes_a_boxs_terminal_through_its_master() {
    use std::os::fd::AsRawFd as _;
    let name = "the_daemon_resizes_a_boxs_terminal_through_its_master";
    if let Some(why) = host_refuses() {
        skip(name, &why);
        return;
    }
    // The shell waits in `wait`, which a trapped signal interrupts in every
    // shell; the signal's handler says the size it finds.
    let script = "trap 'echo \"winch:$(stty size)\"; kill $nap' WINCH; echo \"first:$(stty size)\"; \
        sleep 5 & nap=$!; echo ready; wait $nap; echo \"last:$(stty size)\"";
    let spec = LaunchSpec::new(
        OsStr::new("/bin/sh"),
        &[OsStr::new("sh"), OsStr::new("-c"), OsStr::new(script)],
        &[],
        BOX_ID,
        BOX_ID,
        confined(),
    )
    .unwrap();
    let Some(mut launching) =
        launched_or_skip(name, spawn(&spec, Streams::terminal(WINDOW).unwrap()))
    else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let master = launching
        .take_terminal()
        .expect("the daemon holds the master");
    let before = read_terminal_until(&master, "ready");
    assert!(before.contains("first:33 101"), "{before:?}");

    let wider = libc::winsize {
        ws_row: 40,
        ws_col: 120,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: TIOCSWINSZ reads one `winsize` on this stack, which outlives
    // the call.
    let set = unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ, &raw const wider) };
    assert_eq!(set, 0, "{}", io::Error::last_os_error());

    let exit = launching.wait().unwrap();
    let after = read_terminal(master);
    assert!(exit.success(), "{exit:?}: {after:?}");
    for line in ["winch:40 120", "last:40 120"] {
        assert!(after.lines().any(|told| told == line), "{line}: {after:?}");
    }
}

/// The settings of a box's terminal are the daemon's to change through the
/// master too, as a client's terminal modes are applied for it: with echo
/// turned off from outside, what the daemon types is read by the program
/// and not written back, and the program finds echo off when it asks.
#[test]
fn the_daemon_sets_a_boxs_terminal_modes_through_its_master() {
    use std::os::fd::AsRawFd as _;
    let name = "the_daemon_sets_a_boxs_terminal_modes_through_its_master";
    if let Some(why) = host_refuses() {
        skip(name, &why);
        return;
    }
    let script = "echo ready; read line; echo \"got:$line\"; \
        stty -a | tr ' ;' '\\n\\n' | grep -x -e -echo -e echo";
    let spec = LaunchSpec::new(
        OsStr::new("/bin/sh"),
        &[OsStr::new("sh"), OsStr::new("-c"), OsStr::new(script)],
        &[],
        BOX_ID,
        BOX_ID,
        confined(),
    )
    .unwrap();
    let Some(mut launching) =
        launched_or_skip(name, spawn(&spec, Streams::terminal(WINDOW).unwrap()))
    else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let master = launching
        .take_terminal()
        .expect("the daemon holds the master");
    read_terminal_until(&master, "ready");

    // SAFETY: an all-zero `termios` is a valid one to overwrite.
    let mut modes: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: tcgetattr writes one `termios`, which outlives the call.
    let got = unsafe { libc::tcgetattr(master.as_raw_fd(), &raw mut modes) };
    assert_eq!(got, 0, "{}", io::Error::last_os_error());
    assert_ne!(modes.c_lflag & libc::ECHO, 0, "a new terminal echoes");
    modes.c_lflag &= !libc::ECHO;
    // SAFETY: tcsetattr reads one `termios`, which outlives the call.
    let set = unsafe { libc::tcsetattr(master.as_raw_fd(), libc::TCSANOW, &raw const modes) };
    assert_eq!(set, 0, "{}", io::Error::last_os_error());

    let mut typed = std::fs::File::from(master.try_clone().unwrap());
    typed.write_all(b"hello\n").unwrap();
    drop(typed);
    let exit = launching.wait().unwrap();
    let after = read_terminal(master);
    assert!(exit.success(), "{exit:?}: {after:?}");
    let lines: Vec<&str> = after.lines().collect();
    assert!(lines.contains(&"got:hello"), "{after:?}");
    assert!(
        !lines.contains(&"hello"),
        "what was typed was written back with echo off: {after:?}"
    );
    assert!(
        lines.contains(&"-echo") && !lines.contains(&"echo"),
        "{after:?}"
    );
}

/// The number of the terminal whose master this is, asked of the master:
/// the name its other side has in the terminal filesystem it was made in.
fn terminal_number(master: &OwnedFd) -> u32 {
    use std::os::fd::AsRawFd as _;
    let mut number: libc::c_uint = 0;
    // SAFETY: TIOCGPTN writes one unsigned int, which outlives the call.
    let asked = unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCGPTN, &raw mut number) };
    assert_eq!(asked, 0, "{}", io::Error::last_os_error());
    number
}

/// A hook writes to a box's terminal before the box's program runs. The box
/// is held at its gate, complete, and the daemon holds its terminal's
/// master, which tells it the terminal's number. A command that joins the
/// box opens that terminal by its name inside the box and writes to it: the
/// box user owns the terminal, so it may. What it wrote comes out of the
/// master before anything of the program's, and the daemon never held the
/// terminal's other side to make that happen.
#[test]
fn a_hook_writes_to_a_held_boxs_terminal_before_its_program_runs() {
    let name = "a_hook_writes_to_a_held_boxs_terminal_before_its_program_runs";
    if !a_command_may_join(name) {
        return;
    }
    if let Some(why) = host_refuses() {
        skip(name, &why);
        return;
    }
    let spec = shell_spec("echo \"from the program\"").with_held_gate();
    let Some(mut the_box) =
        launched_or_skip(name, spawn(&spec, Streams::terminal(WINDOW).unwrap()))
    else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        the_box.drive(&mut events).unwrap(),
        Launch::Expecting(Stage::GateOpen),
        "{events:?}"
    );
    let master = the_box
        .take_terminal()
        .expect("the master is the daemon's before the gate");
    let terminal = format!("/dev/pts/{}", terminal_number(&master));

    let hook = shell_spec(&format!("echo \"from the hook\" > {terminal}"));
    let mut command = the_box.join(&hook, no_streams()).unwrap();
    assert_eq!(
        command.drive(&mut Vec::<String>::new()).unwrap(),
        Launch::Started
    );
    let exit = command.wait().unwrap();
    assert!(
        exit.success(),
        "the hook could not write to {terminal}: {exit:?}"
    );
    drop(command);
    let first = read_terminal_until(&master, "from the hook");
    assert!(!first.contains("from the program"), "{first:?}");

    the_box.release(&mut events);
    assert_eq!(
        the_box.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let exit = the_box.wait().unwrap();
    let rest = read_terminal(master);
    assert!(exit.success(), "{exit:?}: {rest:?}");
    assert!(rest.contains("from the program"), "{rest:?}");
}

/// The children of the process `pid`, as this process's pid namespace
/// names them.
fn children_of(pid: libc::pid_t) -> Vec<libc::pid_t> {
    std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"))
        .unwrap_or_default()
        .split_whitespace()
        .map(|child| child.parse().unwrap())
        .collect()
}

/// The children of `pid` once it has `count` of them, or those it has after
/// two seconds.
fn children_once(pid: libc::pid_t, count: usize) -> Vec<libc::pid_t> {
    let started = Instant::now();
    while children_of(pid).len() < count && started.elapsed() < Duration::from_secs(2) {
        std::thread::sleep(Duration::from_millis(10));
    }
    children_of(pid)
}

/// Whether the process `pid` ends within two seconds: it is gone, or it has
/// ended and waits for a parent that would reap it.
fn ends_soon(pid: libc::pid_t) -> bool {
    let started = Instant::now();
    loop {
        let state = std::fs::read_to_string(format!("/proc/{pid}/status"))
            .ok()
            .and_then(|status| {
                let line = status
                    .lines()
                    .find_map(|line| line.strip_prefix("State:"))?;
                Some(line.trim().to_owned())
            });
        if state.as_deref().is_none_or(|state| state.starts_with('Z')) {
            return true;
        }
        if started.elapsed() >= Duration::from_secs(2) {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Stopping a command on a terminal ends the jobs of its session, as
/// minimal does today for an exec on a terminal. A shell with job control
/// puts each job in a process group of its own, so the signal for the
/// shell's group reaches none of them: the daemon sends each its own. One
/// job here ends at the signal and one ignores it. The shell, ended, is
/// kept by its supervisor, so its number still names the session: the job
/// that is left is found, and ended when the stop is. Only then does the
/// supervisor exit, with the status of the shell the signal ended. The box
/// runs on.
#[test]
fn stopping_a_command_on_a_terminal_ends_the_jobs_of_its_session() {
    let name = "stopping_a_command_on_a_terminal_ends_the_jobs_of_its_session";
    if !a_command_may_join(name) {
        return;
    }
    let Some(the_box) = a_running_box(name) else {
        return;
    };
    if ranged() {
        // A box with a range of ids and no root of its own cannot be given a
        // terminal (the host's terminals belong to a group no box maps).
        skip(
            name,
            "a ranged box without a root has no terminal of its own",
        );
        return;
    }
    let mut command = the_box
        .join(&shell_spec(TWO_JOBS), Streams::terminal(WINDOW).unwrap())
        .unwrap();
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        command.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let master = command.take_terminal().expect("the command's terminal");
    a_stop_ends_the_jobs_of_the_session(&the_box, command, master);
}

/// The same on a terminal the daemon made, as a session of minimal's has
/// today. The launch took it as the shell's controlling terminal, so the
/// shell has job control whatever shell it is, and a stop finds the jobs of
/// its session. A box with a range of ids has this terminal too: it is
/// given to the box user and needs no name in the box.
#[test]
fn stopping_a_command_on_a_given_terminal_ends_the_jobs_of_its_session() {
    let name = "stopping_a_command_on_a_given_terminal_ends_the_jobs_of_its_session";
    if !a_command_may_join(name) {
        return;
    }
    let Some(the_box) = a_running_box(name) else {
        return;
    };
    let (master, slave) = a_terminal_of_the_daemons();
    let mut command = the_box
        .join(
            &shell_spec(TWO_JOBS),
            Streams::given_terminal(slave).unwrap(),
        )
        .unwrap();
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        command.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    a_stop_ends_the_jobs_of_the_session(&the_box, command, master);
}

/// A stop with `SIGKILL` ends the jobs of the session as well, though the
/// supervisor reaps the shell as soon as it has ended it.
#[test]
fn a_kill_of_a_command_on_a_terminal_ends_the_jobs_of_its_session() {
    let name = "a_kill_of_a_command_on_a_terminal_ends_the_jobs_of_its_session";
    if !a_command_may_join(name) {
        return;
    }
    let Some(the_box) = a_running_box(name) else {
        return;
    };
    // Whether the shell was reaped before its session was looked up differs
    // from run to run.
    for round in 0..10 {
        let (master, slave) = a_terminal_of_the_daemons();
        let mut command = the_box
            .join(
                &shell_spec(TWO_JOBS),
                Streams::given_terminal(slave).unwrap(),
            )
            .unwrap();
        let mut events: Vec<String> = Vec::new();
        assert_eq!(
            command.drive(&mut events).unwrap(),
            Launch::Started,
            "{events:?}"
        );
        read_terminal_until(&master, "ignoring");
        let jobs = children_once(command.first_pid().unwrap(), 2);
        assert_eq!(jobs.len(), 2, "{jobs:?}");
        command.stop(libc::SIGKILL).unwrap();
        for job in jobs {
            assert!(ends_soon(job), "round {round}: a job still runs");
        }
        let exit = command.wait().unwrap();
        assert_eq!(exit.code(), Some(128 + libc::SIGKILL), "{exit:?}");
        // Open until here, so that no hangup ended the jobs.
        drop(master);
    }
}

/// A shell with job control and two jobs. The second job says so once it
/// ignores the signal: before that it would end at it like the first.
const TWO_JOBS: &str =
    "set -m; sleep 300 & (trap '' TERM; echo ignoring; exec sleep 301) & read line";

/// What a stop is to do to `command`, which runs [`TWO_JOBS`] in `the_box`
/// on the terminal whose master is `master`.
fn a_stop_ends_the_jobs_of_the_session(
    the_box: &Launching,
    mut command: Launching,
    master: OwnedFd,
) {
    let first = the_box.first_pid().unwrap();
    let mut events: Vec<String> = Vec::new();
    read_terminal_until(&master, "ignoring");
    let shell = command.first_pid().unwrap();
    let jobs = children_once(shell, 2);
    assert_eq!(jobs.len(), 2, "{jobs:?}");
    assert!(command.still_runs().unwrap());

    command.stop(libc::SIGTERM).unwrap();
    assert!(ends_soon(shell), "the shell, at the signal for its group");
    let ended = jobs.iter().filter(|job| ends_soon(**job)).count();
    assert_eq!(ended, 1, "one job ends at the signal and one ignores it");
    assert!(command.still_runs().unwrap(), "the job that ignores it");
    assert!(
        !command.exited_within(Duration::from_millis(200)).unwrap(),
        "the supervisor keeps the command it was told to stop"
    );

    command.end(&mut events).unwrap();
    let exit = command.wait().unwrap();
    assert_eq!(exit.code(), Some(128 + libc::SIGTERM), "{exit:?}");
    assert_eq!(command.first_exit(), Some(FirstExit::Signal(libc::SIGTERM)));
    for job in jobs {
        assert!(ends_soon(job), "a job of the stopped command still runs");
    }
    assert!(!command.still_runs().unwrap());
    assert!(Path::new(&format!("/proc/{first}")).exists());
    drop(master);
}

/// A command that is stopped is kept until the stop is over. Its shell ends
/// at the signal, and a child in its group ignores it. The supervisor keeps
/// the shell unreaped, so its number still names the group and `end` reaches
/// the child. A signal that is no stop keeps nothing: the supervisor exits
/// with the command, as before, and a child that ignored the signal is then
/// the box's.
#[test]
fn a_stopped_command_is_kept_until_the_rest_of_its_group_is_ended() {
    let name = "a_stopped_command_is_kept_until_the_rest_of_its_group_is_ended";
    if !a_command_may_join(name) {
        return;
    }
    let Some(the_box) = a_running_box(name) else {
        return;
    };
    let first = the_box.first_pid().unwrap();
    let script = "(trap '' TERM; echo ignoring; exec sleep 300) & wait";
    for stop in [true, false] {
        let (streams, ends) = Streams::pipes().unwrap();
        let mut command = the_box.join(&shell_spec(script), streams).unwrap();
        let mut events: Vec<String> = Vec::new();
        assert_eq!(
            command.drive(&mut events).unwrap(),
            Launch::Started,
            "{events:?}"
        );
        read_terminal_until(&ends.output, "ignoring");
        let shell = command.first_pid().unwrap();
        let children = children_once(shell, 1);
        let &[child] = children.as_slice() else {
            panic!("the shell's one child: {children:?}");
        };

        if stop {
            command.stop(libc::SIGTERM).unwrap();
        } else {
            command.signal_group(libc::SIGTERM).unwrap();
        }
        assert!(ends_soon(shell), "the shell, at the signal for its group");
        if stop {
            assert!(command.still_runs().unwrap(), "the child that ignores it");
            assert!(
                !command.exited_within(Duration::from_millis(200)).unwrap(),
                "the supervisor keeps the command it was told to stop"
            );
            command.end(&mut events).unwrap();
        }
        let exit = command.wait().unwrap();
        assert_eq!(exit.code(), Some(128 + libc::SIGTERM), "{exit:?}");
        assert_eq!(command.first_exit(), Some(FirstExit::Signal(libc::SIGTERM)));
        assert!(!command.still_runs().unwrap());
        assert_eq!(ends_soon(child), stop, "the child, stop: {stop}");
    }
    assert!(Path::new(&format!("/proc/{first}")).exists());
}

/// A stop whose command ignores it is over at `end`: the supervisor reaps
/// the command when the `SIGKILL` ends it, and `wait` returns its end.
#[test]
fn a_stopped_command_that_ignores_the_stop_is_reaped_at_its_end() {
    let name = "a_stopped_command_that_ignores_the_stop_is_reaped_at_its_end";
    if !a_command_may_join(name) {
        return;
    }
    let Some(the_box) = a_running_box(name) else {
        return;
    };
    let script = "trap '' TERM; echo ignoring; while :; do sleep 0.05; done";
    let (streams, ends) = Streams::pipes().unwrap();
    let mut command = the_box.join(&shell_spec(script), streams).unwrap();
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        command.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    read_terminal_until(&ends.output, "ignoring");
    command.stop(libc::SIGTERM).unwrap();
    assert!(
        !command.exited_within(Duration::from_millis(200)).unwrap(),
        "the command ignores the stop"
    );
    command.end(&mut events).unwrap();
    assert!(
        command.exited_within(Duration::from_secs(10)).unwrap(),
        "the supervisor reaps the command the SIGKILL ended"
    );
    let exit = command.wait().unwrap();
    assert_eq!(exit.code(), Some(128 + libc::SIGKILL), "{exit:?}");
    assert_eq!(command.first_exit(), Some(FirstExit::Signal(libc::SIGKILL)));
}

/// A terminal made on this side, as minimal makes a box's today: its
/// master, and the end a box is given.
fn a_terminal_of_the_daemons() -> (OwnedFd, OwnedFd) {
    use std::os::fd::FromRawFd as _;
    let (mut master, mut slave) = (-1, -1);
    // SAFETY: openpty writes two descriptors into locals that outlive the
    // call; it is asked for no name, no modes and no window.
    let made = unsafe {
        libc::openpty(
            &raw mut master,
            &raw mut slave,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    assert_eq!(made, 0, "{}", io::Error::last_os_error());
    // SAFETY: openpty succeeded, so both are open descriptors that nothing
    // else owns.
    unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) }
}

/// Today's shape of a box's terminal under the launcher: minimal makes a
/// box's terminal on the daemon's side and gives the box its other end
/// ([`Streams::given_terminal`]). The program is `cat`, which opens no
/// terminal by itself, so what its own line of `/proc` says is the launch's
/// doing: it leads a session whose controlling terminal is the one given,
/// and its group is that terminal's foreground group. A shell would hide
/// this, because bash takes the terminal of its input as it starts and dash
/// does not.
///
/// What the daemon wrote into the box's end before the launch comes out of
/// the master first: that is how minimal writes its banners today. Nothing
/// is handed over, since the daemon holds the master already, and the
/// daemon's copy of the box's end closed with the launch: once the box is
/// gone the master reads to its end at once.
#[test]
fn a_given_terminal_is_the_programs_controlling_terminal() {
    use std::os::unix::fs::MetadataExt as _;
    let name = "a_given_terminal_is_the_programs_controlling_terminal";
    let (master, slave) = a_terminal_of_the_daemons();
    let mut box_end = std::fs::File::from(slave.try_clone().unwrap());
    box_end.write_all(b"banner\n").unwrap();
    // The terminal's number as a process's line of /proc carries it.
    let device = box_end.metadata().unwrap().rdev();
    let (major, minor) = (
        u64::from(libc::major(device)),
        u64::from(libc::minor(device)),
    );
    let device = (minor & 0xff) | (major << 8) | ((minor & !0xff) << 12);
    drop(box_end);
    let spec = LaunchSpec::new(
        OsStr::new("/bin/cat"),
        &[OsStr::new("cat"), OsStr::new("/proc/self/stat")],
        &[],
        BOX_ID,
        BOX_ID,
        confined(),
    )
    .unwrap();
    let Some(spec) = with_an_identity_of_ours(name, spec) else {
        return;
    };
    let streams = Streams::given_terminal(slave).unwrap();
    assert!(streams.is_terminal());
    let Some(mut launching) = launched_or_skip(name, spawn(&spec, streams)) else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    assert!(
        launching.take_terminal().is_none(),
        "the daemon made this terminal: no master is handed over"
    );
    let exit = launching.wait().unwrap();
    let began = Instant::now();
    let said = read_terminal(master);
    assert!(
        began.elapsed() < Duration::from_millis(1500),
        "the box is gone and its terminal does not read to its end: the daemon kept the box's end"
    );
    assert!(exit.success(), "{exit:?}: {said:?}");
    let (_, line) = said
        .split_once("banner")
        .unwrap_or_else(|| panic!("the banner is missing: {said:?}"));
    // After the name: state, parent, group, session, terminal, foreground group.
    let (_, numbers) = line
        .rsplit_once(')')
        .unwrap_or_else(|| panic!("no line of /proc after the banner: {said:?}"));
    let numbers: Vec<&str> = numbers.split_whitespace().collect();
    let [_, _, group, session, terminal, foreground, ..] = numbers[..] else {
        panic!("a short line of /proc: {said:?}");
    };
    assert_eq!(session, group, "the program leads its session: {said:?}");
    assert_eq!(
        terminal.parse::<u64>().unwrap(),
        device,
        "the controlling terminal is the one given: {said:?}"
    );
    assert_eq!(
        foreground, group,
        "the program's group is the terminal's foreground group: {said:?}"
    );
}

/// Only the box end of a terminal is taken as a given terminal: a master,
/// which is the daemon's to keep, and a descriptor that is no terminal are
/// refused before anything is launched. So is the box end of a terminal
/// whose master is closed, which is a terminal no longer.
#[test]
fn a_given_terminal_is_a_terminals_box_end() {
    let (master, hung_up) = a_terminal_of_the_daemons();
    let refused = |end: OwnedFd| {
        Streams::given_terminal(end)
            .expect_err("taken as a box's terminal")
            .kind()
    };
    assert_eq!(refused(master), io::ErrorKind::InvalidInput, "a master");
    let null = OwnedFd::from(std::fs::File::open("/dev/null").unwrap());
    assert_eq!(refused(null), io::ErrorKind::InvalidInput, "no terminal");
    assert_eq!(
        refused(hung_up),
        io::ErrorKind::InvalidInput,
        "its master is closed"
    );
    let (master, slave) = a_terminal_of_the_daemons();
    assert!(Streams::given_terminal(slave).unwrap().is_terminal());
    drop(master);
}

/// A stream given beside a box's terminal is the program's as it is: what
/// the program writes there goes there and not to the terminal, whose end
/// is still its input and its other stream. A terminal is not given beside
/// one, and nothing is beside streams that are no given terminal.
#[test]
fn a_stream_beside_a_given_terminal_is_the_programs_as_it_is() {
    let name = "a_stream_beside_a_given_terminal_is_the_programs_as_it_is";
    let (_master, slave) = a_terminal_of_the_daemons();
    let (_other_master, other) = a_terminal_of_the_daemons();
    let refused = Streams::given_terminal(slave)
        .unwrap()
        .beside_its_terminal(Some(other), None)
        .expect_err("a terminal beside a terminal");
    assert_eq!(refused.kind(), io::ErrorKind::InvalidInput);
    let (_, write) = io::pipe().unwrap();
    let refused = Streams::null()
        .unwrap()
        .beside_its_terminal(Some(write.into()), None)
        .expect_err("a stream beside no terminal");
    assert_eq!(refused.kind(), io::ErrorKind::InvalidInput);

    let (master, slave) = a_terminal_of_the_daemons();
    let (mut read, write) = io::pipe().unwrap();
    let script = "[ -t 0 ] && [ ! -t 1 ] && [ -t 2 ] && echo beside; echo shown >&2";
    let Some(spec) = with_an_identity_of_ours(name, shell_spec(script)) else {
        return;
    };
    let streams = Streams::given_terminal(slave)
        .unwrap()
        .beside_its_terminal(Some(write.into()), None)
        .unwrap();
    assert!(streams.is_terminal());
    let Some(mut launching) = launched_or_skip(name, spawn(&spec, streams)) else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let exit = launching.wait().unwrap();
    let said = read_terminal(master);
    let mut written = String::new();
    read.read_to_string(&mut written).unwrap();
    assert!(exit.success(), "{exit:?}: {said:?} {written:?}");
    assert_eq!(written, "beside\n");
    assert!(
        said.contains("shown") && !said.contains("beside"),
        "{said:?}"
    );
}

/// The daemon's lever on a given terminal is its master, as on a terminal
/// of the box's own: closing it is the end of the program's input, at once.
#[test]
fn closing_the_master_of_a_given_terminal_ends_its_programs_input() {
    let name = "closing_the_master_of_a_given_terminal_ends_its_programs_input";
    let (master, slave) = a_terminal_of_the_daemons();
    // The first process of a pid namespace is not ended by a hang-up it has
    // no handler for; its read ends, and it says so by its exit.
    let Some(spec) = with_an_identity_of_ours(name, shell_spec("read line; exit 42")) else {
        return;
    };
    let streams = Streams::given_terminal(slave).unwrap();
    let Some(mut launching) = launched_or_skip(name, spawn(&spec, streams)) else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    assert!(
        !launching.exited_within(Duration::from_millis(200)).unwrap(),
        "the program reads its terminal"
    );
    drop(master);
    assert!(
        launching.exited_within(Duration::from_secs(2)).unwrap(),
        "the program still reads a terminal whose master is closed"
    );
    assert_eq!(launching.wait().unwrap().code(), Some(42));
}

/// A root a shell can run in, with a procfs, `others` besides and, when
/// `devices`, the device directory at `/dev`; planned for a box with a
/// range of ids (`sent`) or for one mapped onto this user.
fn root_with_devices(
    staging: &Path,
    sent: bool,
    devices: bool,
    others: Vec<MountRequest>,
) -> BoxRoot {
    use std::os::fd::AsFd as _;

    let mut opened = vec![("/usr".to_owned(), std::fs::File::open("/usr").unwrap())];
    for libraries in ["/lib", "/lib64"] {
        if let Ok(real) = std::fs::canonicalize(libraries) {
            opened.push((libraries.to_owned(), std::fs::File::open(real).unwrap()));
        }
    }
    let sources: Vec<_> = opened.iter().map(|(_, file)| file.as_fd()).collect();
    let mut requests: Vec<MountRequest> = opened
        .iter()
        .enumerate()
        .map(|(index, (target, _))| at(target, bind(u32::try_from(index).unwrap(), true)))
        .collect();
    requests.push(at("/proc", MountKind::Proc));
    if devices {
        requests.push(at("/dev", MountKind::Devices));
    }
    requests.extend(others);
    if sent {
        BoxRoot::with_sent_binds(staging, requests, &sources).unwrap()
    } else {
        BoxRoot::new(staging, requests, &sources).unwrap()
    }
}

/// What a program on a given terminal says of its terminal's name, from
/// inside a root of its own: what `tty` (the C library's `ttyname`) finds,
/// whether `/dev/console` is there, the device, inode and device number of
/// its input and of `/dev/console` (`-` when it is absent), the mount at
/// `/dev/console`, and a line written to `/dev/console` by name.
const NAMES_ITS_TERMINAL: &str = "echo \"tty:$(tty)\"; \
    if [ -e /dev/console ]; then echo console-present; else echo console-absent; fi; \
    echo \"input:$(stat -L -c %d:%i:%t:%T /proc/self/fd/0)\"; \
    echo \"console:$(stat -c %d:%i:%t:%T /dev/console 2>/dev/null || echo -)\"; \
    echo \"mount:$(grep ' /dev/console ' /proc/self/mountinfo)\"; \
    ( echo by-name > /dev/console ) 2>/dev/null; true";

/// Launches [`NAMES_ITS_TERMINAL`] in a root with a device directory, on
/// `streams`, and returns what came out of `master`; `None`, after saying
/// why, where this host cannot launch the box.
fn names_its_terminal(test: &str, master: OwnedFd, streams: Streams) -> Option<Vec<String>> {
    let shell = std::fs::canonicalize("/bin/sh").unwrap();
    assert!(shell.starts_with("/usr"), "{}", shell.display());
    let program = LaunchSpec::new(
        shell.as_os_str(),
        &[
            OsStr::new("sh"),
            OsStr::new("-c"),
            OsStr::new(NAMES_ITS_TERMINAL),
        ],
        &[],
        BOX_ID,
        BOX_ID,
        confined(),
    )
    .unwrap();
    let spec = with_an_identity_of_ours(test, program)?;
    let staging =
        std::env::temp_dir().join(format!("boxlaunch-{}-{}", std::process::id(), test.len()));
    std::fs::create_dir_all(&staging).unwrap();
    let ranged = ranged();
    let spec = spec.with_root(root_with_devices(&staging, ranged, true, Vec::new()));
    let Some(mut launching) = launched_or_skip(test, spawn(&spec, streams)) else {
        std::fs::remove_dir_all(&staging).unwrap();
        return None;
    };
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let exit = launching.wait().unwrap();
    let said = read_terminal(master);
    drop(launching);
    std::fs::remove_dir_all(&staging).unwrap();
    assert!(exit.success(), "{exit:?}: {said:?}");
    Some(
        said.lines()
            .map(|line| line.trim_end().to_owned())
            .collect(),
    )
}

/// The value of the line `field...` that a program said.
fn said_field<'a>(said: &'a [String], field: &str) -> &'a str {
    said.iter()
        .find_map(|line| line.strip_prefix(field))
        .unwrap_or_else(|| panic!("no {field} in what the program said: {said:?}"))
}

/// M7 in running code. A box given a terminal the daemon made, in a root of
/// its own, finds that terminal at `/dev/console`: the C library names its
/// input so (`ttyname` matches the device and inode), the name is the
/// terminal itself (the same device, inode and device number as the
/// program's input), mounted from a terminal filesystem and writable, and
/// what is written there by name comes out of the daemon's master. The
/// daemon's terminal filesystem is not the box's, so without the console
/// the box would hold a terminal with no name (the next test).
#[test]
fn a_given_terminal_is_the_console_of_a_box_with_a_root_of_its_own() {
    let name = "a_given_terminal_is_the_console_of_a_box_with_a_root_of_its_own";
    let (master, slave) = a_terminal_of_the_daemons();
    let streams = Streams::given_terminal(slave).unwrap();
    let Some(said) = names_its_terminal(name, master, streams) else {
        return;
    };
    assert_eq!(said_field(&said, "tty:"), "/dev/console", "{said:?}");
    assert!(
        said.iter().any(|line| line == "console-present"),
        "{said:?}"
    );
    assert_eq!(
        said_field(&said, "console:"),
        said_field(&said, "input:"),
        "/dev/console is not the program's terminal: {said:?}"
    );
    let mount = said_field(&said, "mount:");
    let fields: Vec<&str> = mount.split_whitespace().collect();
    assert!(fields.contains(&"devpts"), "{mount:?}");
    assert!(
        fields
            .get(5)
            .is_some_and(|options| options.split(',').any(|option| option == "rw")),
        "{mount:?}"
    );
    assert!(said.iter().any(|line| line == "by-name"), "{said:?}");
}

/// The negative control of the test before: the same box on the same kind
/// of terminal, given as three plain streams and not as a terminal, gets no
/// console. Its program holds the daemon's terminal, which the box's own
/// terminal filesystem does not show: `ttyname` finds no name for it, and
/// `/dev/console` is not there. So the name the test before finds is the
/// console's doing.
#[test]
fn a_terminal_given_as_plain_streams_has_no_name_in_the_box() {
    let name = "a_terminal_given_as_plain_streams_has_no_name_in_the_box";
    let (master, slave) = a_terminal_of_the_daemons();
    let streams = Streams::new(
        Stream::given(slave.try_clone().unwrap()),
        Stream::given(slave.try_clone().unwrap()),
        Stream::given(slave),
    );
    let Some(said) = names_its_terminal(name, master, streams) else {
        return;
    };
    assert!(
        !said_field(&said, "tty:").starts_with('/'),
        "the terminal has a name in the box: {said:?}"
    );
    assert!(said.iter().any(|line| line == "console-absent"), "{said:?}");
    assert_eq!(said_field(&said, "console:"), "-", "{said:?}");
    assert_eq!(said_field(&said, "mount:"), "", "{said:?}");
    assert!(!said.iter().any(|line| line == "by-name"), "{said:?}");
}

/// What the kernel refuses (M7) is refused before anything is launched: a
/// given terminal for a root with no device directory at `/dev`, and for a
/// root with a mount at `/dev/console`. The console is the box's terminal
/// or the box is not launched; nothing is dropped and nothing overridden.
#[test]
fn a_given_terminal_without_a_place_for_its_console_is_refused() {
    let name = "a_given_terminal_without_a_place_for_its_console_is_refused";
    let Some(spec) = with_an_identity_of_ours(name, shell_spec("exit 0")) else {
        return;
    };
    let staging = std::env::temp_dir().join(format!("boxlaunch-{}-noconsole", std::process::id()));
    std::fs::create_dir_all(&staging).unwrap();
    let ranged = ranged();
    let taken = vec![at("/dev/console", MountKind::Tmpfs { mode: 0o755 })];
    for (why, root) in [
        (
            "no device directory",
            root_with_devices(&staging, ranged, false, Vec::new()),
        ),
        (
            "a mount at /dev/console",
            root_with_devices(&staging, ranged, true, taken),
        ),
    ] {
        let (_master, slave) = a_terminal_of_the_daemons();
        let streams = Streams::given_terminal(slave).unwrap();
        let refused = spawn(&spec.clone().with_root(root), streams)
            .expect_err("launched without a place for its console");
        assert_eq!(
            refused.kind(),
            io::ErrorKind::InvalidInput,
            "{why}: {refused}"
        );
        assert!(refused.to_string().contains("console"), "{why}: {refused}");
    }
    std::fs::remove_dir_all(&staging).unwrap();
}

/// The console is bound only if the path the launch opens again is the
/// terminal the daemon was given. Here the daemon names it by the path of
/// another terminal it holds (`Fault::ConsoleNamedBy`), as a path swapped
/// under the launch would: the launch finds another device number and
/// inode there and fails its mounts with `ESTALE`. The box never runs, so
/// no `/dev/console` is ever made of the other terminal, and nothing comes
/// out of either master.
#[test]
fn a_console_whose_path_names_another_terminal_fails_the_mounts() {
    use std::os::fd::AsRawFd as _;
    let name = "a_console_whose_path_names_another_terminal_fails_the_mounts";
    let Some(spec) = with_an_identity_of_ours(name, shell_spec("echo ran > /dev/console")) else {
        return;
    };
    let (master, slave) = a_terminal_of_the_daemons();
    let (other_master, other_slave) = a_terminal_of_the_daemons();
    let staging =
        std::env::temp_dir().join(format!("boxlaunch-{}-swapconsole", std::process::id()));
    std::fs::create_dir_all(&staging).unwrap();
    let ranged = ranged();
    let spec = spec
        .with_root(root_with_devices(&staging, ranged, true, Vec::new()))
        .with_fault(Fault::ConsoleNamedBy(other_slave.as_raw_fd()));
    let streams = Streams::given_terminal(slave).unwrap();
    let Some(mut launching) = launched_or_skip(name, spawn(&spec, streams)) else {
        std::fs::remove_dir_all(&staging).unwrap();
        return;
    };
    let mut events: Vec<String> = Vec::new();
    let reading = launching.drive(&mut events).unwrap();
    let exit = launching.wait().unwrap();
    drop(launching);
    std::fs::remove_dir_all(&staging).unwrap();
    assert_eq!(
        reading,
        Launch::Failed {
            stage: Stage::Mounted,
            errno: libc::ESTALE,
        },
        "{events:?}"
    );
    assert_eq!(read_terminal(master), "", "the box's program ran: {exit:?}");
    drop(other_slave);
    assert_eq!(
        read_terminal(other_master),
        "",
        "the other terminal was written"
    );
}

/// D7 in running code. With the program running on a terminal of the box's
/// own, its three streams are that terminal, it holds nothing else (the
/// master least of all), and its supervisor holds no stream. The daemon's
/// master is then the only one: closing it is the end of the program's
/// input, at once.
#[test]
fn the_daemons_master_is_the_only_one_of_a_boxs_terminal() {
    let name = "the_daemons_master_is_the_only_one_of_a_boxs_terminal";
    if let Some(why) = host_refuses() {
        skip(name, &why);
        return;
    }
    // The first process of a pid namespace is not ended by a hang-up it has
    // no handler for; its read ends, and it says so by its exit.
    let spec = LaunchSpec::new(
        OsStr::new("/bin/sh"),
        &[
            OsStr::new("sh"),
            OsStr::new("-c"),
            OsStr::new("read line; exit 42"),
        ],
        &[],
        BOX_ID,
        BOX_ID,
        confined(),
    )
    .unwrap();
    let streams = Streams::terminal(WINDOW).unwrap();
    let Some(mut launching) = launched_or_skip(name, spawn(&spec, streams)) else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let master = launching
        .take_terminal()
        .expect("the daemon holds the master");

    let planned = boxplan::fds::run(FdState::initial(false, false), fd_plan(false, true)).unwrap();
    assert!(planned.as_planned(true));
    assert!(planned.daemon.terminal_master && !planned.supervisor.terminal_master);
    let first = launching.first_pid().expect("the box has a first process");
    assert_eq!(
        settled(launching.pid(), &planned_beyond_stdio(planned.supervisor)),
        planned_beyond_stdio(planned.supervisor),
        "the supervisor's descriptors"
    );
    assert_eq!(
        settled(first, &planned_beyond_stdio(planned.launch)),
        (0, 0, Vec::new()),
        "the program's descriptors"
    );
    assert_eq!(
        streams_settled(launching.pid(), &[]),
        Vec::<String>::new(),
        "the supervisor's standard streams"
    );
    let streams = streams_settled(first, &[]);
    assert_eq!(streams.len(), 3, "{streams:?}");
    assert!(streams[0].starts_with("/dev/pts/"), "{streams:?}");
    assert!(
        streams.iter().all(|stream| *stream == streams[0]),
        "{streams:?}"
    );

    drop(master);
    assert!(
        launching.exited_within(Duration::from_secs(2)).unwrap(),
        "the program still reads a terminal whose only master is closed"
    );
    assert_eq!(launching.wait().unwrap().code(), Some(42));
}

/// The same terminal under a range of ids and in a root of the box's own.
/// The terminal is the first of the box's own terminal filesystem, so the
/// program's name for it is a path that exists inside the box; and it is
/// the box user's, though the launch that opened it was the range's root.
#[test]
fn a_box_with_an_id_range_owns_the_terminal_of_its_own_root() {
    let name = "a_box_with_an_id_range_owns_the_terminal_of_its_own_root";
    let Some((base, len)) = range_or_rerun(name) else {
        return;
    };
    let Some(given) = Given::new(name) else {
        return;
    };
    let shell = std::fs::canonicalize("/bin/sh").unwrap();
    assert!(shell.starts_with("/usr"), "{}", shell.display());
    let spec = terminal_spec(&shell)
        .with_root(given.root())
        .with_id_range(base, len);
    let streams = Streams::terminal(WINDOW).unwrap();
    let Some(mut launching) = launched_or_skip(name, spawn(&spec, streams)) else {
        given.remove();
        return;
    };
    let said = converse_on_a_terminal(&mut launching);
    drop(launching);
    given.remove();
    let owned_by_the_box_user = format!("{BOX_ID}:{BOX_ID}:620");
    for line in [
        "/dev/pts/0",
        owned_by_the_box_user.as_str(),
        "33 101",
        "controlling",
        "got:hello",
    ] {
        assert!(said.iter().any(|told| told == line), "{line}: {said:?}");
    }
}

/// Where Yama's scope for ptrace is read.
const PTRACE_SCOPE: &str = "/proc/sys/kernel/yama/ptrace_scope";

/// Whether this machine scopes ptrace to a process's descendants, which is
/// where the launcher joins a command to a box.
fn ptrace_is_scoped() -> bool {
    std::fs::read_to_string(PTRACE_SCOPE)
        .is_ok_and(|scope| scope.trim().parse::<u32>().is_ok_and(|scope| scope >= 1))
}

/// Whether a command may join a box on this machine; else says why `test`
/// skips.
fn a_command_may_join(test: &str) -> bool {
    if ptrace_is_scoped() {
        return true;
    }
    skip(
        test,
        "a command joins a box only where kernel.yama.ptrace_scope is 1 or more",
    );
    false
}

/// A running box of `sleep 30` with an identity this process may give, its
/// program started; `None`, after saying why, where this host has none.
fn a_running_box(test: &str) -> Option<Launching> {
    let spec = with_an_identity_of_ours(test, sleep_spec("30"))?;
    let mut launching = spawn(&spec, no_streams()).unwrap();
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    Some(launching)
}

/// A shell that runs `script`, as the box user, to join a box with.
fn shell_spec(script: &str) -> LaunchSpec {
    LaunchSpec::new(
        OsStr::new("/bin/sh"),
        &[OsStr::new("sh"), OsStr::new("-c"), OsStr::new(script)],
        &[],
        BOX_ID,
        BOX_ID,
        confined(),
    )
    .unwrap()
}

/// Whether `end` has anything to read within `wait`: data, or the end of
/// the stream.
fn something_to_read(end: &OwnedFd, wait: Duration) -> bool {
    use std::os::fd::AsRawFd as _;
    let mut watched = libc::pollfd {
        fd: end.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: poll reads and writes one pollfd on this stack, which outlives
    // the call.
    let ready = unsafe {
        libc::poll(
            &raw mut watched,
            1,
            libc::c_int::try_from(wait.as_millis()).unwrap(),
        )
    };
    ready > 0
}

/// G4 in running code. A launch whose gate the daemon holds is driven to
/// its gate and stands there: every stage before the gate is reported, the
/// gate is not opened, and the program has said nothing. The box is
/// complete all the same: a command joins it, runs and ends. Driving it
/// again changes nothing. On the daemon's word the gate opens, the program
/// starts, and says what it would have said.
#[test]
fn a_held_box_is_complete_at_its_gate_and_starts_on_the_daemons_word() {
    let name = "a_held_box_is_complete_at_its_gate_and_starts_on_the_daemons_word";
    if !a_command_may_join(name) {
        return;
    }
    let script = "echo started; read line; echo \"got:$line\"";
    let Some(spec) = with_an_identity_of_ours(name, shell_spec(script).with_held_gate()) else {
        return;
    };
    let (streams, ends) = Streams::pipes().unwrap();
    let mut the_box = spawn(&spec, streams).unwrap();
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        the_box.drive(&mut events).unwrap(),
        Launch::Expecting(Stage::GateOpen),
        "{events:?}"
    );
    assert!(the_box.held_at_its_gate(), "{events:?}");
    assert!(!events.iter().any(|line| line == "gate"), "{events:?}");

    // The box is there for a command to join, before its program is.
    let (joined_streams, joined_ends) = Streams::pipes().unwrap();
    let mut command = the_box.join(&echo_spec(), joined_streams).unwrap();
    let (output, error) = converse(&mut command, joined_ends, "hello");
    assert_eq!(output, "out:hello\nagain\n");
    assert_eq!(error, "err:hello\n");
    drop(command);

    assert!(
        !something_to_read(&ends.output, Duration::from_millis(300)),
        "the program of a held box wrote before the gate was released"
    );
    let before = events.len();
    assert_eq!(
        the_box.drive(&mut events).unwrap(),
        Launch::Expecting(Stage::GateOpen)
    );
    assert_eq!(events.len(), before, "{events:?}");

    the_box.release(&mut events);
    assert!(!the_box.held_at_its_gate());
    assert_eq!(
        events.last().map(String::as_str),
        Some("gate"),
        "{events:?}"
    );
    the_box.release(&mut events);
    assert_eq!(
        events.iter().filter(|line| *line == "gate").count(),
        1,
        "{events:?}"
    );
    assert_eq!(
        the_box.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let mut input = std::fs::File::from(ends.input);
    writeln!(input, "hello").unwrap();
    drop(input);
    let exit = the_box.wait().unwrap();
    assert!(exit.success(), "{exit:?}");
    assert_eq!(read_to_the_end(ends.output), "started\ngot:hello\n");
}

/// A held box whose gate the daemon opens later, from a loop that must not
/// wait on the launch: read with no time to spare, a held launch stays at
/// its gate and says nothing new; after the release it is read on to its
/// program within the time given; and a held box that is dropped with its
/// gate still shut never ran its program.
#[test]
fn a_held_launch_is_read_on_without_waiting_and_never_starts_unreleased() {
    let name = "a_held_launch_is_read_on_without_waiting_and_never_starts_unreleased";
    let Some(spec) = with_an_identity_of_ours(name, shell_spec("echo started").with_held_gate())
    else {
        return;
    };
    let (streams, ends) = Streams::pipes().unwrap();
    let mut the_box = spawn(&spec, streams).unwrap();
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        the_box.drive(&mut events).unwrap(),
        Launch::Expecting(Stage::GateOpen),
        "{events:?}"
    );
    let before = events.len();
    assert_eq!(
        the_box.drive_within(&mut events, Duration::ZERO).unwrap(),
        Launch::Expecting(Stage::GateOpen)
    );
    assert_eq!(events.len(), before, "{events:?}");
    assert!(the_box.held_at_its_gate());

    the_box.release(&mut events);
    assert_eq!(
        the_box
            .drive_within(&mut events, Duration::from_secs(10))
            .unwrap(),
        Launch::Started,
        "{events:?}"
    );
    // Read to its close, there is nothing more to read and nothing to wait
    // for.
    let read = events.len();
    assert_eq!(
        the_box.drive_within(&mut events, Duration::ZERO).unwrap(),
        Launch::Started
    );
    assert_eq!(events.len(), read, "{events:?}");
    let exit = the_box.wait().unwrap();
    assert!(exit.success(), "{exit:?}");
    assert_eq!(read_to_the_end(ends.output), "started\n");

    let (streams, ends) = Streams::pipes().unwrap();
    let mut unreleased = spawn(&spec, streams).unwrap();
    assert_eq!(
        unreleased.drive(&mut Vec::<String>::new()).unwrap(),
        Launch::Expecting(Stage::GateOpen)
    );
    drop(unreleased);
    assert_eq!(
        read_to_the_end(ends.output),
        "",
        "the program of a box dropped at its held gate ran"
    );
}

/// A gate released before the launch is at it opens when the launch gets
/// there: the launch is driven to its program in one go, as one that was
/// never held.
#[test]
fn a_gate_released_early_does_not_stop_the_launch() {
    let name = "a_gate_released_early_does_not_stop_the_launch";
    let Some(spec) = with_an_identity_of_ours(name, sleep_spec("30").with_held_gate()) else {
        return;
    };
    let mut the_box = spawn(&spec, no_streams()).unwrap();
    let mut events: Vec<String> = Vec::new();
    the_box.release(&mut events);
    assert!(events.is_empty(), "{events:?}");
    assert_eq!(
        the_box.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    assert_eq!(
        events.iter().filter(|line| *line == "gate").count(),
        1,
        "{events:?}"
    );
}

/// The namespace of `kind` the process `pid` is in, as `/proc` names it.
fn namespace(pid: libc::pid_t, kind: &str) -> PathBuf {
    std::fs::read_link(format!("/proc/{pid}/ns/{kind}")).unwrap()
}

/// This process's out-of-memory score adjustment, and that of `pid`.
fn oom_score_adjustment(pid: libc::pid_t) -> i32 {
    std::fs::read_to_string(format!("/proc/{pid}/oom_score_adj"))
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

/// No process of a box inherits an exemption from the out-of-memory killer.
/// A daemon that is spared (root gives itself the score a service manager
/// gives a daemon) launches a box whose supervisor and program have the
/// kernel's default score, and stays spared itself. A daemon that is not
/// spared, which is every daemon without privilege, hands its own score
/// on: there is nothing to give up, and lowering a score is not allowed.
#[test]
fn a_box_inherits_no_exemption_from_the_oom_killer() {
    let name = "a_box_inherits_no_exemption_from_the_oom_killer";
    let ours = libc::pid_t::try_from(std::process::id()).unwrap();
    let before = oom_score_adjustment(ours);
    // Only a process with `CAP_SYS_RESOURCE` may lower its score: holding
    // it this test spares itself, as a service manager spares a daemon.
    let spared = readings().holds(CAP_SYS_RESOURCE)
        && std::fs::write("/proc/self/oom_score_adj", "-500").is_ok();
    let Some(the_box) = a_running_box(name) else {
        if spared {
            std::fs::write("/proc/self/oom_score_adj", before.to_string()).unwrap();
        }
        return;
    };
    let first = the_box.first_pid().expect("the box has a first process");
    let scores = (
        oom_score_adjustment(ours),
        oom_score_adjustment(the_box.pid()),
        oom_score_adjustment(first),
    );
    if spared {
        std::fs::write("/proc/self/oom_score_adj", before.to_string()).unwrap();
    }
    let handed_on = if spared { 0 } else { before.max(0) };
    let kept = if spared { -500 } else { before };
    assert_eq!(scores, (kept, handed_on, handed_on));
}

/// A box's namespaces are its own: with its program running, the user,
/// pid, mount, IPC and cgroup namespaces of the program are none of this
/// process's, and its network is this process's because it was given none.
/// A box given a host name has a UTS namespace of its own and reads that
/// name there, while this process keeps its own; a box given none shares
/// this process's.
#[test]
fn a_box_has_namespaces_and_a_name_of_its_own() {
    use std::io::BufRead as _;
    let name = "a_box_has_namespaces_and_a_name_of_its_own";
    let says_its_name = "read name < /proc/sys/kernel/hostname; echo \"$name\"; exec sleep 30";
    let Some(spec) = with_an_identity_of_ours(name, shell_spec(says_its_name)) else {
        return;
    };
    let ours = libc::pid_t::try_from(std::process::id()).unwrap();
    let here = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap();

    let named = spec.clone().with_hostname(OsStr::new("a-box")).unwrap();
    let (streams, ends) = Streams::pipes().unwrap();
    let mut launching = spawn(&named, streams).unwrap();
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let first = launching.first_pid().expect("the box has a first process");
    for kind in ["user", "pid", "mnt", "ipc", "cgroup", "uts"] {
        assert_ne!(namespace(first, kind), namespace(ours, kind), "{kind}");
    }
    assert_eq!(namespace(first, "net"), namespace(ours, "net"));
    let mut said = String::new();
    io::BufReader::new(std::fs::File::from(ends.output))
        .read_line(&mut said)
        .unwrap();
    assert_eq!(said, "a-box\n");
    assert_eq!(
        std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap(),
        here,
        "naming a box renamed this host"
    );
    drop(launching);

    let mut unnamed = spawn(&spec, no_streams()).unwrap();
    assert_eq!(
        unnamed.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let first = unnamed.first_pid().expect("the box has a first process");
    assert_eq!(namespace(first, "uts"), namespace(ours, "uts"));

    for refused in ["", &"x".repeat(65)] {
        let error = spec.clone().with_hostname(OsStr::new(refused)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{error}");
    }
}

/// A command that joins a running box is a process of that box. With the
/// box's program and the command both running: the command is in each of
/// the box's namespaces, as a process of the box's pid namespace that is
/// not its first; its supervisor is outside that pid namespace, as a box's
/// is; it runs as the box user, with no capability, `no_new_privs` and a
/// filter, as the box's program does. Ending the command ends the command:
/// the box's program runs on.
#[test]
fn a_command_joins_a_running_box_as_one_of_its_processes() {
    let name = "a_command_joins_a_running_box_as_one_of_its_processes";
    if !a_command_may_join(name) {
        return;
    }
    let Some(the_box) = a_running_box(name) else {
        return;
    };
    let first = the_box.first_pid().expect("the box has a first process");
    let mut command = the_box.join(&sleep_spec("30"), no_streams()).unwrap();
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        command.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let joined = command.first_pid().expect("the command is a process");

    for kind in ["user", "pid", "mnt", "net", "ipc", "uts", "cgroup"] {
        assert_eq!(namespace(joined, kind), namespace(first, kind), "{kind}");
    }
    let ours = libc::pid_t::try_from(std::process::id()).unwrap();
    assert_ne!(namespace(joined, "user"), namespace(ours, "user"));
    let inside: Vec<String> = status_field(joined, "NSpid")
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    assert_eq!(inside.len(), 2, "{inside:?}");
    assert_ne!(inside[1], "1", "the command is not the box's first process");
    assert_eq!(
        namespace(command.pid(), "pid"),
        namespace(ours, "pid"),
        "the command's supervisor is outside the box's pid namespace"
    );

    assert_eq!(four_ids(joined, "Uid"), four_ids(first, "Uid"));
    assert_eq!(four_ids(joined, "Gid"), four_ids(first, "Gid"));
    assert_eq!(status_field(joined, "NoNewPrivs"), "1");
    assert_eq!(status_field(joined, "Seccomp"), "2");
    for set in ["CapInh", "CapPrm", "CapEff", "CapAmb"] {
        assert_eq!(capability_set(joined, set), 0, "{set}");
    }
    let (group, session, _) = group_session_terminal(joined);
    assert_eq!((group, session), (joined, joined));

    drop(command);
    assert!(gone_within_two_seconds(joined), "the command is left");
    assert!(
        Path::new(&format!("/proc/{first}")).exists(),
        "ending a command ended the box"
    );
}

/// A joined command has streams and an exit of its own. It reads what the
/// daemon wrote to its pipes and its output comes out of them, which read
/// as closed once it is gone though the box runs on; and the code it exits
/// with is the one its supervisor ends with.
#[test]
fn a_joined_command_has_its_own_streams_and_its_own_exit() {
    let name = "a_joined_command_has_its_own_streams_and_its_own_exit";
    if !a_command_may_join(name) {
        return;
    }
    let Some(the_box) = a_running_box(name) else {
        return;
    };
    let (streams, ends) = Streams::pipes().unwrap();
    let mut command = the_box.join(&echo_spec(), streams).unwrap();
    let (output, error) = converse(&mut command, ends, "hello");
    assert_eq!(output, "out:hello\nagain\n");
    assert_eq!(error, "err:hello\n");

    let mut command = the_box.join(&shell_spec("exit 7"), no_streams()).unwrap();
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        command.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    assert_eq!(command.wait().unwrap().code(), Some(7));
    assert_eq!(command.first_exit(), Some(FirstExit::Code(7)));
    let first = the_box.first_pid().unwrap();
    assert!(Path::new(&format!("/proc/{first}")).exists());
}

/// Ending a command ends its process group and nothing else. A command
/// that started two more processes is sent a signal for its group, through
/// its supervisor: all three end, the supervisor exits with the signal's
/// status, and the box's program runs on. A box is not ended that way.
#[test]
fn a_signal_for_a_joined_command_reaches_its_group_and_not_the_box() {
    let name = "a_signal_for_a_joined_command_reaches_its_group_and_not_the_box";
    if !a_command_may_join(name) {
        return;
    }
    let Some(mut the_box) = a_running_box(name) else {
        return;
    };
    let first = the_box.first_pid().unwrap();
    let refused = the_box.signal_group(libc::SIGTERM).unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::InvalidInput, "{refused}");

    let spec = shell_spec("sleep 30 & sleep 30 & wait");
    let mut command = the_box.join(&spec, no_streams()).unwrap();
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        command.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let joined = command.first_pid().unwrap();
    let children = children_once(joined, 2);
    assert_eq!(children.len(), 2, "{children:?}");

    command.signal_group(libc::SIGTERM).unwrap();
    let exit = command.wait().unwrap();
    assert_eq!(exit.code(), Some(128 + libc::SIGTERM), "{exit:?}");
    assert_eq!(command.first_exit(), Some(FirstExit::Signal(libc::SIGTERM)));
    // The two have lost their parent, so the box's first process is their
    // parent now, and a `sleep` reaps nobody: each is gone, or has ended
    // and waits for a first process that would reap it.
    for pid in children {
        assert!(ends_soon(pid), "a child of the command still runs");
    }
    assert!(Path::new(&format!("/proc/{first}")).exists());
}

/// A joined command on a terminal has one of its own, as a box does: made
/// by the command's launch where the box's terminals are, handed to the
/// daemon before its gate, its controlling terminal.
///
/// A terminal is given to the box user by the launch, which can do that
/// only for a terminal of the box's own terminal filesystem: the host's
/// terminals belong to a group no box maps. So a box with a range of ids
/// is given a root of its own here, as every real box has, and the command
/// then names the first terminal of that root.
#[test]
fn a_joined_command_can_have_a_terminal_of_its_own() {
    let name = "a_joined_command_can_have_a_terminal_of_its_own";
    if !a_command_may_join(name) {
        return;
    }
    let ranged = ranged();
    let given = if ranged {
        let Some(given) = Given::new(name) else {
            return;
        };
        Some(given)
    } else {
        None
    };
    let sleep = std::fs::canonicalize(sleep_binary()).unwrap();
    let shell = std::fs::canonicalize("/bin/sh").unwrap();
    let program = LaunchSpec::new(
        sleep.as_os_str(),
        &[OsStr::new("sleep"), OsStr::new("30")],
        &[],
        BOX_ID,
        BOX_ID,
        confined(),
    )
    .unwrap();
    let Some(mut spec) = with_an_identity_of_ours(name, program) else {
        return;
    };
    if let Some(given) = &given {
        spec = spec.with_root(given.root());
    }
    let mut the_box = spawn(&spec, no_streams()).unwrap();
    let mut events: Vec<String> = Vec::new();
    let reading = the_box.drive(&mut events).unwrap();
    let said = (reading == Launch::Started).then(|| {
        let streams = Streams::terminal(WINDOW).unwrap();
        let mut command = the_box.join(&terminal_spec(&shell), streams).unwrap();
        converse_on_a_terminal(&mut command)
    });
    drop(the_box);
    if let Some(given) = given {
        given.remove();
    }
    let said = said.unwrap_or_else(|| panic!("the box did not start: {events:?}"));
    for line in ["33 101", "controlling", "got:hello"] {
        assert!(said.iter().any(|told| told == line), "{line}: {said:?}");
    }
    if ranged {
        let owned = format!("{BOX_ID}:{BOX_ID}:620");
        for line in ["/dev/pts/0", owned.as_str()] {
            assert!(said.iter().any(|told| told == line), "{line}: {said:?}");
        }
    }
}

/// A command joins a box that has a range of ids and a root of its own, as
/// a box of a daemon with privilege has. Through its pipes the command says
/// who it is and reads a file of the box's root, which no path of the
/// host's reaches from it; on a terminal it has the first terminal of the
/// box's own, which is the box user's.
#[test]
fn a_command_joins_a_box_with_an_id_range_and_a_root_of_its_own() {
    let name = "a_command_joins_a_box_with_an_id_range_and_a_root_of_its_own";
    if !a_command_may_join(name) {
        return;
    }
    let Some((base, len)) = range_or_rerun(name) else {
        return;
    };
    let Some(given) = Given::new(name) else {
        return;
    };
    let sleep = std::fs::canonicalize(sleep_binary()).unwrap();
    let shell = std::fs::canonicalize("/bin/sh").unwrap();
    let in_the_box = |program: &Path, argv: &[&str]| {
        let argv: Vec<&OsStr> = argv.iter().map(OsStr::new).collect();
        LaunchSpec::new(program.as_os_str(), &argv, &[], BOX_ID, BOX_ID, confined()).unwrap()
    };
    let spec = in_the_box(&sleep, &["sleep", "30"])
        .with_root(given.root())
        .with_id_range(base, len);
    let Some(mut the_box) = launched_or_skip(name, spawn(&spec, no_streams())) else {
        given.remove();
        return;
    };
    let mut events: Vec<String> = Vec::new();
    let reading = the_box.drive(&mut events).unwrap();
    let said = (reading == Launch::Started).then(|| {
        let script = "read line; echo \"out:$line\"; echo \"err:$(id -u)\" >&2; cat /given/note";
        let (streams, ends) = Streams::pipes().unwrap();
        let mut command = the_box
            .join(&in_the_box(&shell, &["sh", "-c", script]), streams)
            .unwrap();
        let through_pipes = converse(&mut command, ends, "hello");
        let streams = Streams::terminal(WINDOW).unwrap();
        let mut command = the_box.join(&terminal_spec(&shell), streams).unwrap();
        (through_pipes, converse_on_a_terminal(&mut command))
    });
    drop(the_box);
    given.remove();
    let ((output, error), on_a_terminal) =
        said.unwrap_or_else(|| panic!("the box did not start: {events:?}"));
    assert_eq!(output, "out:hello\nfrom the daemon\n");
    assert_eq!(error, format!("err:{BOX_ID}\n"));
    let owned = format!("{BOX_ID}:{BOX_ID}:620");
    for line in ["/dev/pts/0", owned.as_str(), "controlling", "got:hello"] {
        assert!(
            on_a_terminal.iter().any(|told| told == line),
            "{line}: {on_a_terminal:?}"
        );
    }
}

/// What is the box's is not a command's to name, and only a running box
/// is joined: a spec with a range of ids of its own, or a root, a cgroup, a
/// host name or a network, or the kernel's auto-kill; in a box mapped onto
/// the daemon's ids, another user or group; a join of a command, and a join
/// of a box whose program has not started, are each refused.
#[test]
fn a_join_names_nothing_that_is_the_boxes() {
    let name = "a_join_names_nothing_that_is_the_boxes";
    if !a_command_may_join(name) {
        return;
    }
    let Some(spec) = with_an_identity_of_ours(name, sleep_spec("30")) else {
        return;
    };
    let not_started = spawn(&spec, no_streams()).unwrap();
    let refused = not_started
        .join(&sleep_spec("30"), no_streams())
        .unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::InvalidInput, "{refused}");
    drop(not_started);

    let Some(the_box) = a_running_box(name) else {
        return;
    };
    let with_its_own_ids = sleep_spec("30").with_id_range(100_000, 65_536);
    let refused = the_box.join(&with_its_own_ids, no_streams()).unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::InvalidInput, "{refused}");
    // Each of the box's own, alone in a spec, is refused the same way.
    {
        use std::os::fd::AsFd as _;
        let scratch =
            std::env::temp_dir().join(format!("boxlaunch-{}-join-own", std::process::id()));
        std::fs::create_dir_all(&scratch).unwrap();
        let directory = std::fs::File::open(&scratch).unwrap();
        let root = BoxRoot::new(
            &scratch,
            vec![at("/tmp", MountKind::Tmpfs { mode: 0o1777 })],
            &[],
        )
        .unwrap();
        let naming = [
            ("a root", sleep_spec("30").with_root(root)),
            (
                "a cgroup",
                sleep_spec("30").with_cgroup(directory.as_fd()).unwrap(),
            ),
            (
                "a host name",
                sleep_spec("30")
                    .with_hostname(OsStr::new("joined"))
                    .unwrap(),
            ),
            ("a network", sleep_spec("30").with_network(Network::None)),
            ("the auto-kill", sleep_spec("30").with_autokill()),
        ];
        for (what, spec) in naming {
            let refused = the_box.join(&spec, no_streams()).unwrap_err();
            assert_eq!(
                refused.kind(),
                io::ErrorKind::InvalidInput,
                "{what}: {refused}"
            );
        }
        std::fs::remove_dir_all(&scratch).unwrap();
    }
    // A box mapped onto the daemon's own ids has one user and one group,
    // and a command that names another is refused. (A box with a range of
    // ids has every user of its range.)
    if !ranged() {
        for (user, group) in [(BOX_ID + 1, BOX_ID), (BOX_ID, BOX_ID + 1)] {
            let other = LaunchSpec::new(
                OsStr::new(sleep_binary()),
                &[OsStr::new("sleep"), OsStr::new("30")],
                &[],
                user,
                group,
                confined(),
            )
            .unwrap();
            let refused = the_box.join(&other, no_streams()).unwrap_err();
            assert_eq!(
                refused.kind(),
                io::ErrorKind::InvalidInput,
                "{user}:{group}: {refused}"
            );
        }
    }

    let mut command = the_box.join(&sleep_spec("30"), no_streams()).unwrap();
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        command.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let refused = command.join(&sleep_spec("30"), no_streams()).unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::InvalidInput, "{refused}");
}

/// A command joins the box's cgroup before it joins anything else of the
/// box: its supervisor is cloned into the leaf. Both are in it, with the
/// box's supervisor and program; ending the command leaves the box's two
/// there, and ending the box empties the leaf.
#[test]
fn a_joined_command_is_born_in_the_boxes_cgroup() {
    use std::os::fd::AsFd as _;
    let name = "a_joined_command_is_born_in_the_boxes_cgroup";
    if !a_command_may_join(name) {
        return;
    }
    let Some(spec) = with_an_identity_of_ours(name, sleep_spec("30")) else {
        return;
    };
    let Some(leaf) = Leaf::new(name) else {
        return;
    };
    let spec = spec.with_cgroup(leaf.directory.as_fd()).unwrap();
    let mut the_box = spawn(&spec, no_streams()).unwrap();
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        the_box.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let mut command = the_box.join(&sleep_spec("30"), no_streams()).unwrap();
    assert_eq!(
        command.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let joined = command.first_pid().unwrap();
    assert_eq!(cgroup_of(command.pid()), leaf.as_proc_says());
    assert_eq!(cgroup_of(joined), leaf.as_proc_says());
    assert_eq!(leaf.processes_once(|inside| inside.len() >= 4).len(), 4);

    command.end(&mut events).unwrap();
    assert_eq!(command.wait().unwrap().code(), Some(128 + libc::SIGKILL));
    let left = leaf.processes_once(|inside| inside.len() <= 2);
    assert_eq!(left.len(), 2, "the box's supervisor and program: {left:?}");
    assert!(left.contains(&the_box.pid()));

    the_box.end(&mut events).unwrap();
    let left = leaf.processes_once(<[libc::pid_t]>::is_empty);
    assert!(left.is_empty(), "processes of the box remain: {left:?}");
    drop((command, the_box));
    leaf.remove();
}

/// A command joins a box where the machine scopes ptrace to a process's
/// descendants, and nowhere else: where `kernel.yama.ptrace_scope` is
/// absent or reads 0 the join is refused, and the refusal names the file.
#[test]
fn a_join_is_refused_where_ptrace_is_not_scoped() {
    let name = "a_join_is_refused_where_ptrace_is_not_scoped";
    let Some(the_box) = a_running_box(name) else {
        return;
    };
    let joined = the_box.join(&sleep_spec("30"), no_streams());
    if ptrace_is_scoped() {
        let mut command = joined.unwrap();
        let mut events: Vec<String> = Vec::new();
        assert_eq!(
            command.drive(&mut events).unwrap(),
            Launch::Started,
            "{events:?}"
        );
    } else {
        let refused = joined.unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::Unsupported, "{refused}");
        assert!(refused.to_string().contains(PTRACE_SCOPE), "{refused}");
    }
}

/// Whether this test has its process to itself, as under nextest, so that it
/// may change what belongs to the whole process (its standard input, its
/// working directory); else says why it skips.
fn the_process_is_this_tests(test: &str) -> bool {
    if std::env::var_os("NEXTEST").is_some() {
        return true;
    }
    skip(
        test,
        "this test changes what the whole process shares, which is safe only with the process \
         to itself (nextest)",
    );
    false
}

/// The launch makes every mount of its new mount namespace private before
/// anything else is done there. A mount namespace made with a user
/// namespace is cut off one way already (what the box mounts never reaches
/// the host) and not the other: its mounts are slaves of the host's, and a
/// mount the host makes later would appear in the box. Private, they are in
/// no peer group and slaves of none, and the box's own mount table names
/// neither.
#[test]
fn a_boxs_mounts_are_in_no_peer_group_and_slaves_of_none() {
    let name = "a_boxs_mounts_are_in_no_peer_group_and_slaves_of_none";
    let Some(spec) = with_an_identity_of_ours(name, shell_spec(MOUNT_TABLE)) else {
        return;
    };
    let (streams, ends) = Streams::pipes().unwrap();
    let Some(mut launching) = launched_or_skip(name, spawn(&spec, streams)) else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    // Read while the box runs: a long table fills the pipe.
    let table = read_to_the_end(ends.output);
    assert!(launching.wait().unwrap().success());
    assert!(!table.is_empty(), "the box said no mount table");
    for line in table.lines() {
        // The optional fields lie between the options and the "-".
        let optional: Vec<&str> = line
            .split_whitespace()
            .skip(6)
            .take_while(|field| *field != "-")
            .collect();
        assert!(
            optional
                .iter()
                .all(|field| !field.starts_with("shared:") && !field.starts_with("master:")),
            "a mount of the box propagates: {line}"
        );
    }
}

/// A signal for a joined command reaches it while it stands at its gate,
/// before its program: it leads no process group of its own yet, so the
/// supervisor sends the signal to the command alone. The command ends by
/// it, and its supervisor says so.
#[test]
fn a_signal_for_a_joined_command_at_its_gate_reaches_the_command() {
    let name = "a_signal_for_a_joined_command_at_its_gate_reaches_the_command";
    if !a_command_may_join(name) {
        return;
    }
    let Some(the_box) = a_running_box(name) else {
        return;
    };
    let mut command = the_box
        .join(&sleep_spec("30").with_held_gate(), no_streams())
        .unwrap();
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        command.drive(&mut events).unwrap(),
        Launch::Expecting(Stage::GateOpen),
        "{events:?}"
    );
    assert!(command.held_at_its_gate(), "{events:?}");
    let joined = command.first_pid().expect("the command is a process");
    let (group, _, _) = group_session_terminal(joined);
    assert_ne!(group, joined, "at its gate the command leads no group yet");

    command.signal_group(libc::SIGTERM).unwrap();
    assert!(
        command.exited_within(Duration::from_secs(2)).unwrap(),
        "the signal never reached the command at its gate"
    );
    assert_eq!(command.wait().unwrap().code(), Some(128 + libc::SIGTERM));
}

/// A host name has 1 to 64 bytes, the kernel's limit, and a box takes one
/// of 64: the kernel's own reading of it in the box is the name whole.
#[test]
fn a_host_name_has_one_to_sixty_four_bytes() {
    let name = "a_host_name_has_one_to_sixty_four_bytes";
    let longest = "b".repeat(64);
    for refused in ["", &"b".repeat(65)] {
        let error = shell_spec("true")
            .with_hostname(OsStr::new(refused))
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{refused:?}");
    }
    let spec = shell_spec("read -r name < /proc/sys/kernel/hostname; echo \"$name\"")
        .with_hostname(OsStr::new(&longest))
        .unwrap();
    let Some(spec) = with_an_identity_of_ours(name, spec) else {
        return;
    };
    let (streams, ends) = Streams::pipes().unwrap();
    let Some(mut launching) = launched_or_skip(name, spawn(&spec, streams)) else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    assert!(launching.wait().unwrap().success());
    assert_eq!(read_to_the_end(ends.output), format!("{longest}\n"));
}

/// A daemon that runs with its standard input closed is handed that number
/// by the next descriptor it makes, and the supervisor puts the box's input
/// there: a launch's own pipe or socket there would be lost. Every one of
/// them is moved above the standard streams, and the box talks through the
/// pipes it was given as any box does.
#[test]
fn a_daemon_with_its_input_closed_launches_a_box_all_the_same() {
    let name = "a_daemon_with_its_input_closed_launches_a_box_all_the_same";
    if !the_process_is_this_tests(name) {
        return;
    }
    let Some(spec) = with_an_identity_of_ours(name, echo_spec()) else {
        return;
    };
    let (streams, ends) = Streams::pipes().unwrap();
    // SAFETY: fcntl and close on this process's own input, which this test
    // alone uses while it runs; the copy puts it back below.
    let saved = unsafe { libc::fcntl(0, libc::F_DUPFD_CLOEXEC, 3) };
    assert!(saved >= 3, "{}", io::Error::last_os_error());
    // SAFETY: as above.
    unsafe { libc::close(0) };
    let launched = spawn(&spec, streams);
    // SAFETY: dup2 and close on descriptors this test owns.
    let restored = unsafe { libc::dup2(saved, 0) };
    // SAFETY: as above.
    unsafe { libc::close(saved) };
    assert_eq!(restored, 0, "{}", io::Error::last_os_error());
    let Some(mut launching) = launched_or_skip(name, launched) else {
        return;
    };
    let (output, error) = converse(&mut launching, ends, "hello");
    assert!(output.starts_with("out:hello\n"), "{output:?}");
    assert_eq!(error, "err:hello\n");
}

/// Ending a box born in a cgroup ends every process in the leaf with one
/// kill, and a joined command's supervisor is one of them: it is outside the
/// box's pid namespace, so nothing else of the box's end reaches it. It dies
/// of the kill, or of its command's death a moment before its own signal:
/// it does not live on.
#[test]
fn ending_a_box_in_a_cgroup_kills_every_process_in_it() {
    use std::os::fd::AsFd as _;
    let name = "ending_a_box_in_a_cgroup_kills_every_process_in_it";
    if !a_command_may_join(name) {
        return;
    }
    let Some(spec) = with_an_identity_of_ours(name, sleep_spec("30")) else {
        return;
    };
    let Some(leaf) = Leaf::new(name) else {
        return;
    };
    if !leaf.path.join("cgroup.kill").exists() {
        leaf.remove();
        skip(name, "this kernel has no cgroup.kill");
        return;
    }
    let spec = spec.with_cgroup(leaf.directory.as_fd()).unwrap();
    let mut the_box = spawn(&spec, no_streams()).unwrap();
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        the_box.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let mut command = the_box.join(&sleep_spec("30"), no_streams()).unwrap();
    assert_eq!(
        command.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    the_box.end(&mut events).unwrap();
    let exit = command.wait().unwrap();
    // The kernel sends the leaf's processes their signal one after another,
    // and the writer can be made to wait between two of them. The command's
    // supervisor is nearly always killed like the rest. Now and then it sees
    // its command die first, and has exited with the command's status before
    // its own signal is sent. It ended with the leaf either way.
    let killed = exit.signal() == Some(libc::SIGKILL);
    let reported = exit.code() == Some(128 + libc::SIGKILL)
        && command.first_exit() == Some(FirstExit::Signal(libc::SIGKILL));
    assert!(
        killed || reported,
        "the command's supervisor did not end with the leaf: {exit:?}, {:?}",
        command.first_exit()
    );
    let left = leaf.processes_once(<[libc::pid_t]>::is_empty);
    assert!(left.is_empty(), "processes of the box remain: {left:?}");
    drop((command, the_box));
    leaf.remove();
}

/// Ending a box through its cgroup says when the cgroup refused the kill:
/// here the leaf's `cgroup.kill` is one the daemon may not write. The
/// signals still go out and end the box, `end` is said, and the error is
/// the cgroup's. A kernel with no `cgroup.kill` at all is no error.
#[test]
fn ending_a_box_says_when_its_cgroup_refused_the_kill() {
    use std::os::fd::AsFd as _;
    use std::os::unix::fs::PermissionsExt as _;
    let name = "ending_a_box_says_when_its_cgroup_refused_the_kill";
    if readings().holds(CAP_DAC_OVERRIDE) {
        skip(
            name,
            "a process with CAP_DAC_OVERRIDE writes a file whatever its mode says",
        );
        return;
    }
    let Some(spec) = with_an_identity_of_ours(name, sleep_spec("30")) else {
        return;
    };
    let Some(leaf) = Leaf::new(name) else {
        return;
    };
    let kill_file = leaf.path.join("cgroup.kill");
    let mode =
        |bits: u32| std::fs::set_permissions(&kill_file, std::fs::Permissions::from_mode(bits));
    if !kill_file.exists() || mode(0o400).is_err() {
        leaf.remove();
        skip(
            name,
            "this kernel has no cgroup.kill whose mode its owner may change",
        );
        return;
    }
    let spec = spec.with_cgroup(leaf.directory.as_fd()).unwrap();
    let mut the_box = spawn(&spec, no_streams()).unwrap();
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        the_box.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let first = the_box.first_pid().expect("the box has a first process");
    let refused = the_box.end(&mut events).unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied, "{refused}");
    assert_eq!(events.last().map(String::as_str), Some("end"), "{events:?}");
    assert!(
        gone_within_two_seconds(first),
        "the signals did not end the box"
    );
    assert!(the_box.exited_within(Duration::from_secs(2)).unwrap());
    mode(0o200).unwrap();
    drop(the_box);
    let left = leaf.processes_once(<[libc::pid_t]>::is_empty);
    assert!(left.is_empty(), "processes of the box remain: {left:?}");
    leaf.remove();
}

/// Ending a box whose supervisor has been reaped says so: the supervisor is
/// gone (`ESRCH`), and there is nothing to end.
#[test]
fn ending_a_box_whose_supervisor_was_reaped_says_it_is_gone() {
    let name = "ending_a_box_whose_supervisor_was_reaped_says_it_is_gone";
    let Some(spec) = with_an_identity_of_ours(name, sleep_spec("0.1")) else {
        return;
    };
    let Some(mut launching) = launched_or_skip(name, spawn(&spec, no_streams())) else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    assert!(launching.wait().unwrap().success());
    let refused = launching.end(&mut events).unwrap_err();
    assert_eq!(refused.raw_os_error(), Some(libc::ESRCH), "{refused}");
}

/// The daemon is told how a box's program ended, and not only the one
/// number the supervisor exits with. A program that exits with 137 and one
/// that `SIGKILL` ended both leave a supervisor that exits with 137; a
/// program that exits with 113 leaves the status of a supervisor whose
/// lifeline closed. The supervisor's record tells each apart: the code, or
/// the signal. Nothing is recorded before the supervisor is reaped, nor for
/// a box the daemon ended itself, whose supervisor reaped nothing.
#[test]
fn the_daemon_is_told_a_programs_code_from_a_signal_and_from_the_supervisors_own() {
    let name = "the_daemon_is_told_a_programs_code_from_a_signal_and_from_the_supervisors_own";
    for code in [0, EXIT_LIFELINE_CLOSED, 128 + libc::SIGKILL] {
        let Some(mut launching) = start(name, &shell_spec(&format!("exit {code}"))) else {
            return;
        };
        let mut events: Vec<String> = Vec::new();
        assert_eq!(launching.drive(&mut events).unwrap(), Launch::Started);
        assert_eq!(launching.first_exit(), None, "before the reap");
        assert_eq!(launching.wait().unwrap().code(), Some(code));
        assert_eq!(launching.first_exit(), Some(FirstExit::Code(code)));
    }

    let Some(mut launching) = start(name, &sleep_spec("30")) else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    assert_eq!(launching.drive(&mut events).unwrap(), Launch::Started);
    let first = launching.first_pid().unwrap();
    // SAFETY: kill with the pid of a process this test launched and a
    // signal; it touches no memory.
    assert_eq!(unsafe { libc::kill(first, libc::SIGKILL) }, 0);
    assert_eq!(
        launching.wait().unwrap().code(),
        Some(128 + libc::SIGKILL),
        "the same status as a program that exits with 137"
    );
    assert_eq!(
        launching.first_exit(),
        Some(FirstExit::Signal(libc::SIGKILL))
    );

    let Some(mut launching) = start(name, &sleep_spec("30")) else {
        return;
    };
    assert_eq!(launching.drive(&mut events).unwrap(), Launch::Started);
    launching.end(&mut events).unwrap();
    assert_eq!(launching.wait().unwrap().signal(), Some(libc::SIGKILL));
    assert_eq!(launching.first_exit(), None, "the daemon ended this one");
}

/// Dropping a box's handle closes its lifeline, and a supervisor that does
/// not end of itself within the grace is killed: a stopped one cannot see
/// its lifeline close. The drop takes the grace and not forever, and leaves
/// neither the supervisor nor the box.
#[test]
fn a_dropped_handle_kills_a_supervisor_that_does_not_end() {
    let name = "a_dropped_handle_kills_a_supervisor_that_does_not_end";
    let Some(launching) = a_running_box(name) else {
        return;
    };
    let supervisor = launching.pid();
    let first = launching.first_pid().expect("the box has a first process");
    // SAFETY: kill with the pid of this process's own child, which it has
    // not reaped, so the pid names that child.
    let stopped = unsafe { libc::kill(supervisor, libc::SIGSTOP) };
    assert_eq!(stopped, 0, "{}", io::Error::last_os_error());
    let dropped_at = Instant::now();
    drop(launching);
    let took = dropped_at.elapsed();
    assert!(took < Duration::from_secs(9), "the drop took {took:?}");
    assert!(
        !Path::new(&format!("/proc/{supervisor}")).exists(),
        "the stopped supervisor {supervisor} is still there"
    );
    assert!(gone_within_two_seconds(first), "the box's program is left");
}

/// A box whose program disarmed its parent-death signal outlives its killed
/// supervisor. Dropping its handle, with nothing else asked of it, ends that
/// box all the same.
#[test]
fn a_dropped_handle_ends_a_box_that_outlived_its_supervisor() {
    let name = "a_dropped_handle_ends_a_box_that_outlived_its_supervisor";
    let Some(mut launching) = start(name, &sleep_spec("30").with_fault(Fault::Disarm)) else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let first = launching.first_pid().expect("the box has a first process");
    kill_supervisor(&launching, &mut events);
    assert_eq!(launching.wait().unwrap().signal(), Some(libc::SIGKILL));
    assert!(
        Path::new(&format!("/proc/{first}")).exists(),
        "the disarmed program did not outlive its supervisor"
    );
    drop(launching);
    assert!(
        gone_within_two_seconds(first),
        "the box outlived its handle"
    );
}

/// The launch makes a box's terminal the controlling terminal of the
/// program's session, as `/proc` shows from outside before the program has
/// done anything. A shell cannot show it from inside: a shell that leads a
/// session with no controlling terminal takes its input's terminal as one
/// by itself, so `/dev/tty` opens for it either way. The program here is
/// `sleep`, which opens nothing.
#[test]
fn a_boxs_terminal_is_the_controlling_terminal_of_its_programs_session() {
    use std::os::unix::fs::MetadataExt as _;
    let name = "a_boxs_terminal_is_the_controlling_terminal_of_its_programs_session";
    if let Some(why) = host_refuses() {
        skip(name, &why);
        return;
    }
    let Some(mut launching) = launched_or_skip(
        name,
        spawn(&sleep_spec("30"), Streams::terminal(WINDOW).unwrap()),
    ) else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let master = launching
        .take_terminal()
        .expect("the master is the daemon's");
    let first = launching.first_pid().expect("the box has a first process");
    let (group, session, terminal) = group_session_terminal(first);
    assert_eq!((group, session), (first, first));
    let slave = std::fs::metadata(format!("/dev/pts/{}", terminal_number(&master))).unwrap();
    assert_eq!(
        u64::try_from(terminal).unwrap(),
        slave.rdev(),
        "the session's controlling terminal is not the box's"
    );
}

/// The launch builds a box's root where the daemon's descriptor for the
/// staging directory points, and never where the daemon stands: here the
/// daemon's working directory has been removed, and nothing can be mounted
/// on it. The box starts all the same.
#[test]
fn a_root_is_built_on_its_staging_wherever_the_daemon_stands() {
    let name = "a_root_is_built_on_its_staging_wherever_the_daemon_stands";
    if !the_process_is_this_tests(name) {
        return;
    }
    let scratch = std::env::temp_dir().join(format!("boxlaunch-{}-stand", std::process::id()));
    let staging = scratch.join("staging");
    let gone = scratch.join("gone");
    for directory in [&staging, &gone] {
        std::fs::create_dir_all(directory).unwrap();
    }
    let root = system_root(&staging);
    let shell = std::fs::canonicalize("/bin/sh").unwrap();
    let spec = LaunchSpec::new(
        shell.as_os_str(),
        &[OsStr::new("sh"), OsStr::new("-c"), OsStr::new("true")],
        &[],
        BOX_ID,
        BOX_ID,
        confined(),
    )
    .unwrap()
    .with_root(root);
    // A root whose launch clones its own binds: a box mapped onto this
    // user, which root may not make.
    if let Some(why) = host_refuses() {
        std::fs::remove_dir_all(&scratch).unwrap();
        skip(name, &why);
        return;
    }
    let before = std::env::current_dir().unwrap();
    std::env::set_current_dir(&gone).unwrap();
    std::fs::remove_dir(&gone).unwrap();
    let launched = spawn(&spec, no_streams());
    std::env::set_current_dir(&before).unwrap();
    let Some(mut launching) = launched_or_skip(name, launched) else {
        std::fs::remove_dir_all(&scratch).unwrap();
        return;
    };
    let mut events: Vec<String> = Vec::new();
    let reading = launching.drive(&mut events).unwrap();
    let exit = launching.wait().unwrap();
    drop(launching);
    std::fs::remove_dir_all(&scratch).unwrap();
    assert_eq!(reading, Launch::Started, "{events:?}");
    assert!(exit.success(), "{exit:?}");
}

/// The supervisor waits without spending anything: it sleeps in one `poll`
/// until the daemon or the box ends, and is never woken in between. Over a
/// second of a running box it switches out not once more than a few times.
#[test]
fn a_waiting_supervisor_is_never_woken() {
    let name = "a_waiting_supervisor_is_never_woken";
    let Some(launching) = a_running_box(name) else {
        return;
    };
    let switches = || -> u64 {
        status_field(launching.pid(), "voluntary_ctxt_switches")
            .parse()
            .unwrap()
    };
    let before = switches();
    std::thread::sleep(Duration::from_secs(1));
    let woken = switches() - before;
    assert!(
        woken < 5,
        "the supervisor was woken {woken} times in a second"
    );
}

/// A launch holds no descriptor of the network it built once the network
/// stage is over: at its gate, a launch that brought up its own loopback
/// holds exactly what one on the host's network holds.
#[test]
fn a_launch_at_its_gate_holds_nothing_of_the_network_it_built() {
    let name = "a_launch_at_its_gate_holds_nothing_of_the_network_it_built";
    let held_at_the_gate = |network: Network| -> Option<(usize, usize, usize)> {
        let spec = sleep_spec("30").with_network(network).with_held_gate();
        let mut launching = start(name, &spec)?;
        let mut events: Vec<String> = Vec::new();
        assert_eq!(
            launching.drive(&mut events).unwrap(),
            Launch::Expecting(Stage::GateOpen),
            "{events:?}"
        );
        let first = launching.first_pid().expect("the box has a first process");
        let (pipes, pidfds, others) = held_beyond_stdio(first);
        let sockets = others
            .iter()
            .filter(|target| target.starts_with("socket:"))
            .count();
        Some((pipes, pidfds, sockets))
    };
    let Some(on_the_hosts) = held_at_the_gate(Network::Host) else {
        return;
    };
    let Some(on_its_own) = held_at_the_gate(Network::None) else {
        return;
    };
    assert_eq!(on_its_own, on_the_hosts, "(pipes, pidfds, sockets)");
}

/// The binds of the system's programs and libraries, and nothing else: a
/// root a shell can run in.
fn system_root(staging: &Path) -> BoxRoot {
    use std::os::fd::AsFd as _;
    let mut opened = vec![("/usr".to_owned(), std::fs::File::open("/usr").unwrap())];
    for libraries in ["/lib", "/lib64"] {
        if let Ok(real) = std::fs::canonicalize(libraries) {
            opened.push((libraries.to_owned(), std::fs::File::open(real).unwrap()));
        }
    }
    let sources: Vec<_> = opened.iter().map(|(_, file)| file.as_fd()).collect();
    let requests: Vec<MountRequest> = opened
        .iter()
        .enumerate()
        .map(|(index, (target, _))| at(target, bind(u32::try_from(index).unwrap(), true)))
        .collect();
    BoxRoot::new(staging, requests, &sources).unwrap()
}

/// One field of a process's `/proc` status, as text.
fn status_field(pid: libc::pid_t, field: &str) -> String {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    status
        .lines()
        .find_map(|line| line.strip_prefix(field)?.strip_prefix(':'))
        .unwrap_or_else(|| panic!("no {field} in the status of {pid}"))
        .trim()
        .to_owned()
}

/// A capability set of a process, from its `/proc` status.
fn capability_set(pid: libc::pid_t, field: &str) -> u64 {
    u64::from_str_radix(&status_field(pid, field), 16).unwrap()
}

/// C3 for the one identity where clearing the capability sets is all that
/// stands between the program and its bounding set: a box whose user is
/// root inside it, id 0, as a box for a build that wants to be root is. An
/// exec as 0 gives a program every capability of its bounding set, unless
/// `no_new_privs` keeps what it gains to what it had; it had none, because
/// the launch cleared its sets before the exec. So the program is 0 inside,
/// with `no_new_privs`, its filter, and no capability in any set.
#[test]
fn a_box_whose_user_is_root_inside_holds_no_capability() {
    let name = "a_box_whose_user_is_root_inside_holds_no_capability";
    let spec = LaunchSpec::new(
        OsStr::new(sleep_binary()),
        &[OsStr::new("sleep"), OsStr::new("30")],
        &[],
        0,
        0,
        confined(),
    )
    .unwrap();
    let Some(spec) = with_an_identity_of_ours(name, spec) else {
        return;
    };
    let mut launching = spawn(&spec, no_streams()).unwrap();
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let first = launching.first_pid().expect("the box has a first process");
    // The box's map says which of our ids its 0 is; the program is that.
    let map = std::fs::read_to_string(format!("/proc/{first}/uid_map")).unwrap();
    let line: Vec<u32> = map
        .split_whitespace()
        .take(2)
        .map(|id| id.parse().unwrap())
        .collect();
    assert_eq!(line[0], 0, "the box's map starts at 0: {map}");
    assert_eq!(
        four_ids(first, "Uid"),
        [line[1]; 4],
        "the program is the box's 0"
    );
    assert_eq!(status_field(first, "NoNewPrivs"), "1");
    assert_eq!(status_field(first, "Seccomp"), "2");
    for set in ["CapInh", "CapPrm", "CapEff", "CapAmb"] {
        assert_eq!(capability_set(first, set), 0, "{set}");
    }
}

/// C4 for a signal the daemon ignores, as one started under `nohup` ignores
/// `SIGHUP`: an ignored signal stays ignored across an exec, so only the
/// launch's reset stands between the program and it. The program finds no
/// signal ignored and none blocked.
#[test]
fn a_program_finds_no_signal_ignored_that_the_daemon_ignores() {
    let name = "a_program_finds_no_signal_ignored_that_the_daemon_ignores";
    if let Some(why) = host_refuses() {
        skip(name, &why);
        return;
    }
    // SAFETY: an all-zero `sigaction` is valid; the handler is set next.
    let mut ignore: libc::sigaction = unsafe { std::mem::zeroed() };
    ignore.sa_sigaction = libc::SIG_IGN;
    // SAFETY: as above, for the action read back.
    let mut before: libc::sigaction = unsafe { std::mem::zeroed() };
    // SAFETY: sigaction reads and writes two actions on this stack.
    let set = unsafe { libc::sigaction(libc::SIGHUP, &raw const ignore, &raw mut before) };
    assert_eq!(set, 0);
    let signals = signals_a_program_starts_with(name, |spec| spec);
    // SAFETY: as above, putting the action found back.
    let restored =
        unsafe { libc::sigaction(libc::SIGHUP, &raw const before, std::ptr::null_mut()) };
    assert_eq!(restored, 0);
    // None: the host refused the box, and said so.
    let Some((ignored, blocked)) = signals else {
        return;
    };
    assert_eq!(
        ignored, 0,
        "ignored signals, the daemon's SIGHUP among them"
    );
    assert_eq!(blocked, 0, "blocked signals");
}

/// What a stand-in daemon does on one signal: it ends whichever process runs
/// this, with a code nothing else here exits with.
extern "C" fn end_with_77(_signal: libc::c_int) {
    // SAFETY: _exit takes no pointer and does not return; async-signal-safe.
    unsafe { libc::_exit(77) };
}

/// A realtime signal past the ones a C library keeps for itself (32 to 34,
/// which its `sigaction` refuses to touch).
const A_REALTIME_SIGNAL: libc::c_int = 40;

/// A supervisor takes nothing of the daemon's signals. The test stands in
/// for a daemon that handles one signal with code of its own and launches
/// from a thread that blocks another; its other signals have their default
/// action, which for most is to end the process. The supervisor handles
/// none and blocks none. It ignores every signal that asks, tells or times,
/// and not the one that tells it of its child nor the faults. Signals sent
/// to it, the one the daemon handles among them, change nothing: it neither
/// ends nor stops, the box runs on, and it still says how the box's first
/// process ended.
#[test]
fn a_supervisor_takes_no_signal_and_runs_none_of_the_daemons_handlers() {
    let name = "a_supervisor_takes_no_signal_and_runs_none_of_the_daemons_handlers";
    // SAFETY: an all-zero `sigaction` is valid; the handler is set next.
    let mut handle: libc::sigaction = unsafe { std::mem::zeroed() };
    handle.sa_sigaction = end_with_77 as *const () as libc::sighandler_t;
    // SAFETY: as above, for the action read back.
    let mut action_before: libc::sigaction = unsafe { std::mem::zeroed() };
    // SAFETY: sigaction reads and writes two actions on this stack.
    let installed =
        unsafe { libc::sigaction(libc::SIGUSR2, &raw const handle, &raw mut action_before) };
    assert_eq!(installed, 0);
    let mask_before = block(libc::SIGUSR1);
    let started = start(name, &sleep_spec("30"));
    // SAFETY: restores this thread's mask from a set on this stack.
    let unblocked = unsafe {
        libc::pthread_sigmask(
            libc::SIG_SETMASK,
            &raw const mask_before,
            std::ptr::null_mut(),
        )
    };
    assert_eq!(unblocked, 0);
    // SAFETY: as above, putting the action found back.
    let restored = unsafe {
        libc::sigaction(
            libc::SIGUSR2,
            &raw const action_before,
            std::ptr::null_mut(),
        )
    };
    assert_eq!(restored, 0);
    let Some(mut launching) = started else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let supervisor = launching.pid();
    let first = launching.first_pid().expect("the box has a first process");

    let set_of = |field: &str| u64::from_str_radix(&status_field(supervisor, field), 16).unwrap();
    let bit = |signal: libc::c_int| 1_u64 << (signal - 1);
    assert_eq!(set_of("SigCgt"), 0, "signals the supervisor handles");
    assert_eq!(set_of("SigBlk"), 0, "signals the supervisor blocks");
    let ignored = set_of("SigIgn");
    let asked = [
        libc::SIGHUP,
        libc::SIGINT,
        libc::SIGQUIT,
        libc::SIGUSR1,
        libc::SIGUSR2,
        libc::SIGPIPE,
        libc::SIGALRM,
        libc::SIGTERM,
        libc::SIGTSTP,
        libc::SIGTTIN,
        libc::SIGTTOU,
        libc::SIGXCPU,
        32,
        33,
        34,
        A_REALTIME_SIGNAL,
        64,
    ];
    for signal in asked {
        assert_ne!(ignored & bit(signal), 0, "signal {signal} is not ignored");
    }
    for signal in [
        libc::SIGCHLD,
        libc::SIGSEGV,
        libc::SIGBUS,
        libc::SIGFPE,
        libc::SIGILL,
        libc::SIGSYS,
        libc::SIGABRT,
        libc::SIGTRAP,
    ] {
        assert_eq!(ignored & bit(signal), 0, "signal {signal} is ignored");
    }

    for signal in asked {
        // SAFETY: kill with the pid of this process's own child, which it
        // has not reaped, so the pid names that child.
        let sent = unsafe { libc::kill(supervisor, signal) };
        assert_eq!(sent, 0, "{signal}: {}", io::Error::last_os_error());
    }
    assert!(
        !launching.exited_within(Duration::from_millis(300)).unwrap(),
        "a signal ended the supervisor"
    );
    let stat = std::fs::read_to_string(format!("/proc/{supervisor}/stat")).unwrap();
    let state = stat.rsplit_once(')').unwrap().1.split_whitespace().next();
    assert_ne!(state, Some("T"), "a signal stopped the supervisor");
    assert!(
        Path::new(&format!("/proc/{first}")).exists(),
        "the box's program is gone"
    );

    // SAFETY: kill with the pid of a process this test launched and a
    // signal; it touches no memory.
    assert_eq!(unsafe { libc::kill(first, libc::SIGKILL) }, 0);
    assert_eq!(launching.wait().unwrap().code(), Some(128 + libc::SIGKILL));
    assert_eq!(
        launching.first_exit(),
        Some(FirstExit::Signal(libc::SIGKILL))
    );
}

/// C2 and C3 in running code: the program runs fully dropped. The kernel's
/// plan, run through the kernel's own model, ends fully dropped; the launch
/// executed that plan step by step; and `/proc` shows the program with
/// `no_new_privs` set, a filter installed, every capability set empty, and
/// the forbidden capabilities gone from its bounding set.
#[test]
fn a_running_program_has_dropped_what_the_kernel_plans() {
    let name = "a_running_program_has_dropped_what_the_kernel_plans";
    let planned = boxplan::creds::run(
        CredState::initial(StartsAs::BoxUser),
        drop_plan(StartsAs::BoxUser),
    )
    .unwrap();
    assert!(planned.execed && planned.fully_dropped() && planned.parent_death_signal);

    let Some(mut launching) = start(name, &sleep_spec("30")) else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let first = launching.first_pid().expect("the box has a first process");
    assert_eq!(status_field(first, "NoNewPrivs"), "1");
    assert_eq!(status_field(first, "Seccomp"), "2", "a filter is installed");
    for set in ["CapInh", "CapPrm", "CapEff", "CapAmb"] {
        assert_eq!(capability_set(first, set), 0, "{set}");
    }
    let bounding = capability_set(first, "CapBnd");
    for capability in FORBIDDEN {
        assert_eq!(
            bounding & (1 << capability),
            0,
            "capability {capability} is still in the bounding set"
        );
    }
    assert_ne!(bounding, 0, "only the forbidden capabilities were dropped");
}

/// What `tracing` was told, one line for each span opened, each value
/// recorded into a span later and each event: `span <name>`, `record` or
/// the event's level, then every field as ` name=value`.
#[derive(Clone, Default)]
struct Said(Arc<Mutex<Vec<String>>>);

/// One line of [`Said`], as it is put together.
struct Text(String);

impl Visit for Text {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        let _ = write!(self.0, " {}={value:?}", field.name());
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        let _ = write!(self.0, " {}={value}", field.name());
    }
}

impl<S: tracing::Subscriber> Layer<S> for Said {
    fn on_new_span(
        &self,
        attrs: &tracing::span::Attributes<'_>,
        _id: &tracing::span::Id,
        _ctx: Context<'_, S>,
    ) {
        let mut text = Text(format!("span {}", attrs.metadata().name()));
        attrs.record(&mut text);
        self.0.lock().unwrap().push(text.0);
    }

    fn on_record(
        &self,
        _id: &tracing::span::Id,
        values: &tracing::span::Record<'_>,
        _ctx: Context<'_, S>,
    ) {
        let mut text = Text("record".to_owned());
        values.record(&mut text);
        self.0.lock().unwrap().push(text.0);
    }

    fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
        let mut text = Text(event.metadata().level().to_string());
        event.record(&mut text);
        self.0.lock().unwrap().push(text.0);
    }
}

/// What a real launch says through `tracing`: one span for each stage in
/// the kernel's order and the exec's last, nothing at error, one line for
/// the supervisor's end, and a line after the exec whose ids, capability
/// sets and seals are what `/proc` shows for the program. The posture lines
/// of the daemon say what was asked for; this line is the kernel's answer.
#[test]
fn a_real_launch_is_traced_stage_by_stage_and_confirmed() {
    let name = "a_real_launch_is_traced_stage_by_stage_and_confirmed";
    if let Some(why) = host_refuses() {
        skip(name, &why);
        return;
    }
    let said = Said::default();
    let subscriber = tracing_subscriber::registry().with(said.clone());
    let shown = tracing::subscriber::with_default(subscriber, || {
        let launch = tracing::info_span!("box.launch", otel.status_code = tracing::field::Empty);
        let telemetry = Telemetry::begin(&launch);
        let mut launching = launched_or_skip(name, spawn(&sleep_spec("30"), no_streams()))?;
        let mut sink = (Vec::<String>::new(), telemetry);
        assert_eq!(
            launching.drive(&mut sink).unwrap(),
            Launch::Started,
            "{:?}",
            sink.0
        );
        let first = launching.first_pid().expect("the box has a first process");
        sink.1.confirm(first);
        let shown = [
            ("cap_inheritable", status_field(first, "CapInh")),
            ("cap_permitted", status_field(first, "CapPrm")),
            ("cap_effective", status_field(first, "CapEff")),
            ("cap_bounding", status_field(first, "CapBnd")),
            ("cap_ambient", status_field(first, "CapAmb")),
        ];
        launching.end(&mut sink).unwrap();
        let exit = launching.wait().unwrap();
        sink.1.supervisor_exit(exit, true);
        Some(shown)
    });
    let Some(shown) = shown else {
        return;
    };
    let lines = said.0.lock().unwrap().clone();

    let mut stages = vec![Stage::FIRST];
    while let Some(next) = stages.last().and_then(|stage| stage.following()) {
        stages.push(next);
    }
    stages.push(Stage::Exec);
    let want: Vec<String> = stages
        .into_iter()
        .map(|stage| format!("span box.stage stage={}", stage_word(stage)))
        .collect();
    let spans: Vec<&String> = lines
        .iter()
        .filter(|line| line.starts_with("span box.stage"))
        .collect();
    assert_eq!(spans, want.iter().collect::<Vec<_>>(), "{lines:#?}");
    assert!(
        !lines.iter().any(|line| line.starts_with("ERROR")),
        "{lines:#?}"
    );
    assert!(
        !lines.iter().any(|line| line.starts_with("record")),
        "a launch that started is not marked as failed: {lines:#?}"
    );

    let confirmed: Vec<&String> = lines
        .iter()
        .filter(|line| line.contains("box launch: the program's ids"))
        .collect();
    assert_eq!(confirmed.len(), 1, "{lines:#?}");
    // SAFETY: geteuid and getegid have no preconditions and cannot fail.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    let mut fields = vec![
        format!(" uid={uid} "),
        format!(" gid={gid} "),
        " no_new_privs=true ".to_owned(),
        " seccomp=2".to_owned(),
    ];
    fields.extend(
        shown
            .iter()
            .map(|(name, value)| format!(" {name}={value} ")),
    );
    for field in fields {
        assert!(confirmed[0].contains(&field), "{field:?} in {confirmed:?}");
    }

    let ended: Vec<&String> = lines
        .iter()
        .filter(|line| line.contains("the box's supervisor ended"))
        .collect();
    assert_eq!(ended.len(), 1, "{lines:#?}");
    assert!(
        ended[0].starts_with("INFO") && ended[0].contains(" exit=signal"),
        "{ended:?}"
    );
}

/// The system calls that make a directory on this architecture.
#[cfg(target_arch = "x86_64")]
fn directory_creating_calls() -> Vec<libc::c_long> {
    vec![libc::SYS_mkdirat, libc::SYS_mkdir]
}

/// The system calls that make a directory on this architecture.
#[cfg(not(target_arch = "x86_64"))]
fn directory_creating_calls() -> Vec<libc::c_long> {
    vec![libc::SYS_mkdirat]
}

/// The filter the launch is given is the one the program runs under: with a
/// filter that fails directory creation, `mkdir` fails and makes nothing;
/// with one that lets everything through, the same program makes it.
#[test]
fn the_program_runs_under_the_filter_it_was_given() {
    let name = "the_program_runs_under_the_filter_it_was_given";
    let denied: Vec<u32> = directory_creating_calls()
        .iter()
        .map(|number| u32::try_from(*number).unwrap())
        .collect();
    let directory = std::env::temp_dir().join(format!("boxlaunch-{}-{name}", std::process::id()));
    for (filter, made) in [
        (filter_denying(&denied), false),
        (filter_denying(&[]), true),
    ] {
        let spec = LaunchSpec::new(
            OsStr::new("/bin/mkdir"),
            &[OsStr::new("mkdir"), directory.as_os_str()],
            &[],
            BOX_ID,
            BOX_ID,
            Confinement::new(&FORBIDDEN, &filter).unwrap(),
        )
        .unwrap();
        let Some(mut launching) = start(name, &spec) else {
            return;
        };
        let mut events: Vec<String> = Vec::new();
        assert_eq!(
            launching.drive(&mut events).unwrap(),
            Launch::Started,
            "{events:?}"
        );
        let exit = launching.wait().unwrap();
        assert_eq!(exit.success(), made, "mkdir's exit: {exit:?}");
        assert_eq!(directory.is_dir(), made, "{}", directory.display());
    }
    std::fs::remove_dir(&directory).unwrap();
}

/// A request to put `kind` at `target`.
fn at(target: &str, kind: MountKind) -> MountRequest {
    MountRequest {
        target: BoxPath::parse(target.as_bytes()).unwrap(),
        kind,
    }
}

/// A bind of the source numbered `source`.
fn bind(source: u32, read_only: bool) -> MountKind {
    MountKind::Bind {
        source: SourceId(source),
        read_only,
        idmapped: false,
    }
}

/// What one of the box's reports says: a file the box wrote into the
/// directory bound at `/out`, without its newline.
fn report(out: &Path, name: &str) -> String {
    std::fs::read_to_string(out.join(name))
        .unwrap_or_else(|error| panic!("the box wrote no {name}: {error}"))
        .trim_end()
        .to_owned()
}

/// A shell line that writes the box's own mount table, as `/proc` shows it
/// to the box, to its output: shell builtins only, so no tool's output
/// format is read.
const MOUNT_TABLE: &str =
    "while read -r line; do printf '%s\\n' \"$line\"; done < /proc/self/mountinfo";

/// [`MOUNT_TABLE`], into `file`.
fn mount_table_into(file: &str) -> String {
    format!("{MOUNT_TABLE} > {file}")
}

/// Each mount of a `mountinfo` table: its mount point and its per-mount
/// options (`ro` or `rw`, `nosuid`, `nodev`, `noexec`, ...), in the table's
/// order, so that of two mounts at one point the later is the one on top.
fn mounts_of(table: &str) -> Vec<(String, Vec<String>)> {
    table
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let point = (*fields.get(4)?).to_owned();
            let options = fields.get(5)?.split(',').map(str::to_owned).collect();
            Some((point, options))
        })
        .collect()
}

/// Says that the mount on top at `point` has every option of `set` and
/// none of `unset`.
fn assert_mount(mounts: &[(String, Vec<String>)], point: &str, set: &[&str], unset: &[&str]) {
    let Some((_, options)) = mounts.iter().rev().find(|(at, _)| at == point) else {
        panic!("no mount at {point}: {mounts:?}");
    };
    for option in set {
        assert!(
            options.iter().any(|has| has == option),
            "the mount at {point} is not {option}: {options:?}"
        );
    }
    for option in unset {
        assert!(
            !options.iter().any(|has| has == option),
            "the mount at {point} is {option}: {options:?}"
        );
    }
}

/// The words the C library has for `EROFS`, which a shell or a tool prints
/// when the kernel refuses a write for a read-only mount and for nothing
/// else.
const READ_ONLY_FILE_SYSTEM: &str = "Read-only file system";

/// M2's options in running code. Each mount of a box's root carries the
/// attributes its plan gives it, as the box's own mount table shows them:
/// the root read-only, with no set-id program and no device; a bind
/// read-only or writable as asked, never set-id and never a device; a
/// tmpfs and a procfs without set-id programs or devices, the procfs
/// running nothing; the device directory and the device files bound into
/// it the one place devices work, still without set-id programs; the box's
/// own terminals running nothing. A write the root or a read-only bind
/// refuses is refused for the mount being read-only (`EROFS`), and not for
/// want of permission: the box user owns the directory behind the bind.
#[test]
fn a_boxs_mounts_carry_the_options_their_plan_gives_them() {
    use std::os::fd::AsFd as _;

    let name = "a_boxs_mounts_carry_the_options_their_plan_gives_them";
    let scratch = std::env::temp_dir().join(format!("boxlaunch-{}-options", std::process::id()));
    let staging = scratch.join("staging");
    let out = scratch.join("out");
    let kept = scratch.join("kept");
    for directory in [&staging, &out, &kept] {
        std::fs::create_dir_all(directory).unwrap();
    }
    let mut opened = vec![(
        "/usr".to_owned(),
        std::fs::File::open("/usr").unwrap(),
        true,
    )];
    for libraries in ["/lib", "/lib64"] {
        if let Ok(real) = std::fs::canonicalize(libraries) {
            opened.push((
                libraries.to_owned(),
                std::fs::File::open(real).unwrap(),
                true,
            ));
        }
    }
    opened.push(("/out".to_owned(), std::fs::File::open(&out).unwrap(), false));
    opened.push((
        "/kept".to_owned(),
        std::fs::File::open(&kept).unwrap(),
        true,
    ));
    let sources: Vec<_> = opened.iter().map(|(_, file, _)| file.as_fd()).collect();
    let mut requests: Vec<MountRequest> = opened
        .iter()
        .enumerate()
        .map(|(index, (target, _, read_only))| {
            at(target, bind(u32::try_from(index).unwrap(), *read_only))
        })
        .collect();
    requests.push(at("/proc", MountKind::Proc));
    requests.push(at("/tmp", MountKind::Tmpfs { mode: 0o1777 }));
    requests.push(at("/dev", MountKind::Devices));
    let root = BoxRoot::new(&staging, requests, &sources).unwrap();

    let shell = std::fs::canonicalize("/bin/sh").unwrap();
    let script = format!(
        "{}; ( : > /kept/probe ) 2> /out/kept-error; ( : > /probe ) 2> /out/root-error; \
         echo done > /out/done",
        mount_table_into("/out/mountinfo")
    );
    let spec = LaunchSpec::new(
        shell.as_os_str(),
        &[OsStr::new("sh"), OsStr::new("-c"), OsStr::new(&script)],
        &[],
        BOX_ID,
        BOX_ID,
        confined(),
    )
    .unwrap()
    .with_root(root);
    let Some(mut launching) = start(name, &spec) else {
        std::fs::remove_dir_all(&scratch).unwrap();
        return;
    };
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let exit = launching.wait().unwrap();
    assert!(exit.success(), "the shell in the box: {exit:?}");
    assert_eq!(report(&out, "done"), "done");

    let mounts = mounts_of(&report(&out, "mountinfo"));
    assert_mount(&mounts, "/", &["ro", "nosuid", "nodev"], &[]);
    assert_mount(&mounts, "/usr", &["ro", "nosuid", "nodev"], &[]);
    assert_mount(&mounts, "/kept", &["ro", "nosuid", "nodev"], &[]);
    assert_mount(&mounts, "/out", &["rw", "nosuid", "nodev"], &[]);
    assert_mount(&mounts, "/tmp", &["rw", "nosuid", "nodev"], &["noexec"]);
    assert_mount(&mounts, "/proc", &["nosuid", "nodev", "noexec"], &[]);
    assert_mount(&mounts, "/dev", &["nosuid"], &["nodev"]);
    assert_mount(&mounts, "/dev/null", &["nosuid"], &["nodev"]);
    assert_mount(&mounts, "/dev/pts", &["nosuid", "noexec"], &["nodev"]);
    for (what, file) in [
        ("the read-only bind", "kept-error"),
        ("the root", "root-error"),
    ] {
        let said = report(&out, file);
        assert!(
            said.contains(READ_ONLY_FILE_SYSTEM),
            "{what} refused a write for another reason: {said:?}"
        );
    }
    assert!(!kept.join("probe").exists());
    std::fs::remove_dir_all(&scratch).unwrap();
}

/// M2 and the pivot in running code. The box's root is a fresh tmpfs holding
/// what the plan names and nothing else: the system's programs read-only, a
/// directory to report into, one bound read-only, a tmpfs, a procfs and the
/// device directory. A shell inside it lists its root, the processes its
/// procfs shows and its devices, and tries to write through the read-only
/// bind, into the tmpfs, into the null device, and into the root itself,
/// which is read-only once it is built.
#[test]
fn a_box_with_a_root_sees_that_root_and_nothing_else() {
    use std::os::fd::AsFd as _;

    let name = "a_box_with_a_root_sees_that_root_and_nothing_else";
    let scratch = std::env::temp_dir().join(format!("boxlaunch-{}-root", std::process::id()));
    let staging = scratch.join("staging");
    let out = scratch.join("out");
    let kept = scratch.join("kept");
    for directory in [&staging, &out, &kept] {
        std::fs::create_dir_all(directory).unwrap();
    }

    // What a program needs to run: the system's programs and libraries, by
    // the real directories behind `/lib` and `/lib64`, which are links on
    // most systems.
    let mut opened = vec![(
        "/usr".to_owned(),
        std::fs::File::open("/usr").unwrap(),
        true,
    )];
    for libraries in ["/lib", "/lib64"] {
        if let Ok(real) = std::fs::canonicalize(libraries) {
            opened.push((
                libraries.to_owned(),
                std::fs::File::open(real).unwrap(),
                true,
            ));
        }
    }
    opened.push(("/out".to_owned(), std::fs::File::open(&out).unwrap(), false));
    opened.push((
        "/kept".to_owned(),
        std::fs::File::open(&kept).unwrap(),
        true,
    ));
    let sources: Vec<_> = opened.iter().map(|(_, file, _)| file.as_fd()).collect();
    let mut requests: Vec<MountRequest> = opened
        .iter()
        .enumerate()
        .map(|(index, (target, _, read_only))| {
            at(target, bind(u32::try_from(index).unwrap(), *read_only))
        })
        .collect();
    requests.push(at("/proc", MountKind::Proc));
    requests.push(at("/tmp", MountKind::Tmpfs { mode: 0o1777 }));
    requests.push(at("/dev", MountKind::Devices));
    let root = BoxRoot::new(&staging, requests, &sources).unwrap();

    let shell = std::fs::canonicalize("/bin/sh").unwrap();
    assert!(shell.starts_with("/usr"), "{}", shell.display());
    let script = "pwd > /out/cwd; cd /; echo * > /out/listing; echo /proc/[0-9]* > /out/processes; \
        echo /dev/* > /out/devices; echo /dev/pts/* > /out/terminals; \
        echo into-nothing > /dev/null && echo writable > /out/null; \
        ( : > /kept/probe ) 2> /out/errors && echo writable > /out/kept || echo read-only > /out/kept; \
        : > /tmp/probe && echo writable > /out/tmp; \
        ( : > /probe ) 2> /dev/null && echo writable > /out/root || echo read-only > /out/root; \
        ( mkdir /made ) 2> /dev/null && echo writable >> /out/root || echo read-only >> /out/root";
    let spec = LaunchSpec::new(
        shell.as_os_str(),
        &[OsStr::new("sh"), OsStr::new("-c"), OsStr::new(script)],
        &[],
        BOX_ID,
        BOX_ID,
        confined(),
    )
    .unwrap()
    .with_root(root)
    .with_working_directory(OsStr::new("/tmp"))
    .unwrap();
    let Some(mut launching) = start(name, &spec) else {
        std::fs::remove_dir_all(&scratch).unwrap();
        return;
    };
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let exit = launching.wait().unwrap();
    assert!(exit.success(), "the shell in the box: {exit:?}");

    let mut expected: Vec<&str> = opened
        .iter()
        .map(|(target, _, _)| target.trim_start_matches('/'))
        .chain(["proc", "tmp", "dev"])
        .collect();
    expected.sort_unstable();
    assert_eq!(
        report(&out, "listing"),
        expected.join(" "),
        "the box's root holds what the plan names and nothing else"
    );
    assert_eq!(
        report(&out, "processes"),
        "/proc/1",
        "the box's procfs lists the box's own processes only"
    );
    // The device directory holds the kernel's recipe and nothing else.
    let mut devices: Vec<String> = DEVICE_NODES
        .iter()
        .copied()
        .chain(DEVICE_LINKS.iter().map(|(name, _)| *name))
        .chain(["pts", "shm"])
        .map(|name| format!("/dev/{name}"))
        .collect();
    devices.sort_unstable();
    assert_eq!(report(&out, "devices"), devices.join(" "));
    assert_eq!(report(&out, "terminals"), "/dev/pts/ptmx");
    assert_eq!(report(&out, "null"), "writable");
    assert_eq!(report(&out, "kept"), "read-only");
    assert_eq!(report(&out, "tmp"), "writable");
    // The root itself takes neither a file nor a directory from the box.
    assert_eq!(report(&out, "root"), "read-only\nread-only");
    // The program started in the working directory it was given.
    assert_eq!(report(&out, "cwd"), "/tmp");
    assert!(!kept.join("probe").exists());
    // The root was mounted in the launch's own mount namespace: here the
    // staging directory is as empty as it was.
    assert_eq!(std::fs::read_dir(&staging).unwrap().count(), 0);
    std::fs::remove_dir_all(&scratch).unwrap();
}

/// A mount point is made only in a filesystem the launch made. A target
/// inside a bind that is not there fails the launch at its mounts, and
/// nothing was added to the directory the bind shows, which is the host's.
/// With the mount point there the same root is built: the box finds its
/// tmpfs inside the bound directory, and below that tmpfs, which the launch
/// made, a missing mount point is created as anywhere else of the launch's.
#[test]
fn a_mount_point_inside_a_bind_is_never_created() {
    use std::os::fd::AsFd as _;

    let name = "a_mount_point_inside_a_bind_is_never_created";
    let scratch = std::env::temp_dir().join(format!("boxlaunch-{}-nomake", std::process::id()));
    let staging = scratch.join("staging");
    let shown = scratch.join("shown");
    for directory in [&staging, &shown] {
        std::fs::create_dir_all(directory).unwrap();
    }
    let root = || {
        let mut opened = vec![(
            "/usr".to_owned(),
            std::fs::File::open("/usr").unwrap(),
            true,
        )];
        for libraries in ["/lib", "/lib64"] {
            if let Ok(real) = std::fs::canonicalize(libraries) {
                opened.push((
                    libraries.to_owned(),
                    std::fs::File::open(real).unwrap(),
                    true,
                ));
            }
        }
        opened.push((
            "/shown".to_owned(),
            std::fs::File::open(&shown).unwrap(),
            false,
        ));
        let sources: Vec<_> = opened.iter().map(|(_, file, _)| file.as_fd()).collect();
        let mut requests: Vec<MountRequest> = opened
            .iter()
            .enumerate()
            .map(|(index, (target, _, read_only))| {
                at(target, bind(u32::try_from(index).unwrap(), *read_only))
            })
            .collect();
        requests.push(at(
            "/shown/inner/scratch",
            MountKind::Tmpfs { mode: 0o1777 },
        ));
        requests.push(at(
            "/shown/inner/scratch/deeper/still",
            MountKind::Tmpfs { mode: 0o755 },
        ));
        BoxRoot::new(&staging, requests, &sources).unwrap()
    };
    let shell = std::fs::canonicalize("/bin/sh").unwrap();
    let script = ": > /shown/inner/scratch/probe && test -d /shown/inner/scratch/deeper/still && \
        echo found > /shown/said";
    let spec = || {
        LaunchSpec::new(
            shell.as_os_str(),
            &[OsStr::new("sh"), OsStr::new("-c"), OsStr::new(script)],
            &[],
            BOX_ID,
            BOX_ID,
            confined(),
        )
        .unwrap()
        .with_root(root())
    };

    let Some(mut launching) = start(name, &spec()) else {
        std::fs::remove_dir_all(&scratch).unwrap();
        return;
    };
    let mut events: Vec<String> = Vec::new();
    let reading = launching.drive(&mut events).unwrap();
    drop(launching);
    assert_eq!(
        reading,
        Launch::Failed {
            stage: Stage::Mounted,
            errno: libc::ENOENT
        },
        "{events:?}"
    );
    assert_eq!(
        std::fs::read_dir(&shown).unwrap().count(),
        0,
        "the launch added to a directory of the host's"
    );

    // The same root, with the mount point where the host put it.
    std::fs::create_dir_all(shown.join("inner/scratch")).unwrap();
    let mut launching = spawn(&spec(), no_streams()).unwrap();
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let exit = launching.wait().unwrap();
    assert!(exit.success(), "the shell in the box: {exit:?}");
    assert_eq!(report(&shown, "said"), "found");
    // What the box wrote into its tmpfs, and the mount point the launch
    // made inside that tmpfs, were never the host's.
    assert_eq!(
        std::fs::read_dir(shown.join("inner/scratch"))
            .unwrap()
            .count(),
        0
    );
    std::fs::remove_dir_all(&scratch).unwrap();
}

/// A root of the system's programs and libraries, read-only, with `binds`
/// besides (each a target, its source, and whether it is read-only) and
/// then `others`.
fn root_of(staging: &Path, binds: &[(&str, &Path, bool)], others: Vec<MountRequest>) -> BoxRoot {
    use std::os::fd::AsFd as _;
    let mut opened: Vec<(String, std::fs::File, bool)> = vec![(
        "/usr".to_owned(),
        std::fs::File::open("/usr").unwrap(),
        true,
    )];
    for libraries in ["/lib", "/lib64"] {
        if let Ok(real) = std::fs::canonicalize(libraries) {
            opened.push((
                libraries.to_owned(),
                std::fs::File::open(real).unwrap(),
                true,
            ));
        }
    }
    for (target, source, read_only) in binds {
        opened.push((
            (*target).to_owned(),
            std::fs::File::open(source).unwrap(),
            *read_only,
        ));
    }
    let sources: Vec<_> = opened.iter().map(|(_, file, _)| file.as_fd()).collect();
    let mut requests: Vec<MountRequest> = opened
        .iter()
        .enumerate()
        .map(|(index, (target, _, read_only))| {
            at(target, bind(u32::try_from(index).unwrap(), *read_only))
        })
        .collect();
    requests.extend(others);
    BoxRoot::new(staging, requests, &sources).unwrap()
}

/// Runs `script` in a shell in `root`, as a box mapped onto this user, and
/// returns the reading once the status pipe closed, the box's exit, and
/// what it wrote to its output; `None`, after saying why, where the host
/// refuses such a box.
fn run_in_root(test: &str, root: BoxRoot, script: &str) -> Option<(Launch, ExitStatus, String)> {
    if let Some(why) = host_refuses() {
        skip(test, &why);
        return None;
    }
    let shell = std::fs::canonicalize("/bin/sh").unwrap();
    let spec = LaunchSpec::new(
        shell.as_os_str(),
        &[OsStr::new("sh"), OsStr::new("-c"), OsStr::new(script)],
        &[],
        BOX_ID,
        BOX_ID,
        confined(),
    )
    .unwrap()
    .with_root(root);
    let (streams, ends) = Streams::pipes().unwrap();
    let mut launching = launched_or_skip(test, spawn(&spec, streams))?;
    let mut events: Vec<String> = Vec::new();
    let reading = launching.drive(&mut events).unwrap();
    let exit = launching.wait().unwrap();
    drop(launching);
    Some((reading, exit, read_to_the_end(ends.output)))
}

/// The staging directory is opened as a directory, by its own name and not
/// through a link: a path that names nothing, a file, and a link to a
/// directory are each refused when the root is planned, before any launch.
#[test]
fn a_staging_that_is_not_a_directory_is_refused() {
    let scratch = std::env::temp_dir().join(format!("boxlaunch-{}-staging", std::process::id()));
    let directory = scratch.join("directory");
    std::fs::create_dir_all(&directory).unwrap();
    let file = scratch.join("file");
    std::fs::write(&file, "").unwrap();
    let link = scratch.join("link");
    std::os::unix::fs::symlink(&directory, &link).unwrap();
    let requests = || vec![at("/tmp", MountKind::Tmpfs { mode: 0o1777 })];

    let missing = BoxRoot::new(&scratch.join("missing"), requests(), &[]).unwrap_err();
    assert_eq!(missing.kind(), io::ErrorKind::NotFound, "{missing}");
    for (what, path) in [("a file", &file), ("a link to a directory", &link)] {
        let refused = BoxRoot::new(path, requests(), &[]).unwrap_err();
        assert_eq!(
            refused.raw_os_error(),
            Some(libc::ENOTDIR),
            "{what}: {refused}"
        );
    }
    BoxRoot::new(&directory, requests(), &[]).unwrap();
    std::fs::remove_dir_all(&scratch).unwrap();
}

/// A bind of one file is reached as a file: its mount point is a file the
/// launch makes in the root, and the box reads the daemon's file there.
/// And two mounts below one directory the launch makes find it there for
/// the second: it is made once, and found the next time.
#[test]
fn a_root_holds_a_file_bind_and_two_mounts_below_one_made_directory() {
    let name = "a_root_holds_a_file_bind_and_two_mounts_below_one_made_directory";
    let scratch = std::env::temp_dir().join(format!("boxlaunch-{}-file", std::process::id()));
    let staging = scratch.join("staging");
    std::fs::create_dir_all(&staging).unwrap();
    let note = scratch.join("note");
    std::fs::write(&note, "from the daemon\n").unwrap();
    let root = root_of(
        &staging,
        &[("/note", &note, true)],
        vec![
            at("/made/one", MountKind::Tmpfs { mode: 0o755 }),
            at("/made/two", MountKind::Tmpfs { mode: 0o755 }),
        ],
    );
    let script = "read -r line < /note; echo \"note:$line\"; \
        test -d /made/one && test -d /made/two && echo both";
    let ran = run_in_root(name, root, script);
    std::fs::remove_dir_all(&scratch).unwrap();
    let Some((reading, exit, said)) = ran else {
        return;
    };
    assert_eq!(reading, Launch::Started);
    assert!(exit.success(), "{exit:?}: {said:?}");
    assert_eq!(said, "note:from the daemon\nboth\n");
}

/// The root's own filesystem is made with room for what its plan puts there
/// and little more: twice the root directory, every name the launch may make
/// on the way to a mount and every link, and 64 besides. The box reads that
/// number as the size of its root, where a tmpfs nobody bounded has room
/// for half the machine's memory in inodes.
#[test]
fn a_boxs_root_has_room_for_its_plan_and_little_more() {
    let name = "a_boxs_root_has_room_for_its_plan_and_little_more";
    let scratch = std::env::temp_dir().join(format!("boxlaunch-{}-room", std::process::id()));
    let staging = scratch.join("staging");
    std::fs::create_dir_all(&staging).unwrap();
    let note = scratch.join("note");
    std::fs::write(&note, "").unwrap();
    let root = root_of(
        &staging,
        &[("/note", &note, true)],
        vec![
            at("/made/one", MountKind::Tmpfs { mode: 0o755 }),
            at("/made/two", MountKind::Tmpfs { mode: 0o755 }),
        ],
    )
    .with_links(vec![link("/bin", b"/usr/bin")])
    .unwrap();
    // `/usr`, the library directories this host has, `/note`, two names
    // for each of the two mounts below `/made`, the link, the root.
    let libraries = ["/lib", "/lib64"]
        .iter()
        .filter(|path| std::fs::canonicalize(path).is_ok())
        .count();
    let planned = u64::try_from(1 + libraries + 1 + 2 + 2 + 1 + 1).unwrap();
    let inodes = root.inode_room();
    assert_eq!(inodes, 2 * planned + 64);
    let ran = run_in_root(name, root, "/usr/bin/stat -f -c %c /");
    std::fs::remove_dir_all(&scratch).unwrap();
    let Some((reading, exit, said)) = ran else {
        return;
    };
    assert_eq!(reading, Launch::Started);
    assert!(exit.success(), "{exit:?}: {said:?}");
    assert_eq!(said.trim().parse::<u64>().ok(), Some(inodes), "{said:?}");
}

/// A mount point inside a bind is reached by plain names, never through a
/// link: where the last name is a link to a directory, the launch fails at
/// its mounts with `ENOTDIR` and mounts nothing where the link points.
#[test]
fn a_mount_point_inside_a_bind_is_never_reached_through_a_link() {
    let name = "a_mount_point_inside_a_bind_is_never_reached_through_a_link";
    let scratch = std::env::temp_dir().join(format!("boxlaunch-{}-dirlink", std::process::id()));
    let staging = scratch.join("staging");
    let shown = scratch.join("shown");
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::create_dir_all(shown.join("real")).unwrap();
    std::os::unix::fs::symlink("real", shown.join("link")).unwrap();
    let root = root_of(
        &staging,
        &[("/shown", &shown, false)],
        vec![at("/shown/link", MountKind::Tmpfs { mode: 0o755 })],
    );
    let ran = run_in_root(name, root, "true");
    std::fs::remove_dir_all(&scratch).unwrap();
    let Some((reading, _, _)) = ran else {
        return;
    };
    assert_eq!(
        reading,
        Launch::Failed {
            stage: Stage::Mounted,
            errno: libc::ENOTDIR,
        }
    );
}

/// A file's mount point inside a bind is a regular file. A link at the name
/// is opened as the link, never as what it points to, and the launch does
/// not mount on it: it fails at its mounts, and the file the link points to
/// keeps what it held.
#[test]
fn a_file_bound_at_a_link_fails_the_mounts_and_spares_what_it_names() {
    let name = "a_file_bound_at_a_link_fails_the_mounts_and_spares_what_it_names";
    let scratch = std::env::temp_dir().join(format!("boxlaunch-{}-filelink", std::process::id()));
    let staging = scratch.join("staging");
    let shown = scratch.join("shown");
    for directory in [&staging, &shown] {
        std::fs::create_dir_all(directory).unwrap();
    }
    std::fs::write(shown.join("real"), "original\n").unwrap();
    std::os::unix::fs::symlink("real", shown.join("link")).unwrap();
    let source = scratch.join("source");
    std::fs::write(&source, "bound\n").unwrap();
    let root = root_of(
        &staging,
        &[("/shown", &shown, true), ("/shown/link", &source, true)],
        Vec::new(),
    );
    let ran = run_in_root(name, root, "echo ran");
    let kept = std::fs::read_to_string(shown.join("real")).unwrap();
    std::fs::remove_dir_all(&scratch).unwrap();
    let Some((reading, _, said)) = ran else {
        return;
    };
    assert_eq!(
        reading,
        Launch::Failed {
            stage: Stage::Mounted,
            errno: libc::ELOOP,
        },
        "{said:?}"
    );
    assert_eq!(kept, "original\n");
}

/// The launch opens a bind's source again by its path, and it must still be
/// the object the daemon opened when the root was planned: a directory put
/// in its place since, or a link to the one that was there, fails the
/// launch at its mounts with `ESTALE`, and nothing else is bound there.
#[test]
fn a_bind_whose_source_was_replaced_since_the_plan_fails_its_mounts() {
    let name = "a_bind_whose_source_was_replaced_since_the_plan_fails_its_mounts";
    let scratch = std::env::temp_dir().join(format!("boxlaunch-{}-swap", std::process::id()));
    for put_a_link in [false, true] {
        let staging = scratch.join("staging");
        let source = scratch.join("source");
        let moved = scratch.join("moved");
        for directory in [&staging, &source] {
            std::fs::create_dir_all(directory).unwrap();
        }
        let root = root_of(&staging, &[("/given", &source, true)], Vec::new());
        std::fs::rename(&source, &moved).unwrap();
        if put_a_link {
            std::os::unix::fs::symlink(&moved, &source).unwrap();
        } else {
            std::fs::create_dir(&source).unwrap();
        }
        let ran = run_in_root(name, root, "true");
        std::fs::remove_dir_all(&scratch).unwrap();
        let Some((reading, _, _)) = ran else {
            return;
        };
        assert_eq!(
            reading,
            Launch::Failed {
                stage: Stage::Mounted,
                errno: libc::ESTALE,
            },
            "a link in its place: {put_a_link}"
        );
    }
}

/// A tap given an MTU is set up with it: the launch sets it with the
/// address, and the network stage succeeds. (The value itself is the
/// kernel's to keep; this checks that the launch asks for it and that the
/// asking is not taken as a failure.)
#[test]
fn a_tap_given_an_mtu_is_set_up_with_it() {
    let name = "a_tap_given_an_mtu_is_set_up_with_it";
    let tap = Tap::new(TAP_NAME, BOX_ADDRESS, BOX_NETMASK, BOX_GATEWAY, Ipv6::Off)
        .unwrap()
        .with_mtu(1400);
    let spec = sleep_spec("30").with_network(Network::OwnIp(tap));
    let Some(mut launching) = start(name, &spec) else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    let reading = launching.drive_with(&mut events, |_tap| Ok(())).unwrap();
    assert_eq!(reading, Launch::Started, "{events:?}");
}

/// A link of a root: a name directly in it, and what it points to.
fn link(place: &str, text: &[u8]) -> LinkRequest {
    LinkRequest {
        place: BoxPath::parse(place.as_bytes()).unwrap(),
        text: text.to_vec(),
    }
}

/// M6 in running code. A root as minimal lays one out: the system's
/// programs bound at `/usr`, and `/bin`, `/lib` and `/lib64` as links into
/// it, each pointing where the host's own link of that name points. The
/// program is named through `/bin` and loaded through the link the loader's
/// path goes by, so it runs only if the links are there; it then reads each
/// link back, and lists its root, which holds the mounts and the links and
/// nothing else.
#[test]
fn a_root_has_the_links_it_was_asked_for_and_a_program_starts_through_them() {
    use std::os::fd::AsFd as _;
    use std::os::unix::ffi::OsStrExt as _;

    let name = "a_root_has_the_links_it_was_asked_for_and_a_program_starts_through_them";
    // The host's own links, as bytes. A host where one of these names is a
    // real directory has a layout this test does not describe.
    let mut links = Vec::new();
    for place in ["/bin", "/lib", "/lib64"] {
        match std::fs::read_link(place) {
            Ok(text) => links.push((place, text.as_os_str().as_bytes().to_vec())),
            Err(_) if place == "/lib64" && !Path::new(place).exists() => {}
            Err(error) => {
                skip(
                    name,
                    &format!("{place} is not a link on this host: {error}"),
                );
                return;
            }
        }
    }
    let scratch = std::env::temp_dir().join(format!("boxlaunch-{}-links", std::process::id()));
    let staging = scratch.join("staging");
    let out = scratch.join("out");
    for directory in [&staging, &out] {
        std::fs::create_dir_all(directory).unwrap();
    }
    let usr = std::fs::File::open("/usr").unwrap();
    let reports = std::fs::File::open(&out).unwrap();
    let requests = vec![
        at("/usr", bind(0, true)),
        at("/out", bind(1, false)),
        at("/proc", MountKind::Proc),
    ];
    let asked: Vec<LinkRequest> = links
        .iter()
        .map(|(place, text)| link(place, text))
        .collect();
    let root = BoxRoot::new(&staging, requests, &[usr.as_fd(), reports.as_fd()])
        .unwrap()
        .with_links(asked)
        .unwrap();

    let mut script = String::from("cd /; echo * > /out/listing; ");
    for (place, _) in &links {
        script.push_str("readlink ");
        script.push_str(place);
        script.push_str(" >> /out/links; ");
    }
    script.push_str("echo ran > /out/ran");
    let spec = LaunchSpec::new(
        OsStr::new("/bin/sh"),
        &[OsStr::new("sh"), OsStr::new("-c"), OsStr::new(&script)],
        &[],
        BOX_ID,
        BOX_ID,
        confined(),
    )
    .unwrap()
    .with_root(root);
    let Some(mut launching) = start(name, &spec) else {
        std::fs::remove_dir_all(&scratch).unwrap();
        return;
    };
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let exit = launching.wait().unwrap();
    assert!(exit.success(), "the shell in the box: {exit:?}");

    assert_eq!(report(&out, "ran"), "ran");
    let mut expected: Vec<&str> = links
        .iter()
        .map(|(place, _)| place.trim_start_matches('/'))
        .chain(["usr", "out", "proc"])
        .collect();
    expected.sort_unstable();
    assert_eq!(
        report(&out, "listing"),
        expected.join(" "),
        "the box's root holds its mounts and its links and nothing else"
    );
    let pointed: Vec<String> = links
        .iter()
        .map(|(_, text)| String::from_utf8_lossy(text).into_owned())
        .collect();
    assert_eq!(report(&out, "links"), pointed.join("\n"));
    assert_eq!(std::fs::read_dir(&staging).unwrap().count(), 0);
    std::fs::remove_dir_all(&scratch).unwrap();
}

/// What the kernel refuses of a root's links is refused before anything is
/// launched, and a root keeps the links it was last given.
#[test]
fn a_root_refuses_the_links_the_kernel_refuses() {
    let scratch = std::env::temp_dir().join(format!("boxlaunch-{}-nolinks", std::process::id()));
    std::fs::create_dir_all(&scratch).unwrap();
    let root = || {
        BoxRoot::new(
            &scratch,
            vec![at("/run/.minimal", MountKind::Tmpfs { mode: 0o755 })],
            &[],
        )
        .unwrap()
    };
    for refused in [
        vec![link("/opt/bin", b"/usr/bin")],
        vec![link("/run", b"/tmp")],
        vec![link("/bin", b"/usr/bin"), link("/bin", b"/usr/sbin")],
        vec![link("/bin", b"")],
        vec![link("/bin", b"/usr\0/bin")],
    ] {
        let error = root().with_links(refused.clone()).unwrap_err();
        assert_eq!(
            error.kind(),
            io::ErrorKind::InvalidInput,
            "{refused:?}: {error}"
        );
    }
    assert!(root().with_links(vec![link("/bin", b"/usr/bin")]).is_ok());
    std::fs::remove_dir_all(&scratch).unwrap();
}

/// The box's tap, its address and its gateway, in the network tests.
const TAP_NAME: &str = "boxtap0";
const BOX_ADDRESS: Ipv4Addr = Ipv4Addr::new(100, 64, 7, 2);
const BOX_NETMASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);
const BOX_GATEWAY: Ipv4Addr = Ipv4Addr::new(100, 64, 7, 1);

/// A box with an address of its own, routed through `gateway`.
fn own_ip(gateway: Ipv4Addr, ipv6: Ipv6) -> Network {
    Network::OwnIp(Tap::new(TAP_NAME, BOX_ADDRESS, BOX_NETMASK, gateway, ipv6).unwrap())
}

/// The network namespace of `pid`, as its `/proc` link names it.
fn net_namespace(pid: libc::pid_t) -> PathBuf {
    std::fs::read_link(format!("/proc/{pid}/ns/net")).unwrap()
}

/// A file of the network namespace of `pid`, as `/proc/<pid>/net` shows it;
/// `None` when the kernel has no such file (`if_inet6` without IPv6).
fn proc_net(pid: libc::pid_t, file: &str) -> Option<String> {
    match std::fs::read_to_string(format!("/proc/{pid}/net/{file}")) {
        Ok(text) => Some(text),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => panic!("/proc/{pid}/net/{file}: {error}"),
    }
}

/// The interfaces of the network namespace of `pid`, sorted.
fn interfaces(pid: libc::pid_t) -> Vec<String> {
    let mut names: Vec<String> = proc_net(pid, "dev")
        .expect("every network namespace lists its devices")
        .lines()
        .skip(2)
        .filter_map(|line| line.split_once(':'))
        .map(|(name, _)| name.trim().to_owned())
        .collect();
    names.sort_unstable();
    names
}

/// The interfaces of `pid` that have an IPv6 address, or `None` on a kernel
/// without IPv6.
fn interfaces_with_ipv6(pid: libc::pid_t) -> Option<Vec<String>> {
    let mut names: Vec<String> = proc_net(pid, "if_inet6")?
        .lines()
        .filter_map(|line| line.split_whitespace().last())
        .map(str::to_owned)
        .collect();
    names.sort_unstable();
    names.dedup();
    Some(names)
}

/// An address as `/proc/net/route` prints it: its four bytes read as one
/// number of this machine, in hexadecimal.
fn route_hex(address: Ipv4Addr) -> String {
    format!("{:08X}", u32::from_ne_bytes(address.octets()))
}

/// The routes of `pid`: interface, destination, gateway and flags of each.
fn routes(pid: libc::pid_t) -> Vec<(String, String, String, String)> {
    proc_net(pid, "route")
        .expect("every network namespace lists its routes")
        .lines()
        .skip(1)
        .filter_map(|line| {
            let mut fields = line.split_whitespace().map(str::to_owned);
            Some((
                fields.next()?,
                fields.next()?,
                fields.next()?,
                fields.next()?,
            ))
        })
        .collect()
}

/// Bash, for a program that sends a datagram without any tool installed.
fn bash_binary() -> Option<&'static str> {
    ["/bin/bash", "/usr/bin/bash"]
        .into_iter()
        .find(|path| Path::new(path).exists())
}

/// A program that sends one datagram to the gateway and then sleeps: the
/// kernel must ask who has the gateway's address, which is a frame on the
/// tap.
fn talker_spec(bash: &str) -> LaunchSpec {
    let script = format!(
        "echo x > /dev/udp/{BOX_GATEWAY}/9; exec {} 30",
        sleep_binary()
    );
    LaunchSpec::new(
        OsStr::new(bash),
        &[OsStr::new("bash"), OsStr::new("-c"), OsStr::new(&script)],
        &[],
        BOX_ID,
        BOX_ID,
        confined(),
    )
    .unwrap()
}

/// The Ethernet frames that arrive on `tap` within `limit`, up to and
/// including the first whose type is `until`. A tap gives one frame a read.
fn frames_until(tap: &OwnedFd, until: [u8; 2], limit: Duration) -> Vec<Vec<u8>> {
    use std::os::fd::AsRawFd as _;
    let mut file = std::fs::File::from(tap.try_clone().unwrap());
    let deadline = Instant::now() + limit;
    let mut frames = Vec::new();
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        let mut poll = libc::pollfd {
            fd: tap.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let millis = libc::c_int::try_from(left.as_millis()).unwrap_or(libc::c_int::MAX);
        // SAFETY: poll reads and writes one pollfd that outlives the call.
        let ready = unsafe { libc::poll(&raw mut poll, 1, millis) };
        if ready != 1 {
            continue;
        }
        let mut frame = vec![0_u8; 2048];
        let length = file.read(&mut frame).unwrap();
        if length == 0 {
            // The tap's other side is gone: nothing more will come, and a
            // loop on reads of nothing would only fill memory.
            break;
        }
        frame.truncate(length);
        frame.shrink_to_fit();
        let found = frame.get(12..14) == Some(&until[..]);
        frames.push(frame);
        assert!(
            frames.len() < 10_000,
            "the tap gave ten thousand frames and none of the type awaited"
        );
        if found {
            break;
        }
    }
    frames
}

/// The type of an Ethernet frame.
fn ether_type(frame: &[u8]) -> [u8; 2] {
    [frame[12], frame[13]]
}

const ARP: [u8; 2] = [0x08, 0x06];
const IPV6: [u8; 2] = [0x86, 0xDD];

/// N3 in running code: a box on the host's network is in the daemon's
/// network namespace, and the launch made nothing.
#[test]
fn a_box_on_the_hosts_network_is_in_the_daemons_namespace() {
    let name = "a_box_on_the_hosts_network_is_in_the_daemons_namespace";
    let spec = sleep_spec("30").with_network(Network::Host);
    let Some(mut launching) = start(name, &spec) else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let first = launching.first_pid().expect("the box has a first process");
    assert_eq!(
        net_namespace(first),
        net_namespace(libc::pid_t::try_from(std::process::id()).unwrap())
    );
    assert!(launching.take_tap().is_none());
}

/// A box with no network has a network namespace of its own holding
/// loopback, up, and nothing else.
#[test]
fn a_box_with_no_network_has_loopback_and_nothing_else() {
    let name = "a_box_with_no_network_has_loopback_and_nothing_else";
    let spec = sleep_spec("30").with_network(Network::None);
    let Some(mut launching) = start(name, &spec) else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let first = launching.first_pid().expect("the box has a first process");
    assert_ne!(
        net_namespace(first),
        net_namespace(libc::pid_t::try_from(std::process::id()).unwrap())
    );
    assert_eq!(interfaces(first), ["lo"]);
    assert!(routes(first).is_empty(), "{:?}", routes(first));
    // Loopback has its IPv6 address only once it is up.
    if let Some(with_ipv6) = interfaces_with_ipv6(first) {
        assert_eq!(with_ipv6, ["lo"]);
    }
    assert!(launching.take_tap().is_none());
}

/// N2 and N4 in running code, for a box with an address of its own. The
/// daemon is handed the tap before the gate opens. Inside the box there is
/// loopback and the tap, the tap's network and a default route through the
/// gateway. IPv6 was turned off before the tap was made, so the tap has no
/// IPv6 address while loopback keeps its own. What the box's program sends
/// comes out of the descriptor the daemon holds: the first frame is the
/// kernel asking for the gateway on the box's behalf, and no IPv6 frame
/// comes before it.
#[test]
fn a_box_with_an_address_talks_through_the_tap_the_daemon_holds() {
    let name = "a_box_with_an_address_talks_through_the_tap_the_daemon_holds";
    let Some(bash) = bash_binary() else {
        skip(name, "no bash to send a datagram with");
        return;
    };
    let spec = talker_spec(bash).with_network(own_ip(BOX_GATEWAY, Ipv6::Off));
    let Some(mut launching) = start(name, &spec) else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    let mut tap = None;
    let reading = launching
        .drive_with(&mut events, |handed| {
            tap = Some(handed);
            Ok(())
        })
        .unwrap();
    assert_eq!(reading, Launch::Started, "{events:?}");
    let tap = tap.expect("the launch handed over its tap");
    let handed = events
        .iter()
        .position(|line| *line == Note::Tap.to_string());
    let gate = events.iter().position(|line| line == "gate");
    assert!(handed.is_some() && handed < gate, "{events:?}");

    let first = launching.first_pid().expect("the box has a first process");
    assert_eq!(interfaces(first), [TAP_NAME, "lo"]);
    let network = Ipv4Addr::new(100, 64, 7, 0);
    let mut found = routes(first);
    found.sort_unstable();
    let through = |destination: Ipv4Addr, gateway: Ipv4Addr, flags: &str| {
        (
            TAP_NAME.to_owned(),
            route_hex(destination),
            route_hex(gateway),
            flags.to_owned(),
        )
    };
    let nowhere = Ipv4Addr::UNSPECIFIED;
    assert_eq!(
        found,
        [
            // The default route: up, through a gateway.
            through(nowhere, BOX_GATEWAY, "0003"),
            // The tap's own network: up, no gateway.
            through(network, nowhere, "0001"),
        ]
    );
    if let Some(with_ipv6) = interfaces_with_ipv6(first) {
        assert_eq!(
            with_ipv6,
            ["lo"],
            "the tap was made after IPv6 was turned off"
        );
    }

    let frames = frames_until(&tap, ARP, Duration::from_secs(10));
    let types: Vec<[u8; 2]> = frames.iter().map(|frame| ether_type(frame)).collect();
    assert_eq!(
        types.last(),
        Some(&ARP),
        "no ARP frame came out of the tap: {types:x?}"
    );
    assert!(
        !types.contains(&IPV6),
        "an IPv6 frame came out of the tap: {types:x?}"
    );
    let request = frames.last().unwrap();
    // An ARP request: the sender's address at 28, the target's at 38.
    assert_eq!(
        request.get(28..32),
        Some(&BOX_ADDRESS.octets()[..]),
        "{request:x?}"
    );
    assert_eq!(
        request.get(38..42),
        Some(&BOX_GATEWAY.octets()[..]),
        "{request:x?}"
    );
}

const IPV4: [u8; 2] = [0x08, 0x00];

/// The checksum of an IPv4 header: the complement of the one's-complement
/// sum of its sixteen-bit words.
fn header_checksum(header: &[u8]) -> [u8; 2] {
    let mut sum: u32 = header
        .chunks(2)
        .map(|pair| u32::from(u16::from_be_bytes([pair[0], pair[1]])))
        .sum();
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    (!u16::try_from(sum).unwrap()).to_be_bytes()
}

/// A whole exchange through the tap the daemon holds, with this test as
/// the box's gateway. The box's program sends a datagram and waits for an
/// answer. The kernel asks who has the gateway's address: the test answers
/// through the tap. The datagram then comes out of the tap, from the box's
/// address, with what the program wrote. The test writes an answer into the
/// tap as a frame, and the program reads it. So whoever holds this
/// descriptor is the box's whole network, in both directions: what the box
/// sends arrives here and nowhere else, and the box hears what is written
/// here.
#[test]
fn a_box_converses_with_whoever_holds_its_tap() {
    use std::os::fd::AsRawFd as _;
    let name = "a_box_converses_with_whoever_holds_its_tap";
    let Some(bash) = bash_binary() else {
        skip(name, "no bash to send a datagram with");
        return;
    };
    if let Some(why) = host_refuses() {
        skip(name, &why);
        return;
    }
    // `head` takes the answer in one read: a datagram is read whole or lost.
    let script = format!(
        "exec 3<>/dev/udp/{BOX_GATEWAY}/9; echo ping >&3; \
         echo \"got:$(timeout 5 head -c 5 <&3)\""
    );
    let spec = LaunchSpec::new(
        OsStr::new(bash),
        &[OsStr::new("bash"), OsStr::new("-c"), OsStr::new(&script)],
        &[],
        BOX_ID,
        BOX_ID,
        confined(),
    )
    .unwrap()
    .with_network(own_ip(BOX_GATEWAY, Ipv6::Off));
    let (streams, ends) = Streams::pipes().unwrap();
    let Some(mut launching) = launched_or_skip(name, spawn(&spec, streams)) else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    let mut tap = None;
    let reading = launching
        .drive_with(&mut events, |handed| {
            tap = Some(handed);
            Ok(())
        })
        .unwrap();
    assert_eq!(reading, Launch::Started, "{events:?}");
    let tap = tap.expect("the launch handed over its tap");
    let send = |frame: &[u8]| {
        // SAFETY: write from a buffer of the length given; a tap takes one
        // frame a write.
        let sent = unsafe { libc::write(tap.as_raw_fd(), frame.as_ptr().cast(), frame.len()) };
        assert_eq!(
            usize::try_from(sent).ok(),
            Some(frame.len()),
            "{}",
            io::Error::last_os_error()
        );
    };

    // The kernel asks for the gateway on the box's behalf; the test is it.
    let asked = frames_until(&tap, ARP, Duration::from_secs(10));
    let request = asked.last().expect("a frame came out of the tap");
    assert_eq!(ether_type(request), ARP, "{request:x?}");
    let box_mac: [u8; 6] = request[6..12].try_into().unwrap();
    let gateway_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x01];
    let mut answer = Vec::new();
    answer.extend_from_slice(&box_mac);
    answer.extend_from_slice(&gateway_mac);
    answer.extend_from_slice(&ARP);
    // Ethernet, IPv4, six and four bytes of address, a reply.
    answer.extend_from_slice(&[0, 1, 0x08, 0, 6, 4, 0, 2]);
    answer.extend_from_slice(&gateway_mac);
    answer.extend_from_slice(&BOX_GATEWAY.octets());
    answer.extend_from_slice(&box_mac);
    answer.extend_from_slice(&BOX_ADDRESS.octets());
    send(&answer);

    // The datagram the program sent, now that the kernel knows where to.
    let came_out = frames_until(&tap, IPV4, Duration::from_secs(10));
    let datagram = came_out.last().expect("a frame came out of the tap");
    assert_eq!(ether_type(datagram), IPV4, "{datagram:x?}");
    assert_eq!(&datagram[..6], &gateway_mac[..], "sent to the gateway");
    let header = 14 + usize::from(datagram[14] & 0x0F) * 4;
    assert_eq!(datagram[23], 17, "a UDP datagram: {datagram:x?}");
    assert_eq!(&datagram[26..30], &BOX_ADDRESS.octets()[..]);
    assert_eq!(&datagram[30..34], &BOX_GATEWAY.octets()[..]);
    let from_port = [datagram[header], datagram[header + 1]];
    assert_eq!(&datagram[header + 2..header + 4], &9_u16.to_be_bytes()[..]);
    assert_eq!(&datagram[header + 8..], b"ping\n");

    // The answer, written into the tap as the gateway would send it.
    let payload = b"pong\n";
    let mut ip = vec![0x45, 0];
    ip.extend_from_slice(&u16::try_from(20 + 8 + payload.len()).unwrap().to_be_bytes());
    ip.extend_from_slice(&[0, 0, 0x40, 0, 64, 17, 0, 0]);
    ip.extend_from_slice(&BOX_GATEWAY.octets());
    ip.extend_from_slice(&BOX_ADDRESS.octets());
    let checksum = header_checksum(&ip);
    ip[10..12].copy_from_slice(&checksum);
    let mut reply = Vec::new();
    reply.extend_from_slice(&box_mac);
    reply.extend_from_slice(&gateway_mac);
    reply.extend_from_slice(&IPV4);
    reply.extend_from_slice(&ip);
    reply.extend_from_slice(&9_u16.to_be_bytes());
    reply.extend_from_slice(&from_port);
    reply.extend_from_slice(&u16::try_from(8 + payload.len()).unwrap().to_be_bytes());
    // No UDP checksum: IPv4 allows a datagram without one.
    reply.extend_from_slice(&[0, 0]);
    reply.extend_from_slice(payload);
    send(&reply);

    let exit = launching.wait().unwrap();
    let said = read_to_the_end(ends.output);
    assert!(exit.success(), "{exit:?}: {said:?}");
    assert_eq!(said, "got:pong\n");
}

/// D2 and D4 with a network: building a tap and handing it over leaves
/// nothing behind. The program holds no descriptor for the tap, for the
/// socket the launch configured it through, or for the control socket; and
/// the supervisor holds what the kernel's table plans and no more.
#[test]
fn a_box_with_a_tap_holds_no_descriptor_of_its_network() {
    let name = "a_box_with_a_tap_holds_no_descriptor_of_its_network";
    let spec = sleep_spec("30").with_network(own_ip(BOX_GATEWAY, Ipv6::Off));
    let Some(mut launching) = start(name, &spec) else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    let mut tap = None;
    let reading = launching
        .drive_with(&mut events, |handed| {
            tap = Some(handed);
            Ok(())
        })
        .unwrap();
    assert_eq!(reading, Launch::Started, "{events:?}");
    let planned = boxplan::fds::run(FdState::initial(false, false), fd_plan(false, false)).unwrap();
    let first = launching.first_pid().expect("the box has a first process");
    assert_eq!(
        settled(launching.pid(), &planned_beyond_stdio(planned.supervisor)),
        planned_beyond_stdio(planned.supervisor),
        "the supervisor's descriptors"
    );
    assert_eq!(
        settled(first, &planned_beyond_stdio(planned.launch)),
        (0, 0, Vec::new()),
        "the program's descriptors"
    );
    assert!(tap.is_some(), "{events:?}");
}

/// The IPv6 choice is the plan's: left on, the tap has an IPv6 address of
/// its own once it is up.
#[test]
fn a_tap_left_with_ipv6_has_an_ipv6_address() {
    let name = "a_tap_left_with_ipv6_has_an_ipv6_address";
    let spec = sleep_spec("30").with_network(own_ip(BOX_GATEWAY, Ipv6::On));
    let Some(mut launching) = start(name, &spec) else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    let mut tap = None;
    let reading = launching
        .drive_with(&mut events, |handed| {
            tap = Some(handed);
            Ok(())
        })
        .unwrap();
    assert_eq!(reading, Launch::Started, "{events:?}");
    let first = launching.first_pid().expect("the box has a first process");
    if interfaces_with_ipv6(first).is_none() {
        skip(name, "this kernel has no IPv6");
        return;
    }
    // The address appears once the kernel has brought the link up.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let with_ipv6 = interfaces_with_ipv6(first).unwrap();
        if with_ipv6 == [TAP_NAME, "lo"] {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the tap has no IPv6 address: {with_ipv6:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    drop(tap);
}

/// A network the kernel refuses is the network stage's failure, with the
/// kernel's error: a gateway that is not on the tap's network cannot be
/// routed through. The daemon is handed nothing.
#[test]
fn a_gateway_out_of_reach_fails_the_network_stage() {
    let name = "a_gateway_out_of_reach_fails_the_network_stage";
    let elsewhere = Ipv4Addr::new(10, 9, 9, 9);
    let spec = sleep_spec("30").with_network(own_ip(elsewhere, Ipv6::Off));
    let Some(mut launching) = start(name, &spec) else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    let mut handed = false;
    let reading = launching
        .drive_with(&mut events, |_tap| {
            handed = true;
            Ok(())
        })
        .unwrap();
    assert_eq!(
        reading,
        Launch::Failed {
            stage: Stage::NetworkReady,
            errno: libc::ENETUNREACH,
        },
        "{events:?}"
    );
    assert!(!handed, "{events:?}");
}

/// The gate of a box with a tap waits for the daemon: with the tap taken
/// and not yet attached, the launch reports every stage before its gate and
/// stops there, still the launch and not the program. It goes on when the
/// daemon says it is attached.
#[test]
fn the_gate_waits_until_the_daemon_is_attached() {
    let name = "the_gate_waits_until_the_daemon_is_attached";
    let spec = sleep_spec("30").with_network(own_ip(BOX_GATEWAY, Ipv6::Off));
    let Some(mut launching) = start(name, &spec) else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    let mut tap = None;
    while launching.reading() != Launch::Expecting(Stage::GateOpen) {
        assert!(launching.step(&mut events).unwrap(), "{events:?}");
        if launching.tap_ready() {
            tap = launching.take_tap();
        }
    }
    assert!(tap.is_some(), "{events:?}");
    assert!(!events.iter().any(|line| line == "gate"), "{events:?}");
    // A launch that drives on without attaching would wait for ever, and
    // says so instead.
    let first = launching.first_pid().expect("the box has a first process");
    std::thread::sleep(Duration::from_millis(200));
    let waiting = std::fs::read_to_string(format!("/proc/{first}/comm")).unwrap();
    assert_eq!(
        waiting.trim(),
        "box-fork",
        "the launch waits at its gate under its own name"
    );

    launching.attached(&mut events);
    assert_eq!(
        events.last().map(String::as_str),
        Some("gate"),
        "{events:?}"
    );
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
}

/// A tap taken over after the launch has reported every stage before its
/// gate: `drive_with` attaches it and stops at the gate the daemon holds,
/// where the launch reports nothing more.
#[test]
fn a_late_attach_stops_at_a_held_gate() {
    let name = "a_late_attach_stops_at_a_held_gate";
    let spec = sleep_spec("30")
        .with_network(own_ip(BOX_GATEWAY, Ipv6::Off))
        .with_held_gate();
    let Some(mut launching) = start(name, &spec) else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    while launching.reading() != Launch::Expecting(Stage::GateOpen) {
        assert!(launching.step(&mut events).unwrap(), "{events:?}");
    }
    assert!(launching.tap_ready(), "{events:?}");
    let (done, returned) = mpsc::channel();
    let driving = std::thread::spawn(move || {
        let mut events: Vec<String> = Vec::new();
        let reading = launching.drive_with(&mut events, |_tap| Ok(()));
        let held = launching.held_at_its_gate();
        // The test may have given up on this.
        let _late = done.send(());
        (launching, reading, held)
    });
    returned
        .recv_timeout(Duration::from_secs(10))
        .expect("the drive returns with the launch at its gate");
    let (_launching, reading, held) = driving.join().unwrap();
    assert_eq!(reading.unwrap(), Launch::Expecting(Stage::GateOpen));
    assert!(held);
}

/// A launch that hands over a tap is not driven blind: `drive` stops with
/// an error once the tap is there, and the box ends with the handle.
#[test]
fn a_launch_with_a_tap_is_not_driven_without_an_attach() {
    let name = "a_launch_with_a_tap_is_not_driven_without_an_attach";
    let spec = sleep_spec("30").with_network(own_ip(BOX_GATEWAY, Ipv6::Off));
    let Some(mut launching) = start(name, &spec) else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    let refused = launching.drive(&mut events).unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::InvalidInput, "{events:?}");
    assert!(launching.tap_ready(), "{events:?}");
}

/// Steps `launching` until a step fails, and returns the failure.
fn step_to_a_failure(launching: &mut Launching, events: &mut Vec<String>) -> io::Error {
    loop {
        match launching.step(events) {
            Ok(true) => {}
            Ok(false) => panic!("the launch ended and no step failed: {events:?}"),
            Err(error) => return error,
        }
    }
}

/// What the box's first process is running, a moment from now: the launch,
/// while it has not passed its gate.
fn first_process_after_a_moment(launching: &Launching) -> String {
    let first = launching.first_pid().expect("the box has a first process");
    std::thread::sleep(Duration::from_millis(200));
    std::fs::read_to_string(format!("/proc/{first}/comm"))
        .unwrap()
        .trim()
        .to_owned()
}

/// A take that fails ends the launch for its handle. The launch keeps the
/// master of its terminal, so the daemon's take of it fails. From then on
/// the handle opens no gate, whatever it is told, and is not driven further;
/// the program never starts, and the drop reaps the supervisor.
#[test]
fn a_failed_take_of_the_terminal_ends_the_launch() {
    let name = "a_failed_take_of_the_terminal_ends_the_launch";
    if let Some(why) = host_refuses() {
        skip(name, &why);
        return;
    }
    let spec = sleep_spec("30").with_fault(Fault::KeepTerminal);
    let Some(mut launching) =
        launched_or_skip(name, spawn(&spec, Streams::terminal(WINDOW).unwrap()))
    else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    let failed = step_to_a_failure(&mut launching, &mut events);
    assert_eq!(failed.kind(), io::ErrorKind::WouldBlock, "{events:?}");
    assert!(launching.take_terminal().is_none(), "{events:?}");

    let before = events.len();
    launching.release(&mut events);
    launching.attached(&mut events);
    assert_eq!(events.len(), before, "{events:?}");
    assert!(
        launching.drive_within(&mut events, Duration::ZERO).is_err(),
        "{events:?}"
    );
    assert!(!events.iter().any(|line| line == "gate"), "{events:?}");
    assert_ne!(
        first_process_after_a_moment(&launching),
        "sleep",
        "the program ran on a terminal the daemon does not hold"
    );

    let supervisor = launching.pid();
    drop(launching);
    assert!(
        !Path::new(&format!("/proc/{supervisor}")).exists(),
        "the drop left the supervisor"
    );
}

/// A launch whose terminal the daemon failed to take is not a box held at
/// its gate, and the daemon's word does not open that gate: the program of
/// a held box never runs on a terminal the daemon does not hold.
#[test]
fn a_failed_take_of_the_terminal_is_not_a_box_held_at_its_gate() {
    let name = "a_failed_take_of_the_terminal_is_not_a_box_held_at_its_gate";
    if let Some(why) = host_refuses() {
        skip(name, &why);
        return;
    }
    let spec = sleep_spec("30")
        .with_held_gate()
        .with_fault(Fault::KeepTerminal);
    let Some(mut launching) =
        launched_or_skip(name, spawn(&spec, Streams::terminal(WINDOW).unwrap()))
    else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    let failed = step_to_a_failure(&mut launching, &mut events);
    assert_eq!(failed.kind(), io::ErrorKind::WouldBlock, "{events:?}");

    assert!(!launching.held_at_its_gate(), "{events:?}");
    launching.release(&mut events);
    let driven = launching.drive_within(&mut events, Duration::from_secs(2));
    assert!(!events.iter().any(|line| line == "gate"), "{events:?}");
    assert!(driven.is_err(), "{driven:?}: {events:?}");
    assert_ne!(first_process_after_a_moment(&launching), "sleep");
}

/// A launch whose tap the daemon failed to take has no tap ready and none
/// to give, and saying the daemon is attached does not open its gate: the
/// program of a box with an address never runs off the switch.
#[test]
fn a_failed_take_of_the_tap_ends_the_launch() {
    let name = "a_failed_take_of_the_tap_ends_the_launch";
    let spec = sleep_spec("30")
        .with_network(own_ip(BOX_GATEWAY, Ipv6::Off))
        .with_fault(Fault::KeepTap);
    let Some(mut launching) = start(name, &spec) else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    let failed = step_to_a_failure(&mut launching, &mut events);
    assert_eq!(failed.kind(), io::ErrorKind::WouldBlock, "{events:?}");

    assert!(!launching.tap_ready(), "{events:?}");
    assert!(launching.take_tap().is_none(), "{events:?}");
    launching.attached(&mut events);
    let driven = launching.drive_within(&mut events, Duration::from_secs(2));
    assert!(!events.iter().any(|line| line == "gate"), "{events:?}");
    assert!(driven.is_err(), "{driven:?}: {events:?}");
    assert_ne!(first_process_after_a_moment(&launching), "sleep");
}

/// One limit of a process, as `/proc/<pid>/limits` shows it: the limit and
/// its ceiling.
fn limit_of(pid: libc::pid_t, name: &str) -> (String, String) {
    let limits = std::fs::read_to_string(format!("/proc/{pid}/limits")).unwrap();
    let line = limits
        .lines()
        .find_map(|line| line.strip_prefix(name))
        .unwrap_or_else(|| panic!("no {name:?} in the limits of {pid}"));
    let mut words = line.split_whitespace().map(str::to_owned);
    (words.next().unwrap(), words.next().unwrap())
}

/// A process's group, session and controlling terminal, from its
/// `/proc/<pid>/stat`.
fn group_session_terminal(pid: libc::pid_t) -> (libc::pid_t, libc::pid_t, i64) {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    // The program's name, in parentheses, may hold anything; what follows
    // the last one is state, parent, group, session, terminal.
    let after = stat.rsplit_once(')').unwrap().1;
    let mut fields = after.split_whitespace().skip(2);
    let mut next = || fields.next().unwrap().parse::<i64>().unwrap();
    (
        libc::pid_t::try_from(next()).unwrap(),
        libc::pid_t::try_from(next()).unwrap(),
        next(),
    )
}

/// The calling thread's signal mask with `signal` added, and the mask it
/// had before.
fn block(signal: libc::c_int) -> libc::sigset_t {
    // SAFETY: an all-zero set is valid to initialise.
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    // SAFETY: as above, for the mask read back.
    let mut before: libc::sigset_t = unsafe { std::mem::zeroed() };
    // SAFETY: the three calls read and write sets on this stack.
    let done = unsafe {
        libc::sigemptyset(&raw mut set);
        libc::sigaddset(&raw mut set, signal);
        libc::pthread_sigmask(libc::SIG_BLOCK, &raw const set, &raw mut before)
    };
    assert_eq!(done, 0);
    before
}

/// C4 in running code. The test stands in for a daemon with baggage: it
/// ignores `SIGPIPE`, as every Rust program does, and the launching thread
/// blocks a signal. The program is born with neither, with the limits and
/// the mask it was given, leading a session and a group of its own with no
/// terminal, in the working directory it was given.
#[test]
fn a_program_is_given_nothing_of_the_daemons_by_accident() {
    let name = "a_program_is_given_nothing_of_the_daemons_by_accident";
    let limits = [
        Limit::new(Resource::OpenFiles, 256, 512).unwrap(),
        Limit::new(Resource::CoreFileSize, 0, 0).unwrap(),
    ];
    let spec = sleep_spec("30").with_limits(&limits).with_umask(0o027);
    let before = block(libc::SIGUSR1);
    let started = start(name, &spec);
    // A second box, made by the same thread with the same signal blocked,
    // whose program says what it was born with.
    let signals = started
        .as_ref()
        .and_then(|_| signals_a_program_starts_with(name, |spec| spec));
    // SAFETY: restores this thread's mask from a set on this stack.
    let restored = unsafe {
        libc::pthread_sigmask(libc::SIG_SETMASK, &raw const before, std::ptr::null_mut())
    };
    assert_eq!(restored, 0);
    let Some(mut launching) = started else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let first = launching.first_pid().expect("the box has a first process");

    // This process ignores SIGPIPE: what the program must not be born with.
    let ours = u64::from_str_radix(
        &status_field(libc::pid_t::try_from(std::process::id()).unwrap(), "SigIgn"),
        16,
    )
    .unwrap();
    assert_ne!(
        ours & (1 << (libc::SIGPIPE - 1)),
        0,
        "this test no longer ignores SIGPIPE"
    );
    let (ignored, blocked) = signals.expect("the second box was made as the first was");
    assert_eq!(ignored, 0, "ignored signals");
    assert_eq!(blocked, 0, "blocked signals");

    assert_eq!(status_field(first, "Umask"), "0027");
    assert_eq!(
        limit_of(first, "Max open files"),
        ("256".to_owned(), "512".to_owned())
    );
    assert_eq!(
        limit_of(first, "Max core file size"),
        ("0".to_owned(), "0".to_owned())
    );

    let (group, session, terminal) = group_session_terminal(first);
    assert_eq!(
        (group, session),
        (first, first),
        "a group and a session of its own"
    );
    assert_eq!(terminal, 0, "no controlling terminal");
    let (_, our_session, _) =
        group_session_terminal(libc::pid_t::try_from(std::process::id()).unwrap());
    assert_ne!(session, our_session);

    assert_eq!(
        std::fs::read_link(format!("/proc/{first}/cwd")).unwrap(),
        Path::new("/")
    );
}

/// A limit above the daemon's own ceiling is refused by the kernel, and the
/// launch says so as its drop stage's failure: a limit is lowered without a
/// privilege and not raised.
#[test]
fn a_limit_above_the_daemons_fails_the_drop_stage() {
    let name = "a_limit_above_the_daemons_fails_the_drop_stage";
    // SAFETY: an all-zero rlimit is valid for getrlimit to fill.
    let mut ours: libc::rlimit = unsafe { std::mem::zeroed() };
    // SAFETY: getrlimit writes the structure, which outlives the call.
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut ours) },
        0
    );
    if ours.rlim_max == libc::RLIM_INFINITY {
        skip(name, "this process has no ceiling on open files to exceed");
        return;
    }
    let above = ours.rlim_max + 1;
    let spec = sleep_spec("30").with_limits(&[Limit::new(Resource::OpenFiles, 16, above).unwrap()]);
    let Some(mut launching) = start(name, &spec) else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Failed {
            stage: Stage::Dropped,
            errno: libc::EPERM,
        },
        "{events:?}"
    );
}

/// A working directory that is not in the box's root fails the drop stage,
/// with the kernel's error.
#[test]
fn a_working_directory_that_is_not_there_fails_the_drop_stage() {
    let name = "a_working_directory_that_is_not_there_fails_the_drop_stage";
    let spec = sleep_spec("30")
        .with_working_directory(OsStr::new("/no/such/directory/for/a/box"))
        .unwrap();
    let Some(mut launching) = start(name, &spec) else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Failed {
            stage: Stage::Dropped,
            errno: libc::ENOENT,
        },
        "{events:?}"
    );
}

/// The system call that manages keyrings, by number, for a program that has
/// no library for it.
#[cfg(target_arch = "x86_64")]
const KEYCTL: i64 = 250;
#[cfg(target_arch = "aarch64")]
const KEYCTL: i64 = 219;

/// The program's session keyring is a new one, not the daemon's: a program
/// that asks the kernel for its session keyring gets another than this
/// process has.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[test]
fn a_program_has_a_session_keyring_of_its_own() {
    let name = "a_program_has_a_session_keyring_of_its_own";
    let Some(python) = ["/usr/bin/python3", "/bin/python3"]
        .into_iter()
        .find(|path| Path::new(path).exists())
    else {
        skip(name, "no python3 to ask the kernel with");
        return;
    };
    let out = std::env::temp_dir().join(format!("boxlaunch-{}-keyring", std::process::id()));
    // KEYCTL_GET_KEYRING_ID (0) for the session keyring (-3), not creating one.
    let script = format!(
        "import ctypes, sys\n\
         serial = ctypes.CDLL(None, use_errno=True).syscall({KEYCTL}, 0, -3, 0)\n\
         open(sys.argv[1], 'w').write(str(serial))\n"
    );
    let spec = LaunchSpec::new(
        OsStr::new(python),
        &[
            OsStr::new("python3"),
            OsStr::new("-c"),
            OsStr::new(&script),
            out.as_os_str(),
        ],
        &[],
        BOX_ID,
        BOX_ID,
        confined(),
    )
    .unwrap();
    let Some(mut launching) = start(name, &spec) else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let exit = launching.wait().unwrap();
    assert_eq!(exit.code(), Some(0), "{exit:?}");
    let theirs: i64 = std::fs::read_to_string(&out)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    std::fs::remove_file(&out).unwrap();
    // SAFETY: keyctl with three integers; it touches no memory.
    let ours: libc::c_long = unsafe { libc::syscall(libc::SYS_keyctl, 0, -3, 0) };
    assert!(theirs > 0, "the program has no session keyring: {theirs}");
    assert_ne!(
        theirs.to_string(),
        ours.to_string(),
        "the program has the daemon's session keyring"
    );
}

/// A range of ids this process may give a box, in its own id space: `Some`
/// when the planner plans one of at least `BOX_ID + 1` ids beyond id 0
/// under this process's readings. It ends before the ids that are the
/// kernel's id 0 where an extent holds one. In the first user namespace a
/// high one is picked.
fn id_range() -> Option<(u32, u32)> {
    let spans = |file: &str| -> Vec<(u64, u64)> {
        std::fs::read_to_string(file)
            .unwrap()
            .lines()
            .filter_map(|line| {
                let mut numbers = line
                    .split_whitespace()
                    .map(|word| word.parse::<u64>().unwrap());
                let inside = numbers.next()?;
                let count = numbers.nth(1)?;
                Some((inside.max(1), inside + count))
            })
            .collect()
    };
    let gids = spans("/proc/self/gid_map");
    spans("/proc/self/uid_map")
        .into_iter()
        .find_map(|(from, to)| {
            // Far from the ids a system uses, where the space allows.
            let base = if to > 400_000 {
                from.max(300_000)
            } else {
                from
            };
            let len = [readings().kernel_root_uid, readings().kernel_root_gid]
                .into_iter()
                .map(u64::from)
                .filter(|root| *root >= base)
                .fold(to.saturating_sub(base).min(65_536), |len, root| {
                    len.min(root - base)
                });
            let fits = len > u64::from(BOX_ID)
                && gids
                    .iter()
                    .any(|(low, high)| *low <= base && base + len <= *high);
            let range = (u32::try_from(base).ok()?, u32::try_from(len).ok()?);
            let planned = readings().plan(readings().ranged(BOX_ID, BOX_ID, range.0, range.1));
            (fits && planned.is_ok()).then_some(range)
        })
}

/// The line the test harness prints once the one test it was asked to run
/// has run to its end and passed.
const ONE_PASSED: &str = "test result: ok. 1 passed;";

/// The range to give a box, when this process can give one. When it cannot,
/// the calling test is run again, alone, as the root of a user namespace
/// made from this user's subordinate ids, and must pass there; `None` then,
/// and the caller has nothing left to do.
///
/// Passing there is the harness's own summary line, [`ONE_PASSED`], and not
/// only a zero exit: the test's process is the daemon, and a fork of it
/// that ran the wrong branch, or a call that ends the process with status 0
/// before the test's last assertion, would read as a pass by its status
/// alone.
fn range_or_rerun(test: &str) -> Option<(u32, u32)> {
    if let Some(range) = id_range() {
        return Some(range);
    }
    assert!(
        std::env::var_os("BOXLAUNCH_RERUN").is_none(),
        "{test}: run again in a namespace that has no range of ids to give"
    );
    let Some(unshare) = ["/usr/bin/unshare", "/bin/unshare"]
        .into_iter()
        .find(|path| Path::new(path).exists())
    else {
        skip(test, "no unshare to make a namespace with a range of ids");
        return None;
    };
    // A mount namespace too: a daemon that sends binds clones mounts, and
    // idmaps a filesystem of its own.
    let namespace = ["--user", "--map-root-user", "--map-auto", "--mount"];
    let can = std::process::Command::new(unshare)
        .args(namespace)
        .arg("true")
        .output()
        .is_ok_and(|probe| probe.status.success());
    if !can {
        skip(
            test,
            "this user has no range of subordinate ids to map (unshare --map-auto fails)",
        );
        return None;
    }
    let again = std::process::Command::new(unshare)
        .args(namespace)
        .arg("--")
        .arg(std::env::current_exe().unwrap())
        .args([test, "--exact", "--nocapture", "--test-threads=1"])
        .env("BOXLAUNCH_RERUN", "1")
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&again.stdout);
    // What the run said is this test's output too.
    print!("{said}");
    eprint!("{}", String::from_utf8_lossy(&again.stderr));
    assert!(
        again.status.success(),
        "{test} failed as the root of a namespace with a range of ids: {:?}",
        again.status
    );
    assert!(
        said.lines().any(|line| line.starts_with(ONE_PASSED)),
        "{test} ended with status 0 as the root of a namespace with a range of ids, \
         but did not run to its end: the harness never said {ONE_PASSED:?}"
    );
    None
}

/// The check [`range_or_rerun`] makes of a run, against a run that ended
/// with status 0 before its test was over: this binary, asked for a test
/// that does exactly that, says no summary line, while a test that passes
/// says one.
#[test]
fn a_run_again_passes_on_the_harnesss_word_and_not_on_its_status() {
    let name = "a_run_again_passes_on_the_harnesss_word_and_not_on_its_status";
    match std::env::var("BOXLAUNCH_PROBE").as_deref() {
        // The run asked for below that ends its process halfway, as a fork
        // of the daemon that took the child's branch would.
        // SAFETY: _exit ends the process; it touches no memory.
        Ok("exit") => unsafe { libc::_exit(0) },
        // The run asked for below that passes.
        Ok("pass") => return,
        _ => {}
    }
    let run = |probe: &str| {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([name, "--exact", "--nocapture", "--test-threads=1"])
            .env("BOXLAUNCH_PROBE", probe)
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&output.stdout).into_owned();
        (
            output.status.success(),
            said.lines().any(|line| line.starts_with(ONE_PASSED)),
        )
    };
    assert_eq!(
        run("exit"),
        (true, false),
        "a run that ends with status 0 halfway says no summary"
    );
    assert_eq!(
        run("pass"),
        (true, true),
        "a run that passes says its summary"
    );
}

/// The null device is taken only when it is the null device: where the
/// path names something else, here the zero device bound over it in a
/// mount namespace of this test's own, it is refused. The test runs itself
/// again in a mount namespace of its own for that, and passes on the
/// harness's word as [`range_or_rerun`] does: the host's own `/dev/null` is
/// never touched. Root makes that namespace as it is. Anyone else first
/// needs a user namespace to make it in; root takes none, because a root
/// mapped alone into one may no longer run a test binary another user owns.
#[test]
fn a_null_device_that_is_not_the_null_device_is_refused() {
    let name = "a_null_device_that_is_not_the_null_device_is_refused";
    if std::env::var_os("BOXLAUNCH_OWN_DEV_NULL").is_some() {
        // SAFETY: mount with static NUL-terminated paths and no type or
        // data, in the mount namespace this run was given.
        let bound = unsafe {
            libc::mount(
                c"/dev/zero".as_ptr(),
                c"/dev/null".as_ptr(),
                std::ptr::null(),
                libc::MS_BIND,
                std::ptr::null(),
            )
        };
        assert_eq!(bound, 0, "{}", io::Error::last_os_error());
        let refused = Stream::null().unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::InvalidData, "{refused}");
        assert!(Streams::null().is_err());
        return;
    }
    let Some(unshare) = ["/usr/bin/unshare", "/bin/unshare"]
        .into_iter()
        .find(|path| Path::new(path).exists())
    else {
        skip(
            name,
            "no unshare to make a namespace of the test's own with",
        );
        return;
    };
    let namespace: &[&str] = if readings().holds(CAP_SYS_ADMIN) {
        &["--mount"]
    } else {
        &["--user", "--map-root-user", "--mount"]
    };
    let can = std::process::Command::new(unshare)
        .args(namespace)
        .arg("true")
        .output()
        .is_ok_and(|probe| probe.status.success());
    if !can {
        skip(name, "this host makes no namespace with unshare");
        return;
    }
    let again = std::process::Command::new(unshare)
        .args(namespace)
        .arg("--")
        .arg(std::env::current_exe().unwrap())
        .args([name, "--exact", "--nocapture", "--test-threads=1"])
        .env("BOXLAUNCH_OWN_DEV_NULL", "1")
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&again.stdout);
    print!("{said}");
    eprint!("{}", String::from_utf8_lossy(&again.stderr));
    assert!(again.status.success(), "{:?}", again.status);
    assert!(
        said.lines().any(|line| line.starts_with(ONE_PASSED)),
        "the run in a namespace of its own did not run to its end"
    );
}

/// The four ids a `/proc` status line holds: real, effective, saved, and
/// the one used for files.
fn four_ids(pid: libc::pid_t, field: &str) -> Vec<u32> {
    status_field(pid, field)
        .split_whitespace()
        .map(|id| id.parse().unwrap())
        .collect()
}

/// I1 and I2 in running code, with the drop from a namespace's root. A box
/// given a range of ids runs as ids of its own: its supervisor is the
/// range's root, which is not this process's id 0; its program is the box
/// user, in all four ids, with no group left of those it was born with, no
/// capability, and everything else the drop gives.
#[test]
fn a_box_with_an_id_range_runs_as_ids_that_are_not_the_daemons() {
    let name = "a_box_with_an_id_range_runs_as_ids_that_are_not_the_daemons";
    let Some((base, len)) = range_or_rerun(name) else {
        return;
    };
    let spec = sleep_spec("30").with_id_range(base, len);
    let Some(mut launching) = launched_or_skip(name, spawn(&spec, no_streams())) else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    assert_eq!(
        launching.drive(&mut events).unwrap(),
        Launch::Started,
        "{events:?}"
    );
    let first = launching.first_pid().expect("the box has a first process");

    assert_ne!(base, 0);
    assert_eq!(
        four_ids(launching.pid(), "Uid"),
        [base; 4],
        "the supervisor is the range's root"
    );
    assert_eq!(four_ids(launching.pid(), "Gid"), [base; 4]);
    assert_eq!(
        four_ids(first, "Uid"),
        [base + BOX_ID; 4],
        "the program is the box user"
    );
    assert_eq!(four_ids(first, "Gid"), [base + BOX_ID; 4]);
    assert_eq!(
        status_field(first, "Groups"),
        "",
        "no group of the daemon's is left"
    );

    assert_eq!(status_field(first, "NoNewPrivs"), "1");
    assert_eq!(status_field(first, "Seccomp"), "2");
    for set in ["CapInh", "CapPrm", "CapEff", "CapAmb"] {
        assert_eq!(capability_set(first, set), 0, "{set}");
    }
    let bounding = capability_set(first, "CapBnd");
    for capability in FORBIDDEN {
        assert_eq!(bounding & (1 << capability), 0, "capability {capability}");
    }
    assert_eq!(
        signals_a_program_starts_with(name, |spec| spec.with_id_range(base, len)),
        Some((0, 0)),
        "the signals the program finds ignored and blocked"
    );
    let (group, session, _) = group_session_terminal(first);
    assert_eq!((group, session), (first, first));
}

/// The protocol is the same whatever the identity: a box with a range of
/// ids goes through the recorded run of a good launch, event for event, and
/// a failure at its gate through that recorded run.
#[test]
fn a_box_with_an_id_range_follows_the_recorded_runs() {
    let name = "a_box_with_an_id_range_follows_the_recorded_runs";
    let Some((base, len)) = range_or_rerun(name) else {
        return;
    };
    let cases = [
        ("outside-ok", sleep_spec("0.3"), Launch::Started),
        (
            "outside-fail-gate",
            sleep_spec("0.3").with_fault(Fault::FailStage(Stage::GateOpen)),
            Launch::Failed {
                stage: Stage::GateOpen,
                errno: libc::EIO,
            },
        ),
    ];
    for (run, spec, expected) in cases {
        let want = recorded(run);
        let spec = spec.with_id_range(base, len);
        let Some(mut launching) = launched_or_skip(name, spawn(&spec, no_streams())) else {
            return;
        };
        let mut events: Vec<String> = Vec::new();
        let reading = launching.drive(&mut events).unwrap();
        let exit = launching.wait().unwrap();
        assert_eq!(
            events_only(events.iter().map(String::as_str)),
            want.events,
            "{run}"
        );
        assert_eq!(reading, expected, "{run}");
        assert_eq!(supervisor_exit(exit), want.exit, "{run}");
    }
}

/// A box with a range of ids gets its network the same way: the launch
/// builds the tap as the range's root and hands it over before it drops.
#[test]
fn a_box_with_an_id_range_hands_over_its_tap() {
    let name = "a_box_with_an_id_range_hands_over_its_tap";
    let Some((base, len)) = range_or_rerun(name) else {
        return;
    };
    let spec = sleep_spec("30")
        .with_id_range(base, len)
        .with_network(own_ip(BOX_GATEWAY, Ipv6::Off));
    let Some(mut launching) = launched_or_skip(name, spawn(&spec, no_streams())) else {
        return;
    };
    let mut events: Vec<String> = Vec::new();
    let mut tap = None;
    let reading = launching
        .drive_with(&mut events, |handed| {
            tap = Some(handed);
            Ok(())
        })
        .unwrap();
    assert_eq!(reading, Launch::Started, "{events:?}");
    assert!(tap.is_some(), "{events:?}");
    let first = launching.first_pid().expect("the box has a first process");
    assert_eq!(interfaces(first), [TAP_NAME, "lo"]);
    assert_eq!(four_ids(first, "Uid"), [base + BOX_ID; 4]);
}

/// A range that starts at the daemon's own id 0 is refused before anything
/// is made: no id of a box is the daemon's root.
#[test]
fn a_range_that_holds_the_daemons_root_is_refused() {
    let refused = spawn(&sleep_spec("30").with_id_range(0, 65_536), no_streams()).unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::InvalidInput, "{refused}");
    let outside = spawn(
        &sleep_spec("30").with_id_range(100_000, BOX_ID),
        no_streams(),
    )
    .unwrap_err();
    assert_eq!(outside.kind(), io::ErrorKind::InvalidInput, "{outside}");
    // Each refusal carries the planner's own word.
    let planners = |error: &io::Error| {
        error
            .get_ref()
            .and_then(|carried| carried.downcast_ref::<IdsRefused>())
            .copied()
    };
    assert_eq!(
        planners(&refused),
        Some(IdsRefused(IdError::RangeStartsAtRoot))
    );
    assert_eq!(
        planners(&outside),
        Some(IdsRefused(IdError::BoxUidOutsideRange))
    );
}

/// Whether this process's ids are the kernel's own: it is in no user
/// namespace but the first.
fn ids_are_the_kernels_own() -> bool {
    std::fs::read_to_string("/proc/self/uid_map")
        .unwrap()
        .split_whitespace()
        .eq(["0", "0", "4294967295"])
}

/// A directory on a filesystem this process may idmap a mount of, and
/// whether a filesystem was mounted for it (and is the caller's to unmount).
/// As real root that is the disk under `/var/tmp`: older kernels cannot
/// idmap a tmpfs. As the root of a user namespace it is a tmpfs mounted
/// here, since a namespace may idmap only a filesystem that is its own.
fn idmappable(test: &str, scratch: &Path) -> Option<(PathBuf, bool)> {
    use std::os::unix::ffi::OsStrExt as _;

    if ids_are_the_kernels_own() {
        let on_disk = PathBuf::from(format!(
            "/var/tmp/boxlaunch-{}-mapped-{test}",
            std::process::id()
        ));
        std::fs::create_dir_all(&on_disk).unwrap();
        return Some((on_disk, false));
    }
    let own = scratch.join("mapped");
    std::fs::create_dir_all(&own).unwrap();
    let path = std::ffi::CString::new(own.as_os_str().as_bytes()).unwrap();
    // SAFETY: mount with NUL-terminated strings that outlive the call and
    // no data.
    let mounted = unsafe {
        libc::mount(
            c"tmpfs".as_ptr(),
            path.as_ptr(),
            c"tmpfs".as_ptr(),
            0,
            std::ptr::null(),
        )
    };
    if mounted == -1 {
        let refused = io::Error::last_os_error();
        skip(
            test,
            &format!("no filesystem of this namespace's own to idmap a mount of: {refused}"),
        );
        return None;
    }
    Some((own, true))
}

/// Unmounts what [`idmappable`] mounted and removes the directory.
fn remove_idmappable(directory: &Path, mounted: bool) {
    use std::os::unix::ffi::OsStrExt as _;

    if mounted {
        let path = std::ffi::CString::new(directory.as_os_str().as_bytes()).unwrap();
        // SAFETY: umount2 with a NUL-terminated string that outlives the
        // call.
        unsafe { libc::umount2(path.as_ptr(), libc::MNT_DETACH) };
    } else {
        std::fs::remove_dir_all(directory).unwrap();
    }
}

/// What the sent-binds test gives a box: a directory inside one only the
/// daemon may enter, and a directory only the daemon may use, on a
/// filesystem that can be idmapped.
struct Given {
    scratch: PathBuf,
    staging: PathBuf,
    readable: PathBuf,
    mapped: PathBuf,
    mounted: bool,
    owned: PathBuf,
}

impl Given {
    /// Makes the directories and their files; `None` (skipped) where no
    /// filesystem can be idmapped.
    fn new(test: &str) -> Option<Self> {
        use std::os::unix::fs::PermissionsExt as _;

        let scratch =
            std::env::temp_dir().join(format!("boxlaunch-{}-sent-{test}", std::process::id()));
        let staging = scratch.join("staging");
        let private = scratch.join("private");
        let given = private.join("given");
        for directory in [&staging, &given] {
            std::fs::create_dir_all(directory).unwrap();
        }
        let Some((mapped, mounted)) = idmappable(test, &scratch) else {
            std::fs::remove_dir_all(&scratch).unwrap();
            return None;
        };
        let owned = mapped.join("owned");
        std::fs::create_dir_all(&owned).unwrap();
        let mode = |path: &Path, bits: u32| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(bits)).unwrap();
        };
        std::fs::write(given.join("note"), "from the daemon\n").unwrap();
        mode(&given.join("note"), 0o644);
        mode(&given, 0o755);
        mode(&private, 0o700);
        std::fs::write(owned.join("secret"), "the owner's alone\n").unwrap();
        mode(&owned.join("secret"), 0o600);
        mode(&owned, 0o700);
        Some(Self {
            scratch,
            staging,
            readable: given,
            mapped,
            mounted,
            owned,
        })
    }

    /// A root whose binds the daemon sends: the system's programs and the
    /// given directory read-only, the owned directory idmapped and writable.
    fn root(&self) -> BoxRoot {
        use std::os::fd::AsFd as _;

        let mut opened = vec![("/usr".to_owned(), PathBuf::from("/usr"), true, false)];
        for libraries in ["/lib", "/lib64"] {
            if let Ok(real) = std::fs::canonicalize(libraries) {
                opened.push((libraries.to_owned(), real, true, false));
            }
        }
        opened.push(("/given".to_owned(), self.readable.clone(), true, false));
        opened.push(("/owned".to_owned(), self.owned.clone(), false, true));
        let files: Vec<_> = opened
            .iter()
            .map(|(_, path, _, _)| std::fs::File::open(path).unwrap())
            .collect();
        let sources: Vec<_> = files.iter().map(|file| file.as_fd()).collect();
        let mut requests: Vec<MountRequest> = opened
            .iter()
            .enumerate()
            .map(|(index, (target, _, read_only, idmapped))| {
                at(
                    target,
                    MountKind::Bind {
                        source: SourceId(u32::try_from(index).unwrap()),
                        read_only: *read_only,
                        idmapped: *idmapped,
                    },
                )
            })
            .collect();
        requests.push(at("/proc", MountKind::Proc));
        requests.push(at("/tmp", MountKind::Tmpfs { mode: 0o1777 }));
        requests.push(at("/dev", MountKind::Devices));
        // The root keeps its own copy of each source: `files` may close.
        BoxRoot::with_sent_binds(&self.staging, requests, &sources).unwrap()
    }

    /// Waits for the program's last report, then checks them all.
    fn check_reports(&self, events: &[String]) {
        use std::os::unix::fs::MetadataExt as _;

        let started = Instant::now();
        while !self.owned.join("done").exists() {
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "the program in the box did not finish its report: {events:?}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(report(&self.owned, "note-seen"), "from the daemon");
        let nobody = std::fs::read_to_string("/proc/sys/kernel/overflowuid").unwrap();
        assert_eq!(
            report(&self.owned, "given-owner"),
            nobody.trim(),
            "a bind that is not idmapped shows the daemon's files as nobody's"
        );
        assert_eq!(report(&self.owned, "given"), "read-only");
        assert!(!self.readable.join("probe").exists());
        assert_eq!(
            report(&self.owned, "owner"),
            format!("{BOX_ID}:{BOX_ID}"),
            "through the idmapped bind the daemon's file is the box user's"
        );
        assert_eq!(report(&self.owned, "secret-seen"), "the owner's alone");
        // SAFETY: geteuid has no preconditions and cannot fail.
        let daemon = unsafe { libc::geteuid() };
        assert_eq!(
            std::fs::metadata(self.owned.join("done")).unwrap().uid(),
            daemon,
            "what the box user makes through the idmapped bind is the daemon's on disk"
        );
        // The root was mounted in the launch's own mount namespace only.
        assert_eq!(std::fs::read_dir(&self.staging).unwrap().count(), 0);
    }

    /// Removes everything made.
    fn remove(self) {
        remove_idmappable(&self.mapped, self.mounted);
        std::fs::remove_dir_all(&self.scratch).unwrap();
    }
}

/// D5, I4 and the hand-over in running code. A box with a range of ids is
/// launched by processes that are none of the daemon's ids, so they cannot
/// open what the daemon may: the daemon clones each bind and sends it.
///
/// One bind is a directory inside one only the daemon may enter, given
/// read-only: the box reads it, which no path from the launch could reach,
/// and its files are nobody's there. One is a directory only the daemon may
/// use, given idmapped: in the box its owner is the box user, who reads a
/// file only its owner may read and makes files, and on disk those files
/// are the daemon's. While the program runs, the supervisor holds exactly
/// what the kernel's table plans, which is no clone.
#[test]
fn a_box_with_an_id_range_is_sent_its_binds() {
    let name = "a_box_with_an_id_range_is_sent_its_binds";
    let Some((base, len)) = range_or_rerun(name) else {
        return;
    };
    let Some(given) = Given::new(name) else {
        return;
    };
    let shell = std::fs::canonicalize("/bin/sh").unwrap();
    assert!(shell.starts_with("/usr"), "{}", shell.display());
    let script = format!(
        "cat /given/note > /owned/note-seen; stat -c %u /given/note > /owned/given-owner; \
         ( : > /given/probe ) 2> /owned/given-error && echo writable > /owned/given \
         || echo read-only > /owned/given; \
         stat -c %u:%g /owned/secret > /owned/owner; cat /owned/secret > /owned/secret-seen; \
         {}; echo done > /owned/done; exec sleep 30",
        mount_table_into("/owned/mountinfo")
    );
    let spec = LaunchSpec::new(
        shell.as_os_str(),
        &[OsStr::new("sh"), OsStr::new("-c"), OsStr::new(&script)],
        &[],
        BOX_ID,
        BOX_ID,
        confined(),
    )
    .unwrap()
    .with_root(given.root())
    .with_id_range(base, len);
    let Some(mut launching) = launched_or_skip(name, spawn(&spec, no_streams())) else {
        given.remove();
        return;
    };
    let mut events: Vec<String> = Vec::new();
    let reading = match launching.drive(&mut events) {
        Ok(reading) => reading,
        Err(refused) if refused.raw_os_error() == Some(libc::EINVAL) => {
            drop(launching);
            given.remove();
            skip(
                name,
                &format!("this kernel cannot idmap a mount of that filesystem: {refused}"),
            );
            return;
        }
        Err(other) => panic!("{other}: {events:?}"),
    };
    assert_eq!(reading, Launch::Started, "{events:?}");
    let sent = Note::Binds.to_string();
    assert_eq!(
        events.iter().filter(|line| **line == sent).count(),
        1,
        "{events:?}"
    );
    given.check_reports(&events);
    // The binds the daemon sent carry their plan's options: never set-id,
    // never a device, read-only where asked. The read-only one refuses a
    // write for being read-only: its directory's mode alone would refuse
    // the box user too, which is no proof of the mount's option.
    let mounts = mounts_of(&report(&given.owned, "mountinfo"));
    assert_mount(&mounts, "/given", &["ro", "nosuid", "nodev"], &[]);
    assert_mount(&mounts, "/usr", &["ro", "nosuid", "nodev"], &[]);
    assert_mount(&mounts, "/owned", &["rw", "nosuid", "nodev"], &[]);
    let refused = report(&given.owned, "given-error");
    assert!(
        refused.contains(READ_ONLY_FILE_SYSTEM),
        "the read-only bind refused a write for another reason: {refused:?}"
    );

    // The supervisor holds what the table plans for it, and no clone; the
    // program holds nothing.
    let planned = boxplan::fds::run(FdState::initial(false, false), fd_plan(true, false)).unwrap();
    assert!(planned.as_planned(false));
    assert!(!planned.supervisor.binds && !planned.launch.binds && !planned.daemon.binds);
    let first = launching.first_pid().expect("the box has a first process");
    assert_eq!(
        settled(launching.pid(), &planned_beyond_stdio(planned.supervisor)),
        planned_beyond_stdio(planned.supervisor),
        "the supervisor's descriptors"
    );
    assert_eq!(
        settled(first, &planned_beyond_stdio(planned.launch)),
        (0, 0, Vec::new()),
        "the program's descriptors"
    );
    assert_eq!(four_ids(first, "Uid"), [base + BOX_ID; 4]);
    drop(launching);
    given.remove();
}

/// A box's root is built where only the daemon can go. The staging
/// directory lies inside one that no id of the box may enter; the box has a
/// range of ids, so neither its launch nor its supervisor's later self is
/// the daemon. The root is built all the same, because nothing of the box
/// walks the path: the supervisor goes there by the descriptor the daemon
/// opened, and the launch is born there.
#[test]
fn a_root_is_built_on_a_directory_only_the_daemon_can_reach() {
    use std::os::unix::fs::PermissionsExt as _;
    let name = "a_root_is_built_on_a_directory_only_the_daemon_can_reach";
    let Some((base, len)) = range_or_rerun(name) else {
        return;
    };
    let Some(mut given) = Given::new(name) else {
        return;
    };
    let locked = given.scratch.join("only-the-daemon");
    given.staging = locked.join("staging");
    std::fs::create_dir_all(&given.staging).unwrap();
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
    let shell = std::fs::canonicalize("/bin/sh").unwrap();
    let program = LaunchSpec::new(
        shell.as_os_str(),
        &[
            OsStr::new("sh"),
            OsStr::new("-c"),
            OsStr::new("test -d /proc/self && test -f /given/note"),
        ],
        &[],
        BOX_ID,
        BOX_ID,
        confined(),
    )
    .unwrap()
    .with_root(given.root())
    .with_id_range(base, len);
    let Some(mut launching) = launched_or_skip(name, spawn(&program, no_streams())) else {
        given.remove();
        return;
    };
    let mut events: Vec<String> = Vec::new();
    let reading = launching.drive(&mut events).unwrap();
    let exit = launching.wait().unwrap();
    drop(launching);
    given.remove();
    assert_eq!(reading, Launch::Started, "{events:?}");
    assert!(exit.success(), "{exit:?}");
}

/// A root is planned for one kind of identity. A box with a range of ids
/// is sent its binds and any other clones its own; a root planned for the
/// other is refused before anything is made, as is an idmapped bind in a
/// root whose launch would clone it.
#[test]
fn a_root_planned_for_the_other_identity_is_refused() {
    let scratch = std::env::temp_dir().join(format!("boxlaunch-{}-other", std::process::id()));
    std::fs::create_dir_all(&scratch).unwrap();
    let requests = || vec![at("/tmp", MountKind::Tmpfs { mode: 0o1777 })];

    let cloned = BoxRoot::new(&scratch, requests(), &[]).unwrap();
    let refused = spawn(
        &sleep_spec("30")
            .with_root(cloned)
            .with_id_range(100_000, 65_536),
        no_streams(),
    )
    .unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::InvalidInput, "{refused}");

    let sent = BoxRoot::with_sent_binds(&scratch, requests(), &[]).unwrap();
    let refused = spawn(&sleep_spec("30").with_root(sent), no_streams()).unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::InvalidInput, "{refused}");

    let source = std::fs::File::open(&scratch).unwrap();
    let idmapped = vec![at(
        "/mapped",
        MountKind::Bind {
            source: SourceId(0),
            read_only: false,
            idmapped: true,
        },
    )];
    {
        use std::os::fd::AsFd as _;
        let refused = BoxRoot::new(&scratch, idmapped.clone(), &[source.as_fd()]).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::InvalidInput, "{refused}");
        BoxRoot::with_sent_binds(&scratch, idmapped, &[source.as_fd()]).unwrap();
    }
    std::fs::remove_dir_all(&scratch).unwrap();
}
