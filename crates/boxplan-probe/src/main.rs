//! Checks, on the running kernel, the facts about Linux that `crates/boxplan`
//! assumes.
//!
//! A proof cannot check these: they are what the proofs and the protocol
//! model stand on. `crates/boxplan/axioms/AXIOMS.md` gives each one's
//! statement, its kernel source and what relies on it. Each probe runs in a
//! child process of its own and prints one line:
//!
//! ```text
//! AXIOM <id> HOLDS|BROKEN|UNSUPPORTED|SKIP|NORESULT <detail>
//! ```
//!
//! Nothing here changes a system setting: files under `/proc/sys` are opened
//! and closed, never written, with one exception. Probe A21 writes the IPv6
//! setting of a network namespace it has just made for itself, which ends
//! with the probe. The exit status is 1 when any axiom is `BROKEN` or
//! `NORESULT`, else 0.
//!
//! No probe takes the process's uid as the sign of what it may do. Each
//! reads what a daemon reads: the capabilities it holds, the extents of its
//! own uid and gid maps, and whether `/proc/self/setgroups` reads allow. A
//! probe whose axiom is about id 0 of a namespace reads its uid. The
//! `KERNEL` line prints those readings. A probe whose setting is absent
//! prints `SKIP` and the setting it needs, or asks the part of its axiom
//! that is left. The full set is printed by a process that holds every
//! capability, whose maps hold a range of ids beyond its own, in a user
//! namespace that allows `setgroups` and mounted the filesystems the probe
//! writes to.
//!
//! `list` prints the id of every probe, a line for each, and runs none.
//!
//! With another first argument it answers a question about the design
//! instead of checking the axioms, as an ordinary user:
//!
//! - `experiments [name...]`: what box code can do to a supervisor of its own
//!   uid, what a lifeline pipe follows, whether a process is born in its
//!   cgroup, whether a root can be built from descriptors alone.
//! - `network`: whether a supervisor can build the box's tap and hand its
//!   descriptor to the daemon. It writes the same IPv6 setting as A21, of a
//!   network namespace it has just made for itself.
//! - `orphan <launch_proto> [tie]`: that a box of the launch prototype does
//!   not outlive its daemon.

mod authority;
mod authority_sys;
mod credentials;
mod exec;
mod exec_sys;
mod experiments;
mod experiments_sys;
mod groups;
mod groups_sys;
mod handover;
mod lifetime;
mod mounts;
mod mounts_sys;
mod network;
mod network_sys;
mod orphan;
mod shared;
mod sys;

use std::time::{Duration, Instant};
use sys::{Status, Verdict};

/// A probe, by its axiom's id.
type Probe = (&'static str, fn() -> Verdict);

/// Every probe, in the order they are run.
const PROBES: &[Probe] = &[
    (
        "A1",
        credentials::a1_id_change_clears_the_parent_death_signal,
    ),
    (
        "A2",
        credentials::a2_leaving_root_clears_the_capability_sets,
    ),
    ("A3", credentials::a3_the_gid_cannot_follow_the_uid),
    ("A4", credentials::a4_drops_need_a_capability),
    (
        "A5",
        credentials::a5_a_filter_needs_no_new_privs_or_a_capability,
    ),
    ("A6", credentials::a6_a_process_can_disarm_its_own_signal),
    (
        "A7",
        credentials::a7_sysctl_access_is_the_kernel_uid_and_the_mode_bits,
    ),
    (
        "A8",
        mounts::a8_an_id_map_beyond_one_line_onto_the_writers_id_needs_a_capability,
    ),
    ("A9.disk", mounts::a9_disk),
    ("A9.tmpfs", mounts::a9_tmpfs),
    (
        "A10",
        lifetime::a10_a_close_on_exec_pipe_closes_on_exec_and_on_death_alike,
    ),
    (
        "A11",
        lifetime::a11_killing_a_pid_namespace_init_kills_the_namespace,
    ),
    (
        "A12",
        lifetime::a12_cgroup_kill_takes_every_process_whatever_its_credentials,
    ),
    ("A13", mounts::a13_openat2_keeps_a_lookup_inside_its_root),
    ("A14", mounts::a14_a_mount_attaches_inside_a_detached_tree),
    (
        "A15",
        credentials::a15_a_signal_armed_after_the_parent_died_never_fires,
    ),
    (
        "A16",
        mounts::a16_an_inherited_mount_is_locked_in_a_less_privileged_namespace,
    ),
    (
        "A17",
        mounts::a17_reopening_a_pipe_by_path_checks_the_pipes_owner,
    ),
    (
        "A18",
        lifetime::a18_a_parent_death_signal_reaches_a_pid_namespaces_first_process_from_outside,
    ),
    (
        "A19",
        lifetime::a19_inside_a_pid_namespace_a_parents_death_shows_only_on_a_pipe,
    ),
    (
        "A20",
        lifetime::a20_a_process_outside_a_pid_namespace_is_out_of_its_sight_and_reach,
    ),
    (
        "A21",
        network::a21_ipv6_off_for_new_devices_spares_those_that_exist,
    ),
    (
        "A22",
        network::a22_a_tap_lives_while_any_descriptor_for_it_is_open,
    ),
    (
        "A23",
        network::a23_a_route_needs_its_device_up_and_addressed,
    ),
    (
        "A24",
        network::a24_a_bind_is_cloned_from_a_mount_of_the_callers_own_namespace,
    ),
    (
        "A25",
        network::a25_a_clone_made_outside_attaches_inside_a_less_privileged_namespace,
    ),
    (
        "A26",
        network::a26_an_idmapped_clone_shows_the_box_user_inside_the_boxs_namespace,
    ),
    (
        "A27",
        exec::a27_an_ignored_signal_and_the_signal_mask_survive_an_exec,
    ),
    (
        "A28",
        exec::a28_descriptors_marked_close_on_exec_in_one_call_are_gone_after_the_exec,
    ),
    (
        "A29",
        exec::a29_the_first_process_of_a_pid_namespace_can_start_a_session,
    ),
    (
        "A30",
        exec::a30_a_new_session_keyring_needs_no_privilege_and_belongs_to_its_maker,
    ),
    (
        "A31",
        exec::a31_a_hard_limit_is_lowered_without_a_privilege_and_not_raised,
    ),
    (
        "A32",
        exec::a32_a_terminal_hangs_up_when_its_last_master_closes,
    ),
    (
        "A33",
        exec::a33_a_process_cloned_into_a_cgroup_is_born_there,
    ),
    (
        "A34",
        exec::a34_one_setns_enters_every_namespace_of_a_box_or_none,
    ),
    (
        "A35",
        groups::a35_a_socket_pair_ends_when_its_other_end_closes_and_keeps_what_was_sent,
    ),
    (
        "A36",
        groups::a36_an_ignored_signal_is_dropped_and_ignoring_sigchld_loses_the_child,
    ),
    (
        "A37",
        groups::a37_a_terminal_bound_by_its_path_in_a_new_namespace_is_the_same_terminal,
    ),
    (
        "A38",
        groups::a38_a_self_mapped_namespace_keeps_the_groups_it_cannot_clear,
    ),
    (
        "A39",
        groups::a39_a_range_namespaces_root_clears_the_groups_it_was_born_with,
    ),
    (
        "A40",
        groups::a40_a_new_namespaces_maker_holds_every_capability_in_it,
    ),
    (
        "A41",
        groups::a41_a_cloned_process_is_born_with_no_parent_death_signal,
    ),
    (
        "A42",
        groups::a42_a_clone_without_clone_files_has_a_copy_of_the_table,
    ),
    (
        "A43",
        groups::a43_a_new_network_namespace_has_its_loopback_down,
    ),
    (
        "A44",
        mounts::a44_a_descriptors_link_names_a_path_with_no_link_in_it,
    ),
    (
        "A45",
        mounts::a45_a_mount_attaches_on_a_link_opened_as_the_link,
    ),
    (
        "A46",
        network::a46_a_namespace_with_no_ipv6_setting_gives_a_device_no_ipv6,
    ),
    (
        "A47",
        authority::a47_an_exec_keeps_the_parent_death_signal_unless_the_file_is_set_id_or_has_a_capability,
    ),
    (
        "A48",
        authority::a48_a_namespace_below_a_mounts_own_cannot_clear_the_mounts_flags,
    ),
    (
        "A49",
        authority::a49_an_exec_under_no_new_privs_gives_no_capability_back,
    ),
    (
        "A50",
        authority::a50_yama_refuses_an_attach_to_a_process_that_is_no_descendant,
    ),
    (
        "A51",
        authority::a51_a_kernel_file_is_owned_by_id_0_only_where_that_is_the_kernels_id_0,
    ),
    (
        "A52",
        authority::a52_mapping_the_writers_id_0_needs_cap_setfcap,
    ),
    (
        "A53",
        authority::a53_a_process_that_is_not_dumpable_keeps_its_descriptors_from_its_own_id,
    ),
];

/// Runs one probe in a child, so its credential changes end with it. A
/// probe that could not be started, or that ended without an answer, says
/// nothing of the kernel: it has no result, and the run fails.
fn run_isolated(probe: fn() -> Verdict) -> (Status, String) {
    let none = |why: &str| (Status::NoResult, why.to_owned());
    let Ok((read_end, write_end)) = sys::pipe() else {
        return none("the probe could not be started");
    };
    let child = match sys::fork() {
        Ok(child) => child,
        Err(_) => return none("the probe could not be started"),
    };
    if child == 0 {
        sys::close(read_end);
        let (status, detail) = match probe() {
            Ok(found) => found,
            Err(why) => (Status::Skip, format!("probe error: {why}")),
        };
        sys::write(write_end, format!("{}\t{detail}", status.word()).as_bytes());
        sys::exit_now(0);
    }
    sys::close(write_end);
    // One write carries the whole result. A process the probe left behind
    // may still hold the pipe, so its close is not waited for.
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut data = Vec::new();
    let mut timed_out = false;
    loop {
        if sys::readable(read_end, Duration::from_secs(1)) {
            data = sys::read(read_end, 65536);
            break;
        }
        if Instant::now() >= deadline {
            sys::kill(child, libc::SIGKILL);
            timed_out = true;
            break;
        }
    }
    sys::close(read_end);
    let ended = sys::wait_status(child);
    let text = String::from_utf8_lossy(&data).into_owned();
    let Some((word, detail)) = text.split_once('\t') else {
        return (Status::NoResult, no_result(timed_out, ended));
    };
    let status = match word {
        "HOLDS" => Status::Holds,
        "BROKEN" => Status::Broken,
        "UNSUPPORTED" => Status::Unsupported,
        _ => Status::Skip,
    };
    (status, detail.to_owned())
}

/// Why a probe gave no result: it was ended at the deadline, or how it ended,
/// or that how it ended could not be read.
fn no_result(timed_out: bool, ended: sys::Answer<i32>) -> String {
    if timed_out {
        return "the probe did not answer within 60 s".to_owned();
    }
    match ended {
        Err(why) => {
            format!("the probe gave no result and its exit status could not be read: {why}")
        }
        Ok(status) if libc::WIFSIGNALED(status) => {
            format!("the probe was ended by signal {}", libc::WTERMSIG(status))
        }
        Ok(status) => format!(
            "the probe exited with {} and no result",
            libc::WEXITSTATUS(status)
        ),
    }
}

/// Whether a probe that ends with `status` fails the run: its axiom is
/// broken, or nothing is known of it.
fn fails_the_run(status: Status) -> bool {
    matches!(status, Status::Broken | Status::NoResult)
}

/// Every probe, a line for each.
fn axioms() -> std::process::ExitCode {
    use std::io::Write as _;
    let mut out = std::io::stdout();
    let (release, machine) = sys::kernel();
    // A reader that has heard enough closes the pipe. The probes still run
    // to the end, so that the exit status is of all of them.
    let _ = writeln!(
        out,
        "KERNEL {release} {machine} euid={} {}",
        sys::euid(),
        shared::Setting::read().words()
    );
    let mut broken = false;
    for (name, probe) in PROBES {
        let (status, detail) = run_isolated(*probe);
        broken |= fails_the_run(status);
        let _ = writeln!(out, "AXIOM {name} {} {detail}", status.word());
        let _ = out.flush();
    }
    if broken {
        std::process::ExitCode::from(1)
    } else {
        std::process::ExitCode::SUCCESS
    }
}

/// The id of every probe, a line for each: the ids a full run prints.
fn list() -> std::process::ExitCode {
    use std::io::Write as _;
    let mut out = std::io::stdout();
    for (name, _) in PROBES {
        let _ = writeln!(out, "{name}");
    }
    std::process::ExitCode::SUCCESS
}

const USAGE: &str =
    "usage: boxplan-probe [list | experiments [name...] | network | orphan <launch_proto> [tie]]";

fn main() -> std::process::ExitCode {
    use std::io::Write as _;
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let done = match arguments.split_first() {
        None => Some(axioms()),
        Some((first, rest)) => match (first.as_str(), rest) {
            ("list", []) => Some(list()),
            ("experiments", names) => experiments::run(names),
            ("network", []) => Some(handover::run()),
            ("orphan", rest) => orphan::run(rest),
            _ => None,
        },
    };
    done.unwrap_or_else(|| {
        let _ = writeln!(std::io::stderr(), "{USAGE}");
        std::process::ExitCode::from(2)
    })
}

#[cfg(test)]
mod tests {
    use super::{Status, fails_the_run, no_result, run_isolated, sys};

    #[test]
    fn a_probe_with_no_result_says_how_it_ended() {
        assert_eq!(
            no_result(false, Ok(3 << 8)),
            "the probe exited with 3 and no result"
        );
        assert_eq!(
            no_result(false, Ok(libc::SIGKILL)),
            "the probe was ended by signal 9"
        );
        assert_eq!(
            no_result(true, Ok(libc::SIGKILL)),
            "the probe did not answer within 60 s"
        );
    }

    /// A status that could not be read is said to be unread: it is not
    /// decoded as an exit code or a signal.
    #[test]
    fn an_unread_exit_status_is_not_decoded() {
        let said = no_result(false, Err(sys::Errno(libc::ECHILD)));
        assert!(
            said.starts_with(
                "the probe gave no result and its exit status could not be read: errno"
            ),
            "{said}"
        );
        assert!(!said.contains("signal"), "{said}");
        assert!(!said.contains("exited with"), "{said}");
    }

    /// A wait that the kernel refuses is an error and not a status. The pid
    /// waited for is this process's own, which is never its child and never
    /// means any child, so the wait takes no other test's child.
    #[test]
    fn a_refused_wait_is_an_error_not_a_status() {
        let own = sys::pid();
        assert_eq!(sys::wait_status(own), Err(sys::Errno(libc::ECHILD)));
        assert_eq!(sys::wait(own), -1);
    }

    /// A probe that ends without writing an answer has no result, and the
    /// detail says how it ended.
    #[test]
    fn a_probe_that_exits_without_an_answer_has_no_result() {
        let (status, detail) = run_isolated(|| sys::exit_now(3));
        assert_eq!(status, Status::NoResult);
        assert_eq!(detail, "the probe exited with 3 and no result");
    }

    /// A broken axiom and a probe with no result fail the run. No other
    /// status does.
    #[test]
    fn only_a_broken_axiom_and_no_result_fail_the_run() {
        assert!(fails_the_run(Status::Broken));
        assert!(fails_the_run(Status::NoResult));
        for status in [Status::Holds, Status::Unsupported, Status::Skip] {
            assert!(!fails_the_run(status), "{}", status.word());
        }
    }
}
