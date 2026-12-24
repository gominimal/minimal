//! Credentials and the parent-death signal: A1 to A7 and A15.

use crate::shared::{Setting, become_a_namespaces_root, skip};
use crate::sys::{
    self, Answer, Errno, Status, Verdict, clear_capability_sets, code, pdeathsig, prctl, setgroups,
    setresgid, setresuid, status_field, status_hex,
};
use std::time::Duration;

fn arm() -> sys::Answer<i32> {
    prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong, 0)
}

/// A1: a change of uid or gid clears the caller's parent-death signal.
pub fn a1_id_change_clears_the_parent_death_signal() -> Verdict {
    let other = match Setting::read().another_id() {
        Ok(other) => other,
        Err(why) => return skip(&why),
    };
    arm()?;
    let armed = pdeathsig()?;
    setresgid(other)?;
    let after_gid = pdeathsig()?;
    arm()?;
    setresuid(other)?;
    let after_uid = pdeathsig()?;
    let ok = armed == libc::SIGKILL && after_gid == 0 && after_uid == 0;
    Ok((
        Status::of(ok),
        format!("armed={armed} after a gid change={after_gid} after a uid change={after_uid}"),
    ))
}

/// A2: leaving uid 0 for another uid clears the permitted and effective
/// sets, and with keep-caps set only the effective one.
pub fn a2_leaving_root_clears_the_capability_sets() -> Verdict {
    let other = match Setting::read().another_id() {
        Ok(other) => other,
        Err(why) => return skip(&why),
    };
    // The kernel compares with id 0 of the caller's own user namespace.
    if sys::euid() != 0 {
        return skip("needs uid 0 of this process's user namespace: the axiom is about leaving it");
    }
    let before = status_field("CapEff");
    let had = status_hex("CapEff") != 0;
    let held = status_hex("CapPrm");
    // With keep-caps, in a child: the switch is made once by a process.
    let (read_end, write_end) = sys::pipe()?;
    let child = sys::fork()?;
    if child == 0 {
        let switched = prctl(libc::PR_SET_KEEPCAPS, 1, 0).and_then(|_| setresuid(other));
        if switched.is_ok() {
            let sets = format!("{:x} {:x}", status_hex("CapEff"), status_hex("CapPrm"));
            sys::write(write_end, sets.as_bytes());
        }
        sys::exit_now(0);
    }
    sys::close(write_end);
    let kept = String::from_utf8_lossy(&sys::read(read_end, 64)).into_owned();
    sys::close(read_end);
    sys::wait(child);
    let kept_sets: Vec<u64> = kept
        .split_whitespace()
        .filter_map(|set| u64::from_str_radix(set, 16).ok())
        .collect();
    setresuid(other)?;
    let (effective, permitted) = (status_field("CapEff"), status_field("CapPrm"));
    let ok =
        had && status_hex("CapEff") == 0 && status_hex("CapPrm") == 0 && kept_sets == [0, held];
    Ok((
        Status::of(ok),
        format!(
            "CapEff {before} -> {effective}, CapPrm -> {permitted}; with keep-caps: CapEff \
             CapPrm -> {kept}"
        ),
    ))
}

/// A3: after the uid switch the gid can no longer be changed.
pub fn a3_the_gid_cannot_follow_the_uid() -> Verdict {
    let other = match Setting::read().another_id() {
        Ok(other) => other,
        Err(why) => return skip(&why),
    };
    setresuid(other)?;
    if sys::holds(sys::CAP_SETGID) {
        return skip(
            "the uid switch left this process CAP_SETGID: its uid was not 0 of its user \
             namespace (A2)",
        );
    }
    let refused = code(setresgid(other));
    Ok((
        Status::of(refused == libc::EPERM),
        format!("setresgid after setresuid: errno {refused}"),
    ))
}

/// A4: dropping from the bounding set and clearing groups each need a
/// capability. The sets are cleared by a uid switch where this process can
/// make one, and with `capset` where it cannot or the switch left them.
pub fn a4_drops_need_a_capability() -> Verdict {
    let setting = Setting::read();
    let allowed = setting.groups_may_be_cleared;
    let switched = setting.another_id().ok();
    if let Some(other) = switched {
        setresuid(other)?;
    }
    let cleared_by_the_switch = switched.is_some() && status_hex("CapEff") == 0;
    clear_capability_sets()?;
    let bounding = code(prctl(libc::PR_CAPBSET_DROP, 0, 0));
    // Where setgroups reads deny, the denial refuses the call whatever the
    // capabilities, so the groups half is not asked.
    let groups = allowed.then(|| code(setgroups(&[])));
    let ok = bounding == libc::EPERM && groups.is_none_or(|groups| groups == libc::EPERM);
    Ok((
        Status::of(ok),
        format!(
            "bounding drop: errno {bounding}, setgroups: {}, the sets cleared {}",
            groups.map_or_else(
                || "not asked, it reads deny here".to_owned(),
                |groups| format!("errno {groups}")
            ),
            if cleared_by_the_switch {
                "by a uid switch"
            } else {
                "with capset"
            }
        ),
    ))
}

/// A5: installing a filter needs `no_new_privs` or a capability.
pub fn a5_a_filter_needs_no_new_privs_or_a_capability() -> Verdict {
    clear_capability_sets()?;
    // Set already, and it cannot be unset: there is no "without" to ask.
    if prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0)? == 1 {
        return skip("no_new_privs is already set for this process");
    }
    let without = code(sys::install_allow_filter());
    prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0)?;
    let with_bit = code(sys::install_allow_filter());
    let ok = without == libc::EACCES && with_bit == 0;
    Ok((
        Status::of(ok),
        format!("without no_new_privs: errno {without}, with it: errno {with_bit}"),
    ))
}

/// A6: any process may disarm its own parent-death signal.
pub fn a6_a_process_can_disarm_its_own_signal() -> Verdict {
    clear_capability_sets()?;
    arm()?;
    let armed = pdeathsig()?;
    prctl(libc::PR_SET_PDEATHSIG, 0, 0)?;
    let disarmed = pdeathsig()?;
    let ok = armed == libc::SIGKILL && disarmed == 0;
    Ok((
        Status::of(ok),
        format!("armed={armed} then disarmed={disarmed}, with no capability"),
    ))
}

/// The error number of opening a setting under `/proc/sys` for writing, 0
/// for none. The file is closed again and nothing is written.
fn open_a_setting_for_writing() -> i32 {
    code(sys::open_and_close(
        "/proc/sys/vm/swappiness",
        libc::O_WRONLY,
    ))
}

/// What a child of this process is answered when it opens the setting
/// after `change`, or the error number `change` was refused with.
fn opened_after(change: impl FnOnce() -> Answer<()>) -> Answer<Result<i32, i32>> {
    let (read_end, write_end) = sys::pipe()?;
    let child = sys::fork()?;
    if child == 0 {
        let said = match change() {
            Ok(()) => open_a_setting_for_writing().to_string(),
            Err(Errno(why)) => format!("refused {why}"),
        };
        sys::write(write_end, said.as_bytes());
        sys::exit_now(0);
    }
    sys::close(write_end);
    let said = String::from_utf8_lossy(&sys::read(read_end, 32)).into_owned();
    sys::close(read_end);
    sys::wait(child);
    Ok(match said.strip_prefix("refused ") {
        Some(why) => Err(why.parse().unwrap_or(0)),
        None => Ok(said.parse().unwrap_or(-1)),
    })
}

/// A7: access to a setting under `/proc/sys` is decided by the caller's
/// kernel uid and the file's mode bits, with no capability check. One
/// kernel uid is answered the same with the capabilities it holds, with
/// none, and with every capability of a user namespace of its own; another
/// uid is refused by the bits for others.
pub fn a7_sysctl_access_is_the_kernel_uid_and_the_mode_bits() -> Verdict {
    let (uid, effective) = (sys::euid(), status_field("CapEff"));
    let held = open_a_setting_for_writing();
    let Ok(bare) = opened_after(clear_capability_sets)? else {
        return Err(Errno(libc::EPERM));
    };
    let inside = opened_after(|| become_a_namespaces_root(0))?.ok();
    let another = Setting::read().another_id();
    let other = match another {
        Ok(other) => opened_after(|| sys::switch_to(other))?.ok(),
        Err(_) => None,
    };
    if status_hex("CapEff") == 0 && inside.is_none() && other.is_none() {
        return skip(
            "needs a capability to hold, a user namespace this process can make, or a second \
             id: it has none of them",
        );
    }
    let ok = held == bare
        && [0, libc::EACCES].contains(&bare)
        && inside.is_none_or(|inside| inside == bare)
        && other.is_none_or(|other| other == libc::EACCES);
    let asked = |answer: Option<i32>| {
        answer.map_or_else(|| "not asked".to_owned(), |code| format!("errno {code}"))
    };
    Ok((
        Status::of(ok),
        format!(
            "uid {uid} with CapEff {effective}: errno {held}; with no capability: errno {bare}; \
             as id 0 of a user namespace of its own, with every capability there: {}; another \
             uid: {}",
            asked(inside),
            asked(other)
        ),
    ))
}

/// A15: a signal armed after the parent died never fires.
pub fn a15_a_signal_armed_after_the_parent_died_never_fires() -> Verdict {
    let (read_end, write_end) = sys::pipe()?;
    let middle = sys::fork()?;
    if middle == 0 {
        sys::close(read_end);
        let Ok((gone_read, gone_write)) = sys::pipe() else {
            sys::exit_now(1);
        };
        if matches!(sys::fork(), Ok(0)) {
            let born_of = sys::parent();
            sys::close(gone_write);
            // End-of-file: the parent has closed its files, which it does a
            // moment before it is gone. Arming in that moment is arming
            // while it lives, and the signal then fires as it should: wait
            // until this process has another parent.
            sys::read(gone_read, 1);
            for _ in 0..2000 {
                if sys::parent() != born_of {
                    break;
                }
                sys::sleep(Duration::from_millis(1));
            }
            let _ = arm();
            sys::sleep(Duration::from_millis(500));
            sys::write(write_end, b"alive");
            sys::exit_now(0);
        }
        sys::exit_now(0);
    }
    sys::close(write_end);
    sys::wait(middle);
    let alive =
        sys::readable(read_end, Duration::from_secs(5)) && sys::read(read_end, 16) == b"alive";
    Ok((
        Status::of(alive),
        format!(
            "armed after the parent's death: {}",
            if alive { "still alive" } else { "killed" }
        ),
    ))
}
