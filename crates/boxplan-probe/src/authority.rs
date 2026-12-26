//! What an exec and a user namespace give a process, and what they withhold:
//! A47 to A53. And one fact about a file's lock: A54.

use crate::authority_sys::{self, CAP_NET_BIND_SERVICE, CAP_NET_RAW};
use crate::exec_sys::dup2;
use crate::groups_sys;
use crate::mounts_sys::{self, MOUNT_ATTR_NOSUID, MOUNT_ATTR_RDONLY};
use crate::shared::{Setting, skip, write_file};
use crate::sys::{
    self, Answer, CAP_SETFCAP, CAP_SETGID, CAP_SETUID, CAP_SYS_ADMIN, Errno, Status, UNPRIVILEGED,
    Verdict, clear_capability_sets, code, holds, prctl, truth,
};
use std::os::fd::RawFd;
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

/// A directory every system has. A probe mounts a tmpfs of its own on it,
/// in a mount namespace of its own.
const SCRATCH: &str = "/tmp";
/// A program that runs until it is ended.
const SLEEP: &str = "/bin/sleep";
/// A program that prints a file.
const CAT: &str = "/bin/cat";
/// A file of the kernel's own: its owner is kernel uid 0 and kernel gid 0.
const KERNELS_FILE: &str = "/proc/sys/kernel/ostype";
/// Yama's setting.
const PTRACE_SCOPE: &str = "/proc/sys/kernel/yama/ptrace_scope";
/// The securebit that gives uid 0 nothing at an exec.
const SECBIT_NOROOT: libc::c_ulong = 1;

/// Everything a descriptor still has to give.
fn read_to_end(fd: RawFd) -> Vec<u8> {
    let mut all = Vec::new();
    loop {
        let chunk = sys::read(fd, 65536);
        if chunk.is_empty() {
            return all;
        }
        all.extend_from_slice(&chunk);
    }
}

/// Runs `work` in a child, so what it changes of itself ends with it, and
/// returns what it found.
fn in_child(work: impl FnOnce() -> Answer<String>) -> Answer<String> {
    let (read_end, write_end) = sys::pipe()?;
    let child = sys::fork()?;
    if child == 0 {
        sys::close(read_end);
        let text = match work() {
            Ok(found) => format!("ok {found}"),
            Err(Errno(refused)) => format!("errno {refused}"),
        };
        sys::write(write_end, text.as_bytes());
        sys::exit_now(0);
    }
    sys::close(write_end);
    let text = String::from_utf8_lossy(&read_to_end(read_end)).into_owned();
    sys::close(read_end);
    sys::wait(child);
    match text.split_once(' ') {
        Some(("ok", found)) => Ok(found.to_owned()),
        Some(("errno", refused)) => Err(Errno(refused.parse().unwrap_or(libc::EIO))),
        _ => Err(Errno(libc::EIO)),
    }
}

/// The numbers a child reported, in the base given.
fn numbers(text: &str, radix: u32) -> Answer<Vec<u64>> {
    text.split_whitespace()
        .map(|number| u64::from_str_radix(number, radix).map_err(|_| Errno(libc::EIO)))
        .collect()
}

/// Why a probe that needs a user namespace of its own cannot run here, if
/// it cannot.
fn no_user_namespace() -> Answer<Option<String>> {
    if let Some(why) = crate::shared::cannot_map_its_own_uid() {
        return Ok(Some(why.to_owned()));
    }
    let text = in_child(|| Ok(code(sys::unshare(libc::CLONE_NEWUSER)).to_string()))?;
    let refused: i32 = text.parse().unwrap_or(libc::EIO);
    Ok((refused != 0).then(|| format!("needs a user namespace: unshare errno {refused}")))
}

/// Whether a map of this process's user namespace names the id: `file` is
/// `uid_map` or `gid_map`.
fn own_map_names(file: &str, id: u32) -> bool {
    sys::own_extents(file)
        .iter()
        .any(|extent| extent.holds(id, 1))
}

/// Why this process cannot be asked about the line `0 0 1`, if it cannot:
/// the line names id 0 of its own namespace, which it maps by holding
/// CAP_SETUID and CAP_SETGID, and the half that is allowed needs CAP_SETFCAP.
fn cannot_map_id_0() -> Option<&'static str> {
    let able = holds(CAP_SETFCAP)
        && holds(CAP_SETUID)
        && holds(CAP_SETGID)
        && own_map_names("uid_map", 0)
        && own_map_names("gid_map", 0);
    (!able)
        .then_some("needs CAP_SETFCAP, CAP_SETUID and CAP_SETGID in a namespace that has an id 0")
}

/// Becomes another id, and can still write its own files under `/proc`.
fn take_another_id(other: u32) -> Answer<()> {
    sys::setresgid(other)?;
    sys::setresuid(other)?;
    prctl(libc::PR_SET_DUMPABLE, 1, 0).map(|_| ())
}

/// Gives up one capability, in every set.
fn give_up(capability: u32) -> Answer<()> {
    let sets = authority_sys::capability_sets()?;
    authority_sys::set_capability_sets(sets.map(|set| set & !(1_u64 << capability)))
}

/// Moves this process into a new user namespace, and into new namespaces of
/// the kinds in `with`. Each map is one line: `inside` onto this process's
/// own id. The process holds every capability there.
fn enter_namespace(inside: u32, with: libc::c_int) -> Answer<()> {
    let (uid, gid) = (sys::euid(), sys::egid());
    sys::unshare(libc::CLONE_NEWUSER | with)?;
    write_file("/proc/self/setgroups", "deny")?;
    write_file("/proc/self/uid_map", &format!("{inside} {uid} 1"))?;
    write_file("/proc/self/gid_map", &format!("{inside} {gid} 1"))
}

/// Moves this process, as id 0, into a user and mount namespace of its own
/// with an empty tmpfs of its own at the scratch directory: a filesystem on
/// which it may give a file a capability.
fn enter_namespace_with_scratch() -> Answer<()> {
    enter_namespace(0, libc::CLONE_NEWNS)?;
    sys::make_every_mount_private()?;
    sys::mount("tmpfs", SCRATCH, Some("tmpfs"), 0)
}

/// Copies a program into the scratch directory; the copy's path.
fn copy_of(program: &str, name: &str) -> Answer<String> {
    let copy = format!("{SCRATCH}/{name}");
    std::fs::copy(program, &copy).map_err(|error| sys::number(&error))?;
    Ok(copy)
}

/// Leaves this process as the credential drop leaves a launch whose uid is
/// not 0 in its namespace: `no_new_privs` set and no capability held.
fn as_a_dropped_launch() -> Answer<()> {
    enter_namespace(UNPRIVILEGED, 0)?;
    prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0)?;
    clear_capability_sets()
}

/// Whether a program dies with its parent. A child of a process made for it
/// runs `prepare`, arms its parent-death signal and execs the program, a
/// copy of sleep; then that parent ends. True: the signal was kept across
/// the exec.
fn dies_with_its_parent(prepare: impl FnOnce() -> Answer<()>, program: &str) -> Answer<bool> {
    let (life_read, life_write) = sys::pipe()?;
    let (told_read, told_write) = sys::pipe()?;
    let (go_read, go_write) = sys::pipe()?;
    let parent = sys::fork()?;
    if parent == 0 {
        sys::close(life_read);
        sys::close(told_read);
        sys::close(go_write);
        if matches!(sys::fork(), Ok(0)) {
            sys::close(go_read);
            sys::write(told_write, format!("{} ", sys::pid()).as_bytes());
            let run = || -> Answer<()> {
                prepare()?;
                prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong, 0)?;
                // The program's standard output is the pipe its life is
                // read from.
                dup2(life_write, 1)?;
                Err(sys::exec(program, &["sleep", "30"]))
            };
            sys::write(told_write, code(run()).to_string().as_bytes());
            sys::exit_now(127);
        }
        sys::close(life_write);
        sys::close(told_write);
        sys::read(go_read, 1);
        sys::exit_now(0);
    }
    sys::close(life_write);
    sys::close(told_write);
    sys::close(go_read);
    // The end of this pipe is the exec: the child's end closes there.
    let told = String::from_utf8_lossy(&read_to_end(told_read)).into_owned();
    sys::close(told_read);
    sys::close(go_write);
    sys::wait(parent);
    let died = match told.split_once(' ') {
        Some((pid, "")) => {
            let died = sys::closed_within(life_read, Duration::from_secs(1));
            if !died
                && let Ok(pid) = pid.parse::<libc::pid_t>()
                && pid > 1
            {
                sys::kill(pid, libc::SIGKILL);
            }
            Ok(died)
        }
        Some((_, refused)) => Err(Errno(refused.parse().unwrap_or(libc::EIO))),
        None => Err(Errno(libc::EIO)),
    };
    sys::close(life_read);
    died
}

/// Whether a set-uid file of this process's dies with its parent when
/// `other` execs it: without `no_new_privs`, then with it. The file is made
/// on a tmpfs of the probe's own, in a mount namespace of its own, where
/// this process holds CAP_SYS_ADMIN, so that it ends with the probe; else
/// in a temporary directory, which the probe removes.
fn set_uid_file_dies_with_its_parent(other: u32) -> Answer<String> {
    let own_tmpfs = holds(CAP_SYS_ADMIN)
        && sys::unshare(libc::CLONE_NEWNS)
            .and_then(|()| sys::make_every_mount_private())
            .and_then(|()| sys::mount("tmpfs", SCRATCH, Some("tmpfs"), 0))
            .is_ok();
    let directory = if own_tmpfs {
        std::path::PathBuf::from(SCRATCH)
    } else {
        groups_sys::temporary_directory_named("boxplan-a47-")?
    };
    let take = || take_another_id(other);
    let found = (|| -> Answer<String> {
        let set_mode = |path: &std::path::Path, mode: u32| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
                .map_err(|error| sys::number(&error))
        };
        if !own_tmpfs {
            set_mode(&directory, 0o755)?;
        }
        let copy = directory.join("set-uid");
        std::fs::copy(SLEEP, &copy).map_err(|error| sys::number(&error))?;
        set_mode(&copy, 0o4755)?;
        let copy = copy.to_str().ok_or(Errno(libc::EINVAL))?;
        if authority_sys::mount_flags(copy)? & libc::ST_NOSUID != 0 {
            return Ok("nosuid".to_owned());
        }
        // A parent's signal reaches the other id only where the parent may
        // signal it: a plain file says whether it does.
        let plain = directory.join("plain");
        std::fs::copy(SLEEP, &plain).map_err(|error| sys::number(&error))?;
        let plain = plain.to_str().ok_or(Errno(libc::EINVAL))?;
        if !dies_with_its_parent(take, plain)? {
            return Ok("unreached".to_owned());
        }
        let without = dies_with_its_parent(take, copy)?;
        let with = dies_with_its_parent(
            || {
                take()?;
                prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0).map(|_| ())
            },
            copy,
        )?;
        Ok(format!("{} {}", u8::from(without), u8::from(with)))
    })();
    if !own_tmpfs {
        let _ = std::fs::remove_dir_all(&directory);
    }
    found
}

/// What became of a parent-death signal at an exec.
fn fate(died: bool) -> &'static str {
    if died { "kept" } else { "cleared" }
}

/// A47: an exec that changes no credential keeps the parent-death signal.
/// An exec of a file with an effective capability by a uid that is not 0 in
/// its namespace clears it, also where `no_new_privs` withholds the
/// capability; so does an exec of a set-id file that changes an id, and an
/// exec that gives uid 0 of a namespace its bounding set back.
pub fn a47_an_exec_keeps_the_parent_death_signal_unless_the_file_is_set_id_or_has_a_capability()
-> Verdict {
    if let Some(why) = no_user_namespace()? {
        return skip(&why);
    }
    let dropped = in_child(|| {
        enter_namespace_with_scratch()?;
        let plain = copy_of(SLEEP, "plain")?;
        let effective = copy_of(SLEEP, "effective")?;
        let permitted = copy_of(SLEEP, "permitted")?;
        authority_sys::set_file_capability(&effective, CAP_NET_BIND_SERVICE, true)?;
        authority_sys::set_file_capability(&permitted, CAP_NET_BIND_SERVICE, false)?;
        let mut died = Vec::new();
        for program in [&plain, &effective, &permitted] {
            died.push(u8::from(dies_with_its_parent(as_a_dropped_launch, program)?).to_string());
        }
        // As uid 0 of the namespace, which an exec gives its bounding set
        // back unless `no_new_privs` is set.
        let quiet = || {
            prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0)?;
            clear_capability_sets()
        };
        died.push(u8::from(dies_with_its_parent(quiet, &plain)?).to_string());
        died.push(u8::from(dies_with_its_parent(clear_capability_sets, &plain)?).to_string());
        Ok(died.join(" "))
    })?;
    let [plain, effective, permitted, zero_quiet, zero] = numbers(&dropped, 10)?[..] else {
        return Err(Errno(libc::EIO));
    };
    let (plain, effective, permitted) = (plain == 1, effective == 1, permitted == 1);
    let (zero_quiet, zero) = (zero_quiet == 1, zero == 1);
    let mut ok = plain && !effective && permitted && zero_quiet && !zero;
    let mut detail = format!(
        "exec'd by a uid that is not 0, no_new_privs set and no capability held: a plain file: \
         {}; a file with an effective capability: {}; a file with a permitted capability only: \
         {}; a plain file exec'd by uid 0 of its namespace, no capability held, under \
         no_new_privs: {}; without it: {}",
        fate(plain),
        fate(effective),
        fate(permitted),
        fate(zero_quiet),
        fate(zero)
    );
    let other = match Setting::read().another_id() {
        Ok(other) => other,
        Err(why) => {
            detail.push_str(&format!("; the set-id half {why}"));
            return Ok((Status::of(ok), detail));
        }
    };
    let switched = in_child(|| set_uid_file_dies_with_its_parent(other))?;
    if switched == "nosuid" {
        detail.push_str("; the set-id half needs a temporary directory that is not nosuid");
        return Ok((Status::of(ok), detail));
    }
    if switched == "unreached" {
        detail.push_str(&format!(
            "; the set-id half was not asked: a plain file exec'd by id {other} does not die \
             with this process, whose signal does not reach that id"
        ));
        return Ok((Status::of(ok), detail));
    }
    let [without, with] = numbers(&switched, 10)?[..] else {
        return Err(Errno(libc::EIO));
    };
    let (without, with) = (without == 1, with == 1);
    ok &= !without && with;
    detail.push_str(&format!(
        "; a set-uid file of another id: {}; the same under no_new_privs: {}",
        fate(without),
        fate(with)
    ));
    Ok((Status::of(ok), detail))
}

/// A48: a mount namespace owned by a user namespace below the one a mount
/// was made in cannot clear the mount's read-only, nosuid, nodev or noexec
/// flag, nor change its atime flag.
pub fn a48_a_namespace_below_a_mounts_own_cannot_clear_the_mounts_flags() -> Verdict {
    if let Some(why) = no_user_namespace()? {
        return skip(&why);
    }
    let all =
        libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC | libc::MS_NOATIME;
    let text = in_child(|| {
        enter_namespace(0, libc::CLONE_NEWNS)?;
        sys::make_every_mount_private()?;
        sys::mount("tmpfs", SCRATCH, Some("tmpfs"), all)?;
        enter_namespace(0, libc::CLONE_NEWNS)?;
        let remount = |flags: libc::c_ulong| {
            code(sys::mount(
                "none",
                SCRATCH,
                None,
                libc::MS_REMOUNT | libc::MS_BIND | flags,
            ))
        };
        let [read_only, nosuid, nodev, noexec] = [
            libc::MS_RDONLY,
            libc::MS_NOSUID,
            libc::MS_NODEV,
            libc::MS_NOEXEC,
        ]
        .map(|flag| remount(all & !flag));
        // A remount that names no atime flag keeps the one the mount has.
        let atime = remount((all & !libc::MS_NOATIME) | libc::MS_STRICTATIME);
        let mount = sys::open(SCRATCH, libc::O_PATH)?;
        let by_attribute = code(mounts_sys::set_mount_attributes(
            mount,
            sys::AT_EMPTY_PATH,
            0,
            MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID,
        ));
        sys::close(mount);
        let every =
            libc::ST_RDONLY | libc::ST_NOSUID | libc::ST_NODEV | libc::ST_NOEXEC | libc::ST_NOATIME;
        let kept = u8::from(authority_sys::mount_flags(SCRATCH)? & every == every);
        let same = remount(all);
        sys::mount("tmpfs", SCRATCH, Some("tmpfs"), libc::MS_RDONLY)?;
        let own = remount(0);
        Ok(format!(
            "{read_only} {nosuid} {nodev} {noexec} {atime} {by_attribute} {kept} {same} {own}"
        ))
    })?;
    let [
        read_only,
        nosuid,
        nodev,
        noexec,
        atime,
        by_attribute,
        kept,
        same,
        own,
    ] = numbers(&text, 10)?[..]
    else {
        return Err(Errno(libc::EIO));
    };
    let refused = u64::from(libc::EPERM.unsigned_abs());
    let still_set = kept == 1;
    let ok = [read_only, nosuid, nodev, noexec, atime, by_attribute]
        .iter()
        .all(|answer| *answer == refused)
        && still_set
        && same == 0
        && own == 0;
    Ok((
        Status::of(ok),
        format!(
            "in a namespace below the mount's own, a remount without read-only: errno \
             {read_only}; without nosuid: errno {nosuid}; without nodev: errno {nodev}; without \
             noexec: errno {noexec}; with another atime: errno {atime}; mount_setattr clearing \
             read-only and nosuid: errno {by_attribute}; all five still set: {}; a remount with \
             the same flags: errno {same}; read-only cleared on a mount made there: errno {own}",
            truth(still_set)
        ),
    ))
}

/// The permitted, effective and bounding sets of a program after an exec: a
/// child runs `prepare` and execs the program, a copy of cat, on its own
/// status.
fn sets_after_exec(prepare: impl FnOnce() -> Answer<()>, program: &str) -> Answer<[u64; 3]> {
    const REFUSED: &str = "refused ";
    let (read_end, write_end) = sys::pipe()?;
    let child = sys::fork()?;
    if child == 0 {
        sys::close(read_end);
        let run = || -> Answer<()> {
            prepare()?;
            dup2(write_end, 1)?;
            Err(sys::exec(program, &["cat", "/proc/self/status"]))
        };
        sys::write(write_end, format!("{REFUSED}{}", code(run())).as_bytes());
        sys::exit_now(127);
    }
    sys::close(write_end);
    let status = String::from_utf8_lossy(&read_to_end(read_end)).into_owned();
    sys::close(read_end);
    sys::wait(child);
    if let Some(refused) = status.strip_prefix(REFUSED) {
        return Err(Errno(refused.parse().unwrap_or(libc::EIO)));
    }
    let set = |name: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .and_then(|value| u64::from_str_radix(value.trim(), 16).ok())
            .ok_or(Errno(libc::EIO))
    };
    Ok([set("CapPrm:")?, set("CapEff:")?, set("CapBnd:")?])
}

/// A49: at an exec, uid 0 of a user namespace is given its bounding set as
/// its permitted and effective sets, and a file with a capability gives that
/// capability to another uid; under `no_new_privs` neither gives anything
/// the process did not hold. Another uid that execs a plain file ends with
/// no capability.
pub fn a49_an_exec_under_no_new_privs_gives_no_capability_back() -> Verdict {
    if let Some(why) = no_user_namespace()? {
        return skip(&why);
    }
    let text = in_child(|| {
        enter_namespace_with_scratch()?;
        let with_capability = copy_of(CAT, "capability")?;
        authority_sys::set_file_capability(&with_capability, CAP_NET_BIND_SERVICE, true)?;
        let no_new_privs = || prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0);
        let found = [
            sets_after_exec(
                || {
                    prctl(libc::PR_CAPBSET_DROP, libc::c_ulong::from(CAP_NET_RAW), 0)?;
                    clear_capability_sets()
                },
                CAT,
            )?,
            sets_after_exec(
                || {
                    no_new_privs()?;
                    clear_capability_sets()
                },
                CAT,
            )?,
            sets_after_exec(
                || {
                    prctl(libc::PR_SET_SECUREBITS, SECBIT_NOROOT, 0)?;
                    clear_capability_sets()
                },
                CAT,
            )?,
            sets_after_exec(|| enter_namespace(UNPRIVILEGED, 0), CAT)?,
            sets_after_exec(
                || {
                    enter_namespace(UNPRIVILEGED, 0)?;
                    clear_capability_sets()
                },
                &with_capability,
            )?,
            sets_after_exec(as_a_dropped_launch, &with_capability)?,
        ];
        let words: Vec<String> = found
            .iter()
            .flatten()
            .map(|set| format!("{set:x}"))
            .collect();
        Ok(words.join(" "))
    })?;
    let found = numbers(&text, 16)?;
    let [
        [zero_permitted, zero_effective, zero_bounding],
        [quiet_permitted, quiet_effective, _],
        [noroot_permitted, noroot_effective, _],
        [other_permitted, other_effective, _],
        [file_permitted, file_effective, _],
        [dropped_permitted, dropped_effective, _],
    ] = found.as_chunks::<3>().0
    else {
        return Err(Errno(libc::EIO));
    };
    let granted = 1_u64 << CAP_NET_BIND_SERVICE;
    let ok = *zero_bounding != 0
        && zero_bounding & (1_u64 << CAP_NET_RAW) == 0
        && zero_permitted == zero_bounding
        && zero_effective == zero_bounding
        && [
            quiet_permitted,
            quiet_effective,
            noroot_permitted,
            noroot_effective,
            other_permitted,
            other_effective,
            dropped_permitted,
            dropped_effective,
        ]
        .iter()
        .all(|set| **set == 0)
        && *file_permitted == granted
        && *file_effective == granted;
    Ok((
        Status::of(ok),
        format!(
            "after an exec, uid 0 of its namespace with its sets cleared: CapPrm \
             {zero_permitted:x} CapEff {zero_effective:x} of CapBnd {zero_bounding:x}; with \
             no_new_privs: CapPrm {quiet_permitted:x} CapEff {quiet_effective:x}; with \
             SECBIT_NOROOT: CapPrm {noroot_permitted:x} CapEff {noroot_effective:x}; another \
             uid that held every capability: CapPrm {other_permitted:x} CapEff \
             {other_effective:x}; that uid, sets cleared, and a file with a capability: CapPrm \
             {file_permitted:x} CapEff {file_effective:x}; the same under no_new_privs: CapPrm \
             {dropped_permitted:x} CapEff {dropped_effective:x}"
        ),
    ))
}

/// A50: Yama's setting, which at 1 or more refuses an attach to a process
/// that is no descendant of the caller. The setting is read. No attach is
/// tried.
pub fn a50_yama_refuses_an_attach_to_a_process_that_is_no_descendant() -> Verdict {
    let text = match std::fs::read_to_string(PTRACE_SCOPE) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok((
                Status::Unsupported,
                format!("{PTRACE_SCOPE} is absent: no Yama in this kernel"),
            ));
        }
        Err(error) => return Err(sys::number(&error)),
    };
    let scope: u32 = text.trim().parse().map_err(|_| Errno(libc::EIO))?;
    if scope == 0 {
        return Ok((
            Status::Unsupported,
            "ptrace_scope reads 0: Yama refuses no attach here".to_owned(),
        ));
    }
    Ok((
        Status::Holds,
        format!("ptrace_scope reads {scope}; the setting is read and no attach is tried"),
    ))
}

/// `CAP_SYS_PTRACE`.
const CAP_SYS_PTRACE: u32 = 19;

/// A53: a process of the same id opens another's descriptors through
/// `/proc` while that one is dumpable, and is refused once it is not.
///
/// A target holds a pipe and sets its dumpable flag, to 1 and then to 0. A
/// reader with the target's ids and no capability opens the pipe by the
/// target's `/proc/<pid>/fd`. No attach is tried.
pub fn a53_a_process_that_is_not_dumpable_keeps_its_descriptors_from_its_own_id() -> Verdict {
    let capable = sys::holds(CAP_SYS_PTRACE);
    let other = Setting::read().another_id();
    if capable && other.is_err() {
        return skip(
            "needs a reader without CAP_SYS_PTRACE: this process holds it and has no other id \
             to change to",
        );
    }
    let text = in_child(|| {
        if let (true, Ok(other)) = (capable, other) {
            sys::switch_to(other)?;
            sys::clear_capability_sets()?;
        }
        let mut codes = Vec::new();
        for dumpable in [1, 0] {
            let (held_read, held_write) = sys::pipe()?;
            let (ready_read, ready_write) = sys::pipe()?;
            let target = sys::fork()?;
            if target == 0 {
                sys::close(ready_read);
                let set = prctl(libc::PR_SET_DUMPABLE, dumpable, 0);
                sys::write(ready_write, if set.is_ok() { b"y" } else { b"n" });
                sys::sleep(Duration::from_secs(30));
                sys::exit_now(0);
            }
            sys::close(ready_write);
            let set = sys::read(ready_read, 1);
            sys::close(ready_read);
            let opened = sys::code(sys::open_and_close(
                &format!("/proc/{target}/fd/{held_read}"),
                libc::O_RDONLY | libc::O_NONBLOCK,
            ));
            sys::kill(target, libc::SIGKILL);
            sys::wait(target);
            sys::close(held_read);
            sys::close(held_write);
            if set != b"y" {
                return Err(Errno(libc::EIO));
            }
            codes.push(opened.to_string());
        }
        Ok(codes.join(" "))
    })?;
    let [dumpable, undumpable] = numbers(&text, 10)?[..] else {
        return Err(Errno(libc::EIO));
    };
    Ok((
        Status::of(dumpable == 0 && undumpable == u64::from(libc::EACCES.unsigned_abs())),
        format!(
            "a pipe of a process of the same id, opened through its /proc: dumpable: errno \
             {dumpable}; not dumpable: errno {undumpable}"
        ),
    ))
}

/// A54: the exclusive lock of a file is one open's at a time, and lasts as
/// long as that open does.
///
/// One open of a scratch file takes the lock and another asks for it without
/// waiting: while the first is open, while only a copy of its descriptor is,
/// once that is closed too, while a child holds the lock through an open of
/// its own, and once the child is killed.
pub fn a54_a_files_lock_is_one_opens_and_ends_with_it() -> Verdict {
    let path = format!("{SCRATCH}/boxplan-probe-lock-{}", sys::pid());
    let text = in_child(|| {
        let again = libc::O_RDWR | libc::O_CLOEXEC;
        let first = sys::open_with_mode(&path, again | libc::O_CREAT, 0o600)?;
        let asking = sys::open(&path, again)?;
        authority_sys::lock_now(first)?;
        let mut codes = vec![code(authority_sys::lock_now(asking)).to_string()];
        let copy = authority_sys::dup(first)?;
        sys::close(first);
        codes.push(code(authority_sys::lock_now(asking)).to_string());
        sys::close(copy);
        codes.push(code(authority_sys::lock_now(asking)).to_string());
        sys::close(asking);
        let (ready_read, ready_write) = sys::pipe()?;
        // Held open here until the holder is killed. Nothing is written to
        // it, so the holder's read ends only if this process does.
        let (over_read, over_write) = sys::pipe()?;
        let holder = sys::fork()?;
        if holder == 0 {
            sys::close(ready_read);
            sys::close(over_write);
            let locked = sys::open(&path, again).and_then(authority_sys::lock_now);
            sys::write(ready_write, if locked.is_ok() { b"y" } else { b"n" });
            sys::read(over_read, 1);
            sys::exit_now(0);
        }
        sys::close(ready_write);
        sys::close(over_read);
        let locked = sys::read(ready_read, 1);
        sys::close(ready_read);
        let asking = sys::open(&path, again);
        if let Ok(asking) = asking {
            codes.push(code(authority_sys::lock_now(asking)).to_string());
        }
        sys::kill(holder, libc::SIGKILL);
        sys::wait(holder);
        sys::close(over_write);
        let asking = asking?;
        codes.push(code(authority_sys::lock_now(asking)).to_string());
        sys::close(asking);
        if locked != b"y" {
            return Err(Errno(libc::EIO));
        }
        Ok(codes.join(" "))
    });
    let _ = std::fs::remove_file(&path);
    let [open, copied, closed, childs, killed] = numbers(&text?, 10)?[..] else {
        return Err(Errno(libc::EIO));
    };
    let held = u64::from(libc::EWOULDBLOCK.unsigned_abs());
    Ok((
        Status::of(open == held && copied == held && closed == 0 && childs == held && killed == 0),
        format!(
            "another open asking for a file's lock: while the holder is open: errno {open}; \
             while only a copy of its descriptor is: errno {copied}; once that is closed: errno \
             {closed}; while a child's open holds it: errno {childs}; once the child is killed: \
             errno {killed}"
        ),
    ))
}

/// The id shown for a kernel id that a namespace does not map.
fn overflow_id(setting: &str) -> u32 {
    std::fs::read_to_string(format!("/proc/sys/kernel/{setting}"))
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(65534)
}

/// The owner of the kernel's file as a child sees it after `prepare`.
fn owner_seen_after(prepare: impl FnOnce() -> Answer<()>) -> Answer<(u32, u32)> {
    let text = in_child(|| {
        prepare()?;
        let (uid, gid) = authority_sys::owner(KERNELS_FILE)?;
        Ok(format!("{uid} {gid}"))
    })?;
    let [uid, gid] = numbers(&text, 10)?[..] else {
        return Err(Errno(libc::EIO));
    };
    Ok((
        u32::try_from(uid).map_err(|_| Errno(libc::EIO))?,
        u32::try_from(gid).map_err(|_| Errno(libc::EIO))?,
    ))
}

/// How many ids the range of A51's last form holds.
const RANGE_AROUND: u32 = 106;

/// The owner of the kernel's file as a child born in a new user namespace
/// sees it, once this process has written the namespace's maps: ids 0 to 4
/// and 6 to 105 onto a range from `base`, and id 5 onto `onto`.
fn owner_seen_with_a_range(base: u32, onto: (u32, u32)) -> Answer<(u32, u32)> {
    let text = in_child(|| {
        let (go_read, go_write) = sys::pipe()?;
        let (told_read, told_write) = sys::pipe()?;
        let born = sys::fork_into(libc::CLONE_NEWUSER)?;
        if born == 0 {
            sys::close(go_write);
            sys::close(told_read);
            sys::read(go_read, 1);
            let told = match authority_sys::owner(KERNELS_FILE) {
                Ok((uid, gid)) => format!("{uid} {gid}"),
                Err(Errno(refused)) => format!("refused {refused}"),
            };
            sys::write(told_write, told.as_bytes());
            sys::exit_now(0);
        }
        sys::close(go_read);
        sys::close(told_write);
        let lines = |onto: u32| format!("0 {base} 5\n5 {onto} 1\n6 {} 100\n", base + 6);
        let written = write_file(&format!("/proc/{born}/uid_map"), &lines(onto.0))
            .and_then(|()| write_file(&format!("/proc/{born}/gid_map"), &lines(onto.1)));
        sys::close(go_write);
        let told = String::from_utf8_lossy(&read_to_end(told_read)).into_owned();
        sys::close(told_read);
        sys::wait(born);
        written?;
        Ok(told)
    })?;
    let [uid, gid] = numbers(&text, 10)?[..] else {
        return Err(Errno(libc::EIO));
    };
    Ok((
        u32::try_from(uid).map_err(|_| Errno(libc::EIO))?,
        u32::try_from(gid).map_err(|_| Errno(libc::EIO))?,
    ))
}

/// The id of this namespace that is kernel id 0, as the owner of the
/// kernel's file shows it: `id`, or none where the file reads as the
/// overflow id and the map does not name that.
fn reading(id: u32, overflow: u32, map: &str) -> String {
    if id == overflow && !own_map_names(map, id) {
        "no id".to_owned()
    } else {
        format!("id {id}")
    }
}

/// A51: a file under `/proc/sys/kernel` belongs to kernel uid 0 and kernel
/// gid 0, and a process is shown that owner in its own namespace's ids: as
/// id 0 only where the namespace maps its id 0 onto the kernel's, as the
/// overflow id where it maps nothing onto it.
pub fn a51_a_kernel_file_is_owned_by_id_0_only_where_that_is_the_kernels_id_0() -> Verdict {
    if let Some(why) = no_user_namespace()? {
        return skip(&why);
    }
    let own = (sys::euid(), sys::egid());
    let here = authority_sys::owner(KERNELS_FILE)?;
    let overflow = (overflow_id("overflowuid"), overflow_id("overflowgid"));
    // What a namespace whose one line maps `inside` onto the ids `onto` of
    // this one shows: the file is theirs exactly when it reads as theirs
    // here.
    let wanted = |inside: u32, onto: (u32, u32)| {
        (
            if here.0 == onto.0 { inside } else { overflow.0 },
            if here.1 == onto.1 { inside } else { overflow.1 },
        )
    };
    let mut forms = vec![
        (
            "0 onto this process's ids".to_owned(),
            owner_seen_after(|| enter_namespace(0, 0))?,
            wanted(0, own),
        ),
        (
            "7 onto them".to_owned(),
            owner_seen_after(|| enter_namespace(7, 0))?,
            wanted(7, own),
        ),
        (
            "0 onto them, and below it 0 onto that".to_owned(),
            owner_seen_after(|| {
                enter_namespace(0, 0)?;
                enter_namespace(0, 0)
            })?,
            wanted(0, own),
        ),
    ];
    let setting = Setting::read();
    if let Ok(other) = setting.another_id() {
        forms.push((
            format!("0 onto id {other}"),
            owner_seen_after(|| {
                take_another_id(other)?;
                enter_namespace(0, 0)
            })?,
            wanted(0, (other, other)),
        ));
    }
    // A namespace with a range, whose id 5 is the id the file reads as
    // here: where that is an id of this namespace and this process may
    // write the range. A line onto id 0 here also needs CAP_SETFCAP.
    let named_here = here.0 != overflow.0
        && here.1 != overflow.1
        && own_map_names("uid_map", here.0)
        && own_map_names("gid_map", here.1);
    if let Ok(base) = setting.range(RANGE_AROUND)
        && named_here
        && (here.0 != 0 || holds(CAP_SETFCAP))
        && !(base..base + RANGE_AROUND).contains(&here.0)
        && !(base..base + RANGE_AROUND).contains(&here.1)
    {
        forms.push((
            format!("a range and 5 onto {}:{}", here.0, here.1),
            owner_seen_with_a_range(base, here)?,
            (5, 5),
        ));
    }
    let ok = forms.iter().all(|(_, seen, wanted)| seen == wanted);
    let shown: Vec<String> = forms
        .iter()
        .map(|(form, (uid, gid), _)| format!("{form}: {uid}:{gid}"))
        .collect();
    Ok((
        Status::of(ok),
        format!(
            "kernel uid 0 is {} here and kernel gid 0 is {}: the owner of {KERNELS_FILE} reads \
             {}:{}; in a namespace that maps {}",
            reading(here.0, overflow.0, "uid_map"),
            reading(here.1, overflow.1, "gid_map"),
            here.0,
            here.1,
            shown.join("; ")
        ),
    ))
}

/// What a write of the line `0 0 1` to a map of a new user namespace is
/// answered; `file` is `uid_map` or `gid_map`. The writer has given up
/// CAP_SETFCAP if `without`. It is the process that made the namespace,
/// writing its own map, if `from_inside`, and else that process's parent.
fn mapping_id_0(file: &str, without: bool, from_inside: bool) -> Answer<i32> {
    let text = in_child(|| {
        if without {
            give_up(CAP_SETFCAP)?;
        }
        if from_inside {
            sys::unshare(libc::CLONE_NEWUSER)?;
            let answer = write_file(&format!("/proc/self/{file}"), "0 0 1");
            return Ok(code(answer).to_string());
        }
        let (made_read, made_write) = sys::pipe()?;
        let (done_read, done_write) = sys::pipe()?;
        let maker = sys::fork()?;
        if maker == 0 {
            sys::close(made_read);
            sys::close(done_write);
            let made = sys::unshare(libc::CLONE_NEWUSER).is_ok();
            sys::write(made_write, &[u8::from(made)]);
            sys::read(done_read, 1);
            sys::exit_now(0);
        }
        sys::close(made_write);
        sys::close(done_read);
        let answer = if sys::read(made_read, 1) == [1] {
            Ok(code(write_file(&format!("/proc/{maker}/{file}"), "0 0 1")))
        } else {
            Err(Errno(libc::EIO))
        };
        sys::close(done_write);
        sys::close(made_read);
        sys::wait(maker);
        answer.map(|answer| answer.to_string())
    })?;
    text.parse().map_err(|_| Errno(libc::EIO))
}

/// A52: a uid map that maps onto id 0 of the writer's namespace needs
/// CAP_SETFCAP there, beside what any map needs; a gid map does not.
pub fn a52_mapping_the_writers_id_0_needs_cap_setfcap() -> Verdict {
    if let Some(why) = cannot_map_id_0() {
        return skip(why);
    }
    if let Some(why) = no_user_namespace()? {
        return skip(&why);
    }
    let with = mapping_id_0("uid_map", false, false)?;
    let without = mapping_id_0("uid_map", true, false)?;
    let gids = mapping_id_0("gid_map", true, false)?;
    let mut ok = with == 0 && without == libc::EPERM && gids == 0;
    let mut detail = format!(
        "the line 0 0 1 written to a child's uid map by a writer that holds CAP_SETFCAP: errno \
         {with}; by one that gave it up: errno {without}; to the gid map by that one: errno {gids}"
    );
    // The one line a process may write for itself names its own id, so it
    // covers id 0 only for a process whose uid is 0.
    if sys::euid() == 0 {
        let own_with = mapping_id_0("uid_map", false, true)?;
        let own_without = mapping_id_0("uid_map", true, true)?;
        ok &= own_with == 0 && own_without == libc::EPERM;
        detail.push_str(&format!(
            "; written by the namespace's maker to its own uid map: errno {own_with}; by a maker \
             that had given it up: errno {own_without}"
        ));
    }
    Ok((Status::of(ok), detail))
}
