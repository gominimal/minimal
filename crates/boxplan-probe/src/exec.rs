//! What an exec keeps and drops, and what a launch hands a box: A27 to A34.

use crate::exec_sys::{
    block, block_nothing, clone_into_cgroup, dup2, host_name, is_open, join_new_session_keyring,
    key_description, mark_close_on_exec_from, may_execute, open_files_limit, open_terminal,
    pidfd_open, session, set_host_name, set_open_files_limit, setns, setsid,
};
use crate::shared::{Setting, children_get_a_new_pid_namespace, errno_name, skip};
use crate::sys::{
    self, Answer, CAP_SYS_ADMIN, Errno, Status, Verdict, close_on_exec, default_action, egid,
    read_answer, receive_descriptor, send_descriptor, socket_pair, truth,
};
use std::collections::BTreeMap;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::time::Duration;

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The first file of that name on the search path that this process may
/// execute.
fn which(program: &str) -> Option<String> {
    let path = std::env::var("PATH").unwrap_or_else(|_| "/bin:/usr/bin".to_owned());
    if path.is_empty() {
        return None;
    }
    path.split(':')
        .map(|directory| {
            if directory.is_empty() || directory.ends_with('/') {
                format!("{directory}{program}")
            } else {
                format!("{directory}/{program}")
            }
        })
        .find(|name| {
            may_execute(name) && std::fs::metadata(name).is_ok_and(|found| !found.is_dir())
        })
}

/// A string as the first probe printed one inside a list.
fn quoted(value: &str) -> String {
    let quote = if value.contains('\'') && !value.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::from(quote);
    for character in value.chars() {
        match character {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if u32::from(c) < 0x20 || u32::from(c) == 0x7f => {
                out.push_str(&format!("\\x{:02x}", u32::from(c)));
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

/// A list of strings as the first probe printed one.
fn listed<S: AsRef<str>>(values: &[S]) -> String {
    let each: Vec<String> = values.iter().map(|value| quoted(value.as_ref())).collect();
    format!("[{}]", each.join(", "))
}

/// Bytes as the first probe printed them.
fn bytes_shown(value: &[u8]) -> String {
    let quote = if value.contains(&b'\'') && !value.contains(&b'"') {
        b'"'
    } else {
        b'\''
    };
    let mut out = String::from("b");
    out.push(char::from(quote));
    for byte in value {
        match *byte {
            b'\\' => out.push_str("\\\\"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            b if b == quote => {
                out.push('\\');
                out.push(char::from(b));
            }
            b if (0x20..0x7f).contains(&b) => out.push(char::from(b)),
            b => out.push_str(&format!("\\x{b:02x}")),
        }
    }
    out.push(char::from(quote));
    out
}

/// Forks; the child runs `prepare` and execs the program with its standard
/// output on a pipe. What the program printed.
fn exec_and_read(prepare: fn() -> Answer<()>, program: &str, arguments: &[&str]) -> Answer<String> {
    let (read_end, write_end) = sys::pipe()?;
    let child = sys::fork()?;
    if child == 0 {
        sys::close(read_end);
        if prepare().is_ok() && dup2(write_end, 1).is_ok() {
            sys::exec(program, arguments);
        }
        sys::exit_now(127);
    }
    sys::close(write_end);
    let mut out = Vec::new();
    loop {
        let chunk = sys::read(read_end, 65536);
        if chunk.is_empty() {
            break;
        }
        out.extend_from_slice(&chunk);
    }
    sys::close(read_end);
    sys::wait(child);
    Ok(text(&out))
}

/// A27: an ignored signal and the signal mask survive an exec.
pub fn a27_an_ignored_signal_and_the_signal_mask_survive_an_exec() -> Verdict {
    let Some(cat) = which("cat") else {
        return skip("no cat to exec");
    };

    fn inherited() -> Answer<()> {
        sys::ignore(libc::SIGPIPE);
        block(libc::SIGUSR1);
        Ok(())
    }

    fn reset() -> Answer<()> {
        inherited()?;
        block_nothing();
        default_action(libc::SIGPIPE);
        Ok(())
    }

    // Whether SIGPIPE is ignored and SIGUSR1 blocked, from a status file.
    fn sets(status: &str) -> (bool, bool) {
        let set = |name: &str| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(name))
                .and_then(|rest| u64::from_str_radix(rest.trim(), 16).ok())
                .unwrap_or(0)
        };
        (
            set("SigIgn:") & (1 << (libc::SIGPIPE - 1)) != 0,
            set("SigBlk:") & (1 << (libc::SIGUSR1 - 1)) != 0,
        )
    }

    let look = [cat.as_str(), "/proc/self/status"];
    let kept = sets(&exec_and_read(inherited, &cat, &look)?);
    let cleared = sets(&exec_and_read(reset, &cat, &look)?);
    let ok = kept == (true, true) && cleared == (false, false);
    let pair =
        |(ignored, blocked): (bool, bool)| format!("({}, {})", truth(ignored), truth(blocked));
    Ok((
        Status::of(ok),
        format!(
            "after an exec, SIGPIPE ignored and SIGUSR1 blocked: {}; after a reset before the exec: {}",
            pair(kept),
            pair(cleared)
        ),
    ))
}

/// A28: descriptors marked close-on-exec in one call are gone after the
/// exec.
pub fn a28_descriptors_marked_close_on_exec_in_one_call_are_gone_after_the_exec() -> Verdict {
    let Some(shell) = which("sh") else {
        return skip("no sh to exec");
    };
    let look = [
        shell.as_str(),
        "-c",
        "[ -e /proc/self/fd/40 ] && echo 40; [ -e /proc/self/fd/41 ] && echo 41; echo end",
    ];

    fn open_two() -> Answer<()> {
        let (read_end, write_end) = sys::pipe()?;
        dup2(read_end, 40)?;
        dup2(write_end, 41)
    }

    fn open_two_and_mark() -> Answer<()> {
        open_two()?;
        if let Err(Errno(marked)) = mark_close_on_exec_from(3) {
            sys::exit_now(100 + marked.min(27));
        }
        // Still open in this process: marked, not closed.
        is_open(40)
    }

    let words = |said: String| {
        said.split_whitespace()
            .map(str::to_owned)
            .collect::<Vec<String>>()
    };
    let kept = words(exec_and_read(open_two, &shell, &look)?);
    let gone = words(exec_and_read(open_two_and_mark, &shell, &look)?);
    if gone.is_empty() {
        return Ok((
            Status::Unsupported,
            "close_range with CLOSE_RANGE_CLOEXEC is refused (Linux 5.11 has it)".to_owned(),
        ));
    }
    let ok = kept == ["40", "41", "end"] && gone == ["end"];
    Ok((
        Status::of(ok),
        format!(
            "descriptors a program finds, unmarked: {}; marked in one call before the exec: {}",
            listed(&kept),
            listed(&gone)
        ),
    ))
}

/// A29: the first process of a pid namespace can start a session.
pub fn a29_the_first_process_of_a_pid_namespace_can_start_a_session() -> Verdict {
    let (result_read, result_write) = sys::pipe()?;
    let parent = sys::fork()?;
    if parent == 0 {
        sys::close(result_read);
        if !children_get_a_new_pid_namespace() {
            sys::exit_now(2);
        }
        if matches!(sys::fork(), Ok(0)) {
            let code = sys::code(setsid());
            let said = format!("{} {code} {}", sys::pid(), session());
            sys::write(result_write, said.as_bytes());
            sys::exit_now(0);
        }
        // Any child: there is the one.
        sys::wait(-1);
        sys::exit_now(0);
    }
    sys::close(result_write);
    if sys::exit_code(sys::wait(parent)) == 2 {
        return skip("no new pid namespace here");
    }
    let answer = text(&sys::read(result_read, 64));
    let shown = if answer.is_empty() {
        "no answer"
    } else {
        answer.as_str()
    };
    Ok((
        Status::of(answer == "1 0 1"),
        format!("pid, errno of setsid, session afterwards: {shown}"),
    ))
}

/// A30: a new session keyring needs no privilege and belongs to its maker.
pub fn a30_a_new_session_keyring_needs_no_privilege_and_belongs_to_its_maker() -> Verdict {
    if !cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) {
        return skip("no keyctl number for this machine");
    }

    // The uid that owns a keyring.
    fn owner(keyring: libc::c_long) -> Answer<u32> {
        let described = key_description(keyring)?;
        described
            .split(';')
            .nth(1)
            .and_then(|uid| uid.parse().ok())
            .ok_or(Errno(libc::EINVAL))
    }

    // The id switch is asked where this process may change to another id.
    let (made_as, other) = (sys::euid(), Setting::read().another_id().ok());
    let first = match join_new_session_keyring() {
        Err(Errno(libc::ENOSYS)) => {
            return Ok((
                Status::Unsupported,
                "this kernel has no keyrings".to_owned(),
            ));
        }
        answer => answer?,
    };
    let before = owner(first)?;
    let mut still = made_as;
    if let Some(other) = other {
        sys::switch_to(other)?;
        // The keyring made as the old id stays that id's after the switch.
        still = owner(first)?;
    }
    let second = join_new_session_keyring()?;
    let mine = owner(second)?;
    let ok = second != first && mine == sys::euid() && before == made_as && still == made_as;
    let mut detail = format!(
        "a second keyring is another one: {}; its owner is the caller: {}",
        truth(second != first),
        truth(mine == sys::euid())
    );
    if other.is_some() {
        detail.push_str(&format!(
            "; the one made as uid {made_as} is still owned by {still} after the switch to {}",
            sys::euid()
        ));
    }
    Ok((Status::of(ok), detail))
}

/// A31: a hard limit is lowered without a privilege and not raised.
pub fn a31_a_hard_limit_is_lowered_without_a_privilege_and_not_raised() -> Verdict {
    const UNLIMITED: u64 = u64::MAX;
    sys::clear_capability_sets()?;
    let (soft, hard) = open_files_limit()?;
    if hard < 64 {
        return skip(&format!("the open-files limit here is already {hard}"));
    }
    let lower = if hard != UNLIMITED { hard - 1 } else { 1 << 20 };
    let lowered = sys::code(set_open_files_limit(soft.min(lower), lower));
    let raised = sys::code(set_open_files_limit(soft.min(lower), hard));
    // The root of a new user namespace holds every capability there, and
    // still may not.
    let mut in_namespace = None;
    if sys::unshare(libc::CLONE_NEWUSER).is_ok() {
        in_namespace = Some(sys::code(set_open_files_limit(soft.min(lower), hard)));
    }
    let ok = lowered == 0
        && raised == libc::EPERM
        && in_namespace.is_none_or(|code| code == libc::EPERM);
    Ok((
        Status::of(ok),
        format!(
            "errno lowering the hard limit: {lowered}; raising it back: {raised}; \
             raising it as the root of a new user namespace: {}",
            in_namespace.map_or_else(|| "not tried".to_owned(), |code| code.to_string())
        ),
    ))
}

/// A new pseudoterminal, both ends close-on-exec: (master, slave).
fn openpty() -> Answer<(RawFd, RawFd)> {
    let (master, slave) = open_terminal()?;
    close_on_exec(master)?;
    close_on_exec(slave)?;
    Ok((master, slave))
}

/// A32: a terminal hangs up when its last master closes.
pub fn a32_a_terminal_hangs_up_when_its_last_master_closes() -> Verdict {
    let within = Duration::from_secs(2);
    let (master, slave) = openpty()?;
    let (here, there) = socket_pair()?;
    // As the launch hands it to the daemon.
    send_descriptor(here, b"p", master)?;
    sys::close(master);
    let Some(received) = receive_descriptor(there, 1, false)? else {
        return Err(Errno(libc::ENOMSG));
    };
    sys::write_answer(received, b"typed\n")?;
    let crossed = if sys::readable(slave, within) {
        read_answer(slave, 64)?
    } else {
        Vec::new()
    };
    sys::close(received);
    // The terminal's last master is closed now: a read at the slave ends,
    // at once.
    let ended = sys::readable(slave, within)
        && match read_answer(slave, 64) {
            Ok(read) => read.is_empty(),
            Err(Errno(code)) => code == libc::EIO,
        };
    sys::close(slave);
    let (master, slave) = openpty()?;
    sys::write_answer(slave, b"left\n")?;
    sys::close(slave);
    let left = read_answer(master, 64)?;
    let after_what_was_left = sys::code(read_answer(master, 64));
    sys::close(master);
    sys::close(here);
    sys::close(there);
    let ok =
        crossed == b"typed\n" && ended && left == b"left\r\n" && after_what_was_left == libc::EIO;
    Ok((
        Status::of(ok),
        format!(
            "read at the slave from the master that crossed a socket: {}; the slave's read ended once \
             that master closed: {}; a master whose slave closed read {}, then errno {after_what_was_left}",
            bytes_shown(&crossed),
            truth(ended),
            bytes_shown(&left)
        ),
    ))
}

/// This process's cgroup in the unified hierarchy, as its status file lists
/// it: one path, or none.
fn unified_cgroups() -> Answer<Vec<String>> {
    let listed = std::fs::read_to_string("/proc/self/cgroup").map_err(|why| sys::number(&why))?;
    Ok(listed
        .lines()
        .filter(|line| line.starts_with("0::"))
        .filter_map(|line| line.split_once("::"))
        .map(|(_, path)| path.trim().to_owned())
        .collect())
}

/// This process's whole cgroup file, without the space around it.
fn cgroup_file() -> String {
    std::fs::read_to_string("/proc/self/cgroup")
        .unwrap_or_default()
        .trim()
        .to_owned()
}

/// A33: a process cloned into a cgroup is born there.
pub fn a33_a_process_cloned_into_a_cgroup_is_born_there() -> Verdict {
    const ROOT: &str = "/sys/fs/cgroup";
    let ours = unified_cgroups()?;
    let Some(own) = ours.first() else {
        return Ok((
            Status::Unsupported,
            "this process is in no cgroup of the unified hierarchy".to_owned(),
        ));
    };
    let under = format!("{ROOT}{own}");
    let between = if under.ends_with('/') { "" } else { "/" };
    let group = format!("{under}{between}boxplan-axiom-{}", sys::pid());
    if let Err(why) = std::fs::create_dir(&group) {
        return skip(&format!(
            "this process may not make a cgroup under its own: {}",
            errno_name(sys::number(&why).0)
        ));
    }
    let found = born_in(&group, &ours, &format!("0::{}", &group[ROOT.len()..]));
    // The group is empty a moment after its last process is reaped.
    for _ in 0..20 {
        if std::fs::remove_dir(&group).is_ok() {
            break;
        }
        sys::sleep(Duration::from_millis(100));
    }
    found
}

fn born_in(group: &str, ours: &[String], want: &str) -> Verdict {
    let leaf = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY)
        .open(group)
        .map_err(|why| sys::number(&why))?;
    let (read_end, write_end) = sys::pipe()?;
    let child = match clone_into_cgroup(leaf.as_raw_fd()) {
        Ok(child) => child,
        Err(Errno(code)) => {
            return Ok((
                Status::Broken,
                format!(
                    "clone3 into a cgroup this process made: {}",
                    errno_name(code)
                ),
            ));
        }
    };
    if child == 0 {
        let at_birth = cgroup_file();
        let Ok((below_read, below_write)) = sys::pipe() else {
            sys::exit_now(0);
        };
        if matches!(sys::fork(), Ok(0)) {
            sys::write(below_write, cgroup_file().as_bytes());
            sys::exit_now(0);
        }
        sys::wait(-1);
        sys::close(below_write);
        let below = text(&sys::read(below_read, 4096));
        sys::write(write_end, format!("{at_birth}\n{below}").as_bytes());
        sys::exit_now(0);
    }
    sys::close(write_end);
    let said: Vec<String> = if sys::readable(read_end, Duration::from_secs(5)) {
        text(&sys::read(read_end, 8192))
            .split('\n')
            .map(str::to_owned)
            .collect()
    } else {
        Vec::new()
    };
    sys::wait(child);
    let still_ours = unified_cgroups()? == ours;
    let ok = said == [want, want] && still_ours;
    Ok((
        Status::of(ok),
        format!(
            "the clone's cgroup at its first instruction and its child's: {}; \
             the cgroup made for them: {want}; the caller stayed where it was: {}",
            listed(&said),
            truth(still_ours)
        ),
    ))
}

/// The namespaces a box has for itself: a user namespace, and a mount, pid,
/// IPC and UTS namespace that belong to it.
const OWN: libc::c_int = libc::CLONE_NEWUSER
    | libc::CLONE_NEWNS
    | libc::CLONE_NEWPID
    | libc::CLONE_NEWIPC
    | libc::CLONE_NEWUTS;

const KINDS: [&str; 6] = ["user", "mnt", "pid", "ipc", "uts", "net"];

type Namespaces = BTreeMap<&'static str, String>;

/// The namespaces of process `pid`, each as the kernel names it.
fn namespaces_of(pid: &str, kinds: &[&'static str]) -> Answer<Namespaces> {
    kinds
        .iter()
        .map(|kind| {
            let name = std::fs::read_link(format!("/proc/{pid}/ns/{kind}"))
                .map_err(|why| sys::number(&why))?;
            Ok((*kind, name.to_string_lossy().into_owned()))
        })
        .collect()
}

/// What a child of this process writes about itself: `child_says` runs in
/// the child, which writes nothing where it could not look.
fn answer_of(child_says: impl FnOnce() -> Option<String>) -> Answer<String> {
    let (said_read, said_write) = sys::pipe()?;
    let child = sys::fork()?;
    if child == 0 {
        if let Some(said) = child_says() {
            sys::write(said_write, said.as_bytes());
        }
        sys::exit_now(0);
    }
    sys::close(said_write);
    let said = if sys::readable(said_read, Duration::from_secs(10)) {
        text(&sys::read(said_read, 512))
    } else {
        String::new()
    };
    sys::close(said_read);
    sys::wait(child);
    Ok(said)
}

/// In the process that unshared: maps the caller to the root of the new
/// user namespace, starts the box's first process and tells its pid.
fn start_the_first_process(uid: u32, gid: u32, told_write: RawFd, hold_read: RawFd) -> Answer<()> {
    let lines = [
        ("uid_map", format!("0 {uid} 1")),
        ("setgroups", "deny".to_owned()),
        ("gid_map", format!("0 {gid} 1")),
    ];
    for (name, line) in lines {
        std::fs::write(format!("/proc/self/{name}"), line).map_err(|why| sys::number(&why))?;
    }
    let (ready_read, ready_write) = sys::pipe()?;
    let first = sys::fork()?;
    if first == 0 {
        // In the UTS namespace the unshare made, not the host's.
        if let Err(Errno(code)) = set_host_name("boxplan-a34") {
            sys::write(told_write, format!("setup {code}").as_bytes());
            sys::exit_now(0);
        }
        sys::write(ready_write, b"r");
        sys::read(hold_read, 1);
        sys::exit_now(0);
    }
    sys::close(ready_write);
    sys::read(ready_read, 1);
    sys::write(told_write, format!("first {first}").as_bytes());
    sys::wait(first);
    Ok(())
}

/// Whether this process holds `CAP_SYS_ADMIN` in the user namespace that
/// owns its network namespace: it is in that user namespace and holds the
/// capability.
fn holds_the_capability_over_its_network() -> bool {
    sys::holds(CAP_SYS_ADMIN) && sys::own_user_namespace_owns("net")
}

/// In a child: one call the kernel refuses. The kernel checks the
/// namespaces in a fixed order and this call names one it refuses after
/// others it accepts. For a caller without the capability over the host's
/// network: that network, which the box's user namespace does not own,
/// after the box's own five. A caller that holds it is refused nothing for
/// want of a capability, so: the time namespace, which a process with a
/// second thread may not enter, after the box's IPC and UTS.
fn a_call_the_kernel_refuses(the_box: RawFd, ours: &Namespaces, host: &str) -> Option<String> {
    let named = if holds_the_capability_over_its_network() {
        // No call without the second thread.
        std::thread::Builder::new()
            .spawn(|| sys::sleep(Duration::from_secs(5)))
            .ok()?;
        libc::CLONE_NEWUTS | libc::CLONE_NEWIPC | libc::CLONE_NEWTIME
    } else {
        OWN | libc::CLONE_NEWNET
    };
    let refused = sys::code(setns(the_box, named));
    let untouched = namespaces_of("self", &KINDS).ok()? == *ours && host_name().ok()? == host;
    Some(format!("{refused} {}", i32::from(untouched)))
}

/// In a child: the call a joiner makes, and where it and its next child are
/// afterwards.
fn the_call_a_joiner_makes(
    the_box: RawFd,
    in_box: &Namespaces,
    ours: &Namespaces,
) -> Option<String> {
    if let Err(Errno(entered)) = setns(the_box, OWN) {
        return Some(format!("{entered} 0 0 0 -"));
    }
    let kinds = [
        "user",
        "mnt",
        "pid",
        "ipc",
        "uts",
        "net",
        "pid_for_children",
    ];
    let mine = namespaces_of("self", &kinds).ok()?;
    let born = answer_of(|| {
        let pid = std::fs::read_link("/proc/self/ns/pid").ok()?;
        Some(format!("{} {}", pid.to_string_lossy(), sys::parent()))
    })
    .ok()?;
    let in_the_box = ["user", "mnt", "ipc", "uts"]
        .iter()
        .all(|kind| mine[kind] == in_box[kind]);
    let stayed = mine["pid"] == ours["pid"] && mine["net"] == ours["net"];
    let children =
        mine["pid_for_children"] == in_box["pid"] && born == format!("{} 0", in_box["pid"]);
    Some(format!(
        "0 {} {} {} {}",
        i32::from(in_the_box),
        i32::from(stayed),
        i32::from(children),
        host_name().ok()?
    ))
}

/// What the probe saw of the box.
struct Seen {
    in_box: Namespaces,
    ours: Namespaces,
    refusal: Vec<String>,
    entry: Vec<String>,
}

/// Reads the pid of the box's first process, then has one child make the
/// refused call and another the entering one. An `Err` inside is why there
/// was no box.
fn calls_into_the_box(told_read: RawFd, host: &str) -> Answer<Result<Seen, String>> {
    let told = if sys::readable(told_read, Duration::from_secs(10)) {
        text(&sys::read(told_read, 64))
    } else {
        String::new()
    };
    let told: Vec<&str> = told.split_whitespace().collect();
    let first = match told.as_slice() {
        ["first", pid] => pid.parse::<libc::pid_t>().ok().filter(|pid| *pid > 0),
        _ => None,
    };
    let Some(first) = first else {
        return Ok(Err(format!(
            "this process could not make a box of namespaces to enter: {}",
            if told.is_empty() {
                "no answer".to_owned()
            } else {
                told.join(" ")
            }
        )));
    };
    let in_box = namespaces_of(&first.to_string(), &KINDS)?;
    let ours = namespaces_of("self", &KINDS)?;
    let the_box = pidfd_open(first)?;
    let words = |said: String| {
        said.split_whitespace()
            .map(str::to_owned)
            .collect::<Vec<String>>()
    };
    let refusal = words(answer_of(|| {
        a_call_the_kernel_refuses(the_box, &ours, host)
    })?);
    let entry = words(answer_of(|| {
        the_call_a_joiner_makes(the_box, &in_box, &ours)
    })?);
    sys::close(the_box);
    Ok(Ok(Seen {
        in_box,
        ours,
        refusal,
        entry,
    }))
}

/// A34: one setns enters every namespace of a box, or none.
pub fn a34_one_setns_enters_every_namespace_of_a_box_or_none() -> Verdict {
    // A box as a daemon makes one: a user namespace of its own, and a
    // mount, pid, IPC and UTS namespace that belong to it. It is on the
    // host's network, as a box with no network of its own is.
    let host = host_name()?;
    let (told_read, told_write) = sys::pipe()?;
    let (hold_read, hold_write) = sys::pipe()?;
    let maker = sys::fork()?;
    if maker == 0 {
        sys::close(told_read);
        sys::close(hold_write);
        let (uid, gid) = (sys::euid(), egid());
        if let Err(Errno(code)) = sys::unshare(OWN) {
            sys::write(told_write, format!("unshare {code}").as_bytes());
            sys::exit_now(0);
        }
        if let Err(Errno(code)) = start_the_first_process(uid, gid, told_write, hold_read) {
            sys::write(told_write, format!("setup {code}").as_bytes());
        }
        sys::exit_now(0);
    }
    sys::close(told_write);
    sys::close(hold_read);
    let seen = calls_into_the_box(told_read, &host);
    sys::close(hold_write);
    sys::wait(maker);
    let Seen {
        in_box,
        ours,
        refusal,
        entry,
    } = match seen? {
        Ok(seen) => seen,
        Err(why) => return skip(&why),
    };
    let apart = in_box["net"] == ours["net"]
        && ["user", "mnt", "pid", "ipc", "uts"]
            .iter()
            .all(|kind| in_box[kind] != ours[kind]);
    if refusal.len() != 2 || entry.len() != 5 {
        return Ok((
            Status::Broken,
            format!(
                "the refused call said {}, the entering one {}",
                listed(&refusal),
                listed(&entry)
            ),
        ));
    }
    let over_the_network = holds_the_capability_over_its_network();
    let want = if over_the_network {
        libc::EUSERS
    } else {
        libc::EPERM
    };
    let ok = apart
        && refusal == [want.to_string().as_str(), "1"]
        && entry == ["0", "1", "1", "1", "boxplan-a34"];
    let what = if over_the_network {
        "the box's IPC and UTS and the time namespace, from a process with two threads"
    } else {
        "the box's own five and the host's network, which the box's user namespace does not own"
    };
    Ok((
        Status::of(ok),
        format!(
            "the box has its own user, mount, pid, IPC and UTS namespaces and the host's network: {}; one call \
             naming {what}: errno {}, the caller still in every namespace of its own: {}; \
             one call naming the box's own five: errno {}, the caller in the box's user, mount, IPC and UTS \
             namespaces: {} (host name read there: {}), still in its own pid namespace and \
             network: {}; its next child born in the box's pid namespace, with no parent in its \
             sight: {}",
            truth(apart),
            refusal[0],
            truth(refusal[1] == "1"),
            entry[0],
            truth(entry[1] == "1"),
            entry[4],
            truth(entry[2] == "1"),
            truth(entry[3] == "1")
        ),
    ))
}
