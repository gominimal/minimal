//! Sockets, signal actions, a box's terminal, supplementary groups and the
//! drop's starting state: A35 to A43.

use crate::groups_sys::{self, Action};
use crate::shared::{RANGE_IDS, Setting, skip, write_file};
use crate::sys::{
    self, AT_EMPTY_PATH, AT_RECURSIVE, Answer, CAP_SETFCAP, CAP_SYS_ADMIN, Errno,
    MOVE_MOUNT_F_EMPTY_PATH, MOVE_MOUNT_T_EMPTY_PATH, OPEN_TREE_CLOEXEC, OPEN_TREE_CLONE, Status,
    Verdict, code, pdeathsig, prctl, status_field, truth,
};
use std::os::fd::RawFd;
use std::os::unix::fs::MetadataExt;
use std::time::{Duration, Instant};

const LAST_SIGNAL: libc::c_int = 64;
const IFF_UP: u16 = 1;

/// What a child said that the probe cannot read: no verdict on the kernel.
fn unreadable(said: &str) -> Verdict {
    skip(&format!(
        "probe error: a child of the probe reported {said:?}"
    ))
}

/// Bytes as the first probe printed them.
fn bytes_repr(bytes: &[u8]) -> String {
    let quote = if bytes.contains(&b'\'') && !bytes.contains(&b'"') {
        '"'
    } else {
        '\''
    };
    let mut shown = format!("b{quote}");
    for byte in bytes {
        match byte {
            b'\\' => shown.push_str("\\\\"),
            b'\t' => shown.push_str("\\t"),
            b'\n' => shown.push_str("\\n"),
            b'\r' => shown.push_str("\\r"),
            _ if char::from(*byte) == quote => {
                shown.push('\\');
                shown.push(quote);
            }
            0x20..=0x7e => shown.push(char::from(*byte)),
            _ => shown.push_str(&format!("\\x{byte:02x}")),
        }
    }
    shown.push(quote);
    shown
}

/// A list of words as the first probe printed one.
fn words_repr(words: &[&str]) -> String {
    let one = |word: &&str| {
        let quote = if word.contains('\'') && !word.contains('"') {
            '"'
        } else {
            '\''
        };
        let mut shown = String::from(quote);
        for character in word.chars() {
            match character {
                '\\' => shown.push_str("\\\\"),
                _ if character == quote => {
                    shown.push('\\');
                    shown.push(quote);
                }
                _ if character.is_ascii_control() => {
                    shown.push_str(&format!("\\x{:02x}", u32::from(character)));
                }
                _ => shown.push(character),
            }
        }
        shown.push(quote);
        shown
    };
    format!("[{}]", words.iter().map(one).collect::<Vec<_>>().join(", "))
}

/// An error number as the first probe printed one a child failed with.
fn error_repr(Errno(code): Errno) -> String {
    let class = match code {
        libc::EAGAIN | libc::EALREADY | libc::EINPROGRESS => "BlockingIOError",
        libc::ECHILD => "ChildProcessError",
        libc::EPIPE | libc::ESHUTDOWN => "BrokenPipeError",
        libc::ECONNABORTED => "ConnectionAbortedError",
        libc::ECONNREFUSED => "ConnectionRefusedError",
        libc::ECONNRESET => "ConnectionResetError",
        libc::EEXIST => "FileExistsError",
        libc::ENOENT => "FileNotFoundError",
        libc::EISDIR => "IsADirectoryError",
        libc::ENOTDIR => "NotADirectoryError",
        libc::EINTR => "InterruptedError",
        libc::EACCES | libc::EPERM => "PermissionError",
        libc::ESRCH => "ProcessLookupError",
        libc::ETIMEDOUT => "TimeoutError",
        _ => "OSError",
    };
    let full = std::io::Error::from_raw_os_error(code).to_string();
    let message = full
        .strip_suffix(&format!(" (os error {code})"))
        .unwrap_or(&full);
    format!("{class}({code}, '{message}')")
}

/// The name of an error number, for the ones every Linux numbers alike;
/// the number itself for any other.
fn error_name(code: i32) -> String {
    const NAMES: [&str; 34] = [
        "EPERM", "ENOENT", "ESRCH", "EINTR", "EIO", "ENXIO", "E2BIG", "ENOEXEC", "EBADF", "ECHILD",
        "EAGAIN", "ENOMEM", "EACCES", "EFAULT", "ENOTBLK", "EBUSY", "EEXIST", "EXDEV", "ENODEV",
        "ENOTDIR", "EISDIR", "EINVAL", "ENFILE", "EMFILE", "ENOTTY", "ETXTBSY", "EFBIG", "ENOSPC",
        "ESPIPE", "EROFS", "EMLINK", "EPIPE", "EDOM", "ERANGE",
    ];
    usize::try_from(code)
        .ok()
        .and_then(|number| number.checked_sub(1))
        .and_then(|index| NAMES.get(index))
        .map_or_else(|| code.to_string(), |name| (*name).to_owned())
}

/// Everything a descriptor gives until its end.
fn read_to_end(fd: RawFd) -> Answer<Vec<u8>> {
    let mut text = Vec::new();
    loop {
        let chunk = sys::read_answer(fd, 4096)?;
        if chunk.is_empty() {
            return Ok(text);
        }
        text.extend_from_slice(&chunk);
    }
}

/// Whether the other end of the socket goes away within `within`: a read
/// that answers with an error is the probe's error, not an end.
fn closed_within_answer(fd: RawFd, within: Duration) -> Answer<bool> {
    let deadline = Instant::now() + within;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(false);
        }
        if sys::readable(fd, left) && sys::read_answer(fd, 4096)?.is_empty() {
            return Ok(true);
        }
    }
}

/// The exit status a wait read, or -1 for a process a signal ended.
fn exit_status(status: i32) -> i32 {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else {
        -1
    }
}

/// A35: a socket pair ends when its other end closes, and keeps what was
/// sent.
pub fn a35_a_socket_pair_ends_when_its_other_end_closes_and_keeps_what_was_sent() -> Verdict {
    // What an end sent before its holder died is read first, without
    // waiting; then end-of-file.
    let (here, there) = sys::socket_pair()?;
    let child = sys::fork()?;
    if child == 0 {
        sys::close(here);
        groups_sys::send(there, b"record", 0)?;
        sys::exit_now(0);
    }
    sys::close(there);
    groups_sys::wait_with(child, 0)?;
    let both = groups_sys::receive(here, 64, libc::MSG_DONTWAIT).and_then(|kept| {
        let next = groups_sys::receive(here, 64, libc::MSG_DONTWAIT)?;
        Ok((kept, next.is_empty()))
    });
    let (kept, then_ended) = match both {
        Ok(found) => found,
        Err(Errno(libc::EAGAIN | libc::EALREADY | libc::EINPROGRESS)) => (Vec::new(), false),
        Err(why) => return Err(why),
    };
    sys::close(here);
    // The other end's last descriptor closes on an exec (it is
    // close-on-exec) and on death.
    let mut outcomes = [false; 2];
    for (slot, how) in outcomes.iter_mut().zip(["exec", "death"]) {
        let (here, there) = sys::socket_pair()?;
        let child = sys::fork()?;
        if child == 0 {
            sys::close(here);
            if how == "exec" {
                return Err(sys::exec("/bin/sleep", &["sleep", "2"]));
            }
            sys::exit_now(0);
        }
        sys::close(there);
        *slot = closed_within_answer(here, Duration::from_millis(1500))?;
        sys::close(here);
        match sys::kill_answer(child, libc::SIGKILL) {
            Ok(()) | Err(Errno(libc::ESRCH)) => {}
            Err(why) => return Err(why),
        }
        groups_sys::wait_with(child, 0)?;
    }
    // A send to an end nobody holds: EPIPE, and with MSG_NOSIGNAL no
    // signal, in a process that would die of one.
    let (here, there) = sys::socket_pair()?;
    sys::close(there);
    let child = sys::fork()?;
    if child == 0 {
        sys::default_action(libc::SIGPIPE);
        let refused = code(groups_sys::send(here, b"x", libc::MSG_NOSIGNAL));
        sys::exit_now(if refused == libc::EPIPE { 0 } else { 1 });
    }
    let (_, status) = groups_sys::wait_with(child, 0)?;
    sys::close(here);
    let no_signal = libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0;
    let ok = kept == b"record" && then_ended && outcomes == [true, true] && no_signal;
    Ok((
        Status::of(ok),
        format!(
            "read after the sender's death: {}, then end-of-file: {}; end-of-file on exec={} on death={}; \
             a send with MSG_NOSIGNAL to an end nobody holds failed with EPIPE and raised no signal: {}",
            bytes_repr(&kept),
            truth(then_ended),
            truth(outcomes[0]),
            truth(outcomes[1]),
            truth(no_signal)
        ),
    ))
}

/// rt_sigaction(2) itself, with no flags and an empty mask: 0, or the error
/// number.
fn set_action_code(number: libc::c_int, action: Action) -> i32 {
    code(groups_sys::set_action(number, action))
}

/// The pending, blocked, ignored and caught sets of a process.
struct SignalSets {
    pending: u64,
    shared_pending: u64,
    blocked: u64,
    ignored: u64,
    caught: u64,
}

/// The signal sets of a process, from its status file.
fn signal_sets(pid: &str) -> Answer<SignalSets> {
    let status =
        std::fs::read_to_string(format!("/proc/{pid}/status")).map_err(|why| sys::number(&why))?;
    // A status file without one of them is none this probe can read.
    let set = |name: &str| -> Answer<u64> {
        status
            .lines()
            .filter_map(|line| line.split_once(':'))
            .rfind(|(found, _)| *found == name)
            .and_then(|(_, value)| u64::from_str_radix(value.trim(), 16).ok())
            .ok_or(Errno(libc::ENODATA))
    };
    Ok(SignalSets {
        pending: set("SigPnd")?,
        shared_pending: set("ShdPnd")?,
        blocked: set("SigBlk")?,
        ignored: set("SigIgn")?,
        caught: set("SigCgt")?,
    })
}

/// A36: an ignored signal is dropped, and ignoring the child signal loses
/// the child.
pub fn a36_an_ignored_signal_is_dropped_and_ignoring_sigchld_loses_the_child() -> Verdict {
    let (_, machine) = sys::kernel();
    if machine != "x86_64" && machine != "aarch64" {
        return skip(&format!("no rt_sigaction number for {machine}"));
    }
    // What stays at its default: the child signal, and the faults a process
    // raises against itself.
    let kept = [
        libc::SIGCHLD,
        libc::SIGSEGV,
        libc::SIGBUS,
        libc::SIGFPE,
        libc::SIGILL,
        libc::SIGSYS,
        libc::SIGABRT,
        libc::SIGTRAP,
    ];
    let fixed = [(libc::SIGKILL, libc::EINVAL), (libc::SIGSTOP, libc::EINVAL)];
    let is_fixed = |number: libc::c_int| fixed.iter().any(|(signal, _)| *signal == number);
    let wanted: u64 = (1..=LAST_SIGNAL)
        .filter(|number| !kept.contains(number) && !is_fixed(*number))
        .map(|number| 1_u64 << (number - 1))
        .sum();
    let (report_read, report_write) = sys::pipe()?;
    let (hold_read, hold_write) = sys::pipe()?;
    let ignorer = sys::fork()?;
    if ignorer == 0 {
        sys::close(report_read);
        sys::close(hold_write);
        let mut refused = Vec::new();
        for number in 1..=LAST_SIGNAL {
            let action = if kept.contains(&number) {
                Action::Default
            } else {
                Action::Ignore
            };
            let failed = set_action_code(number, action);
            if failed != 0 {
                refused.push((number, failed));
            }
        }
        let mine = signal_sets("self")?;
        // A child of this process: its actions at birth, and its end as a
        // wait reads it.
        let (born_read, born_write) = sys::pipe()?;
        let child = sys::fork()?;
        if child == 0 {
            let said = format!(
                "{:x} {:x}",
                signal_sets("self")?.ignored,
                signal_sets("self")?.caught
            );
            sys::write_answer(born_write, said.as_bytes())?;
            sys::exit_now(7);
        }
        sys::close(born_write);
        let born = String::from_utf8_lossy(&sys::read_answer(born_read, 64)?).into_owned();
        let (_, status) = groups_sys::wait_with(child, 0)?;
        let waited = exit_status(status);
        let said = format!(
            "{} {:x} {:x} {:x} {born} {waited}",
            truth(refused == fixed),
            mine.ignored,
            mine.caught,
            mine.blocked
        );
        sys::write_answer(report_write, said.as_bytes())?;
        sys::read_answer(hold_read, 1)?;
        sys::exit_now(0);
    }
    sys::close(report_write);
    sys::close(hold_read);
    let report = String::from_utf8_lossy(&sys::read_answer(report_read, 256)?).into_owned();
    let fields: Vec<&str> = report.split_whitespace().collect();
    sys::close(report_read);
    let mut sent = 0;
    for number in 1..=LAST_SIGNAL {
        if !kept.contains(&number) && !is_fixed(number) {
            sys::kill_answer(ignorer, number)?;
            sent += 1;
        }
    }
    sys::sleep(Duration::from_millis(200));
    let (gone, _) = groups_sys::wait_with(ignorer, libc::WNOHANG | libc::WUNTRACED)?;
    let stat = std::fs::read_to_string(format!("/proc/{ignorer}/stat"))
        .map_err(|why| sys::number(&why))?;
    let Some(state) = stat
        .rsplit_once(')')
        .and_then(|(_, rest)| rest.split_whitespace().next())
        .map(str::to_owned)
    else {
        return unreadable(&stat);
    };
    let after = signal_sets(&ignorer.to_string())?;
    let pending = after.pending | after.shared_pending;
    sys::kill_answer(ignorer, libc::SIGKILL)?;
    let (_, status) = groups_sys::wait_with(ignorer, 0)?;
    let killed = libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGKILL;
    sys::close(hold_write);
    // A process that ignores the child signal is not told how its child
    // ended.
    let orphaner = sys::fork()?;
    if orphaner == 0 {
        set_action_code(libc::SIGCHLD, Action::Ignore);
        let child = sys::fork()?;
        if child == 0 {
            sys::exit_now(7);
        }
        sys::exit_now(code(groups_sys::wait_with(child, 0)));
    }
    let (_, status) = groups_sys::wait_with(orphaner, 0)?;
    let lost = exit_status(status);
    if fields.len() != 7 {
        return Ok((
            Status::Broken,
            format!("the ignoring process reported {}", words_repr(&fields)),
        ));
    }
    let only_fixed_refused = fields[0] == "True";
    let hex = |field: &str| u64::from_str_radix(field, 16).ok();
    let (
        Some(ignored),
        Some(caught),
        Some(blocked),
        Some(born_ignored),
        Some(born_caught),
        Ok(waited),
    ) = (
        hex(fields[1]),
        hex(fields[2]),
        hex(fields[3]),
        hex(fields[4]),
        hex(fields[5]),
        fields[6].parse::<i32>(),
    )
    else {
        return unreadable(&report);
    };
    let ok = only_fixed_refused
        && ignored == wanted
        && caught == 0
        && born_ignored == ignored
        && born_caught == 0
        && waited == 7
        && gone == 0
        && state != "T"
        && pending == 0
        && killed
        && lost == libc::ECHILD;
    Ok((
        Status::of(ok),
        format!(
            "only SIGKILL and SIGSTOP refused (EINVAL): {}; ignored {ignored:#x} of {wanted:#x}, \
             caught {caught:#x}, blocked {blocked:#x}; a child is born with ignored {born_ignored:#x}, caught \
             {born_caught:#x}; after {sent} signals: ended={} state={state} pending={pending:#x}; a wait \
             under the default child signal read exit {waited}; under an ignored one it failed with \
             {}; SIGKILL ended it: {}",
            truth(only_fixed_refused),
            truth(gone != 0),
            error_name(lost),
            truth(killed)
        ),
    ))
}

/// A37: a terminal made outside, as the daemon makes a box's. Inside a new
/// user and mount namespace its slave's path, opened again, is the slave
/// the daemon holds: the same device and inode. A bind cloned from it and
/// attached at a file of a tmpfs made there shows, under the new name, the
/// slave's device, inode and device number, and opens as that terminal:
/// what is written there is read at the master.
pub fn a37_a_terminal_bound_by_its_path_in_a_new_namespace_is_the_same_terminal() -> Verdict {
    if let Some(why) = crate::shared::cannot_map_its_own_uid() {
        return skip(why);
    }
    let (uid, gid) = (sys::euid(), sys::egid());
    let (master, slave) = groups_sys::open_pty()?;
    let path = groups_sys::terminal_name(slave)?;
    let identity = groups_sys::identity(slave)?;
    if let Err(Errno(code)) = sys::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) {
        return skip(&format!("no user namespace: errno {code}"));
    }
    write_file("/proc/self/setgroups", "deny")?;
    write_file("/proc/self/uid_map", &format!("0 {uid} 1"))?;
    write_file("/proc/self/gid_map", &format!("0 {gid} 1"))?;
    // Recursively private; what it answers is not read.
    let _ = sys::mount("none", "/", None, libc::MS_REC | libc::MS_PRIVATE);
    let here = sys::open_with_mode(&path, libc::O_PATH | libc::O_NOFOLLOW, 0)?;
    let found = groups_sys::identity(here)?;
    let same = (found.device, found.inode) == (identity.device, identity.inode);
    let clone = sys::open_tree(
        here,
        "",
        OPEN_TREE_CLONE | AT_EMPTY_PATH | AT_RECURSIVE | OPEN_TREE_CLOEXEC,
    )?;
    let context = sys::fsopen("tmpfs", 1)?;
    sys::fsconfig_string(context, "mode", "0755")?;
    sys::fsconfig_create(context)?;
    let directory = sys::fsmount(context, 1, 0)?;
    // Onto a directory that exists; the mount shows in this namespace alone.
    sys::move_mount(
        directory,
        "",
        libc::AT_FDCWD,
        "/mnt",
        MOVE_MOUNT_F_EMPTY_PATH,
    )?;
    let made = sys::open_with_mode(
        "/mnt/console",
        libc::O_WRONLY | libc::O_CREAT | libc::O_NOFOLLOW,
        0o644,
    )?;
    sys::close(made);
    let target = sys::open_with_mode("/mnt/console", libc::O_PATH | libc::O_NOFOLLOW, 0)?;
    let attached = code(sys::move_mount(
        clone,
        "",
        target,
        "",
        MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH,
    ));
    let named = std::fs::metadata("/mnt/console").map_err(|why| sys::number(&why))?;
    let shown = (named.dev(), named.ino(), named.rdev())
        == (identity.device, identity.inode, identity.number);
    let console = sys::open_with_mode("/mnt/console", libc::O_RDWR | libc::O_NOCTTY, 0)?;
    sys::write_answer(console, b"typed\n")?;
    let crossed = if sys::readable(master, Duration::from_secs(2)) {
        sys::read_answer(master, 64)?
    } else {
        Vec::new()
    };
    let ok = same && attached == 0 && shown && crossed == b"typed\r\n";
    Ok((
        Status::of(ok),
        format!(
            "the slave's path opened again here is the slave: {}; the bind attached: errno {attached}; \
             the new name shows the slave's device, inode and number: {}; written there, read at the \
             master: {}",
            truth(same),
            truth(shown),
            bytes_repr(&crossed)
        ),
    ))
}

/// A gid the probe's user is given as a supplementary group and nothing
/// else holds.
const HELD_GROUP: u32 = 54321;

/// Runs `work` in a child and returns the text it reports, so the
/// credentials it gives up end with it.
fn in_child(work: impl FnOnce() -> Answer<String>) -> Answer<String> {
    let (read_end, write_end) = sys::pipe()?;
    let child = sys::fork()?;
    if child == 0 {
        sys::close(read_end);
        // The child reports any failure as text.
        let text = work().unwrap_or_else(|why| format!("failed: {}", error_repr(why)));
        sys::write(write_end, text.as_bytes());
        sys::exit_now(0);
    }
    sys::close(write_end);
    let text = read_to_end(read_end)?;
    sys::close(read_end);
    sys::wait(child);
    Ok(String::from_utf8_lossy(&text).into_owned())
}

/// What a child told, or that it told nothing.
fn said(told: &[&str]) -> String {
    if told.is_empty() {
        "no answer".to_owned()
    } else {
        told.join(" ")
    }
}

/// Devices that opening read-only and closing changes nothing on. Others
/// do: opening cpu_dma_latency holds a latency request while it is open,
/// and opening a watchdog starts it.
const QUIET_DEVICES: [&str; 7] = ["tpmrm", "tpm", "kvm", "sd", "nvme", "vd", "sr"];

/// A device that root owns and only one of this user's supplementary groups
/// may open for reading: the case A38 is about, on a device already on the
/// machine. Only a device in `QUIET_DEVICES` is chosen.
fn group_only_device() -> Answer<Option<(String, u32)>> {
    let own = sys::egid();
    let held: Vec<u32> = groups_sys::groups()?
        .into_iter()
        .filter(|group| *group != own)
        .collect();
    let quiet = |name: &str| {
        QUIET_DEVICES
            .iter()
            .position(|prefix| name.starts_with(prefix))
    };
    let mut names: Vec<(usize, String)> = std::fs::read_dir("/dev")
        .map_err(|why| sys::number(&why))?
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter_map(|name| quiet(&name).map(|index| (index, name)))
        .collect();
    names.sort();
    for (_, name) in names {
        let path = format!("/dev/{name}");
        let Ok(info) = std::fs::metadata(&path) else {
            continue;
        };
        if !(stat_is_char_device(info.mode()) || stat_is_block_device(info.mode())) {
            continue;
        }
        if info.uid() != 0 || !held.contains(&info.gid()) {
            continue;
        }
        if info.mode() & 0o040 != 0 && info.mode() & 0o004 == 0 {
            return Ok(Some((path, info.gid())));
        }
    }
    Ok(None)
}

fn stat_is_char_device(mode: u32) -> bool {
    (mode & 0o170_000) == 0o020_000
}

fn stat_is_block_device(mode: u32) -> bool {
    (mode & 0o170_000) == 0o060_000
}

/// Whether every supplementary group the map does not name shows as the
/// overflow gid (one the map names shows as its id inside), and at least
/// one does.
fn unmapped_groups_show_as(shown: &str, mapped: &str, overflow: &str) -> bool {
    let mut unmapped = shown
        .split_whitespace()
        .filter(|value| *value != mapped)
        .peekable();
    unmapped.peek().is_some() && unmapped.all(|value| value == overflow)
}

/// What a self-mapped child reports once it has asked everything.
fn self_mapped_report(
    outside: i32,
    refused: i32,
    inside: i32,
    shown: &str,
    overflow: &str,
) -> String {
    let groups = if unmapped_groups_show_as(shown, "1000", overflow) {
        "overflow".to_owned()
    } else if shown.is_empty() {
        "-".to_owned()
    } else {
        shown.replace(' ', ",")
    };
    format!("ok {outside} {refused} {inside} {groups}")
}

/// Makes this process's user namespace and writes its one-line maps, with
/// setgroups denied. Why not, as the child reports it, if the kernel
/// refused the namespace.
fn self_map(uid: u32, gid: u32) -> Answer<Result<(), i32>> {
    if let Err(Errno(code)) = sys::unshare(libc::CLONE_NEWUSER) {
        return Ok(Err(code));
    }
    for (name, line) in [
        ("uid_map", format!("1000 {uid} 1")),
        ("setgroups", "deny".to_owned()),
        ("gid_map", format!("1000 {gid} 1")),
    ] {
        write_file(&format!("/proc/self/{name}"), &line)?;
    }
    Ok(Ok(()))
}

/// The four answers of a self-mapped child, read back.
struct SelfMapped {
    outside: i32,
    refused: i32,
    inside: i32,
    shown: String,
}

impl SelfMapped {
    fn read(told: &[&str]) -> Option<Self> {
        Some(Self {
            outside: told.get(1)?.parse().ok()?,
            refused: told.get(2)?.parse().ok()?,
            inside: told.get(3)?.parse().ok()?,
            shown: (*told.get(4)?).to_owned(),
        })
    }

    fn ok(&self) -> bool {
        self.outside == 0
            && self.refused == libc::EPERM
            && self.inside == 0
            && self.shown == "overflow"
    }

    /// True, or the groups that were shown.
    fn overflowed(&self) -> &str {
        if self.shown == "overflow" {
            "True"
        } else {
            &self.shown
        }
    }
}

/// A38 with the groups this process already holds, where it cannot give
/// itself one: through a device only one of them may open.
fn a38_with_the_groups_it_holds(overflow: &str, why_not_its_own: &str) -> Verdict {
    let Some((path, group)) = group_only_device()? else {
        return skip(&format!(
            "no device here that only one of this process's groups may open; a file and a group \
             of the probe's own: {why_not_its_own}"
        ));
    };
    let flags = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;
    let as_the_daemons_user = || -> Answer<String> {
        let outside = code(sys::open_and_close(&path, flags));
        let (uid, gid) = (sys::euid(), sys::egid());
        if let Err(refusal) = self_map(uid, gid)? {
            return Ok(format!("unshare {refusal}"));
        }
        let refused = code(sys::setgroups(&[]));
        let shown = status_field("Groups");
        let inside = code(sys::open_and_close(&path, flags));
        Ok(self_mapped_report(
            outside, refused, inside, &shown, overflow,
        ))
    };
    let text = in_child(as_the_daemons_user)?;
    let told: Vec<&str> = text.split_whitespace().collect();
    if told.first() != Some(&"ok") {
        return skip(&format!(
            "this kernel would not make the namespace for a user: {}",
            said(&told)
        ));
    }
    let Some(found) = SelfMapped::read(&told) else {
        return unreadable(&text);
    };
    let SelfMapped {
        outside,
        refused,
        inside,
        ..
    } = found;
    Ok((
        Status::of(found.ok()),
        format!(
            "with a group this process holds and {path} (root, group {group}, no access for others): opened outside: \
             errno {outside}; inside, setgroups([]): errno {refused}; every group the map does not name shown \
             as the overflow gid {overflow}: {}; opened inside: errno {inside}",
            found.overflowed()
        ),
    ))
}

/// A38: a daemon's user holds a group; a self-mapped box is a user
/// namespace with one map line and setgroups denied. Inside, clearing the
/// groups is refused, they show as the overflow gid, and the kernel still
/// grants what the group grants: a file only that group may read opens.
/// The probe gives a second id a group and a file of its own where this
/// process may change ids and set groups; else it asks with the groups the
/// process holds.
pub fn a38_a_self_mapped_namespace_keeps_the_groups_it_cannot_clear() -> Verdict {
    let overflow = std::fs::read_to_string("/proc/sys/kernel/overflowgid")
        .map_err(|why| sys::number(&why))?
        .trim()
        .to_owned();
    let setting = Setting::read();
    let other = match setting.another_id() {
        Ok(_) if !setting.groups_may_be_cleared => {
            return a38_with_the_groups_it_holds(
                &overflow,
                "needs setgroups to read allow in this process's user namespace",
            );
        }
        Ok(_)
            if !setting
                .gids
                .iter()
                .any(|extent| extent.holds(HELD_GROUP, 1)) =>
        {
            return a38_with_the_groups_it_holds(
                &overflow,
                &format!("needs gid {HELD_GROUP} in this process's own gid map"),
            );
        }
        Ok(other) => other,
        Err(why) => return a38_with_the_groups_it_holds(&overflow, &why),
    };
    let directory = groups_sys::temporary_directory_named("boxplan-a38-")?;
    let text = a38_with_a_group_only_file(&directory, &overflow, other);
    let _ = std::fs::remove_dir_all(&directory);
    let text = text?;
    let told: Vec<&str> = text.split_whitespace().collect();
    if told.first() != Some(&"ok") {
        return skip(&format!(
            "this kernel would not make the namespace for a user: {}",
            said(&told)
        ));
    }
    let Some(found) = SelfMapped::read(&told) else {
        return unreadable(&text);
    };
    let SelfMapped {
        outside,
        refused,
        inside,
        ..
    } = found;
    Ok((
        Status::of(found.ok()),
        format!(
            "the group-only file read outside: errno {outside}; inside, setgroups([]): errno {refused}; \
             every group the map does not name shown as the overflow gid {overflow}: {}; \
             the group-only file read inside: errno {inside}",
            found.overflowed()
        ),
    ))
}

/// The half of A38 that needs a second id: a file in `directory` that this
/// process owns and only `HELD_GROUP` may read, and what a child that
/// becomes `other`, a daemon's user holding that group, reports.
fn a38_with_a_group_only_file(
    directory: &std::path::Path,
    overflow: &str,
    other: u32,
) -> Answer<String> {
    use std::os::unix::fs::PermissionsExt;
    let mode = |path: &std::path::Path, bits: u32| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(bits))
            .map_err(|why| sys::number(&why))
    };
    mode(directory, 0o711)?;
    let file = directory.join("group-only");
    std::fs::write(&file, "held").map_err(|why| sys::number(&why))?;
    // A file's owner may give it to a group the owner holds.
    sys::setgroups(&[HELD_GROUP])?;
    std::os::unix::fs::chown(&file, None, Some(HELD_GROUP)).map_err(|why| sys::number(&why))?;
    mode(&file, 0o040)?;
    let path = file.to_str().ok_or(Errno(libc::EINVAL))?;
    let flags = libc::O_RDONLY | libc::O_CLOEXEC;
    let as_a_daemons_user = || -> Answer<String> {
        sys::setresgid(other)?;
        sys::setresuid(other)?;
        // A credential change leaves a process undumpable, and its
        // /proc/self files then another id's: a daemon that started as
        // this user never was, so the probe makes itself dumpable again.
        prctl(libc::PR_SET_DUMPABLE, 1, 0)?;
        let outside = code(sys::open_and_close(path, flags));
        if let Err(refusal) = self_map(other, other)? {
            return Ok(format!("unshare {refusal}"));
        }
        let refused = code(sys::setgroups(&[]));
        let shown = status_field("Groups");
        let inside = code(sys::open_and_close(path, flags));
        Ok(self_mapped_report(
            outside, refused, inside, &shown, overflow,
        ))
    };
    in_child(as_a_daemons_user)
}

/// The groups of this process as one word, `-` for none.
fn groups_word() -> String {
    let shown = status_field("Groups");
    if shown.is_empty() {
        "-".to_owned()
    } else {
        shown.replace(' ', ",")
    }
}

/// As a daemon launches a box with a range of `count` ids: the launch is
/// born in a new user namespace and waits; the daemon, still outside,
/// denies `setgroups` there if `deny` says so and writes the maps (A8);
/// then the launch becomes the namespace's id 0 and reports what `inside`
/// finds there. `no range` and the setting this process lacks, where it
/// may not write one.
fn as_a_range_launch(
    count: u32,
    deny: bool,
    inside: impl FnOnce() -> Answer<String>,
) -> Answer<String> {
    let base = match Setting::read().range(count) {
        Ok(base) => base,
        Err(why) => return Ok(format!("no range: {why}")),
    };
    let (mapped_read, mapped_write) = sys::pipe()?;
    let (told_read, told_write) = sys::pipe()?;
    let launch = match sys::fork_into(libc::CLONE_NEWUSER) {
        Ok(launch) => launch,
        Err(Errno(code)) => return Ok(format!("unshare {code}")),
    };
    if launch == 0 {
        sys::close(mapped_write);
        sys::close(told_read);
        let found = || -> Answer<String> {
            sys::read_answer(mapped_read, 1)?;
            sys::setresgid(0)?;
            sys::setresuid(0)?;
            // A credential change leaves a process undumpable, and the
            // /proc files of its children then another id's: it writes the
            // maps of a namespace made below, so it makes itself dumpable
            // again.
            prctl(libc::PR_SET_DUMPABLE, 1, 0)?;
            inside()
        };
        // Reported as text.
        let text = found().unwrap_or_else(|why| format!("failed: {}", error_repr(why)));
        sys::write(told_write, text.as_bytes());
        sys::exit_now(0);
    }
    sys::close(mapped_read);
    sys::close(told_write);
    let told = || -> Answer<String> {
        if deny {
            write_file(&format!("/proc/{launch}/setgroups"), "deny")?;
        }
        for name in ["uid_map", "gid_map"] {
            write_file(
                &format!("/proc/{launch}/{name}"),
                &format!("0 {base} {count}"),
            )?;
        }
        sys::write_answer(mapped_write, b"g")?;
        Ok(String::from_utf8_lossy(&read_to_end(told_read)?).into_owned())
    }();
    // The launch may still wait to be told its maps are written: with this
    // end closed it reads the end of the pipe instead, and ends.
    sys::close(mapped_write);
    sys::wait(launch);
    told
}

/// How many ids the probe of A39 gives a namespace made inside one that
/// holds `RANGE_IDS`.
const INNER_IDS: u32 = 16;

/// A39: a box with an id range: the daemon writes the maps with setgroups
/// allowed, and the launch becomes the namespace's id 0. It holds the
/// daemon's groups until it clears them, and it can. Then the same after a
/// denial: the range is written, and neither that namespace's id 0 nor the
/// id 0 of one made below it with a range can clear them.
pub fn a39_a_range_namespaces_root_clears_the_groups_it_was_born_with() -> Verdict {
    let setting = Setting::read();
    if let Err(why) = setting.range(RANGE_IDS) {
        return skip(&why);
    }
    if !setting.groups_may_be_cleared {
        // The half that is left: the denial is inherited, and a range can
        // still be written.
        let below = in_child(|| {
            as_a_range_launch(RANGE_IDS, false, || {
                Ok(format!("errno {}", code(sys::setgroups(&[]))))
            })
        })?;
        let Some(Ok(refused)) = below.strip_prefix("errno ").map(str::parse::<i32>) else {
            return skip(&format!(
                "needs setgroups to read allow: it reads deny in this process's user namespace; \
                 a namespace made here with a range: {below}"
            ));
        };
        return Ok((
            Status::of(refused == libc::EPERM),
            format!(
                "setgroups reads deny in this process's user namespace, so the clearing is not \
                 asked; in a namespace made here and given a range, setgroups([]): errno {refused}"
            ),
        ));
    }
    let text = in_child(|| {
        sys::setgroups(&[HELD_GROUP])?;
        as_a_range_launch(RANGE_IDS, false, || {
            let held = groups_word();
            let cleared = code(sys::setgroups(&[]));
            let after = groups_word();
            Ok(format!("ok {held} {cleared} {after}"))
        })
    })?;
    let told: Vec<&str> = text.split_whitespace().collect();
    if told.first() != Some(&"ok") {
        return skip(&format!(
            "this kernel would not make the namespace: {}",
            said(&told)
        ));
    }
    let (Some(held), Some(Ok(cleared)), Some(after)) = (
        told.get(1),
        told.get(2).map(|word| word.parse::<i32>()),
        told.get(3),
    ) else {
        return unreadable(&text);
    };
    let denied_text = in_child(|| {
        sys::setgroups(&[HELD_GROUP])?;
        as_a_range_launch(RANGE_IDS, true, || {
            let here = code(sys::setgroups(&[]));
            let below = as_a_range_launch(INNER_IDS, false, || {
                Ok(format!(
                    "{} {}",
                    code(sys::setgroups(&[])),
                    i32::from(sys::setgroups_allowed())
                ))
            })?;
            Ok(format!("ok {here} {below}"))
        })
    })?;
    let denied: Vec<Option<i32>> = denied_text
        .strip_prefix("ok ")
        .unwrap_or("")
        .split_whitespace()
        .map(|word| word.parse().ok())
        .collect();
    let [Some(here), Some(below), Some(allowed_below)] = denied[..] else {
        return unreadable(&denied_text);
    };
    let ok = *held != "-"
        && cleared == 0
        && *after == "-"
        && here == libc::EPERM
        && below == libc::EPERM
        && allowed_below == 0;
    Ok((
        Status::of(ok),
        format!(
            "groups held: {held}; setgroups([]): errno {cleared}; groups after: {after}; in a \
             namespace given a range after a denial, setgroups([]): errno {here}; in one made \
             below it and given a range: errno {below}, setgroups reads allow there: {}",
            truth(allowed_below == 1)
        ),
    ))
}

/// Whether AppArmor withholds capabilities in a new user namespace from
/// this (unconfined) process.
fn apparmor_restricts_this_process() -> bool {
    let Ok(setting) =
        std::fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
    else {
        return false;
    };
    let restricted = setting.trim() == "1";
    let label = std::fs::read_to_string("/proc/self/attr/current").map_or_else(
        |_| "unconfined".to_owned(),
        |label| label.trim().trim_end_matches('\0').to_owned(),
    );
    restricted && label == "unconfined"
}

/// Whether a capability set, as the status file shows it, is the whole
/// bounding set and not empty.
fn full(value: &str) -> bool {
    let number = |text: &str| u64::from_str_radix(text, 16).unwrap_or(0);
    let bounding = number(&status_field("CapBnd"));
    number(value) == bounding && bounding != 0
}

/// A40: the drop's start: a self-mapped launch made its namespace and holds
/// every capability in it; a range launch becomes the namespace's id 0,
/// which holds every capability too.
pub fn a40_a_new_namespaces_maker_holds_every_capability_in_it() -> Verdict {
    let self_mapped = || -> Answer<String> {
        // With no capability but the one the kernel asks of a writer
        // whose own uid is 0.
        sys::narrow_capabilities(sys::bit(CAP_SETFCAP))?;
        let restricted = i32::from(apparmor_restricts_this_process());
        let (uid, gid) = (sys::euid(), sys::egid());
        if let Err(refusal) = self_map(uid, gid)? {
            return Ok(format!("unshare {refusal} {restricted}"));
        }
        Ok(format!(
            "ok {} {} {restricted}",
            i32::from(full(&status_field("CapEff"))),
            status_field("CapEff")
        ))
    };
    let text = in_child(self_mapped)?;
    let told: Vec<&str> = text.split_whitespace().collect();
    if told.first() != Some(&"ok") {
        return skip(&format!(
            "this kernel would not make the namespace for a user: {}",
            said(&told)
        ));
    }
    let (Some(held), Some(effective), Some(restricted)) = (told.get(1), told.get(2), told.get(3))
    else {
        return unreadable(&text);
    };
    let (held, restricted) = (*held == "1", *restricted == "1");
    if !held && restricted {
        return Ok((
            Status::Unsupported,
            format!(
                "AppArmor restricts unprivileged user namespaces for unconfined processes: CapEff \
                 {effective} inside, so a self-mapped launch is refused here at its first \
                 privileged step"
            ),
        ));
    }
    let detail = format!(
        "self-mapped, by a process with no capability to set ids: every capability inside: {} (CapEff {effective})",
        truth(held)
    );
    if let Err(why) = Setting::read().range(RANGE_IDS) {
        return Ok((Status::of(held), format!("{detail}; the range form {why}")));
    }
    let range_root = || {
        as_a_range_launch(RANGE_IDS, false, || {
            let born = sys::fork()?;
            if born == 0 {
                sys::exit_now(if full(&status_field("CapEff")) { 0 } else { 1 });
            }
            let (_, status) = groups_sys::wait_with(born, 0)?;
            Ok(format!(
                "ok {} {}",
                i32::from(full(&status_field("CapEff"))),
                i32::from(sys::exit_code(status) == 0)
            ))
        })
    };
    let text = in_child(range_root)?;
    let ranged: Vec<&str> = text.split_whitespace().collect();
    if ranged.first() != Some(&"ok") {
        return skip(&format!(
            "{detail}; the range form could not run: {}",
            said(&ranged)
        ));
    }
    let (Some(root_held), Some(child_held)) = (ranged.get(1), ranged.get(2)) else {
        return unreadable(&text);
    };
    let (root_held, child_held) = (*root_held == "1", *child_held == "1");
    let ok = held && root_held && child_held;
    Ok((
        Status::of(ok),
        format!(
            "{detail}; under a range map, the namespace's root holds every capability: \
             {}, and a process it forks is born with them: {}",
            truth(root_held),
            truth(child_held)
        ),
    ))
}

/// A41: why the drop's start has the signal armed only because the launch
/// arms it first: the kernel gives a new process none, whatever its parent
/// had; and a process arms its own without privilege.
pub fn a41_a_cloned_process_is_born_with_no_parent_death_signal() -> Verdict {
    let arm = || prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong, 0);
    arm()?;
    let parent_armed = pdeathsig()?;
    let text = in_child(|| {
        let born = pdeathsig()?;
        arm()?;
        Ok(format!("{born} {}", pdeathsig()?))
    })?;
    let told: Vec<Option<i32>> = text
        .split_whitespace()
        .map(|value| value.parse().ok())
        .collect();
    let [Some(born), Some(armed)] = told[..] else {
        return unreadable(&text);
    };
    let ok = parent_armed == libc::SIGKILL && born == 0 && armed == libc::SIGKILL;
    Ok((
        Status::of(ok),
        format!(
            "the parent armed: {parent_armed}; the child is born with: {born}; \
             after arming its own: {armed}"
        ),
    ))
}

/// A42: the supervisor and the launch are each born with a copy of their
/// maker's descriptors, never a shared table: a close in the child closes
/// nothing of the parent's, and the child holds what the parent held.
pub fn a42_a_clone_without_clone_files_has_a_copy_of_the_table() -> Verdict {
    let (read_end, write_end) = sys::pipe()?;
    let text = in_child(|| {
        let held = code(groups_sys::descriptor_flags(read_end));
        sys::close(read_end);
        Ok(held.to_string())
    })?;
    let Ok(held_in_child) = text.trim().parse::<i32>() else {
        return unreadable(&text);
    };
    let still_open = code(groups_sys::descriptor_flags(read_end));
    sys::close(read_end);
    sys::close(write_end);
    let ok = held_in_child == 0 && still_open == 0;
    Ok((
        Status::of(ok),
        format!(
            "the child holds the parent's descriptor: errno {held_in_child}; after the \
             child closed it, the parent's is open: errno {still_open}"
        ),
    ))
}

/// A43: a launch's new network namespace holds a loopback device, and it is
/// down.
pub fn a43_a_new_network_namespace_has_its_loopback_down() -> Verdict {
    let in_new_namespace = || -> Answer<String> {
        let flags = if sys::holds(CAP_SYS_ADMIN) {
            libc::CLONE_NEWNET
        } else {
            libc::CLONE_NEWUSER | libc::CLONE_NEWNET
        };
        if let Err(Errno(code)) = sys::unshare(flags) {
            return Ok(format!("unshare {code}"));
        }
        let probe_socket = sys::datagram_socket()?;
        let answer = groups_sys::interface_flags(probe_socket, "lo");
        sys::close(probe_socket);
        Ok(match answer {
            Err(Errno(code)) => format!("absent {code}"),
            Ok(flags) => format!("ok {flags}"),
        })
    };
    let text = in_child(in_new_namespace)?;
    let told: Vec<&str> = text.split_whitespace().collect();
    let first = told.first().copied().unwrap_or("");
    if first != "ok" && first != "absent" {
        return skip(&format!(
            "this process could not make a network namespace: {}",
            said(&told)
        ));
    }
    let Some(second) = told.get(1) else {
        return unreadable(&text);
    };
    if first == "absent" {
        return Ok((
            Status::Broken,
            format!("a new network namespace has no loopback device: errno {second}"),
        ));
    }
    let Ok(flags) = second.parse::<u16>() else {
        return unreadable(&text);
    };
    let up = flags & IFF_UP != 0;
    Ok((
        Status::of(!up),
        format!(
            "loopback in a new network namespace: flags {second}, up: {}",
            truth(up)
        ),
    ))
}
