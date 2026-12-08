//! Capability proofs for the sandbox layer (NET-083): every box runs without
//! `CAP_NET_RAW`, and without any other capability.
//!
//! * `boxes_lack_cap_net_raw` — inside an *open* box (a plan with no
//!   socket-family filter, so the only thing that can refuse a raw socket is
//!   the missing capability) and inside a *none* box (whose family filter
//!   refuses it earlier still), a process reports its uid, gid, capability
//!   sets and `no_new_privs` bit from `/proc/self/status` and attempts a raw
//!   socket. The report must show the unprivileged box uid, `no_new_privs` set,
//!   every capability set empty, and the bounding set — the one set an exec
//!   does not clear — holding none of the capabilities no box may hold,
//!   `CAP_NET_RAW` first.
//!
//! * `boxes_mount_a_nested_procfs` — the same open box, one more probe: a
//!   process unshares a user, mount and pid namespace, as a nested sandbox
//!   (`mip build` inside a box) does, and mounts a fresh procfs. The kernel
//!   refuses that mount when the box's own `/proc` is not fully visible, for
//!   example when a mount covers `/proc/sys`. The mount must succeed, so a
//!   box keeps its nested sandboxes.
//!
//! * `boxes_run_as_a_nonzero_kernel_uid` — the same open box, read for the
//!   kernel ids behind its uid and gid. The kernel compares a process's kernel
//!   uid against root in places a user namespace does not reach, such as the
//!   files under `/proc/sys` and `/proc/sysrq-trigger`, so a box whose uid maps
//!   onto kernel uid 0 passes those checks as root. The box's `uid_map` must
//!   map its uid onto a non-zero kernel uid (the box kernel uid under a root
//!   daemon, the daemon's own otherwise), opening either file for writing must
//!   be refused with `EACCES`, and the box must still write in a bind it owns,
//!   with the file landing on disk as the daemon's own uid and gid: root under
//!   a root daemon, through the idmap.
//!
//! * `boxes_keep_their_parent_death_signal_and_not_the_daemon_run_dir` — the
//!   same open box, read for what the credentials drop leaves. The kernel
//!   clears a process's parent-death signal when its ids change, which the drop
//!   to the box kernel ids does under a root daemon, so the box must report
//!   `SIGKILL` still armed. Under a root daemon the box must not list
//!   `/run/.minimal`, the daemon's own directory for the closure report and
//!   the start gates (`EACCES`), and must still connect to `/run/minenv_sock`.
//!
//! * `boxes_reopen_their_standard_streams_by_path` — a box whose stdout and
//!   stderr are pipes the daemon made opens `/dev/stdout` and `/dev/stderr`
//!   by path and writes a line into each, as `echo err > /dev/stderr` does.
//!   Under a root daemon the box runs as the box kernel uid and the pipes
//!   were made as kernel uid 0, so the opens work only because the launch
//!   gives the box uid its standard streams before the credentials drop.
//!
//! * `boxes_leave_a_regular_file_stream_as_it_is` — a box whose stdin, then
//!   stdout, is a `0600` regular file of the daemon's, and a launch that fails
//!   with both: the file keeps its owner and mode each time, as the launch
//!   gives the box uid only pipes, sockets and pty slaves. A box still writes
//!   such a file through the descriptor it inherits, and a pipe and a pty
//!   slave still open again as `/dev/stdout`.
//!
//! * `boxes_take_a_patch_whose_mount_point_is_missing` — a session patch
//!   whose mount point is missing in the session's home: the box launches and
//!   the mount point is made in the home, which under a root daemon is an
//!   idmapped bind where only the box's filesystem ids can make an entry.
//!
//! * `boxes_take_a_read_only_file_below_a_rootfs_directory` — under a root
//!   daemon, a read-only host file whose mount point is missing below a rootfs
//!   directory: the box launches and the mount point is made in the rootfs
//!   before the launch.
//!
//! These proofs launch a real box, which needs the unprivileged user namespace
//! every sandbox starts by unsharing. A host that would deny it (stock Ubuntu
//! 24.04 restricts it for unconfined processes) cannot run them at all, so they
//! say why and pass rather than fail; the CI lane that relaxes that sysctl runs
//! them for real. The probe is compiled statically with `gcc`, and a host whose
//! gate passes but that has no `gcc` fails the proof rather than skipping it
//! into a false green.
//!
//! The injected-process half of NET-083 is another crate's test binary,
//! `crates/minimald/tests/netns_root_integration.rs`
//! (`injected_process_lacks_cap_net_raw`), pinning the same credentials for a
//! process joined into a running box. Test binaries in separate crates cannot
//! call each other's helpers, so the plumbing this file and that one share —
//! the base-directory choice with the `BELOW_BASE` room it leaves, the runner
//! channel, the report parser, `assert_box_credentials` — is duplicated on
//! purpose rather than shared through a cross-crate include: a change to any of
//! it has to be made in both files, with each file's `BELOW_BASE` sized to its
//! own longest box name.
//!
//! To run locally you need a host that allows unprivileged user namespaces and
//! a C compiler:
//! `cargo nextest run -p sandbox boxes_lack_cap_net_raw`
//!
//! A failing run of the CI lane that runs this proof reports an exit code and
//! nothing else unless the proof names itself: nextest captures what a test
//! prints and indents it four spaces in the step log, which hides `::error`
//! workflow commands from the Actions annotation parser, and the step log
//! itself is admin-only besides. So the first line of the proof past its gates
//! is `announce_to_the_runner`, which says it started and, on the panic that
//! fails it, posts proof, site and reason through the one stream that is
//! neither captured nor indented — reaching the parser as an annotation on the
//! check run that every reader of the pull request can see.
#![cfg(target_os = "linux")]

use sandbox::NetPlan;
use sandbox::config::{
    BOX_FORBIDDEN_CAPABILITIES, BOX_GID, BOX_KERNEL_GID, BOX_KERNEL_UID, BOX_UID, Config,
    SandboxMapped,
};

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// One line straight into the log stream nextest prints to. What a proof prints
/// itself never reaches the Actions annotation parser: nextest captures each
/// test's stdout and stderr and indents them four spaces in the step log, and
/// the parser only reads a command that starts a line. Nextest forks this proof
/// from its per-binary fork server, so `/proc/<ppid>/fd/1` is that server's own
/// stdout — the stream nextest prints to unindented, and the one the parser does
/// read. Best effort in every direction: away from the CI runner, or where the
/// path will not open, nothing is written and the proof behaves exactly as it
/// did without this.
fn tell_the_runner(line: &str) {
    if std::env::var("GITHUB_ACTIONS").ok().as_deref() != Some("true") {
        return;
    }
    // SAFETY: getppid() reads the calling process's parent pid; it has no side
    // effects and cannot fail.
    let ppid = unsafe { libc::getppid() };
    if let Ok(mut log) = std::fs::File::create(format!("/proc/{ppid}/fd/1")) {
        let _written = writeln!(log, "{line}");
    }
}

/// Whether this process's boxes run as the box kernel ids, the decision every
/// launch here takes (`sandbox::boxes_run_as_kernel_ids`), which the proofs
/// follow rather than the effective uid: root whose uid 0 is not the kernel's
/// maps its boxes onto its own uid. A process that can launch no box (root
/// without `CAP_SYS_ADMIN`, say) fails here with the reason, as it would fail
/// every launch: a host that runs these proofs as root promised to launch
/// boxes, and a skip would be a false green.
fn boxes_run_as_kernel_ids() -> bool {
    sandbox::boxes_run_as_kernel_ids()
        .unwrap_or_else(|refusal| panic!("this process can launch no box: {refusal}"))
}

/// Announces `proof` on the CI runner, so a failing run of the lane names the
/// proof that failed. Two lines of insurance: a start line — a run that dies
/// without a panic (a hang, a proof the slow-timeout kills) still names the
/// last proof that began, to whoever reads the step log — and a panic hook,
/// installed once, that posts the proof's name, panic site and reason as an
/// `::error` workflow command the runner turns into an annotation on the check
/// run. The step log holds the full detail but is admin-only; the annotation is
/// the part every reader of the pull request can see. The hook chains the one
/// before it, so nextest still reports the failure exactly as it did.
fn announce_to_the_runner(proof: &str) {
    // Nextest runs each test in a process of its own, so a process-wide name
    // names this proof on whichever thread the panic comes from — the test
    // thread or a runtime worker the proof spawned onto.
    static RUNNING_PROOF: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    static HOOK: std::sync::Once = std::sync::Once::new();
    let _named = RUNNING_PROOF.set(proof.to_owned());
    HOOK.call_once(|| {
        let previous_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let proof = RUNNING_PROOF
                .get()
                .map(String::as_str)
                .unwrap_or("an unnamed proof");
            let payload = info.payload();
            let reason = if let Some(reason) = payload.downcast_ref::<&str>() {
                (*reason).to_string()
            } else if let Some(reason) = payload.downcast_ref::<String>() {
                reason.clone()
            } else {
                "a panic carrying no message".to_string()
            };
            let reason: String = reason
                .replace(['\r', '\n'], " ")
                .chars()
                .take(512)
                .collect();
            if let Some(location) = info.location() {
                tell_the_runner(&format!(
                    "::error file={},line={},title={proof}::capability proof failed: {reason}",
                    location.file(),
                    location.line(),
                ));
            } else {
                tell_the_runner(&format!(
                    "::error title={proof}::capability proof failed: {reason}"
                ));
            }
            previous_hook(info);
        }));
    });
    tell_the_runner(&format!("sandbox capability proof started: {proof}"));
}

/// C source for a tiny static probe that reports a box's identity and
/// capability sets from its status file, then the errno of a raw socket attempt
/// — the one capability-dependent operation NET-083 is about — and of a stream
/// socket, which needs no capability and therefore still works. One `key:
/// value` line per fact, parsed by the caller.
const CAP_PROBE_C: &str = r#"
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <sched.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/statvfs.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static int write_file(const char *path, const char *text) {
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return errno;
    ssize_t len = (ssize_t)strlen(text);
    int err = write(fd, text, len) == len ? 0 : errno;
    close(fd);
    return err;
}

/* Exits with the errno of the first step that failed, or 0. Status 255 is
   kept for a step that failed with no errno to report. */
static int nested_procfs_child(void) {
    char map[64];
    uid_t uid = getuid();
    gid_t gid = getgid();
    if (unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID) != 0) return errno;
    snprintf(map, sizeof map, "0 %u 1\n", (unsigned)uid);
    int err = write_file("/proc/self/uid_map", map);
    if (err) return err;
    err = write_file("/proc/self/setgroups", "deny\n");
    if (err) return err;
    snprintf(map, sizeof map, "0 %u 1\n", (unsigned)gid);
    err = write_file("/proc/self/gid_map", map);
    if (err) return err;
    pid_t init = fork();
    if (init < 0) return errno;
    if (init == 0) {
        if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0) _exit(errno);
        if (mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) != 0)
            _exit(errno);
        _exit(0);
    }
    int status;
    if (waitpid(init, &status, 0) != init) return errno;
    return WIFEXITED(status) ? WEXITSTATUS(status) : 255;
}

/* The kernel id that `id` maps onto in the id map file at `path`, or -1 when
   the map does not hold it. */
static long long kernel_id(const char *path, unsigned id) {
    FILE *map = fopen(path, "r");
    if (!map) return -1;
    unsigned inside, outside, count;
    long long found = -1;
    while (fscanf(map, "%u %u %u", &inside, &outside, &count) == 3) {
        if (id >= inside && id - inside < count) {
            found = (long long)outside + (id - inside);
            break;
        }
    }
    fclose(map);
    return found;
}

/* The errno of opening `path` for writing, or 0. Nothing is written: the
   open is the permission check. */
static int open_for_write_errno(const char *path) {
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return errno;
    close(fd);
    return 0;
}

/* The parent-death signal this process holds, or -errno when the query
   fails. */
static int pdeathsig(void) {
    int sig = 0;
    if (prctl(PR_GET_PDEATHSIG, &sig, 0, 0, 0) == -1) return -errno;
    return sig;
}

/* The errno of listing the directory at `path`, or 0. */
static int opendir_errno(const char *path) {
    DIR *dir = opendir(path);
    if (!dir) return errno;
    closedir(dir);
    return 0;
}

/* The errno of connecting to the unix socket at `path`, or 0. */
static int unix_connect_errno(const char *path) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return errno;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof addr);
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, path, sizeof addr.sun_path - 1);
    int err = connect(fd, (struct sockaddr *)&addr, sizeof addr) == 0 ? 0 : errno;
    close(fd);
    return err;
}

/* The errno of writing a file in the box's own /state bind, or 0. */
static int owned_write_errno(void) {
    int fd = open("/state/cache/box-owned-write", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return errno;
    int err = write(fd, "box\n", 4) == 4 ? 0 : errno;
    close(fd);
    return err;
}

static int nested_procfs_mount_errno(void) {
    fflush(stdout);
    pid_t child = fork();
    if (child < 0) return errno;
    if (child == 0) _exit(nested_procfs_child());
    int status;
    if (waitpid(child, &status, 0) != child) return errno;
    return WIFEXITED(status) ? WEXITSTATUS(status) : 255;
}

/* What the box reads in the file at `path`, its first line, and whether the
   mount it sits on is read-only: a file a test bound into the box. */
static void report_bound_file(const char *path) {
    char content[256] = {0};
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        printf("bound_file_errno: %d\n", errno);
    } else {
        ssize_t n = read(fd, content, sizeof content - 1);
        printf("bound_file_errno: %d\n", n < 0 ? errno : 0);
        content[n > 0 ? n : 0] = '\0';
        content[strcspn(content, "\n")] = '\0';
        printf("bound_file: %s\n", content);
        close(fd);
    }
    struct statvfs vfs;
    if (statvfs(path, &vfs) == 0) {
        printf("bound_file_read_only: %d\n", (vfs.f_flag & ST_RDONLY) != 0);
    } else {
        printf("bound_file_read_only: -%d\n", errno);
    }
}

int main(int argc, char **argv) {
    FILE *status = fopen("/proc/self/status", "r");
    if (!status) { perror("fopen /proc/self/status"); return 1; }
    char line[256];
    while (fgets(line, sizeof line, status)) {
        if (strncmp(line, "Uid:", 4) == 0 || strncmp(line, "Gid:", 4) == 0 ||
            strncmp(line, "Cap", 3) == 0 || strncmp(line, "NoNewPrivs:", 11) == 0) {
            fputs(line, stdout);
        }
    }
    fclose(status);

    int raw = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    printf("raw_socket_errno: %d\n", raw >= 0 ? 0 : errno);
    if (raw >= 0) close(raw);

    /* A packet socket: the one raw family a none box's seal refuses before
       the kernel's capability check, and the one an open box's seal admits
       so that the missing CAP_NET_RAW is what refuses it. */
    int packet = socket(AF_PACKET, SOCK_RAW, 0);
    printf("packet_socket_errno: %d\n", packet >= 0 ? 0 : errno);
    if (packet >= 0) close(packet);

    int stream = socket(AF_INET, SOCK_STREAM, 0);
    printf("stream_socket_errno: %d\n", stream >= 0 ? 0 : errno);
    if (stream >= 0) close(stream);

    /* The kernel ids behind the box's own uid and gid, and two files the
       kernel guards by comparing the kernel uid against root. */
    printf("kernel_uid: %lld\n", kernel_id("/proc/self/uid_map", (unsigned)getuid()));
    printf("kernel_gid: %lld\n", kernel_id("/proc/self/gid_map", (unsigned)getgid()));
    printf("pid_max_open_errno: %d\n", open_for_write_errno("/proc/sys/kernel/pid_max"));
    printf("sysrq_trigger_open_errno: %d\n", open_for_write_errno("/proc/sysrq-trigger"));
    printf("owned_write_errno: %d\n", owned_write_errno());

    /* The parent-death signal after the credentials drop, the daemon's own
       directory below /run, and the environment socket beside it. */
    printf("pdeathsig: %d\n", pdeathsig());
    printf("daemon_run_dir_opendir_errno: %d\n", opendir_errno("/run/.minimal"));
    printf("minenv_sock_connect_errno: %d\n", unix_connect_errno("/run/minenv_sock"));

    /* Whether a nested sandbox can mount its own procfs: what hakoniwa
       does inside a box. The child unshares a user, mount and pid namespace,
       maps its uid and gid, and forks the new pid namespace's init, which
       mounts a fresh procfs on its private /proc. The errno of that mount
       comes back as the grandchild's exit status, 0 for a mount that took. */
    printf("nested_procfs_mount_errno: %d\n", nested_procfs_mount_errno());

    /* The file a test bound into the box, named by the first argument. */
    if (argc > 1) report_bound_file(argv[1]);
    return 0;
}
"#;

/// Compile the capability probe statically and return its path.
///
/// Panics when no C compiler is on `PATH` instead of skipping: this proof is
/// only reached on a host whose user-namespace gate passed, so a missing
/// compiler is a host that promised to run it and cannot — a skip here would be
/// a vacuous green on a security proof.
fn compile_cap_probe(base: &Path) -> PathBuf {
    compile_probe(base, "cap_probe", CAP_PROBE_C)
}

/// Compile the C probe `source` statically as `<base>/<name>` and return its
/// path, failing rather than skipping without a compiler, as
/// [`compile_cap_probe`] says.
fn compile_probe(base: &Path, name: &str, source: &str) -> PathBuf {
    let src = base.join(format!("{name}.c"));
    let bin = base.join(name);
    std::fs::write(&src, source).expect("writing the probe source");
    let status = Command::new("gcc")
        .args(["-static", "-o"])
        .arg(&bin)
        .arg(&src)
        .status()
        .expect(
            "spawning gcc to compile the capability probe — a gcc that is not \
             on PATH means this proof's host gate passed but the host cannot \
             keep that promise: install a C compiler (build-essential on \
             Ubuntu) rather than letting a security proof pass without \
             asserting anything",
        );
    assert!(
        status.success(),
        "gcc failed to compile the capability probe: {status:?}"
    );
    bin
}

/// Create a minimal rootfs directory containing the static probe at
/// `/usr/bin/probe`. The sandbox layer symlinks `/bin -> /usr/bin` when `/bin`
/// is absent, so `/usr/bin` must exist. `usr/lib` is also present so the layer
/// can create its `usr/lib` symlink.
fn probe_rootfs(dir: &Path, probe: &Path) {
    let usr_bin = dir.join("usr").join("bin");
    std::fs::create_dir_all(&usr_bin).expect("create rootfs usr/bin dir");
    std::fs::copy(probe, usr_bin.join("probe")).expect("copy probe into rootfs");
    std::fs::create_dir_all(dir.join("usr").join("lib")).expect("create rootfs usr/lib dir");
    // An empty /etc satisfies hakoniwa's rootfs setup without forcing a host
    // /etc bind that could trip over locked mount flags in restricted CI
    // runners.
    std::fs::create_dir_all(dir.join("etc")).expect("create rootfs etc dir");
}

/// What a box's base directory has to leave room for below itself: the
/// `sandbox` level this proof nests under it, the directory the layer's
/// `Config::build` makes inside that (`<name>-<timestamp>-<attempt>-<pid>`,
/// with `cap-probe` the name this proof passes), and the box's environment
/// socket under it.
///
/// The socket is what the room is for: its path goes into the kernel's
/// 108-byte `sockaddr_un::sun_path`, and the bind is refused with `EINVAL` —
/// "path must be shorter than SUN_LEN" — when it does not fit. That is what
/// the CI lane failed on for four rounds, with every box the proofs build
/// sitting under the checkout.
const BELOW_BASE: &str = "/sandbox/cap-probe-1790441721-0-1048576/run/minenv_sock";

/// The longest path an `AF_UNIX` socket may take: `sockaddr_un::sun_path`
/// holds 108 bytes including the terminating NUL.
const SUN_PATH_MAX: usize = 107;

/// Where this proof builds its boxes: the first directory on this host that
/// can host one.
///
/// A base directory has to satisfy two constraints no single choice satisfies
/// on every host these proofs run on:
///
/// * **Short.** The box's environment socket lives at
///   `<base>/run/minenv_sock`, and a checkout is long enough to push that past
///   what an `AF_UNIX` path may be on both this host and the CI runners — so
///   the cargo target directory is the last candidate, not the default.
///
/// * **On a filesystem hakoniwa can bind from.** Hakoniwa bind-mounts every
///   subdirectory of the rootfs read-only (`RDONLY|NOSUID|BIND|REC`) and then
///   re-issues those flags with `MS_REMOUNT`, and a remount inside a user
///   namespace may not *clear* a flag the underlying mount holds — so a
///   `nodev` tmpfs, which is what an ordinary `/tmp` is, refuses it with
///   `EPERM`, and a `noexec` filesystem could not run the probe inside the box
///   either. The layer's own binds survive this because it asks for the
///   source mount's flags in every bind; hakoniwa's rootfs binds do not, so
///   the filesystem itself has to be clean.
///
/// So the proof asks each candidate — the host's tmp first, then the
/// conventional scratch and runtime directories, the cargo target directory's
/// tmp last — whether it takes a tempdir, carries no `nodev` or `noexec`, and
/// leaves the socket's path room, and builds under the first one that does.
/// On the CI runners that is `/tmp` (one filesystem, nothing locked); on a
/// host whose `/tmp` is a `nodev` tmpfs over a read-only `/` it is `/run` or
/// `/state`. A host that has nowhere is told what every candidate was refused
/// for, because a box there cannot be built at all.
fn base_dir() -> PathBuf {
    let mut refusals = Vec::new();
    let chosen = base_dir_candidates()
        .into_iter()
        .find(|candidate| match hosts_a_box(candidate) {
            Ok(()) => true,
            Err(reason) => {
                refusals.push(format!("{}: {}", candidate.display(), reason));
                false
            }
        });
    let no_candidate = format!(
        "no directory on this host can host a box: {}",
        refusals.join("; ")
    );
    let chosen = chosen.expect(&no_candidate);
    // Say where the box went, and why everywhere else was refused: nextest
    // shows a test's stderr only when the test fails, which is exactly when
    // this is the context a failure needs.
    if refusals.is_empty() {
        eprintln!("box base: {}", chosen.display());
    } else {
        eprintln!(
            "box base: {} (refused: {})",
            chosen.display(),
            refusals.join("; ")
        );
    }
    chosen
}

/// The directories to try, in preference order: the host's tmp first — the
/// conventional place, and the right one on the CI runners — then the
/// conventional scratch and runtime directories a sandboxed host provisions,
/// then the cargo target directory's tmp.
fn base_dir_candidates() -> Vec<PathBuf> {
    vec![
        std::env::temp_dir(),
        PathBuf::from("/var/tmp"),
        PathBuf::from("/run"),
        PathBuf::from("/state"),
        // The target directory this build uses; cargo points test targets at
        // its own tmp through CARGO_TARGET_DIR, and a checkout that lets
        // cargo default has one at its root, ignored by git like everything
        // under target/.
        std::env::var_os("CARGO_TARGET_DIR")
            .map(|dir| PathBuf::from(dir).join("tmp"))
            .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/tmp")),
    ]
}

/// Whether a box can be built under `candidate`.
fn hosts_a_box(candidate: &Path) -> Result<(), String> {
    use nix::sys::statfs::statfs;
    use nix::sys::statvfs::FsFlags;

    // A tempdir of the proof's own proves the directory is writable and gives
    // the path the proof's own tempdirs there will have.
    let probe = tempfile::tempdir_in(candidate)
        .map_err(|e| format!("cannot create a temp dir here: {e}"))?;
    let flags = statfs(probe.path())
        .map_err(|e| format!("statfs failed: {e}"))?
        .flags();
    if flags.contains(FsFlags::ST_NODEV) {
        return Err(
            "the filesystem is mounted nodev, so the read-only remounts \
             hakoniwa does on every rootfs subdirectory inside the user \
             namespace are refused with EPERM"
                .to_string(),
        );
    }
    if flags.contains(FsFlags::ST_NOEXEC) {
        return Err(
            "the filesystem is mounted noexec, so the box could not run the \
             probe"
                .to_string(),
        );
    }
    let socket_len = probe.path().as_os_str().len() + BELOW_BASE.len();
    if socket_len > SUN_PATH_MAX {
        return Err(format!(
            "the box's socket path under it would be {socket_len} bytes, \
             past the {SUN_PATH_MAX} an AF_UNIX path may be"
        ));
    }
    Ok(())
}

/// Launch a box for `plan`, run the probe inside it, and return its report.
///
/// Both boxes come from the production launch path — the same
/// `Sandbox::new_container` every consumer uses — so what the report shows is
/// what any box a session or a task runs in holds, not a hand-built container.
async fn box_report(plan: NetPlan) -> BTreeMap<String, String> {
    let base_dir = base_dir();
    let no_base_dir = format!("base temp dir under {}", base_dir.display());
    let base = tempfile::tempdir_in(&base_dir).expect(&no_base_dir);
    let probe = compile_cap_probe(base.path());
    let source = base.path().join("rootfs-src");
    probe_rootfs(&source, &probe);

    let config = Config::new("cap-probe")
        .with_rootfs(std::iter::once(SandboxMapped::Dir(source)))
        .with_dns(false)
        .with_plan(plan);
    let no_sandbox_dir = format!("sandbox temp dir under {}", base_dir.display());
    let sandbox_base = tempfile::tempdir_in(&base_dir).expect(&no_sandbox_dir);
    let mut sandbox = config
        .build(sandbox_base.path().join("sandbox"), ())
        .await
        .expect("building the box");
    let plan = sandbox.built_in_plan();
    let container = sandbox
        .new_container(&plan)
        .expect("building the box's container");

    let mut command = sandbox
        .command(
            &container,
            "/usr/bin/probe",
            [""; 0],
            std::iter::empty::<(&str, &str)>(),
        )
        .expect("building the probe command");
    // stdin is /dev/null and stderr a pipe, not this test's own: the launch
    // gives the box's streams to the box uid, and the test's are not the box's.
    let null = std::fs::File::options()
        .read(true)
        .write(true)
        .open("/dev/null")
        .expect("opening /dev/null for the probe's stdin");
    command.stdin(hakoniwa::Stdio::from(null));
    command.stdout(hakoniwa::Stdio::MakePipe);
    command.stderr(hakoniwa::Stdio::MakePipe);
    let child = command.spawn().expect("spawning the probe in the box");

    let ended = read_and_reap(child, PROBE_DEADLINE).await;
    let probe_err = ended.err;
    let report = ended.out;
    let status = ended
        .status
        .unwrap_or_else(|| {
            panic!(
                "the probe in the box did not end in time\nreport: {report}\nstderr: {probe_err}"
            )
        })
        .expect("waiting for the probe in the box");
    assert!(
        status.success(),
        "the probe in the box failed: {status:?}\nreport: {report}\nstderr: {probe_err}"
    );

    let mut report = parse_report(&report);
    // Who owns, on disk, the file the probe wrote in its `/state` bind: the
    // daemon side of the box's writes, which no report from inside can show.
    // The keys are absent when the probe could not write it, and the proof
    // that reads them names that.
    let written = sandbox
        .rootfs()
        .parent()
        .expect("the box rootfs sits in the sandbox's base directory")
        .join("state")
        .join("cache")
        .join("box-owned-write");
    if let Ok(meta) = std::fs::metadata(&written) {
        use std::os::unix::fs::MetadataExt as _;
        report.insert("owned_write_disk_uid".to_string(), meta.uid().to_string());
        report.insert("owned_write_disk_gid".to_string(), meta.gid().to_string());
    }
    report
}

/// NET-083. Every box runs without `CAP_NET_RAW`, and without any other
/// capability: it execs as the unprivileged box uid inside its user namespace
/// with `no_new_privs` set, so the kernel clears every capability set at exec
/// and no file capability can restore one, and the capabilities no box may
/// hold are dropped from the bounding set — the one set an exec does not clear
/// — so they cannot come back.
///
/// Both halves matter. An open box's seal admits the inet and packet families,
/// so a raw socket of either there is refused by the missing capability alone,
/// while a stream socket still works — the refusal is about the capability,
/// not a broken network stack. A none box carries the full seal on top of the
/// same credentials: its inet raw socket is still the capability's refusal
/// (the seal admits inet so the box can use its own loopback), and its packet
/// socket is the seal's, refused by family before the capability check is
/// reached. What the none box's report adds is that the credentials and the
/// filter hold together in the one launch closure that applies both.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn boxes_lack_cap_net_raw() {
    if let Some(reason) = sandbox::user_namespaces_restriction() {
        eprintln!(
            "skipping boxes_lack_cap_net_raw: this host denies the \
             unprivileged user namespace every sandbox starts by unsharing: \
             {reason}"
        );
        return;
    }
    announce_to_the_runner("boxes_lack_cap_net_raw");

    let open = box_report(NetPlan::host()).await;
    assert_box_credentials(&open, "an open box");
    assert_eq!(
        reported_errno(&open, "raw_socket_errno", "an open box"),
        libc::EPERM,
        "an open box must not be able to open a raw socket: it holds no \
         CAP_NET_RAW"
    );
    assert_eq!(
        reported_errno(&open, "stream_socket_errno", "an open box"),
        0,
        "a stream socket needs no capability, so an open box refusing raw \
         but not stream is the refusal about the capability, not a broken \
         network stack"
    );
    assert_eq!(
        reported_errno(&open, "packet_socket_errno", "an open box"),
        libc::EPERM,
        "an open box's seal admits the packet family, so the missing \
         CAP_NET_RAW is what refuses a packet socket"
    );

    let none = box_report(NetPlan::none()).await;
    assert_box_credentials(&none, "a none box");
    assert_eq!(
        reported_errno(&none, "raw_socket_errno", "a none box"),
        libc::EPERM,
        "a none box's seal admits inet for its own loopback, so an inet raw \
         socket there is the capability's refusal, as in an open box"
    );
    assert_eq!(
        reported_errno(&none, "packet_socket_errno", "a none box"),
        libc::EAFNOSUPPORT,
        "a none box's family filter must refuse the packet family itself, \
         before the capability check: seal and credentials together in the \
         same launch"
    );
}

/// A nested sandbox inside a box mounts a fresh procfs: hakoniwa does it for
/// every container, so `mip build` inside a box depends on it. In a nested user
/// namespace the kernel refuses that mount with `EPERM` unless a procfs in the
/// box is fully visible, with no mount covering a non-empty directory in it.
/// A read-only bind over `/proc/sys` is such a cover, the one container
/// runtimes add, and it is why nested containers fail there. This proof keeps
/// the box's `/proc` fully visible, whether a root or an unprivileged daemon
/// launches the box.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn boxes_mount_a_nested_procfs() {
    if let Some(reason) = sandbox::user_namespaces_restriction() {
        eprintln!(
            "skipping boxes_mount_a_nested_procfs: this host denies the \
             unprivileged user namespace every sandbox starts by unsharing: \
             {reason}"
        );
        return;
    }
    announce_to_the_runner("boxes_mount_a_nested_procfs");

    let report = box_report(NetPlan::host()).await;
    assert_eq!(
        reported_errno(&report, "nested_procfs_mount_errno", "an open box"),
        0,
        "a process in a box must be able to mount a fresh procfs from a nested \
         user namespace, as a nested sandbox does: the errno is from the \
         unshare, the id maps or the mount, and EPERM from the mount means a \
         mount covers part of the box's /proc"
    );
}

/// A box never holds kernel uid 0. The kernel compares a process's kernel uid,
/// not its uid inside a user namespace, against root where the namespace does
/// not reach: `/proc/sys` files that are not per-namespace, `/proc/sysrq-trigger`,
/// and anything else root owns outside the box. A box whose uid maps onto a
/// root daemon's own uid therefore passes those checks as root, which is why a
/// root daemon maps the box uid onto the box kernel uid and makes the box's own
/// binds idmapped.
///
/// The proof reads the box's own id maps, opens two root-only files for writing
/// (writing nothing), and writes a file in its `/state` bind. Under an
/// unprivileged daemon the same assertions hold with the daemon's own ids, so
/// the proof runs either way; the root daemon is the case it is for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn boxes_run_as_a_nonzero_kernel_uid() {
    if let Some(reason) = sandbox::user_namespaces_restriction() {
        eprintln!(
            "skipping boxes_run_as_a_nonzero_kernel_uid: this host denies the \
             unprivileged user namespace every sandbox starts by unsharing: \
             {reason}"
        );
        return;
    }
    let kernel_ids = boxes_run_as_kernel_ids();
    if nix::unistd::geteuid().is_root() && !kernel_ids {
        eprintln!(
            "skipping boxes_run_as_a_nonzero_kernel_uid: root here is not the kernel's root, \
             so its boxes map onto its own uid, and the probe reads the box's map only one \
             level up, where that uid shows as 0"
        );
        return;
    }
    announce_to_the_runner("boxes_run_as_a_nonzero_kernel_uid");

    let what = "an open box";
    let report = box_report(NetPlan::host()).await;
    let daemon_uid = nix::unistd::getuid().as_raw();
    let daemon_gid = nix::unistd::getgid().as_raw();
    let (kernel_uid, kernel_gid) = if kernel_ids {
        (BOX_KERNEL_UID, BOX_KERNEL_GID)
    } else {
        (daemon_uid, daemon_gid)
    };
    for (key, expected) in [("kernel_uid", kernel_uid), ("kernel_gid", kernel_gid)] {
        let value = reported(&report, key, what);
        // The uid is never 0: a root daemon that gets this far runs its
        // boxes as the box kernel uid, and any other daemon's uid is not 0.
        // The gid can be: an unprivileged daemon whose primary group is 0
        // maps the box's gid onto it, as it should.
        if key == "kernel_uid" || kernel_ids {
            assert_ne!(
                value, "0",
                "{what}: the box's id must map onto a non-zero kernel id, or the kernel \
                 treats the box as root wherever it compares the kernel id: {key} {value}"
            );
        }
        assert_eq!(
            value,
            expected.to_string(),
            "{what}: {key} must be {expected} for a daemon running as uid {daemon_uid}"
        );
    }

    assert_eq!(
        reported_errno(&report, "pid_max_open_errno", what),
        libc::EACCES,
        "{what}: opening /proc/sys/kernel/pid_max for writing must be refused: \
         the kernel lets only kernel uid 0 write it"
    );
    let sysrq = reported_errno(&report, "sysrq_trigger_open_errno", what);
    assert!(
        sysrq == libc::EACCES || sysrq == libc::ENOENT,
        "{what}: opening /proc/sysrq-trigger for writing must be refused with \
         EACCES (or the file be absent, ENOENT, on a kernel built without \
         magic SysRq): errno {sysrq}"
    );

    assert_eq!(
        reported_errno(&report, "owned_write_errno", what),
        0,
        "{what}: the box must still write a file in its own /state bind"
    );
    for (key, expected) in [
        ("owned_write_disk_uid", daemon_uid),
        ("owned_write_disk_gid", daemon_gid),
    ] {
        assert_eq!(
            reported(&report, key, what),
            expected.to_string(),
            "{what}: a file the box writes in its own bind must land on disk as the \
             daemon's own id ({key}), as root under a root daemon through the idmap"
        );
    }
}

/// The credentials drop leaves the box's parent-death signal armed, and the
/// daemon run directory out of its reach.
///
/// hakoniwa arms `PR_SET_PDEATHSIG(SIGKILL)` in the box's program process
/// before the launch closure runs, and the kernel clears it when the process's
/// effective or filesystem ids change: under a root daemon the drop to the box
/// kernel ids is such a change, so `assume_box_credentials` arms it again, and
/// the probe the box execs must still hold `SIGKILL` (exec keeps it, as the
/// probe is neither setuid nor file-capable). Under an unprivileged daemon the
/// ids never change and the same holds.
///
/// Under a root daemon `/run/.minimal` is a 0700 directory the daemon owns, so
/// the box uid cannot list it, while the environment socket beside it, which
/// `Sandbox::new` gives to the box kernel ids, still connects. Under an
/// unprivileged daemon the box holds the daemon's own kernel uid, which owns
/// the directory, so the listing succeeds, and the proof checks that rather
/// than skip it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn boxes_keep_their_parent_death_signal_and_not_the_daemon_run_dir() {
    if let Some(reason) = sandbox::user_namespaces_restriction() {
        eprintln!(
            "skipping boxes_keep_their_parent_death_signal_and_not_the_daemon_run_dir: \
             this host denies the unprivileged user namespace every sandbox starts \
             by unsharing: {reason}"
        );
        return;
    }
    announce_to_the_runner("boxes_keep_their_parent_death_signal_and_not_the_daemon_run_dir");
    // The probe spells the directory itself, in C.
    assert_eq!(
        sandbox::DAEMON_RUN_DIR_NAME,
        ".minimal",
        "the probe opens /run/.minimal: keep its spelling and the constant together"
    );

    let what = "an open box";
    let report = box_report(NetPlan::host()).await;
    assert_eq!(
        reported(&report, "pdeathsig", what),
        libc::SIGKILL.to_string(),
        "{what}: the box's program must still hold SIGKILL as its parent-death \
         signal after the credentials drop, which clears it when the ids change"
    );

    let listed = reported_errno(&report, "daemon_run_dir_opendir_errno", what);
    if boxes_run_as_kernel_ids() {
        assert_eq!(
            listed,
            libc::EACCES,
            "{what}: under a root daemon the box must not list /run/.minimal, the \
             daemon's own directory for the closure report and the start gates"
        );
    } else {
        assert_eq!(
            listed, 0,
            "{what}: under an unprivileged daemon the box's kernel uid owns \
             /run/.minimal, as it owns the rest of /run"
        );
    }
    assert_eq!(
        reported_errno(&report, "minenv_sock_connect_errno", what),
        0,
        "{what}: the box must still connect to /run/minenv_sock"
    );
}

/// C source for a static probe that opens its own standard output and error
/// again by path, as a shell does for `echo out > /dev/stdout`, and writes one
/// line through each new descriptor. A refused open or write is said on the
/// inherited stderr, which needs no open, with the errno, and fails the probe.
const STDIO_REOPEN_PROBE_C: &str = r#"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int reopen_and_write(const char *path, const char *text) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0666);
    if (fd < 0) return errno;
    size_t len = strlen(text);
    ssize_t written = write(fd, text, len);
    int err = written < 0 ? errno : (size_t)written == len ? 0 : EIO;
    close(fd);
    return err;
}

int main(void) {
    int out = reopen_and_write("/dev/stdout", "out\n");
    int err = reopen_and_write("/dev/stderr", "err\n");
    if (out != 0 || err != 0) {
        dprintf(2, "reopen errno: /dev/stdout %d, /dev/stderr %d\n", out, err);
        return 1;
    }
    return 0;
}
"#;

/// A box opens its own standard streams again by path. `/dev/stdout` and
/// `/dev/stderr` are `/proc/self/fd/1` and `/proc/self/fd/2`, so the open
/// reaches the pipe the daemon made, with the pipe's own owner and mode: a pipe
/// a root daemon made belongs to kernel uid 0 with mode 0600, and the box runs
/// as the box kernel uid. The launch gives the box uid its standard streams
/// before the credentials drop, so both opens work, and both pipes carry the
/// line written through them. Under an unprivileged daemon the box's kernel
/// uid owns the pipes already and the same holds; the root daemon is the case
/// the proof is for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn boxes_reopen_their_standard_streams_by_path() {
    if let Some(reason) = sandbox::user_namespaces_restriction() {
        eprintln!(
            "skipping boxes_reopen_their_standard_streams_by_path: this host denies \
             the unprivileged user namespace every sandbox starts by unsharing: \
             {reason}"
        );
        return;
    }
    announce_to_the_runner("boxes_reopen_their_standard_streams_by_path");

    let base_dir = base_dir();
    let no_base_dir = format!("base temp dir under {}", base_dir.display());
    let base = tempfile::tempdir_in(&base_dir).expect(&no_base_dir);
    let probe = compile_probe(base.path(), "stdio_reopen_probe", STDIO_REOPEN_PROBE_C);
    let source = base.path().join("rootfs-src");
    probe_rootfs(&source, &probe);

    // The name the socket room in `BELOW_BASE` is sized for.
    let config = Config::new("cap-probe")
        .with_rootfs(std::iter::once(SandboxMapped::Dir(source)))
        .with_dns(false)
        .with_plan(NetPlan::host());
    let no_sandbox_dir = format!("sandbox temp dir under {}", base_dir.display());
    let sandbox_base = tempfile::tempdir_in(&base_dir).expect(&no_sandbox_dir);
    let mut sandbox = config
        .build(sandbox_base.path().join("sandbox"), ())
        .await
        .expect("building the box");
    let plan = sandbox.built_in_plan();
    let container = sandbox
        .new_container(&plan)
        .expect("building the box's container");

    let mut command = sandbox
        .command(
            &container,
            "/usr/bin/probe",
            [""; 0],
            std::iter::empty::<(&str, &str)>(),
        )
        .expect("building the probe command");
    // stdin is /dev/null rather than this test's own: the launch gives the
    // box's streams to the box uid, and the test's stdin is not the box's.
    let null = std::fs::File::options()
        .read(true)
        .write(true)
        .open("/dev/null")
        .expect("opening /dev/null for the probe's stdin");
    command.stdin(hakoniwa::Stdio::from(null));
    command.stdout(hakoniwa::Stdio::MakePipe);
    command.stderr(hakoniwa::Stdio::MakePipe);
    let child = command.spawn().expect("spawning the probe in the box");

    let Ended { status, out, err } = read_and_reap(child, PROBE_DEADLINE).await;
    let status = status
        .unwrap_or_else(|| {
            panic!("the probe in the box did not end in time\nstdout: {out:?}\nstderr: {err:?}")
        })
        .expect("waiting for the probe in the box");

    let daemon_uid = nix::unistd::getuid().as_raw();
    assert!(
        status.success(),
        "a box run for a daemon of uid {daemon_uid} must open its stdout and stderr \
         pipes again by path: {status:?}\nstdout: {out:?}\nstderr: {err:?}"
    );
    assert_eq!(
        out, "out\n",
        "the line written through /dev/stdout must arrive on the stdout pipe"
    );
    assert_eq!(
        err, "err\n",
        "the line written through /dev/stderr must arrive on the stderr pipe"
    );
}

/// C source for a static probe that writes one line to each stream its
/// arguments name: `fd<N>` writes through the inherited descriptor `N`, and
/// any other argument is a path the probe opens again (`/dev/stdout`) and
/// writes through. A refused open or write is said on the inherited stderr
/// with the errno, and fails the probe.
const STDIO_PROBE_C: &str = r#"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int write_line(int fd, const char *text) {
    size_t len = strlen(text);
    ssize_t written = write(fd, text, len);
    return written < 0 ? errno : (size_t)written == len ? 0 : EIO;
}

int main(int argc, char **argv) {
    int failed = 0;
    for (int i = 1; i < argc; i++) {
        int err;
        if (strncmp(argv[i], "fd", 2) == 0) {
            err = write_line(atoi(argv[i] + 2), "inherited\n");
        } else {
            int fd = open(argv[i], O_WRONLY | O_CLOEXEC);
            if (fd < 0) {
                err = errno;
            } else {
                err = write_line(fd, "reopened\n");
                close(fd);
            }
        }
        if (err != 0) {
            dprintf(2, "%s: errno %d\n", argv[i], err);
            failed = 1;
        }
    }
    return failed;
}
"#;

/// What one launch of the stdio probe came to.
struct StdioLaunch {
    /// `Ok(success)` for a box that ran to its end, `Err` with the reason
    /// for a launch that failed before there was a child to wait for.
    ended: Result<bool, String>,
    /// The probe's stdout, when the launch made it a pipe.
    out: String,
    /// The probe's stderr, always a pipe.
    err: String,
}

/// Launches `program` with `args` in a fresh open box whose rootfs holds the
/// stdio probe at `/usr/bin/probe`, with `stdin` as its stdin, `stdout` as its
/// stdout (a pipe the launch makes when `None`) and a pipe as its stderr, and
/// waits for it.
async fn launch_stdio_probe(
    program: &str,
    args: &[&str],
    stdin: std::fs::File,
    stdout: Option<std::fs::File>,
) -> StdioLaunch {
    let base_dir = base_dir();
    let no_base_dir = format!("base temp dir under {}", base_dir.display());
    let base = tempfile::tempdir_in(&base_dir).expect(&no_base_dir);
    let probe = compile_probe(base.path(), "stdio_probe", STDIO_PROBE_C);
    let source = base.path().join("rootfs-src");
    probe_rootfs(&source, &probe);

    // The name the socket room in `BELOW_BASE` is sized for.
    let config = Config::new("cap-probe")
        .with_rootfs(std::iter::once(SandboxMapped::Dir(source)))
        .with_dns(false)
        .with_plan(NetPlan::host());
    let no_sandbox_dir = format!("sandbox temp dir under {}", base_dir.display());
    let sandbox_base = tempfile::tempdir_in(&base_dir).expect(&no_sandbox_dir);
    let mut sandbox = config
        .build(sandbox_base.path().join("sandbox"), ())
        .await
        .expect("building the box");
    let plan = sandbox.built_in_plan();
    let container = sandbox
        .new_container(&plan)
        .expect("building the box's container");

    let mut command = sandbox
        .command(
            &container,
            program,
            args.iter().copied(),
            std::iter::empty::<(&str, &str)>(),
        )
        .expect("building the probe command");
    command.stdin(hakoniwa::Stdio::from(stdin));
    match stdout {
        Some(file) => command.stdout(hakoniwa::Stdio::from(file)),
        None => command.stdout(hakoniwa::Stdio::MakePipe),
    };
    command.stderr(hakoniwa::Stdio::MakePipe);
    let spawned = command.spawn();
    // The command holds this test's copies of the streams it was given: a pty
    // master reads to its end only once every copy of the slave is closed.
    drop(command);
    let child = match spawned {
        Ok(child) => child,
        Err(e) => {
            return StdioLaunch {
                ended: Err(format!("{e:?}")),
                out: String::new(),
                err: String::new(),
            };
        }
    };

    let Ended { status, out, err } = read_and_reap(child, PROBE_DEADLINE).await;
    let Some(status) = status else {
        panic!("the probe in the box did not end in time\nstdout: {out:?}\nstderr: {err:?}");
    };
    StdioLaunch {
        ended: status.map(|status| status.success()),
        out,
        err,
    }
}

/// How long a probe in a box may run before [`read_and_reap`] kills it.
const PROBE_DEADLINE: Duration = Duration::from_secs(40);

/// How a probe's run ended: its status, or `None` when it was killed at the
/// deadline (`Err` when waiting for it failed), and what its piped stdout and
/// stderr carried (empty for a stream that was not a pipe).
struct Ended {
    status: Option<Result<hakoniwa::ExitStatus, String>>,
    out: String,
    err: String,
}

/// Reads a probe's stdout and stderr pipes to their ends while it runs, and
/// waits for it. A probe still running after `deadline` is killed and reaped,
/// so its pipes close, the readers end, and no blocking read outlives the
/// test's runtime; the caller then fails with what the readers got.
async fn read_and_reap(mut child: hakoniwa::Child, deadline: Duration) -> Ended {
    let read_all = |pipe: Option<Box<dyn std::io::Read + Send>>| {
        tokio::task::spawn_blocking(move || {
            let mut buf = Vec::new();
            if let Some(pipe) = pipe {
                std::io::BufReader::new(pipe)
                    .read_to_end(&mut buf)
                    .expect("reading a pipe of the probe's");
            }
            String::from_utf8_lossy(&buf).into_owned()
        })
    };
    let out = read_all(
        child
            .stdout
            .take()
            .map(|pipe| Box::new(pipe) as Box<dyn std::io::Read + Send>),
    );
    let err = read_all(
        child
            .stderr
            .take()
            .map(|pipe| Box::new(pipe) as Box<dyn std::io::Read + Send>),
    );
    let until = tokio::time::Instant::now() + deadline;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(Ok(status)),
            Err(e) => break Some(Err(format!("{e:?}"))),
            Ok(None) if tokio::time::Instant::now() >= until => {
                // SIGKILL to the box's main process ends its pid namespace,
                // and every holder of the pipes with it.
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            Ok(None) => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    };
    Ended {
        status,
        out: out.await.expect("spawn_blocking join"),
        err: err.await.expect("spawn_blocking join"),
    }
}

/// The owner and permission bits of the file at `path`.
fn owner_and_mode(path: &Path) -> (u32, u32) {
    use std::os::unix::fs::MetadataExt as _;
    let meta = std::fs::metadata(path).expect("reading the stream file's metadata");
    (meta.uid(), meta.mode() & 0o7777)
}

/// A regular file given to a box as its stdin or stdout keeps its owner and
/// mode, through a launch that runs and one that fails: the launch gives the
/// box uid only the streams the daemon makes for one box (a pipe, a socket, a
/// pty slave), and a redirected file, root-owned and `0600` under a root
/// daemon, is not one of them. A change of its owner would outlast the box.
/// The box still writes the file through the descriptor it inherits. A pipe and
/// a pty slave, still given, open again as `/dev/stdout`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn boxes_leave_a_regular_file_stream_as_it_is() {
    if let Some(reason) = sandbox::user_namespaces_restriction() {
        eprintln!(
            "skipping boxes_leave_a_regular_file_stream_as_it_is: this host denies \
             the unprivileged user namespace every sandbox starts by unsharing: \
             {reason}"
        );
        return;
    }
    announce_to_the_runner("boxes_leave_a_regular_file_stream_as_it_is");

    let daemon_uid = nix::unistd::geteuid().as_raw();
    let base_dir = base_dir();
    let no_base_dir = format!("base temp dir under {}", base_dir.display());
    let files = tempfile::tempdir_in(&base_dir).expect(&no_base_dir);
    // A file of the daemon's own, 0600: root's under a root daemon, the case
    // the proof is for.
    let stream_file = files.path().join("stream");
    let open_stream = |write: bool| {
        use std::os::unix::fs::OpenOptionsExt as _;
        std::fs::File::options()
            .read(!write)
            .write(write)
            .create(write)
            .truncate(false)
            .mode(0o600)
            .open(&stream_file)
            .expect("opening the stream file")
    };
    let null = || {
        std::fs::File::options()
            .read(true)
            .write(true)
            .open("/dev/null")
            .expect("opening /dev/null")
    };
    drop(open_stream(true));
    std::fs::set_permissions(
        &stream_file,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .expect("making the stream file 0600");
    let before = owner_and_mode(&stream_file);
    assert_eq!(before, (daemon_uid, 0o600), "the stream file as made");

    // As stdin. The probe writes and re-opens its stdout pipe, so the run
    // fails only on the launch itself.
    let as_stdin = launch_stdio_probe(
        "/usr/bin/probe",
        &["fd1", "/dev/stdout"],
        open_stream(false),
        None,
    )
    .await;
    assert_eq!(
        as_stdin.ended,
        Ok(true),
        "a box with a regular file as stdin must run: stderr {:?}",
        as_stdin.err
    );
    assert_eq!(
        as_stdin.out, "inherited\nreopened\n",
        "the stdout pipe's lines"
    );
    assert_eq!(
        owner_and_mode(&stream_file),
        before,
        "a regular file given as a box's stdin must keep its owner and mode"
    );

    // As stdout. The box writes it through the descriptor it inherits; it does
    // not open it again by path, which the file's owner and mode may refuse.
    let as_stdout =
        launch_stdio_probe("/usr/bin/probe", &["fd1"], null(), Some(open_stream(true))).await;
    assert_eq!(
        as_stdout.ended,
        Ok(true),
        "a box with a regular file as stdout must run and write it: stderr {:?}",
        as_stdout.err
    );
    assert_eq!(
        std::fs::read_to_string(&stream_file).expect("reading the stream file"),
        "inherited\n",
        "the line written through the inherited stdout must land in the file"
    );
    assert_eq!(
        owner_and_mode(&stream_file),
        before,
        "a regular file given as a box's stdout must keep its owner and mode"
    );

    // With a launch that fails: the stream handover runs before the exec, so
    // a change made there would stay with no box left to own the file.
    let failed = launch_stdio_probe(
        "/usr/bin/absent",
        &[],
        open_stream(false),
        Some(open_stream(true)),
    )
    .await;
    assert_ne!(
        failed.ended,
        Ok(true),
        "the launch of a program the rootfs lacks must fail"
    );
    assert_eq!(
        owner_and_mode(&stream_file),
        before,
        "a regular file given to a box whose launch fails must keep its owner and mode"
    );

    // A pty slave is still given and opens again as /dev/stdout. The daemon's
    // ptys come from the guest's devpts, mounted without `gid=`, so a slave
    // carries the daemon's group; a host devpts gives it `tty`, which the
    // box's gid map leaves out (the handover is then refused with `EPERM`),
    // so this proof sets the group the guest would.
    let (master, slave) = {
        let mut master: libc::c_int = -1;
        let mut slave: libc::c_int = -1;
        // SAFETY: openpty writes two descriptors into the two out-params; the
        // name, termios and winsize pointers may be null.
        let rc = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        assert_eq!(rc, 0, "openpty: {}", std::io::Error::last_os_error());
        use std::os::fd::FromRawFd as _;
        // SAFETY: openpty succeeded, so both descriptors are open and ours.
        unsafe {
            (
                std::fs::File::from_raw_fd(master),
                std::fs::File::from_raw_fd(slave),
            )
        }
    };
    if daemon_uid == 0 {
        use std::os::fd::AsRawFd as _;
        // SAFETY: fchown on a descriptor this test holds, with the owner left
        // as it is (`(uid_t)-1`).
        let rc = unsafe { libc::fchown(slave.as_raw_fd(), libc::uid_t::MAX, libc::getegid()) };
        assert_eq!(
            rc,
            0,
            "giving the pty slave the daemon's group, as the guest's devpts does: {}",
            std::io::Error::last_os_error()
        );
    }
    let reader = tokio::task::spawn_blocking(move || {
        let mut master = master;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 256];
        loop {
            match master.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                // The master reads EIO once every copy of the slave is closed.
                Err(e) if e.raw_os_error() == Some(libc::EIO) => break,
                Err(e) => panic!("reading the pty master: {e}"),
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    });
    let on_pty = launch_stdio_probe(
        "/usr/bin/probe",
        &["fd1", "/dev/stdout"],
        null(),
        Some(slave),
    )
    .await;
    assert_eq!(
        on_pty.ended,
        Ok(true),
        "a box whose stdout is a pty slave must open it again as /dev/stdout: \
         stderr {:?}",
        on_pty.err
    );
    let pty_out = tokio::time::timeout(Duration::from_secs(10), reader)
        .await
        .expect("the pty master did not read to its end in time")
        .expect("spawn_blocking join");
    assert!(
        pty_out.contains("inherited") && pty_out.contains("reopened"),
        "both lines written to the pty must arrive on its master: {pty_out:?}"
    );

    // A pipe is still given and opens again as /dev/stdout.
    let on_pipe = launch_stdio_probe("/usr/bin/probe", &["/dev/stdout"], null(), None).await;
    assert_eq!(
        on_pipe.ended,
        Ok(true),
        "a box whose stdout is a pipe must open it again as /dev/stdout: stderr {:?}",
        on_pipe.err
    );
    assert_eq!(
        on_pipe.out, "reopened\n",
        "the line written through /dev/stdout"
    );
}

/// A launch of the capability probe in a box whose configuration is passed
/// through `configure` first, built from the production launch path. Hands
/// back how the probe ended, the box's rootfs on the host, and the values that
/// keep the box's directories alive until the caller has read them.
async fn launch_configured_probe(
    args: &[&str],
    configure: impl FnOnce(Config, &Path) -> Config,
) -> (Ended, PathBuf, Box<dyn std::any::Any>) {
    let base_dir = base_dir();
    let no_base_dir = format!("base temp dir under {}", base_dir.display());
    let base = tempfile::tempdir_in(&base_dir).expect(&no_base_dir);
    let probe = compile_cap_probe(base.path());
    let source = base.path().join("rootfs-src");
    probe_rootfs(&source, &probe);

    // The name the socket room in `BELOW_BASE` is sized for.
    let config = Config::new("cap-probe")
        .with_rootfs(std::iter::once(SandboxMapped::Dir(source)))
        .with_dns(false)
        .with_plan(NetPlan::host());
    let config = configure(config, base.path());
    let no_sandbox_dir = format!("sandbox temp dir under {}", base_dir.display());
    let sandbox_base = tempfile::tempdir_in(&base_dir).expect(&no_sandbox_dir);
    let mut sandbox = config
        .build(sandbox_base.path().join("sandbox"), ())
        .await
        .expect("building the box");
    let plan = sandbox.built_in_plan();
    let container = sandbox
        .new_container(&plan)
        .expect("building the box's container");
    let mut command = sandbox
        .command(
            &container,
            "/usr/bin/probe",
            args.iter().copied(),
            std::iter::empty::<(&str, &str)>(),
        )
        .expect("building the probe command");
    let null = std::fs::File::options()
        .read(true)
        .write(true)
        .open("/dev/null")
        .expect("opening /dev/null for the probe's stdin");
    command.stdin(hakoniwa::Stdio::from(null));
    command.stdout(hakoniwa::Stdio::MakePipe);
    command.stderr(hakoniwa::Stdio::MakePipe);
    let child = command.spawn().expect("spawning the probe in the box");
    let ended = read_and_reap(child, PROBE_DEADLINE).await;
    let rootfs = sandbox.rootfs();
    (ended, rootfs, Box::new((sandbox, sandbox_base, base)))
}

/// Asserts the probe in a box ran to a clean end: the launch, and every mount
/// point it made, worked.
fn assert_probe_ran(ended: &Ended, what: &str) {
    let status = ended.status.as_ref().unwrap_or_else(|| {
        panic!(
            "{what}: the probe did not end in time\nstdout: {:?}\nstderr: {:?}",
            ended.out, ended.err
        )
    });
    let status = status.as_ref().expect("waiting for the probe in the box");
    assert!(
        status.success(),
        "{what}: the box must launch and run its program: {status:?}\nstderr: {:?}",
        ended.err
    );
}

/// A session patch whose mount point does not exist yet in the session's
/// home is made at launch, and the box runs. The home is an idmapped bind
/// under a root daemon that maps only the box's ids, so the namespace's root
/// cannot own a new entry there and the kernel refuses its create with
/// `EOVERFLOW`; the launch closure makes the entry again under the box's
/// filesystem ids. Under an unprivileged daemon the first create works, and
/// the same proof holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn boxes_take_a_patch_whose_mount_point_is_missing() {
    if let Some(reason) = sandbox::user_namespaces_restriction() {
        eprintln!(
            "skipping boxes_take_a_patch_whose_mount_point_is_missing: this host \
             denies the unprivileged user namespace every sandbox starts by \
             unsharing: {reason}"
        );
        return;
    }
    announce_to_the_runner("boxes_take_a_patch_whose_mount_point_is_missing");

    let trees = tempfile::tempdir_in(base_dir()).expect("a temp dir for the session's trees");
    let home = trees.path().join("home");
    let working = trees.path().join("working");
    let outside = trees.path().join("outside");
    for dir in [&home, &working, &outside] {
        std::fs::create_dir_all(dir).expect("creating a session tree");
    }
    let patch = outside.join("patch");
    std::fs::write(&patch, b"patched\n").expect("the patch's source");
    let mapping = common::FsMapping {
        host_path: patch.to_str().expect("a UTF-8 path").to_string(),
        sandbox_path: Some("/home/patch-dir/patched".to_string()),
        read_only: true,
        is_file: true,
        create_if_missing: false,
    };
    let (session_home, session_working) = (home.clone(), working.clone());
    let (ended, _rootfs, keep_alive) =
        launch_configured_probe(&["/home/patch-dir/patched"], move |config, _| {
            config.with_session_dirs_mapped(session_home, session_working, vec![mapping])
        })
        .await;
    let what = "a box with a patch whose mount point is missing";
    assert_probe_ran(&ended, what);
    assert!(
        home.join("patch-dir").join("patched").is_file(),
        "the patch's mount point was made in the session's home"
    );
    let report = parse_report(&ended.out);
    assert_eq!(
        reported_errno(&report, "bound_file_errno", what),
        0,
        "{what}: the box opens and reads the patch"
    );
    assert_eq!(
        reported(&report, "bound_file", what),
        "patched",
        "{what}: the box reads the patch, not the empty mount point"
    );
    assert_eq!(
        reported(&report, "bound_file_read_only", what),
        "1",
        "{what}: the read-only patch is bound read-only"
    );
    drop(keep_alive);
}

/// A read-only host file (`read_only_files`, a build box's) whose mount point
/// does not exist yet below a rootfs directory is made before the launch, and
/// the box runs. Under a root daemon the rootfs directories are idmapped binds
/// that map only the box's ids, so hakoniwa, which makes a missing mount point
/// as the namespace's root, would be refused; the daemon makes it in the
/// rootfs first. An unprivileged daemon leaves the mount point to hakoniwa, and
/// this proof is for the root daemon only.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn boxes_take_a_read_only_file_below_a_rootfs_directory() {
    if let Some(reason) = sandbox::user_namespaces_restriction() {
        eprintln!(
            "skipping boxes_take_a_read_only_file_below_a_rootfs_directory: this \
             host denies the unprivileged user namespace every sandbox starts by \
             unsharing: {reason}"
        );
        return;
    }
    if !boxes_run_as_kernel_ids() {
        eprintln!(
            "skipping boxes_take_a_read_only_file_below_a_rootfs_directory: the \
             mount point is made ahead of the launch only when boxes run as the box \
             kernel ids"
        );
        return;
    }
    announce_to_the_runner("boxes_take_a_read_only_file_below_a_rootfs_directory");

    let (ended, rootfs, keep_alive) =
        launch_configured_probe(&["/usr/lib/ro-probe-file"], |config, base| {
            let host = base.join("ro-source");
            std::fs::write(&host, b"read-only\n").expect("the read-only file's source");
            config.with_read_only_file(host, "/usr/lib/ro-probe-file")
        })
        .await;
    let what = "a box with a read-only file below /usr/lib";
    assert_probe_ran(&ended, what);
    let report = parse_report(&ended.out);
    assert_eq!(
        reported_errno(&report, "bound_file_errno", what),
        0,
        "{what}: the box opens and reads the bound file"
    );
    assert_eq!(
        reported(&report, "bound_file", what),
        "read-only",
        "{what}: the box reads the host file, not the empty mount point"
    );
    assert_eq!(
        reported(&report, "bound_file_read_only", what),
        "1",
        "{what}: the file is bound read-only"
    );
    assert!(
        rootfs
            .join("usr")
            .join("lib")
            .join("ro-probe-file")
            .is_file(),
        "the read-only file's mount point was made in the box's rootfs"
    );
    drop(keep_alive);
}

/// A read-only host file whose mount point is missing behind a relative alias
/// in the rootfs (`/usr/lib64 -> lib`) is made where the alias leads before
/// the launch, and the box runs. The alias stays in the rootfs, so the
/// daemon's walk follows it, as the launch's mount does; were the mount point
/// left missing, hakoniwa would make it as the namespace's root through the
/// idmapped rootfs and be refused. For the root daemon only, as above.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn boxes_take_a_read_only_file_behind_a_rootfs_alias() {
    if let Some(reason) = sandbox::user_namespaces_restriction() {
        eprintln!(
            "skipping boxes_take_a_read_only_file_behind_a_rootfs_alias: this host \
             denies the unprivileged user namespace every sandbox starts by \
             unsharing: {reason}"
        );
        return;
    }
    if !boxes_run_as_kernel_ids() {
        eprintln!(
            "skipping boxes_take_a_read_only_file_behind_a_rootfs_alias: the mount \
             point is made ahead of the launch only when boxes run as the box kernel ids"
        );
        return;
    }
    announce_to_the_runner("boxes_take_a_read_only_file_behind_a_rootfs_alias");

    let (ended, rootfs, keep_alive) =
        launch_configured_probe(&["/usr/lib64/ro-probe-file"], |config, base| {
            let usr = base.join("rootfs-src").join("usr");
            std::os::unix::fs::symlink("lib", usr.join("lib64")).expect("the alias in the rootfs");
            let host = base.join("ro-source");
            std::fs::write(&host, b"read-only\n").expect("the read-only file's source");
            config.with_read_only_file(host, "/usr/lib64/ro-probe-file")
        })
        .await;
    let what = "a box with a read-only file behind /usr/lib64 -> lib";
    assert_probe_ran(&ended, what);
    let report = parse_report(&ended.out);
    assert_eq!(
        reported_errno(&report, "bound_file_errno", what),
        0,
        "{what}: the box opens and reads the bound file"
    );
    assert_eq!(
        reported(&report, "bound_file", what),
        "read-only",
        "{what}: the box reads the host file, not the empty mount point"
    );
    assert!(
        rootfs
            .join("usr")
            .join("lib")
            .join("ro-probe-file")
            .is_file(),
        "the mount point was made where the alias leads, in the box's rootfs"
    );
    drop(keep_alive);
}

/// What every box's report must show: the unprivileged box uid and gid, the
/// `no_new_privs` bit set, every capability set empty, and the bounding set
/// holding none of the capabilities no box may hold.
fn assert_box_credentials(report: &BTreeMap<String, String>, what: &str) {
    // The box uid and gid in every id field the status file reports (real,
    // effective, saved, fs): a box is never root inside its own user
    // namespace, which is what makes exec clear the capability sets at all.
    for (key, expected) in [("Uid", BOX_UID), ("Gid", BOX_GID)] {
        let value = reported(report, key, what);
        let fields: Vec<&str> = value.split_ascii_whitespace().collect();
        assert_eq!(
            fields.len(),
            4,
            "{what}: {key} must carry the real, effective, saved and fs ids: {value}"
        );
        for field in &fields {
            let not_a_number = format!("{what}: {key} field {field} is not a number");
            let id: u32 = field.parse().expect(&not_a_number);
            assert_eq!(
                id, expected,
                "{what}: the box must exec as the box uid/gid {expected} in every {key} field: {value}"
            );
        }
    }

    assert_eq!(
        reported(report, "NoNewPrivs", what),
        "1",
        "{what}: the box's no_new_privs bit must be set, so no file \
         capability or setuid bit can restore a privilege"
    );

    // The sets exec clears: empty by construction, whatever the daemon's own
    // credential state was.
    for set in ["CapPrm", "CapEff", "CapInh", "CapAmb"] {
        let mask = capability_mask(report, set, what);
        assert_eq!(
            mask, 0,
            "{what}: {set} must be empty — the box execs as the unprivileged \
             box uid with no_new_privs set, so exec clears it"
        );
    }

    // The bounding set, the one set exec does not clear: it must hold none of
    // the capabilities no box may hold. A capability left in it is one a file
    // capability in the box could hand back.
    let mask = capability_mask(report, "CapBnd", what);
    for cap in BOX_FORBIDDEN_CAPABILITIES {
        assert_eq!(
            mask & (1 << cap.number),
            0,
            "{what}: CapBnd must not hold {} (bit {}): the bounding set \
             survives exec, so a capability left in it is one a file \
             capability in the box could restore",
            cap.name,
            cap.number
        );
    }
}

/// The probe's report: one entry per `key: value` line it printed.
fn parse_report(stdout: &str) -> BTreeMap<String, String> {
    stdout
        .lines()
        .filter_map(|line| {
            line.split_once(':')
                .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        })
        .collect()
}

/// The probe's report line for `key`, or a panic naming what never arrived: a
/// report that does not show up is the failure to show, not a mystery, so the
/// panic carries the report that did arrive, whatever shape it is in.
fn reported<'a>(report: &'a BTreeMap<String, String>, key: &str, what: &str) -> &'a str {
    let never_arrived = format!("{what}: the probe did not report {key}: {report:?}");
    report.get(key).expect(&never_arrived)
}

/// The errno the probe reported for `key`, e.g. `raw_socket_errno`.
fn reported_errno(report: &BTreeMap<String, String>, key: &str, what: &str) -> i32 {
    let not_a_number = format!("{what}: {key} is not a number");
    reported(report, key, what).parse().expect(&not_a_number)
}

/// One capability-set mask from the probe's report, e.g. `CapBnd:
/// 000001ffffffffff`.
fn capability_mask(report: &BTreeMap<String, String>, set: &str, what: &str) -> u64 {
    let value = reported(report, set, what);
    let no_mask = format!("{what}: {set} must carry one hex mask: {value}");
    let mask = value.split_ascii_whitespace().next().expect(&no_mask);
    let not_a_mask = format!("{what}: {set} is not a hex mask: {mask}");
    u64::from_str_radix(mask, 16).expect(&not_a_mask)
}
