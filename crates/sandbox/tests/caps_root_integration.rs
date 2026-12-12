//! Proves that every box runs without `CAP_NET_RAW` and without any other capability, and that a
//! box can mount a nested procfs.
//!
//! The proofs launch a real box, so they need unprivileged user namespaces and `gcc`. A host that
//! denies user namespaces prints why and passes. A host that passes that gate but has no `gcc`
//! fails, so a missing compiler cannot give a false green.
//!
//! `crates/minimald/tests/netns_root_integration.rs` duplicates this file's plumbing (the base
//! directory choice with `BELOW_BASE`, the runner channel, the report parser and
//! `assert_box_credentials`), because test binaries in separate crates cannot share helpers.
//! Change both together, with each file's `BELOW_BASE` sized to its own longest box name.
//!
//! Run locally with `cargo nextest run -p sandbox boxes_lack_cap_net_raw`.
#![cfg(target_os = "linux")]

use sandbox::NetPlan;
use sandbox::config::{BOX_FORBIDDEN_CAPABILITIES, BOX_GID, BOX_UID, Config, SandboxMapped};

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// Writes one line to the stream nextest prints unindented, where the Actions annotation parser
/// reads it.
///
/// Nextest captures a test's own output and indents it, and the parser only reads a command that
/// starts a line. The proof is forked from nextest's per-binary fork server, so
/// `/proc/<ppid>/fd/1` is that server's stdout. Off the CI runner, or where the path will not
/// open, nothing is written.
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

/// Names `proof` on the CI runner. Writes a start line, so a run that dies without a panic still
/// names the last proof that began, and installs a panic hook that posts the proof, panic site and
/// reason as an `::error` annotation. The step log is admin-only, the annotation is not. The hook
/// chains the previous one.
fn announce_to_the_runner(proof: &str) {
    // Nextest runs each test in its own process, so a process-wide name is this proof's name on
    // any thread.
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

/// C source for a static probe. It prints one `key: value` line per fact: identity and capability
/// sets from the status file, then the errno of a raw, a packet and a stream socket and of a
/// nested procfs mount.
const CAP_PROBE_C: &str = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <sched.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/socket.h>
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

static int nested_procfs_mount_errno(void) {
    fflush(stdout);
    pid_t child = fork();
    if (child < 0) return errno;
    if (child == 0) _exit(nested_procfs_child());
    int status;
    if (waitpid(child, &status, 0) != child) return errno;
    return WIFEXITED(status) ? WEXITSTATUS(status) : 255;
}

int main(void) {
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

    /* Whether a nested sandbox can mount its own procfs: what hakoniwa
       does inside a box. The child unshares a user, mount and pid namespace,
       maps its uid and gid, and forks the new pid namespace's init, which
       mounts a fresh procfs on its private /proc. The errno of that mount
       comes back as the grandchild's exit status, 0 for a mount that took. */
    printf("nested_procfs_mount_errno: %d\n", nested_procfs_mount_errno());
    return 0;
}
"#;

/// Compiles the probe statically and returns its path. Panics without `gcc` instead of skipping,
/// because a skip would be a vacuous pass of a security proof.
fn compile_cap_probe(base: &Path) -> PathBuf {
    let src = base.join("cap_probe.c");
    let bin = base.join("cap_probe");
    std::fs::write(&src, CAP_PROBE_C).expect("writing capability probe source");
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

/// Creates a minimal rootfs holding the probe at `/usr/bin/probe`. The layer symlinks
/// `/bin -> /usr/bin` when `/bin` is absent and creates a `usr/lib` symlink, so both directories
/// must exist.
fn probe_rootfs(dir: &Path, probe: &Path) {
    let usr_bin = dir.join("usr").join("bin");
    std::fs::create_dir_all(&usr_bin).expect("create rootfs usr/bin dir");
    std::fs::copy(probe, usr_bin.join("probe")).expect("copy probe into rootfs");
    std::fs::create_dir_all(dir.join("usr").join("lib")).expect("create rootfs usr/lib dir");
    // An empty /etc satisfies hakoniwa's rootfs setup without a host /etc bind, which could trip
    // over locked mount flags in restricted CI runners.
    std::fs::create_dir_all(dir.join("etc")).expect("create rootfs etc dir");
}

/// What a base directory must leave room for: the `sandbox` level, the directory `Config::build`
/// makes (`<name>-<timestamp>-<attempt>-<pid>`, with `cap-probe` as the name), and the box's
/// environment socket. The socket path must fit the kernel's 108-byte `sockaddr_un::sun_path`, or
/// the bind is refused with `EINVAL`.
const BELOW_BASE: &str = "/sandbox/cap-probe-1790441721-0-1048576/run/minenv_sock";

/// The longest path an `AF_UNIX` socket may take: `sockaddr_un::sun_path`
/// holds 108 bytes including the terminating NUL.
const SUN_PATH_MAX: usize = 107;

/// Returns the first candidate directory that can host a box.
///
/// The directory must be short, because the socket at `<base>/run/minenv_sock` must fit an
/// `AF_UNIX` path. It must also sit on a filesystem hakoniwa can bind from. Hakoniwa bind-mounts
/// every rootfs subdirectory read-only and then remounts it, and a remount in a user namespace
/// cannot clear a flag the underlying mount holds. So a `nodev` tmpfs, which an ordinary `/tmp`
/// is, fails with `EPERM`, and a `noexec` filesystem could not run the probe. Panics with each
/// candidate's refusal when none qualifies.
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
    // nextest shows stderr only when a test fails, which is when this context is needed.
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

/// Candidates in preference order. The cargo target directory's tmp is last because a checkout
/// path is long.
fn base_dir_candidates() -> Vec<PathBuf> {
    vec![
        std::env::temp_dir(),
        PathBuf::from("/var/tmp"),
        PathBuf::from("/run"),
        PathBuf::from("/state"),
        std::env::var_os("CARGO_TARGET_DIR")
            .map(|dir| PathBuf::from(dir).join("tmp"))
            .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/tmp")),
    ]
}

/// Whether a box can be built under `candidate`.
fn hosts_a_box(candidate: &Path) -> Result<(), String> {
    use nix::sys::statfs::statfs;
    use nix::sys::statvfs::FsFlags;

    // A tempdir proves the directory is writable and gives the path this proof's own tempdirs
    // there will have.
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

/// Launches a box for `plan`, runs the probe inside it, and returns its report. Uses the production
/// `Sandbox::new_container` path, so the report shows what any session or task box holds.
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
    command.stdout(hakoniwa::Stdio::MakePipe);
    let mut child = command.spawn().expect("spawning the probe in the box");

    let stdout = child.stdout.take().expect("the probe's stdout pipe");
    let report = tokio::time::timeout(
        Duration::from_secs(30),
        tokio::task::spawn_blocking(move || {
            let mut buf = Vec::new();
            std::io::BufReader::new(stdout)
                .read_to_end(&mut buf)
                .expect("reading the probe's report");
            buf
        }),
    )
    .await
    .expect("the probe in the box did not report in time")
    .expect("spawn_blocking join");
    let status = tokio::time::timeout(
        Duration::from_secs(10),
        tokio::task::spawn_blocking(move || child.wait()),
    )
    .await
    .expect("waiting for the probe in the box timed out")
    .expect("spawn_blocking join")
    .expect("waiting for the probe in the box");
    assert!(
        status.success(),
        "the probe in the box failed: {status:?}\nreport: {}",
        String::from_utf8_lossy(&report)
    );

    parse_report(&String::from_utf8_lossy(&report))
}

/// Every box runs without `CAP_NET_RAW` or any other capability. It execs as the unprivileged box
/// uid with `no_new_privs` set, so exec clears every capability set, and the forbidden
/// capabilities are dropped from the bounding set, which exec does not clear.
///
/// An open box's seal admits the inet and packet families, so a raw socket there is refused by the
/// missing capability alone, while a stream socket works. A none box's seal refuses the packet
/// family before the capability check, but its inet raw socket is still the capability's refusal,
/// because the seal admits inet for the box's loopback.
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

/// A nested sandbox (`mip build` inside a box) mounts a fresh procfs. In a nested user namespace
/// the kernel refuses that with `EPERM` when a mount covers a non-empty directory of the box's
/// `/proc`, such as a read-only bind over `/proc/sys`. The box's `/proc` must stay fully visible
/// whether a root or an unprivileged daemon launches the box.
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

fn assert_box_credentials(report: &BTreeMap<String, String>, what: &str) {
    // A box is never root inside its own user namespace, which is what makes exec clear the
    // capability sets at all.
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

    for set in ["CapPrm", "CapEff", "CapInh", "CapAmb"] {
        let mask = capability_mask(report, set, what);
        assert_eq!(
            mask, 0,
            "{what}: {set} must be empty — the box execs as the unprivileged \
             box uid with no_new_privs set, so exec clears it"
        );
    }

    // Exec does not clear the bounding set, so a capability left there could be restored by a
    // file capability.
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

fn parse_report(stdout: &str) -> BTreeMap<String, String> {
    stdout
        .lines()
        .filter_map(|line| {
            line.split_once(':')
                .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        })
        .collect()
}

/// Panics naming the missing key and the report that did arrive.
fn reported<'a>(report: &'a BTreeMap<String, String>, key: &str, what: &str) -> &'a str {
    let never_arrived = format!("{what}: the probe did not report {key}: {report:?}");
    report.get(key).expect(&never_arrived)
}

fn reported_errno(report: &BTreeMap<String, String>, key: &str, what: &str) -> i32 {
    let not_a_number = format!("{what}: {key} is not a number");
    reported(report, key, what).parse().expect(&not_a_number)
}

/// One capability-set mask from the report, e.g. `CapBnd: 000001ffffffffff`.
fn capability_mask(report: &BTreeMap<String, String>, set: &str, what: &str) -> u64 {
    let value = reported(report, set, what);
    let no_mask = format!("{what}: {set} must carry one hex mask: {value}");
    let mask = value.split_ascii_whitespace().next().expect(&no_mask);
    let not_a_mask = format!("{what}: {set} is not a hex mask: {mask}");
    u64::from_str_radix(mask, 16).expect(&not_a_mask)
}
