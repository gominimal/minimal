//! Root-privileged integration proofs for the minimald networking stack: no-network and own-IP
//! network namespaces, the none-box socket seal, injected-process credentials and group kill, and
//! the nftables classifier legs.
//!
//! Every proof except the injected-process ones returns early unless `MINIMALD_NETNS_TEST` is set.
//! The injected-process proofs need only the unprivileged user namespace every sandbox unshares, so
//! they are gated on the host allowing it and skip with the reason when it does not. The none-box
//! proofs carry no `#[ignore]`, so a plain `cargo nextest run` filter can name them. The own-IP
//! proofs read the gvproxy binary from `GVPROXY_BIN`, and the none-box proofs compile their probe
//! with `gcc`. A gated host that lacks either fails the proof instead of skipping it.
//!
//! The own-IP proofs run the tap commands under `sudo`, because the daemon's `CAP_NET_ADMIN` is
//! absent on the unprivileged runner. The `minimald-root-integration` job discovers this binary by
//! its `_root_integration` suffix. To run locally you need unprivileged user namespaces, `sudo`,
//! `gcc` and a pinned gvproxy (`scripts/fetch-gvproxy.sh`):
//! `MINIMALD_NETNS_TEST=1 GVPROXY_BIN=... cargo test -p minimald --test netns_root_integration -- --include-ignored`
//!
//! Nextest indents what a test prints, which hides `::error` workflow commands from the Actions
//! annotation parser. The first line of every proof past its gates is `announce_to_the_runner`,
//! which posts the proof's name and panic through a stream that is not indented.
#![cfg(target_os = "linux")]
#![expect(
    clippy::disallowed_methods,
    reason = "an integration test cannot reach crate::traced, and traces nothing"
)]

use sandbox::NetPlan;
use sandbox::Network as _;
use sandbox::config::{BOX_FORBIDDEN_CAPABILITIES, BOX_GID, BOX_UID, Config, SandboxMapped};

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;

use boxes::BoxPolicy;
use minimald::net::classifier::{
    PROXY_LANE_SET, QUIC443_BLOCKED_DIR, QUIC443_LEAF_SET, quic443_blocked_leaf,
};
use minimald::net::switch::{BoxGate, attach_to_switch, open_tap, tap_netns_commands};
use minimald::net::{PtaskLease, SwitchClient, SwitchSubnet};
use minimald::nsenter::GROUP_GRACE;

fn gated() -> bool {
    if std::env::var_os("MINIMALD_NETNS_TEST").is_some() {
        return true;
    }
    eprintln!("skipping netns proof: MINIMALD_NETNS_TEST not set");
    false
}

/// Writes `line` to the stdout of the nextest process that forked this proof, through
/// `/proc/<ppid>/fd/1`. Nextest indents what a test prints, which hides `::error` commands from the
/// Actions annotation parser, and this stream is not indented. Best effort: off the CI runner, or
/// where the path will not open, nothing is written.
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

/// Names `proof` on the CI runner. A start line names the last proof that began when a run dies
/// without a panic, and a panic hook, installed once, posts the proof's name, panic site and reason
/// as an `::error` annotation. The hook chains the previous one.
fn announce_to_the_runner(proof: &str) {
    // Each test runs in its own process, so a process-wide name covers a panic on any thread.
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
                    "::error file={},line={},title={proof}::netns proof failed: {reason}",
                    location.file(),
                    location.line(),
                ));
            } else {
                tell_the_runner(&format!(
                    "::error title={proof}::netns proof failed: {reason}"
                ));
            }
            previous_hook(info);
        }));
    });
    tell_the_runner(&format!("minimald netns proof started: {proof}"));
}

fn gvproxy_bin() -> PathBuf {
    PathBuf::from(
        std::env::var("GVPROXY_BIN")
            .expect("GVPROXY_BIN must point at the gvproxy binary when MINIMALD_NETNS_TEST is set"),
    )
}

fn sudo(args: &[&str]) -> Output {
    Command::new("sudo")
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("spawn `sudo {}`: {e}", args.join(" ")))
}

/// C source for a static probe. Its first argument picks the mode. With none, it asserts that
/// `AF_UNIX`, `AF_INET` and `AF_INET6` sockets open, that loopback bind and connect work, that a
/// connect to a non-loopback address fails with `ENETUNREACH`, and that `AF_VSOCK` fails with
/// `EAFNOSUPPORT`. `hold` reports its working directory and `SHELL`, then sleeps forever. `caps`
/// reports its identity, capability sets and the errno of a raw, a stream and a vsock socket.
/// `group` forks a child that sleeps forever. `trap <marker>` forks a child whose SIGTERM handler
/// creates `<marker>` and exits, and `ignore` forks a child that ignores SIGTERM. Each forking
/// mode prints `forked` once its child is ready. `attach` checks the socket families and reports
/// like `hold`.
const SOCKET_PROBE_C: &str = r#"
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <errno.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <signal.h>
#include <fcntl.h>

/* The `trap` mode's SIGTERM handler: create the marker file, then exit.
 * open, close and _exit are async-signal-safe. */
static const char *marker_path;
static void on_term_write_marker(int sig) {
    (void)sig;
    int fd = open(marker_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) close(fd);
    _exit(0);
}

/* Two lines on stdout: the cwd hakoniwa chdir'd to and the SHELL it exported,
 * both of which the seccomp closure must carry across its command swap. */
static void report(void) {
    char cwd[4096];
    if (!getcwd(cwd, sizeof cwd)) { perror("getcwd"); _exit(30); }
    const char *shell = getenv("SHELL");
    printf("cwd=%s\nshell=%s\n", cwd, shell ? shell : "");
    fflush(stdout);
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "hold") == 0) {
        report();
        while (1) sleep(60);
    }

    /* The identity and capability sets the process exec'd with, then the one
     * capability-dependent operation: a raw socket, which NET-083 is about,
     * and a stream socket, which needs no capability and therefore still
     * works. One `key: value` line per fact, parsed by the caller. */
    if (argc > 1 && strcmp(argv[1], "caps") == 0) {
        FILE *status = fopen("/proc/self/status", "r");
        if (!status) { perror("fopen /proc/self/status"); return 30; }
        char line[256];
        while (fgets(line, sizeof line, status)) {
            if (strncmp(line, "Uid:", 4) == 0 || strncmp(line, "Gid:", 4) == 0 ||
                strncmp(line, "Cap", 3) == 0 || strncmp(line, "NoNewPrivs:", 11) == 0) {
                fputs(line, stdout);
            }
        }
        fclose(status);

        int fd = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
        printf("raw_socket_errno: %d\n", fd >= 0 ? 0 : errno);
        if (fd >= 0) close(fd);

        fd = socket(AF_INET, SOCK_STREAM, 0);
        printf("stream_socket_errno: %d\n", fd >= 0 ? 0 : errno);
        if (fd >= 0) close(fd);

        /* The namespace-bypass family: it reaches the host whatever network
         * namespace the caller sits in, so the seal every box runs under
         * refuses it even in a networked box whose inet sockets stay. */
        fd = socket(AF_VSOCK, SOCK_STREAM, 0);
        printf("vsock_socket_errno: %d\n", fd >= 0 ? 0 : errno);
        if (fd >= 0) close(fd);
        fflush(stdout);
        return 0;
    }

    /* A process with a descendant in its own process group: fork a child
     * that sleeps forever, say so, then wait forever. The group kill must
     * take the child as well as this process. */
    if (argc > 1 && strcmp(argv[1], "group") == 0) {
        pid_t pid = fork();
        if (pid < 0) { perror("fork"); return 40; }
        if (pid == 0) { while (1) sleep(60); }
        printf("forked\n");
        fflush(stdout);
        while (1) pause();
    }

    /* A group member that traps SIGTERM: fork a child whose handler writes
     * the marker file named by argv[2] and exits, then let the child say it
     * is ready. This process keeps SIGTERM's default action. */
    if (argc > 2 && strcmp(argv[1], "trap") == 0) {
        pid_t pid = fork();
        if (pid < 0) { perror("fork"); return 41; }
        if (pid == 0) {
            marker_path = argv[2];
            signal(SIGTERM, on_term_write_marker);
            printf("forked\n");
            fflush(stdout);
            while (1) pause();
        }
        while (1) pause();
    }

    /* A group member that ignores SIGTERM: fork a child that ignores it and
     * says it is ready. This process keeps SIGTERM's default action, so the
     * group SIGTERM ends it and leaves the child running. */
    if (argc > 1 && strcmp(argv[1], "ignore") == 0) {
        pid_t pid = fork();
        if (pid < 0) { perror("fork"); return 42; }
        if (pid == 0) {
            signal(SIGTERM, SIG_IGN);
            printf("forked\n");
            fflush(stdout);
            while (1) pause();
        }
        while (1) pause();
    }

    if (argc > 1 && strcmp(argv[1], "attach") == 0) {
        int fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) { perror("AF_UNIX after attach"); return 20; }
        close(fd);

        fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) { perror("AF_INET after attach"); return 21; }
        close(fd);

        fd = socket(AF_VSOCK, SOCK_STREAM, 0);
        if (fd >= 0) { close(fd); fprintf(stderr, "AF_VSOCK after attach unexpectedly succeeded\n"); return 23; }
        if (errno != EAFNOSUPPORT) { fprintf(stderr, "AF_VSOCK after attach wrong errno %d\n", errno); return 24; }

        report();
        return 0;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) { perror("AF_UNIX"); return 1; }
    close(fd);

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { perror("AF_INET"); return 2; }
    close(fd);

    fd = socket(AF_INET6, SOCK_STREAM, 0);
    if (fd < 0) { perror("AF_INET6"); return 4; }
    close(fd);

    /* Bind and connect on 127.0.0.1 must succeed: loopback is inside the
     * box, and the none seal admits the inet family its namespace confines. */
    {
        int listener = socket(AF_INET, SOCK_STREAM, 0);
        if (listener < 0) { perror("AF_INET listener"); return 11; }
        struct sockaddr_in lo = {0};
        lo.sin_family = AF_INET;
        lo.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        lo.sin_port = 0; /* ephemeral */
        if (bind(listener, (struct sockaddr *)&lo, sizeof lo) < 0) {
            perror("bind 127.0.0.1");
            close(listener);
            return 12;
        }
        if (listen(listener, 1) < 0) {
            perror("listen 127.0.0.1");
            close(listener);
            return 13;
        }
        socklen_t lo_len = sizeof lo;
        if (getsockname(listener, (struct sockaddr *)&lo, &lo_len) < 0) {
            perror("getsockname 127.0.0.1");
            close(listener);
            return 14;
        }
        int conn = socket(AF_INET, SOCK_STREAM, 0);
        if (conn < 0) { perror("AF_INET connector"); close(listener); return 15; }
        if (connect(conn, (struct sockaddr *)&lo, sizeof lo) < 0) {
            perror("connect 127.0.0.1");
            close(conn);
            close(listener);
            return 16;
        }
        close(conn);
        close(listener);
    }

    /* A connect to a non-loopback address must fail: the none box's network
     * namespace has no route to anything but lo. */
    {
        struct sockaddr_in addr = {0};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = 0x08080808; /* 8.8.8.8 */
        addr.sin_port = htons(53);
        fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) { perror("AF_INET for connect"); return 8; }
        if (connect(fd, (struct sockaddr *)&addr, sizeof addr) == 0) {
            close(fd);
            fprintf(stderr, "connect to 8.8.8.8 unexpectedly succeeded\n");
            return 9;
        }
        if (errno != ENETUNREACH) {
            fprintf(stderr, "connect to 8.8.8.8 wrong errno %d (expected ENETUNREACH %d)\n", errno, ENETUNREACH);
            close(fd);
            return 10;
        }
        close(fd);
    }

    fd = socket(AF_VSOCK, SOCK_STREAM, 0);
    if (fd >= 0) { close(fd); fprintf(stderr, "AF_VSOCK unexpectedly succeeded\n"); return 6; }
    if (errno != EAFNOSUPPORT) { fprintf(stderr, "AF_VSOCK wrong errno %d\n", errno); return 7; }

    return 0;
}
"#;

/// Compiles the socket-family probe statically and returns its path.
///
/// Panics when no C compiler is on `PATH` instead of skipping. Every caller is on a host that
/// promised to run the proof, and a skip would be a vacuous pass on a security proof.
fn compile_socket_probe(base: &Path) -> PathBuf {
    let src = base.join("socket_probe.c");
    let bin = base.join("socket_probe");
    std::fs::write(&src, SOCKET_PROBE_C).expect("writing socket probe source");
    let status = Command::new("gcc")
        .args(["-static", "-o"])
        .arg(&bin)
        .arg(&src)
        .status();
    let status = match status {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            panic!(
                "gcc not found: the netns proofs are gated on \
                 MINIMALD_NETNS_TEST, so this host promised to run them; \
                 install a C compiler (build-essential on Ubuntu) rather \
                 than letting a security proof pass without asserting \
                 anything (spawn error: {e})"
            );
        }
        Err(e) => panic!("spawning gcc to compile socket probe: {e}"),
    };
    assert!(
        status.success(),
        "gcc failed to compile socket probe: {status:?}"
    );
    bin
}

/// Creates a minimal rootfs directory holding the probe at `/usr/bin/probe`. `usr/bin` and
/// `usr/lib` must exist for the symlinks the sandbox layer makes (`/bin` and `usr/lib64`).
fn probe_rootfs(dir: &Path, probe: &Path) {
    let usr_bin = dir.join("usr").join("bin");
    std::fs::create_dir_all(&usr_bin).expect("create rootfs usr/bin dir");
    std::fs::copy(probe, usr_bin.join("probe")).expect("copy probe into rootfs");
    std::fs::create_dir_all(dir.join("usr").join("lib")).expect("create rootfs usr/lib dir");
    // An empty /etc satisfies hakoniwa's rootfs setup without a host /etc bind, which can trip over
    // locked mount flags on restricted runners.
    std::fs::create_dir_all(dir.join("etc")).expect("create rootfs etc dir");
}

fn shim() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_minimald"))
}

fn sudo_ok(label: &str, args: &[&str]) {
    let out = sudo(args);
    assert!(
        out.status.success(),
        "{label} (`sudo {}`) failed: status={:?}\nstderr={}",
        args.join(" "),
        out.status.code(),
        String::from_utf8_lossy(&out.stderr),
    );
}

/// The session id and controlling-terminal number of `pid`, from `/proc/<pid>/stat`.
fn proc_session_and_tty(pid: u32) -> (u32, i32) {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .unwrap_or_else(|e| panic!("reading /proc/{pid}/stat for the launch-path check: {e}"));
    // The comm field may itself contain a ')', so parse after the last one. The fields after it
    // are state(0) ppid(1) pgrp(2) session(3) tty_nr(4).
    let after_comm = stat
        .rsplit_once(')')
        .expect("/proc/<pid>/stat always carries a parenthesised comm field")
        .1;
    let fields: Vec<&str> = after_comm.split_ascii_whitespace().collect();
    let session: u32 = fields[3].parse().expect("the session field is a number");
    let tty_nr: i32 = fields[4].parse().expect("the tty_nr field is a number");
    (session, tty_nr)
}

/// A none box refuses every socket family that reaches outside the sandbox, `AF_VSOCK` included,
/// while its own loopback stays usable.
///
/// The plan comes from the production `NoNet` provider, which builds every no-net consumer's
/// sandbox, rather than from `NetPlan::none()`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn network_none_blocks_all_outside_sockets() {
    if !gated() {
        return;
    }
    announce_to_the_runner("network_none_blocks_all_outside_sockets");

    let rootfs_tmp =
        tempfile::tempdir_in(proof_base_dir()).expect("rootfs temp dir under the box base");
    let probe = compile_socket_probe(rootfs_tmp.path());
    let source = rootfs_tmp.path().join("rootfs-src");
    probe_rootfs(&source, &probe);

    let no_net = sandbox::NoNet
        .plan()
        .await
        .expect("the production NoNet provider plans do not fail");
    assert!(
        no_net.blocks_outside_sockets(),
        "the NoNet provider must seal every consumer it plans, tasks included"
    );

    let config = Config::new("none-sockets")
        .with_rootfs(std::iter::once(SandboxMapped::Dir(source)))
        .with_dns(false)
        .with_plan(no_net);
    let tmp = tempfile::tempdir_in(proof_base_dir()).expect("sandbox temp dir under the box base");
    let mut sandbox = config
        .build(tmp.path().join("sandbox"), ())
        .await
        .expect("building none-box sandbox");
    let plan = sandbox.built_in_plan();
    let container = sandbox
        .new_container(&plan)
        .expect("building none-box container");

    let mut child = sandbox
        .command(
            &container,
            "/usr/bin/probe",
            [""; 0],
            std::iter::empty::<(&str, &str)>(),
        )
        .expect("building probe command")
        .spawn()
        .expect("spawning probe in none box");
    let status = tokio::time::timeout(
        Duration::from_secs(30),
        tokio::task::spawn_blocking(move || child.wait()),
    )
    .await
    .expect("waiting for probe timed out")
    .expect("spawn_blocking join")
    .expect("waiting for probe");
    assert!(
        status.success(),
        "probe in none box did not report all outside sockets blocked: {status:?}"
    );
}

/// A none box launched the way the session host launches it stays attachable. The box's process
/// is its own session leader holding the pty as its controlling terminal, and an injected process
/// creates `AF_UNIX` and `AF_INET` sockets, is refused `AF_VSOCK`, and starts in the box's cwd with
/// `SHELL` set.
///
/// The none-box launch swaps the built command for a seccomp closure. The swap must keep
/// `Runctl::NewSession`, the cwd, and the `SHELL` the session host sets after `Sandbox::command`
/// returns.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn network_none_attach_works() {
    if !gated() {
        return;
    }
    announce_to_the_runner("network_none_attach_works");
    use minimald::box_runtime::{Pty, WinSize};
    use minimald::nsenter::{Injection, session_leader_pid};
    use std::io::{BufRead as _, Read as _};

    const PROBE_SHELL: &str = "/usr/bin/probe";

    let rootfs_tmp =
        tempfile::tempdir_in(proof_base_dir()).expect("rootfs temp dir under the box base");
    let probe = compile_socket_probe(rootfs_tmp.path());
    let source = rootfs_tmp.path().join("rootfs-src");
    probe_rootfs(&source, &probe);

    let config = Config::new("none-attach")
        .with_rootfs(std::iter::once(SandboxMapped::Dir(source)))
        .with_dns(false)
        .with_plan(NetPlan::none());
    let tmp = tempfile::tempdir_in(proof_base_dir()).expect("sandbox temp dir under the box base");
    let mut sandbox = config
        .build(tmp.path().join("sandbox"), ())
        .await
        .expect("building none-box sandbox");
    let plan = sandbox.built_in_plan();
    let mut container = sandbox
        .new_container(&plan)
        .expect("building none-box container");
    // The box becomes its own session leader before `Sandbox::command` builds the command, so the
    // seccomp closure swap has to carry the runctl to the child hakoniwa forks.
    container.set_session_leader();

    let expected_cwd = sandbox.command_cwd().expect("resolving sandbox cwd");
    let expected_report = vec![
        format!("cwd={expected_cwd}"),
        format!("shell={PROBE_SHELL}"),
    ];

    let mut hold = sandbox
        .command(
            &container,
            "/usr/bin/probe",
            ["hold"],
            std::iter::empty::<(&str, &str)>(),
        )
        .expect("building hold command");
    // Set after `command()` returns, exactly as the session host sets `SHELL`.
    hold.env("SHELL", PROBE_SHELL);
    // The terminal goes on stdin, the fd hakoniwa's `TIOCSCTTY` acts on. Stdout stays a pipe so the
    // report arrives byte-exact. The pair must outlive the box: closing the master while the box
    // runs would SIGHUP it.
    let pty = Pty::open(WinSize {
        rows: 24,
        cols: 80,
        xpixel: 0,
        ypixel: 0,
    })
    .expect("opening the launch-path pty");
    hold.stdin(hakoniwa::Stdio::from(
        pty.dup_slave_fd()
            .expect("duplicating the launch-path pty slave"),
    ));
    // The hold program can outlive its supervisor when its parent-death signal does not land, and
    // a process holding the test's own streams past the proof's exit fails the lane with no
    // message of the proof's own. So both report streams are the proof's own pipes.
    hold.stdout(hakoniwa::Stdio::MakePipe);
    hold.stderr(hakoniwa::Stdio::MakePipe);
    let mut child = hold.spawn().expect("spawning hold process in none box");

    let hold_stdout = child.stdout.take().expect("hold process stdout pipe");
    let mut hold_stderr = child.stderr.take().expect("hold process stderr pipe");
    let mut guard = LiveBox::new(child);
    let hold_report = tokio::time::timeout(
        Duration::from_secs(30),
        tokio::task::spawn_blocking(move || {
            std::io::BufReader::new(hold_stdout)
                .lines()
                .take(2)
                .collect::<Result<Vec<String>, _>>()
                .expect("reading the hold process report")
        }),
    )
    .await
    .expect("hold process report timed out")
    .expect("spawn_blocking join");
    if hold_report != expected_report {
        // The hold process is gone, so say how it died. A launch that never reached the program
        // (hakoniwa exits 125 in mount setup) reads differently from one that started it without
        // its cwd or `SHELL`.
        let end = guard.stop();
        let mut stderr = Vec::new();
        let _drained = hold_stderr.read_to_end(&mut stderr);
        panic!(
            "the none-box launch lost the command's cwd or SHELL across the \
             seccomp closure swap: expected {expected_report:?}, got \
             {hold_report:?}; the hold process exited with {end:?}\nstderr: {}",
            String::from_utf8_lossy(&stderr)
        );
    }

    let leader =
        session_leader_pid(guard.child_id()).expect("resolving the none box's session leader pid");
    guard.holds(leader);

    let (session, tty_nr) = proc_session_and_tty(leader);
    assert_eq!(
        session, leader,
        "the none-box launch lost Runctl::NewSession across the seccomp \
         closure swap: the box's process is not its own session leader, so \
         an attach would find no session to hand a terminal to"
    );
    assert_ne!(
        tty_nr, 0,
        "the none-box launch acquired no controlling terminal: hakoniwa's \
         TIOCSCTTY needs the pty slave on the box's stdin, so a swap that \
         dropped the stdio or the session-leader runctl would start the box \
         without a terminal"
    );

    let mut env = sandbox.command_env();
    env.insert("SHELL".to_string(), PROBE_SHELL.to_string());
    let injection = Injection::new(leader, "/usr/bin/probe", ["attach"])
        .with_shim(shim())
        .with_cwd(expected_cwd)
        .with_env(env)
        .seal_none_box();
    let output = tokio::time::timeout(
        Duration::from_secs(30),
        tokio::task::spawn_blocking(move || {
            injection
                .command()
                .expect("building injection command")
                .output()
                .expect("running injected attach probe")
        }),
    )
    .await
    .expect("injected attach probe timed out")
    .expect("spawn_blocking join");

    let _stopped = guard.stop();

    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        output.status.success(),
        "attach probe in none box failed: status={:?}\nstderr={stderr}",
        output.status.code(),
    );
    let attach_report: Vec<String> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        attach_report, expected_report,
        "the injected process did not start in the box's cwd with its SHELL (stderr={stderr})"
    );
}

/// What a box's base directory must leave room for: the `sandbox` level, the directory
/// `Config::build` makes inside it (`<name>-<timestamp>-<attempt>-<pid>`, with `none-sockets` the
/// longest name this file passes), and the box's environment socket.
///
/// The socket path goes into the 108-byte `sockaddr_un::sun_path`, and the bind fails with
/// `EINVAL` when it does not fit. `crates/sandbox/tests/caps_root_integration.rs` duplicates this
/// plumbing, the runner channel, the report parser and `assert_box_credentials`, because test
/// binaries cannot share helpers. A change to any of it is made in both files.
const BELOW_BASE: &str = "/sandbox/none-sockets-1790441721-0-1048576/run/minenv_sock";

/// The longest path an `AF_UNIX` socket may take: `sockaddr_un::sun_path`
/// holds 108 bytes including the terminating NUL.
const SUN_PATH_MAX: usize = 107;

/// The first directory on this host that can host a box. Panics listing why each candidate was
/// refused when none can.
///
/// No single directory works everywhere:
///
/// * The box's environment socket lives at `<base>/run/minenv_sock`, so the base must be short
///   enough for an `AF_UNIX` path. A checkout is not.
/// * hakoniwa bind-mounts every rootfs subdirectory read-only and remounts it inside a user
///   namespace, which cannot clear a flag the underlying mount holds. A `nodev` tmpfs, which an
///   ordinary `/tmp` is, refuses it with `EPERM`, and a `noexec` filesystem could not run the
///   probe.
///
/// Every proof builds its rootfs source and its sandbox under the one base, because the layer
/// assembles the rootfs as a hardlink farm over the source.
fn proof_base_dir() -> PathBuf {
    let mut refusals = Vec::new();
    let chosen =
        proof_base_dir_candidates()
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
    // nextest shows a test's stderr only when the test fails, which is when this context is
    // needed.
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

/// The directories to try, in preference order.
fn proof_base_dir_candidates() -> Vec<PathBuf> {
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

fn hosts_a_box(candidate: &Path) -> Result<(), String> {
    use nix::sys::statfs::statfs;
    use nix::sys::statvfs::FsFlags;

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

/// The credential state a process must exec with, read from the probe's
/// report: the box uid and gid in every id field, `no_new_privs` set, every
/// capability set exec clears empty, and the bounding set — the one set an
/// exec does not clear — holding none of the capabilities no box may hold.
fn assert_box_credentials(report: &BTreeMap<String, String>, what: &str) {
    // A box process is never root inside its own user namespace, which is what makes exec clear
    // the capability sets.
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
                "{what}: the process must exec as the box uid/gid {expected} in every \
                 {key} field: {value}"
            );
        }
    }

    assert_eq!(
        reported(report, "NoNewPrivs", what),
        "1",
        "{what}: the no_new_privs bit must be set, so no file capability or \
         setuid bit can restore a privilege"
    );

    for set in ["CapPrm", "CapEff", "CapInh", "CapAmb"] {
        let mask = capability_mask(report, set, what);
        assert_eq!(
            mask, 0,
            "{what}: {set} must be empty — the process execs as the \
             unprivileged box uid with no_new_privs set, so exec clears it"
        );
    }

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

/// The probe's report line for `key`, or a panic that carries the report that did arrive.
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

/// A box a proof holds up for an injection, stopped on every exit path.
///
/// The program the box holds dies from its supervisor's `PDEATHSIG`, and nothing else reaps it. A
/// proof that fails before its own cleanup would leave a live process in the proof's process
/// group, and the runner would report that instead of the failing assertion. `stop` therefore runs
/// on drop as well as on request: SIGKILL to the supervisor, `wait`, then a wait for the program
/// to be gone.
struct LiveBox {
    child: hakoniwa::Child,
    /// The program the injection targets, once the box has reported.
    leader: Option<i32>,
}

impl LiveBox {
    fn new(child: hakoniwa::Child) -> Self {
        Self {
            child,
            leader: None,
        }
    }

    /// Records the pid the injection is aimed at, so `stop` can tell the program is gone. Held as
    /// the `i32` `libc::kill` takes.
    fn holds(&mut self, leader: u32) {
        self.leader = Some(i32::try_from(leader).expect("the program pid fits an i32"));
    }

    /// The supervisor's pid, which the session leader is looked up from.
    fn child_id(&self) -> u32 {
        self.child.id()
    }

    /// Stops the box and waits out what it held. Safe to call twice: hakoniwa ignores `kill` on a
    /// reaped child and `wait` returns the status it collected, so the drop after a stop is a
    /// no-op.
    fn stop(&mut self) -> hakoniwa::Result<hakoniwa::ExitStatus> {
        let _signalled = self.child.kill();
        let status = self.child.wait()?;
        if let Some(leader) = self.leader {
            let program = format!("/proc/{leader}");
            // The program is the supervisor's child, not this proof's. Signal it directly too, so a
            // host where the death signal did not survive the launch cannot leave a live process,
            // which the lane reports with no message of the proof's own.
            // SAFETY: `kill` is an async-signal-safe syscall taking a pid this
            // proof created and a valid signal; it reports ESRCH when the
            // program is already gone, which is the state being asked for, so
            // the return value carries nothing to act on.
            let _already_gone = unsafe { libc::kill(leader, libc::SIGKILL) };
            // The signal has usually landed already. The loop absorbs scheduling delay.
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while Path::new(&program).exists() && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            if Path::new(&program).exists() {
                eprintln!("warning: program {leader} outlived the box that ran it");
            }
        }
        Ok(status)
    }
}

impl Drop for LiveBox {
    fn drop(&mut self) {
        // Best effort: a stop that fails is reported by whatever failure made
        // the proof drop the box mid-flight.
        let _stopped = self.stop();
    }
}

/// A process injected into a running box, the `nsenter` shim joined to the box's namespaces, execs
/// with the box's credentials, so joining a box does not bypass the posture every box process
/// execs with.
///
/// The box is an open one (a host plan) whose seal admits the inet family the probe's raw and
/// stream sockets use, so only the missing capability can refuse the raw socket.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn injected_process_lacks_cap_net_raw() {
    if let Some(reason) = sandbox::user_namespaces_restriction() {
        eprintln!(
            "skipping injected_process_lacks_cap_net_raw: this host denies the \
             unprivileged user namespace every sandbox starts by unsharing: \
             {reason}"
        );
        return;
    }
    announce_to_the_runner("injected_process_lacks_cap_net_raw");
    use minimald::nsenter::{Injection, session_leader_pid};
    use std::io::{BufRead as _, Read as _};

    let proofs = proof_base_dir();
    let no_base_dir = format!("base temp dir under {}", proofs.display());
    let base = tempfile::tempdir_in(&proofs).expect(&no_base_dir);
    let probe = compile_socket_probe(base.path());
    let source = base.path().join("rootfs-src");
    probe_rootfs(&source, &probe);

    let config = Config::new("caps-inject")
        .with_rootfs(std::iter::once(SandboxMapped::Dir(source)))
        .with_dns(false)
        .with_plan(NetPlan::host());
    let no_sandbox_dir = format!("sandbox temp dir under {}", proofs.display());
    let sandbox_base = tempfile::tempdir_in(&proofs).expect(&no_sandbox_dir);
    let mut sandbox = config
        .build(sandbox_base.path().join("sandbox"), ())
        .await
        .expect("building the open-box sandbox");
    let plan = sandbox.built_in_plan();
    let container = sandbox
        .new_container(&plan)
        .expect("building the open-box container");

    let mut hold = sandbox
        .command(
            &container,
            "/usr/bin/probe",
            ["hold"],
            std::iter::empty::<(&str, &str)>(),
        )
        .expect("building hold command");
    hold.stdout(hakoniwa::Stdio::MakePipe);
    hold.stderr(hakoniwa::Stdio::MakePipe);
    let mut child = hold.spawn().expect("spawning hold process in open box");

    // The hold report proves the launch reached the program the injection targets. A host that
    // cannot build the box exits 125 in hakoniwa's mount setup, before any report.
    let hold_stdout = child.stdout.take().expect("hold process stdout pipe");
    // The launch path reports what went wrong on stderr, so the proof takes the stream to put it
    // in its own failure.
    let mut hold_stderr = child.stderr.take().expect("hold process stderr pipe");
    let mut guard = LiveBox::new(child);
    let hold_report = tokio::time::timeout(
        Duration::from_secs(30),
        tokio::task::spawn_blocking(move || {
            std::io::BufReader::new(hold_stdout)
                .lines()
                .take(2)
                .collect::<Result<Vec<String>, _>>()
                .expect("reading the hold process report")
        }),
    )
    .await
    .expect("hold process report timed out")
    .expect("spawn_blocking join");
    if !hold_report
        .first()
        .is_some_and(|line| line.starts_with("cwd="))
    {
        let end = guard.stop();
        let mut stderr = Vec::new();
        let _drained = hold_stderr.read_to_end(&mut stderr);
        panic!(
            "the hold process did not report: {hold_report:?}\nstatus: {end:?}\nstderr: {}",
            String::from_utf8_lossy(&stderr)
        );
    }

    let leader =
        session_leader_pid(guard.child_id()).expect("resolving the open box's program pid");
    guard.holds(leader);

    let injection = Injection::new(leader, "/usr/bin/probe", ["caps"])
        .with_shim(shim())
        .with_cwd(sandbox.command_cwd().expect("resolving sandbox cwd"))
        .with_env(sandbox.command_env());
    let output = tokio::time::timeout(
        Duration::from_secs(30),
        tokio::task::spawn_blocking(move || {
            injection
                .command()
                .expect("building injection command")
                .output()
                .expect("running injected capability probe")
        }),
    )
    .await
    .expect("injected capability probe timed out")
    .expect("spawn_blocking join");

    let _stopped = guard.stop();

    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        output.status.success(),
        "capability probe injected into an open box failed: status={:?}\nstderr={stderr}",
        output.status.code(),
    );
    let report = parse_report(&String::from_utf8_lossy(&output.stdout));
    assert_box_credentials(&report, "the injected process");

    let raw = reported_errno(&report, "raw_socket_errno", "the injected process");
    assert_eq!(
        raw,
        libc::EPERM,
        "the injected process's raw socket attempt must be refused for lack \
         of the capability, not by a filter or a missing network"
    );
    let stream = reported_errno(&report, "stream_socket_errno", "the injected process");
    assert_eq!(
        stream, 0,
        "the injected process must still be able to open an ordinary socket: \
         the box's posture denies capabilities, not networking"
    );
}

/// Whether `pid` is gone or a zombie, per `/proc/<pid>/stat`. The grandchild
/// is reparented to the box's PID 1, which need not reap it, so a zombie
/// counts as dead.
fn dead_or_zombie(pid: u32) -> bool {
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return true;
    };
    stat.rsplit_once(')')
        .and_then(|(_, rest)| rest.split_whitespace().next())
        .is_some_and(|state| state == "Z")
}

/// What a group-kill proof observed about the shim, the injected process and its grandchild.
struct GroupKillOutcome {
    status: std::process::ExitStatus,
    shim_exit_after: Duration,
    grandchild_alive_mid_grace: bool,
    injected: u32,
    injected_dead: bool,
    grandchild: u32,
    grandchild_dead: bool,
    marker_exists: bool,
}

/// The marker file the `trap` probe's SIGTERM handler creates, inside the box.
const GROUP_KILL_MARKER: &str = "/tmp/group-kill-marker";

/// Injects `/usr/bin/probe <probe_args>` into an open box, waits for it to fork its grandchild,
/// SIGTERMs the injection shim the way the daemon does when an exec's client is gone
/// (`TokioProcess::start_kill`), and reports what became of the shim and the injected group.
///
/// `None` when the host denies the unprivileged user namespace every sandbox starts by unsharing.
/// The caller skips.
async fn group_kill_proof(name: &str, probe_args: &[&str]) -> Option<GroupKillOutcome> {
    if let Some(reason) = sandbox::user_namespaces_restriction() {
        eprintln!(
            "skipping {name}: this host denies the unprivileged user namespace \
             every sandbox starts by unsharing: {reason}"
        );
        return None;
    }
    announce_to_the_runner(name);
    use minimald::nsenter::{Injection, session_leader_pid};
    use std::io::BufRead as _;

    let proofs = proof_base_dir();
    let no_base_dir = format!("base temp dir under {}", proofs.display());
    let base = tempfile::tempdir_in(&proofs).expect(&no_base_dir);
    let probe = compile_socket_probe(base.path());
    let source = base.path().join("rootfs-src");
    probe_rootfs(&source, &probe);

    let config = Config::new("group-kill")
        .with_rootfs(std::iter::once(SandboxMapped::Dir(source)))
        .with_dns(false)
        .with_plan(NetPlan::host());
    let no_sandbox_dir = format!("sandbox temp dir under {}", proofs.display());
    let sandbox_base = tempfile::tempdir_in(&proofs).expect(&no_sandbox_dir);
    let mut sandbox = config
        .build(sandbox_base.path().join("sandbox"), ())
        .await
        .expect("building the open-box sandbox");
    let plan = sandbox.built_in_plan();
    let container = sandbox
        .new_container(&plan)
        .expect("building the open-box container");

    let mut hold = sandbox
        .command(
            &container,
            "/usr/bin/probe",
            ["hold"],
            std::iter::empty::<(&str, &str)>(),
        )
        .expect("building hold command");
    hold.stdout(hakoniwa::Stdio::MakePipe);
    let mut child = hold.spawn().expect("spawning hold process in open box");
    let hold_stdout = child.stdout.take().expect("hold process stdout pipe");
    let mut guard = LiveBox::new(child);
    let hold_report = tokio::task::spawn_blocking(move || {
        let mut line = String::new();
        let _read = std::io::BufReader::new(hold_stdout).read_line(&mut line);
        line
    })
    .await
    .expect("spawn_blocking join");
    if !hold_report.starts_with("cwd=") {
        let end = guard.stop();
        panic!("the hold process did not report: {hold_report:?}\nstatus: {end:?}");
    }
    let leader =
        session_leader_pid(guard.child_id()).expect("resolving the open box's program pid");
    guard.holds(leader);

    let injection = Injection::new(leader, "/usr/bin/probe", probe_args.iter().copied())
        .with_shim(shim())
        .with_cwd(sandbox.command_cwd().expect("resolving sandbox cwd"))
        .with_env(sandbox.command_env());
    let outcome = tokio::time::timeout(
        Duration::from_secs(30),
        tokio::task::spawn_blocking(move || {
            let mut shim = injection
                .command()
                .expect("building injection command")
                .stdout(std::process::Stdio::piped())
                .spawn()
                .expect("spawning the injection shim");
            let mut line = String::new();
            std::io::BufReader::new(shim.stdout.take().expect("piped stdout"))
                .read_line(&mut line)
                .expect("reading the probe's fork report");
            assert_eq!(line.trim(), "forked", "the probe did not fork");

            // Host pids: the shim's sole child is the injected probe, whose
            // sole child is the grandchild it forked.
            let injected = session_leader_pid(shim.id()).expect("resolving the injected pid");
            let grandchild = session_leader_pid(injected).expect("resolving the grandchild pid");

            let shim_pid = i32::try_from(shim.id()).expect("the shim pid fits an i32");
            let signalled = std::time::Instant::now();
            // SAFETY: `kill` is a plain syscall on a pid this proof spawned.
            assert_eq!(unsafe { libc::kill(shim_pid, libc::SIGTERM) }, 0);
            std::thread::sleep(Duration::from_millis(500));
            let grandchild_alive_mid_grace = !dead_or_zombie(grandchild);
            let status = shim.wait().expect("reaping the shim");
            let shim_exit_after = signalled.elapsed();

            // From the SIGTERM: the grace period, then a margin for the
            // SIGKILL to land.
            let deadline = signalled + GROUP_GRACE + Duration::from_secs(2);
            while !dead_or_zombie(grandchild) && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            (
                status,
                shim_exit_after,
                grandchild_alive_mid_grace,
                injected,
                grandchild,
            )
        }),
    )
    .await
    .unwrap_or_else(|_| panic!("{name}: the group-kill proof timed out"))
    .expect("spawn_blocking join");
    let (status, shim_exit_after, grandchild_alive_mid_grace, injected, grandchild) = outcome;
    let grandchild_dead = dead_or_zombie(grandchild);
    let injected_dead = dead_or_zombie(injected);
    // The box's mount namespace, through its still-running program.
    let marker_exists = Path::new(&format!("/proc/{leader}/root{GROUP_KILL_MARKER}")).exists();

    let _stopped = guard.stop();

    Some(GroupKillOutcome {
        status,
        shim_exit_after,
        grandchild_alive_mid_grace,
        injected,
        injected_dead,
        grandchild,
        grandchild_dead,
        marker_exists,
    })
}

/// The daemon cancels an exec whose client is gone with a SIGTERM to the injection shim. The shim
/// forwards it to the injected process's whole process group, which `setpgid(0, 0)` in the shim's
/// pre-exec made, so a grandchild dies with it instead of running on under the box's PID 1. Every
/// member keeps SIGTERM's default action, so the shim exits well inside its grace period. Exit
/// code 128 + SIGTERM proves the shim's handler ran, because the default disposition would kill
/// the shim by the signal, with no code.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sigterm_to_the_shim_kills_the_injected_group() {
    let name = "sigterm_to_the_shim_kills_the_injected_group";
    let Some(outcome) = group_kill_proof(name, &["group"]).await else {
        return;
    };
    assert_eq!(
        outcome.status.code(),
        Some(128 + libc::SIGTERM),
        "the shim must exit through its SIGTERM handler: {:?}",
        outcome.status
    );
    assert!(
        outcome.injected_dead,
        "the injected process {} survived",
        outcome.injected
    );
    assert!(
        outcome.grandchild_dead,
        "the grandchild {} survived the group kill",
        outcome.grandchild
    );
    assert!(
        outcome.shim_exit_after < GROUP_GRACE,
        "a group that dies of its SIGTERM must not be held for the whole grace \
         period: the shim took {:?}",
        outcome.shim_exit_after
    );
}

/// Ending an exec is SIGTERM, a grace period, then SIGKILL, so a member that
/// traps SIGTERM gets to run its trap: the probe's grandchild creates a marker
/// file in its SIGTERM handler. An immediate SIGKILL would leave no marker.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_group_member_that_traps_sigterm_runs_its_trap() {
    let name = "a_group_member_that_traps_sigterm_runs_its_trap";
    let Some(outcome) = group_kill_proof(name, &["trap", GROUP_KILL_MARKER]).await else {
        return;
    };
    assert_eq!(
        outcome.status.code(),
        Some(128 + libc::SIGTERM),
        "the shim must exit through its SIGTERM handler: {:?}",
        outcome.status
    );
    assert!(
        outcome.marker_exists,
        "the grandchild's SIGTERM trap did not run: no {GROUP_KILL_MARKER} in the box"
    );
    assert!(
        outcome.grandchild_dead,
        "the grandchild {} survived its own trap",
        outcome.grandchild
    );
}

/// The group leader dies of the SIGTERM while a grandchild ignores it. The shim holds the group
/// until the grace period runs out and then SIGKILLs it, so the grandchild is still running half a
/// second in and dead (or a zombie) within the grace period plus a margin.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_group_member_that_ignores_sigterm_is_sigkilled_after_the_grace() {
    let name = "a_group_member_that_ignores_sigterm_is_sigkilled_after_the_grace";
    let Some(outcome) = group_kill_proof(name, &["ignore"]).await else {
        return;
    };
    assert_eq!(
        outcome.status.code(),
        Some(128 + libc::SIGTERM),
        "the shim must exit through its SIGTERM handler: {:?}",
        outcome.status
    );
    assert!(
        outcome.injected_dead,
        "the injected process {} survived its SIGTERM",
        outcome.injected
    );
    assert!(
        outcome.grandchild_alive_mid_grace,
        "the grandchild {} was killed before the grace period ran out",
        outcome.grandchild
    );
    assert!(
        outcome.grandchild_dead,
        "the grandchild {} ignoring SIGTERM survived the grace period's SIGKILL",
        outcome.grandchild
    );
    assert!(
        outcome.shim_exit_after >= GROUP_GRACE.saturating_sub(Duration::from_millis(500)),
        "the shim exited after {:?}, before the grace period ran out",
        outcome.shim_exit_after
    );
    assert!(
        outcome.shim_exit_after < GROUP_GRACE + Duration::from_secs(2),
        "the shim took {:?}, past the grace period plus a margin",
        outcome.shim_exit_after
    );
}

/// A process injected into a running box carries the box's socket-family seal. The launch filter
/// is inherited only by children of the filtered process, so the injection shim reinstalls it
/// after joining: the full seal for a none box, the confined-families seal for every other box.
///
/// The box here is a networked one (a host plan), so the injected process must be refused
/// `AF_VSOCK` while its `AF_INET` stream sockets work. The host-side control below shows an
/// unfiltered process creates the vsock socket wherever the kernel can, and the full none seal
/// would refuse the stream socket too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn joined_process_refuses_namespace_bypass_families() {
    if let Some(reason) = sandbox::user_namespaces_restriction() {
        eprintln!(
            "skipping joined_process_refuses_namespace_bypass_families: this \
             host denies the unprivileged user namespace every sandbox starts \
             by unsharing: {reason}"
        );
        return;
    }
    announce_to_the_runner("joined_process_refuses_namespace_bypass_families");
    use minimald::nsenter::{Injection, session_leader_pid};
    use std::io::{BufRead as _, Read as _};

    let proofs = proof_base_dir();
    let no_base_dir = format!("base temp dir under {}", proofs.display());
    let base = tempfile::tempdir_in(&proofs).expect(&no_base_dir);
    let probe = compile_socket_probe(base.path());

    // The control: the same probe run host-side, unfiltered, so the refusal below is the seal's and
    // not what a kernel without vsock support answers to everything.
    let control = Command::new(&probe)
        .arg("caps")
        .output()
        .expect("running the host-side control probe");
    assert!(
        control.status.success(),
        "the host-side control probe failed: {:?}",
        control.status.code(),
    );
    let control_report = parse_report(&String::from_utf8_lossy(&control.stdout));
    let host_vsock = reported_errno(&control_report, "vsock_socket_errno", "the control process");
    if host_vsock != 0 {
        eprintln!(
            "note: this kernel creates no AF_VSOCK sockets unfiltered (errno \
             {host_vsock}), so the refusal the box is held to is also what it \
             already answers; the stream socket below still separates the \
             confined seal from the full one"
        );
    }

    let source = base.path().join("rootfs-src");
    probe_rootfs(&source, &probe);

    let config = Config::new("join-vsock")
        .with_rootfs(std::iter::once(SandboxMapped::Dir(source)))
        .with_dns(false)
        .with_plan(NetPlan::host());
    let no_sandbox_dir = format!("sandbox temp dir under {}", proofs.display());
    let sandbox_base = tempfile::tempdir_in(&proofs).expect(&no_sandbox_dir);
    let mut sandbox = config
        .build(sandbox_base.path().join("sandbox"), ())
        .await
        .expect("building the host-address box");
    let plan = sandbox.built_in_plan();
    let container = sandbox
        .new_container(&plan)
        .expect("building the host-address container");

    let mut hold = sandbox
        .command(
            &container,
            "/usr/bin/probe",
            ["hold"],
            std::iter::empty::<(&str, &str)>(),
        )
        .expect("building hold command");
    hold.stdout(hakoniwa::Stdio::MakePipe);
    hold.stderr(hakoniwa::Stdio::MakePipe);
    let mut child = hold
        .spawn()
        .expect("spawning hold process in host-address box");

    // The hold report proves the launch reached the program the injection targets. A host that
    // cannot build the box exits 125 in hakoniwa's mount setup, before any report.
    let hold_stdout = child.stdout.take().expect("hold process stdout pipe");
    let mut hold_stderr = child.stderr.take().expect("hold process stderr pipe");
    let mut guard = LiveBox::new(child);
    let hold_report = tokio::time::timeout(
        Duration::from_secs(30),
        tokio::task::spawn_blocking(move || {
            std::io::BufReader::new(hold_stdout)
                .lines()
                .take(2)
                .collect::<Result<Vec<String>, _>>()
                .expect("reading the hold process report")
        }),
    )
    .await
    .expect("hold process report timed out")
    .expect("spawn_blocking join");
    if !hold_report
        .first()
        .is_some_and(|line| line.starts_with("cwd="))
    {
        let end = guard.stop();
        let mut stderr = Vec::new();
        let _drained = hold_stderr.read_to_end(&mut stderr);
        panic!(
            "the hold process did not report: {hold_report:?}\nstatus: {end:?}\nstderr: {}",
            String::from_utf8_lossy(&stderr)
        );
    }

    let leader =
        session_leader_pid(guard.child_id()).expect("resolving the host-address box's program pid");
    guard.holds(leader);

    let injection = Injection::new(leader, "/usr/bin/probe", ["caps"])
        .with_shim(shim())
        .with_cwd(sandbox.command_cwd().expect("resolving sandbox cwd"))
        .with_env(sandbox.command_env());
    let output = tokio::time::timeout(
        Duration::from_secs(30),
        tokio::task::spawn_blocking(move || {
            injection
                .command()
                .expect("building injection command")
                .output()
                .expect("running injected seal probe")
        }),
    )
    .await
    .expect("injected seal probe timed out")
    .expect("spawn_blocking join");

    let _stopped = guard.stop();

    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        output.status.success(),
        "seal probe injected into a host-address box failed: status={:?}\nstderr={stderr}",
        output.status.code(),
    );
    let report = parse_report(&String::from_utf8_lossy(&output.stdout));
    assert_box_credentials(&report, "the injected process");

    let vsock = reported_errno(&report, "vsock_socket_errno", "the injected process");
    assert_eq!(
        vsock,
        libc::EAFNOSUPPORT,
        "the injected process must be refused the namespace-bypass family by \
         the seal the shim reinstalls, not left unfiltered"
    );
    let stream = reported_errno(&report, "stream_socket_errno", "the injected process");
    assert_eq!(
        stream, 0,
        "the injected process must keep its ordinary sockets: the \
         confined-families seal admits the box's own families, and a refusal \
         here would be the none seal installed where the confined one \
         belongs"
    );
}

/// A no-network task cannot reach the internet.
///
/// The egress attempt goes through `unshare --net`, the same `CLONE_NEWNET` that
/// `sandbox::new_container` uses for an isolating plan.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a network namespace; gated on MINIMALD_NETNS_TEST; runs in the ci-linux-native netns job"]
async fn netns_nonet_refuses_egress() {
    if !gated() {
        return;
    }
    announce_to_the_runner("netns_nonet_refuses_egress");

    assert!(sandbox::NoNet.plan().await.unwrap().isolates_netns());
    assert!(!sandbox::HostNet.plan().await.unwrap().isolates_netns());

    // The fresh namespace has only a down `lo` and no routes, so the connect must fail.
    let egress = sudo(&[
        "unshare",
        "--net",
        "bash",
        "-c",
        "exec 3<>/dev/tcp/8.8.8.8/80",
    ]);

    assert!(
        !egress.status.success(),
        "egress unexpectedly succeeded from a CLONE_NEWNET namespace; NoNet isolation is not enforced"
    );
}

/// Two own-IP tasks reach each other over the gvproxy switch.
///
/// Drives the real switch lifecycle ([`SwitchClient`]), address allocation, tap creation
/// ([`open_tap`]) and switch relay ([`attach_to_switch`]). Both relays are gated by their box's
/// policy the way a session's own attach is. A declares no egress (allow-all), and B declares the
/// listener's port inbound, so the connection also proves the egress verdict admits a declared
/// peer and the inbound gate admits a declared port.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs netns + gvproxy; gated on MINIMALD_NETNS_TEST; runs in the ci-linux-native netns job"]
async fn netns_ownip_ptask_to_ptask() {
    if !gated() {
        return;
    }
    announce_to_the_runner("netns_ownip_ptask_to_ptask");
    use boxes::{IngressPolicy, IpProto, PortMapping};

    let state = tempfile::tempdir().expect("switch state dir");

    let mut switch = SwitchClient::new(gvproxy_bin(), state.path());
    let subnet = SwitchSubnet::default();

    let minimald::net::AttachResult { lease: lease_a, .. } =
        switch.attach().await.expect("attach PTask A");
    let minimald::net::AttachResult { lease: lease_b, .. } =
        switch.attach().await.expect("attach PTask B");
    assert_ne!(lease_a.ip, lease_b.ip);
    let sock = switch.control_socket();

    const PORT: u16 = 9009;
    let mut a = Ptask::provision("peer-a", lease_a, subnet, &sock, &BoxPolicy::default()).await;
    let b_policy = BoxPolicy {
        ingress: Some(IngressPolicy {
            port_mappings: vec![PortMapping {
                external_port: PORT,
                internal_port: PORT,
                proto: IpProto::Tcp,
            }],
            dynamic_allowed_range: None,
            dynamic_ingress: None,
        }),
        egress: None,
        credentialed_upstream: None,
        quic443: None,
    };
    let mut b = Ptask::provision("peer-b", lease_b, subnet, &sock, &b_policy).await;

    let mut server = b.spawn_listener(PORT);

    // Retry until the listener is ready and the switch has learned the MACs. A fixed sleep is flaky
    // on slow runners.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let a_pid = a.pid().to_string();
    let client = loop {
        let out = sudo(&[
            "nsenter",
            "-t",
            &a_pid,
            "-n",
            "timeout",
            "2",
            "bash",
            "-c",
            &format!("exec 3<>/dev/tcp/{}/{PORT}; head -c2 <&3", lease_b.ip),
        ]);
        if out.status.success() || tokio::time::Instant::now() >= deadline {
            break out;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };

    let _ = server.kill();
    let _ = server.wait();
    // Tear down before asserting, so a teardown failure cannot mask the result.
    a.teardown();
    b.teardown();
    switch.stop().await.expect("stop switch");

    assert!(
        client.status.success(),
        "PTask A -> PTask B TCP connect failed: status={:?}\nstderr={}",
        client.status.code(),
        String::from_utf8_lossy(&client.stderr),
    );
}

/// A static ingress port mapping applied at launch via `POST /services/forwarder/expose` on the
/// switch control socket makes a listener inside an `OwnIp` PTask reachable from the host, and
/// `unexpose` on exit removes it.
///
/// Drives [`minimald::net::policy::apply_ingress`] and
/// [`remove_ingress`](minimald::net::policy::remove_ingress) against a live gvproxy switch.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs netns + gvproxy; gated on MINIMALD_NETNS_TEST; runs in the ci-linux-native netns job"]
async fn netns_ingress_static_port_mapping_exposes_then_unexposes() {
    if !gated() {
        return;
    }
    announce_to_the_runner("netns_ingress_static_port_mapping_exposes_then_unexposes");
    use boxes::{IngressPolicy, IpProto, PortMapping};
    use minimald::net::policy::{ControlChannel, apply_ingress, remove_ingress};

    const INTERNAL: u16 = 80;
    const EXTERNAL: u16 = 18080;

    let state = tempfile::tempdir().expect("switch state dir");
    let mut switch = SwitchClient::new(gvproxy_bin(), state.path());
    let subnet = SwitchSubnet::default();

    let minimald::net::AttachResult { lease, .. } = switch.attach().await.expect("attach PTask");
    let sock = switch.control_socket();

    // The forward targets the PTask's `INTERNAL` listener, so the inbound gate must see that port
    // declared or it would drop the connection the proof exposes.
    let gate_policy = BoxPolicy {
        ingress: Some(IngressPolicy {
            port_mappings: vec![PortMapping {
                external_port: EXTERNAL,
                internal_port: INTERNAL,
                proto: IpProto::Tcp,
            }],
            dynamic_allowed_range: None,
            dynamic_ingress: None,
        }),
        egress: None,
        credentialed_upstream: None,
        quic443: None,
    };
    let mut ptask = Ptask::provision("ingress", lease, subnet, &sock, &gate_policy).await;

    let mut server = ptask.spawn_listener(INTERNAL);

    let ingress = IngressPolicy {
        port_mappings: vec![PortMapping {
            external_port: EXTERNAL,
            internal_port: INTERNAL,
            proto: IpProto::Tcp,
        }],
        dynamic_allowed_range: None,
        dynamic_ingress: None,
    };
    let control = ControlChannel::Unix(sock.clone());
    // Published on the node's shared loopback address, so the host connect below to
    // 127.0.0.1:EXTERNAL reaches the address the forward is bound on.
    let exposed = apply_ingress(
        &control,
        std::net::Ipv4Addr::LOCALHOST,
        lease.ip,
        &ingress,
        None,
        &[],
    )
    .await
    .expect("apply ingress");

    // Retry until the listener is up and the forward is installed.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let reached = loop {
        // Bound each probe with `timeout` so a connect that succeeds but then
        // stalls on the read cannot hang past the overall retry deadline.
        let out = Command::new("timeout")
            .args([
                "2s",
                "bash",
                "-c",
                &format!("exec 3<>/dev/tcp/127.0.0.1/{EXTERNAL}; head -c2 <&3"),
            ])
            .output()
            .expect("spawn host connect");
        if out.status.success() || tokio::time::Instant::now() >= deadline {
            break out;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };

    let _ = server.kill();
    let _ = server.wait();

    remove_ingress(&control, &exposed).await;
    let after_unexpose = Command::new("timeout")
        .args([
            "2s",
            "bash",
            "-c",
            &format!("exec 3<>/dev/tcp/127.0.0.1/{EXTERNAL}"),
        ])
        .output()
        .expect("spawn post-unexpose host connect");

    ptask.teardown();
    switch.stop().await.expect("stop switch");

    assert!(
        reached.status.success(),
        "host -> exposed ingress port failed: status={:?}\nstderr={}",
        reached.status.code(),
        String::from_utf8_lossy(&reached.stderr),
    );
    assert!(
        !after_unexpose.status.success(),
        "ingress forward still reachable after unexpose; teardown did not remove it",
    );
}

/// One provisioned `OwnIp` PTask: a network namespace held by a `sleep` process in a fresh
/// `CLONE_NEWNET` and identified by that PID, a tap bridged onto the switch by a relay, and the
/// switch address configured inside the namespace by [`tap_netns_commands`].
struct Ptask {
    /// PID of the process holding the namespace (`/proc/<pid>/ns/net`). Killing it tears the
    /// namespace down.
    netns_pid: u32,
    /// The `sudo unshare --net …` wrapper process, reaped on teardown.
    holder: std::process::Child,
    tap: String,
    lease: PtaskLease,
    // Holds the relay alive. `teardown` takes it to detach the tap from the switch.
    relay: Option<minimald::net::switch::SwitchRelay>,
}

impl Ptask {
    /// Provisions the PTask and attaches its tap to the switch through a relay gated by `policy`,
    /// the way a session's own attach is gated, so the proofs exercise the production enforcement.
    async fn provision(
        name: &str,
        lease: PtaskLease,
        subnet: SwitchSubnet,
        api_sock: &std::path::Path,
        policy: &BoxPolicy,
    ) -> Self {
        let tap = format!("tap-{name}");
        let _ = sudo(&["ip", "link", "del", &tap]);

        // A process that unshares `CLONE_NEWNET` and then lingers, so its PID identifies
        // `/proc/<pid>/ns/net` for the move and configuration below.
        let (netns_pid, holder) = spawn_netns_holder();

        // SAFETY: getuid() reads the calling user's real uid; it has no side
        // effects and cannot fail.
        let uid = unsafe { libc::getuid() };
        let uid = uid.to_string();

        // A persistent tap owned by this non-root user lets `open_tap` attach without
        // CAP_NET_ADMIN in the init namespace.
        sudo_ok(
            "create tap",
            &[
                "ip", "tuntap", "add", "dev", &tap, "mode", "tap", "user", &uid,
            ],
        );
        // The data-plane fd keeps working after the interface moves namespaces below.
        let fd = open_tap(&tap).expect("open tap fd");

        // The production move and configure commands, run under `sudo` because this runner is
        // unprivileged.
        for argv in tap_netns_commands(&tap, netns_pid, lease, subnet) {
            let strs: Vec<&str> = argv.iter().map(String::as_str).collect();
            sudo_ok("configure PTask tap", &strs);
        }

        let gate = BoxGate::for_box(lease.ip.to_string(), lease.ip, policy, subnet, None);
        let relay = attach_to_switch(
            fd,
            api_sock,
            Some(std::sync::Arc::new(gate)),
            None,
            lease.ip,
            subnet,
        )
        .await
        .expect("attach tap to switch");

        Self {
            netns_pid,
            holder,
            tap,
            lease,
            relay: Some(relay),
        }
    }

    fn pid(&self) -> u32 {
        self.netns_pid
    }

    /// Spawns a one-shot TCP listener bound to this PTask's switch address, inside its netns.
    fn spawn_listener(&self, port: u16) -> std::process::Child {
        let prog = format!(
            "import socket\n\
             s=socket.socket()\n\
             s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n\
             s.bind((\"{ip}\",{port}))\n\
             s.listen(1)\n\
             c,_=s.accept()\n\
             c.sendall(b\"ok\")\n\
             c.close()\n",
            ip = self.lease.ip,
        );
        let pid = self.netns_pid.to_string();
        Command::new("sudo")
            .args([
                "nsenter", "-t", &pid, "-n", "timeout", "25", "python3", "-c", &prog,
            ])
            .spawn()
            .expect("spawn listener")
    }

    fn teardown(&mut self) {
        // Detach from the switch first, then kill the holder, which destroys the netns and the tap
        // inside it, then remove any interface left in the host namespace.
        self.relay.take();
        let _ = sudo(&["kill", &self.netns_pid.to_string()]);
        let _ = self.holder.kill();
        let _ = self.holder.wait();
        let _ = sudo(&["ip", "link", "del", &self.tap]);
    }
}

/// Spawns a long-lived process in a fresh network namespace and returns its host PID and the
/// wrapper handle.
fn spawn_netns_holder() -> (u32, std::process::Child) {
    use std::io::BufRead;

    let mut child = Command::new("sudo")
        .args(["unshare", "--net", "bash", "-c", "echo $$; exec sleep 600"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn netns holder");
    let stdout = child.stdout.as_mut().expect("netns holder stdout");
    let mut line = String::new();
    std::io::BufReader::new(stdout)
        .read_line(&mut line)
        .expect("read netns holder pid");
    // `echo $$` then `exec sleep` keeps the PID, so this is the holder's host PID.
    let netns_pid: u32 = line.trim().parse().expect("parse netns holder pid");
    (netns_pid, child)
}

/// The table the installer loads, by the installer's own name for it.
const QUIC443_TABLE: &str = "minimal_class";

/// The leg's name, as nextest and the NOT RUN line spell it.
const QUIC443_LEG: &str = "a_blocked_cohort_rejects_a_pre_flip_udp_443_socket";

/// The privileged step that lays out the tree and loads the table.
fn classifier_installer() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/install-host-classifier.sh")
}

/// Whether this binary itself runs as root. The lane runs it unprivileged
/// and every privileged step goes through `sudo -n`.
fn quic443_as_root() -> bool {
    // SAFETY: `geteuid(2)` has no failure modes or preconditions.
    unsafe { libc::geteuid() == 0 }
}

/// A command that needs root: direct when this binary is root, else
/// through `sudo -n`, so a host that asks for a password fails at once.
fn quic443_privileged(program: &str) -> Command {
    if quic443_as_root() {
        Command::new(program)
    } else {
        let mut sudo = Command::new("sudo");
        sudo.arg("-n").arg(program);
        sudo
    }
}

/// One line per step of the leg, on the proof's own stderr.
fn quic443_step(text: &str) {
    eprintln!("{QUIC443_LEG}: {text}");
}

/// A fresh root-owned directory for the QUIC block helper.
///
/// The install wants the directory and every one above it root-only, and root must be able to
/// execute the helper from it. `/run` is root-only but some runners mount it `noexec`, so each
/// candidate is checked for both. Panics listing every refusal when none qualifies.
fn quic443_helper_dir() -> PathBuf {
    use nix::sys::statfs::statfs;
    use nix::sys::statvfs::FsFlags;
    use std::os::unix::fs::MetadataExt as _;

    let mut refusals = Vec::new();
    for candidate in ["/run", "/var/lib", "/root"] {
        let refused = |reason: String| format!("{candidate}: {reason}");
        let meta = match std::fs::metadata(candidate) {
            Ok(meta) => meta,
            Err(e) => {
                refusals.push(refused(format!("cannot stat it: {e}")));
                continue;
            }
        };
        if meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            refusals.push(refused(format!(
                "it is not root-only (uid {}, mode {:o})",
                meta.uid(),
                meta.mode() & 0o7777
            )));
            continue;
        }
        match statfs(candidate) {
            Ok(fs) if fs.flags().contains(FsFlags::ST_NOEXEC) => {
                refusals.push(format!(
                    "{candidate} is mounted noexec on this runner, so root \
                     cannot execute the helper from it"
                ));
                continue;
            }
            Ok(_) => {}
            Err(e) => {
                refusals.push(refused(format!("statfs failed: {e}")));
                continue;
            }
        }
        let made = quic443_privileged("mktemp")
            .arg("-d")
            .arg(format!("{candidate}/minimald-quic443-proof.XXXXXX"))
            .output()
            .expect("making the helper's root-owned directory");
        if !made.status.success() {
            refusals.push(refused(format!(
                "mktemp -d failed: {}",
                String::from_utf8_lossy(&made.stderr).trim()
            )));
            continue;
        }
        let dir = PathBuf::from(String::from_utf8_lossy(&made.stdout).trim());
        if !refusals.is_empty() {
            eprintln!(
                "QUIC block helper dir: {} (refused: {})",
                dir.display(),
                refusals.join("; ")
            );
        }
        return dir;
    }
    panic!(
        "no root-only directory on this host can hold the QUIC block helper: {}",
        refusals.join("; ")
    );
}

/// The NOT RUN record for a gate this host does not meet.
fn quic443_not_run(gate: &str) {
    let line = format!("NOT RUN {QUIC443_LEG}: {gate}");
    eprintln!("{line}");
    tell_the_runner(&line);
}

/// The deepest cgroup2 mount that is the hierarchy itself and carries
/// `nsdelegate`, the two facts the installer's `verify_mount` demands.
/// The same reading as `classifier_root_integration`'s.
fn quic443_cgroup2_mount() -> Option<PathBuf> {
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
    let mut mount: Option<(usize, PathBuf)> = None;
    for line in mountinfo.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        let Some(sep) = fields.iter().position(|field| *field == "-") else {
            continue;
        };
        if fields.len() < sep + 4 || fields[sep + 1] != "cgroup2" {
            continue;
        }
        if fields[3] != "/" || !fields[sep + 3].split(',').any(|o| o == "nsdelegate") {
            continue;
        }
        if mount
            .as_ref()
            .is_none_or(|(depth, _)| fields[4].len() > *depth)
        {
            mount = Some((fields[4].len(), fields[4].into()));
        }
    }
    mount.map(|(_, mountpoint)| mountpoint)
}

/// The account the scratch tree is delegated to: this process's own when
/// it runs unprivileged, else the first human-range account, because the
/// install refuses to delegate to root.
fn quic443_delegated_account() -> String {
    // SAFETY: `getuid(2)` has no failure modes or preconditions.
    let uid = unsafe { libc::getuid() };
    let passwd = std::fs::read_to_string("/etc/passwd").expect("reading /etc/passwd");
    passwd
        .lines()
        .find_map(|line| {
            let fields: Vec<&str> = line.split(':').collect();
            let line_uid: u32 = fields.get(2)?.parse().ok()?;
            let wanted = if uid == 0 {
                (1000..=60000).contains(&line_uid)
            } else {
                line_uid == uid
            };
            wanted.then(|| fields[0].to_string())
        })
        .expect("an account to delegate the scratch tree to (never root)")
}

/// Whether this process shares the network namespace of pid 1: the table
/// the leg loads is the host's, so the leg runs only in the root netns.
/// `None` when the root netns cannot be read even with root reach.
fn quic443_in_root_netns() -> Option<bool> {
    let own = std::fs::read_link("/proc/self/ns/net").ok()?;
    let init = match std::fs::read_link("/proc/1/ns/net") {
        Ok(init) => init,
        Err(_) => {
            let out = quic443_privileged("readlink")
                .arg("/proc/1/ns/net")
                .output()
                .ok()?;
            if !out.status.success() {
                return None;
            }
            PathBuf::from(String::from_utf8_lossy(&out.stdout).trim())
        }
    };
    Some(own == init)
}

/// Moves this whole process (every thread) into the cgroup at `dir`.
fn quic443_move_self(dir: &Path) {
    sandbox::classifier::place_pid(&dir.join("cgroup.procs"), std::process::id())
        .unwrap_or_else(|e| panic!("moving this proof process into {}: {e}", dir.display()));
}

/// A root-bound UDP listener on 127.0.0.1:443, run through the root reach because the port is
/// privileged. The leg needs a listener so a delivered datagram draws no port unreachable from the
/// kernel itself. Each datagram it receives is one line on its stdout.
struct Quic443Listener {
    child: std::process::Child,
    lines: std::sync::mpsc::Receiver<String>,
}

impl Quic443Listener {
    fn spawn() -> Self {
        const SCRIPT: &str = "import socket\n\
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n\
            s.bind(('127.0.0.1', 443))\n\
            print('ready', flush=True)\n\
            while True:\n    \
                print(s.recv(256).decode(errors='replace'), flush=True)\n";
        let mut child = quic443_privileged("python3")
            .args(["-u", "-c", SCRIPT])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::inherit())
            .spawn()
            .expect("spawning the root-bound UDP 443 listener (python3)");
        let stdout = child.stdout.take().expect("the listener's stdout");
        let (send, lines) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            use std::io::BufRead as _;
            for line in std::io::BufReader::new(stdout)
                .lines()
                .map_while(Result::ok)
            {
                if send.send(line).is_err() {
                    break;
                }
            }
        });
        let listener = Self { child, lines };
        assert_eq!(
            listener.next_line(Duration::from_secs(10)).as_deref(),
            Some("ready"),
            "the UDP listener binds 127.0.0.1:443 (is something already bound there?)"
        );
        listener
    }

    /// The next datagram, or `None` when none arrives within `wait`.
    fn next_line(&self, wait: Duration) -> Option<String> {
        self.lines.recv_timeout(wait).ok()
    }
}

impl Drop for Quic443Listener {
    fn drop(&mut self) {
        // SIGTERM, not SIGKILL: sudo relays SIGTERM to python3, and a
        // SIGKILL to sudo would leave python3 holding port 443.
        let Ok(pid) = libc::pid_t::try_from(self.child.id()) else {
            return;
        };
        // SAFETY: `kill(2)` addresses this proof's own child.
        unsafe { libc::kill(pid, libc::SIGTERM) };
        for _ in 0..50 {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        eprintln!("the UDP 443 listener did not stop on SIGTERM; killing pid {pid}");
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Everything the leg lays out, removed however the leg ends: this
/// process leaves the tree, the box leaf goes, then the installer's own
/// uninstall removes the table, the helper, its sudoers rule and the tree.
struct Quic443Scratch {
    root: PathBuf,
    mountpoint: PathBuf,
    helper_dir: PathBuf,
    leaf: Option<PathBuf>,
    /// Further box leaves a leg makes, removed with `leaf`.
    more_leaves: Vec<PathBuf>,
}

impl Quic443Scratch {
    fn helper(&self) -> PathBuf {
        self.helper_dir.join("quic443-leaf")
    }

    /// The installer run through the root reach, with the helper and its
    /// sudoers rule under this leg's own root-owned directory, never at
    /// the host's own paths.
    fn installer(&self) -> Command {
        let mut step = quic443_privileged("env");
        step.arg(format!(
            "MINIMAL_OVERRIDE_QUIC443_HELPER={}",
            self.helper().display()
        ))
        .arg(format!(
            "MINIMAL_OVERRIDE_QUIC443_SUDOERS={}",
            self.helper_dir.join("sudoers").display()
        ))
        .arg("bash")
        .arg(classifier_installer())
        .arg("--root")
        .arg(&self.root);
        step
    }

    /// Runs the helper the daemon runs, as root, on the box leaf.
    ///
    /// A failed run is tried up to five times in all. Under the lane's load a privileged run can fail
    /// transiently, for example sudo refusing to start one more subprocess or nft failing to talk
    /// to the kernel. A retry is safe because an nft transaction is all-or-nothing, so a failed
    /// run changed nothing, and `add` on an element the set already holds succeeds again.
    fn helper_on_leaf(&self, verb: &str, leaf: &Path) {
        let mut attempt = 0;
        loop {
            attempt += 1;
            let run = quic443_privileged(&self.helper().to_string_lossy())
                .arg(verb)
                .arg(leaf)
                .output();
            match run {
                Ok(out) if out.status.success() => return,
                Ok(out) => assert!(
                    attempt < 5,
                    "the QUIC block helper runs `{verb}` on {}: {}",
                    leaf.display(),
                    String::from_utf8_lossy(&out.stderr),
                ),
                Err(e) => assert!(
                    attempt < 5,
                    "the QUIC block helper starts `{verb}` on {}: {e}",
                    leaf.display(),
                ),
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    /// The elements of the blocked-leaves set in the loaded table.
    fn listed_set(&self) -> String {
        self.listed(QUIC443_LEAF_SET)
    }

    /// The elements of the set `set` in the loaded table.
    fn listed(&self, set: &str) -> String {
        let out = quic443_privileged("nft")
            .args(["list", "set", "inet", QUIC443_TABLE, set])
            .output()
            .expect("listing a set of the loaded table");
        assert!(
            out.status.success(),
            "nft lists the set {set}: {}",
            String::from_utf8_lossy(&out.stderr),
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}

impl Drop for Quic443Scratch {
    fn drop(&mut self) {
        // Out of the tree first: the kernel refuses to remove a cgroup that
        // still holds a process.
        let back = quic443_privileged("tee")
            .arg("-a")
            .arg(self.mountpoint.join("cgroup.procs"))
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .and_then(|mut tee| {
                if let Some(mut stdin) = tee.stdin.take() {
                    stdin.write_all(format!("{}\n", std::process::id()).as_bytes())?;
                }
                tee.wait()
            });
        if !back.is_ok_and(|status| status.success()) {
            eprintln!("could not return this proof process to the cgroup2 root");
        }
        if let Some(leaf) = self.leaf.take() {
            let _ = sandbox::classifier::remove_box_leaf(&leaf);
        }
        for leaf in self.more_leaves.drain(..) {
            let _ = sandbox::classifier::remove_box_leaf(&leaf);
        }
        match self.installer().arg("--uninstall").output() {
            Ok(out) if out.status.success() => {}
            Ok(out) => eprintln!(
                "the uninstall over {} failed: {}",
                self.root.display(),
                String::from_utf8_lossy(&out.stderr)
            ),
            Err(e) => eprintln!("running the uninstall: {e}"),
        }
        let _ = quic443_privileged("rm")
            .arg("-rf")
            .arg(&self.helper_dir)
            .status();
    }
}

/// The errno of one datagram on `socket`, `None` when the send succeeded.
fn quic443_send(socket: &std::net::UdpSocket, payload: &str) -> Option<i32> {
    socket
        .send(payload.as_bytes())
        .err()
        .map(|e| e.raw_os_error().unwrap_or(-1))
}

/// A `host_ip` member's UDP socket to port 443, opened in its own allow leaf before the cohort
/// flips to blocked, is rejected after the flip and sends again after the block lifts, against the
/// installer's loaded table.
///
/// A socket keeps the cgroup it was created in, so moving the process into
/// `boxes/quic443-blocked` does not cover it. The own leaf in the table's
/// `quic443_blocked_leaves` set does, added and removed by the root-owned helper the install
/// writes, the way the daemon runs it. The proof process plays the member.
///
/// Where the host has no `nft`, or this process is not in the root network namespace, the leg
/// prints NOT RUN with the gate and returns. Every other missing precondition fails it.
#[test]
#[ignore = "loads the installer's nftables table over this host's real cgroup2; gated on MINIMALD_NETNS_TEST; runs in the native lane's minimald-root-integration job"]
fn a_blocked_cohort_rejects_a_pre_flip_udp_443_socket() {
    use std::os::unix::io::AsRawFd as _;

    if !gated() {
        return;
    }
    let has_nft = Command::new("nft")
        .arg("--version")
        .output()
        .is_ok_and(|out| out.status.success());
    if !has_nft {
        quic443_not_run("no nft on this host (apt install nftables)");
        return;
    }
    assert!(
        quic443_as_root()
            || quic443_privileged("true")
                .status()
                .is_ok_and(|status| status.success()),
        "the install and the helper need root: run the lane's recipe under \
         sudo, or give this account passwordless sudo"
    );
    match quic443_in_root_netns() {
        Some(true) => {}
        Some(false) => {
            quic443_not_run("this process is not in the root network namespace");
            return;
        }
        None => {
            quic443_not_run("the root network namespace cannot be read on this host");
            return;
        }
    }
    announce_to_the_runner(QUIC443_LEG);

    // One table at a time across binaries: classifier_root_integration
    // loads the same table under the same lock.
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(std::env::temp_dir().join("minimald-classifier-root-proof.lock"))
        .expect("the classifier proofs' lock file");
    // SAFETY: `flock(2)` on the descriptor just opened. The kernel releases
    // the lock when the descriptor closes at the end of the leg.
    let taken = unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) };
    assert_eq!(taken, 0, "locking the classifier proofs against each other");

    assert!(
        !Path::new(sandbox::classifier::TREE_ROOT).exists(),
        "a classifier tree is already installed at {}: this leg never runs \
         over a host's own install",
        sandbox::classifier::TREE_ROOT
    );
    assert!(
        !quic443_privileged("nft")
            .args(["list", "table", "inet", QUIC443_TABLE])
            .output()
            .is_ok_and(|out| out.status.success()),
        "a table named {QUIC443_TABLE} is already loaded: this leg never \
         replaces a host's own table"
    );
    let mountpoint =
        quic443_cgroup2_mount().expect("no cgroup2 mounted with nsdelegate on this host");
    let account = quic443_delegated_account();

    let helper_dir = quic443_helper_dir();

    let mut scratch = Quic443Scratch {
        root: mountpoint.join(format!("minimald-quic443-proof-{}", std::process::id())),
        mountpoint,
        helper_dir,
        leaf: None,
        more_leaves: Vec::new(),
    };
    // Outside the tree, so it never holds a cgroup the cleanup removes.
    // Declared after the scratch, so it stops before the scratch goes.
    let listener = Quic443Listener::spawn();
    quic443_step("step 1: a root-bound UDP listener is on 127.0.0.1:443");

    let installed = scratch
        .installer()
        .arg("--user")
        .arg(&account)
        .output()
        .expect("running the install over the scratch tree");
    assert!(
        installed.status.success(),
        "the install lays out the scratch tree and loads its table: {}{}",
        String::from_utf8_lossy(&installed.stdout),
        String::from_utf8_lossy(&installed.stderr),
    );
    quic443_step(&format!(
        "step 2: the installer loaded table inet {QUIC443_TABLE} over {}",
        scratch.root.display()
    ));

    // The daemon's leaf first: every migration below is checked at the
    // tree's root, which only a process inside the tree can write.
    let placed = scratch
        .installer()
        .arg("--pid")
        .arg(std::process::id().to_string())
        .output()
        .expect("running the step's placement half");
    assert!(
        placed.status.success(),
        "placing this proof process in the scratch tree's daemon leaf: {}",
        String::from_utf8_lossy(&placed.stderr),
    );
    let leaf = sandbox::classifier::create_box_leaf(
        &scratch.root,
        &format!("quic443-proof-{}", std::process::id()),
        sandbox::config::Verdict::Allow,
    )
    .expect("creating the member's own leaf under boxes/allow");
    scratch.leaf = Some(leaf.clone());
    quic443_move_self(&leaf);
    quic443_step(&format!(
        "step 3: this process runs as a host_ip member in {}",
        leaf.display()
    ));

    // The socket is made here, so it keeps the member's own leaf.
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("a UDP socket");
    socket
        .connect("127.0.0.1:443")
        .expect("connecting the UDP socket to 127.0.0.1:443");
    assert_eq!(
        quic443_send(&socket, "before"),
        None,
        "the pre-flip datagram sends"
    );
    assert_eq!(
        listener.next_line(Duration::from_secs(5)).as_deref(),
        Some("before"),
        "the listener receives the pre-flip datagram"
    );
    quic443_step("step 4: a UDP 443 socket opened in the own leaf sends before the flip");

    // The flip, as the daemon makes it: the member's processes move into the blocked leaf, and
    // its own leaf joins the blocked-leaves set.
    quic443_move_self(&quic443_blocked_leaf(&scratch.root));
    scratch.helper_on_leaf("add", &leaf);
    let set = scratch.listed_set();
    let leaf_rel = leaf
        .strip_prefix(&scratch.mountpoint)
        .expect("the leaf is under the cgroup2 mount")
        .to_string_lossy()
        .into_owned();
    assert!(
        set.contains(&leaf_rel),
        "the set {QUIC443_LEAF_SET} lists the own leaf {leaf_rel}: {set}"
    );
    quic443_step(&format!(
        "step 5: the cohort is blocked: the process is in {QUIC443_BLOCKED_DIR}, \
         and {leaf_rel} is in {QUIC443_LEAF_SET}"
    ));

    // The output chain rejects the datagram with an ICMP port unreachable, so the send reports
    // the drop or nothing. The verdict can lag the flip by a kernel timing slice, so poll for the
    // ECONNREFUSED the block guarantees instead of trusting a fixed delay. Every datagram sent
    // meanwhile is blocked by the same rule, and the listener check below covers them all.
    let rejected = quic443_send(&socket, "during");
    assert!(
        matches!(rejected, None | Some(libc::EPERM | libc::ECONNREFUSED)),
        "the first datagram after the flip is dropped, got errno {rejected:?}"
    );
    if rejected != Some(libc::ECONNREFUSED) {
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            if quic443_send(&socket, "during-next") == Some(libc::ECONNREFUSED) {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the datagram after the flip reports ECONNREFUSED (the \
                 first gave {rejected:?})"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    assert_eq!(
        listener.next_line(Duration::from_millis(500)),
        None,
        "no datagram reaches the listener while the cohort is blocked"
    );
    quic443_step("step 6: after the flip the pre-flip socket is refused with ECONNREFUSED");

    scratch.helper_on_leaf("remove", &leaf);
    let set = scratch.listed_set();
    assert!(
        !set.contains(&leaf_rel),
        "the set {QUIC443_LEAF_SET} no longer lists {leaf_rel}: {set}"
    );
    quic443_move_self(&leaf);
    quic443_step("step 7: the block lifted: the own leaf left the set, the process is home");

    assert_eq!(
        quic443_send(&socket, "after"),
        None,
        "the same socket sends after the block lifts"
    );
    assert_eq!(
        listener.next_line(Duration::from_secs(5)).as_deref(),
        Some("after"),
        "the listener receives the datagram sent after the block lifts"
    );
    quic443_step("step 8: the pre-flip socket sends again after the block lifts");

    drop(socket);
    drop(listener);
    drop(scratch);
    drop(lock);
    quic443_step("step 9: the table, the helper and the scratch tree are removed");
}

/// The leg's name, as nextest and the NOT RUN line spell it.
const LANE_LEG: &str = "only_the_declaring_cohort_member_reaches_the_proxy_address";

/// The stand-in proxy address: a loopback address of this network
/// namespace that no host service binds. A CI runner's outbound proxy
/// listens on 127.0.0.2:443, so the address stays out of 127.0.0.0/24.
const LANE_ADDRESS: std::net::Ipv4Addr = std::net::Ipv4Addr::new(127, 77, 0, 2);

/// One line per step of the lane leg, on the proof's own stderr.
fn lane_step(text: &str) {
    eprintln!("{LANE_LEG}: {text}");
}

/// The NOT RUN record for a gate this host does not meet.
fn lane_not_run(gate: &str) {
    let line = format!("NOT RUN {LANE_LEG}: {gate}");
    eprintln!("{line}");
    tell_the_runner(&line);
}

/// A root-bound TCP listener on the stand-in proxy address, at the proxy's
/// listener port and at 443, run as `python3` through the root reach:
/// port 443 is privileged. It accepts each connection and closes it, and it
/// exits when its stdin closes.
struct LaneListener {
    child: std::process::Child,
    stdin: Option<std::process::ChildStdin>,
    /// The ports to wait on at drop, once python3 has bound them.
    bound: Option<[u16; 2]>,
}

impl LaneListener {
    /// The time python3 has to bind both ports and print `ready`. Under a
    /// loaded runner, sudo and the interpreter's start alone can take seconds.
    const READY_WITHIN: Duration = Duration::from_secs(60);

    /// The time each stop step, and the release of the ports, has.
    const STOP_WITHIN: Duration = Duration::from_secs(5);

    fn spawn(ports: [u16; 2]) -> Self {
        Self::start(quic443_privileged, ports).unwrap_or_else(|failure| panic!("{failure}"))
    }

    /// Runs the listener through `run("python3")`, and returns once it has
    /// bound both ports. When it exits or stays silent first, the error
    /// carries what python3 wrote to stderr, which names the port and the bind
    /// errno, and the `ss -ltnp` listeners at both ports, which name the
    /// process that holds them. `run` also runs `ss`, so with root it sees
    /// the holders of every account.
    fn start(run: fn(&str) -> Command, ports: [u16; 2]) -> Result<Self, String> {
        let script = format!(
            "import os, socket, select, sys\n\
             ls = []\n\
             for port in ({}, {}):\n    \
                 s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n    \
                 s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n    \
                 try:\n        \
                     s.bind(('{LANE_ADDRESS}', port))\n    \
                 except OSError as e:\n        \
                     sys.exit(f'binding {LANE_ADDRESS}:{{port}}: errno {{e.errno}} ({{e.strerror}})')\n    \
                 s.listen(16)\n    \
                 ls.append(s)\n\
             print('ready', flush=True)\n\
             while True:\n    \
                 for s in select.select(ls + [0], [], [])[0]:\n        \
                     if s == 0:\n            \
                         if not os.read(0, 64):\n                \
                             sys.exit(0)\n        \
                     else:\n            \
                         s.accept()[0].close()\n",
            ports[0], ports[1]
        );
        let mut child = run("python3")
            .args(["-u", "-c", &script])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawning the root-bound TCP listener (python3): {e}"))?;
        let stdin = child.stdin.take();
        let mut stdout = child.stdout.take().expect("the listener's stdout");
        let mut stderr = child.stderr.take().expect("the listener's stderr");
        let (send, ready) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            use std::io::Read as _;
            let mut line = [0u8; 6];
            let _ = send.send(stdout.read_exact(&mut line).map(|()| line));
            // Hold the pipe open, so the listener's prints never fail.
            let _ = std::io::copy(&mut stdout, &mut std::io::sink());
        });
        let errors = std::thread::spawn(move || {
            use std::io::Read as _;
            let mut text = String::new();
            let _ = stderr.read_to_string(&mut text);
            text
        });
        // A python3 that exits before `ready` closes stdout, so the read
        // ends at once and this wait is never the full bound.
        let outcome = ready.recv_timeout(Self::READY_WITHIN);
        let mut listener = Self {
            child,
            stdin,
            bound: None,
        };
        if matches!(outcome, Ok(Ok(line)) if &line == b"ready\n") {
            listener.bound = Some(ports);
            return Ok(listener);
        }
        let status = match listener.child.try_wait() {
            Ok(Some(status)) => status.to_string(),
            _ => format!("no ready line within {:?}", Self::READY_WITHIN),
        };
        drop(listener);
        let errors = errors.join().unwrap_or_default();
        Err(format!(
            "the TCP listener did not bind {LANE_ADDRESS} at ports {ports:?} ({status}). \
             python3 stderr: {}. {}",
            errors.trim(),
            lane_port_holders(run, ports)
        ))
    }

    /// Whether python3 exits within `within`.
    fn exits_within(&mut self, within: Duration) -> bool {
        let deadline = std::time::Instant::now() + within;
        loop {
            if !matches!(self.child.try_wait(), Ok(None)) {
                return true;
            }
            if std::time::Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for LaneListener {
    fn drop(&mut self) {
        // The closed stdin ends python3 through sudo too, where a signal from
        // this account cannot reach a root python3.
        drop(self.stdin.take());
        if !self.exits_within(Self::STOP_WITHIN) {
            // SIGTERM, not SIGKILL: sudo relays SIGTERM to python3.
            if let Ok(pid) = libc::pid_t::try_from(self.child.id()) {
                // SAFETY: `kill(2)` addresses this proof's own child.
                unsafe { libc::kill(pid, libc::SIGTERM) };
            }
            if !self.exits_within(Self::STOP_WITHIN) {
                let _ = self.child.kill();
                let _ = self.child.wait();
            }
        }
        let Some(ports) = self.bound else {
            return;
        };
        let deadline = std::time::Instant::now() + Self::STOP_WITHIN;
        loop {
            let held = lane_listening_at(ports);
            if held.is_empty() {
                return;
            }
            if std::time::Instant::now() >= deadline {
                eprintln!(
                    "{LANE_LEG}: after the TCP listener stopped, these listeners still hold \
                     its ports: {}",
                    held.join(", ")
                );
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// The `ss -ltnp` lines for the TCP listeners on the stand-in proxy address
/// or a wildcard address at `ports`, run through `run("ss")`. The process
/// column names each listener's owner.
fn lane_port_holders(run: fn(&str) -> Command, ports: [u16; 2]) -> String {
    let filter = format!("( sport = :{} or sport = :{} )", ports[0], ports[1]);
    let out = match run("ss").arg("-ltnp").args(filter.split(' ')).output() {
        Ok(out) if out.status.success() => out,
        Ok(out) => {
            return format!(
                "ss -ltnp failed ({}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Err(e) => return format!("ss -ltnp could not run: {e}"),
    };
    let wanted: Vec<String> = ports
        .iter()
        .flat_map(|port| {
            [
                LANE_ADDRESS.to_string(),
                "0.0.0.0".into(),
                "*".into(),
                "[::]".into(),
            ]
            .map(|address| format!("{address}:{port}"))
        })
        .collect();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout
        .lines()
        .filter(|line| {
            line.split_whitespace()
                .nth(3)
                .is_some_and(|local| wanted.iter().any(|w| w == local))
        })
        .collect();
    if lines.is_empty() {
        format!("ss -ltnp lists no listener on {LANE_ADDRESS} or a wildcard address at {ports:?}")
    } else {
        format!(
            "ss -ltnp listeners on {LANE_ADDRESS} or a wildcard address at {ports:?}: {}",
            lines.join(" | ")
        )
    }
}

/// The TCP listeners in this network namespace on the stand-in proxy address
/// or a wildcard address at `ports`, read from `/proc/net/tcp` and
/// `/proc/net/tcp6`, which need no root and no `ss`.
fn lane_listening_at(ports: [u16; 2]) -> Vec<String> {
    const LISTEN: &str = "0A";
    let proxy = format!("{:08X}", u32::from_ne_bytes(LANE_ADDRESS.octets()));
    let mut held = Vec::new();
    for table in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(text) = std::fs::read_to_string(table) else {
            continue;
        };
        for line in text.lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let (Some(local), Some(state)) = (fields.get(1), fields.get(3)) else {
                continue;
            };
            let Some((address, port)) = local.split_once(':') else {
                continue;
            };
            let Ok(port) = u16::from_str_radix(port, 16) else {
                continue;
            };
            let ours = address == proxy || address.bytes().all(|b| b == b'0');
            if *state == LISTEN && ours && ports.contains(&port) {
                held.push(format!("{table} {local}"));
            }
        }
    }
    held
}

/// The errno of one TCP connect to the stand-in proxy address at `port`,
/// from a socket created now, in the cgroup this process is in. `None`
/// when the connection is accepted.
fn lane_connect(port: u16) -> Option<i32> {
    let to = std::net::SocketAddr::from((LANE_ADDRESS, port));
    std::net::TcpStream::connect_timeout(&to, Duration::from_secs(5))
        .err()
        .map(|e| e.raw_os_error().unwrap_or(-1))
}

/// A port on the stand-in proxy address that another socket already holds
/// makes the lane listener fail with python3's own bind error, which names
/// the address, the port and the errno, and with the `ss -ltnp` line of the
/// listener that holds it, which names this process.
#[test]
fn lane_listener_reports_the_bind_error() {
    let held = std::net::TcpListener::bind((LANE_ADDRESS, 0))
        .expect("binding a listener on the stand-in proxy address");
    let port = held
        .local_addr()
        .expect("the held listener's address")
        .port();
    let Err(failure) = LaneListener::start(|program| Command::new(program), [port, port]) else {
        panic!("the lane listener bound {LANE_ADDRESS}:{port}, which another socket holds");
    };
    assert!(
        failure.contains(&format!(
            "binding {LANE_ADDRESS}:{port}: errno {}",
            libc::EADDRINUSE
        )),
        "the failure names the port and the bind errno: {failure}"
    );
    if failure.contains("ss -ltnp could not run") {
        eprintln!("no ss on this host, so the holder's line is not checked: {failure}");
        return;
    }
    assert!(
        failure.contains(&format!("{LANE_ADDRESS}:{port}"))
            && failure.contains(&format!("pid={}", std::process::id())),
        "the failure lists the listener that holds the port, with its pid: {failure}"
    );
}

/// Once the lane listener drops, its python3 has exited and nothing listens
/// at its ports, so a new listener binds them at once.
#[test]
fn lane_listener_drop_frees_its_ports() {
    let free_port = || {
        std::net::TcpListener::bind((LANE_ADDRESS, 0))
            .and_then(|l| l.local_addr())
            .expect("a free port on the stand-in proxy address")
            .port()
    };
    let ports = [free_port(), free_port()];
    let listener = LaneListener::start(|program| Command::new(program), ports)
        .unwrap_or_else(|failure| panic!("{failure}"));
    let pid = listener.child.id();
    assert_eq!(
        lane_listening_at(ports).len(),
        2,
        "the listener holds both ports {ports:?} before it drops"
    );
    drop(listener);
    assert!(
        !Path::new(&format!("/proc/{pid}")).exists(),
        "python3 (pid {pid}) has exited after the listener dropped"
    );
    let held = lane_listening_at(ports);
    assert!(
        held.is_empty(),
        "no listener holds {ports:?} after the listener dropped: {held:?}"
    );
    for port in ports {
        std::net::TcpListener::bind((LANE_ADDRESS, port))
            .unwrap_or_else(|e| panic!("binding {LANE_ADDRESS}:{port} after the drop: {e}"));
    }
}

/// Against the installer's table rendered with `--proxy-lane`, of two host-address members in
/// their own leaves only the one whose leaf is in the lane set connects to the proxy's address, at
/// the listener port and at 443. The other is refused at once with EHOSTUNREACH, both while the
/// cohort blocks UDP 443 and while it does not.
///
/// The proof process plays both members: it moves itself into a member's cgroup and opens each
/// connection there, so the socket carries that cgroup.
#[test]
#[ignore = "loads the installer's nftables table over this host's real cgroup2; gated on MINIMALD_NETNS_TEST; runs in the native lane's minimald-root-integration job"]
fn only_the_declaring_cohort_member_reaches_the_proxy_address() {
    use std::os::unix::io::AsRawFd as _;

    if !gated() {
        return;
    }
    let has_nft = Command::new("nft")
        .arg("--version")
        .output()
        .is_ok_and(|out| out.status.success());
    if !has_nft {
        lane_not_run("no nft on this host (apt install nftables)");
        return;
    }
    assert!(
        quic443_as_root()
            || quic443_privileged("true")
                .status()
                .is_ok_and(|status| status.success()),
        "the install and the helper need root: run the lane's recipe under \
         sudo, or give this account passwordless sudo"
    );
    match quic443_in_root_netns() {
        Some(true) => {}
        Some(false) => {
            lane_not_run("this process is not in the root network namespace");
            return;
        }
        None => {
            lane_not_run("the root network namespace cannot be read on this host");
            return;
        }
    }
    announce_to_the_runner(LANE_LEG);

    // One table at a time across binaries and legs.
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(std::env::temp_dir().join("minimald-classifier-root-proof.lock"))
        .expect("the classifier proofs' lock file");
    // SAFETY: `flock(2)` on the descriptor just opened. The kernel releases
    // the lock when the descriptor closes at the end of the leg.
    let taken = unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) };
    assert_eq!(taken, 0, "locking the classifier proofs against each other");

    assert!(
        !Path::new(sandbox::classifier::TREE_ROOT).exists(),
        "a classifier tree is already installed at {}: this leg never runs \
         over a host's own install",
        sandbox::classifier::TREE_ROOT
    );
    assert!(
        !quic443_privileged("nft")
            .args(["list", "table", "inet", QUIC443_TABLE])
            .output()
            .is_ok_and(|out| out.status.success()),
        "a table named {QUIC443_TABLE} is already loaded: this leg never \
         replaces a host's own table"
    );
    let mountpoint =
        quic443_cgroup2_mount().expect("no cgroup2 mounted with nsdelegate on this host");
    let account = quic443_delegated_account();
    let helper_dir = quic443_helper_dir();
    let mut scratch = Quic443Scratch {
        root: mountpoint.join(format!("minimald-lane-proof-{}", std::process::id())),
        mountpoint,
        helper_dir,
        leaf: None,
        more_leaves: Vec::new(),
    };
    let listener_port = boxes::core::egress::PROXY_LISTENER_PORT;
    let ports = [listener_port, 443];
    // Outside the tree. Declared after the scratch, so it stops first.
    let listener = LaneListener::spawn(ports);
    lane_step(&format!(
        "step 1: a TCP listener is on {LANE_ADDRESS} at ports {ports:?}"
    ));

    let installed = scratch
        .installer()
        .arg("--user")
        .arg(&account)
        .arg("--proxy-lane")
        .arg(format!("{LANE_ADDRESS}:{listener_port}"))
        .output()
        .expect("running the install over the scratch tree");
    assert!(
        installed.status.success(),
        "the install with --proxy-lane loads its table: {}{}",
        String::from_utf8_lossy(&installed.stdout),
        String::from_utf8_lossy(&installed.stderr),
    );
    let placed = scratch
        .installer()
        .arg("--pid")
        .arg(std::process::id().to_string())
        .output()
        .expect("running the step's placement half");
    assert!(
        placed.status.success(),
        "placing this proof process in the scratch tree's daemon leaf: {}",
        String::from_utf8_lossy(&placed.stderr),
    );
    lane_step(&format!(
        "step 2: the installer loaded table inet {QUIC443_TABLE} with the proxy lane over {}",
        scratch.root.display()
    ));

    let make_leaf = |name: &str| {
        sandbox::classifier::create_box_leaf(
            &scratch.root,
            &format!("lane-proof-{name}-{}", std::process::id()),
            sandbox::config::Verdict::Allow,
        )
        .unwrap_or_else(|e| panic!("creating the {name} member's own leaf: {e}"))
    };
    let grant = make_leaf("grant");
    scratch.leaf = Some(grant.clone());
    let plain = make_leaf("plain");
    scratch.more_leaves.push(plain.clone());
    scratch.helper_on_leaf("lane-add", &grant);
    let grant_rel = grant
        .strip_prefix(&scratch.mountpoint)
        .expect("the leaf is under the cgroup2 mount")
        .to_string_lossy()
        .into_owned();
    let plain_rel = plain
        .strip_prefix(&scratch.mountpoint)
        .expect("the leaf is under the cgroup2 mount")
        .to_string_lossy()
        .into_owned();
    let lane = scratch.listed(PROXY_LANE_SET);
    assert!(
        lane.contains(&grant_rel) && !lane.contains(&plain_rel),
        "the set {PROXY_LANE_SET} lists {grant_rel} alone: {lane}"
    );
    lane_step(&format!(
        "step 3: {grant_rel} is in {PROXY_LANE_SET}, and {plain_rel} is not"
    ));

    let blocked_leaf = quic443_blocked_leaf(&scratch.root);
    for blocked in [false, true] {
        let stance = if blocked {
            "while the cohort blocks UDP 443"
        } else {
            "while the cohort does not block UDP 443"
        };
        // The lane-less member runs in the blocked leaf while the cohort
        // blocks. The lane member stays in its own leaf.
        let plain_home = if blocked { &blocked_leaf } else { &plain };
        for (who, home, admitted) in [("grant", &grant, true), ("plain", plain_home, false)] {
            quic443_move_self(home);
            for port in ports {
                let got = lane_connect(port);
                if admitted {
                    assert_eq!(
                        got, None,
                        "the {who} member connects to {LANE_ADDRESS}:{port} {stance}"
                    );
                } else {
                    assert_eq!(
                        got,
                        Some(libc::EHOSTUNREACH),
                        "the {who} member is refused {LANE_ADDRESS}:{port} with \
                         EHOSTUNREACH {stance}"
                    );
                }
            }
        }
        lane_step(&format!(
            "step {}: {stance}, the grant member connects at {ports:?} and the plain \
             member is refused with EHOSTUNREACH",
            if blocked { 5 } else { 4 }
        ));
        if !blocked {
            // The flip, as the daemon makes it: both own leaves join the
            // blocked-leaves set, and only the lane-less member moves.
            scratch.helper_on_leaf("add", &grant);
            scratch.helper_on_leaf("add", &plain);
        }
    }

    // The stop of the lane member takes its leaf out of the lane set.
    scratch.helper_on_leaf("lane-remove", &grant);
    let lane = scratch.listed(PROXY_LANE_SET);
    assert!(
        !lane.contains(&grant_rel),
        "the set {PROXY_LANE_SET} no longer lists {grant_rel}: {lane}"
    );
    quic443_move_self(&grant);
    assert_eq!(
        lane_connect(listener_port),
        Some(libc::EHOSTUNREACH),
        "out of the lane set, the grant member is refused too"
    );
    lane_step("step 6: out of the lane set, the grant member's leaf is refused too");

    drop(listener);
    drop(scratch);
    drop(lock);
    lane_step("step 7: the table, the helper and the scratch tree are removed");
}
