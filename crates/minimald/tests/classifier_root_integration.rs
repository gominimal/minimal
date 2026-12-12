//! Live proofs of the classifier table: the `nft` table the installer loads over a scratch
//! delegated tree on the host's real cgroup2, and its effect on boxes run the way a launch runs
//! them.
//!
//! Every test is `#[ignore]`d and run by `just test-root-integration`. The privileged steps run
//! through `sudo -n` unless the binary is already root. A missing precondition (root, cgroup2 with
//! nsdelegate, IPv6 loopback, no existing host install or table) fails the test. Only a missing
//! `nft` makes a test decline, because no lane can promise a runner has it.
//!
//! No test touches a host's own install: a tree at [`sandbox::classifier::TREE_ROOT`] or an
//! already-loaded `minimal_class` table belongs to the host.
#![cfg(target_os = "linux")]
#![expect(
    clippy::disallowed_methods,
    reason = "an integration test cannot reach crate::traced, and traces nothing"
)]

use std::io::{BufRead as _, Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::os::unix::io::{AsRawFd as _, FromRawFd as _};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use boxes::SessionId;
use minimald::net::classifier::{
    Family, Observed, Reading, decide_now, read_filter, record_node_plane_fetch,
};
use minimald::net::dns::HostnameRegistry;
use minimald::net::proxy::{Router, serve};
use minimald::net::switch::proxied_request_verdict;
use sandbox::classifier::{
    self, DAEMON_LEAF as THE_DAEMON_LEAF, create_box_leaf, daemon_leaf, place_pid, remove_box_leaf,
};
use sandbox::config::{ALLOW_DIR, DENY_DIR, Verdict};

const TABLE_NAME: &str = "minimal_class";

const MASK_RECORD_PREFIX: &str = "ct-mark-mask-";

const COHORT_ADDRESS: &str = "100.72.0.9";
const NODE_PLANE_ADDRESS: &str = "100.72.0.1";

fn installer() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/install-host-classifier.sh")
}

/// The one precondition tests decline on instead of failing: no lane can promise a runner has
/// `nft`.
fn nft_present() -> bool {
    Command::new("nft")
        .arg("--version")
        .output()
        .is_ok_and(|out| out.status.success())
}

fn running_as_root() -> bool {
    // SAFETY: `geteuid(2)` has no failure modes or preconditions.
    let euid = unsafe { libc::geteuid() };
    euid == 0
}

/// Runs `program` directly as root, else through `sudo -n`, so a host that would ask for a password
/// fails instead of waiting on a prompt.
fn privileged(program: &str) -> Command {
    if running_as_root() {
        Command::new(program)
    } else {
        let mut sudo = Command::new("sudo");
        sudo.arg("-n").arg(program);
        sudo
    }
}

/// The deepest cgroup2 mount that is the hierarchy itself (namespace root `/`) and has
/// `nsdelegate`, the two facts the installer's `verify_mount` requires.
fn live_cgroup2_mount() -> Option<PathBuf> {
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
        let options = fields[sep + 3];
        if fields[3] != "/" || !options.split(',').any(|option| option == "nsdelegate") {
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

/// The first human-range account. The install refuses to delegate to root.
fn delegate_account() -> Option<String> {
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    passwd.lines().find_map(|line| {
        let fields: Vec<&str> = line.split(':').collect();
        let uid: u32 = fields.get(2)?.parse().ok()?;
        let name = fields.first()?;
        (1000..=60000).contains(&uid).then(|| name.to_string())
    })
}

fn own_account() -> Option<String> {
    // SAFETY: `getuid(2)` has no failure modes or preconditions.
    let uid = unsafe { libc::getuid() };
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    passwd.lines().find_map(|line| {
        let fields: Vec<&str> = line.split(':').collect();
        let line_uid: u32 = fields.get(2)?.parse().ok()?;
        let name = fields.first()?;
        (line_uid == uid).then(|| name.to_string())
    })
}

/// Unprivileged, the process's own account, so the migrations it makes inside the tree are its own.
/// As root, the first human-range account.
fn the_delegated_account() -> String {
    if running_as_root() {
        delegate_account().expect(
            "no non-root account to delegate the scratch tree to (the install \
             refuses to delegate to root)",
        )
    } else {
        own_account().expect("this proof's own account, by uid, in /etc/passwd")
    }
}

/// Asserts the lane's preconditions instead of skipping, so a host that cannot run a proof fails
/// loudly. Root means the ability to run privileged commands, not this binary's uid. Returns the
/// cgroup2 mountpoint for the scratch tree. `nft` is left to the caller.
fn refuse_unless_the_root_lane_can_run() -> PathBuf {
    assert!(
        running_as_root()
            || privileged("true")
                .status()
                .is_ok_and(|status| status.success()),
        "the install and the placement these proofs run need root: run the \
         lane's recipe under sudo (sudo just test-root-integration), or \
         give this account the passwordless sudo the lane's own harnesses \
         assume"
    );
    assert!(
        !Path::new(classifier::TREE_ROOT).exists(),
        "a classifier tree is already installed at {} — these proofs never \
         run over a host's own install",
        classifier::TREE_ROOT
    );
    assert!(
        !privileged("nft")
            .args(["list", "table", "inet", TABLE_NAME])
            .output()
            .is_ok_and(|out| out.status.success()),
        "a table named {TABLE_NAME} is already loaded — these proofs never \
         replace a host's own table"
    );
    let mountpoint = live_cgroup2_mount().expect(
        "no cgroup2 mounted with nsdelegate on this host — the \
         install's verify_mount would refuse the scratch tree, and \
         a tree on a mount without it confines nothing",
    );
    assert!(
        TcpListener::bind("[::1]:0").is_ok(),
        "no IPv6 loopback on this host, so the table's V6 leg cannot be \
         read — the refusals these proofs read are family-wide, and \
         their errnos are read per family"
    );
    mountpoint
}

fn install_over_scratch(root: &Path, account: &str) {
    let installed = install_over_scratch_with(root, account, &[]);
    assert!(
        installed.status.success(),
        "the install lays out the scratch tree and loads its table: {}{}",
        String::from_utf8_lossy(&installed.stdout),
        String::from_utf8_lossy(&installed.stderr),
    );
}

/// Places this process in the scratch tree's daemon leaf with the step's `--pid` half. The
/// delegated account cannot make this move itself: cgroup2 checks a migration's permission at the
/// common ancestor of its ends, which for a cgroup outside the slice is the root-owned hierarchy
/// root.
fn place_this_process_in_the_tree(root: &Path) {
    let placed = privileged("bash")
        .arg(installer())
        .arg("--root")
        .arg(root)
        .arg("--pid")
        .arg(std::process::id().to_string())
        .output()
        .expect("running the step's placement half over the scratch tree");
    assert!(
        placed.status.success(),
        "placing this proof process in the scratch tree's daemon leaf: {}{}",
        String::from_utf8_lossy(&placed.stdout),
        String::from_utf8_lossy(&placed.stderr),
    );
}

/// Returns this process to the hierarchy root, because the kernel refuses to remove a cgroup a
/// process still sits in. Needs the same root reach as the placement.
fn leave_the_tree(mountpoint: &Path) {
    let procs = mountpoint.join("cgroup.procs");
    let pid = format!("{}\n", std::process::id());
    // Best effort: a failed cleanup must not replace a proof's own failure, so it only prints.
    let left =
        if running_as_root() {
            std::fs::OpenOptions::new()
                .append(true)
                .open(&procs)
                .and_then(|mut file| file.write_all(pid.as_bytes()))
        } else {
            privileged("tee")
                .arg("-a")
                .arg(&procs)
                .stdin(std::process::Stdio::piped())
                .spawn()
                .and_then(|mut reached| {
                    let mut stdin = reached
                        .stdin
                        .take()
                        .ok_or_else(|| std::io::Error::other("the root-reached write's stdin"))?;
                    stdin.write_all(pid.as_bytes())?;
                    drop(stdin);
                    reached.wait()?.success().then_some(()).ok_or_else(|| {
                        std::io::Error::other("the root-reached write out of the tree")
                    })
                })
        };
    if let Err(cause) = left {
        eprintln!(
            "could not return this proof process to the hierarchy root \
             ({cause}); the scratch tree it still holds is left in place"
        );
    }
}

/// Serializes this binary's tests: each loads the one table the installer owns, and a second
/// install replaces the first's table mid-proof. Tests are separate processes under nextest, so the
/// lock is a file lock, which the kernel releases with the process. The returned file is the guard.
fn one_table_at_a_time() -> std::fs::File {
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(std::env::temp_dir().join("minimald-classifier-root-proof.lock"))
        .expect("the classifier proofs' lock file");
    // SAFETY: `flock(2)` on the descriptor just opened, in this process
    // only; it blocks until the other proof's process is done with the
    // table, and the kernel releases the lock when this descriptor closes.
    let taken = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
    assert_eq!(taken, 0, "locking the classifier proofs against each other");
    file
}

/// Removes the proof's artifacts on drop, in order: the backend child (a live process pins its
/// leaf), the box leaf, the table, this process's placement, the mask records, then the tree. The
/// cgroups go with `rmdir` and never a remove-all, because the kernel refuses to remove a cgroup
/// that still holds a process.
struct ScratchInstall {
    root: PathBuf,
    /// The cgroup2 mountpoint, through which the proof writes itself back out of the tree.
    mountpoint: PathBuf,
    leaf: Option<PathBuf>,
    child: Option<libc::pid_t>,
}

impl Drop for ScratchInstall {
    fn drop(&mut self) {
        if let Some(pid) = self.child.take() {
            // SAFETY: `kill(2)` addresses the proof's own backend child.
            unsafe { libc::kill(pid, libc::SIGKILL) };
            // SAFETY: `waitpid(2)` reaps it whether or not the kill raced
            // its exit — the child never outlives the proof either way.
            unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
        }
        if let Some(leaf) = self.leaf.take() {
            let _ = remove_box_leaf(&leaf);
        }
        let _ = privileged("nft")
            .args(["delete", "table", "inet", TABLE_NAME])
            .status();
        leave_the_tree(&self.mountpoint);
        // Mask records are found by prefix because the overlap proof installs with bits of its own.
        // A record left behind would hold the tree the way a leaf does.
        if let Ok(records) = std::fs::read_dir(&self.root) {
            for record in records.flatten() {
                if record
                    .file_name()
                    .to_string_lossy()
                    .starts_with(MASK_RECORD_PREFIX)
                {
                    let _ = privileged("rmdir").arg(record.path()).status();
                }
            }
        }
        for dir in [
            self.root.join(classifier::TABLE_MARKER),
            self.root.join(classifier::BOXES_DIR).join(DENY_DIR),
            self.root.join(classifier::BOXES_DIR).join(ALLOW_DIR),
            self.root.join(classifier::BOXES_DIR),
            daemon_leaf(&self.root),
            self.root.clone(),
        ] {
            let _ = privileged("rmdir").arg(&dir).status();
        }
    }
}

/// Writes all of `bytes` to `fd`, retrying short writes and interruptions. Returns false on any
/// other failure. Allocation-free, so the backend child may call it between `fork` and `_exit`.
fn write_all(fd: libc::c_int, bytes: &[u8]) -> bool {
    let mut done = 0;
    while done < bytes.len() {
        // SAFETY: `write(2)` reads `bytes[done..]`, which outlives the call.
        let n = unsafe { libc::write(fd, bytes[done..].as_ptr().cast(), bytes.len() - done) };
        if n > 0 {
            done += n as usize;
        } else if n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        } else {
            return false;
        }
    }
    true
}

/// Appends `text` to the fixed array `buf` at fill level `at`. Allocation-free for the forked
/// child.
fn push(buf: &mut [u8], at: &mut usize, text: &[u8]) {
    for &byte in text {
        buf[*at] = byte;
        *at += 1;
    }
}

/// Appends `n` as four zero-padded decimal digits, so the body is a fixed nineteen bytes.
/// Allocation-free for the forked child.
fn push_dec4(buf: &mut [u8], at: &mut usize, n: libc::c_int) {
    for shift in [1000, 100, 10, 1] {
        buf[*at] = b'0' + ((n / shift) % 10) as u8;
        *at += 1;
    }
}

/// The backend child's whole life, raw syscalls only: it runs between `fork` and `_exit`, where
/// only async-signal-safe calls belong, because the forking process may hold threads. After the
/// placement ack it binds a 0.0.0.0 listener (so every socket it owns is made inside its leaf),
/// reports the port, answers the hostname proxy's connection, then opens its own connect to the
/// non-answerer loopback port and serves the errno that connect met, zero for success, in the body
/// of that response.
///
/// # Safety
///
/// `report` is the child's end of a live socketpair whose other end the parent holds. The function
/// never returns.
unsafe fn backend_child_role(report: libc::c_int, target_port: u16) -> ! {
    // The placement ack, one byte: the parent's word that this process is in its deny leaf. A
    // parent that died first reads as the end of the channel, and the child ends.
    let mut ack = [0u8; 1];
    // SAFETY: `read(2)` writes into `ack` from the socketpair end `report` reads.
    if unsafe { libc::read(report, ack.as_mut_ptr().cast(), 1) } != 1 {
        // SAFETY: the child ends here.
        unsafe { libc::_exit(1) };
    }
    // SAFETY: `socket(2)` makes the one listening descriptor this backend owns.
    let listener =
        unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if listener == -1 {
        // SAFETY: the child ends here.
        unsafe { libc::_exit(2) };
    }
    // SAFETY: `sockaddr_in` is a C struct of integers and padding; zeroed
    // is its init, and every field that matters is set below.
    let mut on: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    on.sin_family = libc::AF_INET as libc::sa_family_t;
    on.sin_port = 0u16.to_be();
    // 0.0.0.0, not 127.0.0.1: the hostname proxy refuses a host-address
    // port that only a 127.0.0.1 listener holds.
    on.sin_addr = libc::in_addr {
        s_addr: u32::from_ne_bytes(Ipv4Addr::UNSPECIFIED.octets()),
    };
    // SAFETY: `bind(2)` reads the `sockaddr_in` filled in above.
    let bound = unsafe {
        libc::bind(
            listener,
            (&raw const on).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    // SAFETY: `listen(2)` reads the descriptor `bind` was given.
    let heard = unsafe { libc::listen(listener, 8) };
    if bound != 0 || heard != 0 {
        // SAFETY: the listening descriptor, closed on the failing path.
        unsafe { libc::close(listener) };
        // SAFETY: the child ends here.
        unsafe { libc::_exit(3) };
    }
    // SAFETY: `sockaddr_in` zeroed is its init.
    let mut bound: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut bound_len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    // SAFETY: `getsockname(2)` writes the listener's address into `bound`
    // and its length into `bound_len`.
    if unsafe { libc::getsockname(listener, (&raw mut bound).cast(), &mut bound_len) } != 0 {
        // SAFETY: the listening descriptor, closed on the failing path.
        unsafe { libc::close(listener) };
        // SAFETY: the child ends here.
        unsafe { libc::_exit(4) };
    }
    if !write_all(report, &u16::from_be(bound.sin_port).to_ne_bytes()) {
        // SAFETY: the listening descriptor, closed on the failing path.
        unsafe { libc::close(listener) };
        // SAFETY: the child ends here.
        unsafe { libc::_exit(5) };
    }
    // The proxy opened this connection, so its answer is the reply direction the loaded table
    // admits.
    // SAFETY: `accept4(2)` hands back the socket the proxy's dial opened.
    let served = unsafe {
        libc::accept4(
            listener,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            libc::SOCK_CLOEXEC,
        )
    };
    if served == -1 {
        // SAFETY: the listening descriptor, closed on the failing path.
        unsafe { libc::close(listener) };
        // SAFETY: the child ends here.
        unsafe { libc::_exit(6) };
    }
    let mut head = [0u8; 1024];
    // SAFETY: `read(2)` writes into `head` from the socket `served` reads.
    let _ = unsafe { libc::read(served, head.as_mut_ptr().cast(), head.len()) };
    // The backend's own connect is a flow this box originates, which the loaded chain refuses.
    // SAFETY: `socket(2)` makes the one descriptor this backend connects with.
    let out = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    let mut errno = 0;
    if out == -1 {
        // `last_os_error` wraps this thread's errno without allocating, so the child may call it.
        errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(1);
    } else {
        // SAFETY: `sockaddr_in` zeroed is its init.
        let mut to: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        to.sin_family = libc::AF_INET as libc::sa_family_t;
        to.sin_port = target_port.to_be();
        to.sin_addr = libc::in_addr {
            s_addr: u32::from_ne_bytes(Ipv4Addr::LOCALHOST.octets()),
        };
        // SAFETY: `connect(2)` reads the `sockaddr_in` filled in above.
        if unsafe {
            libc::connect(
                out,
                (&raw const to).cast(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        } != 0
        {
            errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(1);
        }
        // SAFETY: the connecting descriptor, done with either way.
        unsafe { libc::close(out) };
    }
    // A `200 OK` whose body carries the errno, so one proxied response shows both that the request
    // was answered and what the backend's own connect met.
    let mut body = [0u8; 19];
    let mut body_len = 0;
    push(&mut body, &mut body_len, b"connect-errno=");
    push_dec4(&mut body, &mut body_len, errno);
    push(&mut body, &mut body_len, b"\n");
    let mut answer = [0u8; 96];
    let mut answer_len = 0;
    push(
        &mut answer,
        &mut answer_len,
        b"HTTP/1.1 200 OK\r\nContent-Length: 19\r\nConnection: close\r\n\r\n",
    );
    push(&mut answer, &mut answer_len, &body);
    let wrote = write_all(served, &answer[..answer_len]);
    // SAFETY: the connected descriptor, done with either way.
    unsafe { libc::close(served) };
    // SAFETY: the listening descriptor, done with either way.
    unsafe { libc::close(listener) };
    if !wrote {
        // SAFETY: the child ends here.
        unsafe { libc::_exit(7) };
    }
    // SAFETY: `_exit(2)` never returns, so the child ends here.
    unsafe { libc::_exit(0) };
}

/// The deny-leaf child's whole life, raw syscalls only, under the same async-signal-safe rule as
/// the backend child. After the placement ack it opens its own connect to the package server's
/// loopback port, a flow the loaded chain refuses, and reports the errno that connect met, zero for
/// success, in the same nineteen-byte `connect-errno=` format as the backend's answer.
///
/// # Safety
///
/// `report` is the child's end of a live socketpair whose other end the parent holds. The function
/// never returns.
unsafe fn deny_leaf_connect_role(report: libc::c_int, server_port: u16) -> ! {
    // The placement ack, one byte: the parent's word that this process is in its deny leaf. A
    // parent that died first reads as the end of the channel, and the child ends.
    let mut ack = [0u8; 1];
    // SAFETY: `read(2)` writes into `ack` from the socketpair end `report` reads.
    if unsafe { libc::read(report, ack.as_mut_ptr().cast(), 1) } != 1 {
        // SAFETY: the child ends here.
        unsafe { libc::_exit(1) };
    }
    // The box's own connect is a flow this leaf originates, which the loaded chain refuses.
    // SAFETY: `socket(2)` makes the one descriptor this child connects with.
    let out = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    let mut errno = 0;
    if out == -1 {
        // `last_os_error` wraps this thread's errno without allocating, so the child may call it.
        errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(1);
    } else {
        // SAFETY: `sockaddr_in` zeroed is its init.
        let mut to: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        to.sin_family = libc::AF_INET as libc::sa_family_t;
        to.sin_port = server_port.to_be();
        to.sin_addr = libc::in_addr {
            s_addr: u32::from_ne_bytes(Ipv4Addr::LOCALHOST.octets()),
        };
        // SAFETY: `connect(2)` reads the `sockaddr_in` filled in above.
        if unsafe {
            libc::connect(
                out,
                (&raw const to).cast(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        } != 0
        {
            errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(1);
        }
        // SAFETY: the connecting descriptor, done with either way.
        unsafe { libc::close(out) };
    }
    // Same format as the backend's answer. The three pushes fill the nineteen bytes exactly.
    let mut answer = [0u8; 19];
    let mut answer_len = 0;
    push(&mut answer, &mut answer_len, b"connect-errno=");
    push_dec4(&mut answer, &mut answer_len, errno);
    push(&mut answer, &mut answer_len, b"\n");
    let wrote = write_all(report, &answer);
    if !wrote {
        // SAFETY: the child ends here.
        unsafe { libc::_exit(2) };
    }
    // SAFETY: `_exit(2)` never returns, so the child ends here.
    unsafe { libc::_exit(0) };
}

/// Sends a request through the hostname proxy the way the daemon serves one. The proxy's dial is
/// this process's own socket, outside the cohort as in the daemon, so the only connection that
/// crosses the loaded table is the backend's own.
fn request_through_the_hostname_proxy(backend_port: u16) -> String {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("the proof's request runtime");
    runtime.block_on(async {
        let registry =
            std::sync::Arc::new(std::sync::RwLock::new(HostnameRegistry::new("dev", false)));
        registry
            .write()
            .expect("the registry's lock")
            .register_host_net(SessionId::nil(), "denybox");
        let router = Router::new(std::sync::Arc::clone(&registry), proxied_request_verdict);
        let proxy = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("the proxy binds a loopback port");
        let proxy_addr = proxy.local_addr().expect("the proxy's address");
        tokio::spawn(serve(proxy, router));
        tokio::time::timeout(Duration::from_secs(30), async {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            let mut client = tokio::net::TcpStream::connect(proxy_addr)
                .await
                .expect("connecting to the proxy");
            let get =
                format!("GET / HTTP/1.1\r\nHost: denybox.min.internal:{backend_port}\r\n\r\n");
            client
                .write_all(get.as_bytes())
                .await
                .expect("sending the request");
            let mut response = String::new();
            client
                .read_to_string(&mut response)
                .await
                .expect("reading the answer");
            response
        })
        .await
        .expect("the request through the hostname proxy did not answer in time")
    })
}

/// The errno in a `connect-errno=NNNN` body, zero for a connect that completed, so a failure prints
/// the number it got.
fn backend_connect_errno(response: &str) -> Option<i32> {
    response
        .split("connect-errno=")
        .nth(1)?
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()
}

/// The installer's table, loaded over a scratch tree, refuses the probe: [`read_filter`] reads
/// EHOSTUNREACH over IPv4 loopback and EACCES over IPv6 for `reject with icmpx admin-prohibited`,
/// and `decide_now` then decides per box. The stand-in trees in the lib's tests cannot prove a
/// reading, only the real table can.
#[test]
#[ignore = "loads the installer's own nftables table over this host's real cgroup2; run by the native lane's minimald-root-integration job (just test-root-integration)"]
fn the_installers_table_refuses_the_probe_over_a_scratch_tree() {
    if !nft_present() {
        eprintln!(
            "skipping the_installers_table_refuses_the_probe_over_a_scratch_tree: \
             no nft on this host — the install's nftables transaction is \
             the artifact under proof (apt install nftables)"
        );
        return;
    }
    let _table = one_table_at_a_time();
    let mountpoint = refuse_unless_the_root_lane_can_run();
    let account = the_delegated_account();

    // Under the host's own cgroup2, so the loaded rules are keyed on a path this host's probe can
    // enter.
    let scratch = mountpoint.join(format!("minimald-proof-{}", std::process::id()));
    let _install = ScratchInstall {
        root: scratch.clone(),
        mountpoint: mountpoint.clone(),
        leaf: None,
        child: None,
    };
    install_over_scratch(&scratch, &account);
    place_this_process_in_the_tree(&scratch);

    // `read_filter` is the per-launch reading, whose datagram leg pays no SYN retransmit: a refused
    // TCP connect fails only at the first one, a second after it was sent.
    let began = std::time::Instant::now();
    let reading = read_filter(&scratch);
    let elapsed = began.elapsed();
    assert!(
        elapsed < Duration::from_secs(1),
        "the per-launch reading of a refusing table waits no retransmit: {elapsed:?}"
    );
    let legs = reading.legs();
    assert!(
        matches!(reading, Reading::Refused(_)),
        "the loaded table refuses the probe out of the deny subtree, got: {}",
        reading.record()
    );
    assert_eq!(
        legs.iter().find(|(family, _)| *family == Family::V4),
        Some(&(Family::V4, Observed::Refused(libc::EHOSTUNREACH))),
        "IPv4 loopback reads the rejection as EHOSTUNREACH: {}",
        reading.record()
    );
    assert_eq!(
        legs.iter().find(|(family, _)| *family == Family::V6),
        Some(&(Family::V6, Observed::Refused(libc::EACCES))),
        "IPv6 loopback reads the same rejection as EACCES: {}",
        reading.record()
    );

    let mountinfo = classifier::own_mountinfo();
    let decision = decide_now(&scratch, mountinfo.as_deref(), false);
    assert!(
        decision.can_decide_per_box(),
        "the fresh decision over the installed scratch tree reads per box: {decision:?}"
    );
}

/// A deny-all host-address box with a 0.0.0.0 listener answers a request through the hostname proxy
/// while its own outbound connect is refused with EHOSTUNREACH. This is the live half of the lib's
/// `deny_all_host_ip_box_answers_the_proxy`, which runs against no table. The backend is a forked
/// child placed in a `boxes/deny` leaf the way a launch places a box. The proxy's dial is the proof
/// process's own, outside the cohort as in the daemon. The answer leg is the reply direction the
/// table admits, while the backend's own connect originates a flow the chain refuses.
#[test]
#[ignore = "loads the installer's table and runs its backend in a real boxes/deny leaf; run by the native lane's minimald-root-integration job (just test-root-integration)"]
fn deny_all_host_ip_box_answers_the_proxy_over_a_loaded_table() {
    if !nft_present() {
        eprintln!(
            "skipping deny_all_host_ip_box_answers_the_proxy_over_a_loaded_table: \
             no nft on this host — the install's nftables transaction is \
             the artifact under proof (apt install nftables)"
        );
        return;
    }
    let _table = one_table_at_a_time();
    let mountpoint = refuse_unless_the_root_lane_can_run();
    let account = the_delegated_account();

    let scratch = mountpoint.join(format!("minimald-proof-proxy-{}", std::process::id()));
    let mut install = ScratchInstall {
        root: scratch.clone(),
        mountpoint: mountpoint.clone(),
        leaf: None,
        child: None,
    };
    install_over_scratch(&scratch, &account);
    // The backend is born in this process's cgroup, so this process enters the tree first.
    place_this_process_in_the_tree(&scratch);
    let leaf = create_box_leaf(&scratch, "denybox", Verdict::Deny)
        .expect("the step's deny subtree takes a box leaf");
    install.leaf = Some(leaf.clone());

    // A destination the chain refuses: a loopback listener on a port other than the answerer's. The
    // deny chain admits only a UDP carve-out to the answerer, so a TCP connect never meets it, and
    // a held-open listener leaves the filter as the only thing that can fail the connect.
    let refused_here = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("binding the non-answerer loopback port");
    let refused_port = refused_here
        .local_addr()
        .expect("the non-answerer port")
        .port();

    // The backend is forked before this process holds any other thread, and placed in its leaf
    // before it owns a socket. The socketpair carries the placement ack in and the port out.
    let mut pair = [0 as libc::c_int; 2];
    // SAFETY: `socketpair(2)` writes two descriptors into `pair` and
    // touches nothing else.
    let made = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            pair.as_mut_ptr(),
        )
    };
    assert_eq!(made, 0, "making the backend's control channel");
    // SAFETY: `fork(2)` runs in this process — single-threaded here, the
    // runtime the request runs on is built only after the backend is
    // placed — and the child runs raw syscalls only between the fork and
    // its `_exit`, so no allocator or lock can be held across the fork by
    // the child itself.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "forking the deny-leaf backend");
    if pid == 0 {
        // SAFETY: the parent's end of the pair, closed so the child's
        // channel is its own.
        unsafe { libc::close(pair[0]) };
        // SAFETY: the child never returns; `pair[1]` is its end of the
        // live socketpair, per the function's contract.
        unsafe { backend_child_role(pair[1], refused_port) };
    }
    install.child = Some(pid);
    // SAFETY: the child's end of the pair, closed here so the parent's
    // half of the channel is held by the parent alone.
    unsafe { libc::close(pair[1]) };
    // SAFETY: `pair[0]` is the parent's end of that same live socketpair,
    // handed to the stream that now owns it.
    let mut backend = unsafe { std::os::unix::net::UnixStream::from_raw_fd(pair[0]) };
    backend
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("the backend channel's read deadline");

    place_pid(
        &leaf.join("cgroup.procs"),
        u32::try_from(pid).expect("the forked backend's pid"),
    )
    .expect("placing the backend in its deny leaf");
    backend
        .write_all(b"p")
        .expect("telling the backend it is placed");
    let mut port = [0u8; 2];
    backend
        .read_exact(&mut port)
        .expect("the backend reporting the port it serves on");
    let backend_port = u16::from_ne_bytes(port);

    let response = request_through_the_hostname_proxy(backend_port);
    assert!(
        response.contains("200 OK"),
        "a request through the hostname proxy reaches the deny-all box's \
         listener and is answered, got: {response}"
    );
    assert_eq!(
        backend_connect_errno(&response),
        Some(libc::EHOSTUNREACH),
        "the backend's own connect to a non-answerer loopback port is \
         refused with EHOSTUNREACH, got: {response}"
    );
}

/// A writer for `tracing`'s formatter, so a test reads the record off the subscriber it installs
/// rather than off stderr, the way a bundle's daemon-log tail reads a line at a time.
#[derive(Clone, Default)]
struct LogCapture(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl LogCapture {
    fn contents(&self) -> String {
        String::from_utf8(self.0.lock().expect("the record capture's lock").clone())
            .expect("the record capture holds what the formatter wrote, which is utf-8")
    }
}

impl std::io::Write for LogCapture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        // A lock poisoned by a panic in the test itself is returned as the write error.
        let mut captured = self
            .0
            .lock()
            .map_err(|poisoned| std::io::Error::other(poisoned.to_string()))?;
        captured.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl tracing_subscriber::fmt::MakeWriter<'_> for LogCapture {
    type Writer = LogCapture;
    fn make_writer(&self) -> Self::Writer {
        self.clone()
    }
}

/// The deny-all box's own connect to a package server on this host is refused with EHOSTUNREACH
/// while the daemon's own fetch of the server's object, from its own leaf, completes with the
/// object's bytes and is recorded as node-plane traffic naming the box. The box's half is a forked
/// child in a real `boxes/deny` leaf. The package server is a loopback listener the test holds. The
/// daemon's half is this process in the daemon leaf, a sibling of the cohort that the refusing
/// chain's match cannot reach. The record is read through a tracing subscriber the test installs,
/// the way a bundle's tail reads it.
#[test]
#[ignore = "loads the installer's table and runs a real boxes/deny leaf's own connect against a local package server while the daemon's own fetch completes; run by the native lane's minimald-root-integration job (just test-root-integration)"]
fn daemon_fetch_survives_a_live_deny_leaf_over_a_loaded_table() {
    if !nft_present() {
        eprintln!(
            "skipping daemon_fetch_survives_a_live_deny_leaf_over_a_loaded_table: \
             no nft on this host — the install's nftables transaction is \
             the artifact under proof (apt install nftables)"
        );
        return;
    }
    let _table = one_table_at_a_time();
    let mountpoint = refuse_unless_the_root_lane_can_run();
    let account = the_delegated_account();

    let scratch = mountpoint.join(format!("minimald-proof-fetch-{}", std::process::id()));
    let mut install = ScratchInstall {
        root: scratch.clone(),
        mountpoint: mountpoint.clone(),
        leaf: None,
        child: None,
    };
    install_over_scratch(&scratch, &account);
    // The child is born in this process's cgroup, the daemon leaf, so this process enters the tree
    // first.
    place_this_process_in_the_tree(&scratch);
    let leaf = create_box_leaf(&scratch, "fetchbox", Verdict::Deny)
        .expect("the step's deny subtree takes a box leaf");
    install.leaf = Some(leaf.clone());

    // The package server is the one destination both legs reach for, so the only difference between
    // them is the leaf each left from.
    const PACKAGE_OBJECT: &str = "jq-1.8.0";
    let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("binding the package server's loopback port");
    let server_addr = server.local_addr().expect("the package server's address");
    let server_port = server_addr.port();

    // The box's half: a forked child placed in its deny leaf before it owns a socket. The
    // socketpair carries the placement ack in and the errno out.
    let mut pair = [0 as libc::c_int; 2];
    // SAFETY: `socketpair(2)` writes two descriptors into `pair` and
    // touches nothing else.
    let made = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            pair.as_mut_ptr(),
        )
    };
    assert_eq!(made, 0, "making the box child's control channel");
    // SAFETY: `fork(2)` runs in this process — single-threaded here, the
    // whole proof drives blocking sockets — and the child runs raw
    // syscalls only between the fork and its `_exit`, so no allocator or
    // lock can be held across the fork by the child itself.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "forking the deny-leaf box child");
    if pid == 0 {
        // SAFETY: the parent's end of the pair, closed so the child's
        // channel is its own.
        unsafe { libc::close(pair[0]) };
        // SAFETY: the child never returns; `pair[1]` is its end of the
        // live socketpair, per the function's contract.
        unsafe { deny_leaf_connect_role(pair[1], server_port) };
    }
    install.child = Some(pid);
    // SAFETY: the child's end of the pair, closed here so the parent's
    // half of the channel is held by the parent alone.
    unsafe { libc::close(pair[1]) };
    // SAFETY: `pair[0]` is the parent's end of that same live socketpair,
    // handed to the stream that now owns it.
    let mut box_leg = unsafe { std::os::unix::net::UnixStream::from_raw_fd(pair[0]) };
    box_leg
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("the box child channel's read deadline");

    place_pid(
        &leaf.join("cgroup.procs"),
        u32::try_from(pid).expect("the forked box child's pid"),
    )
    .expect("placing the box child in its deny leaf");
    box_leg
        .write_all(b"p")
        .expect("telling the box child it is placed");
    let mut report = [0u8; 19];
    box_leg
        .read_exact(&mut report)
        .expect("the box child reporting the errno its connect met");
    let refused = backend_connect_errno(&String::from_utf8_lossy(&report))
        .unwrap_or_else(|| panic!("the box child reported its connect's errno: {report:?}"));
    assert_eq!(
        refused,
        libc::EHOSTUNREACH,
        "the deny-all box's own connect to the package server is refused \
         with EHOSTUNREACH over IPv4 loopback, the loaded chain's own \
         rejection"
    );

    let mut fetched = TcpStream::connect(server_addr).expect(
        "the daemon's own fetch connects from its own leaf, beside the \
         cohort: the loaded chain's refusing match takes the deny subtree \
         alone",
    );
    fetched
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("the fetch leg's read deadline");
    let get = format!(
        "GET /{PACKAGE_OBJECT} HTTP/1.1\r\nHost: cache.min.internal\r\nConnection: close\r\n\r\n"
    );
    fetched
        .write_all(get.as_bytes())
        .expect("sending the fetch's request");
    let (mut served, _) = server
        .accept()
        .expect("the package server answers the daemon's fetch");
    let mut head = [0u8; 1024];
    let read = served.read(&mut head).expect("reading the fetch's request");
    let head = String::from_utf8_lossy(&head[..read]);
    assert!(
        head.starts_with(&format!("GET /{PACKAGE_OBJECT} ")),
        "the package server serves the object the fetch asked for, got: {head}"
    );
    let answer = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        PACKAGE_OBJECT.len(),
    );
    served
        .write_all(answer.as_bytes())
        .expect("the package server answers the fetch");
    served
        .write_all(PACKAGE_OBJECT.as_bytes())
        .expect("the package server serves the object");
    drop(served);
    let mut body = Vec::new();
    fetched
        .read_to_end(&mut body)
        .expect("reading the fetched object whole");
    assert!(
        body.starts_with(b"HTTP/1.1 200 OK"),
        "the daemon's own fetch is answered, got: {}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(
        &body[body.len() - PACKAGE_OBJECT.len()..],
        PACKAGE_OBJECT.as_bytes(),
        "the daemon's own fetch completes with the object's own bytes"
    );

    // The leaf the record names is read live from this process's placement, so the claim is a fact
    // the tree states and not a constant. The record is captured through a subscriber this test
    // installs, never off stderr.
    let box_id = leaf
        .file_name()
        .and_then(|name| name.to_str())
        .expect("the box's leaf is named with its id")
        .to_owned();
    let fetched_from = minimald::net::classifier::daemon_fetch_leaf(&scratch);
    assert_eq!(
        fetched_from,
        Some(THE_DAEMON_LEAF),
        "the proof process the step placed in the scratch tree's daemon leaf \
         reads back as in it, over this host's real cgroup2"
    );
    let log = LogCapture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(log.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    record_node_plane_fetch(
        &box_id,
        fetched_from,
        &server_addr.to_string(),
        PACKAGE_OBJECT,
    );
    let recorded = log.contents();
    let lines: Vec<&str> = recorded
        .lines()
        .filter(|line| line.contains("node-plane traffic"))
        .collect();
    assert_eq!(
        lines.len(),
        1,
        "the daemon's own fetch is recorded once, as node-plane traffic: {recorded}"
    );
    let line = lines[0];
    assert!(
        line.contains("INFO"),
        "the record is at the level a bundle's tail reads: {line}"
    );
    assert!(
        line.contains(&server_addr.to_string()),
        "the record names the host fetched, the port it left for beside it: {line}"
    );
    assert!(
        line.contains(THE_DAEMON_LEAF),
        "the record names the leaf the fetch left from: {line}"
    );
    assert!(
        line.contains(&box_id),
        "the record names the box the fetch was made for: {line}"
    );
    assert!(
        line.contains(PACKAGE_OBJECT),
        "the record names the object fetched: {line}"
    );
}

/// Runs privileged `nft` and returns the whole output, so a refusal stays readable in the assert.
fn nft(args: &[&str]) -> std::process::Output {
    privileged("nft")
        .args(args)
        .output()
        .expect("running nft for the proof")
}

/// Runs privileged `ip` and asserts success, so a link or route that failed to appear fails the
/// proof.
fn ip(args: &[&str]) {
    let ran = privileged("ip")
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("running ip {}: {e}", args.join(" ")));
    assert!(
        ran.status.success(),
        "ip {}: {}{}",
        args.join(" "),
        String::from_utf8_lossy(&ran.stdout),
        String::from_utf8_lossy(&ran.stderr),
    );
}

/// `ip` inside the peer's network namespace, addressed by the holder's pid as the production
/// launcher addresses a tap's namespace.
fn nsenter_ip(pid: u32, args: &[&str]) {
    let reached = privileged("nsenter")
        .arg("-t")
        .arg(pid.to_string())
        .arg("-n")
        .arg("ip")
        .args(args)
        .output()
        .unwrap_or_else(|e| {
            panic!(
                "reaching the peer's namespace with ip {}: {e}",
                args.join(" ")
            )
        });
    assert!(
        reached.status.success(),
        "ip {} inside the peer's namespace: {}{}",
        args.join(" "),
        String::from_utf8_lossy(&reached.stdout),
        String::from_utf8_lossy(&reached.stderr),
    );
}

/// Loads `rules` as one `nft -f` transaction named `table`, so a failed fixture leaves none of
/// itself behind. The name must not collide with the step's table or another proof's.
fn load_fixture_table(table: &str, rules: &str) {
    let file = std::env::temp_dir().join(format!("{table}.nft"));
    std::fs::write(&file, rules)
        .unwrap_or_else(|e| panic!("writing the proof's fixture table: {e}"));
    let loaded = nft(&["-f", &file.to_string_lossy()]);
    let _ = std::fs::remove_file(&file);
    assert!(
        loaded.status.success(),
        "loading the proof's fixture table {table}: {}{}",
        String::from_utf8_lossy(&loaded.stdout),
        String::from_utf8_lossy(&loaded.stderr),
    );
}

/// Deletes a fixture table on drop. One left loaded is a ct-mark user that the next install
/// refuses.
struct FixtureTable(String);

impl Drop for FixtureTable {
    fn drop(&mut self) {
        let _ = nft(&["delete", "table", "inet", &self.0]);
    }
}

/// The lines of `text` that carry `needle`. A listing is the kernel's spelling of a rule, so proofs
/// pin the tokens that spelling keeps (quoted paths, values, verdicts), not operator style, which
/// varies by `nft` version.
fn lines_with<'a>(text: &'a str, needle: &str) -> Vec<&'a str> {
    text.lines().filter(|line| line.contains(needle)).collect()
}

/// Moves this process into the cgroup whose `cgroup.procs` is named. A socket-cgroup match reads
/// the cgroup fixed at the socket's creation, so each leg creates its socket after the move.
fn migrate_self(procs: &Path) {
    place_pid(procs, std::process::id())
        .unwrap_or_else(|e| panic!("migrating this proof process into {}: {e}", procs.display()));
}

/// Runs the install with extra arguments and returns its output unasserted, so the refusal proofs
/// can read the refusal.
fn install_over_scratch_with(root: &Path, account: &str, extra: &[&str]) -> std::process::Output {
    let mut step = privileged("bash");
    step.arg(installer())
        .arg("--root")
        .arg(root)
        .arg("--user")
        .arg(account)
        .arg("--cohort-address")
        .arg(COHORT_ADDRESS)
        .arg("--node-plane-address")
        .arg(NODE_PLANE_ADDRESS);
    if !extra.is_empty() {
        step.args(extra);
    }
    step.output()
        .expect("running the privileged step over the scratch tree")
}

/// The installer's whole transaction loads on this kernel: the classify chain at output's mangle
/// priority and the postrouting chain that translates by the mark are one `nft -f`. The kernel
/// refuses a socket-cgroup match at postrouting. The proof reads back the table as the kernel lists
/// it, not the text the installer rendered, and the mask record beside the marker.
#[test]
#[ignore = "loads the installer's own nftables table over this host's real cgroup2; run by the native lane's minimald-root-integration job (just test-root-integration)"]
fn classifier_table_loads_on_this_kernel() {
    if !nft_present() {
        eprintln!(
            "skipping classifier_table_loads_on_this_kernel: no nft on this \
             host — the install's nftables transaction is the artifact under \
             proof (apt install nftables)"
        );
        return;
    }
    let _table = one_table_at_a_time();
    let mountpoint = refuse_unless_the_root_lane_can_run();
    let account = the_delegated_account();
    let scratch = mountpoint.join(format!("minimald-proof-load-{}", std::process::id()));
    let _install = ScratchInstall {
        root: scratch.clone(),
        mountpoint: mountpoint.clone(),
        leaf: None,
        child: None,
    };
    // `nft -f` applies a batch whole or not at all, so a kernel that refused the socket match at
    // output's mangle priority, or the mark-keyed translation, fails here.
    install_over_scratch(&scratch, &account);
    place_this_process_in_the_tree(&scratch);

    let listed = nft(&["list", "table", "inet", TABLE_NAME]);
    assert!(
        listed.status.success(),
        "listing the table the install just loaded: {}{}",
        String::from_utf8_lossy(&listed.stdout),
        String::from_utf8_lossy(&listed.stderr),
    );
    let table = String::from_utf8_lossy(&listed.stdout).into_owned();
    let rel = scratch
        .file_name()
        .and_then(|name| name.to_str())
        .expect("the scratch tree's name under the mountpoint");

    // nft lists the set folded: `and 0xcfffffff or BIT` comes back as `& (0xcfffffff | BIT) | BIT`,
    // which is `& 0xdfffffff | 0x10000000` for the cohort bit and `& 0xefffffff | 0x20000000` for
    // the node bit. That is the spelling pinned.
    let classify = table
        .split("chain classify {")
        .nth(1)
        .unwrap_or_else(|| panic!("no classify chain in the loaded table: {table}"));
    let classify = classify
        .lines()
        .take_while(|line| !line.trim_start().starts_with('}'))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        classify.contains("hook output priority mangle")
            || classify.contains("hook output priority -150"),
        "the classify chain runs at output's mangle priority, the last \
         place the kernel admits a socket-cgroup match: {classify}"
    );
    let boxes_rule = lines_with(&classify, &format!("\"{rel}/boxes\""));
    assert_eq!(
        boxes_rule.len(),
        1,
        "exactly one rule of the classify chain keys on the boxes subtree: {classify}"
    );
    assert!(
        boxes_rule[0].contains("ct state new")
            && boxes_rule[0].contains("socket cgroupv2 level 2")
            && boxes_rule[0].contains("& 0xdfffffff | 0x10000000"),
        "the boxes subtree's rule classes a new connection with the cohort \
         bit, writing the mask's two bits and no others: {classify}"
    );
    let slice_rule = lines_with(&classify, &format!("\"{rel}\""));
    assert_eq!(
        slice_rule.len(),
        1,
        "exactly one rule of the classify chain keys on the slice itself: {classify}"
    );
    assert!(
        slice_rule[0].contains("ct state new")
            && slice_rule[0].contains("socket cgroupv2 level 1")
            && slice_rule[0].contains("0x30000000")
            && slice_rule[0].contains("& 0xefffffff | 0x20000000"),
        "the slice's own rule classes a new connection that no mark claims \
         yet with the node bit, the mask's own guard keeping a flow the \
         boxes rule already decided final: {classify}"
    );

    let postrouting = table
        .split("chain postrouting {")
        .nth(1)
        .unwrap_or_else(|| panic!("no postrouting chain in the loaded table: {table}"));
    let postrouting = postrouting
        .lines()
        .take_while(|line| !line.trim_start().starts_with('}'))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !postrouting.contains("socket"),
        "the postrouting chain translates by the mark alone — a socket-cgroup \
         match there is a rule this kernel has never admitted: {postrouting}"
    );
    let cohort_rule = lines_with(&postrouting, &format!("snat ip to {COHORT_ADDRESS}"));
    assert_eq!(
        cohort_rule.len(),
        1,
        "exactly one postrouting rule translates to the cohort's identity: {postrouting}"
    );
    assert!(
        cohort_rule[0].contains("0x10000000")
            && cohort_rule[0].contains("oifname")
            && cohort_rule[0].contains("\"lo\""),
        "the cohort's bit translates to the cohort's identity, loopback \
         excluded by the rule's own guard: {postrouting}"
    );
    let node_rule = lines_with(&postrouting, &format!("snat ip to {NODE_PLANE_ADDRESS}"));
    assert_eq!(
        node_rule.len(),
        1,
        "exactly one postrouting rule translates to the node plane's identity: {postrouting}"
    );
    assert!(
        node_rule[0].contains("0x20000000")
            && node_rule[0].contains("oifname")
            && node_rule[0].contains("\"lo\""),
        "the node plane's bit translates to the node plane's identity: {postrouting}"
    );

    assert!(
        scratch.join("ct-mark-mask-0x30000000").is_dir(),
        "the install records the mask it classifies with beside the marker, \
         so the step and the daemon read one value: {}",
        scratch.display()
    );
}

/// The veth pair's host end and the peer's address behind the other end, in TEST-NET-1, which no
/// host routes, so a connection through the pair really leaves the host.
const HOST_VETH: &str = "mclass-host";
const PEER_VETH: &str = "mclass-peer";
const PEER_ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const HOST_VETH_ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

/// A process the proof drove, killed on drop by the pid it reported, never the sudo wrapper's: the
/// wrapper only waits on its command, so killing it would leave a holder alive that keeps a
/// namespace and the tree's daemon leaf. The wrapper is waited too.
struct Driven {
    /// The driven process's own pid, as it reported: `$$` for a holder, the report's first line for
    /// an observer.
    pid: u32,
    wrapper: std::process::Child,
}

impl Driven {
    /// The wrapper exits with the driven process's status, so this is the observer's verdict on the
    /// legs it watched.
    fn finished(&mut self) -> std::process::ExitStatus {
        self.wrapper
            .wait()
            .expect("the driven process's wrapper exiting")
    }
}

impl Drop for Driven {
    fn drop(&mut self) {
        // A wrapper that already exited means its command did too: no kill,
        // so a reused pid is never signalled.
        if self.wrapper.try_wait().is_ok_and(|state| state.is_some()) {
            return;
        }
        let _ = privileged("kill").arg(self.pid.to_string()).status();
        let _ = self.wrapper.wait();
    }
}

/// Spawns a process holding a fresh network namespace, identified by its pid as the production
/// launcher targets a sandbox's `/proc/<pid>/ns/net`. `echo $$` before `exec` prints the pid that
/// holds, because `exec` keeps the process.
fn spawn_netns_holder() -> Driven {
    let mut wrapper = privileged("unshare")
        .args(["--net", "bash", "-c", "echo $$; exec sleep 600"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawning the peer's network namespace holder");
    let stdout = wrapper.stdout.as_mut().expect("the holder's stdout");
    let mut line = String::new();
    std::io::BufReader::new(stdout)
        .read_line(&mut line)
        .expect("reading the holder's pid");
    let pid: u32 = line
        .trim()
        .parse()
        .expect("the holder's pid, as it printed");
    Driven { pid, wrapper }
}

/// Deletes the veth pair on drop. Deleting the host end deletes the pair.
struct Veth(&'static str);

impl Drop for Veth {
    fn drop(&mut self) {
        let _ = privileged("ip").args(["link", "del", self.0]).status();
    }
}

/// Appends a line to the observer's report file, which both processes reach without a shared
/// descriptor or timeout policy.
fn append_report(report: &Path, line: &str) {
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(report)
        .unwrap_or_else(|e| panic!("opening the peer's report to append: {e}"));
    writeln!(file, "{line}").unwrap_or_else(|e| panic!("appending to the peer's report: {e}"));
}

/// Waits, bounded, for the report to reach `lines` lines. An observer that died fails the proof
/// with what arrived instead of hanging a blocking read.
fn observer_report(report: &Path, lines: usize) -> Vec<String> {
    let mut waited = Duration::ZERO;
    let mut seen = String::new();
    loop {
        if let Ok(text) = std::fs::read_to_string(report) {
            seen = text;
            let observed: Vec<String> = seen.lines().map(str::to_owned).collect();
            if observed.len() >= lines {
                return observed;
            }
            if let Some(failure) = observed.iter().find(|line| line.starts_with("error")) {
                panic!("the peer's observer reported its own failure: {failure}");
            }
        }
        if waited >= Duration::from_secs(30) {
            panic!(
                "the peer's observer never reported {lines} lines within 30s: {}",
                seen.trim()
            );
        }
        std::thread::sleep(Duration::from_millis(100));
        waited += Duration::from_millis(100);
    }
}

/// The observer half of the identity proof, re-exec'd inside its namespace: it binds the peer's
/// address and reports the source address of each accepted connection. `MINIMALD_PROOF_OBSERVER`
/// names the report file and marks the test as driven, so a standalone run under `--run-ignored
/// all` has nothing to observe and passes. The proof passes the variable as an argument to `env`
/// because sudo strips an inherited one.
#[test]
#[ignore = "the observer half of snat_identity_is_seen_by_the_peer; it runs re-exec'd inside that proof's network namespace"]
fn snat_peer_observes_the_source() {
    let Some(report) = std::env::var_os("MINIMALD_PROOF_OBSERVER").map(PathBuf::from) else {
        eprintln!(
            "declining snat_peer_observes_the_source: it is the observer half \
             of snat_identity_is_seen_by_the_peer and runs only where that \
             proof drives it"
        );
        return;
    };
    append_report(&report, &format!("pid {}", std::process::id()));
    let listener = match TcpListener::bind((PEER_ADDRESS, 0)) {
        Ok(listener) => listener,
        Err(cause) => {
            append_report(&report, &format!("error binding {PEER_ADDRESS}: {cause}"));
            return;
        }
    };
    let port = listener
        .local_addr()
        .expect("the peer's listening address")
        .port();
    append_report(&report, &format!("ready {port}"));
    // One line per leg the proof drives: the cohort's, the node plane's, and a process in neither
    // subtree.
    for _ in 0..3 {
        let (connection, peer) = match listener.accept() {
            Ok(accepted) => accepted,
            Err(cause) => {
                append_report(&report, &format!("error accepting a leg: {cause}"));
                return;
            }
        };
        append_report(&report, &format!("peer {}", peer.ip()));
        drop(connection);
    }
}

/// The two source identities as the far end sees them, over a veth pair with a listener in a
/// namespace of its own. Loopback cannot show this, because a packet to the host's own address
/// egresses `lo`, which the postrouting guard skips. Each leg migrates into its cgroup before
/// creating its socket. A box leaf reports the cohort's address, the daemon leaf the node plane's,
/// a process in neither keeps the host's own source, and loopback is never translated.
#[test]
#[ignore = "loads the installer's table and drives real connections through it to a peer behind a veth; run by the native lane's minimald-root-integration job (just test-root-integration)"]
fn snat_identity_is_seen_by_the_peer() {
    if !nft_present() {
        eprintln!(
            "skipping snat_identity_is_seen_by_the_peer: no nft on this \
             host — the install's nftables transaction is the artifact \
             under proof (apt install nftables)"
        );
        return;
    }
    let _table = one_table_at_a_time();
    let mountpoint = refuse_unless_the_root_lane_can_run();
    let account = the_delegated_account();
    let scratch = mountpoint.join(format!("minimald-proof-snat-{}", std::process::id()));
    let mut install = ScratchInstall {
        root: scratch.clone(),
        mountpoint: mountpoint.clone(),
        leaf: None,
        child: None,
    };
    install_over_scratch(&scratch, &account);
    place_this_process_in_the_tree(&scratch);
    // An allow leaf: a deny-all box's own egress is refused before it reaches postrouting.
    let leaf = create_box_leaf(&scratch, "snatbox", Verdict::Allow)
        .expect("the step's allow subtree takes a box leaf");
    install.leaf = Some(leaf.clone());

    let _veth = Veth(HOST_VETH);
    let holder = spawn_netns_holder();
    let host_prefix = format!("{HOST_VETH_ADDRESS}/24");
    let peer_prefix = format!("{PEER_ADDRESS}/24");
    let gateway = format!("{HOST_VETH_ADDRESS}");
    ip(&[
        "link", "add", HOST_VETH, "type", "veth", "peer", "name", PEER_VETH,
    ]);
    ip(&["address", "add", &host_prefix, "dev", HOST_VETH]);
    ip(&["link", "set", HOST_VETH, "up"]);
    ip(&["link", "set", PEER_VETH, "netns", &holder.pid.to_string()]);
    nsenter_ip(holder.pid, &["link", "set", "lo", "up"]);
    nsenter_ip(
        holder.pid,
        &["address", "add", &peer_prefix, "dev", PEER_VETH],
    );
    nsenter_ip(holder.pid, &["link", "set", PEER_VETH, "up"]);
    nsenter_ip(holder.pid, &["route", "add", "default", "via", &gateway]);

    // The observer is this binary re-exec'd in the peer's namespace. Its first report line is its
    // own pid, so the guard that reaps it is armed before the proof drives anything.
    let report =
        std::env::temp_dir().join(format!("minimald-proof-snat-{}.report", std::process::id()));
    let wrapper = privileged("nsenter")
        .arg("-t")
        .arg(holder.pid.to_string())
        .arg("-n")
        .arg("env")
        .arg(format!("MINIMALD_PROOF_OBSERVER={}", report.display()))
        .arg(std::env::current_exe().expect("this test binary's own path"))
        .args([
            "--exact",
            "snat_peer_observes_the_source",
            "--ignored",
            "--test-threads=1",
        ])
        .spawn()
        .expect("spawning the peer's observer");
    let mut observer = Driven {
        pid: observer_report(&report, 1)[0]
            .strip_prefix("pid ")
            .and_then(|pid| pid.parse().ok())
            .unwrap_or_else(|| panic!("the observer reported itself unparseably")),
        wrapper,
    };
    let port: u16 = observer_report(&report, 2)[1]
        .strip_prefix("ready ")
        .and_then(|port| port.parse().ok())
        .unwrap_or_else(|| panic!("the observer never named the port it listens on"));
    let peer = SocketAddr::from((PEER_ADDRESS, port));

    migrate_self(&leaf.join("cgroup.procs"));
    let cohort_leg = TcpStream::connect_timeout(&peer, Duration::from_secs(10))
        .expect("the box's leg reaches the peer behind the veth");
    drop(cohort_leg);

    let loopback = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("binding the loopback listener the guard is proved on");
    let loop_port = loopback
        .local_addr()
        .expect("the loopback listener's address")
        .port();
    let loop_leg = TcpStream::connect((Ipv4Addr::LOCALHOST, loop_port))
        .expect("the loopback leg the guard is proved on");
    let (_, met) = loopback
        .accept()
        .expect("accepting the loopback leg the guard is proved on");
    assert_eq!(
        met.ip(),
        IpAddr::from(Ipv4Addr::LOCALHOST),
        "the loopback leg keeps its own source — never the cohort's identity \
         {COHORT_ADDRESS}, which is what the postrouting rules' lo guard is \
         there to spare it: the listener met {met}"
    );
    drop(loop_leg);
    drop(loopback);

    migrate_self(&daemon_leaf(&scratch).join("cgroup.procs"));
    let node_plane_leg = TcpStream::connect_timeout(&peer, Duration::from_secs(10))
        .expect("the daemon leaf's leg reaches the peer behind the veth");
    drop(node_plane_leg);

    leave_the_tree(&mountpoint);
    let own_leg = TcpStream::connect_timeout(&peer, Duration::from_secs(10))
        .expect("the unclassed leg reaches the peer behind the veth");
    drop(own_leg);

    let legs = observer_report(&report, 5);
    assert_eq!(
        legs.len(),
        5,
        "the observer reported exactly its own pid, the port, and the three \
         legs driven, got: {legs:?}"
    );
    assert_eq!(
        legs[2],
        format!("peer {COHORT_ADDRESS}"),
        "the peer met the boxes leaf's connection with the cohort's identity, got: {legs:?}"
    );
    assert_eq!(
        legs[3],
        format!("peer {NODE_PLANE_ADDRESS}"),
        "the peer met the daemon leaf's connection with the node plane's \
         identity, got: {legs:?}"
    );
    assert_eq!(
        legs[4],
        format!("peer {HOST_VETH_ADDRESS}"),
        "the peer met a connection from outside the tree with the host's own \
         source, unchanged, got: {legs:?}"
    );
    let finished = observer.finished();
    assert!(
        finished.success(),
        "the peer's observer ended its three legs clean: {finished}"
    );
    let _ = std::fs::remove_file(&report);
}

/// Classification sets a pair of bits and never a whole mark. A witness table sets two foreign bits
/// on a new connection before the classify chain runs, and the mark that comes out carries them
/// beside the class bit. The witness reads the mark back after classification with one counter per
/// expectation, plus one for any flow that lost a foreign bit. It is loaded after the install,
/// because its ct-mark rules name the cohort's bit and the install's scan refuses that, and removed
/// before this proof's lock releases.
#[test]
#[ignore = "loads the installer's table beside a witness that classes with foreign ct-mark bits, and reads the marks back; run by the native lane's minimald-root-integration job (just test-root-integration)"]
fn foreign_ct_mark_bits_survive_classification() {
    if !nft_present() {
        eprintln!(
            "skipping foreign_ct_mark_bits_survive_classification: no nft on \
             this host — the install's nftables transaction is the artifact \
             under proof (apt install nftables)"
        );
        return;
    }
    let _table = one_table_at_a_time();
    let mountpoint = refuse_unless_the_root_lane_can_run();
    let account = the_delegated_account();
    let scratch = mountpoint.join(format!("minimald-proof-foreign-{}", std::process::id()));
    let mut install = ScratchInstall {
        root: scratch.clone(),
        mountpoint: mountpoint.clone(),
        leaf: None,
        child: None,
    };
    install_over_scratch(&scratch, &account);
    place_this_process_in_the_tree(&scratch);
    let leaf = create_box_leaf(&scratch, "foreignbox", Verdict::Allow)
        .expect("the step's allow subtree takes a box leaf");
    install.leaf = Some(leaf.clone());

    // A held loopback listener makes the port the proof's own, so no other flow on this host
    // reaches the witness's counters.
    let held = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("binding the listener the witness keys on");
    let port = held
        .local_addr()
        .expect("the listener's address the witness keys on")
        .port();

    // The foreign bits 0x00000003 are set at priority -180: after conntrack at -200, so the
    // connection's ct exists to mark (an equal -200 hook would be inserted ahead of conntrack's and
    // set nothing), and before classify at -150. The marks are read back at -100.
    let witness = format!("minimald_witness_{}", std::process::id());
    load_fixture_table(
        &witness,
        &format!(
            "table inet {witness} {{
    chain set_foreign {{
        type filter hook output priority -180; policy accept;
        oifname \"lo\" tcp dport {port} ct state new ct mark set ct mark or 0x00000003
    }}
    chain read_marks {{
        type filter hook output priority -100; policy accept;
        oifname \"lo\" tcp dport {port} ct mark == 0x10000003 counter
        oifname \"lo\" tcp dport {port} ct mark == 0x20000003 counter
        oifname \"lo\" tcp dport {port} ct mark and 0x00000003 != 0x00000003 counter
    }}
}}
"
        ),
    );
    let _witness = FixtureTable(witness.clone());

    migrate_self(&leaf.join("cgroup.procs"));
    let box_leg = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .expect("the box leaf's leg reaches the held listener");
    drop(box_leg);
    migrate_self(&daemon_leaf(&scratch).join("cgroup.procs"));
    let daemon_leg = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .expect("the daemon leaf's leg reaches the held listener");
    drop(daemon_leg);

    let listed = nft(&["list", "chain", "inet", &witness, "read_marks"]);
    assert!(
        listed.status.success(),
        "listing the witness's counters: {}{}",
        String::from_utf8_lossy(&listed.stdout),
        String::from_utf8_lossy(&listed.stderr),
    );
    let marks = String::from_utf8_lossy(&listed.stdout).into_owned();
    let counters: Vec<u64> = marks
        .lines()
        .filter_map(|line| line.split("counter packets ").nth(1))
        .filter_map(|counted| counted.split(' ').next())
        .filter_map(|counted| counted.parse().ok())
        .collect();
    assert_eq!(
        counters.len(),
        3,
        "the witness read three counters back, one rule each: {marks}"
    );
    assert!(
        counters[0] >= 1,
        "a boxes-subtree flow classed the cohort bit with the foreign bits \
         intact — its mark read back 0x10000003: {marks}"
    );
    assert!(
        counters[1] >= 1,
        "a slice flow classed the node plane's bit with the foreign bits \
         intact — its mark read back 0x20000003: {marks}"
    );
    assert_eq!(
        counters[2], 0,
        "no flow to that port lost a foreign bit to classification — the \
         classify chain writes the mask's two bits and no others: {marks}"
    );
}

/// The install refuses over a host that already classes with the bits the default mask names,
/// naming the rule and the override that escapes it, and lays out nothing. The scan reads a fixture
/// table loaded before the install. Then the same install told to class with bits nothing else uses
/// goes through and records the mask it chose.
#[test]
#[ignore = "proves the install's conflict scan live, over a standing ct-mark user on this host; run by the native lane's minimald-root-integration job (just test-root-integration)"]
fn install_refuses_an_overlapping_ct_mark_user() {
    if !nft_present() {
        eprintln!(
            "skipping install_refuses_an_overlapping_ct_mark_user: no nft on \
             this host — the install's nftables transaction is the artifact \
             under proof (apt install nftables)"
        );
        return;
    }
    let _table = one_table_at_a_time();
    let mountpoint = refuse_unless_the_root_lane_can_run();
    let account = the_delegated_account();
    let scratch = mountpoint.join(format!("minimald-proof-overlap-{}", std::process::id()));
    let _install = ScratchInstall {
        root: scratch.clone(),
        mountpoint: mountpoint.clone(),
        leaf: None,
        child: None,
    };

    // The standing user: a fixture that classes one port's connections with the cohort bit, kept
    // inert by the narrowest match that still names the bit.
    let fixture = format!("minimald_proof_overlap_{}", std::process::id());
    load_fixture_table(
        &fixture,
        &format!(
            "table inet {fixture} {{
    chain set_mark {{
        type filter hook output priority filter; policy accept;
        oifname \"lo\" tcp dport 9 ct state new ct mark set ct mark or 0x10000000
    }}
}}
"
        ),
    );
    let _fixture = FixtureTable(fixture);

    let refused = install_over_scratch_with(&scratch, &account, &[]);
    assert!(
        !refused.status.success(),
        "the install refuses to class over a host already using the bits the \
         default mask names: {}{}",
        String::from_utf8_lossy(&refused.stdout),
        String::from_utf8_lossy(&refused.stderr),
    );
    let refusal = format!(
        "{}{}",
        String::from_utf8_lossy(&refused.stdout),
        String::from_utf8_lossy(&refused.stderr),
    );
    // nft lists the fixture's `or` as `|`; either spelling is the rule.
    assert!(
        refusal.contains("ct mark set ct mark | 0x10000000")
            || refusal.contains("ct mark set ct mark or 0x10000000"),
        "the refusal names the rule it found: {refusal}"
    );
    assert!(
        refusal.contains("--ct-mark-mask"),
        "the refusal names the override that escapes it: {refusal}"
    );
    assert!(
        !scratch.exists(),
        "the refused install laid out no tree: {refusal}"
    );

    // The escape's bits avoid the fixture's, the default 0x30000000, Tailscale's 0x00ff0000 and
    // kube-proxy's 0x4000/0x8000.
    let escaped = install_over_scratch_with(&scratch, &account, &["--ct-mark-mask", "0x0c000000"]);
    assert!(
        escaped.status.success(),
        "the install goes through over the same standing user once told to class \
         with bits nothing else uses: {}{}",
        String::from_utf8_lossy(&escaped.stdout),
        String::from_utf8_lossy(&escaped.stderr),
    );
    assert!(
        scratch.join("ct-mark-mask-0x0c000000").is_dir(),
        "the escaped install records the mask it classifies with, named as it \
         rendered it: {}",
        scratch.display()
    );
}

fn refusal_text(output: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    )
}

/// A rule that writes the connection mark with no mask writes every bit of it, so it overlaps any
/// mask. A fixture stands in for such a component, as wg-quick's `ct mark set meta mark` is one,
/// and is loaded before the install. The install refuses with the default mask and with a mask
/// nothing else names, names the rule with its table and chain, and lays out nothing.
#[test]
#[ignore = "proves the install's conflict scan live, over a standing whole-mark ct writer on this host; run by the native lane's minimald-root-integration job (just test-root-integration)"]
fn install_refuses_a_whole_mark_ct_writer() {
    if !nft_present() {
        eprintln!(
            "skipping install_refuses_a_whole_mark_ct_writer: no nft on this \
             host — the install's nftables transaction is the artifact under \
             proof (apt install nftables)"
        );
        return;
    }
    let _table = one_table_at_a_time();
    let mountpoint = refuse_unless_the_root_lane_can_run();
    let account = the_delegated_account();
    let scratch = mountpoint.join(format!("minimald-proof-whole-{}", std::process::id()));
    let _install = ScratchInstall {
        root: scratch.clone(),
        mountpoint: mountpoint.clone(),
        leaf: None,
        child: None,
    };

    // The standing writer, kept inert by the narrowest match that still
    // writes the whole mark.
    let fixture = format!("minimald_proof_whole_{}", std::process::id());
    load_fixture_table(
        &fixture,
        &format!(
            "table inet {fixture} {{
    chain set_mark {{
        type filter hook output priority filter; policy accept;
        oifname \"lo\" tcp dport 9 ct mark set meta mark
    }}
}}
"
        ),
    );
    let _fixture = FixtureTable(fixture.clone());

    for extra in [&[][..], &["--ct-mark-mask", "0x0c000000"][..]] {
        let refused = install_over_scratch_with(&scratch, &account, extra);
        let refusal = refusal_text(&refused);
        assert!(
            !refused.status.success(),
            "the install refuses over a whole-mark ct writer with {extra:?}: {refusal}"
        );
        assert!(
            refusal.contains(&format!("table inet {fixture}, chain set_mark: ")),
            "the refusal names the table and chain the rule is in: {refusal}"
        );
        // nft can list `meta mark` with or without its `meta`.
        assert!(
            refusal.contains("ct mark set meta mark") || refusal.contains("ct mark set mark"),
            "the refusal names the rule it found: {refusal}"
        );
        assert!(
            refusal.contains("writes every bit of the connection mark"),
            "the refusal says why no mask avoids the rule: {refusal}"
        );
        assert!(
            !scratch.exists(),
            "the refused install laid out no tree: {refusal}"
        );
    }
}

/// `--ct-mark-mask` refuses a mask in a range a well-known component classes with, even on a host
/// that shows no user of it, because the component can start after the install. The refusal names
/// the range, the component and `min finalize-install --ct-mark-mask <mask>`, and lays out nothing.
#[test]
#[ignore = "runs the install over this host's real cgroup2 with a mask in a well-known range; run by the native lane's minimald-root-integration job (just test-root-integration)"]
fn install_refuses_a_well_known_mark_range() {
    if !nft_present() {
        eprintln!(
            "skipping install_refuses_a_well_known_mark_range: no nft on this \
             host — the install's nftables transaction is the artifact under \
             proof (apt install nftables)"
        );
        return;
    }
    let _table = one_table_at_a_time();
    let mountpoint = refuse_unless_the_root_lane_can_run();
    let account = the_delegated_account();
    let scratch = mountpoint.join(format!("minimald-proof-range-{}", std::process::id()));
    let _install = ScratchInstall {
        root: scratch.clone(),
        mountpoint: mountpoint.clone(),
        leaf: None,
        child: None,
    };
    for (mask, component, range) in [
        ("0x00030000", "Tailscale", "0x00ff0000"),
        ("0x0000c000", "kube-proxy", "0x0000c000"),
    ] {
        let refused = install_over_scratch_with(&scratch, &account, &["--ct-mark-mask", mask]);
        let refusal = refusal_text(&refused);
        assert!(
            !refused.status.success(),
            "the install refuses mask {mask}: {refusal}"
        );
        assert!(
            refusal.contains(&format!("uses bits in {range}, the range {component}")),
            "the refusal names the range and its component: {refusal}"
        );
        assert!(
            refusal.contains("min finalize-install --ct-mark-mask <mask>"),
            "the refusal names the command that reruns with two other bits: {refusal}"
        );
        assert!(
            !scratch.exists(),
            "the refused install laid out no tree: {refusal}"
        );
    }
}

/// The host-side end of the IPv6 proof's veth pair and the two addresses
/// on it, out of the IPv6 documentation prefix, which no host routes.
const HOST_VETH6: &str = "mclass6-host";
const PEER_VETH6: &str = "mclass6-peer";
const HOST_VETH6_ADDRESS: &str = "2001:db8:6c::1";
const PEER6_ADDRESS: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0x6c, 0, 0, 0, 0, 2);

fn refused_packets() -> u64 {
    let listed = nft(&["list", "counter", "inet", TABLE_NAME, "refused"]);
    assert!(
        listed.status.success(),
        "listing the table's refusal counter: {}",
        refusal_text(&listed)
    );
    let text = String::from_utf8_lossy(&listed.stdout).into_owned();
    text.split("packets ")
        .nth(1)
        .and_then(|counted| counted.split_whitespace().next())
        .and_then(|counted| counted.parse().ok())
        .unwrap_or_else(|| panic!("the refusal counter's packets: {text}"))
}

/// An allow box of the host-address cohort opens an IPv6 connection to a peer behind a veth, and
/// the loaded table refuses it with EACCES, the IPv6 reading of `reject with icmpx
/// admin-prohibited`. A leg from the daemon's leaf reaches the same peer, which answers with a
/// reset (no listener there), so the refusal is the table's and not the path's. The box's IPv6
/// loopback stays open, and the refusal counts in the table's refusal counter.
#[test]
#[ignore = "loads the installer's table and drives an allow box's IPv6 connection to a peer behind a veth; run by the native lane's minimald-root-integration job (just test-root-integration)"]
fn host_ip_box_ipv6_egress_refused() {
    if !nft_present() {
        eprintln!(
            "skipping host_ip_box_ipv6_egress_refused: no nft on this host — \
             the install's nftables transaction is the artifact under proof \
             (apt install nftables)"
        );
        return;
    }
    let _table = one_table_at_a_time();
    let mountpoint = refuse_unless_the_root_lane_can_run();
    let account = the_delegated_account();
    let scratch = mountpoint.join(format!("minimald-proof-ipv6-{}", std::process::id()));
    let mut install = ScratchInstall {
        root: scratch.clone(),
        mountpoint: mountpoint.clone(),
        leaf: None,
        child: None,
    };
    install_over_scratch(&scratch, &account);
    place_this_process_in_the_tree(&scratch);
    let leaf = create_box_leaf(&scratch, "ipv6box", Verdict::Allow)
        .expect("the step's allow subtree takes a box leaf");
    install.leaf = Some(leaf.clone());

    // `nodad` makes each address usable at once, with no duplicate-address wait.
    let _veth = Veth(HOST_VETH6);
    let holder = spawn_netns_holder();
    let host_prefix = format!("{HOST_VETH6_ADDRESS}/64");
    let peer_prefix = format!("{PEER6_ADDRESS}/64");
    ip(&[
        "link", "add", HOST_VETH6, "type", "veth", "peer", "name", PEER_VETH6,
    ]);
    ip(&["link", "set", PEER_VETH6, "netns", &holder.pid.to_string()]);
    ip(&[
        "-6",
        "address",
        "add",
        &host_prefix,
        "dev",
        HOST_VETH6,
        "nodad",
    ]);
    ip(&["link", "set", HOST_VETH6, "up"]);
    nsenter_ip(holder.pid, &["link", "set", "lo", "up"]);
    nsenter_ip(
        holder.pid,
        &[
            "-6",
            "address",
            "add",
            &peer_prefix,
            "dev",
            PEER_VETH6,
            "nodad",
        ],
    );
    nsenter_ip(holder.pid, &["link", "set", PEER_VETH6, "up"]);
    // Port 9 in a fresh namespace: nothing listens, so a SYN that arrives
    // is answered with a reset.
    let peer = SocketAddr::from((PEER6_ADDRESS, 9));

    migrate_self(&daemon_leaf(&scratch).join("cgroup.procs"));
    let control = TcpStream::connect_timeout(&peer, Duration::from_secs(10));
    assert_eq!(
        control
            .as_ref()
            .err()
            .and_then(std::io::Error::raw_os_error),
        Some(libc::ECONNREFUSED),
        "the daemon leaf's IPv6 leg reaches the peer, which resets it: {control:?}"
    );

    let before = refused_packets();
    migrate_self(&leaf.join("cgroup.procs"));
    let refused = TcpStream::connect_timeout(&peer, Duration::from_secs(10));
    assert_eq!(
        refused
            .as_ref()
            .err()
            .and_then(std::io::Error::raw_os_error),
        Some(libc::EACCES),
        "the allow box's IPv6 connection to the peer is refused by the table: {refused:?}"
    );
    assert!(
        refused_packets() > before,
        "the IPv6 refusal counts in the table's refusal counter"
    );

    let loopback =
        TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).expect("binding an IPv6 loopback listener");
    let loop_port = loopback
        .local_addr()
        .expect("the IPv6 loopback listener's address")
        .port();
    TcpStream::connect((Ipv6Addr::LOCALHOST, loop_port))
        .expect("the allow box's IPv6 loopback leg is not refused");

    // Out of the box's leaf before the guard removes it.
    migrate_self(&daemon_leaf(&scratch).join("cgroup.procs"));
}

/// `/bin/true` and the libraries `ldd` lists for it, at their own paths, plus the `usr/lib` the
/// sandbox layer's `lib64` symlink expects.
fn true_rootfs(dir: &Path) {
    std::fs::create_dir_all(dir.join("usr").join("lib")).expect("the rootfs's usr/lib");
    let ldd = Command::new("ldd")
        .arg("/bin/true")
        .output()
        .expect("running ldd on /bin/true");
    let libs = String::from_utf8_lossy(&ldd.stdout);
    let files = libs
        .split_whitespace()
        .filter(|word| word.starts_with('/'))
        .chain(std::iter::once("/bin/true"));
    for file in files {
        let dest = dir.join(file.trim_start_matches('/'));
        std::fs::create_dir_all(dest.parent().expect("a file in the rootfs has a parent"))
            .expect("the rootfs directory of a copied file");
        std::fs::copy(file, &dest).unwrap_or_else(|e| panic!("copying {file}: {e}"));
    }
}

/// The cgroup `pid` sits in, as this process's cgroup namespace names it:
/// the path on the `0::` line of `/proc/<pid>/cgroup`. A box unshares its
/// own cgroup namespace, but the kernel names the path relative to the
/// *reader's* namespace root, so a box process reads here as its host path.
fn cgroup_of(pid: u32) -> Option<String> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    text.lines()
        .find_map(|line| line.strip_prefix("0::"))
        .map(str::to_owned)
}

/// `pid`'s command name: the forking thread's until the process execs, the
/// program's own (`true`) after.
fn comm_of(pid: u32) -> Option<String> {
    std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .ok()
        .map(|comm| comm.trim().to_owned())
}

fn descendants_of(ancestor: u32) -> Vec<u32> {
    let links: Vec<(u32, u32)> = std::fs::read_dir("/proc")
        .expect("listing /proc")
        .flatten()
        .filter_map(|entry| {
            let pid: u32 = entry.file_name().to_str()?.parse().ok()?;
            let status = std::fs::read_to_string(entry.path().join("status")).ok()?;
            let parent = status
                .lines()
                .find_map(|line| line.strip_prefix("PPid:"))?
                .trim()
                .parse()
                .ok()?;
            Some((pid, parent))
        })
        .collect();
    let mut found = Vec::new();
    let mut frontier = vec![ancestor];
    while let Some(parent) = frontier.pop() {
        for (pid, _) in links.iter().filter(|(_, of)| *of == parent) {
            found.push(*pid);
            frontier.push(*pid);
        }
    }
    found
}

/// What a launch's processes were while its program was still held at its
/// start gate: read after the supervisor's placement, before the release.
#[derive(Debug)]
struct HeldLaunch {
    supervisor: u32,
    supervisor_cgroup: Option<String>,
    /// The supervisor's descendants — the program, forked and waiting at its
    /// gate — each with its cgroup and its command name.
    program: Vec<(u32, Option<String>, Option<String>)>,
    /// The daemon leaf's `cgroup.procs`: this proof process, the daemon's
    /// stand-in, and nothing of the launch.
    daemon_leaf_members: String,
}

/// Reads a held launch: waits until the supervisor has a descendant and
/// every descendant is in `leaf_cgroup` — the program joins the leaf in its
/// pre-exec closure, which can still be running here — or 30 s pass, and
/// records what it saw either way, for [`assert_held_in_leaf`] to judge.
fn observe_held_launch(supervisor: u32, leaf_cgroup: &str, daemon_procs: &Path) -> HeldLaunch {
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        let program: Vec<_> = descendants_of(supervisor)
            .into_iter()
            .map(|pid| (pid, cgroup_of(pid), comm_of(pid)))
            .collect();
        let settled = !program.is_empty()
            && program
                .iter()
                .all(|(_, cgroup, _)| cgroup.as_deref() == Some(leaf_cgroup));
        if settled || std::time::Instant::now() >= deadline {
            return HeldLaunch {
                supervisor,
                supervisor_cgroup: cgroup_of(supervisor),
                program,
                daemon_leaf_members: std::fs::read_to_string(daemon_procs).unwrap_or_default(),
            };
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Asserts, for a launch read by [`observe_held_launch`], that the supervisor and the program are
/// in the box's leaf, the program has not exec'd, and the daemon's leaf holds neither.
fn assert_held_in_leaf(held: &HeldLaunch, leaf_cgroup: &str, launch: &str) {
    assert_eq!(
        held.supervisor_cgroup.as_deref(),
        Some(leaf_cgroup),
        "{launch}: the supervisor is in the box's leaf before the program runs: {held:?}"
    );
    assert!(
        !held.program.is_empty(),
        "{launch}: the supervisor forked the program before its gate was released: {held:?}"
    );
    for (pid, cgroup, comm) in &held.program {
        assert_eq!(
            cgroup.as_deref(),
            Some(leaf_cgroup),
            "{launch}: program process {pid} is in the box's leaf before it runs: {held:?}"
        );
        assert_ne!(
            comm.as_deref(),
            Some("true"),
            "{launch}: program process {pid} has not exec'd while its gate is held: {held:?}"
        );
    }
    let members: Vec<&str> = held.daemon_leaf_members.lines().map(str::trim).collect();
    for pid in std::iter::once(held.supervisor).chain(held.program.iter().map(|(pid, ..)| *pid)) {
        assert!(
            !members.contains(&pid.to_string().as_str()),
            "{launch}: the daemon's leaf holds no process of the launch, but lists {pid}: {held:?}"
        );
    }
}

/// Installs the scratch tree, places this process in its daemon leaf (the daemon's stand-in, from
/// which every launch is spawned), and makes a real `boxes/deny` leaf for the box. Returns the
/// guard, the leaf, and the leaf's cgroup as `/proc/<pid>/cgroup` names it.
fn scratch_tree_with_a_box_leaf(tag: &str, box_id: &str) -> (ScratchInstall, PathBuf, String) {
    let mountpoint = refuse_unless_the_root_lane_can_run();
    let account = the_delegated_account();
    let scratch = mountpoint.join(format!("minimald-proof-{tag}-{}", std::process::id()));
    let mut install = ScratchInstall {
        root: scratch.clone(),
        mountpoint: mountpoint.clone(),
        leaf: None,
        child: None,
    };
    install_over_scratch(&scratch, &account);
    place_this_process_in_the_tree(&scratch);
    let leaf = create_box_leaf(&scratch, box_id, Verdict::Deny)
        .expect("the step's deny subtree takes a box leaf");
    install.leaf = Some(leaf.clone());
    let leaf_cgroup = format!(
        "/{}",
        leaf.strip_prefix(&mountpoint)
            .expect("the leaf is under the cgroup2 mountpoint")
            .display()
    );
    (install, leaf, leaf_cgroup)
}

/// A sandbox whose box is placed in `leaf`, on the host's network, running
/// out of a rootfs that holds `/bin/true`.
async fn sandbox_in_leaf(
    name: &str,
    leaf: sandbox::config::ClassifierLeaf,
    dir: &Path,
) -> sandbox::Sandbox<()> {
    let source = dir.join(format!("{name}-rootfs"));
    true_rootfs(&source);
    sandbox::config::Config::new(name)
        .with_rootfs(std::iter::once(sandbox::config::SandboxMapped::Dir(source)))
        .with_dns(false)
        .with_classifier_leaf(leaf)
        .build(dir.join(format!("{name}-sandbox")), ())
        .await
        .expect("building the sandbox")
}

/// A multi-thread runtime for the launch proofs: the spawn hook below
/// blocks its worker while it reads the held launch.
fn launch_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("the launch proof's runtime")
}

/// A sandbox run in a box's `boxes/deny` leaf holds its program at its start gate until the run's
/// supervisor is in the leaf. The run's spawn hook, called after the placement and before the
/// gate's release, reads `/proc/<pid>/cgroup`: the supervisor and the program are in the leaf, the
/// program has not exec'd, and the daemon's leaf holds neither. A launch whose leaf refuses its
/// supervisor (a leaf path with no cgroup behind it) fails at the placement, never releases its
/// program, and leaves no process.
#[test]
#[ignore = "installs the classifier's scratch tree and launches a box in a real boxes/deny leaf; run by the native lane's minimald-root-integration job (just test-root-integration)"]
fn a_box_launch_in_a_real_leaf_places_its_supervisor_before_its_program_runs() {
    if !nft_present() {
        eprintln!(
            "skipping a_box_launch_in_a_real_leaf_places_its_supervisor_before_its_program_runs: \
             no nft on this host — the install's nftables transaction lays out the tree \
             (apt install nftables)"
        );
        return;
    }
    let _table = one_table_at_a_time();
    let (install, leaf, leaf_cgroup) = scratch_tree_with_a_box_leaf("launch", "launchbox");
    let daemon_procs = daemon_leaf(&install.root).join("cgroup.procs");
    let refused =
        sandbox::config::ClassifierLeaf::under(&install.root, "refusedbox", Verdict::Deny);
    let dir = tempfile::TempDir::new().expect("a temp dir for the sandboxes");

    launch_runtime().block_on(async {
        let mut placed = sandbox_in_leaf(
            "launchbox",
            sandbox::config::ClassifierLeaf::new(leaf.clone()),
            dir.path(),
        )
        .await;
        let seen = std::sync::Arc::new(std::sync::Mutex::new(None));
        let hook_seen = std::sync::Arc::clone(&seen);
        let hook_cgroup = leaf_cgroup.clone();
        let hook_procs = daemon_procs.clone();
        let options = sandbox::RunOptions {
            on_spawn: Some(Box::new(move |supervisor| {
                let held = observe_held_launch(supervisor, &hook_cgroup, &hook_procs);
                *hook_seen.lock().expect("the hook's record") = Some(held);
                Ok(Box::new(()) as Box<dyn std::any::Any + Send>)
            })),
            ..Default::default()
        };
        let ran = placed
            .run_with_cancel(
                vec![true_invocation()],
                None::<tokio::io::Sink>,
                None::<tokio::io::Sink>,
                options,
            )
            .await;
        let held = seen
            .lock()
            .expect("the hook's record")
            .take()
            .expect("the spawn hook saw the launch");
        assert_held_in_leaf(&held, &leaf_cgroup, "box launch");
        ran.expect("the launch runs its program once its supervisor is placed");

        let mut refusing = sandbox_in_leaf("refusedbox", refused.clone(), dir.path()).await;
        let released = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hook_released = std::sync::Arc::clone(&released);
        let options = sandbox::RunOptions {
            on_spawn: Some(Box::new(move |_| {
                hook_released.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(Box::new(()) as Box<dyn std::any::Any + Send>)
            })),
            ..Default::default()
        };
        let ran = refusing
            .run_with_cancel(
                vec![true_invocation()],
                None::<tokio::io::Sink>,
                None::<tokio::io::Sink>,
                options,
            )
            .await;
        match ran {
            Err(sandbox::Error::IO(_, path, _)) if path == refused.procs() => {}
            other => panic!(
                "a launch whose leaf refuses its supervisor fails at the placement, \
                 naming the leaf's cgroup.procs ({}), got {other:?}",
                refused.procs().display()
            ),
        }
        assert!(
            !released.load(std::sync::atomic::Ordering::SeqCst),
            "a refused launch never reaches the spawn hook, which runs before the \
             program's gate is released"
        );
        assert_eq!(
            descendants_of(std::process::id()),
            Vec::<u32>::new(),
            "the refused launch is killed and reaped: no process of it is left"
        );
    });
    drop(dir);
    drop(install);
}

/// The one invocation the launch proofs run: `/bin/true`, so a program
/// that exec'd reads as `true` in `/proc/<pid>/comm`.
fn true_invocation() -> sandbox::config::Invocation {
    sandbox::config::Invocation {
        executable: "/bin/true".to_string(),
        args: Vec::new(),
        envs: Default::default(),
    }
}

/// A task's launch in `minimald` is the daemon's own code, unreachable from an integration test, so
/// this test makes the same public calls in order: plan, container, `hold_start`, spawn on the fork
/// thread, [`sandbox::classifier::place_supervisor`], release, attach. Before the release, the
/// supervisor and the program are in the box's leaf, the program has not exec'd, and the daemon's
/// leaf holds neither. A second launch, its program held in the leaf, is then placed against a leaf
/// that refuses it: `place_supervisor` fails for the live supervisor, and once the process is
/// killed and reaped, as the task launch does with that failure, its program never ran.
#[test]
#[ignore = "installs the classifier's scratch tree and launches a task's sandbox in a real boxes/deny leaf; run by the native lane's minimald-root-integration job (just test-root-integration)"]
fn a_task_launch_in_a_real_leaf_places_its_supervisor_before_its_program_runs() {
    if !nft_present() {
        eprintln!(
            "skipping a_task_launch_in_a_real_leaf_places_its_supervisor_before_its_program_runs: \
             no nft on this host — the install's nftables transaction lays out the tree \
             (apt install nftables)"
        );
        return;
    }
    let _table = one_table_at_a_time();
    let (install, leaf, leaf_cgroup) = scratch_tree_with_a_box_leaf("task", "taskbox");
    let daemon_procs = daemon_leaf(&install.root).join("cgroup.procs");
    let task_leaf = sandbox::config::ClassifierLeaf::new(leaf.clone());
    let refused =
        sandbox::config::ClassifierLeaf::under(&install.root, "refusedtask", Verdict::Deny);
    let dir = tempfile::TempDir::new().expect("a temp dir for the sandbox");

    launch_runtime().block_on(async {
        let mut task = sandbox_in_leaf("taskbox", task_leaf.clone(), dir.path()).await;

        let planned = task
            .plan_launch()
            .await
            .expect("planning the task's launch");
        let mut container = task
            .new_container(planned.plan())
            .expect("the task's container");
        let gate = container.hold_start().expect("holding the task's start");
        let mut cmd = task
            .command(&container, "/bin/true", [""; 0], [("", ""); 0])
            .expect("the task's command");
        let mut child = sandbox::forker::on_fork_thread(move || cmd.spawn())
            .expect("spawning the task's sandbox");
        let supervisor = child.id();
        let placed = sandbox::classifier::place_supervisor(&task_leaf, supervisor);
        let held = observe_held_launch(supervisor, &leaf_cgroup, &daemon_procs);
        gate.release();
        let guard = planned
            .attach(sandbox::Spawned::from_child(&mut child))
            .await
            .expect("attaching the task's network");
        let status = child.wait().expect("waiting for the task");
        drop(guard);
        placed.expect("the task's supervisor is placed in its box's leaf");
        assert_held_in_leaf(&held, &leaf_cgroup, "task launch");
        assert!(
            status.success(),
            "the task's program ran once released: {status:?}"
        );

        let planned = task
            .plan_launch()
            .await
            .expect("planning the refused launch");
        let mut container = task
            .new_container(planned.plan())
            .expect("the refused launch's container");
        let gate = container
            .hold_start()
            .expect("holding the refused launch's start");
        let mut cmd = task
            .command(&container, "/bin/true", [""; 0], [("", ""); 0])
            .expect("the refused launch's command");
        let mut child = sandbox::forker::on_fork_thread(move || cmd.spawn())
            .expect("spawning the refused launch's sandbox");
        let supervisor = child.id();
        // The program is in the box's leaf at its gate, so the supervisor is
        // alive and waiting when the refusing leaf is asked to take it.
        let held = observe_held_launch(supervisor, &leaf_cgroup, &daemon_procs);
        let refusal = sandbox::classifier::place_supervisor(&refused, supervisor);
        // What the task launch does with a refusal: kill and reap, then drop
        // the gate, so the program never runs.
        let _ = child.kill();
        let _ = child.wait();
        drop(gate);
        drop(planned);
        let err = refusal.expect_err("a leaf with no cgroup behind it refuses a live supervisor");
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound, "{err}");
        assert!(
            !held.program.is_empty(),
            "the refused launch's program was forked and held: {held:?}"
        );
        for (pid, _, comm) in &held.program {
            assert_ne!(
                comm.as_deref(),
                Some("true"),
                "the refused launch's program process {pid} never exec'd: {held:?}"
            );
        }
        assert_eq!(
            descendants_of(std::process::id()),
            Vec::<u32>::new(),
            "the refused launch is killed and reaped: no process of it is left"
        );
    });
    drop(dir);
    drop(install);
}
