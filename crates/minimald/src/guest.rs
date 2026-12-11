//! In-VM (pid-1) guest support for the minvmd microVM: the boot markers, the pseudo-filesystem,
//! rootfs and state-volume mounts, guest egress, the guest clock, and the boot-line tokens the VM
//! host hands the daemon. pid 1 forks the daemon off and stays behind as an orphan reaper (see
//! [`crate::reaper`]).

use std::ffi::CString;
use std::time::Duration;

use russh::keys::ssh_key::PublicKey;
use tokio::io::AsyncWriteExt;
use tokio_vsock::{VMADDR_CID_HOST, VsockAddr};

/// Vsock port the guest connects out to (on the host, CID 2) to announce it has
/// booted. The host listens here for the one-shot `READY` marker.
const BOOT_MARKER_PORT: u32 = 7350;

/// The VM-wide PTY pool the guest init raises `kernel.pty.max` to. Each box's devpts is capped at
/// [`sandbox::config::BOX_PTY_MAX`] by its own remount, but every instance draws from the one
/// kernel-wide counter, so the pool must hold several boxes at their cap plus the session host's
/// own shells.
const GUEST_PTY_MAX: u32 = 65536;

/// Boot token the VM host puts on the kernel command line to hand the guest daemon its
/// hostname-proxy port. The kernel starts `/init` with every unrecognized `KEY=VALUE` token set as
/// an environment variable. Must match the token `minvmd`'s `vm.rs` writes.
pub const HANDED_PROXY_PORT_TOKEN: &str = "MINIMALD_HOSTNAME_PROXY_PORT";

/// The hostname-proxy port the VM host handed this daemon on the boot line, if it handed one. The
/// daemon binds it as handed and never selects another, because the host's box table already names
/// exactly this port.
///
/// `Ok(None)` when the boot carries no token or carries `0`, the host's "pick one yourself". An
/// error when the token is present but carries no usable port ([`HandedPortError`]), never a
/// fallback.
pub fn handed_proxy_port() -> Result<Option<u16>, HandedPortError> {
    handed_port(HANDED_PROXY_PORT_TOKEN)
}

/// Boot token the VM host puts beside [`HANDED_PROXY_PORT_TOKEN`] to hand the guest daemon its
/// boot's publish generation, a value drawn fresh for every boot and echoed in every publish
/// report, so the host tells this boot's report from a killed boot's. Must match the token
/// `minvmd`'s `vm.rs` writes.
pub const HANDED_PUBLISH_GENERATION_TOKEN: &str = "MINIMALD_PUBLISH_GENERATION";

/// The publish generation the VM host handed this boot, if it handed one. A value that does not
/// parse counts as none, and the report then goes out without one, which the host reads as an older
/// guest's.
pub fn handed_publish_generation() -> Option<u64> {
    parse_publish_generation(
        std::env::var(HANDED_PUBLISH_GENERATION_TOKEN)
            .ok()
            .as_deref(),
    )
}

fn parse_publish_generation(raw: Option<&str>) -> Option<u64> {
    raw?.trim().parse::<u64>().ok()
}

/// Boot token the VM host puts beside [`HANDED_PROXY_PORT_TOKEN`] to hand the guest daemon its
/// egress opt-out: whether the operator opted the guest out of the deny-all egress default. Must
/// match the token `minvmd`'s `vm.rs` writes.
pub const HANDED_EGRESS_DENY_ALL_OPT_OUT_TOKEN: &str = "MINIMALD_EGRESS_DENY_ALL_OPT_OUT";

/// Whether the VM host handed this boot an egress opt-out. Truthy values (`1`/`true`/`yes`/`on`,
/// case-insensitive) are parsed by [`boxes::egress_deny_all_opt_out_from_raw`], which the host's
/// reader shares. An absent token or any other value is `false`.
pub fn handed_egress_deny_all_opt_out() -> bool {
    boxes::egress_deny_all_opt_out_from_raw(
        std::env::var(HANDED_EGRESS_DENY_ALL_OPT_OUT_TOKEN)
            .ok()
            .as_deref(),
    )
}

/// Boot token the VM host puts on the boot line to hand the guest daemon the RAM, in MiB, the VM
/// booted with, the same value it handed libkrun. Must match the token `minvmd`'s `vm.rs` writes.
pub const HANDED_VM_RAM_MIB_TOKEN: &str = "MINIMALD_VM_RAM_MIB";

/// The RAM, in bytes, the VM host booted this microVM with. The guest kernel's `MemTotal` is that
/// RAM less what the kernel reserves, so the resource pool reports this figure on a microVM. `None`
/// on a native host, and when the boot carries no usable token.
pub fn booted_ram_bytes() -> Option<u64> {
    if !is_microvm_daemon() {
        return None;
    }
    parse_vm_ram_mib(std::env::var(HANDED_VM_RAM_MIB_TOKEN).ok().as_deref())
}

/// Decodes a handed RAM size from its raw boot-token value, in bytes. Zero or
/// a value that does not parse is no figure at all.
fn parse_vm_ram_mib(raw: Option<&str>) -> Option<u64> {
    let mib = raw?.trim().parse::<u64>().ok().filter(|&m| m > 0)?;
    mib.checked_mul(1024 * 1024)
}

/// A boot token that is present on the command line but not a port number. The boot must name it,
/// because falling back to the daemon's own selection would publish a listener the host's box table
/// does not name.
#[derive(Debug)]
pub struct HandedPortError {
    /// The boot token the unusable value arrived on.
    pub token: &'static str,
    /// The value as it arrived on the boot line.
    pub value: String,
}

impl std::fmt::Display for HandedPortError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "boot token {} carries no usable port: {:?}",
            self.token, self.value
        )
    }
}

impl std::error::Error for HandedPortError {}

/// Reads one handed port off the boot line's environment. `Ok(None)` when the token is absent or
/// carries `0`. An error when the token is present but not a usable port.
fn handed_port(token: &'static str) -> Result<Option<u16>, HandedPortError> {
    let Some(raw) = std::env::var(token).ok() else {
        return Ok(None);
    };
    match raw.trim().parse::<u16>() {
        Ok(0) => Ok(None),
        Ok(port) => Ok(Some(port)),
        Err(_) => Err(HandedPortError { token, value: raw }),
    }
}

/// Probes that the handed node port can be bound in the microVM's bind base (`0.0.0.0`), by binding
/// it over TCP and dropping the binding at once. It runs on the pid-1 boot path before the daemon
/// starts, so a port that cannot bind fails the boot with the error surfaced to the host, rather
/// than after READY, when no log line would reach it.
///
/// No guest process exists before READY, so nothing competes for the port between this probe and
/// the listener's bind.
pub fn probe_handed_node_port(proxy_port: Option<u16>) -> std::io::Result<()> {
    let bind = |label: &str, transport: &str, port: u16| {
        format!("binding the handed {label} port {port} ({transport}) in the guest")
    };
    if let Some(port) = proxy_port {
        std::net::TcpListener::bind(std::net::SocketAddr::from((
            std::net::Ipv4Addr::UNSPECIFIED,
            port,
        )))
        .map_err(|e| {
            std::io::Error::new(
                e.kind(),
                format!("{}: {e}", bind("hostname-proxy", "tcp", port)),
            )
        })?;
    }
    Ok(())
}

/// Whether this daemon is the microVM's init: pid 1, run as `init`.
///
/// `argv[0]` is caller-controlled and pid 1 alone proves nothing, because a native daemon running
/// as a container's init is pid 1, so both halves are required. `main` gates on it too
/// (`is_minimal_microvm` there, for `reboot(2)`).
///
/// Also true in the daemon [`crate::reaper::split_init`] forks off the microVM's init. Only pid 1,
/// having passed this same check, marks that child, so the mark stays unspoofable.
pub fn is_microvm_daemon() -> bool {
    crate::reaper::forked_from_microvm_init()
        || is_microvm_init(std::process::id(), std::env::args_os().next().as_deref())
}

/// Pure form of [`is_microvm_daemon`], so the spoofing cases stay testable —
/// neither a process's pid nor its `argv[0]` can be set from within a test.
#[must_use]
pub fn is_microvm_init(pid: u32, argv0: Option<&std::ffi::OsStr>) -> bool {
    pid == 1
        && argv0
            .map(|a0| std::path::Path::new(a0).file_name() == Some(std::ffi::OsStr::new("init")))
            .unwrap_or(false)
}

/// Writes the two-line beacon payload (`READY\n<openssh-pubkey>\n`) to the given async writer, so
/// tests can use an in-memory writer instead of a live vsock connection.
pub(crate) async fn write_ready_beacon<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    pubkey: &PublicKey,
) -> std::io::Result<()> {
    let openssh = pubkey
        .to_openssh()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    let payload = format!("READY\n{openssh}\n");
    writer.write_all(payload.as_bytes()).await
}

/// Emits the one-shot boot marker to the host, including the SSH host public key.
///
/// The vsock device can lag immediately after boot, so connection attempts are retried with a short
/// backoff.
pub async fn emit_ready_marker(pubkey: &PublicKey) -> std::io::Result<()> {
    let mut payload = Vec::new();
    write_ready_beacon(&mut payload, pubkey).await?;
    emit_marker(&payload, "READY").await
}

/// Emits the one-shot boot marker without a host key. Used when the rootfs could not be mounted and
/// no SSH server is running. The host-side beacon reader handles the missing second line.
pub async fn emit_simple_ready_marker() -> std::io::Result<()> {
    emit_marker(b"READY\n", "READY (simple)").await
}

/// Emits the loud mount-failure marker instead of READY: the data volume is attached but could not
/// be mounted, so the guest must not appear healthy. The host beacon reader surfaces the reason and
/// decides fatality (fatal when a prior volume image exists).
pub async fn emit_mount_failed_marker(reason: &str) -> std::io::Result<()> {
    emit_marker(&mount_failed_beacon(reason), "MOUNT_FAILED").await
}

/// Maximum bytes of failure reason carried in the `MOUNT_FAILED` beacon. The
/// host reads the reason with a capped line reader, so longer text is cut here
/// rather than truncated mid-protocol on the host side.
const MOUNT_FAILED_REASON_MAX_BYTES: usize = 512;

/// Builds the two-line `MOUNT_FAILED\n<one-line reason>\n` beacon payload.
/// The reason is flattened to a single line and capped at
/// [`MOUNT_FAILED_REASON_MAX_BYTES`] (on a char boundary).
pub(crate) fn mount_failed_beacon(reason: &str) -> Vec<u8> {
    format!("MOUNT_FAILED\n{}\n", one_line_reason(reason)).into_bytes()
}

/// Emits the state-refusal marker instead of READY: the data volume mounted,
/// but a newer build wrote the box state on it, so this daemon must not
/// serve it. The host fails the boot with the reason and keeps the volume.
pub async fn emit_state_refused_marker(reason: &str) -> std::io::Result<()> {
    emit_marker(&state_refused_beacon(reason), "STATE_REFUSED").await
}

/// Builds the two-line `STATE_REFUSED\n<one-line reason>\n` beacon payload,
/// with the same flattening and cap as [`mount_failed_beacon`].
pub(crate) fn state_refused_beacon(reason: &str) -> Vec<u8> {
    format!("STATE_REFUSED\n{}\n", one_line_reason(reason)).into_bytes()
}

/// `reason` flattened to one line and capped at
/// [`MOUNT_FAILED_REASON_MAX_BYTES`] (on a char boundary).
fn one_line_reason(reason: &str) -> String {
    let mut reason: String = reason
        .chars()
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .collect();
    let mut cut = MOUNT_FAILED_REASON_MAX_BYTES.min(reason.len());
    while !reason.is_char_boundary(cut) {
        cut -= 1;
    }
    reason.truncate(cut);
    reason
}

async fn emit_marker(payload: &[u8], label: &str) -> std::io::Result<()> {
    const MAX_ATTEMPTS: u32 = 50;
    const BACKOFF: Duration = Duration::from_millis(100);

    let addr = VsockAddr::new(VMADDR_CID_HOST, BOOT_MARKER_PORT);
    let mut last_err = None;
    for attempt in 1..=MAX_ATTEMPTS {
        match crate::cloexec_vsock::connect(addr).await {
            Ok(mut stream) => {
                stream.write_all(payload).await?;
                AsyncWriteExt::shutdown(&mut stream).await?;
                tracing::info!(attempt, marker = label, "emitted boot marker");
                return Ok(());
            }
            Err(e) => {
                tracing::debug!(attempt, error = %e, "vsock not ready, retrying");
                last_err = Some(e);
                tokio::time::sleep(BACKOFF).await;
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::TimedOut, "vsock never became available")
    }))
}

/// `mount(2)` with explicit flags, returning the raw error — including
/// `EBUSY`. Callers that mount idempotent pseudo-filesystems want
/// [`raw_mount`]'s EBUSY tolerance instead.
fn mount_syscall(
    source: &str,
    target: &str,
    fstype: &str,
    flags: libc::c_ulong,
) -> std::io::Result<()> {
    let to_io = |_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in mount argument");
    let c_source = CString::new(source).map_err(to_io)?;
    let c_target = CString::new(target).map_err(to_io)?;
    let c_fstype = CString::new(fstype).map_err(to_io)?;
    // SAFETY: `mount(2)` with valid, call-lifetime C strings for
    // source/target/fstype, the given flags, and a null data pointer.
    let rc = unsafe {
        libc::mount(
            c_source.as_ptr(),
            c_target.as_ptr(),
            c_fstype.as_ptr(),
            flags,
            std::ptr::null(),
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// `mount(2)` with explicit flags. `EBUSY` (already mounted) is treated as
/// success — right for the idempotent pseudo-fs mounts on the boot path,
/// wrong for the data volume (see [`mount_state_volume`]).
fn raw_mount(
    source: &str,
    target: &str,
    fstype: &str,
    flags: libc::c_ulong,
) -> std::io::Result<()> {
    match mount_syscall(source, target, fstype, flags) {
        Err(e) if e.raw_os_error() == Some(libc::EBUSY) => Ok(()),
        other => other,
    }
}

/// Enter the generic upstream guest rootfs from the initramfs. Mounts the rootfs
/// block `device` (ext4, read-only), brings up the pseudo-filesystems +
/// a writable tmpfs (for session state) inside it, then chroots in.
///
/// NOTE: The rootfs at the time this function is called is expected to be the initramfs.
/// If it is instead another filesystem, then its memory will not be reclaimed.
///
/// The `/{dev,proc,sys,run}` mountpoints must already exist on the provided rootfs
/// device.
pub fn enter_rootfs(device: &str) -> std::io::Result<()> {
    const NEWROOT: &str = "/newroot";
    std::fs::create_dir_all(NEWROOT)?;
    raw_mount(device, NEWROOT, "ext4", libc::MS_RDONLY)?;
    raw_mount("devtmpfs", &format!("{NEWROOT}/dev"), "devtmpfs", 0)?;
    raw_mount("proc", &format!("{NEWROOT}/proc"), "proc", 0)?;
    raw_mount("sysfs", &format!("{NEWROOT}/sys"), "sysfs", 0)?;
    raw_mount("tmpfs", &format!("{NEWROOT}/run"), "tmpfs", 0)?;
    // The upstream rootfs is mounted read-only, but `/tmp` must be writable: the
    // remote-cache staging (`tempfile`, default `/tmp`) and much else assume it.
    // Without this a session build fails with EROFS fetching its packages.
    raw_mount("tmpfs", &format!("{NEWROOT}/tmp"), "tmpfs", 0)?;
    // devpts for PTYs. The devtmpfs /dev/ptmx and a plain devpts mount can resolve to different
    // devpts instances, so the master and slave never connect and the pty fails with EIO. Mount
    // devpts with an accessible ptmx and repoint /dev/ptmx at it so both ends share one instance.
    // Best-effort: a pty failure must not turn boot into READY-only.
    let _ = std::fs::create_dir_all(format!("{NEWROOT}/dev/pts"));
    let pts_target = CString::new(format!("{NEWROOT}/dev/pts")).expect("no NUL in /dev/pts path");
    // SAFETY: mount(2) with valid C strings; `data` carries devpts options and
    // is read for the duration of the call.
    let rc = unsafe {
        libc::mount(
            c"devpts".as_ptr(),
            pts_target.as_ptr(),
            c"devpts".as_ptr(),
            0,
            c"ptmxmode=0666".as_ptr().cast(),
        )
    };
    if rc != 0 {
        tracing::warn!(error = %std::io::Error::last_os_error(), "mounting devpts; interactive PTY sessions may fail");
    } else {
        let ptmx = format!("{NEWROOT}/dev/ptmx");
        let _ = std::fs::remove_file(&ptmx);
        if let Err(e) = std::os::unix::fs::symlink("pts/ptmx", &ptmx) {
            tracing::warn!(error = %e, "linking /dev/ptmx -> pts/ptmx; interactive PTY sessions may fail");
        }
    }

    // Raise the VM-wide PTY pool so several boxes at their per-instance cap still fit. The guest's
    // own devpts and every box draw from the one kernel-wide counter bounded by `kernel.pty.max`
    // minus `kernel.pty.reserve`, and the kernel default (4096) leaves room for only a few boxes at
    // their cap. Best-effort: a guest that cannot raise it boots with the smaller shared pool.
    if let Err(e) = std::fs::write(
        format!("{NEWROOT}/proc/sys/kernel/pty/max"),
        format!("{GUEST_PTY_MAX}\n"),
    ) {
        tracing::warn!(error = %e, "raising kernel.pty.max; several boxes at their PTY cap may exhaust the shared pool");
    }

    // cgroup2, mounted with `nsdelegate` so the cgroup namespace a box unshares onto its own leaf
    // is a delegation boundary, which keeps a box from writing its way out of the leaf its verdict
    // is decided on. The daemon builds the tree itself once this mount is up.
    //
    // Strict, not best-effort: a guest that cannot build this tree is a broken image no privileged
    // step inside the VM can fix, and a host-address box run unenforced here would speak with the
    // VM's address and no verdict. Boot continues so the daemon serves the modes that need no
    // classification, the failure is logged at error level, and `box_runtime` refuses a
    // host-address session on it.
    let cgroup2 = format!("{NEWROOT}/sys/fs/cgroup");
    if let Err(e) = std::fs::create_dir_all(&cgroup2) {
        tracing::error!(
            error = %e,
            "creating the cgroup2 mountpoint: a broken guest image; \
             host-address boxes will be refused"
        );
    }
    let cgroup2_target = CString::new(cgroup2.as_str()).expect("no NUL in the cgroup2 mountpoint");
    // SAFETY: mount(2) with valid C strings; `data` carries the `nsdelegate`
    // option and is read for the duration of the call.
    let mounted = unsafe {
        libc::mount(
            c"cgroup2".as_ptr(),
            cgroup2_target.as_ptr(),
            c"cgroup2".as_ptr(),
            0,
            c"nsdelegate".as_ptr().cast(),
        )
    };
    // `EBUSY` (already mounted) is success for an idempotent mount, as in `raw_mount`, which cannot
    // carry the `data` option. An existing mount only counts if it carries `nsdelegate`: the
    // delegation boundary is a property of the superblock, fixed at the first mount, so boxes would
    // get what this boot inherited.
    let failure = if mounted == 0 {
        None
    } else {
        let e = std::io::Error::last_os_error();
        (e.raw_os_error() != Some(libc::EBUSY)).then_some(e)
    };
    // The initramfs itself has no /proc at this point; the one just mounted
    // under the new root shows this very mount namespace, which is the table
    // the question is about.
    let mountinfo =
        std::fs::read_to_string(format!("{NEWROOT}/proc/self/mountinfo")).unwrap_or_default();
    let delegated = sandbox::classifier::host_cgroup2_mounts(&mountinfo)
        .into_iter()
        .any(|(mountpoint, nsdelegate)| nsdelegate && mountpoint.ends_with("sys/fs/cgroup"));
    match (failure, delegated) {
        (None, true) => tracing::info!(
            mountpoint = %cgroup2,
            "mounted cgroup2 with nsdelegate for the per-box classifier tree"
        ),
        (failure, _) => {
            let error = failure
                .map(|e| e.to_string())
                .unwrap_or_else(|| "the existing cgroup2 mount carries no nsdelegate".to_string());
            tracing::error!(
                error = %error,
                "mounting cgroup2 with nsdelegate: a broken guest image; \
                 host-address boxes will be refused"
            );
        }
    }

    // Transition into the new root the `switch_root(8)` way, mount-moving it over `/` then
    // `chroot(".")`, rather than a bare `chroot(NEWROOT)`.
    //
    // A bare chroot leaves pid-1's root directory pointing at `/newroot` while the mount-namespace
    // root stays the initramfs. The kernel then refuses `unshare(CLONE_NEWUSER)` with EPERM for any
    // process in such a "chroot environment" (user_namespaces(7): the caller's root must match the
    // mount namespace root), and every sandbox build does that unshare via hakoniwa.
    // `pivot_root(2)` cannot be used because the kernel forbids moving the initramfs rootfs.
    // `MS_MOVE` of the new root onto `/` makes it the namespace root, so the chroot below no longer
    // constitutes a "chroot environment".
    std::env::set_current_dir(NEWROOT)?;
    let c_newroot = CString::new(NEWROOT).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in newroot path")
    })?;
    let c_slash = c"/";
    // SAFETY: `mount(2)` MS_MOVE with valid C strings for source/target, no
    // fs-type or data; relocates the `/newroot` mount onto `/`.
    if unsafe {
        libc::mount(
            c_newroot.as_ptr(),
            c_slash.as_ptr(),
            std::ptr::null(),
            libc::MS_MOVE,
            std::ptr::null(),
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `chroot(2)` onto ".", the just-moved new root (now mounted at `/`).
    if unsafe { libc::chroot(c".".as_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    std::env::set_current_dir("/")?;

    // pid-1 inherits no PATH from the kernel. Set the conventional guest PATH so minimald's own
    // tool lookups against the rootfs userland resolve, notably `git`, which the session-context
    // init runs for the upstream checkout (`checkouts::command_exists`).
    // SAFETY: runs once on the guest boot path (pid-1, just after chroot) before
    // the SSH server accepts connections or spawns any session task, so no other
    // thread is reading the environment concurrently.
    unsafe {
        std::env::set_var(
            "PATH",
            "/usr/local/bin:/usr/local/sbin:/usr/bin:/usr/sbin:/bin:/sbin",
        );
    }

    stage_self_exe();

    // The guest's trust store takes the client configuration's CAs later,
    // as plain file writes. The rootfs is read-only, so the store moves to
    // the /run tmpfs now, before any build box binds it. Best-effort: a
    // guest that cannot do this boots with the store it shipped, and the
    // CAs then reach only the boxes.
    match install_writable_trust_store() {
        Ok(copied) => tracing::info!(
            copied,
            dir = GUEST_TRUST_DIR,
            "moved the guest's CA directory to a writable copy"
        ),
        Err(error) => tracing::warn!(
            %error,
            "could not make the guest's CA directory writable; the client \
             configuration's CAs reach only the boxes, never the guest's own fetches"
        ),
    }
    log_tls_ca_file();

    tracing::info!(device, "switched to upstream rootfs (pivot_root)");
    Ok(())
}

/// Where the guest's own binary is staged so it stays runnable after the switch.
/// On the `/run` tmpfs: boot-ephemeral, and the rootfs is read-only.
pub const STAGED_SELF_EXE: &str = "/run/minimald";

/// Stages a runnable copy of this binary at [`STAGED_SELF_EXE`] and registers it as the
/// namespace-joining shim.
///
/// pid-1 is the initramfs `/init`, which the switch above made unreachable, but `current_exe()`
/// still reports `/init`, so every re-exec of ourselves as the [`crate::nsenter::SUBCOMMAND`] shim
/// fails with ENOENT. The copy works post-switch because opening `/proc/self/exe` resolves to the
/// inode, not the path. It costs one binary's worth of tmpfs (RAM) per boot.
///
/// Best-effort: a failure costs in-session exec, which is not worth downgrading the boot over, and
/// it is logged to explain the exec failures that follow.
fn stage_self_exe() {
    use std::os::unix::fs::PermissionsExt as _;

    let staged = || -> std::io::Result<()> {
        std::fs::copy("/proc/self/exe", STAGED_SELF_EXE)?;
        std::fs::set_permissions(STAGED_SELF_EXE, std::fs::Permissions::from_mode(0o755))
    };
    match staged() {
        Ok(()) => {
            crate::nsenter::set_shim_exe(STAGED_SELF_EXE);
            tracing::info!(
                path = STAGED_SELF_EXE,
                "staged the daemon binary post-switch"
            );
        }
        Err(e) => tracing::error!(
            error = %e,
            path = STAGED_SELF_EXE,
            "could not stage the daemon binary; running a command in a session \
             (`min session exec`) will fail with ENOENT",
        ),
    }
}

/// ext4 superblock magic (`0xEF53`), stored little-endian at byte offset 1080
/// (superblock starts at 1024; `s_magic` is at offset 56 within it).
const EXT4_MAGIC_OFFSET: u64 = 1080;
const EXT4_MAGIC_LE: [u8; 2] = [0x53, 0xEF];

/// Whether `device` already carries an ext4 filesystem, probed by reading the superblock magic.
/// This gates [`mount_state_volume`]: `mkfs` runs only when the magic is absent, so a VM restart
/// after a partial format re-formats cleanly and a formatted volume is reused untouched.
fn has_ext4_superblock(device: &str) -> std::io::Result<bool> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(device)?;
    f.seek(SeekFrom::Start(EXT4_MAGIC_OFFSET))?;
    let mut buf = [0u8; 2];
    match f.read_exact(&mut buf) {
        Ok(()) => Ok(buf == EXT4_MAGIC_LE),
        // A device smaller than the superblock offset cannot hold ext4.
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e),
    }
}

/// The device block size ext4 is formatted with (4 KiB).
const EXT4_BLOCK_BYTES: u64 = 4096;

/// Safety margin left below the device size when formatting.
///
/// libkrun reserves a small trailer on the raw backing file and shaves it off between boots
/// (observed: 64 KiB), so the block device the guest sees can shrink slightly after the first boot.
/// Formatting to the exact device size then fails on the next boot with `EXT4-fs: bad geometry:
/// block count exceeds device`. Sizing the filesystem 1 MiB below the device keeps the ext4
/// geometry valid across reboots.
const MKFS_MARGIN_BYTES: u64 = 1024 * 1024;

/// The size of `device` in bytes, read from `/sys/block/<name>/size` (which is
/// in 512-byte sectors).
fn device_size_bytes(device: &str) -> std::io::Result<u64> {
    let name = std::path::Path::new(device)
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "device has no basename")
        })?;
    let sectors: u64 = std::fs::read_to_string(format!("/sys/block/{name}/size"))?
        .trim()
        .parse()
        .map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("bad block size: {e}"),
            )
        })?;
    Ok(sectors * 512)
}

/// Smallest device we will format. Below this, the usable size after [`MKFS_MARGIN_BYTES`] leaves
/// too little for a journalled ext4, and a device at or below the margin yields a zero block count,
/// so `run_mkfs_ext4` rejects it.
const MKFS_MIN_DEVICE_BYTES: u64 = 16 * 1024 * 1024;

/// Format `device` as ext4 via `mkfs.ext4 -F` (non-interactive). Resolves from `PATH` (set
/// post-chroot in [`enter_rootfs`]) and requires `e2fsprogs` in the rootfs closure.
///
/// ext4's defaults are left alone, with two exceptions. No `-i` is passed, because mke2fs already
/// defaults to about 65536 bytes per inode at these volume sizes.
///
/// 1. Eager inode and journal init (`-E lazy_itable_init=0,lazy_journal_init=0`) zeroes the inode
///    table and journal at mkfs, so no background `ext4lazyinit` thread competes with the guest
///    bringing up its vsock bridge and SSH server on 2 vCPUs. It is cheap because the volume is
///    sparse, and it runs once, on first boot.
///
/// 2. An explicit block count sized [`MKFS_MARGIN_BYTES`] below the device survives libkrun's
///    backing-file trailer shave across reboots. The count is in block-size units, so `-b`
///    [`EXT4_BLOCK_BYTES`] pins that unit to keep the arithmetic exact.
fn run_mkfs_ext4(device: &str) -> std::io::Result<()> {
    let device_bytes = device_size_bytes(device)?;
    if device_bytes < MKFS_MIN_DEVICE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "data volume {device} is too small to format: {device_bytes} bytes \
                 (minimum {MKFS_MIN_DEVICE_BYTES})"
            ),
        ));
    }
    let fs_blocks = device_bytes.saturating_sub(MKFS_MARGIN_BYTES) / EXT4_BLOCK_BYTES;
    let status = std::process::Command::new("mkfs.ext4")
        .arg("-F")
        .arg("-q")
        .args(["-b", &EXT4_BLOCK_BYTES.to_string()])
        .args(["-E", "lazy_itable_init=0,lazy_journal_init=0"])
        .arg(device)
        .arg(fs_blocks.to_string())
        .status()?;
    if !status.success() {
        return Err(std::io::Error::other(format!(
            "mkfs.ext4 -F {device} ({fs_blocks} blocks) failed: {status}"
        )));
    }
    Ok(())
}

/// Mountpoint of the per-VM writable data volume inside the guest. The state and cache dirs
/// relocate here once [`mount_state_volume`] succeeds.
pub const STATE_VOLUME_MOUNTPOINT: &str = "/var/lib/minimal";

/// Repair `device` with `e2fsck -p` (preen: fix what is safe without asking).
/// Exit codes 0–2 mean no errors / errors corrected; ≥ 4 means uncorrected
/// problems remain, which is an error here.
fn run_e2fsck(device: &str) -> std::io::Result<()> {
    let status = std::process::Command::new("e2fsck")
        .arg("-p")
        .arg(device)
        .status()?;
    match status.code() {
        Some(code) if code < 4 => Ok(()),
        _ => Err(std::io::Error::other(format!(
            "e2fsck -p {device} left uncorrected errors: {status}"
        ))),
    }
}

/// Mount the per-VM writable data volume, failing closed.
///
/// Runs after [`enter_rootfs`] has chrooted into the rootfs, so `mkfs.ext4` resolves against the
/// rootfs userland (the initramfs has no e2fsprogs) and the mount joins the live root mount
/// namespace. Formats `device` on first boot (superblock-gated, idempotent) and mounts it
/// read-write at `mountpoint` with `MS_NOATIME`.
///
/// Any failure, including an absent `device` since minvmd attaches the volume on every boot, is an
/// error, and the caller emits `MOUNT_FAILED` instead of READY. When a formatted volume fails to
/// mount, one `e2fsck -p` repair and mount retry runs before failing closed. The volume is never
/// reformatted once a superblock exists.
pub fn mount_state_volume(device: &str, mountpoint: &str) -> std::io::Result<()> {
    // Every error here becomes the MOUNT_FAILED reason shown to the user on the host, so each
    // failing operation names itself: a bare "Read-only file system (os error 30)" would send them
    // to fsck a healthy image when the real fault is a rootfs without the mountpoint.
    let with_context =
        |op: String| move |e: std::io::Error| std::io::Error::new(e.kind(), format!("{op}: {e}"));
    // The data volume mount uses the strict `mount_syscall`, not the
    // EBUSY-tolerant `raw_mount`: an EBUSY here is a real failure (the device
    // is held elsewhere), and reporting it as success would relocate state
    // onto an unmounted read-only mountpoint.
    let mount = || {
        mount_syscall(device, mountpoint, "ext4", libc::MS_NOATIME)
            .map_err(with_context(format!("mounting {device} at {mountpoint}")))
    };

    // `try_exists` distinguishes "absent" from a stat error (Err) so the failure
    // reason carried in the MOUNT_FAILED beacon names the right cause.
    if !std::path::Path::new(device)
        .try_exists()
        .map_err(with_context(format!("probing device {device}")))?
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("data volume device {device} is not attached"),
        ));
    }
    // The mountpoint must exist on the read-only rootfs, so on a rootfs without it this fails with
    // EROFS. Better to surface that here than after a needless mkfs.
    std::fs::create_dir_all(mountpoint).map_err(with_context(format!(
        "creating mountpoint {mountpoint} (rootfs predating R1.7?)"
    )))?;
    if has_ext4_superblock(device)
        .map_err(with_context(format!("probing ext4 superblock on {device}")))?
    {
        // Existing filesystem: the ext4 journal replays any unclean-shutdown
        // state on mount. On failure, repair once and retry; then fail closed
        // rather than reformatting user data away.
        if let Err(e) = mount() {
            tracing::warn!(device, error = %e, "mounting data volume failed; attempting e2fsck -p repair");
            run_e2fsck(device)?;
            mount()?;
        }
    } else {
        tracing::info!(device, "no ext4 superblock; formatting data volume");
        run_mkfs_ext4(device)?;
        mount()?;
    }
    tracing::info!(device, mountpoint, "mounted writable state volume");
    Ok(())
}

/// Quiesce the state volume before VMM teardown: `syncfs(2)` the mount, close the journal by
/// remounting read-only, best-effort trim the freed extents back to the host if the journal closed,
/// then unmount, plainly if nothing holds it and lazily otherwise. The remount runs before the trim
/// so a slow trim cannot push it past the quiesce timeout and leave the journal dirty. A syncfs
/// error propagates. A remount, trim or unmount failure is logged and swallowed, because the data
/// is already synced and the worst case is a journal replay on the next boot.
pub fn quiesce_state_volume(mountpoint: &str) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;

    let dir = std::fs::File::open(mountpoint)?;
    // SAFETY: `syncfs(2)` on a valid open fd; blocks until all dirty pages and
    // journal entries of the containing filesystem reach the block device.
    if unsafe { libc::syncfs(dir.as_raw_fd()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    drop(dir);

    let c_mountpoint = CString::new(mountpoint)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in mountpoint"))?;
    // Close the journal first, by remounting read-only: ext4 marks recovery
    // complete on the ro transition (clearing `INCOMPAT_RECOVER`) despite
    // read-open fds and bound sockets (e.g. the gvproxy switch socket in the
    // state dir), and it succeeds whenever a plain unmount would. A *write*-open
    // fd (e.g. a session-spawned process that outlived the drain, reparented to
    // pid-1) defeats it; then the journal stays dirty — logged with the holders
    // below, bounded by the replay backstop.
    //
    // SAFETY: `mount(2)` with a valid, call-lifetime C string;
    // MS_REMOUNT|MS_RDONLY takes no source/fstype/data.
    let remount_ro = unsafe {
        libc::mount(
            std::ptr::null(),
            c_mountpoint.as_ptr(),
            std::ptr::null(),
            libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOATIME,
            std::ptr::null(),
        )
    };
    if remount_ro == 0 {
        // Best-effort trim once the journal is closed, so a slow trim cannot push the
        // journal-closing step past the quiesce timeout. FITRIM is the online-discard ioctl and
        // works on a read-only mount. Skipped when the remount failed: the journal is dirty either
        // way, and a trim contending with a live writer would only delay the detach. A failed trim
        // only strands extents for the maintenance sweep to reclaim.
        match trim_state_volume(mountpoint) {
            Ok(trimmed_bytes) => tracing::info!(
                mountpoint,
                trimmed_bytes,
                "trimmed state volume on read-only mount before teardown"
            ),
            Err(error) => tracing::warn!(
                mountpoint,
                %error,
                remounted_ro = true,
                "trimming state volume before teardown (best-effort; already synced)"
            ),
        }
    } else {
        tracing::warn!(
            mountpoint,
            error = %std::io::Error::last_os_error(),
            holders = %fd_holders_under(mountpoint),
            "remounting state volume read-only (best-effort; already synced)"
        );
    }

    // Then unmount: plainly when nothing holds the mount, else lazily. A plain
    // unmount fails EBUSY while anything holds an fd under the mount; the lazy
    // detach succeeds with busy fds and the fs finishes when they drop.
    //
    // SAFETY: `umount2(2)` with a valid, call-lifetime C string.
    if unsafe { libc::umount2(c_mountpoint.as_ptr(), 0) } == 0 {
        tracing::info!(
            mountpoint,
            remounted_ro = remount_ro == 0,
            "state volume quiesced and unmounted"
        );
        return Ok(());
    }
    if unsafe { libc::umount2(c_mountpoint.as_ptr(), libc::MNT_DETACH) } != 0 {
        tracing::warn!(
            mountpoint,
            error = %std::io::Error::last_os_error(),
            "detaching state volume (best-effort; already synced)"
        );
    } else {
        tracing::info!(
            mountpoint,
            remounted_ro = remount_ro == 0,
            "state volume quiesced and lazily detached"
        );
    }
    Ok(())
}

/// `struct fstrim_range` as `FITRIM` takes it. The kernel writes back `len` with the number of
/// bytes it discarded, which is the only report of what a trim reclaimed.
///
/// `start` and `minlen` are read by the kernel through the pointer we hand it, which rustc cannot
/// see, hence the `dead_code` waiver. The struct's layout is the contract: dropping a field would
/// change the `FITRIM` request code below and the kernel's decode of it.
#[repr(C)]
#[allow(dead_code)]
struct FstrimRange {
    start: u64,
    len: u64,
    minlen: u64,
}

/// `FITRIM`, encoded as `_IOWR('X', 121, struct fstrim_range)`.
///
/// The asm-generic `_IOC` layout is `dir << 30 | size << 16 | type << 8 | nr`, with `_IOWR`'s
/// direction being read|write = 3. x86_64 and aarch64 use that layout. mips, powerpc, sparc and
/// alpha do not and are not targets.
///
/// Typed `u32` and cast at the call site: glibc's `ioctl` takes the request as `c_ulong` and musl's
/// as `c_int`, and this daemon is built against both (the guest initramfs is static musl).
const FITRIM: u32 =
    (3 << 30) | ((size_of::<FstrimRange>() as u32) << 16) | ((b'X' as u32) << 8) | 121;

/// Discard the free blocks of the filesystem mounted at `mountpoint`, returning the bytes the
/// kernel reports having discarded.
///
/// Deleting files inside the guest frees ext4 blocks but writes nothing to the backing image, which
/// is mounted without `discard` ([`mount_state_volume`]). `FITRIM` issues virtio UNMAP for the
/// freed extents, which libkrun's virtio-blk turns into a hole-punch on the host image.
///
/// `syncfs(2)` runs first, because freshly deleted extents are not free until the journal commits.
///
/// Safe to run on a live filesystem: ext4 skips every group it has already trimmed and freed
/// nothing in since, so a trim with nothing new to discard is cheap even alongside a build. The
/// `maintenance` actor runs it behind every cache clean and also alone every `TRIM_INTERVAL`.
///
/// Blocking and unbounded: the walk is proportional to the filesystem. Callers on an async runtime
/// owe it a blocking thread.
pub fn trim_state_volume(mountpoint: &str) -> std::io::Result<u64> {
    use std::os::fd::AsRawFd;

    let dir = std::fs::File::open(mountpoint)?;
    // SAFETY: `syncfs(2)` on a valid open fd; blocks until dirty pages and
    // journal entries of the containing filesystem reach the block device, so
    // the extents this sweep just freed are actually free before we walk them.
    if unsafe { libc::syncfs(dir.as_raw_fd()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }

    // `len: u64::MAX` asks for the whole device; the kernel clamps it to the
    // filesystem size. `minlen: 0` takes the driver's own granularity rather
    // than imposing one — the point here is to return as much as the backing
    // image can reclaim, not to skip small extents.
    let mut range = FstrimRange {
        start: 0,
        len: u64::MAX,
        minlen: 0,
    };
    // SAFETY: `FITRIM` on a valid open fd for a mounted filesystem, with a
    // pointer to a live, correctly-shaped `fstrim_range` the kernel both reads
    // and writes back through.
    if unsafe { libc::ioctl(dir.as_raw_fd(), FITRIM as _, &raw mut range) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // The kernel overwrites `len` with the bytes it discarded.
    Ok(range.len)
}

/// Take the microVM down by resetting it. Does not return on success. On failure it returns the
/// `reboot(2)` error.
///
/// Only call this as the microVM's pid-1 (guard with [`is_microvm_daemon`]): on an ordinary host
/// it reboots the machine.
///
/// As pid-1 minimald has nothing to return to: letting `main` exit kills init, which panics the
/// kernel, and with no `panic=` on the cmdline the kernel then spins in the panic handler forever.
/// The VMM stays alive on a dead guest, the host keeps reporting the VM as `Running`, and every
/// later CLI command blocks on a bridge socket nothing is behind. Taking the VM down lets the
/// supervisor reap the VMM child and mark it `Stopped`.
///
/// Reset (`RB_AUTOBOOT`), not power-off: `RB_POWER_OFF` needs a `pm_power_off` handler, which the
/// x86_64 guest kernel does not have, so there it halts the vCPU with the VMM still alive. Reset
/// reaches `KVM_EXIT_SHUTDOWN` on both arches (PSCI `SYSTEM_RESET` on aarch64, i8042 reset or
/// triple fault on x86_64), and libkrun exits on it rather than restarting the guest.
///
/// `sync(2)` first: `reboot(2)` does not flush filesystems, and this also runs on the paths that
/// never reached the shutdown quiesce.
pub fn shut_down_vm() -> std::io::Error {
    // SAFETY: neither call takes pointers. `reboot(2)` needs CAP_SYS_BOOT,
    // which the microVM's pid-1 has, and does not return on success; on failure
    // it returns -1 with errno set, which the caller surfaces.
    unsafe {
        libc::sync();
        libc::reboot(libc::RB_AUTOBOOT);
    }
    std::io::Error::last_os_error()
}

/// Enumerate open fds (and cwds) under `mountpoint` across all processes, for the EBUSY diagnostics
/// in [`quiesce_state_volume`]. Best-effort `/proc` scan.
fn fd_holders_under(mountpoint: &str) -> String {
    let prefix = format!("{mountpoint}/");
    let mut holders = Vec::new();
    let Ok(procs) = std::fs::read_dir("/proc") else {
        return "<no /proc>".to_string();
    };
    for proc_entry in procs.flatten() {
        let Some(pid) = proc_entry
            .file_name()
            .to_str()
            .filter(|n| n.chars().all(|c| c.is_ascii_digit()))
            .map(str::to_string)
        else {
            continue;
        };
        let base = proc_entry.path();
        if let Ok(cwd) = std::fs::read_link(base.join("cwd"))
            && (cwd.starts_with(mountpoint) || cwd.to_string_lossy().starts_with(&prefix))
        {
            holders.push(format!("pid {pid} cwd {}", cwd.display()));
        }
        let Ok(fds) = std::fs::read_dir(base.join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            if let Ok(target) = std::fs::read_link(fd.path()) {
                let t = target.to_string_lossy();
                if t.starts_with(&prefix) || t == mountpoint {
                    holders.push(format!("pid {pid} fd {t}"));
                }
            }
        }
    }
    if holders.is_empty() {
        "<none found>".to_string()
    } else {
        holders.join(", ")
    }
}

/// Mounts `/proc` and `/sys` if they are not already present. The kernel does not auto-mount them,
/// and hakoniwa and other tooling need them. An `EBUSY` from a double mount is ignored.
pub fn mount_pseudo_filesystems() {
    mount_if_absent("/proc", "proc", "proc");
    mount_if_absent("/sys", "sysfs", "sysfs");
}

/// Mounts devtmpfs on `/dev`. The kernel auto-mounts it for a block-device root,
/// but NOT for an initramfs root — so an initramfs pid-1 must do it to get
/// `/dev/vsock`, `/dev/vda`, etc. EBUSY (already mounted) is benign.
pub fn mount_dev() {
    mount_if_absent("/dev", "devtmpfs", "devtmpfs");
}

/// Soft and hard `RLIMIT_NOFILE` the microVM's init installs, inherited by every session, task and
/// build forked from it.
///
/// pid-1 starts at the kernel's 1024/4096 default with no service manager underneath to widen it.
/// 64 Ki covers the fd-hungry cases (many SSH channels, a build fanning out to hundreds of
/// processes) while staying well under the `fs.nr_open` ceiling, where the soft limit itself
/// becomes a cost to code that closes fds by looping up to it.
pub const DEFAULT_MICROVM_NOFILE_LIMIT: u64 = 65536;

/// Raises `RLIMIT_NOFILE`, soft and hard, to `limit`; returns the soft limit in
/// force afterwards, which can be below `limit` (see the fallback).
pub fn raise_nofile_limit(limit: u64) -> std::io::Result<u64> {
    let current = get_nofile_limit()?;
    let target = limit as libc::rlim_t;
    if current.rlim_cur >= target {
        return Ok(current.rlim_cur);
    }

    // The kernel rejects a hard limit above `fs.nr_open` outright rather than
    // clamping, so an overshooting request fails wholesale. Fall back to the
    // hard limit we already have — no privilege needed — instead of leaving the
    // 1024-fd default in place.
    if set_nofile_limit(target, target).is_err() {
        set_nofile_limit(current.rlim_max, current.rlim_max)?;
    }

    Ok(get_nofile_limit()?.rlim_cur)
}

fn get_nofile_limit() -> std::io::Result<libc::rlimit> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a live `rlimit`, which is exactly what the kernel
    // writes through the pointer.
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) };
    (rc == 0)
        .then_some(limit)
        .ok_or_else(std::io::Error::last_os_error)
}

fn set_nofile_limit(soft: libc::rlim_t, hard: libc::rlim_t) -> std::io::Result<()> {
    let limit = libc::rlimit {
        rlim_cur: soft,
        rlim_max: hard,
    };
    // SAFETY: `limit` is a live `rlimit` the kernel only reads from.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const limit) };
    (rc == 0)
        .then_some(())
        .ok_or_else(std::io::Error::last_os_error)
}

/// The VM-wide kernel settings the microVM's init writes at boot, as paths under `/proc/sys` and
/// the values written to them.
///
/// Every box maps onto the daemon's one kernel uid, so these are shared by all the sessions on the
/// VM, and the kernel defaults are sized for one user:
///
/// * inotify. Every watcher in every box charges the same per-uid counters, which default to 128
///   instances and a watch count scaled to 1% of guest RAM. One session's watchers would exhaust
///   them for every other session. The new values are ceilings, not reservations: a watch costs
///   about 1 KiB of kernel memory on 64-bit only while it exists, charged to the memory cgroup of
///   the box holding it.
/// * the kernel log. With `dmesg_restrict` at 0 any box can read the VM's kernel log, which names
///   other boxes' processes (OOM-kill records among them). At 1, reading it needs `CAP_SYSLOG`,
///   which no box holds.
pub const MICROVM_SYSCTLS: &[(&str, &str)] = &[
    ("fs/inotify/max_user_instances", "8192"),
    ("fs/inotify/max_user_watches", "524288"),
    ("kernel/dmesg_restrict", "1"),
];

/// Writes [`MICROVM_SYSCTLS`] through `/proc/sys`. Best effort: a setting the kernel refuses is
/// logged and the rest are still applied.
pub fn apply_microvm_sysctls() {
    for (path, error) in write_sysctls(std::path::Path::new("/proc/sys"), MICROVM_SYSCTLS) {
        tracing::warn!(sysctl = path, error = %error, "could not apply a VM-wide kernel setting");
    }
}

/// Writes each `(path, value)` under `root`, continuing past failures, and
/// returns the ones that failed.
fn write_sysctls(
    root: &std::path::Path,
    settings: &[(&'static str, &str)],
) -> Vec<(&'static str, std::io::Error)> {
    settings
        .iter()
        .filter_map(|&(path, value)| {
            std::fs::write(root.join(path), value)
                .err()
                .map(|e| (path, e))
        })
        .collect()
}

const NANOS_IN_SECOND: u64 = 1_000_000_000;

/// How far the guest's `CLOCK_REALTIME` may sit from the host's before we step it, in nanoseconds.
///
/// The guest clock only ticks while the VM is scheduled, so it falls behind whenever the host
/// suspends or the VM is descheduled for long, by seconds to hours, not milliseconds.
const CLOCK_STEP_THRESHOLD_NS: u64 = 80_000_000;

/// The `CLOCK_REALTIME` value to set given a host update + the guest's time. None
/// means its not worth updating (close enough).
fn clock_step_target(host_ns: u64, guest_ns: u64) -> Option<nix::sys::time::TimeSpec> {
    if host_ns.abs_diff(guest_ns) <= CLOCK_STEP_THRESHOLD_NS {
        return None;
    }
    Some(nix::sys::time::TimeSpec::new(
        (host_ns / NANOS_IN_SECOND) as libc::c_long,
        (host_ns % NANOS_IN_SECOND) as libc::c_long,
    ))
}

/// Vsock port the guest listens on for host time updates (see [`run_timekeep_listener`]). It sits
/// next to [`BOOT_MARKER_PORT`] (7350) in the same private range. The host half in `minvmd` must
/// register a bridge to this port, so the value is mirrored there.
pub const TIMEKEEP_PORT: u32 = 7351;

/// How long a host timekeeper connection may stay silent before the guest
/// treats it as dead. Several times the host's 60 s heartbeat, so an idle
/// window this long means the peer is gone, not slow.
///
/// Connections are served one at a time, so this is what stops a peer that
/// vanished *without* closing — a wedged bridge, a host end that never sends a
/// FIN — from parking the listener in `read_exact` forever while the host's
/// reconnect waits unaccepted in the backlog, leaving the guest clock
/// uncorrected for the life of the VM.
const TIMEKEEP_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Serves one host timekeeper connection: a stream of 8-byte little-endian nanosecond-since-epoch
/// stamps, each applied to the guest clock as it arrives. Returns `Ok(())` on a clean end-of-stream
/// (including a half-frame at EOF) and after `idle_timeout` of silence, both meaning "done with
/// this peer, go accept the next".
///
/// `idle_timeout` is a parameter so a test can drive the timeout path in milliseconds.
/// `warned_settime` is threaded from the accept loop so the `CAP_SYS_TIME` warning stays one-shot
/// across reconnects.
async fn serve_time_updates<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    idle_timeout: Duration,
    warned_settime: &mut bool,
) -> std::io::Result<()> {
    use nix::time::{ClockId, clock_gettime, clock_settime};
    use tokio::io::AsyncReadExt as _;

    let mut buf = [0u8; 8];
    loop {
        match tokio::time::timeout(idle_timeout, reader.read_exact(&mut buf)).await {
            Ok(Ok(_)) => {}
            // Clean close, or a truncated final frame — either way the host is
            // done talking; the accept loop waits for the next connection.
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Ok(Err(e)) => return Err(e),
            // Silent for several heartbeats: drop this connection (any partial
            // frame with it) so a reconnect can be accepted.
            Err(_elapsed) => {
                tracing::debug!(
                    timeout_s = idle_timeout.as_secs(),
                    "no host time update within the idle window; dropping the connection"
                );
                return Ok(());
            }
        }

        let host_ns = u64::from_le_bytes(buf);
        let guest = clock_gettime(ClockId::CLOCK_REALTIME)?;
        let guest_ns = guest.tv_sec() as u64 * NANOS_IN_SECOND + guest.tv_nsec() as u64;
        let drift_ns = host_ns.abs_diff(guest_ns);
        let Some(host_ts) = clock_step_target(host_ns, guest_ns) else {
            tracing::trace!(drift_ns, "guest clock still tracks the host");
            continue;
        };

        match clock_settime(ClockId::CLOCK_REALTIME, host_ts) {
            Ok(()) => {
                tracing::info!(drift_ns, "stepped the guest clock onto the host's");
                *warned_settime = false;
            }
            Err(e) if !*warned_settime => {
                *warned_settime = true;
                tracing::warn!(
                    error = %e,
                    drift_ns,
                    "could not set the guest clock (needs CAP_SYS_TIME); \
                     suppressing further failures for this listener",
                );
            }
            Err(e) => tracing::debug!(error = %e, drift_ns, "could not set the guest clock"),
        }
    }
}

/// Listens forever for host time updates and steps the guest's `CLOCK_REALTIME` onto the host's
/// whenever the two have drifted apart.
///
/// The guest clock only advances while the VM is scheduled, so after a host suspend every later
/// timestamp is wrong: TLS handshakes fail on not-yet-valid certificates and build systems see
/// sources "from the future".
///
/// The guest listens on a vsock stream at `port` (`VMADDR_CID_ANY`) and the host dials in. It is a
/// stream because AF_VSOCK datagrams do not exist on a stock kernel's virtio-vsock transport: they
/// are a libkrun/TSI extension carried by the patched kernel libkrun ships, which is not booted
/// here. Each update is 8 bytes, the host's nanoseconds since the epoch, little endian. A
/// connection carries any number of them. Connections are served one at a time, because there is a
/// single host timekeeper and serializing keeps the updates ordered.
///
/// Runs until the listening socket fails, hence the [`Infallible`] success type. A failure on an
/// accepted connection ends only that connection.
///
/// [`Infallible`]: std::convert::Infallible
pub async fn run_timekeep_listener(port: u32) -> std::io::Result<std::convert::Infallible> {
    use crate::cloexec_vsock::{VMADDR_CID_ANY, VsockListener};

    let listener = VsockListener::bind(VsockAddr::new(VMADDR_CID_ANY, port))?;
    tracing::info!(port, "listening for host time updates on vsock");

    // `clock_settime` needs CAP_SYS_TIME. The microVM's pid-1 has it, but a
    // native daemon handed --timekeep-listener-port may not, and updates arrive
    // every 60s — warn on the first denial and stay quiet after that.
    let mut warned_settime = false;

    loop {
        let (mut stream, peer) = listener.accept().await?;
        tracing::debug!(
            cid = peer.cid(),
            port = peer.port(),
            "host timekeeper connected"
        );
        match serve_time_updates(&mut stream, TIMEKEEP_IDLE_TIMEOUT, &mut warned_settime).await {
            Ok(()) => tracing::debug!("host timekeeper disconnected"),
            // One bad connection is not a reason to stop tracking the host
            // clock: drop it and wait for the host to dial again.
            Err(e) => tracing::warn!(error = %e, "host time update stream failed"),
        }
    }
}

/// Brings up egress for the guest root netns, where `minimald` itself runs, by attaching a primary
/// `eth0` tap to the host gvproxy over the vsock shuttle. The tap lives in the root namespace, so
/// `minimald` gets a default route and DNS and can reach the network, for example to clone the
/// upstream `pkgs` repo when scaffolding a session's `minimal.toml`.
///
/// Returns the live [`SwitchRelay`]. The caller must keep it alive for as long as egress is needed,
/// since dropping it tears the relay down. Best-effort: if the host gvproxy is not up the shuttle
/// connect fails, this returns an error, and the caller continues without egress.
pub async fn bring_up_root_egress() -> std::io::Result<crate::net::switch::SwitchRelay> {
    use crate::net::{DEFAULT_SUBNET, VSOCK_GVPROXY_SHUTTLE_PORT, VSOCK_HOST_CID, switch};

    const TAP: &str = "eth0";
    let ip = DEFAULT_SUBNET.daemon_ip();
    let gateway = DEFAULT_SUBNET.gateway();
    let cidr = format!("{ip}/{}", DEFAULT_SUBNET.prefix());

    let tap_fd = switch::open_tap(TAP).map_err(|e| {
        std::io::Error::new(e.kind(), format!("open_tap({TAP}) [/dev/net/tun]: {e}"))
    })?;

    // The switch's Box Egress Proxy leg answers an ARP claim and admits a
    // connection only from an address's switch-derived MAC, as a box's tap
    // carries. Every host-address box reaches the proxy through this tap, so
    // it takes the daemon address's derived MAC before it comes up. Only
    // those boxes need it, so a refusal keeps the kernel's MAC and the
    // daemon's own egress comes up all the same.
    if let Err(error) = set_interface_mac(TAP, crate::net::MacAddr::for_switch_ip(ip).0) {
        tracing::warn!(
            %error,
            "the guest's eth0 keeps its kernel-assigned MAC; host-address boxes \
             cannot reach the Box Egress Proxy through it"
        );
    }
    // Configure the interface directly via ioctls — the generic guest rootfs
    // ships no `ip`/iproute2 binary, so shelling out is not an option.
    configure_interface_v4(TAP, ip, DEFAULT_SUBNET.prefix(), Some(gateway))?;
    bring_up_loopback()?;

    // Point the resolver at the switch's DNS server (gvproxy, at the gateway).
    // The rootfs is mounted read-only, so write to the writable /run tmpfs and
    // bind-mount it over /etc/resolv.conf (a bind only changes the mount tree, so
    // it works over a read-only fs as long as the target path exists).
    if let Err(e) = install_resolv_conf(DEFAULT_SUBNET.dns_server()) {
        tracing::warn!(error = %e, "installing /etc/resolv.conf for guest egress (DNS may fail)");
    }

    // Relay the tap to the host gvproxy over the vsock shuttle (CID 2). The daemon relay carries no
    // gate. Its lease is the daemon's own address, so a frame out of this tap with any other source
    // is rejected at the relay. It carries the node's DNS layer: every host-address box shares this
    // namespace, so its lookups to the gateway leave through here and reach upstream only through
    // that layer.
    let relay = switch::attach_node_to_switch_vsock(
        tap_fd,
        VSOCK_HOST_CID,
        VSOCK_GVPROXY_SHUTTLE_PORT,
        ip,
        DEFAULT_SUBNET,
    )
    .await?;
    tracing::info!(%cidr, %gateway, "guest root egress up via host gvproxy shuttle");
    Ok(relay)
}

/// Installs `/etc/resolv.conf` pointing at `nameserver` on a read-only rootfs by
/// writing the file to the `/run` tmpfs and bind-mounting it over the target.
fn install_resolv_conf(nameserver: std::net::Ipv4Addr) -> std::io::Result<()> {
    std::fs::write("/run/resolv.conf", format!("nameserver {nameserver}\n"))?;
    let src = c"/run/resolv.conf";
    let dst = c"/etc/resolv.conf";
    // SAFETY: bind-mount with valid C paths, MS_BIND, and no fs-type/data.
    let rc = unsafe {
        libc::mount(
            src.as_ptr(),
            dst.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND,
            std::ptr::null(),
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Logs the CA file the guest's own TLS clients read. They find their roots
/// through openssl-probe, which takes the first CA file it finds, and the
/// trust store writer appends to [`crate::box_runtime::BOX_CA_BUNDLE`]. Any
/// other file means a CA added to the guest's store never reaches its
/// fetches, so that is a warning.
fn log_tls_ca_file() {
    let bundle = std::path::Path::new(crate::box_runtime::BOX_CA_BUNDLE);
    match openssl_probe::probe().cert_file {
        Some(file) if file == bundle => tracing::info!(
            "the guest's TLS clients read their CA file {}",
            file.display()
        ),
        Some(file) => tracing::warn!(
            bundle = %bundle.display(),
            "the guest's TLS clients read their CA file {}, not the bundle that \
             added CAs are written to",
            file.display()
        ),
        None => tracing::warn!(
            bundle = %bundle.display(),
            "the guest's TLS clients read their CA file none: this rootfs has no CA \
             file they look for"
        ),
    }
}

/// Where the guest's CA directory lives after boot: a copy of the rootfs's
/// own `/etc/ssl/certs` on the `/run` tmpfs, bound over it.
const GUEST_TRUST_DIR: &str = "/run/minimal-trust/certs";

/// Copies the read-only rootfs's CA directory to [`GUEST_TRUST_DIR`],
/// following each link, and bind-mounts the copy over the directory, once
/// at boot. Every later addition is then a plain file write that every
/// mount namespace sees, a build box's fetch sandbox included, since it
/// binds the guest's `/etc/ssl` after this. Returns how many files it
/// copied.
fn install_writable_trust_store() -> std::io::Result<usize> {
    let certs = std::path::Path::new(crate::box_runtime::BOX_CA_DIR);
    if !certs.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("the rootfs has no {}", certs.display()),
        ));
    }
    let copied =
        crate::trust_store::copy_dereferenced(certs, std::path::Path::new(GUEST_TRUST_DIR))?;
    let src = CString::new(GUEST_TRUST_DIR).expect("no NUL in the trust dir");
    let dst = CString::new(crate::box_runtime::BOX_CA_DIR).expect("no NUL in the CA dir");
    // SAFETY: bind-mount with valid C paths, MS_BIND, and no fs-type/data.
    let rc = unsafe {
        libc::mount(
            src.as_ptr(),
            dst.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND,
            std::ptr::null(),
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(copied)
}

/// Brings the guest's `lo` up. The kernel leaves it down and the microVM's pid-1 has no service
/// manager to bring it up, so until this runs a bind on `127.0.0.1` can fail with `EADDRNOTAVAIL`
/// and no connect to it has a route. `lo` carries `127.0.0.1` the moment it comes up, and the flags
/// ioctl is idempotent, so the egress step's own `lo` half and this one agree however often the
/// boot runs them.
pub fn bring_up_loopback() -> std::io::Result<()> {
    configure_interface_v4("lo", std::net::Ipv4Addr::LOCALHOST, 8, None)
}

/// Sets the Ethernet address of the down interface `ifname` to `mac`
/// through the `SIOCSIFHWADDR` ioctl, for the same reason as
/// [`configure_interface_v4`]: the guest rootfs carries no `ip` binary.
fn set_interface_mac(ifname: &str, mac: [u8; 6]) -> std::io::Result<()> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    // The hardware-address variant of `ifreq`: a `sockaddr` in the union,
    // padded to the full 40-byte `ifreq` size the kernel expects.
    #[repr(C)]
    struct IfReqHwAddr {
        name: [libc::c_char; libc::IFNAMSIZ],
        addr: libc::sockaddr,
        _pad: [u8; 8],
    }
    const _: () = assert!(std::mem::size_of::<IfReqHwAddr>() == 40);

    // SAFETY: sockaddr is plain old data; zeroing then filling is valid.
    let mut addr: libc::sockaddr = unsafe { std::mem::zeroed() };
    addr.sa_family = libc::ARPHRD_ETHER;
    for (dst, b) in addr.sa_data.iter_mut().zip(mac) {
        *dst = b as libc::c_char;
    }
    let mut ifr = IfReqHwAddr {
        name: [0; libc::IFNAMSIZ],
        addr,
        _pad: [0; 8],
    };
    for (dst, b) in ifr.name.iter_mut().zip(ifname.bytes()) {
        *dst = b as libc::c_char;
    }

    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fd is a fresh, valid, owned socket fd.
    let sock = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: the fd is open; &mut ifr is a correctly-sized ifreq for the
    // hardware-address ioctl.
    let rc = unsafe {
        libc::ioctl(
            sock.as_raw_fd(),
            libc::SIOCSIFHWADDR as _,
            std::ptr::from_mut(&mut ifr).cast::<libc::c_void>(),
        )
    };
    if rc < 0 {
        let error = std::io::Error::last_os_error();
        return Err(std::io::Error::new(
            error.kind(),
            format!("setting the MAC address of {ifname}: {error}"),
        ));
    }
    Ok(())
}

/// Assigns `ip`/`prefix` to `ifname`, brings it up, and (when `gateway` is set)
/// installs a default route via it — all through `AF_INET` ioctls, so it works
/// in the generic guest rootfs which carries no `ip`/iproute2 binary.
fn configure_interface_v4(
    ifname: &str,
    ip: std::net::Ipv4Addr,
    prefix: u8,
    gateway: Option<std::net::Ipv4Addr>,
) -> std::io::Result<()> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    // A `struct ifreq` carrying a `sockaddr_in` in the union, padded to the full
    // 40-byte `ifreq` size the kernel expects.
    #[repr(C)]
    struct IfReqAddr {
        name: [libc::c_char; libc::IFNAMSIZ],
        addr: libc::sockaddr_in,
        _pad: [u8; 8],
    }
    // The flags variant of `ifreq`.
    #[repr(C)]
    struct IfReqFlags {
        name: [libc::c_char; libc::IFNAMSIZ],
        flags: libc::c_short,
        _pad: [u8; 22],
    }

    let name_buf = |name: &str| -> [libc::c_char; libc::IFNAMSIZ] {
        let mut buf = [0 as libc::c_char; libc::IFNAMSIZ];
        for (dst, b) in buf.iter_mut().zip(name.bytes()) {
            *dst = b as libc::c_char;
        }
        buf
    };
    let sockaddr_in = |addr: std::net::Ipv4Addr| -> libc::sockaddr_in {
        // SAFETY: sockaddr_in is plain old data; zeroing then filling is valid.
        let mut s: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        s.sin_family = libc::AF_INET as libc::sa_family_t;
        s.sin_addr = libc::in_addr {
            s_addr: u32::from(addr).to_be(),
        };
        s
    };

    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fd is a fresh, valid, owned socket fd.
    let sock = unsafe { OwnedFd::from_raw_fd(fd) };
    let fd = sock.as_raw_fd();

    let ioctl_addr = |req: libc::c_ulong, addr: libc::sockaddr_in| -> std::io::Result<()> {
        let mut ifr = IfReqAddr {
            name: name_buf(ifname),
            addr,
            _pad: [0; 8],
        };
        // SAFETY: fd is open; &mut ifr is a correctly-sized ifreq for an
        // address-setting ioctl.
        let rc = unsafe {
            libc::ioctl(
                fd,
                req as _,
                std::ptr::from_mut(&mut ifr).cast::<libc::c_void>(),
            )
        };
        if rc < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    };

    // `lo` already carries 127.0.0.1, so only the eth0 path sets an address.
    if ifname != "lo" {
        ioctl_addr(libc::SIOCSIFADDR, sockaddr_in(ip))?;
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        ioctl_addr(
            libc::SIOCSIFNETMASK,
            sockaddr_in(std::net::Ipv4Addr::from(mask)),
        )?;
    }

    let mut flags = IfReqFlags {
        name: name_buf(ifname),
        flags: 0,
        _pad: [0; 22],
    };
    // SAFETY: fd open; ifreq sized for the flags ioctls.
    if unsafe {
        libc::ioctl(
            fd,
            libc::SIOCGIFFLAGS as _,
            std::ptr::from_mut(&mut flags).cast::<libc::c_void>(),
        )
    } < 0
    {
        return Err(std::io::Error::last_os_error());
    }
    flags.flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
    if unsafe {
        libc::ioctl(
            fd,
            libc::SIOCSIFFLAGS as _,
            std::ptr::from_mut(&mut flags).cast::<libc::c_void>(),
        )
    } < 0
    {
        return Err(std::io::Error::last_os_error());
    }

    if let Some(gw) = gateway {
        let as_sockaddr = |a: std::net::Ipv4Addr| -> libc::sockaddr {
            // SAFETY: sockaddr and sockaddr_in share the leading family field;
            // rtentry's route addresses are read as sockaddr but populated from
            // sockaddr_in, the standard SIOCADDRT idiom.
            unsafe { std::mem::transmute::<libc::sockaddr_in, libc::sockaddr>(sockaddr_in(a)) }
        };
        // SAFETY: rtentry is POD; zero then fill the fields SIOCADDRT reads.
        let mut rt: libc::rtentry = unsafe { std::mem::zeroed() };
        rt.rt_dst = as_sockaddr(std::net::Ipv4Addr::UNSPECIFIED);
        rt.rt_genmask = as_sockaddr(std::net::Ipv4Addr::UNSPECIFIED);
        rt.rt_gateway = as_sockaddr(gw);
        rt.rt_flags = (libc::RTF_UP | libc::RTF_GATEWAY) as libc::c_ushort;
        // SAFETY: fd open; &mut rt is a valid rtentry for SIOCADDRT.
        if unsafe {
            libc::ioctl(
                fd,
                libc::SIOCADDRT as _,
                std::ptr::from_mut(&mut rt).cast::<libc::c_void>(),
            )
        } < 0
        {
            return Err(std::io::Error::last_os_error());
        }
    }

    Ok(())
}

/// Mounts `fstype` at `target` unless `target/<sentinel-of-fstype>` already
/// exists, i.e. unless it already looks mounted. Failures are logged, not
/// fatal: a pid-1 that can't mount /proc should still try to serve.
fn mount_if_absent(target: &str, source: &str, fstype: &str) {
    // Cheap "already mounted?" probe: /proc/self and /sys/kernel exist only
    // when the respective fs is mounted.
    let sentinel = match target {
        "/proc" => "/proc/self",
        "/sys" => "/sys/kernel",
        "/dev" => "/dev/null",
        _ => target,
    };
    if std::path::Path::new(sentinel).exists() {
        tracing::debug!(target, "pseudo fs already mounted");
        return;
    }

    if let Err(e) = std::fs::create_dir_all(target) {
        tracing::warn!(target, error = %e, "could not create mount point");
    }

    let (c_source, c_target, c_fstype) = match (
        CString::new(source),
        CString::new(target),
        CString::new(fstype),
    ) {
        (Ok(s), Ok(t), Ok(f)) => (s, t, f),
        _ => {
            tracing::warn!(target, "invalid mount argument");
            return;
        }
    };

    // SAFETY: `mount(2)` takes C strings for source/target/fstype (kept alive
    // for the call), a flags bitmask, and an optional data pointer (null here).
    // All pointers are valid for the duration of the call and there are no
    // Rust-side aliasing concerns.
    let rc = unsafe {
        libc::mount(
            c_source.as_ptr(),
            c_target.as_ptr(),
            c_fstype.as_ptr(),
            0,
            std::ptr::null(),
        )
    };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EBUSY) {
            tracing::warn!(target, error = %err, "mount failed");
        }
    } else {
        tracing::info!(target, fstype, "mounted pseudo filesystem");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_publish_generation_is_read_off_the_boot_line() {
        assert_eq!(parse_publish_generation(Some("42")), Some(42));
        assert_eq!(parse_publish_generation(None), None);
        assert_eq!(parse_publish_generation(Some("not-a-generation")), None);
    }

    #[test]
    fn the_booted_ram_is_read_off_the_boot_line() {
        assert_eq!(parse_vm_ram_mib(Some("32768")), Some(32768 * 1024 * 1024));
        assert_eq!(parse_vm_ram_mib(None), None);
        assert_eq!(parse_vm_ram_mib(Some("0")), None);
        assert_eq!(parse_vm_ram_mib(Some("32GB")), None);
    }

    // SAFETY: env mutation here races only other reads of the same variable,
    // and nextest runs every test in its own process.
    #[test]
    fn the_egress_opt_out_is_read_off_the_boot_line() {
        unsafe { std::env::set_var(HANDED_EGRESS_DENY_ALL_OPT_OUT_TOKEN, "1") };
        assert!(handed_egress_deny_all_opt_out());

        unsafe { std::env::set_var(HANDED_EGRESS_DENY_ALL_OPT_OUT_TOKEN, "true") };
        assert!(handed_egress_deny_all_opt_out());

        unsafe { std::env::set_var(HANDED_EGRESS_DENY_ALL_OPT_OUT_TOKEN, " ON ") };
        assert!(handed_egress_deny_all_opt_out());

        // Fail closed: anything outside the truthy set keeps the default.
        for value in ["no", "0", "", "garbage", "enabled", "1x"] {
            unsafe { std::env::set_var(HANDED_EGRESS_DENY_ALL_OPT_OUT_TOKEN, value) };
            assert!(
                !handed_egress_deny_all_opt_out(),
                "{value:?} must not opt out"
            );
        }

        unsafe { std::env::remove_var(HANDED_EGRESS_DENY_ALL_OPT_OUT_TOKEN) };
        assert!(!handed_egress_deny_all_opt_out());
    }

    // SAFETY: env mutation here races only other reads of the same variables,
    // and nextest runs every test in its own process.
    #[test]
    fn handed_port_is_read_off_the_boot_line() {
        unsafe { std::env::set_var(HANDED_PROXY_PORT_TOKEN, "7654") };
        assert_eq!(handed_proxy_port().unwrap(), Some(7654));

        unsafe { std::env::set_var(HANDED_PROXY_PORT_TOKEN, "no-port-here") };
        let error = handed_proxy_port().expect_err("an unusable token is an error");
        assert_eq!(error.token, HANDED_PROXY_PORT_TOKEN);
        assert_eq!(error.value, "no-port-here");

        unsafe { std::env::set_var(HANDED_PROXY_PORT_TOKEN, "0") };
        assert_eq!(handed_proxy_port().unwrap(), None);

        unsafe { std::env::remove_var(HANDED_PROXY_PORT_TOKEN) };
        assert_eq!(handed_proxy_port().unwrap(), None);
    }

    #[test]
    fn the_handed_node_port_binds_for_the_probe_and_frees_again() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let held = listener.local_addr().unwrap().port();
        let free_tcp = loop {
            let probe = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let port = probe.local_addr().unwrap().port();
            if port != held {
                break port;
            }
        };
        probe_handed_node_port(Some(free_tcp))
            .expect("a free port binds for the probe and frees again");
        assert!(std::net::TcpListener::bind(("127.0.0.1", free_tcp)).is_ok());

        let error =
            probe_handed_node_port(Some(held)).expect_err("a held port cannot bind for the probe");
        assert!(
            error.to_string().contains(&held.to_string()),
            "the failure names the port it could not bind, got: {error}"
        );

        probe_handed_node_port(None).expect("no handed port binds nothing");
    }

    /// Both halves of [`is_microvm_daemon`] are needed, because either one alone is spoofable or
    /// satisfiable by something else.
    #[test]
    fn only_the_microvms_init_is_the_guest_daemon() {
        use std::ffi::OsStr;

        for (pid, argv0) in [
            (1_u32, Some(OsStr::new("/init"))),
            (1, Some(OsStr::new("init"))),
            (1, Some(OsStr::new("/sbin/init"))),
        ] {
            assert!(
                is_microvm_init(pid, argv0),
                "pid 1 whose argv[0] basename is init is the microVM's init"
            );
        }
        for (pid, argv0, why) in [
            (
                1_u32,
                Some(OsStr::new("/sbin/minimald")),
                "pid 1 run as itself",
            ),
            (1, None, "no argv[0] at all"),
            (2, Some(OsStr::new("/init")), "the first fork, not pid 1"),
        ] {
            assert!(
                !is_microvm_init(pid, argv0),
                "{why} is not the microVM's init"
            );
        }
    }

    /// The derivation in [`FITRIM`] must land on the number the kernel decodes. `0xc018_5879` is
    /// the value every asm-generic Linux arch has for `_IOWR('X', 121, struct fstrim_range)`.
    #[test]
    fn the_fitrim_request_code_matches_the_kernels() {
        assert_eq!(size_of::<FstrimRange>(), 24, "three u64s, no padding");
        assert_eq!(FITRIM, 0xc018_5879);
    }

    #[test]
    fn a_clock_within_the_threshold_is_not_stepped() {
        let guest_ns = 1_700_000_000 * NANOS_IN_SECOND;
        assert_eq!(clock_step_target(guest_ns, guest_ns), None);
        assert_eq!(
            clock_step_target(guest_ns + CLOCK_STEP_THRESHOLD_NS, guest_ns),
            None
        );
        assert_eq!(
            clock_step_target(guest_ns - CLOCK_STEP_THRESHOLD_NS, guest_ns),
            None
        );
    }

    #[test]
    fn a_drifted_clock_is_stepped_onto_the_host_time() {
        let guest_ns = 1_700_000_000 * NANOS_IN_SECOND;

        let host_ns = guest_ns + 3600 * NANOS_IN_SECOND;
        let step = clock_step_target(host_ns, guest_ns).expect("an hour of drift is a step");
        assert_eq!(step.tv_sec(), 1_700_003_600);
        assert_eq!(step.tv_nsec(), 0);

        let host_ns = guest_ns - 3600 * NANOS_IN_SECOND;
        let step = clock_step_target(host_ns, guest_ns).expect("an hour of drift is a step");
        assert_eq!(step.tv_sec(), 1_699_996_400);
        assert_eq!(step.tv_nsec(), 0);

        let host_ns = guest_ns + CLOCK_STEP_THRESHOLD_NS + 1;
        assert!(clock_step_target(host_ns, guest_ns).is_some());
    }

    /// A `timespec` whose `tv_nsec` overflowed a second would be EINVAL from `clock_settime`.
    #[test]
    fn host_nanoseconds_split_into_seconds_and_a_sub_second_remainder() {
        let guest_ns = 0;
        let host_ns = 1_700_000_000 * NANOS_IN_SECOND + 999_999_999;
        let step = clock_step_target(host_ns, guest_ns).expect("decades of drift is a step");
        assert_eq!(step.tv_sec(), 1_700_000_000);
        assert_eq!(step.tv_nsec(), 999_999_999);
    }

    #[test]
    fn a_time_update_frame_decodes_little_endian() {
        let host_ns = 1_700_000_000 * NANOS_IN_SECOND + 123_456_789;
        assert_eq!(u64::from_le_bytes(host_ns.to_le_bytes()), host_ns);
        assert_eq!(
            u64::from_le_bytes([0x15, 0xcd, 0x5b, 0x07, 0x00, 0x00, 0x00, 0x00]),
            123_456_789,
        );
    }

    /// The stamps written are the guest's own current time, so the loop takes the no-step path: a
    /// test must never call `clock_settime`, because as root it would step the machine's clock.
    #[tokio::test]
    async fn a_stream_of_updates_is_read_frame_by_frame_to_eof() {
        use nix::time::{ClockId, clock_gettime};

        let now = clock_gettime(ClockId::CLOCK_REALTIME).unwrap();
        let now_ns = now.tv_sec() as u64 * NANOS_IN_SECOND + now.tv_nsec() as u64;

        let mut stream = Vec::new();
        stream.extend_from_slice(&now_ns.to_le_bytes());
        stream.extend_from_slice(&now_ns.to_le_bytes());
        stream.extend_from_slice(&now_ns.to_le_bytes()[..3]);

        let mut warned = false;
        serve_time_updates(&mut stream.as_slice(), TIMEKEEP_IDLE_TIMEOUT, &mut warned)
            .await
            .expect("a truncated trailing frame ends the stream cleanly");
        assert!(!warned, "an in-threshold update never touches the clock");
    }

    #[tokio::test]
    async fn a_silent_connection_is_dropped_after_the_idle_window() {
        // `_writer` stays alive for the whole test: the stream is open and
        // idle, which is the case under test — not EOF.
        let (_writer, mut reader) = tokio::io::duplex(64);

        let mut warned = false;
        serve_time_updates(&mut reader, Duration::from_millis(10), &mut warned)
            .await
            .expect("an idle connection ends cleanly, like EOF");
    }

    #[test]
    fn ext4_superblock_probe_detects_magic() {
        use std::io::{Seek, SeekFrom, Write};
        let dir = std::env::temp_dir().join(format!("guest-sb-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        let ext4 = dir.join("ext4.img");
        {
            let mut f = std::fs::File::create(&ext4).unwrap();
            f.set_len(2048).unwrap();
            f.seek(SeekFrom::Start(EXT4_MAGIC_OFFSET)).unwrap();
            f.write_all(&EXT4_MAGIC_LE).unwrap();
        }
        assert!(has_ext4_superblock(ext4.to_str().unwrap()).unwrap());

        let blank = dir.join("blank.img");
        std::fs::File::create(&blank)
            .unwrap()
            .set_len(2048)
            .unwrap();
        assert!(!has_ext4_superblock(blank.to_str().unwrap()).unwrap());

        let tiny = dir.join("tiny.img");
        std::fs::File::create(&tiny).unwrap().set_len(64).unwrap();
        assert!(!has_ext4_superblock(tiny.to_str().unwrap()).unwrap());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn write_ready_beacon_formats_two_lines() {
        use russh::keys::{Algorithm, PrivateKey, key::safe_rng};

        let key = PrivateKey::random(&mut safe_rng(), Algorithm::Ed25519).unwrap();
        let pubkey = key.public_key();
        let expected_openssh = pubkey.to_openssh().unwrap();

        let (mut writer, mut reader) = tokio::io::duplex(4096);
        write_ready_beacon(&mut writer, pubkey).await.unwrap();
        drop(writer);

        let mut output = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut reader, &mut output)
            .await
            .unwrap();
        let output_str = String::from_utf8(output).unwrap();

        assert_eq!(
            output_str,
            format!("READY\n{expected_openssh}\n"),
            "beacon must be READY\\n<openssh-pubkey>\\n"
        );
    }

    #[test]
    fn mount_failed_beacon_is_two_lines_flattened_and_capped() {
        let payload = mount_failed_beacon("mount failed:\r\nEIO on /dev/vdb");
        assert_eq!(
            String::from_utf8(payload).unwrap(),
            "MOUNT_FAILED\nmount failed:  EIO on /dev/vdb\n"
        );

        let long = "é".repeat(MOUNT_FAILED_REASON_MAX_BYTES); // 2 bytes per char
        let payload = String::from_utf8(mount_failed_beacon(&long)).unwrap();
        let reason = payload
            .strip_prefix("MOUNT_FAILED\n")
            .unwrap()
            .strip_suffix('\n')
            .unwrap();
        assert!(reason.len() <= MOUNT_FAILED_REASON_MAX_BYTES);
        assert!(reason.chars().all(|c| c == 'é'));
    }

    #[test]
    fn state_refused_beacon_is_two_lines_flattened_and_capped() {
        let payload = state_refused_beacon("A newer min wrote\r\nthe box state");
        assert_eq!(
            String::from_utf8(payload).unwrap(),
            "STATE_REFUSED\nA newer min wrote  the box state\n"
        );

        let long = "é".repeat(MOUNT_FAILED_REASON_MAX_BYTES);
        let payload = String::from_utf8(state_refused_beacon(&long)).unwrap();
        let reason = payload
            .strip_prefix("STATE_REFUSED\n")
            .unwrap()
            .strip_suffix('\n')
            .unwrap();
        assert!(reason.len() <= MOUNT_FAILED_REASON_MAX_BYTES);
        assert!(reason.chars().all(|c| c == 'é'));
    }

    /// One test, not two: it mutates process-global state, so a sibling could race it.
    /// Unprivileged, so it covers the no-op and the fallback.
    #[test]
    fn the_open_file_limit_only_ever_goes_up() {
        let before = get_nofile_limit().unwrap();
        assert_eq!(
            raise_nofile_limit(before.rlim_cur).unwrap(),
            before.rlim_cur,
            "asking for the limit we already have must not change it",
        );

        // Above any possible `fs.nr_open`, so the hard-limit raise is refused
        // (EPERM) regardless of privilege and we take the fallback.
        assert_eq!(
            raise_nofile_limit(1 << 40).unwrap(),
            before.rlim_max,
            "an unreachable request must still leave us at the hard limit",
        );
    }

    /// Paths are relative to `/proc/sys`: an absolute one would make `join` drop the root.
    #[test]
    fn the_boot_sysctls_widen_inotify_and_restrict_the_kernel_log() {
        let settings: std::collections::HashMap<_, _> = MICROVM_SYSCTLS.iter().copied().collect();
        assert_eq!(
            settings.len(),
            MICROVM_SYSCTLS.len(),
            "no setting is listed twice"
        );
        assert_eq!(settings["fs/inotify/max_user_instances"], "8192");
        assert_eq!(settings["fs/inotify/max_user_watches"], "524288");
        assert_eq!(settings["kernel/dmesg_restrict"], "1");
        assert!(
            MICROVM_SYSCTLS
                .iter()
                .all(|(path, _)| !path.starts_with('/')),
            "every path must be relative to /proc/sys",
        );
    }

    #[test]
    fn sysctls_are_written_under_the_root_past_a_failure() {
        let root = tempfile::tempdir().unwrap();
        for dir in ["fs/inotify", "kernel"] {
            std::fs::create_dir_all(root.path().join(dir)).unwrap();
        }
        let settings = [
            ("fs/inotify/max_user_watches", "524288"),
            ("vm/missing", "1"),
            ("kernel/dmesg_restrict", "1"),
        ];

        let failed = write_sysctls(root.path(), &settings);

        assert_eq!(
            failed.iter().map(|(path, _)| *path).collect::<Vec<_>>(),
            ["vm/missing"],
        );
        let read = |path: &str| std::fs::read_to_string(root.path().join(path)).unwrap();
        assert_eq!(read("fs/inotify/max_user_watches"), "524288");
        assert_eq!(read("kernel/dmesg_restrict"), "1");
    }
}
