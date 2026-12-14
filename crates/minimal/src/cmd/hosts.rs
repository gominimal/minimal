//! `min host list|show` and `min provider list [--all]`: the local hosts
//! and the well-known local providers they belong to.
//!
//! For `local` and `local-minvmd`, `min` is the provider. It walks the
//! per-host state directories under `<minimal_dir>/providers/` and reads
//! each host over that host's own socket. No daemon serves these lists.
//!
//! BCLI-046: the providers are `local`, `local-minvmd` and `local-box`, and
//! a host is named after its daemon instance: `local0..N` for the native
//! daemons (state directory `local-minimald<N>`), `local-minvmd0..N` for the
//! VM host daemons.
//!
//! BCLI-049: `min host stop <host>` stops each running box on the host,
//! then its daemon, and its VM on a VM host.

use std::io::Write;
use std::path::{Path, PathBuf};

use serde::Serialize;

use super::output::{self, ObjectType, OutputMode, Rendered};
use crate::client;
use crate::{GlobalArgs, HostListArgs, HostShowArgs, HostStopArgs, Provider, ProviderListArgs};

/// The hint `--provider local-minimald` prints on stderr after the command
/// ends (BCLI-046).
pub const PROVIDER_ALIAS_HINT: &str = "local-minimald is now called local.";

/// The environment variable a box sets for the processes in it. Its presence
/// is what makes the `local-box` provider present.
const IN_BOX_ENV: &str = "MINIMAL_SESSION_NAME";

/// Read `--provider local-minimald` as `local` (BCLI-046). Returns the hint
/// to print once the command ends, when the old name was used.
pub fn read_provider_alias(global: &mut GlobalArgs) -> Option<&'static str> {
    if global.provider == Some(Provider::LocalMinimald) {
        tracing::debug!("--provider local-minimald read as local");
        global.provider = Some(Provider::Local);
        Some(PROVIDER_ALIAS_HINT)
    } else {
        None
    }
}

/// The environment variable that names the provider for a `min` command
/// with no `--provider`. It wins over the `provider` key of `config.toml`.
pub const PROVIDER_ENV: &str = "MIN_PROVIDER";

/// The device the Linux VM provider drives.
const KVM_DEVICE: &str = "/dev/kvm";

/// Open [`KVM_DEVICE`] for reading and writing, as a VM boot does. `Ok` is
/// the test of whether this user may open KVM: a user outside the `kvm`
/// group gets a permission error from a device that exists.
#[cfg(all(test, target_os = "linux"))]
fn open_kvm_device() -> std::io::Result<()> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(KVM_DEVICE)
        .map(|_| ())
}

/// The KVM API version every Linux kernel since 2.6.22 reports.
#[cfg(target_os = "linux")]
const KVM_API_VERSION: i32 = 12;

// `KVM_GET_API_VERSION` takes no argument, and the kernel refuses the call
// with `EINVAL` unless the argument register holds 0. `ioctl_none!` passes
// no third argument, which leaves whatever the register held (arm64 shows
// it), so the call goes out with an explicit 0.
#[cfg(target_os = "linux")]
nix::ioctl_write_int_bad!(kvm_get_api_version, nix::request_code_none!(0xAE, 0x00));

/// Whether the KVM device at `path` runs VMs for this user: it opens for
/// reading and writing, and answers `KVM_GET_API_VERSION` with
/// [`KVM_API_VERSION`]. A device that opens but refuses the call, as in a
/// container that was given the device node and denied its use, does not.
#[cfg(target_os = "linux")]
pub(crate) fn kvm_usable_at(path: &Path) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    let device = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)?;
    // SAFETY: the argument of KVM_GET_API_VERSION is the integer 0, not a
    // pointer, so the call reads and writes no memory of ours, and `device`
    // keeps the descriptor open for the whole call.
    let version = unsafe { kvm_get_api_version(device.as_raw_fd(), 0) }?;
    if version == KVM_API_VERSION {
        Ok(())
    } else {
        Err(std::io::Error::other(format!(
            "{} reports KVM API version {version}, not {KVM_API_VERSION}",
            path.display()
        )))
    }
}

/// Whether the VM provider's device runs VMs for this user
/// ([`kvm_usable_at`] over [`KVM_DEVICE`]).
#[cfg(target_os = "linux")]
fn kvm_usable() -> std::io::Result<()> {
    kvm_usable_at(Path::new(KVM_DEVICE))
}

/// No KVM outside Linux, where the default is never resolved.
#[cfg(not(target_os = "linux"))]
fn kvm_usable() -> std::io::Result<()> {
    Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
}

/// The group that owns the KVM device on a Linux host.
pub(crate) const KVM_GROUP: &str = "kvm";

/// Whether a process started under the `kvm` group opens the KVM device
/// when this process cannot. That is so when `open` failed for lack of
/// permission, the device (`device_gid`, `device_mode`) gives its group
/// read and write, and `group` (the `/etc/group` text) names that group
/// `kvm` and lists `user` in it. The login began before the user joined
/// the group, so it does not hold the membership yet.
pub(crate) fn kvm_opens_under_group(
    open: &std::io::Result<()>,
    group: &str,
    user: &str,
    device_gid: u32,
    device_mode: u32,
) -> bool {
    open.as_ref()
        .is_err_and(|error| error.kind() == std::io::ErrorKind::PermissionDenied)
        && device_mode & 0o060 == 0o060
        && kvm_group_lists(group, user) == Some(device_gid)
}

/// The gid of the `kvm` group when `group` (the `/etc/group` text) lists
/// `user` as a member of it.
pub(crate) fn kvm_group_lists(group: &str, user: &str) -> Option<u32> {
    if user.is_empty() {
        return None;
    }
    group.lines().find_map(|line| {
        let mut fields = line.split(':');
        let named = fields.next() == Some(KVM_GROUP);
        let gid = fields.nth(1)?.parse().ok()?;
        let listed = fields.next()?.split(',').any(|member| member == user);
        (named && listed).then_some(gid)
    })
}

/// How the KVM device answers this process, and what the `kvm` group
/// would change.
#[derive(Debug)]
pub(crate) struct KvmAccess {
    /// The result of the probe ([`kvm_usable_at`]).
    pub open: std::io::Result<()>,
    /// The group database lists this user in the `kvm` group.
    pub listed: bool,
    /// [`kvm_opens_under_group`] for this user and this host's device.
    pub under_group: bool,
}

/// This host's [`KvmAccess`].
#[cfg(target_os = "linux")]
pub(crate) fn kvm_access() -> KvmAccess {
    use std::os::unix::fs::MetadataExt as _;
    let open = kvm_usable();
    if open.is_ok() {
        return KvmAccess {
            open,
            listed: false,
            under_group: false,
        };
    }
    let user = nix::unistd::User::from_uid(nix::unistd::getuid())
        .ok()
        .flatten()
        .map(|user| user.name)
        .unwrap_or_default();
    let group = std::fs::read_to_string("/etc/group").unwrap_or_default();
    let under_group = std::fs::metadata(KVM_DEVICE).is_ok_and(|device| {
        kvm_opens_under_group(&open, &group, &user, device.gid(), device.mode())
    });
    KvmAccess {
        open,
        listed: kvm_group_lists(&group, &user).is_some(),
        under_group,
    }
}

/// No KVM outside Linux.
#[cfg(not(target_os = "linux"))]
pub(crate) fn kvm_access() -> KvmAccess {
    KvmAccess {
        open: kvm_usable(),
        listed: false,
        under_group: false,
    }
}

/// The first executable `sg` on `PATH`, the program that runs a command
/// under a group the group database gives the user.
fn sg_on_path() -> Option<PathBuf> {
    sg_in(std::env::split_paths(&std::env::var_os("PATH")?))
}

/// The first absolute one of `dirs` that holds a regular file `sg` with an
/// execute bit. An empty or relative entry names the current directory,
/// which can be a project, so it is skipped.
fn sg_in(dirs: impl Iterator<Item = PathBuf>) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt as _;
    dirs.filter(|dir| dir.is_absolute())
        .map(|dir| dir.join("sg"))
        .find(|candidate| {
            std::fs::metadata(candidate)
                .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
        })
}

/// The `sg` program to start the VM host daemon with, when only the `kvm`
/// group opens the KVM device ([`KvmAccess::under_group`]). `None` when the
/// device opens for this process, when the group would not open it, or
/// when this host has no `sg`.
pub(crate) fn kvm_group_start() -> Option<PathBuf> {
    kvm_access().under_group.then(sg_on_path).flatten()
}

/// Whether the VM provider's device runs VMs for this user: for this
/// process ([`kvm_usable`]), or for a daemon started under the `kvm` group
/// ([`kvm_group_start`]).
pub(crate) fn kvm_runs_vms() -> std::io::Result<()> {
    kvm_runs_vms_over(kvm_access(), sg_on_path)
}

/// [`kvm_runs_vms`] over the device's answer and the `sg` lookup, which is
/// made only when the `kvm` group would open the device.
fn kvm_runs_vms_over(
    access: KvmAccess,
    sg: impl FnOnce() -> Option<PathBuf>,
) -> std::io::Result<()> {
    if access.under_group && sg().is_some() {
        return Ok(());
    }
    access.open
}

/// How a command with no `--provider` came to its provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DefaultProvider {
    /// `MIN_PROVIDER` or the `provider` key of `config.toml` named it.
    Named(Provider),
    /// Neither named one, and `/dev/kvm` runs VMs: the VM provider.
    VmByKvm,
    /// Neither named one, and `/dev/kvm` runs no VMs: the native provider,
    /// with `provider` left unset as before.
    Native,
}

impl DefaultProvider {
    fn provider(self) -> Option<Provider> {
        match self {
            DefaultProvider::Named(provider) => Some(provider),
            DefaultProvider::VmByKvm => Some(Provider::LocalMinvmd),
            DefaultProvider::Native => None,
        }
    }
}

/// Set when this process's provider is the VM provider only because
/// `/dev/kvm` runs VMs: no `--provider`, `MIN_PROVIDER` or `provider` key
/// named it.
static VM_CHOSEN_BY_KVM: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether this process's provider is the VM provider only because
/// `/dev/kvm` runs VMs ([`resolve_default_provider`]).
pub fn vm_chosen_by_kvm() -> bool {
    VM_CHOSEN_BY_KVM.load(std::sync::atomic::Ordering::Relaxed)
}

/// Choose the provider for a command that has no `--provider`, on Linux.
/// `MIN_PROVIDER` decides first, then the `provider` key of the user's
/// `config.toml`. With neither, the VM provider is the default where
/// `/dev/kvm` runs VMs for this user, and the native provider otherwise,
/// which leaves `provider` unset as before. macOS has one provider, so
/// nothing changes there.
///
/// # Errors
///
/// A `MIN_PROVIDER` or `provider` value that names no provider, or a
/// `config.toml` that is not read or does not parse.
pub fn resolve_default_provider(global: &mut GlobalArgs) -> anyhow::Result<()> {
    if global.provider.is_some() || !cfg!(target_os = "linux") {
        return Ok(());
    }
    let path = crate::config::user_config_path(global);
    let chosen = default_provider_over(
        std::env::var(PROVIDER_ENV).ok(),
        || Ok(crate::config::read_config_parts(&path)?.0.provider),
        &path,
        kvm_runs_vms,
    )?;
    VM_CHOSEN_BY_KVM.store(
        chosen == DefaultProvider::VmByKvm,
        std::sync::atomic::Ordering::Relaxed,
    );
    global.provider = chosen.provider();
    Ok(())
}

/// [`resolve_default_provider`] over its inputs: the environment
/// variable's value, a reader of the `provider` key of the config file at
/// `path`, and whether `/dev/kvm` runs VMs. Each later input is read only
/// when the earlier ones name nothing.
pub(crate) fn default_provider_over(
    env: Option<String>,
    config: impl FnOnce() -> anyhow::Result<Option<String>>,
    path: &Path,
    kvm: impl FnOnce() -> std::io::Result<()>,
) -> anyhow::Result<DefaultProvider> {
    if let Some(value) = env.filter(|v| !v.is_empty()) {
        return parse_provider(&value)
            .map(DefaultProvider::Named)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "{PROVIDER_ENV}={value} names no provider. Set {PROVIDER_ENV} to local or \
                     local-minvmd, or unset it."
                )
            });
    }
    if let Some(value) = config()? {
        return parse_provider(&value)
            .map(DefaultProvider::Named)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "provider = \"{value}\" in {} names no provider. Set it to local or \
                     local-minvmd, or remove it.",
                    path.display()
                )
            });
    }
    match kvm() {
        Ok(()) => Ok(DefaultProvider::VmByKvm),
        Err(error) => {
            tracing::debug!(%error, "{KVM_DEVICE} runs no VMs: the native provider is the default");
            Ok(DefaultProvider::Native)
        }
    }
}

/// What a command prints on stderr after it ends, when the VM provider is
/// its provider only because `/dev/kvm` runs VMs and the native provider
/// still has boxes or a running daemon ([`native_boxes_notice`]).
pub const NATIVE_BOXES_NOTICE: &str = "note: min uses the VM provider by default because \
     /dev/kvm can run VMs for you. The native provider still has boxes or a running daemon, which \
     this command did not reach. To list them, run min --provider local ls. To keep using the \
     native provider, set MIN_PROVIDER=local or put provider = \"local\" in config.toml.";

/// [`NATIVE_BOXES_NOTICE`] when it applies to this process: the VM provider
/// came from the `/dev/kvm` probe, and the native provider of `minimal_dir`
/// has boxes or a running daemon.
pub fn native_boxes_notice(minimal_dir: Option<&Path>) -> Option<&'static str> {
    (vm_chosen_by_kvm() && native_provider_in_use(minimal_dir)).then_some(NATIVE_BOXES_NOTICE)
}

/// Whether the native provider of `minimal_dir` has boxes or a running
/// daemon: its box index lists a box, or its daemon's socket answers. It
/// reads one file and makes one connect, and starts nothing.
fn native_provider_in_use(minimal_dir: Option<&Path>) -> bool {
    let base = match minimal_dir {
        Some(dir) => std::path::absolute(dir).ok(),
        None => {
            paths::try_minimal_state_dir().map(|dir| dir.as_utf8_path().as_std_path().to_path_buf())
        }
    };
    let has_boxes = base
        .and_then(|base| std::fs::read(base.join("sessions").join("index.json")).ok())
        .is_some_and(|bytes| box_index_lists_a_box(&bytes));
    has_boxes || crate::autospawn::is_daemon_running(false, minimal_dir).unwrap_or(false)
}

/// Whether the native daemon's box index (`sessions/index.json`) lists a
/// box. An index that does not parse lists none.
fn box_index_lists_a_box(bytes: &[u8]) -> bool {
    serde_json_lenient::from_slice::<serde_json_lenient::Value>(bytes)
        .ok()
        .and_then(|index| {
            index
                .get("short_to_id")?
                .as_object()
                .map(|ids| !ids.is_empty())
        })
        .unwrap_or(false)
}

/// The provider `value` names, as `--provider` reads it.
fn parse_provider(value: &str) -> Option<Provider> {
    <Provider as clap::ValueEnum>::from_str(value, false).ok()
}

/// The alias hint of a run that failed. The error path prints it, so a
/// machine output mode carries it in the error object's `hint` field and
/// prints no separate line (BCLI-042).
static FAILED_RUN_ALIAS_HINT: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();

/// Hand the alias hint to the error path of a run that failed.
pub fn defer_alias_hint_to_failure(hint: &'static str) {
    // A second set in one process keeps the first hint, which is the same.
    let _ = FAILED_RUN_ALIAS_HINT.set(hint);
}

/// The alias hint the error path prints for a failed run, if any.
#[must_use]
pub fn failed_run_alias_hint() -> Option<&'static str> {
    FAILED_RUN_ALIAS_HINT.get().copied()
}

/// A well-known local provider: one per local deployment style.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LocalProvider {
    /// The native daemons on this machine.
    Local,
    /// The VM host daemons on this machine.
    LocalMinvmd,
    /// The parent daemon of the box `min` runs in.
    LocalBox,
}

impl LocalProvider {
    /// Every well-known local provider.
    pub const ALL: [Self; 3] = [Self::Local, Self::LocalMinvmd, Self::LocalBox];

    /// The provider's name, as `--provider` and the listings spell it.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::LocalMinvmd => "local-minvmd",
            Self::LocalBox => "local-box",
        }
    }
}

/// One local host: a daemon instance with a state directory on this machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalHost {
    /// The host's name: `local<N>`, `local-minvmd<N>`, or
    /// `<vm>.local-minvmd<N>` for a named VM.
    pub name: String,
    /// The provider the host belongs to.
    pub provider: LocalProvider,
    /// The daemon instance number. A named VM has the number of the VM host
    /// directory it nests in.
    pub instance: u32,
    /// The VM name, for a named VM at `local-minvmd<N>/<vm>`. `None` for
    /// the host that the instance directory itself holds.
    pub vm: Option<String>,
    /// The host's state directory.
    pub dir: PathBuf,
    /// Why the named VMs in this VM host directory were not read, when its
    /// directory could not be listed. `None` when they were read, or when
    /// the host holds no named VMs.
    pub unread_vms: Option<String>,
}

impl LocalHost {
    /// The host-side socket `min` connects to.
    #[must_use]
    pub fn socket(&self) -> PathBuf {
        self.dir.join(paths::SSH_SOCK_FILE)
    }
}

/// The host for a `providers/<dir>` name, or `None` when the name is not a
/// local daemon instance.
#[must_use]
pub fn host_for_dir_name(dir_name: &str) -> Option<(LocalProvider, u32, String)> {
    let parse = |rest: &str| -> Option<u32> {
        if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        // A number with a leading zero is no instance: `local-minimald01`
        // would name the same host as `local-minimald1`.
        let n: u32 = rest.parse().ok()?;
        (n.to_string() == rest).then_some(n)
    };
    if let Some(rest) = dir_name.strip_prefix("local-minimald") {
        let n = parse(rest)?;
        return Some((LocalProvider::Local, n, format!("local{n}")));
    }
    if let Some(rest) = dir_name.strip_prefix("local-minvmd") {
        let n = parse(rest)?;
        return Some((LocalProvider::LocalMinvmd, n, format!("local-minvmd{n}")));
    }
    None
}

/// The `providers` directory under the state directory `min` resolves.
fn providers_dir(minimal_dir: Option<&Path>) -> std::io::Result<PathBuf> {
    let base = match minimal_dir {
        Some(dir) => std::path::absolute(dir)?,
        None => paths::minimal_state_dir()
            .as_utf8_path()
            .as_std_path()
            .to_path_buf(),
    };
    Ok(base.join("providers"))
}

/// Every local host with a state directory on this machine, in provider
/// order, then instance order.
///
/// # Errors
///
/// The state directory cannot be read.
pub fn local_hosts(minimal_dir: Option<&Path>) -> std::io::Result<Vec<LocalHost>> {
    let dir = providers_dir(minimal_dir)?;
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut hosts = Vec::new();
    for entry in entries {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let Some(file_name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if let Some((provider, instance, name)) = host_for_dir_name(&file_name) {
            let mut unread_vms = None;
            if provider == LocalProvider::LocalMinvmd {
                // One unreadable VM host directory hides its named VMs
                // only, never the other hosts. The host keeps the reason,
                // so `min host list` and `min host show` can say so.
                match named_vms(&entry.path(), instance) {
                    Ok(vms) => hosts.extend(vms),
                    Err(e) => {
                        tracing::debug!(
                            dir = %entry.path().display(),
                            "named VMs not read: {e:#}"
                        );
                        unread_vms = Some(e.to_string());
                    }
                }
            }
            hosts.push(LocalHost {
                name,
                provider,
                instance,
                vm: None,
                dir: entry.path(),
                unread_vms,
            });
        }
    }
    hosts.sort_by(|a, b| (a.provider, a.instance, &a.vm).cmp(&(b.provider, b.instance, &b.vm)));
    Ok(hosts)
}

/// The named VMs in one VM host directory: each subdirectory whose name is
/// a valid VM name. Each named VM is its own minvmd, with its own socket.
/// The default VM is the host directory itself, so a `default` subdirectory
/// is no VM.
fn named_vms(host_dir: &Path, instance: u32) -> std::io::Result<Vec<LocalHost>> {
    let mut vms = Vec::new();
    for entry in std::fs::read_dir(host_dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let Some(vm) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if vm == paths::DEFAULT_VM_NAME || paths::validate_vm_name(&vm).is_err() {
            continue;
        }
        // The VM host daemon keeps its admission audit log in `audit` in
        // the same directory. That directory holds no VM: a VM's directory
        // holds its socket or its lock (gominimal/minimal#4006).
        if vm == HOST_AUDIT_DIR
            && !entry.path().join(paths::SSH_SOCK_FILE).exists()
            && !entry.path().join(paths::MINVMD_LOCK_FILE).exists()
        {
            continue;
        }
        // The ssh host alias, `<vm>.local-minvmd<N>`: the name `min box
        // list` prints for the same host, and one no other host can have.
        let Some(name) = paths::ssh_host_alias(&entry.path()) else {
            continue;
        };
        vms.push(LocalHost {
            name,
            provider: LocalProvider::LocalMinvmd,
            instance,
            vm: Some(vm),
            dir: entry.path(),
            unread_vms: None,
        });
    }
    Ok(vms)
}

/// The directory a VM host daemon keeps its admission audit log in, beside
/// its sockets (`minvmd`'s `audit/box-admissions.log`).
const HOST_AUDIT_DIR: &str = "audit";

/// One line for each VM host whose named VMs were not read: the host, the
/// directory that could not be read, and why. `min host list` prints them
/// after its table, and `min host show` after its refusal.
#[must_use]
pub fn unread_vm_notes(hosts: &[LocalHost]) -> Vec<String> {
    hosts
        .iter()
        .filter_map(|h| {
            let reason = h.unread_vms.as_ref()?;
            Some(format!(
                "The named VMs of {} are not listed, because {} cannot be read: {reason}.",
                h.name,
                h.dir.display()
            ))
        })
        .collect()
}

/// Whether a host's daemon answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HostState {
    /// The daemon answered on its socket.
    Running,
    /// Nothing answers on the socket.
    Stopped,
    /// Something is at the socket, but it did not answer.
    Unreachable,
}

impl HostState {
    fn label(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Stopped => "stopped",
            Self::Unreachable => "not responding",
        }
    }
}

/// Read a host's state and, when it runs, its daemon version. One connect
/// attempt and one `GetVersion`, both under [`client::PROBE_TIMEOUT`].
pub async fn probe_host(host: &LocalHost) -> (HostState, Option<String>) {
    let sock = host.socket();
    let probe = async {
        let mut client = match client::Client::probe(&sock).await {
            Ok(client) => client,
            Err(client::ProbeRefusal::NotRunning) => return (HostState::Stopped, None),
            Err(client::ProbeRefusal::Unreachable(e)) => {
                tracing::debug!(host = %host.name, "host probe failed: {e:#}");
                return (HostState::Unreachable, None);
            }
        };
        match client.oneshot_rpc::<minimald_rpc::GetVersion>(()).await {
            Ok(resp) => (HostState::Running, Some(resp.long_version)),
            Err(e) => {
                tracing::debug!(host = %host.name, "GetVersion failed: {e:#}");
                (HostState::Unreachable, None)
            }
        }
    };
    if let Ok(answer) = tokio::time::timeout(client::PROBE_TIMEOUT, probe).await {
        answer
    } else {
        tracing::debug!(host = %host.name, "host probe timed out");
        (HostState::Unreachable, None)
    }
}

/// One row of `min host list`.
#[derive(Debug, Serialize)]
pub struct HostRow {
    pub name: String,
    pub provider: &'static str,
    pub state: HostState,
}

impl Rendered for HostRow {
    const TYPE: ObjectType = ObjectType::Host;
    fn text(&self, out: &mut dyn Write) -> std::io::Result<()> {
        write_host_table(out, std::slice::from_ref(self))
    }
}

/// Writes `rows` as the `min host list` table, in plain words: see
/// [`write_host_table_in`].
///
/// # Errors
///
/// `out` fails.
pub fn write_host_table(out: &mut dyn Write, rows: &[HostRow]) -> std::io::Result<()> {
    write_host_table_in(out, rows, crate::human_output::Style::plain())
}

/// Writes `rows` as the `min host list` table: `HOST`, `PROVIDER` and
/// `STATE`, each column as wide as its widest cell, so a long host name
/// never pushes a row out of line (gominimal/minimal#4006). In `style`, a
/// running host is `● running` in green, and a stopped one `○ stopped`,
/// dim.
///
/// # Errors
///
/// `out` fails.
pub fn write_host_table_in(
    out: &mut dyn Write,
    rows: &[HostRow],
    style: crate::human_output::Style,
) -> std::io::Result<()> {
    use crate::human_output::Tone;
    let name_width = rows
        .iter()
        .map(|row| {
            crate::human_output::escape_controls(&row.name)
                .chars()
                .count()
        })
        .chain(["HOST".len()])
        .max()
        .unwrap_or_default();
    let provider_width = rows
        .iter()
        .map(|row| row.provider.len())
        .chain(["PROVIDER".len()])
        .max()
        .unwrap_or_default();
    writeln!(
        out,
        "{:<name_width$}  {:<provider_width$}  STATE",
        "HOST", "PROVIDER"
    )?;
    for row in rows {
        let running = row.state == HostState::Running;
        let tone = match row.state {
            HostState::Running => Tone::Good,
            HostState::Stopped => Tone::Dim,
            HostState::Unreachable => Tone::Bad,
        };
        let state = style.tone(tone, &style.marked(running, row.state.label()));
        writeln!(
            out,
            "{:<name_width$}  {:<provider_width$}  {state}",
            crate::human_output::escape_controls(&row.name),
            row.provider,
        )?;
    }
    Ok(())
}

/// `min host show <host>`.
#[derive(Debug, Serialize)]
pub struct HostDetail {
    pub name: String,
    pub provider: &'static str,
    pub state: HostState,
    pub socket: PathBuf,
    pub daemon_version: Option<String>,
    /// The port the host's daemon reports its hostname proxy on, the one its
    /// boxes dial (NET-026), as `hostname_proxy_port` in `-o json`
    /// (gominimal/minimal#3937). `None` when the daemon is not running or
    /// reports none, and `null` then in the JSON. The text form leaves it
    /// out: `min ls` shows the proxy.
    pub hostname_proxy_port: Option<u16>,
}

impl Rendered for HostDetail {
    const TYPE: ObjectType = ObjectType::Host;
    fn text(&self, out: &mut dyn Write) -> std::io::Result<()> {
        write!(
            out,
            "{}",
            host_show_text(
                self,
                &HostFacts::default(),
                crate::human_output::Style::plain()
            )
        )
    }
}

/// One row of `min provider list`.
#[derive(Debug, Serialize)]
pub struct ProviderRow {
    pub name: &'static str,
    pub hosts: Vec<String>,
}

impl Rendered for ProviderRow {
    const TYPE: ObjectType = ObjectType::Provider;
    fn text(&self, out: &mut dyn Write) -> std::io::Result<()> {
        let hosts = if self.hosts.is_empty() {
            "-".to_owned()
        } else {
            self.hosts.join(", ")
        };
        writeln!(out, "{:<14} {hosts}", self.name)
    }
}

/// `min host list`: each local host with its name, provider and state
/// (BCLI-047).
///
/// # Errors
///
/// The state directory cannot be read, or `out` fails.
pub async fn cmd_host_list(
    global: &GlobalArgs,
    args: &HostListArgs,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    let hosts = local_hosts(global.minimal_dir.as_deref())?;
    let json = args.output == Some(crate::HostListOutputFormat::Json);
    if hosts.is_empty() {
        if json {
            output::write_objects(out, OutputMode::Json, &Vec::<HostRow>::new())?;
        } else {
            writeln!(out, "No local host on this machine yet.")?;
        }
        return Ok(());
    }
    // Probe every host at once, so N unresponsive hosts cost one
    // `PROBE_TIMEOUT`, not N of them.
    let states = futures::future::join_all(hosts.iter().map(probe_host)).await;
    let rows: Vec<HostRow> = hosts
        .iter()
        .zip(states)
        .map(|(host, (state, _))| HostRow {
            name: host.name.clone(),
            provider: host.provider.name(),
            state,
        })
        .collect();
    if json {
        output::write_objects(out, OutputMode::Json, &rows)?;
        return Ok(());
    }
    write_host_table_in(out, &rows, crate::human_output::Style::for_stdout())?;
    for note in unread_vm_notes(&hosts) {
        writeln!(out, "{note}")?;
    }
    Ok(())
}

/// `min host show <host>`: the host's state, its host-side socket and its
/// daemon version (BCLI-048).
///
/// # Errors
///
/// No local host has that name, the state directory cannot be read, or
/// `out` fails.
pub async fn cmd_host_show(
    global: &GlobalArgs,
    args: &HostShowArgs,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    let hosts = local_hosts(global.minimal_dir.as_deref())?;
    let host = named_host(&hosts, &args.host)?;
    let (state, daemon_version) = probe_host(host).await;
    let json = args.output == Some(crate::HostShowOutputFormat::Json);
    let hostname_proxy_port = if json && state == HostState::Running {
        hostname_proxy_port(host).await
    } else {
        None
    };
    let detail = HostDetail {
        name: host.name.clone(),
        provider: host.provider.name(),
        state,
        socket: host.socket(),
        daemon_version,
        hostname_proxy_port,
    };
    if json {
        output::write_object(out, OutputMode::Json, &detail)?;
        return Ok(());
    }
    let facts = if state == HostState::Running {
        host_facts(host).await
    } else {
        HostFacts::default()
    };
    write!(
        out,
        "{}",
        host_show_text(&detail, &facts, crate::human_output::Style::for_stdout())
    )?;
    Ok(())
}

/// What `min host show` reads from a running host beside its state, the
/// way `min ls -o wide` reads it: the daemon's listing and, on a VM host,
/// the VM host daemon's answerer status.
#[derive(Debug, Default, Clone)]
pub(crate) struct HostFacts {
    /// The daemon's listing, `None` when it did not answer in time.
    pub(crate) listing: Option<minimald_rpc::ListSessionsResponse>,
    /// The answerer status beside the host's socket, `None` when there is
    /// no control socket or it did not answer.
    pub(crate) answerer: Option<minimald_rpc::AnswererStatusReply>,
}

async fn host_facts(host: &LocalHost) -> HostFacts {
    let read = async {
        let mut client = client::Client::probe(&host.socket()).await.ok()?;
        match client.oneshot_rpc::<minimald_rpc::ListSessions>(()).await {
            Ok(resp) => Some(resp),
            Err(e) => {
                tracing::debug!(host = %host.name, "ListSessions failed: {e:#}");
                None
            }
        }
    };
    let listing = tokio::time::timeout(client::PROBE_TIMEOUT, read)
        .await
        .ok()
        .flatten();
    let answerer = crate::cmd::session::vm_host_answerer_status_at(
        crate::cmd::session::control_sock_beside(&host.socket()),
    )
    .await;
    HostFacts { listing, answerer }
}

/// Where a host answers box names, and where its hostname proxy serves or
/// why it does not, in the words `min host show` and the footer of
/// `min ls -o wide` print. Each is `None` when the host gave no fact for
/// it.
pub(crate) fn host_name_facts(
    listing: Option<&minimald_rpc::ListSessionsResponse>,
    answerer: Option<&minimald_rpc::AnswererStatusReply>,
) -> (Option<String>, Option<String>) {
    use minimald_rpc::ZoneAnswererStatus;
    let names = format!("<box>.{}", crate::resolver::ZONE);
    let box_names = match answerer.map(|reply| &reply.answerer) {
        Some(
            ZoneAnswererStatus::Holder { port }
            | ZoneAnswererStatus::Registered { port }
            | ZoneAnswererStatus::ManagerHeld { port },
        ) => Some(format!("{names}, answered on 127.0.0.1:{port}")),
        Some(ZoneAnswererStatus::PortHeldNoChannel { port }) => Some(format!(
            "not answered: another program holds 127.0.0.1:{port} (UDP)"
        )),
        // The answerer is starting, and the port the listing still records
        // may be free, so no line claims it.
        Some(ZoneAnswererStatus::Starting) => None,
        // No reply, or an older daemon's proxy state, which names no fact
        // of the answerer: the listing's port, when it is bound.
        _ => listing
            .filter(|listing| listing.answerer_bound)
            .and_then(|listing| listing.zone_answerer_port)
            .map(|port| format!("{names}, answered on 127.0.0.1:{port}")),
    };
    // An older daemon carries the proxy's failure in the answerer state
    // itself, with no sibling. The sibling comes first when both are there.
    let proxy_down = answerer.and_then(|reply| {
        reply.proxy_down.clone().or(match &reply.answerer {
            ZoneAnswererStatus::ProxyNotServing { port, cause } => Some(minimald_rpc::ProxyDown {
                port: *port,
                cause: cause.clone(),
            }),
            _ => None,
        })
    });
    let proxy = match proxy_down.as_ref() {
        Some(down) => Some(crate::resolver::proxy_down_line(down)),
        None => match listing {
            Some(listing) => match (
                listing.hostname_routing_unavailable.as_deref(),
                listing.hostname_proxy_port,
            ) {
                (Some(reason), _) => Some(format!("not serving: {reason}")),
                (None, Some(port)) => Some(format!("127.0.0.1:{port} opens {names} in a browser")),
                (None, None) => None,
            },
            None => None,
        },
    };
    (box_names, proxy)
}

/// `min host show`'s text (Karl's ruling on gominimal/minimal#4211): the
/// host's name in bold, its provider, its state with its mark, green when
/// it runs, and its daemon's version, then aligned lines for where box
/// names are answered, the hostname proxy, the resources its boxes share,
/// and its socket. A line the host gave no fact for is left out.
pub(crate) fn host_show_text(
    detail: &HostDetail,
    facts: &HostFacts,
    style: crate::human_output::Style,
) -> String {
    use crate::human_output::Tone;
    let running = detail.state == HostState::Running;
    let tone = match detail.state {
        HostState::Running => Tone::Good,
        HostState::Stopped => Tone::Dim,
        HostState::Unreachable => Tone::Bad,
    };
    let daemon = match (&detail.daemon_version, detail.state) {
        (Some(version), _) => format!("daemon {version}"),
        (None, HostState::Stopped) => "daemon not running".to_owned(),
        (None, _) => "daemon did not answer".to_owned(),
    };
    let mut text = format!(
        "{}  {} · {} · {daemon}\n",
        style.bold(&crate::human_output::escape_controls(&detail.name)),
        detail.provider,
        style.tone(tone, &style.marked(running, detail.state.label())),
    );
    let (box_names, proxy) = host_name_facts(facts.listing.as_ref(), facts.answerer.as_ref());
    let listing = facts.listing.as_ref();
    let resources = listing.and_then(|listing| {
        let pool = listing.resource_pool.as_ref()?;
        let cpus = if pool.cpu_cores == 1 { "CPU" } else { "CPUs" };
        let count = listing.sessions.len();
        let boxes = if count == 1 { "box" } else { "boxes" };
        Some(format!(
            "{} {cpus}, {} shared by {count} {boxes}",
            pool.cpu_cores,
            crate::cmd::list::format_memory(pool.memory_bytes),
        ))
    });
    let lines = [
        ("Box names", box_names),
        ("Proxy", proxy),
        ("Resources", resources),
        ("Socket", Some(detail.socket.display().to_string())),
    ];
    for (label, value) in lines {
        if let Some(value) = value {
            text.push_str(&format!("  {label:<9}   {value}\n"));
        }
    }
    text
}

/// The port `host`'s daemon reports its hostname proxy on, from its
/// `ListSessions` reply: the port its boxes dial (NET-026). `None` when
/// the daemon does not answer in time or reports none.
async fn hostname_proxy_port(host: &LocalHost) -> Option<u16> {
    let read = async {
        let mut client = match client::Client::probe(&host.socket()).await {
            Ok(client) => client,
            Err(_) => return None,
        };
        match client.oneshot_rpc::<minimald_rpc::ListSessions>(()).await {
            Ok(resp) => resp.hostname_proxy_port,
            Err(e) => {
                tracing::debug!(host = %host.name, "ListSessions failed: {e:#}");
                None
            }
        }
    };
    tokio::time::timeout(client::PROBE_TIMEOUT, read)
        .await
        .ok()
        .flatten()
}

/// The local host named `name`, or the refusal that names `min host list`.
pub(crate) fn named_host<'a>(hosts: &'a [LocalHost], name: &str) -> anyhow::Result<&'a LocalHost> {
    if let Some(host) = hosts.iter().find(|h| h.name == name) {
        return Ok(host);
    }
    let mut msg =
        format!("no local host is named '{name}'. Run `min host list` to see the local hosts.");
    for note in unread_vm_notes(hosts) {
        msg.push('\n');
        msg.push_str(&note);
    }
    Err(LocalHostNotFound { message: msg }.into())
}

/// [`named_host`], for the `min` binary's tests of the error it gives.
#[doc(hidden)]
pub fn named_host_for_tests<'a>(
    hosts: &'a [LocalHost],
    name: &str,
) -> anyhow::Result<&'a LocalHost> {
    named_host(hosts, name)
}

/// `min host start` or `min host stop` of a name that no local host has.
/// The run ends with exit 4 (`main.rs`), the architecture's code for a
/// thing not found.
#[derive(Debug)]
pub struct LocalHostNotFound {
    /// The refusal, with the next step and any unread VM notes.
    pub message: String,
}

impl LocalHostNotFound {
    /// The architecture's exit code for a thing not found.
    pub const EXIT_CODE: u8 = 4;
}

impl std::fmt::Display for LocalHostNotFound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for LocalHostNotFound {}

/// The line `min host stop` prints once the boxes and the daemon of `host`
/// are stopped. `vm` is true for a VM host, whose VM stops with its daemon.
#[must_use]
pub fn host_stop_summary(stopped_boxes: usize, host: &str, vm: bool) -> String {
    let boxes = if stopped_boxes == 1 { "box" } else { "boxes" };
    if vm {
        format!("Stopped {stopped_boxes} {boxes}, the daemon and its VM on {host}.")
    } else {
        format!("Stopped {stopped_boxes} {boxes} and the daemon on {host}.")
    }
}

/// `min host stop <host> [--force]` (BCLI-049): stops each running box on
/// the host as `min box stop` does, then the daemon, and its VM on a VM
/// host. `--force` force-stops each box, and stops the daemon without a
/// wait for its clean shutdown. A host whose daemon is down is the goal
/// state: the command says so and exits 0.
///
/// # Errors
///
/// No local host has that name, the daemon does not answer, a box or the
/// daemon does not stop, or `out` fails.
pub async fn cmd_host_stop(
    global: &GlobalArgs,
    args: &HostStopArgs,
    mut out: &mut dyn Write,
) -> anyhow::Result<()> {
    let hosts = local_hosts(global.minimal_dir.as_deref())?;
    let host = named_host(&hosts, &args.host)?;
    let vm_dir = (host.provider == LocalProvider::LocalMinvmd).then(|| host.dir.clone());
    let (state, _) = probe_host(host).await;
    tracing::debug!(host = %host.name, ?state, force = args.force, "host stop");
    if state == HostState::Stopped {
        writeln!(out, "{} is not running.", host.name)?;
        return Ok(());
    }
    // `--force` on a VM host is the remedy for a guest that is stuck. Every
    // failure to reach its daemon or its boxes falls through to a stop of
    // the VM, never to an exit that leaves the VM up.
    let force_vm = args.force && vm_dir.is_some();
    if force_vm && state == HostState::Unreachable {
        let cause = anyhow::anyhow!("the daemon did not answer its probe");
        return host_unreachable(host, vm_dir, args.force, cause, out).await;
    }
    // Ungated: as for `min stop`, stopping a daemon of another version is
    // the remedy the version check itself names.
    let mut client = match client::Client::connect(&host.socket()).await {
        Ok(client) => client,
        Err(e) => return host_unreachable(host, vm_dir, args.force, e, out).await,
    };
    let listed = match super::list_box_records(&mut client, None).await {
        Ok(listed) => listed,
        // A native daemon of an older release does not serve the box
        // listing. It still serves the daemon stop, so the command sends
        // that alone, as `min stop` did. A VM host keeps the path below.
        Err(e) if vm_dir.is_none() && super::rpc_not_served(&e) => {
            tracing::debug!(host = %host.name, "box listing not served: {e:#}");
            return stop_unlisted_host(client, host, args.force, out).await;
        }
        // A daemon that answered the listing with an error is not one that
        // does not answer: name its answer, unless `--force` stops the VM.
        Err(e) if !force_vm && !super::rpc_unanswered(&e) => {
            return Err(e.context(format!("the boxes on {} were not listed", host.name)));
        }
        Err(e) => {
            drop(client);
            let cause = e.context("the boxes were not listed");
            return host_unreachable(host, vm_dir, args.force, cause, out).await;
        }
    };
    let mut stopped = 0;
    let mut not_stopped = Vec::new();
    let mut write_failed = None;
    // The first box whose forced stop got no answer. The guest is stuck, so
    // the boxes after it are not asked, and the VM stop ends them.
    let mut unanswered: Option<String> = None;
    for entry in listed.iter().filter(|e| e.state == "running") {
        let target = entry
            .name
            .clone()
            .unwrap_or_else(|| entry.box_id.to_string());
        if let Some(after) = &unanswered {
            let why = BoxNotStopped::Skipped {
                after: after.clone(),
            };
            not_stopped.push((target, why));
            continue;
        }
        match super::stop_listed_box(&mut client, &mut out, entry.box_id, &target, args.force).await
        {
            Ok(true) => stopped += 1,
            Ok(false) => {}
            // The daemon stopped the box, and only its line was lost.
            Err(e) if force_vm && e.downcast_ref::<std::io::Error>().is_some() => {
                stopped += 1;
                write_failed.get_or_insert(e);
            }
            Err(e) if force_vm => {
                tracing::debug!(host = %host.name, r#box = %target, "forced box stop failed: {e:#}");
                let why = box_not_stopped(&e);
                if why == BoxNotStopped::Unanswered {
                    unanswered = Some(target.clone());
                }
                not_stopped.push((target, why));
            }
            Err(e) => {
                return Err(e.context(format!(
                    "the daemon on {} was not stopped, because {target} did not stop",
                    host.name
                )));
            }
        }
    }
    let vm = vm_dir.is_some();
    let shut_down = super::shut_down_host_daemon(client, &host.name, vm_dir, args.force).await;
    for (target, why) in &not_stopped {
        let line = box_not_stopped_line(target, &host.name, why, shut_down.is_ok());
        writeln!(out, "{line}")?;
    }
    shut_down?;
    if let Some(e) = write_failed {
        return Err(e);
    }
    writeln!(out, "{}", host_stop_summary(stopped, &host.name, vm))?;
    Ok(())
}

/// The refusal `min host stop` gives when a native daemon that cannot list
/// its boxes refuses to stop, because boxes run on it and `--force` was not
/// given.
#[must_use]
pub fn unlisted_host_busy(host: &str) -> String {
    format!(
        "the daemon on {host} did not stop, because boxes are running on it. \
         This daemon cannot list its boxes, so `min host stop` did not stop them first. \
         Run `min host stop {host} --force` to stop the daemon and end its boxes."
    )
}

/// `min host stop` for a native daemon that does not serve the box listing,
/// as a daemon of an older release does not: it sends the daemon stop
/// alone, forced only under `--force`. Without `--force` the daemon refuses
/// while boxes run on it, and the refusal names `--force`. A daemon that
/// does not answer the stop is one that does not answer.
async fn stop_unlisted_host(
    mut client: client::Client,
    host: &LocalHost,
    force: bool,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    use minimald_rpc::{Shutdown, ShutdownRequest, ShutdownResponse};
    let resp = client
        .oneshot_rpc::<Shutdown>(ShutdownRequest { force })
        .await;
    // The daemon holds its shutdown open for a drain grace while a client is
    // still attached, and this is that client.
    drop(client);
    match resp {
        Ok(ShutdownResponse::ShuttingDown) => {
            writeln!(out, "Stopped the daemon on {}.", host.name)?;
            Ok(())
        }
        Ok(ShutdownResponse::SessionsLive) => Err(anyhow::anyhow!(unlisted_host_busy(&host.name))),
        Err(e) if super::rpc_unanswered(&e) => {
            host_unreachable(
                host,
                None,
                force,
                e.context("the daemon stop was not answered"),
                out,
            )
            .await
        }
        Err(e) => Err(e.context(format!("the daemon on {} was not stopped", host.name))),
    }
}

/// Why `min host stop --force` did not stop a box on a VM host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BoxNotStopped {
    /// The stop timed out, or the connection was lost.
    Unanswered,
    /// The stop was not sent, because the stop of the box `after` got no
    /// answer.
    Skipped { after: String },
    /// The daemon no longer has the box.
    Gone,
    /// The daemon answered the stop with this error.
    Refused(String),
}

/// Sorts the error of a forced box stop into a [`BoxNotStopped`].
fn box_not_stopped(e: &anyhow::Error) -> BoxNotStopped {
    if super::rpc_unanswered(e) {
        BoxNotStopped::Unanswered
    } else if matches!(
        e.downcast_ref::<super::BoxAddressRefusal>(),
        Some(super::BoxAddressRefusal::NotFound { .. })
    ) {
        BoxNotStopped::Gone
    } else {
        BoxNotStopped::Refused(format!("{e:#}"))
    }
}

/// The line `min host stop --force` prints for the box `target` on `host`
/// that it did not stop. `vm_stopped` is true when the VM stop worked, so a
/// box that was still running ended with it.
#[must_use]
pub(crate) fn box_not_stopped_line(
    target: &str,
    host: &str,
    why: &BoxNotStopped,
    vm_stopped: bool,
) -> String {
    let ended = if vm_stopped {
        " It ended when its VM stopped."
    } else {
        ""
    };
    match why {
        BoxNotStopped::Unanswered => format!("{target} did not answer the stop.{ended}"),
        BoxNotStopped::Skipped { after } => format!(
            "{target} was not asked to stop, because {after} did not answer the stop.{ended}"
        ),
        BoxNotStopped::Gone => {
            format!("{target} was not stopped, because it is no longer on {host}.")
        }
        BoxNotStopped::Refused(reason) => {
            format!("{target} was not stopped. The daemon on {host} answered: {reason}")
        }
    }
}

/// `min host stop` for a host whose daemon does not answer. With `--force`
/// on a VM host, the VM is stopped from this machine. Otherwise the command
/// fails, and on a VM host it names `--force`.
async fn host_unreachable(
    host: &LocalHost,
    vm_dir: Option<PathBuf>,
    force: bool,
    cause: anyhow::Error,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    let force_command = format!("min host stop {} --force", host.name);
    match vm_dir {
        Some(dir) if force => {
            tracing::debug!(host = %host.name, "daemon unreachable, stopping the VM from this machine: {cause:#}");
            let outcome = super::stop_vm_from_host_at(dir, true, force_command).await?;
            use minvmd::cmd::stop::HostStop;
            match outcome {
                HostStop::NothingSignalled => writeln!(out, "{} is not running.", host.name)?,
                HostStop::GuestAcknowledged => {
                    writeln!(out, "Stopped the daemon and its VM on {}.", host.name)?;
                }
                HostStop::GuestUnacknowledged => writeln!(
                    out,
                    "The daemon on {} did not answer, so its VM was stopped from this machine. \
                     Its boxes ended without their stop steps.",
                    host.name
                )?,
            }
            Ok(())
        }
        // Exit 7, as `min stop` exits for a host that does not answer.
        Some(_) => Err(client::box_registration::HostUnreachable::over(
            cause,
            format!(
                "the daemon on {} does not answer. Run `{force_command}` to stop its VM from this machine.",
                host.name
            ),
        )),
        None => Err(client::box_registration::HostUnreachable::over(
            cause,
            format!("the daemon on {} does not answer.", host.name),
        )),
    }
}

/// `min provider list [--all]` (BCLI-052). Without `--all`, the provider
/// this command selects. With it, every well-known local provider present
/// on this machine: `local` and `local-minvmd` when they have a host, and
/// `local-box` when `min` runs in a box.
///
/// # Errors
///
/// The state directory cannot be read, or `out` fails.
pub fn cmd_provider_list(
    global: &GlobalArgs,
    args: &ProviderListArgs,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    let in_box = std::env::var_os(IN_BOX_ENV).is_some();
    provider_list(global, args.all, in_box, out)
}

/// [`cmd_provider_list`] with the in-box check given, so a test can set it.
///
/// # Errors
///
/// As [`cmd_provider_list`].
pub fn provider_list(
    global: &GlobalArgs,
    all: bool,
    in_box: bool,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    let hosts = local_hosts(global.minimal_dir.as_deref())?;
    let hosts_of = |provider: LocalProvider| -> Vec<String> {
        hosts
            .iter()
            .filter(|h| h.provider == provider)
            .map(|h| h.name.clone())
            .collect()
    };
    let rows: Vec<ProviderRow> = if all {
        LocalProvider::ALL
            .into_iter()
            .filter(|&p| match p {
                LocalProvider::LocalBox => in_box,
                _ => hosts.iter().any(|h| h.provider == p),
            })
            .map(|p| ProviderRow {
                name: p.name(),
                hosts: hosts_of(p),
            })
            .collect()
    } else {
        let selected = match client::client_host_kind(global.use_minvmd()) {
            paths::HostKind::Minvmd => LocalProvider::LocalMinvmd,
            paths::HostKind::Minimald => LocalProvider::Local,
        };
        vec![ProviderRow {
            name: selected.name(),
            hosts: hosts_of(selected),
        }]
    };
    if rows.is_empty() {
        writeln!(out, "No local provider on this machine yet.")?;
        return Ok(());
    }
    writeln!(out, "{:<14} HOSTS", "PROVIDER")?;
    output::write_objects(out, OutputMode::Text, &rows)?;
    Ok(())
}

#[cfg(test)]
mod default_provider_tests {
    use super::*;

    fn denied() -> std::io::Result<()> {
        Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
    }

    fn no_config() -> anyhow::Result<Option<String>> {
        Ok(None)
    }

    /// With no override, a usable `/dev/kvm` makes the VM provider the
    /// default, and a device that does not open keeps the native one.
    #[test]
    fn linux_default_is_the_vm_where_kvm_opens() {
        let path = Path::new("/c/config.toml");
        let vm = default_provider_over(None, no_config, path, || Ok(())).unwrap();
        assert_eq!(vm, DefaultProvider::VmByKvm);
        let native = default_provider_over(None, no_config, path, denied).unwrap();
        assert_eq!(native, DefaultProvider::Native);
        let absent = default_provider_over(None, no_config, path, || {
            Err(std::io::Error::from(std::io::ErrorKind::NotFound))
        })
        .unwrap();
        assert_eq!(absent, DefaultProvider::Native);
    }

    /// The `kvm` group opens the device for a daemon started under it only
    /// when the open failed for lack of permission, the device's group is
    /// `kvm` with read and write, and the group database lists the user.
    #[test]
    fn kvm_group_opens_the_device_for_a_login_that_predates_the_membership() {
        let denied = || Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        let group = "root:x:0:\nkvm:x:990:bob,alice\nkvmx:x:991:carol\n";
        assert!(kvm_opens_under_group(
            &denied(),
            group,
            "alice",
            990,
            0o20660
        ));
        assert_eq!(kvm_group_lists(group, "bob"), Some(990));
        for (open, user, gid, mode, why) in [
            (Ok(()), "alice", 990, 0o660, "the device opens already"),
            (denied(), "carol", 990, 0o660, "kvm does not list the user"),
            (denied(), "", 990, 0o660, "no user name reads"),
            (
                denied(),
                "alice",
                36,
                0o660,
                "another group owns the device",
            ),
            (denied(), "alice", 990, 0o600, "the group has no access"),
            (
                Err(std::io::Error::from(std::io::ErrorKind::NotFound)),
                "alice",
                990,
                0o660,
                "there is no device",
            ),
        ] {
            assert!(
                !kvm_opens_under_group(&open, group, user, gid, mode),
                "{why}"
            );
        }
        assert_eq!(kvm_group_lists(group, "carol"), None);
        assert_eq!(kvm_group_lists("kvm:x:990:\n", "alice"), None);
    }

    /// An `sg` with no execute bit is skipped for a later one on the path.
    #[test]
    fn sg_lookup_skips_a_file_that_cannot_execute() {
        use std::os::unix::fs::PermissionsExt as _;
        let (plain, runs) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        for (dir, mode) in [(&plain, 0o644), (&runs, 0o755)] {
            let sg = dir.path().join("sg");
            std::fs::write(&sg, b"").unwrap();
            std::fs::set_permissions(&sg, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        let dirs = || [plain.path().to_path_buf(), runs.path().to_path_buf()];
        assert_eq!(sg_in(dirs().into_iter()), Some(runs.path().join("sg")));
        assert_eq!(sg_in(dirs().into_iter().take(1)), None);
    }

    /// An empty or relative `PATH` entry names the current directory, and
    /// an `sg` there is never taken.
    #[test]
    fn sg_lookup_skips_a_relative_path_entry() {
        use std::os::unix::fs::PermissionsExt as _;
        let here = tempfile::tempdir().unwrap();
        let sg = here.path().join("sg");
        std::fs::write(&sg, b"").unwrap();
        std::fs::set_permissions(&sg, std::fs::Permissions::from_mode(0o755)).unwrap();
        let name = here.path().file_name().unwrap();
        let relative = PathBuf::from("..").join(name);
        assert!(here.path().join(&relative).join("sg").exists());
        assert_eq!(sg_in([PathBuf::new(), relative].into_iter()), None);
        assert_eq!(sg_in([here.path().to_path_buf()].into_iter()), Some(sg));
    }

    /// The provider default is the VM provider when `/dev/kvm` refuses this
    /// login, the `kvm` group would open it and the host has `sg`. Without
    /// `sg`, or without the group, it stays the native provider.
    #[test]
    fn a_login_that_predates_the_kvm_group_defaults_to_the_vm_provider() {
        let access = |under_group| KvmAccess {
            open: denied(),
            listed: under_group,
            under_group,
        };
        let sg = || Some(PathBuf::from("/usr/bin/sg"));
        let path = Path::new("/c/config.toml");
        let chosen = |access, sg: fn() -> Option<PathBuf>| {
            default_provider_over(None, no_config, path, || kvm_runs_vms_over(access, sg)).unwrap()
        };
        assert_eq!(chosen(access(true), sg), DefaultProvider::VmByKvm);
        assert_eq!(chosen(access(true), || None), DefaultProvider::Native);
        assert_eq!(
            chosen(access(false), || panic!("sg is not looked up")),
            DefaultProvider::Native
        );
    }

    /// `MIN_PROVIDER` wins over the config key, and the config key wins
    /// over the KVM probe. Neither is read past the input that decides.
    #[test]
    fn env_beats_config_and_config_beats_kvm() {
        let path = Path::new("/c/config.toml");
        let from_env = default_provider_over(
            Some("local".into()),
            || panic!("the config is not read when the variable is set"),
            path,
            || panic!("/dev/kvm is not opened when the variable is set"),
        )
        .unwrap();
        assert_eq!(from_env, DefaultProvider::Named(Provider::Local));
        let from_config = default_provider_over(
            None,
            || Ok(Some("local".into())),
            path,
            || panic!("/dev/kvm is not opened when the config names a provider"),
        )
        .unwrap();
        assert_eq!(from_config, DefaultProvider::Named(Provider::Local));
        let vm = default_provider_over(
            Some(String::new()),
            || Ok(Some("local-minvmd".into())),
            path,
            denied,
        )
        .unwrap();
        assert_eq!(
            vm,
            DefaultProvider::Named(Provider::LocalMinvmd),
            "an empty variable names nothing"
        );
        let old =
            default_provider_over(Some("local-minimald".into()), no_config, path, denied).unwrap();
        assert_eq!(
            old,
            DefaultProvider::Named(Provider::LocalMinimald),
            "the old name reads, and the alias hint follows"
        );
    }

    /// A value that names no provider is refused with the step that fixes it.
    #[test]
    fn unknown_provider_values_are_refused() {
        let path = Path::new("/c/config.toml");
        let env = default_provider_over(Some("vm".into()), no_config, path, denied).unwrap_err();
        assert_eq!(
            env.to_string(),
            "MIN_PROVIDER=vm names no provider. Set MIN_PROVIDER to local or local-minvmd, \
             or unset it."
        );
        let config =
            default_provider_over(None, || Ok(Some("vm".into())), path, denied).unwrap_err();
        assert_eq!(
            config.to_string(),
            "provider = \"vm\" in /c/config.toml names no provider. Set it to local or \
             local-minvmd, or remove it."
        );
    }

    /// `--provider` beats the variable and the config: a flagged command is
    /// left as it is.
    #[test]
    fn the_flag_beats_every_default() {
        let mut global = GlobalArgs {
            provider: Some(Provider::Local),
            ..GlobalArgs::default()
        };
        resolve_default_provider(&mut global).unwrap();
        assert_eq!(global.provider, Some(Provider::Local));
    }

    /// The native daemon's box index counts as boxes only when it maps a
    /// short name to a box.
    #[test]
    fn box_index_lists_a_box_only_with_an_entry() {
        assert!(box_index_lists_a_box(
            br#"{"format_version":1,"short_to_id":{"a1b2":"0190c0de-0000-7000-8000-000000000001"},"names":{}}"#
        ));
        assert!(!box_index_lists_a_box(
            br#"{"format_version":1,"short_to_id":{},"names":{}}"#
        ));
        assert!(!box_index_lists_a_box(b"not json"));
        assert!(!box_index_lists_a_box(b"{}"));
    }

    /// The line a command prints after it ends when the `/dev/kvm` default
    /// moved it to the VM provider and the native provider is still in use.
    #[test]
    fn native_boxes_notice_names_both_ways_back() {
        assert_eq!(
            NATIVE_BOXES_NOTICE,
            "note: min uses the VM provider by default because /dev/kvm can run VMs for you. The \
             native provider still has boxes or a running daemon, which this command did not \
             reach. To list them, run min --provider local ls. To keep using the native \
             provider, set MIN_PROVIDER=local or put provider = \"local\" in config.toml."
        );
        assert!(!NATIVE_BOXES_NOTICE.contains('\n'), "one line");
    }

    /// A file that opens for reading and writing but is no KVM device fails
    /// the probe: the `KVM_GET_API_VERSION` call is refused.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_device_that_opens_but_runs_no_vms_is_not_usable() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let error = kvm_usable_at(file.path()).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(nix::libc::ENOTTY), "{error}");
        let absent = kvm_usable_at(Path::new("/nonexistent/kvm")).unwrap_err();
        assert_eq!(absent.kind(), std::io::ErrorKind::NotFound);
    }

    /// Where `/dev/kvm` opens, the probe's `KVM_GET_API_VERSION` is never
    /// refused with `EINVAL`, which the kernel answers only when the
    /// argument is not 0. A call that left the argument unset was refused
    /// whenever the register it reads held a stale value, so this catches
    /// that only on a host where the register held one. A host whose
    /// `/dev/kvm` does not open has nothing to check.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_kvm_probe_is_not_refused_for_its_argument() {
        if open_kvm_device().is_err() {
            return;
        }
        if let Err(error) = kvm_usable_at(Path::new(KVM_DEVICE)) {
            assert_ne!(error.raw_os_error(), Some(nix::libc::EINVAL), "{error}");
        }
    }

    fn host_rows() -> Vec<HostRow> {
        vec![
            HostRow {
                name: "local-minvmd0".into(),
                provider: LocalProvider::LocalMinvmd.name(),
                state: HostState::Running,
            },
            HostRow {
                name: "a-long-vm-name.local-minvmd0".into(),
                provider: LocalProvider::LocalMinvmd.name(),
                state: HostState::Stopped,
            },
        ]
    }

    /// gominimal/minimal#4006: a long host name widens its column, so the
    /// PROVIDER and STATE columns stay in line on every row.
    #[test]
    fn host_list_columns_fit_long_names() {
        let mut out = Vec::new();
        write_host_table(&mut out, &host_rows()).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert_eq!(
            text,
            "HOST                          PROVIDER      STATE\n\
             local-minvmd0                 local-minvmd  running\n\
             a-long-vm-name.local-minvmd0  local-minvmd  stopped\n"
        );
    }

    /// gominimal/minimal#4006: on a terminal a running host is a green
    /// `● running` and a stopped one a dim `○ stopped`. `NO_COLOR` keeps
    /// the marks, and a pipe keeps only the words.
    #[test]
    fn host_list_state_colour() {
        let render = |style| {
            let mut out = Vec::new();
            write_host_table_in(&mut out, &host_rows(), style).unwrap();
            String::from_utf8(out).unwrap()
        };
        assert_eq!(
            render(crate::human_output::Style::forced(true, true)),
            "HOST                          PROVIDER      STATE\n\
             local-minvmd0                 local-minvmd  \x1b[32m● running\x1b[0m\n\
             a-long-vm-name.local-minvmd0  local-minvmd  \x1b[2m○ stopped\x1b[0m\n"
        );
        assert_eq!(
            render(crate::human_output::Style::forced(true, false)),
            "HOST                          PROVIDER      STATE\n\
             local-minvmd0                 local-minvmd  ● running\n\
             a-long-vm-name.local-minvmd0  local-minvmd  ○ stopped\n"
        );
        assert_eq!(
            render(crate::human_output::Style::plain()),
            "HOST                          PROVIDER      STATE\n\
             local-minvmd0                 local-minvmd  running\n\
             a-long-vm-name.local-minvmd0  local-minvmd  stopped\n"
        );
    }

    /// gominimal/minimal#4006: `min host list -o json`, byte for byte.
    #[test]
    fn json_output_fixture_host_list() {
        let mut out = Vec::new();
        output::write_objects(&mut out, OutputMode::Json, &host_rows()).unwrap();
        crate::cmd::output::json_fixtures::assert_fixture("host-list.json", &out);
    }
}
