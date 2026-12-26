//! [`VmConfig`], which configures a libkrun context, and the guest kernel boot line it composes.

use std::borrow::Cow;
use std::path::PathBuf;

use minimald_rpc::{EgressPolicy, NetworkMode};

use crate::error::VmError;

/// Selects the data volume's `sync_mode`: `none`, `relaxed` or `full` (case-insensitive), the
/// booleans `false` (none) and `true` (relaxed), or the libkrun codes `0`, `1` and `2`. Defaults to
/// `relaxed`, which honours flush but skips the drive-level sync on macOS.
pub const DISK_SYNC_ENV: &str = "MINVMD_DISK_SYNC";

/// Host environment variable forwarded to the guest over the kernel command line. It must never
/// carry a secret, and it is skipped when it cannot survive the boot line (see `kernel_cmdline`).
pub const GUEST_LOG_ENV: &str = "RUST_LOG";

/// The supervisor hands the VMM child the node's proxy port in this variable. The backend appends
/// the value to the kernel command line (see `HOSTNAME_PROXY_PORT_TOKEN`).
pub(crate) const NODE_PROXY_PORT_ENV: &str = "MINVMD_NODE_PROXY_PORT";

/// The kernel starts `/init` with an empty environment, so the boot line is the only way to hand
/// the guest the node's proxy port. Unrecognized `KEY=VALUE` tokens reach init as env vars.
const HOSTNAME_PROXY_PORT_TOKEN: &str = "MINIMALD_HOSTNAME_PROXY_PORT";

/// The supervisor hands the VMM child this boot's publish generation in this variable, drawn fresh
/// for every boot, so a publish report can be told apart from a killed boot's even when both boots
/// were handed the same port.
pub(crate) const PUBLISH_GENERATION_ENV: &str = "MINVMD_PUBLISH_GENERATION";

/// The guest daemon echoes this token's value in every publish report.
/// Mirrors minimald's `HANDED_PUBLISH_GENERATION_TOKEN`, keep the two in step.
const PUBLISH_GENERATION_TOKEN: &str = "MINIMALD_PUBLISH_GENERATION";

/// Opts the VM out of the deny-all egress default. The supervisor reads it for the host-side
/// registry's row for an undeclared box, and the VMM child writes it onto the kernel command line
/// (see `EGRESS_DENY_ALL_OPT_OUT_TOKEN`), so the gate on each side of the escape boundary keeps the
/// same default. Both inherit it from the environment that starts `minvmd run`/`boot`.
pub(crate) const EGRESS_DENY_ALL_OPT_OUT_ENV: &str = "MINVMD_EGRESS_DENY_ALL_OPT_OUT";

/// Mirrors minimald's `HANDED_EGRESS_DENY_ALL_OPT_OUT_TOKEN`, keep the two in step.
const EGRESS_DENY_ALL_OPT_OUT_TOKEN: &str = "MINIMALD_EGRESS_DENY_ALL_OPT_OUT";

/// Carries [`VmConfig::ram_mib`], so the guest daemon reports the RAM the VM booted with instead of
/// the guest kernel's lower `MemTotal`. Mirrors minimald's `HANDED_VM_RAM_MIB_TOKEN`, keep the two
/// in step.
const VM_RAM_MIB_TOKEN: &str = "MINIMALD_VM_RAM_MIB";

/// The environment variable that picks the guest daemon's box launcher, and
/// the boot token it rides to the guest on: the one name on both sides, as
/// [`GUEST_LOG_ENV`] is. Mirrors minimald's `BOX_LAUNCHER_ENV` — keep the
/// two in step.
const BOX_LAUNCHER_ENV: &str = "MINIMALD_BOX_LAUNCHER";

/// The console the guest's output reaches the host boot log through, and IPv6 disabled.
///
/// `ipv6.disable=1` makes `inet6_init` return before registering anything (`net/ipv6/af_inet6.c`),
/// so the guest has no IPv6 address or route, loopback included. That is the inside half of the
/// posture only. A guest kernel the attacker holds can be rebuilt without it, so the host-side
/// egress gate dropping every foreign-family frame is what enforces it.
const BASE_KERNEL_CMDLINE: &str = "console=hvc0 ipv6.disable=1";

/// The kernel's `COMMAND_LINE_SIZE`, the buffer the boot line and its NUL terminator must fit in.
/// It is 2048 on both arm64 and x86_64.
const COMMAND_LINE_SIZE: usize = 2048;

/// Bytes libkrun appends to the line minvmd hands `krun_set_kernel`, so [`BOOT_LINE_BUDGET`] keeps
/// the whole line inside [`COMMAND_LINE_SIZE`].
///
/// For libkrun v1.19.8 and the context minvmd builds, libkrun appends `krun_env` (6 bytes),
/// `tsi_hijack` (11 bytes) and the ` -- ` epilog (5 bytes), 22 bytes in all. On aarch64 its
/// capacity is 2048 and it panics inside `krun_start_enter` past that. On x86_64 its capacity is
/// 64 KiB, but it also inserts one ` virtio_mmio.device=4K@0x........:NN` token of up to 36 bytes
/// per device, and the guest kernel truncates at its own 2048 bytes. This boot registers six
/// devices (balloon, rng, console, root disk, data disk, vsock), so 22 + 6 × 36 = 238 bytes. 256
/// leaves 18 bytes of slack, and a seventh device (274) needs the reserve raised.
const LIBKRUN_CMDLINE_RESERVE: usize = 256;

/// The most bytes minvmd's own part of the boot line may hold:
/// [`COMMAND_LINE_SIZE`] less the NUL terminator and less
/// [`LIBKRUN_CMDLINE_RESERVE`].
const BOOT_LINE_BUDGET: usize = COMMAND_LINE_SIZE - 1 - LIBKRUN_CMDLINE_RESERVE;

/// Toggles `direct_io` (bypass the host page cache) on the data volume. `true` or `1` enables it
/// and any other value disables it. Defaults to `false`, because the guest ext4 journal and page
/// cache interact poorly with host `O_DIRECT`.
pub const DISK_DIRECT_IO_ENV: &str = "MINVMD_DISK_DIRECT_IO";

/// The deployment model a minvmd host runs under. Libkrun VMs exist only on DM1, DM3 and DM4, so
/// a `vm_egress` policy is a configuration error on DM2 (see [`VmConfig::validate_for`]).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeploymentMode {
    /// macOS + one or more libkrun Linux VMs.
    Dm1,
    /// Native Linux, minimald on the host directly (no VM).
    Dm2,
    /// Native Linux + one or more Linux VMs.
    Dm3,
    /// DM2 + DM3 combined.
    Dm4,
    /// Any of the above with a network-accessible, authenticated minimald.
    Dm5,
}

/// Configuration parameters for a single microVM. The network mode defaults to
/// [`NetworkMode::HostNet`].
#[derive(Debug, Clone)]
pub struct VmConfig {
    pub num_vcpus: u8,
    pub ram_mib: u32,
    pub kernel_path: PathBuf,
    /// Read-only ext4 root disk image, attached as `/dev/vda`. The initramfs `/init` mounts it and
    /// chroots into it.
    pub rootfs_path: PathBuf,
    /// Initramfs the kernel unpacks into a RAM root and runs `/init` from (minimald as pid 1),
    /// instead of booting a block-device root.
    pub initramfs: PathBuf,
    /// How this VM attaches to the per-host gvproxy switch. An `OwnIp` VM is a client of the
    /// switch through the per-PTask vsock shuttle.
    pub network_mode: NetworkMode,
    /// VM-wide egress policy for all traffic from this VM, regardless of per-PTask mode. Rejected
    /// on DM2 by [`VmConfig::validate_for`]. `None` means no VM-wide restriction.
    pub vm_egress: Option<EgressPolicy>,
    /// Per-VM writable data volume image, attached as `/dev/vdb`. `None` means no data volume.
    /// Provision the image with [`crate::volume::ensure_sparse_raw`] first.
    pub data_volume_path: Option<PathBuf>,
}

impl VmConfig {
    #[must_use]
    pub fn new(
        num_vcpus: u8,
        ram_mib: u32,
        kernel_path: PathBuf,
        rootfs_path: PathBuf,
        initramfs: PathBuf,
    ) -> Self {
        Self {
            num_vcpus,
            ram_mib,
            kernel_path,
            rootfs_path,
            initramfs,
            network_mode: NetworkMode::default(),
            vm_egress: None,
            data_volume_path: None,
        }
    }

    #[must_use]
    pub fn with_network_mode(mut self, network_mode: NetworkMode) -> Self {
        self.network_mode = network_mode;
        self
    }

    /// The image must already be provisioned (see [`crate::volume::ensure_sparse_raw`]).
    #[must_use]
    pub fn with_data_volume(mut self, data_volume_path: PathBuf) -> Self {
        self.data_volume_path = Some(data_volume_path);
        self
    }

    #[must_use]
    pub fn with_vm_egress(mut self, vm_egress: EgressPolicy) -> Self {
        self.vm_egress = Some(vm_egress);
        self
    }

    /// Validates this config against the deployment model.
    ///
    /// On DM2 there is no VM boundary for `vm_egress` to apply to, so it is an error there rather
    /// than a silent no-op. [`DeploymentMode::Dm5`] may resolve to DM2, so it is rejected too until
    /// the underlying model is resolved.
    ///
    /// # Errors
    ///
    /// Returns [`VmError::Configuration`] when `vm_egress` is set and `mode` is
    /// [`DeploymentMode::Dm2`] or [`DeploymentMode::Dm5`], or
    /// [`VmError::InvalidEgressSubnet`] when `vm_egress` is accepted for `mode`
    /// but carries an `allow_subnets` entry that is not a valid CIDR prefix.
    pub fn validate_for(&self, mode: DeploymentMode) -> Result<(), VmError> {
        if let Some(vm_egress) = self.vm_egress.as_ref() {
            let reason = match mode {
                DeploymentMode::Dm2 => Some(
                    "VM-wide egress is not applicable on DM2 (native Linux has no VM \
                     boundary); use per-PTask egress instead",
                ),
                DeploymentMode::Dm5 => Some(
                    "VM-wide egress cannot be applied on DM5 until its underlying \
                     deployment model is resolved; DM5 does not by itself guarantee a \
                     VM boundary to enforce it",
                ),
                DeploymentMode::Dm1 | DeploymentMode::Dm3 | DeploymentMode::Dm4 => None,
            };
            if let Some(reason) = reason {
                return Err(VmError::Configuration {
                    what: "vm_egress",
                    reason,
                });
            }
            // Mirrors the per-PTask check in `boxes::Record::validate_policy`, so a bad subnet is
            // named here and not when the enforcement layer parses it.
            if let Some(bad) = vm_egress.first_invalid_subnet() {
                return Err(VmError::InvalidEgressSubnet {
                    cidr: bad.to_owned(),
                });
            }
        }
        Ok(())
    }

    /// Whether this VM joins the per-host gvproxy switch as an own-IP client.
    #[must_use]
    pub fn is_own_ip(&self) -> bool {
        matches!(self.network_mode, NetworkMode::OwnIp)
    }

    /// The tap interface name for the own-IP PTask at `index`. It fits the kernel's 15-char
    /// `IFNAMSIZ` limit for any `u32` index.
    #[must_use]
    pub fn tap_name(index: u32) -> String {
        format!("vmtap{index}")
    }

    /// Apply this configuration to an existing libkrun [`Context`][crate::krun::Context].
    #[cfg(minvmd_libkrun)]
    pub fn apply(&self, ctx: &mut crate::krun::Context) -> Result<(), crate::error::VmError> {
        ctx.set_vm_config(self.num_vcpus, self.ram_mib)?;

        // The guest `/init` is minimald, which the kernel starts with an empty environment, so the
        // boot line is the only way the host's RUST_LOG and the node proxy port reach it (see
        // `kernel_cmdline`).
        let rust_log = std::env::var(GUEST_LOG_ENV).ok();
        let node_proxy_port = node_proxy_port_from_env()?;
        let publish_generation = publish_generation_from_env()?;
        let egress_deny_all_opt_out = egress_deny_all_opt_out_from_env();
        // Telemetry settings cross under the guest's own `MINIMAL_` names, never with an endpoint,
        // headers or credentials (`telemetry::guest_env`). The inherited `TRACEPARENT` makes the
        // guest daemon's boot spans children of the supervisor's `vm.boot`.
        let guest_env = crate::telemetry::guest_env(
            |k| std::env::var(k).ok(),
            mlog::otel::telemetry_enabled(),
            // The forward port crosses when the supervisor bound the socket this child registers
            // the port for.
            std::env::var_os(crate::guest_telemetry::GUEST_TELEMETRY_SOCK_ENV)
                .filter(|p| !p.is_empty())
                .map(|_| crate::guest_telemetry::VSOCK_TELEMETRY_PORT),
            std::env::var(minimald_rpc::trace::TRACEPARENT_ENV)
                .ok()
                .as_deref(),
        );
        let box_launcher = std::env::var_os(BOX_LAUNCHER_ENV);
        let cmdline = with_guest_env(
            with_box_launcher_token(
                with_ram_token(
                    kernel_cmdline(
                        rust_log.as_deref(),
                        node_proxy_port,
                        publish_generation,
                        egress_deny_all_opt_out,
                    ),
                    self.ram_mib,
                ),
                box_launcher.as_deref(),
            )?,
            &guest_env,
        );
        // Logged at info because the kernel echoes the line only once its console is up, so this
        // is how a missing parameter is diagnosable from the host first. Telemetry tokens are
        // logged by name only, because the info log is exported when telemetry is on.
        tracing::info!(
            cmdline = %loggable_boot_line(&cmdline, &guest_env),
            "composed the guest boot line"
        );
        ctx.set_kernel(
            &self.kernel_path,
            crate::image::kernel_format(),
            Some(&self.initramfs),
            Some(cmdline.as_ref()),
        )?;
        ctx.add_disk(
            "root",
            &self.rootfs_path,
            crate::krun::DiskFormat::Raw,
            true,
        )?;
        // Disks enumerate as vd{a,b,…} in registration order, so this follows the read-only root
        // as /dev/vdb.
        if let Some(data_path) = &self.data_volume_path {
            let (direct_io, sync_mode) = resolve_disk_flags();
            tracing::info!(
                data_path = %data_path.display(),
                direct_io,
                ?sync_mode,
                "attaching writable data volume as /dev/vdb",
            );
            ctx.add_disk_with_sync(
                "data",
                data_path,
                crate::krun::DiskFormat::Raw,
                false,
                direct_io,
                sync_mode,
            )?;
        }
        tracing::debug!(network_mode = %self.network_mode.word(), "VM network mode selected");

        let uds_path = crate::sock::resolve_uds_path()
            .map_err(|source| crate::error::VmError::Io { source })?;
        crate::sock::check_uds_path_len(&uds_path)
            .map_err(|source| crate::error::VmError::Io { source })?;
        crate::sock::prepare_socket_dir(&uds_path)
            .map_err(|source| crate::error::VmError::Io { source })?;
        // Drop a stale socket from a prior run; libkrun's listen-bind fails
        // EEXIST otherwise (e.g. on a persistent runner).
        crate::sock::remove_stale_socket(&uds_path)
            .map_err(|source| crate::error::VmError::Io { source })?;
        // With `listen = true` libkrun listens on the host UDS and bridges each accepted connection
        // to the guest's vsock VSOCK_BRIDGE_PORT. libkrun's TSI layer multiplexes guest vsock
        // connections over a single host transport, so about 62 concurrent connections on this
        // port is the ceiling before new ones queue.
        ctx.add_vsock_port2(crate::sock::VSOCK_BRIDGE_PORT, &uds_path, true)?;

        // With `listen = false` libkrun dials the named host socket for the guest's connection to
        // VSOCK_GVPROXY_SHUTTLE_PORT and splices the two, carrying raw L2 frames. The socket is
        // the egress gate's, not the switch's, so egress rules apply outside the VM, where nothing
        // inside the escape boundary can change them, and a frame whose source address no
        // published namespace holds is dropped (see `crate::net`). Registered for every VM because the guest's root netns attaches a primary
        // tap here. If the gate did not come up, the guest's connect fails and boot is unaffected.
        let gate_sock = crate::net::resolve_gate_sock()
            .map_err(|source| crate::error::VmError::Io { source })?;
        crate::sock::check_uds_path_len(&gate_sock)
            .map_err(|source| crate::error::VmError::Io { source })?;
        ctx.add_vsock_port2(crate::net::VSOCK_GVPROXY_SHUTTLE_PORT, &gate_sock, false)?;
        tracing::info!(
            port = crate::net::VSOCK_GVPROXY_SHUTTLE_PORT,
            gate_sock = %gate_sock.display(),
            "registered gvproxy shuttle vsock bridge behind the host-side egress gate",
        );
        Ok(())
    }
}

/// One `KEY=VALUE` boot token carrying a host-supplied `value` to the guest, or why `value` cannot
/// be one. Every such token minvmd puts on the boot line is built here.
///
/// A value must be exactly one token to both readers of the line:
///
/// - libkrun's `Cmdline` accepts only `' '..='~'` and `unwrap`s the insert, so any other char
///   panics inside `krun_start_enter` and aborts minvmd (libkrun v1.19.8).
/// - The kernel's `next_arg` (`lib/cmdline.c`) splits on `isspace` outside quotes, toggles quote
///   state on every `"`, and strips a quote pair around a value. Whitespace splits a value into
///   further tokens, and a `"` merges every later token into this one or unquotes it.
///
/// The alphabet is their intersection: printable ASCII `0x21..=0x7E` minus `"`. A value outside it
/// is refused, never rewritten or quoted, because a value with a byte cut out means something
/// else. Within the alphabet the value crosses byte for byte.
#[cfg_attr(
    all(not(minvmd_libkrun), not(test), not(kani)),
    expect(
        dead_code,
        reason = "used only by the libkrun build; the tests and proofs cover it on every target"
    )
)]
pub(crate) fn boot_token(key: &str, value: &str) -> Result<String, &'static str> {
    if let Some(fault) = token_fault(value.as_bytes()) {
        return Err(fault.reason());
    }
    let mut token = String::with_capacity(key.len() + 1 + value.len());
    token.push_str(key);
    token.push('=');
    token.push_str(value);
    Ok(token)
}

/// Why a value cannot be a boot token. One variant per class so a proof can compare verdicts
/// without comparing strings.
#[cfg_attr(
    all(not(minvmd_libkrun), not(test), not(kani)),
    expect(
        dead_code,
        reason = "used only by the libkrun build; the tests and proofs cover it on every target"
    )
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TokenFault {
    /// No bytes: `key=` would hand the guest an empty variable.
    Empty,
    /// A `"`, which the kernel's tokenizer would merge later tokens into.
    Quote,
    /// ASCII whitespace, which the kernel would split the value on.
    Whitespace,
    /// Any other byte outside printable ASCII, which libkrun refuses.
    Outside,
}

impl TokenFault {
    #[cfg_attr(
        all(not(minvmd_libkrun), not(test), not(kani)),
        expect(
            dead_code,
            reason = "used only by the libkrun build; the tests and proofs cover it on every target"
        )
    )]
    fn reason(self) -> &'static str {
        match self {
            Self::Empty => "value is empty",
            Self::Quote => {
                "value contains a double quote, which the kernel would merge later tokens into"
            }
            Self::Whitespace => {
                "value contains whitespace, which the kernel would split into separate boot tokens"
            }
            Self::Outside => "value contains a byte outside printable ASCII, which libkrun refuses",
        }
    }
}

/// The recognizer behind [`boot_token`], on bytes alone: `None` when `value` is non-empty and every
/// byte passes [`boot_byte`], else the class of the first byte that does not. No string is built,
/// so a proof can run it over every byte value in every position of a short value.
#[cfg_attr(
    all(not(minvmd_libkrun), not(test), not(kani)),
    expect(
        dead_code,
        reason = "used only by the libkrun build; the tests and proofs cover it on every target"
    )
)]
fn token_fault(value: &[u8]) -> Option<TokenFault> {
    if value.is_empty() {
        return Some(TokenFault::Empty);
    }
    match value.iter().find(|b| !boot_byte(**b)) {
        None => None,
        Some(b'"') => Some(TokenFault::Quote),
        Some(b) if b.is_ascii_whitespace() => Some(TokenFault::Whitespace),
        Some(_) => Some(TokenFault::Outside),
    }
}

/// Whether `b` may appear in a boot token: printable ASCII minus `"`; see
/// [`boot_token`].
#[cfg_attr(
    all(not(minvmd_libkrun), not(test), not(kani)),
    expect(
        dead_code,
        reason = "used only by the libkrun build; the tests and proofs cover it on every target"
    )
)]
fn boot_byte(b: u8) -> bool {
    (0x21..=0x7e).contains(&b) && b != b'"'
}

/// The bytes a line of `base_len` bytes takes once every token in
/// `token_lens` follows it, one separating space before each. The one
/// place the boot line's length is reckoned, so [`append_tokens`] and the
/// proofs below judge the same sum.
#[cfg_attr(
    all(not(minvmd_libkrun), not(test), not(kani)),
    expect(
        dead_code,
        reason = "used only by the libkrun build; the tests and proofs cover it on every target"
    )
)]
fn line_len(base_len: usize, token_lens: impl IntoIterator<Item = usize>) -> usize {
    token_lens
        .into_iter()
        .fold(base_len, |len, token| len + 1 + token)
}

/// The length [`line_len`] reckons, as `Ok` when it is within [`BOOT_LINE_BUDGET`] and as `Err`
/// when it is not. The one place that decides whether tokens cross, so [`append_tokens`] and the
/// proofs pass the same judgement, on lengths alone.
#[cfg_attr(
    all(not(minvmd_libkrun), not(test), not(kani)),
    expect(
        dead_code,
        reason = "used only by the libkrun build; the tests and proofs cover it on every target"
    )
)]
fn within_budget(
    base_len: usize,
    token_lens: impl IntoIterator<Item = usize>,
) -> Result<usize, usize> {
    let total = line_len(base_len, token_lens);
    if total > BOOT_LINE_BUDGET {
        Err(total)
    } else {
        Ok(total)
    }
}

/// `base` with every token in `tokens` after it, one space before each, when that line is within
/// [`BOOT_LINE_BUDGET`]; otherwise the length the line would have had, and no line. A line comes
/// back whole or not at all, never cut inside a token.
#[cfg_attr(
    all(not(minvmd_libkrun), not(test), not(kani)),
    expect(
        dead_code,
        reason = "used only by the libkrun build; the tests and proofs cover it on every target"
    )
)]
fn append_tokens(base: &str, tokens: &[String]) -> Result<String, usize> {
    let total = within_budget(base.len(), tokens.iter().map(String::len))?;
    let mut line = String::with_capacity(total);
    line.push_str(base);
    for t in tokens {
        line.push(' ');
        line.push_str(t);
    }
    Ok(line)
}

/// Build the guest kernel command line, forwarding `RUST_LOG`, the node's proxy port, the publish
/// generation and the egress opt-out.
///
/// The microVM's `/init` is minimald, which the kernel starts with an empty environment. The kernel
/// hands init every `KEY=VALUE` boot token it does not recognise itself (`init/main.c`:
/// `unknown_bootoption` → `envp_init`), so each token arrives as an environment variable. The
/// zone-answerer port is not handed: on a VM-backed host the in-VM daemon starts no answerer, so
/// its token would admit a port with nothing behind it.
///
/// Two things a caller setting `RUST_LOG` must know:
///
/// - It replaces minimald's default filter outright, including that default's `topiary=off` and
///   `libcgroups=off` directives (see `crates/minimald/src/main.rs`). Repeat the directives in the
///   value to keep them off.
/// - The boot line is world-readable inside the guest as `/proc/cmdline`, so it must never carry a
///   secret.
///
/// The values are injected rather than read from the environment, so this stays pure. A `RUST_LOG`
/// value is skipped with a warning, leaving the other tokens unchanged, when it is outside the boot
/// alphabet ([`boot_token`]), empty, or would push the line past [`BOOT_LINE_BUDGET`]. The port,
/// the generation and the opt-out are never skipped, because the guest binds the port as handed, so
/// their tokens count against the budget when the filter's length is judged. The opt-out is
/// written only when the operator set it. Commas are untouched.
// Only `apply` calls this, and `apply` needs libkrun; without it the crate is a
// runtime-bailing stub, but the tests below still cover this on every target.
#[cfg_attr(
    all(not(minvmd_libkrun), not(test)),
    expect(
        dead_code,
        reason = "used only by the libkrun build; the tests cover it on every target"
    )
)]
fn kernel_cmdline(
    rust_log: Option<&str>,
    proxy_port: Option<u16>,
    publish_generation: Option<u64>,
    egress_deny_all_opt_out: bool,
) -> Cow<'static, str> {
    // Token order: base, port, publish generation, egress opt-out, then the filter.
    let base_with_port = match (proxy_port, publish_generation) {
        (Some(proxy), Some(generation)) => Cow::Owned(format!(
            "{BASE_KERNEL_CMDLINE} {HOSTNAME_PROXY_PORT_TOKEN}={proxy} \
             {PUBLISH_GENERATION_TOKEN}={generation}"
        )),
        (Some(proxy), None) => Cow::Owned(format!(
            "{BASE_KERNEL_CMDLINE} {HOSTNAME_PROXY_PORT_TOKEN}={proxy}"
        )),
        (None, Some(generation)) => Cow::Owned(format!(
            "{BASE_KERNEL_CMDLINE} {PUBLISH_GENERATION_TOKEN}={generation}"
        )),
        (None, None) => Cow::Borrowed(BASE_KERNEL_CMDLINE),
    };

    let base_with_port = if egress_deny_all_opt_out {
        Cow::Owned(format!(
            "{base_with_port} {EGRESS_DENY_ALL_OPT_OUT_TOKEN}=1"
        ))
    } else {
        base_with_port
    };

    let Some(value) = rust_log else {
        return base_with_port;
    };

    let token = match boot_token(GUEST_LOG_ENV, value) {
        Ok(token) => token,
        Err(reason) => return skip_log_filter(base_with_port, value, reason),
    };
    match append_tokens(&base_with_port, std::slice::from_ref(&token)) {
        Ok(line) => Cow::Owned(line),
        Err(_) => skip_log_filter(
            base_with_port,
            value,
            "value would push the boot line past the budget that keeps libkrun's suffix inside \
             the kernel's COMMAND_LINE_SIZE",
        ),
    }
}

/// The boot line without the host's `RUST_LOG`, warning why it was skipped;
/// see [`kernel_cmdline`].
#[cfg_attr(
    all(not(minvmd_libkrun), not(test)),
    expect(
        dead_code,
        reason = "used only by the libkrun build; the tests cover it on every target"
    )
)]
fn skip_log_filter(
    base_with_port: Cow<'static, str>,
    value: &str,
    reason: &'static str,
) -> Cow<'static, str> {
    tracing::warn!(
        env = GUEST_LOG_ENV,
        value_len = value.len(),
        reason,
        "not forwarding the host log filter to the guest; the guest keeps minimald's default \
         filter",
    );
    base_with_port
}

/// Reads the node's proxy port the supervisor handed the VMM child (see [`NODE_PROXY_PORT_ENV`]).
/// Anything that does not decode is a boot error naming the variable and the value, never a silent
/// fallback, which would let the guest select a port different from the one the node row
/// registered. `Ok(None)` when the variable is absent, and the guest daemon then selects its own
/// ports. A `0` passes through: the guest reads it as "select one yourself".
// Only `apply` calls this; see `kernel_cmdline` for the cfg note.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn node_proxy_port_from_env() -> Result<Option<u16>, crate::error::VmError> {
    node_proxy_port_from_raw(std::env::var(NODE_PROXY_PORT_ENV).ok().as_deref())
}

/// Decodes a handed node proxy port from its raw env value. A value that does
/// not decode fails the boot naming the variable and the value.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn node_proxy_port_from_raw(proxy: Option<&str>) -> Result<Option<u16>, crate::error::VmError> {
    let Some(raw) = proxy else {
        return Ok(None);
    };
    match raw.trim().parse::<u16>() {
        Ok(port) => Ok(Some(port)),
        Err(_) => Err(crate::error::VmError::Io {
            source: std::io::Error::other(format!(
                "environment variable {NODE_PROXY_PORT_ENV} carries {raw:?}, which is not a port"
            )),
        }),
    }
}

/// Reads this boot's publish generation the supervisor handed the VMM child
/// (see [`PUBLISH_GENERATION_ENV`]). Strict like the port's decode: absent
/// is a boot outside the supervisor (no token), and a value that is not a
/// generation fails the boot naming the variable and the value.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn publish_generation_from_env() -> Result<Option<u64>, crate::error::VmError> {
    publish_generation_from_raw(std::env::var(PUBLISH_GENERATION_ENV).ok().as_deref())
}

/// Decodes a handed publish generation from its raw env value.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn publish_generation_from_raw(raw: Option<&str>) -> Result<Option<u64>, crate::error::VmError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    match raw.trim().parse::<u64>() {
        Ok(generation) => Ok(Some(generation)),
        Err(_) => Err(crate::error::VmError::Io {
            source: std::io::Error::other(format!(
                "environment variable {PUBLISH_GENERATION_ENV} carries {raw:?}, \
                 which is not a publish generation"
            )),
        }),
    }
}

/// Whether the operator opted the VM out of the deny-all egress default, read from
/// [`EGRESS_DENY_ALL_OPT_OUT_ENV`] through the parse the guest shares
/// ([`boxes::egress_deny_all_opt_out_from_raw`]): `1`/`true`/`yes`/`on`, case-insensitive. Unset or
/// any other value is `false`.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
pub(crate) fn egress_deny_all_opt_out_from_env() -> bool {
    boxes::egress_deny_all_opt_out_from_raw(
        std::env::var(EGRESS_DENY_ALL_OPT_OUT_ENV).ok().as_deref(),
    )
}

/// Append the [`VM_RAM_MIB_TOKEN`] carrying `ram_mib` to `base`. A line with
/// no room for it boots without it, and the guest daemon then reports its
/// kernel's `MemTotal` instead.
#[cfg_attr(
    all(not(minvmd_libkrun), not(test)),
    expect(
        dead_code,
        reason = "used only by the libkrun build; the tests cover it on every target"
    )
)]
fn with_ram_token(base: Cow<'static, str>, ram_mib: u32) -> Cow<'static, str> {
    match append_tokens(&base, &[format!("{VM_RAM_MIB_TOKEN}={ram_mib}")]) {
        Ok(line) => Cow::Owned(line),
        Err(total) => {
            tracing::warn!(
                total,
                budget = BOOT_LINE_BUDGET,
                "not handing the guest its RAM size: the boot line would pass the budget that \
                 keeps libkrun's suffix inside the kernel's COMMAND_LINE_SIZE",
            );
            base
        }
    }
}

/// Append the [`BOX_LAUNCHER_ENV`] token carrying `launcher` to `base`, so
/// the guest daemon launches boxes with the launcher its host was started
/// with. Unset or empty, the line is `base` and the guest runs its default.
/// The guest daemon judges the name; a value that cannot cross whole fails
/// the boot naming the variable, since a guest booted without it would run
/// its default launcher while the operator believes otherwise.
#[cfg_attr(
    all(not(minvmd_libkrun), not(test)),
    expect(
        dead_code,
        reason = "used only by the libkrun build; the tests cover it on every target"
    )
)]
fn with_box_launcher_token(
    base: Cow<'static, str>,
    launcher: Option<&std::ffi::OsStr>,
) -> Result<Cow<'static, str>, crate::error::VmError> {
    let Some(set) = launcher else {
        return Ok(base);
    };
    let refused = |why: &str| crate::error::VmError::Io {
        source: std::io::Error::other(format!(
            "environment variable {BOX_LAUNCHER_ENV} carries {set:?}, which cannot ride the \
             guest's boot line: {why}"
        )),
    };
    let value = set
        .to_str()
        .ok_or_else(|| refused("it is not valid Unicode"))?
        .trim();
    if value.is_empty() {
        return Ok(base);
    }
    let token = boot_token(BOX_LAUNCHER_ENV, value).map_err(refused)?;
    match append_tokens(&base, std::slice::from_ref(&token)) {
        Ok(line) => Ok(Cow::Owned(line)),
        Err(_) => Err(refused("the line has no room for it")),
    }
}

/// Append `tokens` (`KEY=VALUE` boot tokens from [`crate::telemetry::guest_env`],
/// each built by [`boot_token`]) to `base`, all of them or none: if they
/// would push the line past [`BOOT_LINE_BUDGET`], the guest boots with
/// `base` and a warning, since a half-forwarded telemetry configuration (an
/// enable without its endpoint) would export somewhere unintended or
/// nowhere. The cut is at a token boundary, never inside a value.
#[cfg_attr(
    all(not(minvmd_libkrun), not(test)),
    expect(
        dead_code,
        reason = "used only by the libkrun build; the tests cover it on every target"
    )
)]
fn with_guest_env(base: Cow<'static, str>, tokens: &[String]) -> Cow<'static, str> {
    if tokens.is_empty() {
        return base;
    }
    match append_tokens(&base, tokens) {
        Ok(line) => Cow::Owned(line),
        Err(total) => {
            tracing::warn!(
                tokens = tokens.len(),
                total,
                budget = BOOT_LINE_BUDGET,
                "not forwarding telemetry settings to the guest: the boot line would pass the \
                 budget that keeps libkrun's suffix inside the kernel's COMMAND_LINE_SIZE",
            );
            base
        }
    }
}

/// `cmdline` as minvmd logs it: every word as it is, except a telemetry
/// token from `tokens` ([`crate::telemetry::guest_env`]), which is logged
/// as its key alone, `KEY=…`. The kernel's own parameters stay readable,
/// so a missing or mistyped one is still diagnosable from the host, and no
/// telemetry value (the filter, `TRACEPARENT`) reaches the log, which is
/// exported and spooled when telemetry is on. A token the budget
/// dropped is not in `cmdline` and is not logged at all.
#[cfg_attr(
    all(not(minvmd_libkrun), not(test)),
    expect(
        dead_code,
        reason = "used only by the libkrun build; the tests cover it on every target"
    )
)]
fn loggable_boot_line(cmdline: &str, tokens: &[String]) -> String {
    cmdline
        .split(' ')
        .map(|word| match word.split_once('=') {
            Some((key, _)) if tokens.iter().any(|t| t == word) => format!("{key}=…"),
            _ => word.to_string(),
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Resolve the data-volume `(direct_io, sync_mode)` from [`DISK_DIRECT_IO_ENV`] and
/// [`DISK_SYNC_ENV`]. Defaults: `direct_io = false`, `sync_mode = Relaxed`.
#[cfg(minvmd_libkrun)]
fn resolve_disk_flags() -> (bool, crate::krun::SyncMode) {
    use crate::krun::SyncMode;

    let direct_io = match std::env::var(DISK_DIRECT_IO_ENV) {
        Ok(v) => match v.trim().to_ascii_lowercase().as_str() {
            "true" | "1" => true,
            "false" | "0" => false,
            _ => {
                tracing::warn!(
                    env = DISK_DIRECT_IO_ENV,
                    value = %v,
                    "unrecognized value; using default direct_io=false",
                );
                false
            }
        },
        Err(_) => false,
    };

    let sync_mode = match std::env::var(DISK_SYNC_ENV) {
        Ok(v) => match v.trim().to_ascii_lowercase().as_str() {
            "none" | "false" | "0" => SyncMode::None,
            "relaxed" | "true" | "1" => SyncMode::Relaxed,
            "full" | "2" => SyncMode::Full,
            _ => {
                tracing::warn!(
                    env = DISK_SYNC_ENV,
                    value = %v,
                    "unrecognized value; using default sync_mode=relaxed",
                );
                SyncMode::Relaxed
            }
        },
        Err(_) => SyncMode::Relaxed,
    };

    (direct_io, sync_mode)
}

/// The widest line [`kernel_cmdline`] can make before the filter: every
/// token it adds to the base line present, the port and the publish
/// generation at their most digits and the egress opt-out set. The proofs
/// take it as the bound on the base line, and
/// `widest_base_len_covers_every_base_token` checks it against
/// `kernel_cmdline` itself, so a token added there has to be added here.
#[cfg(any(test, kani))]
fn widest_base_len() -> usize {
    line_len(
        BASE_KERNEL_CMDLINE.len(),
        [
            HOSTNAME_PROXY_PORT_TOKEN.len() + 1 + "65535".len(),
            PUBLISH_GENERATION_TOKEN.len() + 1 + "18446744073709551615".len(),
            EGRESS_DENY_ALL_OPT_OUT_TOKEN.len() + "=1".len(),
        ],
    )
}

#[cfg(kani)]
mod kani_proofs {
    //! Bounded proofs over the boot line, all on bytes and lengths, never
    //! on a `String`. The two alphabet proofs run `boot_byte` over every
    //! byte and `token_fault` over every byte value in every position of a
    //! value of up to `N` bytes; the three budget proofs state the budget
    //! on symbolic `usize`s into `line_len` and `within_budget`. CBMC
    //! models every byte of a `String`, and a `String` of symbolic chars
    //! (UTF-8 encoding, `push_str`, `with_capacity`, a memcmp of the result)
    //! is what took the lane past 300 GB and then past a 64 GB ceiling, so
    //! the one claim that needs the `String` — that `boot_token` returns
    //! `key=value` byte for byte with no whitespace and no NUL — is a plain
    //! test over every one-char value and a set of longer ones
    //! (`every_accepted_token_is_key_equals_value`), as the bytes of a line
    //! at the budget are (`a_filter_at_the_budget_crosses_whole_or_not_at_all`,
    //! `guest_env_tokens_at_the_budget_cross_all_or_none`).
    use super::{
        BOOT_LINE_BUDGET, COMMAND_LINE_SIZE, GUEST_LOG_ENV, LIBKRUN_CMDLINE_RESERVE, TokenFault,
        boot_byte, line_len, token_fault, widest_base_len, within_budget,
    };

    /// Bytes in a proved value. Three covers the first-offending-byte rule:
    /// an offender behind up to two legal bytes, behind another offender of
    /// the same or another class, and ahead of either; every position
    /// ranges over all 256 byte values. More bytes only multiply the cost.
    const N: usize = 3;

    /// The alphabet both readers of the boot line agree on, stated here on
    /// its own so the proofs do not lean on `boot_byte`: printable ASCII
    /// `0x21..=0x7E` without `"`.
    fn in_alphabet(b: u8) -> bool {
        (0x21..=0x7e).contains(&b) && b != b'"'
    }

    /// `boot_byte` is the alphabet exactly: for every one of the 256 byte
    /// values it holds iff the byte is printable ASCII `0x21..=0x7E` and not
    /// `"`. No whitespace byte, no NUL and no byte from `0x80` up passes, so
    /// a value it admits has nothing the kernel splits on, nothing it quotes
    /// and nothing libkrun refuses. No loop, so no unwinding bound.
    #[kani::proof]
    fn boot_byte_is_printable_ascii_without_a_quote() {
        let b: u8 = kani::any();
        assert_eq!(boot_byte(b), in_alphabet(b));
        if boot_byte(b) {
            kani::cover!(true);
            assert!(!b.is_ascii_whitespace(), "whitespace passes");
            assert_ne!(b, 0, "NUL passes");
            assert_ne!(b, b'"', "a quote passes");
            assert!(b.is_ascii_graphic(), "a byte libkrun refuses passes");
        }
    }

    // Unwinding for the token proof: the longest loop is `token_fault`'s
    // `find` over the value's up to `N` bytes (the harness's own `find` is
    // the same length), and a Rust `for` needs one unwinding more than its
    // iterations, so `N + 1` (4 at `N = 3`) is the least that verifies; 5
    // leaves one spare. The attribute takes a literal, so the figure is
    // written out.

    /// `token_fault` is the whole of `boot_token`'s verdict: for a value of
    /// any length up to `N`, each byte any of the 256 values, it is `None`
    /// exactly when the value is non-empty and every byte is in the
    /// alphabet, and otherwise names the class of the first byte outside
    /// it — `Empty` for no bytes, else `Quote`, `Whitespace` or `Outside`
    /// by that byte alone, whatever follows it.
    #[kani::proof]
    #[kani::unwind(5)]
    fn token_fault_names_the_first_byte_outside_the_alphabet() {
        let bytes: [u8; N] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= N);
        let value = &bytes[..len];
        let first_outside = value.iter().copied().find(|b| !in_alphabet(*b));
        match token_fault(value) {
            None => {
                kani::cover!(true);
                assert!(!value.is_empty(), "an empty value was accepted");
                assert!(
                    first_outside.is_none(),
                    "a value outside the alphabet was accepted"
                );
            }
            Some(TokenFault::Empty) => {
                kani::cover!(true);
                assert!(value.is_empty(), "a value with bytes is empty");
            }
            Some(fault) => {
                let b = first_outside.expect("a value inside the alphabet was refused");
                let want = if b == b'"' {
                    TokenFault::Quote
                } else if b.is_ascii_whitespace() {
                    TokenFault::Whitespace
                } else {
                    TokenFault::Outside
                };
                kani::cover!(want == TokenFault::Quote);
                kani::cover!(want == TokenFault::Whitespace);
                kani::cover!(want == TokenFault::Outside);
                assert_eq!(fault, want, "the reason is not the first offending byte's");
            }
        }
    }

    // Unwinding for the three budget proofs: their only loops are
    // `line_len`'s fold over an array of one or two token lengths, two
    // iterations at most, so three unwindings — and, in the first, the same
    // fold over `widest_base_len`'s three token lengths, so four there; a
    // loop that ran longer would fail the unwinding assertion out loud rather
    // than unwind without a bound, which is what a harness with no attribute
    // lets CBMC do.

    /// The budget is the kernel's buffer less the NUL and less libkrun's
    /// reserve, so a line within it, with libkrun's suffix appended, fits
    /// `COMMAND_LINE_SIZE`; and for a `RUST_LOG` value of any length `n`
    /// behind a base line of any length up to the widest the port, the
    /// generation and the egress opt-out can make (`widest_base_len`), the
    /// verdict is `Ok` exactly when
    /// `n <= BOOT_LINE_BUDGET - base - len("RUST_LOG=") - 1`, so a filter
    /// is forwarded or skipped on its length alone, and a one-byte filter
    /// always fits: the port, the generation and the opt-out, which are
    /// never skipped, never fill the budget on their own.
    #[kani::proof]
    #[kani::unwind(4)]
    fn the_budget_leaves_libkrun_its_reserve() {
        assert_eq!(
            BOOT_LINE_BUDGET + LIBKRUN_CMDLINE_RESERVE + 1,
            COMMAND_LINE_SIZE
        );
        let base_len: usize = kani::any();
        kani::assume(base_len <= widest_base_len());
        let n: usize = kani::any();
        kani::assume(n <= COMMAND_LINE_SIZE + 16);
        let room = BOOT_LINE_BUDGET - base_len - GUEST_LOG_ENV.len() - 2;
        match within_budget(base_len, [GUEST_LOG_ENV.len() + 1 + n]) {
            Ok(total) => {
                kani::cover!(true);
                assert!(n <= room, "a filter past the room was forwarded");
                assert!(
                    total + LIBKRUN_CMDLINE_RESERVE + 1 <= COMMAND_LINE_SIZE,
                    "a line within the budget leaves libkrun no room"
                );
            }
            Err(_) => {
                kani::cover!(true);
                assert!(n > room, "a filter within the room was skipped");
            }
        }
        assert!(
            matches!(within_budget(base_len, [GUEST_LOG_ENV.len() + 2]), Ok(_)),
            "a one-byte filter does not fit behind the port, the generation and the opt-out"
        );
    }

    /// A filter token is forwarded or skipped whole, on its length alone:
    /// for a base line and a token of any lengths up to the kernel's buffer,
    /// the verdict is `Ok` with the length of base, a space and the whole
    /// token when that is within the budget, and `Err` with that same
    /// length when it is not — no third outcome, and never a length that
    /// counts a part of the token. That the admitted line is base, a space
    /// and the token byte for byte is a plain test on a base line at the
    /// boundary, `a_filter_at_the_budget_crosses_whole_or_not_at_all`.
    #[kani::proof]
    #[kani::unwind(3)]
    fn a_filter_at_the_budget_is_forwarded_or_skipped_whole() {
        let base_len: usize = kani::any();
        kani::assume(base_len <= COMMAND_LINE_SIZE);
        let token_len: usize = kani::any();
        kani::assume(token_len <= COMMAND_LINE_SIZE);
        let want = base_len + 1 + token_len;
        assert_eq!(line_len(base_len, [token_len]), want);
        match within_budget(base_len, [token_len]) {
            Ok(total) => {
                kani::cover!(true);
                assert_eq!(total, want, "a forwarded line is not base, space, token");
                assert!(total <= BOOT_LINE_BUDGET, "a line over the budget");
            }
            Err(total) => {
                kani::cover!(true);
                assert_eq!(total, want, "a refusal does not report the line's length");
                assert!(
                    total > BOOT_LINE_BUDGET,
                    "a line within the budget was refused"
                );
            }
        }
    }

    /// The telemetry tokens cross all or none: for a base line and two
    /// tokens of any lengths up to the kernel's buffer, the pair gets one
    /// verdict — `Ok` with the length of base and both tokens, a space
    /// before each, or `Err` with that same length — never a verdict on one
    /// of them, so the caller boots on the whole set or on `base` alone.
    /// The length is the set's, not the order's; and a pair that fits has
    /// each token fitting on its own, so a refusal of the pair is the pair's
    /// length and not a token's. That an admitted line holds every token in
    /// order is a plain test on a base line at the boundary,
    /// `guest_env_tokens_at_the_budget_cross_all_or_none`.
    #[kani::proof]
    #[kani::unwind(3)]
    fn guest_env_tokens_cross_all_or_none() {
        let base_len: usize = kani::any();
        kani::assume(base_len <= COMMAND_LINE_SIZE);
        let first: usize = kani::any();
        kani::assume(first <= COMMAND_LINE_SIZE);
        let second: usize = kani::any();
        kani::assume(second <= COMMAND_LINE_SIZE);
        let want = base_len + 1 + first + 1 + second;
        assert_eq!(line_len(base_len, [first, second]), want);
        assert_eq!(
            line_len(base_len, [second, first]),
            want,
            "the length depends on the order"
        );
        match within_budget(base_len, [first, second]) {
            Ok(total) => {
                kani::cover!(true);
                assert_eq!(total, want, "a forwarded line is not base then every token");
                assert!(total <= BOOT_LINE_BUDGET, "a line over the budget");
                assert!(
                    matches!(within_budget(base_len, [first]), Ok(_))
                        && matches!(within_budget(base_len, [second]), Ok(_)),
                    "a pair fits but a token of it does not"
                );
            }
            Err(total) => {
                kani::cover!(true);
                assert_eq!(total, want, "a refusal does not report the line's length");
                assert!(
                    total > BOOT_LINE_BUDGET,
                    "a line within the budget was refused"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use super::*;

    #[test]
    fn kernel_cmdline_without_a_host_filter_is_the_base_boot_line() {
        assert_eq!(
            kernel_cmdline(None, None, None, false),
            "console=hvc0 ipv6.disable=1"
        );
    }

    #[test]
    fn guest_ipv6_disabled_no_v6_route() {
        let lines = [
            kernel_cmdline(None, None, None, false),
            kernel_cmdline(Some("debug"), None, None, false),
        ];
        for line in lines {
            let tokens: Vec<&str> = line.split_whitespace().collect();
            assert!(
                tokens.contains(&"ipv6.disable=1"),
                "expected an `ipv6.disable=1` boot token, got: {line}"
            );
        }
    }

    #[test]
    fn ram_token_hands_the_guest_the_booted_ram() {
        assert_eq!(
            with_ram_token(kernel_cmdline(None, None, None, false), 32768),
            "console=hvc0 ipv6.disable=1 MINIMALD_VM_RAM_MIB=32768"
        );
    }

    #[test]
    fn the_box_launcher_rides_the_boot_line_only_when_set() {
        let base = || kernel_cmdline(None, None, None, false);
        for unset in [None, Some(""), Some("  ")] {
            let unset = unset.map(OsStr::new);
            assert_eq!(with_box_launcher_token(base(), unset).unwrap(), base());
        }
        assert_eq!(
            with_box_launcher_token(base(), Some(OsStr::new("boxlaunch"))).unwrap(),
            "console=hvc0 ipv6.disable=1 MINIMALD_BOX_LAUNCHER=boxlaunch"
        );
        // The guest daemon judges the name, so one it will refuse crosses
        // as written.
        assert_eq!(
            with_box_launcher_token(base(), Some(OsStr::new(" boxlunch "))).unwrap(),
            "console=hvc0 ipv6.disable=1 MINIMALD_BOX_LAUNCHER=boxlunch"
        );
    }

    #[test]
    fn a_box_launcher_that_cannot_cross_whole_fails_the_boot() {
        let base = || kernel_cmdline(None, None, None, false);
        let split = with_box_launcher_token(base(), Some(OsStr::new("box launch"))).unwrap_err();
        assert!(
            split.to_string().contains("MINIMALD_BOX_LAUNCHER"),
            "{split}"
        );
        let full = Cow::Owned("d".repeat(BOOT_LINE_BUDGET - 3));
        let crowded = with_box_launcher_token(full, Some(OsStr::new("boxlaunch"))).unwrap_err();
        assert!(crowded.to_string().contains("no room"), "{crowded}");
        let bytes = std::os::unix::ffi::OsStrExt::from_bytes(b"box\xfflaunch");
        let unreadable = with_box_launcher_token(base(), Some(bytes)).unwrap_err();
        assert!(
            unreadable.to_string().contains("not valid Unicode"),
            "{unreadable}"
        );
    }

    #[test]
    fn ram_token_that_would_overflow_the_boot_line_is_dropped() {
        let base = "d".repeat(BOOT_LINE_BUDGET - 3);
        assert_eq!(with_ram_token(Cow::Owned(base.clone()), 32768), base);
    }

    #[test]
    fn kernel_cmdline_forwards_a_simple_filter() {
        assert_eq!(
            kernel_cmdline(Some("debug"), None, None, false),
            "console=hvc0 ipv6.disable=1 RUST_LOG=debug"
        );
    }

    #[test]
    fn kernel_cmdline_preserves_comma_separated_directives() {
        assert_eq!(
            kernel_cmdline(Some("info,russh=debug,minimald=debug"), None, None, false),
            "console=hvc0 ipv6.disable=1 RUST_LOG=info,russh=debug,minimald=debug"
        );
    }

    #[test]
    fn kernel_cmdline_skips_a_filter_containing_whitespace() {
        // The kernel would split these into separate boot tokens.
        assert_eq!(
            kernel_cmdline(Some("info, russh=debug"), None, None, false),
            "console=hvc0 ipv6.disable=1"
        );
        assert_eq!(
            kernel_cmdline(Some("info\trussh=debug"), None, None, false),
            "console=hvc0 ipv6.disable=1"
        );
    }

    #[test]
    fn kernel_cmdline_skips_an_empty_filter() {
        assert_eq!(
            kernel_cmdline(Some(""), None, None, false),
            "console=hvc0 ipv6.disable=1"
        );
    }

    #[test]
    fn kernel_cmdline_skips_an_oversized_filter() {
        let huge = "minimald=trace,".repeat(500);
        assert!(huge.len() > COMMAND_LINE_SIZE);
        assert_eq!(
            kernel_cmdline(Some(&huge), None, None, false),
            "console=hvc0 ipv6.disable=1"
        );
    }

    #[test]
    fn kernel_cmdline_forwards_the_longest_filter_that_fits_the_budget() {
        assert_eq!(
            BOOT_LINE_BUDGET + LIBKRUN_CMDLINE_RESERVE + 1,
            COMMAND_LINE_SIZE
        );
        let prefix = format!("{BASE_KERNEL_CMDLINE} {GUEST_LOG_ENV}=").len();
        let longest = "d".repeat(BOOT_LINE_BUDGET - prefix);
        let line = kernel_cmdline(Some(&longest), None, None, false);
        assert_eq!(line.len(), BOOT_LINE_BUDGET);
        assert!(line.ends_with(&longest));

        assert_eq!(
            kernel_cmdline(
                Some(&"d".repeat(BOOT_LINE_BUDGET - prefix + 1)),
                None,
                None,
                false
            ),
            "console=hvc0 ipv6.disable=1"
        );
    }

    #[test]
    fn kernel_cmdline_forwards_the_longest_filter_behind_the_widest_port_and_generation() {
        let base = kernel_cmdline(None, Some(u16::MAX), Some(u64::MAX), true);
        let prefix = format!("{base} {GUEST_LOG_ENV}=").len();
        let longest = "d".repeat(BOOT_LINE_BUDGET - prefix);
        let line = kernel_cmdline(Some(&longest), Some(u16::MAX), Some(u64::MAX), true);
        assert_eq!(line.len(), BOOT_LINE_BUDGET);
        assert!(line.starts_with(&*base) && line.ends_with(&longest));
        assert_eq!(
            kernel_cmdline(
                Some(&"d".repeat(BOOT_LINE_BUDGET - prefix + 1)),
                Some(u16::MAX),
                Some(u64::MAX),
                true
            ),
            base
        );
    }

    /// A token added to `kernel_cmdline` and not to `widest_base_len` fails here, rather than
    /// leaving the widest real base line outside what the budget proofs assume.
    #[test]
    fn widest_base_len_covers_every_base_token() {
        let widest = kernel_cmdline(None, Some(u16::MAX), Some(u64::MAX), true);
        assert!(
            widest.len() <= widest_base_len(),
            "the widest base line is {} bytes, past widest_base_len() = {}: {widest}",
            widest.len(),
            widest_base_len()
        );
    }

    /// Without the budget, `RUST_LOG` filters of 1600 to 1760 bytes panicked libkrun inside
    /// `krun_start_enter`. 1600 bytes cross and 1760 are skipped.
    #[test]
    fn kernel_cmdline_decides_the_filter_lengths_the_lab_probe_crashed_on() {
        for (port, generation) in [(None, None), (Some(u16::MAX), Some(u64::MAX))] {
            let base = kernel_cmdline(None, port, generation, false);
            let crosses = "d".repeat(1600);
            let line = kernel_cmdline(Some(&crosses), port, generation, false);
            assert!(line.ends_with(&crosses), "a 1600-byte filter was skipped");
            assert!(line.len() + LIBKRUN_CMDLINE_RESERVE < COMMAND_LINE_SIZE);
            assert_eq!(
                kernel_cmdline(Some(&"d".repeat(1760)), port, generation, false),
                base,
                "a 1760-byte filter crossed"
            );
        }
    }

    #[test]
    fn append_tokens_reports_the_length_a_dropped_line_would_have_had() {
        let tokens = vec!["A=1".to_string(), "B=22".to_string()];
        assert_eq!(
            append_tokens("base", &tokens).as_deref(),
            Ok("base A=1 B=22")
        );
        let base = "d".repeat(BOOT_LINE_BUDGET - " A=1 B=22".len());
        assert_eq!(
            append_tokens(&base, &tokens).as_deref(),
            Ok(format!("{base} A=1 B=22").as_str())
        );
        assert_eq!(
            append_tokens(&format!("{base}d"), &tokens),
            Err(BOOT_LINE_BUDGET + 1)
        );
    }

    /// Checks the bytes of the appended line, which the Kani harness
    /// `a_filter_at_the_budget_is_forwarded_or_skipped_whole` states on lengths alone.
    #[test]
    fn a_filter_at_the_budget_crosses_whole_or_not_at_all() {
        // `base + " RUST_LOG=" + v` fits iff `v.len() <= 2`; values run from
        // 1 to 8 bytes, so both outcomes are reached.
        let base = "d".repeat(BOOT_LINE_BUDGET - GUEST_LOG_ENV.len() - 4);
        for n in 1..=8 {
            let token = boot_token(GUEST_LOG_ENV, &"v".repeat(n)).unwrap();
            let want = line_len(base.len(), [token.len()]);
            match append_tokens(&base, std::slice::from_ref(&token)) {
                Ok(line) => {
                    assert!(n <= 2, "a line over the budget crossed ({n})");
                    assert_eq!(line.len(), want);
                    assert_eq!(line, format!("{base} {token}"));
                }
                Err(total) => {
                    assert!(n > 2, "a line within the budget was refused ({n})");
                    assert_eq!(total, want);
                    assert!(total > BOOT_LINE_BUDGET);
                }
            }
        }
    }

    /// Checks the bytes of the appended line, which the Kani harness
    /// `guest_env_tokens_cross_all_or_none` states on lengths alone.
    #[test]
    fn guest_env_tokens_at_the_budget_cross_all_or_none() {
        let keys = ["MINIMAL_TELEMETRY", "MINIMAL_OTEL_FILTER"];
        // Both tokens fit iff their values total at most 8 bytes; each runs
        // from 1 to 8 bytes, so both outcomes are reached.
        let base = "d".repeat(BOOT_LINE_BUDGET - keys[0].len() - keys[1].len() - 4 - 8);
        for a in 1..=8 {
            for b in 1..=8 {
                let tokens = [
                    boot_token(keys[0], &"v".repeat(a)).unwrap(),
                    boot_token(keys[1], &"w".repeat(b)).unwrap(),
                ];
                let want = line_len(base.len(), tokens.iter().map(String::len));
                match append_tokens(&base, &tokens) {
                    Ok(line) => {
                        assert!(a + b <= 8, "a line over the budget crossed ({a}, {b})");
                        assert_eq!(line.len(), want);
                        assert_eq!(line, format!("{base} {} {}", tokens[0], tokens[1]));
                    }
                    Err(total) => {
                        assert!(a + b > 8, "a line within the budget was refused ({a}, {b})");
                        assert_eq!(total, want);
                        assert!(total > BOOT_LINE_BUDGET);
                    }
                }
            }
        }
    }

    /// The alphabet is what both libkrun's `Cmdline` and the kernel's tokenizer accept in one
    /// token: printable ASCII `0x21..=0x7E` without `"`.
    #[test]
    fn boot_token_accepts_exactly_the_bytes_both_readers_agree_on() {
        for c in (0u8..=0xff).map(char::from) {
            let value = format!("a{c}z");
            let accepted = boot_token("K", &value).is_ok();
            let in_alphabet = ('\u{21}'..='\u{7e}').contains(&c) && c != '"';
            assert_eq!(accepted, in_alphabet, "{c:?} ({:#x})", u32::from(c));
            if accepted {
                assert_eq!(boot_token("K", &value).unwrap(), format!("K={value}"));
            }
        }
        boot_token("K", "").unwrap_err();
        boot_token("K", "\u{1f496}").unwrap_err();
    }

    /// Every accepted value comes back as `key=value` byte for byte, and every refusal is
    /// `token_fault`'s verdict. The `String` is checked here because it is too costly under CBMC.
    #[test]
    fn every_accepted_token_is_key_equals_value() {
        fn check(value: &str) {
            let fault = token_fault(value.as_bytes());
            match boot_token(GUEST_LOG_ENV, value) {
                Ok(token) => {
                    assert_eq!(fault, None, "{value:?}: accepted with a fault");
                    assert_eq!(token, format!("{GUEST_LOG_ENV}={value}"), "{value:?}");
                    assert_eq!(token.len(), GUEST_LOG_ENV.len() + 1 + value.len());
                    assert!(
                        token.bytes().all(|b| !b.is_ascii_whitespace() && b != 0),
                        "{value:?}: whitespace or NUL in a token"
                    );
                    assert!(
                        value.bytes().all(boot_byte),
                        "{value:?}: a byte outside the alphabet crossed"
                    );
                }
                Err(reason) => {
                    let fault =
                        fault.unwrap_or_else(|| panic!("{value:?}: refused without a fault"));
                    assert_eq!(reason, fault.reason(), "{value:?}");
                    let want = if value.is_empty() {
                        TokenFault::Empty
                    } else {
                        match value.bytes().find(|b| !boot_byte(*b)) {
                            Some(b'"') => TokenFault::Quote,
                            Some(b) if b.is_ascii_whitespace() => TokenFault::Whitespace,
                            Some(_) => TokenFault::Outside,
                            None => panic!("{value:?}: refused inside the alphabet"),
                        }
                    };
                    assert_eq!(fault, want, "{value:?}");
                }
            }
        }
        for c in (0u8..=0xff).map(char::from) {
            check(&c.to_string());
        }
        for value in [
            "",
            "debug",
            "minvmd=trace,hyper=warn",
            "a\"b",
            "a b",
            "ab\u{80}",
            "a\0",
            "\"\t",
            "\t\"",
            "\u{e9}\"",
            "\"\u{e9}",
            "\u{7f}",
            "\u{1f496}",
            "ok then",
            "~!#$%&'()*+,-./:;<=>?@[\\]^_`{|}",
        ] {
            check(value);
        }
        assert_eq!(TokenFault::Empty.reason(), "value is empty");
        assert!(
            TokenFault::Quote
                .reason()
                .starts_with("value contains a double quote")
        );
        assert!(
            TokenFault::Whitespace
                .reason()
                .starts_with("value contains whitespace")
        );
        assert!(
            TokenFault::Outside
                .reason()
                .starts_with("value contains a byte outside printable ASCII")
        );
    }

    /// A port of the kernel's `next_arg` (`lib/cmdline.c`). Every token the writer accepts comes
    /// back from it unchanged.
    #[test]
    fn the_kernel_tokenizer_returns_every_accepted_token_unchanged() {
        fn next_arg(line: &str) -> Vec<String> {
            let mut out = Vec::new();
            let mut cur = String::new();
            let mut in_quote = false;
            for c in line.chars() {
                if c == '"' {
                    in_quote = !in_quote;
                }
                if c.is_ascii_whitespace() && !in_quote {
                    if !cur.is_empty() {
                        out.push(std::mem::take(&mut cur));
                    }
                } else {
                    cur.push(c);
                }
            }
            if !cur.is_empty() {
                out.push(cur);
            }
            out.into_iter()
                .map(|t| {
                    let unquoted = t.split_once('=').and_then(|(k, v)| {
                        let inner = v.strip_prefix('"')?.strip_suffix('"')?;
                        Some(format!("{k}={inner}"))
                    });
                    unquoted.unwrap_or(t)
                })
                .collect()
        }

        let tokens: Vec<String> = [
            ("RUST_LOG", "info,russh=debug,minimald=debug"),
            ("MINIMAL_OTEL_FILTER", "warn,minimald[exec{cmd='x'}]=trace"),
            (
                "TRACEPARENT",
                "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
            ),
            ("K", "a=b=c\\'~!#$%&()*+,-./:;<>?@[]^_`{|}"),
        ]
        .into_iter()
        .map(|(k, v)| boot_token(k, v).unwrap())
        .collect();
        let line = with_guest_env(Cow::Borrowed(BASE_KERNEL_CMDLINE), &tokens);
        let mut expected: Vec<String> =
            BASE_KERNEL_CMDLINE.split(' ').map(str::to_string).collect();
        expected.extend(tokens.iter().cloned());
        assert_eq!(next_arg(&line), expected);

        assert_eq!(
            next_arg("A=x\" B=1 C=2").len(),
            1,
            "a quote merges every later token"
        );
        assert_eq!(next_arg("A=\"x\""), ["A=x"], "a quote pair is stripped");
        assert_eq!(next_arg("A=x y").len(), 2, "a space splits the value");
    }

    /// A non-ASCII char or a C0 control would panic libkrun, and a `"` would make the kernel merge
    /// later tokens, so such a filter is skipped.
    #[test]
    fn kernel_cmdline_skips_a_filter_outside_the_boot_alphabet() {
        for bad in [
            "info\"",
            "\"info\"",
            "x\u{e0}info",
            "info\u{a0}debug",
            "info\u{1b}[0m",
            "info\u{1}",
        ] {
            assert_eq!(
                kernel_cmdline(Some(bad), None, None, false),
                BASE_KERNEL_CMDLINE,
                "{bad:?}"
            );
        }
    }

    /// libkrun appends its own tokens and panics past 2048 bytes, so a line that fits the kernel's
    /// buffer alone is not enough. A 2000-`d` filter makes a 2037-byte line.
    #[test]
    fn the_boot_line_leaves_room_for_the_suffix_libkrun_appends() {
        assert_eq!(
            kernel_cmdline(Some(&"d".repeat(2000)), None, None, false),
            BASE_KERNEL_CMDLINE
        );
        let tokens = vec![format!("MINIMAL_OTEL_FILTER={}", "d".repeat(1990))];
        assert_eq!(
            with_guest_env(Cow::Borrowed(BASE_KERNEL_CMDLINE), &tokens),
            BASE_KERNEL_CMDLINE
        );
    }

    #[test]
    fn node_port_assigned_on_host_and_handed_to_daemon() {
        let handed = "console=hvc0 ipv6.disable=1 MINIMALD_HOSTNAME_PROXY_PORT=7654";
        assert_eq!(kernel_cmdline(None, Some(7654), None, false), handed);
        assert!(
            !handed.contains("MINIMALD_ZONE_ANSWERER_PORT"),
            "the boot line must not carry a zone-answerer port: {handed}"
        );

        assert_eq!(
            kernel_cmdline(Some("debug"), Some(7654), None, false),
            "console=hvc0 ipv6.disable=1 MINIMALD_HOSTNAME_PROXY_PORT=7654 RUST_LOG=debug"
        );

        let port_only = kernel_cmdline(None, Some(7654), None, false);
        let oversized = "d".repeat(COMMAND_LINE_SIZE - port_only.len() - GUEST_LOG_ENV.len() - 1);
        assert_eq!(
            kernel_cmdline(Some(&oversized), Some(7654), None, false),
            port_only,
            "an oversized filter is skipped; the handed port still boots"
        );

        assert_eq!(node_proxy_port_from_raw(None).unwrap(), None);
        assert_eq!(node_proxy_port_from_raw(Some("7654")).unwrap(), Some(7654));
        let garbage = node_proxy_port_from_raw(Some("no-port-here"))
            .unwrap_err()
            .to_string();
        assert!(
            garbage.contains(NODE_PROXY_PORT_ENV) && garbage.contains("no-port-here"),
            "an undecodable value names the variable and the value, got: {garbage}"
        );
    }

    #[test]
    fn the_publish_generation_rides_the_boot_line_beside_the_port() {
        assert_eq!(
            kernel_cmdline(Some("debug"), Some(7654), Some(42), false),
            "console=hvc0 ipv6.disable=1 MINIMALD_HOSTNAME_PROXY_PORT=7654 \
             MINIMALD_PUBLISH_GENERATION=42 RUST_LOG=debug"
        );
        assert_eq!(publish_generation_from_raw(None).unwrap(), None);
        assert_eq!(publish_generation_from_raw(Some("42")).unwrap(), Some(42));
        let garbage = publish_generation_from_raw(Some("not-a-generation"))
            .unwrap_err()
            .to_string();
        assert!(
            garbage.contains(PUBLISH_GENERATION_ENV) && garbage.contains("not-a-generation"),
            "an undecodable value names the variable and the value, got: {garbage}"
        );
    }

    #[test]
    fn the_egress_opt_out_rides_the_boot_line_only_when_set() {
        assert_eq!(
            kernel_cmdline(None, None, None, false),
            "console=hvc0 ipv6.disable=1"
        );
        assert_eq!(
            kernel_cmdline(None, None, None, true),
            "console=hvc0 ipv6.disable=1 MINIMALD_EGRESS_DENY_ALL_OPT_OUT=1"
        );
        assert_eq!(
            kernel_cmdline(Some("debug"), Some(7654), Some(42), true),
            "console=hvc0 ipv6.disable=1 MINIMALD_HOSTNAME_PROXY_PORT=7654 \
             MINIMALD_PUBLISH_GENERATION=42 MINIMALD_EGRESS_DENY_ALL_OPT_OUT=1 RUST_LOG=debug"
        );
    }

    #[test]
    fn guest_env_tokens_follow_the_log_filter() {
        let tokens = vec![
            "MINIMAL_TELEMETRY=1".to_string(),
            "MINIMAL_OTEL_FILTER=info,minimald::net=debug".to_string(),
        ];
        assert_eq!(
            with_guest_env(kernel_cmdline(Some("info"), None, None, false), &tokens),
            format!(
                "{} MINIMAL_TELEMETRY=1 MINIMAL_OTEL_FILTER=info,minimald::net=debug",
                kernel_cmdline(Some("info"), None, None, false)
            )
        );
    }

    /// The logged boot line names each telemetry token by its key and shows none of their values.
    #[test]
    fn the_logged_boot_line_shows_telemetry_keys_not_values() {
        let tokens = [
            "MINIMAL_TELEMETRY=1".to_string(),
            "MINIMAL_OTEL_FILTER=warn,minimald=debug".to_string(),
            "MINIMAL_OTEL_TRACES_EXPORTER=none".to_string(),
            "TRACEPARENT=00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01".to_string(),
        ];
        let base = kernel_cmdline(Some("info"), None, None, false);
        let line = with_guest_env(base.clone(), &tokens);
        let logged = loggable_boot_line(&line, &tokens);
        assert!(logged.starts_with(base.as_ref()), "{logged}");
        for key in [
            "MINIMAL_TELEMETRY=…",
            "MINIMAL_OTEL_FILTER=…",
            "MINIMAL_OTEL_TRACES_EXPORTER=…",
            "TRACEPARENT=…",
        ] {
            assert!(logged.contains(key), "{key} missing from {logged}");
        }
        for token in &tokens {
            assert!(
                !logged.contains(token.as_str()),
                "{token} logged in {logged}"
            );
        }
        for value in ["minimald=debug", "0af7651916cd43dd8448eb211c80319c"] {
            assert!(!logged.contains(value), "{value} logged in {logged}");
        }
        assert_eq!(loggable_boot_line(&base, &[]), base.as_ref());
    }

    /// The boot line composed from a host environment holding every telemetry setting adds only
    /// allowlisted keys and carries no endpoint, header or credential. With telemetry off the line
    /// is byte for byte the line composed with no telemetry environment.
    #[test]
    fn the_boot_line_carries_only_allowlisted_settings_and_off_is_byte_identical() {
        const ALLOWED: &[&str] = &[
            "MINIMAL_TELEMETRY",
            "MINIMAL_OTEL_SPOOL",
            "MINIMAL_OTEL_FILTER",
            "MINIMAL_OTEL_TRACES_EXPORTER",
            "MINIMAL_OTEL_LOGS_EXPORTER",
            "MINIMAL_OTEL_FORWARD",
            "TRACEPARENT",
        ];
        const TP: &str = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";
        let vars: &[(&str, &str)] = &[
            ("MINIMAL_TELEMETRY", "1"),
            ("MINIMAL_OTEL_SPOOL", "0"),
            ("MINIMAL_OTEL_FILTER", "info,minimald=debug"),
            ("MINIMAL_OTEL_LOGS_EXPORTER", "none"),
            (
                "MINIMAL_OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
                "https://u:s3cr3tPW@collector.example:4318/v1/traces",
            ),
            ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://10.77.0.1:4318"),
            ("MINIMAL_OTEL_EXPORTER_OTLP_HEADERS", "x-key=s3cr3tKEY1"),
            (
                "OTEL_EXPORTER_OTLP_HEADERS",
                "authorization=Bearer%20s3cr3tTOK",
            ),
            ("OTEL_EXPORTER_OTLP_CERTIFICATE", "/etc/ssl/collector.pem"),
            ("OTEL_RESOURCE_ATTRIBUTES", "team=x"),
            ("OTEL_SERVICE_NAME", "renamed"),
        ];
        let get = |k: &str| {
            vars.iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| (*v).to_owned())
        };
        let base = kernel_cmdline(Some("info"), Some(7654), Some(42), false);

        let tokens = crate::telemetry::guest_env(get, true, Some(7353), Some(TP));
        let on = with_guest_env(base.clone(), &tokens);
        let added = on
            .strip_prefix(base.as_ref())
            .unwrap_or_else(|| panic!("the base line is kept as it was: {on}"));
        let keys: Vec<&str> = added
            .split_whitespace()
            .map(|w| w.split_once('=').map_or(w, |(k, _)| k))
            .collect();
        for key in &keys {
            assert!(ALLOWED.contains(key), "{key} is not allowlisted: {on}");
        }
        for wanted in ["MINIMAL_TELEMETRY", "MINIMAL_OTEL_FORWARD", "TRACEPARENT"] {
            assert!(keys.contains(&wanted), "{wanted} missing: {on}");
        }
        for leak in [
            "ENDPOINT",
            "HEADERS",
            "CERTIFICATE",
            "RESOURCE",
            "SERVICE_NAME",
            "s3cr3t",
            "10.77.0.1",
            "collector.example",
            "x-key",
            "/etc/ssl",
            "team=x",
            "renamed",
        ] {
            assert!(!on.contains(leak), "{leak} reached the boot line: {on}");
        }

        let none = |_: &str| None;
        for off in [
            crate::telemetry::guest_env(get, false, Some(7353), Some(TP)),
            crate::telemetry::guest_env(none, false, Some(7353), Some(TP)),
            crate::telemetry::guest_env(none, false, None, None),
        ] {
            assert_eq!(
                with_guest_env(base.clone(), &off).as_bytes(),
                base.as_bytes(),
                "telemetry off changed the boot line"
            );
        }
    }

    #[test]
    fn no_guest_env_leaves_the_boot_line_byte_identical() {
        assert_eq!(
            with_guest_env(kernel_cmdline(None, None, None, false), &[]),
            kernel_cmdline(None, None, None, false)
        );
    }

    #[test]
    fn guest_env_that_would_overflow_the_boot_line_is_dropped_whole() {
        let big = vec![
            "MINIMAL_TELEMETRY=1".to_string(),
            format!("MINIMAL_OTEL_FILTER=info,{}=debug", "h".repeat(2100)),
        ];
        assert_eq!(
            with_guest_env(kernel_cmdline(None, None, None, false), &big),
            kernel_cmdline(None, None, None, false)
        );

        let base = kernel_cmdline(None, None, None, false);
        let fill = |len: usize| {
            vec![
                "MINIMAL_TELEMETRY=1".to_string(),
                format!("MINIMAL_OTEL_FILTER={}", "d".repeat(len)),
            ]
        };
        let room =
            BOOT_LINE_BUDGET - base.len() - " MINIMAL_TELEMETRY=1 MINIMAL_OTEL_FILTER=".len();
        assert_eq!(
            with_guest_env(base.clone(), &fill(room)).len(),
            BOOT_LINE_BUDGET
        );
        assert_eq!(with_guest_env(base.clone(), &fill(room + 1)), base);
    }

    #[test]
    fn vm_config_stores_fields() {
        let cfg = VmConfig::new(
            2,
            512,
            PathBuf::from("/boot/Image.gz"),
            PathBuf::from("/var/lib/rootfs.img"),
            PathBuf::from("/var/lib/initramfs.cpio"),
        );
        assert_eq!(cfg.num_vcpus, 2);
        assert_eq!(cfg.ram_mib, 512);
        assert_eq!(cfg.kernel_path, PathBuf::from("/boot/Image.gz"));
        assert_eq!(cfg.rootfs_path, PathBuf::from("/var/lib/rootfs.img"));
        assert_eq!(cfg.initramfs, PathBuf::from("/var/lib/initramfs.cpio"));
    }

    #[test]
    fn network_mode_defaults_to_host_net() {
        let cfg = VmConfig::new(
            1,
            256,
            PathBuf::from("/k"),
            PathBuf::from("/r"),
            PathBuf::from("/i"),
        );
        assert_eq!(cfg.network_mode, NetworkMode::HostNet);
    }

    #[test]
    fn with_network_mode_overrides_default() {
        let cfg = VmConfig::new(
            1,
            256,
            PathBuf::from("/k"),
            PathBuf::from("/r"),
            PathBuf::from("/i"),
        )
        .with_network_mode(NetworkMode::OwnIp);
        assert_eq!(cfg.network_mode, NetworkMode::OwnIp);
        assert!(cfg.is_own_ip());
    }

    #[test]
    fn host_net_and_no_net_are_not_own_ip() {
        let base = VmConfig::new(
            1,
            256,
            PathBuf::from("/k"),
            PathBuf::from("/r"),
            PathBuf::from("/i"),
        );
        assert!(
            !base
                .clone()
                .with_network_mode(NetworkMode::HostNet)
                .is_own_ip()
        );
        assert!(!base.with_network_mode(NetworkMode::NoNet).is_own_ip());
    }

    #[test]
    fn tap_name_is_deterministic_and_within_ifnamsiz() {
        assert_eq!(VmConfig::tap_name(2), "vmtap2");
        assert_eq!(VmConfig::tap_name(3), "vmtap3");
        assert_ne!(VmConfig::tap_name(2), VmConfig::tap_name(3));
        // IFNAMSIZ is 16, 15 usable chars.
        assert!(VmConfig::tap_name(u32::MAX).len() < 16);
    }

    #[test]
    fn vm_egress_defaults_to_none_and_round_trips() {
        let cfg = VmConfig::new(
            1,
            256,
            PathBuf::from("/k"),
            PathBuf::from("/r"),
            PathBuf::from("/i"),
        );
        assert!(cfg.vm_egress.is_none());
        let cfg = cfg.with_vm_egress(EgressPolicy::default());
        assert!(cfg.vm_egress.is_some());
    }

    #[test]
    fn vm_egress_is_rejected_on_dm2() {
        let cfg = VmConfig::new(
            1,
            256,
            PathBuf::from("/k"),
            PathBuf::from("/r"),
            PathBuf::from("/i"),
        )
        .with_vm_egress(EgressPolicy::default());
        let err = cfg.validate_for(DeploymentMode::Dm2).unwrap_err();
        assert!(
            matches!(
                err,
                VmError::Configuration {
                    what: "vm_egress",
                    ..
                }
            ),
            "expected a typed configuration error, got {err:?}"
        );
    }

    #[test]
    fn vm_egress_is_rejected_on_dm5() {
        let cfg = VmConfig::new(
            1,
            256,
            PathBuf::from("/k"),
            PathBuf::from("/r"),
            PathBuf::from("/i"),
        )
        .with_vm_egress(EgressPolicy::default());
        let err = cfg.validate_for(DeploymentMode::Dm5).unwrap_err();
        assert!(
            matches!(
                err,
                VmError::Configuration {
                    what: "vm_egress",
                    ..
                }
            ),
            "expected a typed configuration error, got {err:?}"
        );
    }

    #[test]
    fn vm_egress_is_accepted_on_vm_deployment_models() {
        let cfg = VmConfig::new(
            1,
            256,
            PathBuf::from("/k"),
            PathBuf::from("/r"),
            PathBuf::from("/i"),
        )
        .with_vm_egress(EgressPolicy::default());
        assert!(cfg.validate_for(DeploymentMode::Dm1).is_ok());
        assert!(cfg.validate_for(DeploymentMode::Dm3).is_ok());
        assert!(cfg.validate_for(DeploymentMode::Dm4).is_ok());
    }

    #[test]
    fn vm_egress_with_invalid_cidr_is_rejected_on_vm_deployment_models() {
        let cfg = VmConfig::new(
            1,
            256,
            PathBuf::from("/k"),
            PathBuf::from("/r"),
            PathBuf::from("/i"),
        )
        .with_vm_egress(EgressPolicy {
            allow_subnets: Some(vec!["10.0.0.0/8".into(), "not-a-cidr".into()]),
            ..EgressPolicy::default()
        });
        for mode in [
            DeploymentMode::Dm1,
            DeploymentMode::Dm3,
            DeploymentMode::Dm4,
        ] {
            let err = cfg.validate_for(mode).unwrap_err();
            assert!(
                matches!(&err, VmError::InvalidEgressSubnet { cidr } if cidr == "not-a-cidr"),
                "expected an invalid-egress-subnet error, got {err:?}"
            );
        }
    }

    #[test]
    fn vm_egress_with_valid_cidrs_is_accepted_on_vm_deployment_models() {
        let cfg = VmConfig::new(
            1,
            256,
            PathBuf::from("/k"),
            PathBuf::from("/r"),
            PathBuf::from("/i"),
        )
        .with_vm_egress(EgressPolicy {
            allow_subnets: Some(vec!["10.0.0.0/8".into(), "fd00::/8".into()]),
            ..EgressPolicy::default()
        });
        assert!(cfg.validate_for(DeploymentMode::Dm1).is_ok());
        assert!(cfg.validate_for(DeploymentMode::Dm3).is_ok());
        assert!(cfg.validate_for(DeploymentMode::Dm4).is_ok());
    }

    #[test]
    fn vm_egress_with_invalid_cidr_still_rejected_first_by_mode_on_dm2() {
        // The mode rejection fires before the CIDR check.
        let cfg = VmConfig::new(
            1,
            256,
            PathBuf::from("/k"),
            PathBuf::from("/r"),
            PathBuf::from("/i"),
        )
        .with_vm_egress(EgressPolicy {
            allow_subnets: Some(vec!["not-a-cidr".into()]),
            ..EgressPolicy::default()
        });
        let err = cfg.validate_for(DeploymentMode::Dm2).unwrap_err();
        assert!(
            matches!(
                err,
                VmError::Configuration {
                    what: "vm_egress",
                    ..
                }
            ),
            "expected a mode configuration error, got {err:?}"
        );
    }

    #[test]
    fn absent_vm_egress_is_valid_on_dm2() {
        let cfg = VmConfig::new(
            1,
            256,
            PathBuf::from("/k"),
            PathBuf::from("/r"),
            PathBuf::from("/i"),
        );
        assert!(cfg.validate_for(DeploymentMode::Dm2).is_ok());
    }

    #[test]
    fn vm_config_clone() {
        let cfg = VmConfig::new(
            1,
            256,
            PathBuf::from("/k"),
            PathBuf::from("/r"),
            PathBuf::from("/i"),
        );
        let cfg2 = cfg.clone();
        assert_eq!(cfg.num_vcpus, cfg2.num_vcpus);
        assert_eq!(cfg.ram_mib, cfg2.ram_mib);
        assert_eq!(cfg.initramfs, cfg2.initramfs);
    }
}
