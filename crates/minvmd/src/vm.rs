//! VM configuration builder.
//!
//! [`VmConfig`] collects the parameters needed to configure a libkrun context
//! (vcpus, RAM, kernel, initramfs, root disk, network mode). The network mode
//! selects how the VM attaches to the per-host gvproxy switch supervised by
//! [`crate::net`] (R1.4, R1.5).

use std::borrow::Cow;
use std::path::PathBuf;

use minimald_rpc::{EgressPolicy, NetworkMode};

use crate::error::VmError;

/// Environment variable selecting the data volume's `sync_mode` (spec R1.9).
/// Accepts `none` / `relaxed` / `full` (case-insensitive), the legacy booleans
/// `false` → none and `true` → relaxed, or the raw libkrun codes `0` / `1` / `2`.
/// Defaults to `relaxed` — libkrun's recommended mode: it honours flush but, on
/// macOS, skips the drive-level sync, bounding the crash data-loss window
/// without the throughput cost of full sync.
pub const DISK_SYNC_ENV: &str = "MINVMD_DISK_SYNC";

/// Host environment variable forwarded to the guest over the kernel command
/// line, so the guest daemon's log filter can be set from the host. Skipped
/// when it cannot survive the boot line, and it must never carry a secret —
/// see `kernel_cmdline` for both.
pub const GUEST_LOG_ENV: &str = "RUST_LOG";

/// The environment variable the supervisor (`cmd/run`) hands the VMM child
/// the node's proxy port in. The child is a separate process, so the env is
/// the transport — the same vector the marker-socket path rides — and the
/// backend appends the value to the kernel command line for the guest to
/// read (see `HOSTNAME_PROXY_PORT_TOKEN`).
pub(crate) const NODE_PROXY_PORT_ENV: &str = "MINVMD_NODE_PROXY_PORT";

/// The boot token the node's hostname-proxy port rides to the guest on. The
/// kernel starts `/init` with an empty environment, so the boot line is the
/// only vector: unrecognized `KEY=VALUE` tokens reach init as env vars (the
/// same vector `RUST_LOG` rides), and the guest daemon binds the port as
/// handed (NET-025).
const HOSTNAME_PROXY_PORT_TOKEN: &str = "MINIMALD_HOSTNAME_PROXY_PORT";

/// The environment variable the supervisor hands the VMM child this boot's
/// publish generation in (T93), beside [`NODE_PROXY_PORT_ENV`] and by the
/// same transport: a token the supervisor draws fresh for every boot it
/// spawns, so a publish report can be told apart from a killed boot's even
/// when both boots were handed the same port.
pub(crate) const PUBLISH_GENERATION_ENV: &str = "MINVMD_PUBLISH_GENERATION";

/// The boot token the publish generation rides to the guest on, beside the
/// port's token: the guest daemon echoes it in every publish report.
/// Mirrors minimald's `HANDED_PUBLISH_GENERATION_TOKEN` — keep the two in
/// step.
const PUBLISH_GENERATION_TOKEN: &str = "MINIMALD_PUBLISH_GENERATION";

/// The environment variable the operator sets to opt the VM out of the
/// deny-all egress default (NET-077). Read twice: by the supervisor, whose
/// host-side registry compiles an undeclared box's row by it, and by the VMM
/// child, which writes it onto the kernel command line for the guest daemon
/// to read (see `EGRESS_DENY_ALL_OPT_OUT_TOKEN`), so the gate on each side of
/// the escape boundary keeps the same default. Inherited through the process
/// tree like [`OWN_IP_ENV`]: the operator sets it in the environment that
/// starts `minvmd run`/`boot`, and the supervisor hands it to the VMM child
/// by inheritance.
pub(crate) const EGRESS_DENY_ALL_OPT_OUT_ENV: &str = "MINVMD_EGRESS_DENY_ALL_OPT_OUT";

/// The boot token the egress opt-out rides to the guest on, beside the port's
/// token: the guest daemon runs the same egress default its host was started
/// with. Mirrors minimald's `HANDED_EGRESS_DENY_ALL_OPT_OUT_TOKEN` — keep the
/// two in step.
const EGRESS_DENY_ALL_OPT_OUT_TOKEN: &str = "MINIMALD_EGRESS_DENY_ALL_OPT_OUT";

/// Kernel command line every microVM boots with: the console the guest's
/// stdout/stderr reaches the host boot log through, and IPv6 disabled (the v1
/// network posture is IPv4-only — design §4.2 keeps IPv6 ULA dual-stack as a
/// later additive, which retires the parameter when it lands). `ipv6.disable=1`
/// is the `ipv6` module's `disable` parameter (`net/ipv6/af_inet6.c`); the
/// kernel parses it for built-in and loadable alike, and `inet6_init` returns
/// before registering anything, so the guest's IPv6 stack never comes up: no
/// interface configures an IPv6 address and the route table never gains an
/// IPv6 entry, loopback included — nothing inside the escape boundary gets a
/// v6 family to ride or for an egress verdict to decide. That is the inside
/// half of the posture only: a guest kernel the attacker holds can be rebuilt
/// with it, so the rule that survives an escape is the host-side egress gate
/// dropping every foreign-family frame; this parameter removes the v6 family
/// from inside the boundary, the gate is what enforces it. `kernel_cmdline`
/// extends the line; nothing else in it is optional.
const BASE_KERNEL_CMDLINE: &str = "console=hvc0 ipv6.disable=1";

/// The kernel's `COMMAND_LINE_SIZE` — the buffer the boot line (including its
/// NUL terminator) must fit in. 2048 on both arm64 and x86_64, the two
/// architectures libkrun boots.
const COMMAND_LINE_SIZE: usize = 2048;

<<<<<<< HEAD
=======
/// Bytes libkrun appends to the line minvmd hands `krun_set_kernel` before
/// the guest kernel sees it, so [`BOOT_LINE_BUDGET`] keeps the whole line
/// inside [`COMMAND_LINE_SIZE`]. minvmd is not the boot line's only writer.
///
/// libkrun v1.19.8 (c4d283c2, `vendor/libkrun/libkrun.lock`) composes the
/// line as minvmd's string, then `krun_env`, then `tsi_hijack`, then an
/// epilog, each `insert_str` preceded by one space and checked against
/// `CMDLINE_MAX_SIZE` by an `unwrap` that panics inside `krun_start_enter`
/// (`src/vmm/src/builder.rs:599-610` and `:1087-1110`,
/// `src/kernel/src/cmdline/mod.rs:94-100`: `len + more + space < capacity`).
/// For the context minvmd builds (no `krun_set_exec`, `_workdir`, `_root`,
/// `_rlimits` or `_env`; vsock ports and no virtio-net device, so TSI is
/// implicit; no DHCP) that is:
///
/// - `krun_env`, `" {} {} {} {} {}"` of five empty parts
///   (`src/libkrun/src/lib.rs:2986-2993`): 5 bytes, 6 with its separator;
/// - `tsi_hijack` (`builder.rs:1090`): 11 bytes;
/// - the epilog `" -- "` with no args (`lib.rs:2994`, `builder.rs:1110`):
///   5 bytes;
///
/// 22 bytes on aarch64, whose `CMDLINE_MAX_SIZE` is 2048
/// (`src/arch/src/aarch64/layout.rs:63`). On x86_64 libkrun's capacity is
/// 64 KiB (`src/arch/src/x86_64/layout.rs:16`), so nothing panics, but it
/// also inserts one ` virtio_mmio.device=4K@0x........:NN` per device
/// (`src/vmm/src/device_manager/kvm/mmio.rs:178-181`, up to 36 bytes; this
/// boot registers balloon, rng, console, root disk, data disk and vsock)
/// before the epilog, and the guest kernel then truncates at its own
/// 2048-byte `COMMAND_LINE_SIZE`, which would cut those device tokens:
/// 22 + 6 × 36 = 238 bytes. 256 covers the boot as written with 18 bytes of
/// slack; a seventh device (274) would need the reserve raised, not the slack.
const LIBKRUN_CMDLINE_RESERVE: usize = 256;

/// The most bytes minvmd's own part of the boot line may hold:
/// [`COMMAND_LINE_SIZE`] less the NUL terminator and less
/// [`LIBKRUN_CMDLINE_RESERVE`].
const BOOT_LINE_BUDGET: usize = COMMAND_LINE_SIZE - 1 - LIBKRUN_CMDLINE_RESERVE;

>>>>>>> 859e3c6 (build: bump the pkgs pin to 092c3bce and the vendored libkrun to v1.19.8 (#4096))
/// Environment variable toggling `direct_io` (bypass the host page cache) on the
/// data volume (spec R1.9). Accepts `true` / `1` (any other value is false).
/// Defaults to `false`, correct for guest ext4 (the guest journal and page cache
/// interact poorly with host `O_DIRECT`).
pub const DISK_DIRECT_IO_ENV: &str = "MINVMD_DISK_DIRECT_IO";

/// Which of the spec's deployment models (DM1–DM5) a minvmd host runs under.
///
/// minvmd manages libkrun VMs, which only exist on DM1/DM3/DM4; DM2 is native
/// Linux with no VM boundary. The distinction matters for VM-wide egress
/// (R2.5): a `vm_egress` policy is meaningful only where a VM exists, and is a
/// configuration error on DM2 (see [`VmConfig::validate_for`]).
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

/// Configuration parameters for a single microVM.
///
/// Build with [`VmConfig::new`] and apply to a libkrun
/// [`Context`][crate::krun::Context] with [`VmConfig::apply`]. The network mode
/// defaults to [`NetworkMode::HostNet`]; override it with
/// [`VmConfig::with_network_mode`].
#[derive(Debug, Clone)]
pub struct VmConfig {
    /// Number of virtual CPUs.
    pub num_vcpus: u8,
    /// RAM in mebibytes.
    pub ram_mib: u32,
    /// Kernel image path.
    pub kernel_path: PathBuf,
    /// Path to the read-only ext4 root disk image (loaded via `krun_add_disk2`
    /// as `/dev/vda`). The initramfs `/init` (minimald) mounts + chroots into it.
    pub rootfs_path: PathBuf,
    /// Initramfs image the kernel boots: it unpacks into a RAM root and runs its
    /// `/init` (minimald as pid-1), instead of booting a block-device root. This
    /// is how minimald is shipped as pid-1 without baking it into the rootfs.
    pub initramfs: PathBuf,
    /// How this VM attaches to the per-host gvproxy switch (R1.5). Defaults to
    /// [`NetworkMode::HostNet`]; an `OwnIp` VM is wired to the switch as a
    /// client via the per-PTask vsock shuttle.
    pub network_mode: NetworkMode,
    /// VM-wide egress policy applied to all traffic from this VM, regardless of
    /// per-PTask mode (R2.5). Only meaningful on a deployment model with a VM
    /// boundary (DM1/DM3/DM4); rejected on DM2 by [`VmConfig::validate_for`].
    /// `None` means no VM-wide egress restriction.
    pub vm_egress: Option<EgressPolicy>,
    /// Path to the per-VM writable data volume image, attached as `/dev/vdb`
    /// via `krun_add_disk3` (spec R1.4). `None` means no data volume is attached
    /// (legacy tmpfs-only boot). Provision the image with
    /// [`crate::volume::ensure_sparse_raw`] before setting this.
    pub data_volume_path: Option<PathBuf>,
}

impl VmConfig {
    /// Construct a new `VmConfig`.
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

    /// Set the VM network mode (R1.5), consuming and returning `self`.
    #[must_use]
    pub fn with_network_mode(mut self, network_mode: NetworkMode) -> Self {
        self.network_mode = network_mode;
        self
    }

    /// Attach a per-VM writable data volume image as `/dev/vdb` (spec R1.4),
    /// consuming and returning `self`. The image must already be provisioned
    /// (see [`crate::volume::ensure_sparse_raw`]).
    #[must_use]
    pub fn with_data_volume(mut self, data_volume_path: PathBuf) -> Self {
        self.data_volume_path = Some(data_volume_path);
        self
    }

    /// Set the VM-wide egress policy (R2.5), consuming and returning `self`.
    #[must_use]
    pub fn with_vm_egress(mut self, vm_egress: EgressPolicy) -> Self {
        self.vm_egress = Some(vm_egress);
        self
    }

    /// Validates this config against the active deployment model (R2.5).
    ///
    /// `vm_egress` is VM-wide egress, meaningful only where a VM boundary exists
    /// (DM1/DM3/DM4). On DM2 (native Linux, minimald on the host with no VM) it
    /// has nothing to apply to and collapses to per-PTask egress (UC3), so a
    /// `vm_egress` set on DM2 is a configuration error rather than a silent
    /// no-op. [`DeploymentMode::Dm5`] does not by itself encode an underlying
    /// model, so it may resolve to DM2 (no VM boundary); `vm_egress` is rejected
    /// there too — fail closed rather than silently accept a policy that might
    /// have nothing to enforce it — until the underlying model is resolved.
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
            // vm_egress is accepted for this mode (a VM boundary exists); validate
            // that each allow_subnets entry is a syntactically valid CIDR prefix,
            // mirroring the per-PTask egress check in
            // `sessions::Record::validate_policy`, so a misconfigured subnet is
            // named here rather than failing opaquely when #553's enforcement
            // layer parses it.
            if let Some(bad) = vm_egress.first_invalid_subnet() {
                return Err(VmError::InvalidEgressSubnet {
                    cidr: bad.to_owned(),
                });
            }
        }
        Ok(())
    }

    /// Whether this VM joins the per-host gvproxy switch as an own-IP client.
    ///
    /// Only an [`NetworkMode::OwnIp`] VM provisions a tap + relay; `HostNet` and
    /// `NoNet` never attach to the switch (R1.5).
    #[must_use]
    pub fn is_own_ip(&self) -> bool {
        matches!(self.network_mode, NetworkMode::OwnIp)
    }

    /// The tap interface name this VM's own-IP PTask is bridged onto, derived
    /// from `index` so each PTask on a host gets a distinct, deterministic name.
    ///
    /// The name fits the kernel's 15-char `IFNAMSIZ` limit for any `u32` index.
    #[must_use]
    pub fn tap_name(index: u32) -> String {
        format!("vmtap{index}")
    }

    /// Apply this configuration to an existing libkrun [`Context`][crate::krun::Context].
    ///
    /// Configures vcpus, RAM, kernel + initramfs, the ext4 root disk, and the
    /// host UDS↔vsock bridge for minimald (R3.1).
    #[cfg(minvmd_libkrun)]
    pub fn apply(&self, ctx: &mut crate::krun::Context) -> Result<(), crate::error::VmError> {
        ctx.set_vm_config(self.num_vcpus, self.ram_mib)?;

        // Initramfs boot: the kernel unpacks the initramfs into a RAM root and
        // runs its `/init` (no `root=`/`init=` cmdline). minimald-as-/init mounts
        // devtmpfs itself, then mounts the rootfs disk below and chroots into it.
        //
        // The boot line also carries the host's RUST_LOG and the supervisor's
        // node proxy port to the guest daemon as environment variables: the
        // kernel command line is the only vector, since the guest `/init` is
        // minimald itself and the kernel starts it with an empty environment
        // (see `kernel_cmdline`). Bound to a local so the &str handed to
        // `set_kernel` outlives the call.
        let rust_log = std::env::var(GUEST_LOG_ENV).ok();
        let node_proxy_port = node_proxy_port_from_env()?;
        let publish_generation = publish_generation_from_env()?;
        let egress_deny_all_opt_out = egress_deny_all_opt_out_from_env();
        let cmdline = kernel_cmdline(
            rust_log.as_deref(),
            node_proxy_port,
            publish_generation,
            egress_deny_all_opt_out,
        );
        // The boot line at info, not debug: the kernel echoes it back as
        // `Kernel command line: …` only once its console is up, and this is
        // the one line that says what the guest was told to boot with — a
        // missing or mistyped parameter (`ipv6.disable=1` among them) is
        // diagnosable from the host before the guest says anything.
        tracing::info!(cmdline = %cmdline, "composed the guest boot line");
        ctx.set_kernel(
            &self.kernel_path,
            crate::image::kernel_format(),
            Some(&self.initramfs),
            Some(cmdline.as_ref()),
        )?;
        // Attach the rootfs as a block device (/dev/vda) for the initramfs
        // `/init` to mount + chroot into; the kernel root is the initramfs.
        ctx.add_disk(
            "root",
            &self.rootfs_path,
            crate::krun::DiskFormat::Raw,
            true,
        )?;
        // Attach the per-VM writable data volume as /dev/vdb (spec R1.4). Disks
        // are enumerated vd{a,b,…} in registration order, so this follows the
        // read-only root. The sync/cache posture is resolved from the R1.9
        // tunables rather than hardcoded, so its throughput cost can be measured
        // (Proof Artifact 4) and tuned per platform.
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
        // Network attachment (R1.5): the VM joins the per-host gvproxy switch
        // supervised by `crate::net` according to `network_mode`. The libkrun
        // device wiring (tap fd handed to gvproxy over the per-PTask vsock
        // shuttle) is driven by the switch handle, not configured here; record
        // the selected mode so a stuck boot can be diagnosed.
        tracing::debug!(network_mode = %self.network_mode.word(), "VM network mode selected");

        // R3.1: register the host UDS bridge (listen=true). libkrun listens on
        // the host UDS and bridges each accepted connection to the guest process
        // listening on vsock VSOCK_BRIDGE_PORT.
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
        // R3.5: TSI ~62-concurrent-connection cap. libkrun's TSI layer
        // multiplexes guest vsock connections over a single host transport; the
        // practical ceiling is ~62 concurrent connections on this port before
        // new ones queue. Acceptable for v0.1 workloads (<10 concurrent).
        ctx.add_vsock_port2(crate::sock::VSOCK_BRIDGE_PORT, &uds_path, true)?;

        // gvproxy shuttle bridge, through the host-side egress gate (NET-081).
        // The guest connects to AF_VSOCK CID 2 (the host) on
        // VSOCK_GVPROXY_SHUTTLE_PORT; with `listen = false` libkrun dials the
        // named host socket and splices the two, carrying raw L2 frames between
        // a guest tap and the host. Since NET-081 the named socket is the
        // **egress gate's**, not the switch's own: the gate — started by the
        // switch runtime before the VM boots (see `crate::net`) — decides every
        // frame against the host-side table of published namespaces
        // (`crate::box_registry`) by the source address it carries, and relays
        // only what the shared frame verdict admits on to the gvproxy switch (the
        // single gVisor stack). Per-box egress rules are thereby applied **outside
        // the VM**, where nothing inside the escape boundary can change them, and
        // a frame whose source address no namespace holds is dropped, wherever
        // it is headed (NET-085; `egress_gate` carries the rules and the egress
        // default's phase). Registered for every VM, not just own-IP: the guest's root netns (the
        // daemon) attaches a primary tap here for egress, and own-IP PTasks
        // attach further taps as additional clients on the same switch. If the
        // gate (or the switch behind it) did not come up, the guest's connect
        // simply fails and the relay reports no egress — boot is unaffected.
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

<<<<<<< HEAD
=======
/// One `KEY=VALUE` boot token carrying a host-supplied `value` to the guest,
/// or why `value` cannot be one. Every such token minvmd puts on the boot
/// line is built here ([`kernel_cmdline`] for `RUST_LOG`,
/// `telemetry::guest_env` for the telemetry settings), so the line's grammar
/// has one writer.
///
/// The line has two readers, and a value must be exactly one token to both:
///
/// - libkrun's `Cmdline` accepts only `' '..='~'` and `unwrap`s the insert,
///   so any other char — a UTF-8 multibyte, a C0 control — panics inside
///   `krun_start_enter` and aborts minvmd (libkrun v1.19.8
///   `src/kernel/src/cmdline/mod.rs:51-52`, `src/vmm/src/builder.rs:601`);
/// - the kernel's `next_arg` (`lib/cmdline.c`) splits on `isspace` outside
///   quotes, toggles quote state on every `"`, and strips a quote pair around
///   a value, so whitespace splits a value into further tokens and a `"`
///   merges every later token into this one, or silently unquotes it.
///
/// The alphabet is their intersection: printable ASCII `0x21..=0x7E` minus
/// `"`. A value outside it is refused, never rewritten or quoted (a value
/// with a byte cut out means something else), and the caller warns and
/// boots without it. Within the alphabet the value crosses byte for byte.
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
    // Copied, not formatted: the token is the key, `=` and the value byte
    // for byte, and a copy is what the tests below can follow.
    let mut token = String::with_capacity(key.len() + 1 + value.len());
    token.push_str(key);
    token.push('=');
    token.push_str(value);
    Ok(token)
}

/// Why a value cannot be a boot token: the class of its first byte outside
/// the alphabet, or that it has no bytes at all. One variant per class so a
/// proof can compare verdicts without comparing strings; [`Self::reason`]
/// is the text a caller logs.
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
    /// The reason a caller logs; fixed text per class.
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

/// The recognizer behind [`boot_token`], on bytes alone: `None` when
/// `value` is non-empty and every byte passes [`boot_byte`], else the class
/// of the first byte that does not (or [`TokenFault::Empty`]). No string is
/// built or compared here, so a proof can run it over every byte value in
/// every position of a short value.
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

/// The verdict on a line of `base_len` bytes with tokens of `token_lens`
/// after it, passed on lengths alone: the length [`line_len`] reckons, as
/// `Ok` when it is within [`BOOT_LINE_BUDGET`] and as `Err` when it is not.
/// The one place that decides whether tokens cross, so [`append_tokens`]
/// and the proofs below pass the same judgement — and the proofs state it
/// on lengths, never on a string, which keeps them cheap to verify.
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

/// `base` with every token in `tokens` after it, one space before each, when
/// that line is within [`BOOT_LINE_BUDGET`]; otherwise the length the line
/// would have had, and no line. The pure core of [`kernel_cmdline`]'s filter
/// step and of [`with_guest_env`]: a line comes back whole or not at all,
/// never cut inside a token. [`within_budget`] decides; this only copies.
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

>>>>>>> 859e3c6 (build: bump the pkgs pin to 092c3bce and the vendored libkrun to v1.19.8 (#4096))
/// Build the guest kernel command line, forwarding `RUST_LOG` when the host has
/// one worth forwarding and the node's proxy port when the supervisor handed
/// it.
///
/// The microVM's `/init` **is** minimald, so the kernel starts it with an empty
/// environment — nothing from the host process crosses the VM boundary, and the
/// guest daemon's log level is otherwise unraisable from the host. The kernel
/// hands init every `KEY=VALUE` boot token it does not recognise itself
/// (`init/main.c`: `unknown_bootoption` → `envp_init`), so `RUST_LOG=<value>` on
/// the command line arrives as an environment variable and reaches minimald's
/// `EnvFilter::try_from_default_env()`, and the proxy port arrives the same way
/// (`node_proxy_port_from_env` reads it from the VMM child's env, where the
/// supervisor put it — `cmd/run` assigns it before the boot, NET-025). The
/// zone-answerer port is deliberately not handed: on a VM-backed host the
/// in-VM daemon starts no answerer (NET-138) and the host's answerer serves the
/// zone, so a token carrying an answerer port would be an admitted port with
/// nothing behind it.
///
/// Two things a caller setting `RUST_LOG` must know:
///
/// - It **replaces** minimald's default filter outright, including that
///   default's `topiary=off` and `libcgroups=off` directives (see
///   `crates/minimald/src/main.rs`). `RUST_LOG=debug` therefore also turns those
///   subsystems on; repeat the directives in the value to keep them off.
/// - The boot line is world-readable inside the guest as `/proc/cmdline`, so it
///   must never carry a secret.
///
/// The values are injected rather than read from the process environment here,
/// so this stays pure and unit-testable; the caller passes
/// `std::env::var(GUEST_LOG_ENV).ok()`, `node_proxy_port_from_env()`,
/// `publish_generation_from_env()` and `egress_deny_all_opt_out_from_env()` —
/// the boot's publish generation (T93), which the guest daemon echoes in its
/// publish reports, rides beside the port and, like it, is never skipped; the
/// egress opt-out (NET-077) rides the same way, and is only written when the
/// operator set it. A
/// `RUST_LOG` value that cannot survive the boot line is skipped (leaving the
/// base line plus the port token byte-identical) with a warning, rather than
/// corrupting the boot: whitespace would be split into separate boot tokens, an
/// empty value carries nothing, and an over-long one would overrun
/// [`COMMAND_LINE_SIZE`]. The port is never skipped — the guest binds it as
/// handed — so its token counts against [`COMMAND_LINE_SIZE`] when the filter's
/// length is judged. Commas are untouched — `info,russh=debug` is the normal
/// form.
// Only `apply` calls this, and `apply` needs libkrun; without it the crate is a
// runtime-bailing stub, but the tests below still cover this on every target.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
fn kernel_cmdline(
    rust_log: Option<&str>,
    proxy_port: Option<u16>,
    publish_generation: Option<u64>,
    egress_deny_all_opt_out: bool,
) -> Cow<'static, str> {
    // The port rides the boot line first: base, then the port token, then the
    // publish generation beside it, then the egress opt-out when the operator
    // set it, then the filter when one is forwarded.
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

    // `<base-with-ports> RUST_LOG=<value>`: the three extra bytes are the
    // separating space, the `=`, and the NUL the kernel's buffer must also
    // hold.
    let joined = format!("{base_with_port} {GUEST_LOG_ENV}={value}");
    let rejection = if value.is_empty() {
        Some("value is empty")
    } else if value.contains(char::is_whitespace) {
        Some("value contains whitespace, which the kernel would split into separate boot tokens")
    } else if joined.len() + 1 > COMMAND_LINE_SIZE {
        Some("value would push the boot line past the kernel's COMMAND_LINE_SIZE")
    } else {
        None
    };

    match rejection {
        Some(reason) => {
            tracing::warn!(
                env = GUEST_LOG_ENV,
                value_len = value.len(),
                reason,
                "not forwarding the host log filter to the guest; the guest keeps minimald's \
                 default filter",
            );
            base_with_port
        }
        None => Cow::Owned(joined),
    }
}

/// Reads the node's proxy port the supervisor handed the VMM child in its env
/// (see [`NODE_PROXY_PORT_ENV`]). Transport decoding only — the supervisor
/// resolves the port once (override or selection, `cmd/run.rs`) and hands
/// the one resolution down, so anything this decode cannot accept is a boot
/// error naming the variable and the value, never a silent fallback that
/// would let the guest select a port different from the one the node row
/// registered. `Ok(None)` when the variable is absent — the boot does
/// not run under the supervisor, and the guest daemon then selects its own
/// ports, the pre-handoff behaviour. A `0` passes through: the guest's own
/// handed-port policy reads it as "select one yourself".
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

/// Whether the operator opted the VM out of the deny-all egress default
/// (NET-077), read from [`EGRESS_DENY_ALL_OPT_OUT_ENV`] through the parse the
/// guest shares ([`sessions::egress_deny_all_opt_out_from_raw`]):
/// `1`/`true`/`yes`/`on`, case-insensitive; unset or any other value is
/// `false` — the build's egress default. Read by both processes that need it,
/// as [`OWN_IP_ENV`] is: the supervisor, for the host-side registry's
/// undeclared-row default, and the VMM child, which writes it onto the boot
/// line. Both inherit the operator's environment, so the value set on the
/// process that starts `minvmd run`/`boot` reaches each.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
pub(crate) fn egress_deny_all_opt_out_from_env() -> bool {
    sessions::egress_deny_all_opt_out_from_raw(
        std::env::var(EGRESS_DENY_ALL_OPT_OUT_ENV).ok().as_deref(),
    )
}

/// Resolve the data-volume `(direct_io, sync_mode)` from the R1.9 environment
/// tunables ([`DISK_DIRECT_IO_ENV`], [`DISK_SYNC_ENV`]). Defaults: `direct_io =
/// false`, `sync_mode = Relaxed`.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_cmdline_without_a_host_filter_is_the_base_boot_line() {
        // The base line exactly: console plus IPv6 disabled, no empty token,
        // no trailing space.
        assert_eq!(
            kernel_cmdline(None, None, None, false),
            "console=hvc0 ipv6.disable=1"
        );
    }

    #[test]
    fn guest_ipv6_disabled_no_v6_route() {
        // Every boot line carries `ipv6.disable=1`, so the guest's IPv6 stack
        // never comes up: no interface configures an IPv6 address and the
        // route table never gains an IPv6 entry, loopback's ::1 included —
        // nothing inside the escape boundary gets a v6 family to ride.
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
    fn kernel_cmdline_forwards_a_simple_filter() {
        assert_eq!(
            kernel_cmdline(Some("debug"), None, None, false),
            "console=hvc0 ipv6.disable=1 RUST_LOG=debug"
        );
    }

    #[test]
    fn kernel_cmdline_preserves_comma_separated_directives() {
        // The normal form of a real filter; commas are legal in a boot token.
        assert_eq!(
            kernel_cmdline(Some("info,russh=debug,minimald=debug"), None, None, false),
            "console=hvc0 ipv6.disable=1 RUST_LOG=info,russh=debug,minimald=debug"
        );
    }

    #[test]
    fn kernel_cmdline_skips_a_filter_containing_whitespace() {
        // The kernel would split these into separate boot tokens, silently
        // corrupting the line, so the whole value is dropped — the base line
        // still boots, IPv6 disabled.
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
    fn kernel_cmdline_forwards_the_longest_filter_that_fits_the_kernel_buffer() {
        // `console=hvc0 ipv6.disable=1 RUST_LOG=` is 37 bytes, so a 2010-byte
        // value yields a 2047-byte line that fills COMMAND_LINE_SIZE exactly
        // once NUL-terminated.
        let longest = "d".repeat(2010);
        let line = kernel_cmdline(Some(&longest), None, None, false);
        assert_eq!(line.len(), COMMAND_LINE_SIZE - 1);
        assert!(line.ends_with(&longest));

        // One byte more must be skipped, not truncated.
        assert_eq!(
            kernel_cmdline(Some(&"d".repeat(2011)), None, None, false),
            "console=hvc0 ipv6.disable=1"
        );
    }

    #[test]
    fn node_port_assigned_on_host_and_handed_to_daemon() {
        // The port the supervisor handed lands on the boot line as the boot
        // token the guest daemon reads, exactly as handed (the kernel hands
        // unrecognized `KEY=VALUE` tokens to init as env vars). The answerer
        // port never rides: on a VM-backed host the in-VM daemon starts no
        // answerer (NET-138), so a token carrying one would be an admitted
        // port with nothing behind it.
        let handed = "console=hvc0 ipv6.disable=1 MINIMALD_HOSTNAME_PROXY_PORT=7654";
        assert_eq!(kernel_cmdline(None, Some(7654), None, false), handed);
        assert!(
            !handed.contains("MINIMALD_ZONE_ANSWERER_PORT"),
            "the boot line must not carry a zone-answerer port: {handed}"
        );

        // With both a filter and the port, the tokens share the line.
        assert_eq!(
            kernel_cmdline(Some("debug"), Some(7654), None, false),
            "console=hvc0 ipv6.disable=1 MINIMALD_HOSTNAME_PROXY_PORT=7654 RUST_LOG=debug"
        );

        // A filter that would push the whole line past the buffer is skipped
        // while the port still boots: the line keeps the handed port and
        // drops the filter, rather than corrupting a token the guest binds.
        let port_only = kernel_cmdline(None, Some(7654), None, false);
        let oversized = "d".repeat(COMMAND_LINE_SIZE - port_only.len() - GUEST_LOG_ENV.len() - 1);
        assert_eq!(
            kernel_cmdline(Some(&oversized), Some(7654), None, false),
            port_only,
            "an oversized filter is skipped; the handed port still boots"
        );

        // The handoff decode is strict, because the supervisor resolves the
        // port once and anything undecodable here would boot the guest onto a
        // port different from the one the node row registered: the variable
        // absent is the pre-handoff boot (no token), a value decodes, and a
        // value that is not a port is a surfaced error naming the variable
        // and the value.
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
        // T93: the boot's publish generation travels the same way the port
        // does, so the guest can echo it in every publish report.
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
        // NET-077: the operator's opt-out travels the same way the port does,
        // so the guest daemon runs the egress default its host was started
        // with. Unset, the token is absent — the guest runs the default.
        assert_eq!(
            kernel_cmdline(None, None, None, false),
            "console=hvc0 ipv6.disable=1"
        );
        assert_eq!(
            kernel_cmdline(None, None, None, true),
            "console=hvc0 ipv6.disable=1 MINIMALD_EGRESS_DENY_ALL_OPT_OUT=1"
        );
        // Beside the port and generation, the token shares the line.
        assert_eq!(
            kernel_cmdline(Some("debug"), Some(7654), Some(42), true),
            "console=hvc0 ipv6.disable=1 MINIMALD_HOSTNAME_PROXY_PORT=7654 \
             MINIMALD_PUBLISH_GENERATION=42 MINIMALD_EGRESS_DENY_ALL_OPT_OUT=1 RUST_LOG=debug"
        );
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
        // Kernel IFNAMSIZ is 16 (15 usable chars); the widest u32 must fit.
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
        // R2.5: VM-wide egress is a configuration error on DM2 (no VM boundary).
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
        // R2.5 fail-closed: DM5 does not encode a VM boundary, so a VM-wide
        // egress policy is rejected until the underlying model is resolved.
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
        // DM1/DM3/DM4 each have a VM boundary, so vm_egress is valid.
        assert!(cfg.validate_for(DeploymentMode::Dm1).is_ok());
        assert!(cfg.validate_for(DeploymentMode::Dm3).is_ok());
        assert!(cfg.validate_for(DeploymentMode::Dm4).is_ok());
    }

    #[test]
    fn vm_egress_with_invalid_cidr_is_rejected_on_vm_deployment_models() {
        // vm_egress is accepted on DM1/DM3/DM4, but an allow_subnets entry that is
        // not a valid CIDR prefix is named at config time, mirroring the per-PTask
        // egress check, rather than failing opaquely under #553's enforcement.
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
        // Both IPv4 and IPv6 CIDR prefixes pass the syntactic check.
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
        // On DM2 the mode rejection fires before the CIDR check, so even an
        // invalid-CIDR vm_egress surfaces as the Configuration error, not
        // InvalidEgressSubnet — the mode incompatibility is the dominant fault.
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
        // No vm_egress => nothing to reject, even on DM2.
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
