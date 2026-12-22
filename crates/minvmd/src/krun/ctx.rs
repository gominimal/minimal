//! Safe wrapper over libkrun's native Rust API.
//!
//! libkrun 2.x is a Rust library: a [`Payload`] names what the VM boots, devices are added to a
//! device manager, and a [`VmmBuilder`] takes both with the vCPU and memory settings. Nothing here
//! crosses a C boundary, so this module has no `unsafe` and no hand-written declarations.
//!
//! [`Context`] collects the configuration and validates what it can as each setter is called.
//! [`Context::start_enter`] builds the VM and runs it, and takes `self` so a configuration cannot
//! be started twice.
//!
//! libkrun 2.x adds no device on its own, so the context adds the ones the guest relies on: the
//! console, the entropy source, the balloon and the vsock device, then the disks in the order they
//! were registered.

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::fd::AsFd as _;
use std::path::{Path, PathBuf};

use ::krun::{
    BalloonDevice, BlockDevice, ConsoleDevice, DeviceManager as _, DiskFormat, FsDevice,
    KernelFormat, MmioDeviceManager, Payload, RngDevice, SyncMode, TermSize, TsiFlags, VmmBuilder,
    VsockDevice,
};

use crate::error::VmError;

/// The guest's vsock context id. The host is always 2, and 3 is the first id a guest may hold.
const GUEST_CID: u64 = 3;

/// The size the guest's `hvc0` reports. The console is a log, not a terminal, so the size is fixed.
const CONSOLE_SIZE: TermSize = TermSize { cols: 80, rows: 24 };

/// The boot line for a kernel that was given none. It is libkrun's default line, which boots a
/// root shared over virtio-fs ([`Context::set_root`]).
const DEFAULT_CMDLINE: &str = "reboot=k panic=-1 panic_print=0 nomodule console=hvc0 \
                                   rootfstype=virtiofs rw quiet no-kvmapf";

/// The kernel a VM boots, as [`Context::set_kernel`] was given it.
#[derive(Debug)]
struct Kernel {
    path: PathBuf,
    format: KernelFormat,
    initramfs: Option<PathBuf>,
    cmdline: Option<String>,
}

/// A disk a VM attaches, as [`Context::add_disk`] was given it.
#[derive(Debug)]
struct Disk {
    id: String,
    path: PathBuf,
    format: DiskFormat,
    read_only: bool,
    direct_io: bool,
    sync_mode: SyncMode,
}

/// A libkrun VM configuration.
///
/// The context is non-`Clone` so one configuration starts at most one VM.
#[must_use = "a Context does nothing until it is started"]
#[derive(Debug, Default)]
pub struct Context {
    vcpus: Option<u8>,
    ram_mib: Option<u32>,
    kernel: Option<Kernel>,
    root: Option<PathBuf>,
    disks: Vec<Disk>,
    vsock_ports: Vec<(u32, PathBuf, bool)>,
    console_output: Option<File>,
}

impl Context {
    /// Create an empty VM configuration.
    ///
    /// libkrun's log level is set first, so bring-up itself is captured: at error level by
    /// default, or at the level named by the `MINVMD_KRUN_LOG` environment variable (see
    /// [`KRUN_LOG_ENV`]).
    pub fn create() -> Result<Self, VmError> {
        configure_logging()?;
        Ok(Self::default())
    }

    /// Set vcpu count and RAM (MiB). Both must be at least 1; libkrun caps vcpus by hypervisor
    /// support when the VM is built.
    pub fn set_vm_config(&mut self, num_vcpus: u8, ram_mib: u32) -> Result<(), VmError> {
        // Checked by the same code that checks it at build time, so the refusal is libkrun's.
        let mut probe = VmmBuilder::new();
        probe
            .vcpus(num_vcpus)
            .map_err(backend("VmmBuilder::vcpus"))?;
        probe
            .ram_mib(ram_mib)
            .map_err(backend("VmmBuilder::ram_mib"))?;
        self.vcpus = Some(num_vcpus);
        self.ram_mib = Some(ram_mib);
        Ok(())
    }

    /// Set the host directory backing the guest root filesystem, shared over virtio-fs.
    pub fn set_root(&mut self, root_path: impl AsRef<Path>) -> Result<(), VmError> {
        self.root = Some(root_path.as_ref().to_path_buf());
        Ok(())
    }

    /// Set the kernel image to boot, its format, optional initramfs, and optional boot line.
    /// Without a boot line the guest gets libkrun's default one.
    pub fn set_kernel(
        &mut self,
        kernel_path: impl AsRef<Path>,
        kernel_format: KernelFormat,
        initramfs: Option<impl AsRef<Path>>,
        cmdline: Option<&str>,
    ) -> Result<(), VmError> {
        self.kernel = Some(Kernel {
            path: kernel_path.as_ref().to_path_buf(),
            format: kernel_format,
            initramfs: initramfs.map(|p| p.as_ref().to_path_buf()),
            cmdline: cmdline.map(str::to_owned),
        });
        Ok(())
    }

    /// Register a host UNIX socket path the guest can reach over the given vsock port: libkrun
    /// dials the socket for each guest connection to `port`.
    pub fn add_vsock_port(
        &mut self,
        port: u32,
        host_socket: impl AsRef<Path>,
    ) -> Result<(), VmError> {
        self.add_vsock_port2(port, host_socket, false)
    }

    /// Register a host UNIX socket path with direction control.
    ///
    /// When `listen = true`, libkrun listens on the host UDS and bridges each accepted connection
    /// to a guest process listening on `port` (host→guest, used for the minimald bridge, R3.1).
    /// When `listen = false`, libkrun dials the socket for the guest's connection to `port`
    /// (guest→host, used for the READY marker, R2.4).
    ///
    /// A second registration of one port replaces the first.
    pub fn add_vsock_port2(
        &mut self,
        port: u32,
        host_socket: impl AsRef<Path>,
        listen: bool,
    ) -> Result<(), VmError> {
        self.vsock_ports.retain(|(p, _, _)| *p != port);
        self.vsock_ports
            .push((port, host_socket.as_ref().to_path_buf(), listen));
        Ok(())
    }

    /// Add a disk image as a virtio-blk block device backing `block_id`, with cached I/O and
    /// libkrun's default sync mode.
    pub fn add_disk(
        &mut self,
        block_id: &str,
        disk_path: impl AsRef<Path>,
        disk_format: DiskFormat,
        read_only: bool,
    ) -> Result<(), VmError> {
        self.add_disk_with_sync(
            block_id,
            disk_path,
            disk_format,
            read_only,
            false,
            SyncMode::default(),
        )
    }

    /// Add a disk image as a virtio-blk device with cache/sync control. Unlike
    /// [`add_disk`][Self::add_disk], the caller selects `direct_io` (bypass host page cache) and
    /// `sync_mode` (how `VIRTIO_BLK_F_FLUSH` is honoured). Used for the writable data volume,
    /// which is attached `read_only=false` with a durability-bounding [`SyncMode`].
    ///
    /// Disks reach the guest as `vd{a,b,…}` in the order they are added.
    pub fn add_disk_with_sync(
        &mut self,
        block_id: &str,
        disk_path: impl AsRef<Path>,
        disk_format: DiskFormat,
        read_only: bool,
        direct_io: bool,
        sync_mode: SyncMode,
    ) -> Result<(), VmError> {
        self.disks.push(Disk {
            id: block_id.to_owned(),
            path: disk_path.as_ref().to_path_buf(),
            format: disk_format,
            read_only,
            direct_io,
            sync_mode,
        });
        Ok(())
    }

    /// Send the guest console (`hvc0`) to a host file, which must exist. Without this the
    /// console goes to this process's stderr.
    pub fn set_console_output(&mut self, path: impl AsRef<Path>) -> Result<(), VmError> {
        let file = std::fs::OpenOptions::new()
            .append(true)
            .open(path.as_ref())
            .map_err(|source| VmError::Io { source })?;
        self.console_output = Some(file);
        Ok(())
    }

    /// Start the microVM. **Consumes the context.** On success libkrun runs the VM on this
    /// thread and exits the host process with the guest's exit status, so this function returns
    /// only when the VM could not be built or started, and what it returns is why.
    pub fn start_enter(self) -> VmError {
        match self.run() {
            Ok(never) => match never {},
            Err(e) => e,
        }
    }

    fn run(self) -> Result<std::convert::Infallible, VmError> {
        let payload = self.payload()?;

        let mut devices = MmioDeviceManager::new();

        // The console holds its descriptor for as long as the VM runs, and the VM ends with the
        // process, so the handle is never closed.
        let mut console = ConsoleDevice::builder();
        let output = match self.console_output {
            Some(file) => {
                let file: &'static File = Box::leak(Box::new(file));
                file.as_fd()
            }
            None => {
                let stderr: &'static io::Stderr = Box::leak(Box::new(io::stderr()));
                stderr.as_fd()
            }
        };
        console
            .add_inout_port("console", None, Some(output), Some(&CONSOLE_SIZE))
            .map_err(backend("ConsoleBuilder::add_inout_port"))?;
        devices.add(console.build().map_err(backend("ConsoleBuilder::build"))?);

        devices.add(RngDevice::new().map_err(backend("RngDevice::new"))?);
        devices.add(BalloonDevice::new().map_err(backend("BalloonDevice::new"))?);

        // No socket impersonation: the guest's networking is minvmd's own, over the ports below.
        let mut vsock =
            VsockDevice::new(GUEST_CID, TsiFlags::empty()).map_err(backend("VsockDevice::new"))?;
        for (port, path, listen) in &self.vsock_ports {
            vsock.add_unix_port(*port, path, *listen);
        }
        devices.add(vsock);

        if let Some(root) = &self.root {
            devices.add(FsDevice::new("/dev/root", root).map_err(backend("FsDevice::new"))?);
        }

        for disk in &self.disks {
            let mut block = BlockDevice::new(&disk.id, &disk.path, disk.format)
                .map_err(backend("BlockDevice::new"))?;
            block.set_read_only(disk.read_only);
            block.set_direct_io(disk.direct_io);
            block.set_sync_mode(disk.sync_mode);
            devices.add(block);
        }

        let mut builder = VmmBuilder::new();
        if let Some(vcpus) = self.vcpus {
            builder.vcpus(vcpus).map_err(backend("VmmBuilder::vcpus"))?;
        }
        if let Some(ram_mib) = self.ram_mib {
            builder
                .ram_mib(ram_mib)
                .map_err(backend("VmmBuilder::ram_mib"))?;
        }
        builder.payload(payload).devices(devices);

        let vmm = builder.build().map_err(backend("VmmBuilder::build"))?;
        match vmm.run_and_exit() {
            Ok(never) => never,
            Err(e) => Err(backend("Vmm::run_and_exit")(e)),
        }
    }

    /// The boot source: the kernel [`set_kernel`][Self::set_kernel] named.
    fn payload(&self) -> Result<Payload, VmError> {
        let Some(kernel) = &self.kernel else {
            return Err(VmError::Configuration {
                what: "kernel",
                reason: "no kernel was set; minvmd boots its own kernel image",
            });
        };
        Payload::load_external(
            &kernel.path,
            kernel.format,
            kernel.initramfs.as_deref(),
            kernel.cmdline.as_deref().unwrap_or(DEFAULT_CMDLINE),
        )
        .map_err(backend("Payload::load_external"))
    }
}

/// Map a libkrun error to [`VmError::Backend`], keeping its text. `op` names the libkrun call.
fn backend<E>(op: &'static str) -> impl Fn(E) -> VmError
where
    E: std::error::Error + Send + Sync + 'static,
{
    move |e| VmError::Backend {
        op,
        source: io::Error::other(e),
    }
}

/// Environment variable that, when set to a non-empty value, overrides libkrun's log level. The
/// value is a level name (`off`, `error`, `warn`, `info`, `debug`, `trace`; case-insensitive)
/// or the equivalent numeric level `0`–`5`. Unset or empty logs libkrun's errors only.
pub const KRUN_LOG_ENV: &str = "MINVMD_KRUN_LOG";

/// Set the level libkrun logs at.
///
/// libkrun logs through the `log` crate, and minvmd's tracing subscriber already collects those
/// records, so they land where minvmd's own do. The level set here is the most verbose one the
/// `log` crate lets through for the whole process; minvmd's own filter (`RUST_LOG`) applies to
/// what passes it.
///
/// With [`KRUN_LOG_ENV`] unset or empty, libkrun logs at error level, so a failure libkrun
/// survives (a refused vsock stream, say) still leaves a host-side trace. A set-but-unrecognised
/// value is a hard error ([`VmError::InvalidLogLevel`]) rather than a silent fallback, so a typo
/// in the level surfaces at start-up.
fn configure_logging() -> Result<(), VmError> {
    let level = log_level(std::env::var_os(KRUN_LOG_ENV).as_deref())?;
    log::set_max_level(level);
    Ok(())
}

/// The filter directive that lets libkrun's records through minvmd's tracing filter at the level
/// [`KRUN_LOG_ENV`] names, so `MINVMD_KRUN_LOG=debug` shows libkrun's debug records with no
/// `RUST_LOG` of its own: the filter's default (`info`) would drop them. libkrun's crates are
/// `krun` and `krun_*`, and a directive's target matches as a prefix, so `krun` covers them all.
///
/// `None` when the variable is unset, empty or not a level. Unset or empty, libkrun logs its
/// errors only, and `RUST_LOG` can filter those out but not ask for more. A bad value is reported
/// when the VM is configured.
pub fn log_directive() -> Option<String> {
    directive_for(std::env::var_os(KRUN_LOG_ENV).as_deref())
}

fn directive_for(value: Option<&OsStr>) -> Option<String> {
    let level = parse_log_level(&value?.to_string_lossy())?;
    Some(format!("krun={}", level.to_string().to_ascii_lowercase()))
}

/// Resolve the log level from a [`KRUN_LOG_ENV`] value: error level when unset or empty,
/// otherwise the named level.
fn log_level(value: Option<&OsStr>) -> Result<log::LevelFilter, VmError> {
    let value = value.map(OsStr::to_string_lossy);
    let Some(value) = value.filter(|v| !v.trim().is_empty()) else {
        return Ok(log::LevelFilter::Error);
    };
    parse_log_level(&value).ok_or_else(|| VmError::InvalidLogLevel {
        value: value.into_owned(),
    })
}

/// Map a [`KRUN_LOG_ENV`] value to a level, accepting either a case-insensitive level name or the
/// numeric level `0`–`5`.
fn parse_log_level(value: &str) -> Option<log::LevelFilter> {
    use log::LevelFilter;
    match value.trim().to_ascii_lowercase().as_str() {
        "off" | "0" => Some(LevelFilter::Off),
        "error" | "1" => Some(LevelFilter::Error),
        "warn" | "2" => Some(LevelFilter::Warn),
        "info" | "3" => Some(LevelFilter::Info),
        "debug" | "4" => Some(LevelFilter::Debug),
        "trace" | "5" => Some(LevelFilter::Trace),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use log::LevelFilter;

    use super::*;

    #[test]
    fn a_zero_vcpu_or_zero_ram_config_is_refused_when_set() {
        let mut ctx = Context::default();
        let err = ctx.set_vm_config(0, 512).unwrap_err();
        assert!(
            matches!(
                err,
                VmError::Backend {
                    op: "VmmBuilder::vcpus",
                    ..
                }
            ),
            "{err:?}"
        );
        let err = ctx.set_vm_config(1, 0).unwrap_err();
        assert!(
            matches!(
                err,
                VmError::Backend {
                    op: "VmmBuilder::ram_mib",
                    ..
                }
            ),
            "{err:?}"
        );
        assert_eq!((ctx.vcpus, ctx.ram_mib), (None, None));
        ctx.set_vm_config(2, 512).unwrap();
        assert_eq!((ctx.vcpus, ctx.ram_mib), (Some(2), Some(512)));
    }

    #[test]
    fn a_context_without_a_kernel_does_not_start() {
        let err = Context::default().start_enter();
        assert!(
            matches!(err, VmError::Configuration { what: "kernel", .. }),
            "{err:?}"
        );
    }

    #[test]
    fn disks_keep_the_order_they_were_added_in() {
        let mut ctx = Context::default();
        ctx.add_disk("root", "/img/root", DiskFormat::Raw, true)
            .unwrap();
        ctx.add_disk_with_sync(
            "data",
            "/img/data",
            DiskFormat::Raw,
            false,
            true,
            SyncMode::Full,
        )
        .unwrap();
        let ids: Vec<&str> = ctx.disks.iter().map(|d| d.id.as_str()).collect();
        assert_eq!(ids, ["root", "data"]);
        assert!(ctx.disks[0].read_only && !ctx.disks[0].direct_io);
        assert!(!ctx.disks[1].read_only && ctx.disks[1].direct_io);
        assert_eq!(ctx.disks[1].sync_mode, SyncMode::Full);
    }

    #[test]
    fn a_vsock_port_registered_twice_keeps_the_last_registration() {
        let mut ctx = Context::default();
        ctx.add_vsock_port(7, "/run/a.sock").unwrap();
        ctx.add_vsock_port2(8, "/run/b.sock", true).unwrap();
        ctx.add_vsock_port2(7, "/run/c.sock", true).unwrap();
        assert_eq!(
            ctx.vsock_ports,
            [
                (8, PathBuf::from("/run/b.sock"), true),
                (7, PathBuf::from("/run/c.sock"), true),
            ]
        );
    }

    #[test]
    fn a_console_file_that_does_not_exist_is_an_io_error() {
        let mut ctx = Context::default();
        let err = ctx
            .set_console_output("/nonexistent-dir/boot.log")
            .unwrap_err();
        assert!(matches!(err, VmError::Io { .. }), "{err:?}");
    }

    #[test]
    fn parse_log_level_accepts_names_case_insensitively() {
        assert_eq!(parse_log_level("off"), Some(LevelFilter::Off));
        assert_eq!(parse_log_level("Error"), Some(LevelFilter::Error));
        assert_eq!(parse_log_level("WARN"), Some(LevelFilter::Warn));
        assert_eq!(parse_log_level("  info  "), Some(LevelFilter::Info));
        assert_eq!(parse_log_level("debug"), Some(LevelFilter::Debug));
        assert_eq!(parse_log_level("trace"), Some(LevelFilter::Trace));
    }

    #[test]
    fn the_log_directive_names_libkrun_at_the_requested_level() {
        let directive = |v: &str| directive_for(Some(OsStr::new(v)));
        assert_eq!(directive("debug").as_deref(), Some("krun=debug"));
        assert_eq!(directive("TRACE").as_deref(), Some("krun=trace"));
        assert_eq!(directive("0").as_deref(), Some("krun=off"));
        assert_eq!(directive_for(None), None);
        assert_eq!(directive(""), None);
        assert_eq!(directive("loud"), None);
    }

    #[test]
    fn every_log_directive_parses_as_a_tracing_filter_directive() {
        for value in ["off", "error", "warn", "info", "debug", "trace"] {
            let directive = directive_for(Some(OsStr::new(value))).expect("a level");
            directive
                .parse::<tracing_subscriber::filter::Directive>()
                .unwrap_or_else(|e| panic!("{directive:?} does not parse: {e}"));
        }
    }

    #[test]
    fn parse_log_level_accepts_numeric_levels() {
        assert_eq!(parse_log_level("0"), Some(LevelFilter::Off));
        assert_eq!(parse_log_level("3"), Some(LevelFilter::Info));
        assert_eq!(parse_log_level("5"), Some(LevelFilter::Trace));
    }

    #[test]
    fn the_log_level_defaults_to_errors() {
        assert_eq!(log_level(None).unwrap(), LevelFilter::Error);
        assert_eq!(
            log_level(Some(OsStr::new("  "))).unwrap(),
            LevelFilter::Error
        );
    }

    #[test]
    fn the_log_level_honours_the_env_value() {
        assert_eq!(
            log_level(Some(OsStr::new("debug"))).unwrap(),
            LevelFilter::Debug
        );
        assert_eq!(
            log_level(Some(OsStr::new("off"))).unwrap(),
            LevelFilter::Off
        );
        let err = log_level(Some(OsStr::new("verbose"))).unwrap_err();
        assert!(matches!(err, VmError::InvalidLogLevel { .. }), "{err:?}");
    }

    #[test]
    fn parse_log_level_rejects_unknown_values() {
        assert_eq!(parse_log_level("verbose"), None);
        assert_eq!(parse_log_level("6"), None);
        assert_eq!(parse_log_level(""), None);
    }
}
