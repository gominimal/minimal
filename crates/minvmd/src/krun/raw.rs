//! Raw `extern "C"` FFI declarations for libkrun.
//!
//! The declarations mirror `libkrun.h` and cover only the subset `minvmd` calls.

use std::ffi::{c_char, c_int};
use std::io;

use crate::error::VmError;

/// Kernel image format for `krun_set_kernel`, with the values from libkrun.h.
/// - aarch64 ships `Image.gz`, which needs `PeGz`. The aarch64 loader implements only RAW and
///   PE_GZ, and `ImageGz` returns `KernelFormatUnsupported` there.
/// - x86_64 ships a `bzImage`, which needs `ImageGz`. `Elf` would hand the PE/`MZ` container
///   straight to the ELF loader.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KernelFormat {
    Raw = 0,
    Elf = 1,
    PeGz = 2,
    ImageGz = 4,
}

/// Disk image format for `krun_add_disk2`/`krun_add_disk3`. A squashfs or ext4 image is a `Raw`
/// block device with no partition table.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DiskFormat {
    Raw = 0,
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LogLevel {
    Off = 0,
    Error = 1,
    Warn = 2,
    Info = 3,
    Debug = 4,
    Trace = 5,
}

/// `KRUN_LOG_TARGET_DEFAULT`: libkrun's default sink, stderr.
pub const LOG_TARGET_DEFAULT: c_int = -1;

/// `KRUN_LOG_STYLE_AUTO`: detect whether the target supports colour escapes.
pub const LOG_STYLE_AUTO: u32 = 0;

/// `KRUN_LOG_OPTION_NO_ENV`: ignore `RUST_LOG` and `RUST_LOG_STYLE`, so the
/// level passed to `krun_init_log` is the level libkrun logs at.
pub const LOG_OPTION_NO_ENV: u32 = 1;

/// The `sync_mode` argument of `krun_add_disk3`, `KRUN_SYNC_{NONE,RELAXED,FULL}`.
/// - [`None`][Self::None] ignores `VIRTIO_BLK_F_FLUSH` and may lose data on host crash.
/// - [`Relaxed`][Self::Relaxed] honours flush but on macOS flushes only the OS buffers, not the
///   drive's. On Linux it is identical to `Full`.
/// - [`Full`][Self::Full] honours flush and forces buffers to physical disk.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SyncMode {
    None = 0,
    Relaxed = 1,
    Full = 2,
}

// SAFETY: every function in this block is an `extern "C"` declaration that
// inherits its safety contract from libkrun.h. Specifically:
//
// - All `*const c_char` parameters MUST be NUL-terminated valid UTF-8/ASCII
//   path/string pointers whose backing storage outlives the call. The safe
//   wrappers in [`super::ctx`] enforce this by constructing `CString`s on
//   the caller's stack and not releasing them until after the FFI returns.
// - All `*const *const c_char` "string array" parameters MUST be
//   NULL-terminated arrays of NUL-terminated string pointers; the wrappers
//   build a `Vec<*const c_char>` with a trailing `ptr::null()` and keep the
//   backing `CString`s alive for the duration of the call.
// - `ctx_id: u32` MUST refer to a context previously returned by
//   `krun_create_ctx` and not yet freed via `krun_free_ctx`. The
//   [`super::ctx::Context`] RAII wrapper owns the id and prevents
//   use-after-free at the type level.
// - `num_vcpus: u8` and `ram_mib: u32` are passed by value; range bounds are
//   defined by libkrun (vcpus ≤ `krun_get_max_vcpus()`).
// - `krun_start_enter` takes ownership of the context (consumes the
//   configuration per the C docs). The wrapper consumes `self` so the
//   context cannot be reused after this call.
// - Return values are i32: zero or positive on success, negative errno on
//   failure. [`crate::error::VmError::check_backend`] translates these.
// Link kind is chosen by build.rs. `minvmd_libkrun_static` is emitted when the
// resolved prefix holds a `libkrun.a` (Linux/musl, the self-contained shipping
// build); otherwise libkrun is a shared object resolved via rpath at load time.
#[cfg_attr(minvmd_libkrun_static, link(name = "krun", kind = "static"))]
#[cfg_attr(not(minvmd_libkrun_static), link(name = "krun"))]
unsafe extern "C" {
    /// Returns the ctx id (>= 0) on success or a negative errno on failure.
    pub fn krun_create_ctx() -> i32;

    /// Must be called exactly once per `krun_create_ctx`.
    pub fn krun_free_ctx(ctx_id: u32) -> i32;

    /// Global, not per-context, and not idempotent: the logger can be installed once per process,
    /// so a second call fails.
    pub fn krun_init_log(target_fd: c_int, level: u32, style: u32, options: u32) -> i32;

    pub fn krun_set_vm_config(ctx_id: u32, num_vcpus: u8, ram_mib: u32) -> i32;

    /// `argv` and `envp` must be NULL-terminated arrays of NUL-terminated strings. `envp == NULL`
    /// means inherit the host env.
    pub fn krun_set_exec(
        ctx_id: u32,
        exec_path: *const c_char,
        argv: *const *const c_char,
        envp: *const *const c_char,
    ) -> i32;

    /// Consumes the configuration. On success libkrun calls `exit()` with the guest workload's
    /// exit code, so this function only returns on error.
    pub fn krun_start_enter(ctx_id: u32) -> i32;

    /// The directory is surfaced to the guest as virtio-fs at `/dev/root` (`KRUN_FS_ROOT_TAG`).
    pub fn krun_set_root(ctx_id: u32, root_path: *const c_char) -> i32;

    /// `initramfs` and `cmdline` may be NULL.
    pub fn krun_set_kernel(
        ctx_id: u32,
        kernel_path: *const c_char,
        kernel_format: u32,
        initramfs: *const c_char,
        cmdline: *const c_char,
    ) -> i32;

    /// Maps a guest vsock port to a host UNIX socket path.
    pub fn krun_add_vsock_port(ctx_id: u32, port: u32, c_filepath: *const c_char) -> i32;

    /// `listen = true`: libkrun listens on the host UDS and bridges each accepted connection to a
    /// guest process listening on `port`.
    ///
    /// `listen = false`: equivalent to `krun_add_vsock_port`. The host UDS listens and the guest
    /// connects outbound.
    pub fn krun_add_vsock_port2(
        ctx_id: u32,
        port: u32,
        c_filepath: *const c_char,
        listen: bool,
    ) -> i32;

    pub fn krun_set_console_output(ctx_id: u32, c_filepath: *const c_char) -> i32;

    pub fn krun_add_disk2(
        ctx_id: u32,
        block_id: *const c_char,
        disk_path: *const c_char,
        disk_format: u32,
        read_only: bool,
    ) -> i32;

    /// `direct_io` bypasses the host page cache. `sync_mode` is a [`SyncMode`].
    pub fn krun_add_disk3(
        ctx_id: u32,
        block_id: *const c_char,
        disk_path: *const c_char,
        disk_format: u32,
        read_only: bool,
        direct_io: bool,
        sync_mode: u32,
    ) -> i32;
}

/// libkrun returns zero or a positive id on success and a negative errno on failure. `i32::MIN`
/// has no negation and maps to `EOVERFLOW`.
pub(crate) fn check_backend(op: &'static str, ret: i32) -> Result<i32, VmError> {
    if ret < 0 {
        let errno = ret.checked_neg().unwrap_or(libc::EOVERFLOW);
        Err(VmError::Backend {
            op,
            source: io::Error::from_raw_os_error(errno),
        })
    } else {
        Ok(ret)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_backend_passes_through_success() {
        assert_eq!(check_backend("op", 0).unwrap(), 0);
        assert_eq!(check_backend("op", 7).unwrap(), 7);
    }

    #[test]
    fn check_backend_translates_negative_to_typed_error() {
        let err = check_backend("krun_create_ctx", -22).unwrap_err();
        let VmError::Backend { op, source } = err else {
            panic!("expected Backend, got {err:?}");
        };
        assert_eq!(op, "krun_create_ctx");
        assert_eq!(
            source.raw_os_error(),
            Some(22),
            "errno magnitude must be preserved"
        );
    }

    #[test]
    fn check_backend_handles_i32_min() {
        let err = check_backend("op", i32::MIN).unwrap_err();
        let VmError::Backend { source, .. } = err else {
            panic!("expected Backend");
        };
        assert_eq!(source.raw_os_error(), Some(libc::EOVERFLOW));
    }
}
