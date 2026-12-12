//! Helper for `tests/krun_smoke_integration.rs`.
//!
//! Runs in its own process because `krun_start_enter` calls `exit()` with the guest's exit code
//! on success. Exit code 2 means `start_enter` returned an error. 125, 126 and 127 are libkrun
//! init errors. On Linux it does nothing.

fn main() -> Result<(), minvmd::VmError> {
    #[cfg(target_os = "macos")]
    return run_macos();

    #[cfg(not(target_os = "macos"))]
    {
        eprintln!("krun_smoke_child: macOS-only; nothing to do on this platform");
        Ok(())
    }
}

#[cfg(target_os = "macos")]
fn run_macos() -> Result<(), minvmd::VmError> {
    use minvmd::krun::{Context, KernelFormat};

    eprintln!("STAGE: create_ctx");
    let mut ctx = Context::create()?;
    eprintln!("STAGE: create_ctx ok ctx_id={}", ctx.id());

    eprintln!("STAGE: set_vm_config");
    ctx.set_vm_config(1, 512)?;
    eprintln!("STAGE: set_vm_config ok");

    eprintln!("STAGE: set_exec");
    ctx.set_exec("/bin/true", &[] as &[&str], None::<&[&str]>)?;
    eprintln!("STAGE: set_exec ok");

    let kernel = std::env::var("MINVMD_KERNEL_PATH").ok();
    let rootfs = std::env::var("MINVMD_ROOTFS_PATH").ok();
    // libkrun aborts the process inside `start_enter` when the kernel or rootfs is missing.
    let Some((kernel, rootfs)) = kernel.zip(rootfs) else {
        eprintln!(
            "STAGE: skip_start_enter \
             (MINVMD_KERNEL_PATH or MINVMD_ROOTFS_PATH unset; FFI bring-up verified, \
             start_enter requires a configured kernel + rootfs)"
        );
        drop(ctx);
        return Ok(());
    };

    eprintln!("STAGE: set_root path={rootfs}");
    ctx.set_root(&rootfs)?;
    eprintln!("STAGE: set_root ok");

    let format = if cfg!(target_arch = "aarch64") {
        KernelFormat::ImageGz
    } else {
        KernelFormat::Elf
    };
    eprintln!("STAGE: set_kernel path={kernel} format={format:?}");
    ctx.set_kernel(&kernel, format, None::<&std::path::Path>, None)?;
    eprintln!("STAGE: set_kernel ok");

    eprintln!("STAGE: start_enter");
    let err = ctx.start_enter();
    // Reaching this point means start_enter returned an error.
    eprintln!("STAGE: start_enter returned: {err}");
    std::process::exit(2);
}
