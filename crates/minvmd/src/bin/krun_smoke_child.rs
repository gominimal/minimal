//! Helper for `tests/krun_smoke_integration.rs`.
//!
//! Runs in its own process because a started VM ends the process with the guest's exit status.
//! Exit code 2 means `start_enter` returned an error. On Linux it does nothing.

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
    eprintln!("STAGE: create_ctx ok");

    eprintln!("STAGE: set_vm_config");
    ctx.set_vm_config(1, 512)?;
    eprintln!("STAGE: set_vm_config ok");

    let kernel = std::env::var("MINVMD_KERNEL_PATH").ok();
    let rootfs = std::env::var("MINVMD_ROOTFS_PATH").ok();
    // The guest runs the root's own init: libkrun 2.x configures a guest command through its
    // separate init library, which minvmd does not use.
    let Some((kernel, rootfs)) = kernel.zip(rootfs) else {
        eprintln!(
            "STAGE: skip_start_enter \
             (MINVMD_KERNEL_PATH or MINVMD_ROOTFS_PATH unset; bring-up verified, \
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
