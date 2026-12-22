//! Helper for `tests/krun_smoke_integration.rs`: creates a libkrun configuration and sets its size.
//! It starts no VM, so it needs no hypervisor entitlement. On Linux it does nothing.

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
    use minvmd::krun::Context;

    eprintln!("STAGE: create_ctx");
    let mut ctx = Context::create()?;
    eprintln!("STAGE: create_ctx ok");

    eprintln!("STAGE: set_vm_config");
    ctx.set_vm_config(1, 512)?;
    eprintln!("STAGE: set_vm_config ok");
    Ok(())
}
