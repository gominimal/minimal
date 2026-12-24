//! Helper for `tests/krun_smoke_integration.rs`: creates a libkrun configuration and sets its size.
//! It starts no VM, so it needs no hypervisor entitlement. It does nothing on Linux, or without VM
//! support.

fn main() -> Result<(), minvmd::VmError> {
    #[cfg(all(target_os = "macos", minvmd_libkrun))]
    return run_macos();

    #[cfg(not(all(target_os = "macos", minvmd_libkrun)))]
    {
        eprintln!("krun_smoke_child: nothing to do in this build; it needs macOS and VM support");
        Ok(())
    }
}

#[cfg(all(target_os = "macos", minvmd_libkrun))]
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
