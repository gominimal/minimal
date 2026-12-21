//! Build script for `minvmd`: emits the `minvmd_libkrun` cfg that gates the VM backend. Without
//! that cfg the crate compiles to a runtime-bailing stub.
//!
//! libkrun is a Rust dependency (see `Cargo.toml`), compiled into minvmd on the hosts it runs on:
//! Linux on x86_64 and aarch64, and macOS on aarch64. So there is nothing to find or link here:
//! the cfg is set exactly when the `libkrun` cargo feature is on and the target is one of those.
//! With the feature off every target builds the stub, which lets the `minimal` CLI depend on this
//! crate without compiling a VMM into a binary that runs none.

fn main() {
    println!("cargo:rerun-if-env-changed=MINVMD_REQUIRE_LIBKRUN");
    println!("cargo::rustc-check-cfg=cfg(minvmd_libkrun)");

    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let want_libkrun = std::env::var_os("CARGO_FEATURE_LIBKRUN").is_some();

    let has_libkrun = want_libkrun && libkrun_runs_on(&target_os, &target_arch);
    enforce_requirement(has_libkrun, want_libkrun, &target_os, &target_arch);

    if has_libkrun {
        println!("cargo::rustc-cfg=minvmd_libkrun");
    }
}

/// The targets the `libkrun` dependency is declared for in `Cargo.toml`. The two lists must agree:
/// a target named here and not there fails to compile, and one named there and not here builds
/// the stub.
fn libkrun_runs_on(target_os: &str, target_arch: &str) -> bool {
    matches!(
        (target_os, target_arch),
        ("linux", "x86_64" | "aarch64") | ("macos", "aarch64")
    )
}

/// With `MINVMD_REQUIRE_LIBKRUN` set to anything but empty or `0`, a build that would produce the
/// stub fails here and does not ship a minvmd that bails at VM boot. `static` is accepted for the
/// build scripts that ask for it: libkrun is always compiled in, so the link is always static.
fn enforce_requirement(has_libkrun: bool, want_libkrun: bool, target_os: &str, target_arch: &str) {
    let requirement = std::env::var("MINVMD_REQUIRE_LIBKRUN").unwrap_or_default();
    if requirement.is_empty() || requirement == "0" || has_libkrun {
        return;
    }
    if want_libkrun {
        panic!(
            "MINVMD_REQUIRE_LIBKRUN={requirement} but libkrun does not run on \
             {target_arch}-{target_os}, so this build would produce a STUB minvmd that bails at \
             VM boot. Build for Linux (x86_64, aarch64) or macOS (aarch64), or unset \
             MINVMD_REQUIRE_LIBKRUN to allow the stub."
        );
    }
    panic!(
        "MINVMD_REQUIRE_LIBKRUN={requirement} but the `libkrun` cargo feature is off, so this \
         build would produce a STUB minvmd that bails at VM boot. Build with the default \
         features, or unset MINVMD_REQUIRE_LIBKRUN to allow the stub."
    );
}
