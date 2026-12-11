//! Build script for `minvmd`: emits the link search path, the rpaths and the `minvmd_libkrun`
//! cfg that gates the libkrun-linking implementation. Without that cfg the crate compiles to a
//! runtime-bailing stub.
//!
//! The `libkrun` cargo feature gates everything. With it off, every target builds the stub, which
//! lets the `minimal` CLI depend on this crate without inheriting libkrun's `#[link]`.
//!
//! - macOS always links libkrun. The prefix defaults to `/opt/homebrew/lib` and `LIBKRUN_PREFIX`
//!   overrides it.
//! - Linux links libkrun only when `LIBKRUN_PREFIX` or a scan of the usual library dirs finds it,
//!   so stock Linux CI without libkrun builds the stub.
//! - Other targets build the stub.
//!
//! The rpath leads with a binary-relative entry (`$ORIGIN` / `@loader_path`), then the absolute
//! prefix, then on Linux [`LINUX_LIB_DIRS`]. See [`emit_rpaths`]. dyld consults rpaths only for an
//! `@rpath/` load command, and libkrun is linked by its absolute Homebrew install name, so the
//! release workflow rewrites minvmd's load command to `@rpath/libkrun.1.dylib` after the build.
//!
//! On a Linux musl target, a prefix holding `libkrun.a` selects a static link:
//! `minvmd_libkrun_static` flips the `#[link]` in `src/krun/raw.rs` to `kind = "static"` and no
//! rpath is recorded. The archive wins when both it and a shared object are present, because the
//! static link is the shipping configuration.

use std::path::Path;

/// System directories that may hold `libkrun.so`. They are scanned at build time and seed the
/// rpath, so a system-installed libkrun and its `libkrunfw.so.5` sibling resolve. Missing entries
/// are skipped by both the scan and the loader.
const LINUX_LIB_DIRS: &[&str] = &[
    "/usr/local/lib",
    "/usr/lib",
    "/usr/lib64",
    "/usr/lib/x86_64-linux-gnu",
    "/usr/lib/aarch64-linux-gnu",
];

/// Staged by `scripts/build-libkrun-linux.sh`.
const STATIC_LIB: &str = "libkrun.a";

fn main() {
    println!("cargo:rerun-if-env-changed=LIBKRUN_PREFIX");
    println!("cargo:rerun-if-env-changed=MINVMD_REQUIRE_LIBKRUN");
    println!("cargo::rustc-check-cfg=cfg(minvmd_libkrun)");
    println!("cargo::rustc-check-cfg=cfg(minvmd_libkrun_static)");

    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();

    let want_libkrun = std::env::var_os("CARGO_FEATURE_LIBKRUN").is_some();

    let prefix = want_libkrun
        .then(|| match target_os.as_str() {
            "macos" => {
                Some(std::env::var("LIBKRUN_PREFIX").unwrap_or_else(|_| "/opt/homebrew/lib".into()))
            }
            "linux" => find_libkrun_prefix(),
            _ => None,
        })
        .flatten();

    // The archive is musl-only (`scripts/build-libkrun-linux.sh` rejects other triples), so the
    // target env must match. A gnu build would otherwise link a musl staticlib into a glibc binary
    // and falsely satisfy `MINVMD_REQUIRE_LIBKRUN=static`.
    let has_static = prefix.as_deref().is_some_and(|p| {
        target_os == "linux" && target_env == "musl" && Path::new(p).join(STATIC_LIB).exists()
    });
    enforce_requirement(prefix.as_deref(), has_static, &target_env);

    if let Some(prefix) = prefix {
        println!("cargo:rustc-link-search=native={prefix}");

        // Linux only: macOS ships a dylib, and a stray archive in /opt/homebrew/lib must not
        // switch it to a static link.
        if has_static {
            // A static link has nothing for the loader to search, so no rpath.
            println!("cargo::rustc-cfg=minvmd_libkrun_static");
        } else {
            emit_rpaths(&target_os, &prefix);
        }

        println!("cargo::rustc-cfg=minvmd_libkrun");
    }
}

/// Without `MINVMD_REQUIRE_LIBKRUN` a build that failed to find libkrun silently produces a stub
/// that bails at VM boot. Values:
///
/// - `static`: a `libkrun.a` must have been found and the link must be static.
/// - anything else non-empty and not `0`: some libkrun must have been found.
///
/// Unset or `0` keeps the stub-on-miss behaviour.
fn enforce_requirement(prefix: Option<&str>, has_static: bool, target_env: &str) {
    let requirement = std::env::var("MINVMD_REQUIRE_LIBKRUN").unwrap_or_default();
    if requirement.is_empty() || requirement == "0" {
        return;
    }

    let Some(prefix) = prefix else {
        panic!(
            "MINVMD_REQUIRE_LIBKRUN={requirement} but no libkrun was found, so this build would \
             silently produce a STUB minvmd that bails at VM boot. Set LIBKRUN_PREFIX to a \
             directory holding libkrun.a (static, see scripts/build-libkrun-linux.sh) or \
             libkrun.so, or unset MINVMD_REQUIRE_LIBKRUN to allow the stub."
        );
    };

    if requirement == "static" && !has_static {
        // A gnu build whose prefix contains the archive must not report "no libkrun.a".
        if !target_env.is_empty() && target_env != "musl" {
            panic!(
                "MINVMD_REQUIRE_LIBKRUN=static but the target env is `{target_env}`, not `musl`. \
                 {STATIC_LIB} is built for musl only (scripts/build-libkrun-linux.sh rejects any \
                 other triple), so it cannot be linked into this build. Build for a \
                 *-unknown-linux-musl target, or drop the `static` requirement."
            );
        }
        panic!(
            "MINVMD_REQUIRE_LIBKRUN=static but no {STATIC_LIB} in {prefix}; the build would link \
             libkrun DYNAMICALLY and produce a binary that needs libkrun.so at runtime. Build the \
             archive with scripts/build-libkrun-linux.sh, or drop the `static` requirement."
        );
    }
}

/// Binary-relative first, so a libkrun shipped next to the binary wins over any system or
/// Homebrew copy.
fn emit_rpaths(target_os: &str, prefix: &str) {
    let is_release = std::env::var("PROFILE").as_deref() == Ok("release");

    // The macOS release retargets this entry to `@loader_path/../lib` after the build (see
    // release.yml). It is passed to the linker verbatim, with no shell expansion.
    rpath(if target_os == "macos" {
        "@loader_path"
    } else {
        "$ORIGIN"
    });

    // A Linux release prefix is an ephemeral path that must not leak into the binary.
    if !is_release || target_os == "macos" {
        rpath(prefix);
    }

    if target_os == "linux" {
        LINUX_LIB_DIRS.iter().for_each(|dir| rpath(dir));
    }
}

fn rpath(path: &str) {
    println!("cargo:rustc-link-arg=-Wl,-rpath,{path}");
}

/// `LIBKRUN_PREFIX` wins, then [`LINUX_LIB_DIRS`] are scanned. `None` selects the stub build.
fn find_libkrun_prefix() -> Option<String> {
    if let Ok(prefix) = std::env::var("LIBKRUN_PREFIX")
        && !prefix.is_empty()
    {
        return Some(prefix);
    }

    LINUX_LIB_DIRS
        .iter()
        .find(|dir| dir_has_libkrun(dir))
        .map(|dir| (*dir).to_string())
}

/// Matches `libkrun.so*`, including a versioned soname such as `libkrun.so.1`, or [`STATIC_LIB`].
fn dir_has_libkrun(dir: &str) -> bool {
    let Ok(entries) = std::fs::read_dir(Path::new(dir)) else {
        return false;
    };
    entries.filter_map(Result::ok).any(|entry| {
        entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with("libkrun.so") || name == STATIC_LIB)
    })
}
