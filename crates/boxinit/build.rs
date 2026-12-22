//! Builds the init's image, a static program that links no library, for the
//! target this crate is built for.

use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=image/main.rs");
    println!("cargo:rerun-if-changed=src/logic.rs");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=RUSTC_LINKER");
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR")).join("box-init");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
        // Only Linux has boxes: the crate holds no image elsewhere.
        std::fs::write(&out, b"").expect("writing the empty image");
        return;
    }
    let target = std::env::var("TARGET").expect("TARGET");
    // The linker that comes with the toolchain first, which needs nothing
    // of the machine; then the one the build is set to use.
    let own = vec![
        "-Clinker-flavor=ld.lld".to_owned(),
        "-Clinker=rust-lld".to_owned(),
        "-Clink-arg=--build-id=none".to_owned(),
    ];
    let mut theirs = vec![
        "-Clink-arg=-nostartfiles".to_owned(),
        "-Clink-arg=-Wl,--build-id=none".to_owned(),
    ];
    if let Ok(linker) = std::env::var("RUSTC_LINKER") {
        theirs.push(format!("-Clinker={linker}"));
    }
    // The last attempt is the build's linker again, without the option that keeps the toolchain's
    // own startup objects out: a toolchain built without rust-lld, such as the one in a box,
    // rejects it on its gnu targets, which would otherwise stop both attempts above.
    let mut said = String::new();
    for (at, (linker, self_contained)) in [(&own, true), (&theirs, true), (&theirs, false)]
        .into_iter()
        .enumerate()
    {
        match compile(&target, &out, linker, self_contained).and_then(|()| stands_alone(&out)) {
            Ok(()) => {
                if at > 0 {
                    println!(
                        "cargo:warning=the init's image is linked by the build's linker: {said}"
                    );
                }
                return;
            }
            Err(why) => said.push_str(&why),
        }
    }
    panic!("the init's image did not build for {target}:\n{said}");
}

/// Whether the image is a program the kernel runs with nothing else: a
/// 64-bit little-endian executable at a fixed address, with no interpreter
/// and nothing to link at run time.
fn stands_alone(image: &Path) -> Result<(), String> {
    const EXECUTABLE: u64 = 2;
    const DYNAMIC: u64 = 2;
    const INTERPRETER: u64 = 3;
    let bytes = std::fs::read(image).map_err(|e| format!("reading the image: {e}\n"))?;
    let number = |at: usize, len: usize| {
        bytes.get(at..at + len).map(|field| {
            field
                .iter()
                .rev()
                .fold(0u64, |n, byte| n << 8 | u64::from(*byte))
        })
    };
    let short = || "the image is cut short\n".to_owned();
    if bytes.get(..6) != Some(b"\x7fELF\x02\x01") {
        return Err("the image is not a 64-bit little-endian ELF file\n".to_owned());
    }
    if number(16, 2).ok_or_else(short)? != EXECUTABLE {
        return Err("the image is not an executable at a fixed address\n".to_owned());
    }
    let headers = usize::try_from(number(32, 8).ok_or_else(short)?).map_err(|_| short())?;
    let size = usize::try_from(number(54, 2).ok_or_else(short)?).map_err(|_| short())?;
    let count = usize::try_from(number(56, 2).ok_or_else(short)?).map_err(|_| short())?;
    for header in 0..count {
        let kind = number(headers + header * size, 4).ok_or_else(short)?;
        if kind == DYNAMIC || kind == INTERPRETER {
            return Err("the image needs a loader\n".to_owned());
        }
    }
    Ok(())
}

fn compile(
    target: &str,
    out: &Path,
    linker: &[String],
    self_contained: bool,
) -> Result<(), String> {
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let ran = Command::new(rustc)
        .args([
            "--edition=2024",
            "--crate-type=bin",
            "--crate-name=box_init",
        ])
        .args(["--target", target])
        .args([
            "-Dwarnings",
            "-Cpanic=abort",
            "-Copt-level=s",
            "-Cstrip=symbols",
        ])
        .arg("-Crelocation-model=static")
        .args(self_contained.then_some("-Clink-self-contained=no"))
        .args(["-Clink-arg=-static", "-Clink-arg=-nostdlib"])
        .args(linker)
        .arg("-o")
        .arg(out)
        .arg("image/main.rs")
        .output()
        .map_err(|e| format!("running rustc: {e}\n"))?;
    if ran.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{linker:?}: {}\n",
            String::from_utf8_lossy(&ran.stderr)
        ))
    }
}
