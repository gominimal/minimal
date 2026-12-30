//! Drives the real `minvmd` binary's `config` and `status --json` commands against an isolated
//! `XDG_STATE_HOME`. They need no VM and run on every lane.

use std::process::Command;

/// `MINVMD_BIN` when set, for CI's split build and test runners.
fn minvmd_bin() -> std::ffi::OsString {
    std::env::var_os("MINVMD_BIN").unwrap_or_else(|| env!("CARGO_BIN_EXE_minvmd").into())
}

fn run(state_home: &std::path::Path, args: &[&str]) -> (bool, String, String) {
    let out = Command::new(minvmd_bin())
        .args(args)
        .env("XDG_STATE_HOME", state_home)
        .env_remove("MINVMD_VM_RAM_MIB")
        .env_remove("MINVMD_VM_VCPUS")
        .output()
        .expect("spawn minvmd");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn set_then_show_reports_persisted_value_and_source() {
    let tmp = tempfile::tempdir().expect("tempdir");

    let (ok, out, err) = run(tmp.path(), &["config", "set", "--ram", "3GB"]);
    assert!(ok, "config set must succeed; stderr: {err}");
    assert!(
        out.contains("ram=3GB,"),
        "the saved line speaks in GB: {out}"
    );

    let (ok, out, err) = run(tmp.path(), &["config", "show", "--json"]);
    assert!(ok, "config show must succeed; stderr: {err}");
    let v: serde_json_lenient::Value =
        serde_json_lenient::from_str(out.trim()).expect("valid JSON");
    assert_eq!(v["ram_mib"], 3072, "persisted value must be reported");
    assert_eq!(
        v["ram_mib_source"], "config",
        "a persisted value's source is config"
    );
    assert_eq!(v["vcpus_source"], "default");
}

#[test]
fn set_merges_without_clobbering_the_other_field() {
    let tmp = tempfile::tempdir().expect("tempdir");
    // 3072 MiB is off the arch defaults (2048/4096) and below the x86_64 MMIO hole. 1 vcpu is
    // below the ceiling on a 2-core runner yet differs from `DEFAULT_VM_VCPUS` (2), so both
    // distinguish a persisted value from a default.
    let (ok, _o, err) = run(tmp.path(), &["config", "set", "--ram", "3072MB"]);
    assert!(ok, "first `config set --ram` must succeed; stderr: {err}");
    let (ok, _o, err) = run(tmp.path(), &["config", "set", "--vcpus", "1"]);
    assert!(
        ok,
        "second `config set --vcpus` must succeed; stderr: {err}"
    );

    let (_ok, out, _err) = run(tmp.path(), &["config", "show", "--json"]);
    let v: serde_json_lenient::Value = serde_json_lenient::from_str(out.trim()).unwrap();
    assert_eq!(
        v["ram_mib"], 3072,
        "earlier ram_mib must survive a later set"
    );
    assert_eq!(v["vcpus"], 1);
}

#[test]
fn invalid_values_are_rejected() {
    let tmp = tempfile::tempdir().expect("tempdir");

    let (ok, _out, err) = run(tmp.path(), &["config", "set", "--vcpus", "0"]);
    assert!(!ok, "zero vcpus must be rejected");
    assert!(err.contains("at least 1"), "stderr: {err}");

    let (ok, _out, err) = run(tmp.path(), &["config", "set", "--ram", "100MB"]);
    assert!(!ok, "sub-floor ram must be rejected");
    assert!(
        err.contains("--ram must be at least 512MB (the floor to reach userspace)"),
        "stderr: {err}"
    );

    let (ok, _out, err) = run(tmp.path(), &["config", "set", "--ram", "32768"]);
    assert!(!ok, "a size without a unit must be rejected");
    assert!(
        err.contains("the size has no unit; give a size in GB or MB, such as 32GB or 512MB"),
        "stderr: {err}"
    );
}

#[test]
fn ram_mib_stays_a_hidden_alias() {
    let tmp = tempfile::tempdir().expect("tempdir");

    let (ok, _out, err) = run(tmp.path(), &["config", "set", "--ram-mib", "3072"]);
    assert!(
        ok,
        "`config set --ram-mib` must still succeed; stderr: {err}"
    );
    let (_ok, out, _err) = run(tmp.path(), &["config", "show", "--json"]);
    let v: serde_json_lenient::Value = serde_json_lenient::from_str(out.trim()).unwrap();
    assert_eq!(v["ram_mib"], 3072);

    let (ok, _out, err) = run(
        tmp.path(),
        &["config", "set", "--ram", "4GB", "--ram-mib", "4096"],
    );
    assert!(!ok, "--ram with --ram-mib must be rejected");
    assert!(err.contains("cannot be used with"), "stderr: {err}");

    let (ok, out, err) = run(tmp.path(), &["config", "set", "--help"]);
    assert!(ok, "help must succeed; stderr: {err}");
    assert!(out.contains("--ram <SIZE>"), "help names --ram: {out}");
    assert!(!out.contains("--ram-mib"), "help hides --ram-mib: {out}");
}

#[test]
fn show_prints_ram_in_gb() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (ok, _out, err) = run(tmp.path(), &["config", "set", "--ram", "3GB"]);
    assert!(ok, "config set must succeed; stderr: {err}");
    let (ok, out, err) = run(tmp.path(), &["config", "show"]);
    assert!(ok, "config show must succeed; stderr: {err}");
    assert!(
        out.contains("ram             = 3GB (config)"),
        "config show speaks in GB: {out}"
    );
}

#[test]
fn status_json_schema_when_stopped() {
    let tmp = tempfile::tempdir().expect("tempdir");
    // With no daemon running, status exits 1 but still prints JSON.
    let (_ok, out, _err) = run(tmp.path(), &["status", "--json"]);
    let v: serde_json_lenient::Value =
        serde_json_lenient::from_str(out.trim()).expect("valid JSON");
    for key in [
        "state",
        "vmm_pid",
        "uptime_seconds",
        "vcpus",
        "ram_mib",
        "metrics",
    ] {
        assert!(v.get(key).is_some(), "status --json missing {key}: {out}");
    }
    assert_eq!(v["state"], "stopped");
    assert!(v["metrics"].is_null(), "metrics null when stopped");
}
