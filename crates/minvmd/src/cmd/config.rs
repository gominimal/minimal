//! `minvmd config` subcommand (#747, R9.5, R9.6).
//!
//! `config show` prints the effective per-VM resource configuration; `config
//! set` validates resource parameters against host capacity and persists them to
//! `config.toml` for consumption at the next boot (R9.7). Validation rejects
//! structurally invalid values and *warns* (non-fatally) on over-allocation —
//! the proactive half of #747's warnings pillar.

use anyhow::{Context as _, Result, bail};

use switch::bep_host::DEFAULT_PER_SOURCE_CAP;

use crate::cmd::{
    DEFAULT_VM_RAM_MIB, DEFAULT_VM_VCPUS, MAX_BEP_PER_BOX_CAP, env_bep_per_box_cap, env_ram_mib,
    env_vcpus,
};
use crate::config::ResourceConfig;
use crate::state::host_dir;

/// Minimum guest RAM in MiB; below this the guest cannot reach userspace (see
/// [`crate::cmd::DEFAULT_VM_RAM_MIB`]).
pub const MIN_RAM_MIB: u32 = 512;

/// The units `--ram` refuses a size without, named in every parse error.
const RAM_UNITS_HINT: &str = "give a size in GB or MB, such as 32GB or 512MB";

/// Parse a `--ram` size: a whole number directly followed by `GB`/`gb`
/// (1024 MB) or `MB`/`mb` (1 MiB), returned in MiB. The units are binary on
/// purpose; there are no decimal units, and a bare number, a fraction, any
/// other unit or a space before the unit is refused. A whole number of GB or
/// MB is always a whole number of MB, so the result is exact.
///
/// # Errors
///
/// A message for clap to print after the value it refused.
pub fn parse_ram_size(raw: &str) -> Result<u32, String> {
    let digits = raw.bytes().take_while(u8::is_ascii_digit).count();
    let (number, unit) = raw.split_at(digits);
    let per_unit: u32 = match unit {
        "GB" | "gb" => 1024,
        "MB" | "mb" => 1,
        "" => return Err(format!("the size has no unit; {RAM_UNITS_HINT}")),
        _ if unit.starts_with('.') => {
            return Err(format!(
                "the size must be a whole number of MB; {RAM_UNITS_HINT}"
            ));
        }
        _ => return Err(format!("the size has an unknown unit; {RAM_UNITS_HINT}")),
    };
    if number.is_empty() {
        return Err(format!("the size has no number; {RAM_UNITS_HINT}"));
    }
    number
        .parse::<u32>()
        .ok()
        .and_then(|n| n.checked_mul(per_unit))
        .ok_or_else(|| "the size is too large".to_string())
}

/// A RAM size in MiB as a person reads it: whole `GB` when it divides
/// evenly, else `MB`, both binary like [`parse_ram_size`] (`32GB`, `512MB`).
#[must_use]
pub fn format_ram(mib: u32) -> String {
    if mib != 0 && mib.is_multiple_of(1024) {
        format!("{}GB", mib / 1024)
    } else {
        format!("{mib}MB")
    }
}

/// Host resource capacity used to gate `config set` (R9.6).
#[derive(Debug, Clone, Copy)]
pub struct HostCapacity {
    /// Logical CPU count.
    pub logical_cores: u32,
    /// Total physical memory in MiB.
    pub total_mib: u32,
}

impl HostCapacity {
    /// Probe the host: logical cores via std, total memory via sysinfo.
    #[must_use]
    pub fn probe() -> Self {
        let logical_cores = crate::cmd::host_logical_cores();
        // An unreadable total is unknown, not zero: `u32::MAX` raises no
        // over-allocation warning.
        let total_mib = sysinfo::System::new().map_or(u32::MAX, |mut sys| {
            sys.refresh_memory();
            u32::try_from(sys.total_memory() / (1024 * 1024)).unwrap_or(u32::MAX)
        });
        Self {
            logical_cores,
            total_mib,
        }
    }
}

/// Validate requested resource parameters against `host` (R9.6). Returns the
/// (possibly empty) list of non-fatal over-allocation warnings, or an error for
/// a structurally invalid value. Pure — capacity is injected so it is testable
/// without probing the real host.
fn validate_resources(
    vcpus: Option<u8>,
    ram_mib: Option<u32>,
    host: HostCapacity,
) -> Result<Vec<String>> {
    let mut warnings = Vec::new();

    if let Some(v) = vcpus {
        if v == 0 {
            bail!("--vcpus must be at least 1");
        }
        let max = crate::cmd::max_vm_vcpus(host.logical_cores);
        if v > max {
            bail!(
                "--vcpus must be at most {max} on this host ({} logical cores minus a \
                 {}-core reserve for the host side)",
                host.logical_cores,
                crate::cmd::VCPU_HOST_RESERVE
            );
        }
        // Reachable only when the DEFAULT_VM_VCPUS floor lifts the ceiling
        // above the core count (tiny hosts); otherwise the ceiling rejects
        // oversubscription before this warning can fire.
        if u32::from(v) > host.logical_cores {
            warnings.push(format!(
                "requested {v} vcpus exceeds the host's {} logical cores; the VM will \
                 oversubscribe and contend for CPU",
                host.logical_cores
            ));
        }
    }

    if let Some(m) = ram_mib {
        if m < MIN_RAM_MIB {
            bail!(
                "--ram must be at least {} (the floor to reach userspace)",
                format_ram(MIN_RAM_MIB)
            );
        }
        if m > host.total_mib {
            warnings.push(format!(
                "requested {} of RAM exceeds the host's {} of memory; the VM may fail to \
                 boot or thrash",
                format_ram(m),
                format_ram(host.total_mib)
            ));
        }
        // The x86_64 guest RAM must avoid the 32-bit MMIO/PCI hole (~3–4 GiB),
        // which mis-places the initramfs and panics the kernel (see
        // DEFAULT_VM_RAM_MIB). aarch64 has no such low hole.
        #[cfg(target_arch = "x86_64")]
        if (3073..=6143).contains(&m) {
            warnings.push(format!(
                "{} straddles the x86_64 MMIO hole (about 3GB to 4GB) and can panic the guest \
                 kernel at boot; use 3GB or less, or 6GB or more",
                format_ram(m)
            ));
        }
    }

    Ok(warnings)
}

/// Validate a requested per-box cap on Box Egress Proxy connections: a box
/// with a cap of zero can open no connection to the proxy, so zero is
/// refused. A cap above [`MAX_BEP_PER_BOX_CAP`] is refused too, because each
/// slot holds sockets and buffers for every registered box.
fn validate_bep_per_box_cap(cap: Option<u32>) -> Result<()> {
    if cap == Some(0) {
        bail!("--bep-per-box-cap must be at least 1");
    }
    if cap.is_some_and(|c| c > MAX_BEP_PER_BOX_CAP) {
        bail!("--bep-per-box-cap must be at most {MAX_BEP_PER_BOX_CAP}");
    }
    Ok(())
}

/// Run `minvmd config set`: validate, merge into the persisted config, and save.
pub fn run_set(
    vcpus: Option<u8>,
    ram_mib: Option<u32>,
    bep_per_box_cap: Option<u32>,
) -> Result<()> {
    if vcpus.is_none() && ram_mib.is_none() && bep_per_box_cap.is_none() {
        bail!("nothing to set: pass --vcpus, --ram or --bep-per-box-cap");
    }

    validate_bep_per_box_cap(bep_per_box_cap)?;
    let warnings = validate_resources(vcpus, ram_mib, HostCapacity::probe())?;

    let dir = host_dir();
    // `StateDir::new` creates the host dir (a `config set` can precede any
    // lifecycle command, so it may not exist yet). Serialize the whole
    // read-modify-write under the shared lifecycle lock so two concurrent
    // `config set`s cannot lose one field's update to a last-writer-wins rename.
    let state_dir = crate::state::StateDir::new(dir.clone()).context("opening state dir")?;
    let mut lock = state_dir
        .lifecycle_lock()
        .context("opening lifecycle lock")?;
    let _guard = lock.write().context("acquiring lifecycle write lock")?;

    let mut cfg = ResourceConfig::read(&dir).context("reading existing resource config")?;
    if let Some(v) = vcpus {
        cfg.vcpus = Some(v);
    }
    if let Some(m) = ram_mib {
        cfg.ram_mib = Some(m);
    }
    if let Some(cap) = bep_per_box_cap {
        cfg.bep_per_box_cap = Some(cap);
    }
    cfg.write(&dir).context("persisting resource config")?;

    for w in &warnings {
        eprintln!("warning: {w}");
    }
    println!(
        "saved: vcpus={}, ram={}, bep_per_box_cap={} (takes effect on next boot)",
        describe(cfg.vcpus, DEFAULT_VM_VCPUS),
        describe(cfg.ram_mib.map(format_ram), format_ram(DEFAULT_VM_RAM_MIB)),
        describe(cfg.bep_per_box_cap, DEFAULT_PER_SOURCE_CAP),
    );
    Ok(())
}

/// Run `minvmd config show`: print the effective configuration and each value's
/// source (`env` / `config` / `default`).
pub fn run_show(json: bool) -> Result<()> {
    let cfg = ResourceConfig::read(&host_dir()).context("reading resource config")?;
    let vcpus = crate::cmd::effective_vcpus();
    let ram_mib = crate::cmd::effective_ram_mib();
    let vcpus_source = source(env_vcpus().is_some(), cfg.vcpus.is_some());
    let ram_source = source(env_ram_mib().is_some(), cfg.ram_mib.is_some());
    let (bep_cap, bep_cap_source) =
        crate::cmd::resolve_bep_per_box_cap(env_bep_per_box_cap(), cfg.bep_per_box_cap);
    let bep_cap_source = bep_cap_source.label();

    if json {
        let out = serde_json_lenient::json!({
            "vcpus": vcpus,
            "ram_mib": ram_mib,
            "vcpus_source": vcpus_source,
            "ram_mib_source": ram_source,
            "bep_per_box_cap": bep_cap,
            "bep_per_box_cap_source": bep_cap_source,
        });
        println!("{out}");
    } else {
        println!("vcpus           = {vcpus} ({vcpus_source})");
        println!("ram             = {} ({ram_source})", format_ram(ram_mib));
        println!("bep_per_box_cap = {bep_cap} ({bep_cap_source})");
    }
    Ok(())
}

/// Render a persisted-or-default value for the confirmation line.
fn describe<T: std::fmt::Display>(value: Option<T>, default: impl std::fmt::Display) -> String {
    value.map_or_else(|| format!("{default} (default)"), |v| v.to_string())
}

/// Which layer supplied the effective value: env override, persisted config, or
/// the built-in default (matching [`crate::cmd::effective_ram_mib`] precedence).
fn source(from_env: bool, from_config: bool) -> &'static str {
    if from_env {
        "env"
    } else if from_config {
        "config"
    } else {
        "default"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // 8 logical cores → a host-derived vcpu ceiling of 6 (cores minus the
    // 2-core host reserve), so the over-ceiling *rejection* is testable.
    const HOST: HostCapacity = HostCapacity {
        logical_cores: 8,
        total_mib: 16384,
    };

    // Small enough that the DEFAULT_VM_VCPUS floor lifts the ceiling above the
    // core count, keeping the oversubscription *warning* path reachable.
    const TINY_HOST: HostCapacity = HostCapacity {
        logical_cores: 1,
        total_mib: 16384,
    };

    #[test]
    fn valid_values_within_capacity_have_no_warnings() {
        let warns = validate_resources(Some(6), Some(8192), HOST).expect("valid");
        assert!(warns.is_empty(), "got: {warns:?}");
    }

    #[test]
    fn zero_vcpus_is_rejected() {
        let err = validate_resources(Some(0), None, HOST).unwrap_err();
        assert!(err.to_string().contains("at least 1"), "got: {err}");
    }

    #[test]
    fn vcpus_over_host_derived_ceiling_is_rejected() {
        let max = crate::cmd::max_vm_vcpus(HOST.logical_cores);
        let err = validate_resources(Some(max + 1), None, HOST).unwrap_err();
        assert!(err.to_string().contains("at most"), "got: {err}");
    }

    #[test]
    fn ram_below_floor_is_rejected() {
        let err = validate_resources(None, Some(256), HOST).unwrap_err();
        assert!(err.to_string().contains("at least 512"), "got: {err}");
    }

    #[test]
    fn over_core_and_over_mem_warn_but_succeed() {
        // 2 vcpus on a 1-core host: within the floored ceiling (2) but above
        // the core count, so it warns instead of rejecting.
        let warns = validate_resources(Some(2), Some(65536), TINY_HOST).expect("warn, not error");
        assert!(
            warns.iter().any(|w| w.contains("vcpus")),
            "expected an over-core warning: {warns:?}"
        );
        assert!(
            warns.iter().any(|w| w.contains("memory")),
            "expected an over-memory warning: {warns:?}"
        );
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn x86_mmio_hole_range_warns() {
        let warns = validate_resources(None, Some(4096), HOST).expect("warn, not error");
        assert!(
            warns.iter().any(|w| w.contains("MMIO hole")),
            "expected an MMIO-hole warning: {warns:?}"
        );
    }

    #[test]
    fn zero_bep_per_box_cap_is_rejected() {
        let err = validate_bep_per_box_cap(Some(0)).unwrap_err();
        assert_eq!(err.to_string(), "--bep-per-box-cap must be at least 1");
        validate_bep_per_box_cap(Some(1)).expect("one is a valid cap");
        validate_bep_per_box_cap(Some(128)).expect("128 is a valid cap");
        validate_bep_per_box_cap(None).expect("unset is valid");
    }

    #[test]
    fn bep_per_box_cap_above_the_maximum_is_rejected() {
        let err = validate_bep_per_box_cap(Some(4_000_000_000)).unwrap_err();
        assert_eq!(err.to_string(), "--bep-per-box-cap must be at most 1024");
        validate_bep_per_box_cap(Some(MAX_BEP_PER_BOX_CAP)).expect("the maximum is valid");
    }

    #[test]
    fn ram_size_takes_gb_and_mb_in_either_case() {
        assert_eq!(parse_ram_size("32GB"), Ok(32768));
        assert_eq!(parse_ram_size("32gb"), Ok(32768));
        assert_eq!(parse_ram_size("512MB"), Ok(512));
        assert_eq!(parse_ram_size("512mb"), Ok(512));
        assert_eq!(parse_ram_size("3072MB"), Ok(3072));
    }

    #[test]
    fn ram_size_refusals_name_both_units() {
        let hint = "give a size in GB or MB, such as 32GB or 512MB";
        for (raw, why) in [
            ("32768", "the size has no unit"),
            ("32GiB", "the size has an unknown unit"),
            ("32MiB", "the size has an unknown unit"),
            ("32Gb", "the size has an unknown unit"),
            ("32 GB", "the size has an unknown unit"),
            ("32G", "the size has an unknown unit"),
            ("1.5GB", "the size must be a whole number of MB"),
            ("GB", "the size has no number"),
            ("-1GB", "the size has an unknown unit"),
        ] {
            assert_eq!(parse_ram_size(raw), Err(format!("{why}; {hint}")), "{raw}");
        }
    }

    #[test]
    fn ram_size_that_overflows_is_refused() {
        assert_eq!(
            parse_ram_size("4194304GB"),
            Err("the size is too large".to_string())
        );
    }

    #[test]
    fn ram_prints_as_gb_when_whole_else_mb() {
        assert_eq!(format_ram(32768), "32GB");
        assert_eq!(format_ram(1024), "1GB");
        assert_eq!(format_ram(512), "512MB");
        assert_eq!(format_ram(3000), "3000MB");
    }

    #[test]
    fn ram_floor_refusal_speaks_in_mb() {
        let err = validate_resources(None, Some(256), HOST).unwrap_err();
        assert_eq!(
            err.to_string(),
            "--ram must be at least 512MB (the floor to reach userspace)"
        );
    }

    #[test]
    fn over_memory_warning_speaks_in_gb() {
        let warns = validate_resources(None, Some(65536), HOST).expect("warn, not error");
        assert!(
            warns.contains(
                &"requested 64GB of RAM exceeds the host's 16GB of memory; the VM may fail \
                  to boot or thrash"
                    .to_string()
            ),
            "got: {warns:?}"
        );
    }

    #[test]
    fn source_precedence_is_env_then_config_then_default() {
        assert_eq!(source(true, true), "env");
        assert_eq!(source(false, true), "config");
        assert_eq!(source(false, false), "default");
    }
}
