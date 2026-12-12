//! Host-side CPU, resident-memory and disk-I/O sampling of the VMM process.
//!
//! These are host-process metrics, not guest ones. There is no pressure threshold because the host
//! cannot measure guest pressure: the VMM's RSS includes the guest's reclaimable page cache, and
//! the data volume's host allocation is a monotonic high-water mark, not the guest's free space.

use serde::Serialize;

/// Live host-visible resource usage of the VMM process.
#[derive(Debug, Clone, Serialize)]
pub struct VmMetrics {
    /// Summed across cores, so a multi-vcpu VM under load can exceed 100.
    pub cpu_percent: f32,
    /// Includes guest page cache, so it trends toward the RAM cap on a long-running VM.
    pub resident_bytes: u64,
    pub disk_read_bytes: u64,
    pub disk_written_bytes: u64,
}

/// Returns `None` when no such process exists. Blocks for [`sysinfo::MINIMUM_CPU_UPDATE_INTERVAL`],
/// because `cpu_percent` needs two samples that far apart.
#[must_use]
pub fn sample(pid: u32) -> Option<VmMetrics> {
    use sysinfo::{MINIMUM_CPU_UPDATE_INTERVAL, Pid, ProcessesToUpdate, System};

    let pid = Pid::from_u32(pid);
    let targets = ProcessesToUpdate::Some(&[pid]);

    let mut sys = System::new().ok()?;
    sys.refresh_processes(targets, true);
    sys.process(pid)?;
    std::thread::sleep(MINIMUM_CPU_UPDATE_INTERVAL);
    sys.refresh_processes(targets, true);
    let proc = sys.process(pid)?;

    let disk = proc.disk_usage();
    Some(VmMetrics {
        cpu_percent: proc.cpu_usage(),
        resident_bytes: proc.memory(),
        disk_read_bytes: disk.total_read_bytes,
        disk_written_bytes: disk.total_written_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_of_self_returns_metrics() {
        let m = sample(std::process::id()).expect("self-sample must succeed");
        assert!(m.resident_bytes > 0, "own RSS must be non-zero");
    }

    #[test]
    fn sample_of_absent_pid_returns_none() {
        assert!(sample(0).is_none());
    }
}
