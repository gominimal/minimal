//! `minvmd status` prints the daemon state, or with `--row <name>` one box's row read through the
//! control socket. Exit codes are 0 for a running daemon or a live row, 1 for a stopped daemon or
//! the no-row marker, and 2 when the advisory read lock on `lifecycle.lock` cannot be taken.

use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context as _, Result};
use serde::Serialize;

use crate::lifecycle::Lifecycle;
use crate::metrics::VmMetrics;
use crate::state::{State, StateDir};
use minimald_rpc::{BoxControlReply, BoxControlRequest, BoxRow, ReadRowRequest};

#[derive(Debug, PartialEq, Eq)]
pub enum StatusExit {
    Running,
    Stopped,
    LockContention,
    Row,
    NoRow,
}

impl StatusExit {
    pub fn code(&self) -> i32 {
        match self {
            Self::Running => 0,
            Self::Stopped => 1,
            Self::LockContention => 2,
            Self::Row => 0,
            Self::NoRow => 1,
        }
    }
}

pub fn run(json: bool, row: Option<String>) -> Result<StatusExit> {
    match row {
        Some(name) => run_row_read(json, &name),
        None => run_with_state_dir(json, StateDir::default_path()),
    }
}

/// The daemon answers the read from memory, so a read that outlives this is not being answered.
const ROW_READ_TIMEOUT: Duration = Duration::from_secs(10);

enum RowRead {
    Row(BoxRow),
    NoRow { name: String },
}

fn run_row_read(json: bool, name: &str) -> Result<StatusExit> {
    let sock_path = crate::control::resolve_control_sock()
        .context("resolving the VM host daemon's control socket")?;
    let reply = read_box_row(&sock_path, name)?;
    let read = match reply {
        BoxControlReply::Row(row) => RowRead::Row(row),
        BoxControlReply::NoRow { name, .. } => RowRead::NoRow { name },
        other => anyhow::bail!(
            "the VM host daemon answered the row read for {name:?} with another \
             verb's reply: {other:?}"
        ),
    };
    println!("{}", row_read_text(&read, json)?);
    Ok(match read {
        RowRead::Row(_) => StatusExit::Row,
        RowRead::NoRow { .. } => StatusExit::NoRow,
    })
}

/// The read answers what the daemon's table holds, never what this process could derive from the
/// state dir.
fn read_box_row(sock_path: &Path, name: &str) -> Result<BoxControlReply> {
    let mut stream = UnixStream::connect(sock_path).with_context(|| {
        format!(
            "connecting the VM host daemon's control socket at {}",
            sock_path.display()
        )
    })?;
    stream
        .set_read_timeout(Some(ROW_READ_TIMEOUT))
        .context("setting the row read's reply timeout")?;
    let mut line = serde_json_lenient::to_string(&BoxControlRequest::ReadRow(ReadRowRequest {
        name: name.to_string(),
    }))
    .context("serialising the row read request")?;
    line.push('\n');
    stream
        .write_all(line.as_bytes())
        .context("writing the row read request")?;
    let mut reply = String::new();
    BufReader::new(&mut stream)
        .read_line(&mut reply)
        .context("reading the row read reply")?;
    if reply.trim().is_empty() {
        anyhow::bail!(
            "the VM host daemon closed its control socket without answering the row read"
        );
    }
    serde_json_lenient::from_str(reply.trim())
        .with_context(|| format!("the VM host daemon's row read reply did not parse: {reply}"))
}

fn row_read_text(read: &RowRead, json: bool) -> Result<String> {
    match read {
        RowRead::Row(row) if json => {
            Ok(serde_json_lenient::to_string(row).context("serialising the box row")?)
        }
        RowRead::NoRow { name } if json => {
            Ok(serde_json_lenient::to_string(&BoxControlReply::NoRow {
                name: name.clone(),
                no_row: true,
            })
            .context("serialising the no-row marker")?)
        }
        RowRead::Row(row) => Ok(format!(
            "box {} switch {} allow [{}] declared [{}] runtime [{}]",
            row.name,
            row.switch_address,
            row.egress_allow_list.join(","),
            ports_text(&row.declared_ports),
            ports_text(&row.runtime_ports),
        )),
        RowRead::NoRow { name } => Ok(format!("no row for {name}")),
    }
}

fn ports_text(ports: &[u16]) -> String {
    ports
        .iter()
        .map(|port| port.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

fn run_with_state_dir(json: bool, dir: std::path::PathBuf) -> Result<StatusExit> {
    let state_dir = StateDir::new(dir).context("opening state dir")?;

    // Dropped before effective_state, which may take the write lock to repair stale state. A lock
    // from the same process would deadlock otherwise.
    {
        let rw = state_dir
            .lifecycle_lock()
            .context("opening lifecycle lock")?;
        if rw.try_read().is_err() {
            return Ok(StatusExit::LockContention);
        }
    }

    let state = state_dir.effective_state().context("reading state")?;

    let uptime_seconds = state.started_at.and_then(|started| {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs();
        Some(now.saturating_sub(started))
    });

    let metrics = match (state.lifecycle, state.vmm_pid) {
        (Lifecycle::Running, Some(pid)) => crate::metrics::sample(pid),
        _ => None,
    };

    let (vcpus, ram_mib) = reported_resources(&state);
    let report = build_report(&state, uptime_seconds, vcpus, ram_mib, metrics);

    if json {
        print_json(&report)?;
    } else {
        print_human(&report);
    }

    Ok(match state.lifecycle {
        Lifecycle::Running => StatusExit::Running,
        _ => StatusExit::Stopped,
    })
}

/// `vcpus` and `ram_mib` are what the running VM booted with, or the next-boot resolution when
/// stopped. `metrics` is `null` unless the VM is running.
#[derive(Debug, Serialize)]
struct StatusReport {
    state: &'static str,
    vmm_pid: Option<u32>,
    uptime_seconds: Option<u64>,
    vcpus: u8,
    ram_mib: u32,
    metrics: Option<VmMetrics>,
}

fn build_report(
    state: &State,
    uptime_seconds: Option<u64>,
    vcpus: u8,
    ram_mib: u32,
    metrics: Option<VmMetrics>,
) -> StatusReport {
    StatusReport {
        state: lifecycle_state_str(state.lifecycle),
        vmm_pid: state.vmm_pid,
        uptime_seconds,
        vcpus,
        ram_mib,
        metrics,
    }
}

/// A running VM reports the values it booted with, not a later `config set`'s next-boot values.
/// Otherwise the effective next-boot resolution is reported.
fn reported_resources(state: &State) -> (u8, u32) {
    match (state.lifecycle, state.booted_vcpus, state.booted_ram_mib) {
        (Lifecycle::Running, Some(vcpus), Some(ram_mib)) => (vcpus, ram_mib),
        // One config read, so the (vcpus, ram_mib) pair cannot tear.
        _ => crate::cmd::effective_resources(),
    }
}

fn lifecycle_state_str(lc: Lifecycle) -> &'static str {
    match lc {
        Lifecycle::NotProvisioned | Lifecycle::Stopped => "stopped",
        Lifecycle::Starting => "starting",
        Lifecycle::Running => "running",
        Lifecycle::Stopping => "stopping",
    }
}

fn print_json(report: &StatusReport) -> Result<()> {
    let json = serde_json_lenient::to_string(report).context("serialising status report")?;
    println!("{json}");
    Ok(())
}

fn print_human(report: &StatusReport) {
    if report.state != "running" {
        println!("{}", report.state);
        return;
    }
    let uptime = report.uptime_seconds.unwrap_or(0);
    let pid = report
        .vmm_pid
        .map(|p| p.to_string())
        .unwrap_or_else(|| "unknown".to_string());
    println!(
        "running (pid={pid}, uptime={uptime}s, vcpus={}, ram={})",
        report.vcpus,
        crate::cmd::config::format_ram(report.ram_mib)
    );
    if let Some(m) = &report.metrics {
        println!(
            "  cpu={:.1}% rss={}MiB disk_r={}MiB disk_w={}MiB",
            m.cpu_percent,
            m.resident_bytes / (1024 * 1024),
            m.disk_read_bytes / (1024 * 1024),
            m.disk_written_bytes / (1024 * 1024),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lifecycle::Lifecycle;
    use crate::state::State;

    fn make_state_dir(tmp: &tempfile::TempDir) -> StateDir {
        StateDir::new(tmp.path().to_path_buf()).expect("StateDir::new")
    }

    #[test]
    fn not_provisioned_exits_stopped() {
        let tmp = tempfile::tempdir().unwrap();
        let exit = run_with_state_dir(false, tmp.path().to_path_buf()).unwrap();
        assert_eq!(exit, StatusExit::Stopped);
    }

    #[test]
    fn stopped_state_exits_stopped() {
        let tmp = tempfile::tempdir().unwrap();
        let sd = make_state_dir(&tmp);
        sd.write_state(&State::stopped()).unwrap();
        let exit = run_with_state_dir(false, tmp.path().to_path_buf()).unwrap();
        assert_eq!(exit, StatusExit::Stopped);
    }

    #[test]
    fn running_state_exits_running() {
        let tmp = tempfile::tempdir().unwrap();
        let sd = make_state_dir(&tmp);
        sd.write_state(&State {
            lifecycle: Lifecycle::Running,
            vmm_pid: Some(12345),
            started_at: Some(1_700_000_000),
            ..State::stopped()
        })
        .unwrap();
        let _lock = sd.try_acquire_alive_lock().unwrap().expect("acquire");
        let exit = run_with_state_dir(false, tmp.path().to_path_buf()).unwrap();
        assert_eq!(exit, StatusExit::Running);
    }

    #[test]
    fn stale_running_state_exits_stopped_and_repairs() {
        let tmp = tempfile::tempdir().unwrap();
        let sd = make_state_dir(&tmp);
        sd.write_state(&State {
            lifecycle: Lifecycle::Running,
            vmm_pid: Some(12345),
            started_at: Some(1_700_000_000),
            ..State::stopped()
        })
        .unwrap();
        let exit = run_with_state_dir(false, tmp.path().to_path_buf()).unwrap();
        assert_eq!(exit, StatusExit::Stopped);
        assert_eq!(sd.read_state().unwrap().lifecycle, Lifecycle::Stopped);
    }

    #[test]
    fn starting_state_exits_stopped() {
        let tmp = tempfile::tempdir().unwrap();
        let sd = make_state_dir(&tmp);
        sd.write_state(&State {
            lifecycle: Lifecycle::Starting,
            vmm_pid: None,
            started_at: None,
            ..State::stopped()
        })
        .unwrap();
        let _lock = sd.try_acquire_alive_lock().unwrap().expect("acquire");
        let exit = run_with_state_dir(false, tmp.path().to_path_buf()).unwrap();
        assert_eq!(exit, StatusExit::Stopped);
    }

    #[test]
    fn json_output_contains_required_fields() {
        let tmp = tempfile::tempdir().unwrap();
        let sd = make_state_dir(&tmp);
        sd.write_state(&State {
            lifecycle: Lifecycle::Running,
            vmm_pid: Some(99),
            started_at: Some(0),
            ..State::stopped()
        })
        .unwrap();
        let _lock = sd.try_acquire_alive_lock().unwrap().expect("acquire");
        let exit = run_with_state_dir(true, tmp.path().to_path_buf()).unwrap();
        assert_eq!(exit, StatusExit::Running);
    }

    #[test]
    fn lock_contention_exits_2() {
        let tmp = tempfile::tempdir().unwrap();
        let sd = make_state_dir(&tmp);

        let mut lock = sd.lifecycle_lock().unwrap();
        let _held = lock.write().unwrap();

        let exit = run_with_state_dir(false, tmp.path().to_path_buf()).unwrap();
        assert_eq!(exit, StatusExit::LockContention);
    }

    #[test]
    fn report_schema_when_stopped_has_null_metrics() {
        let report = build_report(&State::stopped(), None, 2, 2048, None);
        let v = serde_json_lenient::to_value(&report).unwrap();
        for key in [
            "state",
            "vmm_pid",
            "uptime_seconds",
            "vcpus",
            "ram_mib",
            "metrics",
        ] {
            assert!(v.get(key).is_some(), "status --json must contain {key}");
        }
        assert_eq!(v["state"], "stopped");
        assert!(v["metrics"].is_null(), "metrics must be null when stopped");
    }

    #[test]
    fn running_reports_booted_snapshot_not_next_boot_resolution() {
        let state = State {
            lifecycle: Lifecycle::Running,
            vmm_pid: Some(1),
            started_at: Some(0),
            booted_vcpus: Some(4),
            booted_ram_mib: Some(2048),
        };
        assert_eq!(reported_resources(&state), (4, 2048));
    }

    #[test]
    fn report_when_running_includes_metrics() {
        let state = State {
            lifecycle: Lifecycle::Running,
            vmm_pid: Some(1),
            started_at: Some(0),
            ..State::stopped()
        };
        let metrics = VmMetrics {
            cpu_percent: 12.5,
            resident_bytes: 1024 * 1024 * 1024,
            disk_read_bytes: 0,
            disk_written_bytes: 0,
        };
        let report = build_report(&state, Some(42), 4, 1024, Some(metrics));
        let v = serde_json_lenient::to_value(&report).unwrap();
        assert_eq!(v["state"], "running");
        assert_eq!(v["vcpus"], 4);
        assert!(
            !v["metrics"].is_null(),
            "metrics must be present when running"
        );
        assert_eq!(v["metrics"]["resident_bytes"], 1024 * 1024 * 1024u64);
    }

    fn live_row() -> minimald_rpc::BoxRow {
        minimald_rpc::BoxRow {
            name: "web".to_string(),
            box_id: minimald_rpc::BoxId::from_bytes([
                0x01, 0x95, 0x65, 0x5f, 0x7f, 0x1e, 0x7a, 0xbc, 0x9d, 0x1f, 0x2a, 0x3b, 0x4c, 0x5d,
                0x6e, 0x7f,
            ]),
            switch_address: "100.64.0.9".parse().unwrap(),
            egress_allow_list: vec!["10.0.0.0/8".to_string()],
            declared_ports: vec![8080],
            runtime_ports: vec![3000, 3001],
        }
    }

    #[derive(serde::Deserialize)]
    struct NoRowShape {
        name: String,
        no_row: bool,
    }

    #[test]
    fn row_read_text_names_the_row_and_the_no_row_marker() {
        let row = RowRead::Row(live_row());
        assert_eq!(
            row_read_text(&row, false).unwrap(),
            "box web switch 100.64.0.9 allow [10.0.0.0/8] declared [8080] runtime [3000,3001]",
            "the human line carries every fact the row read answers with"
        );
        let json: minimald_rpc::BoxRow =
            serde_json_lenient::from_str(&row_read_text(&row, true).unwrap()).unwrap();
        assert_eq!(json, live_row(), "the --json text is the row's own shape");

        let no_row = RowRead::NoRow {
            name: "web".to_string(),
        };
        assert_eq!(
            row_read_text(&no_row, false).unwrap(),
            "no row for web",
            "the human line says the name asked about has no row"
        );
        let json: NoRowShape =
            serde_json_lenient::from_str(&row_read_text(&no_row, true).unwrap()).unwrap();
        assert_eq!(json.name, "web");
        assert!(json.no_row, "the marker keeps the shape its own");
    }

    #[test]
    fn row_read_sends_the_read_and_parses_the_answer() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("control.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let (sent_tx, sent_rx) = std::sync::mpsc::channel::<String>();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            std::io::BufReader::new(&mut stream)
                .read_line(&mut line)
                .unwrap();
            sent_tx.send(line).unwrap();
            let mut reply =
                serde_json_lenient::to_string(&minimald_rpc::BoxControlReply::Row(live_row()))
                    .unwrap();
            reply.push('\n');
            use std::io::Write as _;
            stream.write_all(reply.as_bytes()).unwrap();
        });
        let answered = read_box_row(&sock, "web").unwrap();
        server.join().unwrap();

        let sent: minimald_rpc::BoxControlRequest =
            serde_json_lenient::from_str(&sent_rx.recv().unwrap())
                .expect("the row read's request line parses as the control protocol");
        match sent {
            minimald_rpc::BoxControlRequest::ReadRow(request) => assert_eq!(
                request.name, "web",
                "the read asks about the name it was given"
            ),
            other => panic!("the row read sent {other:?}"),
        }
        match answered {
            minimald_rpc::BoxControlReply::Row(row) => {
                assert_eq!(
                    row.switch_address,
                    "100.64.0.9".parse::<std::net::Ipv4Addr>().unwrap()
                );
                assert_eq!(row.runtime_ports, vec![3000, 3001]);
            }
            other => panic!("the row read parsed {other:?}"),
        }
    }
}
