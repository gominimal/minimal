//! Guest telemetry over vsock, end to end: records from the guest daemon reach the host spool and
//! the host's OTLP endpoint.
//!
//! Gated like `boot_integration`: `#[cfg(minvmd_libkrun)]`, `#[ignore]`, `MINVMD_E2E=1`, and
//! `MINVMD_KERNEL_PATH`, `MINVMD_ROOTFS_PATH` and `MINVMD_INITRAMFS` naming the images. The
//! initramfs must carry a minimald built from this tree.

#![cfg(minvmd_libkrun)]

mod common;

use std::io::{BufRead as _, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use serial_test::serial;

fn minvmd_bin() -> std::ffi::OsString {
    std::env::var_os("MINVMD_BIN").unwrap_or_else(|| env!("CARGO_BIN_EXE_minvmd").into())
}

/// Under /tmp so the sockets fit `sun_path`.
fn short_state_dir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("mnl")
        .tempdir_in("/tmp")
        .expect("creating isolated state dir")
}

/// Removes every ambient telemetry variable before applying `env`.
fn minvmd(state: &Path, env: &[(&str, String)], args: &[&str]) -> Output {
    let mut cmd = Command::new(minvmd_bin());
    cmd.args(args);
    for (k, _) in std::env::vars() {
        if k.starts_with("OTEL_")
            || k.starts_with("MINIMAL_")
            || k == "DO_NOT_TRACK"
            || k == "TRACEPARENT"
            || k == "RUST_LOG"
        {
            cmd.env_remove(k);
        }
    }
    cmd.env("HOME", state).env("XDG_STATE_HOME", state);
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.output().expect("spawning minvmd")
}

/// Records each request's path, content type and body, and answers `200`.
fn sink() -> (u16, Receiver<(String, String, String)>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { break };
            let mut reader = std::io::BufReader::new(stream);
            let mut request_line = String::new();
            if reader.read_line(&mut request_line).is_err() {
                continue;
            }
            let mut content_type = String::new();
            let mut length = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).is_err() || line.trim_end().is_empty() {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    match k.trim().to_ascii_lowercase().as_str() {
                        "content-length" => length = v.trim().parse().unwrap_or(0),
                        "content-type" => content_type = v.trim().to_owned(),
                        _ => {}
                    }
                }
            }
            let mut body = vec![0u8; length];
            let _ = reader.read_exact(&mut body);
            let mut stream = reader.into_inner();
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n");
            let path = request_line
                .split_whitespace()
                .nth(1)
                .unwrap_or_default()
                .to_owned();
            let _ = tx.send((
                path,
                content_type,
                String::from_utf8_lossy(&body).into_owned(),
            ));
        }
    });
    (port, rx)
}
/// The host's files, then the guest spools under `guest/<vm>/`.
#[expect(
    clippy::unwrap_used,
    reason = "a test helper: an unreadable spool must fail the test loudly"
)]
fn spool_files(spool: &Path) -> Vec<std::path::PathBuf> {
    fn jsonl_in(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        let mut files: Vec<_> = rd
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|x| x == "jsonl"))
            .collect();
        files.sort();
        out.extend(files);
    }
    let mut out = Vec::new();
    jsonl_in(spool, &mut out);
    if let Ok(vms) = std::fs::read_dir(spool.join("guest")) {
        let mut dirs: Vec<_> = vms.map(|e| e.unwrap().path()).collect();
        dirs.sort();
        for vm in dirs {
            jsonl_in(&vm, &mut out);
        }
    }
    out
}

fn spool_lines(spool: &Path) -> Vec<String> {
    let mut out = Vec::new();
    for p in spool_files(spool) {
        for l in std::fs::read_to_string(&p).unwrap().lines() {
            out.push(l.to_owned());
        }
    }
    out
}

#[test]
#[serial]
#[ignore = "gated MINVMD_E2E=1; requires libkrun + kernel/rootfs/initramfs built from this tree"]
fn the_guest_daemons_records_reach_the_host_spool_and_endpoint_over_vsock() {
    if !common::e2e() {
        common::skip_or_fail("otel_vsock_integration", "MINVMD_E2E != 1");
        return;
    }
    for var in [
        "MINVMD_KERNEL_PATH",
        "MINVMD_ROOTFS_PATH",
        "MINVMD_INITRAMFS",
    ] {
        assert!(
            std::env::var(var).is_ok(),
            "otel_vsock_integration: {var} must be set when MINVMD_E2E=1"
        );
    }
    let state = short_state_dir();
    let spool = state.path().join("spool");
    let (port, rx) = sink();
    let env = vec![
        ("MINIMAL_TELEMETRY", "1".to_owned()),
        ("MINIMAL_OTEL_SPOOL_DIR", spool.display().to_string()),
        (
            "OTEL_EXPORTER_OTLP_ENDPOINT",
            format!("http://127.0.0.1:{port}"),
        ),
        // Must never reach the guest.
        ("OTEL_EXPORTER_OTLP_HEADERS", "x-host-only=1".to_owned()),
    ];
    let run = minvmd(state.path(), &env, &["run", "--detach", "--timeout", "120"]);
    assert!(
        run.status.success(),
        "minvmd run --detach: {}\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    let deadline = Instant::now() + Duration::from_secs(20);
    let guest_ready_in_spool = loop {
        let lines = spool_lines(&spool);
        if let Some(l) = lines
            .iter()
            .find(|l| l.contains("\"name\":\"guest.ready\""))
        {
            break l.clone();
        }
        assert!(
            Instant::now() < deadline,
            "no guest.ready in the host spool: {lines:#?}"
        );
        std::thread::sleep(Duration::from_millis(250));
    };
    let stop = minvmd(state.path(), &env, &["stop"]);
    assert!(
        stop.status.success(),
        "minvmd stop: {}",
        String::from_utf8_lossy(&stop.stderr)
    );

    assert!(
        guest_ready_in_spool.contains("\"stringValue\":\"minimald\""),
        "the forwarded line keeps the guest's service.name: {guest_ready_in_spool}"
    );
    assert!(
        guest_ready_in_spool
            .contains("{\"key\":\"minimal.forwarded_by\",\"value\":{\"stringValue\":\"minvmd\"}}"),
        "the host stamped its provenance: {guest_ready_in_spool}"
    );
    let mut bodies = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    let forwarded = loop {
        while let Ok(got) = rx.try_recv() {
            bodies.push(got);
        }
        if let Some((path, ct, body)) = bodies
            .iter()
            .find(|(_, _, b)| b.contains("\"name\":\"guest.ready\""))
        {
            break (path.clone(), ct.clone(), body.clone());
        }
        assert!(
            Instant::now() < deadline,
            "the sink got no guest.ready: {} bodies: {:?}",
            bodies.len(),
            bodies
                .iter()
                .map(|(p, c, b)| (p, c, b.len()))
                .collect::<Vec<_>>()
        );
        std::thread::sleep(Duration::from_millis(250));
    };
    assert_eq!(forwarded.0, "/v1/traces");
    assert_eq!(forwarded.1, "application/json");
    let logs_dir = state.path().join("minimal/logs");
    let cmdline = std::fs::read_dir(&logs_dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("minvmd.log"))
        .filter_map(|e| std::fs::read_to_string(e.path()).ok())
        .flat_map(|text| {
            text.lines()
                .filter_map(|l| {
                    l.split_once("\"cmdline\":\"")
                        .and_then(|(_, rest)| rest.split_once('"'))
                        .map(|(line, _)| line.to_owned())
                })
                .collect::<Vec<_>>()
        })
        .next()
        .unwrap_or_else(|| panic!("no kernel command line logged under {}", logs_dir.display()));
    // The log names each telemetry token by its key only.
    assert!(
        cmdline.contains("MINIMAL_OTEL_FORWARD=…"),
        "the boot line carries the forward port: {cmdline}"
    );
    assert!(
        !cmdline.contains("ENDPOINT=") && !cmdline.contains("x-host-only"),
        "no endpoint or header reached the guest: {cmdline}"
    );
    let boot_log_path = std::env::var_os("MINVMD_BOOT_LOG")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            state
                .path()
                .join("minimal/providers/local-minvmd0/boot.log")
        });
    let boot_log = std::fs::read_to_string(&boot_log_path).unwrap_or_default();
    assert!(
        boot_log.contains("traces -> vsock:7353"),
        "the guest's init line names the forward destination ({}): {boot_log}",
        boot_log_path.display()
    );
}
