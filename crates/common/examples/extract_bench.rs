//! EXPERIMENT ONLY (exp/hydrate-extract-ab, minimal#1192): a benchmark for
//! source-tarball extraction. Not shipped: examples are never part of a release.
//!
//! Runs N concurrent extractions of each tarball per rep inside a tokio
//! multi-thread runtime with K workers, the way res-server's `SourceLoad` runs
//! them, while a heartbeat task ticks every 10 ms and records how late each tick
//! was (worker starvation). The `MINIMAL_EXP_EXTRACT_SYNC` and `MINIMAL_EXP_XZ`
//! settings apply; `--mode` defaults to `MINIMAL_EXP_EXTRACT_BLOCKING`.
//!
//! Prints JSON lines: one `config`, one `extract` per extraction, one `rep`
//! per rep. Run `extract_bench --help` for the flags.
//!
//! Build on a Linux host: `cargo build --release --example extract_bench -p common`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use common::archive::{self, Compression, exp};

const USAGE: &str = "usage: extract_bench --dest DIR [--concurrency N] [--reps R] [--warmup W]
       [--runtime-workers K] [--mode inline|blocking] [--mix] [--keep]
       [--tag KEY=VALUE]... TARBALL...

  --dest DIR           where extractions go (each in its own subdirectory)
  --concurrency N      extractions at once per rep (default 1)
  --reps R             measured reps per tarball (default 3)
  --warmup W           discarded reps first, printed with \"warmup\":true (default 0)
  --runtime-workers K  tokio worker threads (default: CPU count, like res-work)
  --mode M             inline: extract inside a spawned task (today's SourceLoad);
                       blocking: spawn_blocking. Default from MINIMAL_EXP_EXTRACT_BLOCKING.
  --mix                each rep runs N extractions round-robin over all tarballs,
                       instead of N copies of one tarball at a time
  --keep               keep extracted trees (default: delete each one as soon as
                       it has been measured, to bound disk use)
  --tag KEY=VALUE      copied as a string field into every output line

env: MINIMAL_EXP_EXTRACT_SYNC=per_file|none|end|end_files
     MINIMAL_EXP_XZ=lzma_rs|lzma_rust2
     TMPDIR: where the lzma_rs arm puts its decompressed-tar tempfile";

const HEARTBEAT: Duration = Duration::from_millis(10);

struct Args {
    dest: PathBuf,
    concurrency: usize,
    reps: usize,
    warmup: usize,
    workers: usize,
    blocking: bool,
    mix: bool,
    keep: bool,
    tags: Vec<(String, String)>,
    tarballs: Vec<PathBuf>,
}

fn parse_args(cfg: exp::Config) -> Result<Args, String> {
    let mut it = std::env::args().skip(1);
    let mut dest = None;
    let mut args = Args {
        dest: PathBuf::new(),
        concurrency: 1,
        reps: 3,
        warmup: 0,
        workers: std::thread::available_parallelism().map_or(4, |n| n.get()),
        blocking: cfg.extract_blocking,
        mix: false,
        keep: false,
        tags: Vec::new(),
        tarballs: Vec::new(),
    };
    let num = |flag: &str, v: Option<String>| -> Result<usize, String> {
        v.ok_or_else(|| format!("{flag} needs a value"))?
            .parse::<usize>()
            .map_err(|e| format!("{flag}: {e}"))
    };
    while let Some(a) = it.next() {
        match a.as_str() {
            "-h" | "--help" => return Err(String::new()),
            "--dest" => dest = it.next().map(PathBuf::from),
            "--concurrency" => args.concurrency = num("--concurrency", it.next())?,
            "--reps" => args.reps = num("--reps", it.next())?,
            "--warmup" => args.warmup = num("--warmup", it.next())?,
            "--runtime-workers" => args.workers = num("--runtime-workers", it.next())?,
            "--mode" => {
                args.blocking = match it.next().as_deref() {
                    Some("inline") => false,
                    Some("blocking") => true,
                    other => {
                        return Err(format!(
                            "--mode: expected inline or blocking, got {other:?}"
                        ));
                    }
                }
            }
            "--mix" => args.mix = true,
            "--keep" => args.keep = true,
            "--tag" => {
                let t = it.next().ok_or("--tag needs KEY=VALUE")?;
                let (k, v) = t
                    .split_once('=')
                    .ok_or_else(|| format!("--tag {t:?}: expected KEY=VALUE"))?;
                args.tags.push((k.to_string(), v.to_string()));
            }
            flag if flag.starts_with("--") => return Err(format!("unknown flag {flag}")),
            path => args.tarballs.push(PathBuf::from(path)),
        }
    }
    args.dest = dest.ok_or("--dest is required")?;
    if args.tarballs.is_empty() {
        return Err("no tarballs given".to_string());
    }
    if args.concurrency == 0 || args.workers == 0 {
        return Err("--concurrency and --runtime-workers must be at least 1".to_string());
    }
    for t in &args.tarballs {
        let name = t.to_string_lossy();
        if Compression::from_extension(&name).is_none() {
            return Err(format!(
                "{name}: not a .tar, .tar.gz, .tgz, .tar.xz, .tar.zst or .tar.bz2"
            ));
        }
    }
    Ok(args)
}

/// A JSON string literal.
fn js(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

/// CPU time of the calling thread. The whole extract is synchronous on one
/// thread, in either mode, so the difference across it is the extract's CPU
/// (user + system, including syscalls).
#[cfg(target_os = "linux")]
fn thread_cpu() -> Option<Duration> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid, writable timespec for the length of the call.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
    (rc == 0).then(|| {
        Duration::new(
            u64::try_from(ts.tv_sec).unwrap_or(0),
            u32::try_from(ts.tv_nsec).unwrap_or(0),
        )
    })
}

#[cfg(not(target_os = "linux"))]
fn thread_cpu() -> Option<Duration> {
    None
}

struct Measured {
    wall: Duration,
    cpu: Option<Duration>,
    files: u64,
    bytes: u64,
}

/// Extracts `tarball` into `dest` (synchronously) and measures it.
fn extract_one(
    tarball: &Path,
    dest: &Path,
    cfg: exp::Config,
    keep: bool,
) -> Result<Measured, String> {
    let compression = Compression::from_extension(&tarball.to_string_lossy())
        .ok_or_else(|| format!("{}: unknown extension", tarball.display()))?;
    std::fs::create_dir_all(dest).map_err(|e| format!("{}: {e}", dest.display()))?;
    let f = std::fs::File::open(tarball).map_err(|e| format!("{}: {e}", tarball.display()))?;
    let cpu0 = thread_cpu();
    let t0 = Instant::now();
    let res = archive::extract_compressed_tar_with(f, compression, dest, None, cfg);
    let wall = t0.elapsed();
    let cpu = match (cpu0, thread_cpu()) {
        (Some(a), Some(b)) => Some(b.saturating_sub(a)),
        _ => None,
    };
    res.map_err(|e| format!("{}: {e}", tarball.display()))?;
    // Counted after the clock stopped, from the tree on disk.
    let (mut files, mut bytes) = (0u64, 0u64);
    for entry in walkdir::WalkDir::new(dest).into_iter().flatten() {
        if entry.file_type().is_file() {
            files += 1;
            bytes += entry.metadata().map_or(0, |m| m.len());
        }
    }
    if !keep {
        std::fs::remove_dir_all(dest).map_err(|e| format!("{}: {e}", dest.display()))?;
    }
    Ok(Measured {
        wall,
        cpu,
        files,
        bytes,
    })
}

/// Ticks every `HEARTBEAT` until `stop`, returning how late each tick was.
async fn heartbeat(stop: Arc<AtomicBool>) -> Vec<Duration> {
    let mut late = Vec::new();
    let mut next = Instant::now() + HEARTBEAT;
    while !stop.load(Ordering::Relaxed) {
        tokio::time::sleep_until(next.into()).await;
        let now = Instant::now();
        late.push(now.saturating_duration_since(next));
        next = now + HEARTBEAT;
    }
    late
}

fn stem(p: &Path) -> String {
    let name = p
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    [".tar.gz", ".tgz", ".tar.xz", ".tar.zst", ".tar.bz2", ".tar"]
        .iter()
        .find_map(|ext| name.strip_suffix(ext))
        .unwrap_or(&name)
        .to_string()
}

async fn run(args: Args, cfg: exp::Config, common_fields: String) -> bool {
    let mut ok = true;
    // Without --mix, one tarball at a time; with it, every rep mixes them all.
    let groups: Vec<Vec<PathBuf>> = if args.mix {
        vec![args.tarballs.clone()]
    } else {
        args.tarballs.iter().map(|t| vec![t.clone()]).collect()
    };
    for group in &groups {
        for rep in 0..args.warmup + args.reps {
            let warmup = rep < args.warmup;
            let stop = Arc::new(AtomicBool::new(false));
            let hb = tokio::spawn(heartbeat(stop.clone()));
            let t0 = Instant::now();
            let mut jobs = Vec::new();
            for slot in 0..args.concurrency {
                let Some(tarball) = group.get(slot % group.len()).cloned() else {
                    continue;
                };
                let dest = args.dest.join(format!("{}-r{rep}-s{slot}", stem(&tarball)));
                let (keep, blocking) = (args.keep, args.blocking);
                let job = async move {
                    let dest2 = dest.clone();
                    let tb = tarball.clone();
                    let res = if blocking {
                        tokio::task::spawn_blocking(move || extract_one(&tb, &dest2, cfg, keep))
                            .await
                            .unwrap_or_else(|e| Err(format!("join: {e}")))
                    } else {
                        // Today's SourceLoad: the synchronous extract runs inside
                        // the task's poll, holding a worker for its whole length.
                        tokio::spawn(async move { extract_one(&tb, &dest2, cfg, keep) })
                            .await
                            .unwrap_or_else(|e| Err(format!("join: {e}")))
                    };
                    (tarball, slot, res)
                };
                jobs.push(tokio::spawn(job));
            }
            let mut lines = Vec::new();
            for job in jobs {
                let (tarball, slot, res) = match job.await {
                    Ok(r) => r,
                    Err(e) => {
                        ok = false;
                        eprintln!("extract_bench: job: {e}");
                        continue;
                    }
                };
                let head = format!(
                    "{{\"type\":\"extract\",{common_fields},\"rep\":{rep},\"warmup\":{warmup},\"slot\":{slot},\"file\":{}",
                    js(&tarball.to_string_lossy())
                );
                lines.push(match res {
                    Ok(m) => format!(
                        "{head},\"files\":{},\"bytes\":{},\"wall_ms\":{:.1},\"cpu_ms\":{}}}",
                        m.files,
                        m.bytes,
                        ms(m.wall),
                        m.cpu
                            .map_or_else(|| "null".to_string(), |c| format!("{:.1}", ms(c)))
                    ),
                    Err(e) => {
                        ok = false;
                        format!("{head},\"error\":{}}}", js(&e))
                    }
                });
            }
            let wall = t0.elapsed();
            stop.store(true, Ordering::Relaxed);
            let mut late = hb.await.unwrap_or_default();
            late.sort();
            let max = late.last().copied().unwrap_or_default();
            let p99 = late
                .get((late.len() * 99 / 100).min(late.len().saturating_sub(1)))
                .copied()
                .unwrap_or_default();
            for l in lines {
                println!("{l}");
            }
            let names: Vec<String> = group.iter().map(|t| js(&stem(t))).collect();
            println!(
                "{{\"type\":\"rep\",{common_fields},\"rep\":{rep},\"warmup\":{warmup},\"tarballs\":[{}],\"wall_ms\":{:.1},\"hb_ticks\":{},\"hb_late_max_ms\":{:.1},\"hb_late_p99_ms\":{:.1}}}",
                names.join(","),
                ms(wall),
                late.len(),
                ms(max),
                ms(p99)
            );
        }
    }
    ok
}

fn main() -> ExitCode {
    let cfg = match exp::Config::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("extract_bench: {e}");
            return ExitCode::from(2);
        }
    };
    let args = match parse_args(cfg) {
        Ok(a) => a,
        Err(e) => {
            if !e.is_empty() {
                eprintln!("extract_bench: {e}");
            }
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    let cfg = exp::Config {
        extract_blocking: args.blocking,
        ..cfg
    };
    let mut common_fields = format!(
        "\"sync\":{},\"xz\":{},\"mode\":{},\"concurrency\":{},\"workers\":{},\"mix\":{}",
        js(cfg.sync.as_str()),
        js(cfg.xz.as_str()),
        js(if args.blocking { "blocking" } else { "inline" }),
        args.concurrency,
        args.workers,
        args.mix
    );
    for (k, v) in &args.tags {
        common_fields.push_str(&format!(",{}:{}", js(k), js(v)));
    }
    println!(
        "{{\"type\":\"config\",{common_fields},\"reps\":{},\"warmup_reps\":{},\"dest\":{},\"tmpdir\":{}}}",
        args.reps,
        args.warmup,
        js(&args.dest.to_string_lossy()),
        js(&std::env::temp_dir().to_string_lossy())
    );
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(args.workers)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("extract_bench: runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    if rt.block_on(run(args, cfg, common_fields)) {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
