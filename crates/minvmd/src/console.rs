//! Carries the guest console from libkrun to `boot.log`.
//!
//! libkrun retries a failed console write for ever, with the guest waiting on it: with the host
//! disk full, the VM stops answering and spins on several cores. So libkrun writes to a pipe, and
//! a thread here copies the pipe to the log and drops what the log does not take.

use std::fs::File;
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::IntoRawFd as _;
use std::path::PathBuf;

/// Starts the copy to `log` and returns the path libkrun opens to write the console.
///
/// The thread is in the VMM process and not in its supervisor, so the pipe has a reader for as
/// long as the VM runs. The write end is never closed, since libkrun opens the path only when the
/// VM starts.
///
/// Output still in the pipe when this process ends is lost, and it can hold the guest's last lines.
/// libkrun ends the process with `_exit`, so no exit hook can copy the rest.
///
/// # Errors
///
/// Fails when the pipe or the thread cannot be created.
pub(crate) fn pipe_to_log(log: File) -> io::Result<PathBuf> {
    let (console, libkrun_end) = io::pipe()?;
    std::thread::Builder::new()
        .name("console-log".to_owned())
        .spawn(move || copy(console, log))?;
    Ok(PathBuf::from(format!(
        "/dev/fd/{}",
        libkrun_end.into_raw_fd()
    )))
}

fn copy(mut console: impl Read, mut log: impl Write) {
    let mut buf = [0u8; 16 * 1024];
    let mut lost = 0;
    loop {
        let read = match console.read(&mut buf) {
            Ok(0) => return,
            Ok(read) => buf.get(..read).unwrap_or_default(),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => {
                tracing::warn!(error = %e, "cannot read the guest console; its log ends here");
                return;
            }
        };
        let was_lost = lost;
        if let Err(e) = append(&mut log, read, &mut lost)
            && was_lost == 0
        {
            tracing::warn!(error = %e, "cannot write the guest console's log; dropping output until it can be written");
        }
    }
}

/// Writes `chunk`, after a line that says how much is missing when earlier output was dropped.
/// `lost` counts the bytes dropped since the last write that worked.
fn append(log: &mut impl Write, chunk: &[u8], lost: &mut usize) -> io::Result<()> {
    if *lost > 0 {
        let note = format!("\n[minvmd: {lost} bytes of console output could not be written]\n");
        if let Err(e) = log.write_all(note.as_bytes()) {
            *lost += chunk.len();
            return Err(e);
        }
        *lost = 0;
    }
    let mut rest = chunk;
    while !rest.is_empty() {
        match log.write(rest) {
            Ok(0) => {
                *lost = rest.len();
                return Err(ErrorKind::WriteZero.into());
            }
            Ok(written) => rest = rest.get(written..).unwrap_or_default(),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => {
                *lost = rest.len();
                return Err(e);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// A log on a disk with `room` bytes left.
    struct Disk {
        written: Vec<u8>,
        room: usize,
    }

    impl Write for Disk {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let n = buf.len().min(self.room);
            if n == 0 {
                return Err(ErrorKind::StorageFull.into());
            }
            self.room -= n;
            self.written.extend_from_slice(&buf[..n]);
            Ok(n)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_full_disk_drops_output_and_the_log_says_how_much() {
        let mut disk = Disk {
            written: Vec::new(),
            room: 6,
        };
        let mut lost = 0;
        append(&mut disk, b"one\n", &mut lost).unwrap();
        let full = append(&mut disk, b"two\n", &mut lost).unwrap_err();
        assert_eq!(full.kind(), ErrorKind::StorageFull);
        assert_eq!(lost, 2, "the two bytes that did not fit");
        append(&mut disk, b"three\n", &mut lost).unwrap_err();
        assert_eq!(lost, 8);

        disk.room = 1024;
        append(&mut disk, b"four\n", &mut lost).unwrap();
        assert_eq!(lost, 0);
        assert_eq!(
            String::from_utf8(disk.written).unwrap(),
            "one\ntw\n[minvmd: 8 bytes of console output could not be written]\nfour\n"
        );
    }

    #[test]
    fn a_full_disk_does_not_stop_the_reader() {
        let (console, mut guest) = io::pipe().unwrap();
        let disk = Disk {
            written: Vec::new(),
            room: 0,
        };
        let copying = std::thread::spawn(move || copy(console, disk));
        // Many times what a pipe holds, so these writes return only if something reads them.
        for _ in 0..64 {
            guest.write_all(&[b'x'; 64 * 1024]).unwrap();
        }
        drop(guest);
        copying.join().unwrap();
    }

    #[test]
    fn output_written_to_the_returned_path_reaches_the_log() {
        let tmp = tempfile::tempdir().unwrap();
        let log = tmp.path().join("boot.log");
        let path = pipe_to_log(File::create(&log).unwrap()).unwrap();
        // libkrun creates or truncates the path it is given.
        File::create(path).unwrap().write_all(b"hello\n").unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        while std::fs::read(&log).unwrap() != b"hello\n" {
            assert!(
                Instant::now() < deadline,
                "the output never reached the log"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}
