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
    let mut gap = Gap::default();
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
        let was_lost = gap.lost;
        if let Err(e) = append(&mut log, read, &mut gap)
            && was_lost == 0
        {
            tracing::warn!(error = %e, "cannot write the guest console's log; dropping output until it can be written");
        }
    }
}

/// Console output that the log did not take and does not mention in full yet.
#[derive(Default)]
struct Gap {
    /// Bytes dropped that no note counts yet.
    lost: usize,
    /// The rest of a note that was cut short. It is written first, so the log gets each note whole and once.
    note: Vec<u8>,
}

/// Writes `chunk`, after a line that says how much is missing when earlier output was dropped.
/// After an error, `gap.lost` is not zero.
fn append(log: &mut impl Write, chunk: &[u8], gap: &mut Gap) -> io::Result<()> {
    if let Err(e) = write_notes(log, gap) {
        gap.lost += chunk.len();
        return Err(e);
    }
    write_counted(log, chunk).map_err(|(written, e)| {
        gap.lost = chunk.len() - written;
        e
    })
}

fn write_notes(log: &mut impl Write, gap: &mut Gap) -> io::Result<()> {
    if let Err((written, e)) = write_counted(log, &gap.note) {
        gap.note.drain(..written);
        return Err(e);
    }
    gap.note.clear();
    if gap.lost == 0 {
        return Ok(());
    }
    let lost = gap.lost;
    let mut note =
        format!("\n[minvmd: {lost} bytes of console output could not be written]\n").into_bytes();
    if let Err((written, e)) = write_counted(log, &note) {
        // A note that was not started is made again later, with the count of that moment.
        if written > 0 {
            note.drain(..written);
            gap.note = note;
            gap.lost = 0;
        }
        return Err(e);
    }
    gap.lost = 0;
    Ok(())
}

/// `write_all`, but a failure also says how many bytes were written before it.
fn write_counted(log: &mut impl Write, bytes: &[u8]) -> Result<(), (usize, io::Error)> {
    let mut rest = bytes;
    while !rest.is_empty() {
        let e: io::Error = match log.write(rest) {
            Ok(0) => ErrorKind::WriteZero.into(),
            Ok(written) => {
                rest = rest.get(written..).unwrap_or_default();
                continue;
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => e,
        };
        return Err((bytes.len() - rest.len(), e));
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
        let mut gap = Gap::default();
        append(&mut disk, b"one\n", &mut gap).unwrap();
        let full = append(&mut disk, b"two\n", &mut gap).unwrap_err();
        assert_eq!(full.kind(), ErrorKind::StorageFull);
        assert_eq!(gap.lost, 2, "the two bytes that did not fit");
        append(&mut disk, b"three\n", &mut gap).unwrap_err();
        assert_eq!(gap.lost, 8);

        disk.room = 1024;
        append(&mut disk, b"four\n", &mut gap).unwrap();
        assert_eq!(gap.lost, 0);
        assert_eq!(
            String::from_utf8(disk.written).unwrap(),
            "one\ntw\n[minvmd: 8 bytes of console output could not be written]\nfour\n"
        );
    }

    #[test]
    fn a_note_that_is_cut_short_is_finished_and_not_written_again() {
        let mut disk = Disk {
            written: Vec::new(),
            room: 0,
        };
        let mut gap = Gap::default();
        append(&mut disk, b"one\n", &mut gap).unwrap_err();
        disk.room = 10;
        append(&mut disk, b"two\n", &mut gap).unwrap_err();
        disk.room = 5;
        append(&mut disk, b"three\n", &mut gap).unwrap_err();
        assert_eq!(gap.lost, 10, "what was dropped after the note was started");

        disk.room = 1024;
        append(&mut disk, b"four\n", &mut gap).unwrap();
        assert_eq!(
            String::from_utf8(disk.written).unwrap(),
            "\n[minvmd: 4 bytes of console output could not be written]\n\
             \n[minvmd: 10 bytes of console output could not be written]\nfour\n"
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
