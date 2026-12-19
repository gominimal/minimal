//! What the init decides, as functions of their arguments alone. The init's
//! image and this crate both compile this file.

/// The signals the init passes on to the program: what a stop and a timeout
/// send, and what a person may send to the box's first process. SIGTERM,
/// SIGINT, SIGHUP, SIGQUIT, SIGUSR1 and SIGUSR2.
pub const FORWARDED: [i32; 6] = [15, 2, 1, 3, 10, 12];

/// The most bytes [`write_decimal`] and [`write_hex`] write.
pub const WORD: usize = 16;

/// The most bytes [`signal_report`] writes.
pub const REPORT: usize = 12;

/// Whether the init passes on a signal from `sender`. A process outside
/// the box's PID namespace shows as sender 0, and the daemon is one: a stop
/// and a timeout signal every process in the box, the program among them,
/// so passing theirs on would deliver it twice. A signal sent from outside
/// to the init alone is therefore not passed on. With `pass_all`, a signal
/// that waited from before the init knew the program is passed on whoever
/// sent it.
#[must_use]
pub const fn passes_on(sender: i32, pass_all: bool) -> bool {
    sender != 0 || pass_all
}

/// Whether the init signals `program` for a signal from `sender`: only a
/// process of its own, never the process group or every process, which a
/// pid of zero or less would name.
#[must_use]
pub const fn signals_program(program: i32, sender: i32, pass_all: bool) -> bool {
    program > 0 && passes_on(sender, pass_all)
}

/// The signal that ended the program, from its wait `status`.
#[must_use]
pub const fn ending_signal(status: i32) -> Option<i32> {
    let signal = status & 0x7f;
    if signal != 0 && signal != 0x7f {
        Some(signal)
    } else {
        None
    }
}

/// The status the init exits with for the program's wait `status`: its exit
/// code, or `128 + n` when signal `n` ended it, as a shell reports it.
#[must_use]
pub const fn exit_code(status: i32) -> i32 {
    if status & 0x7f == 0 {
        (status >> 8) & 0xff
    } else if let Some(signal) = ending_signal(status) {
        128 + signal
    } else {
        1
    }
}

/// Writes `n` in decimal at the start of `out` and returns how many bytes.
pub const fn write_decimal(n: u32, out: &mut [u8; WORD]) -> usize {
    let mut digits = [0u8; 10];
    let mut count = 0;
    let mut rest = n;
    loop {
        digits[count] = b'0' + (rest % 10) as u8;
        rest /= 10;
        count += 1;
        if rest == 0 {
            break;
        }
    }
    let mut len = 0;
    while len < count {
        out[len] = digits[count - 1 - len];
        len += 1;
    }
    len
}

/// The number `bytes` spell in decimal: digits only, at least one, and no
/// more than a `u32` holds.
#[must_use]
pub const fn decimal(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() {
        return None;
    }
    let mut n: u32 = 0;
    let mut at = 0;
    while at < bytes.len() {
        let byte = bytes[at];
        if byte < b'0' || byte > b'9' {
            return None;
        }
        n = match n.checked_mul(10) {
            Some(n) => match n.checked_add((byte - b'0') as u32) {
                Some(n) => n,
                None => return None,
            },
            None => return None,
        };
        at += 1;
    }
    Some(n)
}

/// Writes `n` in hexadecimal at the start of `out` and returns how many
/// bytes.
pub const fn write_hex(n: u64, out: &mut [u8; WORD]) -> usize {
    let mut digits = [0u8; 16];
    let mut count = 0;
    let mut rest = n;
    loop {
        let digit = (rest & 0xf) as u8;
        digits[count] = if digit < 10 {
            b'0' + digit
        } else {
            b'a' + digit - 10
        };
        rest >>= 4;
        count += 1;
        if rest == 0 {
            break;
        }
    }
    let mut len = 0;
    while len < count {
        out[len] = digits[count - 1 - len];
        len += 1;
    }
    len
}

/// The number `bytes` spell in lower-case hexadecimal: one to sixteen
/// digits.
#[must_use]
pub const fn hex(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() || bytes.len() > 16 {
        return None;
    }
    let mut n: u64 = 0;
    let mut at = 0;
    while at < bytes.len() {
        let byte = bytes[at];
        let digit = if byte >= b'0' && byte <= b'9' {
            byte - b'0'
        } else if byte >= b'a' && byte <= b'f' {
            byte - b'a' + 10
        } else {
            return None;
        };
        n = (n << 4) | digit as u64;
        at += 1;
    }
    Some(n)
}

/// Writes the report of a program that signal `signal` ended, the word
/// `signal`, the number and a newline, at the start of `out`, and returns
/// how many bytes. A number outside 0 to 999 is written as the nearer of
/// the two.
pub const fn signal_report(signal: i32, out: &mut [u8; REPORT]) -> usize {
    let word = b"signal ";
    let mut len = 0;
    while len < word.len() {
        out[len] = word[len];
        len += 1;
    }
    let n = if signal < 0 {
        0
    } else if signal > 999 {
        999
    } else {
        signal as u32
    };
    let mut digits = [0u8; WORD];
    let count = write_decimal(n, &mut digits);
    let mut at = 0;
    while at < count {
        out[len] = digits[at];
        len += 1;
        at += 1;
    }
    out[len] = b'\n';
    len + 1
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// Every wait status gives an exit code a process can exit with, a
    /// program that exited gives its own, and one a signal ended gives
    /// 128 more than the signal.
    #[kani::proof]
    fn kani_exit_code_is_the_programs_or_128_more_than_its_signal() {
        let status: i32 = kani::any();
        let code = exit_code(status);
        assert!((0..=255).contains(&code));
        if status & 0x7f == 0 {
            assert!(ending_signal(status).is_none());
            assert_eq!(code, (status >> 8) & 0xff);
        }
        if let Some(signal) = ending_signal(status) {
            assert!((1..=126).contains(&signal));
            assert_eq!(code, 128 + signal);
        }
    }

    /// A number written in decimal reads back as itself.
    #[kani::proof]
    #[kani::unwind(12)]
    #[kani::solver(kissat)]
    fn kani_a_decimal_reads_back() {
        let n: u32 = kani::any();
        let mut out = [0u8; WORD];
        let len = write_decimal(n, &mut out);
        assert!((1..=10).contains(&len));
        assert_eq!(decimal(&out[..len]), Some(n));
    }

    /// The init signals only a process of its own, and passes on no signal
    /// from outside the box except one that waited.
    #[kani::proof]
    fn kani_a_signal_goes_only_to_the_program() {
        let (program, sender, pass_all): (i32, i32, bool) = kani::any();
        let signals = signals_program(program, sender, pass_all);
        if signals {
            assert!(program > 0);
        }
        if sender == 0 && !pass_all {
            assert!(!signals);
        }
        if program > 0 && (sender != 0 || pass_all) {
            assert!(signals);
        }
    }

    /// No bytes make the decimal reader fail. It reads a number from digits
    /// alone, at least one, and from any nine or fewer.
    #[kani::proof]
    #[kani::unwind(14)]
    fn kani_decimal_reads_digits_alone() {
        let bytes: [u8; 12] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        let read = decimal(&bytes[..len]);
        let mut digits = true;
        let mut at = 0;
        while at < len {
            digits = digits && bytes[at].is_ascii_digit();
            at += 1;
        }
        if read.is_some() {
            assert!(len > 0 && digits);
        }
        if digits && len > 0 && len <= 9 {
            assert!(read.is_some());
        }
    }

    /// No bytes make the hexadecimal reader fail. It reads a number from
    /// one to sixteen lower-case digits, and from nothing else.
    #[kani::proof]
    #[kani::unwind(19)]
    fn kani_hex_reads_digits_alone() {
        let bytes: [u8; 17] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        let read = hex(&bytes[..len]);
        let mut digits = true;
        let mut at = 0;
        while at < len {
            digits = digits && matches!(bytes[at], b'0'..=b'9' | b'a'..=b'f');
            at += 1;
        }
        assert_eq!(read.is_some(), digits && len > 0 && len <= 16);
    }

    /// A number written in hexadecimal reads back as itself.
    #[kani::proof]
    #[kani::unwind(18)]
    fn kani_a_hex_reads_back() {
        let n: u64 = kani::any();
        let mut out = [0u8; WORD];
        let len = write_hex(n, &mut out);
        assert!((1..=16).contains(&len));
        assert_eq!(hex(&out[..len]), Some(n));
    }

    /// The report of any signal fits, starts with the word, ends the line,
    /// and its number reads back.
    #[kani::proof]
    #[kani::unwind(18)]
    fn kani_a_signal_report_is_one_line_with_the_number() {
        let signal: i32 = kani::any();
        let mut out = [0u8; REPORT];
        let len = signal_report(signal, &mut out);
        assert!((9..=11).contains(&len));
        assert_eq!(&out[..7], b"signal ");
        assert_eq!(out[len - 1], b'\n');
        let want = signal.clamp(0, 999) as u32;
        assert_eq!(decimal(&out[7..len - 1]), Some(want));
    }
}
