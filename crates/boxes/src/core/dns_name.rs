//! The one form a DNS name takes when a box's allow list is compared with it or a log line names it.
//!
//! The form is ASCII, lowercase and has no root dot: `xn--bcher-kva.example` for `Xn--Bcher-kva.Example.` and for
//! `Bücher.example`. A label that is already ASCII keeps its letters, so an `xn--` label stays in that form and is
//! never decoded to Unicode. A label with non-ASCII letters is lowercased and written in its `xn--` (Punycode) form.

use std::fmt::Write as _;

const ACE_PREFIX: &str = "xn--";

/// The ASCII form of a name given as its wire labels, the root label excluded.
///
/// An ASCII label is lowercased. A label that is valid UTF-8 with non-ASCII letters is lowercased and written as
/// `xn--` and its Punycode. A byte that is neither a letter, a digit, `-`, `_` nor `*`, and any byte of a label that
/// is not UTF-8, is written as `\ddd`, so the form never holds a dot inside a label and matches no allow list entry
/// by accident.
pub fn ascii_form<'a>(labels: impl IntoIterator<Item = &'a [u8]>) -> String {
    let mut form = String::new();
    for (index, label) in labels.into_iter().enumerate() {
        if index > 0 {
            form.push('.');
        }
        push_label(&mut form, label);
    }
    form
}

/// The ASCII form of a name written as text, such as an allow list entry: `github.com` for `GitHub.com.`.
pub fn ascii_form_of(name: &str) -> String {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() {
        return String::new();
    }
    ascii_form(name.split('.').map(str::as_bytes))
}

/// Whether `list` holds the name whose ASCII form is `form`. Each entry is compared in its own ASCII form, so an
/// entry written in Unicode, in `xn--` form or in any case matches.
pub fn list_holds<S: AsRef<str>>(list: &[S], form: &str) -> bool {
    list.iter()
        .any(|entry| ascii_form_of(entry.as_ref()) == form)
}

fn push_label(form: &mut String, label: &[u8]) {
    if label.is_ascii() {
        push_ascii(form, label);
        return;
    }
    match std::str::from_utf8(label) {
        Ok(text) => {
            let lowered: Vec<char> = text.chars().flat_map(char::to_lowercase).collect();
            form.push_str(ACE_PREFIX);
            punycode(form, &lowered);
        }
        Err(_) => push_ascii(form, label),
    }
}

fn push_ascii(form: &mut String, label: &[u8]) {
    for &byte in label {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'*') {
            form.push(char::from(byte.to_ascii_lowercase()));
        } else {
            let _ = write!(form, "\\{byte:03}");
        }
    }
}

const BASE: u32 = 36;
const T_MIN: u32 = 1;
const T_MAX: u32 = 26;
const SKEW: u32 = 38;
const DAMP: u32 = 700;
const INITIAL_BIAS: u32 = 72;
const INITIAL_N: u32 = 128;

/// Appends the Punycode encoding of `input` (RFC 3492). A DNS label is at most 63 bytes, so the deltas fit a `u64`.
fn punycode(out: &mut String, input: &[char]) {
    let basic: Vec<char> = input.iter().copied().filter(char::is_ascii).collect();
    for c in &basic {
        push_ascii(out, &[*c as u8]);
    }
    let basic_count = basic.len() as u64;
    if basic_count > 0 {
        out.push('-');
    }
    let mut code_point = u64::from(INITIAL_N);
    let mut delta: u64 = 0;
    let mut bias = INITIAL_BIAS;
    let mut handled = basic_count;
    let total = input.len() as u64;
    while handled < total {
        let Some(next) = input
            .iter()
            .map(|&letter| u64::from(u32::from(letter)))
            .filter(|&letter| letter >= code_point)
            .min()
        else {
            return;
        };
        delta += (next - code_point) * (handled + 1);
        code_point = next;
        for &letter in input {
            let letter = u64::from(u32::from(letter));
            if letter < code_point {
                delta += 1;
            }
            if letter == code_point {
                let mut rest = delta;
                let mut position = u64::from(BASE);
                loop {
                    let limit = threshold(position, bias);
                    if rest < limit {
                        break;
                    }
                    out.push(digit(limit + (rest - limit) % (u64::from(BASE) - limit)));
                    rest = (rest - limit) / (u64::from(BASE) - limit);
                    position += u64::from(BASE);
                }
                out.push(digit(rest));
                bias = adapt(delta, handled + 1, handled == basic_count);
                delta = 0;
                handled += 1;
            }
        }
        delta += 1;
        code_point += 1;
    }
}

fn threshold(k: u64, bias: u32) -> u64 {
    let bias = u64::from(bias);
    if k <= bias {
        u64::from(T_MIN)
    } else if k >= bias + u64::from(T_MAX) {
        u64::from(T_MAX)
    } else {
        k - bias
    }
}

fn adapt(delta: u64, points: u64, first: bool) -> u32 {
    let mut delta = if first {
        delta / u64::from(DAMP)
    } else {
        delta / 2
    };
    delta += delta / points;
    let mut k = 0;
    let limit = u64::from((BASE - T_MIN) * T_MAX / 2);
    while delta > limit {
        delta /= u64::from(BASE - T_MIN);
        k += BASE;
    }
    let bias = u64::from(k) + u64::from(BASE - T_MIN + 1) * delta / (delta + u64::from(SKEW));
    u32::try_from(bias).unwrap_or(u32::MAX)
}

fn digit(d: u64) -> char {
    let d = u8::try_from(d).unwrap_or(0);
    if d < 26 {
        char::from(b'a' + d)
    } else {
        char::from(b'0' + d - 26)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_name_keeps_the_xn_form_and_matches_the_list() {
        assert_eq!(
            ascii_form([b"Xn--Bcher-KVA".as_slice(), b"Example"]),
            "xn--bcher-kva.example",
            "an xn-- label stays in that form, lowercased"
        );
        assert_eq!(
            ascii_form(["B\u{fc}cher".as_bytes(), b"example"]),
            "xn--bcher-kva.example",
            "a non-ASCII label is written in its xn-- form"
        );
        assert_eq!(
            ascii_form_of("b\u{fc}cher.example."),
            "xn--bcher-kva.example"
        );
        assert_eq!(ascii_form_of("GitHub.com."), "github.com");
        assert_eq!(ascii_form_of("."), "");
        assert_eq!(
            ascii_form(["m\u{fc}nchen".as_bytes(), "\u{4f8b}\u{3048}".as_bytes()]),
            "xn--mnchen-3ya.xn--r8jz45g"
        );
        assert_eq!(ascii_form([b"a.b".as_slice(), b"c"]), "a\\046b.c");
        assert_eq!(ascii_form([b"\xff".as_slice()]), "\\255");

        let list = ["xn--bcher-kva.example".to_string()];
        assert!(list_holds(&list, "xn--bcher-kva.example"));
        assert!(list_holds(
            &["B\u{fc}cher.Example."],
            "xn--bcher-kva.example"
        ));
        assert!(!list_holds(&list, "bcher-kva.example"));
        assert!(!list_holds(&list, "xn--mnchen-3ya.example"));
    }
}
