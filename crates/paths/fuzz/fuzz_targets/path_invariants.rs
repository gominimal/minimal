#![no_main]

//! Checks that every constructor of a [`RelPath`] enforces the same no-`..` rule.
//!
//! A forged `RelPath` neither panics nor trips a sanitizer, so the target asserts agreement
//! between constructors instead of relying on a crash.

use camino::{Utf8Component, Utf8PathBuf};
use libfuzzer_sys::fuzz_target;

use paths::{AbsPath, EitherPath, Host, RelPath};

/// Resolves `..` and `.` lexically, then reports whether the path still sits under `root`.
///
/// A string-prefix test is not enough: `/base/../../etc` starts with `/base` as text but
/// resolves outside it.
fn escapes(path: &Utf8PathBuf, root: &str) -> bool {
    let mut out = Utf8PathBuf::new();
    for c in path.components() {
        match c {
            Utf8Component::ParentDir => {
                out.pop();
            }
            Utf8Component::CurDir => {}
            other => out.push(other.as_str()),
        }
    }
    !out.starts_with(root)
}

const BASE: &str = "/srv/sandbox/home";

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };

    let base = AbsPath::<Host>::try_new(BASE).expect("literal base is absolute");

    // A `RelPath` that survives `try_new` must be safe to join.
    if let Ok(rel) = RelPath::<Host>::try_new(s) {
        let joined = base.join(&rel).as_utf8_path().to_path_buf();
        assert!(
            !escapes(&joined, BASE),
            "validated RelPath escaped its base: input={s:?} joined={joined:?}",
        );
    }

    // `EitherPath::try_new` succeeds exactly when `AbsPath::try_new` or `RelPath::try_new` does.
    let either = EitherPath::<Host>::try_new(s);
    let abs_ok = AbsPath::<Host>::try_new(s).is_ok();
    let rel_ok = RelPath::<Host>::try_new(s).is_ok();
    assert_eq!(
        either.is_ok(),
        abs_ok || rel_ok,
        "EitherPath::try_new disagrees with AbsPath/RelPath::try_new: {s:?}",
    );

    match either {
        Ok(EitherPath::Rel(rel)) => {
            assert!(rel_ok, "EitherPath minted a Rel try_new rejects: {s:?}");
            let joined = base.join(&rel).as_utf8_path().to_path_buf();
            assert!(
                !escapes(&joined, BASE),
                "EitherPath's RelPath escaped its base: input={s:?} joined={joined:?}",
            );
        }
        Ok(EitherPath::Abs(abs)) => {
            assert!(
                abs.as_utf8_path().is_absolute(),
                "EitherPath classified a relative path as Abs: {s:?}",
            );
        }
        Err(_) => assert!(
            !abs_ok && !rel_ok,
            "EitherPath rejected what its constructors accept: {s:?}",
        ),
    }

    // `FromStr` must agree with `try_new`.
    assert_eq!(
        s.parse::<AbsPath<Host>>().is_ok(),
        AbsPath::<Host>::try_new(s).is_ok(),
        "AbsPath FromStr/try_new disagree: {s:?}",
    );
    assert_eq!(
        s.parse::<RelPath<Host>>().is_ok(),
        RelPath::<Host>::try_new(s).is_ok(),
        "RelPath FromStr/try_new disagree: {s:?}",
    );

    // Classification must match absoluteness whenever construction succeeds.
    if let Ok(e) = EitherPath::<Host>::try_new(s) {
        assert_eq!(
            abs_ok,
            e.is_absolute(),
            "AbsPath::try_new and EitherPath disagree on absoluteness: {s:?}",
        );
    }
});
