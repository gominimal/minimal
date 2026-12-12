#![no_main]

//! Fuzzes `archive::normalize_within_root`. A returned path must be relative, contain no `..`,
//! and stay under any root it is joined onto, because callers join it and do not re-check.

use std::path::{Component, Path, PathBuf};

use libfuzzer_sys::fuzz_target;

use common::archive::normalize_within_root;

/// Lexically resolves `.`/`..` and reports whether the path leaves `root`.
fn escapes(path: &Path, root: &Path) -> bool {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    !out.starts_with(root)
}

/// Includes roots such as `/srv/work`, where a string-prefix containment check would wrongly
/// accept `/srv/workbench`.
const ROOTS: [&str; 4] = ["/dest", "/srv/work", "/a/b/c", "/"];

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    if s.len() > 4096 {
        return;
    }

    let Some(normalized) = normalize_within_root(Path::new(s)) else {
        // Rejection is always safe.
        return;
    };

    // An absolute path joined onto a root replaces it outright.
    assert!(
        normalized.is_relative(),
        "normalize_within_root returned an absolute path: input={s:?} out={normalized:?}",
    );

    assert!(
        !normalized
            .components()
            .any(|c| matches!(c, Component::ParentDir)),
        "normalize_within_root left a `..` component: input={s:?} out={normalized:?}",
    );

    for root in ROOTS {
        let joined = Path::new(root).join(&normalized);
        assert!(
            !escapes(&joined, Path::new(root)),
            "escaped {root:?}: input={s:?} out={normalized:?} joined={joined:?}",
        );
    }

    // Normalizing twice must give the same answer.
    let again = normalize_within_root(&normalized)
        .expect("an already-normalized path must still be accepted");
    assert_eq!(
        again, normalized,
        "normalize_within_root is not idempotent: input={s:?}",
    );
});
