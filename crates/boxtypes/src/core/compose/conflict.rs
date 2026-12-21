//! Merge-time conflict detection for vars, attachments and packages.
//!
//! The checks run only on items that already passed the policy gate. Running them earlier would
//! fire before the user's `ignore` policy could drop the offending contributors.

use super::{Conflict, Provenanced, Source};

/// Finds two entries that share a var name but disagree on the resolved value.
///
/// It takes an `IntoIterator`, not a slice, so an atomic merge can check a chain of its existing
/// and incoming items before mutating either side, without allocating their union.
///
/// # Errors
///
/// [`Conflict::VarValueMismatch`] for the first such name, listing every contribution under it.
/// Duplicates with the same value are not conflicts.
pub(crate) fn check_var_mismatches<'a, T: Provenanced + 'a>(
    items: impl IntoIterator<Item = &'a T>,
    name: impl Fn(&T) -> &str,
    value: impl Fn(&T) -> &str,
) -> Result<(), Conflict> {
    group_by_key(items, &name)
        .into_iter()
        .find_map(|(n, group)| disagreement(&group, &value).then_some((n, group)))
        .map(|(n, group)| Conflict::VarValueMismatch {
            name: n.to_owned(),
            disagreeing_values: collect_contributions(group, &value),
        })
        .map_or(Ok(()), Err)
}

/// Attachment counterpart to [`check_var_mismatches`]. `dest` is the conflict key and `pattern` is the
/// source-side representation that disagreement is checked against.
///
/// # Errors
///
/// [`Conflict::AttachmentSourceMismatch`] for the first destination whose attachments disagree.
pub(crate) fn check_attachment_mismatches<'a, T: Provenanced + 'a>(
    items: impl IntoIterator<Item = &'a T>,
    dest: impl Fn(&T) -> &paths::SandboxRelPath,
    pattern: impl Fn(&T) -> &str,
) -> Result<(), Conflict> {
    group_by_key(items, &dest)
        .into_iter()
        .find_map(|(d, group)| disagreement(&group, &pattern).then_some((d, group)))
        .map(|(d, group)| Conflict::AttachmentSourceMismatch {
            dest: d.clone(),
            disagreeing_sources: collect_contributions(group, &pattern),
        })
        .map_or(Ok(()), Err)
}

/// Rejects two attachments whose destinations are prefixes of one another on a path-component
/// boundary, such as `foo` and `foo/bar`. `materialize_attachments_into_home` cannot create the
/// shorter as a file and the longer beneath it.
///
/// # Errors
///
/// [`Conflict::AttachmentDestPrefixCollision`] naming both contributors.
pub(crate) fn check_attachment_prefix_collisions<'a, T: Provenanced + 'a>(
    items: impl IntoIterator<Item = &'a T> + Clone,
    dest: impl Fn(&T) -> &paths::SandboxRelPath,
) -> Result<(), Conflict> {
    let all: Vec<&'a T> = items.into_iter().collect();
    for (i, a) in all.iter().enumerate() {
        let a_dest = dest(a);
        for b in &all[i + 1..] {
            let b_dest = dest(b);
            if a_dest == b_dest {
                // Same-destination collisions are `check_attachment_mismatches`' case.
                continue;
            }
            let (shorter, longer, shorter_src, longer_src) =
                if is_component_prefix(a_dest.as_utf8_path(), b_dest.as_utf8_path()) {
                    (a_dest, b_dest, a.source(), b.source())
                } else if is_component_prefix(b_dest.as_utf8_path(), a_dest.as_utf8_path()) {
                    (b_dest, a_dest, b.source(), a.source())
                } else {
                    continue;
                };
            return Err(Conflict::AttachmentDestPrefixCollision {
                shorter: shorter.clone(),
                longer: longer.clone(),
                contributors: Box::new([
                    (shorter_src.clone(), shorter.clone()),
                    (longer_src.clone(), longer.clone()),
                ]),
            });
        }
    }
    Ok(())
}

/// Whether `shorter` is a proper prefix of `longer` on a component boundary, so `foo` matches
/// `foo/bar` and not `foobar`.
fn is_component_prefix(shorter: &camino::Utf8Path, longer: &camino::Utf8Path) -> bool {
    let mut s = shorter.components();
    let mut l = longer.components();
    loop {
        match (s.next(), l.next()) {
            (Some(a), Some(b)) if a == b => {}
            (Some(_), _) | (None, None) => return false,
            (None, Some(_)) => return true,
        }
    }
}

/// Buckets `items` by `key`, in the order the keys are first met, so the conflict reported first
/// is deterministic.
fn group_by_key<'a, T: 'a, K: PartialEq>(
    items: impl IntoIterator<Item = &'a T>,
    key: impl Fn(&'a T) -> K,
) -> Vec<(K, Vec<&'a T>)> {
    items.into_iter().fold(Vec::new(), |mut acc, item| {
        let k = key(item);
        match acc.iter_mut().find(|(g, _)| *g == k) {
            Some((_, bucket)) => bucket.push(item),
            None => acc.push((k, vec![item])),
        }
        acc
    })
}

/// Whether the items in `group` differ on what `extract` returns. An empty group agrees.
fn disagreement<T>(group: &[&T], extract: impl Fn(&T) -> &str) -> bool {
    let mut it = group.iter();
    let Some(first) = it.next().map(|x| extract(x)) else {
        return false;
    };
    it.any(|x| extract(x) != first)
}

fn collect_contributions<T: Provenanced>(
    group: Vec<&T>,
    extract: impl Fn(&T) -> &str,
) -> Vec<(Source, String)> {
    group
        .into_iter()
        .map(|x| (x.source().clone(), extract(x).to_owned()))
        .collect()
}

/// Removes later duplicates by string key, keeping the first. Used for packages, where two
/// contributors asking for the same package do not conflict.
pub(crate) fn dedupe_by_name<T>(items: &mut Vec<T>, name: impl Fn(&T) -> &str) {
    // `seen` owns its strings because `retain` holds `items` borrowed, so the closure cannot also
    // borrow from it.
    let mut seen: Vec<String> = Vec::new();
    items.retain(|item| {
        let n = name(item);
        if seen.iter().any(|s| s == n) {
            false
        } else {
            seen.push(n.to_owned());
            true
        }
    });
}
