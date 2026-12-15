//! Paths inside a box.
//!
//! A mount target, and anything else the launcher creates inside a box's
//! root, is named by a [`BoxPath`]: an absolute path whose every component is
//! a plain name. The type cannot hold `.`, `..`, an empty component or a NUL,
//! so no later code has to check for them, and joining one under a root
//! directory cannot name anything outside that root. (A component that is a
//! symbolic link on disk is the shell's concern: it resolves a `BoxPath`
//! beneath a root directory descriptor and refuses links.)

use core::cmp::Ordering;

// Checked by Verus against this file as compiled; see `src/ids.rs`.
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {

/// What P1 says of one component: a plain name. Not empty, not `.` or `..`,
/// no `/` and no NUL, at most [`MAX_COMPONENT_LEN`] bytes.
pub open spec fn component_is_plain(component: Seq<u8>) -> bool {
    &&& 0 < component.len() <= 255
    &&& !(component.len() == 1 && component[0] == 46u8)
    &&& !(component.len() == 2 && component[0] == 46u8 && component[1] == 46u8)
    &&& forall|i: int| 0 <= i < component.len() ==> no_separator(#[trigger] component[i])
}

/// A byte that is neither `/` nor NUL.
pub open spec fn no_separator(byte: u8) -> bool {
    byte != 47u8 && byte != 0u8
}

/// What P1 says of a list of components.
pub open spec fn components_are_plain(components: Seq<Vec<u8>>) -> bool {
    &&& components.len() <= 64
    &&& forall|i: int| 0 <= i < components.len() ==> component_is_plain(#[trigger] components[i]@)
}

/// THEOREM P1, as a property of a value: every component is a plain name.
pub closed spec fn path_is_plain(path: BoxPath) -> bool {
    components_are_plain(path.components@)
}

/// Components as mathematics sees them: each a sequence of bytes.
pub open spec fn views(components: Seq<Vec<u8>>) -> Seq<Seq<u8>> {
    components.map_values(|component: Vec<u8>| component@)
}

/// A path as mathematics sees it: its components, outermost first, each a
/// sequence of bytes.
pub closed spec fn path_view(path: BoxPath) -> Seq<Seq<u8>> {
    views(path.components@)
}

/// `/` and then the component, for each component in order.
pub open spec fn spelled(components: Seq<Seq<u8>>) -> Seq<u8>
    decreases components.len(),
{
    if components.len() == 0 {
        Seq::<u8>::empty()
    } else {
        spelled(components.drop_last()).push(47u8) + components.last()
    }
}

/// The one spelling of a path: `/` alone for the root, else `/` before each
/// component. No trailing slash, no doubled slash.
pub open spec fn spelling(components: Seq<Seq<u8>>) -> Seq<u8> {
    if components.len() == 0 {
        Seq::<u8>::empty().push(47u8)
    } else {
        spelled(components)
    }
}

/// Lexicographic order on one component's bytes: the first byte that
/// differs decides, and a proper prefix comes first.
pub open spec fn bytes_lt(a: Seq<u8>, b: Seq<u8>) -> bool
    decreases a.len(),
{
    if b.len() == 0 {
        false
    } else if a.len() == 0 {
        true
    } else if a[0] != b[0] {
        a[0] < b[0]
    } else {
        bytes_lt(a.skip(1), b.skip(1))
    }
}

/// Lexicographic order on paths, by component: the order [`BoxPath`] sorts
/// in, and the one P3 and M2 are stated over.
pub open spec fn path_lt(a: Seq<Seq<u8>>, b: Seq<Seq<u8>>) -> bool
    decreases a.len(),
{
    if b.len() == 0 {
        false
    } else if a.len() == 0 {
        true
    } else if a[0] != b[0] {
        bytes_lt(a[0], b[0])
    } else {
        path_lt(a.skip(1), b.skip(1))
    }
}

/// The order skips what two byte strings have in common at the front.
pub proof fn lemma_bytes_lt_skips_a_common_prefix(a: Seq<u8>, b: Seq<u8>, n: int)
    requires
        0 <= n <= a.len(),
        n <= b.len(),
        forall|k: int| 0 <= k < n ==> a[k] == b[k],
    ensures
        bytes_lt(a, b) == bytes_lt(a.skip(n), b.skip(n)),
    decreases n,
{
    if n == 0 {
        assert(a.skip(0) =~= a);
        assert(b.skip(0) =~= b);
    } else {
        assert(a[0] == b[0]);
        let a_rest = a.skip(1);
        let b_rest = b.skip(1);
        assert forall|k: int| 0 <= k < n - 1 implies a_rest[k] == b_rest[k] by {
            assert(a_rest[k] == a[k + 1]);
            assert(b_rest[k] == b[k + 1]);
        }
        lemma_bytes_lt_skips_a_common_prefix(a_rest, b_rest, n - 1);
        assert(a_rest.skip(n - 1) =~= a.skip(n));
        assert(b_rest.skip(n - 1) =~= b.skip(n));
    }
}

/// No byte string comes before itself.
pub proof fn lemma_bytes_lt_is_irreflexive(a: Seq<u8>)
    ensures
        !bytes_lt(a, a),
    decreases a.len(),
{
    if a.len() > 0 {
        lemma_bytes_lt_is_irreflexive(a.skip(1));
    }
}

/// The order skips the components two paths have in common at the front.
pub proof fn lemma_path_lt_skips_a_common_prefix(a: Seq<Seq<u8>>, b: Seq<Seq<u8>>, n: int)
    requires
        0 <= n <= a.len(),
        n <= b.len(),
        forall|k: int| 0 <= k < n ==> a[k] == b[k],
    ensures
        path_lt(a, b) == path_lt(a.skip(n), b.skip(n)),
    decreases n,
{
    if n == 0 {
        assert(a.skip(0) =~= a);
        assert(b.skip(0) =~= b);
    } else {
        assert(a[0] == b[0]);
        let a_rest = a.skip(1);
        let b_rest = b.skip(1);
        assert forall|k: int| 0 <= k < n - 1 implies a_rest[k] == b_rest[k] by {
            assert(a_rest[k] == a[k + 1]);
            assert(b_rest[k] == b[k + 1]);
        }
        lemma_path_lt_skips_a_common_prefix(a_rest, b_rest, n - 1);
        assert(a_rest.skip(n - 1) =~= a.skip(n));
        assert(b_rest.skip(n - 1) =~= b.skip(n));
    }
}

/// `a` is `b` or sorts before it.
pub open spec fn path_le(a: Seq<Seq<u8>>, b: Seq<Seq<u8>>) -> bool {
    a == b || path_lt(a, b)
}

/// `a` is `ancestor` or lies below it: what [`BoxPath::starts_with`] decides.
pub open spec fn path_starts_with(a: Seq<Seq<u8>>, ancestor: Seq<Seq<u8>>) -> bool {
    ancestor.len() <= a.len() && forall|i: int| 0 <= i < ancestor.len() ==> a[i] == ancestor[i]
}

/// `a` lies below `ancestor` and is not it: what
/// [`BoxPath::is_strictly_below`] decides.
pub open spec fn path_strictly_below(a: Seq<Seq<u8>>, ancestor: Seq<Seq<u8>>) -> bool {
    a.len() > ancestor.len() && path_starts_with(a, ancestor)
}

/// The order on byte strings is transitive.
pub proof fn lemma_bytes_lt_is_transitive(a: Seq<u8>, b: Seq<u8>, c: Seq<u8>)
    requires
        bytes_lt(a, b),
        bytes_lt(b, c),
    ensures
        bytes_lt(a, c),
    decreases a.len(),
{
    if a.len() > 0 && a[0] == b[0] && b[0] == c[0] {
        lemma_bytes_lt_is_transitive(a.skip(1), b.skip(1), c.skip(1));
    }
}

/// No path comes before itself.
pub proof fn lemma_path_lt_is_irreflexive(a: Seq<Seq<u8>>)
    ensures
        !path_lt(a, a),
    decreases a.len(),
{
    if a.len() > 0 {
        lemma_path_lt_is_irreflexive(a.skip(1));
    }
}

/// The order on paths is transitive.
pub proof fn lemma_path_lt_is_transitive(a: Seq<Seq<u8>>, b: Seq<Seq<u8>>, c: Seq<Seq<u8>>)
    requires
        path_lt(a, b),
        path_lt(b, c),
    ensures
        path_lt(a, c),
    decreases a.len(),
{
    if a.len() > 0 {
        if a[0] == b[0] && b[0] == c[0] {
            lemma_path_lt_is_transitive(a.skip(1), b.skip(1), c.skip(1));
        } else if a[0] != b[0] && b[0] != c[0] {
            lemma_bytes_lt_is_transitive(a[0], b[0], c[0]);
            lemma_bytes_lt_is_irreflexive(a[0]);
        }
    }
}

/// `path_le` is transitive.
pub proof fn lemma_path_le_is_transitive(a: Seq<Seq<u8>>, b: Seq<Seq<u8>>, c: Seq<Seq<u8>>)
    requires
        path_le(a, b),
        path_le(b, c),
    ensures
        path_le(a, c),
{
    if a != b && b != c {
        lemma_path_lt_is_transitive(a, b, c);
    }
}

/// THEOREM P3: a path sorts before every path strictly below it.
pub proof fn lemma_an_ancestor_sorts_first(a: Seq<Seq<u8>>, ancestor: Seq<Seq<u8>>)
    requires
        path_strictly_below(a, ancestor),
    ensures
        path_lt(ancestor, a),
    decreases ancestor.len(),
{
    if ancestor.len() > 0 {
        assert(a[0] == ancestor[0]);
        let a_rest = a.skip(1);
        let ancestor_rest = ancestor.skip(1);
        assert forall|i: int| 0 <= i < ancestor_rest.len() implies a_rest[i]
            == ancestor_rest[i] by {
            assert(a_rest[i] == a[i + 1]);
            assert(ancestor_rest[i] == ancestor[i + 1]);
        }
        lemma_an_ancestor_sorts_first(a_rest, ancestor_rest);
    }
}

} // verus!

/// The most components a box path may have.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const MAX_COMPONENTS: usize = 64;

/// The most bytes one component may have, the common filesystem limit.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const MAX_COMPONENT_LEN: usize = 255;

/// The most bytes a box path may have: what the kernel takes in one call,
/// `PATH_MAX` less its NUL.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const MAX_PATH_LEN: usize = 4095;

/// An absolute path inside a box, as its components. The root is the path
/// with no components.
///
/// Ordering is by component, then by length: a path sorts before every path
/// strictly below it (P3), which is the order mounts must be made in.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    verus_keep_ghost,
    verus_verify,
    verifier::allow(autoderive_clone_without_spec)
)]
pub struct BoxPath {
    components: Vec<Vec<u8>>,
}

/// Why a byte string is not a [`BoxPath`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum PathError {
    /// It does not start with `/`.
    NotAbsolute,
    /// It has an empty component: `//`, or a trailing `/` after a component.
    EmptyComponent,
    /// It has a `.` component.
    DotComponent,
    /// It has a `..` component.
    DotDotComponent,
    /// It holds a NUL byte.
    NulByte,
    /// A component is longer than [`MAX_COMPONENT_LEN`].
    ComponentTooLong,
    /// It has more than [`MAX_COMPONENTS`] components.
    TooManyComponents,
    /// It is longer than [`MAX_PATH_LEN`].
    TooLong,
}

// The parser, in an impl block of its own: Verus checks the functions of this
// block and no others of the type.
#[cfg_attr(verus_keep_ghost, verus_verify)]
impl BoxPath {
    /// Parses `bytes` as a box path.
    ///
    /// THEOREM P1 (a Verus contract on this function): if `parse(b) == Ok(p)`,
    /// then `b` starts with `/` and every component of `p` is non-empty, is
    /// neither `.` nor `..`, holds no `/` and no NUL, and is at most
    /// [`MAX_COMPONENT_LEN`] bytes; `p` has at most [`MAX_COMPONENTS`]
    /// components, and `b` is at most [`MAX_PATH_LEN`] bytes, so the kernel
    /// takes the path in one call.
    ///
    /// THEOREM P2: accepted byte strings and values correspond one to one.
    /// The half that keeps two strings from naming one path wrongly is a
    /// Verus contract here and on [`BoxPath::render`]: `parse(b) == Ok(p)`
    /// implies that `b` is the one spelling of `p` (`spelling`), which is
    /// what `p.render()` returns. So an accepted string is never read as
    /// another path than the one it spells. The other half, that every
    /// spelling of a path is accepted (`parse(&p.render()) == Ok(p)`), is
    /// property-tested.
    ///
    /// # Errors
    ///
    /// Returns [`PathError::TooLong`] for bytes longer than a path may be,
    /// and otherwise the [`PathError`] for the first rule `bytes` breaks,
    /// reading left to right.
    #[cfg_attr(verus_keep_ghost, verus_spec(result =>
        ensures
            // P1: whatever is accepted is absolute and made of plain names.
            // P2: and it is the one spelling of the path it is read as.
            match result {
                Ok(path) => {
                    &&& path_is_plain(path)
                    &&& bytes@.len() > 0
                    &&& bytes@.len() <= MAX_PATH_LEN
                    &&& bytes@[0] == 47u8
                    &&& spelling(path_view(path)) =~= bytes@
                },
                Err(_) => true,
            },
    ))]
    pub fn parse(bytes: &[u8]) -> Result<Self, PathError> {
        if bytes.len() > MAX_PATH_LEN {
            return Err(PathError::TooLong);
        }
        if bytes.is_empty() || bytes[0] != b'/' {
            return Err(PathError::NotAbsolute);
        }
        let mut components: Vec<Vec<u8>> = Vec::new();
        if bytes.len() == 1 {
            #[cfg(verus_keep_ghost)]
            proof! {
                assert(bytes@ =~= Seq::<u8>::empty().push(47u8));
            }
            return Ok(Self { components });
        }
        let mut current: Vec<u8> = Vec::new();
        // The byte after the leading `/`.
        let mut index = 1;
        #[cfg_attr(verus_keep_ghost, verus_spec(
            invariant
                1 <= index <= bytes.len(),
                components_are_plain(components@),
                current@.len() <= 255,
                forall|i: int| 0 <= i < current@.len() ==> no_separator(#[trigger] current@[i]),
                // What has been read is the spelling of what has been built.
                spelled(views(components@)).push(47u8) + current@
                    =~= bytes@.subrange(0, index as int),
            decreases
                bytes.len() - index,
        ))]
        while index < bytes.len() {
            let byte = bytes[index];
            if byte == 0 {
                return Err(PathError::NulByte);
            }
            if byte == b'/' {
                Self::check_component(current.as_slice())?;
                if components.len() == MAX_COMPONENTS {
                    return Err(PathError::TooManyComponents);
                }
                #[cfg(verus_keep_ghost)]
                proof! {
                    let built = views(components@);
                    let grown = views(components@.push(current));
                    assert(grown =~= built.push(current@));
                    assert(grown.drop_last() =~= built);
                    assert(bytes@.subrange(0, index as int + 1)
                        =~= bytes@.subrange(0, index as int).push(47u8));
                }
                components.push(current);
                current = Vec::new();
            } else {
                if current.len() == MAX_COMPONENT_LEN {
                    return Err(PathError::ComponentTooLong);
                }
                #[cfg(verus_keep_ghost)]
                proof! {
                    assert(bytes@.subrange(0, index as int + 1)
                        =~= bytes@.subrange(0, index as int).push(byte));
                }
                current.push(byte);
            }
            index += 1;
        }
        // The last component: empty exactly when the string ended in `/`.
        Self::check_component(current.as_slice())?;
        if components.len() == MAX_COMPONENTS {
            return Err(PathError::TooManyComponents);
        }
        #[cfg(verus_keep_ghost)]
        proof! {
            let built = views(components@);
            let grown = views(components@.push(current));
            assert(grown =~= built.push(current@));
            assert(grown.drop_last() =~= built);
            assert(bytes@.subrange(0, index as int) =~= bytes@);
        }
        components.push(current);
        Ok(Self { components })
    }

    /// The one spelling of this path: `/` for the root, else `/` before each
    /// component.
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(result =>
        ensures
            // P2: what is rendered is the path's one spelling.
            result@ =~= spelling(path_view(*self)),
    ))]
    pub fn render(&self) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        if self.components.is_empty() {
            out.push(b'/');
            return out;
        }
        let mut index = 0;
        #[cfg_attr(verus_keep_ghost, verus_spec(
            invariant
                index <= self.components.len(),
                out@ =~= spelled(views(self.components@).subrange(0, index as int)),
            decreases
                self.components.len() - index,
        ))]
        while index < self.components.len() {
            let component = &self.components[index];
            out.push(b'/');
            let mut at = 0;
            #[cfg_attr(verus_keep_ghost, verus_spec(
                invariant
                    at <= component.len(),
                    index < self.components.len(),
                    component@ == self.components@[index as int]@,
                    out@ =~= spelled(views(self.components@).subrange(0, index as int)).push(47u8)
                        + component@.subrange(0, at as int),
                decreases
                    component.len() - at,
            ))]
            while at < component.len() {
                #[cfg(verus_keep_ghost)]
                proof! {
                    assert(component@.subrange(0, at as int + 1)
                        =~= component@.subrange(0, at as int).push(component@[at as int]));
                }
                out.push(component[at]);
                at += 1;
            }
            #[cfg(verus_keep_ghost)]
            proof! {
                let all = views(self.components@);
                assert(all.subrange(0, index as int + 1).drop_last()
                    =~= all.subrange(0, index as int));
                assert(all.subrange(0, index as int + 1).last() == component@);
                assert(component@.subrange(0, at as int) =~= component@);
            }
            index += 1;
        }
        #[cfg(verus_keep_ghost)]
        proof! {
            let all = views(self.components@);
            assert(all.subrange(0, index as int) =~= all);
        }
        out
    }

    /// The rules one finished component must meet.
    #[cfg_attr(verus_keep_ghost, verus_spec(result =>
        ensures
            // Each rule in turn, and the reason of the first that is broken.
            result == (if component@.len() == 0 {
                Err::<(), PathError>(PathError::EmptyComponent)
            } else if component@.len() == 1 && component@[0] == 46u8 {
                Err(PathError::DotComponent)
            } else if component@.len() == 2 && component@[0] == 46u8 && component@[1] == 46u8 {
                Err(PathError::DotDotComponent)
            } else {
                Ok(())
            }),
    ))]
    fn check_component(component: &[u8]) -> Result<(), PathError> {
        if component.is_empty() {
            return Err(PathError::EmptyComponent);
        }
        if component.len() == 1 && component[0] == b'.' {
            return Err(PathError::DotComponent);
        }
        if component.len() == 2 && component[0] == b'.' && component[1] == b'.' {
            return Err(PathError::DotDotComponent);
        }
        Ok(())
    }

    /// Whether this is the box's root.
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(result =>
        ensures
            result == (path_view(*self).len() == 0),
    ))]
    pub fn is_root(&self) -> bool {
        self.components.is_empty()
    }

    /// How two components order: by the first byte that differs, a proper
    /// prefix first.
    #[cfg_attr(verus_keep_ghost, verus_spec(result =>
        ensures
            match result {
                Ordering::Less => bytes_lt(a@, b@),
                Ordering::Equal => a@ == b@,
                Ordering::Greater => bytes_lt(b@, a@),
            },
    ))]
    fn bytes_order(a: &[u8], b: &[u8]) -> Ordering {
        let mut index = 0;
        #[cfg_attr(verus_keep_ghost, verus_spec(
            invariant
                index <= a.len(),
                index <= b.len(),
                forall|k: int| 0 <= k < index ==> a@[k] == b@[k],
            decreases
                a.len() - index,
        ))]
        while index < a.len() && index < b.len() {
            if a[index] != b[index] {
                #[cfg(verus_keep_ghost)]
                proof! {
                    lemma_bytes_lt_skips_a_common_prefix(a@, b@, index as int);
                    lemma_bytes_lt_skips_a_common_prefix(b@, a@, index as int);
                    assert(a@.skip(index as int)[0] == a@[index as int]);
                    assert(b@.skip(index as int)[0] == b@[index as int]);
                }
                return if a[index] < b[index] {
                    Ordering::Less
                } else {
                    Ordering::Greater
                };
            }
            index += 1;
        }
        #[cfg(verus_keep_ghost)]
        proof! {
            lemma_bytes_lt_skips_a_common_prefix(a@, b@, index as int);
            lemma_bytes_lt_skips_a_common_prefix(b@, a@, index as int);
            if a.len() == b.len() {
                assert(a@ =~= b@);
            }
        }
        if a.len() < b.len() {
            Ordering::Less
        } else if a.len() > b.len() {
            Ordering::Greater
        } else {
            Ordering::Equal
        }
    }

    /// How this path orders against `other`: by the first component that
    /// differs, an ancestor before everything below it. This is the type's
    /// `Ord`.
    ///
    /// THEOREM P4 (a Verus contract on this function): the answer is the
    /// lexicographic order `path_lt` on the two paths' components, the order
    /// P3 and M2 are proved over. `Equal` means the same path.
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(result =>
        ensures
            match result {
                Ordering::Less => path_lt(path_view(*self), path_view(*other)),
                Ordering::Equal => path_view(*self) == path_view(*other),
                Ordering::Greater => path_lt(path_view(*other), path_view(*self)),
            },
    ))]
    pub fn order(&self, other: &BoxPath) -> Ordering {
        let mut index = 0;
        #[cfg_attr(verus_keep_ghost, verus_spec(
            invariant
                index <= self.components.len(),
                index <= other.components.len(),
                forall|k: int| 0 <= k < index ==> path_view(*self)[k] == path_view(*other)[k],
            decreases
                self.components.len() - index,
        ))]
        while index < self.components.len() && index < other.components.len() {
            let here = Self::bytes_order(
                self.components[index].as_slice(),
                other.components[index].as_slice(),
            );
            match here {
                Ordering::Equal => {}
                Ordering::Less | Ordering::Greater => {
                    #[cfg(verus_keep_ghost)]
                    proof! {
                        let a = path_view(*self);
                        let b = path_view(*other);
                        lemma_path_lt_skips_a_common_prefix(a, b, index as int);
                        lemma_path_lt_skips_a_common_prefix(b, a, index as int);
                        assert(a.skip(index as int)[0] == a[index as int]);
                        assert(b.skip(index as int)[0] == b[index as int]);
                        lemma_bytes_lt_is_irreflexive(a[index as int]);
                    }
                    return here;
                }
            }
            index += 1;
        }
        #[cfg(verus_keep_ghost)]
        proof! {
            let a = path_view(*self);
            let b = path_view(*other);
            lemma_path_lt_skips_a_common_prefix(a, b, index as int);
            lemma_path_lt_skips_a_common_prefix(b, a, index as int);
            if self.components.len() == other.components.len() {
                assert(a =~= b);
            }
        }
        if self.components.len() < other.components.len() {
            Ordering::Less
        } else if self.components.len() > other.components.len() {
            Ordering::Greater
        } else {
            Ordering::Equal
        }
    }

    /// How many components the path has: none for the root, one for a name
    /// directly in it.
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(result =>
        ensures
            result == path_view(*self).len(),
    ))]
    pub fn depth(&self) -> usize {
        self.components.len()
    }

    /// Whether the two paths start with the same name: neither is the root,
    /// and the first component of one is the first component of the other.
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(result =>
        ensures
            result == (path_view(*self).len() > 0 && path_view(*other).len() > 0
                && path_view(*self)[0] == path_view(*other)[0]),
    ))]
    pub fn starts_with_the_first_name_of(&self, other: &BoxPath) -> bool {
        if self.components.is_empty() || other.components.is_empty() {
            return false;
        }
        match Self::bytes_order(
            self.components[0].as_slice(),
            other.components[0].as_slice(),
        ) {
            Ordering::Equal => true,
            Ordering::Less | Ordering::Greater => {
                #[cfg(verus_keep_ghost)]
                proof! {
                    lemma_bytes_lt_is_irreflexive(path_view(*self)[0]);
                }
                false
            }
        }
    }

    /// Whether the component at `index` is `name`: the path has more than
    /// `index` components, and that one is the bytes of `name`.
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(result =>
        ensures
            result == (index < path_view(*self).len()
                && path_view(*self)[index as int] == name@),
    ))]
    pub fn has_name_at(&self, index: usize, name: &[u8]) -> bool {
        if index >= self.components.len() {
            return false;
        }
        match Self::bytes_order(self.components[index].as_slice(), name) {
            Ordering::Equal => true,
            Ordering::Less | Ordering::Greater => {
                #[cfg(verus_keep_ghost)]
                proof! {
                    lemma_bytes_lt_is_irreflexive(name@);
                }
                false
            }
        }
    }
}

// The type's order is `order`, written out so that it can be proved (P4).
// The derive would give the same answer; the property test
// `the_order_is_the_standard_one` checks that it does.
impl Ord for BoxPath {
    fn cmp(&self, other: &Self) -> Ordering {
        self.order(other)
    }
}

impl PartialOrd for BoxPath {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl BoxPath {
    /// The box's root, `/`.
    #[must_use]
    pub fn root() -> Self {
        Self {
            components: Vec::new(),
        }
    }

    /// The path's components, outermost first. Empty for the root.
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(result =>
        ensures
            views(result@) == path_view(*self),
    ))]
    pub fn components(&self) -> &[Vec<u8>] {
        self.components.as_slice()
    }

    /// Whether this path is `ancestor` or lies below it.
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(result =>
        ensures
            // The components of `ancestor` are the first components of this
            // path, each the same bytes.
            result == path_view(*ancestor).is_prefix_of(path_view(*self)),
    ))]
    pub fn starts_with(&self, ancestor: &BoxPath) -> bool {
        if ancestor.components.len() > self.components.len() {
            return false;
        }
        let mut index = 0;
        #[cfg_attr(verus_keep_ghost, verus_spec(
            invariant
                index <= ancestor.components.len(),
                ancestor.components.len() <= self.components.len(),
                forall|k: int| 0 <= k < index ==> path_view(*self)[k] == path_view(*ancestor)[k],
            decreases
                ancestor.components.len() - index,
        ))]
        while index < ancestor.components.len() {
            match Self::bytes_order(
                self.components[index].as_slice(),
                ancestor.components[index].as_slice(),
            ) {
                Ordering::Equal => {}
                Ordering::Less | Ordering::Greater => {
                    #[cfg(verus_keep_ghost)]
                    proof! {
                        lemma_bytes_lt_is_irreflexive(path_view(*self)[index as int]);
                        // The component where they differ is within what
                        // would be the common beginning.
                        assert(path_view(*self).subrange(
                            0,
                            path_view(*ancestor).len() as int,
                        )[index as int] == path_view(*self)[index as int]);
                    }
                    return false;
                }
            }
            index += 1;
        }
        #[cfg(verus_keep_ghost)]
        proof! {
            assert(path_view(*self).subrange(0, path_view(*ancestor).len() as int)
                =~= path_view(*ancestor));
        }
        true
    }

    /// Whether this path lies below `ancestor` and is not `ancestor` itself.
    ///
    /// THEOREM P3: `a.is_strictly_below(&b)` implies `b < a` in the
    /// type's ordering.
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(result =>
        ensures
            result == (path_view(*ancestor).is_prefix_of(path_view(*self))
                && path_view(*ancestor).len() < path_view(*self).len()),
    ))]
    pub fn is_strictly_below(&self, ancestor: &BoxPath) -> bool {
        self.components.len() > ancestor.components.len() && self.starts_with(ancestor)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use proptest::prelude::*;

    use super::{BoxPath, MAX_COMPONENT_LEN, MAX_COMPONENTS, MAX_PATH_LEN, PathError};

    /// P3's two questions, asked directly: a path starts with itself and
    /// with everything above it, and is strictly below only what is above
    /// it. A name that another name merely begins with is not above it.
    #[test]
    fn a_path_is_below_its_ancestors_and_nothing_else() {
        let path = |text: &[u8]| BoxPath::parse(text).unwrap();
        let deep = path(b"/run/user/tmp");
        for above in [&b"/"[..], b"/run", b"/run/user"] {
            assert!(deep.starts_with(&path(above)));
            assert!(deep.is_strictly_below(&path(above)));
            assert!(!path(above).is_strictly_below(&deep));
            assert!(!path(above).starts_with(&deep));
        }
        assert!(deep.starts_with(&deep));
        assert!(!deep.is_strictly_below(&deep));
        for beside in [
            &b"/ru"[..],
            b"/run/use",
            b"/run/user/tmpfs",
            b"/tmp",
            b"/run/users",
        ] {
            assert!(!deep.starts_with(&path(beside)), "{beside:?}");
            assert!(!deep.is_strictly_below(&path(beside)), "{beside:?}");
        }
    }

    #[test]
    fn the_root_and_plain_paths_parse() {
        assert_eq!(BoxPath::parse(b"/"), Ok(BoxPath::root()));
        let path = BoxPath::parse(b"/run/.minimal").unwrap();
        assert_eq!(path.components(), &[b"run".to_vec(), b".minimal".to_vec()]);
        assert_eq!(path.render(), b"/run/.minimal".to_vec());
    }

    #[test]
    fn every_other_spelling_is_refused_with_its_reason() {
        let cases: [(&[u8], PathError); 10] = [
            (b"", PathError::NotAbsolute),
            (b"run", PathError::NotAbsolute),
            (b"/\x2f", PathError::EmptyComponent),
            (b"/run/", PathError::EmptyComponent),
            (b"/run/\x2fx", PathError::EmptyComponent),
            (b"/.", PathError::DotComponent),
            (b"/run/./x", PathError::DotComponent),
            (b"/..", PathError::DotDotComponent),
            (b"/run/../etc", PathError::DotDotComponent),
            (b"/run/\0", PathError::NulByte),
        ];
        for (bytes, error) in cases {
            assert_eq!(BoxPath::parse(bytes), Err(error), "{bytes:?}");
        }
    }

    #[test]
    fn the_limits_are_exact() {
        let longest = vec![b'a'; MAX_COMPONENT_LEN];
        let mut bytes = vec![b'/'];
        bytes.extend_from_slice(&longest);
        assert!(BoxPath::parse(&bytes).is_ok());
        bytes.push(b'a');
        assert_eq!(BoxPath::parse(&bytes), Err(PathError::ComponentTooLong));

        let deepest = b"/a".repeat(MAX_COMPONENTS);
        assert_eq!(
            BoxPath::parse(&deepest).unwrap().components().len(),
            MAX_COMPONENTS
        );
        let too_deep = b"/a".repeat(MAX_COMPONENTS + 1);
        assert_eq!(BoxPath::parse(&too_deep), Err(PathError::TooManyComponents));

        // Sixteen components of 254 bytes and one of 15: 4095 bytes.
        let mut longest_path = format!("/{}", "a".repeat(254)).repeat(16).into_bytes();
        longest_path.extend_from_slice(format!("/{}", "a".repeat(14)).as_bytes());
        assert_eq!(longest_path.len(), MAX_PATH_LEN);
        assert!(BoxPath::parse(&longest_path).is_ok());
        longest_path.push(b'a');
        assert_eq!(BoxPath::parse(&longest_path), Err(PathError::TooLong));
    }

    /// A path built from a few short names, so prefixes collide often.
    pub(crate) fn any_box_path() -> impl Strategy<Value = BoxPath> {
        prop::collection::vec(prop::sample::select(vec!["a", "b", "ab", "c"]), 0..4).prop_map(
            |names| {
                let mut bytes = Vec::new();
                for name in &names {
                    bytes.push(b'/');
                    bytes.extend_from_slice(name.as_bytes());
                }
                if bytes.is_empty() {
                    bytes.push(b'/');
                }
                BoxPath::parse(&bytes).unwrap()
            },
        )
    }

    proptest! {
        /// P1 and half of P2: whatever bytes are accepted render back to
        /// themselves, and hold only plain components.
        #[test]
        fn an_accepted_spelling_is_the_only_spelling(
            bytes in prop::collection::vec(
                prop::sample::select(vec![b'/', b'.', b'a', b'b', 0u8]),
                0..12,
            )
        ) {
            if let Ok(path) = BoxPath::parse(&bytes) {
                prop_assert_eq!(path.render(), bytes.clone());
                prop_assert_eq!(bytes[0], b'/');
                for component in path.components() {
                    prop_assert!(!component.is_empty());
                    prop_assert!(component != b".");
                    prop_assert!(component != b"..");
                    prop_assert!(!component.contains(&b'/'));
                    prop_assert!(!component.contains(&0));
                }
            }
        }

        /// The other half of P2: every value parses back from its spelling.
        #[test]
        fn a_path_parses_back_from_its_spelling(path in any_box_path()) {
            prop_assert_eq!(BoxPath::parse(&path.render()), Ok(path));
        }

        /// P3: a path sorts before everything strictly below it, and the
        /// below relation is what it says.
        #[test]
        fn a_path_sorts_before_what_lies_below_it(a in any_box_path(), b in any_box_path()) {
            if a.is_strictly_below(&b) {
                prop_assert!(b < a);
                prop_assert!(a.starts_with(&b));
                prop_assert!(!b.starts_with(&a));
            }
            prop_assert!(a.starts_with(&a));
            prop_assert!(!a.is_strictly_below(&a));
            prop_assert!(a.starts_with(&BoxPath::root()));
        }

        /// P4's other half: the order written out in `order` is the standard
        /// library's order on the components, and agrees with equality.
        #[test]
        fn the_order_is_the_standard_one(a in any_box_path(), b in any_box_path()) {
            prop_assert_eq!(a.cmp(&b), a.components().cmp(b.components()));
            prop_assert_eq!(a.partial_cmp(&b), Some(a.cmp(&b)));
            prop_assert_eq!(a.cmp(&b) == core::cmp::Ordering::Equal, a == b);
            prop_assert_eq!(a.cmp(&b), b.cmp(&a).reverse());
        }
    }
}
