//! What a table with a hard capacity and a quota per row holds: the words
//! every table's guarantees are written in.
//!
//! Layer 1 of the crate, a bounded table. It uses modules of its own
//! layer and of the layers below, and no other ([`crate`] lists them).
//!
//! A table's contents are a sequence of [`Entry`]s. This module says what it
//! is for such a sequence to hold a row and key, how many entries a row has,
//! what the bounds are (`within_caps`), what adding or refreshing an entry
//! leaves, and what an insert and an expiry pass answer ([`Inserted`],
//! [`Swept`], [`Throttle`]). The table kept in memory is
//! [`crate::slab::Slab`].
//!
//! THEOREM G7, for every table whose contents satisfy `within_caps`:
//!   (a) it never holds more than `cap` entries;
//!   (b) it never holds more than `quota` entries for one row;
//!   (c) it never holds two entries with the same row and key;
//!   (d) an insert that would break (a) or (b) changes nothing and says which;
//!   (e) its quota never exceeds its capacity;
//!   (f) what it holds after an entry is added does not depend on where the
//!       entry is put (`theorem_added_members`).
//! (a), (b), (c) and (e) are `within_caps`; [`crate::slab::Slab`] keeps it
//! through every operation and gives (d).

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
use crate::sweep::due;
use crate::time::Instant;

/// One entry: which row holds it, the row's own key, when it expires, and a
/// value its table keeps with it. The value is not part of the entry's
/// identity: a row holds a key once, whatever its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct Entry {
    pub row: u32,
    pub key: u64,
    pub deadline_ms: u64,
    pub value: u32,
}

/// What an insert did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum Inserted {
    /// A new entry was added.
    New,
    /// The row already held this key; its deadline and value were replaced.
    Refreshed,
    /// The row holds `quota` entries already. Nothing changed.
    RowAtQuota,
    /// The table holds `cap` entries already. Nothing changed.
    PoolFull,
}

/// When a table last swept its expired entries at its capacity, and the
/// least time between two such sweeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct Throttle {
    pub interval_ms: u64,
    pub last_ms: Option<u64>,
}

/// What an insert that may sweep did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum Swept {
    /// There was room. A new entry was added and nothing was swept.
    New,
    /// The table was at its capacity and a sweep was due. Every expired entry
    /// was removed and the new one added.
    SweptNew,
    /// The table was at its capacity, a sweep was due and nothing had
    /// expired. Nothing changed but the instant of the last sweep.
    Full,
    /// The table was at its capacity and a sweep was not due. Nothing changed.
    Throttled,
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl Throttle {
    /// Whether a sweep may run at `now_ms`.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures
            r == due(*self, now.ms),
    ))]
    pub fn due(&self, now: Instant) -> bool {
        match self.last_ms {
            None => true,
            Some(t) => {
                if now.ms >= t {
                    now.ms - t >= self.interval_ms
                } else {
                    self.interval_ms == 0
                }
            }
        }
    }
}

#[cfg(verus_keep_ghost)]
verus! {

/// How many entries of `s` belong to `row`.
pub open spec fn count(s: Seq<Entry>, row: u32) -> nat
    decreases s.len(),
{
    if s.len() == 0 {
        0
    } else {
        count(s.drop_last(), row) + if s.last().row == row { 1nat } else { 0nat }
    }
}

pub open spec fn holds(s: Seq<Entry>, row: u32, key: u64) -> bool {
    exists|j: int| 0 <= j < s.len() && s[j].row == row && s[j].key == key
}

#[verifier::opaque]
pub open spec fn distinct_keys(s: Seq<Entry>) -> bool {
    forall|i: int, j: int|
        0 <= i < j < s.len() ==> !(s[i].row == s[j].row && s[i].key == s[j].key)
}

/// G7 (a), (b), (c) and (e) as a predicate on the table's contents and limits.
pub open spec fn within_caps(s: Seq<Entry>, cap: int, quota: int) -> bool {
    &&& quota <= cap
    &&& s.len() <= cap
    &&& forall|row: u32| count(s, row) <= quota
    &&& distinct_keys(s)
}

/// Replacing an entry by one of the same row changes no row's count.
pub proof fn lemma_count_update(s: Seq<Entry>, i: int, e: Entry, row: u32)
    requires
        0 <= i < s.len(),
        e.row == s[i].row,
    ensures
        count(s.update(i, e), row) == count(s, row),
    decreases s.len(),
{
    if i == s.len() - 1 {
        assert(s.update(i, e).drop_last() =~= s.drop_last());
        assert(s.update(i, e).last() == e);
    } else {
        lemma_count_update(s.drop_last(), i, e, row);
        assert(s.update(i, e).drop_last() =~= s.drop_last().update(i, e));
        assert(s.update(i, e).last() == s.last());
    }
}

/// A count never exceeds the length.
pub proof fn lemma_count_le_len(s: Seq<Entry>, row: u32)
    ensures
        count(s, row) <= s.len(),
    decreases s.len(),
{
    if s.len() > 0 {
        lemma_count_le_len(s.drop_last(), row);
    }
}

/// The facts `insert_reclaiming` needs about its three tables: `first` at entry, `mid` after at most one expired
/// entry was removed (at `gone`, or -1 for none), and `mid` with `added` pushed.
pub proof fn lemma_reclaim_not_held(first: Seq<Entry>, mid: Seq<Entry>, gone: int, row: u32, key: u64)
    requires
        gone == -1 ==> mid == first,
        gone != -1 ==> 0 <= gone < first.len() && mid == first.remove(gone),
    ensures
        holds(mid, row, key) ==> holds(first, row, key),
{
    if holds(mid, row, key) {
        let x = choose|x: int| 0 <= x < mid.len() && mid[x].row == row && mid[x].key == key;
        let x0 = if gone == -1 || x < gone { x } else { x + 1 };
        assert(first[x0].row == row && first[x0].key == key);
    }
}

/// `first` with at most one expired entry given up is `mid`; `last` is `mid`
/// with `e` added, wherever it is put.
pub proof fn lemma_reclaim_tables(first: Seq<Entry>, mid: Seq<Entry>, last: Seq<Entry>, gone: int, e: Entry, now_ms: u64)
    requires
        gone == -1 ==> mid == first,
        gone != -1 ==> 0 <= gone < first.len() && first[gone].deadline_ms <= now_ms && mid == first.remove(gone),
        added(last, mid, e),
    ensures
        has(last, e),
        only_adds(last, first, e),
        keeps_live(last, first, now_ms),
        last.len() <= first.len() + 1,
{
    theorem_added_members(last, mid, e, e, 0);
    assert forall|x: int| 0 <= x < last.len() implies has(first, #[trigger] last[x]) || last[x] == e by {
        theorem_added_members(last, mid, e, last[x], 0);
        assert(has(last, last[x]));
        if last[x] != e {
            let m = choose|m: int| 0 <= m < mid.len() && mid[m] == last[x];
            let m0 = if gone == -1 || m < gone { m } else { m + 1 };
            assert(first[m0] == last[x]);
        }
    }
    assert forall|k: int| 0 <= k < first.len() && first[k].deadline_ms > now_ms implies has(last, #[trigger] first[k]) by {
        let k0 = if gone == -1 || k < gone { k } else { k - 1 };
        assert(mid[k0] == first[k]);
        theorem_added_members(last, mid, e, first[k], 0);
    }
}

/// Removing an entry lowers its row's count by one and no other.
pub proof fn lemma_count_remove(s: Seq<Entry>, i: int, row: u32)
    requires
        0 <= i < s.len(),
    ensures
        count(s.remove(i), row) + (if s[i].row == row { 1nat } else { 0nat }) == count(s, row),
    decreases s.len(),
{
    if i == s.len() - 1 {
        assert(s.remove(i) =~= s.drop_last());
    } else {
        lemma_count_remove(s.drop_last(), i, row);
        assert(s.remove(i).drop_last() =~= s.drop_last().remove(i));
        assert(s.remove(i).last() == s.last());
    }
}

/// An entry other than the one removed is still there.
pub proof fn lemma_remove_keeps(s: Seq<Entry>, i: int, e: Entry)
    requires
        0 <= i < s.len(),
        s[i] != e,
        has(s, e),
    ensures
        has(s.remove(i), e),
{
    let j = choose|j: int| 0 <= j < s.len() && s[j] == e;
    if j < i {
        assert(s.remove(i)[j] == e);
    } else {
        assert(s.remove(i)[j - 1] == e);
    }
}

/// Removing an entry keeps a table within its bounds and its keys distinct.
pub proof fn lemma_remove_within_caps(s: Seq<Entry>, i: int, cap: int, quota: int)
    requires
        within_caps(s, cap, quota),
        0 <= i < s.len(),
    ensures
        within_caps(s.remove(i), cap, quota),
{
    reveal(crate::table::distinct_keys);
    let after = s.remove(i);
    assert forall|r: u32| count(after, r) <= quota by {
        lemma_count_remove(s, i, r);
    }
    assert forall|a: int, b: int| 0 <= a < b < after.len() implies !(after[a].row == after[b].row
        && after[a].key == after[b].key) by {
        let a0 = if a < i { a } else { a + 1 };
        let b0 = if b < i { b } else { b + 1 };
        assert(after[a] == s[a0] && after[b] == s[b0]);
        assert(!(s[a0].row == s[b0].row && s[a0].key == s[b0].key));
    }
}

/// Removing a place keeps a table a subset of `first`.
pub proof fn lemma_remove_subset(g: Seq<Entry>, first: Seq<Entry>, w: int)
    requires
        subset_of(g, first),
        0 <= w < g.len(),
    ensures
        subset_of(g.remove(w), first),
{
    let next = g.remove(w);
    assert forall|j: int| 0 <= j < next.len() implies has(first, #[trigger] next[j]) by {
        let j0 = if j < w { j } else { j + 1 };
        assert(next[j] == g[j0]);
        assert(has(first, g[j0]));
    }
}

/// Removing an expired entry keeps every live entry of `first`.
pub proof fn lemma_remove_keeps_live(g: Seq<Entry>, first: Seq<Entry>, w: int, now_ms: u64)
    requires
        keeps_live(g, first, now_ms),
        0 <= w < g.len(),
        g[w].deadline_ms <= now_ms,
    ensures
        keeps_live(g.remove(w), first, now_ms),
{
    assert forall|k: int| 0 <= k < first.len() && first[k].deadline_ms > now_ms implies has(g.remove(w), #[trigger] first[k]) by {
        assert(has(g, first[k]));
        assert(g[w] != first[k]);
        lemma_remove_keeps(g, w, first[k]);
    }
}

/// Removing an entry of `row` keeps every entry of `first` of another row.
pub proof fn lemma_remove_keeps_other_rows(g: Seq<Entry>, first: Seq<Entry>, w: int, row: u32)
    requires
        keeps_other_rows(g, first, row),
        0 <= w < g.len(),
        g[w].row == row,
    ensures
        keeps_other_rows(g.remove(w), first, row),
{
    assert forall|k: int| 0 <= k < first.len() && first[k].row != row implies has(g.remove(w), #[trigger] first[k]) by {
        assert(has(g, first[k]));
        assert(g[w] != first[k]);
        lemma_remove_keeps(g, w, first[k]);
    }
}

/// Removing an entry with that value keeps every entry of `first` with
/// another.
pub proof fn lemma_remove_keeps_unvalued(g: Seq<Entry>, first: Seq<Entry>, w: int, value: u32)
    requires
        keeps_unvalued(g, first, value),
        0 <= w < g.len(),
        g[w].value == value,
    ensures
        keeps_unvalued(g.remove(w), first, value),
{
    assert forall|k: int| 0 <= k < first.len() && first[k].value != value implies has(g.remove(w), #[trigger] first[k]) by {
        assert(has(g, first[k]));
        assert(g[w] != first[k]);
        lemma_remove_keeps(g, w, first[k]);
    }
}

/// Removing an entry whose key has those ends keeps every entry of `first`
/// whose key has not.
pub proof fn lemma_remove_keeps_unmatched(g: Seq<Entry>, first: Seq<Entry>, w: int, hi: u64, lo: u64)
    requires
        keeps_unmatched(g, first, hi, lo),
        0 <= w < g.len(),
        key_ends(g[w].key, hi, lo),
    ensures
        keeps_unmatched(g.remove(w), first, hi, lo),
{
    assert forall|k: int| 0 <= k < first.len() && !key_ends(first[k].key, hi, lo) implies has(g.remove(w), #[trigger] first[k]) by {
        assert(has(g, first[k]));
        assert(g[w] != first[k]);
        lemma_remove_keeps(g, w, first[k]);
    }
}

/// The entry at a place of a subset of `first` is an entry of `first`.
pub proof fn lemma_subset_member(g: Seq<Entry>, first: Seq<Entry>, w: int)
    requires
        subset_of(g, first),
        0 <= w < g.len(),
    ensures
        has(first, g[w]),
{
}

/// `e` is an entry of `s`.
pub open spec fn has(s: Seq<Entry>, e: Entry) -> bool {
    exists|k: int| 0 <= k < s.len() && s[k] == e
}

/// Every entry of `now` was an entry of `before`.
pub open spec fn subset_of(now: Seq<Entry>, before: Seq<Entry>) -> bool {
    forall|j: int| 0 <= j < now.len() ==> has(before, #[trigger] now[j])
}

/// Every entry of `before` that has not expired at `now_ms` is still in `now`.
pub open spec fn keeps_live(now: Seq<Entry>, before: Seq<Entry>, now_ms: u64) -> bool {
    forall|k: int| 0 <= k < before.len() && before[k].deadline_ms > now_ms ==> has(now, #[trigger] before[k])
}

/// `now` is `before` except where an entry became `e`.
pub open spec fn changed_only_to(now: Seq<Entry>, before: Seq<Entry>, e: Entry) -> bool {
    &&& now.len() == before.len()
    &&& forall|j: int| 0 <= j < now.len() ==> (#[trigger] now[j]) == before[j] || now[j] == e
}

/// No entry of `now` expires earlier than the entry at its position in `before`.
pub open spec fn not_shortened(now: Seq<Entry>, before: Seq<Entry>) -> bool {
    &&& now.len() == before.len()
    &&& forall|j: int| 0 <= j < now.len() ==> (#[trigger] now[j]).deadline_ms >= before[j].deadline_ms
}

/// Keys are distinct, so a position with an entry's row and key holds that entry.
pub proof fn lemma_only_entry(s: Seq<Entry>, e: Entry, j: int)
    requires
        distinct_keys(s),
        has(s, e),
        0 <= j < s.len(),
        s[j].row == e.row,
        s[j].key == e.key,
    ensures
        s[j] == e,
{
    reveal(crate::table::distinct_keys);
    let k = choose|k: int| 0 <= k < s.len() && s[k] == e;
    if j < k {
        assert(!(s[j].row == s[k].row && s[j].key == s[k].key));
    } else if k < j {
        assert(!(s[k].row == s[j].row && s[k].key == s[j].key));
    }
}

/// Replacing one entry's deadline by a later one shortens nothing.
pub proof fn lemma_refresh_not_shortened(now: Seq<Entry>, before: Seq<Entry>, was: Entry, is: Entry)
    requires
        distinct_keys(before),
        has(before, was),
        refreshed_from(now, before, was.row, was.key),
        changed_only_to(now, before, is),
        is.deadline_ms >= was.deadline_ms,
    ensures
        not_shortened(now, before),
{
    assert forall|j: int| 0 <= j < now.len() implies (#[trigger] now[j]).deadline_ms >= before[j].deadline_ms by {
        if now[j] != before[j] {
            lemma_only_entry(before, was, j);
        }
    }
}

/// Where an entry sorts: by row, then by key. A plain integer, so comparing
/// two entries is comparing two numbers.
pub open spec fn rank_of(row: u32, key: u64) -> int {
    row as int * 18446744073709551616 + key as int
}

pub open spec fn rank(e: Entry) -> int {
    rank_of(e.row, e.key)
}

/// The entries are in strictly increasing order of rank.
pub open spec fn sorted(s: Seq<Entry>) -> bool {
    forall|i: int, j: int| 0 <= i < j < s.len() ==> rank(s[i]) < rank(s[j])
}

/// Two ranks are equal exactly when the rows and the keys are.
pub proof fn lemma_rank_eq(r1: u32, k1: u64, r2: u32, k2: u64)
    ensures
        (rank_of(r1, k1) == rank_of(r2, k2)) == (r1 == r2 && k1 == k2),
        r1 < r2 ==> rank_of(r1, k1) < rank_of(r2, k2),
{
}

/// A sorted table holds no row and key twice.
pub proof fn lemma_sorted_distinct(s: Seq<Entry>)
    requires
        sorted(s),
    ensures
        distinct_keys(s),
{
    reveal(crate::table::distinct_keys);
    assert forall|i: int, j: int| 0 <= i < j < s.len() implies !(s[i].row == s[j].row && s[i].key == s[j].key) by {
        assert(rank(s[i]) < rank(s[j]));
        lemma_rank_eq(s[i].row, s[i].key, s[j].row, s[j].key);
    }
}

/// Every entry of `before` other than the one for `(row, key)` is still in `now`.
pub open spec fn keeps_others(now: Seq<Entry>, before: Seq<Entry>, row: u32, key: u64) -> bool {
    forall|k: int| 0 <= k < before.len() && !(before[k].row == row && before[k].key == key) ==> has(now, #[trigger] before[k])
}

/// The key's high field (above bit 32) is `hi` and its low 16 bits are `lo`.
pub open spec fn key_ends(key: u64, hi: u64, lo: u64) -> bool {
    key / 4294967296 == hi && key % 65536 == lo
}

/// Every entry of `before` whose key does not have those ends is still in `now`.
pub open spec fn keeps_unmatched(now: Seq<Entry>, before: Seq<Entry>, hi: u64, lo: u64) -> bool {
    forall|k: int| 0 <= k < before.len() && !key_ends(before[k].key, hi, lo) ==> has(now, #[trigger] before[k])
}

/// No entry of `s` has a key with those ends.
pub open spec fn none_ending(s: Seq<Entry>, hi: u64, lo: u64) -> bool {
    forall|j: int| 0 <= j < s.len() ==> !key_ends((#[trigger] s[j]).key, hi, lo)
}

/// Every entry of `before` whose value is not `value` is still in `now`.
pub open spec fn keeps_unvalued(now: Seq<Entry>, before: Seq<Entry>, value: u32) -> bool {
    forall|k: int| 0 <= k < before.len() && before[k].value != value ==> has(now, #[trigger] before[k])
}

/// No entry of `s` has the value `value`.
pub open spec fn none_valued(s: Seq<Entry>, value: u32) -> bool {
    forall|j: int| 0 <= j < s.len() ==> (#[trigger] s[j]).value != value
}

/// How many entries of `s` have not expired at `now_ms`.
pub open spec fn live_number(s: Seq<Entry>, now_ms: u64) -> nat
    decreases s.len(),
{
    if s.len() == 0 {
        0
    } else {
        live_number(s.drop_last(), now_ms) + if s.last().deadline_ms > now_ms { 1nat } else { 0nat }
    }
}

/// No entry of `s` has expired at `now_ms`.
pub open spec fn none_expired(s: Seq<Entry>, now_ms: u64) -> bool {
    forall|j: int| 0 <= j < s.len() ==> (#[trigger] s[j]).deadline_ms > now_ms
}

/// No entry of `row` in `s` has expired at `now_ms`.
pub open spec fn row_live(s: Seq<Entry>, row: u32, now_ms: u64) -> bool {
    forall|j: int| 0 <= j < s.len() && (#[trigger] s[j]).row == row ==> s[j].deadline_ms > now_ms
}

/// Every entry of `now` was an entry of `before` or is `e`.
pub open spec fn only_adds(now: Seq<Entry>, before: Seq<Entry>, e: Entry) -> bool {
    forall|j: int| 0 <= j < now.len() ==> has(before, #[trigger] now[j]) || now[j] == e
}

/// `after` is `before` with `e` added, in whatever place: `before` did not
/// hold `e`'s row and key; `after` holds `e`, every entry of `before` and
/// nothing else; it is one longer, and each row's count is what it was, plus
/// one for `e`'s row. A row and key held once is still held once.
#[verifier::opaque]
pub open spec fn added(after: Seq<Entry>, before: Seq<Entry>, e: Entry) -> bool {
    &&& !holds(before, e.row, e.key)
    &&& has(after, e)
    &&& after.len() == before.len() + 1
    &&& forall|k: int| 0 <= k < before.len() ==> has(after, #[trigger] before[k])
    &&& only_adds(after, before, e)
    &&& forall|r: u32| #[trigger] count(after, r) == count(before, r) + if r == e.row { 1nat } else { 0nat }
    &&& distinct_keys(before) ==> distinct_keys(after)
}

/// G7 (f): adding an entry keeps keys distinct, by row and key and, where no
/// row held the new key, by key alone. The second follows from the first and
/// from what the table holds.
pub proof fn theorem_added_keeps_keys(after: Seq<Entry>, before: Seq<Entry>, e: Entry)
    requires
        added(after, before, e),
    ensures
        distinct_keys(before) ==> distinct_keys(after),
        unique_keys(before) && !held_key(before, e.key) ==> unique_keys(after),
{
    reveal(crate::table::distinct_keys);
    reveal(added);
}

/// G7 (f): what a table holds after an entry is added is fixed, whatever
/// order it is kept in: the new entry, what it held before and nothing else,
/// with one more entry in all and one more for that entry's row.
pub proof fn theorem_added_members(after: Seq<Entry>, before: Seq<Entry>, e: Entry, x: Entry, r: u32)
    requires
        added(after, before, e),
    ensures
        !holds(before, e.row, e.key),
        has(after, x) == (x == e || has(before, x)),
        after.len() == before.len() + 1,
        count(after, r) == count(before, r) + if r == e.row { 1nat } else { 0nat },
{
    reveal(added);
    if has(before, x) {
        let k = choose|k: int| 0 <= k < before.len() && before[k] == x;
        assert(has(after, before[k]));
    }
    if has(after, x) {
        let j = choose|j: int| 0 <= j < after.len() && after[j] == x;
        assert(has(before, after[j]) || after[j] == e);
    }
}

/// No entry of `now` expires later than both `limit` and the entry at its
/// position in `before`.
pub open spec fn bounded_by(now: Seq<Entry>, before: Seq<Entry>, limit: u64) -> bool {
    &&& now.len() == before.len()
    &&& forall|j: int| 0 <= j < now.len() ==> (#[trigger] now[j]).deadline_ms <= before[j].deadline_ms
        || now[j].deadline_ms <= limit
}

/// Replacing one entry's deadline by its old one or by one within `limit`
/// lengthens nothing past `limit`.
pub proof fn lemma_refresh_bounded(now: Seq<Entry>, before: Seq<Entry>, was: Entry, is: Entry, limit: u64)
    requires
        distinct_keys(before),
        has(before, was),
        refreshed_from(now, before, was.row, was.key),
        changed_only_to(now, before, is),
        is.deadline_ms <= was.deadline_ms || is.deadline_ms <= limit,
    ensures
        bounded_by(now, before, limit),
{
    assert forall|j: int| 0 <= j < now.len() implies (#[trigger] now[j]).deadline_ms <= before[j].deadline_ms
        || now[j].deadline_ms <= limit by {
        if now[j] != before[j] {
            lemma_only_entry(before, was, j);
        }
    }
}

/// Some row of `s` holds `key`.
pub open spec fn held_key(s: Seq<Entry>, key: u64) -> bool {
    exists|j: int| 0 <= j < s.len() && s[j].key == key
}

/// No key is held under two rows.
pub open spec fn unique_keys(s: Seq<Entry>) -> bool {
    forall|i: int, j: int| 0 <= i < j < s.len() ==> s[i].key != s[j].key
}

/// Every entry of `before` in another row than `row` is still in `now`.
pub open spec fn keeps_other_rows(now: Seq<Entry>, before: Seq<Entry>, row: u32) -> bool {
    forall|k: int| 0 <= k < before.len() && before[k].row != row ==> has(now, #[trigger] before[k])
}

/// `e`'s row and key are held in `now`, with a deadline not earlier.
pub open spec fn kept_by_key(now: Seq<Entry>, e: Entry) -> bool {
    exists|j: int| 0 <= j < now.len() && now[j].row == e.row && now[j].key == e.key
        && now[j].deadline_ms >= e.deadline_ms
}

/// Some row of `s` holds `key` with a deadline of at least `limit`.
pub open spec fn held_until(s: Seq<Entry>, key: u64, limit: u64) -> bool {
    exists|j: int| 0 <= j < s.len() && s[j].key == key && s[j].deadline_ms >= limit
}

/// No entry of `now` ends later than both `limit` and the entry of `before`
/// with its row and key.
pub open spec fn bounded_by_key(now: Seq<Entry>, before: Seq<Entry>, limit: u64) -> bool {
    forall|j: int, k: int| 0 <= j < now.len() && 0 <= k < before.len()
        && (#[trigger] now[j]).row == (#[trigger] before[k]).row && now[j].key == before[k].key
        ==> now[j].deadline_ms <= before[k].deadline_ms || now[j].deadline_ms <= limit
}

/// Removing entries keeps keys unique.
pub proof fn lemma_unique_subset(now: Seq<Entry>, before: Seq<Entry>)
    requires
        unique_keys(before),
        distinct_keys(now),
        subset_of(now, before),
    ensures
        unique_keys(now),
{
    reveal(crate::table::distinct_keys);
    assert forall|i: int, j: int| 0 <= i < j < now.len() implies now[i].key != now[j].key by {
        assert(has(before, now[i]));
        assert(has(before, now[j]));
        let a = choose|a: int| 0 <= a < before.len() && before[a] == now[i];
        let b = choose|b: int| 0 <= b < before.len() && before[b] == now[j];
        if now[i].key == now[j].key {
            if a < b {
                assert(before[a].key != before[b].key);
            } else if b < a {
                assert(before[b].key != before[a].key);
            } else {
                assert(!(now[i].row == now[j].row && now[i].key == now[j].key));
            }
        }
    }
}

/// Replacing one entry in place keeps keys unique.
pub proof fn lemma_unique_refreshed(now: Seq<Entry>, before: Seq<Entry>, row: u32, key: u64)
    requires
        unique_keys(before),
        refreshed_from(now, before, row, key),
    ensures
        unique_keys(now),
{
    assert forall|i: int, j: int| 0 <= i < j < now.len() implies now[i].key != now[j].key by {
        assert(now[i].key == before[i].key);
        assert(now[j].key == before[j].key);
        assert(before[i].key != before[j].key);
    }
}

/// Adding an entry whose key no row holds keeps keys unique.
pub proof fn lemma_unique_push(s: Seq<Entry>, e: Entry)
    requires
        unique_keys(s),
        !held_key(s, e.key),
    ensures
        unique_keys(s.push(e)),
{
    let t = s.push(e);
    assert forall|i: int, j: int| 0 <= i < j < t.len() implies t[i].key != t[j].key by {
        if j < s.len() {
            assert(t[i] == s[i] && t[j] == s[j]);
        } else {
            assert(t[i] == s[i] && t[j] == e);
            assert(s[i].key == s[i].key);
        }
    }
}

/// Some row of `s` holds `key` in an entry that has not expired at `now_ms`.
pub open spec fn live_key(s: Seq<Entry>, key: u64, now_ms: u64) -> bool {
    exists|j: int| 0 <= j < s.len() && s[j].key == key && s[j].deadline_ms > now_ms
}

/// `now` is `before` with the entry for `(row, key)` replaced: the same
/// length, and at each position either the same entry or the entry for
/// `(row, key)` on both sides.
pub open spec fn refreshed_from(now: Seq<Entry>, before: Seq<Entry>, row: u32, key: u64) -> bool {
    &&& now.len() == before.len()
    &&& forall|j: int| 0 <= j < now.len() ==> (#[trigger] now[j]) == before[j] || (now[j].row == row
        && now[j].key == key && before[j].row == row && before[j].key == key)
}

/// The entry for `row` and `key` now ends at the later of its old deadline
/// and `fresh`, and has value `v`, or its old value when `v` is `None`: a
/// refresh that does nothing is not a refresh.
/// Opaque: a caller that only passes this on does not unfold it. The four
/// functions that establish it reveal it.
#[verifier::opaque]
pub open spec fn extended(now: Seq<Entry>, before: Seq<Entry>, row: u32, key: u64, fresh: u64, v: Option<u32>) -> bool {
    exists|e: Entry| #[trigger] has(before, e) && e.row == row && e.key == key
        && has(now, Entry {
            row,
            key,
            deadline_ms: if e.deadline_ms >= fresh { e.deadline_ms } else { fresh },
            value: match v {
                Some(x) => x,
                None => e.value,
            },
        })
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;

    fn throttle(interval_ms: u64, last_ms: Option<u64>) -> Throttle {
        Throttle {
            interval_ms,
            last_ms,
        }
    }

    #[test]
    fn a_sweep_is_due_by_the_interval_and_never_with_time_behind_it() {
        assert!(throttle(1000, None).due(Instant { ms: 0 }));
        assert!(!throttle(1000, Some(5000)).due(Instant { ms: 5999 }));
        assert!(throttle(1000, Some(5000)).due(Instant { ms: 6000 }));
        // Time behind the last sweep: not due, unless the interval is zero.
        assert!(!throttle(1000, Some(5000)).due(Instant { ms: 4000 }));
        assert!(throttle(0, Some(5000)).due(Instant { ms: 4000 }));
        assert!(throttle(0, Some(5000)).due(Instant { ms: 5000 }));
    }
}

/// The entry `s` holds for `(row, key)`, by a plain scan.
#[cfg(kani)]
pub(crate) fn kani_lookup(s: &[Entry], row: u32, key: u64) -> Option<Entry> {
    let mut i = 0;
    while i < s.len() {
        if s[i].row == row && s[i].key == key {
            return Some(s[i]);
        }
        i += 1;
    }
    None
}

/// How many entries of `s` belong to `row`, by a plain scan.
#[cfg(kani)]
pub(crate) fn kani_count_row(s: &[Entry], row: u32) -> usize {
    let mut n = 0;
    let mut i = 0;
    while i < s.len() {
        if s[i].row == row {
            n += 1;
        }
        i += 1;
    }
    n
}

/// An arbitrary entry of `before`, other than the one for `(row, key)`, is
/// still held as it was.
#[cfg(kani)]
pub(crate) fn kani_another_is_kept(before: &[Entry], now: &[Entry], row: u32, key: u64) {
    let w: usize = kani::any();
    if w < before.len() && !(before[w].row == row && before[w].key == key) {
        assert!(kani_lookup(now, before[w].row, before[w].key) == Some(before[w]));
    }
}

/// An arbitrary entry of `now`, other than the one for `(row, key)`, was held
/// before as it is.
#[cfg(kani)]
pub(crate) fn kani_nothing_else_is_new(before: &[Entry], now: &[Entry], row: u32, key: u64) {
    let v: usize = kani::any();
    if v < now.len() && !(now[v].row == row && now[v].key == key) {
        assert!(kani_lookup(before, now[v].row, now[v].key) == Some(now[v]));
    }
}

/// One arbitrary entry of `before` that has not expired, other than the one
/// for `(row, key)`, is still held.
#[cfg(kani)]
pub(crate) fn kani_unexpired_are_kept(
    before: &[Entry],
    now: &[Entry],
    row: u32,
    key: u64,
    now_ms: u64,
) {
    let x: usize = kani::any();
    if x < before.len()
        && before[x].deadline_ms > now_ms
        && !(before[x].row == row && before[x].key == key)
    {
        assert!(kani_lookup(now, before[x].row, before[x].key) == Some(before[x]));
    }
}

/// The contents are what they were: the same length, and the same entry at
/// one arbitrary place. Two tables are not compared whole.
#[cfg(kani)]
pub(crate) fn kani_unchanged(before: &[Entry], now: &[Entry]) {
    assert!(now.len() == before.len());
    let u: usize = kani::any();
    if u < before.len() {
        assert!(now[u] == before[u]);
    }
}

/// `now` is `before` without its entry for `(row, key)`, every other entry in
/// its place: one arbitrary position is compared.
#[cfg(kani)]
pub(crate) fn kani_removed_in_place(before: &[Entry], now: &[Entry], row: u32, key: u64) {
    let mut i = 0;
    while i < before.len() && !(before[i].row == row && before[i].key == key) {
        i += 1;
    }
    assert!(i < before.len());
    assert!(now.len() + 1 == before.len());
    let j: usize = kani::any();
    if j < now.len() {
        let j0 = if j < i { j } else { j + 1 };
        assert!(now[j] == before[j0]);
    }
}

/// The row holds nothing that has expired.
#[cfg(kani)]
pub(crate) fn kani_row_is_live(s: &[Entry], row: u32, now_ms: u64) {
    let j: usize = kani::any();
    if j < s.len() && s[j].row == row {
        assert!(s[j].deadline_ms > now_ms);
    }
}

/// The table holds nothing that has expired.
#[cfg(kani)]
pub(crate) fn kani_all_are_live(s: &[Entry], now_ms: u64) {
    let j: usize = kani::any();
    if j < s.len() {
        assert!(s[j].deadline_ms > now_ms);
    }
}
