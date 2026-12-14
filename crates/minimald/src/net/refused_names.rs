//! The names a box looked up that its egress refused, kept for the user
//! to read from the host (NET-172).
//!
//! The DNS gate answers a name off a box's `egress.allow_dns_hosts`
//! NXDOMAIN inside the box (NET-141). Without a record of it, a user whose
//! tool fails behind an allow list cannot see from the host which name to
//! add. The gate records each refusal here, against the box, and
//! `min box show <box> --network` reads the box's names back over the
//! runtime facts reply.
//!
//! A box chooses the names it asks for, and a chatty client asks for the
//! same name again and again, so the record is bounded in two ways:
//!
//! * A repeat of a name is counted on the name's one row, and its last time
//!   moves. It never adds a row.
//! * One box keeps at most [`NAMES_PER_BOX`] names. A new name past the
//!   bound replaces the name refused longest ago, and the count of names
//!   no longer kept goes up.
//!
//! The record is the daemon's, in memory: it outlives the box's relay, so a
//! stopped box still shows the names refused while it ran, and a daemon
//! restart forgets it. The daemon keeps the records of at most
//! [`BOXES_TRACKED`] boxes, and past that forgets the box whose last
//! refusal is oldest.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};

use boxes::BoxId;

/// The most names one box keeps.
pub(crate) const NAMES_PER_BOX: usize = 32;

/// The most boxes the daemon keeps refused names for.
const BOXES_TRACKED: usize = 1024;

/// One refused name's row.
#[derive(Debug, Clone)]
struct Row {
    query_type: String,
    count: u64,
    first_refused: i64,
    last_refused: i64,
}

/// What one box's record holds.
#[derive(Debug, Default)]
struct Inner {
    rows: HashMap<String, Row>,
    not_kept: u64,
    /// The time of the box's last refusal: Unix seconds. Read by the
    /// daemon-wide bound, which forgets the box with the oldest.
    last_refused: i64,
}

/// The refused names of one box (NET-172).
#[derive(Debug, Default)]
pub(crate) struct RefusedNameLog {
    inner: Mutex<Inner>,
}

impl RefusedNameLog {
    /// Records one refusal of `name` for a `query_type` question at `now`
    /// (Unix seconds). A name the box already has a row for is counted on
    /// that row. A new name past [`NAMES_PER_BOX`] replaces the row whose
    /// last refusal is oldest.
    pub(crate) fn record(&self, name: &str, query_type: &str, now: i64) {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inner.last_refused = now;
        if let Some(row) = inner.rows.get_mut(name) {
            row.count = row.count.saturating_add(1);
            row.last_refused = now;
            query_type.clone_into(&mut row.query_type);
            return;
        }
        if inner.rows.len() >= NAMES_PER_BOX {
            let oldest = inner
                .rows
                .iter()
                .min_by(|a, b| {
                    a.1.last_refused
                        .cmp(&b.1.last_refused)
                        .then_with(|| a.0.cmp(b.0))
                })
                .map(|(name, _)| name.clone());
            if let Some(oldest) = oldest {
                inner.rows.remove(&oldest);
                inner.not_kept = inner.not_kept.saturating_add(1);
            }
        }
        inner.rows.insert(
            name.to_string(),
            Row {
                query_type: query_type.to_string(),
                count: 1,
                first_refused: now,
                last_refused: now,
            },
        );
    }

    /// The box's rows, the most recent refusal first (a tie by name), and
    /// how many names are no longer kept.
    pub(crate) fn snapshot(&self) -> (Vec<minimald_rpc::RefusedName>, u64) {
        let inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut rows: Vec<minimald_rpc::RefusedName> = inner
            .rows
            .iter()
            .map(|(name, row)| minimald_rpc::RefusedName {
                name: name.clone(),
                query_type: row.query_type.clone(),
                count: row.count,
                first_refused: row.first_refused,
                last_refused: row.last_refused,
            })
            .collect();
        rows.sort_by(|a, b| {
            b.last_refused
                .cmp(&a.last_refused)
                .then_with(|| a.name.cmp(&b.name))
        });
        (rows, inner.not_kept)
    }

    fn last_refused(&self) -> i64 {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .last_refused
    }
}

/// Every box's record, by box id.
static LOGS: LazyLock<Mutex<HashMap<BoxId, Arc<RefusedNameLog>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

<<<<<<< HEAD
/// The record of box `id`, made when the box has none. A box's relay that
/// attaches again (a restart) gets the record it had.
///
/// Past [`BOXES_TRACKED`] records, the one whose last refusal is oldest is
/// forgotten, but only among the records no live gate holds: a running box's
/// gate keeps its record, so a refusal it records stays where
/// [`refused_names_of`] finds it. Only the records of boxes whose relay has
/// ended count against the bound.
pub(crate) fn log_for(id: SessionId) -> Arc<RefusedNameLog> {
=======
/// The record of box `id`, created if absent. Past [`BOXES_TRACKED`] records, the oldest
/// record no live gate holds is forgotten.
pub(crate) fn log_for(id: BoxId) -> Arc<RefusedNameLog> {
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
    let mut logs = LOGS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(log) = logs.get(&id) {
        return Arc::clone(log);
    }
    evict_past_bound(&mut logs, BOXES_TRACKED);
    Arc::clone(logs.entry(id).or_default())
}

<<<<<<< HEAD
/// Forgets the records no live gate holds, the oldest last refusal first,
/// until fewer than `bound` of them are left. A record a gate still holds (a
/// strong count above the map's own) is never forgotten, and does not count
/// against `bound`.
fn evict_past_bound(logs: &mut HashMap<SessionId, Arc<RefusedNameLog>>, bound: usize) {
    let ended = |logs: &HashMap<SessionId, Arc<RefusedNameLog>>| {
=======
/// Forgets records no live gate holds, oldest last refusal first, until fewer than `bound`
/// are left. A held record (strong count above the map's own) is never forgotten and does
/// not count against `bound`.
fn evict_past_bound(logs: &mut HashMap<BoxId, Arc<RefusedNameLog>>, bound: usize) {
    let ended = |logs: &HashMap<BoxId, Arc<RefusedNameLog>>| {
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
        logs.values()
            .filter(|log| Arc::strong_count(log) == 1)
            .count()
    };
    while ended(logs) >= bound {
        let oldest = logs
            .iter()
            .filter(|(_, log)| Arc::strong_count(log) == 1)
            .min_by_key(|(_, log)| log.last_refused())
            .map(|(id, _)| *id);
        match oldest {
            Some(oldest) => {
                logs.remove(&oldest);
            }
            // Every record is a running box's: keep them all.
            None => break,
        }
    }
}

<<<<<<< HEAD
/// The refused names of box `id`, the most recent first, and how many names
/// are no longer kept. Empty for a box the daemon holds no record for.
pub(crate) fn refused_names_of(id: SessionId) -> (Vec<minimald_rpc::RefusedName>, u64) {
=======
/// The refused names of box `id`, most recent first, and how many were dropped.
pub(crate) fn refused_names_of(id: BoxId) -> (Vec<minimald_rpc::RefusedName>, u64) {
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
    let log = LOGS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&id)
        .cloned();
    log.map_or_else(|| (Vec::new(), 0), |log| log.snapshot())
}

/// Now, in Unix seconds.
pub(crate) fn unix_now() -> i64 {
    chrono::Utc::now().timestamp()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// NET-172: past the bound, only a record no live gate holds is
    /// forgotten. A running box's record stays, so its later refusals are
    /// still found.
    #[test]
    fn a_live_boxs_record_is_never_forgotten() {
        let mut logs: HashMap<BoxId, Arc<RefusedNameLog>> = HashMap::new();
        let live = BoxId::mint();
        let gate = Arc::clone(logs.entry(live).or_default());
        let ended = BoxId::mint();
        logs.entry(ended)
            .or_default()
            .record("old.example.com", "A", 50);

        // A live record does not count against the bound: one ended record
        // is under a bound of 2, so it stays beside the live one.
        evict_past_bound(&mut logs, 2);
        assert!(logs.contains_key(&live), "a live gate's record stays");
        assert!(
            logs.contains_key(&ended),
            "one ended record is under the bound"
        );

        // At a bound of 1 the ended record goes. The live record has the
        // oldest last refusal (0), but a gate holds it.
        evict_past_bound(&mut logs, 1);
        assert!(logs.contains_key(&live), "a live gate's record stays");
        assert!(!logs.contains_key(&ended), "an ended box's record goes");

        // Only live records left: none is forgotten.
        evict_past_bound(&mut logs, 1);
        assert!(logs.contains_key(&live));
        gate.record("new.example.com", "A", 60);
        assert_eq!(logs[&live].snapshot().0.len(), 1, "the refusal is found");
    }

    /// NET-172: a repeat of a refused name is counted on the name's one row
    /// and moves its last time; it never adds a row.
    #[test]
    fn refused_name_repeats_are_counted_not_recorded_again() {
        let log = RefusedNameLog::default();
        log.record("telemetry.example.com", "A", 100);
        for at in 101..=150 {
            log.record("telemetry.example.com", "AAAA", at);
        }
        log.record("api.example.com", "A", 120);
        let (rows, not_kept) = log.snapshot();
        assert_eq!(not_kept, 0);
        assert_eq!(
            rows,
            vec![
                minimald_rpc::RefusedName {
                    name: "telemetry.example.com".into(),
                    query_type: "AAAA".into(),
                    count: 51,
                    first_refused: 100,
                    last_refused: 150,
                },
                minimald_rpc::RefusedName {
                    name: "api.example.com".into(),
                    query_type: "A".into(),
                    count: 1,
                    first_refused: 120,
                    last_refused: 120,
                },
            ],
            "one row per name, the most recent refusal first"
        );
    }

    /// NET-172: one box keeps a bounded set of names. A new name past the
    /// bound replaces the one refused longest ago, and is counted as not
    /// kept.
    #[test]
    fn refused_names_past_the_bound_replace_the_oldest() {
        let log = RefusedNameLog::default();
        for i in 0..NAMES_PER_BOX {
            log.record(&format!("n{i}.example.com"), "A", 1000 + i as i64);
        }
        // A repeat of the oldest moves it to the front: it is kept.
        log.record("n0.example.com", "A", 5000);
        log.record("new.example.com", "A", 5001);
        log.record("newer.example.com", "A", 5002);
        let (rows, not_kept) = log.snapshot();
        assert_eq!(rows.len(), NAMES_PER_BOX);
        assert_eq!(not_kept, 2);
        let names: Vec<&str> = rows.iter().map(|row| row.name.as_str()).collect();
        assert_eq!(
            &names[..3],
            ["newer.example.com", "new.example.com", "n0.example.com"]
        );
        assert!(!names.contains(&"n1.example.com"));
        assert!(!names.contains(&"n2.example.com"));
    }

    /// NET-172: the record is the box's, by its id, and outlives the gate
    /// that wrote it: a second attach of the box reads the same record.
    #[test]
    fn refused_names_are_kept_by_box_id() {
        let id = BoxId::mint();
        let other = BoxId::mint();
        log_for(id).record("blocked.example.com", "A", 42);
        let (rows, _) = refused_names_of(id);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name, "blocked.example.com");
        assert!(refused_names_of(other).0.is_empty());
        log_for(id).record("blocked.example.com", "A", 43);
        assert_eq!(refused_names_of(id).0[0].count, 2);
    }
}
