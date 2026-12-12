//! The names a box looked up that its egress refused, kept in memory for `min box show <box> --network`.
//!
//! Each name has one row with a count, and a box keeps at most [`NAMES_PER_BOX`] names. The
//! daemon keeps records for fewer than [`BOXES_TRACKED`] boxes whose gate has ended. A record a live
//! gate holds does not count toward that bound. A record outlives the box's relay and is lost on
//! daemon restart.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};

use boxes::SessionId;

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
    /// Unix seconds of the box's last refusal.
    last_refused: i64,
}

/// The refused names of one box.
#[derive(Debug, Default)]
pub(crate) struct RefusedNameLog {
    inner: Mutex<Inner>,
}

impl RefusedNameLog {
    /// Records one refusal of `name` at `now` (Unix seconds). A new name past [`NAMES_PER_BOX`]
    /// replaces the row whose last refusal is oldest.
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

    /// The rows, most recent refusal first (ties by name), and how many names were dropped.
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
static LOGS: LazyLock<Mutex<HashMap<SessionId, Arc<RefusedNameLog>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// The record of box `id`, created if absent. Past [`BOXES_TRACKED`] records, the oldest
/// record no live gate holds is forgotten.
pub(crate) fn log_for(id: SessionId) -> Arc<RefusedNameLog> {
    let mut logs = LOGS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(log) = logs.get(&id) {
        return Arc::clone(log);
    }
    evict_past_bound(&mut logs, BOXES_TRACKED);
    Arc::clone(logs.entry(id).or_default())
}

/// Forgets records no live gate holds, oldest last refusal first, until fewer than `bound`
/// are left. A held record (strong count above the map's own) is never forgotten and does
/// not count against `bound`.
fn evict_past_bound(logs: &mut HashMap<SessionId, Arc<RefusedNameLog>>, bound: usize) {
    let ended = |logs: &HashMap<SessionId, Arc<RefusedNameLog>>| {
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

/// The refused names of box `id`, most recent first, and how many were dropped.
pub(crate) fn refused_names_of(id: SessionId) -> (Vec<minimald_rpc::RefusedName>, u64) {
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

    #[test]
    fn a_live_boxs_record_is_never_forgotten() {
        let mut logs: HashMap<SessionId, Arc<RefusedNameLog>> = HashMap::new();
        let live = SessionId::mint();
        let gate = Arc::clone(logs.entry(live).or_default());
        let ended = SessionId::mint();
        logs.entry(ended)
            .or_default()
            .record("old.example.com", "A", 50);

        evict_past_bound(&mut logs, 2);
        assert!(logs.contains_key(&live), "a live gate's record stays");
        assert!(
            logs.contains_key(&ended),
            "one ended record is under the bound"
        );

        evict_past_bound(&mut logs, 1);
        assert!(logs.contains_key(&live), "a live gate's record stays");
        assert!(!logs.contains_key(&ended), "an ended box's record goes");

        evict_past_bound(&mut logs, 1);
        assert!(logs.contains_key(&live));
        gate.record("new.example.com", "A", 60);
        assert_eq!(logs[&live].snapshot().0.len(), 1, "the refusal is found");
    }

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

    #[test]
    fn refused_names_past_the_bound_replace_the_oldest() {
        let log = RefusedNameLog::default();
        for i in 0..NAMES_PER_BOX {
            log.record(&format!("n{i}.example.com"), "A", 1000 + i as i64);
        }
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

    #[test]
    fn refused_names_are_kept_by_box_id() {
        let id = SessionId::mint();
        let other = SessionId::mint();
        log_for(id).record("blocked.example.com", "A", 42);
        let (rows, _) = refused_names_of(id);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name, "blocked.example.com");
        assert!(refused_names_of(other).0.is_empty());
        log_for(id).record("blocked.example.com", "A", 43);
        assert_eq!(refused_names_of(id).0[0].count, 2);
    }
}
