//! Idle upstream connections, kept per box.
//!
//! A connection is reused only for the box that opened it, because another box's framing may have
//! left it in an unknown state. [`UpstreamPool::checkin`] takes a connection back only under the
//! key it was checked out under.

use std::collections::HashMap;
use std::io;
use std::sync::Mutex;

/// The most idle connections the pool keeps for one box and authority.
pub const MAX_IDLE_PER_KEY: usize = 8;

/// The most idle connections the pool keeps for one box, over every authority. It stops a box
/// that reaches many authorities from holding the host process's file descriptors.
pub const MAX_IDLE_PER_BOX: usize = 32;

/// The key of an idle list: one box and one upstream authority.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UpstreamKey {
    /// The box the connection carries requests for.
    pub box_id: String,
    /// The upstream host name, in lowercase.
    pub host: String,
    /// The upstream port.
    pub port: u16,
}

/// An upstream connection, held for one box.
#[derive(Debug)]
pub struct Upstream<C> {
    key: UpstreamKey,
    /// The box's generation at checkout. [`UpstreamPool::drop_box`] ends it, so the connection is
    /// not taken back afterwards.
    generation: u64,
    /// The connection itself.
    pub conn: C,
}

impl<C> Upstream<C> {
    /// The box this connection carries requests for.
    #[must_use]
    pub fn box_id(&self) -> &str {
        &self.key.box_id
    }

    /// The key this connection is held under.
    #[must_use]
    pub fn key(&self) -> &UpstreamKey {
        &self.key
    }
}

/// The idle upstream connections, keyed per box and authority.
#[derive(Debug)]
pub struct UpstreamPool<C> {
    state: Mutex<PoolState<C>>,
}

#[derive(Debug)]
struct PoolState<C> {
    idle: HashMap<UpstreamKey, Vec<C>>,
    /// The current generation of each box id that checked out a connection and was not dropped
    /// since.
    generations: HashMap<String, u64>,
    /// The next generation to give out. None is given out twice, so a box id used again after a
    /// drop gets a new one.
    next_generation: u64,
}

impl<C> PoolState<C> {
    fn generation(&mut self, box_id: &str) -> u64 {
        if let Some(&generation) = self.generations.get(box_id) {
            return generation;
        }
        let generation = self.next_generation;
        self.next_generation += 1;
        self.generations.insert(box_id.to_owned(), generation);
        generation
    }
}

impl<C> Default for UpstreamPool<C> {
    fn default() -> Self {
        Self {
            state: Mutex::new(PoolState {
                idle: HashMap::new(),
                generations: HashMap::new(),
                next_generation: 0,
            }),
        }
    }
}

impl<C> UpstreamPool<C> {
    /// An empty pool.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns an idle connection of `box_id` to `host:port`, or a new one from `connect`.
    ///
    /// # Errors
    ///
    /// Returns the error of `connect`.
    pub fn checkout(
        &self,
        box_id: &str,
        host: &str,
        port: u16,
        connect: impl FnOnce() -> io::Result<C>,
    ) -> io::Result<Upstream<C>> {
        let key = UpstreamKey {
            box_id: box_id.to_owned(),
            host: host.to_ascii_lowercase(),
            port,
        };
        let (reused, generation) = {
            let mut state = self.lock();
            let generation = state.generation(box_id);
            let conn = state.idle.get_mut(&key).and_then(Vec::pop);
            if state.idle.get(&key).is_some_and(Vec::is_empty) {
                state.idle.remove(&key);
            }
            (conn, generation)
        };
        let conn = match reused {
            Some(conn) => conn,
            None => connect()?,
        };
        Ok(Upstream {
            key,
            generation,
            conn,
        })
    }

    /// Puts a connection back as idle, or drops it above [`MAX_IDLE_PER_KEY`] or
    /// [`MAX_IDLE_PER_BOX`], or when [`Self::drop_box`] ran for its box after checkout.
    ///
    /// The caller gives back only a connection whose last response ended cleanly.
    pub fn checkin(&self, upstream: Upstream<C>) {
        let mut state = self.lock();
        if state.generations.get(&upstream.key.box_id) != Some(&upstream.generation) {
            return;
        }
        let box_idle: usize = state
            .idle
            .iter()
            .filter(|(key, _)| key.box_id == upstream.key.box_id)
            .map(|(_, conns)| conns.len())
            .sum();
        if box_idle >= MAX_IDLE_PER_BOX {
            return;
        }
        let list = state.idle.entry(upstream.key).or_default();
        if list.len() < MAX_IDLE_PER_KEY {
            list.push(upstream.conn);
        }
    }

    /// The number of keys that hold idle connections.
    #[must_use]
    pub fn idle_keys(&self) -> usize {
        self.lock().idle.len()
    }

    /// Drops every idle connection of `box_id`. A connection checked out now is dropped when given
    /// back, so a later box with the same id never gets it.
    pub fn drop_box(&self, box_id: &str) {
        let mut state = self.lock();
        state.idle.retain(|key, _| key.box_id != box_id);
        state.generations.remove(box_id);
    }

    /// The number of box ids that checked out a connection and were not dropped since.
    #[must_use]
    pub fn tracked_boxes(&self) -> usize {
        self.lock().generations.len()
    }

    /// The number of idle connections of `box_id`.
    #[must_use]
    pub fn idle_count(&self, box_id: &str) -> usize {
        self.lock()
            .idle
            .iter()
            .filter(|(key, _)| key.box_id == box_id)
            .map(|(_, conns)| conns.len())
            .sum()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, PoolState<C>> {
        // A panic while the lock is held leaves the idle lists and the generations consistent.
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    #[test]
    fn upstream_connections_never_shared_across_boxes() {
        let pool = UpstreamPool::new();
        let next = Cell::new(0u32);
        let connect = || {
            next.set(next.get() + 1);
            Ok(next.get())
        };

        let a = pool
            .checkout("box-a", "api.github.com", 443, connect)
            .unwrap();
        assert_eq!(a.box_id(), "box-a");
        let a_conn = a.conn;
        pool.checkin(a);
        assert_eq!(pool.idle_count("box-a"), 1);

        let b = pool
            .checkout("box-b", "api.github.com", 443, connect)
            .unwrap();
        assert_ne!(b.conn, a_conn);
        assert_eq!(pool.idle_count("box-a"), 1, "box A's idle connection stays");

        let b_conn = b.conn;
        pool.checkin(b);
        let a_again = pool
            .checkout("box-a", "API.github.com", 443, connect)
            .unwrap();
        assert_eq!(a_again.conn, a_conn, "box A reuses its own connection");
        let b_again = pool
            .checkout("box-b", "api.github.com", 443, connect)
            .unwrap();
        assert_eq!(b_again.conn, b_conn, "box B reuses its own connection");

        let other = pool.checkout("box-a", "github.com", 443, connect).unwrap();
        assert_ne!(other.conn, a_conn);

        pool.checkin(a_again);
        pool.checkin(b_again);
        pool.drop_box("box-a");
        assert_eq!(pool.idle_count("box-a"), 0);
        assert_eq!(pool.idle_count("box-b"), 1);
        assert_eq!(next.get(), 3);

        let b_last = pool
            .checkout("box-b", "api.github.com", 443, connect)
            .unwrap();
        assert_eq!(pool.idle_keys(), 0);

        let many: Vec<_> = (0..=MAX_IDLE_PER_KEY)
            .map(|_| pool.checkout("box-b", "github.com", 443, connect).unwrap())
            .collect();
        for upstream in many {
            pool.checkin(upstream);
        }
        pool.checkin(b_last);
        assert_eq!(pool.idle_count("box-b"), MAX_IDLE_PER_KEY + 1);
        assert_eq!(pool.idle_keys(), 2);

        let spread: Vec<_> = (0..=MAX_IDLE_PER_BOX)
            .map(|i| {
                let host = format!("h{}.example", i / MAX_IDLE_PER_KEY);
                pool.checkout("box-d", &host, 443, connect).unwrap()
            })
            .collect();
        for upstream in spread {
            pool.checkin(upstream);
        }
        assert_eq!(pool.idle_count("box-d"), MAX_IDLE_PER_BOX);
        pool.drop_box("box-d");
        assert_eq!(pool.idle_keys(), 2);

        let held = pool.checkout("box-c", "github.com", 443, connect).unwrap();
        let held_conn = held.conn;
        pool.drop_box("box-c");
        pool.checkin(held);
        assert_eq!(pool.idle_count("box-c"), 0);
        let fresh = pool.checkout("box-c", "github.com", 443, connect).unwrap();
        assert_ne!(fresh.conn, held_conn);
        pool.checkin(fresh);
        assert_eq!(
            pool.idle_count("box-c"),
            1,
            "the new box's connection is kept"
        );

        pool.drop_box("box-b");
        pool.drop_box("box-c");
        pool.drop_box("box-never-used");
        assert_eq!(pool.tracked_boxes(), 0);
        assert_eq!(pool.idle_keys(), 0);
    }
}
