//! The rate limiter shared by the gate's drop lines and the DNS pins' refusal lines.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub(super) const DROP_WARN_MIN_INTERVAL: Duration = Duration::from_secs(60);

/// How many distinct keys the limiter keeps a window for. The source address is read from the
/// frame, so the guest chooses it, and without a cap spoofed addresses would grow host memory
/// one entry per frame. Past the cap, new keys share one window per rule
/// ([`DropKey::Overflow`]). Stale windows are pruned first. An honest host's published addresses
/// under its few rules stay far below the cap.
pub(super) const DROP_WARN_MAX_TRACKED_PAIRS: usize = 1024;

#[derive(Debug, Hash, PartialEq, Eq)]
pub(super) enum DropKey {
    Source(Option<[u8; 4]>, &'static str),
    /// One DNS refusal: the box, the rule and the name asked for.
    Refusal([u8; 4], &'static str, String),
    /// The rule's shared window for keys the table has no room for.
    Overflow(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WarnDecision {
    Named,
    /// The table is full of live windows, so the rule's shared window fired.
    Overflow,
    /// A window already fired inside the interval.
    Silent,
}

/// One warning per key per [`DROP_WARN_MIN_INTERVAL`], with the window table bounded at
/// [`DROP_WARN_MAX_TRACKED_PAIRS`].
#[derive(Debug, Default)]
pub(crate) struct DropLimiter {
    pub(super) last: Mutex<HashMap<DropKey, Instant>>,
}

impl DropLimiter {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn decide(&self, key: DropKey, rule: &'static str, now: Instant) -> WarnDecision {
        let mut last = self
            .last
            .lock()
            .expect("the limiter's lock is held only across this lookup, never across a panic");
        if let Some(prev) = last.get(&key)
            && now.duration_since(*prev) < DROP_WARN_MIN_INTERVAL
        {
            return WarnDecision::Silent;
        }
        if last.len() >= DROP_WARN_MAX_TRACKED_PAIRS {
            // Stale windows would fire afresh on re-insertion anyway. Pruning them lets a
            // flood that has ended restore per-source lines.
            last.retain(|_, at| now.duration_since(*at) < DROP_WARN_MIN_INTERVAL);
        }
        if last.len() < DROP_WARN_MAX_TRACKED_PAIRS {
            last.insert(key, now);
            return WarnDecision::Named;
        }
        // Still full: every window is live. One shared window per rule bounds the flood to one
        // line per rule per interval.
        match last.get(&DropKey::Overflow(rule)) {
            Some(prev) if now.duration_since(*prev) < DROP_WARN_MIN_INTERVAL => {
                WarnDecision::Silent
            }
            _ => {
                last.insert(DropKey::Overflow(rule), now);
                WarnDecision::Overflow
            }
        }
    }

    /// Whether the drop of `src` under `rule` warns at `now`, recording `now` in the window that
    /// fires.
    pub(super) fn should_warn_at(
        &self,
        src: Option<[u8; 4]>,
        rule: &'static str,
        now: Instant,
    ) -> WarnDecision {
        self.decide(DropKey::Source(src, rule), rule, now)
    }

    /// The refusal counterpart of [`should_warn_at`](Self::should_warn_at), keyed by box, name
    /// and rule.
    pub(super) fn should_warn_refusal_at(
        &self,
        src: [u8; 4],
        name: &str,
        rule: &'static str,
        now: Instant,
    ) -> WarnDecision {
        self.decide(DropKey::Refusal(src, rule, name.to_string()), rule, now)
    }

    /// Logs a rate-limited warning for a DNS answer that resolved into a range the box may not
    /// reach, in the same format as the in-VM gate's `PolicyWarnLimiter::warn_dns_refusal`.
    /// Returns whether a line was written.
    pub(crate) fn warn_dns_refusal(
        &self,
        src: [u8; 4],
        name: &str,
        answer: Ipv4Addr,
        rule: &'static str,
    ) -> bool {
        match self.should_warn_refusal_at(src, name, rule, Instant::now()) {
            WarnDecision::Silent => false,
            WarnDecision::Named => {
                tracing::warn!(
                    source = %Ipv4Addr::from(src),
                    name,
                    %answer,
                    rule_matched = rule,
                    "an allowed name resolved into a refused range",
                );
                true
            }
            WarnDecision::Overflow => {
                tracing::warn!(
                    rule_matched = rule,
                    "allowed names resolving into refused ranges from more distinct boxes \
                     and names than the gate keeps a window for; one line per rule covers \
                     the rest",
                );
                true
            }
        }
    }
}
