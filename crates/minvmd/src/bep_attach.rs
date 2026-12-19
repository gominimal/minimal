//! The table of box egress proxy attachments, one per box, held on the host outside the VM.
//! [`crate::box_registry`] is its only writer. Nothing inside the VM can write the table or choose
//! a box id. Each issue and withdrawal logs one info line.

use std::collections::BTreeMap;
use std::fmt;
use std::net::Ipv4Addr;
use std::sync::{Arc, RwLock};
use std::time::Instant;

pub use switch::bep_host::BoxId;

/// A fresh UUIDv7 box id as raw bytes, with its random bits from the OS CSPRNG. Every creation gets
/// a new id, even for the same name and addresses. The UUIDv7 version and variant bits keep it off
/// the all-zero value.
///
/// The id comes from nothing the guest can observe, predict or arrange: never a counter and never a
/// digest of the box's facts. An id is never used again, so a revocation scoped to it stays scoped
/// to one creation.
pub fn mint_box_id() -> BoxId {
    mint_record_box_id().to_bytes()
}

#[must_use]
pub fn mint_record_box_id() -> minimald_rpc::BoxId {
    minimald_rpc::BoxId::mint()
}

/// The host-assigned facts the proxy attributes a delivered connection by. Nothing in it comes from
/// the VM.
#[derive(Debug, PartialEq, Eq)]
pub struct Attachment {
    name: String,
    box_id: BoxId,
    switch_addr: Ipv4Addr,
    loopback_addr: Ipv4Addr,
    credentialed_upstream: bool,
}

impl Attachment {
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub fn box_id(&self) -> BoxId {
        self.box_id
    }

    #[must_use]
    pub fn switch_addr(&self) -> Ipv4Addr {
        self.switch_addr
    }

    #[must_use]
    pub fn loopback_addr(&self) -> Ipv4Addr {
        self.loopback_addr
    }

    /// Whether the box declared a credentialed upstream, the lane that lets it reach the proxy.
    #[must_use]
    pub fn declares_credentialed_upstream(&self) -> bool {
        self.credentialed_upstream
    }
}

/// A box id for log lines: the hyphenated UUID form. Audit records use 32 lowercase hex digits.
pub(crate) struct BoxIdText<'a>(pub(crate) &'a BoxId);

impl fmt::Display for BoxIdText<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&minimald_rpc::BoxId::from_bytes(*self.0), f)
    }
}

/// Live attachments keyed by switch address. Clones share the rows. `BoxRegistry` writes through
/// `issue` and `withdraw`, and the acceptor only reads.
#[derive(Debug, Clone, Default)]
pub struct Attachments {
    rows: Arc<RwLock<BTreeMap<[u8; 4], Arc<Attachment>>>>,
}

impl Attachments {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Callers issue this before the box's row is visible, so the attachment exists before the
    /// box's first connection. Issuing for an address that already holds one replaces it.
    pub fn issue(
        &self,
        name: &str,
        box_id: BoxId,
        switch_addr: Ipv4Addr,
        loopback_addr: Ipv4Addr,
        credentialed_upstream: bool,
    ) -> Arc<Attachment> {
        let attachment = Arc::new(Attachment {
            name: name.to_string(),
            box_id,
            switch_addr,
            loopback_addr,
            credentialed_upstream,
        });
        self.rows
            .write()
            .expect("the attachment lock is never held across a panic, so it cannot be poisoned")
            .insert(switch_addr.octets(), Arc::clone(&attachment));
        tracing::info!(
            box_id = %BoxIdText(&attachment.box_id),
            switch_addr = %attachment.switch_addr,
            credentialed_upstream = attachment.credentialed_upstream,
            "issued a box egress proxy attachment, ahead of the box's first connection"
        );
        attachment
    }

    /// Callers withdraw this before removing the row, so a delivery racing the box's end finds no
    /// attachment and is refused. `box_ended` is when the host observed the end, logged as the
    /// elapsed time.
    pub fn withdraw(&self, switch_addr: Ipv4Addr, box_ended: Instant) -> Option<Arc<Attachment>> {
        let withdrawn = self
            .rows
            .write()
            .expect("the attachment lock is never held across a panic, so it cannot be poisoned")
            .remove(&switch_addr.octets());
        if let Some(attachment) = &withdrawn {
            tracing::info!(
                box_id = %BoxIdText(&attachment.box_id),
                switch_addr = %attachment.switch_addr,
                since_box_end = ?box_ended.elapsed(),
                "withdrew a box egress proxy attachment; an ended box's values are \
                 refused from here on"
            );
        }
        withdrawn
    }

    #[must_use]
    pub fn by_source(&self, src: [u8; 4]) -> Option<Arc<Attachment>> {
        self.rows
            .read()
            .expect("the attachment lock is never held across a panic, so it cannot be poisoned")
            .get(&src)
            .cloned()
    }

    #[must_use]
    pub fn rows(&self) -> Vec<Arc<Attachment>> {
        self.rows
            .read()
            .expect("the attachment lock is never held across a panic, so it cannot be poisoned")
            .values()
            .cloned()
            .collect()
    }

    /// Covers live attachments only: a withdrawn attachment's id leaves the set.
    #[must_use]
    pub fn holds_id(&self, id: BoxId) -> bool {
        self.rows
            .read()
            .expect("the attachment lock is never held across a panic, so it cannot be poisoned")
            .values()
            .any(|attachment| attachment.box_id == id)
    }
}

/// Lets the `bep` proxy's own listener check a delivery against this table: the header's box id
/// must be the one the attachment for its source carries.
#[cfg(test)]
impl bep::listener::Attachments for Attachments {
    fn holds(&self, source: Ipv4Addr, box_id: &bep::listener::BoxId) -> bool {
        self.by_source(source.octets())
            .is_some_and(|attachment| attachment.box_id == *box_id)
    }
}

/// Binds the listener the `bep` binary serves from at `path`, with `token` and with the boxes this
/// table holds as the only ones it admits.
///
/// # Errors
///
/// The I/O error of the listener's bind.
#[cfg(test)]
pub(crate) fn released_listener(
    attachments: &Attachments,
    path: &std::path::Path,
    token: [u8; bep::listener::TOKEN_LEN],
) -> std::io::Result<bep::listener::Listener> {
    bep::listener::Listener::bind(path, token, Arc::new(attachments.clone()))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Instant;

    use crate::net::egress_gate::test_support::capture_log;

    use super::*;

    #[test]
    fn minted_box_id_is_the_record_key_type() {
        let minted: minimald_rpc::BoxId = mint_record_box_id();
        let mut record_key: boxes::BoxId = minted;
        let key_of: fn(&boxes::Record) -> boxes::SessionId = |record| record.id;
        let _ = key_of;
        assert!(!record_key.is_nil(), "a mint never names the nil id");
        let uuid: &uuid::Uuid = record_key.as_ref();
        assert_eq!(uuid.get_version_num(), 7, "a minted id is a UUIDv7");

        let raw = mint_box_id();
        record_key = minimald_rpc::BoxId::from_bytes(raw);
        assert_eq!(record_key.to_bytes(), raw);
        assert!(
            minted < record_key,
            "a later mint sorts after an earlier one"
        );

        assert_eq!(BoxIdText(&raw).to_string(), record_key.to_string());
        assert_eq!(
            minimald_rpc::BoxId::parse_str(&BoxIdText(&raw).to_string()).unwrap(),
            record_key
        );
    }

    #[test]
    fn box_id_is_unique_per_creation() {
        let name = "web";
        let switch = Ipv4Addr::new(100, 64, 0, 9);
        let loopback = Ipv4Addr::LOCALHOST;

        let id = mint_box_id();
        assert_eq!(id[6] & 0xf0, 0x70, "a minted id is a version-7 UUID");
        assert_eq!(
            id[8] & 0xc0,
            0x80,
            "a minted id carries the RFC 4122 variant"
        );
        assert_ne!(
            id, [0u8; 16],
            "the mint names the box, never the no-claim value"
        );

        assert_ne!(mint_box_id(), mint_box_id(), "two creations name two boxes");

        let attachments = Attachments::new();
        let first = attachments.issue(name, mint_box_id(), switch, loopback, false);
        assert!(
            attachments.holds_id(first.box_id()),
            "the table holds the id its own attachment carries"
        );
        attachments.withdraw(switch, Instant::now());
        assert!(
            !attachments.holds_id(first.box_id()),
            "the ended box's id went with it: the table no longer holds it"
        );
        let second = attachments.issue(name, mint_box_id(), switch, loopback, false);
        assert_ne!(
            first.box_id(),
            second.box_id(),
            "a box recreated on its own facts carries a new id"
        );
        assert!(
            !attachments.holds_id(first.box_id()) && attachments.holds_id(second.box_id()),
            "the table holds the recreated box's id, and it alone"
        );
        assert!(
            !attachments.holds_id([0u8; 16]),
            "no attachment holds the all-zero non-id"
        );
    }

    #[test]
    fn the_table_holds_the_hosts_own_boxes_only() {
        let attachments = Attachments::new();
        assert!(
            attachments.by_source([100, 64, 0, 9]).is_none(),
            "a fresh table holds nothing"
        );

        let web = attachments.issue(
            "web",
            mint_box_id(),
            Ipv4Addr::new(100, 64, 0, 9),
            Ipv4Addr::LOCALHOST,
            false,
        );
        assert_eq!(web.name(), "web");
        assert_eq!(web.switch_addr(), Ipv4Addr::new(100, 64, 0, 9));
        assert_eq!(web.loopback_addr(), Ipv4Addr::LOCALHOST);
        assert!(
            !web.declares_credentialed_upstream(),
            "a box that declared nothing carries no lane"
        );
        assert_eq!(
            attachments.by_source([100, 64, 0, 9]).as_deref(),
            Some(web.as_ref()),
            "the attachment is resolved by the address the box arrives from"
        );
        assert_eq!(attachments.rows().len(), 1, "one attachment per box");
        assert!(
            attachments
                .by_source(Ipv4Addr::LOCALHOST.octets())
                .is_none(),
            "the box's loopback address is its publishing address, not the one \
             its deliveries arrive from"
        );

        attachments.issue(
            "db",
            mint_box_id(),
            Ipv4Addr::new(100, 64, 0, 10),
            Ipv4Addr::LOCALHOST,
            true,
        );
        assert_eq!(attachments.rows().len(), 2);
        let db = attachments
            .by_source([100, 64, 0, 10])
            .expect("the second box's attachment is held");
        assert_ne!(web.box_id(), db.box_id(), "each box is named by its own id");
        assert!(
            db.declares_credentialed_upstream(),
            "the lane is the row's own fact, held per box"
        );

        assert_eq!(
            attachments
                .withdraw(Ipv4Addr::new(100, 64, 0, 9), Instant::now())
                .as_deref(),
            Some(web.as_ref()),
            "the withdrawn attachment is the one that was issued"
        );
        assert!(
            attachments.by_source([100, 64, 0, 9]).is_none(),
            "a withdrawn attachment attributes nothing"
        );
        assert!(
            attachments.by_source([100, 64, 0, 10]).is_some(),
            "a sibling's attachment stands"
        );
        assert!(
            attachments
                .withdraw(Ipv4Addr::new(100, 64, 0, 9), Instant::now())
                .is_none(),
            "withdrawal is idempotent"
        );
        assert_eq!(attachments.rows().len(), 1);
    }

    #[test]
    fn one_line_per_attachment_issued_and_withdrawn() {
        let (log, _guard) = capture_log();
        // Another thread can register these callsites with no subscriber and cache "never" for
        // them. Rebuild the cache so this thread's subscriber counts.
        tracing::callsite::rebuild_interest_cache();
        let attachments = Attachments::new();
        let web = attachments.issue(
            "web",
            mint_box_id(),
            Ipv4Addr::new(100, 64, 0, 9),
            Ipv4Addr::LOCALHOST,
            true,
        );

        let issued = "issued a box egress proxy attachment";
        let logged = log.contents();
        assert_eq!(
            logged.matches(issued).count(),
            1,
            "one line per issue, got: {logged}"
        );
        assert!(
            logged.contains(&format!("box_id={}", BoxIdText(&web.box_id()))),
            "the issue line names the box id, got: {logged}"
        );
        assert!(
            logged.contains("switch_addr=100.64.0.9"),
            "the issue line names the address, got: {logged}"
        );
        assert!(
            logged.contains("credentialed_upstream=true"),
            "the issue line names the lane, got: {logged}"
        );
        assert!(
            !logged.contains("since_box_end"),
            "an issue is not an end, got: {logged}"
        );

        tracing::callsite::rebuild_interest_cache();
        attachments.withdraw(Ipv4Addr::new(100, 64, 0, 9), Instant::now());
        let withdrawn = "withdrew a box egress proxy attachment";
        let logged = log.contents();
        assert_eq!(
            logged.matches(withdrawn).count(),
            1,
            "one line per withdrawal, got: {logged}"
        );
        assert!(
            logged.contains(&format!("box_id={}", BoxIdText(&web.box_id()))),
            "the withdrawal line names the box id, got: {logged}"
        );
        assert!(
            logged.contains("switch_addr=100.64.0.9"),
            "the withdrawal line names the address, got: {logged}"
        );
        assert!(
            logged.contains("since_box_end="),
            "the withdrawal line names the time since the box ended, got: {logged}"
        );

        attachments.withdraw(Ipv4Addr::new(100, 64, 0, 10), Instant::now());
        let logged = log.contents();
        assert_eq!(
            logged.matches(issued).count(),
            1,
            "an address with no attachment issues no line, got: {logged}"
        );
        assert_eq!(
            logged.matches(withdrawn).count(),
            1,
            "an address with no attachment withdraws no line, got: {logged}"
        );
    }
}
