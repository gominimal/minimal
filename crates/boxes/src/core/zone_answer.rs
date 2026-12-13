//! The box-zone answer decision for `*.min.internal`: [`decide`] maps a [`Lookup`] and a
//! [`ZoneView`] to a [`Verdict`].
//!
//! It is a pure function with no knowledge of sockets, DNS wire formats, registries or clocks, so
//! every answerer shares it. The answerer builds the wire reply, its SOA and its TTL, which is at
//! most [`ANSWER_TTL_SECS`].
//!
//! The zone never says NXDOMAIN for a box that exists and never hands out an address nothing is
//! answering on. Every in-zone negative is authoritative and carries the zone's SOA so the host
//! resolver caches it (RFC 2308).

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

/// The zone every decision here is authoritative for, and nothing else: `min.internal`. Every
/// other name is out of zone.
pub const ZONE_APEX: &str = "min.internal";

/// The ceiling on the TTL of any record a zone answer carries, answers and SOA alike. Boxes come
/// and go with sessions, so no host resolver may cache one past this.
pub const ANSWER_TTL_SECS: u32 = 15;

const _: () = assert!(ANSWER_TTL_SECS <= 15);

/// The answerer channel's protocol version. The installed answerer refuses a node whose hello
/// carries a different number.
///
/// Bump it whenever a line on the channel changes shape, including an added optional field,
/// because an installed answerer from an earlier release ignores a field it does not know and
/// misreads the line. The wire snapshot test beside the VM host daemon's channel types fails when
/// they change while this number stays the same.
pub const CHANNEL_PROTOCOL_VERSION: u32 = 4;

/// The label of the host's node row, whose zone name is [`HOST_ROW_NAME`]. The store's reserved
/// session names include it, so a session cannot take the host row's name.
pub const HOST_ROW_LABEL: &str = "host";

/// The zone name of the host's node row, its label under [`ZONE_APEX`].
pub const HOST_ROW_NAME: &str = "host.min.internal";

/// The label of the managed-node row the box registry keys its node zones under. The store's
/// reserved session names include it, so a session cannot take a node's name.
pub const NODE_ROW_LABEL: &str = "minimald";

/// Every node-row label the zone defines. The store's tests read this list, so a label added
/// without a matching reserved session name fails them.
pub const NODE_ROW_LABELS: [&str; 2] = [HOST_ROW_LABEL, NODE_ROW_LABEL];

/// The record type of one lookup. A is the only type the zone answers with data, and every other
/// type is NODATA on a held name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordType {
    /// An A lookup.
    A,
    /// Every other record type.
    Other,
}

impl RecordType {
    /// Whether this lookup asks for an A record.
    #[must_use]
    pub fn is_a(self) -> bool {
        matches!(self, Self::A)
    }
}

/// Where a lookup originated. The zone answers only the machine its answerer runs on, and a
/// lookup from anywhere else gets nothing, not even a refusal, which would tell a scanner a DNS
/// server is here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// The lookup originated on this machine.
    OnMachine,
    /// The lookup originated somewhere else.
    OffMachine,
}

impl Origin {
    /// Whether the lookup is one this machine answers.
    #[must_use]
    pub fn on_machine(self) -> bool {
        matches!(self, Self::OnMachine)
    }
}

/// One box-zone lookup. The name is the full name as asked, and the decision normalizes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lookup {
    /// The name the lookup asks for, in any letter case, root dot or not.
    pub name: String,
    /// The record type the lookup asks for.
    pub record: RecordType,
    /// Where the lookup originated.
    pub origin: Origin,
}

/// One held name in the zone view.
///
/// `address` is the host-answerable address, `None` when there is none the host may be told: an
/// address outside the local ones, or a shared address held by a stopped namespace. The view's
/// builder applies that gate.
///
/// A name stays held while its namespace is stopped, so a stopped box is never mistaken for one
/// that never existed, and answers NODATA until `live` is true again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZoneRow {
    /// The host-answerable address an A lookup gets, if there is one.
    pub address: Option<Ipv4Addr>,
    /// Whether the name's namespace is running.
    pub live: bool,
}

/// A snapshot of the held names of one zone, never a live handle.
///
/// Names are held lower-case with no root dot, and [`ZoneView::hold`] normalizes them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ZoneView {
    rows: BTreeMap<String, ZoneRow>,
}

impl ZoneView {
    /// An empty view: a zone holding no names, where every in-zone lookup
    /// is NXDOMAIN and the apex is NODATA.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Holds one name, replacing any row already held under it.
    pub fn hold(&mut self, name: impl Into<String>, row: ZoneRow) {
        self.rows.insert(normalize(&name.into()), row);
    }

    /// Every held name with its row, in name order.
    pub fn rows(&self) -> impl Iterator<Item = (&str, &ZoneRow)> {
        self.rows.iter().map(|(name, row)| (name.as_str(), row))
    }

    /// Whether the view holds no names at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// The row held under `name`, in the decision's canonical form.
    fn held(&self, name: &str) -> Option<&ZoneRow> {
        self.rows.get(name)
    }
}

/// The class of reply for one lookup: which rcode, section and record. The SOA every negative
/// cites and the TTL every record carries are the answerer's to emit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// No reply at all: the lookup did not originate on this machine.
    Silent,
    /// Out of zone. The native answerer replies NXDOMAIN, not authoritative, citing the
    /// root-owned [`out_of_zone_soa`] and not the zone's SOA, which certifies the zone's own
    /// negatives only. It is not REFUSED because glibc reads REFUSED as a temporary failure. The
    /// VM host daemon's answerer replies REFUSED.
    Refused,
    /// NODATA: the name is held, or is the apex, and there is no record to give. The reply is
    /// authoritative and carries the zone's SOA.
    Nodata,
    /// NXDOMAIN: an in-zone name nothing holds. The reply is authoritative and carries the zone's
    /// SOA.
    Nxdomain,
    /// An A record for the address.
    Address(Ipv4Addr),
}

/// The answer one zone gives one lookup.
///
/// The apex is NODATA, never NXDOMAIN, because its reply cites the zone's SOA and saying the zone
/// does not exist would contradict that. A held name answers the address only for a live A lookup
/// with an address. Any other held shape is NODATA.
#[must_use]
pub fn decide(lookup: &Lookup, view: &ZoneView) -> Verdict {
    if !lookup.origin.on_machine() {
        return Verdict::Silent;
    }
    let name = normalize(&lookup.name);
    if name == ZONE_APEX {
        return Verdict::Nodata;
    }
    if !in_zone(&name) {
        return Verdict::Refused;
    }
    match view.held(&name) {
        None => Verdict::Nxdomain,
        Some(row) => match (row.address, lookup.record) {
            (Some(address), RecordType::A) if row.live => Verdict::Address(address),
            _ => Verdict::Nodata,
        },
    }
}

/// The SOA fields an NXDOMAIN for a name outside the box zone cites. The owner is the root, so
/// the record covers every name. A resolver caches the negative for the lesser of `ttl` and
/// `minimum` (RFC 2308), both [`ANSWER_TTL_SECS`]. The other timers are inert and carry the same
/// value, so no number on the wire exceeds the ceiling. Names are absolute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutOfZoneSoa {
    /// The record's owner: the root, `.`.
    pub owner: &'static str,
    /// The primary name server the record names.
    pub mname: &'static str,
    /// The responsible mailbox the record names, in DNS form.
    pub rname: &'static str,
    /// The zone serial. Constant: nothing transfers the zone.
    pub serial: u32,
    /// The refresh timer, in seconds.
    pub refresh: u32,
    /// The retry timer, in seconds.
    pub retry: u32,
    /// The expire timer, in seconds.
    pub expire: u32,
    /// The negative-caching minimum, in seconds.
    pub minimum: u32,
    /// The TTL of the SOA record itself, in seconds.
    pub ttl: u32,
}

/// The one SOA that every out-of-zone NXDOMAIN cites. See [`OutOfZoneSoa`].
#[must_use]
pub const fn out_of_zone_soa() -> OutOfZoneSoa {
    OutOfZoneSoa {
        owner: ".",
        mname: "ns.min.internal.",
        rname: "hostmaster.min.internal.",
        serial: 1,
        refresh: ANSWER_TTL_SECS,
        retry: ANSWER_TTL_SECS,
        expire: ANSWER_TTL_SECS,
        minimum: ANSWER_TTL_SECS,
        ttl: ANSWER_TTL_SECS,
    }
}

/// The canonical form of a zone name: lower-case, no root dot. DNS names are case-insensitive and
/// the wire renders them with the root dot (`Web.Min.Internal.`).
fn normalize(name: &str) -> String {
    let lowered = name.to_ascii_lowercase();
    lowered.strip_suffix('.').unwrap_or(&lowered).to_string()
}

/// Whether `name` is inside the box zone. The apex and the bare suffix `.min.internal`, an empty
/// label, are not.
fn in_zone(name: &str) -> bool {
    let suffix = format!(".{ZONE_APEX}");
    name.strip_suffix(&suffix)
        .is_some_and(|label| !label.is_empty())
}

#[cfg(test)]
mod tests {
    use super::{
        ANSWER_TTL_SECS, HOST_ROW_LABEL, HOST_ROW_NAME, Lookup, NODE_ROW_LABEL, Origin, RecordType,
        Verdict, ZONE_APEX, ZoneRow, ZoneView, decide, in_zone, normalize, out_of_zone_soa,
    };

    fn a_lookup(name: &str) -> Lookup {
        Lookup {
            name: name.to_string(),
            record: RecordType::A,
            origin: Origin::OnMachine,
        }
    }

    fn held(name: &str, address: Option<std::net::Ipv4Addr>) -> ZoneView {
        let mut view = ZoneView::new();
        view.hold(
            name,
            ZoneRow {
                address,
                live: true,
            },
        );
        view
    }

    #[test]
    fn zone_answer_decision_matches_contract() {
        let address = std::net::Ipv4Addr::new(127, 0, 64, 7);
        let view = held("web.min.internal", Some(address));

        for name in ["web.min.internal", ZONE_APEX, "example.com"] {
            assert_eq!(
                decide(
                    &Lookup {
                        name: name.to_string(),
                        record: RecordType::A,
                        origin: Origin::OffMachine,
                    },
                    &view
                ),
                Verdict::Silent,
                "an off-machine lookup for {name} gets nothing"
            );
        }

        assert_eq!(
            decide(&a_lookup("web.min.internal"), &view),
            Verdict::Address(address),
            "a held live name answers A with its address"
        );

        assert_eq!(
            decide(
                &Lookup {
                    name: "web.min.internal".to_string(),
                    record: RecordType::Other,
                    origin: Origin::OnMachine,
                },
                &view
            ),
            Verdict::Nodata,
            "a non-A type on a held name is NODATA"
        );

        assert_eq!(
            decide(
                &a_lookup("shared.min.internal"),
                &held("shared.min.internal", None)
            ),
            Verdict::Nodata,
            "a held name with no address to tell is NODATA"
        );

        let mut stopped = ZoneView::new();
        stopped.hold(
            "web.min.internal",
            ZoneRow {
                address: Some(address),
                live: false,
            },
        );
        assert_eq!(
            decide(&a_lookup("web.min.internal"), &stopped),
            Verdict::Nodata,
            "a stopped namespace answers NODATA, held"
        );

        assert_eq!(
            decide(&a_lookup("gone.min.internal"), &view),
            Verdict::Nxdomain,
            "an unknown in-zone name is NXDOMAIN"
        );
        assert_eq!(
            decide(&a_lookup("gone.min.internal"), &ZoneView::new()),
            Verdict::Nxdomain,
            "an empty zone holds nothing: every in-zone name is NXDOMAIN"
        );

        assert_eq!(
            decide(&a_lookup("example.com"), &view),
            Verdict::Refused,
            "an out-of-zone name is out of zone"
        );

        for record in [RecordType::A, RecordType::Other] {
            assert_eq!(
                decide(
                    &Lookup {
                        name: ZONE_APEX.to_string(),
                        record,
                        origin: Origin::OnMachine,
                    },
                    &view
                ),
                Verdict::Nodata,
                "the apex answers NODATA for a {record:?} lookup"
            );
        }

        assert_eq!(
            decide(&a_lookup("Web.Min.Internal."), &view),
            Verdict::Address(address),
            "letter case and the root dot do not change the answer"
        );
    }

    #[test]
    fn zone_name_grammar_matches_the_suffix_only() {
        assert!(in_zone("web.min.internal"));
        assert!(!in_zone("web.other.example"));
        assert!(!in_zone("min.internal"), "the apex is its own held arm");
        assert!(!in_zone(".min.internal"), "an empty label is no name");
        assert_eq!(normalize("Web.Min.Internal."), "web.min.internal");
        assert_eq!(normalize("min.internal"), ZONE_APEX);
    }

    #[test]
    fn zone_view_holds_and_orders_its_rows() {
        let mut view = ZoneView::new();
        assert!(view.is_empty(), "a fresh view holds nothing");
        view.hold(
            "Web.Min.Internal.",
            ZoneRow {
                address: None,
                live: true,
            },
        );
        view.hold(
            "alpha.min.internal",
            ZoneRow {
                address: Some(std::net::Ipv4Addr::LOCALHOST),
                live: false,
            },
        );
        let names: Vec<&str> = view.rows().map(|(name, _)| name).collect();
        assert_eq!(
            names,
            ["alpha.min.internal", "web.min.internal"],
            "names are held canonical and iterated in name order"
        );
        assert_eq!(
            decide(&a_lookup("WEB.min.internal"), &view),
            Verdict::Nodata,
            "the held name answers under any case the lookup arrives in"
        );
    }

    #[test]
    fn node_row_names_are_labels_under_the_apex() {
        assert_eq!(
            HOST_ROW_NAME,
            format!("{HOST_ROW_LABEL}.{ZONE_APEX}"),
            "the host row's zone name is its label under the apex"
        );
        assert_eq!(
            format!("{NODE_ROW_LABEL}.{ZONE_APEX}"),
            "minimald.min.internal",
            "the managed node's label under the apex spells its zone name"
        );
    }
    #[test]
    fn out_of_zone_soa_is_root_owned_with_zone_minimum() {
        let soa = out_of_zone_soa();
        assert_eq!(
            soa.owner, ".",
            "the root owns the record, so it covers any name"
        );
        assert_eq!(soa.minimum, 15, "the negative-caching minimum is 15 s");
        assert_eq!(soa.ttl, 15, "the record TTL is 15 s");
        assert_eq!(
            soa.minimum, ANSWER_TTL_SECS,
            "the minimum is the zone's answer TTL"
        );
        assert_eq!(
            soa.ttl, ANSWER_TTL_SECS,
            "the record TTL is the zone's answer TTL"
        );
        for (field, value) in [
            ("refresh", soa.refresh),
            ("retry", soa.retry),
            ("expire", soa.expire),
        ] {
            assert!(value <= ANSWER_TTL_SECS, "{field} exceeds the TTL ceiling");
        }
        for name in [soa.owner, soa.mname, soa.rname] {
            assert!(name.ends_with('.'), "{name} is absolute");
        }
    }
}
