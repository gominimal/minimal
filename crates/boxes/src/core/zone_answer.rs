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
//!
//! The module also holds the one definition of the lines on the box-name channel, from
//! [`Hello`] to [`RegistrationReply`], which every node and every answerer reads and writes.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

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
/// misreads the line. The VM host daemon's wire snapshot test fails when a channel message in this
/// module changes while this number stays the same.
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

/// The `holder` a hello's reply names when the installed host service holds the answerer.
pub const SERVICE_HOLDER: &str = "service";

/// The `holder` a hello's reply names when a daemon holds the answerer in the interim.
pub const DAEMON_HOLDER: &str = "daemon";

/// One zone row on the channel. The holder re-applies the address gate as it folds the row in, so
/// no registration can put an address in the zone that the host may not be told.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisteredRow {
    /// The row's full zone name, such as `web.min.internal`.
    pub name: String,
    /// The address the name answers at. A live row with no address is a held name with nothing
    /// to tell (NODATA), not a dead one.
    pub address: Option<Ipv4Addr>,
    /// Whether the row's box is running.
    pub live: bool,
    /// A dormant creation's row, whose box is away and may resume at the address. It answers
    /// nothing and never takes a name from another node's row. Absent on the wire when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub address_only: bool,
    /// A running host-address box's name, which answers at the node's own address that every such
    /// box on the node shares. Such a row claims nothing in the address book, so one box's end
    /// never frees the node's address. Absent on the wire when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub node_address: bool,
}

/// The first line a node sends on the channel. A version other than [`CHANNEL_PROTOCOL_VERSION`]
/// is the one reason a healthy channel refuses a node outright.
#[derive(Debug, Serialize, Deserialize)]
pub struct Hello {
    /// The node's id: its canonical state directory and VM name, joined by `#`.
    pub node: String,
    /// The channel protocol version the node speaks.
    pub version: u32,
}

/// One publish line: a whole table's zone rows.
#[derive(Debug, Serialize, Deserialize)]
pub struct PublishRequest {
    /// Every row of the node's table.
    pub rows: Vec<RegisteredRow>,
}

/// Asks the answerer for an address of the box range. The answerer picks the lowest free address,
/// so co-resident nodes never self-assign. Asking again for the same box returns the same address.
#[derive(Debug, Serialize, Deserialize)]
pub struct AllocateRequest {
    /// The box name the address is for.
    pub allocate: String,
    /// The address the box was created at, when a resume asks. The answerer returns it while no
    /// other box holds it, so a resume never moves the box.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep: Option<Ipv4Addr>,
}

/// Gives back the address an [`AllocateRequest`] handed out for a box.
#[derive(Debug, Serialize, Deserialize)]
pub struct ReleaseAddressRequest {
    /// The box name whose address is released.
    pub release: String,
}

/// Any line a node sends after its hello. The line carries no tag, so each variant's fields
/// tell it apart.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum NodeLine {
    /// A [`PublishRequest`].
    Publish(PublishRequest),
    /// An [`AllocateRequest`].
    Allocate(AllocateRequest),
    /// A [`ReleaseAddressRequest`].
    Release(ReleaseAddressRequest),
}

/// A published row the answerer did not take, with the reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefusedRow {
    /// The row's zone name.
    pub name: String,
    /// Why the answerer did not take it.
    pub reason: String,
}

/// The answerer's reply to every line a node sends.
#[derive(Debug, Serialize, Deserialize)]
pub struct RegistrationReply {
    /// Whether the answerer accepted the line.
    pub ok: bool,
    /// Why the answerer refused the line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// The published rows the answerer did not take.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refused: Vec<RefusedRow>,
    /// [`SERVICE_HOLDER`] or [`DAEMON_HOLDER`]. Present only on a hello's reply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder: Option<String>,
    /// The address an [`AllocateRequest`] was given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<Ipv4Addr>,
}

impl RegistrationReply {
    /// The reply that accepts a hello, naming who holds the answerer.
    #[must_use]
    pub fn hello(holder: impl Into<String>) -> Self {
        Self {
            ok: true,
            error: None,
            refused: Vec::new(),
            holder: Some(holder.into()),
            address: None,
        }
    }

    /// The reply that accepts a publish, with the rows it did not take.
    #[must_use]
    pub fn published(refused: Vec<RefusedRow>) -> Self {
        Self {
            ok: true,
            error: None,
            refused,
            holder: None,
            address: None,
        }
    }

    /// The reply that hands out `address` to an [`AllocateRequest`].
    #[must_use]
    pub fn allocated(address: Ipv4Addr) -> Self {
        Self {
            ok: true,
            error: None,
            refused: Vec::new(),
            holder: None,
            address: Some(address),
        }
    }

    /// The reply that refuses a line for `reason`.
    #[must_use]
    pub fn refused(reason: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(reason.into()),
            refused: Vec::new(),
            holder: None,
            address: None,
        }
    }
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

    /// Every channel type in the pinned wire document, as both forms, read and written again
    /// byte for byte, so a `default` taken off a field fails on the minimal form.
    #[test]
    fn box_name_messages_round_trip() {
        use super::{
            AllocateRequest, CHANNEL_PROTOCOL_VERSION, Hello, NodeLine, PublishRequest, RefusedRow,
            RegisteredRow, RegistrationReply, ReleaseAddressRequest,
        };
        use serde::Serialize;
        use serde::de::DeserializeOwned;
        use serde_json_lenient::Value;

        fn round_trips<T: Serialize + DeserializeOwned>(types: &Value, ty: &str) {
            let forms = types[ty]
                .as_object()
                .unwrap_or_else(|| panic!("the wire document has no {ty}"));
            for (form, json) in forms {
                let parsed: T = serde_json_lenient::from_value(json.clone())
                    .unwrap_or_else(|error| panic!("the {form} {ty} does not parse: {error}"));
                assert_eq!(
                    &serde_json_lenient::to_value(&parsed).expect("the value serializes"),
                    json,
                    "the {form} {ty} changes when it is read and written again"
                );
            }
        }

        let document: Value = serde_json_lenient::from_str(include_str!(
            "../../../minvmd/tests/golden/answerer_channel.json"
        ))
        .expect("the wire document is JSON");
        assert_eq!(document["version"], CHANNEL_PROTOCOL_VERSION);
        let types = &document["types"];
        assert_eq!(
            types.as_object().map(serde_json_lenient::Map::len),
            Some(7),
            "the wire document pins a type this test does not read"
        );
        round_trips::<Hello>(types, "Hello");
        round_trips::<RegisteredRow>(types, "RegisteredRow");
        round_trips::<PublishRequest>(types, "PublishRequest");
        round_trips::<AllocateRequest>(types, "AllocateRequest");
        round_trips::<ReleaseAddressRequest>(types, "ReleaseAddressRequest");
        round_trips::<RefusedRow>(types, "RefusedRow");
        round_trips::<RegistrationReply>(types, "RegistrationReply");

        let node_line = |ty: &str, form: &str| -> NodeLine {
            serde_json_lenient::from_value(types[ty][form].clone())
                .unwrap_or_else(|error| panic!("the {form} {ty} is not a node line: {error}"))
        };
        assert!(matches!(
            node_line("PublishRequest", "full"),
            NodeLine::Publish(_)
        ));
        assert!(matches!(
            node_line("AllocateRequest", "full"),
            NodeLine::Allocate(_)
        ));
        assert!(matches!(
            node_line("AllocateRequest", "minimal"),
            NodeLine::Allocate(_)
        ));
        assert!(matches!(
            node_line("ReleaseAddressRequest", "full"),
            NodeLine::Release(_)
        ));
    }
}
