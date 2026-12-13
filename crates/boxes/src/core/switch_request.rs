//! The publish-verb decision for the host-side egress gate.
//!
//! [`applied`] is one pure function over an owned [`SwitchRequest`], an owned [`SwitchTable`] and
//! the unregistered-source phase. It decides what the in-VM daemon asks the switch to do on the
//! host's behalf: publish a port forwarder (`/services/forwarder/expose`), retract one
//! (`/services/forwarder/unexpose`), or publish zone names (`/services/dns/add`). Nothing here
//! knows about sockets, HTTP, JSON or clocks, so the Kani harness can exhaust it.
//!
//! - A publish is applied only where a row holds the address, and every record it carries must be
//!   one that row admits: a port among its declared ports, a name among its declared names.
//! - An address no row holds is the phase's to decide. Under [`EgressDefaultPhase::Announced`] a
//!   publish at an address inside the plan's lease block is applied, and everything outside the
//!   block is refused under either phase.
//! - A retraction is decided by the row at its address, against the ports that row's runtime
//!   published. A declared port is never in that set, because the host holds its forward for the
//!   session's lifetime. A retraction at an address no row holds follows the phase, as a publish
//!   does. The interim applies it because the teardowns of publications whose rows are still to
//!   come must work, and retracting what does not exist is a no-op on the switch.
//!
//! A record is a port number or a name index into a per-decision dictionary, so the decision
//! compares only integers. The gate owns the strings.

use crate::EgressDefaultPhase;

/// How many records one request summary carries. The daemon's client sends at most two. A
/// request with more is refused by the gate's
/// parse, not truncated here, because a truncated request is a different request.
pub const MAX_REQUEST_RECORDS: usize = 4;

/// What the daemon asks the switch to do — the three verbs the control
/// socket carries, and the only ones the gate relays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum SwitchVerb {
    /// `POST /services/forwarder/expose`: publish a host-port forwarder at
    /// the switch address the request names.
    Publish,
    /// `POST /services/forwarder/unexpose`: retract a forwarder, named by
    /// the listener it bound. The wire carries no address, so the summary's
    /// address is the one the gate attributes the retraction to — the
    /// address the publish it retracts was applied at — and the summary is
    /// decided by the row there, against the ports its runtime published.
    Retract,
    /// `POST /services/dns/add`: publish the zone records' names at the
    /// address the records carry.
    PublishName,
}

/// One record a request asks the table to admit. Ports are the forwarder's
/// two ends (the host-side listener, the in-VM dial); names are indices into
/// the per-decision dictionary, not the strings themselves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Record {
    /// A port number: the listener a publish binds, the port it dials, or
    /// the listener a retraction names.
    Port(u16),
    /// A name's index in the gate's per-decision dictionary.
    Name(u8),
}

/// The summary of one control request the gate decided on, owned outright:
/// no borrow of the head or body survives the extraction, so the decision is
/// a pure function of this value plus the table and the phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct SwitchRequest {
    verb: SwitchVerb,
    /// The switch address the request publishes at: the forwarder's remote
    /// for an expose, the zone records' address for a name publish, and for
    /// a retraction the address the gate attributes it to — the publication's
    /// own, or the unspecified address when the gate holds no publication
    /// for the forward the retraction names.
    switch_addr: [u8; 4],
    /// The records the request carries, in the order the wire gave them;
    /// the trailing slots are `None`.
    records: [Option<Record>; MAX_REQUEST_RECORDS],
}

impl SwitchRequest {
    /// Builds the summary of a request carrying `records`, or `None` when the request is wider
    /// than the summary holds.
    #[must_use]
    pub fn of(verb: SwitchVerb, switch_addr: [u8; 4], records: &[Record]) -> Option<Self> {
        if records.len() > MAX_REQUEST_RECORDS {
            return None;
        }
        let mut slots = [const { None }; MAX_REQUEST_RECORDS];
        for (slot, record) in slots.iter_mut().zip(records) {
            *slot = Some(*record);
        }
        Some(Self {
            verb,
            switch_addr,
            records: slots,
        })
    }

    /// The verb the request speaks.
    #[must_use]
    pub fn verb(&self) -> SwitchVerb {
        self.verb
    }

    /// The switch address the request publishes at, or for a retraction the address the gate
    /// attributes it to.
    #[must_use]
    pub fn switch_addr(&self) -> [u8; 4] {
        self.switch_addr
    }

    /// The records the request carries, in wire order.
    pub fn records(&self) -> impl Iterator<Item = Record> + '_ {
        self.records.iter().flatten().copied()
    }
}

/// One published namespace, as the decision reads it: the row the table holds for a switch
/// address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwitchRow {
    switch_addr: [u8; 4],
    /// The ports the row admits publishing at its address. An empty list admits nothing, not
    /// everything.
    ports: Vec<u16>,
    /// The names the row declares, as dictionary indices.
    names: Vec<u8>,
    /// The ports the row's runtime published, the only records a retraction at the row's address
    /// is applied for. A declared port is not in it, because no guest request withdraws a
    /// declared forward.
    published: Vec<u16>,
}

impl SwitchRow {
    /// A row for `switch_addr`, admitting `ports` and declaring `names`, whose runtime has
    /// published nothing.
    #[must_use]
    pub fn of(switch_addr: [u8; 4], ports: Vec<u16>, names: Vec<u8>) -> Self {
        Self {
            switch_addr,
            ports,
            names,
            published: Vec::new(),
        }
    }

    /// The row with `published` as the ports its runtime published.
    #[must_use]
    pub fn with_published(mut self, published: Vec<u16>) -> Self {
        self.published = published;
        self
    }

    #[must_use]
    fn holds(&self, record: Record) -> bool {
        match record {
            Record::Port(port) => self.ports.contains(&port),
            Record::Name(name) => self.names.contains(&name),
        }
    }

    /// A name is never a runtime publication, because no verb retracts one.
    #[must_use]
    fn publishes(&self, record: Record) -> bool {
        match record {
            Record::Port(port) => self.published.contains(&port),
            Record::Name(_) => false,
        }
    }
}

/// The table the decision decides against: the rows published on the host, and the plan's lease
/// bounds, the one address range in which the announced interim admits an unregistered publish.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwitchTable {
    rows: Vec<SwitchRow>,
    first_ptask: [u8; 4],
    last_ptask: [u8; 4],
}

impl SwitchTable {
    /// A table holding `rows`, whose plan leases from `first_ptask` through `last_ptask`.
    #[must_use]
    pub fn of(rows: Vec<SwitchRow>, first_ptask: [u8; 4], last_ptask: [u8; 4]) -> Self {
        Self {
            rows,
            first_ptask,
            last_ptask,
        }
    }

    #[must_use]
    fn row_at(&self, addr: [u8; 4]) -> Option<&SwitchRow> {
        self.rows.iter().find(|row| row.switch_addr == addr)
    }

    /// Whether `addr` is inside the lease run the rows are keyed by. The plan's own
    /// infrastructure (the gateway, the host alias, the node's own tap) sits outside it, and no
    /// interim reaches it.
    #[must_use]
    fn in_plan(&self, addr: [u8; 4]) -> bool {
        self.first_ptask <= addr && addr <= self.last_ptask
    }
}

/// What the gate applied a request by. The relay logs only the interim's application.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applied {
    Row,
    /// The announced interim applied the request: the address is one the plan could lease but no
    /// row holds, so no row's declaration was consulted.
    Interim,
}

/// Why the gate refused a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The address the request publishes at is held by no row, and the phase's interim does not
    /// admit it: it is outside the plan's lease block, or the per-box default is in force.
    UnknownAddress { addr: [u8; 4] },
    /// A row holds the address, but not every record the request carries. `record` is the first
    /// one it does not admit.
    Undeclared { addr: [u8; 4], record: Record },
    /// A retraction the table refuses: no row holds the address and the phase's interim does not
    /// admit it, or the row holding it did not publish every record the retraction names at
    /// runtime. `record` is the first record the row did not publish, or `None` when no row holds
    /// the address or the retraction carries no record.
    Unheld {
        addr: [u8; 4],
        record: Option<Record>,
    },
}

impl std::fmt::Display for Refusal {
    /// The reason one refusal line carries, after its address and its port or name.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::UnknownAddress { .. } => {
                f.write_str("no published namespace holds the address it publishes at")
            }
            Self::Undeclared { .. } => {
                f.write_str("the namespace holding its address does not admit it")
            }
            Self::Unheld {
                record: Some(_), ..
            } => f.write_str("nothing published at its address admits what it retracts"),
            Self::Unheld { record: None, .. } => {
                f.write_str("nothing is published at the address it retracts at")
            }
        }
    }
}

/// Decides one control request against the host-side table. Pure: a function of the request, the
/// table and the phase.
///
/// The address routes every verb. A retraction is decided by the row's runtime-published set, not
/// its declaration, so a guest request never withdraws a declared forward.
///
/// # Errors
///
/// Returns [`Refusal::UnknownAddress`] when a publish names an address no row holds and the phase
/// grants it no interim, and [`Refusal::Undeclared`] when the row holding the address does not
/// admit a record. Returns [`Refusal::Unheld`] when a retraction names an address no row holds and
/// the phase grants it no interim, or the row holding it did not publish every record at runtime.
pub fn applied(
    request: &SwitchRequest,
    table: &SwitchTable,
    phase: EgressDefaultPhase,
) -> Result<Applied, Refusal> {
    match request.verb() {
        SwitchVerb::Publish | SwitchVerb::PublishName => {
            let addr = request.switch_addr();
            let Some(row) = table.row_at(addr) else {
                // No row holds the address. Outside the lease block, or with the default in
                // force, an address no namespace holds never gains a publication.
                if phase == EgressDefaultPhase::Announced && table.in_plan(addr) {
                    return Ok(Applied::Interim);
                }
                return Err(Refusal::UnknownAddress { addr });
            };
            let Some(record) = request.records().find(|record| !row.holds(*record)) else {
                return Ok(Applied::Row);
            };
            Err(Refusal::Undeclared { addr, record })
        }
        SwitchVerb::Retract => {
            // A retraction is routed to the row at the address its summary carries, as a publish
            // is, so a teardown is the owner's and never another row's that declares the same
            // listener. The unspecified address of an unattributed retraction is read like any
            // other: no row holds it and it is outside the lease block.
            let addr = request.switch_addr();
            let Some(row) = table.row_at(addr) else {
                if phase == EgressDefaultPhase::Announced && table.in_plan(addr) {
                    return Ok(Applied::Interim);
                }
                return Err(Refusal::Unheld {
                    addr,
                    record: request.records().next(),
                });
            };
            // A declared port's forward is withdrawn only by host-side ingress revocation, so the
            // guest's say stops at the ports its own listens published.
            let Some(record) = request.records().find(|record| !row.publishes(*record)) else {
                return Ok(Applied::Row);
            };
            Err(Refusal::Unheld {
                addr,
                record: Some(record),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Applied, EgressDefaultPhase, MAX_REQUEST_RECORDS, Record, Refusal, SwitchRequest,
        SwitchRow, SwitchTable, SwitchVerb, applied,
    };

    /// The plan every table below is built for: the lease run `100.64.0.10` to `100.64.0.20`. The
    /// infrastructure addresses sit outside it.
    const FIRST_PTASK: [u8; 4] = [100, 64, 0, 10];
    const LAST_PTASK: [u8; 4] = [100, 64, 0, 20];
    const NODE_ADDR: [u8; 4] = [100, 64, 0, 1];
    const FREE_LEASE: [u8; 4] = [100, 64, 0, 12];
    const ROW_LEASE: [u8; 4] = [100, 64, 0, 15];

    fn node_row() -> SwitchRow {
        SwitchRow::of(NODE_ADDR, vec![7654, 7656], Vec::new())
    }

    fn box_row() -> SwitchRow {
        SwitchRow::of(ROW_LEASE, vec![8080], vec![0])
    }

    const LISTEN_PORT: u16 = 3000;

    fn listening_box_row() -> SwitchRow {
        box_row().with_published(vec![LISTEN_PORT])
    }

    fn table(rows: Vec<SwitchRow>) -> SwitchTable {
        SwitchTable::of(rows, FIRST_PTASK, LAST_PTASK)
    }

    fn publish(addr: [u8; 4], records: &[Record]) -> SwitchRequest {
        SwitchRequest::of(SwitchVerb::Publish, addr, records)
            .expect("two port records fit the summary")
    }

    fn publish_name(addr: [u8; 4], records: &[Record]) -> SwitchRequest {
        SwitchRequest::of(SwitchVerb::PublishName, addr, records)
            .expect("two name records fit the summary")
    }

    fn retract(addr: [u8; 4], record: Record) -> SwitchRequest {
        SwitchRequest::of(SwitchVerb::Retract, addr, &[record])
            .expect("one port record fits the summary")
    }

    #[test]
    fn switch_request_applied_only_when_table_admits() {
        a_held_address_publishes_what_its_row_admits();
        a_held_address_refuses_what_its_row_omits();
        an_unheld_address_publishes_as_its_phase_decides();
        a_retraction_is_applied_by_what_the_row_at_its_address_published();
        retract_of_declared_port_refused();
        a_retraction_of_a_record_its_row_never_published_is_refused();
        an_unheld_address_retracts_as_its_phase_decides();
        a_wider_request_has_no_summary();
    }

    fn both_phases() -> [EgressDefaultPhase; 2] {
        [EgressDefaultPhase::Announced, EgressDefaultPhase::InForce]
    }

    fn a_held_address_publishes_what_its_row_admits() {
        let t = table(vec![node_row(), box_row()]);
        for phase in both_phases() {
            assert_eq!(
                applied(
                    &publish(NODE_ADDR, &[Record::Port(7654), Record::Port(7654)]),
                    &t,
                    phase
                ),
                Ok(Applied::Row),
                "the node's own publish is applied by its row under {phase:?}"
            );
            assert_eq!(
                applied(
                    &publish(ROW_LEASE, &[Record::Port(8080), Record::Port(8080)]),
                    &t,
                    phase
                ),
                Ok(Applied::Row),
                "a declared mapping's publish is applied by its row under {phase:?}"
            );
            assert_eq!(
                applied(
                    &publish_name(ROW_LEASE, &[Record::Name(0), Record::Name(0)]),
                    &t,
                    phase
                ),
                Ok(Applied::Row),
                "a declared name's publish is applied by its row under {phase:?}"
            );
        }
    }

    fn a_held_address_refuses_what_its_row_omits() {
        let t = table(vec![node_row(), box_row()]);
        for phase in both_phases() {
            assert_eq!(
                applied(
                    &publish(NODE_ADDR, &[Record::Port(8080), Record::Port(8080)]),
                    &t,
                    phase,
                ),
                Err(Refusal::Undeclared {
                    addr: NODE_ADDR,
                    record: Record::Port(8080),
                }),
                "a port the node's row never declared is refused under {phase:?}"
            );
            assert_eq!(
                applied(
                    &publish(ROW_LEASE, &[Record::Port(8080), Record::Port(22)]),
                    &t,
                    phase
                ),
                Err(Refusal::Undeclared {
                    addr: ROW_LEASE,
                    record: Record::Port(22),
                }),
                "a dial port the row never declared is refused under {phase:?}"
            );
            assert_eq!(
                applied(&publish_name(ROW_LEASE, &[Record::Name(1)]), &t, phase),
                Err(Refusal::Undeclared {
                    addr: ROW_LEASE,
                    record: Record::Name(1),
                }),
                "a name the row never declared is refused under {phase:?}"
            );
            assert_eq!(
                applied(
                    &publish(ROW_LEASE, &[Record::Port(7654), Record::Port(7654)]),
                    &t,
                    phase
                ),
                Err(Refusal::Undeclared {
                    addr: ROW_LEASE,
                    record: Record::Port(7654),
                }),
                "the node's ports are not another namespace's to publish under {phase:?}"
            );
        }
    }

    fn an_unheld_address_publishes_as_its_phase_decides() {
        let t = table(vec![node_row()]);
        assert_eq!(
            applied(
                &publish(FREE_LEASE, &[Record::Port(8080), Record::Port(8080)]),
                &t,
                EgressDefaultPhase::Announced
            ),
            Ok(Applied::Interim),
            "an in-plan publish no row holds is applied under the announced interim"
        );
        assert_eq!(
            applied(
                &publish(FREE_LEASE, &[Record::Port(8080), Record::Port(8080)]),
                &t,
                EgressDefaultPhase::InForce
            ),
            Err(Refusal::UnknownAddress { addr: FREE_LEASE }),
            "an in-plan publish no row holds is refused once the default binds"
        );
        for phase in both_phases() {
            assert_eq!(
                applied(
                    &publish([100, 64, 0, 2], &[Record::Port(8080), Record::Port(8080)]),
                    &t,
                    phase
                ),
                Err(Refusal::UnknownAddress {
                    addr: [100, 64, 0, 2]
                }),
                "the gateway is not a publishable address under {phase:?}"
            );
            assert_eq!(
                applied(
                    &publish([192, 0, 2, 9], &[Record::Port(8080), Record::Port(8080)]),
                    &t,
                    phase
                ),
                Err(Refusal::UnknownAddress {
                    addr: [192, 0, 2, 9]
                }),
                "an address outside the plan is not a publishable one under {phase:?}"
            );
            assert_eq!(
                applied(
                    &publish_name(FREE_LEASE, &[Record::Name(0)]),
                    &t,
                    EgressDefaultPhase::Announced
                ),
                Ok(Applied::Interim),
                "an in-plan name publish no row holds is applied under the interim"
            );
        }
    }

    fn a_retraction_is_applied_by_what_the_row_at_its_address_published() {
        let t = table(vec![node_row(), listening_box_row()]);
        for phase in both_phases() {
            assert_eq!(
                applied(&retract(ROW_LEASE, Record::Port(LISTEN_PORT)), &t, phase),
                Ok(Applied::Row),
                "a listen-published port's retraction is applied by its row under {phase:?}"
            );
        }
    }

    fn retract_of_declared_port_refused() {
        for rows in [
            vec![node_row(), box_row()],
            vec![node_row(), listening_box_row()],
        ] {
            let t = table(rows);
            for phase in both_phases() {
                assert_eq!(
                    applied(&retract(ROW_LEASE, Record::Port(8080)), &t, phase),
                    Err(Refusal::Unheld {
                        addr: ROW_LEASE,
                        record: Some(Record::Port(8080)),
                    }),
                    "a declared port's retraction is refused at its own row under {phase:?}"
                );
                assert_eq!(
                    applied(&retract(NODE_ADDR, Record::Port(7654)), &t, phase),
                    Err(Refusal::Unheld {
                        addr: NODE_ADDR,
                        record: Some(Record::Port(7654)),
                    }),
                    "the node's assigned port's retraction is refused at its row under {phase:?}"
                );
            }
        }
    }

    fn a_retraction_of_a_record_its_row_never_published_is_refused() {
        let t = table(vec![node_row(), listening_box_row()]);
        for phase in both_phases() {
            assert_eq!(
                applied(&retract(ROW_LEASE, Record::Port(7654)), &t, phase),
                Err(Refusal::Unheld {
                    addr: ROW_LEASE,
                    record: Some(Record::Port(7654)),
                }),
                "a retraction justified only by the node's row is refused under {phase:?}"
            );
            assert_eq!(
                applied(&retract(NODE_ADDR, Record::Port(LISTEN_PORT)), &t, phase),
                Err(Refusal::Unheld {
                    addr: NODE_ADDR,
                    record: Some(Record::Port(LISTEN_PORT)),
                }),
                "a retraction justified only by the box's row is refused under {phase:?}"
            );
            let two = SwitchRequest::of(
                SwitchVerb::Retract,
                ROW_LEASE,
                &[Record::Port(LISTEN_PORT), Record::Port(22)],
            )
            .expect("two port records fit the summary");
            assert_eq!(
                applied(&two, &t, phase),
                Err(Refusal::Unheld {
                    addr: ROW_LEASE,
                    record: Some(Record::Port(22)),
                }),
                "the refusal names the first record the row did not publish under {phase:?}"
            );
        }
    }

    fn an_unheld_address_retracts_as_its_phase_decides() {
        let t = table(vec![node_row()]);
        assert_eq!(
            applied(
                &retract(FREE_LEASE, Record::Port(8080)),
                &t,
                EgressDefaultPhase::Announced
            ),
            Ok(Applied::Interim),
            "an in-plan retraction no row holds is applied under the announced interim"
        );
        assert_eq!(
            applied(
                &retract(FREE_LEASE, Record::Port(8080)),
                &t,
                EgressDefaultPhase::InForce
            ),
            Err(Refusal::Unheld {
                addr: FREE_LEASE,
                record: Some(Record::Port(8080)),
            }),
            "an in-plan retraction no row holds is refused once the default binds"
        );
        for (addr, what) in [
            ([100, 64, 0, 2], "the gateway"),
            ([192, 0, 2, 9], "an address outside the plan"),
            ([0, 0, 0, 0], "the unspecified address"),
        ] {
            for phase in both_phases() {
                assert_eq!(
                    applied(&retract(addr, Record::Port(7654)), &t, phase),
                    Err(Refusal::Unheld {
                        addr,
                        record: Some(Record::Port(7654)),
                    }),
                    "{what} is not an address a retraction is applied at under {phase:?}, even \
                     for a port a published row holds"
                );
            }
        }
    }

    fn a_wider_request_has_no_summary() {
        let wide: Vec<Record> = (0..=MAX_REQUEST_RECORDS)
            .map(|i| Record::Port(u16::try_from(i).expect("the summary is u16-wide at most")))
            .collect();
        assert!(
            SwitchRequest::of(SwitchVerb::Publish, NODE_ADDR, &wide).is_none(),
            "a request wider than the summary holds is not summarized"
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{
        EgressDefaultPhase, MAX_REQUEST_RECORDS, Record, SwitchRequest, SwitchRow, SwitchTable,
        SwitchVerb, applied,
    };

    /// A row's declared ports: none, or two symbolic ports — two being what
    /// catches a scan that reads only one element or stops one short of the
    /// end, the same shape the frame verdict's harness pins its lists at.
    /// The publish dimension has no absent-and-allow-all arm: a row admits
    /// exactly the ports its enumeration holds, so `None`-shaped lists have
    /// no meaning to model.
    fn two_ports() -> Vec<u16> {
        if kani::any() {
            Vec::new()
        } else {
            vec![kani::any(), kani::any()]
        }
    }

    /// [`two_ports`](two_ports) for a row's declared names.
    fn two_names() -> Vec<u8> {
        if kani::any() {
            Vec::new()
        } else {
            vec![kani::any(), kani::any()]
        }
    }

    /// A request is applied exactly when the table admits it: stated as an
    /// iff so neither arm can silently become unreachable (the rcache
    /// harness pattern). The admitting half is restated over the same
    /// request and table, per address and for every verb alike — the row at
    /// the request's own address first, then the records it admits — so a
    /// decision that keys a retraction by some other row's address, or
    /// table-wide by *any* row that happens to hold its records, or that
    /// checks in a different order, or that reads an empty row dimension as
    /// allow-all, fails here. What "admits" means is the verb's: a publish
    /// is admitted by the row's declaration, a retraction by the row's
    /// runtime-published set and never by its declaration — so a decision
    /// that lets a guest withdraw a declared port's forward (design §7.1,
    /// NET-121), or one that refuses a listen-published port's teardown,
    /// fails here. The interim's arm carries the nothing-holds bound: a
    /// request at a held address whose row refuses a record must not be
    /// read as the interim's to apply.
    ///
    /// The table is one fully symbolic row beside symbolic plan bounds. One
    /// row is what the per-address decision needs — a retraction keyed by
    /// the row's address is admitted, one keyed by any other address is the
    /// phase's or refused — and a second adds no failure shape while it
    /// multiplies CBMC's search; the multi-row shapes are the unit test's.
    /// The row's declared and runtime-published ports are independent
    /// symbolic lists, so the two dimensions can agree, disagree, or be
    /// empty in any combination.
    ///
    /// The unwind bound is 6: the record scan walks at most four slots, the
    /// row's port, name and published scans at most two each, and comparing
    /// `[u8; 4]` addresses lowers to CBMC's builtin `memcmp`, a 4-trip loop
    /// — so a bound of 4 fails an unwinding assertion even though every
    /// loop the harness itself writes has exited by its fourth check. The
    /// bound has to clear every trip the compiler generates, not only the
    /// ones the source shows.
    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_switch_request_applied_iff_table_admits() {
        let verb: SwitchVerb = kani::any();
        let addr: [u8; 4] = kani::any();
        let records: [Option<Record>; MAX_REQUEST_RECORDS] = kani::any();
        let row_addr: [u8; 4] = kani::any();
        let row = SwitchRow::of(row_addr, two_ports(), two_names()).with_published(two_ports());
        let first_ptask: [u8; 4] = kani::any();
        let last_ptask: [u8; 4] = kani::any();
        let table = SwitchTable::of(vec![row], first_ptask, last_ptask);
        // The phase the build ships is a constant, but the decision reads
        // both its arms — the harness pins the cutover over both, derived
        // from one symbolic bit.
        let phase = if kani::any() {
            EgressDefaultPhase::Announced
        } else {
            EgressDefaultPhase::InForce
        };
        let request = SwitchRequest {
            verb,
            switch_addr: addr,
            records,
        };

        let outcome = applied(&request, &table, phase);
        let applied_ok = outcome.is_ok();

        // The same row, at the request's own address, for every verb: a
        // publish and a retraction are admitted by the row that holds the
        // address they carry, and by no other — a publish by what the row
        // declares, a retraction by what its runtime published.
        let admits = |row: &SwitchRow, record: Record| match verb {
            SwitchVerb::Publish | SwitchVerb::PublishName => row.holds(record),
            SwitchVerb::Retract => row.publishes(record),
        };
        let declared = table
            .row_at(addr)
            .is_some_and(|row| request.records().all(|record| admits(row, record)));
        // The interim is the phase's decision over an address no row holds,
        // never a second chance past the row that does: a held address whose
        // declaration refuses a record is refused under either phase.
        let interim = phase == EgressDefaultPhase::Announced
            && table.row_at(addr).is_none()
            && table.in_plan(addr);
        assert_eq!(applied_ok, declared || interim);
    }
}
