//! A box address: the id, the name or the `provider/host/name` that a `min
//! box` verb takes, resolved over every local host (BCLI-002). An address
//! that names no box fails with exit 4 (BCLI-064). A name that boxes on
//! more than one host hold fails with exit 2 and lists them, and a host
//! that does not answer an unqualified lookup fails with exit 7.

use super::*;

/// A box address as the caller wrote it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BoxAddress<'a> {
    /// `provider/host/name`: the box named `name` on that one host. The
    /// last part can also be an id or the start of one.
    Qualified {
        provider: &'a str,
        host: &'a str,
        name: &'a str,
    },
    /// An id, the start of an id, or a name, looked up on every host.
    Unqualified(&'a str),
}

/// Reads `address` as `provider/host/name` when it has three non-empty
/// parts split by `/`, else as an id or a name.
pub(crate) fn parse_box_address(address: &str) -> BoxAddress<'_> {
    let mut parts = address.split('/');
    if let (Some(provider), Some(host), Some(name), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
        && !provider.is_empty()
        && !host.is_empty()
        && !name.is_empty()
    {
        return BoxAddress::Qualified {
            provider,
            host,
            name,
        };
    }
    BoxAddress::Unqualified(address)
}

/// What one local host answered when the resolver asked for its boxes.
#[derive(Debug, Clone)]
pub(crate) struct HostListing {
    /// The host that was asked.
    pub host: crate::cmd::list::LocalHost,
    /// Every box record the host keeps, or why the host did not answer.
    pub boxes: Result<Vec<minimald_rpc::BoxListingEntry>, String>,
}

/// The box an address resolved to, and the host that keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedBox {
    /// The host that keeps the box.
    pub host: crate::cmd::list::LocalHost,
    /// The box's id.
    pub box_id: boxes::SessionId,
}

/// One box that an ambiguous name matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressCandidate {
    /// The provider that serves the box's host.
    pub provider: String,
    /// The host that keeps the box.
    pub host: String,
    /// The box's name as its host keeps it.
    pub name: String,
    /// The box's state, with how a stopped or exited box ended.
    pub state: String,
    /// The box's id.
    pub box_id: boxes::SessionId,
}

/// Why a box address resolved to no single box.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BoxAddressRefusal {
    /// The name matches boxes on more than one host (BCLI-002). Exit 2.
    Ambiguous {
        /// The name as the caller wrote it.
        name: String,
        /// Each box the name matched.
        candidates: Vec<AddressCandidate>,
    },
    /// The start of an id matches more than one box. Exit 2.
    AmbiguousIdStart {
        /// The start as the caller wrote it.
        start: String,
        /// Each box whose id starts with it.
        candidates: Vec<AddressCandidate>,
    },
    /// A host did not answer while an unqualified address resolved, so no
    /// box was chosen (BCLI-002). Exit 7.
    Unreachable {
        /// The address as the caller wrote it.
        address: String,
        /// Each host that did not answer.
        hosts: Vec<String>,
    },
    /// No box on any host matches the address (BCLI-064). Exit 4.
    NotFound {
        /// The address as the caller wrote it.
        address: String,
    },
    /// A typed verb, such as `min session logs`, found no box of its type
    /// at the address, and a box of another type has it. Exit 4, and the
    /// `Display` and the `-o json` object of [`Self::NotFound`]: only the
    /// person's text ([`Self::problem`]) names the other type.
    OfOtherType {
        /// The address as the caller wrote it.
        address: String,
        /// The type noun of the verb, such as `session`.
        wanted: String,
        /// The type of the box that has the address.
        found: String,
        /// The verb that was typed, such as `session logs`.
        verb: &'static str,
    },
    /// The address resolved to a box on a VM that is stopped, so no daemon
    /// can act on it (NET-058). Exit 4.
    OnStoppedVm {
        /// The box's name, or its id when it has no name.
        name: String,
        /// The stopped VM that holds the box.
        vm: String,
    },
}

impl BoxAddressRefusal {
    /// The exit code the command ends with, from the architecture's
    /// reserved codes: 2 for a usage error, 4 for not found, 7 for an
    /// unreachable host.
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Ambiguous { .. } | Self::AmbiguousIdStart { .. } => 2,
            Self::NotFound { .. } | Self::OfOtherType { .. } | Self::OnStoppedVm { .. } => 4,
            Self::Unreachable { .. } => 7,
        }
    }

    /// The error kind a machine-output run answers with, the `code` of its
    /// `min/v1/error` object, beside [`Self::exit_code`]: `ambiguous` for exit
    /// 2, `not_found` for exit 4 and `host_unreachable` for exit 7.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Ambiguous { .. } | Self::AmbiguousIdStart { .. } => "ambiguous",
            Self::NotFound { .. } | Self::OfOtherType { .. } | Self::OnStoppedVm { .. } => {
                "not_found"
            }
            Self::Unreachable { .. } => "host_unreachable",
        }
    }

    /// The next step the error object's `hint` names.
    /// The hint of [`Self::OnStoppedVm`] is the command that starts the VM,
    /// with the VM's and the box's names in it, as its message gives it.
    pub fn hint(&self) -> std::borrow::Cow<'static, str> {
        use std::borrow::Cow;
        match self {
            Self::Ambiguous { .. } => Cow::Borrowed("Name one box as provider/host/name."),
            Self::AmbiguousIdStart { .. } => Cow::Borrowed("Give more of the id."),
            Self::NotFound { .. } | Self::OfOtherType { .. } => {
                Cow::Borrowed("Run `min box list --all` to see the boxes of every project.")
            }
            Self::OnStoppedVm { name, vm } => Cow::Owned(format!(
                "Start it with: min --vm {vm} session attach {name}"
            )),
            Self::Unreachable { .. } => {
                Cow::Borrowed("Run the command again when the host answers.")
            }
        }
    }

    /// The person's text ([`crate::human_errors`]) of a typed verb that
    /// found a box of another type: it names the type, and the `min box`
    /// verb that reaches a box of every type. `None` for the other
    /// refusals, which print their `Display`.
    pub(crate) fn problem(&self) -> Option<crate::human_output::Problem> {
        if let Self::NotFound { address } = self {
            return Some(
                crate::human_output::Problem::new(format!(
                    "No box named {}.",
                    crate::human_errors::printable(address)
                ))
                .then("min ls", "list the boxes of every project"),
            );
        }
        let Self::OfOtherType {
            address,
            wanted,
            found,
            verb,
        } = self
        else {
            return None;
        };
        let address = crate::human_errors::printable(address);
        let found = crate::human_errors::printable(found);
        let action = verb.split_once(' ').map_or(*verb, |(_, action)| action);
        Some(
            crate::human_output::Problem::new(format!(
                "{address} is a {found} box, and min {verb} works only on {wanted} boxes."
            ))
            .then(
                format!("min box {action} {address}"),
                "works on a box of every type",
            ),
        )
    }

    /// The outcome the command's tracing event records.
    fn outcome(&self) -> &'static str {
        match self {
            Self::Ambiguous { .. } | Self::AmbiguousIdStart { .. } => "ambiguous",
            Self::NotFound { .. } => "not found",
            Self::OfOtherType { .. } => "of another type",
            Self::OnStoppedVm { .. } => "on a stopped VM",
            Self::Unreachable { .. } => "host unreachable",
        }
    }
}

impl std::fmt::Display for BoxAddressRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ambiguous { name, candidates } => {
                writeln!(f, "{name} matches boxes on more than one host:")?;
                for c in candidates {
                    writeln!(
                        f,
                        "  {}/{}/{}  {}  {}",
                        c.provider, c.host, c.name, c.state, c.box_id
                    )?;
                }
                write!(f, "Name one as provider/host/name.")
            }
            Self::AmbiguousIdStart { start, candidates } => {
                writeln!(f, "More than one box has an id that starts with `{start}`:")?;
                for c in candidates {
                    // A box with no name lists `-` in the name column.
                    let name = if c.name.is_empty() { "-" } else { &c.name };
                    writeln!(
                        f,
                        "  {}  {name}  {}  {}/{}",
                        c.box_id, c.state, c.provider, c.host
                    )?;
                }
                write!(f, "Give more of the id.")
            }
            Self::Unreachable { address, hosts } => {
                // A qualified address names its host, so the only next step
                // is to ask that host again.
                if let (BoxAddress::Qualified { .. }, [host]) =
                    (parse_box_address(address), hosts.as_slice())
                {
                    return write!(
                        f,
                        "Could not reach host {host}. Box {address} is on that host \
                         if it exists. Run the command again when the host answers."
                    );
                }
                if let [host] = hosts.as_slice() {
                    write!(
                        f,
                        "Could not reach host {host}. Box {address} can be on that host, \
                         so no box was chosen. Run the command again when the host answers, \
                         or name the box as provider/host/name."
                    )
                } else {
                    write!(
                        f,
                        "Could not reach hosts {}. Box {address} can be on one of them, \
                         so no box was chosen. Run the command again when the hosts answer, \
                         or name the box as provider/host/name.",
                        hosts.join(", ")
                    )
                }
            }
            Self::NotFound { address } | Self::OfOtherType { address, .. } => write!(
                f,
                "No box named {address}. \
                 Run `min box list --all` to see the boxes of every project."
            ),
            Self::OnStoppedVm { name, vm } => f.write_str(&crate::cmd::box_on_stopped_vm(name, vm)),
        }
    }
}

impl std::error::Error for BoxAddressRefusal {}

/// Resolves `address` over what each local host answered.
///
/// A full id resolves to the host that lists it. A name resolves only when
/// the boxes that have it, in any state, are all on one host: to the
/// running one there, else the most recent one. Else the
/// start of an id resolves to the one box whose id starts with it. An
/// unqualified address that is not a listed full id resolves nothing while
/// any host does not answer, because the box can be on that host.
pub(crate) fn resolve_box_address(
    address: &str,
    listings: &[HostListing],
) -> Result<ResolvedBox, BoxAddressRefusal> {
    let not_found = || BoxAddressRefusal::NotFound {
        address: address.to_owned(),
    };
    let unreachable = |hosts: Vec<String>| BoxAddressRefusal::Unreachable {
        address: address.to_owned(),
        hosts,
    };
    let resolved = |listing: &HostListing, box_id| ResolvedBox {
        host: listing.host.clone(),
        box_id,
    };

    if let BoxAddress::Qualified {
        provider,
        host,
        name,
    } = parse_box_address(address)
    {
        let listing = listings
            .iter()
            .find(|l| l.host.provider == provider && l.host.host == host)
            .ok_or_else(not_found)?;
        let boxes = listing
            .boxes
            .as_ref()
            .map_err(|_| unreachable(vec![listing.host.host.clone()]))?;
        return match match_on_host(boxes, name) {
            HostMatch::One(id) => Ok(resolved(listing, id)),
            HostMatch::SeveralIdStarts => {
                let start = id_start(name);
                Err(BoxAddressRefusal::AmbiguousIdStart {
                    start: name.to_owned(),
                    candidates: boxes
                        .iter()
                        .filter(|e| id_starts_with(e, &start))
                        .map(|e| candidate(listing, e))
                        .collect(),
                })
            }
            HostMatch::None => Err(not_found()),
        };
    }

    // A full id names one box wherever it is, so a host that answered and
    // lists it is enough.
    let full_id = boxes::SessionId::parse_str(address).ok();
    if let Some(id) = full_id
        && let Some(listing) = listings.iter().find(|l| {
            l.boxes
                .as_ref()
                .is_ok_and(|boxes| boxes.iter().any(|e| e.box_id == id))
        })
    {
        return Ok(resolved(listing, id));
    }
    let silent: Vec<String> = listings
        .iter()
        .filter(|l| l.boxes.is_err())
        .map(|l| l.host.host.clone())
        .collect();
    if !silent.is_empty() {
        return Err(unreachable(silent));
    }
    if full_id.is_some() {
        return Err(not_found());
    }
    let answered = || {
        listings
            .iter()
            .filter_map(|l| l.boxes.as_ref().ok().map(|boxes| (l, boxes)))
    };

    // Each host's boxes that hold the name, in any state.
    let named: Vec<(&HostListing, Vec<&minimald_rpc::BoxListingEntry>)> = answered()
        .map(|(l, boxes)| {
            let matches: Vec<_> = boxes.iter().filter(|e| holds_name(e, address)).collect();
            (l, matches)
        })
        .filter(|(_, matches)| !matches.is_empty())
        .collect();
    // BCLI-002, BOX-005: a name that boxes on more than one host have, in
    // any state, chooses none of them, even when one host runs its box.
    let chosen = match named.as_slice() {
        [one] => Some(one),
        [] => None,
        several => {
            return Err(BoxAddressRefusal::Ambiguous {
                name: address.to_owned(),
                candidates: several
                    .iter()
                    .flat_map(|(l, matches)| matches.iter().map(|e| candidate(l, e)))
                    .collect(),
            });
        }
    };
    if let Some((listing, matches)) = chosen
        && let Some(id) = newest_named(matches.iter().copied())
    {
        return Ok(resolved(listing, id));
    }

    if is_id_prefix(address) {
        let start = id_start(address);
        let matches: Vec<_> = answered()
            .flat_map(|(l, boxes)| {
                boxes
                    .iter()
                    .filter(|e| id_starts_with(e, &start))
                    .map(move |e| (l, e))
            })
            .collect();
        match matches.as_slice() {
            [] => {}
            [(listing, entry)] => return Ok(resolved(listing, entry.box_id)),
            several => {
                return Err(BoxAddressRefusal::AmbiguousIdStart {
                    start: address.to_owned(),
                    candidates: several.iter().map(|(l, e)| candidate(l, e)).collect(),
                });
            }
        }
    }
    Err(not_found())
}

/// The box `entry` on the host of `listing`, as a refusal lists it.
fn candidate(listing: &HostListing, entry: &minimald_rpc::BoxListingEntry) -> AddressCandidate {
    AddressCandidate {
        provider: listing.host.provider.to_owned(),
        host: listing.host.host.clone(),
        name: entry.name.clone().unwrap_or_default(),
        state: box_state_label(entry),
        box_id: entry.box_id,
    }
}

/// What one host's listing holds for an id, a name or the start of an id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HostMatch {
    /// One box matches.
    One(boxes::SessionId),
    /// The start of an id matches more than one box.
    SeveralIdStarts,
    /// No box matches.
    None,
}

/// The box `target` names in one host's `listing`: a listed full id, else
/// the box that holds the name, else the one box whose id starts with it.
pub(crate) fn match_on_host(listing: &[minimald_rpc::BoxListingEntry], target: &str) -> HostMatch {
    if let Ok(id) = boxes::SessionId::parse_str(target) {
        return if listing.iter().any(|e| e.box_id == id) {
            HostMatch::One(id)
        } else {
            HostMatch::None
        };
    }
    if let Some(id) = newest_named(listing.iter().filter(|e| holds_name(e, target))) {
        return HostMatch::One(id);
    }
    if is_id_prefix(target) {
        let start = id_start(target);
        let mut matches = listing.iter().filter(|e| id_starts_with(e, &start));
        if let Some(first) = matches.next() {
            if matches.next().is_some() {
                return HostMatch::SeveralIdStarts;
            }
            return HostMatch::One(first.box_id);
        }
    }
    HostMatch::None
}

/// Whether the box holds `name`, compared without ASCII case, as the daemon
/// compares names.
fn holds_name(entry: &minimald_rpc::BoxListingEntry, name: &str) -> bool {
    entry
        .name
        .as_deref()
        .is_some_and(|held| held.eq_ignore_ascii_case(name))
}

/// The start of an id as the comparison reads it: no dashes, lower case,
/// as `min session attach` compares it.
fn id_start(target: &str) -> String {
    target.replace('-', "").to_ascii_lowercase()
}

/// Whether the box's id, without dashes, starts with `start`.
fn id_starts_with(entry: &minimald_rpc::BoxListingEntry, start: &str) -> bool {
    entry
        .box_id
        .as_ref()
        .simple()
        .to_string()
        .starts_with(start)
}

/// Of the boxes that hold one name, the running one, else the one with the
/// greatest id. Box ids are UUIDv7, so the greatest id is the latest
/// creation.
pub(crate) fn newest_named<'a>(
    named: impl Iterator<Item = &'a minimald_rpc::BoxListingEntry>,
) -> Option<boxes::SessionId> {
    named
        .max_by_key(|entry| (entry.state == "running", *entry.box_id.as_ref()))
        .map(|entry| entry.box_id)
}

/// Resolves `address` over the local hosts for `verb`, and records the
/// verb, the box id and the outcome. A qualified address asks only its own
/// host. A version skew on the selected host ends the command, as it does
/// for `min box list`. A host that does not answer is named in the refusal.
///
/// A VM that is not running answers from the box records it keeps on disk,
/// each box listed as stopped. An address that resolves to one of those
/// boxes is refused with the VM's name and the command that starts it
/// (NET-058).
pub(crate) async fn resolve_box_on_local_hosts(
    global: &GlobalArgs,
    address: &str,
    verb: &'static str,
) -> Result<ResolvedBox, anyhow::Error> {
    let hosts = crate::cmd::list::local_hosts(global)?;
    resolve_box_on_hosts(hosts, address, verb).await
}

/// [`resolve_box_on_local_hosts`] over the local `hosts` it read. A VM host
/// that is not running lists the boxes its VM keeps on disk, and a box
/// resolved there is refused as on a stopped VM (BCLI-002, NET-058).
pub(crate) async fn resolve_box_on_hosts(
    hosts: Vec<crate::cmd::list::LocalHost>,
    address: &str,
    verb: &'static str,
) -> Result<ResolvedBox, anyhow::Error> {
    resolve_box_over(hosts, address, None, verb).await
}

/// Resolves `address` over `hosts`. With `box_type`, a type noun, a running
/// host's records that the noun does not cover are dropped first, so a type
/// noun never reaches a box of another type. A noun covers its own type and
/// the types built on it (BCLI-030). A host that is not running, and that a
/// VM serves, lists the boxes its VM keeps on disk (NET-152). Those records
/// carry no type, so every type noun sees them. A box resolved there is
/// refused as on a stopped VM (NET-058).
pub(crate) async fn resolve_box_over(
    mut hosts: Vec<crate::cmd::list::LocalHost>,
    address: &str,
    box_type: Option<&str>,
    verb: &'static str,
) -> Result<ResolvedBox, anyhow::Error> {
    if let BoxAddress::Qualified { provider, host, .. } = parse_box_address(address) {
        hosts.retain(|h| h.provider == provider && h.host == host);
    }
<<<<<<< HEAD
    let mut listings = Vec::with_capacity(hosts.len());
    // The stopped VMs' hosts, each with the VM's name.
    let mut stopped: Vec<(String, String)> = Vec::new();
    for host in hosts {
        let read = read_host(&host).await.inspect_err(|err| {
            tracing::info!(verb, outcome = "error", host = %host.host, "{err:#}");
        })?;
        let boxes = match read {
            HostRead::Answered(boxes) => boxes.map(|records| match box_type {
                Some(box_type) => records
                    .into_iter()
                    .filter(|entry| entry.is_of_type_noun(box_type))
                    .collect(),
                None => records,
            }),
            HostRead::NotRunning => match stopped_vm_of(&host) {
                Some(vm) => {
                    stopped.push((host.host.clone(), vm.vm.clone()));
                    Ok(stopped_vm_entries(&vm))
                }
                None => Ok(Vec::new()),
            },
        };
        listings.push(HostListing { host, boxes });
    }
    let resolution = resolve_box_address(address, &listings).and_then(|resolved| {
        let Some((_, vm)) = stopped.iter().find(|(host, _)| *host == resolved.host.host) else {
            return Ok(resolved);
        };
        let name = listings
            .iter()
            .filter(|l| l.host.host == resolved.host.host)
            .filter_map(|l| l.boxes.as_ref().ok())
            .flatten()
            .find(|e| e.box_id == resolved.box_id)
            .and_then(|e| e.name.clone())
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| resolved.box_id.to_string());
        Err(BoxAddressRefusal::OnStoppedVm {
            name,
            vm: vm.clone(),
=======
    let (listings, every_type, stopped) = host_listings(hosts, box_type, verb).await?;
    let resolution = resolve_box_address(address, &listings)
        .map_err(|refusal| match (refusal, box_type) {
            (BoxAddressRefusal::NotFound { address }, Some(wanted)) => {
                match other_type_at(&address, &every_type) {
                    Some(found) => BoxAddressRefusal::OfOtherType {
                        address,
                        wanted: wanted.to_owned(),
                        found,
                        verb,
                    },
                    None => BoxAddressRefusal::NotFound { address },
                }
            }
            (refusal, _) => refusal,
>>>>>>> b629b7b (fix(minimal): reword min's errors, start, task, remove and first-run messages (#4203))
        })
        .and_then(|resolved| {
            let Some((_, vm)) = stopped.iter().find(|(host, _)| *host == resolved.host.host) else {
                return Ok(resolved);
            };
            let name = listings
                .iter()
                .filter(|l| l.host.host == resolved.host.host)
                .filter_map(|l| l.boxes.as_ref().ok())
                .flatten()
                .find(|e| e.box_id == resolved.box_id)
                .and_then(|e| e.name.clone())
                .filter(|name| !name.is_empty())
                .unwrap_or_else(|| resolved.box_id.to_string());
            Err(BoxAddressRefusal::OnStoppedVm {
                name,
                vm: vm.clone(),
            })
        });
    match resolution {
        Ok(resolved) => {
            tracing::info!(
                verb,
                box_id = %resolved.box_id,
                host = %resolved.host.host,
                outcome = "resolved"
            );
            Ok(resolved)
        }
        Err(refusal) => {
            for listing in &listings {
                if let Err(why) = &listing.boxes {
                    tracing::info!(verb, host = %listing.host.host, "host did not answer: {why}");
                }
            }
            tracing::info!(verb, address, box_type = ?box_type, outcome = refusal.outcome(), "{refusal}");
            Err(refusal.into())
        }
    }
}

<<<<<<< HEAD
=======
/// The type of the box that `address` resolves to among `listings`, the
/// records of every type, when it resolves to one.
fn other_type_at(address: &str, listings: &[HostListing]) -> Option<String> {
    let resolved = resolve_box_address(address, listings).ok()?;
    listings
        .iter()
        .filter(|l| l.host.host == resolved.host.host)
        .filter_map(|l| l.boxes.as_ref().ok())
        .flatten()
        .find(|e| e.box_id == resolved.box_id)
        .and_then(|e| e.box_type.clone().or_else(|| e.type_root.clone()))
}

/// What each of `hosts` answered, as the resolver reads it, with the
/// stopped VMs' hosts, each with the VM's name. With `box_type`, a running
/// host's records that the noun does not cover are dropped, and every
/// type's records are returned apart, so a typed verb that finds no box of
/// its type can name the box of another type that has the address. A host
/// that is not running, and that a VM serves, lists the boxes its VM keeps
/// on disk.
async fn host_listings(
    hosts: Vec<crate::cmd::list::LocalHost>,
    box_type: Option<&str>,
    verb: &'static str,
) -> Result<(Vec<HostListing>, Vec<HostListing>, Vec<(String, String)>), anyhow::Error> {
    let mut listings = Vec::with_capacity(hosts.len());
    // Every type's records, for a typed verb that finds no box of its type:
    // the box of another type that has the address is named to the person.
    let mut every_type = Vec::new();
    // The stopped VMs' hosts, each with the VM's name.
    let mut stopped: Vec<(String, String)> = Vec::new();
    for host in hosts {
        let read = read_host(&host).await.inspect_err(|err| {
            tracing::info!(verb, outcome = "error", host = %host.host, "{err:#}");
        })?;
        if let (Some(_), HostRead::Answered(Ok(records))) = (box_type, &read) {
            every_type.push(HostListing {
                host: host.clone(),
                boxes: Ok(records.clone()),
            });
        }
        let boxes = match read {
            HostRead::Answered(boxes) => boxes.map(|records| match box_type {
                Some(box_type) => records
                    .into_iter()
                    .filter(|entry| entry.is_of_type_noun(box_type))
                    .collect(),
                None => records,
            }),
            HostRead::NotRunning => match stopped_vm_of(&host) {
                Some(vm) => {
                    stopped.push((host.host.clone(), vm.vm.clone()));
                    Ok(stopped_vm_entries(&vm))
                }
                None => Ok(Vec::new()),
            },
        };
        listings.push(HostListing { host, boxes });
    }
    Ok((listings, every_type, stopped))
}

/// Whether a bare `name` can reach a box other than `id` over every local
/// host: another box on any host holds the name, or a host did not answer,
/// so the name chooses no box (BCLI-002). A read that fails counts as yes.
pub(crate) async fn name_reaches_another_box_on_local_hosts(
    global: &GlobalArgs,
    id: boxes::SessionId,
    name: &str,
) -> bool {
    let listings = match crate::cmd::list::local_hosts(global) {
        Ok(hosts) => host_listings(hosts, None, "box show").await,
        Err(error) => Err(error),
    };
    match listings {
        Ok((listings, _, _)) => name_reaches_another_box(&listings, id, name),
        Err(error) => {
            tracing::debug!(box_id = %id, "the hosts were not listed: {error:#}");
            true
        }
    }
}

/// [`name_reaches_another_box_on_local_hosts`] over the `listings` read.
pub(crate) fn name_reaches_another_box(
    listings: &[HostListing],
    id: boxes::SessionId,
    name: &str,
) -> bool {
    listings.iter().any(|listing| match &listing.boxes {
        Ok(boxes) => boxes
            .iter()
            .any(|entry| entry.box_id != id && holds_name(entry, name)),
        Err(_) => true,
    })
}

>>>>>>> b629b7b (fix(minimal): reword min's errors, start, task, remove and first-run messages (#4203))
/// The VM that serves `host`, when a VM does: its name and its socket. The
/// default VM's socket sits in the host dir under `providers`. A named VM's
/// socket sits one level deeper, in a dir that carries the VM's name.
fn stopped_vm_of(host: &crate::cmd::list::LocalHost) -> Option<client::VmSocket> {
    if host.provider != crate::cmd::list::LOCAL_MINVMD_PROVIDER {
        return None;
    }
    let dir = host.sock.parent()?;
    let parent = dir.parent().and_then(std::path::Path::file_name)?;
    let vm = if parent == "providers" {
        paths::DEFAULT_VM_NAME.to_owned()
    } else {
        dir.file_name()?.to_str()?.to_owned()
    };
    Some(client::VmSocket {
        vm,
        sock: host.sock.clone(),
    })
}

/// Every box record one host keeps. The selected host is reached with the
/// retry window and its build checked. A version skew there is the outer
/// error. A connect or listing failure on any host is the inner error, so
/// the resolver names that host. Another host is probed, and gives no
/// records when it is not running.
pub(crate) async fn read_host_boxes(
    host: &crate::cmd::list::LocalHost,
) -> Result<Result<Vec<minimald_rpc::BoxListingEntry>, String>, anyhow::Error> {
    Ok(match read_host(host).await? {
        HostRead::Answered(boxes) => boxes,
        HostRead::NotRunning => Ok(Vec::new()),
    })
}

/// Every box record `host` keeps, read only from a daemon that is already
/// running: no daemon is started and no box resumed, and the read waits no
/// longer than a probe. `None` when the host is not running or does not
/// answer, so a caller that only advises goes on.
pub(crate) async fn probe_host_boxes(
    host: &crate::cmd::list::LocalHost,
) -> Option<Vec<minimald_rpc::BoxListingEntry>> {
    tokio::time::timeout(client::PROBE_TIMEOUT, async {
        let mut client = client::Client::probe(&host.sock).await.ok()?;
        list_box_records(&mut client, None).await.ok()
    })
    .await
    .ok()
    .flatten()
}

/// What [`read_host`] read from one host.
enum HostRead {
    /// The host's box records, or why the host did not answer.
    Answered(Result<Vec<minimald_rpc::BoxListingEntry>, String>),
    /// No daemon serves a host this process did not select.
    NotRunning,
}

/// [`read_host_boxes`], with a host that is not running kept apart from a
/// host that answered with no records.
async fn read_host(host: &crate::cmd::list::LocalHost) -> Result<HostRead, anyhow::Error> {
    if host.selected {
        let mut client = match connect_box_host(host).await {
            Ok(client) => client,
            Err(BoxHostConnect::Unreachable(e)) => {
                return Ok(HostRead::Answered(Err(format!("{e:#}"))));
            }
            Err(BoxHostConnect::Skew(e)) => return Err(e),
        };
        return Ok(HostRead::Answered(
            list_box_records(&mut client, None)
                .await
                .map_err(|e| format!("{e:#}")),
        ));
    }
    let read = tokio::time::timeout(client::PROBE_TIMEOUT, async {
        let mut client = match client::Client::probe(&host.sock).await {
            Ok(client) => client,
            Err(client::ProbeRefusal::NotRunning) => return HostRead::NotRunning,
            Err(client::ProbeRefusal::Unreachable(e)) => {
                return HostRead::Answered(Err(format!("{e:#}")));
            }
        };
        HostRead::Answered(
            list_box_records(&mut client, None)
                .await
                .map_err(|e| format!("{e:#}")),
        )
    })
    .await;
    Ok(read.unwrap_or_else(|elapsed| {
        HostRead::Answered(Err(format!(
            "daemon at {} did not answer within {:?}: {elapsed}",
            host.sock.display(),
            client::PROBE_TIMEOUT
        )))
    }))
}

/// The boxes a stopped VM keeps in its persisted records (NET-152), each as
/// a `stopped` entry with its name and id and nothing a daemon would add.
fn stopped_vm_entries(vm: &client::VmSocket) -> Vec<minimald_rpc::BoxListingEntry> {
    crate::attach::stopped_vm_boxes(vm)
        .into_iter()
        .map(|held| minimald_rpc::BoxListingEntry {
            type_root: None,
            title: None,
            last_activity: None,
            network: None,
            host_ip_enforcement: None,
            box_id: held.id,
            name: held.name,
            box_type: None,
            parent: None,
            project_root: None,
            state: "stopped".to_owned(),
            reason: None,
            exit_code: None,
            signal: None,
            pty_enabled: false,
            lifetime: None,
            build_boxes: Vec::new(),
            project_name: None,
            entry: None,
            name_origin: boxes::NameOrigin::Written,
        })
        .collect()
}

/// Why the selected host gave no client.
pub(crate) enum BoxHostConnect {
    /// The daemon did not connect.
    Unreachable(anyhow::Error),
    /// The daemon connected, and its build is outside the supported window.
    Skew(anyhow::Error),
}

/// A client on the daemon of `host`: the selected host with the retry
/// window and its build checked, another host probed.
pub(crate) async fn box_host_client(
    host: &crate::cmd::list::LocalHost,
) -> Result<client::Client, anyhow::Error> {
    if host.selected {
        return connect_box_host(host)
            .await
            .map_err(|failure| match failure {
                BoxHostConnect::Unreachable(e) | BoxHostConnect::Skew(e) => e,
            });
    }
    match probe_other_host(host).await? {
        Some(client) => Ok(client),
        // BCLI-034: a stopped host exits 7, provider or host unreachable.
        None => Err(client::box_registration::HostUnreachable::error(format!(
            "Host {} is not running.",
            host.host
        ))),
    }
}

/// A client on the daemon of `host` for a verb that changes a box, such as
/// `min box stop` and `min box rm`. Every host has its build checked, not
/// only the selected host, so a daemon outside the supported window gets no
/// change.
pub(crate) async fn gated_box_host_client(
    host: &crate::cmd::list::LocalHost,
) -> Result<client::Client, anyhow::Error> {
    let mut client = box_host_client(host).await?;
    if !host.selected {
        client::ensure_version_match(&mut client).await?;
    }
    Ok(client)
}

/// A client on the selected host's daemon, gated as `min box list` gates
/// the selected host: connect with the retry window, then assert the
/// daemon's build.
async fn connect_box_host(
    host: &crate::cmd::list::LocalHost,
) -> Result<client::Client, BoxHostConnect> {
    let mut client = client::Client::connect(&host.sock)
        .await
        .with_context(|| format!("Failed to connect to the daemon at {}", host.sock.display()))
        .map_err(BoxHostConnect::Unreachable)?;
    client::ensure_version_match(&mut client)
        .await
        .map_err(BoxHostConnect::Skew)?;
    Ok(client)
}

/// A client on a host this process did not select, probed ungated as
/// `min box list` probes its other hosts. A host that is not running gives
/// no client.
async fn probe_other_host(
    host: &crate::cmd::list::LocalHost,
) -> Result<Option<client::Client>, anyhow::Error> {
    match client::Client::probe(&host.sock).await {
        Ok(client) => Ok(Some(client)),
        Err(client::ProbeRefusal::NotRunning) => Ok(None),
        Err(client::ProbeRefusal::Unreachable(e)) => {
            Err(client::box_registration::HostUnreachable::over(
                e,
                format!("Could not reach host {}.", host.host),
            ))
        }
    }
}
