//! Resolves the address a `min box` verb takes over every local host.

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BoxAddress<'a> {
    Qualified {
        provider: &'a str,
        host: &'a str,
        name: &'a str,
    },
    Unqualified(&'a str),
}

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

#[derive(Debug, Clone)]
pub(crate) struct HostListing {
    pub host: crate::cmd::list::LocalHost,
    pub boxes: Result<Vec<minimald_rpc::BoxListingEntry>, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedBox {
    pub host: crate::cmd::list::LocalHost,
    pub box_id: boxes::SessionId,
    /// The box's name, as its host lists it, when it has one.
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressCandidate {
    pub provider: String,
    pub host: String,
    pub name: String,
    pub state: String,
    pub box_id: boxes::SessionId,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BoxAddressRefusal {
    Ambiguous {
        name: String,
        candidates: Vec<AddressCandidate>,
    },
    AmbiguousIdStart {
        start: String,
        candidates: Vec<AddressCandidate>,
    },
    Unreachable {
        address: String,
        hosts: Vec<String>,
    },
    NotFound {
        address: String,
    },
    /// Displays and serializes as [`Self::NotFound`]. Only [`Self::problem`] names the other type.
    OfOtherType {
        address: String,
        wanted: String,
        found: String,
        verb: &'static str,
    },
    OnStoppedVm {
        name: String,
        vm: String,
    },
}

impl BoxAddressRefusal {
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Ambiguous { .. } | Self::AmbiguousIdStart { .. } => 2,
            Self::NotFound { .. } | Self::OfOtherType { .. } | Self::OnStoppedVm { .. } => 4,
            Self::Unreachable { .. } => 7,
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::Ambiguous { .. } | Self::AmbiguousIdStart { .. } => "ambiguous",
            Self::NotFound { .. } | Self::OfOtherType { .. } | Self::OnStoppedVm { .. } => {
                "not_found"
            }
            Self::Unreachable { .. } => "host_unreachable",
        }
    }

    /// The hint of [`Self::OnStoppedVm`] repeats the command that
    /// [`crate::cmd::box_on_stopped_vm`] prints.
    pub fn hint(&self) -> std::borrow::Cow<'static, str> {
        use std::borrow::Cow;
        match self {
            Self::Ambiguous { .. } => Cow::Borrowed("Name one box as provider/host/name."),
            Self::AmbiguousIdStart { .. } => Cow::Borrowed("Give more of the id."),
            Self::NotFound { .. } | Self::OfOtherType { .. } => {
                Cow::Borrowed("Run `min ls` to see the boxes of every project.")
            }
            Self::OnStoppedVm { name, vm } => Cow::Owned(format!(
                "Start it with: min --vm {vm} session attach {name}"
            )),
            Self::Unreachable { .. } => {
                Cow::Borrowed("Run the command again when the host answers.")
            }
        }
    }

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
                 Run `min ls` to see the boxes of every project."
            ),
            Self::OnStoppedVm { name, vm } => f.write_str(&crate::cmd::box_on_stopped_vm(name, vm)),
        }
    }
}

impl std::error::Error for BoxAddressRefusal {}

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
        name: listing
            .boxes
            .as_ref()
            .ok()
            .and_then(|boxes| boxes.iter().find(|entry| entry.box_id == box_id))
            .and_then(|entry| entry.name.clone())
            .filter(|name| !name.is_empty()),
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

    // A full id names one box wherever it is, so a host that lists it is enough.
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
    // Any other address resolves nothing while a host is silent, because the box can be there.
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

    let named: Vec<(&HostListing, Vec<&minimald_rpc::BoxListingEntry>)> = answered()
        .map(|(l, boxes)| {
            let matches: Vec<_> = boxes.iter().filter(|e| holds_name(e, address)).collect();
            (l, matches)
        })
        .filter(|(_, matches)| !matches.is_empty())
        .collect();
    // A name held on more than one host, in any state, chooses none of them, even when one host
    // runs its box.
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

fn candidate(listing: &HostListing, entry: &minimald_rpc::BoxListingEntry) -> AddressCandidate {
    AddressCandidate {
        provider: listing.host.provider.to_owned(),
        host: listing.host.host.clone(),
        name: entry.name.clone().unwrap_or_default(),
        state: box_state_label(entry),
        box_id: entry.box_id,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HostMatch {
    One(boxes::SessionId),
    SeveralIdStarts,
    None,
}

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

fn id_starts_with(entry: &minimald_rpc::BoxListingEntry, start: &str) -> bool {
    entry
        .box_id
        .as_ref()
        .simple()
        .to_string()
        .starts_with(start)
}

/// Box ids are UUIDv7, so the greatest id is the latest creation.
pub(crate) fn newest_named<'a>(
    named: impl Iterator<Item = &'a minimald_rpc::BoxListingEntry>,
) -> Option<boxes::SessionId> {
    named
        .max_by_key(|entry| (entry.state == "running", *entry.box_id.as_ref()))
        .map(|entry| entry.box_id)
}

pub(crate) async fn resolve_box_on_local_hosts(
    global: &GlobalArgs,
    address: &str,
    verb: &'static str,
) -> Result<ResolvedBox, anyhow::Error> {
    let hosts = crate::cmd::list::local_hosts(global)?;
    resolve_box_on_hosts(hosts, address, verb).await
}

pub(crate) async fn resolve_box_on_hosts(
    hosts: Vec<crate::cmd::list::LocalHost>,
    address: &str,
    verb: &'static str,
) -> Result<ResolvedBox, anyhow::Error> {
    resolve_box_over(hosts, address, TypeFilter::ANY, verb).await
}

/// Resolves `address` over `hosts`, among the boxes `filter` admits. An address that only another
/// box holds is refused as one that no box holds. Records of a stopped VM carry no type, so every
/// type noun sees them.
pub(crate) async fn resolve_box_over(
    mut hosts: Vec<crate::cmd::list::LocalHost>,
    address: &str,
    filter: TypeFilter,
    verb: &'static str,
) -> Result<ResolvedBox, anyhow::Error> {
    if let BoxAddress::Qualified { provider, host, .. } = parse_box_address(address) {
        hosts.retain(|h| h.provider == provider && h.host == host);
    }
    let (listings, every_type, stopped) = host_listings(hosts, filter, verb).await?;
    let resolution = resolve_box_address(address, &listings)
        .map_err(|refusal| match (refusal, filter.type_noun()) {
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
            tracing::info!(
                verb,
                address,
                noun = filter.noun(),
                outcome = refusal.outcome(),
                "{refusal}"
            );
            Err(refusal.into())
        }
    }
}

pub(crate) fn other_type_at(address: &str, listings: &[HostListing]) -> Option<String> {
    let resolved = resolve_box_address(address, listings).ok()?;
    listings
        .iter()
        .filter(|l| l.host.host == resolved.host.host)
        .filter_map(|l| l.boxes.as_ref().ok())
        .flatten()
        .find(|e| e.box_id == resolved.box_id)
        .and_then(|e| e.box_type.clone().or_else(|| e.type_root.clone()))
}

async fn host_listings(
    hosts: Vec<crate::cmd::list::LocalHost>,
    filter: TypeFilter,
    verb: &'static str,
) -> Result<(Vec<HostListing>, Vec<HostListing>, Vec<(String, String)>), anyhow::Error> {
    let mut listings = Vec::with_capacity(hosts.len());
    let mut every_type = Vec::new();
    let mut stopped: Vec<(String, String)> = Vec::new();
    for host in hosts {
        let read = read_host(&host).await.inspect_err(|err| {
            tracing::info!(verb, outcome = "error", host = %host.host, "{err:#}");
        })?;
        if let (Some(_), HostRead::Answered(Ok(records))) = (filter.type_noun(), &read) {
            every_type.push(HostListing {
                host: host.clone(),
                boxes: Ok(records.clone()),
            });
        }
        let boxes = match read {
            HostRead::Answered(boxes) => boxes.map(|mut records| {
                records.retain(|record| filter.admits_box(record));
                records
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

/// Whether a bare `name` can reach a box other than `id` over every local host. A host that did not
/// answer, or a read that fails, counts as yes, because its boxes are unknown.
pub(crate) async fn name_reaches_another_box_on_local_hosts(
    global: &GlobalArgs,
    id: boxes::SessionId,
    name: &str,
) -> bool {
    let listings = match crate::cmd::list::local_hosts(global) {
        Ok(hosts) => host_listings(hosts, TypeFilter::ANY, "box show").await,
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

/// The default VM's socket sits in the host dir under `providers`. A named VM's socket sits one
/// level deeper, in a dir that carries the VM's name.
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

/// A version skew on the selected host is the outer error. A connect or listing failure on any host
/// is the inner error, so the resolver names that host.
pub(crate) async fn read_host_boxes(
    host: &crate::cmd::list::LocalHost,
) -> Result<Result<Vec<minimald_rpc::BoxListingEntry>, String>, anyhow::Error> {
    Ok(match read_host(host).await? {
        HostRead::Answered(boxes) => boxes,
        HostRead::NotRunning => Ok(Vec::new()),
    })
}

/// Reads only from a daemon that is already running: no daemon is started and no box resumed, and
/// the read waits no longer than a probe.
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

enum HostRead {
    Answered(Result<Vec<minimald_rpc::BoxListingEntry>, String>),
    NotRunning,
}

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

pub(crate) enum BoxHostConnect {
    Unreachable(anyhow::Error),
    Skew(anyhow::Error),
}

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
        None => Err(client::box_registration::HostUnreachable::error(format!(
            "Host {} is not running.",
            host.host
        ))),
    }
}

/// Every host has its build checked, not only the selected host, so a daemon outside the supported
/// window gets no change.
pub(crate) async fn gated_box_host_client(
    host: &crate::cmd::list::LocalHost,
) -> Result<client::Client, anyhow::Error> {
    let mut client = box_host_client(host).await?;
    if !host.selected {
        client::ensure_version_match(&mut client).await?;
    }
    Ok(client)
}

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
