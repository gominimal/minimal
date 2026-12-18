//! Places each host-address box in a cgroup leaf under `boxes/deny` or `boxes/allow`, and probes whether this host's
//! packet filter decides per box.
//!
//! `boxes/deny` refuses every connection except the one to the box zone's answerer. `boxes/allow` refuses nothing, so
//! declarations that need a refusal are reported by [`unenforceable_rules`]. A leaf directly under `boxes/` matches
//! neither subtree, which [`verdict_of`] and the sandbox layer's leaf arithmetic prevent.
//!
//! The probe reads the table's effect because the install marker survives a reboot whose table reload failed.

use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket,
};
use std::path::{Path, PathBuf};
use std::time::Duration;

use common::fetchers::AnyUrl;
use sandbox::config::Verdict;

/// The loopback address of the box zone's answerer, the one destination a deny-all host-address box may reach.
/// The rest of loopback is not admitted, because the host's own services and its forwarding resolver listen there.
pub const ANSWERER_ADDRESS: Ipv4Addr = Ipv4Addr::LOCALHOST;

/// The leaf a task of a box runs in, and the verdict its plan follows. A task of a host-address box shares its
/// box's namespace, so it joins the box's existing leaf. `None` for every other mode and for a box placed in no leaf.
pub(crate) fn task_box_leaf(
    mode: boxes::NetworkMode,
    box_leaf: Option<&sandbox::config::ClassifierLeaf>,
) -> Option<(sandbox::config::ClassifierLeaf, Verdict)> {
    if mode != boxes::NetworkMode::HostNet {
        return None;
    }
    let leaf = box_leaf?.clone();
    let verdict = if leaf.is_deny() {
        Verdict::Deny
    } else {
        Verdict::Allow
    };
    Some((leaf, verdict))
}

/// The decision a task in `leaf` plans over. A deny leaf of a running box exists only when its launch decided per
/// box, so the decision is decided, with the carve-out the tree records now. `None` for an allow leaf.
pub(crate) fn task_box_decision(leaf: &sandbox::config::ClassifierLeaf) -> Option<Decision> {
    leaf.is_deny()
        .then(|| Decision::decided().with_carve_out(recorded_carve_out(&leaf.tree_root())))
}

/// `Deny` only for the declaration that admits nothing. An absent section is the default's to decide, not a
/// deny-all here.
pub(crate) fn verdict_of(declaration: Option<&boxes::EgressPolicy>) -> Verdict {
    if declaration.is_some_and(boxes::EgressPolicy::admits_nothing) {
        return Verdict::Deny;
    }
    Verdict::Allow
}

/// One rule of a host-address box's declaration that this host's classifier cannot enforce: the field that names it,
/// and for `deny_subnets` the entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum UnenforceableRule {
    DenySubnets(String),
    AllowSubnets,
    AllowDnsHosts,
    AllowProtocols,
}

impl UnenforceableRule {
    pub(crate) fn describe(&self) -> String {
        match self {
            Self::DenySubnets(entry) => format!("deny_subnets {entry}"),
            Self::AllowSubnets => "allow_subnets".to_string(),
            Self::AllowDnsHosts => "allow_dns_hosts".to_string(),
            Self::AllowProtocols => "allow_protocols".to_string(),
        }
    }
}

/// Each rule of the declaration that the loaded table cannot enforce: every `deny_subnets` entry and every present
/// `allow_*` list, unless the declaration is absent or deny-all. An empty destination list beside a non-empty one
/// names no rule.
///
/// Pure over the declaration, so create and launch name the same rules.
pub(crate) fn unenforceable_rules(
    declaration: Option<&boxes::EgressPolicy>,
) -> Vec<UnenforceableRule> {
    let Some(section) = declaration else {
        return Vec::new();
    };
    if section.admits_nothing() {
        return Vec::new();
    }
    let mut rules = Vec::new();
    rules.extend(
        section
            .deny_subnets
            .iter()
            .flatten()
            .map(|entry| UnenforceableRule::DenySubnets(entry.clone())),
    );
    // An empty destination list beside a non-empty one is the default's fill-in (`boxes::effective_egress`) and grants
    // and narrows nothing. Create reads the declared section and launch the resolved one, and both must name the
    // same rules.
    let declares = |list: &Option<Vec<String>>| list.as_ref().is_some_and(|l| !l.is_empty());
    let names_a_rule = |list: &Option<Vec<String>>, other: &Option<Vec<String>>| {
        list.is_some() && (declares(list) || !declares(other))
    };
    if names_a_rule(&section.allow_subnets, &section.allow_dns_hosts) {
        rules.push(UnenforceableRule::AllowSubnets);
    }
    if names_a_rule(&section.allow_dns_hosts, &section.allow_subnets) {
        rules.push(UnenforceableRule::AllowDnsHosts);
    }
    if section.allow_protocols.is_some() {
        rules.push(UnenforceableRule::AllowProtocols);
    }
    rules
}

/// The rules a host that decides per box refuses this host-address box over. `None` on a host that cannot decide per
/// box, where the box runs unenforced, and for a declaration the classifier can enforce. Create and launch share it,
/// so a box created on a host that could not decide and relaunched on one that can is refused at launch.
pub(crate) fn refuses_unenforceable_declaration(
    network_mode: boxes::NetworkMode,
    can_decide_per_box: bool,
    declaration: Option<&boxes::EgressPolicy>,
) -> Option<Vec<UnenforceableRule>> {
    if !matches!(network_mode, boxes::NetworkMode::HostNet) || !can_decide_per_box {
        return None;
    }
    let rules = unenforceable_rules(declaration);
    (!rules.is_empty()).then_some(rules)
}

/// The refusal's text, shared by create and launch so a client sees the same words for the same declaration.
pub(crate) fn unenforceable_declaration_words(rules: &[UnenforceableRule]) -> String {
    let named = rules
        .iter()
        .map(|rule| rule.describe())
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "with --network host_ip this machine can only block all network access; it \
         cannot apply these rules: {named}. Remove them, use --network own_ip to \
         apply them, or use --deny-all-egress to block everything (in minimal.toml: \
         an egress section with every allow list empty)."
    )
}

/// The `InvalidInput` error for these rules, the same at create and at launch.
pub(crate) fn unenforceable_declaration_refusal(rules: &[UnenforceableRule]) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        UnenforceableDeclaration(unenforceable_declaration_words(rules)),
    )
}

/// The refusal of a host-address declaration whose rules this host cannot enforce, as a type so the create's reply
/// carries exit code 3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UnenforceableDeclaration(pub(crate) String);

impl UnenforceableDeclaration {
    pub(crate) const EXIT_CODE: u8 = 3;
}

impl std::fmt::Display for UnenforceableDeclaration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UnenforceableDeclaration {}

/// Why a host cannot decide a box's egress verdict per box.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    /// The cohort's subtrees or the table's presence marker are not installed. Installing the step ends it.
    StepNotInstalled,
    /// No cgroup2 mount with `nsdelegate` covers the classifier tree, so a box's cgroup namespace is no delegation
    /// boundary. No command ends it.
    CannotConfine,
    /// The guest's boot has not loaded the deny table, and no privileged step can run inside a microVM to load one.
    /// A deny-all host-address box is refused on this ground.
    GuestTableNotLoaded,
    /// The marker says the table loaded, but a probe in a deny leaf made a connection the deny chain would have
    /// refused: it completed, failed with an errno the chain never produces, or did not report within the deadline.
    /// A deny-all host-address box is refused on either kind of host. Reloading the table ends it.
    TableNotEffective,
    /// The table's effect could not be read: the control-leg connection to the probe's listener failed, or no probe
    /// child could be placed in a deny leaf. A deny-all host-address box is refused on either kind of host. No command
    /// is known to end it.
    ProbeUnreadable,
    /// The step is installed but this native daemon is not in its own leaf, so no box it launches is placed and every
    /// host-address box, a deny-all one included, runs unenforced. The decision is re-spelled by
    /// [`Decision::over_daemon_placement`]. `min finalize-install` reinstalls the placement unit. Native only: a guest
    /// daemon outside its tree refuses every host-address box.
    DaemonNotPlaced,
    /// The host decides per box, but its table was rendered by an older step, so it lacks the refusal of link-local
    /// addresses and `100.64.0.0/10` to every box. `min finalize-install` loads the current rules.
    RulesOutOfDate,
    /// The host decides per box, but the DNS servers in the host's resolv.conf that the box network rules refuse are
    /// not the ones the table admits on the DNS port. `min finalize-install` renders the table again over them.
    DnsServersChanged,
}

impl Cause {
    /// The fact a person reads, spelled once here so the daemon's log line
    /// and the advisory a client prints agree by construction.
    pub fn detail(self) -> &'static str {
        match self {
            Self::StepNotInstalled => {
                "the classifier's privileged step is not installed on this host"
            }
            Self::CannotConfine => {
                "no cgroup2 mount with nsdelegate covers the classifier tree, so a \
                 box could migrate out of its leaf"
            }
            Self::GuestTableNotLoaded => {
                "guest-side classifier enforcement is not available yet: this \
                 guest image has not loaded the classifier's packet-filter \
                 table, so no per-box verdict is decided in it"
            }
            Self::TableNotEffective => {
                "the classifier's table is marked loaded but its refusal is not \
                 in force: a probe's connection out of a deny leaf was not \
                 refused"
            }
            Self::ProbeUnreadable => {
                "the classifier table's effect could not be read: the daemon's \
                 own control connection or the probe's placement failed, so \
                 whether the table is refusing is unknown"
            }
            Self::DaemonNotPlaced => {
                "this daemon is not in its classifier leaf, so it cannot place a \
                 host-address box in one"
            }
            Self::RulesOutOfDate => {
                "the box network rules installed on this host are out of date, so a \
                 box that shares the host's address is not refused link-local \
                 addresses and 100.64.0.0/10"
            }
            Self::DnsServersChanged => {
                "the DNS servers in /etc/resolv.conf changed after the box network \
                 rules were installed, so the rules admit DNS to the old servers"
            }
        }
    }

    /// What this daemon does with a host-address box on this cause, as the start-up line says it. A guest refuses
    /// every box it cannot place and, over any other cause, its deny-all boxes. A native host runs its boxes
    /// unenforced, except a deny-all box over a probe cause, which would run looking decided while nothing refuses it.
    pub fn host_ip_box_outcome(self, guest: bool) -> &'static str {
        if guest {
            return match self {
                Self::CannotConfine | Self::DaemonNotPlaced => {
                    "its host-address boxes are refused: it cannot place one in a \
                     leaf that confines"
                }
                Self::StepNotInstalled
                | Self::GuestTableNotLoaded
                | Self::TableNotEffective
                | Self::ProbeUnreadable => {
                    "its deny-all host-address boxes are refused and its other \
                     host-address boxes run unenforced"
                }
                Self::RulesOutOfDate | Self::DnsServersChanged => {
                    "its host-address boxes run over the box network rules it loaded"
                }
            };
        }
        match self {
            Self::StepNotInstalled
            | Self::CannotConfine
            | Self::GuestTableNotLoaded
            | Self::DaemonNotPlaced => "its host-address boxes run unenforced",
            Self::TableNotEffective | Self::ProbeUnreadable => {
                "its deny-all host-address boxes are refused and its other \
                 host-address boxes run unenforced"
            }
            Self::RulesOutOfDate | Self::DnsServersChanged => {
                "its host-address boxes run over the box network rules it installed"
            }
        }
    }

    /// The command that ends this cause, when one exists. `None` for a tree no cgroup2 covers, a guest image that never
    /// loaded the table, a probe that could not read the table, and a table whose marker is present: the install is
    /// then a no-op, not a reload.
    pub fn install_command(self) -> Option<String> {
        match self {
            Self::StepNotInstalled
            | Self::DaemonNotPlaced
            | Self::RulesOutOfDate
            | Self::DnsServersChanged => Some(sandbox::classifier::install_hint()),
            Self::CannotConfine
            | Self::GuestTableNotLoaded
            | Self::TableNotEffective
            | Self::ProbeUnreadable => None,
        }
    }
}

/// The advisory a native host that cannot decide per box owes a session start whose box declares egress. Two lines,
/// the second indented, shared by the create reply, the daemon's log line and the launch banner. The install is named
/// only where it ends the cause and the declaration is enforceable on a host address, because a host that finished
/// its install refuses an unenforceable declaration ([`refuses_unenforceable_declaration`]).
pub fn advisory_text(cause: Cause, declaration: &boxes::EgressPolicy) -> String {
    let verdict = verdict_of(Some(declaration));
    if let Some(text) = out_of_date_rules_advisory(cause, verdict) {
        return text;
    }
    let unenforceable = !unenforceable_rules(Some(declaration)).is_empty();
    let asked = if verdict == sandbox::config::Verdict::Deny {
        "you asked this box for no network access"
    } else if unenforceable {
        "you asked this box for limited network access"
    } else {
        "this box declares egress"
    };
    let refuses = verdict == sandbox::config::Verdict::Deny
        && matches!(cause, Cause::TableNotEffective | Cause::ProbeUnreadable);
    let outcome = if refuses {
        "so it refuses to start the box"
    } else {
        "so the box can still reach the network"
    };
    let enforce = if unenforceable {
        "Enforce it: start the box with --network own_ip, which enforces it now   (on a \
         host address the classifier enforces only a deny-all declaration, so a host \
         that finished its install refuses this box rather than enforce its rules)"
            .to_string()
    } else {
        match cause.install_command() {
            Some(command) => format!(
                "Enforce it: {command}   (or start the box with --network own_ip, which \
                 enforces it now)"
            ),
            None => format!(
                "Enforce it: start the box with --network own_ip, which enforces it now   \
                 ({} can't fix this: {})",
                sandbox::classifier::install_hint(),
                cause.detail()
            ),
        }
    };
    format!("note: {asked}, but this machine can't enforce it yet, {outcome}.\n  {enforce}")
}

/// The advisory a native host-address create owes over `cause`, or `None` when it owes none. Out-of-date box network
/// rules are named for every box, a box that declares nothing included, because their refusals apply to every box. Any
/// other cause is named only for a box that declares egress ([`advisory_text`]), because a box that declared nothing
/// asked for no enforcement.
pub fn create_advisory(cause: Cause, declaration: Option<&boxes::EgressPolicy>) -> Option<String> {
    out_of_date_rules_advisory(cause, verdict_of(declaration))
        .or_else(|| declaration.map(|declaration| advisory_text(cause, declaration)))
}

/// The advisory for a host that decides per box over out-of-date box network rules, or `None` for any other cause.
/// A deny-all box is refused everything but its resolver by the deny chain of any table, so its note names no gap.
fn out_of_date_rules_advisory(cause: Cause, verdict: sandbox::config::Verdict) -> Option<String> {
    let install = sandbox::classifier::install_hint();
    let deny_all = verdict == sandbox::config::Verdict::Deny;
    let situation = match cause {
        Cause::RulesOutOfDate if deny_all => {
            "the box network rules on this machine are out of date".to_string()
        }
        Cause::RulesOutOfDate => {
            "the box network rules on this machine are out of date, so this box \
             can still reach link-local addresses, such as 169.254.169.254, and 100.64.0.0/10"
                .to_string()
        }
        Cause::DnsServersChanged => "the DNS servers in /etc/resolv.conf changed after the box \
             network rules were installed, so the rules admit DNS to the old servers"
            .to_string(),
        _ => return None,
    };
    Some(format!("note: {situation}.\n  Update them: {install}"))
}

/// Whether this host can decide a host-address box's egress verdict per box, and why not when it cannot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    decided: bool,
    cause: Option<Cause>,
    /// The resolver carve-out the native table recorded ([`recorded_carve_out`]), which a native deny-all launch
    /// compares with the live answerer bind ([`stale_carve_out_refusal`]). `None` where none is recorded.
    carve_out: Option<SocketAddrV4>,
}

impl Decision {
    /// A host that decides per box. The probe's refusal, not the marker, is the fact the verdict rests on, because a
    /// reboot empties the refusal and leaves the marker.
    pub fn decided() -> Self {
        Self {
            decided: true,
            cause: None,
            carve_out: None,
        }
    }

    /// A host that decides nothing per box, because `cause`.
    pub fn undecidable(cause: Cause) -> Self {
        Self {
            decided: false,
            cause: Some(cause),
            carve_out: None,
        }
    }

    /// Re-spells [`Cause::ProbeUnreadable`] as [`Cause::DaemonNotPlaced`] for a native daemon outside its leaf, whose
    /// probe child cannot be placed. [`Cause::TableNotEffective`] is kept, because reading it needs a probe child
    /// placed in the deny leaf, which proves the daemon can place a box.
    #[must_use]
    pub fn over_daemon_placement(self, guest: bool, daemon_unplaced: bool) -> Self {
        match self.cause {
            Some(Cause::ProbeUnreadable) if !guest && daemon_unplaced => {
                Self::undecidable(Cause::DaemonNotPlaced)
            }
            _ => self,
        }
    }

    /// This decision with the carve-out the native table recorded.
    #[must_use]
    pub fn with_carve_out(mut self, carve_out: Option<SocketAddrV4>) -> Self {
        self.carve_out = carve_out;
        self
    }

    /// The carve-out the native table recorded, as this decision read it.
    pub fn carve_out(&self) -> Option<SocketAddrV4> {
        self.carve_out
    }

    /// Whether a host-address box here has a verdict of its own.
    pub fn can_decide_per_box(&self) -> bool {
        self.decided
    }

    /// This decision over the box network rules the table carries: a host that decides per box over rules that are
    /// not current keeps deciding, and carries [`Cause::RulesOutOfDate`] or [`Cause::DnsServersChanged`].
    #[must_use]
    pub fn over_installed_rules(mut self, rules: &InstalledRules) -> Self {
        if self.decided {
            self.cause = match rules {
                InstalledRules::OutOfDate { .. } => Some(Cause::RulesOutOfDate),
                InstalledRules::DnsServersChanged { .. } => Some(Cause::DnsServersChanged),
                InstalledRules::Current | InstalledRules::Absent => None,
            };
        }
        self
    }

    /// Why this host cannot decide per box, when it cannot. On a host that decides, why its table lacks the current
    /// box network rules, when it does.
    pub fn cause(&self) -> Option<Cause> {
        self.cause
    }
}

/// The cohort's leaf under `boxes/` whose sockets the table rejects UDP to port 443 from. Must match
/// `QUIC443_BLOCKED_DIR` in `scripts/install-host-classifier.sh`.
pub const QUIC443_BLOCKED_DIR: &str = "quic443-blocked";

/// The table's set of box leaves refused UDP to port 443. Must match `QUIC443_LEAF_SET` in
/// `scripts/install-host-classifier.sh`.
pub const QUIC443_LEAF_SET: &str = "quic443_blocked_leaves";

/// The guest table's set of box leaves that can open a TCP connection to the Box Egress Proxy's address. Must match
/// `PROXY_LANE_SET` in `scripts/install-host-classifier.sh`.
pub const PROXY_LANE_SET: &str = "bep_lane_leaves";

/// The guest table's chain that fences the steering answerer at `address`: `steer_127_53_0_1` for `127.53.0.1`.
/// One chain per answerer, so removing it touches no other rule.
#[must_use]
pub(crate) fn steering_fence_chain(address: Ipv4Addr) -> String {
    let [a, b, c, d] = address.octets();
    format!("steer_{a}_{b}_{c}_{d}")
}

/// The `nft -f` script that fences the steering answerer at `address`:`port` to the box leaf `leaf`, a path below the
/// cgroup2 mount. Sockets in `leaf` may reach it over UDP or TCP. Every other packet to it is counted, logged at a
/// bounded rate and rejected. The chain is flushed before it is filled, so a second fence of one address replaces the
/// first.
#[must_use]
pub(crate) fn render_steering_fence(address: Ipv4Addr, port: u16, leaf: &Path) -> String {
    let chain = steering_fence_chain(address);
    let rel = leaf.to_string_lossy();
    let rel = rel.trim_matches('/');
    let level = rel.split('/').filter(|part| !part.is_empty()).count();
    let to_answerer = format!("ip daddr {address} meta l4proto {{ tcp, udp }} th dport {port}");
    format!(
        "add table inet {TABLE_NAME}\n\
         add chain inet {TABLE_NAME} {chain} {{ type filter hook output priority filter; policy accept; }}\n\
         flush chain inet {TABLE_NAME} {chain}\n\
         add rule inet {TABLE_NAME} {chain} {to_answerer} socket cgroupv2 level {level} \"{rel}\" return\n\
         add rule inet {TABLE_NAME} {chain} {to_answerer} counter limit rate 1/second burst 4 packets \
         log prefix \"minimal-classifier: refused \" level warn\n\
         add rule inet {TABLE_NAME} {chain} {to_answerer} reject with icmpx admin-prohibited\n"
    )
}

/// The `nft -f` script that fences the steering answerer at `address`:`port` to no leaf: every packet to it is
/// rejected. The plan sets it when the answerer binds, until [`render_steering_fence`] replaces it once the box's
/// leaf is known.
#[must_use]
pub(crate) fn render_steering_closed_fence(address: Ipv4Addr, port: u16) -> String {
    let chain = steering_fence_chain(address);
    let to_answerer = format!("ip daddr {address} meta l4proto {{ tcp, udp }} th dport {port}");
    format!(
        "add table inet {TABLE_NAME}\n\
         add chain inet {TABLE_NAME} {chain} {{ type filter hook output priority filter; policy accept; }}\n\
         flush chain inet {TABLE_NAME} {chain}\n\
         add rule inet {TABLE_NAME} {chain} {to_answerer} counter limit rate 1/second burst 4 packets \
         log prefix \"minimal-classifier: refused \" level warn\n\
         add rule inet {TABLE_NAME} {chain} {to_answerer} reject with icmpx admin-prohibited\n"
    )
}

/// Closes the steering answerer at `address`:`port` to every leaf, until [`fence_steering_answerer`] admits the
/// box's own.
pub(crate) async fn close_steering_answerer(
    nft: &Path,
    address: Ipv4Addr,
    port: u16,
) -> std::io::Result<()> {
    run_nft_script(nft, &render_steering_closed_fence(address, port)).await
}

#[must_use]
pub(crate) fn render_steering_unfence(address: Ipv4Addr) -> String {
    let chain = steering_fence_chain(address);
    format!(
        "flush chain inet {TABLE_NAME} {chain}\n\
         delete chain inet {TABLE_NAME} {chain}\n"
    )
}

/// The unified (cgroup2) path in the text of a `/proc/<pid>/cgroup` file,
/// with no leading slash: `minimald.slice/boxes/allow/b1` for the line
/// `0::/minimald.slice/boxes/allow/b1`.
#[must_use]
pub(crate) fn unified_cgroup_path(text: &str) -> Option<PathBuf> {
    text.lines()
        .find_map(|line| line.strip_prefix("0::"))
        .map(|path| PathBuf::from(path.trim().trim_start_matches('/')))
}

/// Whether `rel`, a path below the cgroup2 mount, is a directory under the classifier tree's `boxes` directory.
#[must_use]
pub(crate) fn is_box_leaf(rel: &Path) -> bool {
    let mut parts = rel.components().map(|part| part.as_os_str().to_owned());
    parts.any(|part| part == sandbox::classifier::BOXES_DIR) && parts.next().is_some()
}

/// Whether `rel`, a leaf path that a fence writes into an `nft` script
/// between double quotes, holds only characters that cannot end the quote
/// or the line: ASCII letters, digits, and `.`, `_`, `-`, `@`, `:`, `+`
/// and `/`.
#[must_use]
pub(crate) fn is_safe_leaf_path(rel: &Path) -> bool {
    rel.to_str().is_some_and(|text| {
        !text.is_empty()
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-@:+/".contains(&b))
    })
}

/// How many times a fence reads the box's cgroup, and the wait between reads: the box's first process can join its
/// leaf after the launch hands it to the network.
const STEERING_FENCE_READS: usize = 20;
const STEERING_FENCE_READ_WAIT: Duration = Duration::from_millis(50);

/// The box leaf of the process `pid`, read from `/proc/<pid>/cgroup` until the process is in one, at most
/// `STEERING_FENCE_READS` times.
pub(crate) async fn box_leaf_of(pid: u32) -> std::io::Result<PathBuf> {
    let file = format!("/proc/{pid}/cgroup");
    let mut last = None;
    for _ in 0..STEERING_FENCE_READS {
        let text = tokio::fs::read_to_string(&file).await?;
        match unified_cgroup_path(&text) {
            Some(rel) if is_box_leaf(&rel) => return Ok(rel),
            other => last = other,
        }
        tokio::time::sleep(STEERING_FENCE_READ_WAIT).await;
    }
    Err(std::io::Error::other(format!(
        "process {pid} is not in a box leaf: its cgroup is {}",
        last.map_or_else(|| "unknown".to_string(), |rel| rel.display().to_string())
    )))
}

/// Runs `nft -f -` with `script` on stdin. `nft` is the guest's own in production and a stand-in in a test.
pub(crate) async fn run_nft_script(nft: &Path, script: &str) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt as _;
    let mut child = tokio::process::Command::new(nft)
        .args(["-f", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|error| {
            std::io::Error::new(
                error.kind(),
                format!("cannot run {}: {error}", nft.display()),
            )
        })?;
    // nft may exit before it has read the whole script, so the write ends in EPIPE and nft's stderr is the error to
    // report. Only an nft that exits 0 without reading its whole script is an error of its own.
    let mut unread = false;
    if let Some(mut stdin) = child.stdin.take() {
        match stdin.write_all(script.as_bytes()).await {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => unread = true,
            Err(error) => return Err(error),
        }
    }
    let ran = tokio::time::timeout(TABLE_LIST_DEADLINE, child.wait_with_output())
        .await
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("{} did not finish in time", nft.display()),
            )
        })??;
    if ran.status.success() {
        if unread {
            return Err(std::io::Error::other(format!(
                "{} exited 0 before reading its whole script",
                nft.display()
            )));
        }
        return Ok(());
    }
    Err(std::io::Error::other(format!(
        "{} exited with {}: {}",
        nft.display(),
        ran.status,
        String::from_utf8_lossy(&ran.stderr).trim()
    )))
}

/// Fences the steering answerer at `address`:`port` to the box leaf of the process `pid`, and returns the leaf.
pub(crate) async fn fence_steering_answerer(
    nft: &Path,
    address: Ipv4Addr,
    port: u16,
    pid: u32,
) -> std::io::Result<PathBuf> {
    let leaf = box_leaf_of(pid).await?;
    if !is_safe_leaf_path(&leaf) {
        return Err(std::io::Error::other(format!(
            "process {pid}'s box leaf {:?} holds a character an nft script cannot carry",
            leaf.display().to_string()
        )));
    }
    run_nft_script(nft, &render_steering_fence(address, port, &leaf)).await?;
    tracing::info!(
        leaf = %leaf.display(),
        %address,
        port,
        "fenced a host-address box's steering answerer to the box's own leaf"
    );
    Ok(leaf)
}

/// Removes the fence of the steering answerer at `address`. A refusal is logged, not returned: the answerer is gone
/// by then, and a fence of a gone answerer refuses only packets that nothing answers.
pub(crate) async fn unfence_steering_answerer(nft: &Path, address: Ipv4Addr) {
    if let Err(error) = run_nft_script(nft, &render_steering_unfence(address)).await {
        tracing::debug!(
            %address,
            %error,
            "could not remove the fence of a host-address box's steering answerer"
        );
    }
}

/// The cohort's blocked leaf under the classifier tree `root`: `<root>/boxes/quic443-blocked`.
#[must_use]
pub fn quic443_blocked_leaf(root: &Path) -> PathBuf {
    root.join(sandbox::classifier::BOXES_DIR)
        .join(QUIC443_BLOCKED_DIR)
}

/// Whether a box's resolved `quic443` stance blocks UDP to port 443. `auto`, also the stance of a policy that declares
/// none, resolves on the lane's grants and steering, as the `own_ip` gate in `net::switch` does.
#[must_use]
pub fn resolved_quic443_blocked(policy: &boxes::BoxPolicy) -> bool {
    use boxes::core::bep::{SecretGrant, Steering};
    let (credentialed, steering) =
        policy
            .credentialed_upstream
            .as_ref()
            .map_or((false, Steering::default()), |upstream| {
                (
                    upstream.secrets.values().any(SecretGrant::is_credentialed),
                    upstream.bep.resolved_steering(),
                )
            });
    policy
        .quic443
        .unwrap_or_default()
        .blocks(credentialed, steering)
}

/// The cgroup operations the cohort's stance is enforced with, behind a seam so a test can drive them without a
/// kernel.
pub(crate) trait CgroupMoves {
    fn procs(&self, leaf: &Path) -> std::io::Result<Vec<i32>>;
    /// Moves `pid` into `to` with one write to `to`'s `cgroup.procs`. Inside the delegated slice this needs no
    /// capability.
    fn migrate(&self, pid: i32, to: &Path) -> std::io::Result<()>;
    fn parent(&self, pid: i32) -> Option<i32>;
    /// Adds `leaf` to the table's set of leaves refused UDP to port 443. A socket keeps the cgroup it was created in,
    /// so this refuses a socket that a member opened in its own leaf before the cohort turned blocked. The default
    /// changes no set and fails with [`std::io::ErrorKind::Unsupported`], so a seam that cannot change the set never
    /// counts a leaf as listed. An implementation logs its own refusal.
    fn add_blocked_leaf(&self, leaf: &Path) -> std::io::Result<()> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            format!("{} cannot be added to the blocked set here", leaf.display()),
        ))
    }
    /// Removes `leaf` from that set. The default fails, as [`Self::add_blocked_leaf`] says.
    fn remove_blocked_leaf(&self, leaf: &Path) -> std::io::Result<()> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            format!(
                "{} cannot be removed from the blocked set here",
                leaf.display()
            ),
        ))
    }
    /// Adds `leaf` to the guest table's set of leaves that can connect to the proxy's address ([`PROXY_LANE_SET`]).
    /// The default fails, as [`Self::add_blocked_leaf`] says.
    fn add_lane_leaf(&self, leaf: &Path) -> std::io::Result<()> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            format!("{} cannot be added to the lane set here", leaf.display()),
        ))
    }
    /// Removes `leaf` from that set. The default fails, as [`Self::add_blocked_leaf`] says.
    fn remove_lane_leaf(&self, leaf: &Path) -> std::io::Result<()> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            format!(
                "{} cannot be removed from the lane set here",
                leaf.display()
            ),
        ))
    }
}

/// [`CgroupMoves`] over the kernel: `cgroup.procs` reads and writes, and
/// the `PPid` line of `/proc/<pid>/status`. It changes no set.
pub(crate) struct KernelMoves;

impl CgroupMoves for KernelMoves {
    fn procs(&self, leaf: &Path) -> std::io::Result<Vec<i32>> {
        let text = std::fs::read_to_string(leaf.join(PROCS_FILE))?;
        Ok(text.lines().filter_map(|l| l.trim().parse().ok()).collect())
    }

    fn migrate(&self, pid: i32, to: &Path) -> std::io::Result<()> {
        std::fs::write(to.join(PROCS_FILE), format!("{pid}\n"))
    }

    fn parent(&self, pid: i32) -> Option<i32> {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        status
            .lines()
            .find_map(|l| l.strip_prefix("PPid:"))
            .and_then(|v| v.trim().parse().ok())
    }
}

/// How many passes one move of a box's processes takes at most. A process that forks while the move runs leaves its
/// child behind, so a move reads the source again until it is empty or this bound.
const COHORT_MOVE_PASSES: usize = 8;

/// How far up its parents a process in the blocked leaf is followed to find its box.
const COHORT_OWNER_DEPTH: usize = 64;

/// Why a `host_ip` box's processes could not be placed in the cohort's blocked leaf. The launch fails with it, so a
/// blocked stance never fails open.
#[derive(Debug)]
pub(crate) enum CohortPlaceError {
    /// The cohort blocks, and this host's classifier tree has no blocked leaf.
    NoBlockedLeaf,
    Read {
        leaf: PathBuf,
        error: std::io::Error,
    },
    Migrate {
        pid: i32,
        leaf: PathBuf,
        error: std::io::Error,
    },
    /// The box's own leaf still held processes after every pass.
    StillStarting {
        /// The box's own leaf.
        leaf: PathBuf,
    },
    /// The cohort blocks, and a member's own leaf could not be added to the table's blocked-leaves set. A socket
    /// opened in that leaf before the block would keep sending UDP 443.
    Unlisted {
        leaf: PathBuf,
        error: std::io::Error,
    },
}

impl std::fmt::Display for CohortPlaceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoBlockedLeaf => write!(
                f,
                "this host's classifier tree has no {}/{QUIC443_BLOCKED_DIR} directory",
                sandbox::classifier::BOXES_DIR
            ),
            Self::Read { leaf, error } => {
                write!(
                    f,
                    "cannot read {}: {error}",
                    leaf.join(PROCS_FILE).display()
                )
            }
            Self::Migrate { pid, leaf, error } => {
                write!(
                    f,
                    "cannot move process {pid} into {}: {error}",
                    leaf.display()
                )
            }
            Self::StillStarting { leaf } => write!(
                f,
                "new processes kept starting in {} while they were moved",
                leaf.display()
            ),
            Self::Unlisted { leaf, error } => write!(
                f,
                "cannot add {} to the cgroups that are refused UDP to port 443: {error}",
                leaf.display()
            ),
        }
    }
}

impl std::error::Error for CohortPlaceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Read { error, .. }
            | Self::Migrate { error, .. }
            | Self::Unlisted { error, .. } => Some(error),
            Self::NoBlockedLeaf | Self::StillStarting { .. } => None,
        }
    }
}

/// The `host_ip` cohort's stance on UDP to port 443: blocked when any resident member's resolved `quic443` stance is
/// blocked. The cohort leaves as one address, so the most restrictive member wins. An `own_ip` box never joins it.
///
/// Enforced by membership of the blocked leaf ([`quic443_blocked_leaf`]), which the table rejects UDP to port 443
/// from. While [`Self::blocked`] is true, the processes of every resident member in the `allow` subtree are moved
/// into the blocked leaf, and moved back when the last blocking member leaves. A socket keeps the cgroup it was
/// created in, so each such member's own leaf is also in the table's blocked-leaves set
/// ([`CgroupMoves::add_blocked_leaf`]) while the cohort blocks. A member in the `deny` subtree stays where it is,
/// because its leaf already refuses everything but its resolver. The daemon's one cohort is [`cohort_quic443`].
///
/// The cohort also keeps each member's lane bit: whether it declares a credentialed upstream in effect. The own leaf
/// of each lane member in the `allow` subtree is in [`PROXY_LANE_SET`] while resident, and only a socket created in
/// a leaf of that set can connect to the proxy's address. So a lane member is never moved into the blocked leaf, and
/// its own leaf in the blocked-leaves set refuses its UDP 443.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CohortQuic443 {
    /// Each resident member's resolved stance, by box id: `true` where it blocks UDP to port 443.
    members: std::collections::BTreeMap<String, bool>,
    /// The blocked leaf, once learned. `None` on a host whose tree lacks it: the stance is then logged as not enforced
    /// and nothing moves.
    blocked_leaf: Option<PathBuf>,
    /// The own leaf of each resident member whose processes move, the members in the `allow` subtree.
    homes: std::collections::BTreeMap<String, PathBuf>,
    /// The pids moved into the blocked leaf, by box id. A process in the blocked leaf is sent home to the box whose
    /// moved pid is its own or an ancestor's.
    moved: std::collections::BTreeMap<String, std::collections::BTreeSet<i32>>,
    /// The own leaves in the table's blocked-leaves set, by box id.
    listed: std::collections::BTreeMap<String, PathBuf>,
    /// The resident members that declare a credentialed upstream in effect.
    lanes: std::collections::BTreeSet<String>,
    /// The own leaves in the guest table's lane set, by box id.
    lane_listed: std::collections::BTreeMap<String, PathBuf>,
}

impl CohortQuic443 {
    const fn new() -> Self {
        Self {
            members: std::collections::BTreeMap::new(),
            blocked_leaf: None,
            homes: std::collections::BTreeMap::new(),
            moved: std::collections::BTreeMap::new(),
            listed: std::collections::BTreeMap::new(),
            lanes: std::collections::BTreeSet::new(),
            lane_listed: std::collections::BTreeMap::new(),
        }
    }

    /// The own leaves in the guest table's lane set.
    pub fn lane_leaves(&self) -> impl Iterator<Item = &Path> {
        self.lane_listed.values().map(PathBuf::as_path)
    }

    /// The resident members that declare a lane in effect.
    pub fn lane_members(&self) -> impl Iterator<Item = &str> {
        self.lanes.iter().map(String::as_str)
    }

    /// Brings the guest table's lane set in step with the cohort: the own leaf of every resident lane member in the
    /// `allow` subtree, and no other. Each change logs one info line. A refused remove stays recorded for the next
    /// change, unless the leaf is gone. A refused add is logged and not recorded, so the next change retries it. It
    /// fails closed: the member's connections to the proxy's address stay refused, and its launch goes on.
    fn sync_lane_set(&mut self, moves: &dyn CgroupMoves) {
        let want: std::collections::BTreeMap<String, PathBuf> = self
            .homes
            .iter()
            .filter(|(id, _)| self.lanes.contains(*id))
            .map(|(id, leaf)| (id.clone(), leaf.clone()))
            .collect();
        let stale: Vec<(String, PathBuf)> = self
            .lane_listed
            .iter()
            .filter(|(id, leaf)| want.get(*id) != Some(*leaf))
            .map(|(id, leaf)| (id.clone(), leaf.clone()))
            .collect();
        for (id, leaf) in stale {
            if moves.remove_lane_leaf(&leaf).is_ok() {
                self.lane_listed.remove(&id);
                self.log_lane_change(&id, &leaf, false);
            } else if !leaf.exists() {
                // A gone cgroup's id is never reused, so its element matches no socket.
                self.lane_listed.remove(&id);
            }
        }
        for (id, leaf) in want {
            if self.lane_listed.contains_key(&id) {
                continue;
            }
            match moves.add_lane_leaf(&leaf) {
                Ok(()) => {
                    self.log_lane_change(&id, &leaf, true);
                    self.lane_listed.insert(id, leaf);
                }
                Err(error) => tracing::warn!(
                    box_id = id,
                    leaf = %leaf.display(),
                    %error,
                    "cannot add a host-address box's own leaf to the set that can connect \
                     to the proxy's address; its connections there stay refused until the \
                     next change of the cohort"
                ),
            }
        }
    }

    fn log_lane_change(&self, box_id: &str, leaf: &Path, added: bool) {
        let lane_members: Vec<&str> = self.lane_members().collect();
        if added {
            tracing::info!(
                box_id,
                leaf = %leaf.display(),
                lane_members = ?lane_members,
                "added a host-address box's own leaf to the set that can connect to the proxy's address"
            );
        } else {
            tracing::info!(
                box_id,
                leaf = %leaf.display(),
                lane_members = ?lane_members,
                "removed a host-address box's own leaf from the set that can connect to the proxy's address"
            );
        }
    }

    /// The own leaves in the table's blocked-leaves set.
    pub fn listed_leaves(&self) -> impl Iterator<Item = &Path> {
        self.listed.values().map(PathBuf::as_path)
    }

    /// Brings the table's blocked-leaves set in step with the cohort: the own leaf of every resident member whose
    /// processes move while the cohort blocks, and no leaf while it does not. Each change logs one info line. A refused
    /// remove stays recorded and the next change retries it, unless the leaf is gone. A refused add is not recorded,
    /// so the next change retries it.
    ///
    /// Returns [`CohortPlaceError::Unlisted`] for the first refused add, after every other change was tried. Adds
    /// happen only while the cohort blocks, so the error means a member's own leaf is not refused.
    fn sync_leaf_set(&mut self, moves: &dyn CgroupMoves) -> Result<(), CohortPlaceError> {
        let want = if self.blocked() {
            self.homes.clone()
        } else {
            std::collections::BTreeMap::new()
        };
        let stale: Vec<(String, PathBuf)> = self
            .listed
            .iter()
            .filter(|(id, leaf)| want.get(*id) != Some(*leaf))
            .map(|(id, leaf)| (id.clone(), leaf.clone()))
            .collect();
        for (id, leaf) in stale {
            if moves.remove_blocked_leaf(&leaf).is_ok() {
                self.listed.remove(&id);
                self.log_set_change(&id, &leaf, false);
            } else if !leaf.exists() {
                // The leaf's cgroup is gone. The kernel never gives its id to another cgroup, so its element matches
                // no socket.
                self.listed.remove(&id);
            }
        }
        let mut refused = None;
        for (id, leaf) in want {
            if self.listed.contains_key(&id) {
                continue;
            }
            match moves.add_blocked_leaf(&leaf) {
                Ok(()) => {
                    self.log_set_change(&id, &leaf, true);
                    self.listed.insert(id, leaf);
                }
                Err(error) => {
                    refused.get_or_insert(CohortPlaceError::Unlisted { leaf, error });
                }
            }
        }
        refused.map_or(Ok(()), Err)
    }

    fn log_set_change(&self, box_id: &str, leaf: &Path, added: bool) {
        let blocking: Vec<&str> = self.blocking_members().collect();
        if added {
            tracing::info!(
                box_id,
                leaf = %leaf.display(),
                blocking_members = ?blocking,
                "added a host-address box's own leaf to the set that is refused UDP 443"
            );
        } else {
            tracing::info!(
                box_id,
                leaf = %leaf.display(),
                blocking_members = ?blocking,
                "removed a host-address box's own leaf from the set that is refused UDP 443"
            );
        }
    }

    /// Records `box_id` as resident with its resolved stance, replacing any earlier one.
    pub fn join(&mut self, box_id: &str, blocked: bool) {
        self.members.insert(box_id.to_string(), blocked);
    }

    /// Records that `box_id` left the cohort.
    pub fn leave(&mut self, box_id: &str) {
        self.members.remove(box_id);
        self.lanes.remove(box_id);
    }

    /// Whether any resident member's stance blocks UDP to port 443.
    pub fn blocked(&self) -> bool {
        self.members.values().any(|blocked| *blocked)
    }

    /// The resident members whose stance blocks.
    pub fn blocking_members(&self) -> impl Iterator<Item = &str> {
        self.members
            .iter()
            .filter(|(_, blocked)| **blocked)
            .map(|(id, _)| id.as_str())
    }

    /// Learns the blocked leaf: `leaf` when it is a directory, none when it is not.
    pub fn learn_blocked_leaf(&mut self, leaf: PathBuf) {
        self.blocked_leaf = leaf.is_dir().then_some(leaf);
    }

    /// The blocked leaf this cohort moves its processes into, if learned.
    pub fn blocked_leaf(&self) -> Option<&Path> {
        self.blocked_leaf.as_deref()
    }

    /// The leaf a process injected into `box_id` must join: the blocked leaf while the cohort blocks and the box's
    /// processes move into it, else `None`. A lane member's processes never move.
    #[must_use]
    pub fn injection_leaf(&self, box_id: &str) -> Option<&Path> {
        if self.blocked() && self.homes.contains_key(box_id) && !self.lanes.contains(box_id) {
            self.blocked_leaf.as_deref()
        } else {
            None
        }
    }

    /// Records `pid`, the shim of a process injected into `box_id` while the cohort blocked. The shim joins the blocked
    /// leaf itself, and the record sends it and what it forks home when the block lifts. When the block already
    /// lifted, the shim is sent home now, and the record stays for the next block.
    pub(crate) fn adopt_injected(&mut self, box_id: &str, pid: i32, moves: &dyn CgroupMoves) {
        let Some(home) = self.homes.get(box_id).cloned() else {
            return;
        };
        self.moved
            .entry(box_id.to_string())
            .or_default()
            .insert(pid);
        if self.blocked() {
            return;
        }
        match moves.migrate(pid, &home) {
            Ok(()) => {}
            Err(error) if error.raw_os_error() == Some(libc::ESRCH) => {}
            Err(error) => tracing::warn!(
                box_id,
                pid,
                %error,
                "cannot move a process injected into a host-address box back to its own leaf"
            ),
        }
    }

    #[cfg(test)]
    pub(crate) fn records(&self, box_id: &str, pid: i32) -> bool {
        self.moved
            .get(box_id)
            .is_some_and(|pids| pids.contains(&pid))
    }

    /// [`Self::join`], and the move that keeps the leaves in step: when the cohort turns blocked every member's
    /// processes move into the blocked leaf, when it already was the joining box's do, and when the box was the only
    /// blocker and re-joins with a weaker stance every process in the blocked leaf goes home, as [`Self::depart`]
    /// does. `home` is the box's own leaf when its processes are to move, `None` for a box in the `deny` subtree or
    /// one placed in no leaf.
    ///
    /// Fails with a [`CohortPlaceError`] when a member's processes cannot all be placed in the blocked leaf or a
    /// member's own leaf cannot be added to the blocked-leaves set. The box stays a member, so the caller fails its
    /// launch and calls [`Self::depart`].
    #[cfg(test)]
    pub(crate) fn admit(
        &mut self,
        box_id: &str,
        home: Option<PathBuf>,
        blocked: bool,
        moves: &dyn CgroupMoves,
    ) -> Result<(), CohortPlaceError> {
        self.admit_with_lane(box_id, home, blocked, false, moves)
    }

    /// [`Self::admit`] with the box's lane bit. A lane member's processes stay in its own leaf when the cohort blocks.
    /// A refused add to the lane set is logged and is not an error.
    pub(crate) fn admit_with_lane(
        &mut self,
        box_id: &str,
        home: Option<PathBuf>,
        blocked: bool,
        lane: bool,
        moves: &dyn CgroupMoves,
    ) -> Result<(), CohortPlaceError> {
        let was = self.blocked();
        self.join(box_id, blocked);
        if lane {
            self.lanes.insert(box_id.to_string());
        } else {
            self.lanes.remove(box_id);
        }
        match home {
            Some(home) => {
                self.homes.insert(box_id.to_string(), home);
            }
            None => {
                self.homes.remove(box_id);
            }
        }
        let now = self.blocked();
        if now != was {
            self.log_flip(box_id);
        }
        let listed = self.sync_leaf_set(moves);
        self.sync_lane_set(moves);
        if !now {
            if was {
                self.move_all_home(None, moves);
            }
            return listed;
        }
        if was {
            self.move_in(box_id, moves)?;
            return listed;
        }
        let ids: Vec<String> = self.homes.keys().cloned().collect();
        for id in ids {
            self.move_in(&id, moves)?;
        }
        listed
    }

    /// [`Self::leave`], and the move back: when the last blocking member leaves, every process in the blocked leaf goes
    /// back to its own box's leaf.
    pub(crate) fn depart(&mut self, box_id: &str, moves: &dyn CgroupMoves) {
        if !self.members.contains_key(box_id) {
            return;
        }
        let was = self.blocked();
        self.leave(box_id);
        self.homes.remove(box_id);
        // A stop cannot fail. A refused add here is a leaf whose launch already failed on it, and the helper logged the
        // refusal.
        let _ = self.sync_leaf_set(moves);
        self.sync_lane_set(moves);
        let now = self.blocked();
        if was && !now {
            self.log_flip(box_id);
            self.move_all_home(Some(box_id), moves);
        } else {
            self.moved.remove(box_id);
        }
    }

    fn log_flip(&self, box_id: &str) {
        let blocking: Vec<&str> = self.blocking_members().collect();
        tracing::info!(
            box_id,
            blocked = self.blocked(),
            blocking_members = ?blocking,
            blocked_leaf = ?self.blocked_leaf,
            "the host-address cohort's UDP 443 stance changed"
        );
        if self.blocked() && self.blocked_leaf.is_none() {
            tracing::warn!(
                box_id,
                "the host-address cohort blocks UDP 443 but this host's classifier \
                 tree has no blocked leaf; a launch that needs the leaf fails"
            );
        }
    }

    /// Moves the processes of `box_id`'s own leaf into the blocked leaf, reading the leaf again after each pass because
    /// a process that forks while the move runs leaves its child behind. A box with no own leaf to move from moves
    /// nothing. Fails when there is no blocked leaf, the leaf cannot be read, a live process cannot be moved, or the
    /// leaf is not empty after [`COHORT_MOVE_PASSES`] passes.
    fn move_in(&mut self, box_id: &str, moves: &dyn CgroupMoves) -> Result<(), CohortPlaceError> {
        let Some(home) = self.homes.get(box_id).cloned() else {
            return Ok(());
        };
        // A lane member stays in its own leaf, which the lane set names. Its own leaf in the blocked-leaves set refuses
        // UDP 443.
        if self.lanes.contains(box_id) {
            return Ok(());
        }
        let Some(blocked_leaf) = self.blocked_leaf.clone() else {
            return Err(CohortPlaceError::NoBlockedLeaf);
        };
        let moved = self.moved.entry(box_id.to_string()).or_default();
        let read = |leaf: &Path| {
            moves.procs(leaf).map_err(|error| CohortPlaceError::Read {
                leaf: leaf.to_path_buf(),
                error,
            })
        };
        for _ in 0..COHORT_MOVE_PASSES {
            let pids = read(&home)?;
            if pids.is_empty() {
                return Ok(());
            }
            for pid in pids {
                match moves.migrate(pid, &blocked_leaf) {
                    Ok(()) => {
                        moved.insert(pid);
                    }
                    // Gone between the read and the write: nothing to move.
                    Err(error) if error.raw_os_error() == Some(libc::ESRCH) => {}
                    Err(error) => {
                        return Err(CohortPlaceError::Migrate {
                            pid,
                            leaf: blocked_leaf,
                            error,
                        });
                    }
                }
            }
        }
        if read(&home)?.is_empty() {
            Ok(())
        } else {
            Err(CohortPlaceError::StillStarting { leaf: home })
        }
    }

    /// Sends every process in the blocked leaf back to its own box's leaf, after the block lifted. A process of
    /// `departed`, which left and lifted the block, is ending with its box and stays.
    fn move_all_home(&mut self, departed: Option<&str>, moves: &dyn CgroupMoves) {
        let Some(blocked_leaf) = self.blocked_leaf.clone() else {
            self.moved.clear();
            return;
        };
        for _ in 0..COHORT_MOVE_PASSES {
            let pids = match moves.procs(&blocked_leaf) {
                Ok(pids) => pids,
                Err(error) => {
                    tracing::warn!(
                        leaf = %blocked_leaf.display(),
                        %error,
                        "cannot read the cohort's UDP 443 blocked leaf to move its \
                         processes back to their own leaves"
                    );
                    break;
                }
            };
            let mut any = false;
            for pid in pids {
                let owner = self.owner_of(pid, moves);
                let Some(home) = owner.as_deref().and_then(|id| self.homes.get(id)) else {
                    if owner.is_none() || owner.as_deref() != departed {
                        tracing::warn!(
                            pid,
                            "a process in the cohort's UDP 443 blocked leaf belongs to \
                             no resident host-address box; it stays there"
                        );
                    }
                    continue;
                };
                match moves.migrate(pid, home) {
                    Ok(()) => any = true,
                    Err(error) if error.raw_os_error() == Some(libc::ESRCH) => {}
                    Err(error) => tracing::warn!(
                        pid,
                        %error,
                        "cannot move a host-address box's process back to its own leaf"
                    ),
                }
            }
            if !any {
                break;
            }
        }
        self.moved.clear();
    }

    /// The box whose moved pid is the process or one of its ancestors.
    fn owner_of(&self, pid: i32, moves: &dyn CgroupMoves) -> Option<String> {
        let mut current = pid;
        for _ in 0..COHORT_OWNER_DEPTH {
            if let Some((id, _)) = self.moved.iter().find(|(_, pids)| pids.contains(&current)) {
                return Some(id.clone());
            }
            current = moves.parent(current)?;
            if current <= 1 {
                return None;
            }
        }
        None
    }
}

static COHORT_QUIC443: std::sync::Mutex<CohortQuic443> =
    std::sync::Mutex::new(CohortQuic443::new());

pub(crate) fn cohort_quic443() -> &'static std::sync::Mutex<CohortQuic443> {
    &COHORT_QUIC443
}

/// A `host_ip` box joins `cohort` with its resolved stance ([`CohortQuic443::admit`]). Its processes move when it
/// sits in the `allow` subtree of the classifier tree `root`.
pub(crate) fn cohort_quic443_admit_over(
    cohort: &std::sync::Mutex<CohortQuic443>,
    root: &Path,
    box_id: &str,
    blocked: bool,
    lane: bool,
    moves: &dyn CgroupMoves,
) -> Result<(), CohortPlaceError> {
    let home = sandbox::classifier::box_leaf(root, box_id, Verdict::Allow);
    let home = home.is_dir().then_some(home);
    let mut cohort = cohort
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    cohort.learn_blocked_leaf(quic443_blocked_leaf(root));
    cohort.admit_with_lane(box_id, home, blocked, lane, moves)
}

/// A `host_ip` box leaves `cohort` ([`CohortQuic443::depart`]). A box that never joined changes nothing.
pub(crate) fn cohort_quic443_depart_over(
    cohort: &std::sync::Mutex<CohortQuic443>,
    box_id: &str,
    moves: &dyn CgroupMoves,
) {
    let mut cohort = cohort
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    cohort.depart(box_id, moves);
}

/// A [`CgroupMoves`] over a stand-in tree with the kernel's meaning: a migration takes the pid out of every other
/// cgroup and puts it in the target, and a process forked later lands where its parent is.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct StandinMoves {
    pub(crate) placed: std::sync::Mutex<std::collections::BTreeMap<i32, PathBuf>>,
    pub(crate) parents: std::sync::Mutex<std::collections::BTreeMap<i32, i32>>,
    /// The pids a migration refuses with `EACCES`, as a write to a leaf the daemon was not delegated would.
    pub(crate) refused: std::sync::Mutex<std::collections::BTreeSet<i32>>,
    pub(crate) listed: std::sync::Mutex<std::collections::BTreeSet<PathBuf>>,
    /// The leaves the stand-in helper refuses to add, as a host whose helper is missing would.
    pub(crate) unlistable: std::sync::Mutex<std::collections::BTreeSet<PathBuf>>,
    /// The leaves the stand-in helper refuses to remove, as a transient failure of `sudo` or `nft` would.
    pub(crate) unremovable: std::sync::Mutex<std::collections::BTreeSet<PathBuf>>,
    pub(crate) lane: std::sync::Mutex<std::collections::BTreeSet<PathBuf>>,
}

#[cfg(test)]
impl StandinMoves {
    pub(crate) fn spawn_in(&self, pid: i32, leaf: &Path) {
        self.placed.lock().unwrap().insert(pid, leaf.to_path_buf());
    }

    pub(crate) fn fork(&self, parent: i32, child: i32) {
        let leaf = self.placed.lock().unwrap()[&parent].clone();
        self.placed.lock().unwrap().insert(child, leaf);
        self.parents.lock().unwrap().insert(child, parent);
    }

    pub(crate) fn where_is(&self, pid: i32) -> PathBuf {
        self.placed.lock().unwrap()[&pid].clone()
    }

    pub(crate) fn kill(&self, pid: i32) {
        self.placed.lock().unwrap().remove(&pid);
    }
}

#[cfg(test)]
impl CgroupMoves for StandinMoves {
    fn procs(&self, leaf: &Path) -> std::io::Result<Vec<i32>> {
        Ok(self
            .placed
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, at)| at.as_path() == leaf)
            .map(|(pid, _)| *pid)
            .collect())
    }

    fn migrate(&self, pid: i32, to: &Path) -> std::io::Result<()> {
        if self.refused.lock().unwrap().contains(&pid) {
            return Err(std::io::Error::from_raw_os_error(libc::EACCES));
        }
        match self.placed.lock().unwrap().get_mut(&pid) {
            Some(at) => {
                *at = to.to_path_buf();
                Ok(())
            }
            None => Err(std::io::Error::from_raw_os_error(libc::ESRCH)),
        }
    }

    fn parent(&self, pid: i32) -> Option<i32> {
        self.parents.lock().unwrap().get(&pid).copied()
    }

    fn add_blocked_leaf(&self, leaf: &Path) -> std::io::Result<()> {
        if self.unlistable.lock().unwrap().contains(leaf) {
            return Err(std::io::Error::from_raw_os_error(libc::EACCES));
        }
        self.listed.lock().unwrap().insert(leaf.to_path_buf());
        Ok(())
    }

    fn remove_blocked_leaf(&self, leaf: &Path) -> std::io::Result<()> {
        if self.unremovable.lock().unwrap().contains(leaf) {
            return Err(std::io::Error::from_raw_os_error(libc::EBUSY));
        }
        self.listed.lock().unwrap().remove(leaf);
        Ok(())
    }

    fn add_lane_leaf(&self, leaf: &Path) -> std::io::Result<()> {
        self.lane.lock().unwrap().insert(leaf.to_path_buf());
        Ok(())
    }

    fn remove_lane_leaf(&self, leaf: &Path) -> std::io::Result<()> {
        self.lane.lock().unwrap().remove(leaf);
        Ok(())
    }
}

/// A delegated cgroup is its directory plus these files, the ones the privileged step refuses to run without.
const DELEGATION_FILES: [&str; 3] = ["cgroup.procs", "cgroup.threads", "cgroup.subtree_control"];

/// The loopback families the probe reads the filter over. A family not enabled on this host is not probed, which is
/// why [`Reading::Refused`] carries the families it read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// IPv4 loopback, where a connection the chain rejects with `icmpx admin-prohibited` reads as EHOSTUNREACH.
    V4,
    /// IPv6 loopback, where the same rejection reads as EACCES.
    V6,
}

impl Family {
    pub(crate) const fn loopback(self) -> IpAddr {
        match self {
            Self::V4 => IpAddr::V4(Ipv4Addr::LOCALHOST),
            Self::V6 => IpAddr::V6(Ipv6Addr::LOCALHOST),
        }
    }

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::V4 => "127.0.0.1",
            Self::V6 => "::1",
        }
    }
}

/// The errnos by which a connection refused by the table's deny chain reads on loopback: `reject with icmpx
/// admin-prohibited` surfaces as EHOSTUNREACH over IPv4 and EACCES over IPv6, and EPERM is a security module's refusal
/// of the same connection. ECONNREFUSED (the probe's own listener gone) and ENETUNREACH (a routing answer) are not the
/// table, so a refusal outside this set is never read as `per_box`.
const REJECT_SET: [libc::c_int; 3] = [libc::EHOSTUNREACH, libc::EACCES, libc::EPERM];

/// How long the parent waits for one probe child's report. A child that outlives it reads as [`Observed::TimedOut`],
/// never as a refusal. A refused connect takes about a second: the ICMP reject for the first SYN lands while
/// `connect()` still holds the socket, so the kernel records a soft error and `connect()` fails only at the first SYN
/// retransmit (initial RTO, 1 s). Three seconds outlasts that.
const PROBE_DEADLINE: Duration = Duration::from_secs(3);

/// The transport one probe leg reaches its endpoint with. The reading at daemon start uses the stream leg, which pays
/// the SYN retransmit described at [`PROBE_DEADLINE`] on a refusing table. Per-launch readings use the datagram leg,
/// whose `send()` the filter's drop fails at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Leg {
    Stream,
    Datagram,
}

impl Leg {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Stream => "tcp",
            Self::Datagram => "udp",
        }
    }
}

/// How long a datagram leg whose `send()` the filter refused waits for the rejection's ICMP error to land on its
/// socket. The rejection is made in the same `send()`, so the error is there at once or never. Without it, the leg
/// reports the `send()` errno itself (EPERM, a drop).
const DATAGRAM_ERROR_WAIT_MS: libc::c_int = 50;

/// How long a datagram leg whose `send()` went out waits for an ICMP error before it reads the datagram as admitted.
/// A refusing table fails the `send()` itself, so a healthy per-launch reading never waits this.
const DATAGRAM_SETTLE_MS: libc::c_int = 100;

const PROCS_FILE: &str = "cgroup.procs";

/// What one probe child's connection met, with the errno where one was read. Kept per family so the decision's
/// record names the evidence it rests on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Observed {
    /// `connect()` completed: the filter admitted a connection out of a deny leaf, which a loaded table never does.
    Connected,
    /// `connect()` was refused with this errno.
    Refused(i32),
    /// The child never reported inside the deadline: a hang, read as the least the leg can prove.
    TimedOut,
    /// The child could not be placed in the deny leaf (this errno), so no connection was made.
    Unplaced(i32),
    /// The fork failed, the pipe broke, or the report did not decode.
    Silent,
}

impl Observed {
    pub(crate) fn describe(self) -> String {
        match self {
            Self::Connected => "connected".to_string(),
            Self::Refused(errno) => format!("refused, errno {errno}"),
            Self::TimedOut => "did not report within the deadline".to_string(),
            Self::Unplaced(errno) => format!("was not placed, errno {errno}"),
            Self::Silent => "reported nothing legible".to_string(),
        }
    }
}

/// What the probe read the table's effect as, the fact a `per_box` record rests on. A marker survives a reboot whose
/// reload failed, and the refusal does not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reading {
    /// Every family read was refused with an errno in [`REJECT_SET`]: the table is loaded and its chain is refusing.
    Refused(Vec<(Family, Observed)>),
    /// A family's connection met what a loaded table would not let it meet: it completed, was refused with an errno the
    /// chain never reads as, or never reported in time.
    NotRefused {
        because: String,
        families: Vec<(Family, Observed)>,
    },
    /// The table's effect could not be read: the daemon's own control connection failed, or no probe child could be
    /// placed. Unknown is not a verdict.
    Inconclusive {
        /// What failed, in the failing call's own words.
        because: String,
    },
}

impl Reading {
    /// The reading a set of per-family legs settles, pure over its input. One family that connected, timed out, or was
    /// refused outside [`REJECT_SET`] settles it as [`Reading::NotRefused`], because a bypass on any family is a full
    /// bypass. A family whose leg could not be read (unplaced or silent) leaves the effect unseen on it, so without
    /// positive evidence the reading is [`Reading::Inconclusive`]. Only when every family read was refused the table's
    /// own way is it [`Reading::Refused`].
    pub(crate) fn of(observations: &[(Family, Observed)]) -> Self {
        if let Some((family, observed)) = observations.iter().find(|(_, observed)| {
            matches!(observed, Observed::Connected | Observed::TimedOut)
                || matches!(observed, Observed::Refused(errno) if !REJECT_SET.contains(errno))
        }) {
            return Self::NotRefused {
                because: format!("{} {}", family.name(), observed.describe()),
                families: observations.to_vec(),
            };
        }
        if let Some((family, observed)) = observations
            .iter()
            .find(|(_, observed)| matches!(observed, Observed::Unplaced(_) | Observed::Silent))
        {
            return Self::Inconclusive {
                because: format!("the leg on {} {}", family.name(), observed.describe()),
            };
        }
        if observations.is_empty() {
            return Self::Inconclusive {
                because: "no loopback family could be probed on this host".to_string(),
            };
        }
        Self::Refused(observations.to_vec())
    }

    /// Every leg the probe ran, with what each met. An inconclusive reading names none. No production surface reads a
    /// leg on its own.
    pub fn legs(&self) -> Vec<(Family, Observed)> {
        match self {
            Self::Refused(legs) | Self::NotRefused { families: legs, .. } => legs.clone(),
            Self::Inconclusive { .. } => Vec::new(),
        }
    }

    /// The probe's one-line record of every family read and what its leg met, errno included.
    pub fn record(&self) -> String {
        match self {
            Self::Refused(families) => format!(
                "the table refused the probe out of a deny leaf on every family read ({})",
                Self::leg_names(families)
            ),
            Self::NotRefused { because, families } => format!(
                "the table did not refuse the probe: {because} ({})",
                Self::leg_names(families)
            ),
            Self::Inconclusive { because } => {
                format!("the table's effect could not be read: {because}")
            }
        }
    }

    fn leg_names(families: &[(Family, Observed)]) -> String {
        families
            .iter()
            .map(|(family, observed)| format!("{} {}", family.name(), observed.describe()))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// The probe: reads the filter's effect the way a deny-all box's connections meet it. A short-lived child placed in a
/// deny-subtree leaf of the daemon's delegated tree connects to the loopback listener the daemon holds at each
/// `endpoints` entry.
///
/// The control leg runs first: the daemon connects to each listener from its own cgroup, because a listener the
/// daemon cannot reach says nothing about the filter. A control failure makes the reading inconclusive before any
/// child is forked.
///
/// Each family then gets one child, which places itself in the probe's throwaway leaf, connects once, reports both
/// errnos over a pipe and exits. The parent waits inside [`PROBE_DEADLINE`]. The probe needs no capability beyond that
/// and writes nothing outside the leaf it names after itself and removes.
///
/// `leg` names the transport. A datagram endpoint is a socket the caller holds bound for the whole reading, so it
/// cannot be gone the way a listener can, and no control connect runs for it.
pub(crate) fn probe_effect(root: &Path, endpoints: &[(Family, SocketAddr)], leg: Leg) -> Reading {
    let control = if leg == Leg::Stream { endpoints } else { &[] };
    for (family, addr) in control {
        if let Err(cause) = TcpStream::connect(addr) {
            return Reading::Inconclusive {
                because: format!(
                    "the daemon's own connect to its probe listener on {} failed: {cause}",
                    family.name()
                ),
            };
        }
    }
    let leaf = probe_leaf(root);
    // The leaf is named by the daemon's pid, so two concurrent probes in one daemon would share it: the second would
    // remove the first's leaf or meet `EEXIST` and read as unreadable. The lock guards no data, so a poisoned one is as
    // good as a clean one.
    let _held = PROBE_LEAF_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // A probe that died before its own cleanup leaves its leaf behind, so this probe removes it. The file goes first:
    // over a stand-in tree it is the modeled `cgroup.procs` a previous probe made, while a kernel-owned one refuses
    // removal.
    let _ = std::fs::remove_file(leaf.join(PROCS_FILE));
    let _ = std::fs::remove_dir(&leaf);
    if let Err(cause) = std::fs::create_dir(&leaf) {
        return Reading::Inconclusive {
            because: format!("making the probe's deny leaf: {cause}"),
        };
    }
    // The kernel makes `cgroup.procs` at mkdir and removes it with the cgroup. A stand-in tree has no file for the
    // child to write its pid into, so the probe makes one in its own throwaway leaf and removes it below.
    let procs = leaf.join(PROCS_FILE);
    let made_procs = !procs.exists() && std::fs::write(&procs, b"").is_ok();
    let observations = endpoints
        .iter()
        .map(|(family, addr)| probe_family(&procs, *family, addr, leg))
        .collect::<Vec<_>>();
    // The throwaway leaf is owed its removal even when a leg read nothing.
    if made_procs {
        let _ = std::fs::remove_file(&procs);
    }
    let _ = std::fs::remove_dir(&leaf);
    Reading::of(&observations)
}

/// Serializes the probes of one daemon over their one pid-named leaf.
static PROBE_LEAF_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The probe's throwaway leaf in the deny subtree the refusing rule matches: `<root>/boxes/deny/filter-probe-<pid>`,
/// named by this daemon's pid so two daemons probing one tree never share one.
fn probe_leaf(root: &Path) -> PathBuf {
    sandbox::classifier::box_leaf(
        root,
        &format!("filter-probe-{}", std::process::id()),
        Verdict::Deny,
    )
}

/// One probe leg: forks a child, waits inside [`PROBE_DEADLINE`] for its report, and returns what the child's connect
/// met. A child that has not reported at the deadline is killed and reaped.
fn probe_family(procs: &Path, family: Family, addr: &SocketAddr, leg: Leg) -> (Family, Observed) {
    // Everything the child needs is prepared before the fork, the only place allocation still may run: after the
    // fork the child touches nothing but raw syscalls.
    let c_procs = match std::ffi::CString::new(procs.as_os_str().as_encoded_bytes()) {
        Ok(c_procs) => c_procs,
        Err(_) => return (family, Observed::Unplaced(libc::EINVAL)),
    };
    let port = addr.port();
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: `pipe2(2)` writes two descriptors into `fds` and touches
    // nothing else.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return (family, Observed::Silent);
    }
    // SAFETY: `fork(2)` runs in this (possibly multithreaded) process, and
    // the child runs only async-signal-safe calls between the fork and its
    // `_exit` — open, write, close, getpid, socket, connect, send, poll,
    // getsockopt — so no
    // allocator or lock can be held across the fork by the child itself,
    // in kind with the pre-exec closure this probe models.
    let pid = unsafe { libc::fork() };
    if pid == -1 {
        // SAFETY: both descriptors were made above and none crossed a fork.
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
        return (family, Observed::Silent);
    }
    if pid == 0 {
        // SAFETY: the read end belongs to the parent; the write end is the
        // child's whole report channel, and `probe_child` never returns.
        unsafe {
            libc::close(fds[0]);
            probe_child(c_procs.as_ptr(), family, port, leg, fds[1]);
        }
    }
    // SAFETY: the write end is the child's, closed here so the read below
    // can see the report's end.
    unsafe { libc::close(fds[1]) };
    let observed = wait_for_report(fds[0], pid);
    // SAFETY: the read end, which this half owns.
    unsafe { libc::close(fds[0]) };
    (family, observed)
}

/// The parent's half of one leg: polls the child's pipe inside [`PROBE_DEADLINE`], reads and reaps the child when it
/// reports, kills and reaps it when it does not. The report is the placement's errno then the connect's, each 0 for
/// success. `fd` is the read end this half owns and `pid` the unreaped child holding its write end.
fn wait_for_report(fd: libc::c_int, pid: libc::pid_t) -> Observed {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `poll(2)` writes into `pfd` and reads `fd`, both this half's.
    let ready = unsafe { libc::poll(&mut pfd, 1, PROBE_DEADLINE.as_millis() as libc::c_int) };
    if ready <= 0 {
        // A timeout and an unreadable pipe are both a leg that read nothing, never a refusal.
        // SAFETY: `kill(2)` and `waitpid(2)` address the child this leg
        // forked, which is reaped either way.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            libc::waitpid(pid, std::ptr::null_mut(), 0);
        }
        return if ready == 0 {
            Observed::TimedOut
        } else {
            Observed::Silent
        };
    }
    let mut report = [0 as libc::c_int; 2];
    // SAFETY: `read(2)` writes into `report` from the pipe `fd` reads.
    let read = unsafe { libc::read(fd, report.as_mut_ptr().cast(), 8) };
    // SAFETY: reaping the child this leg forked, which has exited by the
    // report it just wrote.
    unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
    if read != 8 {
        return Observed::Silent;
    }
    let [placement, connect] = report;
    if placement != 0 {
        return Observed::Unplaced(placement);
    }
    if connect == 0 {
        return Observed::Connected;
    }
    Observed::Refused(connect)
}

/// The probe child's half, raw syscalls only: it runs between a `fork` and its `_exit`, where only
/// async-signal-safe calls belong. It writes its own pid into the probe leaf's `cgroup.procs`, connects once to the
/// family's loopback listener, rebuilding the address from the family and the port, then reports the placement's
/// errno and the connect's over the pipe and exits either way.
///
/// # Safety
///
/// `c_procs` is a live C string and `report` the write end of a pipe the
/// parent is polling; the function never returns.
unsafe fn probe_child(
    c_procs: *const libc::c_char,
    family: Family,
    port: u16,
    leg: Leg,
    report: libc::c_int,
) -> ! {
    // SAFETY: `open(2)` reads `c_procs`; the flags are the append the
    // migration primitive uses — no `O_CREAT`, because a missing
    // `cgroup.procs` is a missing leaf and is reported, not made — and
    // `O_CLOEXEC` keeps the descriptor from crossing an exec this child
    // never reaches anyway.
    let procs = unsafe { libc::open(c_procs, libc::O_WRONLY | libc::O_APPEND | libc::O_CLOEXEC) };
    if procs == -1 {
        // `Error::last_os_error` wraps this thread's errno without allocating, so the child may call it.
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(1);
        tell(report, errno, 0);
        // SAFETY: `_exit(2)` never returns, so the child ends here.
        unsafe { libc::_exit(1) };
    }
    if !write_own_pid(procs) {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(1);
        // SAFETY: the descriptor just opened, closed on the failing path.
        unsafe { libc::close(procs) };
        tell(report, errno, 0);
        // SAFETY: the child ends here.
        unsafe { libc::_exit(1) };
    }
    // SAFETY: the migration's file, done with.
    unsafe { libc::close(procs) };
    let domain = match family {
        Family::V4 => libc::AF_INET,
        Family::V6 => libc::AF_INET6,
    };
    let kind = match leg {
        Leg::Stream => libc::SOCK_STREAM,
        Leg::Datagram => libc::SOCK_DGRAM,
    };
    // SAFETY: `socket(2)` makes the one descriptor this child connects with.
    let socket = unsafe { libc::socket(domain, kind | libc::SOCK_CLOEXEC, 0) };
    if socket == -1 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(1);
        tell(report, 0, errno);
        // SAFETY: the child ends here.
        unsafe { libc::_exit(1) };
    }
    let connected = match family {
        Family::V4 => {
            // SAFETY: `sockaddr_in` is a C struct of integers and padding;
            // zeroed is its init, and every field that matters is set below.
            let mut to: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            to.sin_family = libc::AF_INET as libc::sa_family_t;
            to.sin_port = port.to_be();
            // `s_addr` is in network order. `INADDR_LOOPBACK` (`0x7f000001`) written into it as-is on a
            // little-endian host is 1.0.0.127, an address nothing listens on, and the leg reads as a timeout.
            // Building it from the address type's octets avoids that.
            to.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(Ipv4Addr::LOCALHOST.octets()),
            };
            // SAFETY: `connect(2)` reads the `sockaddr_in` filled in above.
            unsafe {
                libc::connect(
                    socket,
                    (&raw const to).cast(),
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
        }
        Family::V6 => {
            // SAFETY: `sockaddr_in6` is a C struct of integers and padding;
            // zeroed is its init, and every field that matters is set below.
            let mut to: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            to.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            to.sin6_port = port.to_be();
            to.sin6_addr = libc::in6_addr {
                s6_addr: Ipv6Addr::LOCALHOST.octets(),
            };
            // SAFETY: `connect(2)` reads the `sockaddr_in6` filled in above.
            unsafe {
                libc::connect(
                    socket,
                    (&raw const to).cast(),
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        }
    };
    let errno = if connected == 0 {
        match leg {
            Leg::Stream => 0,
            Leg::Datagram => datagram_outcome(socket),
        }
    } else {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(1)
    };
    // SAFETY: the one descriptor this child made, done with either way.
    unsafe { libc::close(socket) };
    tell(report, 0, errno);
    // SAFETY: the child ends here.
    unsafe { libc::_exit(0) };
}

/// The datagram leg's outcome on its connected UDP socket, raw syscalls only: 0 when the datagram went out and no
/// error came back, else the errno that met it. A refusing table fails the `send()` itself (its drop reads as EPERM)
/// and answers with an ICMP error the socket holds as its pending error: EHOSTUNREACH over IPv4 and EACCES over IPv6,
/// the stream leg's own errnos. The pending error wins when it lands, so both legs report one errno for one refusal.
/// A datagram that went out waits [`DATAGRAM_SETTLE_MS`] for an error, so a gone socket reads as ECONNREFUSED, as a
/// stream leg to a dead listener does.
fn datagram_outcome(socket: libc::c_int) -> libc::c_int {
    let byte = [0u8; 1];
    // SAFETY: `send(2)` reads the one byte above on the descriptor this
    // child owns; MSG_NOSIGNAL keeps a failure from raising a signal.
    let sent = unsafe { libc::send(socket, byte.as_ptr().cast(), 1, libc::MSG_NOSIGNAL) };
    let send_errno = if sent < 0 {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(1)
    } else {
        0
    };
    let wait = if send_errno == 0 {
        DATAGRAM_SETTLE_MS
    } else {
        DATAGRAM_ERROR_WAIT_MS
    };
    // `poll(2)` always reports POLLERR, so no event is asked for: the wait
    // ends at the first pending error or at the bound.
    let mut pfd = libc::pollfd {
        fd: socket,
        events: 0,
        revents: 0,
    };
    // SAFETY: `poll(2)` writes into `pfd` and reads the child's own socket.
    unsafe { libc::poll(&mut pfd, 1, wait) };
    let mut pending: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `getsockopt(2)` writes one int and its length into the two
    // locals above, which outlive the call.
    let read = unsafe {
        libc::getsockopt(
            socket,
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            (&raw mut pending).cast(),
            &raw mut len,
        )
    };
    if read == 0 && pending != 0 {
        pending
    } else {
        send_errno
    }
}

/// Writes this process's own pid, decimal and newline-terminated, to the open file `fd` with raw writes. `format!`
/// allocates and cannot run here, so the digits are placed by hand, and a pid is at most seven decimal digits on any
/// Linux, so the newline never runs out of room.
fn write_own_pid(fd: libc::c_int) -> bool {
    let mut text = [0u8; 8];
    // SAFETY: `getpid(2)` cannot fail.
    let mut pid = unsafe { libc::getpid() };
    let mut at = text.len() - 1;
    text[at] = b'\n';
    loop {
        at -= 1;
        text[at] = b'0' + (pid % 10) as u8;
        pid /= 10;
        if pid == 0 {
            break;
        }
    }
    write_all(fd, &text[at..])
}

/// One raw write of exactly `bytes`, retrying short writes and interruptions. `false` when the write failed for any
/// other reason.
fn write_all(fd: libc::c_int, bytes: &[u8]) -> bool {
    let mut done = 0;
    while done < bytes.len() {
        // SAFETY: `write(2)` reads `bytes[done..]`, which outlives the call.
        let n = unsafe { libc::write(fd, bytes[done..].as_ptr().cast(), bytes.len() - done) };
        if n > 0 {
            done += n as usize;
        } else if n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        } else {
            return false;
        }
    }
    true
}

/// The child's whole report over the pipe `fd`: two native-endian words, the placement's errno then the connect's. A
/// parent that has gone first loses the report with the pipe, and the child never waits on it.
fn tell(fd: libc::c_int, placement: libc::c_int, connect: libc::c_int) {
    let words = [placement, connect];
    // SAFETY: the two words are read as the eight bytes they are.
    let bytes = unsafe { std::slice::from_raw_parts(words.as_ptr().cast::<u8>(), words.len() * 4) };
    write_all(fd, bytes);
}

/// Binds one family's probe listener on an ephemeral loopback port, retrying if the kernel hands out the answerer's
/// own. The deny chain admits that destination, so a probe connection landed there would be admitted by a working
/// table and read as the table being absent.
fn bind_probe_listener(family: Family) -> std::io::Result<TcpListener> {
    for _ in 0..4 {
        let listener = TcpListener::bind(SocketAddr::new(family.loopback(), 0))?;
        if listener.local_addr()?.port() != crate::net::answerer::ANSWERER_PORT {
            return Ok(listener);
        }
    }
    Err(std::io::Error::other(
        "the probe's port choice collided with the answerer's",
    ))
}

/// The datagram twin of [`bind_probe_listener`], with the same retry off the answerer's port: the carve-out admits
/// UDP to it.
fn bind_datagram_endpoint(family: Family) -> std::io::Result<UdpSocket> {
    for _ in 0..4 {
        let socket = UdpSocket::bind(SocketAddr::new(family.loopback(), 0))?;
        if socket.local_addr()?.port() != crate::net::answerer::ANSWERER_PORT {
            return Ok(socket);
        }
    }
    Err(std::io::Error::other(
        "the probe's port choice collided with the answerer's",
    ))
}

/// The datagram leg's endpoints, one per family this host's loopback can carry, tolerating a host without IPv6
/// loopback as [`bind_probe_listeners`] does.
fn bind_datagram_endpoints() -> std::io::Result<Vec<(Family, UdpSocket)>> {
    let mut sockets = Vec::new();
    for family in [Family::V4, Family::V6] {
        match bind_datagram_endpoint(family) {
            Ok(socket) => sockets.push((family, socket)),
            Err(cause)
                if family == Family::V6
                    && matches!(
                        cause.raw_os_error(),
                        Some(libc::EAFNOSUPPORT) | Some(libc::EADDRNOTAVAIL)
                    ) => {}
            Err(cause) => return Err(cause),
        }
    }
    Ok(sockets)
}

fn bind_probe_listeners() -> std::io::Result<Vec<(Family, TcpListener)>> {
    let mut listeners = Vec::new();
    for family in [Family::V4, Family::V6] {
        match bind_probe_listener(family) {
            Ok(listener) => listeners.push((family, listener)),
            // A bind that fails for want of the family itself (no IPv6 loopback) is one family fewer to read, not an
            // error: a host without the family cannot bypass through it, and the reading names the families it read.
            Err(cause)
                if family == Family::V6
                    && matches!(
                        cause.raw_os_error(),
                        Some(libc::EAFNOSUPPORT) | Some(libc::EADDRNOTAVAIL)
                    ) => {}
            Err(cause) => return Err(cause),
        }
    }
    Ok(listeners)
}

/// The guest's copy of the installer, an `include_str!` of the file the native lane runs. The script is the one
/// authority for the tree and the table, and the guest's load runs its render half only.
const INSTALLER_SCRIPT: &str = include_str!("../../../../scripts/install-host-classifier.sh");

/// Absolute paths of the guest's `nft` and `bash`: the render and the load run with the environment cleared, so
/// neither may depend on a `PATH`.
pub const GUEST_NFT: &str = "/usr/sbin/nft";
pub const GUEST_BASH: &str = "/bin/bash";

/// The table both lanes load, and the chain a deny-all box's verdict rides on: `nft list` must show both behind the
/// marker for a guest's decision to rest on more than the marker's existence.
pub(crate) const TABLE_NAME: &str = "minimal_class";
const DENY_OUT_CHAIN: &str = "chain deny_out";

/// The ct-mark bits the guest's boot classifies with, the step's default: a guest's kernel has no other ruleset whose
/// bits could conflict.
pub const GUEST_CT_MARK_MASK: u32 = 0x3000_0000;

/// The installer's rehearsal seam, honoured only where a caller names a stand-in mount table. The production call
/// passes `None`, and the guest then reads the mount table its own kernel wrote.
const REHEARSAL_MOUNTINFO_ENV: &str = "MINIMAL_OVERRIDE_CGROUP_MOUNTINFO";

/// What the guest's boot hands the installer's render. On a guest the two source identities are both the guest's own
/// address, and the render is told so rather than left to assume.
pub struct GuestRender<'a> {
    /// The tree root this daemon laid out (`sandbox`'s `classifier::TREE_ROOT`), under the cgroup2 its boot mounted.
    pub tree_root: &'a Path,
    /// The loopback answerer the deny subtree's DNS-port lookups are dstnat'd onto. It refuses every name outside the
    /// box zone and forwards the zone's A questions to the switch gateway alone.
    pub answerer_address: Ipv4Addr,
    /// The answerer's own port, free inside a guest where the in-VM daemon starts no box-zone answerer.
    pub answerer_port: u16,
    /// What the boxes cohort leaves as, and what everything else in the
    /// slice leaves as.
    pub cohort_address: IpAddr,
    pub node_plane_address: IpAddr,
    /// The ct-mark bits the table classifies with.
    pub ct_mark_mask: u32,
    /// The Box Egress Proxy's listener. The table refuses a new TCP connection from the boxes subtree to its address,
    /// at its port or at 443, unless the socket's own leaf is in [`PROXY_LANE_SET`].
    pub proxy_listener: std::net::SocketAddrV4,
    /// A stand-in mount table, tests only.
    pub mountinfo_override: Option<&'a Path>,
}

/// How long one of the guest's own runs (the render under `bash`, the check and the load under `nft`) may run before
/// the boot stops waiting. These run in pid 1 before READY, where a child that never returns would keep the daemon
/// from ever serving, so past the bound the child is killed and the half it was running fails as its own
/// `GuestLoadFailure`.
const GUEST_CHILD_DEADLINE: Duration = Duration::from_secs(30);

/// How long the per-launch recheck gives `nft list` to read the table back
/// before the table reads as gone.
const TABLE_LIST_DEADLINE: Duration = Duration::from_secs(5);

/// The line the guest's render logs with the listener's address beside it.
pub const GUEST_RESOLVER_CARVE_OUT_LINE: &str = "deny-all host-address box on VM host: resolver \
     carve-out is the guest's own DNS listener, which refuses names outside the zone";

/// Feeds one of the guest's own runs the bytes it reads on stdin, then waits for it, both inside the bound. The feed
/// is part of the run, because a child that never reads would hold the write, so the bytes go in from a thread beside
/// the wait and the kill that ends an overrun closes the pipe under it.
fn run_guest_child_bounded(
    mut child: std::process::Child,
    program: &Path,
    feeds: &[u8],
    bound: Duration,
) -> Result<std::process::Output, String> {
    use std::io::Write as _;

    let stdin = child.stdin.take();
    std::thread::scope(|run| {
        if let Some(mut stdin) = stdin {
            run.spawn(move || {
                if let Err(cause) = stdin.write_all(feeds) {
                    tracing::debug!(
                        "{} stopped reading what it was fed: {cause}",
                        program.display()
                    );
                }
            });
        }
        wait_for_child_bounded(child, program, bound)
    })
}

/// Waits for one of the guest's own runs and reads it back, for as long as `bound` gives it. Past the bound the child
/// is killed and reaped, because pid 1 has nobody else to collect it, and the run fails as its own error naming the
/// program and the bound. The bound covers the child the boot spawned, not anything that child backgrounded: no
/// process group is set, so a process a script left behind keeps its pipes open past the kill.
fn wait_for_child_bounded(
    mut child: std::process::Child,
    program: &Path,
    bound: Duration,
) -> Result<std::process::Output, String> {
    use std::io::Read as _;

    // Poll, never block: a blocking wait cannot be taken back, and the
    // bound is only as good as the wait's own way to see the clock.
    const POLL: Duration = Duration::from_millis(10);
    let deadline = std::time::Instant::now() + bound;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(cause) => return Err(format!("waiting on {}: {cause}", program.display())),
        }
        if std::time::Instant::now() < deadline {
            std::thread::sleep(POLL);
            continue;
        }
        // The bound is spent. Kill and reap the child so pid 1 does not carry a zombie, and fail the run: no load
        // happened, so nothing may be marked present behind it.
        if let Err(cause) = child.kill() {
            return Err(format!("killing {}: {cause}", program.display()));
        }
        if let Err(cause) = child.wait() {
            return Err(format!("waiting on {}: {cause}", program.display()));
        }
        return Err(format!(
            "{} was still running after {bound:?}: the guest's \
             boot does not wait longer than that in pid 1 before READY",
            program.display(),
        ));
    };
    let mut stdout = Vec::new();
    if let Some(mut pipe) = child.stdout.take() {
        pipe.read_to_end(&mut stdout)
            .map_err(|cause| format!("reading {}'s output: {cause}", program.display()))?;
    }
    let mut stderr = Vec::new();
    if let Some(mut pipe) = child.stderr.take() {
        pipe.read_to_end(&mut stderr)
            .map_err(|cause| format!("reading {}'s error output: {cause}", program.display()))?;
    }
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

/// The guest's rendered table: the installer is fed to `bash` on stdin and told everything as argv (`bash -s --`)
/// with the environment cleared, so no `BASH_ENV`, `ENV` or inherited `PATH` can tell bash what else to read and no
/// parameter is interpolated into script text. `--print-ruleset` prints the transaction an install would hand
/// `nft -f`. The run is held to [`GUEST_CHILD_DEADLINE`].
pub fn render_guest_ruleset(bash: &Path, params: &GuestRender<'_>) -> Result<Vec<u8>, String> {
    render_guest_ruleset_over(bash, params, GUEST_CHILD_DEADLINE)
}

/// [`render_guest_ruleset`] with the caller's bound, so a test can use one small enough to outrun.
pub fn render_guest_ruleset_over(
    bash: &Path,
    params: &GuestRender<'_>,
    bound: Duration,
) -> Result<Vec<u8>, String> {
    use std::process::{Command, Stdio};

    let mut installer = Command::new(bash);
    installer
        .arg("-s")
        // Ends bash's own option parsing, so the first argument after it is
        // the script's first flag and never an option bash re-reads.
        .arg("--")
        .arg("--print-ruleset")
        .arg("--root")
        .arg(params.tree_root)
        .arg("--answerer-address")
        .arg(params.answerer_address.to_string())
        .arg("--answerer-port")
        .arg(params.answerer_port.to_string())
        .arg("--cohort-address")
        .arg(params.cohort_address.to_string())
        .arg("--node-plane-address")
        .arg(params.node_plane_address.to_string())
        .arg("--ct-mark-mask")
        .arg(format!("0x{:08x}", params.ct_mark_mask))
        // The guest's one address carries both the boxes cohort and the
        // daemon's own traffic, so the VM host's gate reads the sender's
        // cgroup from this DSCP mark instead of from the source address.
        .arg("--cohort-dscp")
        .arg(boxes::core::egress::BOX_COHORT_DSCP.to_string())
        // Only a box whose own leaf is in the lane set can open a connection to the proxy's address, so a host-address
        // box with no credentialed upstream is refused there inside the VM.
        .arg("--proxy-lane")
        .arg(params.proxy_listener.to_string())
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(mountinfo) = params.mountinfo_override {
        installer.env(REHEARSAL_MOUNTINFO_ENV, mountinfo);
    }
    tracing::info!(
        answerer = %params.answerer_address,
        port = params.answerer_port,
        "{GUEST_RESOLVER_CARVE_OUT_LINE}"
    );
    let child = installer
        .spawn()
        .map_err(|cause| format!("spawning {}: {cause}", bash.display()))?;
    let printed = run_guest_child_bounded(child, bash, INSTALLER_SCRIPT.as_bytes(), bound)?;
    if !printed.status.success() {
        return Err(String::from_utf8_lossy(&printed.stderr).trim().to_string());
    }
    Ok(printed.stdout)
}

/// What the guest's load left behind: the digest of the exact bytes handed to `nft`, over which no later render is
/// taken.
#[derive(Debug)]
pub struct GuestLoad {
    pub digest: String,
}

/// Which half of the guest's own load failed, with the run's own words: the render, the check, the load or the
/// marker. The guest's decision stays `GuestTableNotLoaded` for every one of them.
#[derive(Debug)]
pub enum GuestLoadFailure {
    Render(String),
    Check(String),
    Load(String),
    Marker(String),
}

/// The guest's own boot load: renders the installer's table for the tree this daemon mounted, checks it with
/// `nft -c -f -`, loads it with `nft -f -`, and only then writes the presence marker. The check and the load take one
/// render's bytes, never a re-render, and the logged digest covers exactly those bytes. A failure at any point
/// writes no marker, so the decision reports the guest as unable to decide per box until a boot succeeds. Every run
/// is held to [`GUEST_CHILD_DEADLINE`].
pub fn load_guest_table(
    bash: &Path,
    nft: &Path,
    params: &GuestRender<'_>,
) -> Result<GuestLoad, GuestLoadFailure> {
    load_guest_table_over(bash, nft, params, GUEST_CHILD_DEADLINE)
}

/// [`load_guest_table`] with the caller's bound, so a test can use one small enough to outrun.
pub fn load_guest_table_over(
    bash: &Path,
    nft: &Path,
    params: &GuestRender<'_>,
    bound: Duration,
) -> Result<GuestLoad, GuestLoadFailure> {
    // Clear the marker first: a marker or stale mask record that cannot come away stops the load before it touches
    // the table, so nothing vouches for a table this boot did not render. The boot's caller drops this function's
    // Result, so the log is the one place a boot that never loaded a table says why, and every failing half logs at
    // error level.
    if let Err(cause) = clear_marker_records(params.tree_root) {
        tracing::error!(
            error = %cause,
            "the guest's stale presence marker could not be cleared: no render, \
             check, or load ran, so minimald reports no per-box verdict until \
             a boot succeeds"
        );
        return Err(GuestLoadFailure::Marker(cause));
    }
    // The table keys one rule on the cohort's blocked leaf, and nft resolves a cgroup path when it loads, so the leaf
    // must stand before the check. A leaf this cannot make is left for the check to name.
    let boxes = params.tree_root.join(sandbox::classifier::BOXES_DIR);
    if boxes.is_dir()
        && let Err(error) = std::fs::create_dir(quic443_blocked_leaf(params.tree_root))
        && error.kind() != std::io::ErrorKind::AlreadyExists
    {
        tracing::warn!(
            %error,
            "the guest could not make the host-address cohort's UDP 443 blocked leaf"
        );
    }
    let ruleset = match render_guest_ruleset_over(bash, params, bound) {
        Ok(ruleset) => ruleset,
        Err(cause) => {
            tracing::error!(
                error = %cause,
                "the guest's classifier table could not be rendered: no check or \
                 load ran and no marker was written, so minimald reports no \
                 per-box verdict until a boot succeeds"
            );
            return Err(GuestLoadFailure::Render(cause));
        }
    };
    // The check is logged as its own line, with nft's error when it refuses and the bound it overran when it never
    // answers, because it is the line the image's builder reads.
    let checked = run_guest_nft(nft, true, &ruleset, bound);
    if let Err(cause) = checked {
        tracing::error!(
            error = %cause,
            "the guest's nft -c did not accept the rendered classifier table: no load ran and no marker was written, so minimald reports no per-box verdict until a boot succeeds"
        );
        return Err(GuestLoadFailure::Check(cause));
    }
    tracing::info!("the guest's nft -c accepted the rendered classifier table");
    // The load is one transaction over the same bytes the check read. The ruleset's prelude deletes any previous table
    // first, so a failed or killed load leaves the previous one untouched: the batch never commits.
    let loaded = run_guest_nft(nft, false, &ruleset, bound);
    if let Err(cause) = loaded {
        tracing::error!(
            error = %cause,
            "the guest's nft -f did not load the classifier table: the previous table, if any, is untouched and no marker was written, so minimald reports no per-box verdict until a boot succeeds"
        );
        return Err(GuestLoadFailure::Load(cause));
    }
    let digest = sha256_hex(&ruleset);
    // The marker goes last, after the mask record beside it and only after the load succeeded, so it vouches for the
    // table this boot rendered and nothing else.
    if let Err(cause) = write_guest_marker(params.ct_mark_mask, params.tree_root) {
        tracing::error!(
            error = %cause,
            "the guest's classifier table loaded but its presence marker \
             could not be written: the table's refusal is in force and \
             nothing vouches for it, so minimald reports no per-box verdict \
             until a boot writes one"
        );
        return Err(GuestLoadFailure::Marker(cause));
    }
    tracing::info!(
        sha256 = %digest,
        marker = %sandbox::classifier::TABLE_MARKER,
        "loaded the guest's classifier table and wrote its presence marker"
    );
    Ok(GuestLoad { digest })
}

/// Removes the marker and every ct-mark mask and rules version record beside it, refusing a load that cannot take a stale one away. On
/// the guest these are cgroups this daemon made, so only a daemon still holding one keeps the removal from
/// succeeding.
fn clear_marker_records(root: &Path) -> Result<(), String> {
    let marker = root.join(sandbox::classifier::TABLE_MARKER);
    if marker.exists() {
        std::fs::remove_dir(&marker).map_err(|cause| {
            format!("removing the stale marker at {}: {cause}", marker.display())
        })?;
    }
    for record in std::fs::read_dir(root).map_err(|cause| {
        format!(
            "reading {} for stale ct-mark records: {cause}",
            root.display()
        )
    })? {
        let record = record.map_err(|cause| format!("reading a record's name: {cause}"))?;
        let name = record.file_name();
        if name.to_str().is_some_and(|name| {
            name.starts_with(MASK_RECORD_PREFIX) || name.starts_with(RULES_VERSION_RECORD_PREFIX)
        }) {
            std::fs::remove_dir(record.path()).map_err(|cause| {
                format!(
                    "removing the stale ct-mark record {}: {cause}",
                    record.path().display()
                )
            })?;
        }
    }
    Ok(())
}

/// Writes the mask and rules version records and then the marker, the commit point, as the installer does. On real
/// cgroupfs a directory is the cgroup, and each holds no process and is delegated to nobody.
fn write_guest_marker(mask: u32, root: &Path) -> Result<(), String> {
    for (record, what) in [
        (
            root.join(format!("{MASK_RECORD_PREFIX}0x{mask:08x}")),
            "ct-mark mask",
        ),
        (
            root.join(format!("{RULES_VERSION_RECORD_PREFIX}{RULES_VERSION}")),
            "rules version",
        ),
    ] {
        std::fs::create_dir(&record).or_else(|cause| {
            if cause.kind() == std::io::ErrorKind::AlreadyExists {
                Ok(())
            } else {
                Err(format!(
                    "recording the table's {what} at {}: {cause}",
                    record.display()
                ))
            }
        })?;
    }
    let marker = root.join(sandbox::classifier::TABLE_MARKER);
    std::fs::create_dir(&marker).or_else(|cause| {
        if cause.kind() == std::io::ErrorKind::AlreadyExists {
            Ok(())
        } else {
            Err(format!(
                "writing the table's presence marker at {}: {cause}",
                marker.display()
            ))
        }
    })
}

/// Runs the guest's `nft` over one render's bytes with the environment cleared. `-c` parses and validates without
/// applying, and without it the batch is applied whole. The bytes are piped, so the caller's digest covers exactly
/// what nft received, and the run is held to `bound`.
fn run_guest_nft(nft: &Path, check: bool, ruleset: &[u8], bound: Duration) -> Result<(), String> {
    use std::process::{Command, Stdio};

    let mut load = Command::new(nft);
    load.env_clear();
    if check {
        load.arg("-c");
    }
    load.arg("-f")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = load
        .spawn()
        .map_err(|cause| format!("spawning {}: {cause}", nft.display()))?;
    let applied = run_guest_child_bounded(child, nft, ruleset, bound)?;
    if applied.status.success() {
        return Ok(());
    }
    Err(String::from_utf8_lossy(&applied.stderr).trim().to_string())
}

/// The sha256 of exactly the bytes given, the ones piped to nft, so a logged digest and a render's bytes can be
/// compared off-host.
fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    let mut hasher = sha2::Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Listing {
    Listed,
    Gone(String),
}

/// Reads the guest's loaded table back with `nft list`. The marker says the load ran and cannot vouch that the table
/// is still there: a flush, a failed reload or a name collision leaves the marker standing. The table is there when
/// `nft list` succeeds naming the deny chain the verdict rides on, and anything else reads as gone, with nft's own
/// error.
pub(crate) fn guest_table_listed(nft: &Path) -> Listing {
    use std::process::{Command, Stdio};

    let spawned = Command::new(nft)
        .env_clear()
        .arg("list")
        .arg("table")
        .arg("inet")
        .arg(TABLE_NAME)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let child = match spawned {
        Ok(child) => child,
        Err(cause) => {
            return Listing::Gone(format!(
                "running {} to list the table: {cause}",
                nft.display()
            ));
        }
    };
    // Bounded like every other guest child: this runs before each host-address launch, and an `nft` wedged on its
    // netlink read must read as gone, never hold the launch forever.
    let listed = match wait_for_child_bounded(child, nft, TABLE_LIST_DEADLINE) {
        Ok(listed) => listed,
        Err(cause) => return Listing::Gone(cause),
    };
    if !listed.status.success() {
        return Listing::Gone(format!(
            "nft list table inet {TABLE_NAME} failed: {}",
            String::from_utf8_lossy(&listed.stderr).trim()
        ));
    }
    if String::from_utf8_lossy(&listed.stdout).contains(DENY_OUT_CHAIN) {
        return Listing::Listed;
    }
    Listing::Gone(format!(
        "nft lists the table inet {TABLE_NAME} without its {DENY_OUT_CHAIN} chain"
    ))
}

/// The addresses of the probe's loopback listeners, held for the daemon's life. The probe connects to a destination
/// the daemon itself holds, so the listener must exist before any launch reads the table's effect rather than be
/// bound and dropped per reading. Each listener is drained by its own thread, which accepts and drops connections,
/// because a backlog nobody accepts from would fill and read the table as inconclusive.
static HELD_PROBE_ENDPOINTS: std::sync::Mutex<Vec<(Family, SocketAddr)>> =
    std::sync::Mutex::new(Vec::new());

/// The datagram endpoints the guest's per-launch readings send to, held for the daemon's life and drained like the
/// listeners above, so a datagram leg is never sent to a port bound for one reading.
static HELD_DATAGRAM_ENDPOINTS: std::sync::Mutex<Vec<(Family, SocketAddr)>> =
    std::sync::Mutex::new(Vec::new());

/// Binds and holds the probe's listeners, one thread per family this host's loopback can carry, and returns the
/// endpoints the guest's readings connect to. Native readings bind their own, held for one probe's duration. The
/// guest holds them for the daemon's life instead, because it reads its effect per launch and a listener per reading
/// would be a port the box never saw refused.
pub fn hold_probe_listeners() -> std::io::Result<Vec<(Family, SocketAddr)>> {
    let listeners = bind_probe_listeners()?;
    // Every endpoint binds before any drain thread runs, so a failed datagram bind returns with no TCP listener served
    // and none published.
    let sockets = bind_datagram_endpoints()?;
    let datagram_endpoints: Vec<(Family, SocketAddr)> = sockets
        .iter()
        .filter_map(|(family, socket)| socket.local_addr().ok().map(|addr| (*family, addr)))
        .collect();
    let endpoints: Vec<(Family, SocketAddr)> = listeners
        .iter()
        .filter_map(|(family, listener)| listener.local_addr().ok().map(|addr| (*family, addr)))
        .collect();
    for (family, listener) in listeners {
        let draining = std::thread::Builder::new()
            .name(format!("minimald-classifier-probe-{}", family.name()))
            .spawn(move || {
                while let Ok(connection) = listener.accept() {
                    drop(connection);
                }
            });
        draining.map_err(|cause| {
            std::io::Error::other(format!(
                "holding the probe's {} listener: {cause}",
                family.name()
            ))
        })?;
    }
    for (family, socket) in sockets {
        let draining = std::thread::Builder::new()
            .name(format!("minimald-classifier-probe-udp-{}", family.name()))
            .spawn(move || {
                let mut datagram = [0u8; 16];
                while socket.recv(&mut datagram).is_ok() {}
            });
        draining.map_err(|cause| {
            std::io::Error::other(format!(
                "holding the probe's {} datagram endpoint: {cause}",
                family.name()
            ))
        })?;
    }
    *HELD_PROBE_ENDPOINTS
        .lock()
        .expect("the probe's listeners are only held by this daemon") = endpoints.clone();
    *HELD_DATAGRAM_ENDPOINTS
        .lock()
        .expect("the probe's datagram endpoints are only held by this daemon") = datagram_endpoints;
    Ok(endpoints)
}

/// Forgets the held listeners, so a test reading the guest's paths does not read ones another test left.
#[cfg(test)]
pub(crate) fn clear_probe_listeners() {
    HELD_PROBE_ENDPOINTS
        .lock()
        .expect("the probe's listeners are only held by this daemon")
        .clear();
    HELD_DATAGRAM_ENDPOINTS
        .lock()
        .expect("the probe's datagram endpoints are only held by this daemon")
        .clear();
}

/// The guest's own classifier boot, in the one order its halves can run in: loopback up, then the probe's listeners
/// held for the daemon's life, then the table load.
///
/// The order matters. The guest's kernel leaves `lo` down until something brings it up, and nothing earlier in the
/// boot does (the daemon's own egress step runs after READY), so a listener bound on `127.0.0.1` first fails with
/// `EADDRNOTAVAIL`. The daemon would then hold no V4 listener, read its loaded table's effect as unknown, and refuse
/// every deny-all host-address box.
///
/// Each step is attempted whatever the one before it did: a loopback that will not come up and listeners that will
/// not bind are logged and the boot goes on, and the load is not gated on the listeners.
///
/// The steps are handed in so a test can drive the order.
pub fn boot_guest_classifier(
    bring_loopback_up: impl FnOnce() -> std::io::Result<()>,
    hold: impl FnOnce() -> std::io::Result<Vec<(Family, SocketAddr)>>,
    load: impl FnOnce() -> Result<GuestLoad, GuestLoadFailure>,
) {
    if let Err(cause) = bring_loopback_up() {
        tracing::error!(
            error = %cause,
            "bringing the guest's loopback up for the probe's listeners: \
             nothing binds 127.0.0.1 on a loopback that is down, so the \
             table's effect may read as unreadable and host-address boxes \
             will be refused"
        );
    }
    if let Err(cause) = hold() {
        tracing::error!(
            error = %cause,
            "holding the loopback listener the guest's effect probe connects \
             to: without it the table's effect reads as unreadable, and \
             host-address boxes will be refused"
        );
    }
    // The load's own Result is dropped here: nothing branches on it, and every failing half has already logged why.
    let _ = load();
}

/// The guest's per-launch reading over the datagram endpoints its boot bound, so the probe's evidence is about the
/// table and never about whether an endpoint happened to be there. The datagram leg means a launch never waits a SYN
/// retransmit.
pub(crate) fn read_held_filter(root: &Path) -> Reading {
    read_held_filter_with(root, Leg::Datagram)
}

/// [`read_held_filter`] with the leg named: the stream leg reads the held
/// listeners (the daemon-start reading), the datagram leg the held
/// datagram endpoints.
fn read_held_filter_with(root: &Path, leg: Leg) -> Reading {
    let held = match leg {
        Leg::Stream => &HELD_PROBE_ENDPOINTS,
        Leg::Datagram => &HELD_DATAGRAM_ENDPOINTS,
    };
    let endpoints = held
        .lock()
        .expect("the probe's endpoints are only held by this daemon")
        .clone();
    if endpoints.is_empty() {
        tracing::warn!(
            "the daemon holds no loopback listener for its effect probe: its boot loaded no classifier table, so the table's effect was never read"
        );
        return Reading::Inconclusive {
            because: "the daemon holds no loopback listener for its effect probe".to_string(),
        };
    }
    read_over(root, &endpoints, true, leg)
}

/// Reads the table's effect with the probe over `endpoints`, and logs one record per run: the leg's transport, every
/// family read and what its leg met, and how long the reading took. A healthy refusal logs at info. Any other
/// reading is what a person reading the log has to see, so a guest logs it at warn: it is the one line a bundle
/// carries of why that guest refuses every deny-all host-address box. The native lane keeps info.
fn read_over(root: &Path, endpoints: &[(Family, SocketAddr)], guest: bool, leg: Leg) -> Reading {
    let began = std::time::Instant::now();
    let reading = probe_effect(root, endpoints, leg);
    let elapsed_ms = began.elapsed().as_millis() as u64;
    let leg = leg.name();
    if matches!(reading, Reading::Refused(_)) {
        tracing::info!(probe = %reading.record(), leg, elapsed_ms, "the classifier table refused the probe's connection out of a deny leaf");
    } else if guest {
        tracing::warn!(probe = %reading.record(), leg, elapsed_ms, "read the classifier table's effect on this host");
    } else {
        tracing::info!(probe = %reading.record(), leg, elapsed_ms, "read the classifier table's effect on this host");
    }
    reading
}

/// Reads the table's effect with datagram endpoints of its own, held for the probe's whole duration: the native
/// per-launch reading.
///
/// The one probe surface outside the crate: the native lane's root harness proves the loaded table's effect with the
/// daemon's own probe over a scratch tree the installer laid out. It reads with the datagram leg so a launch never
/// waits the SYN retransmit a refused TCP connect pays. The daemon-start reading keeps the TCP leg ([`decide_now`]).
pub fn read_filter(root: &Path) -> Reading {
    let sockets = match bind_datagram_endpoints() {
        Ok(sockets) => sockets,
        Err(cause) => {
            return Reading::Inconclusive {
                because: format!("binding the probe's loopback datagram endpoint: {cause}"),
            };
        }
    };
    let endpoints: Vec<_> = sockets
        .iter()
        .filter_map(|(family, socket)| socket.local_addr().ok().map(|addr| (*family, addr)))
        .collect();
    // The sockets stay bound until the reading is done: a datagram to a
    // port nobody holds reads as ECONNREFUSED, never as the table.
    read_over(root, &endpoints, false, Leg::Datagram)
}

/// The daemon-start reading: [`read_filter`]'s stream twin, with a TCP
/// listener of its own held for the probe's duration.
fn read_filter_at_start(root: &Path) -> Reading {
    let listeners = match bind_probe_listeners() {
        Ok(listeners) => listeners,
        Err(cause) => {
            return Reading::Inconclusive {
                because: format!("binding the probe's loopback listener: {cause}"),
            };
        }
    };
    let endpoints: Vec<_> = listeners
        .iter()
        .filter_map(|(family, listener)| listener.local_addr().ok().map(|addr| (*family, addr)))
        .collect();
    read_over(root, &endpoints, false, Leg::Stream)
}

/// Whether this host can decide a host-address box's egress verdict per box, and why not when it cannot. It runs at
/// daemon start and again before each host-address launch, because the fact does not outlive the table.
///
/// Read-only over the facts the privileged step installs: the cgroup2 the tree sits on (`nsdelegate` makes a box's
/// cgroup namespace a delegation boundary), the cohort's two delegated subtrees and the loaded table's presence
/// marker. Then `read` probes the table's effect, and only a connection refused the way the loaded chain refuses
/// turns the marker's claim into a verdict. The facts gate the probe, so a host missing the step pays no probe, and a
/// marker present over a table whose refusal is gone is its own cause. It needs no `CAP_NET_ADMIN`, no root helper and
/// no byte written outside the probe's throwaway leaf.
///
/// The guest answers the same questions, because its daemon is the microVM's pid 1 and the tree and table are its own
/// work. Its cause is named for the image's builder: no installer exists inside a microVM, so no command is named.
///
/// A native host that decides reads its box network rules against `resolv_conf`, the text of the host's
/// resolv.conf ([`host_resolv_conf`]).
pub(crate) fn decide(
    root: &Path,
    mountinfo: Option<&str>,
    guest: bool,
    resolv_conf: &str,
    read: impl FnOnce() -> Reading,
) -> Decision {
    decide_over(root, mountinfo, guest, resolv_conf, read, || {
        // The native host's facts are the installer's own artifacts, and the probe reads their effect directly. The
        // guest's kernel is the one the load was handed to, so its marker is read back against that kernel before
        // anything rests on it.
        if guest {
            guest_table_listed(Path::new(GUEST_NFT))
        } else {
            Listing::Listed
        }
    })
}

/// [`decide`] with the table's listing handed in: the daemon's call reads its kernel with `nft list`, and a test
/// supplies the listing it pins.
pub(crate) fn decide_over(
    root: &Path,
    mountinfo: Option<&str>,
    guest: bool,
    resolv_conf: &str,
    read: impl FnOnce() -> Reading,
    list: impl FnOnce() -> Listing,
) -> Decision {
    // Without `nsdelegate` a cgroup namespace is not a delegation boundary, so no leaf under this tree confines a
    // process however installed. No command clears it, on either kind of host. A mount table that cannot be read is
    // the same absence of evidence.
    let confining = sandbox::classifier::cgroup2_covering(root, mountinfo.unwrap_or(""))
        .is_some_and(|(_, nsdelegate)| nsdelegate);
    if !confining {
        return Decision::undecidable(Cause::CannotConfine);
    }
    // The cohort's two subtrees (a box's leaf is always in one of them, so one missing is the whole step missing) and
    // the marker the loaded table's presence rests on. Natively the cause names the install. In the guest the boot's
    // own half is missing, so the cause names the table and nothing can be run.
    if !subtrees_delegated(root) || !table_marker_present(root) {
        return Decision::undecidable(if guest {
            Cause::GuestTableNotLoaded
        } else {
            Cause::StepNotInstalled
        });
    }
    // The guest's kernel is this daemon's own to read, so the marker's claim is checked against the table itself. A
    // table gone behind its marker is its own cause, and the probe does not run over it: a reading from a kernel with
    // no table would dress the absence up as the table not refusing.
    if guest && let Listing::Gone(why) = list() {
        tracing::warn!(
            recheck = %why,
            "the guest's marker stands over a table that is not there: the launch reads it back before deciding anything per box"
        );
        return Decision::undecidable(Cause::TableNotEffective);
    }
    // The marker says the install ran, not that the refusal it recorded is still in force: a reboot that lost the
    // reload, a flush or a conflicting ruleset leaves it standing over an empty filter. Only the probe's refusal
    // reads as decided.
    match read() {
        // A native table's carve-out is read with the verdict, so the launch compares the target this table admits with
        // the live answerer bind. A guest's table carries none.
        Reading::Refused(_) if guest => Decision::decided(),
        Reading::Refused(_) => Decision::decided()
            .with_carve_out(recorded_carve_out(root))
            .over_installed_rules(&installed_rules(root, resolv_conf)),
        Reading::NotRefused { .. } => Decision::undecidable(Cause::TableNotEffective),
        Reading::Inconclusive { because } => {
            tracing::info!(
                cause = %Cause::ProbeUnreadable.detail(),
                because = %because,
                "the classifier table's effect could not be read on this host"
            );
            Decision::undecidable(Cause::ProbeUnreadable)
        }
    }
}

/// [`decide`] with its probes attached, over the tree, mount table and host kind the caller names. A native host
/// binds a listener per reading, held for the probe's duration. The guest connects to the listener its boot holds,
/// because its reading is per launch. The probe connects and waits, so an async caller runs it on the blocking pool.
pub fn decide_now(root: &Path, mountinfo: Option<&str>, guest: bool) -> Decision {
    decide(root, mountinfo, guest, &host_resolv_conf(), || {
        if guest {
            read_held_filter_with(root, Leg::Stream)
        } else {
            read_filter_at_start(root)
        }
    })
}

/// The leaf the daemon's own fetches leave from, or `None` where this daemon is not in one.
/// Membership is read from the leaf's `cgroup.procs`, so no path is derived from a mount table.
pub fn daemon_fetch_leaf(root: &Path) -> Option<&'static str> {
    daemon_in_leaf(root)
        .ok()?
        .then_some(sandbox::classifier::DAEMON_LEAF)
}

/// Whether this process is among the members of its daemon leaf's `cgroup.procs`.
/// `Err` is a missing leaf (`NotFound`) or members that could not be read.
pub fn daemon_in_leaf(root: &Path) -> std::io::Result<bool> {
    let members = std::fs::read_to_string(sandbox::classifier::daemon_leaf(root).join(PROCS_FILE))?;
    Ok(members
        .lines()
        .any(|member| member.trim().parse::<u32>() == Ok(std::process::id())))
}

/// Whether one read of the daemon leaf counts this daemon as outside it: every result
/// except finding this process among the members, including a missing leaf and unreadable members.
/// Counting a placed daemon as unplaced changes only the advisory's words: the launcher places a
/// box by its own migration probe, and a placed deny-all box is refused over either probe cause.
pub fn unplaced_over(in_leaf: &std::io::Result<bool>) -> bool {
    !matches!(in_leaf, Ok(true))
}

/// Whether this daemon is outside its leaf, over one fresh read.
pub fn daemon_unplaced(root: &Path) -> bool {
    unplaced_over(&daemon_in_leaf(root))
}

/// The placer scans every process's fd table and scans again after a second when it finds no
/// holder, so a few seconds cover a loaded host.
pub const PLACE_REQUEST_WAIT: Duration = Duration::from_secs(5);

/// What asking the placement unit for a placement came to.
#[derive(Debug)]
pub enum PlaceRequest {
    /// The placer closed the connection. That does not say it placed the daemon.
    Answered,
    /// No placer listens: the socket is missing, refuses, or is not this account's to reach.
    NoPlacer(std::io::Error),
    /// The placer did not close the connection in time, or the read failed.
    NoAnswer(std::io::Error),
}

/// Asks the placement unit at `socket` to place this daemon in its leaf and waits up to `wait`
/// for it to finish. Call it once the daemon's listener is bound, because the placer finds the
/// daemon as that socket's holder. The connection carries nothing: systemd starts one placer per
/// connection and closes it when the placer exits.
///
/// The socket is one systemd holds in `/run`, because SELinux policy can deny systemd a watch on
/// a socket under the account's home.
pub fn request_daemon_placement(socket: &Path, wait: Duration) -> PlaceRequest {
    use std::io::Read as _;
    let mut stream = match std::os::unix::net::UnixStream::connect(socket) {
        Ok(stream) => stream,
        Err(e) => return PlaceRequest::NoPlacer(e),
    };
    if let Err(e) = stream.set_read_timeout(Some(wait)) {
        return PlaceRequest::NoAnswer(e);
    }
    let mut sink = [0_u8; 256];
    loop {
        match stream.read(&mut sink) {
            Ok(0) => return PlaceRequest::Answered,
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return PlaceRequest::NoAnswer(e),
        }
    }
}

/// Logs one line per fetch the daemon itself makes: the box it was made for, the host, the
/// object, and `leaf` where the daemon stands in one.
///
/// A fetch a `min add` in a box triggers is the daemon's, made in its own process outside every
/// box, so a deny-all box's declaration refuses nothing of it. `leaf` comes from
/// [`daemon_fetch_leaf`], so the line names no leaf on a host without one.
pub fn record_node_plane_fetch(box_id: &str, leaf: Option<&str>, host: &str, object: &str) {
    match leaf {
        Some(leaf) => tracing::info!(
            host = %host,
            leaf = %leaf,
            box_id = %box_id,
            object = %object,
            "the daemon's own fetch is node-plane traffic, from its own leaf \
             beside the cohort: never the box's, so a deny-all host-address \
             box's declaration refuses nothing of it"
        ),
        None => tracing::info!(
            host = %host,
            box_id = %box_id,
            object = %object,
            "the daemon's own fetch is node-plane traffic, made in the daemon's \
             own process and never the box's; this daemon stands in no \
             classifier leaf of its own, so the record names no leaf"
        ),
    }
}

/// The host a fetch from the configured remote cache is recorded as: the mirror URL's host and
/// port, or the GCS bucket. The mirror's host is read from the URL's fields, not from its `Debug`
/// rendering.
pub(crate) fn cache_host(location: &AnyUrl) -> String {
    match location {
        AnyUrl::Https(https) => {
            host_field(https.host_str().unwrap_or_default(), https.port(), "https")
        }
        AnyUrl::Gcs(gcs) => gcs.bucket.clone(),
    }
}

/// The port a fetch record's host field keeps: none when it is the scheme's default
/// (443 for `https`, 80 for `http`).
fn kept_port(scheme: &str, port: Option<u16>) -> Option<u16> {
    match (scheme, port) {
        ("https", Some(443)) | ("http", Some(80)) => None,
        (_, port) => port,
    }
}

fn host_field(host: &str, port: Option<u16>, scheme: &str) -> String {
    match kept_port(scheme, port) {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    }
}

/// Whether the cohort's two subtrees exist with their delegation files. Their absence means the
/// step has not run.
fn subtrees_delegated(root: &Path) -> bool {
    [Verdict::Deny, Verdict::Allow].iter().all(|verdict| {
        let subtree = root
            .join(sandbox::classifier::BOXES_DIR)
            .join(verdict.dir_name());
        DELEGATION_FILES
            .iter()
            .all(|file| subtree.join(file).exists())
    })
}

/// Whether the table's presence marker exists with the ct-mark mask record beside it. The step
/// writes the marker only after its `nft -f` transaction succeeds, so a marker without the record
/// is an unfinished install and reads as no step.
fn table_marker_present(root: &Path) -> bool {
    root.join(sandbox::classifier::TABLE_MARKER).is_dir() && recorded_ct_mark_mask(root).is_some()
}

/// The ct-mark mask the step recorded beside the presence marker, which a probe without
/// `CAP_NET_ADMIN` can read. `None` unless exactly one well-formed value is recorded.
fn recorded_ct_mark_mask(root: &Path) -> Option<u32> {
    let recorded = std::fs::read_dir(root).ok()?;
    let mut mask = None;
    for entry in recorded.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(value) = name.strip_prefix(MASK_RECORD_PREFIX) else {
            continue;
        };
        let hex = value.strip_prefix("0x")?;
        let bits = u32::from_str_radix(hex, 16).ok()?;
        if mask.is_some_and(|other| other != bits) {
            return None;
        }
        mask = Some(bits);
    }
    mask
}

/// The resolver carve-out the step recorded beside the presence marker, as a cgroup named
/// `carve-out-<address>-<port>`. `None` unless exactly one well-formed record exists.
fn recorded_carve_out(root: &Path) -> Option<SocketAddrV4> {
    let recorded = std::fs::read_dir(root).ok()?;
    let mut target = None;
    for entry in recorded.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(value) = name.strip_prefix(CARVE_OUT_RECORD_PREFIX) else {
            continue;
        };
        let (address, port) = value.rsplit_once('-')?;
        let this = SocketAddrV4::new(address.parse().ok()?, port.parse().ok()?);
        if target.is_some_and(|other| other != this) {
            return None;
        }
        target = Some(this);
    }
    target
}

/// Must match `CARVE_OUT_RECORD_PREFIX` in scripts/install-host-classifier.sh.
const CARVE_OUT_RECORD_PREFIX: &str = "carve-out-";

/// The address the daemon's zone answerer is bound at while it serves.
static LIVE_ANSWERER: std::sync::Mutex<Option<SocketAddr>> = std::sync::Mutex::new(None);

pub(crate) fn set_live_answerer(bound: SocketAddr) {
    *LIVE_ANSWERER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(bound);
}

pub(crate) fn clear_live_answerer() {
    *LIVE_ANSWERER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
}

pub(crate) fn live_answerer() -> Option<SocketAddr> {
    *LIVE_ANSWERER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The refusal words for a native deny-all launch over a table that decides per box when the
/// table's carve-out is stale: the recorded target is not the live answerer bind, no answerer is
/// bound, or no carve-out is recorded. `None` when the carve-out names the live answerer.
pub(crate) fn stale_carve_out_refusal(
    recorded: Option<SocketAddrV4>,
    live: Option<SocketAddr>,
) -> Option<String> {
    let live_v4 = match live {
        Some(SocketAddr::V4(bound)) => Some(bound),
        _ => None,
    };
    if recorded.is_some() && recorded == live_v4 {
        return None;
    }
    let allowed = recorded.map_or_else(
        || "do not allow DNS at any address".to_string(),
        |target| format!("allow DNS only at {target}"),
    );
    let live_words = live.map_or_else(
        || "no address (it is not serving)".to_string(),
        |bound| bound.to_string(),
    );
    let install = sandbox::classifier::install_hint();
    let re_render = format!(
        "`{install} --undo`, then `{install}`, rewrites the rules for the DNS \
         service's default port, which fixes this only when the service listens there"
    );
    let remedy = match live_v4 {
        Some(_) => re_render,
        None => format!(
            "Minimal's DNS service has to be serving on an IPv4 loopback address first; \
             after that, {re_render}"
        ),
    };
    Some(format!(
        "this box asks for no network access, and its name lookups would fail: the \
         egress rules installed on this machine {allowed}, but \
         Minimal's DNS service is at {live_words}, so the box was not started. {remedy}."
    ))
}

/// Must match `MASK_RECORD_PREFIX` in scripts/install-host-classifier.sh.
const MASK_RECORD_PREFIX: &str = "ct-mark-mask-";

/// The version of the rules the installer renders. Must match `RULES_VERSION` in
/// scripts/install-host-classifier.sh.
pub(crate) const RULES_VERSION: &str = "0.9";

/// Must match `RULES_VERSION_RECORD_PREFIX` in scripts/install-host-classifier.sh.
const RULES_VERSION_RECORD_PREFIX: &str = "rules-version-";

/// Must match `DNS_SERVER_RECORD_PREFIX` in scripts/install-host-classifier.sh.
const DNS_SERVER_RECORD_PREFIX: &str = "dns-server-";

/// The file the host's DNS servers are read from, as the installer reads it.
const HOST_RESOLV_CONF: &str = "/etc/resolv.conf";

/// Which rules the loaded table carries, as the records beside its marker say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstalledRules {
    /// The table records [`RULES_VERSION`] and the host's DNS servers it admits are the ones resolv.conf names.
    Current,
    /// The table records another version, or none: an install from before the version was recorded.
    OutOfDate {
        /// The version the table records, if any.
        recorded: Option<String>,
    },
    /// The table records [`RULES_VERSION`], but the DNS servers it admits in the refused ranges are not the ones the
    /// host's resolv.conf names there now.
    DnsServersChanged {
        /// The servers the table admits, sorted.
        recorded: Vec<Ipv4Addr>,
        /// The servers resolv.conf names in the refused ranges, sorted.
        host: Vec<Ipv4Addr>,
    },
    /// No table is marked loaded.
    Absent,
}

/// The text of the host's `/etc/resolv.conf`, which the installer reads the host's DNS servers from. A missing or
/// unreadable file reads as empty and names no server, as the installer reads it.
pub fn host_resolv_conf() -> String {
    std::fs::read_to_string(HOST_RESOLV_CONF).unwrap_or_default()
}

/// Reads which rules the table under `root` carries, against the resolv.conf text `resolv_conf`. A marker with no
/// ct-mark mask record is an unfinished install and reads as [`InstalledRules::Absent`], as [`table_marker_present`]
/// reads it.
pub fn installed_rules(root: &Path, resolv_conf: &str) -> InstalledRules {
    if !table_marker_present(root) {
        return InstalledRules::Absent;
    }
    let mut version = None;
    let mut recorded = Vec::new();
    for entry in std::fs::read_dir(root).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if let Some(value) = name.strip_prefix(RULES_VERSION_RECORD_PREFIX) {
            version = Some(value.to_string());
        } else if let Some(address) = name
            .strip_prefix(DNS_SERVER_RECORD_PREFIX)
            .and_then(|value| value.parse::<Ipv4Addr>().ok())
        {
            recorded.push(address);
        }
    }
    if version.as_deref() != Some(RULES_VERSION) {
        return InstalledRules::OutOfDate { recorded: version };
    }
    recorded.sort_unstable();
    recorded.dedup();
    let mut host = refused_range_dns_servers(resolv_conf);
    host.sort_unstable();
    if recorded == host {
        InstalledRules::Current
    } else {
        InstalledRules::DnsServersChanged { recorded, host }
    }
}

/// The IPv4 DNS servers `resolv_conf` names that the box network rules refuse a box: those in `169.254.0.0/16`, and
/// those in `100.64.0.0/10` outside the box network `100.64.0.0/16`. Each once, in file order. Must match
/// `host_dns_servers` in scripts/install-host-classifier.sh.
pub(crate) fn refused_range_dns_servers(resolv_conf: &str) -> Vec<Ipv4Addr> {
    let mut servers = Vec::new();
    for line in resolv_conf.lines() {
        let mut words = line.split_whitespace();
        if words.next() != Some("nameserver") {
            continue;
        }
        let Some(address) = words.next().and_then(|word| word.parse::<Ipv4Addr>().ok()) else {
            continue;
        };
        let [a, b, ..] = address.octets();
        let refused = (a == 169 && b == 254) || (a == 100 && b > 64 && b < 128);
        if refused && !servers.contains(&address) {
            servers.push(address);
        }
    }
    servers
}

/// Logs which rules the table under `root` carries, against the resolv.conf text `resolv_conf`. The daemon calls it
/// once, at start.
pub fn log_installed_rules(root: &Path, resolv_conf: &str) {
    match installed_rules(root, resolv_conf) {
        InstalledRules::Current => tracing::info!(
            root = %root.display(),
            version = RULES_VERSION,
            "the installed box network rules are current"
        ),
        InstalledRules::OutOfDate { recorded } => tracing::warn!(
            root = %root.display(),
            version = RULES_VERSION,
            recorded = recorded.as_deref().unwrap_or("none"),
            "the installed box network rules are out of date: boxes start, and a box that shares the host's \
             address is not refused link-local and shared addresses until the rules are installed again"
        ),
        InstalledRules::DnsServersChanged { recorded, host } => tracing::warn!(
            root = %root.display(),
            recorded = ?recorded,
            host = ?host,
            "the DNS servers in /etc/resolv.conf changed after the box network rules were installed: a box \
             that shares the host's address is refused DNS to a new server in a refused range until the rules \
             are installed again"
        ),
        InstalledRules::Absent => tracing::info!(
            root = %root.display(),
            "no box network rules are installed"
        ),
    }
}

/// The source identities the ruleset tests render the installer's table with, the installer's
/// own harness pair.
#[cfg(test)]
pub(crate) const TEST_COHORT_ADDRESS: &str = "100.72.0.9";
#[cfg(test)]
pub(crate) const TEST_NODE_PLANE_ADDRESS: &str = "100.72.0.1";

/// A directory standing in for the cgroup2 mount, with a mount table that names it `nsdelegate`,
/// so rendered cgroup paths match a real host's.
#[cfg(test)]
struct StandinMount {
    /// Held, so the directories it names outlive the step's run.
    _scratch: tempfile::TempDir,
    root: PathBuf,
    mountinfo: PathBuf,
}

#[cfg(test)]
fn standin_mount() -> StandinMount {
    let scratch = tempfile::tempdir().expect("a temp dir standing in for the cgroup2 mount");
    let mountpoint = scratch.path().join("cgroup");
    let root = mountpoint.join(
        std::path::Path::new(sandbox::classifier::TREE_ROOT)
            .file_name()
            .expect("the tree root is a slice below the cgroup2 mount root"),
    );
    std::fs::create_dir_all(&root).expect("the mount covers the tree root");
    let mountinfo = scratch.path().join("mountinfo");
    std::fs::write(
        &mountinfo,
        format!(
            "35 30 0:26 / {} rw,relatime shared:2 - cgroup2 cgroup2 rw,nsdelegate\n",
            mountpoint.display(),
        ),
    )
    .expect("writing the stand-in mount table");
    StandinMount {
        _scratch: scratch,
        root,
        mountinfo,
    }
}

/// Builds the privileged step's command over a stand-in mount. `mode` is the flags after
/// `--root`: `--print-ruleset`, or none for the install. `nft` resolves on a PATH with `nft_dir`
/// prepended, so the install lane can substitute a recording stub.
#[cfg(test)]
fn step_command(
    mount: &StandinMount,
    mode: &[&str],
    nft_dir: Option<&Path>,
) -> std::process::Command {
    step_command_over(
        mount,
        mode,
        nft_dir,
        TEST_COHORT_ADDRESS,
        TEST_NODE_PLANE_ADDRESS,
    )
}

#[cfg(test)]
fn step_command_over(
    mount: &StandinMount,
    mode: &[&str],
    nft_dir: Option<&Path>,
    cohort: &str,
    node_plane: &str,
) -> std::process::Command {
    let mut step = step_command_unenrolled(mount, mode, nft_dir);
    step.arg("--cohort-address")
        .arg(cohort)
        .arg("--node-plane-address")
        .arg(node_plane);
    step
}

/// [`step_command`] with no source identities: the un-enrolled host's install.
#[cfg(test)]
fn step_command_unenrolled(
    mount: &StandinMount,
    mode: &[&str],
    nft_dir: Option<&Path>,
) -> std::process::Command {
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../scripts/install-host-classifier.sh");
    let mut step = std::process::Command::new("bash");
    step.env("MINIMAL_OVERRIDE_CGROUP_MOUNTINFO", &mount.mountinfo);
    if let Some(dir) = nft_dir {
        let mut path = vec![dir.to_path_buf()];
        if let Some(existing) = std::env::var_os("PATH") {
            path.extend(std::env::split_paths(&existing));
        }
        step.env(
            "PATH",
            std::env::join_paths(path).expect("the stub's directory joins the PATH"),
        );
    }
    step.arg(script).arg("--root").arg(&mount.root).args(mode);
    step
}

#[cfg(test)]
fn run_step(mount: &StandinMount, mode: &[&str], nft_dir: Option<&Path>) -> std::process::Output {
    step_command(mount, mode, nft_dir)
        .output()
        .expect("running the privileged step over the stand-in mount")
}

/// The account the install delegates its tree to, named through the step's sudo seam. The step
/// refuses root's own id, so a root lane uses a non-root id the kernel maps.
#[cfg(test)]
fn delegated_owner() -> (u32, u32) {
    let uid = unsafe { libc::geteuid() };
    if uid != 0 {
        return (uid, unsafe { libc::getegid() });
    }
    // A numeric chown to an id no user namespace maps fails with EINVAL, so the namespace's own
    // map decides the id, with 65534 when it carries no non-root one.
    let mapped = |file: &str| {
        std::fs::read_to_string(file)
            .ok()
            .and_then(|map| mapped_non_root_id(&map))
            .unwrap_or(65534)
    };
    (mapped("/proc/self/uid_map"), mapped("/proc/self/gid_map"))
}

/// The smallest non-root id a user namespace map covers. Its columns are the inside id, the
/// outside id and the count.
#[cfg(test)]
fn mapped_non_root_id(map: &str) -> Option<u32> {
    for line in map.lines() {
        let mut columns = line.split_whitespace();
        let (Some(inside), Some(_outside), Some(count)) =
            (columns.next(), columns.next(), columns.next())
        else {
            continue;
        };
        if let (Ok(inside), Ok(count)) = (inside.parse::<u32>(), count.parse::<u32>()) {
            if inside > 0 {
                return Some(inside);
            }
            if count > 1 {
                return Some(1);
            }
        }
    }
    None
}

/// Runs the install over a stand-in mount with `nft` resolved from `nft_dir`, a recording stub.
/// The delegated account is named through the sudo seam ([`delegated_owner`]), so the lane also
/// runs as root. `flags` follow `--root`.
#[cfg(test)]
fn run_install_with(mount: &StandinMount, flags: &[&str], nft_dir: &Path) -> std::process::Output {
    let mut step = step_command(mount, flags, Some(nft_dir));
    let (uid, gid) = delegated_owner();
    step.env("SUDO_UID", uid.to_string())
        .env("SUDO_GID", gid.to_string());
    step.output()
        .expect("running the privileged step's install over the stand-in mount")
}

/// The installer's rendered table over a stand-in tree, from the step's `--print-ruleset` mode.
/// Tests read the step's output instead of restating its rules, so they pin what a host loads.
#[cfg(test)]
pub(crate) fn rendered_ruleset() -> String {
    let mount = standin_mount();
    let printed = run_step(&mount, &["--print-ruleset"], None);
    assert!(
        printed.status.success(),
        "the step's print mode renders its ruleset: {}",
        String::from_utf8_lossy(&printed.stderr),
    );
    String::from_utf8(printed.stdout).expect("the rendered ruleset is text")
}

/// The installer's rendered table over a stand-in tree, with the host's DNS servers read from a
/// resolv.conf that holds `resolv_conf`.
#[cfg(test)]
pub(crate) fn rendered_ruleset_with_resolv_conf(resolv_conf: &str) -> String {
    let mount = standin_mount();
    let file = mount.mountinfo.with_file_name("resolv.conf");
    std::fs::write(&file, resolv_conf).expect("writing the stand-in resolv.conf");
    let printed = step_command(&mount, &["--print-ruleset"], None)
        .env("MINIMAL_OVERRIDE_RESOLV_CONF", &file)
        .output()
        .expect("running the privileged step over the stand-in mount");
    assert!(
        printed.status.success(),
        "the step's print mode renders its ruleset: {}",
        String::from_utf8_lossy(&printed.stderr),
    );
    String::from_utf8(printed.stdout).expect("the rendered ruleset is text")
}

/// The rules of one chain in a rendered ruleset, in load order and indentation-trimmed, without
/// the chain's `type … hook …` declaration.
#[cfg(test)]
pub(crate) fn chain_rules<'a>(ruleset: &'a str, chain: &str) -> Vec<&'a str> {
    let mut rules = Vec::new();
    let mut inside = false;
    for line in ruleset.lines() {
        let line = line.trim_start();
        if line.starts_with("chain ") {
            inside = line.starts_with(&format!("chain {chain} "));
            continue;
        }
        if !inside {
            continue;
        }
        if line == "}" {
            break;
        }
        if !line.is_empty() && !line.starts_with("type ") {
            rules.push(line);
        }
    }
    rules
}

/// The `bash` the guest-lane tests render through. The daemon's path is absolute (`GUEST_BASH`),
/// so the tests resolve bash on the host's PATH and fall back to `GUEST_BASH`.
#[cfg(test)]
fn guest_bash() -> PathBuf {
    let on_path = std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths).find_map(|dir| {
            let candidate = dir.join("bash");
            candidate.is_file().then_some(candidate)
        })
    });
    on_path.unwrap_or_else(|| PathBuf::from(GUEST_BASH))
}

/// The guest's resolver carve-out flags: its DNS listener on the answerer's port at the guest's
/// loopback.
#[cfg(test)]
const GUEST_RESOLVER_FLAGS: [&str; 4] =
    ["--answerer-address", "127.0.0.1", "--answerer-port", "7656"];

/// The parameters a guest's boot renders its table with over a stand-in mount. A guest hands the
/// two source identities as separate inputs even when they are the same address.
#[cfg(test)]
fn guest_params<'a>(
    mount: &'a StandinMount,
    mountinfo: Option<&'a Path>,
    cohort: IpAddr,
    node_plane: IpAddr,
) -> GuestRender<'a> {
    GuestRender {
        tree_root: &mount.root,
        answerer_address: crate::net::guest_dns::LISTENER_ADDRESS,
        answerer_port: crate::net::guest_dns::LISTENER_PORT,
        cohort_address: cohort,
        node_plane_address: node_plane,
        ct_mark_mask: GUEST_CT_MARK_MASK,
        proxy_listener: guest_proxy_listener(),
        mountinfo_override: mountinfo,
    }
}

#[cfg(test)]
fn guest_proxy_listener() -> std::net::SocketAddrV4 {
    std::net::SocketAddrV4::new(
        crate::net::SwitchSubnet::default().box_egress_proxy_address(),
        boxes::core::egress::PROXY_LISTENER_PORT,
    )
}

/// The guest's rendered table for one pair of source identities, as `render_guest_ruleset`
/// renders it over the stand-in mount.
#[cfg(test)]
pub(crate) fn guest_ruleset(cohort: IpAddr, node_plane: IpAddr) -> Vec<u8> {
    let mount = standin_mount();
    render_guest_ruleset(
        &guest_bash(),
        &guest_params(&mount, Some(&mount.mountinfo), cohort, node_plane),
    )
    .expect("the installer renders the guest's table over the stand-in mount")
}

/// Writes a stand-in `nft` into `dir` and returns its path. Each call is recorded as
/// `call<n>.argv` (one argument per line) and `call<n>.stdin` (the exact bytes piped in). A call
/// whose first argument is in `refuse_on` (`-c` for the check, `-f` for the load) prints an
/// nft-style error and exits 1.
#[cfg(test)]
pub(crate) fn recording_nft(dir: &Path, refuse_on: &[&str]) -> PathBuf {
    let nft = dir.join("nft");
    let dir = dir.display();
    let refusals = if refuse_on.is_empty() {
        "''".to_string()
    } else {
        refuse_on
            .iter()
            .map(|token| format!("'{token}'"))
            .collect::<Vec<_>>()
            .join(" ")
    };
    std::fs::write(
        &nft,
        format!(
            "#!/bin/sh\n\
             dir='{dir}'\n\
             n=0\n\
             while [ -e \"$dir/call$n.argv\" ]; do n=$((n + 1)); done\n\
             printf '%s\\n' \"$@\" >\"$dir/call$n.argv\"\n\
             cat >\"$dir/call$n.stdin\"\n\
             for refuse in {refusals}; do\n\
                 [ \"$refuse\" = \"$1\" ] && {{\n\
                     printf 'Error: Could not process rule: Operation not supported\\n' >&2\n\
                     exit 1\n\
                 }}\n\
             done\n\
             exit 0\n"
        ),
    )
    .expect("writing the recording nft stub");
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&nft, std::fs::Permissions::from_mode(0o755))
            .expect("the recording nft stub is executable");
    }
    nft
}

/// The calls a recording `nft` received, in order: each argv and the exact bytes piped to stdin.
#[cfg(test)]
pub(crate) fn nft_calls(dir: &Path) -> Vec<(Vec<String>, Vec<u8>)> {
    let mut calls = Vec::new();
    for n in 0.. {
        let argv = std::fs::read_to_string(dir.join(format!("call{n}.argv")))
            .ok()
            .map(|argv| {
                argv.lines()
                    .filter(|line| !line.is_empty())
                    .map(str::to_string)
                    .collect()
            });
        let piped = std::fs::read(dir.join(format!("call{n}.stdin"))).ok();
        match (argv, piped) {
            (Some(argv), Some(piped)) => calls.push((argv, piped)),
            _ => return calls,
        }
    }
    calls
}

/// Writes a stand-in for the guest's `bash` into `dir` and returns its path. It records its argv,
/// the script fed on stdin, and the `PATH` and stand-in mount table variables when set, then
/// prints a ruleset.
///
/// A shell rewrites its environment before a script's first line runs, so only those two
/// variables can be asserted. A shell handed no `PATH` synthesizes a default, so a test can only
/// assert that the daemon's own `PATH` did not arrive. The stub is `/bin/sh` because a shell that
/// read `BASH_ENV` would alter the environment before it was recorded.
#[cfg(test)]
fn recording_bash(dir: &Path) -> PathBuf {
    let bash = dir.join("bash");
    let dir = dir.display();
    std::fs::write(
        &bash,
        format!(
            "#!/bin/sh\n\
             dir='{dir}'\n\
             printf '%s\\n' \"$@\" >\"$dir/argv\"\n\
             {{\n\
                 [ -n \"${{PATH:-}}\" ] && printf 'PATH=%s\\n' \"$PATH\"\n\
                 [ -n \"${{MINIMAL_OVERRIDE_CGROUP_MOUNTINFO:-}}\" ] && \\\n\
                     printf 'MINIMAL_OVERRIDE_CGROUP_MOUNTINFO=%s\\n' \\\n\
                         \"$MINIMAL_OVERRIDE_CGROUP_MOUNTINFO\"\n\
             }} >\"$dir/env\"\n\
             cat >\"$dir/stdin\"\n\
             printf 'add table inet minimal_class\\n'\n\
             exit 0\n"
        ),
    )
    .expect("writing the recording bash stub");
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bash, std::fs::Permissions::from_mode(0o755))
            .expect("the recording bash stub is executable");
    }
    bash
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A mount table whose cgroup2 covers `tree`, with `nsdelegate` or without it.
    fn mountinfo(tree: &Path, nsdelegate: bool) -> String {
        let mountpoint = tree
            .parent()
            .expect("a tree inside a temp dir has a mountpoint above it");
        format!(
            "35 30 0:26 / {} rw,relatime shared:2 - cgroup2 cgroup2 rw,{}\n",
            mountpoint.display(),
            if nsdelegate {
                "nsdelegate"
            } else {
                "memory_recursiveprot"
            }
        )
    }

    fn tree_root_name() -> &'static str {
        std::path::Path::new(sandbox::classifier::TREE_ROOT)
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .expect("the tree root is a slice below the cgroup2 mount root")
    }

    /// The ct-mark mask and record name of the step's default install. The probe reads the record
    /// without assuming the mask, because a host may install with an override.
    const TEST_CT_MARK_MASK: u32 = 0x3000_0000;
    const TEST_CT_MARK_RECORD: &str = "ct-mark-mask-0x30000000";

    /// The cohort as the step installs it. A marker without the mask record is an unfinished
    /// install.
    fn installed_cohort(root: &Path) {
        for verdict in [Verdict::Deny, Verdict::Allow] {
            let subtree = root
                .join(sandbox::classifier::BOXES_DIR)
                .join(verdict.dir_name());
            std::fs::create_dir_all(&subtree).expect("the step makes the subtree");
            model_delegation_files(&subtree);
        }
        std::fs::create_dir_all(root.join(sandbox::classifier::TABLE_MARKER))
            .expect("the step writes the table's marker");
        std::fs::create_dir_all(root.join(TEST_CT_MARK_RECORD))
            .expect("the step records the ct-mark mask beside the marker");
    }

    fn model_delegation_files(dir: &Path) {
        for file in DELEGATION_FILES {
            std::fs::write(dir.join(file), "")
                .unwrap_or_else(|e| panic!("modeling {file} in {}: {e}", dir.display()));
        }
    }

    #[test]
    fn unenrolled_native_identities_are_cgroup_matches_without_snat() {
        let mount = standin_mount();
        let printed = step_command_unenrolled(&mount, &["--print-ruleset"], None)
            .output()
            .expect("running the privileged step over the stand-in mount");
        assert!(
            printed.status.success(),
            "the step renders with no identity given: {}",
            String::from_utf8_lossy(&printed.stderr),
        );
        let ruleset = String::from_utf8(printed.stdout).expect("the rendered ruleset is text");
        let rel = tree_root_name();
        let cohort_path = format!("{}/{}", rel, sandbox::classifier::BOXES_DIR);
        let classify = chain_rules(&ruleset, "classify");
        assert_eq!(
            classify.len(),
            2,
            "two identities, two matches: {classify:?}"
        );
        assert!(
            classify[0].contains(&format!(
                "socket cgroupv2 level {} \"{cohort_path}\"",
                cohort_path.split('/').count()
            )),
            "the cohort is the boxes subtree: {classify:?}"
        );
        assert!(
            classify[1].contains(&format!(
                "socket cgroupv2 level {} \"{rel}\"",
                rel.split('/').count()
            )) && classify[1].contains("== 0"),
            "the node plane is the slice outside the cohort, guarded by the mask: {classify:?}"
        );
        assert!(
            ruleset.contains("chain postrouting"),
            "the postrouting chain is present for a later association: {ruleset}"
        );
        assert!(
            chain_rules(&ruleset, "postrouting").is_empty(),
            "an un-enrolled host translates nothing: {ruleset}"
        );
        assert!(!ruleset.contains("snat"), "no SNAT anywhere: {ruleset}");
    }

    #[test]
    fn association_applies_reserved_snat_without_classifier_reinstall() {
        let mount = standin_mount();
        let unenrolled = step_command_unenrolled(&mount, &["--print-ruleset"], None)
            .output()
            .expect("running the privileged step over the stand-in mount");
        let associated = step_command(&mount, &["--print-ruleset"], None)
            .output()
            .expect("running the privileged step over the stand-in mount");
        assert!(unenrolled.status.success() && associated.status.success());
        let unenrolled = String::from_utf8(unenrolled.stdout).unwrap();
        let associated = String::from_utf8(associated.stdout).unwrap();
        assert_eq!(
            chain_rules(&unenrolled, "classify"),
            chain_rules(&associated, "classify"),
            "the association leaves the classifier's matches as they were"
        );
        let postrouting = chain_rules(&associated, "postrouting");
        assert_eq!(postrouting.len(), 2, "{postrouting:?}");
        assert!(
            postrouting[0].contains(&format!("snat ip to {TEST_COHORT_ADDRESS}"))
                && postrouting[1].contains(&format!("snat ip to {TEST_NODE_PLANE_ADDRESS}")),
            "the association's two reserved addresses are the translation: {postrouting:?}"
        );
        let strip = |ruleset: &str| -> Vec<String> {
            ruleset
                .lines()
                .filter(|line| !line.trim_start().contains("snat ip to"))
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            strip(&unenrolled),
            strip(&associated),
            "nothing but the translation changes between the two renders"
        );
    }

    /// The stand-in tree's deny subtree refuses the probe its leaf, as the kernel does at the
    /// migration's common ancestor.
    #[test]
    fn launch_before_placement_reads_not_per_box() {
        use std::os::unix::fs::PermissionsExt as _;
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipping: root is not refused the probe's leaf by mode bits");
            return;
        }
        let tree = tempfile::tempdir().expect("a temp dir standing in for the tree");
        let root = tree.path();
        installed_cohort(root);
        let deny = root
            .join(sandbox::classifier::BOXES_DIR)
            .join(Verdict::Deny.dir_name());
        std::fs::set_permissions(&deny, std::fs::Permissions::from_mode(0o555))
            .expect("the deny subtree refuses the probe its leaf");
        let decision = decide(root, Some(&mountinfo(root, true)), false, "", || {
            read_filter(root)
        });
        std::fs::set_permissions(&deny, std::fs::Permissions::from_mode(0o755))
            .expect("the subtree is writable again for the temp dir's removal");
        assert!(
            !decision.can_decide_per_box(),
            "a launch before the placement never reads per_box: {decision:?}"
        );
        assert_eq!(
            decision.cause(),
            Some(Cause::ProbeUnreadable),
            "the unplaced probe is the cause the record carries: {decision:?}"
        );
        assert_eq!(
            daemon_fetch_leaf(root),
            None,
            "a fetch in the window records no node-plane leaf for a daemon outside the tree"
        );
    }

    #[test]
    fn node_plane_and_cohort_distinct_sources() {
        let tree = tempfile::tempdir().expect("a temp dir standing in for the tree");
        let root = tree.path();
        let cohort = root.join(sandbox::classifier::BOXES_DIR);
        let daemon = sandbox::classifier::daemon_leaf(root);

        // A daemon leaf under `boxes/` would match the cohort's source translation, and the
        // daemon's own fetches would leave as the cohort.
        assert_eq!(
            daemon.parent(),
            Some(root),
            "the daemon's leaf is one component under the tree root"
        );
        assert!(
            !daemon.starts_with(&cohort),
            "the node plane's leaf is outside the cohort: {}",
            daemon.display()
        );

        for (verdict, id) in [(Verdict::Deny, "a deny-all box"), (Verdict::Allow, "a box")] {
            let leaf = sandbox::classifier::box_leaf(root, id, verdict);
            assert_eq!(
                leaf.parent().and_then(Path::parent),
                Some(cohort.as_path()),
                "the {id}'s leaf is one level under its subtree, which is one \
                 level under the cohort: {}",
                leaf.display()
            );
            assert_ne!(
                leaf, daemon,
                "no box leaf is the node plane's leaf, and vice versa"
            );
        }

        // An entry directly under the cohort would be node-plane traffic wearing the cohort's
        // identity.
        installed_cohort(root);
        let mut children: Vec<String> = std::fs::read_dir(&cohort)
            .expect("the cohort exists")
            .map(|entry| {
                entry
                    .expect("a readable entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        children.sort();
        assert_eq!(
            children,
            [sandbox::config::ALLOW_DIR, sandbox::config::DENY_DIR],
            "the cohort holds the two subtrees and nothing else"
        );

        // The kernel refuses a socket-cgroup match at postrouting, so classification runs at
        // output's mangle priority and postrouting translates by ct mark.
        let rel = tree_root_name();
        let cohort_path = format!("{}/{}", rel, sandbox::classifier::BOXES_DIR);
        let ruleset = rendered_ruleset();
        assert!(
            ruleset.contains("type filter hook output priority mangle"),
            "the classify chain runs at output's mangle priority, ahead of \
             the filter chain and of postrouting: the kernel admits a \
             socket-cgroup match nowhere later: {ruleset}"
        );
        let clear = !TEST_CT_MARK_MASK;
        let cohort_bit = TEST_CT_MARK_MASK & TEST_CT_MARK_MASK.wrapping_neg();
        let node_bit = TEST_CT_MARK_MASK ^ cohort_bit;
        let classify = chain_rules(&ruleset, "classify");
        let cohort_rule = format!(
            "ct state new socket cgroupv2 level {} \"{}\" ct mark set ct mark and 0x{clear:08x} or 0x{cohort_bit:08x}",
            cohort_path.split('/').count(),
            cohort_path,
        );
        let node_plane_rule = format!(
            "ct state new ct mark and 0x{:08x} == 0 socket cgroupv2 level {} \"{}\" \
             ct mark set ct mark and 0x{clear:08x} or 0x{node_bit:08x}",
            TEST_CT_MARK_MASK,
            rel.split('/').count(),
            rel,
        );
        assert_eq!(
            classify.first(),
            Some(&cohort_rule.as_str()),
            "the cohort is classed first, on a new connection, by its \
             subtree at its own level: {classify:?}"
        );
        assert_eq!(
            classify.get(1),
            Some(&node_plane_rule.as_str()),
            "the node plane follows, guarded by the mask so the boxes \
             rule's mark is final: {classify:?}"
        );
        assert_eq!(
            classify.len(),
            2,
            "nothing else is classed: no per-box rule, no uid, no pid: {classify:?}"
        );
        let postrouting = chain_rules(&ruleset, "postrouting");
        assert!(
            !postrouting.iter().any(|rule| rule.contains("socket")),
            "postrouting translates by the mark: a socket-cgroup match there \
             is a rule the kernel has never loaded: {postrouting:?}"
        );
        let cohort_snat = format!(
            "ct mark and 0x{:08x} == 0x{cohort_bit:08x} oifname != \"lo\" snat ip to {}",
            TEST_CT_MARK_MASK, TEST_COHORT_ADDRESS
        );
        let node_plane_snat = format!(
            "ct mark and 0x{:08x} == 0x{node_bit:08x} oifname != \"lo\" snat ip to {}",
            TEST_CT_MARK_MASK, TEST_NODE_PLANE_ADDRESS
        );
        assert_eq!(
            postrouting.first(),
            Some(&cohort_snat.as_str()),
            "the cohort leaves as its own identity, translated by its bit: {postrouting:?}"
        );
        assert_eq!(
            postrouting.get(1),
            Some(&node_plane_snat.as_str()),
            "the node plane leaves as its own, translated by its own bit: {postrouting:?}"
        );
        assert_eq!(
            postrouting.len(),
            2,
            "nothing else is source-translated: no per-box rule, no uid, no pid: {postrouting:?}"
        );
    }

    #[test]
    fn host_ip_deny_all_no_outbound() {
        let deny_all = boxes::EgressPolicy::deny_all();
        assert_eq!(verdict_of(Some(&deny_all)), Verdict::Deny);

        let reachable = boxes::EgressPolicy {
            allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
            ..deny_all.clone()
        };
        let names_only = boxes::EgressPolicy {
            allow_dns_hosts: Some(vec!["example.com".to_string()]),
            ..deny_all.clone()
        };
        let absent = None;
        for (declaration, why) in [
            (Some(&reachable), "a box that allows a subnet"),
            (Some(&names_only), "a box that allows a name"),
            (absent, "a box with no egress section"),
        ] {
            assert_eq!(
                verdict_of(declaration),
                Verdict::Allow,
                "{why} is placed under allow: the deny subtree refuses \
                 everything, and only a declaration that admits nothing is"
            );
        }

        let tree = tempfile::tempdir().expect("a temp dir standing in for the tree");
        let root = tree.path();
        let deny_subtree = root
            .join(sandbox::classifier::BOXES_DIR)
            .join(sandbox::config::DENY_DIR);
        let leaf = sandbox::config::ClassifierLeaf::under(root, "a session", Verdict::Deny);
        assert_eq!(
            leaf.dir().parent(),
            Some(deny_subtree.as_path()),
            "the deny-all box's leaf is a child of the refusing subtree: {}",
            leaf.dir().display()
        );
        assert_ne!(
            leaf.dir().parent(),
            Some(
                root.join(sandbox::classifier::BOXES_DIR)
                    .join(sandbox::config::ALLOW_DIR)
                    .as_path()
            ),
            "the deny-all box's leaf is in the deny subtree alone"
        );

        let rel = tree_root_name();
        let deny_subtree = format!(
            "{}/{}/{}",
            rel,
            sandbox::classifier::BOXES_DIR,
            sandbox::config::DENY_DIR
        );
        let ruleset = rendered_ruleset();
        let output = chain_rules(&ruleset, "output");
        let jump = format!(
            "socket cgroupv2 level {} \"{}\" jump deny_out",
            deny_subtree.split('/').count(),
            deny_subtree
        );
        assert!(
            output.contains(&jump.as_str()),
            "the output chain matches the deny subtree at its own level and \
             routes it to deny_out: {output:?}"
        );
        // The chain rejects rather than drops: a silent drop would hide the refused connections
        // from a diagnostics bundle's daemon log.
        let deny_out = chain_rules(&ruleset, "deny_out");
        assert_eq!(
            deny_out.last(),
            Some(&"reject with icmpx admin-prohibited"),
            "the deny chain ends in an active refusal: {deny_out:?}"
        );
        assert!(
            deny_out.iter().all(|rule| !rule.contains("drop")),
            "nothing in the deny chain drops: {deny_out:?}"
        );
    }

    #[test]
    fn unenforceable_rules_names_deny_subnets_and_partial_allow_lists() {
        let deny_a_range = boxes::EgressPolicy {
            deny_subnets: Some(vec!["0.0.0.0/0".to_string()]),
            ..Default::default()
        };
        assert_eq!(
            unenforceable_rules(Some(&deny_a_range)),
            vec![UnenforceableRule::DenySubnets("0.0.0.0/0".to_string())],
            "a denied range is one unenforceable rule, named with its entry"
        );

        let narrowing = boxes::EgressPolicy {
            deny_subnets: Some(vec!["10.1.0.0/16".to_string(), "10.2.0.0/16".to_string()]),
            allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
            allow_dns_hosts: Some(vec!["example.com".to_string()]),
            allow_protocols: Some(vec![boxes::IpProto::Tcp]),
        };
        let rules = unenforceable_rules(Some(&narrowing));
        assert_eq!(
            rules,
            vec![
                UnenforceableRule::DenySubnets("10.1.0.0/16".to_string()),
                UnenforceableRule::DenySubnets("10.2.0.0/16".to_string()),
                UnenforceableRule::AllowSubnets,
                UnenforceableRule::AllowDnsHosts,
                UnenforceableRule::AllowProtocols,
            ],
            "each rule the classifier cannot enforce is named, by field, \
             entry by entry: {rules:?}"
        );
        let one_range = boxes::EgressPolicy {
            deny_subnets: Some(vec!["0.0.0.0/1".to_string()]),
            allow_subnets: Some(vec![]),
            ..Default::default()
        };
        assert_eq!(
            unenforceable_rules(Some(&one_range)),
            vec![
                UnenforceableRule::DenySubnets("0.0.0.0/1".to_string()),
                UnenforceableRule::AllowSubnets,
            ],
            "the narrowing is named whatever it narrows from"
        );
        let lone_empty_allow_list = boxes::EgressPolicy {
            allow_subnets: Some(vec![]),
            ..Default::default()
        };
        assert_eq!(
            unenforceable_rules(Some(&lone_empty_allow_list)),
            vec![UnenforceableRule::AllowSubnets],
            "a lone present-but-empty allow list is unenforceable, named \
             by the field that carries it: it is not the deny-all shape \
             while the other two allow lists are absent"
        );

        let words = unenforceable_declaration_words(&rules);
        assert!(
            words.contains("deny_subnets 10.1.0.0/16")
                && words.contains("deny_subnets 10.2.0.0/16")
                && words.contains("allow_subnets")
                && words.contains("allow_dns_hosts")
                && words.contains("allow_protocols"),
            "the refusal names every rule: {words}"
        );
        assert!(
            words.contains("--network own_ip") && words.contains("to apply them"),
            "the refusal says own-address boxes enforce these rules: {words}"
        );
        assert!(
            words.contains("Remove them")
                && words.contains("--deny-all-egress")
                && words.contains("egress section")
                && words.contains("--network own_ip")
                && words.contains("can only block all network access")
                && words.contains("it cannot apply these rules"),
            "the refusal says what to do about the rules it named: {words}"
        );
        assert!(
            words.ends_with("an egress section with every allow list empty)."),
            "the words end with the remedy, so what a person reads last is \
             what they can do: {words}"
        );

        assert_eq!(
            refuses_unenforceable_declaration(boxes::NetworkMode::HostNet, true, Some(&narrowing),),
            Some(rules),
            "a per-box host refuses the narrowing over its rules"
        );
        assert_eq!(
            refuses_unenforceable_declaration(boxes::NetworkMode::HostNet, false, Some(&narrowing),),
            None,
            "a host that cannot decide per box keeps the exception, whatever \
             the declaration names"
        );
        for (mode, why) in [
            (boxes::NetworkMode::NoNet, "a none box declares no traffic"),
            (
                boxes::NetworkMode::OwnIp,
                "an own-address box's verdict is its own, on the address it \
                 holds — the declaration is enforced, not refused",
            ),
        ] {
            assert_eq!(
                refuses_unenforceable_declaration(mode, true, Some(&narrowing)),
                None,
                "{why}"
            );
        }
    }

    #[test]
    fn unenforceable_declaration_refusal_is_one_typed_error_for_create_and_launch() {
        let deny_a_range = boxes::EgressPolicy {
            deny_subnets: Some(vec!["0.0.0.0/0".to_string()]),
            ..Default::default()
        };
        let rules = unenforceable_rules(Some(&deny_a_range));
        let refusal = unenforceable_declaration_refusal(&rules);
        assert_eq!(
            refusal.kind(),
            std::io::ErrorKind::InvalidInput,
            "the refusal the create and the launch both return is the \
             create's own typed error — the kind its RPC arm keys on — so \
             the launch's refusal is not an unspecified failure but the \
             same machine-mode code the create's was"
        );
        assert_eq!(
            refusal.to_string(),
            unenforceable_declaration_words(&rules),
            "the typed error carries the one words string both paths say"
        );
    }

    #[test]
    fn unenforceable_refusal_names_the_deny_all_flag() {
        let declaration = boxes::EgressPolicy {
            deny_subnets: Some(vec!["0.0.0.0/0".to_string()]),
            ..Default::default()
        };
        let rules = unenforceable_rules(Some(&declaration));
        let words = unenforceable_declaration_words(&rules);
        let (_, remedy) = words
            .split_once("Remove them")
            .expect("the refusal ends with its remedy");
        assert!(
            remedy.contains("--deny-all-egress"),
            "the remedy names the flag that declares deny-all: {words}"
        );
        assert!(
            remedy.contains("egress section"),
            "the flag names the section form beside it, never in place of \
             it: {words}"
        );
        assert!(
            remedy.contains("--network own_ip"),
            "the mode remedy stays beside the declaration's: {words}"
        );
        assert!(
            words.chars().count() < 300,
            "a one-rule refusal stays a sentence, not a wall: {words}"
        );
    }

    /// The launch reads the section after the in-force default fills absent destination lists in
    /// as empty, but it names only the rules the box declared.
    #[test]
    fn launch_refusal_names_only_declared_rules() {
        let resolve = |declared: &boxes::EgressPolicy| match boxes::effective_egress(
            Some(declared),
            boxes::NetworkMode::HostNet,
            boxes::EgressDefaultPhase::InForce,
            false,
        ) {
            boxes::EffectiveEgress::Declared(section) => section,
            other => panic!("a declared section resolves as declared, got {other:?}"),
        };

        let subnets_only = boxes::EgressPolicy {
            allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
            ..Default::default()
        };
        let resolved = resolve(&subnets_only);
        assert_eq!(
            resolved.allow_dns_hosts,
            Some(Vec::new()),
            "the in-force default fills the absent name list in as empty"
        );
        assert_eq!(
            unenforceable_rules(Some(&resolved)),
            vec![UnenforceableRule::AllowSubnets],
            "the launch names the one flag the box was started with"
        );
        assert_eq!(
            unenforceable_rules(Some(&resolved)),
            unenforceable_rules(Some(&subnets_only)),
            "the launch and the create name the same rules"
        );
        let words = unenforceable_declaration_words(&unenforceable_rules(Some(&resolved)));
        assert!(
            words.contains("allow_subnets") && !words.contains("allow_dns_hosts"),
            "the refusal names only the rule the box declared: {words}"
        );

        let names_only = boxes::EgressPolicy {
            allow_dns_hosts: Some(vec!["example.com".to_string()]),
            ..Default::default()
        };
        let resolved = resolve(&names_only);
        assert_eq!(
            unenforceable_rules(Some(&resolved)),
            vec![UnenforceableRule::AllowDnsHosts],
            "the launch names the one flag the box was started with"
        );
        assert_eq!(
            unenforceable_rules(Some(&resolved)),
            unenforceable_rules(Some(&names_only)),
            "the launch and the create name the same rules"
        );

        let subnets_and_denies = boxes::EgressPolicy {
            allow_subnets: Some(vec!["0.0.0.0/0".to_string()]),
            deny_subnets: Some(vec!["10.0.0.0/8".to_string()]),
            ..Default::default()
        };
        assert_eq!(
            unenforceable_rules(Some(&resolve(&subnets_and_denies))),
            vec![
                UnenforceableRule::DenySubnets("10.0.0.0/8".to_string()),
                UnenforceableRule::AllowSubnets,
            ],
            "every declared rule is named, and no filled-in one"
        );
    }

    #[test]
    fn unenforceable_rules_empty_for_absent_section_and_deny_all() {
        let deny_all = boxes::EgressPolicy::deny_all();
        assert_eq!(
            unenforceable_rules(Some(&deny_all)),
            Vec::new(),
            "the deny-all shape is the deny subtree's own verdict"
        );
        assert_eq!(
            unenforceable_rules(None),
            Vec::new(),
            "an absent section is the default's allow-all"
        );
        let deny_all_plus_denies = boxes::EgressPolicy {
            deny_subnets: Some(vec!["0.0.0.0/0".to_string(), "192.168.0.0/16".to_string()]),
            ..deny_all.clone()
        };
        assert_eq!(
            unenforceable_rules(Some(&deny_all_plus_denies)),
            Vec::new(),
            "a denied range over the deny-all shape subtracts from an \
             admitted set that is already empty"
        );

        for (declaration, why) in [
            (None, "a box with no egress section"),
            (Some(&deny_all), "a box declared deny-all"),
            (
                Some(&deny_all_plus_denies),
                "a deny-all box with denied ranges",
            ),
        ] {
            assert_eq!(
                refuses_unenforceable_declaration(boxes::NetworkMode::HostNet, true, declaration),
                None,
                "{why} is enforceable, so a per-box host refuses it over nothing"
            );
        }
    }

    /// The deny-all carve-out is the answerer's address and port, not the loopback or the host's
    /// resolver. It is read from the rendered table against the daemon's own constants.
    #[test]
    fn host_ip_deny_all_reaches_only_the_answerer() {
        let ruleset = rendered_ruleset();
        let deny_out = chain_rules(&ruleset, "deny_out");

        let answerer = format!(
            "ip daddr {ANSWERER_ADDRESS} udp dport {} accept",
            crate::net::answerer::ANSWERER_PORT
        );
        assert!(
            deny_out.contains(&answerer.as_str()),
            "the deny chain admits the answerer at its own address and port: {deny_out:?}"
        );

        let accepts: Vec<&str> = deny_out
            .iter()
            .filter(|rule| rule.ends_with("accept"))
            .copied()
            .collect();
        assert_eq!(
            accepts,
            [
                "ct state established,related ct direction reply accept",
                answerer.as_str()
            ],
            "the deny chain's accepts are the reply direction and the answerer's, \
             nothing else: {deny_out:?}"
        );
        assert!(
            !deny_out
                .iter()
                .any(|rule| rule.contains("127.0.0.1") && !rule.contains(&answerer)),
            "no rule admits the loopback wide: {deny_out:?}"
        );
    }

    /// The install replaces the table: its batch declares and deletes it inside one `nft -f`
    /// transaction. [`Cause::TableNotEffective`] names re-running the install as the remedy,
    /// which holds only while the load is not add-only.
    #[test]
    fn rendered_ruleset_replaces_the_table_it_loads() {
        let ruleset = rendered_ruleset();
        let mut statements = ruleset
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'));
        assert_eq!(
            statements.next(),
            Some("add table inet minimal_class"),
            "the batch opens by declaring the table: {ruleset}"
        );
        assert_eq!(
            statements.next(),
            Some("delete table inet minimal_class"),
            "and deletes it before re-declaring it, in the same transaction: {ruleset}"
        );
    }

    /// Replies are admitted only in the deny subtree's chain, before the deny verdict. A
    /// direction-less `ct state established` accept would admit flows the box itself originated.
    #[test]
    fn rendered_ruleset_admits_only_reply_direction_in_deny_subtree() {
        let ruleset = rendered_ruleset();
        let reply = "ct state established,related ct direction reply accept";
        let deny_out = chain_rules(&ruleset, "deny_out");
        let admitted = deny_out
            .iter()
            .position(|rule| *rule == reply)
            .unwrap_or_else(|| panic!("the deny chain admits the reply direction: {deny_out:?}"));
        let refused = deny_out
            .iter()
            .position(|rule| rule.starts_with("reject"))
            .unwrap_or_else(|| panic!("the deny chain carries its verdict: {deny_out:?}"));
        assert!(
            admitted < refused,
            "the reply is admitted before the deny verdict: {deny_out:?}"
        );

        for rule in &deny_out {
            if rule.contains("ct state") {
                assert_eq!(
                    *rule, reply,
                    "the chain's one conntrack admission is the reply direction: {deny_out:?}"
                );
            }
            assert!(
                !rule.contains("ct direction original"),
                "the original direction is never admitted, so a flow the box \
                 itself originates is refused: {deny_out:?}"
            );
        }

        for chain in ["output", "dstnat", "classify", "postrouting"] {
            let rules = chain_rules(&ruleset, chain);
            assert!(
                rules.iter().all(|rule| !rule.contains("ct direction")),
                "the reply admission lives in the deny chain alone, not {chain}: {rules:?}"
            );
        }
        let output = chain_rules(&ruleset, "output");
        let jumps: Vec<_> = output.iter().filter(|rule| rule.contains("jump")).collect();
        assert_eq!(
            jumps.len(),
            1,
            "the output chain routes one cgroup to its chain: {output:?}"
        );
        assert!(
            output
                .iter()
                .filter(|rule| !rule.contains("jump"))
                .all(|rule| (rule.contains(QUIC443_BLOCKED_DIR)
                    || rule.contains(&format!("@{QUIC443_LEAF_SET}")))
                    && rule.contains("udp dport 443")),
            "every other output rule is a UDP 443 reject of the blocked leaf or \
             the blocked-leaves set: {output:?}"
        );
        assert!(
            output[0].contains(sandbox::config::DENY_DIR) && output[0].ends_with("jump deny_out"),
            "the one jump is the deny subtree's, so nothing else is decided \
             against a deny-all box: {output:?}"
        );
    }

    #[tokio::test]
    async fn deny_all_host_ip_box_answers_the_proxy() {
        let deny_all = boxes::EgressPolicy::deny_all();
        assert_eq!(verdict_of(Some(&deny_all)), Verdict::Deny);

        let backend_port = crate::net::proxy::spawn_backend().await;
        let registry = std::sync::Arc::new(std::sync::RwLock::new(
            crate::net::dns::HostnameRegistry::new("dev", false),
        ));
        registry
            .write()
            .unwrap()
            .register_host_net(boxes::BoxId::nil(), "denybox");
        let router = crate::net::proxy::Router::new(
            std::sync::Arc::clone(&registry),
            crate::net::switch::proxied_request_verdict,
        );
        let proxy = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("the proxy binds a loopback port");
        let proxy_addr = proxy.local_addr().expect("the proxy's address");
        crate::traced::spawn(crate::net::proxy::serve(proxy, router));
        let answered = crate::net::proxy::proxy_get(
            proxy_addr,
            &format!("denybox.min.internal:{backend_port}"),
        )
        .await;
        assert!(
            answered.contains("200 OK"),
            "a request through the hostname proxy reaches the deny-all box's \
             listener and is answered, got: {answered}"
        );

        let ruleset = rendered_ruleset();
        let deny_out = chain_rules(&ruleset, "deny_out");
        let reply = "ct state established,related ct direction reply accept";
        let admitted = deny_out
            .iter()
            .position(|rule| *rule == reply)
            .unwrap_or_else(|| panic!("the box's answer leg is admitted: {deny_out:?}"));
        let refused = deny_out
            .iter()
            .position(|rule| rule.starts_with("reject"))
            .unwrap_or_else(|| panic!("the deny chain carries its verdict: {deny_out:?}"));
        assert!(
            admitted < refused,
            "the reply is admitted before the deny verdict, so the box's \
             answer to the proxy's connection leaves it: {deny_out:?}"
        );
        assert_eq!(
            deny_out
                .iter()
                .filter(|rule| rule.contains("ct state"))
                .count(),
            1,
            "one conntrack admission, the reply direction, and nothing the box \
             originates: {deny_out:?}"
        );
        assert_eq!(
            deny_out.last(),
            Some(&"reject with icmpx admin-prohibited"),
            "a connect the box itself opens is refused, actively: {deny_out:?}"
        );
    }

    /// Whether a rendered `socket cgroupv2 level <N> "<path>"` match covers `cgroup`, by the
    /// kernel's prefix semantics: the first N components of the socket's cgroup equal the path's.
    fn cgroup_match_covers(rule: &str, cgroup: &str) -> bool {
        let level = rule
            .split("level ")
            .nth(1)
            .and_then(|rest| rest.split(' ').next())
            .and_then(|level| level.parse::<usize>().ok())
            .unwrap_or_else(|| panic!("a rendered match names its level: {rule}"));
        let named = rule
            .split('"')
            .nth(1)
            .unwrap_or_else(|| panic!("a rendered match names its cgroup path: {rule}"))
            .split('/')
            .collect::<Vec<_>>();
        assert_eq!(
            named.len(),
            level,
            "the rendered match's level is the depth of the path it names: {rule}"
        );
        let of = cgroup.split('/').collect::<Vec<_>>();
        of.len() >= level && of[..level] == named[..]
    }

    #[derive(Clone, Default)]
    struct LogCapture(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl LogCapture {
        fn contents(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    impl std::io::Write for LogCapture {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl tracing_subscriber::fmt::MakeWriter<'_> for LogCapture {
        type Writer = LogCapture;
        fn make_writer(&self) -> Self::Writer {
            self.clone()
        }
    }

    #[test]
    fn daemon_fetch_survives_cohort_deny() {
        let mount = standin_mount();
        let root = mount.root.clone();
        installed_cohort(&root);
        let deny_all = boxes::EgressPolicy::deny_all();
        assert_eq!(
            verdict_of(Some(&deny_all)),
            Verdict::Deny,
            "the resident box is declared deny-all, so its leaf sits in the \
             subtree the refusing rule matches"
        );
        let resident = sandbox::classifier::create_box_leaf(&root, "a session", Verdict::Deny)
            .expect("the launch makes the deny-all box's leaf");

        // The delegation files are modelled into the leaf because nothing behind the stand-in
        // makes them at mkdir.
        let daemon = sandbox::classifier::daemon_leaf(&root);
        std::fs::create_dir_all(&daemon).expect("the step makes the daemon's own leaf");
        model_delegation_files(&daemon);
        sandbox::classifier::enter_daemon_leaf(&root)
            .expect("the daemon enters its own leaf, in the tree the box is resident in");

        // Over the stand-in tree this leg shows only the daemon's placement: no table is loaded,
        // so it claims nothing about enforcement.
        let registry = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .expect("a loopback listener standing in for the registry host");
        let fetched = registry.local_addr().expect("the registry host's address");
        let fetch = TcpStream::connect(fetched).expect(
            "the daemon opens the fetch's connection from its own leaf, \
             which sits beside the cohort rather than inside it",
        );
        drop(fetch);

        let mount_root = mount
            .root
            .parent()
            .expect("the tree root sits on the cgroup2 mount")
            .to_path_buf();
        let rendered = |cgroup: &Path| {
            cgroup
                .strip_prefix(&mount_root)
                .expect("the cgroup is under the mount the table renders from")
                .to_string_lossy()
                .into_owned()
        };
        let box_path = rendered(&resident);
        let daemon_path = rendered(&daemon);

        let ruleset = rendered_ruleset();
        let output = chain_rules(&ruleset, "output");
        // Three rules: the deny subtree's refusal, the UDP 443 rule on the blocked leaf, and the
        // same rule on the blocked-leaves set.
        assert_eq!(
            output.len(),
            3,
            "the deny subtree's rule and the blocked leaf's: {output:?}"
        );
        assert!(
            output[2].contains(&format!("@{QUIC443_LEAF_SET}")),
            "the third rule is keyed on the blocked-leaves set: {}",
            output[2]
        );
        let refusing = output[0];
        assert!(
            !cgroup_match_covers(output[1], &daemon_path),
            "the blocked leaf's rule cannot reach the daemon's leaf \
             ({daemon_path}): {}",
            output[1]
        );
        let deny_subtree = rendered(
            resident
                .parent()
                .expect("the box's leaf sits in the deny subtree"),
        );
        assert!(
            refusing.contains(&format!("\"{deny_subtree}\"")),
            "the refusing rule matches the deny subtree the resident box's leaf \
             is in: {refusing}"
        );
        assert!(
            cgroup_match_covers(refusing, &box_path),
            "the refusing rule reaches the deny-all box's own leaf ({box_path}): {refusing}"
        );
        assert!(
            !cgroup_match_covers(refusing, &daemon_path),
            "the refusing rule cannot reach the daemon's leaf ({daemon_path}), \
             so no connection the daemon opens is routed into the chain that \
             refuses: {refusing}"
        );

        // A cohort rule rendered at the slice instead would take the daemon's leaf in, and these
        // assertions fail when it does.
        let classify = chain_rules(&ruleset, "classify");
        let cohort = classify.first().copied().unwrap_or_else(|| {
            panic!("the cohort is classed by the chain's first rule: {classify:?}")
        });
        assert!(
            cgroup_match_covers(cohort, &box_path),
            "the cohort's classify rule, the final mark's setter, covers the \
             deny-all box's leaf ({box_path}): {cohort}"
        );
        assert!(
            !cgroup_match_covers(cohort, &daemon_path),
            "the cohort's classify rule cannot cover the daemon's leaf \
             ({daemon_path}), so the daemon's fetch is never classed as the \
             cohort's: {cohort}"
        );

        let node_plane = classify
            .iter()
            .find(|rule| rule.contains(&format!("\"{}\"", tree_root_name())))
            .unwrap_or_else(|| panic!("the node plane is classed by its own rule: {classify:?}"));
        assert!(
            cgroup_match_covers(node_plane, &daemon_path),
            "the node plane's rule matches the daemon's own leaf \
             ({daemon_path}), so the daemon's fetch is classed as the node \
             plane's: {node_plane}"
        );

        let box_id = resident
            .file_name()
            .and_then(|n| n.to_str())
            .expect("the box's leaf is named with its id")
            .to_owned();
        let leaf = daemon_fetch_leaf(&root);
        assert_eq!(
            leaf,
            Some(sandbox::classifier::DAEMON_LEAF),
            "the daemon that entered its own leaf above reads back as in it, \
             which is the premise the record's leaf field is about to claim"
        );
        let log = LogCapture::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(log.clone())
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let second = "pkgs.min.internal";
        let fetched_object = "jq";
        let second_object = "index";
        record_node_plane_fetch(&box_id, leaf, &fetched.to_string(), fetched_object);
        record_node_plane_fetch(&box_id, leaf, second, second_object);
        let recorded = log.contents();
        let lines: Vec<&str> = recorded
            .lines()
            .filter(|line| line.contains("node-plane traffic"))
            .collect();
        assert_eq!(
            lines.len(),
            2,
            "one record per fetch, two fetches: {recorded}"
        );
        for (line, (host, object)) in lines.iter().zip([
            (&fetched.to_string(), fetched_object),
            (&second.to_string(), second_object),
        ]) {
            assert!(
                line.contains("INFO"),
                "the record is at the level a bundle's tail reads: {line}"
            );
            assert!(
                line.contains(host.as_str()),
                "the record names the host fetched: {line}"
            );
            assert!(
                line.contains(sandbox::classifier::DAEMON_LEAF),
                "the record names the leaf the fetch left from: {line}"
            );
            assert!(
                line.contains(box_id.as_str()),
                "the record names the box the fetch was made for: {line}"
            );
            assert!(
                line.contains(object),
                "the record names the object fetched: {line}"
            );
        }
        assert!(
            lines[0].contains(&fetched.to_string()) && !lines[0].contains(second),
            "the first record is the first fetch, not a summary: {lines:?}"
        );
    }

    #[test]
    fn a_record_names_a_leaf_only_where_the_daemon_stands_in_one() {
        let mount = standin_mount();
        let root = mount.root.clone();
        installed_cohort(&root);
        let daemon = sandbox::classifier::daemon_leaf(&root);
        std::fs::create_dir_all(&daemon).expect("the step makes the daemon's own leaf");
        model_delegation_files(&daemon);

        assert_eq!(
            daemon_fetch_leaf(&root),
            None,
            "a daemon outside its own leaf has no leaf of its own to name, \
             which is the fact the record below must spell rather than assume"
        );
        let (log, guard) = capture_node_plane_log();
        record_node_plane_fetch(
            "a session",
            daemon_fetch_leaf(&root),
            "cache.min.internal",
            "jq",
        );
        let unplaced = the_one_record(&log);
        assert!(
            unplaced.contains("INFO"),
            "the record is at the level a bundle's tail reads: {unplaced}"
        );
        assert!(
            !unplaced.contains("leaf="),
            "the record names no leaf where the daemon stands in none: {unplaced}"
        );
        assert!(
            unplaced.contains("stands in no classifier leaf of its own"),
            "the record says why it names no leaf, so the absence reads as a \
             fact about the host and not as a field that went missing: {unplaced}"
        );
        assert!(
            unplaced.contains("never the box's"),
            "the claim that holds on every host is made on this one too: {unplaced}"
        );
        for needle in ["box_id=a session", "host=cache.min.internal", "object=jq"] {
            assert!(
                unplaced.contains(needle),
                "the record still names the {needle} of the fetch: {unplaced}"
            );
        }
        drop(guard);

        sandbox::classifier::enter_daemon_leaf(&root)
            .expect("the daemon enters its own leaf over the stand-in tree");
        assert_eq!(
            daemon_fetch_leaf(&root),
            Some(sandbox::classifier::DAEMON_LEAF),
            "the daemon that entered its leaf reads back as in it"
        );
        let (log, guard) = capture_node_plane_log();
        record_node_plane_fetch(
            "a session",
            daemon_fetch_leaf(&root),
            "cache.min.internal",
            "jq",
        );
        let placed = the_one_record(&log);
        assert!(
            placed.contains("leaf=daemon"),
            "the record names the leaf the fetch left from, where the daemon \
             stands in one: {placed}"
        );
        assert!(
            placed.contains("from its own leaf beside the cohort"),
            "the record claims the leaf-beside-the-cohort placement where \
             there is a leaf to claim it from: {placed}"
        );
        drop(guard);

        let bare = tempfile::tempdir().expect("a bare stand-in tree, nothing installed in it");
        let slice = std::path::Path::new(sandbox::classifier::TREE_ROOT)
            .file_name()
            .expect("the tree root is a path with a name");
        assert_eq!(
            daemon_fetch_leaf(&bare.path().join(slice)),
            None,
            "a host without the step's tree has no leaf of the daemon's"
        );
    }

    fn capture_node_plane_log() -> (LogCapture, tracing::subscriber::DefaultGuard) {
        let log = LogCapture::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(log.clone())
            .with_ansi(false)
            .finish();
        let guard = tracing::subscriber::set_default(subscriber);
        (log, guard)
    }

    fn the_one_record(log: &LogCapture) -> String {
        let recorded = log.contents();
        let lines: Vec<&str> = recorded
            .lines()
            .filter(|line| line.contains("node-plane traffic"))
            .collect();
        assert_eq!(lines.len(), 1, "one record for one fetch: {recorded}");
        lines[0].to_owned()
    }

    #[test]
    fn cache_host_reads_https_host_and_gcs_bucket() {
        let mirror = AnyUrl::Https(
            common::fetchers::ReqwestUrl::try_from(
                "https://cache.example.com:8443/prefix/index.shisha",
            )
            .expect("the configured remote cache's mirror URL parses"),
        );
        assert_eq!(
            cache_host(&mirror),
            "cache.example.com:8443",
            "the mirror's host keeps its own non-default port: the path is \
             never part of the host a fetch leaves for, but a port is"
        );
        let default = AnyUrl::Https(
            common::fetchers::ReqwestUrl::try_from(
                "https://cache.example.com:443/prefix/index.shisha",
            )
            .expect("the default-port mirror URL parses"),
        );
        assert_eq!(
            cache_host(&default),
            "cache.example.com",
            "the mirror's host drops https's own default port: 443 is what \
             the scheme already says"
        );
        let bare = AnyUrl::Https(
            common::fetchers::ReqwestUrl::try_from("https://cache.example.com/prefix/index.shisha")
                .expect("the portless mirror URL parses"),
        );
        assert_eq!(
            cache_host(&bare),
            "cache.example.com",
            "a mirror that spells no port is named without one"
        );
        let ipv6 = AnyUrl::Https(
            common::fetchers::ReqwestUrl::try_from("https://[::1]:8080/prefix/index.shisha")
                .expect("the IPv6 mirror URL parses"),
        );
        assert_eq!(
            cache_host(&ipv6),
            "[::1]:8080",
            "host_str keeps an IPv6 mirror's brackets, so its port reads apart from the address"
        );
        let bucket = AnyUrl::Gcs(common::fetchers::GcsUrl {
            bucket: "projects/_/buckets/minimal-cache".to_string(),
            object: String::new(),
        });
        assert_eq!(
            cache_host(&bucket),
            "projects/_/buckets/minimal-cache",
            "a GCS location's host is the bucket it names"
        );
    }

    /// A root lane delegates to an id its user namespace map carries, because a numeric chown to
    /// an unmapped id fails with EINVAL.
    #[test]
    fn a_root_lane_delegates_to_an_id_its_map_carries() {
        assert_eq!(
            mapped_non_root_id("0          0          4294967295\n"),
            Some(1),
            "a full map carries every id, so the smallest non-root one is the \
             answer, padded columns and all"
        );
        assert_eq!(
            mapped_non_root_id("0 0 65536\n"),
            Some(1),
            "a container's default map carries the ids below its count"
        );
        assert_eq!(
            mapped_non_root_id("1000 10001 1\n"),
            Some(1000),
            "a restricted map carries one id, and that one is the answer \
             even though it is not small"
        );
        assert_eq!(
            mapped_non_root_id("0 10001 1\n"),
            None,
            "a map that carries only root gives a root lane nothing to \
             delegate to, and the fallback stands in"
        );
        assert_eq!(
            mapped_non_root_id("not a map at all\n"),
            None,
            "an unparseable map reads as empty, never as root"
        );
    }

    /// Both lanes' text comes from `render_ruleset`, so a digest over each is the same and covers
    /// exactly the bytes the lane piped to `nft`.
    #[test]
    fn ruleset_digest_covers_bytes_piped_to_nft_in_both_lanes() {
        let stub = tempfile::tempdir().expect("a temp dir holding the recording nft");
        std::fs::write(
            stub.path().join("nft"),
            "#!/bin/sh\n\
             [ \"$1\" = \"-f\" ] && [ -n \"${2:-}\" ] && cat \"$2\" >\"${0%/*}/nft.input\"\n\
             exit 0\n",
        )
        .expect("writing the recording stub");
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                stub.path().join("nft"),
                std::fs::Permissions::from_mode(0o755),
            )
            .expect("the recording stub is executable");
        }
        let guest_mount = standin_mount();
        let guest_nft = tempfile::tempdir().expect("a temp dir holding the guest's recording nft");
        let nft = recording_nft(guest_nft.path(), &[]);
        let params = guest_params(
            &guest_mount,
            Some(&guest_mount.mountinfo),
            TEST_COHORT_ADDRESS
                .parse()
                .expect("the harness cohort address"),
            TEST_NODE_PLANE_ADDRESS
                .parse()
                .expect("the harness node-plane address"),
        );
        let loaded = load_guest_table(&guest_bash(), &nft, &params)
            .expect("the guest's load runs over a stub that accepts it");
        let calls = nft_calls(guest_nft.path());
        assert_eq!(
            calls.len(),
            2,
            "the guest's load is a check and then a load: {calls:?}"
        );
        assert_eq!(
            calls[0].1, calls[1].1,
            "one render's bytes reach the guest's nft twice, never a re-render"
        );
        let guest_piped = calls[1].1.clone();
        assert_eq!(
            loaded.digest,
            sha256_hex(&guest_piped),
            "the digest the boot logs covers exactly the bytes piped to the load"
        );

        let print_mount = standin_mount();
        let dscp = boxes::core::egress::BOX_COHORT_DSCP.to_string();
        let lane = guest_proxy_listener().to_string();
        let printed = run_step(
            &print_mount,
            &[
                "--print-ruleset",
                GUEST_RESOLVER_FLAGS[0],
                GUEST_RESOLVER_FLAGS[1],
                "--cohort-dscp",
                &dscp,
                "--proxy-lane",
                &lane,
            ],
            None,
        );
        assert!(
            printed.status.success(),
            "the step's print mode renders the guest's parameters: {}",
            String::from_utf8_lossy(&printed.stderr),
        );
        let printed = String::from_utf8(printed.stdout).expect("the rendered ruleset is text");
        assert_eq!(
            blake3::hash(&guest_piped),
            blake3::hash(printed.as_bytes()),
            "the bytes the guest's boot pipes are the one rendered text in \
             both lanes:\n-- piped --\n{}-- printed --\n{printed}",
            String::from_utf8_lossy(&guest_piped),
        );
        assert!(
            printed.contains("ct state established,related ct direction reply accept"),
            "the reply admission is part of the one rendered text: {printed}"
        );
        let mount = standin_mount();
        // The install delegates to a non-root account even on a root lane, because the step
        // refuses to delegate to root. The guest's render names the box mark, so the install gets
        // the same flags.
        let installed = run_install_with(
            &mount,
            &[
                GUEST_RESOLVER_FLAGS[0],
                GUEST_RESOLVER_FLAGS[1],
                GUEST_RESOLVER_FLAGS[2],
                GUEST_RESOLVER_FLAGS[3],
                "--cohort-dscp",
                &dscp,
                "--proxy-lane",
                &lane,
            ],
            stub.path(),
        );
        assert!(
            installed.status.success(),
            "the install lays out its tree and hands its one transaction to nft: {}{}",
            String::from_utf8_lossy(&installed.stdout),
            String::from_utf8_lossy(&installed.stderr),
        );
        let piped = std::fs::read_to_string(stub.path().join("nft.input"))
            .expect("the recording stub captured the bytes nft was handed");
        assert_eq!(
            blake3::hash(piped.as_bytes()),
            blake3::hash(printed.as_bytes()),
            "the bytes the install pipes are the one rendered text in both \
             lanes:\n-- piped --\n{piped}-- printed --\n{printed}"
        );
        assert!(
            piped.contains("ct state established,related ct direction reply accept"),
            "the reply admission is part of the one rendered text: {piped}"
        );
        let reported = String::from_utf8_lossy(&installed.stdout);
        let reported = reported
            .split_once("sha256 ")
            .and_then(|(_, tail)| tail.split_once(','))
            .map(|(digest, _)| digest.to_string())
            .expect("the install prints the digest of the bytes it piped");
        assert_eq!(
            reported, loaded.digest,
            "the install's digest and the guest load's digest cover the same \
             bytes"
        );
    }

    /// The reading of a loaded table: every probed family refused with an errno in the reject set
    /// (`icmpx admin-prohibited` is EHOSTUNREACH over IPv4 and EACCES over IPv6).
    fn refused_reading() -> Reading {
        Reading::Refused(vec![
            (Family::V4, Observed::Refused(libc::EHOSTUNREACH)),
            (Family::V6, Observed::Refused(libc::EACCES)),
        ])
    }

    #[test]
    fn decide_names_the_cause_and_the_command_that_ends_it() {
        let tree = tempfile::tempdir().expect("a temp dir standing in for the tree");
        let root = tree.path();

        let undelegated = decide(
            root,
            Some(&mountinfo(root, false)),
            false,
            "",
            refused_reading,
        );
        assert!(
            !undelegated.can_decide_per_box(),
            "a cgroup2 without nsdelegate decides nothing per box"
        );
        let cause = undelegated.cause().expect("the cause is named");
        assert_eq!(cause, Cause::CannotConfine, "the cause is the confinement");
        assert!(
            cause.install_command().is_none(),
            "no install command is named for a host that cannot confine a box"
        );
        assert_eq!(
            decide(
                root,
                Some(&mountinfo(root, false)),
                true,
                "",
                refused_reading
            )
            .cause(),
            Some(Cause::CannotConfine),
            "the guest answers the confinement question the same way"
        );

        let step_missing = decide(
            root,
            Some(&mountinfo(root, true)),
            false,
            "",
            refused_reading,
        );
        let cause = step_missing
            .cause()
            .expect("a host with no step names the step");
        assert_eq!(
            cause,
            Cause::StepNotInstalled,
            "the subtrees and the marker are the step's to install"
        );
        let command = cause
            .install_command()
            .expect("the step's cause is the one a command ends");
        assert_eq!(
            command, "min finalize-install",
            "the command is the one a person runs, spelled exactly: {command}"
        );

        // A guest's missing table is its image's half, and no installer exists inside a microVM,
        // so no command is named.
        let guest_unloaded = decide(
            root,
            Some(&mountinfo(root, true)),
            true,
            "",
            refused_reading,
        );
        assert_eq!(
            guest_unloaded.cause(),
            Some(Cause::GuestTableNotLoaded),
            "the guest's missing table is its image's own half"
        );
        let detail = guest_unloaded.cause().expect("the cause is named").detail();
        assert!(
            detail.contains("not available yet"),
            "the guest's cause names the interim: {detail}"
        );
        assert!(
            !detail.contains("broken"),
            "the interim is not a broken image: {detail}"
        );
        assert!(
            !guest_unloaded.can_decide_per_box(),
            "a guest whose table is not loaded decides nothing per box, \
             whatever its tree looks like"
        );
        assert!(
            guest_unloaded
                .cause()
                .expect("the cause is named")
                .install_command()
                .is_none(),
            "no install command is named inside a guest"
        );

        installed_cohort(root);
        std::fs::remove_dir_all(root.join(sandbox::classifier::TABLE_MARKER))
            .expect("removing the marker");
        assert_eq!(
            decide(
                root,
                Some(&mountinfo(root, true)),
                false,
                "",
                refused_reading
            )
            .cause(),
            Some(Cause::StepNotInstalled),
            "the table's marker is the step's half too, on the native host"
        );
        assert_eq!(
            decide(
                root,
                Some(&mountinfo(root, true)),
                true,
                "",
                refused_reading
            )
            .cause(),
            Some(Cause::GuestTableNotLoaded),
            "and the guest's subtrees alone do not decide anything per box \
             in it either"
        );

        // A marker without the recorded mask is an unfinished install.
        std::fs::remove_dir_all(root.join(TEST_CT_MARK_RECORD))
            .expect("removing the recorded mask");
        std::fs::create_dir_all(root.join(sandbox::classifier::TABLE_MARKER))
            .expect("the step writes the table's marker");
        assert_eq!(
            decide(
                root,
                Some(&mountinfo(root, true)),
                false,
                "",
                refused_reading
            )
            .cause(),
            Some(Cause::StepNotInstalled),
            "a marker without the recorded mask beside it decides nothing \
             per box: the step did not finish"
        );
        std::fs::create_dir_all(root.join(TEST_CT_MARK_RECORD))
            .expect("the step records the mask beside the marker");
        std::fs::rename(
            root.join(TEST_CT_MARK_RECORD),
            root.join("ct-mark-mask-not-a-mask"),
        )
        .expect("malforming the recorded mask");
        assert_eq!(
            decide(
                root,
                Some(&mountinfo(root, true)),
                false,
                "",
                refused_reading
            )
            .cause(),
            Some(Cause::StepNotInstalled),
            "a recorded mask the probe cannot parse is no classification"
        );
        std::fs::rename(
            root.join("ct-mark-mask-not-a-mask"),
            root.join(TEST_CT_MARK_RECORD),
        )
        .expect("restoring the recorded mask");
        std::fs::create_dir_all(root.join("ct-mark-mask-0x0000c000"))
            .expect("a second recorded mask");
        assert_eq!(
            decide(
                root,
                Some(&mountinfo(root, true)),
                false,
                "",
                refused_reading
            )
            .cause(),
            Some(Cause::StepNotInstalled),
            "two recorded masks are no mask: the step did not finish"
        );
        std::fs::remove_dir_all(root.join("ct-mark-mask-0x0000c000"))
            .expect("removing the second recorded mask");

        // The guest's recheck lists the table with `nft list`, which no test host can answer, so
        // the listing is handed in (see `guest_decide_rechecks_table_not_only_marker`).
        std::fs::create_dir_all(root.join(sandbox::classifier::TABLE_MARKER))
            .expect("the step writes the table's marker");
        assert_eq!(
            decide(
                root,
                Some(&mountinfo(root, true)),
                false,
                "",
                refused_reading
            )
            .cause(),
            Some(Cause::RulesOutOfDate),
            "a decided native host whose table records no rules version names it"
        );
        std::fs::create_dir_all(root.join(format!("{RULES_VERSION_RECORD_PREFIX}{RULES_VERSION}")))
            .expect("the step records the rules version");
        let decided = decide(
            root,
            Some(&mountinfo(root, true)),
            false,
            "",
            refused_reading,
        );
        assert!(
            decided.can_decide_per_box(),
            "a confining native host with the step installed and its table \
             refusing decides per box"
        );
        assert_eq!(
            decided.cause(),
            None,
            "a decided native host names no cause"
        );
        let guest_decided = decide_over(
            root,
            Some(&mountinfo(root, true)),
            true,
            "",
            refused_reading,
            || Listing::Listed,
        );
        assert!(
            guest_decided.can_decide_per_box(),
            "a confining guest with its table loaded, listed and refusing \
             decides per box"
        );
        assert_eq!(
            guest_decided.cause(),
            None,
            "a decided guest names no cause"
        );

        let marker_only = decide(root, Some(&mountinfo(root, true)), false, "", || {
            Reading::NotRefused {
                because: "127.0.0.1 connected".to_string(),
                families: vec![(Family::V4, Observed::Connected)],
            }
        });
        assert!(
            !marker_only.can_decide_per_box(),
            "a marker that survived its table decides nothing"
        );
        let cause = marker_only.cause().expect("the cause is named");
        assert_eq!(
            cause,
            Cause::TableNotEffective,
            "the marker is not the verdict"
        );
        let detail = cause.detail();
        assert!(
            detail.contains("marked loaded") && detail.contains("was not refused"),
            "the cause names what the marker said and what the probe read: {detail}"
        );
        assert!(
            cause.install_command().is_none(),
            "the marker the install's item reads is present, so the install is a \
             no-op here, not a reload: no command is named"
        );

        let unreadable = decide(root, Some(&mountinfo(root, true)), false, "", || {
            Reading::Inconclusive {
                because: "the leg on 127.0.0.1 was not placed, errno 13".to_string(),
            }
        });
        assert!(
            !unreadable.can_decide_per_box(),
            "an unreadable table is not a decided one"
        );
        let cause = unreadable.cause().expect("the cause is named");
        assert_eq!(
            cause,
            Cause::ProbeUnreadable,
            "the unreadable table is its own cause"
        );
        let detail = cause.detail();
        assert!(
            detail.contains("could not be read") && detail.contains("unknown"),
            "the cause says what is unknown, not what is missing: {detail}"
        );
        assert!(
            cause.install_command().is_none(),
            "no install command is named for a probe that could not run"
        );
    }

    #[test]
    fn the_cause_names_what_happens_to_the_box_on_each_host() {
        for (cause, why) in [
            (Cause::StepNotInstalled, "a host without the step"),
            (Cause::CannotConfine, "a host that cannot confine a box"),
            (
                Cause::GuestTableNotLoaded,
                "a native host, which cannot read this cause (decide spells \
                 the same state StepNotInstalled there)",
            ),
        ] {
            assert_eq!(
                cause.host_ip_box_outcome(false),
                "its host-address boxes run unenforced",
                "natively, {why} is the exception, never a refusal"
            );
        }
        for (cause, why) in [
            (
                Cause::TableNotEffective,
                "a host whose marker survived its table",
            ),
            (Cause::ProbeUnreadable, "a host whose probe read nothing"),
        ] {
            assert_eq!(
                cause.host_ip_box_outcome(false),
                "its deny-all host-address boxes are refused and its other \
                 host-address boxes run unenforced",
                "natively, {why} refuses the deny-all box rather than run it \
                 on a refusal nothing is making, and runs the rest"
            );
        }
        assert_eq!(
            Cause::CannotConfine.host_ip_box_outcome(true),
            "its host-address boxes are refused: it cannot place one in a \
             leaf that confines",
            "a guest that cannot confine a box has no leaf to decide anything in"
        );
        for (cause, why) in [
            (Cause::GuestTableNotLoaded, "the interim"),
            (
                Cause::TableNotEffective,
                "a table whose refusal is not in force",
            ),
            (Cause::ProbeUnreadable, "an effect the host could not read"),
        ] {
            assert_eq!(
                cause.host_ip_box_outcome(true),
                "its deny-all host-address boxes are refused and its other \
                 host-address boxes run unenforced",
                "{why} refuses the deny-all box and runs the rest"
            );
        }
    }

    /// A `per_box` reading is built only from refusals the loaded chain reads as (EHOSTUNREACH
    /// over IPv4 loopback, EACCES over IPv6, EPERM from a security module), and only when every
    /// probed family was refused that way, because a connection that completed on any family is a
    /// full bypass.
    #[test]
    fn a_per_box_reading_rests_only_on_the_set_the_chain_reads_as() {
        let legs = [
            (Family::V4, Observed::Refused(libc::EHOSTUNREACH)),
            (Family::V6, Observed::Refused(libc::EACCES)),
        ];
        let reading = Reading::of(&legs);
        let carried = match &reading {
            Reading::Refused(families) => families.clone(),
            other => panic!("two in-set refusals read as the table refusing: {other:?}"),
        };
        assert_eq!(
            carried, legs,
            "the reading carries the evidence it rests on, per family"
        );
        let record = reading.record();
        for (family, errno) in [("127.0.0.1", libc::EHOSTUNREACH), ("::1", libc::EACCES)] {
            assert!(
                record.contains(family) && record.contains(&format!("errno {errno}")),
                "the record names what {family} read, errno included: {record}"
            );
        }

        let permed = [
            (Family::V4, Observed::Refused(libc::EPERM)),
            (Family::V6, Observed::Refused(libc::EHOSTUNREACH)),
        ];
        assert!(
            matches!(Reading::of(&permed), Reading::Refused(_)),
            "EPERM is in the set the loaded chain reads as"
        );

        let v4_only = [(Family::V4, Observed::Refused(libc::EHOSTUNREACH))];
        assert!(
            matches!(Reading::of(&v4_only), Reading::Refused(_)),
            "a family not enabled on this host is not read, and the one read \
             decides"
        );

        // A completed connection, a leg that never reported, or an errno outside the set
        // (ECONNREFUSED is the probe's own listener gone, ENETUNREACH a routing answer) settles
        // the reading as not refused, on any family.
        for (observed, why) in [
            (Observed::Connected, "a connection the filter admitted"),
            (Observed::TimedOut, "a leg that never reported"),
            (
                Observed::Refused(libc::ECONNREFUSED),
                "the probe's own listener gone",
            ),
            (Observed::Refused(libc::ENETUNREACH), "a routing answer"),
        ] {
            for family in [Family::V4, Family::V6] {
                let (other, errno) = if family == Family::V4 {
                    (Family::V6, libc::EACCES)
                } else {
                    (Family::V4, libc::EHOSTUNREACH)
                };
                let legs = [(other, Observed::Refused(errno)), (family, observed)];
                match Reading::of(&legs) {
                    Reading::NotRefused { because, .. } => assert!(
                        because.starts_with(family.name()),
                        "{why} on {} settles the reading, in its own words: \
                         {because}",
                        family.name()
                    ),
                    other => panic!(
                        "{why} on {} voids the reading, not {other:?}",
                        family.name()
                    ),
                }
            }
        }

        let unplaced = [
            (Family::V4, Observed::Unplaced(libc::EACCES)),
            (Family::V6, Observed::Unplaced(libc::EACCES)),
        ];
        match Reading::of(&unplaced) {
            Reading::Inconclusive { because } => assert!(
                because.contains("was not placed"),
                "the unreadable legs are named: {because}"
            ),
            other => panic!("a probe that placed no child read nothing: {other:?}"),
        }
        let mixed = [
            (Family::V4, Observed::Refused(libc::EHOSTUNREACH)),
            (Family::V6, Observed::Unplaced(libc::EACCES)),
        ];
        assert!(
            matches!(Reading::of(&mixed), Reading::Inconclusive { .. }),
            "a refused leg does not stand in for a family the probe could not \
             read"
        );
        assert!(
            matches!(Reading::of(&[]), Reading::Inconclusive { .. }),
            "a probe with no family to read knows nothing"
        );
    }

    /// The control leg runs first: a listener the daemon cannot reach says nothing about the
    /// filter, so the reading is inconclusive and no probe child is forked.
    #[test]
    fn a_listener_the_daemon_cannot_reach_reads_as_inconclusive() {
        let tree = tempfile::tempdir().expect("a temp dir standing in for the tree");
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .expect("a loopback listener to point the probe at");
        let addr = listener.local_addr().expect("the dead listener's address");
        drop(listener);
        match probe_effect(tree.path(), &[(Family::V4, addr)], Leg::Stream) {
            Reading::Inconclusive { because } => assert!(
                because.contains("the daemon's own connect"),
                "the reading names the control leg that failed: {because}"
            ),
            other => panic!("a dead listener is inconclusive, not {other:?}"),
        }
        assert!(
            !probe_leaf(tree.path()).exists(),
            "the control leg runs before any child is placed"
        );
    }

    /// A marker with no refusing table behind it decides nothing. A stand-in tree has the step's
    /// half but no loaded table, as a real tree does when a reboot lost the table.
    #[test]
    fn a_marker_survives_its_table_but_decides_nothing() {
        let tree = tempfile::tempdir().expect("a temp dir standing in for the tree");
        let root = tree.path();
        installed_cohort(root);
        // Behind no table every leg must connect with its own answer, not the deadline's. A leg
        // that cannot reach its listener reads as `TimedOut` and is invisible in the decision.
        let began = std::time::Instant::now();
        let reading = read_filter(root);
        let elapsed = began.elapsed();
        let legs = reading.legs();
        assert!(
            legs.contains(&(Family::V4, Observed::Connected)),
            "the leg on 127.0.0.1 connects behind no table: {legs:?}"
        );
        for (family, observed) in &legs {
            assert_eq!(
                *observed,
                Observed::Connected,
                "every family the probe bound — {} among them — connects \
                 behind no table: {legs:?}",
                family.name()
            );
        }
        assert!(
            elapsed < PROBE_DEADLINE,
            "the probe ends with its legs' answers, not with the deadline: \
             {elapsed:?} for {legs:?}"
        );
        let decision = decide(root, Some(&mountinfo(root, true)), false, "", || {
            reading.clone()
        });
        assert!(
            !decision.can_decide_per_box(),
            "the marker's claim is cross-checked against the table's own \
             effect, and there is no refusal behind it"
        );
        assert_eq!(
            decision.cause(),
            Some(Cause::TableNotEffective),
            "a marker that survived its table is its own cause"
        );
        assert!(
            !probe_leaf(root).exists(),
            "the probe removes the throwaway leaf it placed its child in"
        );
    }

    /// Concurrent probes share the daemon's one pid-named leaf. Each must read the table's
    /// effect, not `EEXIST` from another probe's leaf.
    #[test]
    fn concurrent_probes_in_one_daemon_each_read_the_effect() {
        let tree = tempfile::tempdir().expect("a temp dir standing in for the tree");
        let root = tree.path();
        installed_cohort(root);
        let readings = std::thread::scope(|scope| {
            let probes: Vec<_> = (0..8).map(|_| scope.spawn(|| read_filter(root))).collect();
            probes
                .into_iter()
                .map(|probe| probe.join().expect("a probe thread does not panic"))
                .collect::<Vec<_>>()
        });
        for reading in &readings {
            assert!(
                matches!(reading, Reading::NotRefused { .. }),
                "every concurrent probe reads the effect behind no table, not \
                 an unreadable leaf: {reading:?}"
            );
        }
        assert!(
            !probe_leaf(root).exists(),
            "the last probe removes the shared leaf"
        );
    }

    /// A launch reads the decision fresh over its tree, because a table can go away between
    /// launches and a kept decision would outlive its probe. The stand-in tree is outside the
    /// host's mount table, so both readings give `CannotConfine`.
    #[test]
    fn the_decision_is_read_fresh_over_the_tree_it_answers_for() {
        let tree = tempfile::tempdir().expect("a temp dir standing in for the tree");
        let root = tree.path();
        installed_cohort(root);
        let read = || {
            decide_now(
                root,
                sandbox::classifier::own_mountinfo().as_deref(),
                crate::guest::is_microvm_daemon(),
            )
        };
        let first = read();
        assert!(
            !first.can_decide_per_box(),
            "a tree the host's own mount table does not cover decides nothing \
             per box, step's half or no step's half"
        );
        assert_eq!(
            first.cause(),
            Some(Cause::CannotConfine),
            "the real mount table is the fact the launch reads, not the one a \
             test would like it to"
        );
        assert_eq!(
            read(),
            first,
            "nothing is kept between readings: the fact is the tree's own, \
             re-read per launch"
        );
    }

    /// Whether an nft before 1.0.9 loads an inet base chain at `priority` on `hook`. A number
    /// loads on every hook. Up to 1.0.8, `dstnat` loads only on prerouting and `srcnat` only on
    /// postrouting, and any other hook is refused with "invalid priority expression value in this
    /// context". Debian 12 ships 1.0.6 and Ubuntu 22.04 ships 1.0.2, and one refused chain fails
    /// the classifier's whole transaction.
    fn pre_1_0_9_nft_takes_priority(hook: &str, priority: &str) -> bool {
        if priority.parse::<i32>().is_ok() {
            return true;
        }
        // `name`, or `name + n` / `name - n`: the name is what is checked.
        match priority.split_whitespace().next().unwrap_or_default() {
            "raw" | "mangle" | "filter" | "security" => true,
            "dstnat" => hook == "prerouting",
            "srcnat" => hook == "postrouting",
            _ => false,
        }
    }

    /// Every base chain a rendered table declares, as (chain, type, hook, priority).
    fn base_chains(ruleset: &str) -> Vec<(String, String, String, String)> {
        let mut chains = Vec::new();
        let mut chain = String::new();
        for line in ruleset.lines().map(str::trim) {
            if let Some(rest) = line.strip_prefix("chain ") {
                chain = rest.trim_end_matches('{').trim().to_owned();
                continue;
            }
            let Some(decl) = line.strip_prefix("type ") else {
                continue;
            };
            let decl = decl.split(';').next().unwrap_or_default();
            let words: Vec<&str> = decl.split_whitespace().collect();
            match words.as_slice() {
                [kind, "hook", hook, "priority", priority @ ..] if !priority.is_empty() => {
                    chains.push((
                        chain.clone(),
                        (*kind).to_owned(),
                        (*hook).to_owned(),
                        priority.join(" "),
                    ));
                }
                _ => panic!("a base chain declaration nft would read: {line:?}"),
            }
        }
        chains
    }

    #[test]
    fn pre_1_0_9_nft_priority_matrix() {
        assert!(!pre_1_0_9_nft_takes_priority("output", "dstnat"));
        assert!(pre_1_0_9_nft_takes_priority("output", "-100"));
        assert!(pre_1_0_9_nft_takes_priority("prerouting", "dstnat"));
        assert!(!pre_1_0_9_nft_takes_priority("input", "srcnat"));
        assert!(pre_1_0_9_nft_takes_priority("postrouting", "srcnat"));
        assert!(pre_1_0_9_nft_takes_priority("output", "mangle"));
        assert!(pre_1_0_9_nft_takes_priority("output", "filter"));
        assert!(pre_1_0_9_nft_takes_priority("postrouting", "mangle"));
        assert!(!pre_1_0_9_nft_takes_priority("output", "dstnat + 5"));
        assert!(!pre_1_0_9_nft_takes_priority("output", "nonsense"));
    }

    /// The table loads on the oldest supported nft (1.0.2 through 1.0.8): every base chain of the
    /// native and guest renders names its priority in a form nft accepts on its hook. The dstnat
    /// chain is a nat chain on output at -100.
    #[test]
    fn every_base_chain_loads_on_nft_before_1_0_9() {
        let guest_ip = IpAddr::V4(crate::net::SwitchSubnet::default().daemon_ip());
        let renders = [
            ("native", rendered_ruleset()),
            (
                "guest",
                String::from_utf8(guest_ruleset(guest_ip, guest_ip))
                    .expect("the guest's render is text"),
            ),
        ];
        for (which, ruleset) in &renders {
            let chains = base_chains(ruleset);
            assert!(
                chains.len() >= 5,
                "the {which} render declares its base chains: {chains:?}"
            );
            for (chain, _, hook, priority) in &chains {
                assert!(
                    pre_1_0_9_nft_takes_priority(hook, priority),
                    "the {which} render's {chain} chain says `hook {hook} priority \
                     {priority}`, which nft before 1.0.9 refuses: {ruleset}"
                );
            }
            let dstnat: Vec<_> = chains
                .iter()
                .filter(|(chain, ..)| chain == "dstnat")
                .map(|(_, kind, hook, priority)| (kind.as_str(), hook.as_str(), priority.as_str()))
                .collect();
            assert_eq!(
                dstnat,
                [("nat", "output", "-100")],
                "the {which} render steers at output's nat hook, at dstnat's -100: {ruleset}"
            );
        }
    }

    /// The guest's table marks the boxes cohort's packets with the box DSCP and clears the field
    /// on every other packet, so the VM host's gate can tell a box's frame from the daemon's at
    /// the one address both leave from. A native install renders no such chain.
    #[test]
    fn guest_table_marks_the_box_cohort_in_dscp() {
        let guest_ip = IpAddr::V4(crate::net::SwitchSubnet::default().daemon_ip());
        let ruleset = String::from_utf8(guest_ruleset(guest_ip, guest_ip))
            .expect("the guest's render is text");
        let dscp = boxes::core::egress::BOX_COHORT_DSCP;
        let marks = chain_rules(&ruleset, "mark_cohort");
        assert_eq!(marks.len(), 2, "the chain holds two rules: {marks:?}");
        assert!(
            ruleset.contains(
                "chain mark_cohort {\n        type filter hook postrouting priority mangle;"
            ),
            "the mark is a postrouting filter chain, which sees every packet:\n{ruleset}"
        );
        assert!(
            marks[0].ends_with(&format!("ip dscp set {dscp}")) && marks[0].contains("=="),
            "the cohort's connections take the box mark: {marks:?}"
        );
        assert!(
            marks[1].ends_with("ip dscp set 0") && marks[1].contains("!="),
            "every other packet leaves with the field cleared: {marks:?}"
        );

        let mount = standin_mount();
        let native = run_step(&mount, &["--print-ruleset"], None);
        assert!(
            !String::from_utf8_lossy(&native.stdout).contains("mark_cohort"),
            "a native install renders no DSCP chain"
        );
    }

    #[test]
    fn guest_render_refuses_the_proxy_address_outside_the_lane_set() {
        let guest_ip = IpAddr::V4(crate::net::SwitchSubnet::default().daemon_ip());
        let ruleset = String::from_utf8(guest_ruleset(guest_ip, guest_ip))
            .expect("the guest's render is text");
        let listener = guest_proxy_listener();
        let slice = Path::new(sandbox::classifier::TREE_ROOT)
            .file_name()
            .and_then(|name| name.to_str())
            .expect("the tree root is a named slice");
        let boxes_rel = format!("{slice}/{}", sandbox::classifier::BOXES_DIR);
        let leaf_rel = format!("{boxes_rel}/{}/grant", sandbox::config::ALLOW_DIR);
        let level = leaf_rel.split('/').count();

        let lines: Vec<&str> = ruleset.lines().map(str::trim).collect();
        let set = format!("set {PROXY_LANE_SET} {{");
        let at_set = lines
            .iter()
            .position(|line| *line == set)
            .unwrap_or_else(|| panic!("the guest's table declares the lane set: {ruleset}"));
        assert_eq!(
            lines.get(at_set + 1..at_set + 3),
            Some(
                &[
                    format!("typeof socket cgroupv2 level {level}").as_str(),
                    "}"
                ][..]
            ),
            "the lane set holds box leaves and is declared empty: {ruleset}"
        );

        let output = chain_rules(&ruleset, "output");
        let gate = format!(
            "ct state new ip daddr {} tcp dport {{ {}, 443 }} socket cgroupv2 level {} \
             \"{boxes_rel}\" jump proxy_lane",
            listener.ip(),
            listener.port(),
            boxes_rel.split('/').count(),
        );
        assert_eq!(
            output.last(),
            Some(&gate.as_str()),
            "the output chain sends the boxes subtree's new connections to the \
             proxy's address at its port and at 443 to the lane chain: {output:?}"
        );
        let deny = chain_rules(&ruleset, "deny_out");
        let lane = chain_rules(&ruleset, "proxy_lane");
        assert_eq!(
            lane.first(),
            Some(&format!("socket cgroupv2 level {level} @{PROXY_LANE_SET} return").as_str()),
            "a socket created in a leaf of the lane set goes on: {lane:?}"
        );
        assert_eq!(
            lane[1..],
            deny[deny.len() - 3..],
            "every other socket meets the deny chain's counter, log and reject"
        );
        assert!(
            lane.last()
                .is_some_and(|rule| *rule == "reject with icmpx admin-prohibited"),
            "the refusal is active, so a connect fails at once: {lane:?}"
        );

        let mount = standin_mount();
        let native = run_step(&mount, &["--print-ruleset"], None);
        let native = String::from_utf8_lossy(&native.stdout);
        assert!(
            !native.contains(PROXY_LANE_SET) && !native.contains("proxy_lane"),
            "a native install renders no proxy lane: {native}"
        );

        let stub = tempfile::tempdir().expect("a dir for the recording nft");
        recording_nft(stub.path(), &[]);
        let scratch = tempfile::tempdir().expect("a dir for the helper");
        let helper = scratch.path().join("lib/quic443-leaf");
        let sudoers = scratch.path().join("sudoers.d/minimal-quic443-leaf");
        let (uid, gid) = delegated_owner();
        let installed = step_command(&mount, &GUEST_RESOLVER_FLAGS, Some(stub.path()))
            .env("SUDO_UID", uid.to_string())
            .env("SUDO_GID", gid.to_string())
            .env("MINIMAL_OVERRIDE_QUIC443_HELPER", &helper)
            .env("MINIMAL_OVERRIDE_QUIC443_SUDOERS", &sudoers)
            .output()
            .expect("running the install");
        assert!(
            installed.status.success(),
            "the install succeeds: {}{}",
            String::from_utf8_lossy(&installed.stdout),
            String::from_utf8_lossy(&installed.stderr),
        );
        let calls_before = nft_calls(stub.path()).len();
        let home = sandbox::classifier::create_box_leaf(&mount.root, "grant", Verdict::Allow)
            .expect("the box's own leaf");
        let run = |verb: &str, leaf: &Path| {
            std::process::Command::new(&helper)
                .arg(verb)
                .arg(leaf)
                .output()
                .expect("running the helper")
        };
        for verb in ["lane-add", "lane-remove"] {
            let ran = run(verb, &home);
            assert!(
                ran.status.success(),
                "the helper runs {verb} for {}: {}",
                home.display(),
                String::from_utf8_lossy(&ran.stderr)
            );
        }
        let deny_leaf = sandbox::classifier::create_box_leaf(&mount.root, "sealed", Verdict::Deny)
            .expect("a deny box's leaf");
        for leaf in [deny_leaf, quic443_blocked_leaf(&mount.root)] {
            let ran = run("lane-add", &leaf);
            assert_eq!(
                ran.status.code(),
                Some(2),
                "the helper refuses {}: {}",
                leaf.display(),
                String::from_utf8_lossy(&ran.stderr)
            );
        }
        let element = format!("{{ \"{leaf_rel}\" }}");
        let changes: Vec<Vec<String>> = nft_calls(stub.path())[calls_before..]
            .iter()
            .map(|(argv, _)| argv.clone())
            .collect();
        assert_eq!(
            changes,
            [
                vec![
                    "add",
                    "element",
                    "inet",
                    "minimal_class",
                    PROXY_LANE_SET,
                    &element
                ],
                vec![
                    "delete",
                    "element",
                    "inet",
                    "minimal_class",
                    PROXY_LANE_SET,
                    &element
                ],
            ],
            "the lane verbs change one element of the lane set, and nothing else"
        );
    }

    #[test]
    fn hostname_allowlist_box_loopback_connect_is_admitted() {
        let hostname_allowlist = boxes::EgressPolicy {
            allow_protocols: Some(vec![boxes::IpProto::Tcp]),
            allow_subnets: Some(Vec::new()),
            allow_dns_hosts: Some(
                boxes::NET068_TOOLCHAIN_EGRESS_HOSTS
                    .iter()
                    .map(|host| (*host).to_string())
                    .collect(),
            ),
            deny_subnets: None,
        };
        assert_eq!(
            verdict_of(Some(&hostname_allowlist)),
            Verdict::Allow,
            "a hostname allowlist admits destinations, so it is never placed in the deny subtree"
        );

        let guest_ip = IpAddr::V4(crate::net::SwitchSubnet::default().daemon_ip());
        let ruleset = String::from_utf8(guest_ruleset(guest_ip, guest_ip))
            .expect("the guest's render is text");
        let slice = Path::new(sandbox::classifier::TREE_ROOT)
            .file_name()
            .and_then(|name| name.to_str())
            .expect("the tree root is a named slice");
        let boxes_rel = format!("{slice}/{}", sandbox::classifier::BOXES_DIR);
        let deny_rel = format!("{boxes_rel}/{}", sandbox::config::DENY_DIR);

        let mut refusing = Vec::new();
        let mut chain = None;
        for line in ruleset.lines().map(str::trim) {
            if let Some(rest) = line.strip_prefix("chain ") {
                chain = rest.split_whitespace().next();
            } else if line.contains("reject")
                && let Some(name) = chain
                && !refusing.contains(&name)
            {
                refusing.push(name);
            }
        }
        assert_eq!(
            refusing,
            [
                "output",
                "proxy_lane",
                "deny_out",
                "shared_refuse",
                "ipv6_refuse"
            ],
            "the guest's table refuses in these chains and no other: {ruleset}"
        );

        assert!(
            !crate::box_runtime::placed_in_classifier_leaf(boxes::NetworkMode::OwnIp),
            "an own-IP box is placed in no classifier leaf"
        );
        assert!(
            crate::box_runtime::placed_in_classifier_leaf(boxes::NetworkMode::HostNet),
            "a host-address box is placed in a classifier leaf"
        );

        for base in ["output", "shared_out", "ipv6_out"] {
            let rules = chain_rules(&ruleset, base);
            assert!(
                !rules.is_empty(),
                "the guest's table has a {base} chain with rules: {ruleset}"
            );
            for rule in rules {
                if !(rule.contains("reject") || rule.contains("jump ")) {
                    continue;
                }
                assert!(
                    rule.contains("socket cgroupv2")
                        && (rule.contains(&format!("\"{boxes_rel}"))
                            || rule.contains(&format!("@{QUIC443_LEAF_SET}"))),
                    "{base} refuses only a socket of the boxes subtree: {rule}"
                );
            }
        }

        for rule in chain_rules(&ruleset, "output") {
            if rule.ends_with("jump deny_out") {
                assert!(
                    rule.contains(&format!("\"{deny_rel}\"")),
                    "only the deny subtree goes to deny_out: {rule}"
                );
            } else if rule.ends_with("jump proxy_lane") {
                let proxy = guest_proxy_listener();
                assert!(
                    !proxy.ip().is_loopback()
                        && rule.contains(&format!("ip daddr {} ", proxy.ip())),
                    "the proxy lane's jump names the proxy's own address: {rule}"
                );
            } else if rule.contains("reject") {
                assert!(
                    rule.contains("udp dport 443"),
                    "the other refusals of the output chain are QUIC's: {rule}"
                );
            }
        }
        let ipv6_out = chain_rules(&ruleset, "ipv6_out");
        assert!(
            !ipv6_out.is_empty(),
            "the guest's table has an ipv6_out chain with rules: {ruleset}"
        );
        assert!(
            ipv6_out
                .iter()
                .all(|rule| rule.contains("oifname != \"lo\"")),
            "the IPv6 refusal leaves the loopback out"
        );

        let root = Path::new("/sys/fs/cgroup").join(slice);
        assert_eq!(
            probe_leaf(&root).parent(),
            Some(
                root.join(sandbox::classifier::BOXES_DIR)
                    .join(sandbox::config::DENY_DIR)
                    .as_path()
            ),
            "the effect probe connects out of the deny subtree"
        );
    }

    #[test]
    fn guest_table_is_the_installers_rendered_ruleset() {
        let mount = standin_mount();
        let guest_ip = IpAddr::V4(crate::net::SwitchSubnet::default().daemon_ip());
        let harness = (
            TEST_COHORT_ADDRESS
                .parse()
                .expect("the harness cohort address renders"),
            TEST_NODE_PLANE_ADDRESS
                .parse()
                .expect("the harness node-plane address renders"),
        );
        for (cohort, node_plane, why) in [
            (guest_ip, guest_ip, "the guest's own collapsed pair"),
            (
                harness.0,
                harness.1,
                "the harness pair the step's own tests render",
            ),
        ] {
            // The guest's render names the box mark, so the step is handed the same flag.
            let dscp = boxes::core::egress::BOX_COHORT_DSCP.to_string();
            let lane = guest_proxy_listener().to_string();
            let step = step_command_over(
                &mount,
                &[
                    "--print-ruleset",
                    GUEST_RESOLVER_FLAGS[0],
                    GUEST_RESOLVER_FLAGS[1],
                    GUEST_RESOLVER_FLAGS[2],
                    GUEST_RESOLVER_FLAGS[3],
                    "--cohort-dscp",
                    &dscp,
                    "--proxy-lane",
                    &lane,
                ],
                None,
                &cohort.to_string(),
                &node_plane.to_string(),
            )
            .output()
            .expect("running the step's print mode over the stand-in mount");
            assert!(
                step.status.success(),
                "the step renders the table over {why}: {}",
                String::from_utf8_lossy(&step.stderr),
            );
            let rendered = render_guest_ruleset(
                &guest_bash(),
                &guest_params(&mount, Some(&mount.mountinfo), cohort, node_plane),
            )
            .unwrap_or_else(|cause| panic!("the guest's render runs for {why}: {cause}"));
            assert_eq!(
                rendered,
                step.stdout,
                "the guest's render is the installer's own, byte for byte, over \
                 {why}:\n-- the guest's boot asks for --\n{}\n-- the step prints \
                 --\n{}",
                String::from_utf8_lossy(&rendered),
                String::from_utf8_lossy(&step.stdout),
            );
        }
    }

    #[test]
    fn guest_installer_runs_with_cleared_env_and_argv_params() {
        let mount = standin_mount();
        let stubs = tempfile::tempdir().expect("a temp dir holding the recording bash");
        let bash = recording_bash(stubs.path());
        let guest_ip = IpAddr::V4(crate::net::SwitchSubnet::default().daemon_ip());
        render_guest_ruleset(&bash, &guest_params(&mount, None, guest_ip, guest_ip))
            .expect("the render runs over the recording bash");

        // `--` ends bash's option parsing, so no script flag is read as a bash option.
        let argv: Vec<String> = std::fs::read_to_string(stubs.path().join("argv"))
            .expect("the recording bash captured its argv")
            .lines()
            .map(str::to_string)
            .collect();
        assert_eq!(
            argv,
            [
                "-s".to_string(),
                "--".to_string(),
                "--print-ruleset".to_string(),
                "--root".to_string(),
                mount.root.display().to_string(),
                "--answerer-address".to_string(),
                crate::net::guest_dns::LISTENER_ADDRESS.to_string(),
                "--answerer-port".to_string(),
                crate::net::guest_dns::LISTENER_PORT.to_string(),
                "--cohort-address".to_string(),
                guest_ip.to_string(),
                "--node-plane-address".to_string(),
                guest_ip.to_string(),
                "--ct-mark-mask".to_string(),
                format!("0x{:08x}", GUEST_CT_MARK_MASK),
                "--cohort-dscp".to_string(),
                boxes::core::egress::BOX_COHORT_DSCP.to_string(),
                "--proxy-lane".to_string(),
                guest_proxy_listener().to_string(),
            ],
            "every parameter arrives as argv after --print-ruleset, none \
             interpolated into the script the daemon pipes"
        );

        // A shell handed no PATH synthesizes its own default, so only the absence of this
        // daemon's inherited PATH is observable.
        let bare = std::fs::read_to_string(stubs.path().join("env"))
            .expect("the recording bash captured the environment it runs in");
        let inherited = format!("PATH={}", std::env::var("PATH").unwrap_or_default());
        assert!(
            !bare.lines().any(|line| line == inherited),
            "the daemon's own PATH must not reach the installer's shell: {bare:?}"
        );
        assert!(
            !bare
                .lines()
                .any(|line| line.starts_with("MINIMAL_OVERRIDE_CGROUP_MOUNTINFO=")),
            "a render that reads its own kernel's mount table names no \
             stand-in: {bare:?}"
        );

        render_guest_ruleset(
            &bash,
            &guest_params(&mount, Some(&mount.mountinfo), guest_ip, guest_ip),
        )
        .expect("the render runs over the recording bash");
        let told = std::fs::read_to_string(stubs.path().join("env"))
            .expect("the recording bash captured the environment it runs in");
        let mountinfo = format!(
            "MINIMAL_OVERRIDE_CGROUP_MOUNTINFO={}",
            mount.mountinfo.display()
        );
        assert!(
            told.lines().any(|line| line == mountinfo),
            "the one variable the render sets is the stand-in mount table, \
             with the value it was told: {told:?}"
        );
        assert!(
            !told.lines().any(|line| line == inherited),
            "naming the stand-in does not un-clear the environment: {told:?}"
        );

        let stdin = std::fs::read(stubs.path().join("stdin"))
            .expect("the recording bash captured the script it was fed");
        assert_eq!(
            stdin,
            INSTALLER_SCRIPT.as_bytes(),
            "the installer is fed to bash whole, from the one compiled-in file"
        );
    }

    #[test]
    fn guest_render_takes_node_plane_and_cohort_separately() {
        let cohort = IpAddr::V4(Ipv4Addr::new(100, 72, 0, 9));
        let node_plane = IpAddr::V4(Ipv4Addr::new(100, 72, 0, 1));
        let rendered = String::from_utf8(guest_ruleset(cohort, node_plane))
            .expect("the guest's render is text");

        let identities = |ruleset: &str| {
            chain_rules(ruleset, "postrouting")
                .iter()
                .map(|rule| {
                    rule.rsplit("snat ip to ")
                        .next()
                        .unwrap_or_else(|| panic!("each rule names one identity: {rule}"))
                        .to_string()
                })
                .collect::<Vec<_>>()
        };
        let postrouting = chain_rules(&rendered, "postrouting");
        assert_eq!(
            postrouting.len(),
            2,
            "one translation per identity: {postrouting:?}"
        );
        assert_eq!(
            identities(&rendered),
            [cohort.to_string(), node_plane.to_string()],
            "the cohort's rule names the cohort identity and the node plane's \
             names the node's, in that order: {postrouting:?}"
        );

        let swapped = String::from_utf8(guest_ruleset(node_plane, cohort))
            .expect("the guest's render is text");
        assert_eq!(
            identities(&swapped),
            [node_plane.to_string(), cohort.to_string()],
            "the identities are two inputs: swapping them swaps the rules that \
             name them"
        );
        fn without_identities(ruleset: &str) -> Vec<&str> {
            ruleset
                .lines()
                .filter(|line| !line.contains("snat ip to "))
                .collect()
        }
        assert_eq!(
            without_identities(&rendered),
            without_identities(&swapped),
            "the identities move the two SNAT rules and nothing else"
        );

        let guest_ip = IpAddr::V4(crate::net::SwitchSubnet::default().daemon_ip());
        let collapsed = String::from_utf8(guest_ruleset(guest_ip, guest_ip))
            .expect("the guest's render is text");
        assert_eq!(
            identities(&collapsed),
            [guest_ip.to_string(), guest_ip.to_string()],
            "the collapsed pair still renders both rules, one per identity"
        );
    }

    #[test]
    fn guest_deny_all_renders_listener_carve_out() {
        let subnet = crate::net::SwitchSubnet::default();
        let guest_ip = IpAddr::V4(subnet.daemon_ip());
        let listener_addr = crate::net::guest_dns::LISTENER_ADDRESS;
        let listener_port = crate::net::guest_dns::LISTENER_PORT;
        assert_eq!(
            GUEST_RESOLVER_FLAGS,
            [
                "--answerer-address",
                listener_addr.to_string().as_str(),
                "--answerer-port",
                listener_port.to_string().as_str()
            ],
            "the tests' spelling of the guest's carve-out is the guest's own listener"
        );
        let ruleset = String::from_utf8(guest_ruleset(guest_ip, guest_ip))
            .expect("the guest's render is text");
        let dstnat = chain_rules(&ruleset, "dstnat");
        let steer = format!(
            "socket cgroupv2 level 3 \"minimald.slice/boxes/deny\" udp dport 53 dnat ip to \
             {listener_addr}:{listener_port}"
        );
        assert_eq!(
            dstnat,
            [steer.as_str()],
            "the guest's table steers the deny subtree's DNS-port lookups onto the \
             listener:\n{ruleset}"
        );
        let deny_out = chain_rules(&ruleset, "deny_out");
        let accepts: Vec<&str> = deny_out
            .iter()
            .copied()
            .filter(|rule| rule.ends_with("accept"))
            .collect();
        let listener = format!("ip daddr {listener_addr} udp dport {listener_port} accept");
        assert_eq!(
            accepts,
            [
                "ct state established,related ct direction reply accept",
                listener.as_str(),
            ],
            "the deny chain admits the reply direction and the listener alone: {deny_out:?}"
        );
        assert_eq!(
            deny_out.last().copied(),
            Some("reject with icmpx admin-prohibited"),
            "everything else a deny-all box opens is rejected: {deny_out:?}"
        );
        let gateway = crate::net::SwitchSubnet::default().dns_server();
        assert!(
            !ruleset.contains(&format!("ip daddr {gateway}")),
            "the gateway's resolver is no longer admitted:\n{ruleset}"
        );
        for chain in ["deny_out", "dstnat"] {
            let rules = chain_rules(&ruleset, chain);
            assert!(
                rules.iter().all(|rule| !rule.contains("tcp dport")),
                "no TCP destination is admitted or steered in {chain}: {rules:?}"
            );
        }
        for chain in ["output", "classify", "postrouting"] {
            let rules = chain_rules(&ruleset, chain);
            assert!(
                rules.iter().all(|rule| !rule.contains("dport 53")),
                "DNS's port is matched in deny_out and dstnat alone, not {chain}: {rules:?}"
            );
        }
        assert!(
            GUEST_RESOLVER_CARVE_OUT_LINE.contains("guest's own DNS listener")
                && GUEST_RESOLVER_CARVE_OUT_LINE.contains("refuses names outside the zone"),
            "the render's one line names the carve-out it renders"
        );
    }

    #[test]
    fn allow_list_host_address_declaration_refused_on_vm_host() {
        let allow_list = boxes::EgressPolicy {
            allow_protocols: Some(vec![boxes::IpProto::Tcp]),
            allow_subnets: Some(Vec::new()),
            allow_dns_hosts: Some(vec!["github.com".to_string()]),
            deny_subnets: None,
        };
        let guest_decided = Decision::decided();
        assert!(
            guest_decided.can_decide_per_box(),
            "a guest whose table loaded and whose probe read a refusal decides per box"
        );
        assert_eq!(
            refuses_unenforceable_declaration(
                boxes::NetworkMode::HostNet,
                guest_decided.can_decide_per_box(),
                Some(&allow_list),
            ),
            Some(vec![
                UnenforceableRule::AllowDnsHosts,
                UnenforceableRule::AllowProtocols,
            ]),
            "a deciding guest refuses the allow-list host-address box over its rules"
        );
        let guest_undecided = Decision::undecidable(Cause::GuestTableNotLoaded);
        assert_eq!(
            refuses_unenforceable_declaration(
                boxes::NetworkMode::HostNet,
                guest_undecided.can_decide_per_box(),
                Some(&allow_list),
            ),
            None,
            "a guest that decides nothing runs the box unenforced instead"
        );
        assert_eq!(
            refuses_unenforceable_declaration(
                boxes::NetworkMode::OwnIp,
                guest_decided.can_decide_per_box(),
                Some(&allow_list),
            ),
            None,
            "an own-address box's allow list is enforced on its relay, never refused"
        );
    }

    #[test]
    fn carve_out_targets_live_answerer_bind() {
        let mount = standin_mount();
        let nft_dir = tempfile::tempdir().expect("a temp dir holding the recording nft");
        recording_nft(nft_dir.path(), &[]);
        let installed = run_install_with(
            &mount,
            &["--answerer-address", "127.0.0.1", "--answerer-port", "7666"],
            nft_dir.path(),
        );
        assert!(
            installed.status.success(),
            "the install runs over the recording nft: {}",
            String::from_utf8_lossy(&installed.stderr),
        );
        let target = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 7666);
        assert_eq!(
            recorded_carve_out(&mount.root),
            Some(target),
            "the install records the carve-out it loaded beside the marker"
        );
        let table = std::fs::read_to_string(&mount.mountinfo).expect("the stand-in mount table");
        let decision = decide(&mount.root, Some(&table), false, "", refused_reading);
        assert!(
            decision.can_decide_per_box(),
            "the stand-in install decides"
        );
        assert_eq!(
            decision.carve_out(),
            Some(target),
            "the decision reads the record"
        );
        assert_eq!(
            stale_carve_out_refusal(decision.carve_out(), Some(SocketAddr::V4(target))),
            None,
            "a carve-out naming the live bind runs the box"
        );

        let bare = run_install_with(&mount, &GUEST_RESOLVER_FLAGS, nft_dir.path());
        assert!(
            bare.status.success(),
            "the re-install runs: {}",
            String::from_utf8_lossy(&bare.stderr),
        );
        let listener = SocketAddrV4::new(
            crate::net::guest_dns::LISTENER_ADDRESS,
            crate::net::guest_dns::LISTENER_PORT,
        );
        assert_eq!(
            recorded_carve_out(&mount.root),
            Some(listener),
            "every install records the carve-out it loaded"
        );
    }

    #[test]
    fn native_deny_all_refused_when_carve_out_target_is_stale() {
        let recorded = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 7656);
        let live = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7700);
        let refusal = stale_carve_out_refusal(Some(recorded), Some(live))
            .expect("a carve-out naming another port is stale");
        for needle in [
            "its name lookups would fail",
            "127.0.0.1:7656",
            "127.0.0.1:7700",
            "`min finalize-install --undo`, then `min finalize-install`, rewrites the rules \
             for the DNS service's default port",
            "only when the service listens there",
        ] {
            assert!(
                refusal.contains(needle),
                "the refusal names {needle}: {refusal}"
            );
        }
        let unrecorded = stale_carve_out_refusal(None, Some(live))
            .expect("a table with no recorded carve-out is stale");
        assert!(
            unrecorded.contains("do not allow DNS at any address")
                && unrecorded.contains("127.0.0.1:7700"),
            "the refusal names the missing record and the live bind: {unrecorded}"
        );
    }

    #[test]
    fn rendered_remedies_never_append_flags_to_the_install_verb() {
        let live = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7700);
        let recorded = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 7656);
        let mut rendered = vec![
            stale_carve_out_refusal(Some(recorded), Some(live)).expect("stale"),
            stale_carve_out_refusal(Some(recorded), None).expect("no live answerer"),
            stale_carve_out_refusal(None, Some(live)).expect("no record"),
        ];
        for cause in [
            Cause::StepNotInstalled,
            Cause::CannotConfine,
            Cause::GuestTableNotLoaded,
            Cause::TableNotEffective,
            Cause::ProbeUnreadable,
        ] {
            for declaration in [
                boxes::EgressPolicy::deny_all(),
                boxes::EgressPolicy::default(),
                boxes::EgressPolicy {
                    allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
                    ..boxes::EgressPolicy::default()
                },
            ] {
                rendered.push(advisory_text(cause, &declaration));
            }
            rendered.extend(cause.install_command());
        }
        for text in rendered {
            let without_undo = text.replace("min finalize-install --undo", "");
            assert!(
                !without_undo.contains("min finalize-install --"),
                "the verb takes none of the installer's flags (only its own --undo): {text}"
            );
            assert!(
                !text.contains("reads the answerer"),
                "no claim that the step reads the live bind: {text}"
            );
            assert!(
                !text.contains("install-host-classifier.sh") && !text.contains("curl"),
                "the remedy is the verb, never the script or a fetch: {text}"
            );
            assert!(
                !text.contains("--answerer-address") && !text.contains("--cohort-address"),
                "no installer flag is asked of a person: {text}"
            );
        }
    }

    #[test]
    fn native_deny_all_refused_with_no_live_answerer() {
        let recorded = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 7656);
        let refusal = stale_carve_out_refusal(Some(recorded), None)
            .expect("a carve-out with no answerer behind it is stale");
        for needle in [
            "its name lookups would fail",
            "127.0.0.1:7656",
            "no address (it is not serving)",
        ] {
            assert!(
                refusal.contains(needle),
                "the refusal names {needle}: {refusal}"
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn release_clears_live_answerer_cell() {
        let before = live_answerer();
        let bound = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7656);
        let recorded = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 7656);
        set_live_answerer(bound);
        assert_eq!(live_answerer(), Some(bound));
        assert_eq!(
            stale_carve_out_refusal(Some(recorded), live_answerer()),
            None
        );
        clear_live_answerer();
        assert_eq!(
            live_answerer(),
            None,
            "a stopped answerer leaves no live bind"
        );
        assert!(
            stale_carve_out_refusal(Some(recorded), live_answerer()).is_some(),
            "a released answerer makes the carve-out stale"
        );
        if let Some(previous) = before {
            set_live_answerer(previous);
        }
    }

    #[test]
    fn guest_marker_written_only_after_the_table_loads() {
        let mount = standin_mount();
        let root = &mount.root;
        let guest_ip = IpAddr::V4(crate::net::SwitchSubnet::default().daemon_ip());
        let params = guest_params(&mount, Some(&mount.mountinfo), guest_ip, guest_ip);

        let accepted = tempfile::tempdir().expect("a temp dir holding the recording nft");
        let nft = recording_nft(accepted.path(), &[]);
        let loaded = load_guest_table(&guest_bash(), &nft, &params)
            .expect("the load runs over an nft stub that accepts it");
        let calls = nft_calls(accepted.path());
        assert_eq!(
            calls.len(),
            2,
            "a load is a check and then a load: {calls:?}"
        );
        assert_eq!(
            calls[0].0,
            ["-c", "-f", "-"],
            "the check parses the render before anything applies: {:?}",
            calls[0].0
        );
        assert_eq!(
            calls[1].0,
            ["-f", "-"],
            "the load applies what the check accepted: {:?}",
            calls[1].0
        );
        assert_eq!(
            calls[0].1, calls[1].1,
            "one render's bytes reach nft twice, never a re-render"
        );
        assert_eq!(
            loaded.digest,
            sha256_hex(&calls[1].1),
            "the digest the boot logs covers exactly the bytes piped to the load"
        );
        assert!(
            root.join(sandbox::classifier::TABLE_MARKER).is_dir(),
            "the marker is written after the load"
        );
        assert!(
            root.join(TEST_CT_MARK_RECORD).is_dir(),
            "the ct-mark mask is recorded beside it"
        );

        let refused = tempfile::tempdir().expect("a temp dir holding the recording nft");
        let nft = recording_nft(refused.path(), &["-c"]);
        match load_guest_table(&guest_bash(), &nft, &params) {
            Err(GuestLoadFailure::Check(cause)) => assert!(
                cause.contains("Operation not supported"),
                "nft's own error names what it refused: {cause}"
            ),
            other => panic!("a refused check is the check's own failure, not {other:?}"),
        }
        assert_eq!(
            nft_calls(refused.path()).len(),
            1,
            "the check that refused is the only call: no load ran behind it"
        );
        assert!(
            !root.join(sandbox::classifier::TABLE_MARKER).is_dir(),
            "a refused check writes no marker, and the one a previous load \
             wrote does not survive a load that did not run"
        );

        let failed = tempfile::tempdir().expect("a temp dir holding the recording nft");
        let nft = recording_nft(failed.path(), &["-f"]);
        match load_guest_table(&guest_bash(), &nft, &params) {
            Err(GuestLoadFailure::Load(cause)) => assert!(
                cause.contains("Operation not supported"),
                "nft's own error names what it refused: {cause}"
            ),
            other => panic!("a refused load is the load's own failure, not {other:?}"),
        }
        assert!(
            !root.join(sandbox::classifier::TABLE_MARKER).is_dir(),
            "a refused load writes no marker"
        );
        assert!(
            !root.join(TEST_CT_MARK_RECORD).is_dir(),
            "the record goes with the marker: only a load that succeeds \
             writes either again"
        );
    }

    #[test]
    #[serial_test::serial]
    fn guest_bash_and_nft_runs_that_outlive_their_bound_fail_and_leave_no_marker() {
        let mount = standin_mount();
        let root = &mount.root;
        let guest_ip = IpAddr::V4(crate::net::SwitchSubnet::default().daemon_ip());
        let params = guest_params(&mount, Some(&mount.mountinfo), guest_ip, guest_ip);
        let accepted = tempfile::tempdir().expect("a temp dir holding the recording nft");
        let nft = recording_nft(accepted.path(), &[]);
        let bound = Duration::from_millis(750);

        let marker_stands = || {
            load_guest_table(&guest_bash(), &nft, &params)
                .expect("the load runs over an nft stub that accepts it");
            assert!(
                root.join(sandbox::classifier::TABLE_MARKER).is_dir(),
                "the load that succeeded wrote the marker"
            );
        };
        marker_stands();

        // A busy loop, not `sleep`, because the render hands its children no PATH.
        let hung = tempfile::tempdir().expect("a temp dir holding the hung children");
        let never_returns = |dir: &Path, name: &str, script: &str| {
            let path = dir.join(name);
            std::fs::write(&path, script).expect("writing the child that never returns");
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                .expect("the child that never returns is executable");
            path
        };

        let hung_bash = never_returns(hung.path(), "bash", "#!/bin/sh\nwhile :; do :; done\n");
        match load_guest_table_over(&hung_bash, &nft, &params, bound) {
            Err(GuestLoadFailure::Render(cause)) => assert!(
                cause.contains("was still running after 750ms"),
                "the render's own failure names the run it killed and the \
                 bound it overran: {cause}"
            ),
            other => {
                panic!("a render that never returns is the render's own failure, not {other:?}")
            }
        }
        assert!(
            !root.join(sandbox::classifier::TABLE_MARKER).is_dir(),
            "a render that never returned writes no marker, and takes the \
             standing one away first"
        );

        marker_stands();
        let hung_nft = never_returns(hung.path(), "nft", "#!/bin/sh\nwhile :; do :; done\n");
        match load_guest_table_over(&guest_bash(), &hung_nft, &params, bound) {
            Err(GuestLoadFailure::Check(cause)) => assert!(
                cause.contains("was still running after 750ms"),
                "the check's own failure names the run it killed and the \
                 bound it overran: {cause}"
            ),
            other => panic!("a check that never returns is the check's own failure, not {other:?}"),
        }
        assert!(
            !root.join(sandbox::classifier::TABLE_MARKER).is_dir(),
            "no load ran behind a check that never answered, so no marker stands"
        );

        marker_stands();
        let late = tempfile::tempdir().expect("a temp dir holding the late nft");
        let late_nft = never_returns(
            late.path(),
            "nft",
            "#!/bin/sh\n[ \"$1\" = \"-c\" ] && exit 0\nwhile :; do :; done\n",
        );
        match load_guest_table_over(&guest_bash(), &late_nft, &params, bound) {
            Err(GuestLoadFailure::Load(cause)) => assert!(
                cause.contains("was still running after 750ms"),
                "the load's own failure names the run it killed and the \
                 bound it overran: {cause}"
            ),
            other => panic!("a load that never returns is the load's own failure, not {other:?}"),
        }
        assert!(
            !root.join(sandbox::classifier::TABLE_MARKER).is_dir(),
            "a table nobody loaded is not marked present"
        );
    }

    #[test]
    #[serial_test::serial]
    fn the_guests_boot_holds_its_v4_listener_before_it_loads() {
        let mount = standin_mount();
        let root = &mount.root;
        let guest_ip = IpAddr::V4(crate::net::SwitchSubnet::default().daemon_ip());
        let params = guest_params(&mount, Some(&mount.mountinfo), guest_ip, guest_ip);
        let accepted = tempfile::tempdir().expect("a temp dir holding the recording nft");
        let nft = recording_nft(accepted.path(), &[]);

        let ran = std::cell::RefCell::new(Vec::new());
        let held_at_load = std::cell::Cell::new(None::<Vec<(Family, SocketAddr)>>);
        clear_probe_listeners();
        boot_guest_classifier(
            || {
                ran.borrow_mut().push("loopback");
                Ok(())
            },
            || {
                ran.borrow_mut().push("listeners");
                hold_probe_listeners()
            },
            || {
                held_at_load.set(Some(
                    HELD_PROBE_ENDPOINTS
                        .lock()
                        .expect("the probe's listeners are only held by this daemon")
                        .clone(),
                ));
                ran.borrow_mut().push("load");
                load_guest_table(&guest_bash(), &nft, &params)
            },
        );
        assert_eq!(
            *ran.borrow(),
            ["loopback", "listeners", "load"],
            "the boot brings its loopback up before it holds the probe's \
             listeners, and holds them before it loads"
        );
        let held = held_at_load
            .take()
            .expect("the boot reached its load, so it reached it holding something");
        assert!(
            held.iter().any(|(family, _)| *family == Family::V4),
            "the V4 listener the effect probe connects to is held whenever \
             the guest's boot reaches its load: {held:?}"
        );
        assert!(
            root.join(sandbox::classifier::TABLE_MARKER).is_dir(),
            "the load the ordered boot ran wrote its marker"
        );

        let cause = std::io::Error::other("the loopback would not come up");
        let _ = std::fs::remove_dir_all(root.join(sandbox::classifier::TABLE_MARKER));
        let (ran, held_at_load) = (
            std::cell::RefCell::new(Vec::new()),
            std::cell::Cell::new(None),
        );
        boot_guest_classifier(
            || {
                ran.borrow_mut().push("loopback");
                Err(cause)
            },
            || {
                ran.borrow_mut().push("listeners");
                hold_probe_listeners()
            },
            || {
                held_at_load.set(Some(
                    HELD_PROBE_ENDPOINTS
                        .lock()
                        .expect("the probe's listeners are only held by this daemon")
                        .clone(),
                ));
                ran.borrow_mut().push("load");
                load_guest_table(&guest_bash(), &nft, &params)
            },
        );
        assert_eq!(
            *ran.borrow(),
            ["loopback", "listeners", "load"],
            "a loopback that will not come up does not stop the boot: every \
             half is still attempted, each naming its own failure on the log"
        );
        assert!(
            held_at_load
                .take()
                .expect("the boot still reached its load")
                .iter()
                .any(|(family, _)| *family == Family::V4),
            "the listeners are still held, so a host whose kernel allows the \
             bind keeps the verdict the order is for"
        );
        assert!(
            root.join(sandbox::classifier::TABLE_MARKER).is_dir(),
            "the load is not gated on the loopback or the listeners: the \
             marker's table is still the decision's own fact"
        );

        let _ = std::fs::remove_dir_all(root.join(sandbox::classifier::TABLE_MARKER));
        let ran = std::cell::RefCell::new(Vec::new());
        boot_guest_classifier(
            || {
                ran.borrow_mut().push("loopback");
                Ok(())
            },
            || {
                ran.borrow_mut().push("listeners");
                Err(std::io::Error::other(
                    "no loopback listener could be held on this guest",
                ))
            },
            || {
                ran.borrow_mut().push("load");
                load_guest_table(&guest_bash(), &nft, &params)
            },
        );
        assert_eq!(*ran.borrow(), ["loopback", "listeners", "load"]);
        assert!(
            root.join(sandbox::classifier::TABLE_MARKER).is_dir(),
            "a hold that cannot bind does not stop the load"
        );
        clear_probe_listeners();
    }

    #[test]
    fn guest_render_failure_logs_its_own_error_and_leaves_no_marker() {
        let mount = standin_mount();
        let root = &mount.root;
        let guest_ip = IpAddr::V4(crate::net::SwitchSubnet::default().daemon_ip());
        let params = guest_params(&mount, Some(&mount.mountinfo), guest_ip, guest_ip);

        let accepted = tempfile::tempdir().expect("a temp dir holding the recording nft");
        let nft = recording_nft(accepted.path(), &[]);
        load_guest_table(&guest_bash(), &nft, &params)
            .expect("the load runs over an nft stub that accepts it");
        assert!(
            root.join(sandbox::classifier::TABLE_MARKER).is_dir(),
            "the previous load wrote its marker"
        );

        let capture = crate::test_harness::captured_log();
        let untouched = tempfile::tempdir().expect("a temp dir holding the recording nft");
        let nft = recording_nft(untouched.path(), &[]);
        let no_bash = std::path::Path::new("/nonexistent-minimal-guest-bash");
        match load_guest_table(no_bash, &nft, &params) {
            Err(GuestLoadFailure::Render(cause)) => assert!(
                cause.contains(&no_bash.display().to_string())
                    && cause.contains("No such file or directory"),
                "the render's own error names the bash it could not spawn: {cause}"
            ),
            other => {
                panic!("a render that could not run is the render's own failure, not {other:?}")
            }
        }
        assert!(
            nft_calls(untouched.path()).is_empty(),
            "no check ran behind a render that failed"
        );
        assert!(
            !root.join(sandbox::classifier::TABLE_MARKER).is_dir(),
            "a failed render leaves no marker, and the one a previous load \
             wrote does not survive a load that did not run"
        );
        assert!(
            !root.join(TEST_CT_MARK_RECORD).is_dir(),
            "the ct-mark record goes with the marker: a load that never \
             rendered writes neither again"
        );
        // Presence only: under libtest every test in this binary shares one capture subscriber,
        // so the buffer can hold earlier tests' lines.
        let log = capture.contents();
        assert!(
            log.contains("the guest's classifier table could not be rendered"),
            "the render's failure is on the daemon's log at error level: {log}"
        );
        assert!(
            log.contains(&no_bash.display().to_string()),
            "the error line carries the render's own cause, the bash it could \
             not spawn: {log}"
        );
    }

    #[test]
    #[serial_test::serial]
    fn guest_load_failure_keeps_deny_all_refused() {
        let mount = standin_mount();
        let root = &mount.root;
        let table = mountinfo(root, true);
        let guest_ip = IpAddr::V4(crate::net::SwitchSubnet::default().daemon_ip());
        installed_cohort(root);

        let failed = tempfile::tempdir().expect("a temp dir holding the recording nft");
        let nft = recording_nft(failed.path(), &["-f"]);
        let params = guest_params(&mount, Some(&mount.mountinfo), guest_ip, guest_ip);
        assert!(
            load_guest_table(&guest_bash(), &nft, &params).is_err(),
            "the load the stub refuses fails"
        );
        assert!(
            !root.join(sandbox::classifier::TABLE_MARKER).is_dir(),
            "a failed load leaves no marker to vouch for a table"
        );
        assert!(
            root.join(sandbox::classifier::BOXES_DIR)
                .join(sandbox::config::DENY_DIR)
                .is_dir(),
            "the subtrees stay: only the table's marker is the boot's half"
        );

        let decision = decide(root, Some(&table), true, "", refused_reading);
        assert!(
            !decision.can_decide_per_box(),
            "a guest whose table never loaded decides nothing per box"
        );
        let cause = decision.cause().expect("the failure names its cause");
        assert_eq!(
            cause,
            Cause::GuestTableNotLoaded,
            "the cause is the interim"
        );
        let detail = cause.detail();
        assert!(
            detail.contains("not available yet") && !detail.contains("broken"),
            "the interim is not a broken image: {detail}"
        );
        assert!(
            cause.install_command().is_none(),
            "no installer exists for a person to run inside a microVM"
        );
        assert_eq!(
            cause.host_ip_box_outcome(true),
            "its deny-all host-address boxes are refused and its other \
             host-address boxes run unenforced",
            "the interim refuses the deny-all box rather than run it on nothing"
        );
    }

    #[test]
    fn guest_table_listing_is_bounded_when_nft_wedges() {
        use std::os::unix::fs::PermissionsExt;

        let stub = tempfile::tempdir().expect("a temp dir holding the wedged nft");
        let nft = stub.path().join("nft");
        std::fs::write(&nft, "#!/bin/sh\nexec sleep 60\n").expect("writing the wedged stub");
        std::fs::set_permissions(&nft, std::fs::Permissions::from_mode(0o755))
            .expect("the wedged stub is executable");

        let started = std::time::Instant::now();
        let listing = guest_table_listed(&nft);
        let took = started.elapsed();
        assert!(
            matches!(listing, Listing::Gone(_)),
            "a wedged nft reads the table as gone: {listing:?}"
        );
        assert!(
            took < TABLE_LIST_DEADLINE + Duration::from_secs(5),
            "the recheck returned past its deadline: {took:?}"
        );
    }

    #[test]
    fn guest_decide_rechecks_table_not_only_marker() {
        let mount = standin_mount();
        let root = &mount.root;
        let table = mountinfo(root, true);
        let probes = std::cell::Cell::new(0);
        let rechecks = std::cell::Cell::new(0);

        let unmarked = decide_over(
            root,
            Some(&table),
            true,
            "",
            || {
                probes.set(probes.get() + 1);
                refused_reading()
            },
            || panic!("a tree with no marker is not read back from any kernel"),
        );
        assert_eq!(
            unmarked.cause(),
            Some(Cause::GuestTableNotLoaded),
            "a tree with no marker is the interim, whatever its table"
        );
        assert_eq!(probes.get(), 0, "no probe runs over a tree with no marker");

        installed_cohort(root);
        std::fs::remove_dir_all(root.join(sandbox::classifier::TABLE_MARKER))
            .expect("removing the marker");
        let listed = std::cell::Cell::new(0);
        let still_unmarked = decide_over(root, Some(&table), true, "", refused_reading, || {
            listed.set(listed.get() + 1);
            Listing::Listed
        });
        assert_eq!(
            still_unmarked.cause(),
            Some(Cause::GuestTableNotLoaded),
            "the marker gates the recheck too: subtrees alone are no table"
        );
        assert_eq!(listed.get(), 0, "no listing is read without the marker");
        std::fs::create_dir_all(root.join(sandbox::classifier::TABLE_MARKER))
            .expect("restoring the marker");

        let gone = decide_over(
            root,
            Some(&table),
            true,
            "",
            || {
                probes.set(probes.get() + 1);
                refused_reading()
            },
            || {
                rechecks.set(rechecks.get() + 1);
                Listing::Gone(
                    "nft list table inet minimal_class failed: No such file or \
                     directory"
                        .to_string(),
                )
            },
        );
        assert!(
            !gone.can_decide_per_box(),
            "a marker over a table that is not there decides nothing"
        );
        assert_eq!(
            gone.cause(),
            Some(Cause::TableNotEffective),
            "the gone table is the cause, never the probe's to read"
        );
        assert_eq!(
            probes.get(),
            0,
            "no probe runs over a kernel that holds no table"
        );
        assert_eq!(
            rechecks.get(),
            1,
            "the recheck is the guest's own read of its kernel"
        );

        let bare = decide_over(root, Some(&table), true, "", refused_reading, || {
            Listing::Gone(
                "nft lists the table inet minimal_class without its chain \
                     deny_out chain"
                    .to_string(),
            )
        });
        assert_eq!(
            bare.cause(),
            Some(Cause::TableNotEffective),
            "a table without its deny chain is not a table that refuses"
        );

        let decided = decide_over(root, Some(&table), true, "", refused_reading, || {
            Listing::Listed
        });
        assert!(decided.can_decide_per_box());
        assert_eq!(decided.cause(), None, "a decided guest names no cause");

        let native = decide_over(root, Some(&table), false, "", refused_reading, || {
            panic!("the native decision does not read its kernel back")
        });
        assert!(
            native.can_decide_per_box(),
            "natively the marker and the probe are the whole decision"
        );
    }

    #[test]
    #[serial_test::serial]
    fn guest_effect_probe_decides_per_box() {
        let mount = standin_mount();
        let root = &mount.root;
        let table = mountinfo(root, true);

        let probes = std::cell::Cell::new(0);
        let unmarked = decide_over(
            root,
            Some(&table),
            true,
            "",
            || {
                probes.set(probes.get() + 1);
                refused_reading()
            },
            || Listing::Listed,
        );
        assert!(!unmarked.can_decide_per_box());
        assert_eq!(
            unmarked.cause(),
            Some(Cause::GuestTableNotLoaded),
            "the boot's half is missing, whatever the effect would read"
        );
        assert_eq!(probes.get(), 0, "no probe runs over a tree with no marker");

        installed_cohort(root);
        clear_probe_listeners();
        let held = hold_probe_listeners().expect("the daemon holds its probe listeners");
        assert!(
            held.iter().any(|(family, _)| *family == Family::V4),
            "127.0.0.1 is always among the families the daemon probes"
        );

        let reading = read_held_filter(root);
        let legs = reading.legs();
        assert!(
            legs.contains(&(Family::V4, Observed::Connected)),
            "behind no table the probe's own v4 leg connects: {legs:?}"
        );
        let not_refused = decide_over(
            root,
            Some(&table),
            true,
            "",
            || reading.clone(),
            || Listing::Listed,
        );
        assert!(
            !not_refused.can_decide_per_box(),
            "a reading the table did not refuse decides nothing"
        );
        assert_eq!(
            not_refused.cause(),
            Some(Cause::TableNotEffective),
            "the effect is the verdict's whole second half"
        );

        let decided = decide_over(root, Some(&table), true, "", refused_reading, || {
            Listing::Listed
        });
        assert!(decided.can_decide_per_box());
        assert_eq!(decided.cause(), None, "a decided guest names no cause");
        clear_probe_listeners();
    }

    #[test]
    #[serial_test::serial]
    fn guest_effect_probe_inconclusive_without_live_listener() {
        let mount = standin_mount();
        let root = &mount.root;
        let table = mountinfo(root, true);
        installed_cohort(root);

        clear_probe_listeners();
        let unreadable = read_held_filter(root);
        match &unreadable {
            Reading::Inconclusive { because } => assert!(
                because.contains("holds no loopback listener"),
                "the reading names the listener that is not there: {because}"
            ),
            other => panic!("no held listener reads as unknown, not {other:?}"),
        }
        assert!(
            unreadable.legs().is_empty(),
            "an unknown effect carries no evidence it cannot vouch for"
        );
        let undecidable = decide_over(
            root,
            Some(&table),
            true,
            "",
            || unreadable.clone(),
            || Listing::Listed,
        );
        assert!(!undecidable.can_decide_per_box());
        assert_eq!(
            undecidable.cause(),
            Some(Cause::ProbeUnreadable),
            "an effect that could not be read is its own cause"
        );
        assert_eq!(
            Cause::ProbeUnreadable.host_ip_box_outcome(true),
            "its deny-all host-address boxes are refused and its other \
             host-address boxes run unenforced",
            "unknown refuses the deny-all box rather than guess either way"
        );

        let held = hold_probe_listeners().expect("the daemon holds its probe listeners");
        for (family, addr) in &held {
            assert_ne!(
                addr.port(),
                crate::net::answerer::ANSWERER_PORT,
                "the probe never connects to the answerer's port"
            );
            assert_eq!(
                addr.ip(),
                family.loopback(),
                "each held listener is this family's loopback"
            );
        }
        let live = read_held_filter(root);
        assert!(
            matches!(live, Reading::NotRefused { .. }),
            "behind no table the held reading is not a refusal: {:?}",
            live.record()
        );

        let stale = {
            let listener = TcpListener::bind(SocketAddr::new(Family::V4.loopback(), 0))
                .expect("a loopback listener to point the probe at");
            let addr = listener.local_addr().expect("the dead listener's address");
            drop(listener);
            addr
        };
        match probe_effect(root, &[(Family::V4, stale)], Leg::Stream) {
            Reading::Inconclusive { because } => assert!(
                because.contains("the daemon's own connect"),
                "the control leg is the failure the reading names: {because}"
            ),
            other => panic!("a dead endpoint reads as unknown, not {other:?}"),
        }
        clear_probe_listeners();
    }

    #[test]
    fn host_ip_cohort_quic_stance_most_restrictive_wins() {
        use boxes::core::bep::{Quic443, Steering};

        let mut cohort = CohortQuic443::default();
        assert!(!cohort.blocked(), "an empty cohort blocks nothing");

        cohort.join("plain", Quic443::Auto.blocks(false, Steering::Dns));
        assert!(!cohort.blocked());

        cohort.join("grant", Quic443::Auto.blocks(true, Steering::Dns));
        cohort.join("open", Quic443::Allow.blocks(true, Steering::Dns));
        assert!(cohort.blocked());
        assert_eq!(cohort.blocking_members().collect::<Vec<_>>(), ["grant"]);

        cohort.join("strict", Quic443::Block.blocks(false, Steering::Off));
        cohort.leave("grant");
        assert!(cohort.blocked());

        cohort.leave("strict");
        assert!(!cohort.blocked());

        cohort.join("plain", true);
        assert!(cohort.blocked());
        cohort.join("plain", false);
        assert!(!cohort.blocked());
    }

    #[test]
    fn host_ip_cohort_blocked_stance_rejects_udp_443() {
        let ruleset = rendered_ruleset();
        let output = chain_rules(&ruleset, "output");
        let slice = Path::new(sandbox::classifier::TREE_ROOT)
            .file_name()
            .and_then(|name| name.to_str())
            .expect("the tree root is a named slice");
        let leaf = format!(
            "{slice}/{}/{QUIC443_BLOCKED_DIR}",
            sandbox::classifier::BOXES_DIR
        );
        let rule = format!(
            "socket cgroupv2 level 3 \"{leaf}\" udp dport 443 reject with icmpx port-unreachable"
        );
        assert!(
            output.contains(&rule.as_str()),
            "the output chain rejects UDP 443 from the blocked leaf: {output:?}"
        );
        let keyed: Vec<_> = output.iter().filter(|r| r.contains(&leaf)).collect();
        assert_eq!(
            keyed,
            [&rule.as_str()],
            "one rule on the blocked leaf: {output:?}"
        );
        assert!(
            output.first().is_some_and(|r| r.ends_with("jump deny_out")),
            "the deny subtree's jump comes first: {output:?}"
        );
        let classify = chain_rules(&ruleset, "classify");
        assert!(
            classify
                .iter()
                .any(|r| r.contains(&format!("\"{slice}/{}\"", sandbox::classifier::BOXES_DIR))),
            "the cohort match covers the boxes directory: {classify:?}"
        );

        let mount = standin_mount();
        let stub = tempfile::tempdir().expect("a dir for the recording nft");
        recording_nft(stub.path(), &[]);
        let installed = run_install_with(&mount, &GUEST_RESOLVER_FLAGS, stub.path());
        assert!(
            installed.status.success(),
            "the install succeeds: {}{}",
            String::from_utf8_lossy(&installed.stdout),
            String::from_utf8_lossy(&installed.stderr),
        );
        let blocked = quic443_blocked_leaf(&mount.root);
        assert!(blocked.is_dir(), "the install made {}", blocked.display());
        for file in DELEGATION_FILES {
            assert!(
                blocked.join(file).exists(),
                "the blocked leaf carries {file}"
            );
        }
        let loaded = nft_calls(stub.path())
            .into_iter()
            .any(|(_, piped)| String::from_utf8_lossy(&piped).contains(&rule));
        assert!(loaded, "the table the install hands nft carries the rule");

        let cohort = std::sync::Mutex::new(CohortQuic443::default());
        let moves = StandinMoves::default();
        let home = sandbox::classifier::create_box_leaf(&mount.root, "grant", Verdict::Allow)
            .expect("the box's own leaf");
        moves.spawn_in(10, &home);
        moves.fork(10, 11);
        cohort_quic443_admit_over(&cohort, &mount.root, "grant", true, false, &moves)
            .expect("the grant box is placed");
        let guard = cohort.lock().unwrap();
        assert!(guard.blocked());
        assert_eq!(guard.blocked_leaf(), Some(blocked.as_path()));
        drop(guard);
        assert_eq!(moves.where_is(10), blocked);
        assert_eq!(moves.where_is(11), blocked);

        let deny = sandbox::classifier::create_box_leaf(&mount.root, "sealed", Verdict::Deny)
            .expect("the deny box's own leaf");
        moves.spawn_in(20, &deny);
        cohort_quic443_admit_over(&cohort, &mount.root, "sealed", false, false, &moves)
            .expect("the deny box needs no move");
        assert_eq!(moves.where_is(20), deny);
    }

    #[test]
    fn the_ruleset_rejects_udp_443_from_leaves_in_the_blocked_set() {
        let ruleset = rendered_ruleset();
        let slice = Path::new(sandbox::classifier::TREE_ROOT)
            .file_name()
            .and_then(|name| name.to_str())
            .expect("the tree root is a named slice");
        let leaf_rel = format!(
            "{slice}/{}/{}/grant",
            sandbox::classifier::BOXES_DIR,
            sandbox::config::ALLOW_DIR
        );
        let level = leaf_rel.split('/').count();
        let set = format!("set {QUIC443_LEAF_SET} {{");
        let typeof_line = format!("typeof socket cgroupv2 level {level}");
        let rule = format!(
            "socket cgroupv2 level {level} @{QUIC443_LEAF_SET} udp dport 443 \
             reject with icmpx port-unreachable"
        );
        let lines: Vec<&str> = ruleset.lines().map(str::trim).collect();
        let at_set = lines
            .iter()
            .position(|line| *line == set)
            .unwrap_or_else(|| panic!("the table declares the set: {ruleset}"));
        assert_eq!(
            lines.get(at_set + 1),
            Some(&typeof_line.as_str()),
            "the set holds box leaves, compared at a box leaf's depth: {ruleset}"
        );
        let at_output = lines
            .iter()
            .position(|line| line.starts_with("chain output "))
            .expect("the output chain");
        assert!(
            at_set < at_output,
            "the set is declared before the rule that names it: {ruleset}"
        );
        let output = chain_rules(&ruleset, "output");
        assert!(
            output.contains(&rule.as_str()),
            "the output chain rejects UDP 443 from a leaf in the set: {output:?}"
        );
        let keyed: Vec<_> = output
            .iter()
            .filter(|r| r.contains(&format!("@{QUIC443_LEAF_SET}")))
            .collect();
        assert_eq!(keyed, [&rule.as_str()], "one rule on the set: {output:?}");

        let mount = standin_mount();
        let stub = tempfile::tempdir().expect("a dir for the recording nft");
        let nft = recording_nft(stub.path(), &[]);
        let scratch = tempfile::tempdir().expect("a dir for the helper");
        let helper = scratch.path().join("lib/quic443-leaf");
        let sudoers = scratch.path().join("sudoers.d/minimal-quic443-leaf");
        let (uid, gid) = delegated_owner();
        let installed = step_command(&mount, &GUEST_RESOLVER_FLAGS, Some(stub.path()))
            .env("SUDO_UID", uid.to_string())
            .env("SUDO_GID", gid.to_string())
            .env("MINIMAL_OVERRIDE_QUIC443_HELPER", &helper)
            .env("MINIMAL_OVERRIDE_QUIC443_SUDOERS", &sudoers)
            .output()
            .expect("running the install");
        assert!(
            installed.status.success(),
            "the install succeeds: {}{}",
            String::from_utf8_lossy(&installed.stdout),
            String::from_utf8_lossy(&installed.stderr),
        );
        assert!(helper.is_file(), "the install wrote {}", helper.display());
        let rule_text = std::fs::read_to_string(&sudoers).expect("the sudoers rule");
        assert!(
            rule_text
                .lines()
                .any(|line| line == format!("#{uid} ALL=(root) NOPASSWD: {}", helper.display())),
            "the account may run the helper and nothing else: {rule_text}"
        );
        let calls_before = nft_calls(stub.path()).len();

        let home = sandbox::classifier::create_box_leaf(&mount.root, "grant", Verdict::Allow)
            .expect("the box's own leaf");
        let run = |verb: &str, leaf: &Path| {
            std::process::Command::new(&helper)
                .arg(verb)
                .arg(leaf)
                .output()
                .expect("running the helper")
        };
        for verb in ["add", "remove"] {
            let ran = run(verb, &home);
            assert!(
                ran.status.success(),
                "the helper {verb}s {}: {}",
                home.display(),
                String::from_utf8_lossy(&ran.stderr)
            );
        }
        let calls = nft_calls(stub.path());
        let element = format!("{{ \"{leaf_rel}\" }}");
        let changes: Vec<Vec<String>> = calls[calls_before..]
            .iter()
            .map(|(argv, _)| argv.clone())
            .collect();
        assert_eq!(
            changes,
            [
                vec![
                    "add",
                    "element",
                    "inet",
                    "minimal_class",
                    QUIC443_LEAF_SET,
                    element.as_str()
                ],
                vec![
                    "delete",
                    "element",
                    "inet",
                    "minimal_class",
                    QUIC443_LEAF_SET,
                    element.as_str()
                ],
            ],
            "the helper changes one element of the set: {}",
            nft.display()
        );

        let boxes = mount.root.join(sandbox::classifier::BOXES_DIR);
        let deny = sandbox::classifier::create_box_leaf(&mount.root, "sealed", Verdict::Deny)
            .expect("a deny box's leaf");
        let outside = [
            deny,
            quic443_blocked_leaf(&mount.root),
            boxes.join(sandbox::config::ALLOW_DIR),
            boxes.join(sandbox::config::ALLOW_DIR).join("../deny"),
            boxes.join(sandbox::config::ALLOW_DIR).join("grant/nested"),
            mount.root.clone(),
            PathBuf::from("/etc"),
        ];
        for leaf in &outside {
            let ran = run("add", leaf);
            assert_eq!(
                ran.status.code(),
                Some(2),
                "the helper refuses {}: {}",
                leaf.display(),
                String::from_utf8_lossy(&ran.stderr)
            );
            assert!(
                String::from_utf8_lossy(&ran.stderr).contains("refused"),
                "the refusal says so for {}",
                leaf.display()
            );
        }
        let ran = run("flush", &home);
        assert_eq!(ran.status.code(), Some(2), "only add and remove are taken");
        assert_eq!(
            nft_calls(stub.path()).len(),
            calls_before + 2,
            "no refused call reached nft"
        );
    }

    #[test]
    fn cohort_flip_puts_member_leaves_in_the_blocked_set() {
        let (tree, mut cohort, homes) = standin_cohort(&["plain", "open", "grant", "late"]);
        let blocked = quic443_blocked_leaf(tree.path());
        let moves = StandinMoves::default();
        let listed = |moves: &StandinMoves| moves.listed.lock().unwrap().clone();
        moves.spawn_in(10, &homes[0]);
        moves.spawn_in(20, &homes[1]);
        moves.spawn_in(30, &homes[2]);

        cohort
            .admit("plain", Some(homes[0].clone()), false, &moves)
            .expect("nothing moves");
        cohort
            .admit("open", Some(homes[1].clone()), false, &moves)
            .expect("nothing moves");
        cohort
            .admit("sealed", None, false, &moves)
            .expect("nothing moves");
        assert!(listed(&moves).is_empty(), "an open cohort lists no leaf");

        cohort
            .admit("grant", Some(homes[2].clone()), true, &moves)
            .expect("the cohort moves");
        assert_eq!(
            listed(&moves),
            homes[..3].iter().cloned().collect(),
            "every allow member's own leaf is in the set"
        );
        assert_eq!(
            cohort
                .listed_leaves()
                .map(Path::to_path_buf)
                .collect::<std::collections::BTreeSet<_>>(),
            listed(&moves),
            "the cohort records what it listed"
        );
        for pid in [10, 20, 30] {
            assert_eq!(moves.where_is(pid), blocked, "the moves stay");
        }

        moves.spawn_in(40, &homes[3]);
        cohort
            .admit("late", Some(homes[3].clone()), false, &moves)
            .expect("the joiner moves");
        assert!(listed(&moves).contains(&homes[3]));
        assert_eq!(moves.where_is(40), blocked);

        cohort.depart("open", &moves);
        assert!(cohort.blocked());
        assert!(
            !listed(&moves).contains(&homes[1]),
            "a departed box is unlisted"
        );
        assert!(listed(&moves).contains(&homes[0]));

        cohort.depart("grant", &moves);
        assert!(!cohort.blocked());
        assert!(listed(&moves).is_empty(), "the lifted cohort lists nothing");
        assert_eq!(cohort.listed_leaves().count(), 0);
        assert_eq!(moves.where_is(10), homes[0]);
        assert_eq!(moves.where_is(40), homes[3]);

        moves.unlistable.lock().unwrap().insert(homes[0].clone());
        let refused = cohort.admit("grant", Some(homes[2].clone()), true, &moves);
        assert!(
            matches!(
                &refused,
                Err(CohortPlaceError::Unlisted { leaf, .. }) if *leaf == homes[0]
            ),
            "a refused add fails the admit, not open: {refused:?}"
        );
        assert!(!listed(&moves).contains(&homes[0]));
        assert!(cohort.listed_leaves().all(|leaf| leaf != homes[0]));
        cohort.depart("grant", &moves);
        assert!(!cohort.blocked());
        assert!(listed(&moves).is_empty(), "the failed flip lists nothing");
        moves.unlistable.lock().unwrap().clear();
        cohort
            .admit("grant", Some(homes[2].clone()), true, &moves)
            .expect("the retry moves");
        assert!(listed(&moves).contains(&homes[0]), "the retry listed it");

        std::fs::create_dir_all(&homes[0]).expect("the home leaf");
        moves.unremovable.lock().unwrap().insert(homes[0].clone());
        cohort.depart("grant", &moves);
        assert!(!cohort.blocked());
        assert!(listed(&moves).contains(&homes[0]), "the remove failed");
        assert!(
            cohort.listed_leaves().any(|leaf| leaf == homes[0]),
            "the cohort still records the leaf it did not remove"
        );
        moves.unremovable.lock().unwrap().clear();
        cohort.depart("late", &moves);
        assert!(!listed(&moves).contains(&homes[0]), "the retry removed it");
        assert!(cohort.listed_leaves().all(|leaf| leaf != homes[0]));

        moves.unremovable.lock().unwrap().insert(homes[3].clone());
        cohort
            .admit("grant", Some(homes[2].clone()), true, &moves)
            .expect("the cohort moves");
        cohort
            .admit("late", Some(homes[3].clone()), false, &moves)
            .expect("the joiner moves");
        assert!(cohort.listed_leaves().any(|leaf| leaf == homes[3]));
        cohort.depart("late", &moves);
        assert!(
            cohort.listed_leaves().all(|leaf| leaf != homes[3]),
            "a gone leaf is not retried"
        );
    }

    fn standin_cohort(boxes: &[&str]) -> (tempfile::TempDir, CohortQuic443, Vec<PathBuf>) {
        let tree = tempfile::tempdir().expect("a stand-in tree");
        let blocked = quic443_blocked_leaf(tree.path());
        std::fs::create_dir_all(&blocked).expect("the blocked leaf");
        let mut cohort = CohortQuic443::default();
        cohort.learn_blocked_leaf(blocked);
        let homes = boxes
            .iter()
            .map(|id| tree.path().join(id))
            .collect::<Vec<_>>();
        (tree, cohort, homes)
    }

    #[test]
    fn host_ip_cohort_blocked_stance_rejects_udp_443_until_a_weaker_rejoin() {
        let (tree, mut cohort, homes) = standin_cohort(&["plain", "grant"]);
        let blocked = quic443_blocked_leaf(tree.path());
        let moves = StandinMoves::default();
        moves.spawn_in(10, &homes[0]);
        moves.spawn_in(20, &homes[1]);
        cohort
            .admit("plain", Some(homes[0].clone()), false, &moves)
            .expect("nothing moves");
        cohort
            .admit("grant", Some(homes[1].clone()), true, &moves)
            .expect("the cohort moves");
        assert_eq!(moves.where_is(10), blocked);
        assert_eq!(moves.where_is(20), blocked);

        cohort
            .admit("grant", Some(homes[1].clone()), false, &moves)
            .expect("the cohort moves home");
        assert!(!cohort.blocked());
        assert_eq!(moves.where_is(10), homes[0]);
        assert_eq!(moves.where_is(20), homes[1]);
        assert!(cohort.moved.is_empty(), "no stale pids: {:?}", cohort.moved);
    }

    /// A [`CgroupMoves`] whose box forks one new process into `leaf` on
    /// every read of it, so a move never empties the leaf.
    struct ForkingMoves {
        inner: StandinMoves,
        leaf: PathBuf,
        next: std::sync::atomic::AtomicI32,
    }

    impl CgroupMoves for ForkingMoves {
        fn procs(&self, leaf: &Path) -> std::io::Result<Vec<i32>> {
            if leaf == self.leaf {
                let pid = self.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                self.inner.spawn_in(pid, leaf);
            }
            self.inner.procs(leaf)
        }

        fn migrate(&self, pid: i32, to: &Path) -> std::io::Result<()> {
            self.inner.migrate(pid, to)
        }

        fn parent(&self, pid: i32) -> Option<i32> {
            self.inner.parent(pid)
        }

        fn add_blocked_leaf(&self, leaf: &Path) -> std::io::Result<()> {
            self.inner.add_blocked_leaf(leaf)
        }

        fn remove_blocked_leaf(&self, leaf: &Path) -> std::io::Result<()> {
            self.inner.remove_blocked_leaf(leaf)
        }
    }

    #[test]
    fn host_ip_cohort_blocked_stance_rejects_udp_443_or_refuses_the_placement() {
        let tree = tempfile::tempdir().expect("a stand-in tree");
        let home = tree.path().join("grant");
        let moves = StandinMoves::default();
        moves.spawn_in(10, &home);
        let mut cohort = CohortQuic443::default();
        cohort.learn_blocked_leaf(quic443_blocked_leaf(tree.path()));
        let refused = cohort.admit("grant", Some(home.clone()), true, &moves);
        assert!(
            matches!(refused, Err(CohortPlaceError::NoBlockedLeaf)),
            "a missing leaf is an error: {refused:?}"
        );
        assert!(
            refused
                .unwrap_err()
                .to_string()
                .contains("boxes/quic443-blocked"),
            "the error names the missing directory"
        );

        let (tree, mut cohort, homes) = standin_cohort(&["grant"]);
        let moves = StandinMoves::default();
        moves.spawn_in(10, &homes[0]);
        moves.refused.lock().unwrap().insert(10);
        let refused = cohort.admit("grant", Some(homes[0].clone()), true, &moves);
        assert!(
            matches!(refused, Err(CohortPlaceError::Migrate { pid: 10, .. })),
            "a refused move is an error: {refused:?}"
        );
        drop(tree);

        let (_tree, mut cohort, homes) = standin_cohort(&["grant"]);
        let moves = ForkingMoves {
            inner: StandinMoves::default(),
            leaf: homes[0].clone(),
            next: std::sync::atomic::AtomicI32::new(100),
        };
        let refused = cohort.admit("grant", Some(homes[0].clone()), true, &moves);
        assert!(
            matches!(refused, Err(CohortPlaceError::StillStarting { .. })),
            "a leaf that never empties is an error: {refused:?}"
        );
    }

    #[test]
    fn host_ip_cohort_blocked_stance_rejects_udp_443_for_injected_processes() {
        let (tree, mut cohort, homes) = standin_cohort(&["plain", "grant"]);
        let blocked = quic443_blocked_leaf(tree.path());
        let moves = StandinMoves::default();
        moves.spawn_in(10, &homes[0]);
        cohort
            .admit("plain", Some(homes[0].clone()), false, &moves)
            .expect("nothing moves");
        assert_eq!(cohort.injection_leaf("plain"), None, "not blocked yet");
        cohort
            .admit("grant", Some(homes[1].clone()), true, &moves)
            .expect("the cohort moves");
        assert_eq!(cohort.injection_leaf("plain"), Some(blocked.as_path()));
        assert_eq!(cohort.injection_leaf("stranger"), None, "not a member");

        moves.spawn_in(50, &blocked);
        moves.parents.lock().unwrap().insert(50, 1);
        moves.fork(50, 51);
        cohort.adopt_injected("plain", 50, &moves);

        cohort.depart("grant", &moves);
        assert!(!cohort.blocked());
        assert_eq!(moves.where_is(50), homes[0], "the shim goes home");
        assert_eq!(moves.where_is(51), homes[0], "its program goes home");
        assert_eq!(moves.where_is(10), homes[0]);

        moves.spawn_in(60, &blocked);
        cohort.adopt_injected("plain", 60, &moves);
        assert_eq!(moves.where_is(60), homes[0]);
    }

    /// What the stand-in host tools print for the install's conflict scan.
    struct HostTools<'a> {
        ruleset: &'a str,
        /// `nft -a --debug=netlink list ruleset`; `ruleset` when `None`.
        annotated: Option<&'a str>,
        /// `iptables-save`, and `ip6tables-save` (empty for none).
        v4: &'a str,
        v6: &'a str,
        /// Whether the two save tools report the nf_tables backend; the
        /// legacy one otherwise.
        nf_tables: bool,
        /// Whether `nft -a --debug=netlink list ruleset` fails, as on an
        /// nft that cannot print the netlink form.
        netlink_fails: bool,
    }

    /// Writes stand-in host tools into `dir`, so no real tool on the test host's PATH is read.
    fn host_tools(dir: &Path, tools: &HostTools<'_>) {
        use std::os::unix::fs::PermissionsExt;
        let file = |name: &str, body: &str| {
            let path = dir.join(name);
            std::fs::write(&path, body).expect("writing a stand-in listing");
            path
        };
        let listing = file("ruleset", tools.ruleset);
        let annotated = file("annotated", tools.annotated.unwrap_or(tools.ruleset));
        let mut written = vec![(
            "nft".to_string(),
            format!(
                "#!/bin/sh\n\
                 if [ \"$1 $2\" = 'list ruleset' ]; then cat '{}'; exit 0; fi\n\
                 if [ \"$*\" = '-a --debug=netlink list ruleset' ]; then {}; fi\n\
                 if [ \"$1\" = -j ]; then exit 1; fi\n\
                 cat >/dev/null\n\
                 exit 0\n",
                listing.display(),
                if tools.netlink_fails {
                    "exit 1".to_string()
                } else {
                    format!("cat '{}'; exit 0", annotated.display())
                }
            ),
        )];
        let backend = if tools.nf_tables {
            "nf_tables"
        } else {
            "legacy"
        };
        for (stem, body) in [("iptables", tools.v4), ("ip6tables", tools.v6)] {
            let saved = file(&format!("{stem}-listing"), body);
            written.push((
                format!("{stem}-save"),
                format!(
                    "#!/bin/sh\n\
                     if [ \"$1\" = --version ]; then echo '{stem}-save v1.8.11 ({backend})'; exit 0; fi\n\
                     cat '{}'\n",
                    saved.display()
                ),
            ));
            written.push((
                format!("{stem}-nft-save"),
                if tools.nf_tables {
                    format!("#!/bin/sh\ncat '{}'\n", saved.display())
                } else {
                    "#!/bin/sh\nexit 1\n".to_string()
                },
            ));
        }
        for (name, body) in written {
            let tool = dir.join(name);
            std::fs::write(&tool, body).expect("writing a stand-in tool");
            std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755))
                .expect("the stand-in tool is executable");
        }
    }

    /// [`host_tools`] over `ruleset` with no netlink form, and a legacy
    /// `iptables-save` that prints `legacy`.
    fn host_ruleset_tools(dir: &Path, ruleset: &str, legacy: &str) {
        host_tools(
            dir,
            &HostTools {
                ruleset,
                annotated: None,
                v4: legacy,
                v6: "",
                nf_tables: false,
                netlink_fails: false,
            },
        );
    }

    fn said(output: &std::process::Output) -> String {
        format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    }

    #[test]
    fn install_refuses_a_whole_mark_ct_writer() {
        let whole_nft = "table inet wg_quick {\n\
                         \tchain premangle {\n\
                         \t\ttype filter hook prerouting priority mangle; policy accept;\n\
                         \t\tmeta l4proto udp meta mark set ct mark\n\
                         \t}\n\
                         \tchain postmangle {\n\
                         \t\ttype filter hook postrouting priority mangle; policy accept;\n\
                         \t\tmeta l4proto udp meta mark 0x0000ca6c ct mark set meta mark\n\
                         \t}\n\
                         }\n";
        for mask in [None, Some("0x0c000000")] {
            let mount = standin_mount();
            let tools = tempfile::tempdir().expect("a temp dir holding the stand-in tools");
            host_ruleset_tools(tools.path(), whole_nft, "");
            let flags: Vec<&str> = mask.map(|m| vec!["--ct-mark-mask", m]).unwrap_or_default();
            let refused = run_install_with(&mount, &flags, tools.path());
            let text = said(&refused);
            assert!(
                !refused.status.success(),
                "the install refuses a whole-mark ct writer under mask {mask:?}: {text}"
            );
            assert!(
                text.contains("table inet wg_quick, chain postmangle: ")
                    && text.contains("ct mark set meta mark"),
                "the refusal names the rule and the table and chain it is in: {text}"
            );
            assert!(
                text.contains("writes every bit of the connection mark"),
                "the refusal says why no mask avoids it: {text}"
            );
            assert!(
                text.contains("run min finalize-install again."),
                "the refusal names the command to run once the rule is changed: {text}"
            );
            assert!(
                !text.contains("chain premangle"),
                "a rule that only reads the ct mark is not a writer: {text}"
            );
            assert!(
                !mount.root.join(sandbox::classifier::TABLE_MARKER).exists(),
                "a refused install writes no marker: {text}"
            );
        }

        let mount = standin_mount();
        let tools = tempfile::tempdir().expect("a temp dir holding the stand-in tools");
        host_ruleset_tools(
            tools.path(),
            "",
            "*mangle\n:OUTPUT ACCEPT [0:0]\n-A OUTPUT -p tcp -j CONNMARK --set-mark 0x1\nCOMMIT\n",
        );
        let refused = run_install_with(&mount, &[], tools.path());
        let text = said(&refused);
        assert!(
            !refused.status.success(),
            "a CONNMARK with no mask is refused: {text}"
        );
        assert!(
            text.contains("iptables table mangle, chain OUTPUT: ")
                && text.contains("--set-mark 0x1"),
            "the refusal names the iptables rule, its table and chain: {text}"
        );

        // A CONNMARK --restore-mark writes only the packet mark, never the
        // connection mark, so a restore with no mask is no conflict.
        let mount = standin_mount();
        let tools = tempfile::tempdir().expect("a temp dir holding the stand-in tools");
        host_ruleset_tools(
            tools.path(),
            "",
            "*mangle\n:OUTPUT ACCEPT [0:0]\n\
             -A OUTPUT -p udp -j CONNMARK --restore-mark\nCOMMIT\n",
        );
        let installed = run_install_with(&mount, &[], tools.path());
        assert!(
            installed.status.success(),
            "a --restore-mark with no mask does not block the install: {}",
            said(&installed)
        );

        let mount = standin_mount();
        let tools = tempfile::tempdir().expect("a temp dir holding the stand-in tools");
        host_ruleset_tools(
            tools.path(),
            "table inet other {\n\tchain c {\n\t\ttcp dport 9 ct mark set ct mark | 0x00000003\n\t}\n}\n",
            "",
        );
        let installed = run_install_with(&mount, &[], tools.path());
        assert!(
            installed.status.success(),
            "a masked writer of other bits does not block the install: {}",
            said(&installed)
        );
    }

    /// Two ct-mark users of the install's bits: firewalld's, by its table
    /// name, over bit 0x10000000, and one in a table no program is known
    /// by, over bit 0x80000000. The highest pair neither one uses is
    /// 0x60000000.
    const OWNED_AND_UNKNOWN_CT_MARK_USERS: &str = "table inet firewalld {\n\
         \tchain mangle_PREROUTING {\n\
         \t\ttype filter hook prerouting priority mangle; policy accept;\n\
         \t\tmeta l4proto tcp ct mark set ct mark | 0x10000000\n\
         \t}\n\
         }\n\
         table inet edge_marks {\n\
         \tchain tag {\n\
         \t\ttype filter hook output priority mangle; policy accept;\n\
         \t\tudp dport 53 ct mark set ct mark | 0x80000000\n\
         \t}\n\
         }\n";

    #[test]
    fn install_refusal_names_rule_owner_and_free_mask() {
        let mount = standin_mount();
        let tools = tempfile::tempdir().expect("a temp dir holding the stand-in tools");
        host_ruleset_tools(tools.path(), OWNED_AND_UNKNOWN_CT_MARK_USERS, "");
        let refused = run_install_with(&mount, &[], tools.path());
        let text = said(&refused);
        assert!(
            !refused.status.success(),
            "the install refuses over a user of its bits: {text}"
        );
        assert!(
            text.contains(
                "The rule in table inet firewalld, chain mangle_PREROUTING belongs to \
                 firewalld, by the name of its table or chain.\n"
            ),
            "the refusal names the program the rule belongs to: {text}"
        );
        assert!(
            !text.contains("table inet edge_marks"),
            "a rule that uses none of the default bits is not named: {text}"
        );
        assert!(
            text.contains(
                "No rule this step read uses the bits 0x60000000, and no program this step \
                 knows marks connections with them. To use them, run: min finalize-install \
                 --ct-mark-mask 0x60000000\n"
            ),
            "the refusal names a free mask: {text}"
        );
        assert!(
            text.contains("refusing to install over another ct-mark user"),
            "the refusal still ends with its reason: {text}"
        );

        let mount_both = standin_mount();
        let refused_both =
            run_install_with(&mount_both, &["--ct-mark-mask", "0x18000000"], tools.path());
        let both = said(&refused_both);
        assert!(!refused_both.status.success(), "{both}");
        assert!(
            both.contains("belongs to firewalld"),
            "the firewalld rule uses bit 0x10000000: {both}"
        );
        let mount_unknown = standin_mount();
        let refused_unknown = run_install_with(
            &mount_unknown,
            &["--ct-mark-mask", "0xc0000000"],
            tools.path(),
        );
        let unknown = said(&refused_unknown);
        assert!(!refused_unknown.status.success(), "{unknown}");
        assert!(
            unknown.contains(
                "The rule in table inet edge_marks, chain tag belongs to a program that this \
                 step cannot name from its table and chain.\n"
            ),
            "a rule in a table no program is known by is said to be so: {unknown}"
        );
        assert!(
            unknown.contains("--ct-mark-mask 0x60000000\n"),
            "the free mask is the same whichever mask was refused: {unknown}"
        );

        let mount = standin_mount();
        let installed = run_install_with(&mount, &["--ct-mark-mask", "0x60000000"], tools.path());
        assert!(
            installed.status.success(),
            "the free mask installs: {}",
            said(&installed)
        );

        let mount = standin_mount();
        let whole = tempfile::tempdir().expect("a temp dir holding the stand-in tools");
        host_ruleset_tools(
            whole.path(),
            "table inet wg_quick {\n\tchain postmangle {\n\t\tmeta l4proto udp ct mark set meta mark\n\t}\n}\n",
            "",
        );
        let refused = run_install_with(&mount, &[], whole.path());
        let text = said(&refused);
        assert!(!refused.status.success(), "{text}");
        assert!(
            text.contains("The rule in table inet wg_quick, chain postmangle belongs to wg-quick"),
            "{text}"
        );
        assert!(
            !text.contains("No rule on this host uses the bits"),
            "no mask avoids a whole-mark writer: {text}"
        );
    }

    #[test]
    fn quic443_helper_only_installs_over_ct_mark_conflict() {
        let tools = tempfile::tempdir().expect("a temp dir holding the stand-in tools");
        host_ruleset_tools(tools.path(), OWNED_AND_UNKNOWN_CT_MARK_USERS, "");
        let scratch = tempfile::tempdir().expect("a dir for the helper");
        let helper = scratch.path().join("lib/quic443-leaf");
        let sudoers = scratch.path().join("sudoers.d/minimal-quic443-leaf");
        let (uid, gid) = delegated_owner();
        let run = |mount: &StandinMount, flags: &[&str]| {
            step_command(mount, flags, Some(tools.path()))
                .env("SUDO_UID", uid.to_string())
                .env("SUDO_GID", gid.to_string())
                .env("MINIMAL_OVERRIDE_QUIC443_HELPER", &helper)
                .env("MINIMAL_OVERRIDE_QUIC443_SUDOERS", &sudoers)
                .output()
                .expect("running the step")
        };

        let mount = standin_mount();
        let refused = run(&mount, &[]);
        assert!(
            !refused.status.success(),
            "the full install refuses over the conflict: {}",
            said(&refused)
        );
        assert!(
            !helper.exists() && !sudoers.exists(),
            "a refused full install writes no helper"
        );

        let installed = run(&mount, &["--quic443-helper-only"]);
        let text = said(&installed);
        assert!(
            installed.status.success(),
            "the helper-only mode installs over the conflict: {text}"
        );
        assert!(
            !text.contains("ct-mark"),
            "the helper-only mode does not scan the ct mark: {text}"
        );
        assert!(
            text.contains(&format!("installed {}", helper.display())),
            "the mode says what it installed: {text}"
        );
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&helper)
                .expect("the helper is installed")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o755, "the helper is executable");
        }
        let rule = std::fs::read_to_string(&sudoers).expect("the sudoers rule is installed");
        assert!(
            rule.contains(&format!("#{uid} ALL=(root) NOPASSWD: {}", helper.display())),
            "the rule lets the delegated account run the helper: {rule}"
        );
        assert!(
            !mount.root.join(sandbox::classifier::TABLE_MARKER).exists()
                && !mount.root.join("boxes").exists(),
            "the helper-only mode lays out no tree and writes no marker: {text}"
        );
    }

    /// Tailscale's connmark rules for its rp_filter workaround as iptables-nft installs them:
    /// `iptables-save` spells them with both masks, and `nft list ruleset` prints the CONNMARK
    /// targets through libxtables, which drops the --ctmask.
    const TAILSCALE_CONNMARK_NFT: &str = "table ip mangle {\n\
         \tchain PREROUTING {\n\
         \t\ttype filter hook prerouting priority mangle; policy accept;\n\
         \t\tct state related,established ct mark and 0xff0000 != 0x0 counter packets 0 bytes 0 meta mark set ct mark and 0xff0000\n\
         \t}\n\
         \tchain OUTPUT {\n\
         \t\ttype route hook output priority mangle; policy accept;\n\
         \t\tct state new meta mark & 0x00ff0000 != 0x00000000 counter packets 39900 bytes 3116800 ct mark set mark and 0xff0000\n\
         \t}\n\
         }\n\
         table ip6 mangle {\n\
         \tchain PREROUTING {\n\
         \t\ttype filter hook prerouting priority mangle; policy accept;\n\
         \t\tct state related,established ct mark and 0xff0000 != 0x0 counter packets 0 bytes 0 meta mark set ct mark and 0xff0000\n\
         \t}\n\
         \tchain OUTPUT {\n\
         \t\ttype route hook output priority mangle; policy accept;\n\
         \t\tct state new meta mark & 0x00ff0000 != 0x00000000 counter packets 0 bytes 0 ct mark set mark and 0xff0000\n\
         \t}\n\
         }\n";

    /// [`TAILSCALE_CONNMARK_NFT`]'s IPv4 half as `iptables-save` prints it.
    const TAILSCALE_CONNMARK_SAVE: &str = "*mangle\n\
         :PREROUTING ACCEPT [0:0]\n\
         :OUTPUT ACCEPT [0:0]\n\
         -A PREROUTING -m conntrack --ctstate RELATED,ESTABLISHED -m connmark ! --mark 0x0/0xff0000 -j CONNMARK --restore-mark --nfmask 0xff0000 --ctmask 0xff0000\n\
         -A OUTPUT -m conntrack --ctstate NEW -m mark ! --mark 0x0/0xff0000 -j CONNMARK --save-mark --nfmask 0xff0000 --ctmask 0xff0000\n\
         COMMIT\n";

    #[test]
    fn install_decodes_masked_ct_mark_writes() {
        let mount = standin_mount();
        let tools = tempfile::tempdir().expect("a temp dir holding the stand-in tools");
        host_ruleset_tools(
            tools.path(),
            TAILSCALE_CONNMARK_NFT,
            TAILSCALE_CONNMARK_SAVE,
        );
        let installed = run_install_with(&mount, &[], tools.path());
        assert!(
            installed.status.success(),
            "Tailscale's masked connmark rules do not block the install: {}",
            said(&installed)
        );

        for (value, refused, whole) in [
            // CONNMARK --save-mark with equal masks, through libxtables:
            // it changes the bits of its mask alone, so a mask over the
            // default bits conflicts and one beside them does not.
            ("mark and 0x30000000", true, false),
            ("mark and 0x00ff0000", false, false),
            // A rule with two statements: each `ct mark set` is decoded,
            // so a later write is not hidden behind a masked one.
            ("mark and 0x00ff0000 ct mark set meta mark", true, true),
            (
                "mark and 0x00ff0000 ct mark set mark and 0x30000000",
                true,
                false,
            ),
            (
                "mark and 0x00ff0000 ct mark set ct mark and 0xffffffcf",
                false,
                false,
            ),
            // A native save keeping every bit outside 0x00ff0000.
            (
                "ct mark & 0xff00ffff | meta mark & 0x00ff0000",
                false,
                false,
            ),
            // An AND that keeps the default bits changes only bits 4 and 5.
            ("ct mark and 0xffffffcf", false, false),
            // An AND that clears the default bits.
            ("ct mark & 0xcfffffff", true, false),
            // An OR with a packet mark under no mask.
            ("ct mark | meta mark", true, true),
            // A native packet-mark read under a mask still replaces the rest.
            ("meta mark & 0x00ff0000", true, true),
            // CONNMARK --save-mark with no masks, through libxtables.
            ("mark", true, true),
        ] {
            let mount = standin_mount();
            let tools = tempfile::tempdir().expect("a temp dir holding the stand-in tools");
            host_ruleset_tools(
                tools.path(),
                &format!("table inet other {{\n\tchain c {{\n\t\tct mark set {value}\n\t}}\n}}\n"),
                "",
            );
            let ran = run_install_with(&mount, &[], tools.path());
            let text = said(&ran);
            assert_eq!(
                !ran.status.success(),
                refused,
                "`ct mark set {value}` refused: {text}"
            );
            assert_eq!(
                text.contains("already uses the ct-mark bits"),
                refused,
                "`ct mark set {value}` is named by the conflict scan: {text}"
            );
            assert_eq!(
                text.contains("writes every bit of the connection mark"),
                whole,
                "`ct mark set {value}` writes every bit: {text}"
            );
        }
    }

    /// Tailscale's nftables-mode connmark save: a native `ct mark set meta mark & 0x00ff0000`,
    /// which replaces the whole connection mark, under the packet-mark match
    /// `meta mark & 0x00ff0000 != 0x00000000`. No table or chain name ties it to Tailscale.
    const TAILSCALE_NFT_MODE_CONNMARK: &str = "table ip mangle {\n\
         \tchain OUTPUT {\n\
         \t\ttype route hook output priority mangle; policy accept;\n\
         \t\tct state new meta mark & 0x00ff0000 != 0x00000000 ct mark set meta mark & 0x00ff0000\n\
         \t}\n\
         }\n\
         table ip6 mangle {\n\
         \tchain OUTPUT {\n\
         \t\ttype route hook output priority mangle; policy accept;\n\
         \t\tct state new meta mark & 0x00ff0000 != 0x00000000 ct mark set meta mark & 0x00ff0000\n\
         \t}\n\
         }\n";

    #[test]
    fn install_refuses_tailscale_nft_mode_connmark_with_its_match() {
        for mask in [None, Some("0x0c000000")] {
            let mount = standin_mount();
            let tools = tempfile::tempdir().expect("a temp dir holding the stand-in tools");
            host_ruleset_tools(tools.path(), TAILSCALE_NFT_MODE_CONNMARK, "");
            let flags: Vec<&str> = mask.map(|m| vec!["--ct-mark-mask", m]).unwrap_or_default();
            let refused = run_install_with(&mount, &flags, tools.path());
            let text = said(&refused);
            assert!(
                !refused.status.success(),
                "the install refuses under mask {mask:?}: {text}"
            );
            for family in ["ip", "ip6"] {
                assert!(
                    text.contains(&format!(
                        "table {family} mangle, chain OUTPUT: ct state new meta mark & 0x00ff0000 \
                         != 0x00000000 ct mark set meta mark & 0x00ff0000 (writes every bit of the \
                         connection mark, for packets that match meta mark & 0x00ff0000 != \
                         0x00000000)\n"
                    )),
                    "the refusal names the {family} rule and its packet-mark match: {text}"
                );
                assert!(
                    text.contains(&format!(
                        "The rule in table {family} mangle, chain OUTPUT matches the packet-mark \
                         bits 0x00ff0000. Tailscale marks connections with these bits, so \
                         Tailscale can load this rule. If another program loads it, that \
                         program must write only the connection-mark bits it uses.\n"
                    )),
                    "the refusal names the mark range the {family} rule matches: {text}"
                );
            }
            assert!(
                !text.contains("Change that rule"),
                "the refusal does not tell the user to change Tailscale's rule: {text}"
            );
            assert!(
                text.contains(
                    "no --ct-mark-mask avoids it. The lines above name the program or the mark \
                     range of that rule. When this host's ruleset no longer has the rule, run \
                     min finalize-install again.\n"
                ),
                "the refusal says what to wait for and the command to run: {text}"
            );
            assert!(
                !mount.root.join(sandbox::classifier::TABLE_MARKER).exists(),
                "a refused install writes no marker: {text}"
            );
        }

        let mount = standin_mount();
        let tools = tempfile::tempdir().expect("a temp dir holding the stand-in tools");
        host_ruleset_tools(
            tools.path(),
            "table inet other {\n\tchain c {\n\t\tct mark set meta mark & 0x00ff0000\n\t}\n}\n",
            "",
        );
        let refused = run_install_with(&mount, &[], tools.path());
        let text = said(&refused);
        assert!(!refused.status.success(), "{text}");
        assert!(
            text.contains("(writes every bit of the connection mark)\n")
                && text.contains("Change that rule to write only the bits it uses"),
            "a whole-mark rule no program or range accounts for is the user's to change: {text}"
        );

        let mount = standin_mount();
        let tools = tempfile::tempdir().expect("a temp dir holding the stand-in tools");
        host_ruleset_tools(
            tools.path(),
            "table inet other {\n\tchain c {\n\t\tmeta mark & 0xffffffff != 0x00000000 \
             ct mark set meta mark & 0x00ff0000\n\t}\n}\n",
            "",
        );
        let refused = run_install_with(&mount, &[], tools.path());
        let text = said(&refused);
        assert!(!refused.status.success(), "{text}");
        assert!(
            text.contains("for packets that match meta mark & 0xffffffff != 0x00000000)\n")
                && !text.contains("Tailscale marks connections with these bits")
                && text.contains("Change that rule to write only the bits it uses"),
            "a match mask wider than a well-known range names no range: {text}"
        );

        let mount = standin_mount();
        let tools = tempfile::tempdir().expect("a temp dir holding the stand-in tools");
        host_ruleset_tools(
            tools.path(),
            "table inet other {\n\tchain c {\n\t\tmeta mark & 0x01000000 != 0x00000000 \
             ct mark set meta mark & 0x00ff0000\n\t}\n}\n",
            "",
        );
        let refused = run_install_with(&mount, &[], tools.path());
        let text = said(&refused);
        assert!(!refused.status.success(), "{text}");
        assert!(
            text.contains("for packets that match meta mark & 0x01000000 != 0x00000000)\n")
                && !text.contains("Tailscale marks connections with these bits")
                && !text.contains("kube-proxy marks connections with these bits")
                && text.contains("Change that rule to write only the bits it uses"),
            "a one-bit match mask outside every well-known range names no range: {text}"
        );

        let mount = standin_mount();
        let tools = tempfile::tempdir().expect("a temp dir holding the stand-in tools");
        host_ruleset_tools(
            tools.path(),
            "table inet other {\n\tchain c {\n\t\tmeta mark & 0x00ff0000 != 0x00000000 \
             ct mark set meta mark & 0x00ff0000\n\t\tmeta mark & 0x01000000 != 0x00000000 \
             ct mark set meta mark & 0x00ff0000\n\t}\n}\n",
            "",
        );
        let refused = run_install_with(&mount, &[], tools.path());
        let text = said(&refused);
        assert!(!refused.status.success(), "{text}");
        assert!(
            text.contains(
                "The rule in table inet other, chain c matches the packet-mark bits \
                 0x00ff0000. Tailscale marks connections with these bits, so Tailscale can \
                 load this rule. If another program loads it, that program must write only \
                 the connection-mark bits it uses.\n"
            ) && text.contains(
                "The rule in table inet other, chain c belongs to a program that this step \
                 cannot name from its table and chain.\n"
            ) && text.contains("Change that rule to write only the bits it uses"),
            "each rule in one chain gets the line that explains it: {text}"
        );
    }

    /// One family's mangle table as `nft -a --debug=netlink list ruleset` prints Tailscale's
    /// connmark rules through iptables-nft: the netlink form first, where the CONNMARK is an xt
    /// compat target, then the text with each rule's handle.
    fn tailscale_annotated(family: &str) -> String {
        format!(
            "# Warning: table {family} mangle is managed by iptables-nft, do not touch!\n\
             {family} mangle PREROUTING 3\n\
             \x20 [ match name conntrack rev 3 ]\n\
             \x20 [ match name connmark rev 1 ]\n\
             \x20 [ counter pkts 0 bytes 0 ]\n\
             \x20 [ target name CONNMARK rev 2 ]\n\
             \n\
             {family} mangle OUTPUT 4\n\
             \x20 [ match name conntrack rev 3 ]\n\
             \x20 [ meta load mark => reg 1 ]\n\
             \x20 [ bitwise reg 1 = ( reg 1 & 0x00ff0000 ) ^ 0x00000000 ]\n\
             \x20 [ cmp neq reg 1 0x00000000 ]\n\
             \x20 [ counter pkts 42812 bytes 3343056 ]\n\
             \x20 [ target name CONNMARK rev 2 ]\n\
             \n\
             table {family} mangle {{ # handle 1\n\
             \tchain PREROUTING {{ # handle 1\n\
             \t\ttype filter hook prerouting priority mangle; policy accept;\n\
             \t\tct state related,established ct mark and 0xff0000 != 0x0 counter packets 0 bytes 0 meta mark set ct mark and 0xff0000 # handle 3\n\
             \t}}\n\
             \tchain OUTPUT {{ # handle 2\n\
             \t\ttype route hook output priority mangle; policy accept;\n\
             \t\tct state new meta mark & 0x00ff0000 != 0x00000000 counter packets 42812 bytes 3343056 ct mark set mark and 0xff0000 # handle 4\n\
             \t}}\n\
             }}\n"
        )
    }

    /// One family's mangle OUTPUT with a single CONNMARK that libxtables
    /// cannot translate, as `nft -a --debug=netlink list ruleset` prints it.
    fn untranslated_connmark_annotated(family: &str) -> String {
        format!(
            "{family} mangle OUTPUT 4\n\
             \x20 [ counter pkts 0 bytes 0 ]\n\
             \x20 [ target name CONNMARK rev 2 ]\n\
             \n\
             table {family} mangle {{ # handle 1\n\
             \tchain OUTPUT {{ # handle 2\n\
             \t\ttype route hook output priority mangle; policy accept;\n\
             \t\tcounter packets 0 bytes 0 xt target \"CONNMARK\" # handle 4\n\
             \t}}\n\
             }}\n"
        )
    }

    fn mangle_output_save(rule: &str) -> String {
        format!("*mangle\n:OUTPUT ACCEPT [0:0]\n-A OUTPUT {rule}\nCOMMIT\n")
    }

    #[test]
    fn install_reads_xt_connmark_masks_from_iptables_save() {
        let tailscale = format!(
            "{}{}",
            tailscale_annotated("ip"),
            tailscale_annotated("ip6")
        );
        let tailscale_text = TAILSCALE_CONNMARK_NFT;
        let run = |tools: &HostTools<'_>| {
            let mount = standin_mount();
            let dir = tempfile::tempdir().expect("a temp dir holding the stand-in tools");
            host_tools(dir.path(), tools);
            let ran = run_install_with(&mount, &[], dir.path());
            let text = said(&ran);
            (ran.status.success(), text)
        };

        let (installed, text) = run(&HostTools {
            ruleset: tailscale_text,
            annotated: Some(&tailscale),
            v4: TAILSCALE_CONNMARK_SAVE,
            v6: TAILSCALE_CONNMARK_SAVE,
            nf_tables: true,
            netlink_fails: false,
        });
        assert!(
            installed,
            "Tailscale's xt CONNMARK rules, read from iptables-save and ip6tables-save, do not block the install: {text}"
        );

        let (installed, text) = run(&HostTools {
            ruleset: tailscale_text,
            annotated: Some(&tailscale),
            v4: "",
            v6: "",
            nf_tables: true,
            netlink_fails: false,
        });
        assert!(!installed, "an unlisted CONNMARK is refused: {text}");
        for family in ["ip", "ip6"] {
            assert!(
                text.contains(&format!(
                    "table {family} mangle, chain OUTPUT: ct state new meta mark & 0x00ff0000 != 0x00000000 counter packets 42812 bytes 3343056 ct mark set mark and 0xff0000 (an iptables rule whose masks iptables-save did not list)"
                )),
                "the refusal names the {family} rule without its handle: {text}"
            );
        }
        assert!(
            text.contains(
                "refusing to install over an iptables CONNMARK rule whose masks this step cannot read, so it may write the bits this install uses. Install iptables with its nf_tables backend, so that iptables-save and ip6tables-save list the rule, then run min finalize-install again."
            ),
            "the refusal names the listing as the remedy: {text}"
        );

        // A CONNMARK libxtables cannot translate (nfmask != ctmask) is read from its saved masks.
        for (family, ctmask, refused) in [
            ("ip", "0x30ff0000", true),
            ("ip", "0x00ffff00", false),
            ("ip6", "0x30ff0000", true),
            ("ip6", "0x00ffff00", false),
        ] {
            let annotated = untranslated_connmark_annotated(family);
            let saved = mangle_output_save(&format!(
                "-j CONNMARK --save-mark --nfmask 0xff0000 --ctmask {ctmask}"
            ));
            let (v4, v6) = if family == "ip" {
                (saved.as_str(), "")
            } else {
                ("", saved.as_str())
            };
            let (installed, text) = run(&HostTools {
                ruleset: "",
                annotated: Some(&annotated),
                v4,
                v6,
                nf_tables: true,
                netlink_fails: false,
            });
            assert_eq!(
                !installed, refused,
                "a {family} CONNMARK with --ctmask {ctmask} refused: {text}"
            );
            if refused {
                let saver = if family == "ip" {
                    "iptables"
                } else {
                    "ip6tables"
                };
                assert!(
                    text.contains(&format!(
                        "{saver} table mangle, chain OUTPUT: -A OUTPUT -j CONNMARK --save-mark --nfmask 0xff0000 --ctmask {ctmask}"
                    )) && text.contains("refusing to install over another ct-mark user"),
                    "the refusal names the saved rule and a mask to choose: {text}"
                );
            }
        }

        let (installed, text) = run(&HostTools {
            ruleset: tailscale_text,
            annotated: None,
            v4: "",
            v6: "",
            nf_tables: true,
            netlink_fails: true,
        });
        assert!(
            installed,
            "without the netlink form, Tailscale's rules still install: {text}"
        );
        let plain = untranslated_connmark_annotated("ip");
        let plain = plain
            .split("\n\n")
            .nth(1)
            .expect("the text half")
            .replace(" # handle 4", "")
            .replace(" { # handle 1", " {")
            .replace(" { # handle 2", " {");
        let (installed, text) = run(&HostTools {
            ruleset: &plain,
            annotated: None,
            v4: "",
            v6: "",
            nf_tables: true,
            netlink_fails: true,
        });
        assert!(
            !installed && text.contains("table ip mangle, chain OUTPUT: counter packets 0 bytes 0 xt target \"CONNMARK\" (an iptables rule whose masks iptables-save did not list)"),
            "without the netlink form, an untranslated CONNMARK with no listing is refused: {text}"
        );

        let annotated = untranslated_connmark_annotated("ip6");
        let saved =
            mangle_output_save("-j CONNMARK --save-mark --nfmask 0xff0000 --ctmask 0x00ffff00");
        let (installed, text) = run(&HostTools {
            ruleset: "",
            annotated: Some(&annotated),
            v4: &saved,
            v6: "",
            nf_tables: true,
            netlink_fails: false,
        });
        assert!(
            !installed && text.contains("table ip6 mangle, chain OUTPUT: counter packets 0 bytes 0 xt target \"CONNMARK\" (an iptables rule whose masks iptables-save did not list)"),
            "an IPv6 CONNMARK with no ip6tables-save listing is refused: {text}"
        );
    }

    #[test]
    fn install_refuses_a_well_known_mark_range() {
        for (mask, component, range) in [
            ("0x00030000", "Tailscale", "0x00ff0000"),
            ("0x00c00000", "Tailscale", "0x00ff0000"),
            ("0x0000c000", "kube-proxy", "0x0000c000"),
            ("0x00006000", "kube-proxy", "0x0000c000"),
        ] {
            let mount = standin_mount();
            let tools = tempfile::tempdir().expect("a temp dir holding the stand-in tools");
            host_ruleset_tools(tools.path(), "", "");
            let refused = run_install_with(&mount, &["--ct-mark-mask", mask], tools.path());
            let text = said(&refused);
            assert!(!refused.status.success(), "mask {mask} is refused: {text}");
            assert!(
                text.contains(&format!("--ct-mark-mask {mask} uses bits in {range}"))
                    && text.contains(&format!("the range {component} marks connections with")),
                "the refusal names the range and its component: {text}"
            );
            assert!(
                text.contains("run: min finalize-install --ct-mark-mask <mask>")
                    && !text.contains(&format!("{mask} --")),
                "the refusal names min finalize-install with a placeholder for the mask: {text}"
            );
            assert!(
                !mount.root.join(sandbox::classifier::TABLE_MARKER).exists(),
                "a refused install writes no marker: {text}"
            );
        }
        let mount = standin_mount();
        let tools = tempfile::tempdir().expect("a temp dir holding the stand-in tools");
        host_ruleset_tools(tools.path(), "", "");
        let installed = run_install_with(&mount, &["--ct-mark-mask", "0x0c000000"], tools.path());
        assert!(
            installed.status.success(),
            "a mask outside every well-known range installs: {}",
            said(&installed)
        );
    }

    /// The IPv4 addresses and prefixes of one `ip daddr` match: a `{ … }` set or a single one.
    fn daddr_matches(rule: &str) -> Vec<String> {
        let Some(after) = rule.split("ip daddr ").nth(1) else {
            return Vec::new();
        };
        if let Some(set) = after.strip_prefix("{ ") {
            let (set, _) = set.split_once(" }").expect("the set closes");
            set.split(", ").map(str::to_string).collect()
        } else {
            vec![after.split(' ').next().unwrap_or_default().to_string()]
        }
    }

    fn v4_in(prefix: &str, address: Ipv4Addr) -> bool {
        let (network, length) = prefix.split_once('/').unwrap_or((prefix, "32"));
        let network: Ipv4Addr = network.parse().expect("an IPv4 prefix");
        let length: u32 = length.parse().expect("a prefix length");
        let mask = u32::MAX.checked_shl(32 - length).unwrap_or(0);
        u32::from(network) & mask == u32::from(address) & mask
    }

    /// Whether the rendered table refuses a box in the boxes subtree a new connection to
    /// `address` with protocol `l4` at port `port`, as the shared-range chains decide it.
    fn shared_range_refuses(ruleset: &str, address: Ipv4Addr, l4: &str, port: u16) -> bool {
        let jump = chain_rules(ruleset, "shared_out");
        let [jump] = jump.as_slice() else {
            panic!("the shared-range chain holds one rule: {jump:?}");
        };
        assert!(jump.ends_with("jump shared_refuse"), "{jump}");
        if !daddr_matches(jump)
            .iter()
            .any(|range| v4_in(range, address))
        {
            return false;
        }
        let admits = chain_rules(ruleset, "shared_refuse")
            .into_iter()
            .filter(|rule| rule.ends_with(" accept") && rule.contains("ip daddr "))
            .any(|rule| {
                let to = daddr_matches(rule).iter().any(|net| v4_in(net, address));
                let on_port = if rule.contains("th dport ") {
                    rule.contains(&format!("th dport {port} "))
                        && rule.contains("meta l4proto { tcp, udp }")
                } else if rule.contains(" dport ") {
                    rule.contains(&format!("{l4} dport {port} "))
                } else {
                    true
                };
                to && on_port
            });
        !admits
    }

    #[test]
    fn host_address_box_never_reaches_link_local_or_shared_range() {
        let ruleset = rendered_ruleset_with_resolv_conf("nameserver 127.0.0.53\n");
        let boxes = format!("{}/{}", tree_root_name(), sandbox::classifier::BOXES_DIR);
        assert_eq!(
            chain_rules(&ruleset, "shared_out"),
            [format!(
                "ip daddr {{ 169.254.0.0/16, 100.64.0.0/10 }} socket cgroupv2 level {} \"{boxes}\" jump shared_refuse",
                boxes.split('/').count()
            )
            .as_str()],
            "every box in the boxes subtree meets the shared-range refusal"
        );
        assert!(
            ruleset.contains(
                "chain shared_out {\n        type filter hook output priority filter; policy accept;"
            ),
            "the chain is a base chain of its own, so its accepts never admit what the deny \
             chain refuses: {ruleset}"
        );
        let refuse = chain_rules(&ruleset, "shared_refuse");
        assert_eq!(
            refuse[refuse.len() - 3..],
            [
                "counter name \"refused\"",
                "limit rate 1/second burst 4 packets log prefix \"minimal-classifier: refused \" level warn",
                "reject with icmpx admin-prohibited",
            ],
            "the refusal is the deny chain's: one counter, one log prefix, an active reject"
        );
        let box_network = crate::net::DEFAULT_SUBNET.to_string();
        assert!(
            chain_rules(&ruleset, "shared_refuse")
                .contains(&format!("ip daddr {box_network} accept").as_str()),
            "the box network the switch serves stays reachable: {ruleset}"
        );
        for (address, port) in [
            ("169.254.169.254", 80),
            ("169.254.169.254", 443),
            ("169.254.0.1", 22),
            ("169.254.169.253", 53),
            ("100.100.100.100", 53),
            ("100.65.0.1", 443),
            ("100.127.255.254", 80),
        ] {
            let address: Ipv4Addr = address.parse().expect("a test address");
            for l4 in ["tcp", "udp"] {
                assert!(
                    shared_range_refuses(&ruleset, address, l4, port),
                    "{l4} to {address}:{port} is refused"
                );
            }
        }
        for address in ["100.64.0.1", "100.64.255.254"] {
            let address: Ipv4Addr = address.parse().expect("a test address");
            assert!(
                !shared_range_refuses(&ruleset, address, "tcp", 443),
                "the box network's {address} stays reachable"
            );
        }
        assert!(
            !shared_range_refuses(
                &ruleset,
                ANSWERER_ADDRESS,
                "udp",
                crate::net::answerer::ANSWERER_PORT
            ),
            "the answerer stays reachable"
        );
    }

    #[test]
    fn ipv6_metadata_addresses_are_refused() {
        let ruleset = rendered_ruleset();
        let ipv6_out = chain_rules(&ruleset, "ipv6_out");
        let named = ipv6_out
            .iter()
            .find(|rule| rule.starts_with("ip6 daddr {"))
            .unwrap_or_else(|| panic!("the IPv6 chain names addresses: {ipv6_out:?}"));
        for address in [
            "fe80::/10",
            "fd00:ec2::254",
            "fd20:ce::254",
            "fd00:c1::a9fe:a9fe",
        ] {
            assert!(
                named.contains(&format!(" {address},"))
                    || named.contains(&format!(" {address} }}")),
                "{address} is refused by name: {named}"
            );
        }
        assert!(
            named.ends_with("jump ipv6_refuse"),
            "the named addresses meet the IPv6 refusal: {named}"
        );
        assert!(
            ipv6_out.iter().any(
                |rule| rule.starts_with("meta nfproto ipv6 oifname != \"lo\"")
                    && rule.ends_with("jump ipv6_refuse")
            ),
            "every other non-loopback IPv6 connection is still refused: {ipv6_out:?}"
        );
    }

    #[test]
    fn changed_dns_server_reads_as_out_of_date() {
        assert_eq!(
            refused_range_dns_servers(
                "# comment\nnameserver 169.254.169.253\nnameserver 100.100.100.100\n\
                 nameserver 100.64.0.1\nnameserver 8.8.8.8\nnameserver fe80::1\n\
                 nameserver 169.254.169.253\n"
            ),
            [
                Ipv4Addr::new(169, 254, 169, 253),
                Ipv4Addr::new(100, 100, 100, 100)
            ],
            "only servers in a refused range outside the box network, each once"
        );

        let mount = standin_mount();
        let resolv_conf = mount.mountinfo.with_file_name("resolv.conf");
        let installed_over = "nameserver 169.254.169.253\nnameserver 1.1.1.1\n";
        std::fs::write(&resolv_conf, installed_over).expect("the stand-in resolv.conf");
        let stub = tempfile::tempdir().expect("a dir for the recording nft");
        recording_nft(stub.path(), &[]);
        let mut step = step_command(&mount, &GUEST_RESOLVER_FLAGS, Some(stub.path()));
        let (uid, gid) = delegated_owner();
        let installed = step
            .env("SUDO_UID", uid.to_string())
            .env("SUDO_GID", gid.to_string())
            .env("MINIMAL_OVERRIDE_RESOLV_CONF", &resolv_conf)
            .output()
            .expect("running the install over the stand-in mount");
        assert!(
            installed.status.success(),
            "the install succeeds: {}{}",
            String::from_utf8_lossy(&installed.stdout),
            String::from_utf8_lossy(&installed.stderr),
        );
        assert!(
            mount.root.join("dns-server-169.254.169.253").is_dir(),
            "the install records the DNS server its table admits"
        );

        assert_eq!(
            installed_rules(&mount.root, installed_over),
            InstalledRules::Current
        );
        assert_eq!(
            installed_rules(
                &mount.root,
                "nameserver 1.1.1.1\nnameserver 169.254.169.253\n"
            ),
            InstalledRules::Current,
            "a server outside the refused ranges, and the order, change nothing"
        );
        let moved = "nameserver 169.254.0.2\n";
        assert_eq!(
            installed_rules(&mount.root, moved),
            InstalledRules::DnsServersChanged {
                recorded: vec![Ipv4Addr::new(169, 254, 169, 253)],
                host: vec![Ipv4Addr::new(169, 254, 0, 2)],
            }
        );
        assert_eq!(
            Decision::decided()
                .over_installed_rules(&installed_rules(&mount.root, moved))
                .cause(),
            Some(Cause::DnsServersChanged)
        );

        // A second install over the moved resolver replaces the record.
        std::fs::write(&resolv_conf, moved).expect("the moved resolv.conf");
        let mut again = step_command(&mount, &GUEST_RESOLVER_FLAGS, Some(stub.path()));
        let reinstalled = again
            .env("SUDO_UID", uid.to_string())
            .env("SUDO_GID", gid.to_string())
            .env("MINIMAL_OVERRIDE_RESOLV_CONF", &resolv_conf)
            .output()
            .expect("running the install again");
        assert!(
            reinstalled.status.success(),
            "the second install succeeds: {}",
            String::from_utf8_lossy(&reinstalled.stderr),
        );
        assert_eq!(installed_rules(&mount.root, moved), InstalledRules::Current);
        assert!(!mount.root.join("dns-server-169.254.169.253").exists());
    }

    #[test]
    fn host_address_box_reaches_the_hosts_dns_server() {
        let ruleset = rendered_ruleset_with_resolv_conf(
            "# written by the host's DHCP client\n\
             nameserver 169.254.169.253\n\
             nameserver 10.0.0.2\n\
             nameserver 100.64.0.1\n\
             nameserver 100.100.100.100\n\
             nameserver fd00:ec2::253\n\
             nameserver 169.254.169.253\n\
             search example.internal\n",
        );
        assert!(
            chain_rules(&ruleset, "shared_refuse").contains(
                &"ip daddr { 169.254.169.253, 100.100.100.100 } meta l4proto { tcp, udp } th dport 53 accept"
            ),
            "each IPv4 server in a refused range is named once, in file order: {ruleset}"
        );
        for server in ["169.254.169.253", "100.100.100.100"] {
            let server: Ipv4Addr = server.parse().expect("a test address");
            for l4 in ["tcp", "udp"] {
                assert!(
                    !shared_range_refuses(&ruleset, server, l4, 53),
                    "{l4} DNS to the host's server {server} is admitted"
                );
            }
            assert!(
                shared_range_refuses(&ruleset, server, "tcp", 443),
                "only the DNS port of {server} is admitted"
            );
        }
        let metadata: Ipv4Addr = "169.254.169.254".parse().expect("a test address");
        assert!(shared_range_refuses(&ruleset, metadata, "tcp", 80));

        // The installer and the daemon read the same servers out of the same resolv.conf.
        for resolv_conf in [
            "",
            "nameserver 127.0.0.53\n",
            "nameserver 169.254.169.253\nnameserver 169.254.169.253\n",
            "  nameserver\t169.254.0.2 # trailing comment\n#nameserver 169.254.0.3\n",
            "nameserver 100.64.0.1\nnameserver 100.65.0.1\nnameserver 100.127.255.255\n\
             nameserver 100.128.0.1\nnameserver 169.253.0.1\nnameserver 169.255.0.1\n",
            "nameserver 169.254.1.256\nnameserver 169.254.01.2\nnameserver 169.254.1.2.3\n\
             nameserver fe80::1\nnameserver 169.254.4.4\n",
            "domain example.internal\nnameserver 100.100.100.100\noptions ndots:2\n",
        ] {
            let rendered = rendered_ruleset_with_resolv_conf(resolv_conf);
            let admitted: Vec<Ipv4Addr> = chain_rules(&rendered, "shared_refuse")
                .iter()
                .find_map(|rule| {
                    rule.strip_prefix("ip daddr { ")?
                        .strip_suffix(" } meta l4proto { tcp, udp } th dport 53 accept")
                })
                .map(|set| {
                    set.split(", ")
                        .map(|server| server.parse().expect("the table names IPv4 servers"))
                        .collect()
                })
                .unwrap_or_default();
            assert_eq!(
                admitted,
                refused_range_dns_servers(resolv_conf),
                "the installer's DNS servers over {resolv_conf:?}: {rendered}"
            );
        }

        // A deny-all box is refused everything but the answerer before this chain is reached.
        let output = chain_rules(&ruleset, "output");
        assert!(
            output[0].contains(sandbox::config::DENY_DIR) && output[0].ends_with("jump deny_out"),
            "{output:?}"
        );
        assert!(
            !chain_rules(&ruleset, "deny_out")
                .iter()
                .any(|rule| rule.contains("169.254.169.253") || rule.contains("100.100.100.100")),
            "the deny chain admits none of the host's DNS servers: {ruleset}"
        );
    }

    #[test]
    fn host_address_box_keeps_loopback() {
        let ruleset = rendered_ruleset_with_resolv_conf("nameserver 127.0.0.53\n");
        assert!(
            !ruleset.contains("th dport 53 accept"),
            "a loopback DNS server is never refused, so the table names no DNS server: {ruleset}"
        );
        for address in ["127.0.0.1", "127.0.0.53", "127.0.64.5", "127.255.255.254"] {
            let address: Ipv4Addr = address.parse().expect("a test address");
            for l4 in ["tcp", "udp"] {
                assert!(
                    !shared_range_refuses(&ruleset, address, l4, 8080),
                    "{l4} to loopback {address} is not refused"
                );
            }
        }
        let ipv6_out = chain_rules(&ruleset, "ipv6_out");
        assert!(
            ipv6_out.iter().all(|rule| !rule.contains("::1")),
            "no IPv6 rule names the loopback address: {ipv6_out:?}"
        );
        assert!(
            ipv6_out
                .iter()
                .all(|rule| rule.contains("oifname != \"lo\"")),
            "every IPv6 refusal leaves loopback alone: {ipv6_out:?}"
        );
    }

    #[test]
    fn host_ip_box_ipv6_egress_refused() {
        let ruleset = rendered_ruleset();
        let boxes = format!("{}/{}", tree_root_name(), sandbox::classifier::BOXES_DIR);
        assert!(
            ruleset.contains(
                "chain ipv6_out {\n        type filter hook output priority filter; policy accept;"
            ),
            "the IPv6 chain hooks output at the filter priority: {ruleset}"
        );
        let ipv6_out = chain_rules(&ruleset, "ipv6_out");
        assert_eq!(
            ipv6_out[1..],
            [format!(
                "meta nfproto ipv6 oifname != \"lo\" socket cgroupv2 level {} \"{boxes}\" jump ipv6_refuse",
                boxes.split('/').count()
            )
            .as_str()],
            "the whole boxes subtree's non-loopback IPv6 goes to the refusal: {ipv6_out:?}"
        );
        let refuse = chain_rules(&ruleset, "ipv6_refuse");
        assert_eq!(
            refuse,
            [
                "ct state established,related ct direction reply accept",
                "counter name \"refused\"",
                "limit rate 1/second burst 4 packets log prefix \"minimal-classifier: refused \" level warn",
                "reject with icmpx admin-prohibited",
            ],
            "the IPv6 refusal is the deny chain's refusal: {refuse:?}"
        );
        let deny_out = chain_rules(&ruleset, "deny_out");
        assert!(
            deny_out.contains(&"counter name \"refused\""),
            "the IPv4 refusal counts in the same counter: {deny_out:?}"
        );
        assert!(
            ruleset.contains("    counter refused {"),
            "the table declares the counter both chains count in: {ruleset}"
        );
    }

    /// A UDP leg gets its ICMP error at once, where a refused TCP connect fails only at the
    /// first retransmit, a second later.
    #[test]
    fn per_launch_probe_returns_without_tcp_retransmit_wait() {
        let retransmit = Duration::from_secs(1);
        let tree = tempfile::tempdir().expect("a temp dir standing in for the tree");
        installed_cohort(tree.path());
        let dead = {
            let socket = UdpSocket::bind(SocketAddr::new(Family::V4.loopback(), 0))
                .expect("a loopback datagram endpoint to point the probe at");
            socket.local_addr().expect("the dead endpoint's address")
        };
        let began = std::time::Instant::now();
        let reading = probe_effect(tree.path(), &[(Family::V4, dead)], Leg::Datagram);
        let elapsed = began.elapsed();
        assert_eq!(
            reading.legs(),
            [(Family::V4, Observed::Refused(libc::ECONNREFUSED))],
            "the datagram leg reads the error that came back: {}",
            reading.record()
        );
        assert!(
            elapsed < retransmit,
            "the datagram leg reads its error without a retransmit wait: {elapsed:?}"
        );

        let began = std::time::Instant::now();
        let reading = read_filter(tree.path());
        let elapsed = began.elapsed();
        assert!(
            reading.legs().contains(&(Family::V4, Observed::Connected)),
            "behind no table the per-launch reading's datagram goes out: {}",
            reading.record()
        );
        assert!(
            elapsed < retransmit,
            "the per-launch reading ends inside one retransmit: {elapsed:?}"
        );
    }

    #[test]
    fn a_placement_request_reads_the_placer_closing_the_connection() {
        let dir = tempfile::tempdir().expect("a scratch directory for the request socket");
        let socket = dir.path().join("place.sock");

        assert!(
            matches!(
                request_daemon_placement(&socket, Duration::from_secs(1)),
                PlaceRequest::NoPlacer(_)
            ),
            "no socket is no placer"
        );

        let listener = std::os::unix::net::UnixListener::bind(&socket).expect("bind");
        let placer = std::thread::spawn(move || {
            let (connection, _) = listener.accept().expect("accept");
            drop(connection);
            listener
        });
        assert!(
            matches!(
                request_daemon_placement(&socket, Duration::from_secs(5)),
                PlaceRequest::Answered
            ),
            "a placer that closes the connection answered"
        );

        let listener = placer.join().expect("the placer thread");
        let holder = std::thread::spawn(move || {
            let (connection, _) = listener.accept().expect("accept");
            std::thread::sleep(Duration::from_millis(500));
            drop(connection);
        });
        assert!(
            matches!(
                request_daemon_placement(&socket, Duration::from_millis(100)),
                PlaceRequest::NoAnswer(_)
            ),
            "a placer that holds the connection past the wait gave no answer"
        );
        holder.join().expect("the holder thread");
    }

    #[tokio::test]
    async fn host_ip_lookup_outside_a_steered_box_resolves_real_fence_admits_only_the_box_leaf() {
        use std::os::unix::fs::PermissionsExt;

        let text = "0::/minimald.slice/boxes/allow/grant\n";
        let leaf = unified_cgroup_path(text).expect("the unified line");
        assert_eq!(leaf, Path::new("minimald.slice/boxes/allow/grant"));
        assert!(is_box_leaf(&leaf));
        for outside in [
            "minimald.slice",
            "minimald.slice/boxes",
            "user.slice/session-1.scope",
        ] {
            assert!(!is_box_leaf(Path::new(outside)), "{outside}");
        }
        assert_eq!(unified_cgroup_path("1:name=systemd:/x\n"), None);
        assert!(is_safe_leaf_path(&leaf));
        for unsafe_leaf in [
            "minimald.slice/boxes/allow/a\"b",
            "minimald.slice/boxes/allow/a\nadd rule",
            "minimald.slice/boxes/allow/a b",
            "minimald.slice/boxes/allow/a;b",
            "",
        ] {
            assert!(
                !is_safe_leaf_path(Path::new(unsafe_leaf)),
                "{unsafe_leaf:?}"
            );
        }

        let address = Ipv4Addr::new(127, 53, 0, 7);
        let fence = render_steering_fence(address, 53, &leaf);
        let chain = steering_fence_chain(address);
        assert_eq!(chain, "steer_127_53_0_7");
        let rules: Vec<&str> = fence
            .lines()
            .filter(|line| line.starts_with(&format!("add rule inet {TABLE_NAME} {chain} ")))
            .collect();
        assert_eq!(rules.len(), 3, "{fence}");
        let to_answerer = "ip daddr 127.53.0.7 meta l4proto { tcp, udp } th dport 53";
        assert!(
            rules.iter().all(|rule| rule.contains(to_answerer)),
            "{fence}"
        );
        assert!(
            rules[0]
                .ends_with("socket cgroupv2 level 4 \"minimald.slice/boxes/allow/grant\" return"),
            "the box's own leaf returns first: {fence}"
        );
        assert!(
            rules[2].ends_with("reject with icmpx admin-prohibited"),
            "{fence}"
        );
        assert!(
            fence.contains(&format!("flush chain inet {TABLE_NAME} {chain}\n")),
            "a second fence replaces the first: {fence}"
        );
        let closed = render_steering_closed_fence(address, 53);
        let closed_rules: Vec<&str> = closed
            .lines()
            .filter(|line| line.starts_with(&format!("add rule inet {TABLE_NAME} {chain} ")))
            .collect();
        assert_eq!(closed_rules.len(), 2, "{closed}");
        assert!(!closed.contains("return"), "{closed}");
        assert!(
            closed_rules[1].ends_with(&format!("{to_answerer} reject with icmpx admin-prohibited")),
            "{closed}"
        );
        assert!(
            closed.contains(&format!("flush chain inet {TABLE_NAME} {chain}\n")),
            "{closed}"
        );
        assert_eq!(
            render_steering_unfence(address),
            format!(
                "flush chain inet {TABLE_NAME} {chain}\ndelete chain inet {TABLE_NAME} {chain}\n"
            )
        );

        let dir = tempfile::tempdir().expect("a scratch dir");
        let nft = dir.path().join("nft");
        let seen = dir.path().join("seen");
        std::fs::write(
            &nft,
            format!(
                "#!/bin/sh\n[ \"$1 $2\" = \"-f -\" ] || exit 9\ncat > '{}'\n",
                seen.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&nft, std::fs::Permissions::from_mode(0o755)).unwrap();
        run_nft_script(&nft, &fence)
            .await
            .expect("the stand-in nft takes the fence");
        assert_eq!(std::fs::read_to_string(&seen).unwrap(), fence);

        let refusing = dir.path().join("refusing");
        std::fs::write(&refusing, "#!/bin/sh\necho 'no such table' >&2\nexit 1\n").unwrap();
        std::fs::set_permissions(&refusing, std::fs::Permissions::from_mode(0o755)).unwrap();
        let error = run_nft_script(&refusing, &fence)
            .await
            .expect_err("refused");
        assert!(error.to_string().contains("no such table"), "{error}");

        // A script past the pipe's buffer makes nft exit before it reads it, and the write then ends
        // in EPIPE. The nft error must still be reported.
        let big = "# padding\n".repeat(20_000);
        let error = run_nft_script(&refusing, &big)
            .await
            .expect_err("refused before reading");
        assert!(error.to_string().contains("no such table"), "{error}");
        // An nft that exits 0 without reading the script is an error, not a success.
        let silent = dir.path().join("silent");
        std::fs::write(&silent, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&silent, std::fs::Permissions::from_mode(0o755)).unwrap();
        let error = run_nft_script(&silent, &big)
            .await
            .expect_err("exit 0 without reading the script");
        assert!(
            error
                .to_string()
                .contains("before reading its whole script"),
            "{error}"
        );
    }

    #[test]
    fn an_unplaced_daemon_says_its_deny_all_box_runs_unenforced() {
        let deny_all = boxes::EgressPolicy::deny_all();
        assert_eq!(
            advisory_text(Cause::DaemonNotPlaced, &deny_all),
            "note: you asked this box for no network access, but this machine can't \
             enforce it yet, so the box can still reach the network.\n  Enforce it: \
             min finalize-install   (or start the box with --network own_ip, which \
             enforces it now)"
        );
        assert_eq!(
            Cause::DaemonNotPlaced.host_ip_box_outcome(false),
            "its host-address boxes run unenforced"
        );
        assert_eq!(
            Cause::DaemonNotPlaced.install_command(),
            Some(sandbox::classifier::install_hint())
        );
        for cause in [Cause::TableNotEffective, Cause::ProbeUnreadable] {
            assert!(
                advisory_text(cause, &deny_all).contains("so it refuses to start the box"),
                "{cause:?}"
            );
        }
    }

    #[test]
    fn a_probe_cause_over_an_unplaced_native_daemon_is_its_placement() {
        let read = Decision::undecidable(Cause::ProbeUnreadable);
        assert_eq!(
            read.clone().over_daemon_placement(false, true).cause(),
            Some(Cause::DaemonNotPlaced),
            "ProbeUnreadable, native, unplaced"
        );
        assert_eq!(
            read.clone().over_daemon_placement(false, false).cause(),
            Some(Cause::ProbeUnreadable)
        );
        assert_eq!(
            read.over_daemon_placement(true, true).cause(),
            Some(Cause::ProbeUnreadable)
        );
        for kept in [
            Cause::TableNotEffective,
            Cause::StepNotInstalled,
            Cause::CannotConfine,
        ] {
            assert_eq!(
                Decision::undecidable(kept)
                    .over_daemon_placement(false, true)
                    .cause(),
                Some(kept)
            );
        }
        let decided = Decision::decided().over_daemon_placement(false, true);
        assert!(decided.can_decide_per_box(), "{decided:?}");
    }

    #[test]
    fn a_daemon_is_unplaced_unless_its_leaf_lists_it() {
        let tree = tempfile::tempdir().expect("a temp dir standing in for the tree");
        assert!(
            daemon_unplaced(tree.path()),
            "no leaf, so not proven in one"
        );
        assert_eq!(
            Decision::undecidable(Cause::StepNotInstalled)
                .over_daemon_placement(false, daemon_unplaced(tree.path()))
                .cause(),
            Some(Cause::StepNotInstalled),
            "a host without the step keeps its cause"
        );
        assert_eq!(
            Decision::undecidable(Cause::ProbeUnreadable)
                .over_daemon_placement(false, daemon_unplaced(tree.path()))
                .cause(),
            Some(Cause::DaemonNotPlaced),
            "an unreadable probe beside a missing daemon leaf is the placement"
        );
        let leaf = sandbox::classifier::daemon_leaf(tree.path());
        std::fs::create_dir_all(&leaf).expect("the daemon leaf");
        std::fs::write(leaf.join(PROCS_FILE), "1\n").expect("another member");
        assert!(
            daemon_unplaced(tree.path()),
            "a leaf this process is not in"
        );
        std::fs::write(
            leaf.join(PROCS_FILE),
            format!("1\n{}\n", std::process::id()),
        )
        .expect("this process as a member");
        assert!(!daemon_unplaced(tree.path()), "a leaf this process is in");
        // A leaf whose members cannot be read counts as unplaced, so the advisory never claims a
        // refusal for a box that may run unenforced.
        std::fs::remove_file(leaf.join(PROCS_FILE)).expect("drop the members file");
        std::fs::create_dir(leaf.join(PROCS_FILE)).expect("an unreadable members file");
        let read = daemon_in_leaf(tree.path());
        assert!(
            read.as_ref()
                .is_err_and(|e| e.kind() != std::io::ErrorKind::NotFound),
            "{read:?}"
        );
        assert!(
            daemon_unplaced(tree.path()),
            "a leaf whose members cannot be read"
        );
    }
}
