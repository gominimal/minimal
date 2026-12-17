//! The types that a project file and a box share: the box id, the Box Type names, the network mode
//! and egress section, the checks on a project name, and the credential and service types.
//!
//! This crate depends on no session-plane crate, so a crate that reads a project file can use
//! these types without linking the box runtime.

use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub mod core;

/// The network isolation mode for a `PTask` (session).
///
/// Defaults to [`NetworkMode::HostNet`], so a record without this field loads as host-network.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum NetworkMode {
    /// No network namespace; all network syscalls fail or see no interfaces.
    NoNet,
    /// Share the host (or VM) network namespace.
    #[default]
    HostNet,
    /// Own IP via the gvproxy switch: new netns + tap + switch attachment.
    OwnIp,
}

impl NetworkMode {
    /// The word for this mode in the CLI's `--network` values and the spec: `none`, `host_ip`,
    /// `own_ip`. It differs from the serde form (`no_net`, `host_net`, `own_ip`) for
    /// [`NetworkMode::NoNet`] and [`NetworkMode::HostNet`]. Policy refusals and the daemon's
    /// `network_mode` log field use this word. It is not `Display`, so a format string cannot pick
    /// one spelling by accident.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            NetworkMode::NoNet => "none",
            NetworkMode::HostNet => "host_ip",
            NetworkMode::OwnIp => "own_ip",
        }
    }
}

/// An IP transport protocol, used in egress/ingress policy rules.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum IpProto {
    Tcp,
    Udp,
    Icmp,
}

impl IpProto {
    /// The protocol's IPv4 wire number. The match is exhaustive, so a new variant must name its own
    /// number here or fail to compile instead of landing in an allow list under a wrong one.
    #[must_use]
    pub fn wire_number(self) -> u8 {
        match self {
            Self::Tcp => 6,
            Self::Udp => 17,
            Self::Icmp => 1,
        }
    }
}

impl fmt::Display for IpProto {
    /// Matches the `snake_case` serde form.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Icmp => "icmp",
        })
    }
}

/// Egress policy for a session: the `egress` section as declared, before `boxes::effective_egress`
/// resolves it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct EgressPolicy {
    /// Allowed destination CIDR prefixes. `None` grants no destination once
    /// the spec is expanded; allow-all is written out as `0.0.0.0/0` (and
    /// `::/0`, which grants nothing until an IPv6 path exists).
    pub allow_subnets: Option<Vec<String>>,
    /// Allowed destination DNS hostnames. `None` grants no name once the
    /// spec is expanded.
    pub allow_dns_hosts: Option<Vec<String>>,
    /// Allowed IP protocols, a filter over the reach the destination lists
    /// grant; `None` lets every protocol through.
    pub allow_protocols: Option<Vec<IpProto>>,
    /// Denied destination CIDR prefixes, subtracted from the allowed set;
    /// `None` denies nothing.
    pub deny_subnets: Option<Vec<String>>,
}

impl EgressPolicy {
    /// Returns the first `allow_subnets` entry that is not a syntactically valid CIDR prefix, or
    /// `None` when every entry parses (or none are configured).
    #[must_use]
    pub fn first_invalid_subnet(&self) -> Option<&str> {
        first_invalid_cidr(self.allow_subnets.as_ref())
    }

    /// [`Self::first_invalid_subnet`] for `deny_subnets`.
    #[must_use]
    pub fn first_invalid_deny_subnet(&self) -> Option<&str> {
        first_invalid_cidr(self.deny_subnets.as_ref())
    }

    /// Returns the first `allow_dns_hosts` entry that is not a valid DNS hostname, or `None` when
    /// every entry is valid (or none are configured).
    #[must_use]
    pub fn first_invalid_dns_host(&self) -> Option<&str> {
        self.allow_dns_hosts
            .as_ref()
            .into_iter()
            .flatten()
            .map(String::as_str)
            .find(|host| !is_valid_dns_host(host))
    }

    /// The deny-all section: `Some(vec![])` on every `allow_*` dimension and nothing denied.
    /// `boxes::EffectiveEgress::DenyAll` materializes to it.
    ///
    /// The resolver Minimal owns for a box is not in the section. The verdict admits it at DNS's
    /// port whatever the rules say.
    #[must_use]
    pub fn deny_all() -> Self {
        Self {
            allow_subnets: Some(Vec::new()),
            allow_dns_hosts: Some(Vec::new()),
            allow_protocols: Some(Vec::new()),
            deny_subnets: None,
        }
    }

    /// Whether both destination lists, `allow_subnets` and `allow_dns_hosts`, are present and
    /// empty. `allow_protocols` and `deny_subnets` are not read, because the first only filters
    /// what the lists grant and the second only subtracts from it. The in-VM classifier, the
    /// host-side registry and `min session policy` share this predicate.
    #[must_use]
    pub fn admits_nothing(&self) -> bool {
        self.allow_subnets.as_ref().is_some_and(Vec::is_empty)
            && self.allow_dns_hosts.as_ref().is_some_and(Vec::is_empty)
    }
}

fn first_invalid_cidr(entries: Option<&Vec<String>>) -> Option<&str> {
    entries
        .into_iter()
        .flatten()
        .map(String::as_str)
        .find(|cidr| !is_valid_cidr(cidr))
}

/// Whether `s` is a syntactically valid IPv4 or IPv6 CIDR prefix (`<addr>/<prefix-len>`). Host bits
/// below the prefix are permitted.
fn is_valid_cidr(s: &str) -> bool {
    let Some((addr, prefix)) = s.split_once('/') else {
        return false;
    };
    let Ok(prefix) = prefix.parse::<u8>() else {
        return false;
    };
    match addr.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(_)) => prefix <= 32,
        Ok(std::net::IpAddr::V6(_)) => prefix <= 128,
        Err(_) => false,
    }
}

/// Whether `s` is a valid DNS hostname for an egress `allow_dns_hosts` entry: non-empty, no whitespace,
/// every label non-empty and at most 63 bytes, the whole name at most 253 bytes, every character in
/// `[A-Za-z0-9-_.]`, and no label starting or ending with a hyphen (RFC 1035). One trailing dot is
/// tolerated because the DNS gate strips it before matching.
pub fn is_valid_dns_host(s: &str) -> bool {
    if s.chars().any(char::is_whitespace) {
        return false;
    }
    let name = s.strip_suffix('.').unwrap_or(s);
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

/// A box's identity: one `UUIDv7` whose random fields come from the OS CSPRNG, never a counter or a
/// digest of the box's facts. A client never presents one of its own.
///
/// The daemon's store mints `boxes::Record::id` at creation. On a VM host the host-side registration
/// mints the box's id outside the VM, where no process inside the VM can predict or arrange it.
/// On a VM guest the in-VM store still mints `boxes::Record::id`, so the box's id there is
/// `boxes::Record::box_id`.
///
/// Ids are unique per creation and never reused, so a revocation scoped to an id stays scoped
/// forever. The all-zero id is not a mint's output and never names a live box: a record read
/// without an id carries it until it is migrated, and the acceptor that reads a delivered header
/// refuses it like any id the source's attachment does not hold.
///
/// The hyphenated UUID form ([`Display`] and the default serde form) is what a record on disk, a
/// reply, a log line and `min ls` show. An audit record and the VM host's box control wire use 32
/// lowercase hex digits (`Uuid::simple`), kept through [`box_id_hex`]. A reader accepts either
/// spelling.
///
/// Ordered by its bytes, which for a `UUIDv7` is the order of its mint millisecond. One process
/// mints no two ids in the same millisecond, so its ids sort in creation order.
///
/// [`Display`]: std::fmt::Display
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BoxId(Uuid);

impl BoxId {
    /// Wraps `bytes` as a box id.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(Uuid::from_bytes(bytes))
    }

    /// The id's own 16 bytes.
    #[must_use]
    pub fn to_bytes(self) -> [u8; 16] {
        self.0.into_bytes()
    }

    /// Mints a fresh box id: a `UUIDv7` with the clock's timestamp and 74 random bits from the OS
    /// CSPRNG. No two ids minted in one process share a mint millisecond, and each takes a later one
    /// than the id before it, so they sort in creation order. A mint whose clock reading is not after
    /// the last mint millisecond takes the millisecond after it (see [`next_mint_ms`]), so nothing
    /// waits for the clock.
    #[must_use]
    pub fn mint() -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};

        static LAST_MINT_MS: AtomicU64 = AtomicU64::new(0);

        loop {
            let last = LAST_MINT_MS.load(Ordering::Acquire);
            let now = uuid::Timestamp::now(uuid::NoContext);
            let (secs, nanos) = now.to_unix();
            let clock_ms = secs * 1000 + u64::from(nanos) / 1_000_000;
            let ms = next_mint_ms(last, clock_ms);
            // A CAS that another mint overtook fails, and the loop reads
            // the new `last`. So `LAST_MINT_MS` only moves forward.
            if LAST_MINT_MS
                .compare_exchange(last, ms, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                let stamp = if ms == clock_ms {
                    now
                } else {
                    uuid::Timestamp::from_unix(
                        uuid::NoContext,
                        ms / 1000,
                        // A remainder below 1000 always fits in a `u32`.
                        u32::try_from(ms % 1000).unwrap_or(0) * 1_000_000,
                    )
                };
                // `NoContext` gives the timestamp no counter bits, so
                // `new_v7` fills `rand_a` and `rand_b` with fresh random
                // bits.
                return Self(Uuid::new_v7(stamp));
            }
        }
    }

    /// The all-zero id: what a record read without an id carries until it
    /// is migrated. It never names a live box.
    #[must_use]
    pub fn nil() -> Self {
        Self(Uuid::nil())
    }

    /// Whether this is the all-zero id.
    #[must_use]
    pub fn is_nil(&self) -> bool {
        self.0.is_nil()
    }

    /// Parses a box id from either spelling it is written in: the
    /// hyphenated UUID form or 32 hex digits.
    ///
    /// # Errors
    ///
    /// Returns an error if the given string is not a UUID.
    pub fn parse_str(s: &str) -> Result<Self, uuid::Error> {
        Uuid::parse_str(s).map(Self)
    }

    /// The id as 32 lowercase hex digits.
    #[must_use]
    pub fn simple(&self) -> String {
        self.0.simple().to_string()
    }
}

/// The mint millisecond for a box id, given the `last` one this process
/// minted and the clock's reading `clock_ms`. It is the clock's reading
/// when that is after `last`. Otherwise it is `last + 1`: the clock read
/// in the same millisecond as the last mint, read before a mint that
/// overtook this one, or stepped back. The result is always after `last`.
#[must_use]
fn next_mint_ms(last: u64, clock_ms: u64) -> u64 {
    clock_ms.max(last.saturating_add(1))
}

impl From<Uuid> for BoxId {
    fn from(uuid: Uuid) -> Self {
        Self(uuid)
    }
}

impl AsRef<Uuid> for BoxId {
    fn as_ref(&self) -> &Uuid {
        &self.0
    }
}

impl fmt::Display for BoxId {
    /// The hyphenated UUID form.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl Serialize for BoxId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for BoxId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // Owned, not borrowed: a record read from a file or a request read
        // off a socket is deserialized from a reader, which lends no `&str`.
        let text = String::deserialize(deserializer)?;
        box_id_from_text(&text).map_err(serde::de::Error::custom)
    }
}

/// Reads a box id from either spelling. The error names both spellings.
fn box_id_from_text(text: &str) -> Result<BoxId, String> {
    BoxId::parse_str(text)
        .map_err(|_| format!("a box id is a UUID or 32 hex digits (16 bytes); got `{text}`"))
}

/// The serde adapter for a field whose wire spells a [`BoxId`] as 32 lowercase hex digits: the VM
/// host's box control wire and `boxes::Record::box_id`. It reads either spelling.
pub mod box_id_hex {
    use super::BoxId;
    use serde::{Deserialize, Deserializer, Serializer};

    /// Writes `id` as 32 lowercase hex digits.
    ///
    /// # Errors
    ///
    /// Returns the serializer's error.
    pub fn serialize<S: Serializer>(id: &BoxId, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&id.simple())
    }

    /// Reads a box id in either spelling.
    ///
    /// # Errors
    ///
    /// Returns an error if the text is not a box id.
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<BoxId, D::Error> {
        BoxId::deserialize(deserializer)
    }

    /// The same adapter for an optional field.
    pub mod option {
        use super::BoxId;
        use serde::{Deserialize, Deserializer, Serializer};

        /// Writes `Some(id)` as 32 lowercase hex digits and `None` as null.
        ///
        /// # Errors
        ///
        /// Returns the serializer's error.
        #[allow(clippy::ref_option)] // serde's `with` hands the field by reference
        pub fn serialize<S: Serializer>(
            id: &Option<BoxId>,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            match id {
                Some(id) => serializer.serialize_some(&id.simple()),
                None => serializer.serialize_none(),
            }
        }

        /// Reads an optional box id in either spelling.
        ///
        /// # Errors
        ///
        /// Returns an error if the text is not a box id.
        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Option<BoxId>, D::Error> {
            Option::<BoxId>::deserialize(deserializer)
        }
    }
}

/// The Box Type of a box `min session activate` creates.
pub const SESSION_BOX_TYPE: &str = "session";

/// The Box Type of a box `min task run` creates.
pub const TASK_BOX_TYPE: &str = "task";

/// The built-in Box Type of a `[boxes.<name>]` entry that sets no type. It
/// supplies `loadout_mode = "open"` and no constraints.
pub const UNTYPED_BOX_TYPE: &str = "box";

/// The Box Type of a box `min` expands from a Package Build Spec.
pub const BUILD_BOX_TYPE: &str = "build";

/// The project name a box name derives from, and the checks on it.
pub mod box_name {
    /// The longest box name: one DNS label.
    pub const BOX_NAME_MAX: usize = 63;

    /// The project name of a project root path: its last path component.
    /// An empty string when the path has none, as for `/`.
    #[must_use]
    pub fn project_name_of_root(root: &str) -> &str {
        root.trim_end_matches('/').rsplit('/').next().unwrap_or("")
    }

    /// The name a box takes from no project at all: a create that carries
    /// neither a project name nor a project root.
    pub const NO_PROJECT_NAME: &str = "box";

    /// Whether `text` is one DNS label: 1 to [`BOX_NAME_MAX`]
    /// ASCII letters, digits and `-`, with no `-` at either end.
    #[must_use]
    pub fn is_dns_label(text: &str) -> bool {
        (1..=BOX_NAME_MAX).contains(&text.len())
            && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !text.starts_with('-')
            && !text.ends_with('-')
    }

    /// The project name a directory name gives: its bytes with
    /// each ASCII letter lowercased and each run of bytes that are not
    /// ASCII letters or digits as one `-`, cut to [`BOX_NAME_MAX`]
    /// characters, with no `-` at either end. A name with nothing left
    /// gives [`NO_PROJECT_NAME`]. The answer is always a DNS label.
    #[must_use]
    pub fn project_name_from_dir_bytes(dir_name: &[u8]) -> String {
        let mut converted = String::with_capacity(dir_name.len());
        for &byte in dir_name {
            if byte.is_ascii_alphanumeric() {
                converted.push(char::from(byte.to_ascii_lowercase()));
            } else if !converted.ends_with('-') {
                converted.push('-');
            }
        }
        converted.truncate(BOX_NAME_MAX);
        match converted.trim_matches('-') {
            "" => NO_PROJECT_NAME.to_string(),
            name => name.to_string(),
        }
    }

    /// The project name of a project root path: its last
    /// component, converted as [`project_name_from_dir_bytes`] converts it.
    #[must_use]
    pub fn project_name_of_dir(root: &str) -> String {
        project_name_from_dir_bytes(project_name_of_root(root).as_bytes())
    }

    /// The project name a create derives its box name from: the project
    /// name the request carries, else the name of the project root
    /// directory, else [`NO_PROJECT_NAME`]. A path never gives
    /// the name when a project name is present.
    #[must_use]
    pub fn request_project_name(project_name: Option<&str>, project_root: Option<&str>) -> String {
        match (project_name, project_root) {
            (Some(name), _) => name.to_string(),
            (None, Some(root)) => project_name_of_dir(root),
            (None, None) => NO_PROJECT_NAME.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A clock reading at or behind the last mint millisecond never moves the mint back.
    #[test]
    fn next_mint_ms_never_goes_back() {
        assert_eq!(next_mint_ms(1_000, 1_005), 1_005);
        assert_eq!(next_mint_ms(1_000, 1_000), 1_001);
        assert_eq!(next_mint_ms(1_000, 990), 1_001);
        assert_eq!(next_mint_ms(1_000, 0), 1_001);
        assert_eq!(next_mint_ms(0, 1_700_000_000_000), 1_700_000_000_000);
    }

    #[test]
    fn project_name_checks_are_unchanged() {
        use box_name::{
            BOX_NAME_MAX, NO_PROJECT_NAME, is_dns_label, project_name_from_dir_bytes,
            project_name_of_dir, project_name_of_root, request_project_name,
        };

        assert_eq!(BOX_NAME_MAX, 63);
        assert_eq!(NO_PROJECT_NAME, "box");

        assert!(is_dns_label("my-app"));
        assert!(is_dns_label(&"a".repeat(63)));
        assert!(!is_dns_label(""));
        assert!(!is_dns_label(&"a".repeat(64)));
        assert!(!is_dns_label("-app"));
        assert!(!is_dns_label("app-"));
        assert!(!is_dns_label("my_app"));
        assert!(!is_dns_label("My.App"));

        assert_eq!(project_name_of_root("/home/me/My App/"), "My App");
        assert_eq!(project_name_of_root("/"), "");

        assert_eq!(project_name_from_dir_bytes(b"My App"), "my-app");
        assert_eq!(project_name_from_dir_bytes(b"__x__y__"), "x-y");
        assert_eq!(project_name_from_dir_bytes("日本".as_bytes()), "box");
        assert_eq!(project_name_from_dir_bytes(&[b'a'; 80]), "a".repeat(63));

        assert_eq!(project_name_of_dir("/src/Hello_World"), "hello-world");
        assert_eq!(project_name_of_dir("/"), "box");

        assert_eq!(
            request_project_name(Some("Sent"), Some("/src/root")),
            "Sent"
        );
        assert_eq!(request_project_name(None, Some("/src/root")), "root");
        assert_eq!(request_project_name(None, None), "box");
    }
}
