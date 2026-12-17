//! The file names a VM's host dir shares between the VM program and the `min` CLI, the formats of
//! the box files the CLI reads, and the reading of a stopped VM's saved box names.

use std::collections::{BTreeMap, HashSet};
use std::net::Ipv4Addr;
use std::path::Path;

use boxes::{DynamicIngress, EgressPolicy};

/// The control socket's file name inside the host dir, beside `paths::SSH_SOCK_FILE`. It is not in
/// the `paths` crate, whose other consumers have no box table.
pub const CONTROL_SOCK_FILE: &str = "control.sock";

/// The zone table's file name inside the host dir.
pub const ZONE_TABLE_FILE: &str = "zone.json";

/// The file the box registry persists its creations ([`Creation`]) to.
pub const REGISTRY_FILE: &str = "box-registry.json";

/// A file of any other version is not read, which leaves those boxes rowless.
pub const REGISTRY_FILE_VERSION: u32 = 1;

/// The file the box registry persists the kind of each build row's creation to ([`BuildRow`]), by
/// box id. Separate so a daemon without build rows still reads the registry file and reads a
/// build row's creation there as an ordinary box's.
pub const BUILD_ROWS_FILE: &str = "box-build-rows.json";

/// The version of [`BUILD_ROWS_FILE`] this build reads and writes.
pub const BUILD_ROWS_FILE_VERSION: u32 = 1;

/// The file the box registry persists each box that has no row to, by box id with its name: a
/// `host_ip` or `none` box. A hold reloaded after a restart is dropped when nothing re-makes it,
/// so a hold alone does not record the box. This file keeps the box from its first hold until its
/// destroy, so a stopped VM's listing still has a box that exited before its VM stopped.
pub const KEPT_BOXES_FILE: &str = "box-kept-boxes.json";

/// The version of [`KEPT_BOXES_FILE`] this build reads and writes.
pub const KEPT_BOXES_FILE_VERSION: u32 = 1;

/// The contents of [`REGISTRY_FILE`].
#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryFile {
    /// [`REGISTRY_FILE_VERSION`] when this build wrote it.
    pub version: u32,
    /// One JSON object per creation.
    pub boxes: Vec<Creation>,
}

/// What a build row is for. A build row is not a box: no listing shows it, and no detach grace
/// ends it. The kind persists in [`BUILD_ROWS_FILE`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BuildRow {
    /// The row a host-address box's own builds attach under. The box's retirement withdraws it.
    Requester,
    /// The row of one build grant. Its grant lives only in the daemon process, so a reload retires
    /// the row.
    Grant,
}

/// One client box's creation as the box registry keeps it past its row and persists it: the
/// declaration its creator registered, the addresses and box id the registration handed back,
/// and whether a row stands for it.
///
/// A creation lives from its registration until its creator withdraws the box or a new
/// registration takes its name. A creation whose row is withdrawn stays dormant
/// (`standing: false`) and can be resumed. Until its creator withdraws it, a creation keeps its
/// switch and task addresses out of the hand-out book and its loopback address as the answerer's
/// link for its name.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Creation {
    /// The box's name as its creator registered it.
    pub name: String,
    /// The box id the registration handed back.
    pub box_id: minimald_rpc::BoxId,
    /// The box's address on the switch.
    pub switch_address: Ipv4Addr,
    /// The box's loopback address, the answerer's link for its name.
    pub loopback_address: Ipv4Addr,
    /// The declared ingress ports.
    pub ingress_ports: Vec<u16>,
    /// The declared egress policy.
    pub egress: Option<EgressPolicy>,
    /// The declared credentialed upstream.
    pub credentialed_upstream: Option<boxes::CredentialedUpstream>,
    /// The declared dynamic ingress.
    pub dynamic_ingress: Option<DynamicIngress>,
    /// The declared dynamic ingress port range.
    pub dynamic_allowed_range: Option<(u16, u16)>,
    /// Persisted so a reload and a resume restore the box's task rows.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub task_addresses: Vec<Ipv4Addr>,
    /// Whether a row stands for the creation.
    pub standing: bool,
    /// Persists in [`BUILD_ROWS_FILE`], never in the registry file.
    #[serde(skip)]
    pub build_row: Option<BuildRow>,
}

/// The contents of [`BUILD_ROWS_FILE`].
#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildRowsFile {
    /// [`BUILD_ROWS_FILE_VERSION`] when this build wrote it.
    pub version: u32,
    /// One entry per build row.
    pub build_rows: Vec<BuildRowEntry>,
}

/// One build row in [`BUILD_ROWS_FILE`].
#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildRowEntry {
    /// The box id of the build row's creation.
    pub box_id: minimald_rpc::BoxId,
    /// What the build row is for.
    pub kind: BuildRow,
}

/// The contents of [`KEPT_BOXES_FILE`].
#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeptBoxesFile {
    /// [`KEPT_BOXES_FILE_VERSION`] when this build wrote it.
    pub version: u32,
    /// One entry per kept box.
    pub boxes: Vec<KeptBoxEntry>,
}

/// One box in [`KEPT_BOXES_FILE`]. `name` is `None` for a box the in-VM daemon minted an id for
/// that no hold named.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeptBoxEntry {
    /// The box's id.
    pub box_id: boxes::BoxId,
    /// The box's name, when a hold named it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// Parses the bytes of a [`KEPT_BOXES_FILE`] into each kept box id with its name.
///
/// # Errors
///
/// Returns why the bytes are unusable: they do not parse, or the file is of another version.
pub fn parse_kept_boxes(bytes: &[u8]) -> Result<BTreeMap<boxes::BoxId, Option<String>>, String> {
    match serde_json_lenient::from_slice::<KeptBoxesFile>(bytes) {
        Ok(file) if file.version == KEPT_BOXES_FILE_VERSION => Ok(file
            .boxes
            .into_iter()
            .map(|entry| (entry.box_id, entry.name))
            .collect()),
        Ok(file) => Err(format!(
            "version {}, this build reads {KEPT_BOXES_FILE_VERSION}",
            file.version
        )),
        Err(error) => Err(error.to_string()),
    }
}

/// One box a stopped VM's host dir holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedBox {
    /// The box's name, as its creator registered or last held it. `None`
    /// for a box that holds no name.
    pub name: Option<String>,
    /// The box's id.
    pub id: minimald_rpc::BoxId,
}

/// Reads the boxes a stopped VM's state dir holds, with no daemon running: the registry's
/// creations ([`REGISTRY_FILE`], live or dormant) and [`KEPT_BOXES_FILE`]'s boxes.
///
/// Read-only: a file that is missing, unreadable, unparsable or of another version holds no boxes
/// and is never written, renamed or set aside. Each box id is listed once: the registry's boxes in
/// file order, then the kept boxes in id order. Build rows ([`BuildRow`]) are left out, and a build
/// rows file that cannot be used leaves nothing out.
#[must_use]
pub fn persisted_box_names(state_dir: &Path) -> Vec<PersistedBox> {
    let build_rows: HashSet<minimald_rpc::BoxId> = std::fs::read(state_dir.join(BUILD_ROWS_FILE))
        .ok()
        .and_then(|bytes| serde_json_lenient::from_slice::<BuildRowsFile>(&bytes).ok())
        .filter(|file| file.version == BUILD_ROWS_FILE_VERSION)
        .map(|file| file.build_rows.into_iter().map(|row| row.box_id).collect())
        .unwrap_or_default();
    let kept = std::fs::read(state_dir.join(KEPT_BOXES_FILE))
        .ok()
        .and_then(|bytes| parse_kept_boxes(&bytes).ok())
        .unwrap_or_default()
        .into_iter()
        .map(|(id, name)| PersistedBox { name, id });
    let mut seen = HashSet::new();
    persisted_creations(state_dir)
        .into_iter()
        .filter(|creation| !build_rows.contains(&creation.box_id))
        .map(|creation| PersistedBox {
            name: Some(creation.name),
            id: creation.box_id,
        })
        .chain(kept)
        .filter(|held| seen.insert(held.id))
        .collect()
}

/// Reads the creations of the [`REGISTRY_FILE`] in `state_dir`, read-only. A file that is
/// missing, unreadable, unparsable or of another version holds none.
#[must_use]
pub fn persisted_creations(state_dir: &Path) -> Vec<Creation> {
    #[derive(serde::Deserialize)]
    struct Version {
        version: u32,
    }
    let Ok(bytes) = std::fs::read(state_dir.join(REGISTRY_FILE)) else {
        return Vec::new();
    };
    match serde_json_lenient::from_slice::<Version>(&bytes) {
        Ok(Version { version }) if version == REGISTRY_FILE_VERSION => {}
        _ => return Vec::new(),
    }
    serde_json_lenient::from_slice::<RegistryFile>(&bytes)
        .map(|file| file.boxes)
        .unwrap_or_default()
}
