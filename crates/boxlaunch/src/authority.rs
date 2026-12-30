//! What the kernel lets this daemon write into a box's id maps, read once.
//!
//! [`plan_ids`] decides a box's ids from an [`Authority`]: readings of the
//! kernel, none of which follows from the daemon's uid. [`DaemonIds::read`]
//! takes them:
//!
//! | reading | from |
//! |---|---|
//! | the daemon's uid and gid | `geteuid`, `getegid` |
//! | its capabilities | `CapEff` in `/proc/self/status` |
//! | the extents of its own id maps | the first and third field of each line of `/proc/self/uid_map` and `gid_map` |
//! | whether `setgroups` is allowed | `/proc/self/setgroups` reads `allow` |
//! | the ids that are kernel uid 0 and kernel gid 0 | the owner of `/proc/sys/kernel/ostype`, as `stat` shows it |
//!
//! [`daemon_ids`] keeps the first reading for the life of the process. A
//! daemon calls it when it starts, while it has one thread:
//! `/proc/self/status` shows the capabilities of the thread that leads the
//! process. A file that cannot be read, or does not read as the kernel writes
//! it, is an [`Unread`] naming the file, and no reading stands in for it.

use std::os::unix::fs::MetadataExt as _;
use std::sync::OnceLock;

use boxplan::ids::{Authority, Extent, IdError, IdPlan, Identity, plan_ids};

/// `CAP_SETGID`, by its number.
const CAP_SETGID: u32 = 6;
/// `CAP_SETUID`, by its number.
const CAP_SETUID: u32 = 7;
/// `CAP_SETFCAP`, by its number.
const CAP_SETFCAP: u32 = 31;

const STATUS: &str = "/proc/self/status";
const UID_MAP: &str = "/proc/self/uid_map";
const GID_MAP: &str = "/proc/self/gid_map";
const SETGROUPS: &str = "/proc/self/setgroups";
const OSTYPE: &str = "/proc/sys/kernel/ostype";

/// A file of the readings that could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unread {
    /// The file.
    pub path: &'static str,
    /// The error of reading it, or what of its text is not the kernel's.
    pub why: String,
}

impl std::fmt::Display for Unread {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} could not be read ({}), so what this daemon may write into a box's id maps \
             is not known",
            self.path, self.why
        )
    }
}

impl std::error::Error for Unread {}

/// The planner's refusal of a box's ids.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdsRefused(pub IdError);

impl IdsRefused {
    /// The rule the planner refused by, in words.
    #[must_use]
    pub fn reason(&self) -> &'static str {
        match self.0 {
            IdError::SelfMappedUidIsRoot => "the box would run as the kernel's root user",
            IdError::SelfMappedGidIsRoot => "the box would run in the kernel's root group",
            IdError::SelfMappedIdIsNoId | IdError::RangeDaemonIdIsNoId => {
                "an id of the daemon is 4294967295, which the kernel reads as no id"
            }
            IdError::SelfMappedRootNeedsSetFcap => {
                "the daemon's uid is 0 and it does not hold CAP_SETFCAP"
            }
            IdError::RangeStartsAtRoot => "the box's range of ids starts at the daemon's id 0",
            IdError::RangeIsEmpty => "the box's range of ids is empty",
            IdError::RangeOverflows => "the box's range of ids runs past the last id",
            IdError::BoxUidOutsideRange => "the box's uid is outside its range of ids",
            IdError::BoxGidOutsideRange => "the box's gid is outside its range of ids",
            IdError::RangeNeedsSetUid => {
                "the daemon does not hold CAP_SETUID, which a range of ids needs"
            }
            IdError::RangeNeedsSetGid => {
                "the daemon does not hold CAP_SETGID, which a range of ids needs"
            }
            IdError::RangeOutsideUidMap => {
                "the box's range of ids is not inside the daemon's own uid map"
            }
            IdError::RangeOutsideGidMap => {
                "the box's range of ids is not inside the daemon's own gid map"
            }
            IdError::RangeHoldsRootUid => "the box's range of ids holds the kernel's root user",
            IdError::RangeHoldsRootGid => "the box's range of ids holds the kernel's root group",
            IdError::RangeCannotClearGroups => {
                "setgroups is denied to the daemon, so the box would keep the daemon's groups"
            }
            IdError::RangeHoldsDaemonUid => "the box's range of ids holds the daemon's own uid",
            IdError::RangeHoldsDaemonGid => "the box's range of ids holds the daemon's own gid",
        }
    }
}

impl std::fmt::Display for IdsRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the box's ids cannot be planned: {}", self.reason())
    }
}

impl std::error::Error for IdsRefused {}

/// The daemon's own ids and what the kernel lets it write into a box's id
/// maps, each in the daemon's own user namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonIds {
    /// The daemon's effective uid.
    pub uid: u32,
    /// The daemon's effective gid.
    pub gid: u32,
    /// The daemon's effective capabilities, one bit each.
    pub capabilities: u64,
    /// The extents of the daemon's own uid map.
    pub uid_extents: Vec<Extent>,
    /// The extents of the daemon's own gid map.
    pub gid_extents: Vec<Extent>,
    /// `setgroups` is allowed in the daemon's user namespace.
    pub groups_may_be_cleared: bool,
    /// The uid that owns `/proc/sys/kernel/ostype`: the id that is kernel
    /// uid 0. The overflow uid is taken as naming that id.
    pub kernel_root_uid: u32,
    /// The gid that owns it, as [`Self::kernel_root_uid`].
    pub kernel_root_gid: u32,
}

impl DaemonIds {
    /// Reads every one of them.
    ///
    /// # Errors
    ///
    /// The first file that cannot be read or does not read as the kernel
    /// writes it.
    pub fn read() -> Result<Self, Unread> {
        let capabilities = effective_capabilities(&text_of(STATUS)?)
            .ok_or_else(|| unread(STATUS, &"it has no CapEff line of hexadecimal digits"))?;
        let uid_extents = extents_of(UID_MAP)?;
        let gid_extents = extents_of(GID_MAP)?;
        let groups_may_be_cleared = text_of(SETGROUPS)?.trim_end() == "allow";
        let owner = std::fs::metadata(OSTYPE).map_err(|error| unread(OSTYPE, &error))?;
        Ok(Self {
            // SAFETY: geteuid has no preconditions and cannot fail.
            uid: unsafe { libc::geteuid() },
            // SAFETY: getegid has no preconditions and cannot fail.
            gid: unsafe { libc::getegid() },
            capabilities,
            uid_extents,
            gid_extents,
            groups_may_be_cleared,
            kernel_root_uid: owner.uid(),
            kernel_root_gid: owner.gid(),
        })
    }

    /// Whether the daemon holds the capability of this number.
    #[must_use]
    pub fn holds(&self, capability: u32) -> bool {
        capability < u64::BITS && self.capabilities & (1 << capability) != 0
    }

    /// The readings as the planner takes them.
    #[must_use]
    pub fn authority(&self) -> Authority<'_> {
        Authority {
            may_set_uids: self.holds(CAP_SETUID),
            may_set_gids: self.holds(CAP_SETGID),
            may_set_file_capabilities: self.holds(CAP_SETFCAP),
            uid_extents: &self.uid_extents,
            gid_extents: &self.gid_extents,
            groups_may_be_cleared: self.groups_may_be_cleared,
            kernel_root_uid: Some(self.kernel_root_uid),
            kernel_root_gid: Some(self.kernel_root_gid),
        }
    }

    /// A box whose one user and one group, `user` and `group` inside it, map
    /// onto the daemon's own.
    #[must_use]
    pub fn self_mapped(&self, user: u32, group: u32) -> Identity {
        Identity::SelfMapped {
            box_uid: user,
            box_gid: group,
            daemon_uid: self.uid,
            daemon_gid: self.gid,
        }
    }

    /// A box with the range of `len` ids from `base`, whose user and group
    /// are `user` and `group` there, under the daemon these readings are of.
    #[must_use]
    pub fn ranged(&self, user: u32, group: u32, base: u32, len: u32) -> Identity {
        Identity::Range {
            box_uid: user,
            box_gid: group,
            base,
            len,
            daemon_uid: self.uid,
            daemon_gid: self.gid,
        }
    }

    /// The kernel's plan of ids for `identity` under these readings.
    ///
    /// # Errors
    ///
    /// The rule of [`plan_ids`] the identity breaks.
    pub fn plan(&self, identity: Identity) -> Result<IdPlan, IdsRefused> {
        plan_ids(identity, self.authority()).map_err(IdsRefused)
    }
}

/// The daemon's readings: taken at the first call, and the same ever after.
///
/// # Errors
///
/// The file the first call could not read.
pub fn daemon_ids() -> Result<&'static DaemonIds, &'static Unread> {
    static DAEMON: OnceLock<Result<DaemonIds, Unread>> = OnceLock::new();
    DAEMON.get_or_init(DaemonIds::read).as_ref()
}

fn unread(path: &'static str, why: &dyn std::fmt::Display) -> Unread {
    Unread {
        path,
        why: why.to_string(),
    }
}

fn text_of(path: &'static str) -> Result<String, Unread> {
    std::fs::read_to_string(path).map_err(|error| unread(path, &error))
}

fn extents_of(path: &'static str) -> Result<Vec<Extent>, Unread> {
    extents(&text_of(path)?)
        .ok_or_else(|| unread(path, &"a line of it is not three numbers of 32 bits"))
}

/// The `CapEff` line of a `/proc/<pid>/status`.
fn effective_capabilities(status: &str) -> Option<u64> {
    let digits = status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:"))?;
    u64::from_str_radix(digits.trim(), 16).ok()
}

/// The extents of an id map: the first and third field of each line.
fn extents(map: &str) -> Option<Vec<Extent>> {
    map.lines()
        .map(|line| {
            let mut fields = line.split_ascii_whitespace().map(str::parse::<u32>);
            let (Some(Ok(first)), Some(Ok(_)), Some(Ok(count)), None) =
                (fields.next(), fields.next(), fields.next(), fields.next())
            else {
                return None;
            };
            Some(Extent { first, count })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_capabilities_are_the_cap_eff_line() {
        let status = "Name:\tminimald\nCapPrm:\t000001ffffffffff\nCapEff:\t00000000800000c0\n\
                      CapBnd:\t000001ffffffffff\n";
        assert_eq!(effective_capabilities(status), Some(0x8000_00c0));
        assert_eq!(effective_capabilities("Name:\tminimald\n"), None);
        assert_eq!(effective_capabilities("CapEff:\tnone\n"), None);
    }

    #[test]
    fn an_extent_is_the_first_and_third_field_of_a_line() {
        assert_eq!(
            extents("         0          0 4294967295\n"),
            Some(vec![Extent {
                first: 0,
                count: u32::MAX
            }])
        );
        assert_eq!(
            extents("0 1000 1\n1 100000 65536\n"),
            Some(vec![
                Extent { first: 0, count: 1 },
                Extent {
                    first: 1,
                    count: 65536
                }
            ])
        );
        assert_eq!(extents(""), Some(Vec::new()));
        for malformed in ["0 0\n", "0 0 1 1\n", "0 0 4294967296\n", "0 0 x\n", "\n"] {
            assert_eq!(extents(malformed), None, "{malformed:?}");
        }
    }

    fn readings(capabilities: u64) -> DaemonIds {
        DaemonIds {
            uid: 1000,
            gid: 100,
            capabilities,
            uid_extents: vec![Extent {
                first: 0,
                count: 65536,
            }],
            gid_extents: Vec::new(),
            groups_may_be_cleared: true,
            kernel_root_uid: 65534,
            kernel_root_gid: 0,
        }
    }

    #[test]
    fn the_authority_is_the_readings_and_nothing_of_the_uid() {
        let none = readings(0);
        assert_eq!(
            none.authority(),
            Authority {
                may_set_uids: false,
                may_set_gids: false,
                may_set_file_capabilities: false,
                uid_extents: &none.uid_extents,
                gid_extents: &[],
                groups_may_be_cleared: true,
                kernel_root_uid: Some(65534),
                kernel_root_gid: Some(0),
            }
        );
        for (capability, number) in [(CAP_SETGID, 6), (CAP_SETUID, 7), (CAP_SETFCAP, 31)] {
            assert_eq!(capability, number);
            let one = readings(1 << number);
            let authority = one.authority();
            assert_eq!(authority.may_set_gids, number == 6);
            assert_eq!(authority.may_set_uids, number == 7);
            assert_eq!(authority.may_set_file_capabilities, number == 31);
            assert!(one.holds(number) && !one.holds(number + 1) && !one.holds(64));
        }
    }

    #[test]
    fn a_plan_is_the_planners_under_the_readings() {
        let ids = readings(0);
        let plan = ids.plan(ids.self_mapped(1000, 1000)).unwrap();
        assert_eq!((plan.box_kernel_uid, plan.box_kernel_gid), (1000, 100));
        let root_gid = DaemonIds {
            gid: 0,
            ..readings(0)
        };
        assert_eq!(
            root_gid.plan(root_gid.self_mapped(1000, 1000)),
            Err(IdsRefused(IdError::SelfMappedGidIsRoot))
        );
        let overflow = DaemonIds {
            uid: 65534,
            ..readings(0)
        };
        assert_eq!(
            overflow.plan(overflow.self_mapped(1000, 1000)),
            Err(IdsRefused(IdError::SelfMappedUidIsRoot))
        );
    }

    #[test]
    fn this_process_reads_its_own() {
        let ids = DaemonIds::read().unwrap();
        // SAFETY: geteuid and getegid have no preconditions and cannot fail.
        let ours = unsafe { (libc::geteuid(), libc::getegid()) };
        assert_eq!((ids.uid, ids.gid), ours);
        let status = std::fs::read_to_string(STATUS).unwrap();
        assert_eq!(effective_capabilities(&status), Some(ids.capabilities));
        assert_eq!(daemon_ids(), Ok(&ids));
    }
}
