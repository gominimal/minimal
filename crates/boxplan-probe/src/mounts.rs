//! Identity and mounts: A8, A9, A13, A14, A16, A17, A44 and A45.

use crate::mounts_sys::{self, RESOLVE_BENEATH, RESOLVE_IN_ROOT, RESOLVE_NO_SYMLINKS};
use crate::shared::{
    FailedRead, RANGE_IDS, Setting, become_a_namespaces_root, daemon_with_a_range, errno_name,
    skip, userns_with_maps, written_into_a_new_namespace,
};
use crate::sys::{
    self, AT_EMPTY_PATH, Answer, CAP_SETFCAP, CAP_SETGID, CAP_SETUID, CAP_SYS_ADMIN, Errno,
    MOVE_MOUNT_F_EMPTY_PATH, MOVE_MOUNT_T_EMPTY_PATH, OPEN_TREE_CLOEXEC, OPEN_TREE_CLONE, Status,
    Verdict, truth,
};
use std::hash::{BuildHasher, Hasher};
use std::os::fd::RawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};

fn io<T>(result: std::io::Result<T>) -> Answer<T> {
    result.map_err(|error| sys::number(&error))
}

/// A new directory under `parent`, for its maker alone, with a name nobody
/// else has: its path.
fn temporary_directory_under(parent: &str) -> Answer<String> {
    const LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789_";
    for _ in 0..100 {
        let mut random = std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish();
        let mut name = String::from("tmp");
        for _ in 0..8 {
            let letter = usize::try_from(random % 37).unwrap_or(0);
            name.push(char::from(LETTERS[letter]));
            random /= 37;
        }
        let path = format!("{}/{name}", parent.trim_end_matches('/'));
        match std::fs::DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => return Ok(path),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(sys::number(&error)),
        }
    }
    Err(Errno(libc::EEXIST))
}

/// A new directory where temporary files go: under the first of `TMPDIR`,
/// `TEMP`, `TMP`, `/tmp`, `/var/tmp`, `/usr/tmp` and the working directory
/// that takes one.
fn temporary_directory_anywhere() -> Answer<String> {
    let named = ["TMPDIR", "TEMP", "TMP"]
        .into_iter()
        .filter_map(|name| std::env::var(name).ok());
    let fixed = ["/tmp", "/var/tmp", "/usr/tmp", "."]
        .into_iter()
        .map(str::to_owned);
    for parent in named.filter(|parent| !parent.is_empty()).chain(fixed) {
        let Ok(parent) = std::path::absolute(&parent) else {
            continue;
        };
        if let Ok(path) = temporary_directory_under(&parent.to_string_lossy()) {
            return Ok(path);
        }
    }
    Err(Errno(libc::ENOENT))
}

/// Removes a temporary directory and all in it; one already gone is no
/// error.
fn remove(directory: &str) -> Answer<()> {
    match std::fs::remove_dir_all(directory) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(sys::number(&error)),
        _ => Ok(()),
    }
}

/// The error numbers as words, for a line of detail.
fn errnos(codes: &[i32]) -> String {
    let named: Vec<String> = codes
        .iter()
        .map(|code| {
            if *code == 0 {
                "0".to_owned()
            } else {
                errno_name(*code)
            }
        })
        .collect();
    named.join(", ")
}

/// A map of `lines` lines, each one inside id onto one id from `base` up.
fn map_of_lines(lines: u32, base: u32) -> String {
    (0..lines)
        .map(|line| format!("{line} {} 1\n", base + line))
        .collect()
}

/// A8: who may write which id map into a new user namespace. Each map is
/// written from outside, into a child born in the namespace, by a writer
/// that holds what the line says.
pub fn a8_an_id_map_beyond_one_line_onto_the_writers_id_needs_a_capability() -> Verdict {
    let setting = Setting::read();
    let (uid, gid) = (sys::euid(), sys::egid());
    let set_ids = sys::bit(CAP_SETUID) | sys::bit(CAP_SETGID);
    let (own_uid, own_gid) = (format!("0 {uid} 1\n"), format!("0 {gid} 1\n"));
    let both = |map: &str| -> Answer<Vec<i32>> {
        written_into_a_new_namespace(u64::MAX, &[("uid_map", map), ("gid_map", map)])
    };
    let mut ok = true;
    let mut detail = Vec::new();
    // A uid line onto id 0 of the writer's namespace also needs CAP_SETFCAP.
    let uid_line = |with_setfcap: bool| {
        if uid == 0 && !with_setfcap {
            libc::EPERM
        } else {
            0
        }
    };
    let own_line = uid_line(sys::holds(CAP_SETFCAP));

    // The one line, by a writer without the two capabilities.
    let (writes, expected): (Vec<(&str, &str)>, Vec<i32>) = if setting.groups_may_be_cleared {
        (
            vec![
                ("gid_map", &own_gid),
                ("setgroups", "deny"),
                ("uid_map", &own_uid),
                ("gid_map", &own_gid),
            ],
            vec![libc::EPERM, 0, own_line, 0],
        )
    } else {
        (
            vec![
                ("setgroups", "deny"),
                ("uid_map", &own_uid),
                ("gid_map", &own_gid),
            ],
            vec![0, own_line, 0],
        )
    };
    let one = match written_into_a_new_namespace(!set_ids, &writes) {
        Ok(one) => one,
        Err(Errno(code)) => {
            return skip(&format!(
                "needs a user namespace this process can make: errno {code}"
            ));
        }
    };
    ok &= one == expected;
    detail.push(format!(
        "one line onto the writer's own id, without CAP_SETUID and CAP_SETGID: {} ({})",
        errnos(&one),
        if setting.groups_may_be_cleared {
            "gid_map before the denial, setgroups deny, uid_map, gid_map"
        } else {
            "setgroups, which reads deny here already, uid_map, gid_map"
        }
    ));
    let bare = written_into_a_new_namespace(
        !(set_ids | sys::bit(CAP_SETFCAP)),
        &[
            ("setgroups", "deny"),
            ("uid_map", &own_uid),
            ("gid_map", &own_gid),
        ],
    )?;
    ok &= bare == [0, uid_line(false), 0];
    detail.push(format!(
        "the same by uid {uid} without CAP_SETFCAP too: {}",
        errnos(&bare)
    ));

    // Anything else, without the two capabilities.
    match setting.ids(2) {
        Some(base) => {
            let map = format!("0 {base} 2\n");
            let refused = written_into_a_new_namespace(
                !set_ids,
                &[("setgroups", "deny"), ("uid_map", &map), ("gid_map", &map)],
            )?;
            ok &= refused == [0, libc::EPERM, libc::EPERM];
            detail.push(format!(
                "two ids of its own maps, without them: {} (setgroups deny, uid_map, gid_map)",
                errnos(&refused)
            ));
        }
        None => detail.push("two ids without them: not asked, its own maps hold no two".to_owned()),
    }

    // With them: a range, an id outside the writer's maps, a map across two
    // extents, and the most lines a map holds.
    if !(setting.may_set_uids && setting.may_set_gids) {
        detail.push(
            "a range, an id outside its maps, 340 lines: not asked, this process does not hold \
             both CAP_SETUID and CAP_SETGID"
                .to_owned(),
        );
        return Ok((Status::of(ok), detail.join("; ")));
    }
    match setting.ids(RANGE_IDS) {
        Some(base) => {
            let range = both(&format!("0 {base} {RANGE_IDS}\n"))?;
            ok &= range == [0, 0];
            detail.push(format!(
                "uid {uid} holding both, {RANGE_IDS} ids from {base}: {}",
                errnos(&range)
            ));
        }
        None => detail.push(format!(
            "{RANGE_IDS} ids: not asked, no extent of its own maps holds them"
        )),
    }
    let ends: Vec<u32> = setting
        .uids
        .iter()
        .chain(&setting.gids)
        .filter_map(|extent| u32::try_from(u64::from(extent.first) + u64::from(extent.count)).ok())
        .collect();
    let outside = ends.iter().copied().find(|id| {
        *id != u32::MAX
            && !setting.uids.iter().any(|extent| extent.holds(*id, 1))
            && !setting.gids.iter().any(|extent| extent.holds(*id, 1))
    });
    match outside {
        Some(id) => {
            let refused = both(&format!("0 {id} 1\n"))?;
            ok &= refused == [libc::EPERM, libc::EPERM];
            detail.push(format!("id {id}, outside its maps: {}", errnos(&refused)));
        }
        None => detail.push("an id outside its maps: not asked, they hold every id".to_owned()),
    }
    let seam = ends.iter().copied().find(|id| {
        *id > 1
            && setting.maps_hold(*id - 1, 1)
            && setting.maps_hold(*id, 1)
            && !setting.maps_hold(*id - 1, 2)
    });
    match seam {
        Some(id) => {
            let refused = both(&format!("0 {} 2\n", id - 1))?;
            ok &= refused == [libc::EPERM, libc::EPERM];
            detail.push(format!(
                "ids {} and {id}, each mapped, in two extents: {}",
                id - 1,
                errnos(&refused)
            ));
        }
        None => {
            detail.push("two ids in two extents: not asked, no two of its extents touch".to_owned())
        }
    }
    // Low ids keep 341 lines under the one page a write may hold.
    let low = setting
        .uids
        .iter()
        .map(|extent| extent.first.max(1))
        .find(|base| *base < 9000 && setting.maps_hold(*base, 341));
    match low {
        Some(base) => {
            let most = both(&map_of_lines(340, base))?;
            let over = both(&map_of_lines(341, base))?;
            ok &= most == [0, 0] && over.iter().all(|code| *code != 0);
            detail.push(format!(
                "340 lines: {}; 341 lines: {}",
                errnos(&most),
                errnos(&over)
            ));
        }
        None => detail.push("340 lines: not asked, its maps hold no 341 low ids".to_owned()),
    }
    Ok((Status::of(ok), detail.join("; ")))
}

/// The type of the filesystem a directory is on, `?` if no mount holds it.
fn filesystem_of(directory: &str) -> Answer<String> {
    // A line of the mount table without the fields every line has.
    const MALFORMED: Errno = Errno(libc::EINVAL);
    let mounts = io(std::fs::read_to_string("/proc/self/mountinfo"))?;
    let mut filesystem = "?".to_owned();
    let mut best = 0;
    for line in mounts.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let point = *fields.get(4).ok_or(MALFORMED)?;
        let holds = directory == point
            || directory.starts_with(&format!("{}/", point.trim_end_matches('/')));
        if holds && point.chars().count() >= best {
            let dash = fields
                .iter()
                .position(|field| *field == "-")
                .ok_or(MALFORMED)?;
            filesystem = (*fields.get(dash + 1).ok_or(MALFORMED)?).to_owned();
            best = point.chars().count();
        }
    }
    Ok(filesystem)
}

/// What an idmapped clone of a directory showed.
enum Idmapped {
    /// A verdict and its detail.
    Asked(Status, String),
    /// The kernel refused the idmap with `EPERM`: the filesystem's type.
    Refused(String),
}

/// Owner of a file this process made in `directory`, seen through an
/// idmapped mount that maps on-disk id 0 onto `mapped`.
fn idmapped_view(directory: &str, mapped: u32) -> Answer<Idmapped> {
    let source = format!("{directory}/source");
    let target = format!("{directory}/target");
    io(std::fs::create_dir(&source))?;
    io(std::fs::create_dir(&target))?;
    io(std::fs::write(format!("{source}/f"), "x"))?;
    let filesystem = filesystem_of(directory)?;
    let userns = userns_with_maps(&format!("0 {mapped} 1\n"), FailedRead::IsNoAnswer)?;
    let found = idmapped_owner(&source, &target, &filesystem, userns, mapped);
    sys::close(userns);
    found
}

/// The rest of `idmapped_view`, with the user namespace open.
fn idmapped_owner(
    source: &str,
    target: &str,
    filesystem: &str,
    userns: RawFd,
    mapped: u32,
) -> Answer<Idmapped> {
    let tree = match sys::open_tree(libc::AT_FDCWD, source, OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC) {
        Ok(tree) => tree,
        Err(Errno(code)) => {
            let status = if code == libc::ENOSYS {
                Status::Unsupported
            } else {
                Status::Broken
            };
            return Ok(Idmapped::Asked(
                status,
                format!("{filesystem}: open_tree: errno {code}"),
            ));
        }
    };
    let refused = (|| {
        if let Err(Errno(code)) = mounts_sys::idmap_tree(tree, userns) {
            if code == libc::EPERM {
                return Some(Idmapped::Refused(filesystem.to_owned()));
            }
            let unsupported = [libc::EINVAL, libc::ENOSYS, libc::EOPNOTSUPP].contains(&code);
            let status = if unsupported {
                Status::Unsupported
            } else {
                Status::Broken
            };
            return Some(Idmapped::Asked(
                status,
                format!("{filesystem}: mount_setattr(IDMAP): errno {code}"),
            ));
        }
        if let Err(Errno(code)) =
            sys::move_mount(tree, "", libc::AT_FDCWD, target, MOVE_MOUNT_F_EMPTY_PATH)
        {
            return Some(Idmapped::Asked(
                Status::Broken,
                format!("{filesystem}: move_mount: errno {code}"),
            ));
        }
        None
    })();
    sys::close(tree);
    if let Some(refused) = refused {
        return Ok(refused);
    }
    let owners = (|| -> Answer<(u32, u32)> {
        let owner = io(std::fs::metadata(format!("{target}/f")))?.uid();
        let on_disk = io(std::fs::metadata(format!("{source}/f")))?.uid();
        Ok((owner, on_disk))
    })();
    let _ = mounts_sys::unmount_lazily(target);
    let (owner, on_disk) = owners?;
    if on_disk != 0 {
        return Ok(Idmapped::Asked(
            Status::Skip,
            format!("needs the files this process makes to be on-disk id 0: they are id {on_disk}"),
        ));
    }
    Ok(Idmapped::Asked(
        Status::of(owner == mapped),
        format!("{filesystem}: on-disk owner {on_disk} shows as {owner}"),
    ))
}

/// Whether the mount that holds a directory is idmapped already, as the
/// mount table shows it.
fn mounted_idmapped(directory: &str) -> bool {
    let mounts = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    let mut found = false;
    let mut best = 0;
    for line in mounts.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (Some(point), Some(options)) = (fields.get(4), fields.get(5)) else {
            continue;
        };
        let holds = directory == *point
            || directory.starts_with(&format!("{}/", point.trim_end_matches('/')));
        if holds && point.chars().count() >= best {
            found = options.split(',').any(|option| option == "idmapped");
            best = point.chars().count();
        }
    }
    found
}

/// A9 on a disk filesystem: an idmapped mount shows the mapped owner. In
/// the first user namespace, which a disk filesystem belongs to, a refusal
/// contradicts the axiom unless the mount is idmapped already. A process in
/// another user namespace is refused and has asked nothing of the
/// filesystem.
pub fn a9_disk() -> Verdict {
    let mapped = match daemon_with_a_range(1) {
        Ok(mapped) => mapped,
        Err(why) => return skip(&why),
    };
    let directory = temporary_directory_under("/var/tmp")?;
    let filesystem = filesystem_of(&directory);
    if matches!(filesystem.as_deref(), Ok("tmpfs" | "ramfs")) {
        remove(&directory)?;
        return skip("needs a disk filesystem: /var/tmp is in memory");
    }
    let already = mounted_idmapped(&directory);
    let found = idmapped_view(&directory, mapped);
    remove(&directory)?;
    match found? {
        Idmapped::Asked(status, detail) => Ok((status, detail)),
        Idmapped::Refused(_) if already => {
            skip("needs a mount that is not idmapped: the one at /var/tmp is already")
        }
        Idmapped::Refused(filesystem) if sys::in_the_first_user_namespace() => Ok((
            Status::Broken,
            format!("{filesystem}: mount_setattr(IDMAP): EPERM in the first user namespace"),
        )),
        Idmapped::Refused(filesystem) => skip(&format!(
            "needs a disk filesystem that belongs to a user namespace this process holds \
             CAP_SYS_ADMIN in: the idmap of {filesystem} at /var/tmp is refused with EPERM"
        )),
    }
}

/// How many ids the probe of A9 gives the namespace it makes below itself.
const BELOW_IDS: u32 = 16;

/// What the id 0 of a namespace made below this one, with `BELOW_IDS` ids
/// and a mount namespace of its own, is answered when it idmaps a clone of
/// `source` through a user namespace it made: the error number, 0 for none.
/// `None` where this process's maps hold no such range.
fn idmapped_from_below(source: &str) -> Answer<Option<i32>> {
    let Ok(base) = Setting::read().range(BELOW_IDS) else {
        return Ok(None);
    };
    let (go_read, go_write) = sys::pipe()?;
    let (told_read, told_write) = sys::pipe()?;
    let below = sys::fork_into(libc::CLONE_NEWUSER | libc::CLONE_NEWNS)?;
    if below == 0 {
        sys::close(go_write);
        sys::close(told_read);
        let asked = (|| -> Answer<i32> {
            sys::read_answer(go_read, 1)?;
            sys::setresgid(0)?;
            sys::setresuid(0)?;
            // Its children's /proc files are its own again.
            sys::prctl(libc::PR_SET_DUMPABLE, 1, 0)?;
            let userns = userns_with_maps("0 1 1\n", FailedRead::IsNoAnswer)?;
            let tree = sys::open_tree(libc::AT_FDCWD, source, OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC)?;
            Ok(sys::code(mounts_sys::idmap_tree(tree, userns)))
        })();
        let told = match asked {
            Ok(code) => code.to_string(),
            Err(Errno(code)) => format!("failed {code}"),
        };
        sys::write(told_write, told.as_bytes());
        sys::exit_now(0);
    }
    sys::close(go_read);
    sys::close(told_write);
    let written = (|| -> Answer<()> {
        for name in ["uid_map", "gid_map"] {
            io(std::fs::write(
                format!("/proc/{below}/{name}"),
                format!("0 {base} {BELOW_IDS}"),
            ))?;
        }
        Ok(())
    })();
    sys::close(go_write);
    let told = String::from_utf8_lossy(&sys::read(told_read, 32)).into_owned();
    sys::close(told_read);
    sys::wait(below);
    written?;
    match told.strip_prefix("failed ") {
        Some(code) => Err(Errno(code.parse().unwrap_or(libc::EIO))),
        None => told.parse().map(Some).map_err(|_| Errno(libc::EIO)),
    }
}

/// A9 on tmpfs. One this process mounts belongs to its own user namespace
/// and must idmap; the id 0 of a namespace made below is refused the same
/// one with `EPERM`. The one at `/dev/shm` must idmap in the first user
/// namespace; in another it idmaps or is refused with `EPERM`, by whose it
/// is, which the kernel does not show.
pub fn a9_tmpfs() -> Verdict {
    let mapped = match daemon_with_a_range(1) {
        Ok(mapped) => mapped,
        Err(why) => return skip(&why),
    };
    let own = temporary_directory_anywhere()?;
    let made =
        sys::mount("tmpfs", &own, Some("tmpfs"), 0).and_then(|()| idmapped_view(&own, mapped));
    let below = match &made {
        Ok(Idmapped::Asked(Status::Holds, _)) => idmapped_from_below(&format!("{own}/source")),
        _ => Ok(None),
    };
    let _ = mounts_sys::unmount_lazily(&own);
    remove(&own)?;
    let (status, here) = match made? {
        Idmapped::Asked(status, detail) => (status, detail),
        Idmapped::Refused(_) => (Status::Broken, "refused with EPERM".to_owned()),
    };
    if status != Status::Holds {
        return Ok((status, format!("a tmpfs this process mounted: {here}")));
    }
    let below = below?;
    let mut ok = below.is_none_or(|code| code == libc::EPERM);
    let below = below.map_or_else(
        || "not asked, this process's maps hold no range for one".to_owned(),
        |code| {
            if code == 0 {
                "0".to_owned()
            } else {
                errno_name(code)
            }
        },
    );
    let first = sys::in_the_first_user_namespace();
    let there = if std::path::Path::new("/dev/shm").is_dir() {
        let directory = temporary_directory_under("/dev/shm")?;
        let already = mounted_idmapped(&directory);
        let found = idmapped_view(&directory, mapped);
        remove(&directory)?;
        match found? {
            Idmapped::Asked(status, detail) => {
                if status != Status::Holds {
                    return Ok((status, format!("the tmpfs at /dev/shm: {detail}")));
                }
                detail
            }
            Idmapped::Refused(_) if already => {
                "not asked, its mount is idmapped already".to_owned()
            }
            Idmapped::Refused(_) => {
                ok &= !first;
                if first {
                    "refused with EPERM in the first user namespace".to_owned()
                } else {
                    "refused with EPERM, as one that belongs to a user namespace above this \
                     process's is"
                        .to_owned()
                }
            }
        }
    } else {
        "not there".to_owned()
    };
    Ok((
        Status::of(ok),
        format!(
            "a tmpfs this process mounted: {here}; the same asked by the id 0 of a namespace \
             made below: {below}; the one at /dev/shm: {there}"
        ),
    ))
}

/// Where a lookup from `root` landed, relative to the test directory, or
/// the name of the error it was refused with.
fn lookup(root: RawFd, directory: &str, path: &str, resolve: u64) -> Answer<String> {
    let fd = match mounts_sys::openat2(root, path, u64::from(libc::O_PATH.unsigned_abs()), resolve)
    {
        Ok(fd) => fd,
        Err(Errno(code)) => return Ok(errno_name(code)),
    };
    let landed = io(std::fs::read_link(format!("/proc/self/fd/{fd}")))?;
    sys::close(fd);
    Ok(landed
        .to_string_lossy()
        .chars()
        .skip(directory.chars().count())
        .collect())
}

/// A13: a link planted below the root must not carry a lookup out of it.
pub fn a13_openat2_keeps_a_lookup_inside_its_root() -> Verdict {
    let directory = temporary_directory_anywhere()?;
    let found = lookups_below_a_root(&directory);
    remove(&directory)?;
    found
}

/// The body of A13, in its test directory.
fn lookups_below_a_root(directory: &str) -> Verdict {
    let root_path = format!("{directory}/root");
    io(std::fs::create_dir_all(format!("{root_path}/home/user")))?;
    io(std::fs::create_dir_all(format!("{root_path}/etc")))?;
    io(std::fs::write(format!("{root_path}/etc/inside"), "in"))?;
    io(std::fs::write(format!("{directory}/outside"), "out"))?;
    io(std::os::unix::fs::symlink(
        "/etc",
        format!("{root_path}/home/user/abs-link"),
    ))?;
    io(std::os::unix::fs::symlink(
        "../../../outside",
        format!("{root_path}/home/user/up-link"),
    ))?;
    let root = sys::open(&root_path, libc::O_PATH | libc::O_DIRECTORY)?;
    let plain = lookup(
        root,
        directory,
        "home/user",
        RESOLVE_IN_ROOT | RESOLVE_NO_SYMLINKS,
    )?;
    if plain == "ENOSYS" {
        return Ok((Status::Unsupported, "no openat2 on this kernel".to_owned()));
    }
    let got = [
        plain,
        lookup(
            root,
            directory,
            "home/user/abs-link/inside",
            RESOLVE_IN_ROOT | RESOLVE_NO_SYMLINKS,
        )?,
        lookup(
            root,
            directory,
            "home/user/abs-link/inside",
            RESOLVE_IN_ROOT,
        )?,
        lookup(root, directory, "home/user/up-link", RESOLVE_IN_ROOT)?,
        lookup(root, directory, "home/user/up-link", RESOLVE_BENEATH)?,
        lookup(root, directory, "../outside", RESOLVE_BENEATH)?,
    ];
    sys::close(root);
    // A link is refused when links are refused; an absolute link resolves
    // against the root, not the host; a climb out is clamped or refused.
    let want = [
        "/root/home/user",
        "ELOOP",
        "/root/etc/inside",
        "ENOENT",
        "EXDEV",
        "EXDEV",
    ];
    Ok((Status::of(got == want), got.join("; ")))
}

/// A tmpfs with mode 0755 at its root, attached nowhere.
fn detached_tmpfs() -> Answer<RawFd> {
    let context = sys::fsopen("tmpfs", 1)?;
    sys::fsconfig_string(context, "mode", "0755")?;
    sys::fsconfig_create(context)?;
    sys::fsmount(context, 1, 0)
}

/// A14: builds a tmpfs attached nowhere and attaches a bind inside it, by
/// descriptor only. A kernel that refuses needs the root attached first; the
/// probe checks that order works there.
pub fn a14_a_mount_attaches_inside_a_detached_tree() -> Verdict {
    // In a mount namespace of its own: directly where this process holds
    // CAP_SYS_ADMIN, else in a user namespace of its own, where a launch
    // builds a root.
    let own_namespace = if sys::holds(CAP_SYS_ADMIN) {
        sys::unshare(libc::CLONE_NEWNS)
    } else {
        become_a_namespaces_root(libc::CLONE_NEWNS)
    };
    if let Err(Errno(code)) = own_namespace.and_then(|()| sys::make_every_mount_private()) {
        return skip(&format!("no private mount namespace: errno {code}"));
    }
    let root = match detached_tmpfs() {
        Ok(root) => root,
        Err(Errno(code)) => {
            let status = if code == libc::ENOSYS {
                Status::Unsupported
            } else {
                Status::Broken
            };
            return Ok((status, format!("fsopen/fsmount: errno {code}")));
        }
    };
    mounts_sys::make_directory_at(root, "usr", 0o755)?;
    let source = sys::open("/usr", libc::O_PATH | libc::O_DIRECTORY)?;
    let clone = sys::open_tree(
        source,
        "",
        OPEN_TREE_CLONE | AT_EMPTY_PATH | OPEN_TREE_CLOEXEC,
    )?;
    let target = mounts_sys::open_at(root, "usr", libc::O_PATH | libc::O_DIRECTORY)?;
    let both_by_fd = MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH;
    let detached = sys::code(sys::move_mount(clone, "", target, "", both_by_fd));
    if detached == 0 {
        let seen = mounts_sys::exists_at(root, "usr/bin").is_ok();
        return Ok((
            Status::of(seen),
            format!(
                "attached by fd inside a detached tmpfs; the bind shows through: {}",
                truth(seen)
            ),
        ));
    }
    let staging = temporary_directory_under("/tmp")?;
    let found = (|| -> Verdict {
        sys::move_mount(root, "", libc::AT_FDCWD, &staging, MOVE_MOUNT_F_EMPTY_PATH)?;
        let attached = sys::open(&format!("{staging}/usr"), libc::O_PATH | libc::O_DIRECTORY)?;
        let after = sys::code(sys::move_mount(clone, "", attached, "", both_by_fd));
        let ok = after == 0 && std::path::Path::new(&format!("{staging}/usr/bin")).is_dir();
        let how = if ok {
            "works".to_owned()
        } else {
            format!("errno {after}")
        };
        Ok((
            if ok {
                Status::Unsupported
            } else {
                Status::Broken
            },
            format!(
                "inside a detached tree: errno {detached}; with the root attached first: {how}"
            ),
        ))
    })();
    let _ = mounts_sys::unmount_lazily(&staging);
    io(std::fs::remove_dir(&staging))?;
    found
}

/// A16: in a mount namespace owned by a new user namespace, a mount that
/// came from the parent cannot be removed; a mount made there can.
pub fn a16_an_inherited_mount_is_locked_in_a_less_privileged_namespace() -> Verdict {
    if let Some(why) = crate::shared::cannot_map_its_own_uid() {
        return skip(why);
    }
    let (uid, gid) = (sys::euid(), sys::egid());
    if let Err(Errno(code)) = sys::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) {
        return skip(&format!("no user namespace: errno {code}"));
    }
    io(std::fs::write("/proc/self/setgroups", "deny"))?;
    io(std::fs::write("/proc/self/uid_map", format!("0 {uid} 1")))?;
    io(std::fs::write("/proc/self/gid_map", format!("0 {gid} 1")))?;
    let inherited = sys::code(mounts_sys::unmount_lazily("/proc"));
    let made = sys::code(sys::mount("tmpfs", "/tmp", Some("tmpfs"), 0));
    let own = sys::code(mounts_sys::unmount_lazily("/tmp"));
    let ok = inherited == libc::EINVAL && made == 0 && own == 0;
    Ok((
        Status::of(ok),
        format!(
            "unmount of the inherited /proc: errno {inherited}; a tmpfs made here: mount errno {made}, unmount errno {own}"
        ),
    ))
}

/// What the child of A17 writes before the error number it could not change
/// its ids for.
const NO_DROP: &str = "no drop ";

/// What another uid is answered when it opens, by its path under
/// `/proc/self/fd`, the pipe end it was born holding.
fn reopened_by_another_uid(write_end: RawFd, other: u32) -> Answer<i32> {
    let (result_read, result_write) = sys::pipe()?;
    let child = sys::fork()?;
    if child == 0 {
        // A child that cannot become the other uid has no answer: it says
        // why, and the probe ends with that error.
        let answer = match sys::switch_to(other) {
            Ok(()) => sys::code(sys::open_and_close(
                &format!("/proc/self/fd/{write_end}"),
                libc::O_WRONLY | libc::O_CLOEXEC,
            ))
            .to_string(),
            Err(Errno(code)) => format!("{NO_DROP}{code}"),
        };
        sys::write(result_write, answer.as_bytes());
        sys::exit_now(0);
    }
    sys::close(result_write);
    let data = sys::read(result_read, 16);
    sys::close(result_read);
    sys::wait(child);
    let answer = String::from_utf8_lossy(&data);
    if let Some(code) = answer.strip_prefix(NO_DROP) {
        return Err(Errno(code.parse().unwrap_or(0)));
    }
    Ok(answer.parse().unwrap_or(-1))
}

/// A17: a pipe this process made, re-opened through `/proc/self/fd` by
/// another uid: refused, until the pipe is given to that uid. Where this
/// process cannot change to another id, the half a self-mapped box leans
/// on: the same kernel uid re-opens it with no capability.
pub fn a17_reopening_a_pipe_by_path_checks_the_pipes_owner() -> Verdict {
    let other = match Setting::read().another_id() {
        Ok(other) => other,
        Err(why) => return a17_its_own_pipe_in_a_namespace(&why),
    };
    let (_read_end, write_end) = sys::pipe()?;
    let before = reopened_by_another_uid(write_end, other)?;
    if let Err(Errno(code)) = mounts_sys::give_to(write_end, other) {
        return Ok((
            Status::of(before == libc::EACCES),
            format!(
                "uid {other} re-opening a pipe uid {} made: errno {before}; the give was not \
                 asked: fchown errno {code}",
                sys::euid()
            ),
        ));
    }
    let after = reopened_by_another_uid(write_end, other)?;
    let ok = before == libc::EACCES && after == 0;
    Ok((
        Status::of(ok),
        format!(
            "uid {other} re-opening a pipe uid {} made: errno {before}; after the pipe is given to it: errno {after}",
            sys::euid()
        ),
    ))
}

/// A17 where a self-mapped box stands: its kernel uid is the daemon's, so a
/// pipe the daemon made is its own, and it re-opens it with no capability.
fn a17_its_own_pipe_in_a_namespace(why_no_other: &str) -> Verdict {
    let (_read_end, write_end) = sys::pipe()?;
    if let Err(Errno(code)) = become_a_namespaces_root(0) {
        return skip(&format!(
            "the refusal of another uid {why_no_other}; the re-open by the same uid needs a \
             user namespace this process can make: errno {code}"
        ));
    }
    sys::clear_capability_sets()?;
    let own = sys::code(sys::open_and_close(
        &format!("/proc/self/fd/{write_end}"),
        libc::O_WRONLY | libc::O_CLOEXEC,
    ));
    Ok((
        Status::of(own == 0),
        format!(
            "in a self-mapped namespace, with no capability, re-opening a pipe made outside by \
             the same kernel uid: errno {own}; the refusal of another uid {why_no_other}"
        ),
    ))
}

/// The path a file's descriptor is named by under `/proc/self/fd`, the file
/// opened by `path` with every link followed.
fn named_by_its_descriptor(path: &str) -> Answer<String> {
    let fd = sys::open(path, libc::O_PATH)?;
    let named = io(std::fs::read_link(format!("/proc/self/fd/{fd}")));
    sys::close(fd);
    Ok(named?.to_string_lossy().into_owned())
}

/// How many of a path's components, the last included, are symbolic links.
fn links_among(path: &str) -> Answer<usize> {
    let mut links = 0;
    for prefix in std::path::Path::new(path).ancestors() {
        if io(std::fs::symlink_metadata(prefix))?
            .file_type()
            .is_symlink()
        {
            links += 1;
        }
    }
    Ok(links)
}

/// A44: a file opened through a link to its directory, and through a link
/// to itself, is named by its descriptor with no link in the path.
pub fn a44_a_descriptors_link_names_a_path_with_no_link_in_it() -> Verdict {
    let directory = temporary_directory_anywhere()?;
    let found = named_through_links(&directory);
    remove(&directory)?;
    found
}

/// The body of A44, in its test directory.
fn named_through_links(directory: &str) -> Verdict {
    io(std::fs::create_dir(format!("{directory}/real")))?;
    io(std::fs::write(format!("{directory}/real/file"), "x"))?;
    io(std::os::unix::fs::symlink(
        "real",
        format!("{directory}/to-directory"),
    ))?;
    io(std::os::unix::fs::symlink(
        "real/file",
        format!("{directory}/to-file"),
    ))?;
    // The test directory's own path may pass through a link.
    let base = named_by_its_descriptor(directory)?;
    let by_directory = named_by_its_descriptor(&format!("{directory}/to-directory/file"))?;
    let by_file = named_by_its_descriptor(&format!("{directory}/to-file"))?;
    let links = links_among(&by_directory)? + links_among(&by_file)?;
    let want = format!("{base}/real/file");
    let ok = by_directory == want && by_file == want && links == 0;
    let below = |named: &str| -> String { named.chars().skip(base.chars().count()).collect() };
    Ok((
        Status::of(ok),
        format!(
            "opened through a link to its directory: named {}; through a link to itself: named {}; links among the components of those names: {links}",
            below(&by_directory),
            below(&by_file)
        ),
    ))
}

/// A45: in a mount namespace of the probe's own, the clone of a file is
/// attached, by descriptor, on a symbolic link opened as the link.
pub fn a45_a_mount_attaches_on_a_link_opened_as_the_link() -> Verdict {
    if let Some(why) = crate::shared::cannot_map_its_own_uid() {
        return skip(why);
    }
    let (uid, gid) = (sys::euid(), sys::egid());
    if let Err(Errno(code)) = sys::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) {
        return skip(&format!("no user namespace: errno {code}"));
    }
    io(std::fs::write("/proc/self/setgroups", "deny"))?;
    io(std::fs::write("/proc/self/uid_map", format!("0 {uid} 1")))?;
    io(std::fs::write("/proc/self/gid_map", format!("0 {gid} 1")))?;
    sys::mount("tmpfs", "/tmp", Some("tmpfs"), 0)?;
    io(std::fs::write("/tmp/source", "x"))?;
    io(std::fs::write("/tmp/file", ""))?;
    io(std::os::unix::fs::symlink("file", "/tmp/link"))?;
    let target = sys::open("/tmp/link", libc::O_PATH | libc::O_NOFOLLOW)?;
    let is_the_link = mounts_sys::file_type(target)? == libc::S_IFLNK;
    let clone = sys::open_tree(
        libc::AT_FDCWD,
        "/tmp/source",
        OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC,
    )?;
    let attached = sys::code(sys::move_mount(
        clone,
        "",
        target,
        "",
        MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH,
    ));
    let ok = is_the_link && attached == 0;
    Ok((
        Status::of(ok),
        format!(
            "a descriptor opened on a link with O_PATH | O_NOFOLLOW is the link itself: {}; a file's clone moved onto it: errno {attached}",
            truth(is_the_link)
        ),
    ))
}
