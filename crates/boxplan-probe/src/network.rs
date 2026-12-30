//! The box's network, and binds handed across namespaces: A21, A22, A23,
//! A24, A25, A26, A46.

use crate::network_sys;
use crate::shared::{
    FailedRead, RANGE_IDS, daemon_with_a_range, skip, userns_with_maps, write_file,
};
use crate::sys::{
    self, AT_EMPTY_PATH, AT_RECURSIVE, Answer, Errno, FS_CLOEXEC, MOVE_MOUNT_F_EMPTY_PATH,
    MOVE_MOUNT_T_EMPTY_PATH, OPEN_TREE_CLOEXEC, OPEN_TREE_CLONE, Status, Verdict, truth,
};
use std::os::fd::RawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::time::Duration;

const IFF_UP: u16 = 1;
const IPV6_OFF_FOR_NEW_DEVICES: &str = "/proc/sys/net/ipv6/conf/default/disable_ipv6";

fn unsupported(why: &str) -> Verdict {
    Ok((Status::Unsupported, why.to_owned()))
}

/// The four bytes of a dotted IPv4 address.
fn inet(address: &str) -> Answer<[u8; 4]> {
    address
        .parse::<std::net::Ipv4Addr>()
        .map(|parsed| parsed.octets())
        .map_err(|_| Errno(libc::EINVAL))
}

/// That this process is in a network namespace it has just made for itself.
/// Only `new_network_namespace` makes one.
struct OwnNetworkNamespace(());

/// Puts this process in a network namespace of its own, owned by a user
/// namespace of its own, as a box's is: the launch acts there as that user
/// namespace's root, whoever the daemon is. A second call stays in the user
/// namespace it has. Why not, if it could not.
fn new_network_namespace() -> Result<OwnNetworkNamespace, String> {
    if sys::unshare(libc::CLONE_NEWNET | libc::CLONE_NEWUSER).is_ok() {
        return Ok(OwnNetworkNamespace(()));
    }
    match sys::unshare(libc::CLONE_NEWNET) {
        Ok(()) => Ok(OwnNetworkNamespace(())),
        Err(Errno(code)) => Err(format!("unshare: errno {code}")),
    }
}

/// Turns IPv6 off for devices made from here on, in this process's network
/// namespace only: the one setting any probe writes.
fn turn_ipv6_off_for_new_devices(_here: &OwnNetworkNamespace) -> Answer<()> {
    write_file(IPV6_OFF_FOR_NEW_DEVICES, "1")
}

/// A tap in this network namespace; its descriptor.
fn make_tap(name: &str) -> Answer<RawFd> {
    let tap = sys::open("/dev/net/tun", libc::O_RDWR)?;
    network_sys::name_tap(tap, name)?;
    Ok(tap)
}

pub fn link_up(control: RawFd, name: &str) -> Answer<()> {
    let flags = network_sys::link_flags(control, name)?;
    network_sys::set_link_flags(control, name, flags | IFF_UP)
}

fn set_address(control: RawFd, name: &str, address: &str, netmask: &str) -> Answer<()> {
    network_sys::set_device_address(control, name, inet(address)?)?;
    network_sys::set_device_netmask(control, name, inet(netmask)?)
}

/// Whether the device has an IPv6 address; `None` if the kernel has no IPv6.
fn has_inet6(name: &str) -> Answer<Option<bool>> {
    let listed = match std::fs::read_to_string("/proc/net/if_inet6") {
        Ok(listed) => listed,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(sys::number(&error)),
    };
    for line in listed.lines() {
        match line.split_whitespace().nth(5) {
            Some(device) if device == name => return Ok(Some(true)),
            Some(_) => {}
            // Not a line of this file: no answer can be read from it.
            None => return Err(Errno(libc::EIO)),
        }
    }
    Ok(Some(false))
}

fn exists(name: &str) -> bool {
    network_sys::interface_exists(name)
}

/// A truth value that may be unknown, as the first probe printed one.
fn truth_or_none(value: Option<bool>) -> &'static str {
    value.map_or("None", truth)
}

/// A21: IPv6 turned off for new devices spares those that exist.
pub fn a21_ipv6_off_for_new_devices_spares_those_that_exist() -> Verdict {
    if !Path::new("/dev/net/tun").exists() {
        return unsupported("no /dev/net/tun");
    }
    let mut with_the_write = (None, None);
    let mut without = (None, None);
    // The second pass is the control: nothing written.
    for switch in [true, false] {
        let here = match new_network_namespace() {
            Ok(here) => here,
            Err(why) => return skip(&why),
        };
        if !Path::new(IPV6_OFF_FOR_NEW_DEVICES).exists() {
            return unsupported("no IPv6 in this kernel");
        }
        if switch {
            turn_ipv6_off_for_new_devices(&here)?;
        }
        let control = sys::datagram_socket()?;
        let tap = make_tap("axtap0")?;
        set_address(control, "axtap0", "10.99.0.2", "255.255.255.0")?;
        link_up(control, "lo")?;
        link_up(control, "axtap0")?;
        sys::sleep(Duration::from_millis(300));
        let outcome = (has_inet6("axtap0")?, has_inet6("lo")?);
        if switch {
            with_the_write = outcome;
        } else {
            without = outcome;
        }
        sys::close(tap);
        sys::close(control);
    }
    let detail = format!(
        "with the write: tap has IPv6={}, loopback has IPv6={}; without: tap has IPv6={}",
        truth_or_none(with_the_write.0),
        truth_or_none(with_the_write.1),
        truth_or_none(without.0)
    );
    if without.0 != Some(true) {
        return Ok((
            Status::Unsupported,
            format!("a tap gets no IPv6 address here even with nothing written: {detail}"),
        ));
    }
    let ok = with_the_write == (Some(false), Some(true));
    Ok((Status::of(ok), detail))
}

/// A46: where a network namespace has no IPv6 setting, a new device gets no
/// IPv6 address. `UNSUPPORTED` where the setting is there, which is every
/// kernel with IPv6: A21 is the probe for those.
pub fn a46_a_namespace_with_no_ipv6_setting_gives_a_device_no_ipv6() -> Verdict {
    if !Path::new("/dev/net/tun").exists() {
        return unsupported("no /dev/net/tun");
    }
    if let Err(why) = new_network_namespace() {
        return skip(&why);
    }
    // Only a setting that is not there is the axiom's case. One that cannot
    // be looked at (a masked or read-only `/proc/sys`) is another matter,
    // and the shell fails on it.
    match std::fs::metadata(IPV6_OFF_FOR_NEW_DEVICES) {
        Ok(_) => {
            return unsupported("this kernel has IPv6: the setting is there (A21 probes it)");
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return skip(&format!("the setting could not be looked at: {error}")),
    }
    let control = sys::datagram_socket()?;
    let tap = make_tap("axtap6")?;
    set_address(control, "axtap6", "10.99.6.2", "255.255.255.0")?;
    link_up(control, "axtap6")?;
    sys::sleep(Duration::from_millis(300));
    let found = has_inet6("axtap6")?;
    sys::close(tap);
    sys::close(control);
    Ok((
        Status::of(found != Some(true)),
        format!(
            "the setting is absent; tap has IPv6={}",
            truth_or_none(found)
        ),
    ))
}

/// A22: a tap lives while any descriptor for it is open.
pub fn a22_a_tap_lives_while_any_descriptor_for_it_is_open() -> Verdict {
    if !Path::new("/dev/net/tun").exists() {
        return unsupported("no /dev/net/tun");
    }
    if let Err(why) = new_network_namespace() {
        return skip(&why);
    }
    let control = sys::datagram_socket()?;
    let tap = make_tap("axtap1")?;
    set_address(control, "axtap1", "10.99.1.2", "255.255.255.0")?;
    link_up(control, "axtap1")?;
    let (here, there) = network_sys::seqpacket_pair()?;
    // As the launch hands it to the daemon.
    sys::send_descriptor(here, b"tap", tap)?;
    let received = sys::receive_descriptor(there, 16, true)?.ok_or(Errno(libc::EIO))?;
    sys::close(tap);
    let after_the_makers_close = exists("axtap1");
    // An ARP request for the neighbour goes out through the tap.
    network_sys::send_to(control, b"x", inet("10.99.1.1")?, 9)?;
    let queued = sys::readable(received, Duration::from_secs(2))
        && !sys::read_answer(received, 4096)?.is_empty();
    sys::close(received);
    sys::sleep(Duration::from_millis(200));
    let after_the_last_close = exists("axtap1");
    let ok = after_the_makers_close && queued && !after_the_last_close;
    Ok((
        Status::of(ok),
        format!(
            "exists after its maker's close: {}; a frame waited for the other holder: {}; exists after the last close: {}",
            truth(after_the_makers_close),
            truth(queued),
            truth(after_the_last_close)
        ),
    ))
}

/// A23: a route needs its device up and addressed.
pub fn a23_a_route_needs_its_device_up_and_addressed() -> Verdict {
    if !Path::new("/dev/net/tun").exists() {
        return unsupported("no /dev/net/tun");
    }
    if let Err(why) = new_network_namespace() {
        return skip(&why);
    }
    let control = sys::datagram_socket()?;
    let tap = make_tap("axtap2")?;
    // A default route by way of 10.99.2.1 through the tap.
    let gateway = inet("10.99.2.1")?;
    let add = || sys::code(network_sys::add_default_route(control, gateway, "axtap2"));
    let born = add();
    set_address(control, "axtap2", "10.99.2.2", "255.255.255.0")?;
    let addressed_but_down = add();
    link_up(control, "axtap2")?;
    let ready = add();
    sys::close(tap);
    let ok = born != 0 && addressed_but_down != 0 && ready == 0;
    Ok((
        Status::of(ok),
        format!(
            "errno of the route: no address {born}, addressed but down {addressed_but_down}, up and addressed {ready}"
        ),
    ))
}

/// A24: a bind is cloned from a mount of the caller's own namespace.
///
/// Opens a directory, then moves into a new user and mount namespace. The
/// descriptor still names a mount of the old namespace, and the kernel
/// refuses to clone a bind from it, however it is reopened. The same path
/// opened again inside the new namespace names the same device and inode,
/// and a bind is cloned from that.
pub fn a24_a_bind_is_cloned_from_a_mount_of_the_callers_own_namespace() -> Verdict {
    if let Some(why) = crate::shared::cannot_map_its_own_uid() {
        return skip(why);
    }
    let (uid, gid) = (sys::euid(), sys::egid());
    let before = sys::open("/usr", libc::O_PATH | libc::O_DIRECTORY)?;
    let identity = network_sys::device_and_inode(before)?;
    if let Err(Errno(code)) = sys::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) {
        return skip(&format!("no user namespace: errno {code}"));
    }
    write_file("/proc/self/setgroups", "deny")?;
    write_file("/proc/self/uid_map", &format!("0 {uid} 1"))?;
    write_file("/proc/self/gid_map", &format!("0 {gid} 1"))?;
    // What the kernel answers is not read.
    let _ = sys::make_every_mount_private();
    let flags = OPEN_TREE_CLONE | AT_EMPTY_PATH | AT_RECURSIVE | OPEN_TREE_CLOEXEC;
    let from_before = sys::code(sys::open_tree(before, "", flags));
    let reopened = sys::open(
        &format!("/proc/self/fd/{before}"),
        libc::O_PATH | libc::O_DIRECTORY,
    )?;
    let from_reopened = sys::code(sys::open_tree(reopened, "", flags));
    let here = sys::open("/usr", libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW)?;
    let same = network_sys::device_and_inode(here)? == identity;
    let from_here = sys::code(sys::open_tree(here, "", flags));
    Ok((
        Status::of(same && from_here == 0 && from_before != 0 && from_reopened != 0),
        format!(
            "a clone from the old namespace's descriptor: errno {from_before}, reopened through /proc: errno {from_reopened}; the path opened here is the same object: {}, and a clone from it: errno {from_here}",
            truth(same)
        ),
    ))
}

/// In a child: moves into a new user and mount namespace, says on `ready`
/// whether it could, and waits on `go` for its id maps to be written. Ends
/// the process if it could not.
fn enter_namespaces_and_wait(ready_write: RawFd, go_read: RawFd) -> Answer<()> {
    let unshared = sys::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS).is_ok();
    sys::write_answer(ready_write, if unshared { b"y" } else { b"n" })?;
    if !unshared {
        sys::exit_now(0);
    }
    sys::read_answer(go_read, 1)?;
    Ok(())
}

/// In a child that is in a user and mount namespace of its own: builds a
/// tmpfs root holding one directory, `name`, mounts it on `/mnt`, and
/// attaches the detached mount `tree` on that directory by descriptor. The
/// error number of the attach, 0 for none.
fn attach_in_a_new_root(tree: RawFd, name: &str) -> Answer<i32> {
    // Become an id of the namespace's own: the daemon's id has none here,
    // and a process without one can create nothing.
    network_sys::setgid(0)?;
    network_sys::setuid(0)?;
    // What the kernel answers is not read.
    let _ = sys::make_every_mount_private();
    let context = sys::fsopen("tmpfs", FS_CLOEXEC)?;
    sys::fsconfig_string(context, "mode", "0755")?;
    sys::fsconfig_create(context)?;
    let root = sys::fsmount(context, FS_CLOEXEC, 0)?;
    network_sys::mkdirat(root, name, 0o755)?;
    // Onto a directory that exists; the mount shows in this namespace alone.
    sys::move_mount(root, "", libc::AT_FDCWD, "/mnt", MOVE_MOUNT_F_EMPTY_PATH)?;
    let target = sys::open(
        &format!("/mnt/{name}"),
        libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW,
    )?;
    Ok(sys::code(sys::move_mount(
        tree,
        "",
        target,
        "",
        MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH,
    )))
}

/// Ends a child with what it found, or with the error number its setup
/// failed with, written on `result_write`.
fn report_and_exit(result_write: RawFd, said: Answer<String>) -> ! {
    let said = said.unwrap_or_else(|Errno(code)| format!("setup errno {code}"));
    sys::write(result_write, said.as_bytes());
    sys::exit_now(0)
}

/// A25: a clone made outside attaches inside a less privileged namespace.
///
/// A daemon that may write a range, in a mount namespace of its own, clones
/// a bind where it stands and hands the descriptor to a child in a new user
/// and mount namespace, whose ids are that range. The child builds a tmpfs
/// root and attaches the clone inside it.
pub fn a25_a_clone_made_outside_attaches_inside_a_less_privileged_namespace() -> Verdict {
    let base = match daemon_with_a_range(RANGE_IDS) {
        Ok(base) => base,
        Err(why) => return skip(&why),
    };
    let source = sys::open("/usr", libc::O_PATH | libc::O_DIRECTORY)?;
    let flags = OPEN_TREE_CLONE | AT_EMPTY_PATH | AT_RECURSIVE | OPEN_TREE_CLOEXEC;
    let clone = match sys::open_tree(source, "", flags) {
        Ok(clone) => clone,
        Err(Errno(code)) => {
            let status = if code == libc::ENOSYS {
                Status::Unsupported
            } else {
                Status::Broken
            };
            return Ok((status, format!("open_tree: errno {code}")));
        }
    };
    let (ready_read, ready_write) = sys::pipe()?;
    let (go_read, go_write) = sys::pipe()?;
    let (result_read, result_write) = sys::pipe()?;
    let child = sys::fork()?;
    if child == 0 {
        let said = (|| -> Answer<String> {
            enter_namespaces_and_wait(ready_write, go_read)?;
            let attached = attach_in_a_new_root(clone, "usr")?;
            let seen = attached == 0 && Path::new("/mnt/usr/bin").is_dir();
            Ok(format!(
                "attach errno {attached}; the bind shows through: {}",
                truth(seen)
            ))
        })();
        report_and_exit(result_write, said);
    }
    if sys::read_answer(ready_read, 1)? != b"y" {
        sys::wait(child);
        return skip("the child could not make its namespaces");
    }
    for name in ["uid_map", "gid_map"] {
        write_file(
            &format!("/proc/{child}/{name}"),
            &format!("0 {base} {RANGE_IDS}"),
        )?;
    }
    sys::write_answer(go_write, b"x")?;
    let said = String::from_utf8_lossy(&sys::read_answer(result_read, 200)?).into_owned();
    sys::wait(child);
    if said == "attach errno 0; the bind shows through: True" {
        return Ok((
            Status::Holds,
            "a bind cloned by the daemon that wrote the range attaches, by descriptor, in a namespace whose ids are that range"
                .to_owned(),
        ));
    }
    // A kernel that refuses is one where the daemon must hand a bind over
    // another way.
    let status = if said.starts_with("attach errno") {
        Status::Unsupported
    } else {
        Status::Broken
    };
    Ok((status, said))
}

/// A directory this probe made, removed with all in it when the probe is
/// done with it. A child that ends with `exit_now` removes nothing.
struct Scratch(String);

impl Drop for Scratch {
    fn drop(&mut self) {
        // A tmpfs the probe mounted there, if it did.
        let _ = crate::mounts_sys::unmount_lazily(&format!("{}/source", self.0));
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A detached clone of the mount at `source` whose ids are mapped as the
/// user namespace maps them.
fn idmapped_clone(source: &str, user_namespace: RawFd) -> Answer<RawFd> {
    let tree = sys::open_tree(libc::AT_FDCWD, source, OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC)?;
    network_sys::idmap_mount(tree, user_namespace)?;
    Ok(tree)
}

/// A26: an idmapped clone shows the box user inside the box's namespace.
///
/// The whole way for a bind of a box with a range of ids, end to end. The
/// daemon, in a mount namespace of its own, clones a directory whose files
/// are on-disk id 0's and maps on-disk id 0 onto the box user's id. A child
/// whose ids are the range attaches the clone inside a root it built,
/// becomes the box user, reads a file only its owner may read, and makes a
/// file. Inside, the owner reads as the box user; on disk the new file is
/// id 0's. The directory is on the disk at `/var/tmp`; where the kernel
/// refuses that idmap with `EPERM`, on a tmpfs the daemon mounts, which is
/// then mounted in its own user namespace.
pub fn a26_an_idmapped_clone_shows_the_box_user_inside_the_boxs_namespace() -> Verdict {
    let base = match daemon_with_a_range(RANGE_IDS) {
        Ok(base) => base,
        Err(why) => return skip(&why),
    };
    let box_user: u32 = 1000;
    let io = |error: std::io::Error| sys::number(&error);
    let directory = Scratch(network_sys::mkdtemp("/var/tmp/tmpXXXXXX")?);
    let source = format!("{}/source", directory.0);
    std::fs::create_dir(&source).map_err(io)?;
    let file = format!("{source}/f");
    let fill = || -> Answer<u32> {
        write_file(&file, "x")?;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).map_err(io)?;
        Ok(std::fs::metadata(&file).map_err(io)?.uid())
    };
    let mut owner_on_disk = fill()?;
    let mapped = userns_with_maps(
        &format!("0 {} 1\n", base + box_user),
        FailedRead::IsItsError,
    )?;
    let mut place = "on the filesystem at /var/tmp";
    let mut cloned = idmapped_clone(&source, mapped);
    if matches!(cloned, Err(Errno(libc::EPERM))) {
        sys::mount("tmpfs", &source, Some("tmpfs"), 0)?;
        owner_on_disk = fill()?;
        place = "on a tmpfs this process mounted, the idmap of the filesystem at /var/tmp \
                 being refused with EPERM";
        cloned = idmapped_clone(&source, mapped);
    }
    sys::close(mapped);
    if owner_on_disk != 0 {
        return skip(&format!(
            "needs the files this process makes to be on-disk id 0: they are id {owner_on_disk}"
        ));
    }
    let tree = match cloned {
        Ok(tree) => tree,
        Err(Errno(code)) => {
            let lacking = [libc::EINVAL, libc::ENOSYS, libc::EOPNOTSUPP].contains(&code);
            let status = if lacking {
                Status::Unsupported
            } else {
                Status::Broken
            };
            return Ok((status, format!("the idmapped clone: errno {code}")));
        }
    };
    let (ready_read, ready_write) = sys::pipe()?;
    let (go_read, go_write) = sys::pipe()?;
    let (result_read, result_write) = sys::pipe()?;
    let child = sys::fork()?;
    if child == 0 {
        let said = (|| -> Answer<String> {
            enter_namespaces_and_wait(ready_write, go_read)?;
            let attached = attach_in_a_new_root(tree, "bound")?;
            if attached != 0 {
                return Ok(format!("attach errno {attached}"));
            }
            let owner = std::fs::metadata("/mnt/bound/f").map_err(io)?.uid();
            network_sys::setgid(box_user)?;
            network_sys::setuid(box_user)?;
            let reads = sys::code(std::fs::read("/mnt/bound/f").map_err(io));
            let writes = sys::code(std::fs::File::create("/mnt/bound/made").map_err(io));
            Ok(format!(
                "attached; owner inside {owner}; the box user reads errno {reads}, writes errno {writes}"
            ))
        })();
        report_and_exit(result_write, said);
    }
    if sys::read_answer(ready_read, 1)? != b"y" {
        sys::wait(child);
        return skip("the child could not make its namespaces");
    }
    for name in ["uid_map", "gid_map"] {
        write_file(
            &format!("/proc/{child}/{name}"),
            &format!("0 {base} {RANGE_IDS}"),
        )?;
    }
    sys::write_answer(go_write, b"x")?;
    let said = String::from_utf8_lossy(&sys::read_answer(result_read, 300)?).into_owned();
    sys::wait(child);
    let on_disk = std::fs::metadata(format!("{source}/made"))
        .ok()
        .map(|made| made.uid());
    let detail = format!(
        "{place}: {said}; on disk the new file's owner is {}",
        on_disk.map_or_else(|| "None".to_owned(), |owner| owner.to_string())
    );
    let expected =
        format!("attached; owner inside {box_user}; the box user reads errno 0, writes errno 0");
    if said == expected && on_disk == Some(0) {
        return Ok((Status::Holds, detail));
    }
    let status = if said.starts_with("attach errno") {
        Status::Unsupported
    } else {
        Status::Broken
    };
    Ok((status, detail))
}
