# The axioms of the box launch kernel

A proof says "if the world is as I assume, the code is right". This file is the
list of what `crates/boxplan` assumes about the world: facts about Linux that
no proof here can check. Each has an id, the place it comes from, what rests on
it, and the probe that checks it on a real kernel. Two facts about Rust are
listed last, each marked as not assumed: the proofs do not rest on them.

The rule: **a fact the kernel or the model relies on, and does not prove, is
written here and probed, or it is not relied on.** A proof that needs a new
assumption adds a row and a probe in the same change.

The program in `crates/boxplan-probe` checks every kernel axiom on the running
kernel and prints one line each: `HOLDS`, `BROKEN`, `UNSUPPORTED` (the kernel
or filesystem lacks the feature), `SKIP` or `NORESULT` (the probe did not
answer in time, or ended without an answer; the run then fails, as it does
for `BROKEN`). It changes no system setting (A21
writes one setting of a network namespace it made for itself). Run it with
`cargo run -p boxplan-probe`. Each probe reads the setting it needs (the
capabilities held, the extents of the caller's own id maps, whether
`setgroups` is allowed) and prints `SKIP` with that setting where it is
absent; root of the first user namespace with every capability runs the full
set. `boxplan-probe list` prints the ids a full run has a line for. "Where the probe has run" below
says on which kernels each axiom has been seen to hold. No CI lane runs the
probe: it is run by hand on a new kernel, so an axiom that kernel breaks is
found there and not by a proof.

## Kernel axioms

"The shell" in the rows below is the launcher that carries out the kernel's
plans, the crate `boxlaunch`. It is a separate crate and not part of this
one; where a row names one of its files or functions (`src/binds.rs`,
`src/root.rs`, `join.rs`, `arm_and_look`, `Streams`), that is where the
launcher relies on the row.

| Id | The kernel does this | Source | What rests on it |
|---|---|---|---|
| A1 | A change of the effective or filesystem uid or gid clears the caller's parent-death signal. What an exec does to the signal is A47. | `kernel/cred.c`, `commit_creds` | `creds::apply` (`SetGid`, `SetUid` clear the signal); theorem C3; the model's id switch |
| A2 | Leaving uid 0 for another uid, without keep-caps, clears the permitted and effective capability sets. | `security/commoncap.c`, `cap_emulate_setxuid` | `creds::apply` (`SetUid` clears capabilities, so no later step that needs one is accepted). For a range whose box user is id 0 inside, the switch leaves uid 0 for uid 0 and this axiom does not apply. So no exec rests on it: `ClearCapabilitySets` is the step that clears the sets, for every box, and an exec is accepted only after it (theorem C2) |
| A3 | After the uid switch the gid can no longer be changed. | `kernel/sys.c`, `setresgid` needs `CAP_SETGID` | `Violation::UidBeforeGid`; the order `SetGid` then `SetUid` |
| A4 | Dropping from the bounding set and clearing groups each need a capability. | `kernel/sys.c`, `security/commoncap.c` | `Violation::NeedsCapability`; the drop runs before the sets are cleared |
| A5 | Installing a filter needs `no_new_privs` or `CAP_SYS_ADMIN`. | `kernel/seccomp.c` | `Violation::SeccompWithoutNoNewPrivs`; `NoNewPrivs` is the first step |
| A6 | Any process may disarm its own parent-death signal. | `kernel/sys.c`, `PR_SET_PDEATHSIG` | the model's `boxDisarmsItsSignal`; the design keeps the tie to the daemon in a supervisor |
| A7 | Access to a non-namespaced setting under `/proc/sys` is decided by the caller's kernel uid, its kernel groups and the file's mode bits, with no capability check: the owner bits for kernel uid 0, the group bits for a member of kernel gid 0, the other bits for anyone else. | `fs/proc/proc_sysctl.c`, `test_perm` | theorem I1 for uid and gid: no box id is kernel 0; and theorem C6, which states the supplementary groups a self-mapped box holds (A38) |
| A8 | Whoever made a new user namespace may write one line that maps an id of it onto their own id: the uid map always, the gid map only once `setgroups` is denied there. A line onto uid 0 of the writer's namespace also needs what A52 says. Any other map needs `CAP_SETUID` (for uids) and `CAP_SETGID` (for gids) in the writer's own user namespace, and the ids each line maps onto must lie inside one extent of the writer's own map. The writer's uid decides neither: uid 0 without the two capabilities is refused a range, and another uid holding them writes one. A map holds at most 340 lines. | `kernel/user_namespace.c`, `new_idmap_permitted`, `map_write` | `ids::Authority` and theorem I5; `ids::Identity::SelfMapped` (the one line) and `ids::Identity::Range` |
| A9 | An idmapped mount shows the on-disk id its map names as the mapped kernel id. It needs filesystem support, and `CAP_SYS_ADMIN` in the user namespace that owns the filesystem: a daemon in a user namespace of its own, holding the capability there, idmaps a filesystem mounted in that namespace and is refused (`EPERM`) one mounted outside it. | `fs/namespace.c`, `mount_setattr`; per filesystem `FS_ALLOW_IDMAP` | `IdPlan::mount_uid_map`; theorem I4; `mounts` M5 |
| A10 | A close-on-exec pipe's reader sees end-of-file on exec and on death alike; a write with no reader fails with `EPIPE`. | `fs/pipe.c` | `status::observe` (`Closed`); the model's `startedMeansExeced` violation; a launch that learns its daemon died |
| A11 | Killing the first process of a pid namespace kills every process in it. | `kernel/pid_namespace.c`, `zap_pid_ns_processes` | how the supervisor ends a box: one signal to the box's first process; and a program's death is its box's death |
| A12 | `cgroup.kill` kills every process in the cgroup, whatever its credentials. | `kernel/cgroup/cgroup.c` | the model's `daemonEndsBox`; teardown |
| A13 | `openat2` keeps a lookup inside its root: with `RESOLVE_NO_SYMLINKS` a link is refused, with `RESOLVE_IN_ROOT` an absolute link resolves against the root, with `RESOLVE_BENEATH` a climb out is refused. | `fs/namei.c`, `nd_jump_root`, `handle_dots` | the shell's resolve stage: a link planted in a box-writable tree cannot redirect a mount source or target |
| A14 | A mount can be attached, by file descriptor, inside a tmpfs that is itself attached nowhere. Where the kernel refuses, attaching the root first works. | `fs/namespace.c`, `do_move_mount` | the shell's mount stage: the box root is built with no path a privileged process resolves. `UNSUPPORTED` selects the staging-directory order |
| A15 | A parent-death signal armed after the parent died never fires. | `kernel/sys.c`, `kernel/exit.c` | why the launch looks at its supervisor's pipe after each arming (A19); the model's `childArms` and the mutant `launchMutNoLook` |
| A16 | In a mount namespace owned by a new user namespace, a mount inherited from the parent cannot be removed. | `fs/namespace.c`, `copy_mnt_ns`, `lock_mnt_tree` | the box cannot uncover what the launcher mounted over, such as the masks on `/proc` |
| A17 | Opening `/proc/self/fd/N` (so `/dev/stdout`, `/dev/stderr`) is a new open of the file behind the descriptor, checked against that file's owner and mode. A pipe made by another kernel uid is refused; `fchown` on the descriptor gives it over. | `fs/proc/fd.c`, `proc_fd_link`; `fs/pipe.c` (a pipe's inode has an owner) | a daemon gives a stream it made for a box with a range of ids to the box user before the launch (the shell's `Streams`); `fds` D6 says whose streams a program has |
| A18 | A parent-death signal set to `SIGKILL` ends the first process of a pid namespace when its parent, outside that namespace, dies. | `kernel/exit.c`, `reparent_leader`; `kernel/signal.c`, `send_signal_locked` (a signal from an ancestor namespace is forced) | the launch process's own tie to its supervisor; the model's `supervisorDies` where the supervisor is outside |
| A19 | The first process of a pid namespace reads its parent's pid as 0 whether that parent is alive or dead. A pipe whose write end only the parent holds shows the death. | `kernel/sys.c`, `getppid`; `fs/pipe.c` | the look after each arming: without it a supervisor killed between the id switch and the re-arm leaves an orphan |
| A20 | A process outside a pid namespace has no pid inside it: a procfs mounted inside lists only the namespace's own processes, and `kill(-1)` from inside reaches nothing outside, the same kernel uid included. | `kernel/pid_namespace.c`; `kernel/signal.c`, `kill_something_info`; `fs/proc/root.c` | the supervisor sits outside the box's pid namespace, as the architecture requires, and the box can neither see nor signal it |
| A21 | Writing 1 to a network namespace's `net.ipv6.conf.default.disable_ipv6` keeps every device made afterwards free of IPv6 addresses and leaves the devices that exist alone: loopback still gets `::1`. | `net/ipv6/addrconf.c`, `addrconf_sysctl_disable`, `ipv6_add_dev` (a new device copies `default`) | `net::apply`: a tap carries no IPv6 only if it was made after the write (N2); why the write is `default` and comes first |
| A22 | A tap lives while any descriptor for it is open: it outlives its maker's descriptor when another, passed over a socket, is held; frames sent meanwhile wait for that holder; it is gone when the last is closed. | `drivers/net/tun.c`, `tun_chr_close`, `__tun_detach` (a non-persistent device is unregistered with its last queue) | `net::apply`: the launch may close its descriptor only after the hand-over (N4); the daemon then holds the only way out |
| A23 | A route by way of a gateway is refused while its device has no address or is down. | `net/ipv4/fib_semantics.c`, `fib_check_nh` | `net::apply`: `RouteBeforeLinkUp`; the route is the last step that touches the tap |
| A24 | A bind is cloned only from a mount of the caller's own mount namespace: a descriptor opened before the namespace was made is refused, however it is reopened. The same path opened again inside the namespace names the same device and inode, and clones. | `fs/namespace.c`, `__do_loopback`, `check_mnt` | the shell's mount stage for a self-mapped box: the launch opens each source's path again, following no link, and goes on only for the device and inode the daemon opened |
| A25 | A bind cloned where it stands by a daemon that gave a box a range of ids (A8), from a mount of the daemon's own mount namespace, can be attached, by descriptor, inside a mount namespace owned by the box's user namespace. | `fs/namespace.c`, `do_move_mount` | the shell's mount stage for a box with a range of ids: the daemon clones each source, idmapped where the plan says, and sends the descriptor to the launch, which attaches it (D5; `boxlaunch`, `src/binds.rs`). `UNSUPPORTED` means that hand-over needs another way |
| A26 | An idmapped bind cloned by the daemon of a box with a range of ids, with the daemon's own id on disk mapped onto the box user's kernel id, attaches inside the box's namespaces; there the daemon's files read as the box user's, who can use them as their owner, and what the box user makes is the daemon's on disk. The map translates ownership and no more, and the mode of a file is what the kernel's own rules give it: a set-user-id bit the box user sets on a file of its own is kept, a file made below a set-group-id directory takes that directory's group, and who may set a set-group-id bit is decided as it is without the map. | `fs/namespace.c`, `do_idmap_mount`; `fs/mnt_idmapping.c` | I4 end to end, and the shell's mount stage for a box with a range of ids: an idmapped bind the daemon clones and sends (`boxlaunch`, `src/binds.rs`). Needs the filesystem's support, as A9. The probe runs as id 0. No theorem speaks of the mode of a file a box leaves in a writable bind: that its source lies where only the daemon's user can reach it is asked of the caller, and not checked |
| A27 | A signal that is ignored stays ignored across an exec, and a blocked signal stays blocked: a program is born with both as its parent left them. Reset before the exec, neither survives. | `fs/exec.c`, `flush_signal_handlers` (handlers are reset, `SIG_IGN` is kept); `kernel/signal.c` (the mask is the task's) | `creds::apply` (`ResetSignals`); theorem C4: a daemon that ignores `SIGPIPE` does not hand that to a box |
| A28 | `close_range` with `CLOSE_RANGE_CLOEXEC` marks every descriptor in a range close-on-exec in one call, without closing it: each stays usable until the exec and is gone after it. | `fs/file.c`, `__close_range`, `__range_cloexec` (Linux 5.11) | `creds::apply` (`MarkDescriptors`); theorems C4 and D4: the program holds no descriptor it was not given, whatever was open and wherever it came from |
| A29 | The first process of a new pid namespace is not a process-group leader, so it can start a session of its own. | `kernel/sys.c`, `ksys_setsid` | `creds::apply` (`NewSession`); the launch leaves its daemon's session and has no controlling terminal |
| A30 | Joining a new session keyring needs no privilege, replaces the one the process was born with, and the new keyring belongs to the id that made it: one made before an id switch is still the old id's afterwards. | `security/keys/process_keys.c`, `join_session_keyring`; `security/keys/keyring.c` | `creds::apply` (`NewKeyring` counts only when made as the box user); theorem C4 |
| A31 | A hard resource limit can be lowered without a privilege and not raised again; the root of a user namespace cannot raise one either, because the kernel asks for the capability in the first namespace. | `kernel/sys.c`, `do_prlimit` (`capable(CAP_SYS_RESOURCE)`) | `creds::apply` (`SetLimits` needs no capability and comes at any time before the filter); a box's limits are at or below its daemon's, and a daemon that holds the capability and wants more raises them itself, from outside |
| A32 | A terminal lives while any descriptor of its master is open, one passed over a socket included. When the last one closes the terminal hangs up: a read at its slave ends at once. A master whose slave is closed reads what is left and then fails with `EIO`. | `drivers/tty/pty.c`, `pty_close`; `drivers/tty/tty_io.c`, `__tty_hangup` | `fds` D7: once sent, the master is the daemon's alone, so the daemon's close is the terminal's hang-up and no other; `duty` G1: the daemon holds it before the gate opens. The shell reads a box's last output from the master after the box has ended |
| A33 | A process cloned with `CLONE_INTO_CGROUP` is in that cgroup from its first instruction, and so is every process it makes; the caller stays where it was. Inside a cgroup delegated to the caller it needs no privilege. | `kernel/cgroup/cgroup.c`, `cgroup_css_set_fork`, `cgroup_post_fork` | the shell clones the supervisor into the box's leaf, so the launch and the program are born there and no process of a box is ever outside it. With A12, ending the leaf ends the box, whatever its program did to its signals or its parent |
| A34 | One `setns` on the descriptor of a process enters every namespace named or none. To enter a namespace the caller needs the capability over the user namespace that owns it, and over the user namespace it will be in after the call: the one named, when one is. So the maker of a box's user namespace, with no privilege of its own, enters every namespace that user namespace owns when it names the user namespace in the same call, and is refused a namespace it holds no capability over, the one it is in included. The pid namespace named becomes that of the caller's next children; the caller stays in its own. | `kernel/nsproxy.c`, `validate_nsset`, `commit_nsset`; `kernel/user_namespace.c`, `userns_install`; `net/core/net_namespace.c`, `netns_install`; `kernel/pid_namespace.c`, `pidns_install` (a process descriptor since Linux 5.8) | the shell's joiner (`join.rs`): the supervisor of a command enters a running box in one call, so a command is never half inside a box; it names only the namespaces that are the box's own, because a box on the host's network is in a network namespace a daemon without privilege has no capability over; and it stays outside the box's pid namespace, so with A18 to A20 no process of ours is in a box |
| A35 | An end of a stream socket pair reads end-of-file once the other end's last descriptor is closed, on an exec (for a close-on-exec end) and on its holders' death alike. What that end sent before is read first, without waiting. A send to an end nobody holds fails with `EPIPE`, and with `MSG_NOSIGNAL` raises no signal. | `net/unix/af_unix.c`, `unix_release`, `unix_stream_read_generic`, `unix_stream_sendmsg` | the control channel and the lifeline, which are socket pairs: a launch that learns its daemon died, a supervisor that ends its box when the daemon's end closes, and the daemon's read, once it has reaped the supervisor, of the supervisor's record of how the box's first process ended |
| A36 | `rt_sigaction` itself sets the action of every signal but `SIGKILL` and `SIGSTOP` to ignore or to the default, the three a C library keeps for its threads included, and once it has no handler is left; for those two it is refused (`EINVAL`). A signal that is ignored and not blocked is dropped when it is sent: the process does not end, does not stop and has nothing pending, whether the signal's default would have ended it or stopped it, or it is a real-time signal. A child is born with its parent's actions. A process that ignores `SIGCHLD` is not told how its child ended: the kernel reaps the child and the wait fails with `ECHILD`; under the default action the wait reads the child's status. `SIGKILL` ends a process that ignores every signal it can. | `kernel/signal.c`, `do_sigaction`, `sig_ignored` under `prepare_signal`, `do_notify_parent`; `kernel/fork.c`, `copy_sighand` | a supervisor, which is a copy of the daemon and starts with the daemon's handlers: its first act ignores every signal that asks, tells or times and leaves `SIGCHLD` and the faults their default, so it runs none of the daemon's code and ends only when its lifeline closes, when the box's first process ends, or when it is killed; and the launch, born with those actions, whose own first act gives every signal its default again, so that a command waiting at its gate ends when it is told to (A27 is why the program would otherwise be born ignoring them) |
| A37 | A terminal's slave made outside a new user and mount namespace, by a process of the namespace's maker, is reached inside it by the slave's path: opened again there, following no link, it names the same device and inode, and a bind cloned from it (A24) attaches at a file of a tmpfs made there. The new name then shows the slave's device, inode and device number, and opened, it is that terminal: what is written there is read at the master. | `fs/namespace.c`, `__do_loopback`, `do_move_mount`; `fs/devpts/inode.c`; `drivers/tty/pty.c` | the shell's console (M7): a box given a terminal the daemon made, whose own terminal filesystem does not show it, has that terminal bound at `/dev/console` in its device directory, opened again by its path in the launch's namespace and checked to be the daemon's descriptor's device and inode, as the device directory's other files are. So `ttyname` finds the box's terminal under that name, and a program can open it there |
| A38 | In a user namespace with one map line and `setgroups` denied, which is all a process without `CAP_SETUID` and `CAP_SETGID` may write (A8), `setgroups` is refused (`EPERM`) for good; each supplementary group the process was born with that the map does not name shows as the overflow gid and remains a group of the process for permission checks. | `kernel/user_namespace.c`, `proc_setgroups_write` and `new_idmap_permitted`; `kernel/groups.c`, `may_setgroups`; `fs/namei.c`, `acl_permission_check` reads `in_group_p` | `creds::Groups::DaemonsHeld` and `Violation::SetgroupsDenied`; theorem C6: a self-mapped box holds its daemon's groups |
| A39 | In a user namespace made where `setgroups` is allowed, whose maps hold a range and were written without denying it, the namespace's root, switched to id 0 inside, clears the supplementary groups it was born with and holds none afterwards. A denial is inherited: in a namespace made below one that denies `setgroups` the clearing is refused (`EPERM`) for good, though a range can be written there. | `kernel/groups.c`, `may_setgroups` (`ns_capable(CAP_SETGID)` and `userns_may_setgroups`); `kernel/user_namespace.c`, `create_user_ns` (the denial is copied from the parent) | `ids::Authority::groups_may_be_cleared` and theorem I5; `creds::apply` (`ClearGroups` from `Groups::Inherited`); theorem C1 for a box with an id range; theorem C6's first half |
| A40 | A process that makes a user namespace holds every capability in it, and so does a process that becomes id 0 in a namespace whose maps hold a range (A8), and every process that one forks. Where AppArmor restricts unprivileged user namespaces for an unconfined process (`kernel.apparmor_restrict_unprivileged_userns=1`, Ubuntu 23.10 and later), the maker holds none: the probe reports that as `UNSUPPORTED`, and a self-mapped launch is refused there at its first privileged step. | `kernel/user_namespace.c`, `create_user_ns` (`set_cred_user_ns` gives the full sets); `security/commoncap.c`, `cap_emulate_setxuid`; `security/apparmor`, `userns_create` mediation | `creds::CredState::initial` (`capabilities` at the start for both identities); every step that needs one before the sets are cleared |
| A41 | A new process is born with no parent-death signal, whatever its parent armed, and arms its own without privilege. | `kernel/fork.c`, `copy_process` (`p->pdeath_signal = 0`); `kernel/sys.c`, `PR_SET_PDEATHSIG` | `creds::CredState::initial` (`parent_death_signal` at the start holds only because the launch arms it first: the shell's `arm_and_look`, before any stage); theorem C3 |
| A42 | A process cloned without `CLONE_FILES` is born with a copy of its parent's descriptor table: it holds what the parent held, and a close in it closes nothing of the parent's. | `kernel/fork.c`, `copy_files` and `dup_fd` | `fds::FdState::initial` and the clones of the supervisor and the launch (D1, D2); the shell never passes `CLONE_FILES` |
| A43 | A new network namespace holds a loopback device, and it is down. | `net/core/net_namespace.c`, `setup_net`; `drivers/net/loopback.c`, `loopback_net_init` (registered, not opened) | `net::NetState::initial` (`loopback_up` false); the plan's step that brings it up; theorem N2 |
| A44 | A `/proc/self/fd/<n>` link, read by the process holding the descriptor, names a path with no link component: a file opened through a link to its directory, or through a link to itself, is named by where it is. | `fs/proc/fd.c`, `proc_fd_link`; `fs/d_path.c`, `d_path` (the name is built from the file's own directory entries) | the shell's mount stage for a self-mapped box and its console: the path a bind's source or the terminal is opened by again, following no link (A24, A37), is read from the daemon's descriptor, so a link on the way the daemon took is not what refuses it |
| A45 | `move_mount` accepts as its target a descriptor opened on a link with `O_PATH \| O_NOFOLLOW`: the descriptor is the link itself, and a file's clone attaches there. | `fs/namespace.c`, `do_move_mount` (a directory goes on a directory and anything else on anything else; nothing more is asked of the target's type) | the shell's mount stage: the kernel does not refuse a link as a file's target, so the launcher does: it reads the target's type from the descriptor and refuses a file target that is not a regular file (`boxlaunch`, `src/root.rs`, `file_at`) |
| A46 | In a network namespace where `/proc/sys/net/ipv6/conf/default/disable_ipv6` does not exist and the IPv6 module cannot be loaded afterwards, the kernel has no IPv6: no device made there gets an IPv6 address. Not covered: a kernel that has IPv6 as a module (possible up to v7.0) and has not loaded it yet. When the module loads later, the devices that already exist get addresses. | `net/ipv6/af_inet6.c` (the sysctl tree is registered with the protocol); `net/ipv6/addrconf.c` (a late load replays the devices that exist) | the shell's `DisableIpv6ForNewDevices` counts as done when the setting is absent (N2), on the kernels this row covers |
| A47 | An exec by a caller whose real and effective ids are the same, and that changes no credential, keeps the caller's parent-death signal. An exec clears it when it changes the effective uid or gid (a set-id file), when it leaves the process with a permitted capability it did not hold (a file with capabilities, or uid 0 of a user namespace given its bounding set back, A49), and when the file's capabilities are marked effective and the caller's uid is not 0 in its user namespace: this last also where `no_new_privs` withholds the capability. Under `no_new_privs` a set-id file changes no id and uid 0 gains nothing, so neither clears it, and a file whose capability is permitted only does not either. | `fs/exec.c`, `begin_new_exec` (`bprm->secureexec`); `security/commoncap.c`, `cap_bprm_creds_from_file`; `kernel/cred.c`, `commit_creds` | theorem C3 says the signal is armed at the exec, and the plan has no step after it: that the program still holds the signal is this row, for a program file with no effective capability. A box whose program file has one starts without the signal; its end then rests on A11 and A12 |
| A48 | For a mount copied into a mount namespace that is owned by a user namespace below the mount's own, the read-only, nosuid, nodev and noexec flags cannot be cleared and its atime flag cannot be changed, by `mount` or by `mount_setattr` (`EPERM`), whatever capability the caller holds there. A remount that names the same flags is accepted, and a mount made in that namespace is not held this way. | `fs/namespace.c`, `copy_mnt_ns` and `lock_mnt_tree`, `can_change_locked_flags` (asked by `do_reconfigure_mnt`, `do_remount` and `mount_setattr_prepare`) | `mounts::MountKind::Bind` (`read_only`) and `MountKind::Cgroup`: box code that makes a user and mount namespace of its own holds every capability there (A40) and still cannot write through a read-only bind or lift nosuid and nodev from what the launch mounted. With A16, which keeps it from removing them |
| A49 | At an exec a process whose uid is 0 in its user namespace is given its bounding set as its permitted and effective sets, whatever it held, unless `SECBIT_NOROOT` is set; and a file with capabilities gives them to another uid. Under `no_new_privs` an exec leaves a process with no permitted capability it did not hold: emptied sets stay empty, for uid 0 and for a file with capabilities alike. A uid that is not 0, with an empty ambient set, that execs a file without capabilities ends with none, whatever it held. | `security/commoncap.c`, `handle_privileged_root`, `bprm_caps_from_vfs_caps`, `cap_bprm_creds_from_file` (under `LSM_UNSAFE_NO_NEW_PRIVS` the new permitted set is cut to the old) | `creds::CredState::fully_dropped` (`no_new_privs` and `sets_cleared`: "no capability, nothing that could grant one back") and theorem C2: the program of a box holds no capability, a box whose user is id 0 inside included (A2 does not clear its sets, `ClearCapabilitySets` does, and this row keeps them clear across the exec) |
| A50 | Where Yama is built in and `kernel.yama.ptrace_scope` is 1 or more, a process attaches with ptrace only to its own descendants, unless the target named it as its tracer or it holds `CAP_SYS_PTRACE` in the target's user namespace; at 2 only the capability allows an attach, at 3 nothing does. At 0, or without Yama, Yama refuses nothing and the kernel's other checks decide: the target's ids are all the caller's, it is dumpable, and it is in the caller's own user namespace with a permitted set that lies within the caller's. `CAP_SYS_PTRACE` stands in for each: over the target's user namespace for the first and the third, over the one its program was started in for the second. The setting is the machine's, and below 3 it can be changed while the machine runs. | `security/yama/yama_lsm.c`, `yama_ptrace_access_check`, `task_is_descendant`; `kernel/ptrace.c`, `__ptrace_may_access`; `security/commoncap.c`, `cap_ptrace_access_check` | a command joined to a running self-mapped box (the shell's joiner, A34): from `ClearCapabilitySets` to `Exec` the launch has the box's kernel uid and an empty permitted set, and its parent is its supervisor outside the box, so no process of the box is its ancestor and none attaches. In that span the launch is not dumpable either (A53, C7), and the kernel's own check refuses the attach whatever Yama's setting: Yama is a second bar. C2 and C5 of a joined launch rest on it. Yama has no part in what a process of the box opens of the launch through `/proc`: that is A53's. The probe reads the setting and tries no attach: `UNSUPPORTED` where the file is absent or reads 0 |
| A51 | `/proc/sys/kernel/ostype` belongs to kernel uid 0 and kernel gid 0, and `stat` shows its owner in the caller's own ids: the id of the caller's user namespace that maps onto kernel uid 0, whatever its number there, and the overflow uid (`kernel.overflowuid`, 65534) where none does; the gid the same way, from the gid map alone. The caller's own uid, its capabilities and the text of its own map do not decide it: a namespace made below one mapped `0 1000 1` reads its own map as `0 0 1`. | `fs/proc/proc_sysctl.c`, `proc_sys_make_inode` (`GLOBAL_ROOT_UID`, `GLOBAL_ROOT_GID`); `fs/stat.c`, `cp_new_stat` (`from_kuid_munged` into the caller's namespace) | `ids::Authority::kernel_root_uid` and `kernel_root_gid`, which the shell reads this way once at daemon start; theorem I1. An owner that reads as the overflow id does not tell a namespace with no such id from one whose id 65534 is the kernel's, and the shell takes it as naming that id |
| A52 | A uid map with a line onto id 0 of the writer's own user namespace needs `CAP_SETFCAP` there, beside what A8 asks: held by the writer when it writes the map of a child's namespace, or held when it made the namespace for the one line it writes itself. Without it the write is refused (`EPERM`), the one line onto the writer's own id included. A gid map onto gid 0 needs nothing beyond A8. | `kernel/user_namespace.c`, `verify_root_map` (asked first in `new_idmap_permitted`), `create_user_ns` (`parent_could_setfcap`) | `ids::Authority::may_set_file_capabilities` and theorem I6: an `ids::Identity::SelfMapped` for a daemon whose own uid is 0 has its one line onto that uid, and is planned only where the daemon holds `CAP_SETFCAP`. A range never maps the daemon's id 0 (I1) |
| A53 | A process searches another's `/proc/<pid>/fd` where the directory's owner and mode allow it: the directory is the target's own while the target is dumpable, and id 0's once it is not. It reaches a descriptor named there only where the kernel's read check of the target passes (`PTRACE_MODE_READ_FSCREDS`): the target's ids are all the caller's, the target is dumpable, and it is in the caller's own user namespace with a permitted set that the caller's effective set holds; `CAP_SYS_PTRACE` stands in for each, as in A50. The open that follows is of the file itself, and the file's own owner and mode decide it as they decide any open. So a caller with the target's ids, in its user namespace, whose effective set holds the target's permitted set, opens one that its ids may open while the target is dumpable, and is refused (`EACCES`) once it is not. `PR_SET_DUMPABLE` 0 makes a process not dumpable until its next exec; a change of its effective uid or gid sets the flag to `fs.suid_dumpable`, which may be 1. | `fs/proc/fd.c`, `proc_fd_permission`; `fs/proc/base.c`, `proc_fd_access_allowed`, `task_dump_owner`; `kernel/ptrace.c`, `__ptrace_may_access`; `security/commoncap.c`, `cap_ptrace_access_check`; `kernel/cred.c`, `commit_creds` | `creds::DropStep::ClearDumpable` and theorem C7: a command joined to a running self-mapped box has the box's kernel uid, and from `ClearCapabilitySets` to `Exec` no capability a process of the box lacks, so the step that clears the flag comes before, and after the last change of id. Its status pipe and lifeline are then not opened by a process of the box. The probe opens a pipe of a process of its own id and capability sets, and tries no attach |
| A54 | The exclusive lock `flock` gives on a file belongs to one open of the file at a time. Another open that asks for it without waiting is refused (`EWOULDBLOCK`) for as long as a descriptor of the holding open is left, in any process; the lock is gone when the last of them is closed, the death of the process that held it included. | `fs/locks.c`, `flock_lock_inode`, `flock_locks_conflict`, `locks_remove_flock`; `fs/file_table.c`, `__fput` | the shell's slots (`sandbox::config::take_id_slot`): a root process holds a slot's file locked for as long as a box of its own has the slot's range, and gives `ids::free_slot` every slot it finds locked as taken, so two root processes of one host give no two live boxes one range. A box's supervisor keeps the open it was born with and no launch keeps a descriptor of it (`fds`, theorem D8), and a supervisor whose daemon is gone leaves only when the box's first process has ended, so a slot stays locked while a process of its box can run, its holder dead or not, and is free again when both are gone (`boxlaunch`'s `a_slots_lock_is_the_supervisors_for_as_long_as_the_box_runs`, `sandbox`'s `a_killed_root_processes_slot_stays_locked_while_its_box_runs`) |

## The starting states

A model's starting state is a claim about the world: each field set there is relied on and not proved. Every
field below is established by the kernel (an axiom, with a probe), by the shell (a step it takes before the
kernel's first decision, with a test), or is the conservative value, which the plan does not rely on.

| Start | Field | Value | Established by |
|---|---|---|---|
| `creds::CredState::initial`, both | `capabilities` | held | the kernel: A40 (`UNSUPPORTED` under AppArmor's restriction, where a self-mapped launch is refused) |
| `creds::CredState::initial`, both | `parent_death_signal` | armed | the shell: the launch's first act, `arm_and_look`, after the kernel gave it none (A41); no id changes before the drop |
| `creds::CredState::initial`, range | `uid_is_box`, `gid_is_box` | not the box's | the shell: the supervisor becomes the namespace's id 0 before the launch is made. The field says the id switch has not been made yet; a range may name id 0 inside as the box's user, and the plan switches all the same |
| `creds::CredState::initial`, range | `groups` | `Inherited` | the kernel: A39 (the daemon's groups, which the launch clears; a range is planned only where it can, I5) |
| `creds::CredState::initial`, self-mapped | `uid_is_box`, `gid_is_box` | the box's | the kernel: the map's one line (A8 for its writer) |
| `creds::CredState::initial`, self-mapped | `groups` | `DaemonsHeld` | the kernel: A38; the residual of C6 |
| `creds::CredState::initial`, both | everything else (`no_new_privs`, `seccomp`, limits, mask, signals, session, keyring, directory, descriptors) | not done | conservative: each is the daemon's until a step does it |
| `fds::FdState::initial` | the daemon's descriptors | in the supervisor and the launch | the kernel: A42 (a copy, never a shared table) |
| `net::NetState::initial`, own namespace | `loopback_up` | down | the kernel: A43 |
| `net::NetState::initial`, own namespace | `ipv6_off_for_new_devices` | not off | conservative: the plan turns it off where it must and relies on nothing before that (A21) |

## Where the probe has run

Each cell is what the probe printed as root in a VM on that kernel: `H` for
`HOLDS`, `U` for `UNSUPPORTED`, and `-` where that axiom's probe has not been
run on that kernel. The first eight columns are a VM of a distro: 5.15 Ubuntu
22.04, 6.1 Debian 12, 6.8 Ubuntu 24.04, 6.12 Debian 13, 6.19 Fedora 44, 7.0
Ubuntu 26.04, 7.2 Arch, 7.3 Ubuntu 26.10. The last two are kernels 6.18.67
and 7.3.8 in a VM of their own. Last run: 2026-12-10 for the distros,
2026-12-12 for the last two, and there 2026-12-14 for A53 and 2026-12-15 for
A54.

| Axioms | 5.15 | 6.1 | 6.8 | 6.12 | 6.19 | 7.0 | 7.2 | 7.3 | 6.18.67 | 7.3.8 |
|---|---|---|---|---|---|---|---|---|---|---|
| A1 to A8, A10 to A13, A15 to A36 | H | H | H | H | H | H | H | H | H | H |
| A9, a source on disk (ext4, btrfs) | H | H | H | H | H | H | H | H | H | H |
| A9, a source on tmpfs | U | U | H | H | H | H | H | H | H | H |
| A14 | U | U | U | U | H | H | H | H | H | H |
| A37, A40 to A43 | H | H | H | H | H | - | H | - | H | H |
| A38, A39 | H | H | H | H | H | - | H | H | H | H |
| A44, A45 | - | - | - | - | - | - | - | - | H | H |
| A46 | - | - | - | - | - | - | - | - | U | U |
| A47 to A54 | - | - | - | - | - | - | - | - | H | H |

A46 has not been seen to hold: it is about a kernel without IPv6. Its probe
prints `UNSUPPORTED` on 6.18.67 and 7.3.8, kernels with IPv6.

As an ordinary user the probe has run on fewer kernels:

- 7.3: A18 to A24, A27 to A31 and A34 to A36 hold; A33 holds inside a cgroup
  delegated to the user; A38 holds, through a device only one of the user's
  supplementary groups may open.
- 6.18.67 and 7.3.8: in each setting of the table below.
- 6.12, inside a box: A21 to A23 are `UNSUPPORTED` there for want of a tap
  device, and A5 is skipped because a box's processes start with
  `no_new_privs` set.

On 6.18.67 and 7.3.8 the probe has run in each setting of the table below.
No setting printed `BROKEN`, the two kernels printed the same status for
every axiom, and A46 is `UNSUPPORTED` in each. A53 and A54 are later than
those runs: each has run on both as root and as an ordinary user, and holds
in each. What a setting cannot ask, it skips:

| The probe runs as | Skipped |
|---|---|
| root of the first user namespace, every capability | nothing |
| the same without `CAP_SETUID` and `CAP_SETGID` | A1 to A3, A9, A25, A26, A38, A39, A52 |
| the same without `CAP_SETFCAP` | A16, A24, A34, A37, A40, A45, A47 to A49, A51, A52 |
| an ordinary user, no capability | A1 to A3, A9, A12, A25, A26, A33, A38, A39, A52 |
| an ordinary user holding `CAP_SETUID` and `CAP_SETGID` | A2, A3, A9, A12, A25, A26, A33, A52 |
| id 0 of a namespace with a range of ids, in one extent and in two | A9 on disk, A12, A33 |
| the same, below a namespace that denies `setgroups` | A9 on disk, A12, A33, A38 |
| id 0 of a namespace with one id | A1 to A3, A9, A12, A25, A26, A33, A38, A39 |

A probe that is not skipped may ask a narrower form of its row, as A8 asks
only the one line of a writer without the capabilities; its line says what
was asked. A12 and A33 are skipped where the probe has no cgroup it may make
a group in.

The three network axioms are probed inside a user namespace of the probe's
own, as a box's network is built. A34's refused call differs with the
privilege of the probe: without privilege the call names the host's network
and is refused for want of a capability (`EPERM`); root holds every
capability, so there the call names the time namespace from a process with
two threads (`EUSERS`). Either way the caller is found in every namespace it
was in before.

What follows for the design. The supervisor can sit outside the box's pid
namespace on every kernel: the signal that ties the box's first process to it
arrives (A18), the look after arming works (A19), and the box cannot reach it
(A20). The network plan's order holds on every kernel (A21 to A23). A9 holds on every distro's disk (ext4, btrfs), so
a bind from disk can be idmapped everywhere; a source on tmpfs cannot be
idmapped on 6.1 or older, and a daemon there refuses it or copies it. A14 is
refused up to 6.12, where the staging-directory order works, so the staging
order is the design and the detached order an optimisation. A bind reaches a
box in one of two ways, and both hold on every kernel: under an unprivileged
daemon the launch opens the source's path again inside its own namespace and
checks it is the object the daemon opened (A24, also probed as an ordinary
user on 7.3), and for a box with a range of ids the daemon's own clone attaches inside
the box's namespace (A25). What does not work anywhere is
one way for both: a clone from the daemon's descriptor, made by the launch.

## Design experiments

Three subcommands of the probe answer design questions instead of checking
axioms. They run as an ordinary user and change no system setting (`network`
writes one setting of a network namespace it made for itself).

- `boxplan-probe experiments`: can box code reach a supervisor that shares its
  kernel uid; does a lifeline pipe follow the process where a parent-death
  signal follows the thread; can a root be built from file descriptors alone;
  does `openat2` keep a target inside a root. `experiments cgroup` asks whether
  a child is born in its cgroup, and needs a delegated one:
  `systemd-run --user --scope -p Delegate=yes boxplan-probe experiments cgroup`.
- `boxplan-probe network`: can the supervisor make the box's tap itself and
  hand the descriptor to the daemon, with IPv6 turned off for new devices and
  without.
- `boxplan-probe orphan <launch_proto> [tie]`: a box does not outlive its
  daemon, in running code. It starts a launch of `proto/launch_proto.c` whose
  program runs for 30 s, kills the daemon, and requires the supervisor and the
  program gone within 2 s.

The C programs in `spawn/` answer two more, outside the probe: one `clone3` that shares the daemon's memory until an exec from a
sealed memfd, into new namespaces and a cgroup, with a pidfd (`spawn.c`, with
`supervisor.c` as the stand-in it starts); and whether the kernel's newer
`clone3` flags do what their names say (`flags.c`). Build with `cc`, run
`spawn` inside a delegated cgroup:
`systemd-run --user --scope -p Delegate=yes ./spawn ./supervisor`.

## Language axioms

| Id | Rust does this | What rests on it | Checked by |
|---|---|---|---|
| R1 | *Not assumed.* That a derived order on `Vec<Vec<u8>>` is lexicographic. `BoxPath`'s order is `BoxPath::order`, proved to be `path_lt` (theorem P4), so nothing rests on the derive. | nothing | Verus, on the source; the property test `the_order_is_the_standard_one` checks it against the standard library's order |
| R2 | *Not assumed.* That `slice::sort` leaves a slice sorted. The planner sorts with `sort_by_target`, an insertion sort proved to leave the steps in target order, so M2 and M3 rest on no library. That the sort keeps exactly the requests (M1) is proved too (`same_requests`). | nothing | Verus, on the source |

## What a broken axiom means

`BROKEN` on a kernel the product supports stops the line: a theorem's
hypothesis is false there. The fix is in the code or the design, never in the
probe. `UNSUPPORTED` is a fact to plan around: for A9 it says which
filesystems a box's binds may sit on.
