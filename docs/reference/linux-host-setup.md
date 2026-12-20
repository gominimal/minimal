---
title: Linux host setup
description: "Preparing a Linux host to run minimald: the unprivileged user namespace the box sandbox needs, the sysctls and AppArmor profile that grant it on Ubuntu 24.04+, the open-file limit a box needs, and the network rules for boxes that share the host's address."
---

# Linux host setup

`minimald` and `mip` run each box and task in a sandbox of its own. The
sandbox is an unprivileged user namespace with other Linux namespaces,
much like a container on Kubernetes. You do not need root or sudo to
create these sandboxes. On some Linux distributions, you must first let
unprivileged programs create user namespaces.

Most distributions allow this by default. Ubuntu 24.04 and later do
not, and this page gives the fix.

## The symptom

Ubuntu 24.04 sets `kernel.apparmor_restrict_unprivileged_userns=1`, which stops
an unconfined program from creating a user namespace. The sandbox child dies
writing its uid map before it runs anything, so no box can start:

```
box process exited non-zero code=125 exit_code=None
  reason=write("/proc/self/uid_map", ..) => Operation not permitted (os error 1)
```

On such a host `min session start` fails before any box exists.
The daemon checks the namespace on every create and refuses with the
cause and its fix, which `min` prints as its error. `mip` prints the
same cause and the fix for its own binary when a task starts. Make sure
that the host is the cause with stock tools, no Minimal involved:

```console
$ cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns
1
$ unshare --user --map-root-user id
unshare: write failed /proc/self/uid_map: Operation not permitted
```

## The fix, by cause

The refusal names one of two causes. Each has its own fix. Minimal
does not suggest `kernel.apparmor_restrict_unprivileged_userns=0`: that
sysctl turns the protection off for every program on the host.

### Ubuntu restricts unprivileged user namespaces

This is the AppArmor restriction above. An AppArmor profile that grants
`userns` to one binary lifts it for that binary alone, and the profile
attaches by binary path.

For `minimald`, installed with the `curl … | sh` installer, finish the
install. The step loads the profile for the installed daemon:

```console
$ min finalize-install --show
$ min finalize-install
```

The profile takes effect when the daemon next starts. Run
`min host stop <host>`, then your command again. `min host list` prints the
host names. To remove the profile, run:

```console
$ min finalize-install --undo
```

For a `minimald` built from source, run the loader from the checkout
with the binary's path:

```console
$ sudo scripts/install-apparmor-profile.sh --path "$PWD/target/debug/minimald"
```

For `mip`, which builds every task in the same kind of sandbox, attach
the profile to the `mip` binary with `--path`. `min finalize-install`
covers the daemon alone. The installer puts the loader in the Minimal data
directory. That is `$XDG_DATA_HOME/minimal` when `XDG_DATA_HOME` is an
absolute path, and `~/.local/share/minimal` when it is not set. The warning
that `mip` logs at the start of a task run names the loader's path:

```console
$ sudo bash "${XDG_DATA_HOME:-$HOME/.local/share}/minimal/apparmor/install-apparmor-profile.sh" --path "$(command -v mip)"
```

From a checkout, the same loader is `scripts/install-apparmor-profile.sh`,
and one run can take several `--path` flags:

```console
$ sudo scripts/install-apparmor-profile.sh --path "$PWD/target/debug/minimald" --path "$PWD/target/debug/mip"
```

To remove a profile the loader installed:

```console
$ sudo scripts/install-apparmor-profile.sh --uninstall   # from a checkout
```

### User namespaces switched off

Separately from the AppArmor restriction, no program can create a user
namespace on a kernel built without `CONFIG_USER_NS`, or on a host with
`user.max_user_namespaces` set to `0`. No profile lifts this. The daemon
reads the sysctl on every create, so the first command below clears the
refusal at once. The second keeps it across reboots:

```console
$ sudo sysctl -w user.max_user_namespaces=15000
$ sudo sh -c "echo 'user.max_user_namespaces=15000' > /etc/sysctl.d/60-minimal-userns.conf"
```

On a kernel built without `CONFIG_USER_NS`, use a kernel with user
namespaces enabled. Debian-derived kernels that carry
`kernel.unprivileged_userns_clone` need it set to `1` too. The daemon
does not check that key. The create succeeds, and the box then fails
at attach with the `uid_map` error above.

## Hard open-file limit above 1048576

A box does not start when the daemon's hard open-file limit is above
1048576 and the sandbox has to mark open descriptors close-on-exec one
number at a time. The sandbox does that only when the kernel refuses
`close_range` and `/proc/self/fd` cannot be read, so most hosts never
reach this check. A service manager that starts the daemon with
`LimitNOFILE=infinity` gives it a hard limit near 2^30.

The box's first process exits with status 127 and writes this line to
stderr. For a box that `min box run` or `min task run` starts, the status is
125 in place of 127. `<message>` is the C library's text for `EOVERFLOW`:

```
minimal: sandbox: marking inherited descriptors close-on-exec failed: <message> (os error 75): the daemon's hard open-file limit is above 1048576. On this host, a box starts only when that limit is at most 1048576. Stop the daemon with `min host stop <host>`, which stops each running box first. `min host list` names the host. Then lower both limits in the shell you run min from: ulimit -Sn 1048576 && ulimit -Hn 1048576. The next min command starts the daemon with them. A daemon that a service unit starts takes LimitNOFILE=1048576 in that unit instead.
```

A running daemon keeps the limits it started with, so stop it before you
lower them. Lower the soft limit first, because a shell refuses a hard
limit below its soft limit:

```console
$ min host stop <host>
$ ulimit -Sn 1048576 && ulimit -Hn 1048576
```

For a daemon that a service unit starts, set `LimitNOFILE=1048576` in that
unit. Then reload the unit files and restart the service, so the new daemon
starts with the limit: `systemctl daemon-reload`, then `systemctl restart`
with the name of the unit.

## Box network rules

`min finalize-install` also installs the network rules for boxes that
share this machine's address (`--network host_ip`). The rules apply to
every such box, whatever its allow list says:

- A connection to an IPv4 link-local address in `169.254.0.0/16` is
  refused. Cloud metadata services listen at `169.254.169.254`.
- A connection to an address in `100.64.0.0/10` is refused, except in
  `100.64.0.0/16`, the network Minimal gives its boxes.
- Every IPv6 connection is refused, except to loopback. The rules name
  the IPv6 link-local range `fe80::/10` and the metadata addresses
  `fd00:ec2::254`, `fd20:ce::254` and `fd00:c1::a9fe:a9fe`.
- A DNS query on port 53 to an IPv4 server in `/etc/resolv.conf` is
  admitted, even when that server is in a refused range. A box with
  `--deny-all-egress` still reaches only Minimal's own DNS service.
- Loopback addresses are not refused.

A refused connection fails at once. It is counted in
`nft list counter inet minimal_class refused`, and the kernel log
carries a line that starts with `minimal-classifier: refused`.

The rules read the DNS servers in `/etc/resolv.conf` when they are
installed. Run `min finalize-install` again after those servers change.
Run it again after you upgrade Minimal too. `min finalize-install --show`
names rules from an older version as missing their current version. It
also names rules whose DNS servers in a refused range are not the ones
`/etc/resolv.conf` names now.

While the rules are out of date, boxes still start. A box that shares
this machine's address is not refused link-local addresses and
`100.64.0.0/10` by rules from an older version. The create of each such
box prints a note that the rules are out of date, with
`min finalize-install` as the command that updates them.
