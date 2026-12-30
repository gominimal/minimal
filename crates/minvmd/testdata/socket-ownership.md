# Socket and directory ownership of a VM

These tables give the target layout of the split-user work, and the test
named below pins them. They do not describe how a VM runs today. Today the
VMM, gvproxy and the supervisor all run as the login user.

In the target layout the VMM child runs as `minimal-vmm`. gvproxy and the EGW
process, which runs the egress gate and `switch::bep_host`, run as
`minimal-gvproxy`. The supervisor, `bep serve` and `min` run as the login
user, `<login>`. `min finalize-install` creates both users and the
directories that root creates below.

The paths in the tables use these names:

- `<vm>` is the VM name, `local-minvmd0` for the default VM.
- `<provider dir>` is `<state dir>/providers/local-minvmd0/` for the default
  VM, and `<state dir>/providers/local-minvmd0/<vm>/` for a named VM. A path
  with no directory is in it. A path that starts with `vmm/` is in
  `<provider dir>/vmm/`.
- `<gvproxy dir>` is `/var/lib/minimal/<login>/<vm>/gvproxy/` on Linux and
  `/var/db/minimal/<login>/<vm>/gvproxy/` on macOS.
- `<gvproxy config dir>` is `gvproxy-config/` beside `<gvproxy dir>`.
- `<gate dir>` is `gate/` beside `<gvproxy dir>`.

`split_user_host_dir_design_names_every_socket_owner_of_fixed_list` in
`crates/minvmd/src/sock.rs` reads this file. Each row names the user that
creates the entry first, then the mode, then each user that opens it.

## Ownership model

| Path | Created by | Mode | Opened by |
|---|---|---|---|
| `<provider dir>/` | `<login>` (`prepare_socket_dir`, from the supervisor before the spawn) | 0710, group `minimal-vmm` | `<login>` (supervisor, `min`, `bep serve`), `minimal-vmm` (VMM child; search only) |
| `<provider dir>/vmm/` | `root` (`min finalize-install`, which gives it to `minimal-vmm`) | 0750, owner `minimal-vmm`, group `minimal-vmm` | `minimal-vmm` (VMM child), `<login>` (supervisor, `min`; read and search only) |
| `vmm/ssh.sock` | `minimal-vmm` (VMM child, libkrun bind) | 0660 | `<login>` (`min`), `minimal-vmm` (libkrun bridge) |
| `vmm/timekeep.sock` | `minimal-vmm` (VMM child, libkrun bind) | 0600 | `minimal-vmm` (timekeep thread in the VMM child) |
| `vmm/boot.log` | `minimal-vmm` (VMM child, `OpenOptions::mode(0o640)`) | 0640 | `minimal-vmm` (libkrun console), `<login>` (`min diag`) |
| `vmm/data-vol.raw` | `minimal-vmm` (VMM child, `ensure_sparse_raw` with `OpenOptions::mode(0o600)`) | 0600 | `minimal-vmm` (libkrun data disk) |
| `<gvproxy dir>/` | `root` (`min finalize-install`, which gives it to `minimal-gvproxy`) | 0750, owner `minimal-gvproxy`, group `minimal-gvproxy` | `minimal-gvproxy` (gvproxy, EGW process), `<login>` (supervisor; read and search only) |
| `<gvproxy dir>/gvproxy-switch.sock` | `minimal-gvproxy` (gvproxy `-listen`, spawn umask `0077`) | 0600 | `minimal-gvproxy` (EGW process, egress gate) |
| `<gate dir>/` | `root` (`min finalize-install`, which gives it to `minimal-gvproxy`) | 2710, owner `minimal-gvproxy`, group `minimal-vmm`, setgid | `minimal-gvproxy` (EGW process), `minimal-vmm` (VMM child; search only), `<login>` (supervisor; search only) |
| `<gate dir>/gvproxy-gate.sock` | `minimal-gvproxy` (EGW process, egress gate; `chmod` on the path after `bind`) | 0660, group `minimal-vmm` from the setgid `<gate dir>` | `minimal-vmm` (VMM child, libkrun shuttle) |
| `guest-control.sock` | `<login>` (supervisor, guest report door) | 0660, group `minimal-vmm` | `minimal-vmm` (VMM child, libkrun) |
| `guest-telemetry.sock` | `<login>` (supervisor, guest telemetry door) | 0660, group `minimal-vmm` | `minimal-vmm` (VMM child, libkrun) |
| `/tmp/minvmd-marker-<pid>-<nonce>.sock` | `<login>` (supervisor) | 0660, group `minimal-vmm` set with `chown` on the path after `bind` | `minimal-vmm` (VMM child, libkrun) |
| `<gvproxy config dir>/` | `root` (`min finalize-install`, which gives it to `<login>`) | 0750, owner `<login>`, group `minimal-gvproxy` | `<login>` (supervisor, `bep serve`), `minimal-gvproxy` (gvproxy, EGW process; read and search only) |
| `<gvproxy config dir>/gvproxy.yaml` | `<login>` (supervisor, `write_config`) | 0640, group `minimal-gvproxy` | `minimal-gvproxy` (gvproxy) |
| `<gvproxy config dir>/gvproxy-bep.sock` | `<login>` (`bep serve`; `chown` and `chmod` on the path after `bind`) | 0660, group `minimal-gvproxy` | `minimal-gvproxy` (EGW process, `switch::bep_host`) |
| `control.sock` | `<login>` (supervisor) | 0600 | `<login>` (`min`) |
| EGW channel (descriptor 0 of the EGW process) | `<login>` (supervisor, `socketpair(2)` before the EGW spawn) | 0777, as `fstat` reports a `socketpair` end on Linux; it has no path, so only the two descriptors reach it | `minimal-gvproxy` (EGW process, descriptor 0 through `sudo`), `<login>` (supervisor, the other end) |

## Fallback: only gvproxy runs as `minimal-vmm`

When the VMM child runs as `<login>`, only gvproxy runs as `minimal-vmm`,
and these rows replace the ones above. The egress gate and
`switch::bep_host` then run in the supervisor as `<login>`.

| Path | Created by | Mode | Opened by |
|---|---|---|---|
| `<provider dir>/` | `<login>` (`prepare_socket_dir`) | 0710, group `minimal-vmm` | `<login>` (supervisor, `min`, `bep serve`), `minimal-vmm` (gvproxy; search only) |
| `<provider dir>/vmm/` | `root` (`min finalize-install`, which gives it to `minimal-vmm`) | 0750, owner `minimal-vmm`, group `minimal-vmm` | `minimal-vmm` (gvproxy), `<login>` (supervisor; read and search only) |
| `gvproxy.yaml` | `<login>` (supervisor) | 0640, group `minimal-vmm` | `minimal-vmm` (gvproxy) |
| `vmm/gvproxy-switch.sock` | `minimal-vmm` (gvproxy `-listen`) | 0660 | `<login>` (supervisor, egress gate) |
| `gvproxy-gate.sock` | `<login>` (supervisor, egress gate) | 0600 | `<login>` (VMM child, libkrun shuttle) |
| `gvproxy-bep.sock` | `<login>` (`bep serve`, `bind_owner_only`) | 0600 | `<login>` (supervisor, `switch::bep_host`) |
