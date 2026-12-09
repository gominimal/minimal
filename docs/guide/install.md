---
description: Install Minimal on Linux (x86_64/aarch64) or macOS (Apple Silicon).
---

# Install Minimal

The commands on this page install from the `preview` channel, which has the
newest release line. The `stable` channel has the line before it and gets
only fixes. To install from `stable`, use `go.minimal.dev/stable/docs` in
place of `go.minimal.dev/preview/docs`.

## Linux

### Requirements

- **x86_64** or **aarch64** architecture
- Kernel 5.10 or later with unprivileged user namespaces enabled. Ubuntu 24.04
  and later restrict them by default. The
  [Linux host setup guide](../reference/linux-host-setup.md) has the fix.

### Install

```shell
curl --proto "=https" --tlsv1.2 -fsSL https://go.minimal.dev/preview/docs | sh
```

### Check the install

```shell
min --version
```

If installed correctly, it prints the version. The installer adds its `bin`
directory to `PATH` for new shells. When that directory is not on `PATH` in
the shell that ran the installer, the installer says so. Start a new shell, or
run the `export PATH=...` line that it prints.

## macOS

On macOS, Minimal boots a lightweight Linux microVM via libkrun on Apple's Hypervisor.framework.

### Requirements

- **Apple Silicon** (M1 or later). Intel Macs are not supported

### Install

Copy and paste the following into your terminal:

```shell
curl --proto "=https" --tlsv1.2 -fsSL https://go.minimal.dev/preview/docs | sh
```

### Check the install

```shell
min --version
```

If installed correctly, it prints the version. The installer adds its `bin`
directory to `PATH` for new shells. When that directory is not on `PATH` in
the shell that ran the installer, the installer says so. Start a new shell, or
run the `export PATH=...` line that it prints.

## Upgrade

Re-run the install command for your platform. The installer checks each
installed component against the current release and re-downloads only the ones
that changed, swapping them into place atomically.

Note: an upgrade that replaces a Minimal program stops the Minimal daemon,
which ends any active sessions. The next `min` command that needs the daemon
starts it again. When sessions are running, the installer lists them and asks
on your terminal before ending them. If you answer no, nothing changes.
A daemon can also still run the old build after the installer replaces the
programs, for example when a `min` command started it again during the
upgrade. When that daemon has sessions, the installer asks again. If you
answer no, or no terminal is there to ask on, the upgrade finishes and the old
daemon keeps running. The installer prints the command that stops it.
A scripted upgrade can skip the question. Set `MINIMAL_INSTALL_FORCE_STOP=1`,
or give the installer the flag:

```shell
curl --proto "=https" --tlsv1.2 -fsSL https://go.minimal.dev/stable | sh -s -- --force-stop
```

### Upgrade from 0.7 to 0.8

0.8 changes how Minimal stores your boxes. 0.7 cannot read the box state that
0.8 writes. To go back to 0.7 with your boxes after the upgrade, you need a
copy of the state from before it. The installer makes that copy for you when
it upgrades a 0.7 install. The next section says when to make it by hand.
Before you upgrade, run `min --version` and note the 0.7 version. The way back
installs that version again.

What changes in 0.8:

- Every session and task is a box. A box stays after it stops or ends, until
  `min box rm` or `min box prune` removes it.
- `min session activate`, `destroy`, `exec`, `rename`, `policy`, `hooks` and
  `run`, bare `min stop` and `min task run --path` are gone. Use
  `min session start`, the `min box` verbs, `min host stop <HOST>` and
  `-C <DIR>`. `min session start` attaches this terminal to the session, as
  `activate --attach` did, so a script that ran `min session activate` runs
  `min session start --detach`. When you type an old command, `min` names the one to use in
  its place. Run `min box --help` to see the verbs.
- A box without a name that you chose takes `<project>` for the default entry,
  or `<project>-<entry>` for another entry. When a box already has that name,
  the new box takes the name with `-<n>` added.
- Minimal keeps a name that you choose with `--name` or with an entry's
  `[box] name` exactly as you wrote it. When any box on the host has that
  name, in any state, the command refuses and creates nothing.
- One table, `env_vars`, sets environment variables in `minimal.toml` and in
  loadout files. Release 0.8 reads `vars` and `vars_lenient` in a session,
  task or defaults table, or in a loadout file, as `env_vars`, and prints a
  hint that names the file and the key. Release 0.9.0 and later refuse them
  with exit code 3. Rename `vars` to `env_vars`. Move each
  `vars_lenient` entry into `env_vars` as `NAME = "value"`. Minimal refuses a
  name in `env_vars` that starts with a digit, or that holds a character
  other than a letter, a digit or `_`.
- `min init` writes the session entry as `[sessions.default]`, which holds the
  session's packages, and writes no `[boxes]` or `[defaults]` table.
- `min box exec` runs a command only in a running box. In 0.7,
  `min session exec` started a stopped box. `min box exec` does not. A script
  that ran commands in a session starts the box first:
  `min box resume --detach <box> && min box exec <box> -- <cmd>`. When the
  box runs already, `min box resume --detach` leaves it as it is.
- `min session list` lists the session boxes of the current project only.
  In 0.7 it listed every session. `min session list --all` lists the session
  boxes of every project, and `min ls` lists every box.
- `min ls --json` and `min session list --json` write one JSON array, with one
  object for each box. 0.7 wrote one object that held the boxes in a
  `sessions` array. That object's other keys, such as `daemon_version`,
  `resource_pool` and `vms`, are gone. In each box object:
  - `project_path` is now `project`, the project root. It can be a parent of
    the folder the box started from. A script that reads `project_path` must
    read `project`.
  - `status` is now `state`. 0.7 printed `active` for every session that
    finished starting. 0.8 prints `running`, `stopped` or `exited` for such a
    box. `pending` and `materializing` keep their names.
  - `attrs` is gone. The terminal title is `title`. `last_activity` is the
    time of the box's last output. Before the box writes any output, it is
    the time of its last input.
  - `git`, `shared_port_collisions` and `vm` are gone.
  - `id`, `name`, `loopback_address`, `egress_posture` and
    `host_ip_enforcement` keep their names. 0.7 left out the last three when
    the daemon reported no value. 0.8 writes them as `null`.
- While a package build runs for a box, `min ls --json` also writes a row for
  the build. That row has `"type": "build"` and `"id": null`, and it has no
  `loopback_address`, `egress_posture`, `host_ip_enforcement`, `title` or
  `last_activity` key.
- `min ls --raw` and `min session list --raw` are gone. `min ls -o json` and
  `min session list --all -o json` list the boxes with their ids.

Your boxes from 0.7 stay after the upgrade. They stay stopped until you use
them. `min box list --all` lists them. `min box attach <box>` starts a box
again and opens a shell in it.

#### Copy your box state by hand

When the installer upgrades a 0.7 install, it copies the box state next to the
state directory. The closing card names the copy. Make the copy by hand only
in these cases:

- You want the copy in another place.
- The installer stopped because the disk did not have enough free space. Then
  the copy must go to another disk that has enough free space. On Linux, a
  copy on the same disk needs the same space that the installer did not find.

After a copy by hand, run the installer with `--skip-state-archive`.

Minimal keeps its box state in `~/.local/state/minimal`, or in
`$XDG_STATE_HOME/minimal` when `XDG_STATE_HOME` is an absolute path. On macOS,
that directory holds the data volume of the virtual machine, a large sparse
file. The copy commands below keep it sparse.

1. Stop the 0.7 daemon, so that nothing writes to the state while you copy
   it. When sessions are active, `min stop` refuses, and `min stop --force`
   stops the daemon anyway:

   ```shell
   min stop
   ```

2. Set `state` to the state directory, and `copy` to a path that does not
   exist yet. A `copy` that exists already gets the state inside it, not in
   its place:

   ```shell
   case "${XDG_STATE_HOME:-}" in
       /*) state="$XDG_STATE_HOME/minimal" ;;
       *)  state="$HOME/.local/state/minimal" ;;
   esac
   source="$(cd -P "$state" && pwd -P)"
   copy="$HOME/minimal-state-0.7"
   test -n "$source" && test ! -e "$copy" && echo "ready to copy $source to $copy"
   ```

   `source` is the real directory, also when `state` is a symbolic link to
   another disk. When the command prints nothing, `state` does not exist or
   `copy` exists already. Correct the one that is wrong before you go on. For
   another disk, set `copy` to a path on that disk.

3. Copy what the state directory holds.

   On macOS:

   ```shell
   mkdir "$copy" && cp -Rc "$source/." "$copy/"
   ```

   On Linux:

   ```shell
   mkdir "$copy" && cp -a --sparse=always "$source/." "$copy/"
   ```

   Run the install command only when the copy command exits with no error.

4. Run the install command for your platform, with `--skip-state-archive`:

   ```shell
   curl --proto "=https" --tlsv1.2 -fsSL https://go.minimal.dev/stable | sh -s -- --skip-state-archive
   ```

#### Go back to 0.7

A 0.7 daemon that meets 0.8 state can fail to start, or start without the boxes
that 0.8 changed. In the other direction, a 0.8 release that meets box state
from a newer release stops and changes nothing, and its message says so. The
boxes that you made on 0.8 are lost when you go back.

1. Skip this step when the installer made the copy. That copy is beside the
   state directory already. For a copy that you made by hand, copy it into a
   new directory beside the state directory. Set `state` and `copy` as in the
   copy steps above, then:

   On macOS:

   ```shell
   mkdir "$state.0.7.hand" && cp -Rc "$copy/." "$state.0.7.hand/" && echo ready
   ```

   On Linux:

   ```shell
   mkdir "$state.0.7.hand" && cp -a --sparse=always "$copy/." "$state.0.7.hand/" && echo ready
   ```

   When the command does not print `ready`, `$state.0.7.hand` exists already,
   or the copy stopped partway. For a name that exists, choose another name
   that starts with `$state.0.7.`, and run it again. When the disk is short
   of space, move other files that you do not need off that disk, and run it
   again. Do not delete the 0.8 state or the copy to make space. To stay on
   0.8 instead, stop here.

2. Run the installer, and give it the 0.7 release that you had. Replace
   `<0.7.x>` with the version that you noted before the upgrade. The
   installer names its copy after that version, such as `minimal.0.7.3`. When
   that name exists already, the installer adds more numbers after it, such
   as `minimal.0.7.3.1795908300`:

   ```shell
   curl --proto "=https" --tlsv1.2 -fsSL https://go.minimal.dev/stable | sh -s -- --version <0.7.x>
   ```

   Each channel serves the installer of the release that is on it. The check
   below is in the installer from 0.8.0 on. On a 0.8 release from `preview`,
   run this step from `preview` in place of `stable`. On a 0.8 development
   build, run it from `unstable`.

   Over 0.8 state, the installer stops before it downloads or changes
   anything. It prints how to stop the 0.8 hosts: `min host list`, then
   `min host stop <host>` for each host that is not stopped. Then one line
   renames the 0.8 state aside, and renames the newest copy beside it into its
   place. When more than one copy is there, the
   installer says how many others there are. The installer also stops after
   an `--uninstall` of 0.8 when an installer from 0.8.0 on did that install
   or that uninstall. Either one leaves a file named `state-version` in the
   state directory, and that file says that 0.8 wrote the state.

3. Run the stop commands that the installer printed, with each host name in
   place of `<host>`. Then check which copy its last line names. That line renames the 0.8 state aside, and renames the
   newest copy into its place. It can name another copy than the one you
   mean, such as an installer copy in place of `$state.0.7.hand`. Then put
   your copy's path in its place. Then run the line. Do not run the shorter `mv`
   line before it. That line only moves the 0.8 state aside. Then run the
   install command from step 2 again.

#### Get your 0.8 boxes back after a 0.7 install

An installer from before 0.8.0 does not stop a 0.7 install after an
`--uninstall` of 0.8 on macOS. Then 0.7 starts on the 0.8 state, and
`min ls` does not show your boxes. 0.7 removes the 0.8 boxes from its list of boxes,
but their files stay in the state directory. An install of 0.8 finds them
again. Do not create or remove a box on 0.7 before you do these steps.

1. Stop the 0.7 daemon. When sessions are active, use `min stop --force`:

   ```shell
   min stop
   ```

2. Copy the state directory before you change anything. Follow steps 2 and
   3 of the copy steps above, with `copy="$HOME/minimal-state-0.8"`.

3. Install the 0.8 build that you had, from the channel that you installed
   it from. For a 0.8 release, that channel is `preview`. For a development
   build, that channel is `unstable`:

   ```shell
   curl --proto "=https" --tlsv1.2 -fsSL https://go.minimal.dev/unstable | sh
   ```

4. Replace the DNS service with the one from this release:

   ```shell
   min finalize-install
   ```

5. List the boxes. They show as stopped:

   ```shell
   min box list --all
   ```

When the list is empty, do not create a box. Run `min bug --upload`, and send
the link that it prints to the Minimal team.

## Uninstall

Run the uninstall from the channel that you installed from. Each channel
serves the installer of the release that is on it, and an installer from 0.7
cannot stop a 0.8 daemon. For a 0.8 release from `preview`, use `preview` in
place of `stable`. For a development build, use `unstable`.

```shell
curl --proto "=https" --tlsv1.2 -fsSL https://go.minimal.dev/stable | sh -s -- --uninstall
```

This removes every file a previous install placed, including the shell
integration. It stops your boxes and keeps them. Their files stay in the
state directory of Minimal, and a later install of Minimal 0.8 or later finds
them again.

The uninstall stops the Minimal daemon before it removes anything. When
sessions are running, it lists them and asks on your terminal before ending
them. If you answer no, there is no terminal to ask on, or the stop fails, the
uninstall removes nothing and prints the next step. A failed stop leaves the
daemon running, or leaves the installer unable to tell whether it runs.

The uninstall accepts these flags:

- `--force` also removes files that you changed.
- `--purge` also deletes the data, state and cache directories of Minimal.
  That deletes every box and its files. The command lists the directories
  and asks before it deletes them. Without a terminal, it deletes them only
  with `--yes`.
- `--yes` answers the `--purge` question with yes.
- `--force-stop` ends running sessions without the question.
- `--dry-run` shows what the command removes, and removes nothing.
