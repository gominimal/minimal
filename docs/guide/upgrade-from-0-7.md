---
description: Upgrade a Minimal 0.7 install to 0.9. This page lists what changes, says what the installer copies, and shows how to copy the box state by hand and how to go back to 0.7.
---

# Upgrade from 0.7

Every session and task is a [box](./glossary.md#box). Minimal keeps your
boxes in one directory, the box state. 0.7 cannot read the box state that 0.8
and later write. To go back to 0.7 with your boxes after the upgrade, you need
a copy of the state from before it. The installer makes that copy for you when
it upgrades a 0.7 install.

Before you upgrade, run `min --version` and note the 0.7 version. You need
that version to go back to 0.7. To upgrade, run the install command for your
platform from [Install](./install.md).

## What changes from 0.7

- Every session and task is a box. A box stays after it stops or ends, until
  `min box rm` or `min box prune` removes it.
- On Linux, `min` uses the VM provider, `local-minvmd`, by default when
  `/dev/kvm` opens for you. 0.7 used the native provider unless you passed
  `--provider local-minvmd`. `min` makes this choice again on each command.
  Each provider keeps its own boxes, so `min ls` does not list the boxes
  that 0.7 made on the native provider. When `min` chooses the VM provider on
  its own and the native provider still has boxes or a running daemon, a
  command that does not reach them prints this note after it ends:

  ```text
  note: min uses the VM provider by default because /dev/kvm can run VMs for you. The native provider still has boxes or a running daemon, which this command did not reach. To list them, run min --provider local ls. To keep using the native provider, set MIN_PROVIDER=local or put provider = "local" in config.toml.
  ```

  To keep the native provider, set `MIN_PROVIDER=local`, or put
  `provider = "local"` in `config.toml`.
  [Choosing the provider on Linux](../reference/cli-min.md#choosing-the-provider-on-linux)
  gives the order in which `min` chooses.
- Nine 0.7 commands are gone. `min session activate` is now
  `min session start --detach`, and `min session activate --attach` is now
  `min session start`, which attaches this terminal. `min session destroy`, `exec`, `rename`, `policy` and
  `hooks` are now `min box` commands. `min session run` is now
  `min task run <task>`. `min stop` is now `min host stop <host>`.
  `min task run --path <dir>` is now `min -C <dir> task run <task>`. When you
  type an old command, `min` names the one to use in its place. Run
  `min box --help` to see the `min box` commands.
- A box without a name that you chose takes `<project>` for the default
  [entry](./glossary.md#entry), or `<project>-<entry>` for another entry.
  When a box already has that name, the new box takes the name with `-<n>`
  added.
- Minimal keeps a name that you choose with `--name` or with an entry's
  `[box] name` exactly as you wrote it. When any box on the
  [Box Host](./glossary.md#box-host) has that name, in any state, the command
  refuses and creates nothing.
- One table, `env_vars`, sets environment variables in `minimal.toml` and in
  [loadout](./glossary.md#loadout) files. `min` refuses `vars` and
  `vars_lenient` in a session, task or defaults table and in a loadout file
  with exit code 3. The error names the file and the key. Rename
  `vars` to `env_vars`, or when the table already has an `env_vars` table,
  move the entries into it and keep each name once. Move each
  `vars_lenient` entry into `env_vars` and keep its value form: a literal stays `NAME = "value"`, and an inherited
  value stays `NAME = { inherit = true }`, with its default when it has one.
  Minimal refuses a name in `env_vars` that starts with a digit, or that
  holds a character other than a letter, a digit or `_`, with exit code 3.
  Rename such a variable, for example `A-B` to `A_B`, and
  update each script and file that reads the old name.
  [Legacy tables](../reference/minimal-dot-toml.md#legacy) lists every older
  spelling that `min` refuses.
- `min` refuses a `minimal.toml` with a top-level `[session]` or `[params]`
  table with exit code 3. Rename `[session]` to `[defaults.session]`, and
  `[params]` to `[args]`.
- `state_key` under `[defaults]` applies to every box of the project,
  whatever its type. Boxes with the same key share one `/state`
  directory. A `state_key` in an entry, or in a `[defaults.<type>]` table such
  as `[defaults.task]`, takes the place of the `[defaults]` key for those
  boxes.
- A start or a run of an entry fails with exit code 3 when a table that the
  entry takes its settings from sets `profile`. A `profile` under
  `[defaults]` so stops every entry. Loading the file prints a warning that
  names the table, and the error names it too:

  ```text
  `[tasks.build]` in minimal.toml sets `profile`, which is not a box setting. Profiles were removed. Remove `profile`, and list the packages the box needs in `packages` of the same table.
  ```
- A task cannot set `interactive = true`. Each `min` command that reads
  the project's `minimal.toml` fails with exit code 3 until you change it:

  ```text
  `[tasks.shell]` in minimal.toml sets `interactive = true`, and a task cannot be interactive. Declare the entry as `[sessions.shell]` instead.
  ```

  Rename the table to `[sessions.shell]`, and start it with
  `min session start shell`.
- An entry name is 1 to 63 lowercase letters, digits or hyphens, and does
  not start or end with a hyphen. 0.7 also took `_` and capitals, as in
  `[tasks.my_task]`. One such name stops every entry of the file: `min`
  refuses to start or run any of them, with exit code 3:

  ```text
  entry `[tasks.my_task]` in minimal.toml: an entry name must be 1 to 63 lowercase letters, digits or hyphens, and cannot start or end with a hyphen. Rename the entry.
  ```

  Rename the entry, for example `my_task` to `my-task`, and update each
  script that names it.
- A key that is not a box setting stops the entry that takes it. 0.7 did not
  refuse such a key. Loading the file still prints a warning that ends with
  `(ignored)`, but a start or a run of the entry fails with exit code 3:

  ```text
  `[tasks.lint]` in minimal.toml sets `colour`, which is not a box setting. Remove the key or correct its name.
  ```

  This holds for a key in an entry, under `[defaults]`, or under a
  `[defaults.<type>]` table such as `[defaults.task]`. A key under
  `[defaults]` stops every entry. An unknown key at the top level of the
  file, or under `[stack]` or `[project]`, only prints the warning.
- A task does not take your loadouts. The built-in `task` type is sealed, so
  `min` applies no default loadout to a task, and `--loadout` on a task
  fails with exit code 3. A session still takes them. To give a task your
  loadouts, set `loadout_mode = "open"` in its table.
  [When a project seals loadouts](../how-to/loadouts.md#when-a-project-seals-loadouts)
  says more.
- `min init` writes the session entry as `[sessions.default]`, which holds the
  session's packages. It writes `state_key = "dev"` under `[defaults]`, and
  no `[boxes]` table.
- `min box exec` runs a command only in a running box. In 0.7,
  `min session exec` started a stopped box, and `min box exec` does not. A
  script that ran commands in a session starts the box first:
  `min box resume --detach <box> && min box exec <box> -- <cmd>`. When the
  box runs already, `min box resume --detach` leaves it as it is.
- `min session list` lists the session boxes of the current project only.
  In 0.7 it listed every session. `min session list --all` lists the session
  boxes of every project, and `min ls` lists every box.
- `min ls --json` and `min session list --json` write one JSON array, with
  one object for each box. 0.7 wrote one object that held the boxes in a
  `sessions` array. That object's other keys, such as `daemon_version`,
  `resource_pool` and `vms`, are gone. In each box object:
  - `project_path` is now `project`, the project root. It can be a parent of
    the folder the box started from. A script that reads `project_path` must
    read `project`.
  - `status` is now `state`. 0.7 printed `active` for every session that
    finished starting. Minimal prints `running`, `stopped` or `exited` for such
    a box. `pending` and `materializing` keep their names.
  - `attrs` is gone. The terminal title is `title`. `last_activity` is the
    time of the box's last output. Before the box writes any output, it is
    the time of its last input.
  - `git`, `shared_port_collisions` and `vm` are gone.
  - `id`, `name`, `loopback_address`, `egress_posture` and
    `host_ip_enforcement` keep their names. 0.7 left out the last three when
    the daemon reported no value. Minimal writes them as `null`.
- While a package build runs for a box, `min ls --json` also writes a row
  for the build. That row has `"id": null`, and its `name` is the package.
  It has no `loopback_address`, `egress_posture`, `host_ip_enforcement`,
  `title` or `last_activity` key.
- `min ls --raw` and `min session list --raw` are gone. `min ls -o json` and
  `min session list --all -o json` list the boxes with their ids.

Your boxes from 0.7 stay after the upgrade. They stay stopped until you use
them. `min box list --all` lists them. `min box attach <box>` starts a box
again and opens a shell in it. `min box resume --detach <box>` starts a
stopped box that has a terminal, and returns without attaching.
On Linux, when `min` now uses the VM provider, your 0.7 boxes are on the
native provider. Add `--provider local` to these commands, or set
`MIN_PROVIDER=local` first.

## What the installer copies

Minimal keeps its box state in `~/.local/state/minimal`, or in
`$XDG_STATE_HOME/minimal` when `XDG_STATE_HOME` is an absolute path.

When the installer upgrades a 0.7 install, it copies the box state next to the
state directory. It makes the copy before it replaces any program. The
installer names its copy after the 0.7 version, such as `minimal.0.7.3`. The
summary that the installer prints when it finishes names the copy.

When the disk does not have enough free space for the copy, the installer
stops and replaces no program. Then free some space and run the installer
again, or make the copy by hand on another disk.

## Finish setup after the upgrade

Run `min finalize-install` again after the upgrade, also when you ran it on
0.7. 0.8 ships a new DNS service for box names, and only
`min finalize-install` puts it in place of the one that 0.7 installed. On
Linux with the native provider, it also adds the QUIC block helper. When the installer finds
a step missing, it lists it and offers to run `min finalize-install`, which
asks `sudo` for your password. When the DNS service is the one from 0.7, the
installer says:

```text
Box names (<box>.min.internal) need a one-time update.
```

When you answer no, the installer prints
`To finish setup later, run: min finalize-install`. Until it runs, a host
where you ran `min finalize-install` on 0.7 keeps the 0.7 DNS service. That
service speaks an older protocol than 0.8 and refuses the 0.8 daemon. What
that does depends on the host:

- On macOS, and on Linux with the VM provider, a new box does not start. A
  box that exists already opens through the HTTP proxy. The start fails with
  this reason:

  ```text
  Minimal's DNS service on this machine is from an older release and does not work with this version of Minimal, so this box cannot be given an address; run `min finalize-install` to replace the service, then start the box again
  ```

- On Linux with the native provider, a new box starts, and its name opens
  through the HTTP proxy. The line under the result of a start ends with the
  step:

  ```text
  opens through the HTTP proxy at 127.0.0.1:<port>; finish setup: min finalize-install
  ```

[`finalize-install`](../reference/cli-min.md#finalize-install) lists each
step.

## Copy your box state by hand

Make the copy by hand only in these cases:

- You want the copy in another place.
- The installer stopped because the disk did not have enough free space. Then
  the copy must go to another disk that has enough free space. On Linux, a
  copy on the same disk needs the same space that the installer did not find.

After a copy by hand, run the installer with `--skip-state-archive`.

On macOS, the state directory holds the data volume of the virtual machine, a
large sparse file. The copy commands below keep it sparse.

1. Stop every [`minimald`](./glossary.md#minimald), the 0.7 daemon, so that
   nothing writes to the state while you copy it. `min stop` is a 0.7
   command, and 0.9 does not have it. When sessions are active, `min stop`
   refuses, and `min stop --force` stops the daemon anyway.

   Bare `min stop` stops only the default daemon. A VM that you started with
   `--vm <name>` keeps running. Stop the default daemon, then stop each named
   VM by its name:

   ```shell
   min stop
   min --vm <name> stop
   ```

   On Linux, bare `min stop` stops the native daemon. When you also ran
   boxes with `--provider local-minvmd`, stop that VM and each of its named
   VMs too:

   ```shell
   min --provider local-minvmd stop
   min --provider local-minvmd --vm <name> stop
   ```

   The `VM` column of `min ls` names the VM of each box. On Linux, run `min --provider local-minvmd ls` to see the
   VMs. Copy the state only after every daemon and VM is stopped.

2. Set `state` to the state directory. Set `copy` to a path that does not
   exist yet. When `copy` exists already, the copy command puts the state
   inside that directory and does not replace it. These commands set both
   and check them:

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
   curl --proto "=https" --tlsv1.2 -fsSL https://go.minimal.dev/preview | sh -s -- --skip-state-archive
   ```

## Go back to 0.7

A 0.7 daemon cannot read the state that 0.8 and later write. It can fail to
start, or it can start without the boxes that the upgrade changed. Minimal 0.8
and later stop and change nothing when the box index has a format version
newer than the build supports. The message says so. A newer release that
writes the same format version does not trigger this check. The boxes that you
made after the upgrade are lost when you go back.

1. Skip this step when the installer made the copy. That copy is beside the
   state directory already. For a copy that you made by hand, copy it into a
   new directory beside the state directory. Set `state` and `source` with the
   `case` and `source=` lines of step 2 of
   [Copy your box state by hand](#copy-your-box-state-by-hand).
   Set `copy` to the path of the copy that you made, which can be on another
   disk, and check that it exists:

   ```shell
   copy="$HOME/minimal-state-0.7"   # replace with the path of your copy
   test -d "$copy" && echo "found $copy"
   ```

   When the command prints nothing, `copy` is not the path of your copy.
   Correct it before you go on. Then:

   On macOS:

   ```shell
   mkdir "$source.0.7.hand" && cp -Rc "$copy/." "$source.0.7.hand/" && echo ready
   ```

   On Linux:

   ```shell
   mkdir "$source.0.7.hand" && cp -a --sparse=always "$copy/." "$source.0.7.hand/" && echo ready
   ```

   When the command does not print `ready`, `$source.0.7.hand` exists already,
   or the copy stopped partway. For a name that exists, choose another name
   that starts with `$source.0.7.`, and run it again. When the disk is short
   of space, move other files that you do not need off that disk. The copy
   that stopped partway left `$source.0.7.hand` behind, and `mkdir` fails on
   it. Remove that partial directory with `rm -rf "$source.0.7.hand"`, or
   choose another name that starts with `$source.0.7.`. Then run the command
   again. Do not delete the current state or the copy to make space. To stay
   on 0.9 instead, stop here.

2. Replace `<0.7.x>` with the version that you noted before the upgrade. The
   installer names its copy after that version, such as `minimal.0.7.3`. When
   that name exists already, the installer adds the time in seconds after
   it, such as `minimal.0.7.3.1795908300`. Run the installer, and give it the
   0.7 release that you had:

   ```shell
   curl --proto "=https" --tlsv1.2 -fsSL https://go.minimal.dev/preview | sh -s -- --version <0.7.x>
   ```

   When the state directory holds state from 0.8 or later, the installer
   stops before it downloads or changes anything. It prints how to stop each
   Box Host:
   `min host list`, then `min host stop <host>` for each Box Host that is
   not stopped. The installer then prints two `mv` commands. The last one moves
   the current state aside and puts the newest copy in its place. You run that
   command in step 3. When more than one copy is there, the installer says
   how many others there are.

   Only an installer from 0.8.0 on makes this check. The `preview` and
   `unstable` URLs are channels, and each channel serves the installer of
   the release that is on it. When you ran a development build, use
   `unstable` in place of `preview` in the command above.

   An install or an uninstall by an installer from 0.8.0 on leaves a file
   named `state-version` in the state directory. That file says that 0.8 or
   later wrote the state. So the installer also stops when you uninstalled
   first.

3. Run the stop commands that the installer printed, with each host name in
   place of `<host>`. The installer printed two `mv` commands. Do not run the
   first, shorter one. It only moves the current state aside. The last command
   also puts the newest copy in the place of the state. Check which copy that
   command names. When it names another copy than the one you mean, such as
   an installer copy in place of `$source.0.7.hand`, replace that path with
   the path of your copy. Run the command, and go on only when it exits with
   no error. When it stops partway, for example on a full disk, the state
   directory can hold a partial copy. Do not run the installer then. Free some
   space, move the partial state directory aside, and run only the `cp -Rp`
   part of the command again. Its `mv` part already moved the current
   state aside. Then run the install command from step 2 again.

## Get your boxes back after a 0.7 install

Follow these steps when you installed 0.7 after an `--uninstall` of 0.8 or
later on macOS and your boxes are gone. After that uninstall, an installer
from before 0.8.0 cannot tell that 0.8 or later wrote the state, so it
installs 0.7 over that state. Then 0.7 starts on that state, and `min ls`
does not show your boxes. 0.7 removes those boxes from its list of boxes, but
their files stay in the state directory. An install of 0.8 or later finds
them again. Do not create or remove a box on 0.7 before you do these steps.

1. Stop every 0.7 daemon, so that nothing writes to the state while you copy
   it. Follow step 1 of
   [Copy your box state by hand](#copy-your-box-state-by-hand). Bare
   `min stop` stops only the default daemon, and a named VM keeps running.
   When sessions are active, use `min stop --force`.

2. Copy the state directory before you change anything. Follow steps 2 and
   3 of [Copy your box state by hand](#copy-your-box-state-by-hand), with
   `copy="$HOME/minimal-state-saved"`.

3. Install the release that you had, from the channel that you installed it
   from. A channel serves its newest release, which can be newer than yours.
   When you know your version, pass it with `--version`:

   ```shell
   curl --proto "=https" --tlsv1.2 -fsSL https://go.minimal.dev/preview | sh -s -- --version <version>
   ```

   For an install from `stable`, use `stable` in place of `preview`. For a
   development build, use `unstable`.

4. Replace the DNS service that 0.7 installed:

   ```shell
   min finalize-install
   ```

5. List the boxes. They show as stopped:

   ```shell
   min box list --all
   ```

When the list is empty, do not create a box. Run `min bug --upload`, and send
the link that it prints to the Minimal team.
