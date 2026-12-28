---
description: Install Minimal on Linux with an x86_64 or aarch64 processor, or on macOS with Apple Silicon.
---

# Install Minimal

After the install, run `min auth login`, then run `min` in a project directory.
[Get started](./getting-started.md) has the steps.

The commands on this page install from the `preview` channel, which has the
newest release line. The `stable` channel has the line before it and gets
only fixes. To install from `stable`, use `go.minimal.dev/stable/docs` in
place of `go.minimal.dev/preview/docs`.

## Linux

### Requirements

- An x86_64 or aarch64 processor.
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

A working install prints the version. The installer adds its `bin`
directory to `PATH` for new shells. When that directory is not on `PATH` in
the shell that ran the installer, the installer says so. Start a new shell, or
run the `export PATH=...` line that it prints.

## macOS

On macOS, Minimal runs a Linux micro-VM with libkrun on Apple's
Hypervisor.framework.

### Requirements

- Apple Silicon, M1 or later. Minimal does not support Intel Macs.

### Install

```shell
curl --proto "=https" --tlsv1.2 -fsSL https://go.minimal.dev/preview/docs | sh
```

### Check the install

```shell
min --version
```

A working install prints the version. The installer adds its `bin`
directory to `PATH` for new shells. When that directory is not on `PATH` in
the shell that ran the installer, the installer says so. Start a new shell, or
run the `export PATH=...` line that it prints.

## Upgrade

Run the install command for your platform again. The installer checks each
installed component against the current release and downloads only the ones
that changed. It moves each new file into place with one rename.

An upgrade that replaces a Minimal program stops the Minimal daemon, which
ends every running box. The next `min` command that needs the daemon starts
it again. When boxes are running, the installer lists them and asks on your
terminal before it ends them. If you answer no, the installer replaces no
program and the daemon keeps running.
A daemon can also still run the old build after the installer replaces the
programs, for example when a `min` command started it again during the
upgrade. When that daemon runs boxes that your first answer did not cover,
the installer asks again. If you answer no, or no terminal is there to ask
on, the upgrade finishes and the old daemon keeps running. The installer
prints the command that stops it, and when it could list the boxes, a
second command that stops it after those boxes end.
A scripted upgrade can skip the question. Set `MINIMAL_INSTALL_FORCE_STOP=1`,
or give the installer the flag:

```shell
curl --proto "=https" --tlsv1.2 -fsSL https://go.minimal.dev/preview | sh -s -- --force-stop
```

The installer ends on a short summary of what it did. To see each file it
installed and where it keeps its install record, give it `-v`. `--help`
lists every option.

An upgrade from 0.8 needs only the install command. 0.8 read the older
spellings `[session]`, `[params]`, `vars` and `vars_lenient` with a hint, and
warned about `profile`. 0.9 refuses each of them with exit code 3, and the
error names the change to make.
[Legacy tables](../reference/minimal-dot-toml.md#legacy) lists them.

To upgrade a 0.7 install, read [Upgrade from 0.7](./upgrade-from-0-7.md)
first. 0.7 cannot read the box state that 0.8 and later write. That page says
how to go back to 0.7 with your boxes.

## Uninstall

Run the uninstall from the channel that you installed from. Each channel
serves the installer of the release that is on it, and an installer from 0.7
cannot stop a daemon from 0.8 or later. For an install from `stable`, use
`stable` in place of `preview`. For a development build, use `unstable`.

```shell
curl --proto "=https" --tlsv1.2 -fsSL https://go.minimal.dev/preview | sh -s -- --uninstall
```

This removes every file a previous install placed, including the shell
integration. It stops your boxes and keeps them. Their files stay in the
state directory of Minimal, and a later install of Minimal 0.8 or later finds
them again.

The uninstall stops the Minimal daemon before it removes anything. When boxes
are running, it lists them and asks on your terminal before it ends them. With
`--force-stop`, it ends them without asking. The uninstall removes nothing and
prints the next step in these cases:

- You answer no.
- There is no terminal to ask on.
- The daemon still runs after the stop.
- The installer cannot tell whether the daemon still runs.

The uninstall accepts these flags:

- `--force` also removes files that you changed.
- `--purge` also deletes the data, state and cache directories of Minimal.
  That deletes every box and its files. The command names each box, with its
  state and project, and lists the directories, then asks before it deletes
  them. It can name the boxes only while the Minimal daemon runs, and
  otherwise says so. Without a terminal, it deletes them only with `--yes`.
- `--yes` answers the `--purge` question with yes.
- `--force-stop` ends running boxes without asking.
- `--dry-run` shows what the command removes, and removes nothing.
