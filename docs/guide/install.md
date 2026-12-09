---
description: Install Minimal on Linux with an x86_64 or aarch64 processor, or on macOS with Apple Silicon.
---

# Install Minimal

## Linux

### Requirements

- An x86_64 or aarch64 processor.
- Kernel 5.10 or later with unprivileged user namespaces enabled. Ubuntu 24.04
  and later restrict them by default. The
  [Linux host setup guide](../reference/linux-host-setup.md) has the fix.

### Install

```shell
curl --proto "=https" --tlsv1.2 -fsSL https://go.minimal.dev/stable/docs | sh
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
curl --proto "=https" --tlsv1.2 -fsSL https://go.minimal.dev/stable/docs | sh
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
prints the command that stops it.
A scripted upgrade can skip the question. Set `MINIMAL_INSTALL_FORCE_STOP=1`,
or give the installer the flag:

```shell
curl --proto "=https" --tlsv1.2 -fsSL https://go.minimal.dev/stable | sh -s -- --force-stop
```

To upgrade a 0.7 install to 0.8, read
[Upgrade from 0.7](./upgrade-from-0-7.md) first. 0.7 cannot read the box
state that 0.8 writes. That page says how to go back to 0.7 with your boxes.

## Uninstall

Run the uninstall from the channel that you installed from. Each channel
serves the installer of the release that is on it, and an installer from 0.7
cannot stop a 0.8 daemon. For a development build, use `unstable` in place
of `stable`.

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
