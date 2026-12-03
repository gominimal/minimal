---
description: Install Minimal on Linux (x86_64/aarch64) or macOS (Apple Silicon).
---

# Install Minimal

## Linux

### Requirements

- **x86_64** or **aarch64** architecture
- Kernel 5.10 or later with unprivileged user namespaces enabled. Ubuntu 24.04
  and later restrict them by default. The
  [Linux host setup guide](../reference/linux-host-setup.md) has the fix.

### Install

```shell
curl --proto "=https" --tlsv1.2 -fsSL https://go.minimal.dev/stable | sh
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
curl --proto "=https" --tlsv1.2 -fsSL https://go.minimal.dev/stable | sh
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
them again. It accepts these flags:

- `--force` also removes files that you changed.
- `--purge` also deletes the data, state and cache directories of Minimal.
  That deletes every box and its files. The command lists the directories
  and asks before it deletes them. Without a terminal, it deletes them only
  with `--yes`.
- `--yes` answers the `--purge` question with yes.
- `--dry-run` shows what the command removes, and removes nothing.
