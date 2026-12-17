---
title: Sandbox operations
description: "Commands of the min helper inside a box or a mip run sandbox, for packages, configuration checks, tasks, builds, outputs and ports."
---

# `min` commands

Inside a sandbox, `/usr/bin/min` is a helper, not the
[`min` CLI](./cli-min.md) that you run on the host. The host CLI
is not available inside a sandbox. The helper comes in these forms:

- **The box helper**, in every box that `minimald` hosts: session boxes and
  the boxes of `min task run`. Its `min task run` runs tasks started inside
  the box. A `min task run` on the host makes the task's command its box's
  first process and does not go through the helper.
- **The `mip run` helper**, in the sandbox of a task that
  [`mip run`](./cli-mip.md#run) runs, on Linux only. It has fewer commands.

In a box, run `min --help` to print the helper's commands by group. Add
`--help` to a command to print its usage, its flags and an example. The
`mip run` helper has no top-level
`--help`. Run `min` there with no arguments: it prints its commands on
stderr and exits 1.

| Command | Box helper | `mip run` helper |
|---------|------------|------------------|
| [`add`](#add) | Yes | Yes, with `--task` |
| [`package search`](#search) | Yes | Yes |
| [`check`](#check) | Yes | Yes |
| [`task run`](#run) | Yes | Yes |
| [`package build`](#package-build) | Yes | No |
| [`package patched-build`](#package-patched-build) | Yes | Yes |
| [`materialize`](#materialize) | Yes | No |
| [`net expose`](#net-expose) | Yes | No |

`min pkg` is an alias of `min package` in both helpers.

## Commands

### `add [FLAG] <PACKAGES...>` {#add}

Installs packages into the running sandbox. Whether `min add` also records
them in `minimal.toml` depends on the flag and on the helper, as the table
and the list below say. `min package add` is the same
command.

| Flag | Description |
|------|-------------|
| `--box` | Box helper only. Also add the packages to the `packages` list of `[defaults.session]` |
| `--session` | In a box, the same as `--box`. In a `mip run` sandbox, install the packages without a record |
| `--runtime` | Also add the packages to `stack.runtime_packages` |
| `--build` | Also add the packages to `stack.build_packages` |
| `--task` | `mip run` helper only. Also add the packages to the packages of the task that is running |

With no flag, the two helpers do different things:

- In a box, `min add <pkg>` is `min add --box <pkg>`. It installs the
  package and records it in the `packages` list of `[defaults.session]` in
  the box's `minimal.toml`. A top-level `[session]` table from an older
  `minimal.toml` moves under `[defaults]` when `min add` writes the file.
- In a `mip run` sandbox, `min add <pkg>` installs the package for this
  sandbox only and leaves `minimal.toml` unchanged. It prints a line that
  says so.

In a box, `min add --session <pkg>` does what `min add --box <pkg>` does.
It first prints a line on stderr that names `min add --box` with the same
packages.

A package that sets environment variables prints an `export` line. Run it
to apply the variables in your current shell.

`min add` is the in-sandbox counterpart of [`mip add`](./cli-mip.md#add).
The flags differ: `mip add` requires one of `--runtime`, `--build`, or
`--task <TASK>`.

### `package search <TERM>` {#search}

Lists up to eight packages whose names are closest to the search term.
`min search` is the same command.

### `check [<OPTIONS>] [FILTER_NAMES...]` {#check}

Checks the Minimal configuration: packages and stacks.

| Flag | Description |
|------|-------------|
| `--fix` | Try to fix each issue that it finds |
| `--packages` | Check packages defined in the codebase |
| `--stacks` | Check stacks defined in the codebase |

With no type flag, `min check` checks packages and stacks.

With filter names, `min check` checks each package or stack whose name
matches one of them.

`min check` is the in-sandbox equivalent of [`mip check`](./cli-mip.md#check),
with fewer flags. It has no `--skip-checkers` and no short flags.

### `task run <TASK_NAME> [<ARGS>...]` {#run}

Runs the task and passes it the arguments. `min run` is the same command.

In a box, the task's command runs as a process of that box, as a command
that `min box exec` runs does. The command gets what the box has: its files,
network, variables and secrets. Minimal builds no sandbox for the task, and
it installs, mounts and opens nothing for it. The helper reads the
task from the box's copy of `minimal.toml`, which any process in the box can
edit. An edited task gains nothing, because a task that runs gets only what
the box already has.

The command's stdin is the helper's stdin when that is a pipe or a file.
Otherwise the command reads an empty stdin.

The run ends when the task's command exits. A job that the command leaves
running in the background does not hold the run. The job runs on as a process
of the box, and Minimal drops what it prints after the run ends.

The box's `min` answers other requests while a task runs. A task can run
`min add` or `min task run` itself.

The helper refuses a task that sets something the box does not provide. It
exits 2 and prints the reason and the command that runs the task in a box of
its own: `min task run <task>` on the host. On a VM-backed host that command
refuses `own_ip` for a task whose box has no written name. See
[Networking](./tasks.md#networking). The helper refuses a task that:

- lists a package that the box can install and has not installed. The
  task's packages include those that its type and `[defaults]` list. The
  message names those packages and the command that installs them:
  `min add <package>` in the box. Run it, then run the task again.
- lists a package that the box cannot install as the project now defines it.
  This happens when the definition of the package, or of a package it needs
  at run time, changed after the box started, or when the project gained the
  package after the box started. `min add` in
  the box does not install it, so the message names only the host command.
- sets a `network` key to a value other than the one the box runs with. The
  task's `network` is the one that its own table, its type and `[defaults]`
  give it. A task with no `network` from any of those runs. The helper
  compares the task with the `mode` and `egress` rules that the box started
  with. It does not read them from the box's copy of `minimal.toml`. A task
  that sets `egress` runs only in a box that has the same rules. Stricter
  rules and wider rules are both refused. A task that sets another `network`
  key and no `egress` runs only in a box that has no egress rules.
  `network.uses` counts as the hosts and the secrets that its services give.
  A task that names a service runs only in a box that has both.
- sets `network.ingress`.
- declares a secret that the box does not hold with the same settings.
- declares an `attachments.dir` or `attachments.file` entry, in its own table,
  its type or `[defaults]`.
- sets a `state_key` other than the box's. The task's `state_key` can come
  from its type or from `[defaults]`. An empty `state_key` asks for a
  temporary `/state`, so the helper refuses it in a box that keeps its
  `/state` under a key.

A task's `timeout` applies to its command. You can write it as `timeout` or
as `execution.timeout`. When the command runs past it, Minimal stops the
command and the helper exits 124.

Three things stop a task's command before it exits: its `timeout`, a helper
that goes away (Ctrl-C, or a signal that ends `min task run`), and a stop of
the box. Each one sends SIGTERM to the command's process group and SIGKILL
two seconds later to what is left of the group. The first two stop nothing
else in the box. A process that the command moved out of its group with
`setsid` runs on until the box stops. A stop of the box stops the task's
command first and then every other process of the box, because the task is a
process of the box. A box that runs past its own timeout ends the same way.

In the sandbox of a `mip run` task, the helper runs the task in a new
sandbox.

You cannot run an interactive task from inside a sandbox. The helper refuses
it with `cannot run interactive tasks from within an environment`. Run it
from the host instead.

In a box, a task that sets [`inherit_cwd = true`](./tasks.md) starts in the
current directory when that directory is under `/workbench`. When the
directory is outside `/workbench`, the helper prints a line that says so,
and the task starts in `/workbench`. Any other task starts in `/workbench`.

From the shell that runs `min task run`, the task gets only the variables
that it declares with [`{ inherit = true }`](./tasks.md#env_vars). The
shell's other variables do not reach the task, and a declared variable that
the shell does not set makes Minimal refuse the run. In a box, the task also
gets the variables that the box sets for every command, and the task's own
`env_vars` take precedence over them.

When the helper's stdin is a pipe or a file, the task reads that stdin.
The helper exits with the task's exit code. When the connection closes
before the task reports its exit code, the helper prints an error and exits
125. Ctrl-C ends the helper with 130, and the helper does not print an
error.

`min task run` is the in-sandbox equivalent of [`mip run`](./cli-mip.md#run).

### `package build <PACKAGES...>` {#package-build}

Box helper only. Builds the packages in a clean room. The builds go into the
local cache. The `mip run` helper refuses the command.

| Flag | Description |
|------|-------------|
| `--rebuild` | Build the named packages even when a cache holds them |
| `--verbose` | Print each line of the build logs |

A build that you ask for inside a box runs in a build box. Its reach depends
on where the package comes from. A box that does not admit the network
refuses a project package that needs the network. See
[build boxes](./build-specs.md#build-boxes).

### `package patched-build <PACKAGE>` {#package-patched-build}

Builds the package in a clean room against the cached builds of its
dependencies. It does not rebuild those dependencies first. Use it to
iterate quickly on the build of one package.

It writes the result to the local cache, apart from the builds that a
normal build or install uses. A later patched build of a package that
depends on it uses it.

### `materialize [--arch <arch>] -o <out-file> <output-name>` {#materialize}

Box helper only. Writes an output that an
[`[outputs.<name>]`](./minimal-dot-toml.md#outputs) section of
`minimal.toml` declares. A relative `--output` path is relative to the
current directory.

| Flag | Short | Description |
|------|-------|-------------|
| `--output <PATH>` | `-o` | **(required)** The output file to write |
| `--arch <ARCH>` | | The architecture to build the output for, such as `amd64` or `arm64`. It takes precedence over the `arch` field in `minimal.toml` and the host default |

### `net expose <PORT>` {#net-expose}

Box helper only. Publishes `<PORT>` at the box's published address, so that
the host can reach it. Minimal decides the request against the stance that
`--dynamic-ingress` sets when the box starts, as
[`min session start`](./cli-min.md#session-start) describes.

- `allow` publishes a port inside `--dynamic-range` and refuses any other.
- `ask` puts the request to the terminal attached to the box. With no
  terminal attached, Minimal refuses the request at once.
- `deny`, or no stance, refuses the request.

Under `allow`, Minimal also publishes a port inside `--dynamic-range` when a
process in the box listens on it. A `min net expose` of that port succeeds.
It names the address that the port answers at and publishes nothing more.
That publication ends when the process stops listening on the port.

The stances apply only to a `--network own_ip` box. On a `host_ip` box (the
default), you do not need to expose the port. The box shares the host's
network and already answers at `<box>.min.internal:<PORT>`. Minimal refuses
the request from a `--network none` box. A refusal, or an `ask` that nobody
answers, names the next step. That step can be to start the box again with
the flags, or to run [`min net forward`](./cli-min.md#net-forward) on the
host.

`min net expose --public <PORT>` asks to publish the port outside the host.
Minimal refuses it on every host, with
`public exposure is not available on this host. Nothing was published.`
