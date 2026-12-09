---
description: Migrating a project from Minimal v0.4.1 or earlier to sessions, and from 0.7 to the box commands of 0.8, on Linux and macOS.
---

# Minimal Sessions Migration Guide

If you are on a release **older than v0.5.0**, update your configuration to use sessions. If you are on 0.7, read [Upgrading from 0.7](#upgrading-from-07). Check your version with `minimal --version` or `min --version`.

## Upgrading from 0.7

Release 0.8 removes the 0.7 session commands that the box commands replace.
The command that activated a session and the one that destroyed it are two of
them. `min` refuses each one with exit code 2 and runs nothing. The refusal
names the command to use in its place. [Old command names](../concepts/sessions.md#old-command-names)
lists each one with its replacement. [Upgrade from 0.7 to 0.8](./install.md#upgrade-from-07-to-08)
says what else changes, and how to keep your boxes.

## Upgrading from v0.4.1 or earlier

The Minimal command is `min`. It does not conflict with the legacy `minimal` command. Run non-interactive tasks with `min task run <name>`, or with `mip run <name>` on Linux.

To install `min`, see [install](./install.md). If you no longer need `minimal`, uninstall it with:
```shell
./.minimal/shim/uninstall.sh
```

### Linux: use `mip` in place of `minimal`

To keep ephemeral build systems on Linux working, the `min` installer also installs `mip` (Minimal-In-Process), which is functionally identical to `minimal`. Update any scripts using `minimal` to use `mip` instead — see [cli-mip](../reference/cli-mip.md) for full docs.

| Old | New |
|---|---|
| `minimal run` | `mip run` |
| `minimal update` | `mip update` |
| `minimal add` | `mip add` |
| `minimal status` | `mip status` |
| `minimal build` | `mip package build` |
| `minimal test` | No `mip test`. Run the test task with `mip run <task>` |
| `minimal materialize` | `mip materialize` |
| `minimal package` | `mip package` |
| `minimal cache` | `mip cache` |
| `minimal check` | `mip check` |
| `minimal dep` | `mip package dep` |
| `minimal completions` | `mip completions` |
| `minimal help` | `mip help` |

The in-VM command `min add` is unchanged.

## Changes to `minimal.toml`

Prior to v0.5.0, `minimal.toml` had five sections: `upstream`, `harness`, `defaults`, `outputs`, and `tasks`.

| Section | Status |
|---|---|
| `[upstream]` | Unchanged |
| `[harness]` | Renamed to [`[stack]`](../concepts/stacks.md). A `minimal.toml` with `[harness]` fails to parse |
| `[defaults]` | `profile` deprecated (see [Profiles](#profiles)) |
| `[outputs]` | Unchanged |
| `[tasks]` | Tasks that set `interactive = true` move to [sessions](#sessions). Non-interactive tasks (test, build) stay tasks |

### Sessions

A session is an interactive environment. Move each task that sets `interactive = true`, such as a shell or an interactive agent, to `[defaults.session]` or to a `[sessions.<name>]` entry. Left in `[tasks]`, such a task fails to load, with exit code 3. From a session entry, `min` takes the packages, environment variables, patches and hooks, and attaches you to a shell. It does not run a command, so start an agent from that shell, such as `claude` after `min session start`. [The session configuration reference](../reference/minimal-dot-toml.md#session) says how. A project can declare more than one session entry, and `min session start <entry>` starts one of them:

```shell
min session start --detach       # creates a session, prints its ID
min session attach <session ID>  # enters an existing session
min session start                # creates and enters a session in one step
```

### From 0.7

Release 0.8 moves two spellings that a 0.7 `minimal.toml` uses:

- `[session]` becomes `[defaults.session]`, and its
  `[[session.lifecycle_hooks]]` become `[[defaults.session.lifecycle_hooks]]`.
<<<<<<< HEAD
- `state_key` and `profile` under `[defaults]` move to `[defaults.task]`. A
  `state_key` there applies to tasks only.
- `[params]` becomes `[args]`.

`profile` is deprecated: profiles were removed. Release 0.8 still starts a
box from a table that sets `profile`, and loading the file prints a warning
that names the table. List the packages a box needs in `packages` instead.
=======
- `[params]` becomes `[args]`.

`state_key` under `[defaults]` stays where it is. It now applies to every
box of the project, sessions included, so they all share one `/state`.

Profiles were removed. A start or `min box spec` of an entry fails with exit
code 3 when a table that the entry takes its settings from sets `profile`.
List the packages a box needs in `packages` instead.
>>>>>>> 60aece1 (fix(minimal): create a task box through the session create path (#4118))

Release 0.8 also renames the variable keys, in `minimal.toml` and in each
loadout file:

- `vars` becomes `env_vars` in the same table. A loadout's `[vars]` becomes
  `[env_vars]`.
- Each `vars_lenient` entry becomes `<name> = <value>` in `env_vars`.
  `env_vars` refuses a name that is not POSIX-shaped, such as `A-B`, with
  exit code 3. Rename such a variable to a POSIX-shaped name, such as `A_B`.
  Then update each script and file that reads the old name.

Release 0.8 still reads each older spelling, and prints a hint that names the
change each time it reads one. A loadout's hint names the loadout file. Release 0.9.0 and later refuse each one: `min`
exits with code 3, and `mip` exits with code 1.
[Legacy tables](../reference/minimal-dot-toml.md#legacy) in the reference
lists them.

A file edited by hand can have both `[session]` and `[defaults.session]`.
TOML refuses a file that declares a table twice, so do not rename `[session]`
in that file. Move each of its keys into
`[defaults.session]` instead:

- For a list that both tables set, such as `packages`, keep the items of
  `[session]` first, then the items of `[defaults.session]`, each item once.
- For any other key that both tables set, keep the value in
  `[defaults.session]`.

A 0.7 file:

```toml
[defaults]
state_key = "dev"

[session]
packages = ["base", "git"]

[[session.lifecycle_hooks]]
on_activate = { type = "inline", value = "./scripts/setup.sh" }

[params]
region = { type = "string", default = "us-east-1" }
```

The same file for 0.8:

```toml
[defaults]
state_key = "dev"

[defaults.session]
packages = ["base", "git"]

[[defaults.session.lifecycle_hooks]]
on_activate = { type = "inline", value = "./scripts/setup.sh" }

[args]
region = { type = "string", default = "us-east-1" }
```

## Profiles

Move each `profile` key to every place that used the profile. A session entry
does not give packages or variables to a task.

- For sessions: `profile.env_vars` → `defaults.session.env_vars`, and
  `profile.packages` → `defaults.session.packages`.
- For tasks: `profile.packages` → `defaults.task.packages`, and
  `profile.env_vars` → `env_vars` under each `[tasks.<name>]`. A task box
  does not get `env_vars` from `[defaults]` or `[defaults.task]`
  ([#3266](https://github.com/gominimal/minimal/issues/3266)).

See [the session configuration reference](../reference/minimal-dot-toml.md#session) for how to define a session.
