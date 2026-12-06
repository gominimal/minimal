---
description: Loadouts are per-developer, session-level bundles of packages, environment variables, file patches, and lifecycle hooks that layer your personal environment on top of a project's shared config.
---

# Loadouts

A **loadout** is your personal layer on a session. The project's
[`minimal.toml`](../reference/minimal-dot-toml.md) describes what every
contributor's [session](./sessions.md) needs to build and run the code. A
loadout describes what *you* want on top of that: your editor, your terminal
multiplexer, your shell prompt, your dotfiles. When you start a session,
the loadout is layered in, so the environment comes up matching your muscle
memory without changing anything the rest of the team sees.

Loadouts are per-developer. Because they live in your user config directory
and not in the repository, they never travel with the project.
Two people working in the same codebase can start the same session
definition and still get their own editors, aliases, and prompts.

## How a loadout differs from `minimal.toml`

It helps to keep the two roles straight:

- The project's `minimal.toml` is **shared and checked in**. It is the
  contract for the codebase: the packages a build needs, the tasks everyone
  runs, the session baseline the project expects. Changing it changes the
  environment for every contributor.
- A loadout is **personal and local**. It is never committed to the project
  and never affects another developer. Deleting all your loadouts changes
  nothing about how the project builds or what its sessions require.

Both feed the same session, and the daemon merges them into one final
configuration when the session comes up. The project contribution and every
applied loadout compose together as peers: there is no override precedence,
so a loadout adds to the project rather than silently replacing parts of it.
If two contributors disagree on the same value, the start fails with a
conflict. (For the exact merge and conflict rules, see the
[loadout reference](../reference/loadouts.md).)

The `loadout_mode` of a box decides whether it takes loadouts. Sessions are
`open` by default and apply your loadouts, while tasks are `sealed` by default
and apply none. A task entry that sets `loadout_mode = "open"` applies your
default loadouts. `min` refuses `--loadout` on a sealed box.

## Where loadouts live

Loadouts live in your user config directory, in either of two layouts:

```
~/.config/minimal/loadouts/<name>.toml          # a loadout that is just a file
~/.config/minimal/loadouts/<name>/loadout.toml  # a loadout you keep in git
```

The directory is `$XDG_CONFIG_HOME/minimal/loadouts` when `XDG_CONFIG_HOME`
is an absolute path, and `~/.config/minimal/loadouts` otherwise. The rule is
the same on Linux and macOS. The global `--config-dir` flag overrides the base directory when
you need a non-default location.

The filesystem names the loadout. A file named `dev.toml` and a directory
named `dev/` holding a `loadout.toml` both define the loadout `dev` —
nothing inside the file names it, so renaming the file (or the directory)
renames the loadout. Defining one name both ways at once is an error rather
than a precedence rule.

Use the directory shape to keep a whole loadout in one directory you can
clone: its definition, the files it copies and its hook scripts.

```console
$ git clone git@example.com:you/helix-loadout ~/.config/minimal/loadouts/dev
```

Nothing else changes between the two, because a loadout's own directory is
`~/.config/minimal/loadouts/<name>/` either way. The
[reference](../reference/loadouts.md#where-loadouts-live) has the details.

The loadouts directory is not created for you: make it and add loadouts in
either shape to get started.

## What a loadout carries

A loadout can contribute four kinds of things to a session, and all four take
effect inside the session when it is activated.

### Packages

A list of package names brought into the session alongside the project's
baseline packages. This is how you land your editor and tools in the sandbox
without asking the project to depend on them:

```toml
packages = ["helix", "zellij"]
```

Packages compose as a set across all contributors, so listing something the
project already provides is harmless: duplicates are deduplicated.

### Environment variables

The `[env_vars]` table sets environment variables in the session. A value can
be a literal, or it can inherit from the host environment of the `min`
process, optionally with a fallback:

```toml
[env_vars]
EDITOR = "hx"
VISUAL = "hx"
```

A name holds only ASCII letters, digits and `_`, and does not start with a
digit. A loadout from 0.7 sets a `[vars]` table instead. Release 0.8 reads it
as `[env_vars]` and prints a hint that names the file. Release 0.9.0 and later
refuse it with exit 3. Rename `[vars]` to `[env_vars]`.

Environment variables are the main lever for interactive setup: your prompt
and a one-time banner travel through `[env_vars]`. bash, zsh and `sh` read
`PS1`. fish and nushell take their prompt from their own config. An rc
file is the other lever. The shell started by `min session attach` sources
the startup file you [patched](#file-patches) into the session home. That
includes bash's `.bashrc` (plain `sh` is the one exception: its startup file is the
daemon's `$ENV`). The [reference](../reference/loadouts.md#session-shell)
walks through both in detail.

### File patches

Patches copy files from your host into the session, which is how your
dotfiles arrive. Each entry pairs a host `source` (a path, a glob, or a list
of them) with a `dest` inside the session:

```toml
patches = [
    { dest = ".config/helix/config.toml", source = "~/dotfiles/helix/config.toml" },
    { dest = ".config/zellij/",           source = "~/dotfiles/zellij/**/*.kdl" },
]
```

`min` skips a source path that does not exist on your host, and the skip goes
to the log. A glob that matches no file adds nothing, and nothing goes to the
log. Activation does not fail in either case, so you can opportunistically patch a dotfile tree
that may not be present on every machine.

For files that exist only to serve one loadout, keep them beside it instead
and name them with `$LOADOUT_ROOT` — the directory next to the loadout file,
named after the loadout, which is also where its hook scripts live:

```toml
patches = [
    { dest = ".config/helix/config.toml", source = "$LOADOUT_ROOT/config.toml" },
]
```

That makes the loadout and its files one movable unit, with no absolute path
into your config directory to keep in sync. See the
[reference](../reference/loadouts.md#loadout_root) for the rules.

### Lifecycle hooks

Hooks run inside your session, with its packages, variables, files, and
network. Your own loadouts' hooks run without a check. A *project's* hooks run
only after you allow that project. An `allow` rule under `[hooks]` in your
[user policy](../reference/user-policy.md) does that, or a yes when `min`
asks. A hook is code that the project asks to run on your machine. `min session start
--no-hooks` turns them off for a session entirely.

Hooks are scripts declared to run at session transition points: `on_activate`
when the session comes up, `on_destroy` when it is torn down, `on_attach`
when you connect to it, and `on_detach` when you disconnect. Declare them to
warm a cache, fetch grammars, or clean up when you step away:

```toml
[[lifecycle_hooks]]
on_activate = { type = "inline", value = "hx --grammar fetch >/dev/null 2>&1 || true" }
```

Hooks from every applied loadout concatenate in declaration order. The
`on_activate` and `on_attach` hooks of the project run before those of your
loadouts. The `on_detach` and `on_destroy` hooks run in the reverse order.

### A complete example

Putting the pieces together, a loadout that sets up the helix editor and the
zellij multiplexer with your dotfiles looks like this:

```toml
description = "helix + zellij with my dotfiles"
packages    = ["helix", "zellij"]

patches = [
    { dest = ".config/helix/config.toml", source = "~/dotfiles/helix/config.toml" },
    { dest = ".config/zellij/",           source = "~/dotfiles/zellij/**/*.kdl" },
]

[env_vars]
EDITOR = "hx"

[[lifecycle_hooks]]
on_activate = { type = "inline", value = "hx --grammar fetch >/dev/null 2>&1 || true" }
```

Saved as `~/.config/minimal/loadouts/dev.toml` — or as
`~/.config/minimal/loadouts/dev/loadout.toml` — it is ready to apply.

## Applying a loadout

Name a loadout when you start a session with `--loadout`, which is
repeatable to stack several at once:

```console
$ min session start --loadout dev
$ min session start --loadout dev --loadout scratch
```

Loadouts are read and composed on the client, before the CLI contacts the
daemon, so a missing or malformed loadout file fails the start loudly and
immediately rather than producing a silently-empty session. When loadouts are
applied, the CLI prints `Applying loadouts: <names>` to stderr.

Applying a loadout is also the moment its contents are captured: files are
read once, inherited variables are resolved against your current host environment,
and the composed result is what the session runs with. Editing a loadout file
does not retroactively change sessions that already exist, so remove the
box with `min box rm --force <box>` and start a new one to pick up an edit.

To start a session with no loadouts at all, including skipping the defaults described
below, pass `--no-loadouts` (which conflicts with `--loadout`):

```console
$ min session start --no-loadouts
```

## Auto-applying with `default_loadouts`

Typing `--loadout dev` on every start gets old. Set the loadouts you
almost always want in the client config at `~/.config/minimal/config.toml`,
under a `[loadouts]` section:

```toml
[loadouts]
default_loadouts = ["dev", "fish"]
```

With this in place, a plain `min session start` applies `dev` and `fish`
automatically. The defaults are a convenience layer, and the start flags
take precedence over them:

1. `--no-loadouts` applies nothing, regardless of the config.
2. One or more `--loadout NAME` applies exactly those, and the config's
   `default_loadouts` are ignored for that start.
3. Neither flag applies the `default_loadouts` list. When that list is
   empty, the start applies your `default` loadout, or the built-in one when
   you have none. The built-in `default` sets a prompt and a banner. It does
   not add packages.

So the defaults are your baseline, `--loadout` is an explicit override for a
one-off session, and `--no-loadouts` is the clean-room escape hatch.

## Listing your loadouts

To see which loadouts you have and what each contributes, run:

```console
$ min loadout ls
```

`ls` is an alias for `min loadout list`. It lists every loadout in
both layouts, one row per loadout, with the name, description, and a per-kind
summary of what it contributes. It adds a row for the built-in `default`
unless you define your own:

```
  NAME                DESCRIPTION                           CONTRIBUTES
* dev                 helix + zellij with my dotfiles       2 pkg / 1 var / 2 patch
  extra                                                     1 pkg / 0 var / 0 patch
  default (built-in)  orientation banner and shaped prompt  0 pkg / 3 var / 0 patch

  default (built-in) applied when no loadouts are configured

* default (from `[loadouts].default_loadouts`)
```

Loadouts named in `default_loadouts` are marked with a leading `*`, so the
listing doubles as a quick check of what a plain `min session start` will pull in.
A loadout that fails to load stays out of the table. Its error names the file
and prints on stderr, and the command exits non-zero. Pass `--dir <DIR>` to list a
loadouts directory other than the default.

## Where to go next

- The [loadout reference](../reference/loadouts.md) has the full TOML schema
  for every field (`description`, `packages`, `[env_vars]`, `patches`,
  `[[lifecycle_hooks]]`, and the rest), the client config keys, and the exact
  composition and conflict rules.
- [Sessions](./sessions.md) explains the session model that loadouts layer
  onto: activation, attaching, and teardown.
