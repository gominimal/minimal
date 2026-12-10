---
title: Loadouts
description: "Per-developer loadout reference: the loadout TOML schema, config-directory layout, min CLI flags, client config, and how loadouts compose into sessions."
---

# Loadouts

A loadout is a per-developer bundle of packages, environment variables, file
patches, lifecycle hooks, and trusted CA certificates that the [`min` session CLI](./cli-min.md) layers
into the sessions it activates. The project's
[`minimal.toml`](./minimal-dot-toml.md) describes what every contributor's
session needs; a loadout carries what *you* want on top (your editor,
terminal multiplexer, shell config, and dotfiles) so each development
environment comes up matching your muscle memory.

The `loadout_mode` of a box decides whether it takes loadouts. Sessions are
`open` by default and apply your loadouts, while tasks are `sealed` by default
and apply none. An entry of the type `box`, a `[boxes.<name>]` entry with no
`type`, is `open` by default, as a session is, and `loadout_mode = "sealed"`
on it applies none. A task entry that sets
`loadout_mode = "open"` applies your default loadouts, and `--no-loadouts` turns them off for that run. `min`
refuses `--loadout` on a sealed box. A task declares its own
`packages`, `env_vars` and `patches`, as [Tasks](./tasks.md) describes.

## Where loadouts live

Loadouts live under `<config>/minimal/loadouts/`, in either of two layouts:

```
<config>/minimal/loadouts/<name>.toml          # a loadout that is just a file
<config>/minimal/loadouts/<name>/loadout.toml  # a loadout you keep in git
```

`<config>` is `$XDG_CONFIG_HOME` when `XDG_CONFIG_HOME` is an absolute path,
and `$HOME/.config` otherwise. The rule is the same on Linux and macOS. The global
[`--config-dir`](./cli-min.md#global-flags) flag overrides the base, and
`min dirs` prints the resolved loadouts directory.

The two layouts are equivalent in every way but where the bytes sit. Pick the
second when you want the whole loadout — its definition, the files it
[ships](#loadout_root), its [hook scripts](#lifecycle_hooks) — to be one
self-contained directory you can put under version control:

```console
$ git clone git@example.com:you/helix-loadout ~/.config/minimal/loadouts/dev
$ min session start --loadout dev
```

Nothing else changes between them, because a loadout's own directory is
`<config>/minimal/loadouts/<name>/` under both — see
[`$LOADOUT_ROOT`](#loadout_root). To migrate an existing loadout, move it
inside the directory its files already live in:

```console
$ cd ~/.config/minimal/loadouts && mkdir -p dev && mv dev.toml dev/loadout.toml
```

The **filesystem** names the loadout — the filename stem for `<name>.toml`, the
directory name for `<name>/loadout.toml`:

- Nothing inside the file names it, so renaming the file (or the directory)
  renames the loadout.
- Names are trimmed and must be usable as a single directory entry: non-empty,
  neither `.` nor `..`, and with no `/`, `\`, or NUL characters. (A dot is only
  special as the whole name — `dev.v2` is fine.)
- A file that still carries the old `name` field loads anyway, with a
  warning that the field is no longer required. If the declared name
  disagrees with the filename, the warning says so and the filename wins;
  the declared name is discarded.
- Defining one name in **both** layouts at once is an error, not a
  precedence rule. `min loadout list` names both files and exits non-zero, and
  so does an activation that selects the name — whichever file lost would
  otherwise go on looking live while having no effect.

The directory is not created automatically; create it and add loadouts in
either shape to get started.

Two things to know if you do version-control a loadout:

- A cloned `<name>/` contains a `.git` directory, which a broad
  `$LOADOUT_ROOT/**/*` patch source would sweep into your session along with
  everything else. Prefer patterns that name what you actually want.
- `<name>/` must be a real directory, not a symlink into a dotfiles repo
  elsewhere: a loadout's [external hook scripts](#lifecycle_hooks) refuse a
  symlinked anchor, so they would fail to resolve. Clone into
  `loadouts/<name>/` directly.

## Example

A loadout that brings in the helix editor and zellij multiplexer, wired up
with the user's dotfiles:

```toml
description = "helix + zellij with my dotfiles"
packages    = ["helix", "zellij"]

patches = [
    # Helix: single config files plus a themes directory.
    { dest = ".config/helix/config.toml", source = "~/dotfiles/helix/config.toml" },
    { dest = ".config/helix/languages.toml", source = "~/dotfiles/helix/languages.toml" },
    { dest = ".config/helix/themes/", source = "~/dotfiles/helix/themes/**/*.toml" },

    # Zellij: single config file plus a layouts directory.
    { dest = ".config/zellij/config.kdl", source = "~/dotfiles/zellij/config.kdl" },
    { dest = ".config/zellij/layouts/", source = "~/dotfiles/zellij/layouts/**/*.kdl" },
]

[env_vars]
EDITOR    = "hx"
VISUAL    = "hx"

# Declared to warm helix's tree-sitter grammar cache when the session
# comes up. Best-effort; failures don't tank activation.
[[lifecycle_hooks]]
on_activate = { type = "inline", value = "hx --grammar fetch >/dev/null 2>&1 || true" }
```

`[[lifecycle_hooks]]` is top-level here because this is a loadout; in a
project `minimal.toml` the same hooks nest under `[defaults.session]`, written
`[[defaults.session.lifecycle_hooks]]`.

Saved as `<config>/minimal/loadouts/dev.toml`, this is applied with
`min session start --loadout dev`, or automatically via
[`default_loadouts`](#client-config).

## Loadout schema

### `name` - The loadout's identifier

_Not a field. Comes from the filename_

A loadout is identified by its filename stem — `dev.toml` is the loadout
`dev` — which is what selection and error messages show.

The field itself is obsolete. A file that still declares one loads with a
warning that it is no longer required, and the filename is used regardless:

```toml
# Delete this line; the file is already named `dev.toml`.
name = "dev"
```

### `description` - Describe the loadout

_Optional_

Free-form text, shown alongside the name in `min loadout list`.

```toml
description = "Editor + terminal multiplexer"
```

### `packages` - Packages to bring into the session

_Optional_

Package names installed into the session, in addition to the session's
baseline packages and anything the project contributes. Duplicates across
contributors are deduplicated.

```toml
packages = ["helix", "zellij"]
```

Activation checks each name against the packages that the project and its
`[upstream]` pin declare. An unknown name stops the activation with
`no such package: <name>`. When the project pins a git `[upstream]`, the
refusal also names the upstream repo and the short `locked_commit`. A package
that is newer than that commit is unknown until the pin moves. Run
`min update` to move the pin, then activate again.

### `[env_vars]` - Environment variables {#env_vars}

_Optional_

Variables set in the session environment. `[env_vars]` is the one table
that sets them. A name holds only ASCII letters, digits and `_`, and does
not start with a digit. Each value takes one of three forms:

```toml
[env_vars]
EDITOR = "hx"                                # literal value
PAGER   = { inherit = true, default = "less" }  # inherit, with fallback
MUXER = { inherit = true }               # inherit from the host env
```

- A **literal** string sets the variable to that value.
- `PATH` is the one exception to literal values. A `PATH` that contains
  `$PATH` or `${PATH}` expands that reference to the session's default
  `PATH`. So `PATH = "/opt/bin:$PATH"` puts `/opt/bin` before the default
  directories instead of replacing them. A `PATH` without a reference stays
  verbatim, and every other variable stays literal.
- `{ inherit = true }` passes the variable through from the environment of
  the `min` process on the host. If the host does not have it set, the
  variable is dropped from the session (with a warning) rather than failing
  activation, so opportunistically inheriting things like `COLORTERM` is
  safe. `TERM` is not worth inheriting: the daemon sets it from the terminal
  you attach from and keeps it current, above anything a loadout composes —
  see [The attached terminal](#attached-terminal).
- `{ inherit = true, default = "..." }` inherits, falling back to `default`
  when the host does not have the variable set.

`inherit = false` is rejected; omit the variable instead.

The warn-and-drop rule is a loadout relaxation, not a property of the
spelling. The same `{ inherit = true }` in a project's
[`[defaults.session.env_vars]`](./minimal-dot-toml.md#session) is **required**: an unset
host variable there fails activation instead of being dropped. A project is
declaring what every contributor needs, where a loadout is declaring what one
developer would like. See
[Where `{ inherit = true }` differs](./minimal-dot-toml.md#inherit-divergence)
for the rule on every surface that accepts the form.

#### Retired keys {#retired-var-keys}

A 0.7 loadout sets variables in a `[vars]` table, and names that were not
POSIX-shaped in a `[[vars_lenient]]` table. Release 0.8 reads `[vars]` as
`[env_vars]`. It reads each `[[vars_lenient]]` entry as `<name> = <value>`
in `[env_vars]`. Each time it reads one of these keys, the start prints a
hint that names the loadout file and the change to make.
`min box spec <entry>` prints the same hint. Release 0.9.0 and later refuse
both keys with exit code 3 and a hint that names the same change. To fix a loadout, rename
`[vars]` to `[env_vars]`.

`[env_vars]` refuses a name that is not POSIX-shaped. So 0.8 refuses a
`[[vars_lenient]]` name such as `A-B` with exit code 3, and the error names
the variable. Rename the variable to a POSIX-shaped name, such as `A_B`.
Then update each script and file that reads the old name.

A name that `[env_vars]` and `[vars]` both set must have one value. Two
different values fail the start with exit code 3. The error names the file
and the variable.

`minimal.toml` reads its own `vars` and `vars_lenient` the same way. See
[Legacy tables](./minimal-dot-toml.md#legacy).

A name in `[env_vars]` that is empty, holds any other character, or
starts with a digit fails in the same way, with exit code 3. The error
names the variable and the file.

### `patches` - Files copied from the host into the session {#patches}

_Optional_

Each row names a `source` on the host and a `dest` inside the session,
with an optional `description`.

```toml
patches = [
    { dest = ".psqlrc", source = "~/dotfiles/psqlrc" },
    { dest = "certs/",    source = "~/ca/*.pem" },
    { dest = ".config/nvim/", source = "~/dotfiles/nvim/**/*.lua" },
]
```

**`source`** is a host path or glob pattern, or a list of them (a list
fans out into one independent patch per entry, each sharing the `dest` --
so list entries only make sense with per-entry dests or glob entries):

- A leading `~` expands to the host home directory. `$NAME` / `${NAME}`
  references (including `$HOME`) resolve against the session's
  already-resolved variables (declared in `[env_vars]`); referencing an
  undefined name is an error. `$$` is a literal `$`.
- `$LOADOUT_ROOT` expands to the loadout's own directory, for files you
  ship beside the loadout itself — see
  [`$LOADOUT_ROOT`](#loadout_root) below.
- After expansion the path must be absolute; anchor home-relative sources
  with `~/`.
- Glob patterns must have a literal directory prefix to walk from:
  `~/dotfiles/**/*.lua` is fine, a bare `**/*.pem` is rejected.
- A plain directory path (no glob metacharacters) is shorthand for
  `dir/**/*`: `source = "~/dotfiles"` copies the whole tree. Common
  VCS and dependency directories (`.git`, `.hg`, `.svn`, `CVS`, `.jj`,
  `node_modules`) are excluded by default, and the total size of a
  plain-directory source is capped at 100 MiB — a larger tree fails the
  activation rather than being copied silently. Use an explicit glob to
  narrow the copy.
- `..` components are rejected wherever they appear.
- A source path that does not exist on the host is dropped with a warning
  at activation rather than failing it, so opportunistically patching a
  dotfile tree the host may not have is safe. Other enumeration failures
  (permission denied, unreadable entries) still fail the composition.

**`dest`** is interpreted relative to the session user's home directory.
Absolute paths and `..` components are rejected. For a literal (non-glob)
source, `dest` is used verbatim as the destination file path; for glob
sources, `dest` is the destination directory and each match's path under
the walk root is appended to it.

By default the walker does not follow symlinks while enumerating glob
matches; see [`follow_symlinks`](#follow_symlinks) and the
[client config](#client-config).

**Permissions** carry across. A patched file lands with the source file's
own permission bits, so a script stays executable and a `0600` key stays
readable only by you. Two qualifications:

- Preservation is exact, which cuts both ways: a read-only source (a
  `0444` file, or a dotfile symlinked into a read-only store) lands
  read-only, and editing it in the session takes a `chmod` first.
- `setuid`, `setgid`, and the sticky bit are dropped; the nine standard
  permission bits are what survives.

Ownership is not carried and cannot be: every file in the session belongs
to the session user, whatever it was owned by on your host.

#### `$LOADOUT_ROOT` - Files shipped with the loadout {#loadout_root}

Not every file a loadout patches in belongs in your dotfiles. For the ones
that exist only to serve this loadout, keep them beside it and name them
with `$LOADOUT_ROOT`, which expands to a directory named after the loadout --
the same directory its [external hook scripts](#lifecycle_hooks) resolve
against.

That directory is `<config>/minimal/loadouts/<name>/` under
[either layout](#where-loadouts-live). With a flat `dev.toml` it sits beside
the file; with `dev/loadout.toml` it *is* the directory the definition lives
in, which is what makes a loadout and its files one version-controllable tree:

```
<config>/minimal/loadouts/        <config>/minimal/loadouts/
├── dev.toml                      └── dev/
└── dev/                              ├── loadout.toml
    ├── config.toml                   ├── config.toml
    └── themes/                       └── themes/
        └── nord.toml                     └── nord.toml
```

```toml
patches = [
    { dest = ".config/helix/config.toml", source = "$LOADOUT_ROOT/config.toml" },
    { dest = ".config/helix/themes/",     source = "$LOADOUT_ROOT/themes/**/*.toml" },
]
```

It resolves against the loadouts directory actually in use, so a
`--config-dir` or `$XDG_CONFIG_HOME` that moves your config takes the
loadout's files with it -- which a hard-coded `~/.config/minimal/loadouts/dev/`
would not. It is derived from the loadout's *name*, so it is also the same
directory whichever layout the loadout is filed in.

Details worth knowing:

- The reference is **only** available in the `source` of a patch a loadout
  declared. In a [user policy](./user-policy.md) pattern, or in a patch a
  project declared, it fails the activation rather than resolving to some
  other declarer's directory. `dest` is a path inside the session, so it has
  no use for it either.
- The name is **reserved** here: a loadout that also declares a
  `LOADOUT_ROOT` variable still patches from its own directory. The variable
  reaches the session normally -- only patch sources ignore it.
- `$LOADOUT_ROOT` alone names a directory, which is a plain-directory
  source: it copies the whole tree (equivalent to `$LOADOUT_ROOT/**/*`),
  with the default VCS/dependency directory excludes and the 100 MiB size
  cap applied. Write an explicit glob to narrow the copy.
- The directory is optional. A loadout that never references it does not
  need one, and -- like any other source -- a path that isn't there is
  skipped with a warning rather than failing the activation.

### `[[lifecycle_hooks]]` - Scripts at session transition points {#lifecycle_hooks}

_Optional_

Each hook groups up to four scripts — `on_activate` when the session is
created, `on_destroy` when it is destroyed, `on_attach` when you connect,
and `on_detach` when you disconnect — and at least one must be present. An
optional `description` labels the hook. Scripts are either inline or a path
to a file:

```toml
[[lifecycle_hooks]]
description = "warm caches"
on_activate = { type = "inline",   value = "cargo fetch || true" }
on_detach   = { type = "external", value = "./cleanup.sh", timeout = 120 }
```

Each script may set a `timeout` in whole seconds, defaulting to 60 and
capped at 300; a script that exceeds the cap is rejected when the file is
parsed.

Scripts run under POSIX `sh` unless they open with a shebang, in which case
they run under what it names — so a hook can be written in whatever you
already think in:

```toml
[[lifecycle_hooks]]
on_activate = { type = "inline", value = "#!/usr/bin/env fish\nset -gx ...\n" }
on_detach   = { type = "external", value = "./teardown.py" }   # #!/usr/bin/env python3
```

The interpreter must be present *in the session*, and it is handed the
script on standard input rather than as a file. That covers every shell and
scripting language in common use; it does not cover one that insists on a
file argument (`awk -f`). The shebang is parsed the way the kernel parses
one — the interpreter is the first word, everything after it is a single
argument (so `#!/usr/bin/env -S python3 -u` works, `-S` and all), and there
is no quoting, so an interpreter path cannot contain spaces. Give an
absolute path or a bare command for `env` to find: a relative path would
resolve against the daemon, not the session. Default to POSIX `sh` where you
can — it is the one interpreter a session is guaranteed to have.

External script paths must be relative (absolute paths and `..` components
are rejected at parse time). A loadout's scripts are anchored at the directory
named after the loadout — so `dev.toml`'s scripts live in `dev/`, and a
`dev/loadout.toml`'s live beside it:

```
<config>/minimal/loadouts/        <config>/minimal/loadouts/
├── dev.toml                      └── dev/
└── dev/                              ├── loadout.toml
    ├── activate.sh                   ├── activate.sh
    └── teardown.sh                   └── teardown.sh
```

This is the same directory [`$LOADOUT_ROOT`](#loadout_root) names, so a
loadout's scripts and the files it patches in live together.

A script must resolve to a regular file inside that directory. Symlinks are
rejected rather than followed, at every path component *and at the directory
itself* — a symlink is the one way a path that passes every other check could
still reach outside the anchor. (This is why a version-controlled loadout
directory has to be a real checkout rather than a symlink into a dotfiles
repo.) All of this is checked on your machine before a session is created,
so a mistyped path fails immediately and names the file.

Hooks from multiple contributors concatenate in declaration order, and run in
that order for the setup transitions (`on_activate`, `on_attach`) and in
reverse for the teardown ones (`on_destroy`, `on_detach`) — so a project sets
up before your loadouts and tears down after them.

They execute inside the running session, sharing its packages, variables,
files, and network. `on_attach` runs on the terminal you are attached to, so
its output reaches you and `[ -t 1 ]` is true. The other three have no
terminal and their output is captured into the daemon log — `on_detach`
included, because the shell it would have run on is often the very thing
that just went away (leaving a session by exiting its shell is a detach).

On top of the session's own variables, each hook is given a few describing
the run it is part of:

| Variable | Value |
|---|---|
| `MINIMAL_SESSION_ID` | The session's id. |
| `MINIMAL_SESSION_NAME` | Its display name. |
| `MINIMAL_HOOK_EVENT` | The transition: `on_activate`, `on_destroy`, `on_attach`, or `on_detach`. |
| `MINIMAL_HOOK_SOURCE_KIND` | `loadout` or `project` — for branching. |
| `MINIMAL_HOOK_SOURCE_NAME` | The loadout's name, or the project's path as you refer to it on your own machine (not the daemon's copy of the tree). |
| `MINIMAL_HOOK_INDEX` / `MINIMAL_HOOK_COUNT` | Position within this transition's run, 1-based — for logging, e.g. `[2/3]`. |

Each teardown transition runs all of its hooks under a **single shared time
budget** rather than giving each one its own timeout — `on_detach` and
`on_destroy` get a budget each, not one between them. A session has to stay
destroyable, and per-script caps alone would let enough hooks add up to hold
one open. A hook that runs into the end of the budget is cut short and says
so, and one the budget leaves no room for at all is reported as not run —
either way the log distinguishes it from a hook that exhausted its own
`timeout`, and teardown continues.

A failing `on_activate` **fails the activation** — the session does not become
attachable, and the error names the hook and what it printed. The other three
never block their transition: a failing attach, detach, or destroy hook is
logged and the session carries on. A session must always be attachable and
always destroyable.

`on_failure` was an earlier spelling that never executed; it has been
removed. A hook file that still declares it is rejected with an error
pointing at `on_destroy`.

### `trusted_cas` - CA certificates your boxes trust {#trusted_cas}

_Optional_

CA certificates that a box with this loadout trusts beside the public roots
its packages install. Each item names one source, as in
[`minimal.toml`](./minimal-dot-toml.md#trusted_cas): `keychain` (a
certificate in your machine's native store, by name), `file` (a PEM or DER
file) or `pem` (the PEM text, inline). A relative `file` path starts at the
directory of the loadout file.

```toml
trusted_cas = [{ keychain = "Example Corp Root CA" }]
```

A loadout adds its certificates only to a box whose `loadout_mode` is
`open`, and they join the ones the project names. The same checks apply as
in `minimal.toml`, and a failed one ends the command with exit code 3,
naming the loadout. A loadout cannot set `infrastructure_cas`, and a loadout
that sets it fails with exit code 3.

For a CA that every box you create needs, such as the root of your
organization's TLS-inspecting proxy, use the `trusted_cas` of
[`config.toml`](#client-config) instead: it applies whatever the box's
`loadout_mode`.

### `follow_symlinks` - Symlink handling for patch sources {#follow_symlinks}

_Optional_

Overrides the client-wide `[loadouts].follow_symlinks` setting (see
[client config](#client-config)) for this loadout's patches only. When
unset, the client-wide setting applies.

```toml
follow_symlinks = true
```

## Selecting loadouts at activation

[`min session start`](./cli-min.md#session-start) decides which loadouts to apply
from two flags:

| Flag | Description |
|------|-------------|
| `--loadout <NAME>` | Apply the named loadout from `<config>/minimal/loadouts/<NAME>.toml` or `<config>/minimal/loadouts/<NAME>/loadout.toml`. Repeatable. If given, the config file's `default_loadouts` are ignored |
| `--no-loadouts` | Apply no loadouts at all. Conflicts with `--loadout` |

Resolution order:

1. `--no-loadouts`: nothing is applied, regardless of configuration.
2. One or more `--loadout NAME`: exactly the named loadouts are applied.
3. Neither flag: the `[loadouts].default_loadouts` list from the
   [client config](#client-config) is applied.
4. Neither flag and an empty `default_loadouts`: `min` applies the
   [`default` loadout](#default-loadout) when one exists, in either
   layout. Otherwise it applies none.

Loadouts are resolved and composed **before** the CLI contacts the daemon:
a missing or malformed loadout file fails the activation loudly on the
client rather than producing a silently-empty session. When loadouts are
applied, a start run with `-v` prints `Applying loadouts: <names>` to stderr.

Activation is also when loadout contents are captured: the files are read
once, inherited vars are resolved against the host environment, and the
composed result is what the session runs with. Editing a loadout file
does not change sessions that already exist. Remove the session with
`min box rm --force <box>` and start a new one to pick up the edit.

## Default loadout {#default-loadout}

When a session is activated with no loadout flags and an empty
`default_loadouts`, the loadout named `default` applies:
`<config>/minimal/loadouts/default.toml` or
`<config>/minimal/loadouts/default/loadout.toml`. It is an ordinary
loadout file. Edit it or delete it like any other.

A start can have no loadout flag and an empty `default_loadouts`. When the
loadouts directory is then empty, `min` writes `default.toml` there
before it resolves the loadouts. `min box spec` does
the same, so it shows what the start does. `min` never replaces a
`default` loadout that is already there, and it writes nothing while the
directory holds any other loadout. If you delete the file and have no
other loadout, `min` writes it again. To stop that, set
`write_default = false` under [`[loadouts]`](#client-config).

The file `min` writes adds common Linux tools and names the `github`
service:

```toml
description = "common Linux tools, GitHub hosts and sign-in"

packages = [
    "ca-certificates", "coreutils", "findutils", "gawk", "gh", "git",
    "grep", "gzip", "inetutils", "iproute2", "less", "man-db", "openssh",
    "patch", "procps-ng", "sed", "tar", "unzip", "util-linux",
]

[network]
uses = ["github"]
```

A box gets GitHub's hosts from it. After you run `min auth login`, new
session boxes that a Box Egress Proxy serves also get the GitHub token as
`GH_TOKEN`. Without a sign-in, the box gets the hosts and starts without
the token. The box also starts without the token when you answer No at
the question about your GitHub sign-in. A credential rule that denies the
sign-in for the project does the same. So does a start with no terminal,
or with `--no-input`, when no rule decides it. That start prints the rule
to add to your user policy file. See [`network.uses`](./minimal-dot-toml.md).

`--no-loadouts`, `--loadout`, and a non-empty `default_loadouts` all take
priority over it. The orientation banner and the `minimal:` prompt come
with the session shell, not with this loadout, so a box with no loadout
still shows them.

## Client config {#client-config}

Client-wide loadout preferences live in `<config>/minimal/config.toml`,
under a `[loadouts]` section:

```toml
[loadouts]
default_loadouts = ["helix", "fish"]
follow_symlinks  = false
write_default    = true
```

| Key | Default | Description |
|-----|---------|-------------|
| `default_loadouts` | `[]` | Loadouts (by filename stem) applied to each new session when no `--loadout`/`--no-loadouts` flag is given |
| `follow_symlinks` | `false` | Follow symlinks while enumerating loadout patch sources. Turn on when your dotfile tree is a symlink farm (stow, chezmoi) and you want the walk to descend through the links |
| `write_default` | `true` | Write the [`default` loadout](#default-loadout) to an empty loadouts directory. Set it to `false` to keep the directory empty |

A missing file is equivalent to the defaults; unknown keys are rejected so
a typo (`[loadout]` for `[loadouts]`) fails loudly.

The same `config.toml` takes a top-level `trusted_cas` list. Its CA
certificates join every box you create, whatever its `loadout_mode`. Write
the key before the first table of the file, or as `[[trusted_cas]]` tables:

```toml
trusted_cas = [{ keychain = "Example Corp Root CA" }]

[loadouts]
default_loadouts = ["helix"]
```

Each item takes exactly one of `keychain`, `file` or `pem`, as in
[`minimal.toml`](./minimal-dot-toml.md#trusted_cas). A relative `file` path
starts at the directory of the `config.toml` that names it. `min` reads the
list of the organization's `/etc/minimal/config.toml` too, and a box gets
the certificates of both files. `min box spec <ENTRY>` names the client
configuration as the place that named each of them.

### Session keys {#session-keys}

The detach chord is configurable. The leader key (the chord that enters
command mode) and its command-mode subcommand keys live under a
`[session-keys]` section in the same `config.toml`.

`[session-keys]` is client configuration, not a loadout: unlike everything a
loadout composes, it is never baked into the session on activation. It is
read fresh on every attach and negotiated per SSH channel, so each client —
and each machine attaching to a session it didn't create — brings its own
chord. The section is documented here only because that is where
`config.toml` is described.

```toml
[session-keys]
leader = "ctrl-]"
bell_on_leader = false

[session-keys.subcommands]
detach = "d"
forward = "ctrl-]"
```

| Key | Default | Description |
|-----|---------|-------------|
| `leader` | `ctrl-]` | The chord that enters command mode, as a logical key name (`"ctrl-]"`, `"ctrl-^"`, `"d"`, …). Rejected loudly at load if termios-special (`ctrl-c`, `ctrl-w`, `ctrl-\`, … — consumed by the line discipline before the app) or wrapping-ambiguous (`ctrl-i` = TAB, `ctrl-m` = CR, …) |
| `bell_on_leader` | `false` | Ring the terminal bell (BEL `0x07`) on entering command mode. The terminal renders it per its own bell config; minimal picks no modality |
| `subcommands.detach` | `d` | The command-mode key that detaches the channel |
| `subcommands.forward` | `ctrl-]` | The command-mode key that verbatim-forwards a leader byte down the PTY, to a program in the box that reads it. Defaults to the resolved `leader`, so a double-press forwards |

Key names take one of two forms: `ctrl-<glyph>`, where the glyph is a single
ASCII character in `@`..`~` (so `ctrl-2` and `ctrl-?` are rejected), or a
single printable ASCII glyph such as `d`. Only `ctrl-` is configurable;
`alt-`, `shift-`, `meta-`, and `super-` are rejected. The `ctrl-` prefix is
case-insensitive and `ctrl-` letters normalise to lowercase, since `Ctrl+a`
and `Ctrl+A` send the same control code. Plain glyphs are case-sensitive.

The leader is negotiated with the daemon per attach channel — sent as env
vars alongside `MINIMAL_SESSION_ID` — so two clients with different configs on
the same session each get their own chord. The daemon re-validates the leader
as a silent backstop: a chord it rejects is logged and only that field falls
back to the default — your valid `detach`/`forward` remaps survive — never
garbling the screen. As with `[loadouts]`, every field
defaults and unknown keys are rejected, so an old config keeps parsing.

Two caveats on that per-channel model:

- **The banner's detach hint is mint-scoped.** The orientation banner prints
  `MINIMAL_DETACH_HINT`, seeded from the channel that minted the shell. A
  second client attaching with a remapped chord gets a *working* chord, but
  the banner still advertises the minting channel's; trust your config over
  the banner in that case.
- **Bindings must not shadow each other.** A `detach` that equals the
  `leader` or the `forward` key makes that other binding unreachable and is
  rejected at load; the daemon's backstop reverts just the detach field.

## Listing loadouts

[`min loadout list`](./cli-min.md#loadout-list-alias-ls) (alias:
`min loadout ls`) lists every loadout in the loadouts directory, in both
layouts, one row per loadout that loads:

```
  NAME     DESCRIPTION                                   CONTRIBUTES
  default  common Linux tools, GitHub hosts and sign-in  19 pkg / 0 var / 0 patch
* dev      helix + zellij with my dotfiles               2 pkg / 4 var / 5 patch
  extra                                                  1 pkg / 0 var / 0 patch

* default (from `[loadouts].default_loadouts`)
```

The trailing line is the legend `min loadout list` prints below the
table when `default_loadouts` is non-empty.

- Loadouts named in `default_loadouts` are marked with a leading `*`.
- A loadout that fails to load stays out of the table. Its error names the
  file and prints on stderr, and the command exits non-zero. A name defined in
  both layouts counts as a failure too.
- A `default_loadouts` entry with no matching file prints a warning on
  stderr.
- `--dir <DIR>` overrides the loadouts directory.

## Composition, conflicts, and policy

At activation, the client composes the selected loadouts into a single
contribution and ships it to the daemon, where it is merged with the
project's contribution (the `[defaults.session]` table of the project's
`minimal.toml`, plus per-package contributions) into the session's final
configuration. Merge semantics across all contributors:

- **Packages** deduplicate: set semantics, there is no value to disagree
  on.
- **Vars** with the same name and the same resolved value deduplicate.
  The same name with *different* values is a hard conflict that fails the
  composition; there is no override precedence between loadouts and the
  project. The error's hint applies: add the name to your policy's
  `ignore` list to drop all contributors of that variable.
- **Patches** with the same destination and different sources are likewise
  a conflict.
- **Lifecycle hooks** concatenate in declaration order; setup transitions
  run in that order and teardown transitions in reverse.
- **Trusted CAs** deduplicate by certificate: a certificate that the project
  and a loadout both name reaches the box once.

Two loadouts with the same name cannot be applied together.

Loadout contributions are gated by the user's policy
(`<config>/minimal/user_policy.toml`): items you declare yourself
automatically pass the `allow` check, but the policy's `deny` and `ignore`
rules still apply: a loadout patch matching a `deny` pattern fails the
composition on the client, before the daemon is involved. A missing policy
file means an empty policy; a fresh install activates fine without it.

## Vars in the attach shell

The interactive shell minted by [`min session attach`](./cli-min.md#session-attach)
is bash unless a loadout says otherwise — see
[`SHELL`](#session-shell) below. bash is started as
`bash --noprofile --rcfile <daemon rc> -i`, so it finds none of its startup
files on its own: the daemon's rc is the only file it is given. That rc
installs the [attached terminal](#attached-terminal) hook and then sources
**your `~/.bashrc`** out of the session home, so a [patched-in](#patches)
`.bashrc` applies — the same way a patched `.zshrc` or `config.fish` does
for those shells.

`~/.bashrc`, and nothing else — that is the file bash would read here on
its own, had `--rcfile` not displaced it. A session shell is an interactive
**non-login** bash, and the login chain (`~/.bash_profile`,
`~/.bash_login`, `~/.profile`) belongs to a login shell, which this is not:
`shopt login_shell` reports off inside it. Those files hold once-per-login
setup, so running them here would be a thing bash does nowhere else.

If your bash setup lives in `~/.bash_profile`, point the patch at
`.bashrc` — a patch names its own destination, so the file's name on your
host doesn't have to be the name it lands under:

```toml
patches = [
    { dest = ".bashrc", source = "~/dotfiles/bash_profile" },
]
```

The daemon's hook goes in before your file runs, which leaves one sharp
edge: bash's refresh is a `DEBUG` trap, and a `~/.bashrc` that installs a
`DEBUG` trap of its own replaces it. Have your trap call
`__minimal_attach_env` to keep the [`TERM` refresh](#attached-terminal)
working.

Interactive setup can also travel through the environment, i.e. through
`[env_vars]`, which is where the prompt and the banner live:

- **Prompt**: the session launcher seeds a baseline environment
  (a stock `PS1`, plus the [orientation banner](#orientation-banner)
  vars below) before merging in the composed vars, and a composed var
  overwrites a baseline entry with the same name. Setting `PS1` in
  `[env_vars]` therefore replaces the stock prompt. This baseline is
  a layer *beneath* composition, not a contributor: the no-override
  conflict rule above arbitrates between contributors and does not apply
  to the launcher's defaults.
- **Banner / MOTD**: bash evaluates `PROMPT_COMMAND` from the
  environment before the first interactive prompt, so a once-only banner
  can ship as a payload var plus a trigger that clears its own payload:

  ```toml
  [env_vars]
  PROMPT_COMMAND = 'if [ -n "${MINIMAL_MOTD:-}" ]; then eval "$MINIMAL_MOTD"; unset MINIMAL_MOTD; fi; if [ -r "${MINIMAL_ATTACH_ENV:-}" ]; then . "$MINIMAL_ATTACH_ENV"; fi'
  MINIMAL_MOTD   = '''
  [ -t 1 ] && printf '%s\n' '' '  Welcome to the dev session.' ''
  '''
  ```

  The trigger clears `MINIMAL_MOTD`, so the banner prints exactly once
  and never runs for non-interactive commands; the `[ -t 1 ]` guard keeps
  redirected output clean. Multi-line literal values survive composition
  intact.

  Replacing `PROMPT_COMMAND` costs you nothing but the banner: the
  [attached terminal's](#attached-terminal) `TERM` is refreshed by a hook
  the daemon installs, not by this variable.

### `SHELL` - Which shell an attach starts {#session-shell}

Set `SHELL` in `[env_vars]` to be dropped into that shell instead of bash:

```toml
packages = ["fish"]

[env_vars]
SHELL = "/usr/bin/fish"
```

Only the file name is read, so a value carried over from your host
(`/opt/homebrew/bin/fish`, a Nix store path) still works — the path
itself names a filesystem the session does not have. Five shells are
supported, each because the session can install it *and* the daemon ships
it an [attached terminal](#attached-terminal) hook:

| `SHELL` | Package to install |
|---|---|
| `bash` | `bash` (always present) |
| `sh` | `bash` — it ships `sh` as a POSIX-mode symlink, so this needs nothing |
| `zsh` | `zsh` |
| `fish` | `fish` |
| `nu` | `nushell` |

Anything else starts bash and prints one line saying why. A shell from
that table which the session hasn't installed is named along with the
package that would supply it; a `SHELL` naming anything else is told
which five shells there are to choose from. Nothing fails either way.

This is the loadout's `SHELL`, not the `$SHELL` of the terminal you ran
`min` from: a session is a declared environment, and the shell it hands
you is part of the declaration. A project sets it the same way through its
[`[defaults.session.env_vars]`](./minimal-dot-toml.md#session).

Four things worth knowing:

- **Every shell reads your startup file.** zsh, fish, and nushell find
  theirs in the session home — which is where [patches](#patches) land —
  on their own; bash is handed none of its own files, so the daemon's rc
  sources yours for it ([above](#vars-in-the-attach-shell)). The one
  exception is `sh`, whose startup file *is* `$ENV` by POSIX rule, and
  `$ENV` is the daemon's.
- **The shell is chosen once**, at the attach that mints the session
  shell, and that shell outlives later attaches. Changing `SHELL`
  afterwards takes a new session.
- **The stock prompt follows where it can.** The session default `PS1`
  is written in bash's syntax, so zsh is given the same prompt in zsh's
  syntax instead of printing `\u@\h` at you; fish and nushell build
  their prompts from their own config and ignore `PS1` entirely. A `PS1`
  you set in `[env_vars]` always wins, in whatever syntax you wrote it.
- **The banner does not follow.** The orientation banner rides
  `PROMPT_COMMAND`, which is bash's; a fish or nushell session simply
  doesn't print it. `TERM` refresh *does* work in all five — that is what
  the daemon's hooks are for.

### The attached terminal {#attached-terminal}

A session shell is spawned once and outlives the terminals that attach to
it, so `TERM` — a fact about *the terminal currently attached* — cannot
live in its environment alone. The shell may have been minted for a
different terminal, or for no terminal at all: a lifecycle hook or an exec
brings the sandbox up the same way an attach does.

**Nothing is required of a loadout or a project for this to work.** The
daemon publishes the current terminal's facts on every attach, and installs
the hook that re-reads them into every session rootfs, for every shell it
supports. This is deliberately not carried by a `[env_vars]` entry: an
environment variable is composed, so a loadout could replace it — and the
MOTD recipe above unsets `PROMPT_COMMAND` outright — which would leave the
session's `TERM` depending on whether an author knew to preserve it.

The published files, rewritten on each attach (edits to them are lost):

| Var | File | Read by |
|---|---|---|
| `MINIMAL_ATTACH_ENV` | `~/.local/state/minimal/attach-env.sh` | bash, zsh — POSIX `export TERM='…'` |
| `MINIMAL_ATTACH_ENV_FISH` | `~/.local/state/minimal/attach-env.fish` | fish — `set -gx TERM '…'` |
| `MINIMAL_ATTACH_ENV_JSON` | `~/.local/state/minimal/attach-env.json` | nushell — data, not a script |

`ENV` is also set, to a daemon-owned file that sources the POSIX form at
shell startup — see [Other POSIX shells](#attached-terminal-posix).

The variables are there for anything you want to script against. The hooks
themselves do not read them: each hard-codes the path, so a composition
that happens to set a variable of that name cannot redirect the refresh.

The hooks live at each shell's own vendor/system integration point, inside
the rootfs rather than the session home — so a loadout patch cannot collide
with one:

| Shell | Hook location | At the prompt | Before a command |
|---|---|---|---|
| bash | the rc the session shell is started with (`--rcfile`) | — | `DEBUG` trap |
| zsh | `/etc/zsh/zshrc` | `precmd` | `preexec` |
| fish | `/usr/share/fish/vendor_conf.d/` | `fish_prompt` event | `fish_preexec` event |
| nushell | `/usr/share/nushell/vendor/autoload/` | `pre_prompt` | `pre_execution` |

Two hooks, because they answer different questions. The prompt one keeps a
shell that is sitting idle current. The pre-execution one matters when you
re-attach: the prompt on your screen was drawn *before* you detached, and
it has already fired its prompt hook — so without a hook that runs before
the command, the first thing you type at that restored prompt would still
see the terminal you had last time, and only the *next* prompt would catch
up. bash's `DEBUG` trap covers both cases on its own.

bash uses a trap rather than `PROMPT_COMMAND` for the same reason the
mechanism is not a var at all: `PROMPT_COMMAND` is composed, and the MOTD
recipe unsets it. A trap is shell state, which nothing in a composition can
reach. Your own `~/.bashrc` can, though — the same rc sources it, right
after setting the trap — so a `DEBUG` trap you install there replaces this
one; have your trap call `__minimal_attach_env` to keep the refresh.

#### Other POSIX shells {#attached-terminal-posix}

A plain `sh`, dash, the BusyBox or BSD ashes, ksh and mksh get a weaker
guarantee, and the limit is POSIX's rather than ours. The one hook POSIX
defines is `$ENV`: an interactive shell expands it and sources that file at
**startup**. The daemon points `ENV` at a file of its own
(`/usr/share/minimal/attach-env-posix.sh`) which sources the published
POSIX form, so any such shell starts with the terminal that is current at
that moment — including one started from a parent whose own value was
stale.

What these shells cannot do is *refresh*. POSIX has no per-prompt or
per-command hook, and none can be built: `PS1` expansion cannot change the
shell's own environment, because a command substitution runs in a subshell
and `${var:=word}` assigns only when the variable is unset. So a `sh` you
left running across a re-attach keeps the terminal it started with. Two
ways out, either of which is a one-liner:

```sh
. "$MINIMAL_ATTACH_ENV"   # re-sync this shell
exec sh                   # or just start a new one
```

ksh93 is the exception in this family — its `PS1.get` discipline function
is a genuine per-prompt hook — but the daemon does not install one, so ksh93
behaves like the rest here.

Anything the daemon itself runs inside the session — an exec, a lifecycle
hook — gets the current terminal's facts applied directly, above the
composed vars, without any of this.

### Orientation banner {#orientation-banner}

Unless a loadout overrides it, the first interactive prompt of an
attached session prints the minimal mark, two orientation lines, and the
commands that add and find packages:

```

     ████  ████▄
  ▄▄▄ ▀███▄ ▀███▄
  ▀███  ▀███  ▀███

  minimal · session api-server-4f2a · loadout default
  detach: ctrl-] then d · no minimal.toml here — min init to add one

  Add tools to this box:   min add --box <pkg>
  Search the registry:     min search <query>

```

The detach line drops the `min init` pointer when the session workspace
has a `minimal.toml` (either layout, `minimal.toml` or
`.minimal/minimal.toml`) — the template tests the workspace root
(`/workbench`) in-shell at the moment it prints, so the clause reflects
the session's actual filesystem: it stays correct when an activation
skipped the file upload, and disappears after an in-session `min init`
once a fresh shell launches. The banner is TTY-gated, prints exactly
once, and is plain text (`NO_COLOR`-safe).

It ships as a *static template* in the launcher baseline (the MOTD
recipe above), interpolated by the shell at print time from two env
vars every session carries:

| Var | Value |
|-----|-------|
| `MINIMAL_SESSION_NAME` | The session's name |
| `MINIMAL_LOADOUTS` | Display list of the active loadouts: comma-joined names, or `none` when no loadout applies |

Both are seeded daemon-side in the launcher baseline; the loadout list
travels from the client as a first-class field on the composition
(control-plane data, never a session var), so user vars and user policy
cannot collide with either.

Because the trigger lives in the baseline layer, a loadout that sets its
own `PROMPT_COMMAND` replaces the banner cleanly — and can interpolate
the same `$MINIMAL_*` vars in its own MOTD. It carries no obligation beyond
the banner — the [attached terminal's](#attached-terminal) `TERM` is kept
current by a daemon-installed shell hook that no composition can reach.
