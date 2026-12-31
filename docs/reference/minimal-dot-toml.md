---
title: minimal.toml
description: "Schema reference for the minimal.toml configuration file: upstream, stack, defaults, tasks, and outputs sections."
---

# `minimal.toml`

`minimal.toml` configures Minimal for a project.

The file sits at the root of the repository, as `./minimal.toml`, or in a
`.minimal` directory at the root.

Without [`-C`](./cli-mip.md#global-flags), [`mip`](./cli-mip.md) looks for `minimal.toml` in the current directory
and then in each parent directory, so you can run it anywhere in the project.

## Example

```toml
[upstream]
repo = "https://github.com/gominimal/pkgs"
branch = "main"
locked_commit = "d39aaaa581f983d6b3ba5eaaf383485a602f37f0"

[stack]
use = "pnpm"
build_packages = ["railway"]

[defaults]
state_key = "dev"

[defaults.session]
packages = ["base", "git", "nano"]

[tasks.dev]
exec = "pnpm run dev"

[tasks.preview]
env_vars.PORT = "8080"
bash = "pnpm run build && pnpm run start"

[tasks.deploy]
packages = ["railway"]
exec = "railway up"
```

## Schema

The exit codes on this page are those of `min`. `mip` exits with code 1 for
every error in the file.

### `[upstream]` - Where software comes from {#upstream}

`[upstream]` names the repository that the project's packages and stacks come from. It is the
layer below the project in the [software supply chain](../concepts/supply-chain-and-sandboxing.md).

```toml
[upstream]
repo = "<git URL>"
branch = "<branch>"
locked_commit = "<commit hash>"
```

[`mip update`](./cli-mip.md) updates `locked_commit`. It resolves `branch`
to its current HEAD and rewrites `locked_commit` in `minimal.toml` in place,
for the upstream and for each git sideload that sets a `branch`. It does not
change a `dir` upstream or a sideload with no `branch`. Expect a diff on
these fields after you run it. Something can change the `repo`, the
`branch` or the `locked_commit` of an upstream or sideload while the update
runs. Then `mip update` skips that pin and asks you to run it again. An edit
to another field does not stop the write. When the branch HEAD is the
`locked_commit` already, `mip update` has nothing to write for that pin. It
does not print a message about it.

In a session, the daemon loads the package graph, and it follows fewer
links than a load on your machine. A `dir` upstream or sideload must name
a directory inside the project. It can climb with `..` and come back
inside, but no directory on its way can be a symlink. A `dir` named by a
layer from an upstream repository must stay inside that repository in the
same way. A `repo` must be an https, http, ssh or git URL. A local path,
a `file://` URL and a remote helper are refused. A refusal names the link
and says why.

#### `[[upstream.sideload]]` - Additional software sideloaded into your supply chain {#sideload}

A sideload adds the packages and stacks of another repository. Minimal builds them with the
package versions of your upstream.

Minimal loads the sideload entries in order. Each entry has the same keys as `[upstream]`. The
table's name is `sideloads`, and Minimal reads `sideload` as the same table:

```toml
[[upstream.sideload]]
repo = "<git URL>"
branch = "<branch>"
locked_commit = "<commit hash>" # Updated via `mip update`
```

A sideload repository has the same layout as an upstream: a `minimal.toml` file, and `packages/` and `stacks/`
directories as it needs them.

### `[stack]` - How to build code in your repo {#stack}

```toml
[stack]
use = "<stack name>"
build_packages = ["<additional build package>"]     # optional
runtime_packages = ["<additional runtime package>"] # optional
```

The `[stack]` section configures the [stack](../concepts/supply-chain-and-sandboxing.md#stacks) to use for building code, if any.
See [stack specs](./stack-specs.md) for how stacks themselves are defined.

`use` is an accepted alias for the canonical `name` key, and both parse.
A file with a `[harness]` section fails to load, and the error tells you to
rename the section to `[stack]`.

Every task of the project gets the packages and environment variables of the stack.

`build_packages` and `runtime_packages` are optional fields that allow you to declare
additional package dependencies for build time or run time respectively.



### `[defaults]` - Settings for every entry {#defaults}

`[defaults]` holds settings that apply to every [entry](#entries). A table
under it that has the name of a type, such as `[defaults.session]` or
`[defaults.task]`, applies only to the entries of that type. When the same
key is set in more than one place, the lists combine, and the more specific
place sets every other value: the entry over `[defaults.<type>]`, and
`[defaults.<type>]` over `[defaults]`. So a [`trusted_cas`](#trusted_cas)
in `[defaults]` and one in an entry both reach the box.

The `env_vars` table is the exception, and it merges by variable name. Each
name keeps the value of the most specific place that sets it, and a name that
only a less specific place sets stays. A [loadout](./loadouts.md#env_vars)
adds the names in its own `[env_vars]` table.

```toml
[defaults.env_vars]
RUST_LOG = "info"

[defaults.session.env_vars]
RUST_LOG = "debug"   # sessions get debug, and every other entry gets info

[sessions.web.env_vars]
RUST_BACKTRACE = "1"   # this session gets RUST_LOG = "debug" too
```

`env_vars` is the key that sets variables, in `minimal.toml` and in a
loadout file. Minimal refuses the older keys `vars` and `vars_lenient` with
exit code 3. See [Legacy tables](#legacy). A name in `env_vars` holds only
ASCII letters, digits and `_`, and does not start with a digit. Any other
name fails with exit code 3.

The `network` table also merges by key, not as one value.
[`network`](#network) gives its rules.

```toml
[defaults]
state_key = "<state key>"  # optional
```

`state_key` under `[defaults]` names one state key for the whole project.
Every box of the project takes it: sessions, tasks and the entries of `[boxes]`. `min init`
writes `state_key = "dev"` there. A box that sets its own
[`state_key`](./tasks.md#state_key) takes its own key, and so does a box
whose `[defaults.<type>]` sets one, such as `[defaults.task]` for tasks.

All the boxes that name the same key share one `/state` directory. Each of
them reads and writes it while the others run, so one box can change what
another box reads from `/state`. A box that sets `state_key = ""` gets a
`/state` of its own.

`[defaults.session]` is described [below](#session).



### `[defaults.session]` - What every contributor's session gets {#session}

Contributes to [sessions](../guide/glossary.md#session) started
on this project (`min session start`). It carries the same primitives as a
[loadout](./loadouts.md) (packages, environment variables, attachments, lifecycle hooks), scoped to
the project rather than the developer: where a loadout says "what this
developer wants everywhere", the session block says "what every session
working on this codebase needs". There is at most one per `minimal.toml`, and
it has no name or description.

```toml
[defaults.session]
# Toolchain every contributor's session gets.
packages = ["rustc", "cargo", "postgresql-client"]

# Config that lives in the repo, attached into the session's home.
attachments = [
    { dest = ".cargo/config.toml", source = "config/cargo.toml" },
    { dest = ".psqlrc",            source = "config/psqlrc" },
]

[defaults.session.env_vars]
# Applies uniformly to every developer's session.
RUST_LOG         = "info"
CARGO_TERM_COLOR = "always"
# Inherit from the developer's environment if set, else the default.
DATABASE_URL     = { inherit = true, default = "postgres://localhost/dev" }
# Inherit with no fallback: a developer who has not set this cannot
# start a session on this project.
AWS_PROFILE      = { inherit = true }

# Declared to warm the compile cache when a session comes up.
[[defaults.session.lifecycle_hooks]]
on_activate = { type = "inline", value = "cargo check --workspace >/dev/null 2>&1 || true" }
```

- `packages` lists the packages that every session of the project gets,
  beside those of the developer's loadouts.
- `env_vars` sets environment variables. A string sets a fixed value.
  `{ inherit = true }` passes the developer's own value through. Here the
  variable is required: if the developer's environment does not have
  the variable set, `min session start` fails and creates no box.

  ```console
  $ min session start
  error: Cannot start a session for /home/you/app: composing a session
  environment from that directory's project configuration failed, so no
  session was activated. ...

  cause: could not resolve pending var `AWS_PROFILE`: environment variable
  not found
  ```

  Adding `default = "..."` supplies a fallback and makes the variable
  optional. A loadout spells the bare form the same way but treats it
  as optional. See
  [Where `{ inherit = true }` differs](#inherit-divergence).

  Do not pass a token through `env_vars`, because the
  [Box Spec](../guide/glossary.md#box-spec) stores an `env_vars` value as written. Name the token's service in
  [`network.uses`](#uses), or declare it in [`secrets`](#secrets).

  One name is read specially: setting `SHELL` to a supported, installed
  shell makes the session's attach shell that shell instead of bash. See
  [`SHELL` in the loadout reference](./loadouts.md#session-shell) for
  the supported shells and the fallback behavior.
- `attachments` lists `{ source, dest }` rows that copy files into the session.
  `dest` is relative to the session user's home directory; `source` resolves
  on the host, typically inside the repo. The one expansion a loadout has
  and a project does not is `$LOADOUT_ROOT`, which names a loadout's own
  directory. A project that names it makes `min session start` fail.
- `lifecycle_hooks` lists scripts for session transition points
  (`on_activate`, `on_destroy`, `on_attach`, `on_detach`), run inside the
  session under POSIX `sh`, or under the interpreter that a leading shebang
  names, such as fish or Python. A project's hooks run only after the
  developer allow-lists the project in their
  [user policy](./user-policy.md). A hook is arbitrary code, so the
  developer must opt in.
- Set `hooks_on_resume = true` to run the
  `on_activate` hooks again each time a stopped or exited session resumes.
  They run before the `on_attach` hooks of the attach that resumes it. If an
  `on_activate` hook fails, the session does not resume and stays stopped or
  exited. The error names the hook's source and its exit status. Without the
  key, a resume runs only the `on_attach` hooks.
- `network` takes the keys of an entry's [`network`](#network) table, such as
  `mode`, `egress`, `ingress` and [`uses`](#uses), and gives them to every
  session entry. Each key merges on its own: an entry that sets a key, such
  as `egress`, replaces the whole value of that key and keeps the others.
  An entry that sets `mode = "none"` clears the `egress` and `ingress` it
  would take from here. It keeps an inherited `uses`, and a service in it
  that delivers a secret gives the box a grant, which fails with exit code 3
  on a box with no network. To drop the inherited list, set `uses = []` in
  the same entry.

The field shapes and composition semantics (conflicts, policy gating) are the
same as loadouts; see the [loadout reference](./loadouts.md) for the exact
rules. Variable *resolution* is the exception: a bare `{ inherit = true }`
that the host has not set fails `min session start` here, where a loadout drops it
with a warning, so the loadout page's rule for that one case does not carry
over.

#### Where `{ inherit = true }` differs {#inherit-divergence}

Three surfaces accept `{ inherit = true }`, spelled identically on each.
They agree that a variable the host *has* set is passed through, and they
disagree about everything else:

| Surface | Host variable unset | `default = "..."` |
|---|---|---|
| This file's `env_vars`, such as `[defaults.session.env_vars]` | `min session start` fails: `could not resolve pending var <NAME>` | Supported; the default is used |
| A loadout's [`[env_vars]`](./loadouts.md#env_vars) | Dropped, with a warning on the terminal; the box still starts | Supported; the default is used |
| A task's [`env_vars`](./tasks.md#env_vars) | The run fails before `min` creates the box | The file fails to load, because a task's `inherit` takes no `default` |

Two things narrow the task row. An `echo` task never builds an environment,
so it never reads an `env_vars` declaration or fails over one. And
`min run <task>` from inside a box takes each `inherit` value from the
shell in the box that runs the command. The daemon's environment never
gives a value. `min task run` takes it from your shell.
[Tasks](./tasks.md#env_vars) covers both.



### `[sessions.<name>]` - Name the sessions a project starts {#sessions}

A `[sessions.<name>]` entry declares a session: a long-lived box with a
terminal that you attach to. `min session start <name>` and
`min box start <name>` start it. Bare `min` attaches to a session box or
starts one, as [`min`](./cli-min.md) describes. A project with no session entry has an implicit
`default` entry. `[defaults]` and [`[defaults.session]`](#session) apply to
every session entry, and the entry's own keys apply after them.

```toml
[sessions.web]
description = "The web app, with its database client"
packages = ["nodejs", "postgresql-client"]
lifetime = "until_stopped"
network = { mode = "own_ip", egress = { allow_dns_hosts = ["registry.npmjs.org"] } }
file_exports = ["coverage/report.html"]

[sessions.web.env_vars]
NODE_ENV = "development"

[[sessions.web.lifecycle_hooks]]
on_activate = { type = "inline", value = "npm ci" }
```

A session entry applies these keys:

| Key | What it does |
|---|---|
| `type` | The entry's Box Type, `session` for a `[sessions.<name>]` entry. A `[boxes.<name>]` entry names a [`[box_types]`](#box-types) type here. Without `type`, a `[boxes.<name>]` entry has the built-in type `box` |
| `description` | Prose for people. No command reads it |
| `[box] name` | The box's name. A flat `name` sets it too. Setting both to different values fails with exit code 3. Without either, Minimal derives the name from the project and the entry |
| `packages` | The packages installed in the box, with those of `[defaults]` and `[defaults.session]` |
| `env_vars` | Environment variables in the box, as in [`[defaults.session]`](#session) |
| `attachments` | Files copied into the box's home, as in [`[defaults.session]`](#session) |
| `lifecycle_hooks` | Scripts that run when Minimal activates, attaches, detaches or destroys the box. `--no-hooks` drops them |
| `hooks_on_resume` | `true` runs the `on_activate` hooks again when the box resumes |
| `loadout_mode` | `open`, the default for a session, applies your [loadouts](./loadouts.md). `sealed` applies none. An entry of the type `box` is `open` too, unless it sets `sealed` |
| `lifetime` | `until_complete`, the default, ends the box when its shell exits. `until_stopped` keeps the box after its shell exits, until `min box stop` stops it |
| `timeout` | How long the box runs before Minimal ends it. See [`timeout`](#timeout). It applies only with `lifetime = "until_complete"` |
| `network` | The box's network mode and its egress and ingress rules. See [`[defaults]`](#defaults) |
| `secrets` | Variables whose sealed values come from the credential broker or your secret store. See [`min secret`](./cli-min.md#secret-set-secret-list-and-secret-rm) |
| `exec_enabled` | `false` stops `min box exec` from running a command in the box. It can also go under `[io]` |
| `state_key` | One directory name, such as `dev`. Its durable directory backs the box's `/state` and outlives the box. Boxes of the project that name the same key share one `/state` directory, as [tasks](./tasks.md#state_key) do. Sessions share it too, and so do the state directories of each box's packages. Each of those boxes can write to it. No box is its only writer, so one box can change what another reads from it. A key that is not one directory name stops the box from starting |
| `file_exports` | Paths in the project, such as `coverage/report.html`, that Minimal copies back from the box when an attach sees the box end. A path cannot leave the project. Minimal follows a link in the box only inside the export's own folder and never into a `.git` folder, and copies nothing for an export with any other link |

A session box always has a terminal, and its first process is its login
shell, unless the entry sets an action key of a task: `exec`, `bash` or
`echo`. The box then runs that command on its terminal as its first
process, in place of the shell. With the default
`lifetime = "until_complete"`, the box ends when the command exits, as it
ends when the shell exits. With `lifetime = "until_stopped"`, the box stays
after the command exits, until `min box stop` stops it:

```toml
[sessions.dev]
exec = "bash --noprofile -l"
```

The command starts at the first attach or the first `min box exec`, after
the `on_activate` hooks end. When an attach starts it, the command starts
once that attach's terminal is connected, so the attach shows everything it
prints, also from a command that prints and exits at once. When the command
exits, the box waits up to two seconds for an attached client that is behind
on its output. A client that is still behind then is dropped and can miss
the end of the output. When `min box exec` starts it, no terminal is
connected yet: what it prints before an attach goes to the box's output log,
which `min box logs` shows. The log keeps at most 8 MiB. Past that, it
drops the oldest output, keeps the newest, and starts with a line that says
older output was dropped.
It keeps the `TERM` it starts with, because the shell's per-attach refresh
of `TERM` does not reach it. It starts without the box's default `PS1`
and the `PROMPT_COMMAND` that prints the box's banner, so a shell it runs
shows its own prompt and no banner. A `PS1` or `PROMPT_COMMAND` that
`env_vars` set reaches it.
A stop sends it SIGTERM. If it is still running 500 ms later, the stop
sends SIGHUP, as it does to the login shell, and if it is still running
after the grace period, SIGKILL. `SHELL` does not change the command. A
session ignores the other keys that only a [task](./tasks.md) reads, and
`min task run` refuses the entry, because it has a terminal.

`min box spec <name>` shows every value of the entry and the layer that set
it.

### `[tasks.*]` - Run tasks, scripts, & dev tooling {#tasks}

See: [tasks](./tasks.md).

A task cannot set `interactive = true`. A file with such a task fails to load
with exit code 3, and the error names the `[sessions.<name>]` entry to
declare instead. Interactive work belongs in a session.

A task entry takes `hooks_on_resume = true` too, with the same meaning as
[the `[defaults.session]` key](#session). Only a box with a terminal
resumes, so the key changes nothing for a task that runs without one.

### Entry tables {#entries}

An entry is a named table that a box is created from. `[boxes.<name>]` is
the general form, and its `type` key names the entry's type. Each of these
tables is a shorter way to write `[boxes.<name>]` with its `type` set:

| Table | Same as |
|---|---|
| `[sessions.<name>]` | `[boxes.<name>]` with `type = "session"` |
| `[tasks.<name>]` | `[boxes.<name>]` with `type = "task"` |

An entry starts or runs by its settings:

- `min box start` and `min session start` need an entry whose
  `pty_enabled` is `true`. When the entry also sets an action key, such as
  `exec` or `bash`, the box runs that command on its terminal.
- `min box run` and `min task run` need an entry that sets an action key,
  whose `pty_enabled` is `false`, and whose `lifetime` is `until_complete`.

The command refuses an entry that does not fit it with exit code 2, before
any box exists. The error names the setting and the table that set it.
Where the other command fits the entry, the error names that command. A
`pty_enabled` that the entry's built-in type excludes fails with exit code 3
instead, as [`pty_enabled`](#pty_enabled) says.

A `[boxes.<name>]` entry without `type` has the built-in type `box`. That
type has no constraints, and its one default is `loadout_mode = "open"`, so
the entry's own settings decide how it starts:

```toml
[boxes.shell]
pty_enabled = true
lifetime = "until_stopped"

[boxes.report]
bash = "make report"
```

`min box start shell` starts the first, and `min box run report` runs the
second. An entry of the type `box` applies your loadouts, as a session
does. Set `loadout_mode = "sealed"` on the entry to apply none.
`min init <name> --type box` appends a `[boxes.<name>]` entry with
`type = "box"` and `pty_enabled = true`, so `min box start <name>` starts
it as written. `min session start` refuses an entry of the type `box` with
exit code 4. `min task run` refuses one that has a terminal with exit code
2, as `min box run` does, and any other with exit code 4. Only `min box`
and `min ls` show a box of the type `box`.

An entry named `default` takes the name of the session that a project
without session entries gets. So a `[boxes.default]` entry of the type
`box` leaves the project without that session. An entry of the type `box`
with another name leaves that session in place. When a project has no
session entry and only one entry that `min box start` can start, a bare
`min`, and `min session start` or `min box start` without an entry name,
start that entry. `min dash` picks it in its create form too. With two
such entries, those commands start the session `default`. `min box start
<name>` starts any entry by name.

The type `box` gives a GitHub grant no `mode`. So a `[secrets]` grant with
a `github:` scope on an entry of the type `box` sets `mode` itself, such as
`mode = "user"`. Without it, the command fails with exit code 3 and names
the grant and its table. The grant that `network.uses = ["github"]` derives
has `mode = "user"` on every entry, so an entry of the type `box` can use
the service as it is.

An entry of a `[box_types]` type takes the type's `defaults`, its `network`
among them. So `min session start` starts an entry whose type extends
`session`, and `min task run` runs an entry whose type extends `task`.
A task's box takes the `packages`, the `network` keys and the `env_vars`
of every layer the task expands from, `[defaults]` included, as a session
box does. No box applies `network.dynamic_ingress` from the file: only the
`--dynamic-ingress` flag sets that stance. Put a key meant only for sessions
in `[defaults.session]`. A task's box takes its
[`timeout`](#timeout), `exec_enabled` and `hooks_on_resume` from every layer
the task expands from, `[defaults]` included, and the task's own table wins.
A `lifetime` other than `until_complete` in any of those layers refuses the
task's run with exit code 2, before any box exists. To run the task, set
`lifetime = "until_complete"` in the task's own table, or remove `lifetime`
from each layer that sets another value. To start the entry with
`min box start <entry>` instead, which runs its command on the box's
terminal, set `pty_enabled = true` in its own table, where its type allows
a terminal.
An entry whose type does not resolve is invalid configuration: a start
refuses it with exit code 3. A `[box_types]` type that does not resolve also
refuses the start of an entry of any other `[box_types]` type with exit code
3. An entry of a built-in type still starts when the start names it. A
start that names no entry and has to count the entries refuses on the
broken one.
A `[boxes.<name>]` entry that sets one action key, such as `exec` or `bash`,
and has no terminal runs in the same way as a `[tasks.<name>]` entry,
whatever its type. `min box run` runs it. `min task run` runs it when its
type is `task`, or extends `task`. A run of an entry that does not set an
action key fails with exit code 2, and the refusal names the action keys. A
run of an entry whose action key does not read as a task's fails with exit
code 3.
A `[tasks.<name>]` entry always has the type `task`, so an entry of a type
that extends `task` is declared as `[boxes.<name>]`.
`min session start` starts only session entries.

An entry name is 1 to 63 lowercase letters, digits, or hyphens, and does not
start or end with a hyphen. Each name is used once in the file, whichever
table declares it, and `self` cannot name an entry. A file that breaks one
of these rules fails to load with exit code 3.

An entry writes its settings as flat keys, such as `timeout` and
`pty_enabled`, and as tables, such as `[box]`. [`[sessions.<name>]`](#sessions)
lists the keys a session applies. `packages`, `attachments`, `env_vars`, and
`lifecycle_hooks` mean the same in an entry as in
[`[defaults.session]`](#session). [`trusted_cas`](#trusted_cas) is described
below.

Minimal reserves these box setting names and does not implement them:
`volumes`, `on_oom`, `restart`, `machine`, `nesting`, `otel`, `params`,
`file_imports`, `github_imports` and `github_token_mode`. It also reserves
`volumes` under `[box]`, `on_oom` and `restart` under `[execution]`,
`raw_packages` under `[install]`, and `stdin_mimetype`, `stdout_mimetype`
and `stderr_mimetype` under `[io]`. A reserved key fails with exit code 3
when a table that the entry takes its settings from sets it. Those tables
are `[defaults]`, `[defaults.<type>]`, the `defaults` of a type, a selected
loadout and the entry itself. The error names the key and the table, and
says to remove the key. `min box spec <name>` refuses the entry with the
same error.

An `upstream` key in any table but the top-level `[upstream]` fails with
exit code 3 too. That error names the key and the table, and says that the
key is not a box setting.

#### `pty_enabled` - Whether the box has a terminal {#pty_enabled}

`pty_enabled` follows the entry's built-in type. A session always has a
terminal, and a task never has one. An entry whose type is `session`, or a
type that extends `session`, can set only `pty_enabled = true`. An entry
whose type is `task`, or a type that extends `task`, can set only
`pty_enabled = false`. The other value fails with exit code 3, whether the
table writes the key flat or under `[io]`. Minimal checks the flat key and the
key under `[io]` one by one, before the tables merge, and the last table that
sets each to true or false decides. The error names the key, the table that
set it and the entry's built-in type. `min box spec <name>` refuses
the entry with the same error. An entry of the type `box` can set
either value. An entry of the type `box` that does not set it has
`pty_enabled = false`. A start needs `true`, and a run needs `false`. A
`pty_enabled` that is not a boolean fails with exit code 3, unless a later
table replaces it, and the error names the key.

#### `timeout` - How long a box runs {#timeout}

`timeout` sets how long a box can run. Set it in `[defaults]`,
`[defaults.<type>]`, such as `[defaults.session]` or `[defaults.task]`, a
type's `defaults`, or the entry's own table. The entry's own table wins:

```toml
[defaults.session]
timeout = "8h"

[tasks.lint]
exec = ["cargo", "clippy"]
timeout = 90
```

The value is one of these forms:

- A whole number of seconds, such as `90`.
- A string of a whole number followed by `s`, `m` or `h`, such as `"30s"`,
  `"5m"` or `"1h"`.

A timeout of zero, in any unit, means no timeout. Any other value fails the
load with exit code 3, and the error names the key and the entry.

The clock starts each time the box's first process starts, so a resumed
box gets its full timeout again. When a session or a task box runs past its
timeout, every process in the box gets SIGTERM, including processes that
`min box exec` started. Processes that still run after a grace period of 10
seconds get SIGKILL. The box then ends as `exited` with the reason
`timeout`, and keeps its files and its record until you remove it. A box
that you stop before its timeout ends as `stopped`.

A `min task run` whose task runs past its timeout exits with code 124. It
prints a line on stderr that says the task ran past its timeout. A task
that exits with code 124 by itself gets no such line.

#### `trusted_cas` - CA certificates a box trusts {#trusted_cas}

`trusted_cas` lists CA certificates that a box trusts beside the public
roots its packages install. Use it when a box talks to a server whose
certificate no public CA issued, such as an internal service or a
TLS-inspecting proxy on your network.

Each item names one source, as a string:

- `keychain = "<name>"` is a certificate in your machine's native store. On
  macOS it is the certificate that Keychain Access shows under that name, in
  your keychains or in the System keychain. On Linux it is the Secret
  Service item whose `service` is `dev.minimal.certificate` and whose `id`
  is the name. Its value is the certificate as PEM. `min` never reads a
  `min secret` item here. To store one:
  `secret-tool store --label="Corp Root" service dev.minimal.certificate id "Corp Root" < corp-ca.pem`.
- `file = "<path>"` is a file of PEM certificates, or one DER certificate. A
  relative path starts at the directory of the file that names it, and `~`
  is your home directory. In `minimal.toml` the path, with its symbolic
  links followed, stays inside the project.
- `pem = """..."""` is the PEM text, inline.

```toml
[tasks.fetch-inputs]
exec = "curl -fsSO https://artifacts.example.net/inputs.tar"
packages = ["curl", "ca-certificates"]
trusted_cas = [{ file = "certs/corp-ca.pem" }]
```

Set it in `[defaults]`, in `[defaults.<type>]` or in an entry. The key adds
up: a box gets every certificate that any of these places names, each once.
A [loadout](./loadouts.md#trusted_cas) adds its own under
`loadout_mode = "open"`, and the `trusted_cas` of your
[`config.toml`](./loadouts.md#client-config) joins every box you create. No
command-line flag sets it.

`min` reads each source when it expands the entry and puts every
certificate into the spec as its own `pem` item, so the spec you review
with `min box spec` holds the certificates themselves. Each certificate is
a CA certificate within its validity, a root or an intermediate. Each of
these fails with exit code 3, and the error names the item and the place
that names it:

- an item with no source key, with two, or with a value that is not a string;
- a file, a store item or a PEM text that holds anything but certificates,
  such as a private key;
- a certificate that is not a CA's, or that has expired or is not yet valid;
- a CA certificate whose key usage leaves out `keyCertSign`, so it cannot
  sign certificates;
- a `keychain` name that matches no certificate, or two different ones, and
  a native store that `min` cannot read.

Give an intermediate with its chain to the root, because some tools trust
an intermediate only when the rest of its chain is in the store too. `min`
prints a warning on stderr for each intermediate whose issuer is not in the
list.

The host writes the certificates into the box's trust store when it creates
the box. They join the CA bundle and the hashed certificate directory,
beside the roots the packages install, and the host sets
`NODE_EXTRA_CA_CERTS` to a file that holds them, and `SSL_CERT_FILE` and
`REQUESTS_CA_BUNDLE` to the CA bundle where the packages ship one.

In a virtual machine, the host also adds the CAs of your `config.toml`, the
user file and the organization file, to the trust store of the machine
around the box, so its own downloads for the box trust them too. Every box
on that machine then trusts them, and a CA there stays until the machine
stops. A CA that only a `minimal.toml` or a loadout names stays in its box,
because the machine's store is shared by every project on it. A box that a
box creates adds its certificates to its own trust store only.

A trusted CA is trusted for every name, so a box takes its word for any
server it can reach. Name only CAs that you trust for that.

`infrastructure_cas` is the list of CAs that the box's provider adds to it.
No `minimal.toml`, loadout or configuration file can set it, and a file
that sets it fails with exit code 3. The Box Egress Proxy's root
certificate reaches a box through this list, and a box takes the list it
was created with. A box created by an older `minimald` keeps the proxy's
root: the host reads it from the box's record. A box that never had the
proxy's root does not get one.



### `network` - Mode, egress and services {#network}

`network` is a key of an [entry](#entries) and of each
[`[defaults]`](#defaults) table. It sets what the box can reach and which of
its ports the host publishes.
[What the network allows](../concepts/supply-chain-and-sandboxing.md#what-the-network-allows)
explains the model.

| Key | Value |
|---|---|
| `mode` | `"none"`, `"host_ip"` or `"own_ip"`. A `none` box has no network. A `host_ip` box shares the network of its host, and this is the default. An `own_ip` box has an address of its own and reaches only what `egress` and `uses` allow. On a host whose operator opts out of the deny-all default, an `own_ip` box with no `egress` has allow-all egress. With the opt-out, an `egress` table without `allow_subnets` also lets the box reach every address. [The `min` reference](cli-min.md#egress-flags) describes the opt-out. |
| `egress` | A table of the outbound connections the box can make. Its keys are `allow_dns_hosts`, `allow_subnets`, `deny_subnets` and `allow_protocols`. |
| `ingress` | A list of the ports the box publishes, such as `[{ proto = "tcp", port = 8080 }]`. |
| `uses` | A list of [service](../guide/glossary.md#service) names from the [Service Library](../guide/glossary.md#service-library). |
| `bep` | A table of settings for the [Box Egress Proxy](../guide/glossary.md#box-egress-proxy). `steering` says how the box's requests reach the proxy, and its default is `"dns"`. `proxy_env = true` points the proxy environment variables of the box, such as `HTTPS_PROXY`, at the proxy. `no_proxy` lists extra `NO_PROXY` entries. A box with a [grant](../guide/glossary.md#grant) works without this table. |

The `network` table merges by key across the places that set it. A place
that sets a key under `network`, such as `mode`, `egress`, `ingress`, `uses`
or `bep`, replaces the value of that key. Each key that it does not set keeps
the value of a less specific place. Inside a key nothing merges, so an
entry's `egress` replaces the `egress` of `[defaults]`. In release 0.8 the
flat keys `egress_allow_dns`, `egress_allow_subnets` and
`egress_deny_subnets` count as `egress` here, and a place that sets any of
them replaces all of `egress`. Release 0.9.0 and later refuse them. See
[Legacy tables](#legacy).

A place that sets `mode = "none"` clears the `egress` and `ingress` that it
inherits, because a box with no network cannot use them. An `egress` with
`mode = "none"` fails with exit code 3, whether one place sets both or the
`egress` comes after an inherited `mode = "none"`. To add `egress` below an
inherited `mode = "none"`, set a `mode` in the same place. The start flag
`--network none` also clears the `egress` and `ingress` of every place.
`min` refuses an egress flag, such as `--allow-dns-hosts` or
`--deny-all-egress`, on the same command as `--network none`.

```toml
[defaults.network]
mode = "none"

[sessions.web.network]
mode = "own_ip"    # without this mode, the egress below fails with exit code 3
egress = { allow_dns_hosts = ["registry.npmjs.org"] }
```

#### `uses` - Services the box reaches {#uses}

`network.uses` names services of the
[Service Library](../guide/glossary.md#service-library). The table under
`min secret set` in the
[`min` reference](./cli-min.md#secret-set-secret-list-and-secret-rm) lists
the services and their hosts.

```toml
[sessions.default]
network = { mode = "own_ip", uses = ["github", "claude-code", "claude-code-oauth-token"] }
```

This entry names three services:

- `github` gives the box GitHub access through your GitHub sign-in.
- `claude-code` opens the hosts that Claude Code calls.
- `claude-code-oauth-token` delivers your stored Claude token as
  `CLAUDE_CODE_OAUTH_TOKEN`.

`uses` merges like the other `network` keys. A place that sets it replaces
the list it inherits, and `uses = []` drops that list. `min` first applies
every place and every start flag. It then adds each host of each service in
`uses` to `egress.allow_dns_hosts`, unless `egress.allow_dns_hosts` already
holds that host. A `host_ip` box with no `egress` already reaches every
host, so `uses` adds no host to it. A `host_ip` box with an `egress` gets
the hosts as if you listed them.
`--deny-all-egress` and `--network none` leave out the hosts of every
service. A name that is not a service fails with exit code 3, and the error
lists the services. The [Box Spec](../guide/glossary.md#box-spec) never holds `uses`.
`min box spec` shows each host a service added. It names the service and
the table that lists it in `uses`.

A task entry takes `uses` as a session entry does. Its box gets the hosts
of each service and the secret of each service that holds one. At a
terminal, `min task run` asks you to approve that secret for the project,
as `min session start` does. A task's box has `pty_enabled = false`. With
no terminal, or with `--no-input`, the creation of such a box cannot ask.
When the [credential rules](./user-policy.md#how-the-tables-decide) decide
`ask` for a secret that only a service gives, the creation then leaves the
secret out and prints a note. It keeps the service's hosts. A decision of
`deny` fails the run. The start flag
`--allow-service <NAME>` adds the hosts of one service to a single box,
as `--allow-dns-hosts` would with each host written out. It adds no secret.

`claude-ai-connectors` gives the host through which Claude Code reaches the
connectors of your claude.ai account, such as Google Drive, Slack or Notion.
A box that names it can reach that data, so name it only for a box that
needs it.

For a service that holds a secret, `min` also derives the
[grant](../guide/glossary.md#grant). The box then uses that secret under the
service's variable, as if a [`secrets`](#secrets) table declared it.
`min box spec` lists that secret and names the service that added it. A
service such as `claude-code` holds no secret and gives hosts only.

The `github` service, in the box's own `uses` or in a loadout's, adds the
GitHub token to a box that you create after `min auth login`. A Box Egress
Proxy must serve the box, as one does on a VM-backed host with `host_ip`
egress. A task box's command then gets the token too, once a rule or your
answer at the terminal approves the sign-in for the project. Without the
sign-in or the proxy, the box still gets GitHub's hosts and starts. When
git in the box then needs a GitHub credential, git says how a new box gets
one. A grant that you declare in [`secrets`](#secrets) still needs the
sign-in. A rule that denies the sign-in fails the start, with exit code 5,
unless only a loadout names `github`. In that case the box starts without
the token, as the [default loadout](./loadouts.md#default-loadout) describes.

A box with a grant needs a VM-backed host, because only that host has the
[Box Egress Proxy](../guide/glossary.md#box-egress-proxy). That is the
`local-minvmd` provider. It is the only provider on macOS. On Linux it needs
`/dev/kvm` to open for your user, and it is not the provider when you select
`local`, with `--provider local`, `MIN_PROVIDER=local` or `provider = "local"`.
On any other host, `min` refuses to create the box.

### `secrets` - Credentials by reference {#secrets}

`secrets` is a key of an [entry](#entries) and of a
[`[defaults]`](#defaults) table such as `[defaults.session]`. Each table
under it declares one [grant](../guide/glossary.md#grant). The table's name
is the environment variable that the box gets. The variable holds a
[sealed secret](../guide/glossary.md#sealed-secret), not the value. The table holds a
reference to the value. The [Box Egress Proxy](../guide/glossary.md#box-egress-proxy) runs
outside the box and replaces the sealed secret with the value in a request,
as
[Where secrets stay](../concepts/supply-chain-and-sandboxing.md#where-secrets-stay)
explains.

`source` says where the value comes from:

| `source` | Value | Other keys |
|---|---|---|
| `"store"` | A secret that `min secret set` stored in the host keychain. | `store = "keychain"`, and `id`, the identifier you gave `min secret set`. A store reference takes no `scopes`. |
| `"broker"` | Your GitHub sign-in, which `min auth login` stores. | `scopes`, a list in which every scope starts with `github:`. |

This table is a [store reference](../guide/glossary.md#store-reference):

```toml
[sessions.default.secrets.MY_TOKEN]
source = "store"
store = "keychain"
id = "my-token"
```

The [secret rule](../guide/glossary.md#secret-rule) in your `config.toml` names the hosts
the proxy sends `my-token` to. [`min secret set`](./cli-min.md#secret-set-secret-list-and-secret-rm)
writes that rule.

This table grants the GitHub sign-in to every session of the project:

```toml
[defaults.session.secrets.GH_TOKEN]
source = "broker"
scopes = ["github:user-token"]
```

Write `github:user-token` to grant the whole sign-in. To limit the token to
some repositories, write one scope for each repository and permission
instead:

```toml
[defaults.session.secrets.GH_TOKEN]
source = "broker"
scopes = [
  "github:repo:acme/app:contents:rw",
  "github:repo:acme/app:workflows:rw",
]
```

A scope is `github:repo:<owner>/<name>:<permission>:<ro|rw>`, where `ro` reads
and `rw` reads and writes. The permission is one of `contents`, `issues`,
`metadata`, `pull_requests` and `workflows`. GitHub gives `metadata` as `ro`
only, and `workflows` as `rw` only.

The Box Egress Proxy asks GitHub for a token that reaches only those
repositories, with only those permissions, and the box uses that token. One
token reaches the repositories of one owner. It carries every permission
that the grant's scopes name, on every repository that they name. GitHub
also gives every such token `metadata` as `ro`, whether a scope names it or
not.
[`min box spec`](./cli-min.md) shows what the token reaches.

`min` refuses a grant with exit code 3 when a scope does not have this form.
It also refuses scopes that name more than one owner, and `github:user-token`
beside repository scopes. Declare one grant for each owner. `min` warns about
`acknowledge_full_breadth_unenrolled` in `minimal.toml` and ignores it: the
setting has no effect.

These rules apply to every `secrets` table:

- `min` does not read a top-level `[secrets]` table. It warns that the
  field is unknown, and no box gets a grant from it. Write the table under
  an entry or under `[defaults]`.
- `secrets` does not merge by name. The most specific place that sets
  `secrets` gives the whole table.
- A `broker` or `store` entry that a `secrets` table declares wins over a
  grant that [`uses`](#uses) derives for the same variable. The service
  still adds its hosts.
- An entry with `source = "client_env"` copies the variable from your
  environment. When a service in `uses` derives a grant for the same
  variable, the box fails with exit code 3.
- When `env_vars` also sets a variable that a `secrets` table declares or
  that a service in `uses` derives, the box fails with exit code 3.
- A box with `mode = "none"` and a grant fails with exit code 3, because
  a box with no network sends no request that can carry the secret.
- The box's egress must allow each host that the proxy sends a secret to.
  For a store reference those are the hosts of its rule. For a GitHub grant they
  are the GitHub hosts. On an `own_ip` box, list them in
  `network.egress.allow_dns_hosts` or name the service in `uses`.
  Otherwise the box fails with exit code 3, and the error lists the
  missing hosts. A `host_ip` box with no `egress` reaches every host, so
  it passes this check.
- A box with a grant needs a VM-backed host, as [`uses`](#uses) says.

### `[box_types.<name>]` - Define your own box types {#box-types}

A Box Type is a kind of box. Every entry of the type gets its settings. The built-in types are `session`, `task` and `box`. A project defines its own types in
`[box_types.<name>]`. [Box types](../how-to/box-types.md) walks through one.

```toml
[box_types.ci]
extends = "task"
description = "A CI run without personal loadouts"

[box_types.ci.defaults]
packages = ["rustc", "cargo"]
loadout_mode = "sealed"

[box_types.ci.constraints]
loadout_mode = "sealed"

[boxes.check]
type = "ci"
exec = ["cargo", "test"]
```

A `[box_types.<name>]` table takes these keys, and any other key fails to
load with exit code 3:

| Key | What it does |
|---|---|
| `extends` | Names the type this type builds on: `session`, `task`, `box`, or another type of the project. Required |
| `defaults` | Settings that every entry of the type gets, as a layer below the entry. An entry's own key wins over a default |
| `constraints` | The `loadout_mode` values that an entry of the type can have: one value, or a list of the values it admits |
| `description` | Prose for people. No command reads it |

Each project type reaches a built-in type through its chain of `extends`:
its built-in root. A type fails to load with exit code 3, and the error names
it, in these cases:

- It has no `extends`.
- Its chain has a cycle, or names a type that does not exist.
- It takes a built-in name.
- A key has the wrong shape.
- Its constraint widens what the type it extends constrains.

`box` is a reserved Box Type name. It is the type of every `[boxes.<name>]`
entry that sets no `type`. A project file that declares `[box_types.box]`
fails to load with exit code 3, whatever command reads it. The error tells
you to rename the table. It also tells you to set `type` to the new name in
each entry that has `type = "box"`, and `extends` to the new name in each
type that has `extends = "box"`. A type that still extends `box` after the
rename extends the built-in type `box`, not the renamed table.

A constraint only narrows, and it sets nothing. An entry whose `loadout_mode`
falls outside its type's constraint fails with exit code 3. The error names
the key and the values the type admits.
`[defaults.<type>]` applies to every entry of a type too, as `[defaults.session]`
does for sessions. `[defaults.box]` is the exception: it is the `[box]` table
of every entry, not the defaults of the type `box`.

An entry uses a project type with `type = "<name>"` in a `[boxes.<name>]`
entry. A `[sessions.<name>]` or `[tasks.<name>]` entry always has the type
`session` or `task`, so it cannot name a project type. The entry's settings
decide whether it starts or runs, as [entry tables](#entries) says. Its
type's built-in root decides which type noun reaches it:

- A type whose root is `session` starts with `min session start <entry>` or
  `min box start <entry>`.
- A type whose root is `task` runs with `min task run <entry>` or
  `min box run <entry>`. Set its `attachments` table on the entry. A type whose
  `defaults`, or whose `[defaults.<type>]`, sets a `attachments` table fails to
  run with exit code 3, and the error names the table.
- A type whose root is `box` starts with `min box start <entry>` or runs
  with `min box run <entry>`.

`min type list` lists the types the project can use, and `min type show
<name>` shows one type's chain, defaults and constraints. `min box spec
<entry>` shows the spec an entry of the type gets.

### `[outputs.*]` - Artifacts produced by `mip materialize` {#outputs}

Each `[outputs.<name>]` section defines an artifact that
[`mip materialize <name> -o <path>`](./cli-mip.md#materialize) builds.

```toml
[outputs.<name>]
type = "<output type>"          # optional; defaults to "oci-image"
packages = ["<package>", ...]   # optional; defaults to ["base"] when empty
arch = "<arch>"                 # optional; e.g. "amd64", "arm64"
path = "<path>"                 # raw-file only; required there, invalid for oci-image
entrypoint = "<cmd>"            # oci-image only; string or list of strings
cmd = ["<arg>", ...]            # oci-image only; string or list of strings
env_vars = { KEY = "value" }    # oci-image only
```

#### Output types

| `type` | Description |
|--------|-------------|
| `oci-image` | A Linux OCI image archive built from `packages`. Compatible with `docker load` and OCI-compatible registries. |
| `raw-file` | A single file extracted from `packages` at the given `path`. Useful for pulling one artifact (a kernel image, a rootfs image, …) out of a package's file tree. |

#### Fields

- `type` is the output kind, either `oci-image` or `raw-file`. Without it, the output is an `oci-image`.
- `packages` lists the packages that the output holds. When it is missing or empty, the output holds `["base"]`.
- `arch` is the target architecture of either output type. Common values are `amd64` and `arm64`. The CLI flag [`--arch`](./cli-mip.md#materialize) overrides it. With neither, Minimal uses the host architecture.
- `path` names the one file that a `raw-file` output extracts, relative to the package file tree. A `raw-file` output needs it.
- `entrypoint` is the entrypoint of an `oci-image` output. It is a string (`"/app/server"`) or a list (`["/bin/sh", "-c"]`).
- `cmd` is the default command of an `oci-image` output, a string or a list as for `entrypoint`.
- `env_vars` is a `KEY = "value"` table of environment variables that an `oci-image` output holds.

`mip` refuses an `oci-image` field (`entrypoint`, `cmd`, `env_vars`) on a `raw-file` output, and `path` on an `oci-image` output, when it reads `minimal.toml`.

#### Examples

A minimal OCI image of just the `base` packages, useful for ad-hoc shells:

```toml
[outputs.base-image]
type = "oci-image"
```

```sh
mip materialize base-image -o ./base.tar
```

A server image with extra packages, an entrypoint, and an env var:

```toml
[outputs.app]
type = "oci-image"
arch = "arm64"
packages = ["base", "openssl"]
entrypoint = "/app/server"
env_vars = { PORT = "8080" }
```

```sh
mip materialize app -o ./app.tar
```

Override the architecture at the command line:

```sh
mip materialize app --arch amd64 -o ./app-amd64.tar
```

A `raw-file` output extracts a single file from a package. This one extracts
the kernel `Image` from the `virtio-kernel-raw` package:

```toml
[outputs.virtio-kernel]
type = "raw-file"
packages = ["virtio-kernel-raw"]
path = "usr/share/virtio-linux/Image"
```

```sh
mip materialize virtio-kernel -o ./Image
```

### `[args]` - Repo-wide parameters {#args}

Declares named parameters available to tasks across the repository, using the
same `{type, help, default}` shape as per-task [`args`](./tasks.md). Every
parameter in `[args]` must declare a `default`.

Each parameter acts as a defaulted arg on every task: a command reads it as
`%{name}`, and `--name <value>` overrides it for one run. A task that
declares an arg of the same name uses its own arg instead.

```toml
[args]
greeting = { type = "string", default = "hi" }

[tasks.hello]
bash = "echo %{greeting}"  # `hi`, or `bye` with `--greeting bye`
```

### `[cache]` - Artifact cache behavior {#cache}

```toml
[cache]
index_source = "auto"  # optional: "auto" (default), "pinned", "root", or "closure"
fetch_retries = 2      # optional: retry count for remote fetches
```

### `[stdlib]` - Standard library requirements {#stdlib}

```toml
[stdlib]
minimum_version = "<version>"  # optional; alias: min_version
```

Refuses to load the file when the standard library that this build of
Minimal holds is older than `minimum_version`.

### Legacy tables {#legacy}

Minimal refuses these older spellings with exit code 3. The error names the
file and the first older spelling that Minimal finds in it. A hint names the
change to make. `mip` refuses a `minimal.toml` with an older spelling too,
and exits with code 1.

| Older spelling | Write instead |
|---|---|
| `[session]` | [`[defaults.session]`](#session) |
| `[params]` | [`[args]`](#args) |
| `vars`, a table of variables, in any table that sets variables | `env_vars` in the same table |
| `vars_lenient`, a list of `{ name, value }` entries, in any table that sets variables | each entry as `<name> = <value>` in `env_vars` of the same table |
| `mode = "no-net"` under `network` | [`mode = "none"`](#network) |
| `mode = "host-net"` under `network` | `mode = "host_ip"` |
| `mode = "own-ip"` under `network` | `mode = "own_ip"` |
| `egress_allow_dns` under `network` | `allow_dns_hosts` under `network.egress` |
| `egress_allow_subnets` under `network` | `allow_subnets` under `network.egress` |
| `egress_deny_subnets` under `network` | `deny_subnets` under `network.egress` |

The error for `vars` or `vars_lenient` names the table, such as
`[sessions.dev]`. Minimal refuses `vars` and `vars_lenient` in a loadout
file the same way, and that error names the loadout file. See
[Loadouts](./loadouts.md#retired-var-keys).

Minimal refuses a table that sets `vars` or `vars_lenient` even when the
table also sets `env_vars`. `env_vars` refuses a name that is not
POSIX-shaped, such as `A-B`, with exit code 3. When you move such a
`vars_lenient` entry, rename the variable to a POSIX-shaped name, such as
`A_B`. Then update each script and file that reads the old name.

Minimal has no profiles. A start or a run of an entry fails with exit code
3 when a table that the entry takes its settings from sets `profile`,
`[defaults]` included. The error names the table. List the packages a box
needs in `packages` of that table instead.
A task's own `args` key is not a legacy spelling, and it keeps its meaning.
