---
title: minimal.toml
description: "Schema reference for the minimal.toml configuration file: upstream, stack, defaults, tasks, and outputs sections."
---

# `minimal.toml`

The `minimal.toml` file defines the configuration for Minimal in a codebase.

This file must be present at the base of the repository (i.e. `./minimal.toml`), or
in a `.minimal` directory at the base of the repository.

Unless [`-C`](./cli-mip.md#global-flags) is specified, the [mip CLI](./cli-mip.md) searches the directory tree backwards from
the current directory till a `minimal.toml` file is found. This behavior allows minimal to be invoked in project directories.

## Example

```toml
[upstream]
repo = "https://github.com/gominimal/pkgs"
branch = "main"
locked_commit = "d39aaaa581f983d6b3ba5eaaf383485a602f37f0"

[stack]
use = "pnpm"
build_packages = ["railway"]

[defaults.task]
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

The `[upstream]` section defines the precise source of packages & stacks. This represents the
preceding link in the [software supply chain](../concepts/supply-chain-and-sandboxing.md).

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

#### `[[upstream.sideload]]` - Additional software sideloaded into your supply chain {#sideload}

Sideload entries let you load in additional packages or stacks from a separate repository, but those packages
are built using the version of packages from your upstream.

Each sideload entry is loaded in order from the specified repository, and follows the same schema as `[upstream]` (the canonical table name is `sideloads`; `sideload` is an accepted alias):

```toml
[[upstream.sideload]]
repo = "<git URL>"
branch = "<branch>"
locked_commit = "<commit hash>" # Updated via `mip update`
```

Sideload repositories have the same layout as an upstream: that is having a `minimal.toml` file, and `packages/` / `stacks/`
directories as needed.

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

The environment variables and packages configured on a stack are inherited on all tasks in this repository.

`build_packages` and `runtime_packages` are optional fields that allow you to declare
additional package dependencies for build time or run time respectively.



### `[defaults]` - Settings for every entry {#defaults}

`[defaults]` holds settings that apply to every [entry](#entries). A table
under it that has the name of a type, such as `[defaults.session]` or
`[defaults.task]`, applies only to the entries of that type. When the same
key is set in more than one place, the lists combine, and the more specific
place sets every other value: the entry over `[defaults.<type>]`, and
`[defaults.<type>]` over `[defaults]`.

The `env_vars` table is the exception, and it merges by variable name. Each
name keeps the value of the most specific place that sets it, and a name that
only a less specific place sets stays. A [loadout](./loadouts.md#env_vars)
adds the names in its own `[env_vars]` table.

```toml
[defaults.env_vars]
RUST_LOG = "info"

[defaults.session.env_vars]
RUST_LOG = "debug"   # sessions get debug, and every other entry gets info

[tasks.test]
exec = "cargo test"
env_vars.RUST_BACKTRACE = "1"   # this task gets RUST_LOG too
```

`env_vars` is the key that sets variables, in `minimal.toml` and in a
loadout file. Release 0.8 reads the 0.7 keys `vars` and `vars_lenient` as
`env_vars`, with a hint. See [Legacy tables](#legacy). A name in
`env_vars` holds only ASCII letters,
digits and `_`, and does not start with a digit. Any other name fails with
exit code 3 in the same way.

The `network` table also merges by key, not as one value.
[`network`](#network) gives its rules.

`network.uses` names services of the Service Library, such as
`uses = ["github", "claude-code"]`. The table under `min secret set` in the
[`min` reference](cli-min.md) lists the services and their hosts. `uses`
merges like the other `network` keys: a place that sets it replaces the list
it inherits, and `uses = []` drops that list. After every place and every
start flag apply, `min` adds each host of each service in the list to
`egress.allow_dns_hosts`, unless the list already holds it. A `host_ip` box
with no `egress` already reaches every name, so `uses` adds nothing to it. A
`host_ip` box with an `egress` gets the hosts as if you listed them.
`--deny-all-egress` and `--network none` leave out the hosts of every
service. A name that is not a service fails with exit code 3, and the error
lists the services. The box's spec never holds `uses`. `min box spec` shows
each host a service added and names the service. `uses` adds the service's
hosts only. It does not deliver the service's secret yet, so a `[secrets]`
entry still declares it (gominimal/inbox#1328).

```toml
[sessions.agent.network]
mode = "own_ip"
uses = ["claude-code", "github"]
```

```toml
[defaults.task]
state_key = "<state key>"  # optional
```

When set, `defaults.task.state_key` sets a state key on all tasks that do not
set `state_key`.

`[defaults.session]` is described [below](#session).



### `[defaults.session]` - What every contributor's session gets {#session}

Contributes to [sessions](../guide/glossary.md#session) started
on this project (`min session start`). It carries the same primitives as a
[loadout](./loadouts.md) (packages, environment variables, patches, lifecycle hooks), scoped to
the project rather than the developer: where a loadout says "what this
developer wants everywhere", the session block says "what every session
working on this codebase needs". There is at most one per `minimal.toml`, and
it has no name or description.

```toml
[defaults.session]
# Toolchain every contributor's session gets.
packages = ["rustc", "cargo", "postgresql-client"]

# Config that lives in the repo, patched into the session's home.
patches = [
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
# activate a session on this project.
AWS_PROFILE      = { inherit = true }

# Declared to warm the compile cache when a session comes up.
[[defaults.session.lifecycle_hooks]]
on_activate = { type = "inline", value = "cargo check --workspace >/dev/null 2>&1 || true" }
```

- **`packages`**: Packages brought into every session on this project,
  alongside whatever the developer's loadouts contribute.
- **`env_vars`**: Environment variables. A string sets a fixed value;
  `{ inherit = true }` passes the developer's own value through. Here that
  inheritance is **required**: if the developer's environment does not have
  the variable set, activation fails rather than proceeding without it.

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
  as optional — see
  [Where `{ inherit = true }` differs](#inherit-divergence).

  Do not pass a token through `env_vars`, because the
  [Box Spec](../guide/glossary.md#box-spec) stores an `env_vars` value as written. Name the token's service in
  [`network.uses`](#uses), or declare it in [`secrets`](#secrets).

  One name is read specially: setting `SHELL` to a supported, installed
  shell makes the session's attach shell that shell instead of bash. See
  [`SHELL` — Which shell an attach starts](./loadouts.md#session-shell) for
  the supported shells and the fallback behavior.
- **`patches`**: `{ source, dest }` rows copying files into the session.
  `dest` is relative to the session user's home directory; `source` resolves
  on the host, typically inside the repo. The one expansion a loadout has
  and a project does not is `$LOADOUT_ROOT`, which names a loadout's own
  directory; referencing it here fails the activation.
- **`lifecycle_hooks`**: Scripts declared for session transition points
  (`on_activate`, `on_destroy`, `on_attach`, `on_detach`), run inside the
  session under POSIX `sh` — or under whatever a leading shebang names, for
  a hook you would rather write in fish or Python. A project's hooks require
  the developer to allow-list the project in their
  [user policy](./user-policy.md) before they will run — a hook is arbitrary
  code, so the developer must opt in.
- **`hooks_on_resume`**: Set `hooks_on_resume = true` to run the
  `on_activate` hooks again each time a stopped or exited session resumes.
  They run before the `on_attach` hooks of the attach that resumes it. If an
  `on_activate` hook fails, the session does not resume and stays stopped or
  exited. The error names the hook's source and its exit status. Without the
  key, a resume runs only the `on_attach` hooks.

The field shapes and composition semantics (conflicts, policy gating) are the
same as loadouts; see the [loadout reference](./loadouts.md) for the exact
rules. Variable *resolution* is the exception: a bare `{ inherit = true }`
that the host has not set fails activation here, where a loadout drops it
with a warning, so the loadout page's rule for that one case does not carry
over.

#### Where `{ inherit = true }` differs {#inherit-divergence}

Three surfaces accept `{ inherit = true }`, spelled identically on each.
They agree that a variable the host *has* set is passed through, and they
disagree about everything else:

| Surface | Host variable unset | `default = "..."` |
|---|---|---|
| This file's `env_vars`, such as `[defaults.session.env_vars]` | Activation fails: `could not resolve pending var <NAME>` | Supported; the default is used |
| A loadout's [`[env_vars]`](./loadouts.md#env_vars) | Dropped, with a warning on the terminal; activation continues | Supported; the default is used |
| A task's [`env_vars`](./tasks.md#env_vars) | The run fails before the session is built | Rejected when the file is parsed — a task's `inherit` takes no `default` |

Two things narrow the task row. An `echo` task never builds an environment,
so it never reads — or fails over — an `env_vars` declaration. And
`min run <task>` from inside a session takes each `inherit` value from the
shell in the session that runs the command. The daemon's environment never
gives a value. `min task run` takes it from your shell.
[Tasks](./tasks.md#env_vars) covers both.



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
| `[agents.<name>]` | `[boxes.<name>]` with `type = "agent"` |
| `[services.<name>]` | `[boxes.<name>]` with `type = "service"` |

This release starts a box only from an entry whose type is `session` or
`task`, or a `[box_types]` type that extends one of them. An entry of a
`[box_types]` type starts as the type it extends, and its box takes the
type's `defaults`, its `network` among them. So `min session start` and
`min box start` start an entry whose type extends `session`.
`min box start` refuses an entry of another built-in type, or of a type
that extends one, with exit code 2. An entry whose type does not resolve,
or that has no `type`, is invalid configuration: a start refuses it with
exit code 3. A `[box_types]` type that does not resolve also refuses the
start of an entry of any other `[box_types]` type with exit code 3. An
entry of type `session` or `task` still starts when the start names it. A
start that names no entry and has to count the entries refuses on the broken
one.
`min box start` also refuses a `[boxes.<name>]` entry with `type = "task"`
with exit code 2. Declare that task in `[tasks.<name>]` instead. A
`[boxes.<name>]` entry of a type that extends `task` is refused the same
way, and cannot be declared in `[tasks.<name>]`, so it cannot start yet.
`min session start` starts only session entries. It refuses an entry from
`[agents.<name>]` or `[services.<name>]` with exit code 4.

An entry name is 1 to 63 lowercase letters, digits, or hyphens, and does not
start or end with a hyphen. Each name is used once in the file, whichever
table declares it, and `self` cannot name an entry. A file that breaks one
of these rules fails to load with exit code 3.

An entry writes its settings as flat keys, such as `timeout`, `pty_enabled`,
`on_oom`, and the `[machine]` table. `packages`, `patches`, `env_vars`, and
`lifecycle_hooks` mean the same in an entry as in
[`[defaults.session]`](#session).

#### `timeout` - How long a box runs {#timeout}

`timeout` sets how long a box can run. Set it in `[defaults]`,
`[defaults.session]`, the legacy `[session]` table or a session entry for a
session. Set it in a task's own `[tasks.<name>]` table for a task. In this
release, a task does not read `timeout` from `[defaults]` or
`[defaults.task]` ([#3885](https://github.com/gominimal/minimal/issues/3885)):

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

### `network` - Mode, egress and services {#network}

`network` is a key of an [entry](#entries) and of each
[`[defaults]`](#defaults) table. It sets what the box can reach and which of
its ports the host publishes.
[What the network allows](../concepts/supply-chain-and-sandboxing.md#what-the-network-allows)
explains the model.

| Key | Value |
|---|---|
| `mode` | `"none"`, `"host_ip"` or `"own_ip"`. A `none` box has no network. A `host_ip` box shares the network of its host, and this is the default. An `own_ip` box has an address of its own and reaches only what `egress` and `uses` allow. |
| `egress` | A table of the outbound connections the box can make. Its keys are `allow_dns_hosts`, `allow_subnets`, `deny_subnets` and `allow_protocols`. |
| `ingress` | A list of the ports the box publishes, such as `[{ proto = "tcp", port = 8080 }]`. |
| `uses` | A list of [service](../guide/glossary.md#service) names from the [Service Library](../guide/glossary.md#service-library). |
| `bep` | A table of settings for the [Box Egress Proxy](../guide/glossary.md#box-egress-proxy). `steering` says how the box's requests reach the proxy, and its default is `"dns"`. `proxy_env = true` points the proxy environment variables of the box, such as `HTTPS_PROXY`, at the proxy. `no_proxy` lists extra `NO_PROXY` entries. A box with a [grant](../guide/glossary.md#grant) works without this table. |

The `network` table merges by key across the places that set it. A place
that sets a key under `network`, such as `mode`, `egress`, `ingress`, `uses`
or `bep`, replaces the value of that key. Each key that it does not set keeps
the value of a less specific place. Inside a key nothing merges, so an
entry's `egress` replaces the `egress` of `[defaults]`. The flat keys
`egress_allow_dns`, `egress_allow_subnets` and `egress_deny_subnets` count
as `egress` here. A place that sets any of them replaces all of `egress`.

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
mode = "host_ip"   # without this mode, the egress below fails with exit code 3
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
network = { mode = "own_ip", uses = ["github", "claude-code", "anthropic-oauth-token"] }
```

This entry names three services:

- `github` gives the box GitHub access through your GitHub sign-in.
- `claude-code` opens the hosts that Claude Code calls.
- `anthropic-oauth-token` delivers your stored Claude token as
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
`min box spec` shows each host a service added and names the service.

For a service that holds a secret, `min` also derives the
[grant](../guide/glossary.md#grant). The box then uses that secret under the
service's variable, as if a [`secrets`](#secrets) table declared it. A
service such as `claude-code` holds no secret and gives hosts only.

A box with a grant needs a VM-backed host, because only that host has the
[Box Egress Proxy](../guide/glossary.md#box-egress-proxy). That is macOS, or Linux where `/dev/kvm` opens for your
user. On any other host, `min` refuses to create the box.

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

Write `github:user-token`, which grants the whole sign-in. A `github:repo:`
scope asks to limit the sign-in to fewer repositories. `min` 0.8 cannot
apply that limit on any host. It refuses every `github:repo:` scope except
`github:repo:full` with exit code 3, and the error says that the host is not
enrolled. To accept the whole sign-in for such a grant, set
`acknowledge_full_breadth_unenrolled = true` under `[secrets]` in your
`config.toml`. `min` warns about that key in `minimal.toml` and ignores it
there.

These rules apply to every `secrets` table:

- `min` does not read a top-level `[secrets]` table. It warns that the
  field is unknown, and no box gets a grant from it. Write the table under
  an entry or under `[defaults]`.
- `secrets` does not merge by name. The most specific place that sets
  `secrets` gives the whole table.
- A grant that a `secrets` table declares wins over a grant that
  [`uses`](#uses) derives for the same variable.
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



### `[outputs.*]` - Artifacts produced by `mip materialize` {#outputs}

Each `[outputs.<name>]` section defines an artifact that can be produced with
[`mip materialize <name> -o <path>`](./cli-mip.md#materialize).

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

- **`type`**: The output kind, either `oci-image` or `raw-file`. Defaults to `oci-image` when omitted.
- **`packages`**: Packages to include in the materialized output. When omitted or empty, defaults to `["base"]`.
- **`arch`**: The target architecture of either output type. Common values are `amd64` and `arm64`. The CLI flag [`--arch`](./cli-mip.md#materialize) overrides it. With neither, Minimal uses the host architecture.
- **`path`**: _(`raw-file` only)_ Path, relative to the package file tree, of the single file to extract. Required for `raw-file` outputs; supplying it on an `oci-image` output is an error.
- **`entrypoint`**: _(`oci-image` only)_ OCI image entrypoint. May be a string (`"/app/server"`) or a list (`["/bin/sh", "-c"]`).
- **`cmd`**: _(`oci-image` only)_ OCI image default command. Same string-or-list shape as `entrypoint`.
- **`env_vars`**: _(`oci-image` only)_ Environment variables baked into the image as a `KEY = "value"` table.

Setting an `oci-image`-only field (`entrypoint`, `cmd`, `env_vars`) on a `raw-file` output, or setting `path` on an `oci-image` output, is rejected when the `minimal.toml` is parsed.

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

A `raw-file` output extracts a single file from a package. Here the kernel
`Image` is pulled out of the `virtio-kernel-raw` package:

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
index_source = "auto"  # optional: "auto" (default), "pinned", or "root"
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

Release 0.8 reads these older spellings, each as its new place. Each
time Minimal reads one, it prints a hint that names the change to make.
Release 0.9.0 and later refuse each of them with exit code 3 and the same
hint.

| Older spelling | Write instead |
|---|---|
| `[session]` | [`[defaults.session]`](#session) |
| `state_key` and `profile` under `[defaults]` | the same keys under [`[defaults.task]`](#defaults) |
| `[params]` | [`[args]`](#args) |
| `vars`, a table of variables, in any table that sets variables | `env_vars` in the same table |
| `vars_lenient`, a list of `{ name, value }` entries, in any table that sets variables | each entry as `<name> = <value>` in `env_vars` of the same table |

The hint for `vars` or `vars_lenient` names the table, such as
`[sessions.dev]`. A loadout file reads its `vars` and `vars_lenient` the
same way, and its hint names the loadout file. See
[Loadouts](./loadouts.md#retired-var-keys).

A name that `env_vars` and `vars` in one table both set must have one
value. Two different values fail with exit code 3, and the error names the
table and the variable. A `vars_lenient` name that is not POSIX-shaped,
such as `A-B`, fails as the same name in `env_vars` fails. Rename the
variable to a POSIX-shaped name, such as `A_B`. Then update each script
and file that reads the old name.

`profile` is deprecated. A task's own `args` key is not a legacy spelling,
and it keeps its meaning.
