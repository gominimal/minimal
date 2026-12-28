---
title: min CLI
description: "Reference for the min CLI: create, attach to, and manage sandboxed development boxes, plus the git-remote-min helper."
---

# `min` CLI

`min` is the Minimal CLI. It talks to the `minimald` daemon (see
[minimald](./cli-minimald.md)) to create, attach to, and manage sandboxed
development boxes. A command that needs the daemon starts it when it is not
running. `bug`, `doctor`, `host stop` and `version` never start it. On
macOS the daemon starts inside the micro-VM that
[`minvmd`](./cli-minvmd.md) boots. On Linux the provider decides where it
starts, as
[Choosing the provider on Linux](#choosing-the-provider-on-linux) describes.

When stdin and stdout are both a terminal, `min` with no subcommand attaches
to a session box or starts one. It picks the box in this order:

1. When exactly one session box matches the current directory, `min`
   attaches to it. When several match, it opens the session picker with
   them.
2. When none matches, `min` attaches to the only session box. With more
   than one, it opens the session picker with all of them.
3. When no session box exists, `min` starts one from the current directory
   and attaches to it.

With `--no-input`, a choice that needs the session picker ends with an error
that lists the boxes. Without a terminal, `min` prints a read-only state
report on stderr and exits 0. `min --help` prints the help.

A command has the form `min <noun> <verb>`.
[Command naming convention](#command-naming-convention) gives the rule and
lists the bare forms that are exceptions to it.

## Programs

Minimal installs up to four programs. This page documents `min`.

| Program | Role | Reference |
|---------|------|-----------|
| `min` | Host CLI. It creates sandboxed development boxes, attaches to them and manages them | This page |
| `mip` | Package and build CLI, on Linux only. It builds packages and runs tasks without the daemon | [mip](./cli-mip.md) |
| `minimald` | Host daemon. It creates and supervises boxes, and serves them to `min` over SSH on a Unix domain socket | [minimald](./cli-minimald.md) |
| `minvmd` | VM daemon. It boots the Linux [micro-VM](../guide/glossary.md#micro-vm) that hosts `minimald` | [minvmd](./cli-minvmd.md) |

`mip` is the command line of the package and build engine that `min` uses.
The engine evaluates `minimal.toml` and the project's Nickel files. It builds
each package in its own sandbox, runs tasks in sandboxes, and keeps a cache of
built packages keyed by the hash of each package's build spec. Most users
reach the engine only through `min` and their `minimal.toml`.

On Linux, the installer puts all four programs on the host, on amd64 and
arm64. The [provider](../guide/glossary.md#local-provider) decides where
`minimald` runs, and your boxes run in the same place. With `local`, that is
the host. With `local-minvmd`, that is the micro-VM.
[Choosing the provider on Linux](#choosing-the-provider-on-linux) gives the
order in which `min` chooses it.

On macOS, the installer puts `min` and `minvmd` on the host, without `mip` or
a native `minimald`. `minimald` always runs inside the micro-VM, and the
package and build engine runs there with it. `mip run` runs tasks in Linux
sandboxes, so `mip` is on Linux only.

## Command naming convention

A command has the form `<noun> <verb>`: `min box start`,
`min session start`, `min loadout list`, `mip package build`. The noun names
the thing that the command acts on. The verb names the action.

The convention has these rules:

1. **A noun for a kind of thing accepts the singular and the plural.** In
   `min`, both forms work, as in `box`/`boxes` and `host`/`hosts`.
   `min --help` lists the singular form of each noun only. In `mip`,
   `package` also accepts `packages` and `pkg`, which `--help` does not show.
2. **A verb means the same thing under every noun.** `list` lists and
   `stop` stops, so you can guess `<noun> list` for any noun that lists.
3. **New commands get a noun.** Use an existing noun when one fits. A new
   kind of thing gets a new noun. Do not add a bare verb at the top level
   for it.

### Documented exceptions

This table lists the bare forms at the top level. They are intentional
exceptions to the convention.

| Form | What it does, and why it stays |
|------|--------------|
| `min` | With no subcommand, `min` attaches to a session box or starts one. It stays because it is the shortest way into a box. The start of this page gives the order in which it picks the box. |
| `min ls` | Stays bare at the top level, as a daily shortcut for `min box list --all`. With `-o wide` it ends with a footer that gives each host's resources and the addresses that open box names. It is not an alias of `min session list`, which is `min box list` limited to session boxes. |
| `min init`, `min add`, `min update` | They keep the names of the `mip` commands that do the same job. The same spelling in the two CLIs is more useful than the noun form. |
| `min login` | It is the same command as `min auth login`. It does not appear in `min --help`, which lists `min auth`. |
| `min bug` | It is the same command as `min diag collect`. It keeps its name because bug reports ask for it. |

## min inside a box

Inside a box, `/usr/bin/min` is a helper with its own small set of commands,
not the host CLI. Run `min --help` inside the box to list them.
[Sandbox operations](./sandbox-operations.md) describes each one.

## Global flags

These apply to every subcommand.

| Flag | Short | Description |
|------|-------|-------------|
| `--repo-dir <DIR>` | `-C` | Use the given directory as the repository root, instead of the current working directory |
| `--minimal-dir <DIR>` | | Override the base directory for minimal's state. The box records, provider instances and other on-disk state live under `<minimal_dir>/`. Defaults to `$XDG_STATE_HOME/minimal` when `XDG_STATE_HOME` is an absolute path, else `$HOME/.local/state/minimal`. Linux and macOS use the same rule |
| `--config-dir <DIR>` | | Override the user config directory. Everything under `<config_dir>/minimal/` (`config.toml`, `loadouts/`, ...) resolves relative to it. Defaults to `$XDG_CONFIG_HOME` when it is an absolute path, else `$HOME/.config`. Linux and macOS use the same rule |
| `--provider <NAME>` | | Daemon backend that hosts boxes: `local` (`minimald` natively on the host) or `local-minvmd` (`minimald` inside the `minvmd` micro-VM). Without the flag, Linux uses `MIN_PROVIDER`, then the `provider` key of `config.toml`, then `local-minvmd` where `/dev/kvm` opens for you and `local` where it does not. No effect on macOS, where `minvmd` is the only backend |
| `--no-input` | | Skip interactive prompts that need a terminal (such as the session picker); ambiguous choices error with a list of candidates instead. Implied when stdin/stdout is not a terminal |
| `--verbose` | `-v` | Print the detail lines of a start: the loadouts it applies, the box's registration with the VM host and the state of the DNS service. Without it, a start prints the DNS service line only when no box name is answered. `min box prune --dry-run -v` lists every box it would remove |
| `--vm <NAME>` | | Use this named `minvmd` VM, not the default one. A named VM keeps its own state directory, socket and in-VM daemon, so several VMs can run side by side. It needs the `local-minvmd` provider, and the `local` provider refuses it. The name `default`, or no name, means the default VM |

### Choosing the provider on Linux

A command without `--provider` chooses the provider in this order:

1. The `MIN_PROVIDER` environment variable, set to `local` or
   `local-minvmd`.
2. The `provider` key of your `config.toml` (run `min dirs` to find the
   file). It is a top-level key, so it goes before the first table:

   ```toml
   provider = "local"
   ```

3. `local-minvmd`, when `/dev/kvm` opens for reading and writing for you
   and answers the KVM API version request.
4. `local`, otherwise.

`--provider` wins over all of them. A host where `/dev/kvm` is there but does
not open for you stays on `local` until you join the `kvm` group.
`min finalize-install` offers that step.

A login that began before you joined the `kvm` group does not hold the
membership. Where the host has the `sg` program, `min` still uses
`local-minvmd` and starts the VM through `sg kvm`. It sets a umask that gives
the `kvm` group no access to the VM's files. On a host with no `sg`, the
membership takes effect at your next login.

Each provider keeps its own boxes. Boxes you started on the native provider
before `local-minvmd` became your default stay there: `min --provider local
ls` lists them. To keep the native provider as your default, set
`MIN_PROVIDER=local` or put `provider = "local"` in `config.toml`.

A command can reach `local-minvmd` only because `/dev/kvm` can run VMs for you. If the
native provider then still has boxes or a running daemon, the command prints
a note on stderr after it ends. The note names both ways back above, and it
stops once `--provider`, `MIN_PROVIDER` or the `provider` key names the
provider.

A VM that fails to start under this default gives an error with one more
line. That line says `min` used the VM because `/dev/kvm` can run VMs for you, and that
`MIN_PROVIDER=local` keeps the native provider.

## Old spellings

Release 0.8 reads each of these old spellings as the one to use, and prints
a hint that names the change. Release 0.9.0 and later refuse each one with
exit code 2. The refusal names the old spelling and the one to use, and the
command does nothing else.

| Old spelling | Use instead |
|---|---|
| `--network no-net` | `--network none` |
| `--network host-net` | `--network host_ip` |
| `--network own-ip` | `--network own_ip` |
| `min add --session <PACKAGES>`, on the host or inside a box | `min add --box <PACKAGES>` |

For example, `min add --session jq` prints
`min add --session is now --box. Run min add --box jq` and changes nothing.
The same release refuses the old provider name for every command, whether
`--provider`, `MIN_PROVIDER` or `config.toml` sets it. The command does not
run. [Old command names](../concepts/domain-model.md#old-command-names) gives
the old provider name and the one to use. The old spellings
in `minimal.toml` are in
[the `minimal.toml` reference](./minimal-dot-toml.md#legacy).

## Errors in JSON output

A command that runs with `-o json` or `-o jsonl` and fails writes one JSON
object on stderr, on one line, in place of the plain-text error. Nothing
else goes to stderr for that failure. The command still exits non-zero.

```json
{"schema":"min/v1/error","code":"not_found","message":"no box matches 'web'","hint":"..."}
```

| Field | Description |
|-------|-------------|
| `schema` | Always `min/v1/error` |
| `code` | The kind of failure, from the table below. Branch on this field in a script |
| `message` | The same error text that the command prints without `-o` |
| `hint` | One line that names the next step, or an empty string when there is none |

| `code` | Exit code | When the command gives it |
|--------|-----------|---------------------------|
| `ambiguous` | 2 | A box name or id prefix matches more than one box |
| `not_found` | 4 | No box matches the box name or id, the box is on a VM that is stopped, or `min type show` names no box type. When `min box show --network -o json` finds no box, the exit code is 1 |
| `host_unreachable` | 7 | A host that the command must ask does not answer |
| `insufficient_resources` | 8 | The VM host has no network address left for another box |
| `github_sign_in_required` | 3 | The box spec needs a GitHub sign-in, and you are not signed in. Run `min auth login` |
| `gatehouse_unenrolled_node` | 5 | The box spec asks for a grant that this host cannot give, because the host is not enrolled |
| `audit_self_unsupported_unenrolled` | 1 | `min box audit self` inside a box on a host that is not enrolled. On the host, run `min box audit <box>` |
| `timeout` | 124 | A box ran past its own timeout, `min box exec --timeout` ended the command, or `min box exec` stopped waiting for a host that did not take the command within its timeout |
| `wait_timeout` | 124 | `min box wait --timeout` ran out before the box ended |
| `policy_unavailable` | 1 | The command found the box but did not read its network policy |
| `output_failed` | 1 | The command did not write its JSON output to stdout, for example on a full disk |
| `unspecified` | 1, or the exit code of the failure | Any other failure. The exit code is the one the command gives without `-o` |

A command line that `min` cannot parse, such as an unknown flag, exits 2
before the command runs. The error is plain text, not a JSON object. When
the reader of stdout closes it early, the command exits 141 and writes no
object.

## Commands

A removed command or flag exits 2 before it runs, as any command line that
`min` cannot parse does. Its error has a tip that names
the command that replaced it. [Old command names](../concepts/domain-model.md#old-command-names)
lists each one with its replacement.

### `ls`

```
min ls [--json | -o json|wide]
```

The shortcut for `min box list --all`. It prints the boxes of every
project in the [`box list`](#box-list) table, with the same columns and
order: the current project's boxes first. `-o wide` adds the same columns that it adds to
`min box list`. `--json`, the same as `-o json`, writes the JSON array that
`min box list --all -o json` writes.

The footer names the CPU cores and memory that each host's boxes share,
such as `VM: 2 CPUs, 32 GiB shared`. A native host says `host:`. A footer
longer than 80 columns puts each host's resources on a line of their own,
such as `VM: 2 CPUs, 32 GiB shared by 8 boxes`. So does a listing with more
than one VM.

The footer of `-o wide` counts the boxes and the running ones, such as
`8 boxes · 6 running`, and names no command. Each host's resources follow
on a line of their own. The last line says how a `<box>.min.internal` name
opens on this machine: through the DNS service, through the HTTP proxy, or
both, with the address of each. While the HTTP proxy is not serving, the
line says that the DNS service resolves the names and that the proxy is not
serving, since a box at `127.0.0.1` opens only through the proxy. While a
setup step is left, the line ends with `finish setup: min finalize-install`.
When more than one VM runs, each VM that serves the HTTP proxy or answers
box names through the DNS service has a line of its own. A VM that does
neither has no line. `-o wide` prints these lines when no box is listed,
too.

When the host's own status says that box names do not resolve or open,
one line on standard error says why, above the list. It names
`min finalize-install` when that command can fix the cause. The line
appears only for a broken host. When more than one VM is listed, a line
about the hostname proxy names its VM. With `-o wide`, a line also names each port
that another program on this machine holds, so a `host_ip` box cannot open
it. [`host show`](#host-show) gives the details of a host.

Another box at the same shared loopback address can hold a port this box
declares, and this box does not forward it. The list prints one stderr line
per such port after the table:
`warning: <session>: port <p> is held by <box>; not forwarded`.

`min ls` stays bare at the top level, as a daily shortcut that runs a
`min <noun> <verb>` command. It is not an alias of `min session list`.

### `session list` (alias: `min session ls`)

```
min session list [--all] [--parent <BOX>] [--json | -o json|wide]
```

Lists the session boxes of the current project, in any state. It is
`min box list` limited to session boxes, with the same columns and the same
flags, except `--type`. The noun sets the type. A session box is a box of
the type `session` or of a `[box_types]` type that extends `session`. Such a
box shows its own type in the `TYPE` column, and `min session attach`,
`logs`, `stop` and `rm` find it too. A box from a `[boxes.<name>]` entry
with no `type` has the type `box`, so it is not a session box.
`min box list` and `min ls` list it, and the `min session` commands do not
find it. `--all` lists the session boxes of every project. `--parent <BOX>`
lists only the session boxes that are child boxes of that box. `-o json`,
`--output json` or `--json` writes the boxes as one JSON array, and `-o wide`
adds the `ID`, `NETWORK`, `ADDRESS`, `PROVIDER`, `HOST`, `PARENT` and
`LAST ACTIVITY` columns. `--json` cannot be combined with `-o`. `min ls`
lists the boxes of every type and project.

### `dash`

```text
min dash
```

Opens a full-screen TUI for browsing, inspecting, and managing boxes
across every running provider on the host (native minimald and the minvmd
micro-VM). The left pane lists boxes grouped by provider. The right pane
stacks the focused box's Info, networking Policy, and a read-only live
Preview of its terminal screen (no attach, no PTY resize). Requires a
terminal.

A provider whose daemon is not the same build as `min` shows as refused in
its own row, beside its daemon's version. With the cursor on that row, the
right pane shows both versions and the `min host stop` command for its host.
A provider whose daemon gives no version also shows as refused, and the
right pane names `min host show` for its host. `min dash` asks nothing else
of a refused provider, and the other providers work as usual.
`MINIMAL_ALLOW_VERSION_SKEW=1 min dash` opens a provider of another build
anyway.

Keys: `↑`/`↓` (or `k`/`j`) move, `/` fuzzy-filters by name, ID, and
project path. `enter` attaches to the focused box, or collapses a provider
group. The attach suspends the TUI, and `ctrl-]` then `d` detaches and
brings it back. `d` removes the box after you confirm, and also cancels a
create or upload in progress. `r` renames. `n` starts a session box, with
the project upload and the loadouts. `q` quits. `min dash` restores the
cursor's last position from `<state>/dash-state.json` on its next launch. It
writes its diagnostics to `<state>/dash.log`.

### `session start`

```
min session start [OPTIONS] [ENTRY]
```

Creates a box from a session entry in the project's `minimal.toml`, and
attaches this terminal to it. `ENTRY` names a `[sessions.<name>]` entry, or a
`[boxes.<name>]` entry whose `type` is `session` or a `[box_types]` type that
extends `session`. The box of a `[box_types]` type takes that type's
`defaults`, its `network` among them.

| Argument or flag | Description |
|------------------|-------------|
| `ENTRY` | The session entry to start. Optional |
| `--name <NAME>` | Name the box. This replaces the `[box] name` in `minimal.toml` |
| `--detach` | Create the box, print its id and return. This terminal is not attached to the box |
| `--network <none\|host_ip\|own_ip>` | Override of the entry's `network.mode`: the box gets this network mode. Without the flag, the box takes the entry's `network.mode`, else `host_ip`. Release 0.9.0 and later refuse the old spellings `no-net`, `host-net` and `own-ip`. See [Old spellings](#old-spellings) |
| `--ingress <EXT:INT[/PROTO]>` | Override of the entry's `network.ingress`: each use adds one port mapping, `EXT:INT[/PROTO]` (PROTO = tcp or udp, default tcp). Requires `--network own_ip` |
| `--allow-subnets <CIDR>` | Destination subnet the box may reach, in CIDR form (e.g. `10.0.0.0/8`). Repeatable. Adds to the `allow_subnets` that `minimal.toml` declares. Inside a declaration, an unset flag grants nothing once the daemon resolves the policy: write allow-all out as `0.0.0.0/0` and `::/0`. Boxes have no IPv6 path, so `::/0` grants nothing. On a host with the opt-out below, an unset flag allows all. An own-address (`--network own_ip`) or host-address (`--network host_ip`) box accepts the rule flags. Every host enforces them on an own-address box. On a VM-backed host, the VM host enforces the rules of all running host-address boxes together, so a host-address box can also reach what another one allows. On Linux without KVM, a host with the classifier that `min finalize-install` installs refuses to create a host-address box that carries them, with exit code 3. A host without it runs that box with the rules unenforced. A `--network none` box rejects the whole egress declaration |
| `--allow-dns-hosts <HOST>` | Destination DNS hostname the box may resolve and reach (e.g. `github.com`). Repeatable. Adds to the `allow_dns_hosts` that `minimal.toml` declares. Inside a declaration, an unset flag grants nothing once the daemon resolves the policy. On a host with the opt-out below, an unset flag allows all |
| `--allow-service <NAME>` | Allow outbound traffic to every host of this service of the built-in Service Library, for example `github` or `claude-code`: the same as `--allow-dns-hosts` with each of the service's hosts written out. Repeatable. An unknown name is a usage error that lists the services. It adds no secret, and conflicts with `--deny-all-egress`. `min box spec` shows each host it added |
| `--allow-protocols <PROTO>` | Outbound transport protocol the box may use: `tcp`, `udp`, or `icmp`. Repeatable. Unset lets every protocol through: the flag filters the reach the two allow lists grant. Replaces the `allow_protocols` that `minimal.toml` declares |
| `--deny-subnets <CIDR>` | Destination subnet the box may not reach, in CIDR form. The flag subtracts it from what the allow flags admit. Repeatable; unset means nothing is denied. Adds to the `deny_subnets` that `minimal.toml` declares, so it never drops a range the file denies. A declaration with only deny flags admits nothing: there is no allow list to subtract from. Add `--allow-subnets 0.0.0.0/0 --allow-subnets ::/0` to deny a range out of allow-all |
| `--deny-all-egress` | Declare deny-all egress: the box reaches no external address. Drops every `allow_subnets` and `allow_dns_hosts` value that `minimal.toml` declares. The file's `allow_protocols` and `deny_subnets` stay. With no `allow_protocols` from the file or `--allow-protocols`, it writes the deny-all `egress` section, every allow list present and empty. Combines with `--deny-subnets` and `--allow-protocols`, which only narrow, and conflicts with `--allow-subnets`, `--allow-dns-hosts` and `--allow-service`. A box declared by flag reads in the record exactly like one whose `minimal.toml` carries the section. On a host-address box the host's classifier decides a declared deny-all per box. An own-address box gets deny-all by default when it does not declare egress by flag or in its `minimal.toml` (see below) |
| `--dynamic-ingress <allow\|ask\|deny>` | Sets the stance that decides the box's own requests to publish a port (`min net expose`, or a listen inside `--dynamic-range`). `allow` publishes them. `ask` asks the attached person about a `min net expose`. With nobody attached, `ask` refuses the request at once. `ask` never publishes a listen. `deny` refuses every one, the same as leaving the flag unset. Setting it declares ingress even with no `--ingress` mapping. Requires `--network own_ip`. On a VM-backed host the create registers the stance and range with the VM host daemon. That daemon admits each publish the box requests against that grant. It admits an `ask` publish only on a yes the host records. Every macOS host is VM-backed |
| `--dynamic-range <LO-HI>` | Sets the inclusive host port range, such as `8000-8443`, inside which `--dynamic-ingress allow` publishes. A port outside it gets the out-of-range refusal. Requires `--dynamic-ingress`. Setting it declares ingress even with no `--ingress` mapping. The flag refuses a range that starts below 1024, a privileged port |
| `--credentialed-upstream` | Declare a credentialed upstream for the box, so the box can reach the Box Egress Proxy. Without the flag, the box has one only when `minimal.toml` grants it a secret through the proxy |
| `--quic443 <auto\|block\|allow>` | Override of the entry's `network.quic443`: whether the box can send UDP to port 443, the traffic of HTTP/3. `block` always blocks it, `allow` always allows it, and `auto` blocks it only when the box has a credentialed upstream |
| `--loadout <NAME>` | Apply the named loadout. Repeatable. With any `--loadout`, `min` applies none of the config file's `default_loadouts` |
| `--no-loadouts` | Apply no loadouts, and not the config file's `default_loadouts` either. Cannot be combined with `--loadout` |
| `--no-hooks` | Run none of the box's [lifecycle hooks](./loadouts.md#lifecycle_hooks), from the loadouts or from `minimal.toml`. The box keeps hooks off, so the choice also holds when the box is attached or detached, and when it ends |

Each override flag changes only the key it names. The other
`network.egress` keys of the entry stay as the entry declares them. With no
`--network`, the box takes the entry's `network.mode`, else `host_ip`. The
box takes the entry's `network.ingress`, a list such as
`[{ port = 8080 }]` or `[{ external_port = 8080, internal_port = 80, proto = "tcp" }]`.
Each `--ingress` adds one mapping after the entry's mappings.
Ingress needs an `own_ip` box, so a start refuses `network.ingress` on any
other mode. The box keeps the
result: `min box show <box> --network` prints the network policy in force
for the box.

`min box start [ENTRY]` takes the same flags.

`min task run <task>` and `min box run <entry>` take every flag of the
table. Put them before the task's first argument.

Without `ENTRY`, the command starts the session entry named `default`. When
no session entry has that name, it starts the project's only session entry. A
project with no session entry and no entry named `default` gets a `default`
session entry with no settings of its own. A project with no `minimal.toml`
gets that entry too. When a project with no session entry and no entry
named `default` has exactly one entry that [`box start`](#box-start)
starts, the command starts that entry in place of the `default` session. A
bare `min` does the same. An entry that only runs a command does not count. With two entries that a start takes, the command
starts the `default` session.

The command refuses these starts before it creates a box:

| Refusal | Exit code |
|---------|-----------|
| `ENTRY` names no entry in `minimal.toml` | 4 |
| `ENTRY` names an entry that is not a session entry | 4 |
| Without `ENTRY`: several session entries, and none of them is named `default` | 2 |
| Without `ENTRY`: no session entry, and an entry of another type is named `default` | 2 |
| The entry's `pty_enabled` is not `true`. The refusal names the setting and its table, and the entry's action key, such as `exec` or `bash`, when it sets one. It names `min box run <entry>` where that fits. An entry with `pty_enabled = true` that sets an action key starts: its box runs that command on its terminal in place of the login shell | 2 |
| A table that the entry takes its settings from sets `pty_enabled = false`, and it is the last table that sets that spelling. The flat key and the key under `[io]` are checked one by one before the tables merge, so a `false` under `[defaults.session.io]` refuses the start even when `[sessions.dev]` sets a flat `true`. A session always has a terminal. The refusal names the key, the table and the entry's built-in type, as [`pty_enabled`](./minimal-dot-toml.md#pty_enabled) says | 3 |
| An entry in `minimal.toml` has a type that does not resolve to a built-in type. A type does not resolve when it is neither built in nor in `[box_types]`, or when its `extends` chain forms a cycle or names a type that does not exist. A `[box_types]` type that does not resolve also refuses the start of an entry of any other `[box_types]` type. The refusal names the entry or the type and says why. The command refuses only when `ENTRY` names that entry, or when the start must count the entries to pick one | 3 |
| No terminal, and no `--detach` | 2 |
| `--no-loadouts` and `--loadout` together | 2 |
| A box on the host already has the name from `--name` or `[box] name`, in any state. Pass another `--name` to create the box | 2 |
| The name from `--name` or `[box] name` breaks a box-name rule. A box name is one DNS label. It must not be a reserved name (`host`, `local`, `localhost`, `minimald` or `self`, in any case), and it must not have the form of a box id | 2 |
| The box would hold a credential that the project is not approved for, and the command cannot ask: no terminal, or `--no-input` | 2 |
| A credential rule denies a credential of the box, or you answer `No` to the approval question | 5 |

An invalid `minimal.toml` ends the command with exit code 3.

A box holds a credential when its `[secrets]` table, a service of
`network.uses` or a service of a loadout gives it one. At a terminal, the command asks once for each
credential that no rule approves for the project, before it creates the
box. `--yes` does not answer the question.
[Approve a credential for a project](../how-to/secrets-and-services.md#approve-a-credential-for-a-project)
explains the question and the rules. `min box start` and `min task run`
ask and refuse in the same way, with two exceptions. A GitHub sign-in that
only a selected loadout asks for never refuses a start. A rule that denies
it, the answer `No`, or a start that cannot ask leaves it out, and the box
starts without the token. A task run that cannot ask leaves out a
credential that only a service gives and that the rules leave at `ask`. The run
starts without it and prints a note.

#### Egress flags

Together the `--allow-*` and `--deny-subnets` rule flags form the box's
`egress` declaration. Naming one of them stores it on the box, and
`min box show <box> --network` shows what the box ended up with. The flags apply to the
`network.egress` keys that `minimal.toml` declares for the box: a list flag
adds its values to the file's list, and `--allow-protocols` replaces it.
`--deny-all-egress` can only narrow, so it cannot combine with
`--allow-subnets`, `--allow-dns-hosts` or `--allow-service`.
`--allow-service` adds each host of the service to the `allow_dns_hosts` list.

An unset `--allow-subnets` or `--allow-dns-hosts` inside a declaration
grants nothing, whatever the box's network mode. `--allow-dns-hosts github.com`
alone reaches `github.com` and no address directly. `--deny-subnets` alone
reaches nothing. An
own-address box (`--network own_ip`) gets the deny-all default when it does
not declare egress by these flags or in the project's `minimal.toml`. It
then reaches no external address. It can still resolve names in the box zone,
`host.min.internal` included. The name alone opens no port on the host. A box
on a VM host, and an own-address box on any host, reaches the host only at a
port that the `[host-exposures]` table in the client `config.toml` opens. An
own-address box also needs an egress rule that names the host:
`--allow-dns-hosts host.min.internal`, or an `--allow-subnets` range that covers
the address of `host.min.internal` (see [minvmd](./cli-minvmd.md)). A
host-address box on a native Linux host shares the host's network namespace. No
switch or gate stands between it and the host, and the `[host-exposures]`
table does not apply to it. It reaches host services directly. Where the host's
classifier is installed, the box's own egress rules bound that reach, and a
deny-all box reaches only the box-zone resolver. Where the classifier is not
installed, nothing bounds it. When an own-address box gets the deny-all
default, the command that creates it prints one line that says so. When a
table of `minimal.toml` set the `own_ip` mode, the line names that table in
place of the flag, and adds that the table can set `network.egress`:

```
This box can reach no external address: a --network own_ip box with no egress rules gets the deny-all default. To allow outbound traffic, start a new box with --allow-subnets or --allow-dns-hosts, for example --allow-dns-hosts github.com.
```

To give such a box reach, declare it with the allow flags, such as
`--allow-dns-hosts github.com` or `--allow-subnets 0.0.0.0/0`. To give every undeclared own-address box on a
host allow-all egress, the operator opts out. A native Linux host
opts out with `minimald run --egress-deny-all-opt-out`, or with
`MINIMALD_EGRESS_DENY_ALL_OPT_OUT=1` in the environment that starts
`minimald`. `min` starts the daemon without the flag when it is not running,
so export the variable to keep the opt-out after such a restart (see
[minimald](./cli-minimald.md)). A VM-backed host opts out with
`MINVMD_EGRESS_DENY_ALL_OPT_OUT=1` in the environment that starts `minvmd`
(see [minvmd](./cli-minvmd.md)). A host-address box with no section
keeps allow-all either way.

The opt-out also changes what an unset allow flag inside a declaration
grants. On an opted-out host, `--allow-dns-hosts github.com` alone keeps
allow-all addresses: the box reaches every address directly, and the names
bound nothing. The start does not warn about it. Add `--allow-subnets` to
bound the addresses there.

When a tool in the box fails behind an allow list, find the names it was
refused with `min box show <box> --network`. The box's resolver answers
such a name as not found, and the name is listed under
`refused names (looked up, not in allow_dns_hosts)`. To let a new box reach
a name, add it to `network.egress.allow_dns_hosts` in `minimal.toml`, or
pass it with `--allow-dns-hosts` when you start the box. On a VM host, the
host's audit log also records a refused name, at most once a minute for
each name, beside the connections the box's egress rules dropped.

Known issue: own-address boxes take their addresses from 100.64.0.0/16,
a block inside 100.64.0.0/10. Some VPNs, such as Tailscale, use addresses in
100.64.0.0/10. While such a VPN is up, a box's connections to addresses the
VPN routes in 100.64.0.0/16 can fail. No setting changes the range a box uses.

### `session attach`

```
min session attach [SESSION]
```

`min session attach` is [`min box attach`](#box-attach) limited to session
boxes. `SESSION` is the box's name, its id, the start of its id, or
`provider/host/name`. An exact name wins over an id prefix. With no box
named, the command attaches to this project's running session box that has a
terminal. When none runs, it attaches to the project's only stopped or exited
session box that has a terminal, and that box starts again. When more than
one box can match, the command lists them and exits with code 2, with or
without a terminal.

`min session attach` exits 0 when you detach. When the box's shell exits,
the box ends and keeps its files. The command says so with the shell's
exit code, names `min box attach <name>`, which starts the box again, and
exits 0. It
prints a one-line notice and exits 254 when the daemon ends the attach. That
happens when someone removes the box, another connection attaches to it, or
the daemon shuts down. It exits 255 when the connection fails, or when the
daemon disconnects a terminal that stopped keeping up with output.

`min session attach`, `min box attach` and bare `min` exit 1 when the daemon
refuses the attach. The reason stays on screen. One example is a box that
still receives its workspace upload. Another is an `own_ip` box that
cannot get its address back. The reason then names the command that checks
the setup, such as `min finalize-install --show`.

### `session logs`, `session stop` and `session rm`

```
min session logs [-f|--follow] [--raw] <BOX>
min session logs --exec <EXEC_ID> <BOX>
min session stop [--force | --exec <EXEC_ID>] <BOX>
min session rm [--force] <BOX>
```

These are the [`box logs`](#box-logs), [`box stop`](#box-stop) and
[`box rm`](#box-rm) commands for session boxes only, with the same flags.

### `task run`

```
min task run [OPTIONS] <TASK> [ARGS]...
```

Runs a task that the project's `minimal.toml` declares, in a box of its own.
A task is a `[tasks.<name>]` entry, or a `[boxes.<name>]` entry whose type is
`task` or a `[box_types]` type that extends `task`. A `[boxes.<name>]` entry of
the type `box` is no task: the command refuses it with exit code 4, and names
`min box run <name>` when that command fits the entry. The command refuses an
entry without an action key with exit code 3. It refuses an entry with a
terminal, or whose `lifetime` is `until_stopped`, with exit code 2, as on
[`box run`](#box-run). An entry whose built-in type is `task` that sets
`pty_enabled = true` fails with exit code 3 first, as
[`pty_enabled`](./minimal-dot-toml.md#pty_enabled) says. The box takes the
`packages` of the `defaults` of the entry's type and of each type it
extends. The box applies every `network` key of the entry, of
`[defaults.<type>]`, of `[defaults]` and of the `defaults` of those types,
as a session box does. `network.dynamic_ingress` is the one exception: the
file accepts the key, and no box applies it. Only `--dynamic-ingress` sets
that stance. `network.ingress` needs an `own_ip` box, so the
command refuses it on any other mode. The box takes the `env_vars` of each
of those tables, by name, and the entry's own value wins. This holds for a
`[tasks.<name>]` entry too. Put a `network` key or a variable meant only
for session boxes in `[defaults.session]`. The box mounts the `attachments` table
of the entry's own table only. A `[box_types]` type that the entry extends
can set a `attachments` table in its `defaults` or in `[defaults.<type>]`. The
command then refuses the run with exit code 3. The refusal names the table
and the entry to move it to. A `[box_types]` type
that does not resolve refuses the run of an entry of any other `[box_types]`
type with exit code 3. The command exits with the task's exit
code. The task runs without a
terminal. Its stdin, stdout and stderr are the command's. The box takes the
name given with `--name`, else the task's `[box] name`. Without either, the
host names the box `<project>-<TASK>`, and adds `-<n>` when a box already holds
that name. The box stays when the task ends: `min box show <NAME>` shows it
and `min box rm <NAME>` removes it.

On stderr, the command first names the task, as `▸ <TASK>` on a terminal
and `Running <TASK> in box <NAME>` piped. When the task ends, it prints one
result line: on a terminal `✓ <TASK>` for 0 and `✗ <TASK> exited with code
<n>` otherwise, and piped `<TASK> exited with code <n>`. When the box's
record says a signal stopped it, the line names that signal, with the exit
code in brackets, such as `<TASK> was stopped by SIGTERM (exit 143)`. After it come how
long the task ran and the box it kept, as `0.1 s · box <NAME>`. The first
`Ctrl-C` stops the box, and once the box has stopped the command prints
`Interrupted. Stopped <NAME>.` and exits with 130.

When the task's program does not exist, the command exits with exit code
127. When the program exists but cannot run, such as a file without the
execute permission, it exits with exit code 126. The box then ends as
exited, with that code. If the command does not start for another reason,
`min task run` prints that the task did not start and exits with exit code
125. The box stays, stopped. The last line names the box and
`min box rm <NAME>`, which removes it.

A name from `--name` or the task's `[box] name` is a written name. When a box
on the host has the written name, in any state, the command refuses with exit
code 2 and creates nothing. The refusal says that another box has the name.
When you can read the box that has the name, the refusal names that box and
its state. Where one fits, it names the command that goes back into that box,
as on [`box start`](#box-start). It also names `min box rm <name>`, or
`min box rm --force <name>` for a running box, which removes that box and
frees the name. Every refusal names `min task run <TASK> --name <name>`, which
starts a box from the task under another name.

When the box takes a number, the command says so on stderr before its own
lines, with the same steps as a [`box start`](#box-start) result.

| Flag | Description |
|------|-------------|
| `--name <NAME>` | Name the box. This replaces the `[box] name` in minimal.toml |
| `--detach` | Start the box, print its id on stdout and its result line on stderr, as `session start --detach` does, and return. The task gets no input |
| `--network <none\|host_ip\|own_ip>` | The box's network mode. Without the flag, the task's `network.mode`, else `host_ip`. Release 0.9.0 and later refuse the old spellings `no-net`, `host-net` and `own-ip`. See [Old spellings](#old-spellings) |

The command also takes `--ingress`, the egress flags, `--loadout`,
`--dynamic-ingress`, `--dynamic-range`, `--credentialed-upstream`,
`--quic443`, `--no-loadouts` and `--no-hooks`, as
[`session start`](#session-start) describes them. Put the flags before the
task's first argument. A task argument that has the name of a flag goes
after `--`. To run a task of another project, give `-C <DIR>`.

On a host that runs boxes in a VM, the command refuses the `own_ip` network
mode for a box with no written name. The mode can come from
`--network own_ip` or from `network.mode` in `minimal.toml`. On macOS, every
host runs boxes in a VM. The host can add `-<n>` to a name that it derives.
The command registers the box's address under the name before it creates
the box. The refusal names `min box run <TASK> --name <name>` and
the entry's `[box] name`.

### `task list`, `task logs`, `task stop` and `task rm`

```
min task list [--all] [--parent <BOX>] [--json | -o|--output json|wide]
min task logs [-f|--follow] [--raw] <BOX>
min task logs --exec <EXEC_ID> <BOX>
min task stop [--force | --exec <EXEC_ID>] <BOX>
min task rm [--force] <BOX>
```

These are the [`box list`](#box-list), [`box logs`](#box-logs),
[`box stop`](#box-stop) and [`box rm`](#box-rm) commands for task boxes only,
with the same flags. `min task list` does not take `--type`, because the
noun sets the type. A task box is a box of the type `task` or of a
`[box_types]` type that extends `task`, and the list shows its own type. A
box of the type `box` is not a task box, even when `min box run` ran it, so
`min task list` leaves it out. `min box list` and `min ls` show it. A task
that ended shows its exit code in the list, such as `exited (exit 3)`, until
`min box prune` removes it. `--json` writes the same JSON array as `-o json`,
and cannot be combined with `-o`.

### `box start`

```
min box start [OPTIONS] [ENTRY]
```

Creates a box from an entry of the project's `minimal.toml` and attaches this
terminal to it. Without `ENTRY`, the command starts the entry named
`default`, whatever its type, else the project's only entry. A project with
no session entry and no entry named `default` counts a `default` session
entry too. When such a project has exactly one entry that the command
starts, the command starts that entry in place of the `default` session. An
entry that only runs a command does not count.

The command starts an entry whose `pty_enabled` is `true`, whatever its
type. When the entry sets an action key, such as `exec` or `bash`, the box
runs that command on its terminal as its first process, in place of the
login shell. The command refuses any other entry with exit code 2 before it
creates a box. The refusal names the setting
and the table that sets it. When the entry's type allows only
`pty_enabled = false`, as `task` does, the refusal names that type instead.
When `pty_enabled` has the value that the entry's built-in type excludes, such
as `true` on a `task` entry, the command fails with exit code 3 instead, as
[`pty_enabled`](./minimal-dot-toml.md#pty_enabled) says. Minimal checks the
flat key and the key under `[io]` one by one, before the tables merge. For
each, the last table that sets it to true or false decides. A `pty_enabled`
that is not a boolean also fails with exit code 3, unless a later table
replaces it.
Where `min box run <entry>` fits the entry, the refusal names that command.
A `[boxes.<name>]` entry without `type` has the type `box`. That type adds
one default, `loadout_mode = "open"`, so the entry's own keys and the
`[defaults]` table decide the rest. An entry of a `[box_types]` type takes
that type's `defaults`. The box records the entry's own type, which
`min box list` shows. An entry whose type does not resolve is an invalid
`minimal.toml`: the command refuses it with exit code 3 and says why, before
it creates a box. A `[box_types]` type that does not resolve also refuses the
start of an entry of any other `[box_types]` type with exit code 3.

| Flag | Description |
|------|-------------|
| `--name <NAME>` | Name the box. This replaces the `[box] name` in `minimal.toml` |
| `--detach` | Create the box, print its id and return. This terminal is not attached to the box |

The command takes every override flag of [`session start`](#session-start),
with the same meaning.

When the name comes from `--name` or the entry's `[box] name`, and a box on
the host has that name in any state, the command refuses with exit code 2 and
creates nothing. The refusal says that the name is taken. When you can read
the box that has the name, the refusal also names that box and its state. It
names `min box attach <name>` for a box with a terminal, or
`min box restart <name>` for a box that runs until stopped. It also names
`min box rm <name>`, or `min box rm --force <name>` for a running box, which
removes that box and frees the name. Every refusal names `--name <name>`,
which starts a box from the entry under another name.

When the command does not attach this terminal, it ends with one result line
on stderr, `Started <name>`, and prints the box's id on stdout. A start that
attaches prints neither before the box shell. When you leave the shell and
the box still runs, the command says so and names `min box attach <name>`.

When the name is derived and taken, the box takes the name with `-<n>` added.
When the command does not attach this terminal, its result line says so. The
line names the name that the box took and the name that it did not get.
When you can read the box that has that name, the line names that box, its
state, and `min box attach`, `min box restart` or `min box logs` for it.
When the host reserves the name, or the name has the form of a box id, the
line says so. When a box has the name, the line also names `min box prune`,
which removes stopped boxes. A start that attaches this terminal prints no
such line.

### `box run`

```
min box run [OPTIONS] <ENTRY> [ARGS]...
```

Creates a box from an entry of the project, runs it without a terminal, and
exits with its exit code. The entry sets an action key, such as `exec` or
`bash`, its `pty_enabled` is `false`, and its `lifetime` is `until_complete`.
The command refuses any other entry before it creates a box. When
`pty_enabled` has the value that the entry's built-in type excludes, such as
`false` on a `session` entry, the command fails with exit code 3, as
[`pty_enabled`](./minimal-dot-toml.md#pty_enabled) says. Minimal checks the
flat key and the key under `[io]` one by one, before the tables merge. For
each, the last table that sets it to true or false decides. A `pty_enabled`
that is not a boolean also fails with exit code 3, unless a later table
replaces it. The command refuses every other entry that does not fit with exit
code 2. That refusal names the setting and the table that sets it. For an
entry that `min box start` fits, it names that command. A `[boxes.<name>]` entry without `type` runs when it sets an
action key. The command's stdin, stdout and stderr are the box's. The box
takes the name given with `--name`, else the entry's `[box] name`. Without
either, the host names the box `<project>-<ENTRY>`, and adds `-<n>` when a box
already holds that name.

A name from `--name` or the entry's `[box] name` is a written name. When a box
on the host has the written name, in any state, the command refuses with exit
code 2 and creates nothing. The refusal says that another box has the name.
When you can read the box that has the name, the refusal names that box and
its state. Where one fits, it names the command that goes back into that box,
as on [`box start`](#box-start). It also names `min box rm <name>`, or
`min box rm --force <name>` for a running box, which removes that box and
frees the name. Every refusal names `min box run <ENTRY> --name <name>`, which
starts a box from the entry under another name.

When the box takes a number, the command says so on stderr before its own
lines, with the same steps as a [`box start`](#box-start) result.

| Flag | Description |
|------|-------------|
| `--name <NAME>` | Name the box. This replaces the `[box] name` in minimal.toml |
| `--detach` | Start the box, print its id on stdout and its result line on stderr, as `session start --detach` does, and return. The box gets no input |
| `--network <none\|host_ip\|own_ip>` | The box's network mode, as on [`task run`](#task-run) |

The command also takes `--ingress`, the egress flags, `--loadout`,
`--dynamic-ingress`, `--dynamic-range`, `--credentialed-upstream`,
`--quic443`, `--no-loadouts` and `--no-hooks`, as
[`session start`](#session-start) describes them. Put the flags before the
entry's first argument. An argument that has the name of a flag goes after
`--`. To run an entry of another project, give `-C <DIR>`.

On a host that runs boxes in a VM, the command refuses the `own_ip` network
mode for a box with no written name, as [`task run`](#task-run) does.

### `box list`

```
min box list [--all] [--type <TYPE>] [--parent <BOX>] [--json | -o json|wide]
```

Lists the boxes of the current project, in any state. `--type` and
`--parent` keep only the boxes that match. When you give both, a box must
match both. A box of the type `box`, from a `[boxes.<name>]` entry that sets
no `type`, shows only here and in `min ls`. `min session list` and
`min task list` leave it out. Outside a project, the list shows the boxes
started in the current folder.

The table has one header row and one row for each box. The rows of the
current project come first. Then come the other projects, the project with
the oldest box first. Last come the boxes whose record names no project,
such as the boxes of a stopped VM. Within a project, the boxes go in the
order they were created. A footer counts the boxes and the running ones,
and names the `-o wide` command. `STATE` is next to the name, and `PROJECT`
is the last column, so the table fits 80 columns unless a project's name
and folder are long, and a narrow terminal cuts the folder first:

```text
NAME   STATE       TYPE     ENTRY    PROJECT
web    ● running   session  default  webapp (~/src/webapp)
tests  ○ exited 0  task     test     webapp (~/src/webapp)
fail   ○ exited 3  task     fail     webapp (~/src/webapp)

3 boxes · 1 running · min box list -o wide for ids and addresses
```

On a terminal, a running box shows green, a stopped box or one that exited
0 shows dim, and a box that failed shows red. The project's folder is dim.
Piped, the same words print without the marks and the colour. `NO_COLOR`
keeps the marks and drops the colour.

| Column | Shows |
|--------|-------|
| `NAME` | The box's name |
| `STATE` | The box's state, and how a stopped or exited box ended: `exited 3`, `stopped (hangup)`, `exited (timeout)` |
| `TYPE` | The box's type, such as `session` or `task` |
| `ENTRY` | The entry of `minimal.toml` the box came from |
| `PROJECT` | The name of the box's project, then its folder in parentheses, written from `~` under your home folder. `-` when the record names neither |

With `-o wide`, the table starts with `ID`, the box's id, then the default
columns in the same order. After `PROJECT` it adds `NETWORK`, `ADDRESS`,
the host loopback address where the box's ports answer, `PROVIDER` and
`HOST`, where the box runs, `PARENT`, the box that created this one, and
`LAST ACTIVITY`, when the box's terminal last wrote output, or else last
read input, in local time. A value the box does not have shows
`-`. The wide footer counts the boxes only.
`NETWORK` shows every box's egress posture, in the words
`min box show <BOX> --network` uses:

| `NETWORK` | `egress_posture` in `-o json` | Meaning |
|---|---|---|
| `deny-all (default)` | `deny_all_default` | The box does not declare egress, and the default denies every external address |
| `allow-all (default)` | `allow_all_default` | The box does not declare egress, and the default allows every address: the operator opt-out, or a box without an address of its own |
| `deny-all` | `deny_all` | The box declares egress that admits nothing |
| `declared rules` | `declared_rules` | The box declares egress rules of its own. `min box show <box> --network` prints them |
| `no network` | `no_network` | A `--network none` box. It has no network, so no egress posture applies |

A host-address box on a host that cannot decide egress per box adds
`; per-box enforcement none` to the posture. The column shows `-` when the
daemon does not report a posture.

| Flag | Short | Description |
|------|-------|-------------|
| `--all` | | List the boxes of every project |
| `--type <TYPE>` | | List only the boxes of this type, such as `session` or `task` |
| `--parent <BOX>` | | List only the child boxes of this box. Give the box's id, a prefix of the id or the name |
| `--output json` | `-o` | Write the boxes as one JSON array, one object for each box, and nothing else. Each object carries `loopback_address`, `egress_posture`, `host_ip_enforcement`, `title` and `last_activity` (RFC 3339, UTC), or `null` where the host reports none |
| `--output wide` | `-o` | Add the `ID`, `NETWORK`, `ADDRESS`, `PROVIDER`, `HOST`, `PARENT` and `LAST ACTIVITY` columns |
| `--json` | | The same as `--output json`. Cannot be combined with `-o` |

### `box attach`

```
min box attach [BOX]
min box attach --exec <EXEC_ID> <BOX>
```

Attaches this terminal to a box's terminal. `BOX` is the box's id, the start
of its id, its name, or `provider/host/name`. Without `BOX`, the command
attaches to the running box of this project that has a terminal. When no such
box runs, it attaches to the project's only stopped or exited box that has a
terminal, which starts again. When more than one box can match, the command
lists them and exits with code 2.

| Flag | Description |
|------|-------------|
| `--exec <EXEC_ID>` | Attach to a command that `min box exec -t` started in the box, by the exec id it printed. Needs `BOX` |

The command needs a terminal. It exits 0 when you detach or the box's command
exits. When the box's command exits and so ends the box, the command says so
with the exit code of the box's command, and names `min box attach <name>`,
which starts the box again. An attached `min box start` ends the same way.
`min session attach` is the same command for session boxes only.

### `box resume`

```
min box resume [--detach] <BOX>
```

Starts a stopped or exited box that has a terminal again, from the spec it
was created with. `BOX` is the box's name, its id, the start of its id, or
`provider/host/name`. Without `--detach`, the command needs a terminal,
attaches it to the box, and refuses a box that is not stopped or exited. To
attach to a running box, use `min box attach`.

| Flag | Description |
|------|-------------|
| `--detach` | Start the box and return with exit code 0 once it runs, without attaching. It works without a terminal on stdin. When the box runs already, the command leaves it as it is and exits 0 |

With `--detach`, the command prints `Resumed <BOX>.` when it started the box,
and `<BOX> is running already.` when the box was running. A refusal leaves
the box as it was. The exit code is 2 when the box has no terminal or another
box holds its name. It is 3 when the daemon cannot start the box's stored
spec. It is 1 when an `on_activate` hook fails during the resume.

A script that runs commands in a box with `min box exec` starts the box
first, because `min box exec` refuses a box that is not running:

```
min box resume --detach web && min box exec web -- make test
```

### `box restart`

```
min box restart <BOX>
```

Stops a box that runs until it is stopped, if it runs, and starts it again
from the settings it was created with. The box keeps its id, its name and its
files. A box that runs to completion cannot restart: run it again with
`min box run`.

### `box stop`

```
min box stop [--force] <BOX>
min box stop --exec <EXEC_ID> <BOX>
```

Stops a running box and keeps it. Its record, its events and its files stay
until `min box rm` removes them. A box that is already stopped stays as it
is, and the command says so.

| Flag | Description |
|------|-------------|
| `--force` | Kill every process in the box at once, with no grace period |
| `--exec <EXEC_ID>` | Stop only one command, by the exec id that `min box exec` printed for it. The box and its other commands keep running. Cannot be combined with `--force` |

### `box prune`

```
min box prune [--older-than <AGE>] [--parent <BOX>] [-y|--yes] [--dry-run] [--force]
```

Removes every stopped or exited box: its record, its events and its files.
Without `--parent`, it prunes every running Box Host on this machine, so it
removes the boxes of every project, not only the current one. The command
never removes a running box. On a terminal, it asks first, and only when a
box matches. When you answer no, it removes nothing and says so. Without a
terminal, or with `--no-input`, it needs `--yes` or `--dry-run`.

The command checks each box that matches, as [`box rm`](#box-rm) checks it.
It keeps a box that has work that removing it deletes. It also keeps a box
that it cannot check. It names each box that it kept, with that work. The dry
run names the same boxes. `--force` removes these boxes too.

The checks of one prune share a time limit. A prune that reaches the limit
keeps each box that it did not check, and says that it ran out of time.
`min box rm <box>` checks one such box.

| Flag | Short | Description |
|------|-------|-------------|
| `--older-than <AGE>` | | Remove only the boxes that stopped or exited at least this long ago: a whole number of days, hours, minutes or seconds, such as `7d`, `12h`, `30m` or `90s` |
| `--parent <BOX>` | | Remove only the child boxes of this box |
| `--yes` | `-y` | Remove the boxes without asking first |
| `--dry-run` | | Say how many boxes prune would remove, in how many projects, and the disk they hold, with a line for each project that names its first boxes, and remove nothing. With `-v`, list every box with the disk it holds |
| `--force` | | Also remove the boxes that have work that removing them deletes, such as changed files or commits not pushed to any remote |

### `box logs`

```
min box logs [-f|--follow] [--raw] <BOX>
min box logs --exec <EXEC_ID> <BOX>
```

Shows what a box printed, from its start. A stopped or exited box keeps its
output until `min box rm` removes it. A box's log keeps at most 8 MiB: past
that, it drops the oldest output, keeps the newest, and starts with a line
that says older output was dropped.

| Flag | Short | Description |
|------|-------|-------------|
| `--follow` | `-f` | Show the output so far, then keep showing new output, until something removes the box or you interrupt the command. When the box ends, a line on stderr says so |
| `--raw` | | Write the box's output byte for byte, with its terminal control codes. Without `--raw`, `min` removes the codes from the output of a box with a terminal when stdout is not a terminal |
| `--exec <EXEC_ID>` | | Show what one command printed, by the exec id that `min box exec` printed for it. The command can be running or ended. Cannot be combined with `--follow` or `--raw` |

### `box events`

```
min box events [-o jsonl] [-f|--follow] <BOX>
min box events --parent <BOX> [-o jsonl] [-f|--follow]
```

Shows what happened to a box: each event that the daemon recorded for it,
such as its creation, each start and stop, and each exec and its exit, oldest
first. A stopped or exited box keeps its events until `min box rm` removes it.

The first line names the box, in bold on a terminal, and the day. Each
event follows on a line of its own, with its time in local time and what
happened in words. A new day repeats the first line with that day:

```text
web  Dec 9
  10:04:06  created
  10:04:07  started
  10:04:37  detached
  10:05:04  shell exited (code 0)
  10:05:04  started again
  10:05:21  stopped
```

With `--follow`, once the command shows the recorded events, a dim line on
standard error says it waits for new ones:
`waiting for new events (ctrl-c to stop)…`.

| Flag | Short | Description |
|------|-------|-------------|
| `--parent <BOX>` | | Show the events of every child box of this box together, in time order, each line naming the child box after the time |
| `--output jsonl` | `-o` | Write each event as one JSON object on its own line |
| `--follow` | `-f` | Show the events so far, then keep showing new events, until something removes the box or you interrupt the command |

### `box audit`

```
min box audit <BOX> [-o jsonl] [--follow]
min box audit --parent <BOX> [-o jsonl] [--follow]
```

Shows what the local Box Egress Proxy recorded for a box: each request that
the proxy admitted or refused, each secret that it minted for the box, and
the box's revocation. Give a box or `--parent`, not both.

Name the box by its id or its name. An id also reads a removed box. The proxy
keeps its log apart from the box, so `min box rm` and `min box prune` leave
the records, for as long as the proxy keeps the log files that hold them. A
name reads the running box of that name, else the newest box created under
it. The command then prints the id it read on standard error.

Each line gives the record's kind (`decision`, `mint` or `revocation`), the
outcome (`admit` or `refuse`), the upstream host, the identifier, the
resource and the permission. A record with a marker, such as `full`, adds
it. A record with a handle adds `jti=<id>`. Under `--parent`, each line
starts with the id of the child box it is about.

| Flag | Short | Description |
|------|-------|-------------|
| `--parent <BOX>` | | Show the records of every child box of this box in one stream. Each line names its box |
| `--output jsonl` | `-o` | Write each record as one JSON line, as the proxy wrote it |
| `--follow` | | Show the records so far, then each new record, until you interrupt the command |

Run `min box audit` on the host. Inside a box, it refuses every target and
names the command to run on the host. For `self` inside a box, the refusal
exits 1 with the error code `audit_self_unsupported_unenrolled`. On the host,
`self` names no box, so the command refuses it.

### `box cp`

```
min box cp <BOX>:<PATH> <LOCAL>
```

Copies a file out of a box to this machine. `BOX` is the box's id, the start
of its id, or its name. A relative `PATH` is in the box's home directory, and
`/workbench/<PATH>` is in its copy of the project. When `LOCAL` is a
directory, the file keeps its name in it. A stopped or exited box keeps its
files, so a copy from it works too.

### `box exec`

```
min box exec [-t|--tty|--detach] [--timeout <DURATION>] <BOX> -- <COMMAND>...
```

Runs a command in a running box, and exits with the command's exit code.
`BOX` is the box's id, the start of its id, or its name, as `min box list`
prints them. The command goes after `--`. It runs as these words, with no
shell, so a word keeps its spaces and its metacharacters stay literal. To use
a shell's pipes, globs and `$VAR`, run the shell as the command:

```
min box exec web -- sh -c 'echo $PWD'
```

When a daemon shutdown stops a command that `min` is still attached to,
`min` prints `the daemon is shutting down, so the command was stopped` on
stderr and exits with the command's own status. With `--tty`, `min` prints
no notice and exits 254, as an attach the daemon ends does. With
`--detach`, `min` has already returned and prints nothing.

| Flag | Short | Description |
|------|-------|-------------|
| `--tty` | `-t` | Give the command a terminal and connect this terminal to it. `min` prints the command's exec id on stderr, so stdout has only the command's output. `min` refuses the flag when stdin is not a terminal |
| `--detach` | | Start the command and return at once. `min` prints only the command's exec id, on stdout. Cannot be combined with `--tty` |
| `--timeout <DURATION>` | | Stop the command when it runs for longer than this: a number of seconds, or a number followed by `s`, `m` or `h`, such as `30s`, `5m` or `1h`. The command then ends with exit code 124. When the box's host does not take the command within this time, `min` stops waiting and exits 124 |

`min box show <BOX>` lists the box's running commands with their exec ids.
`min box logs <BOX> --exec <ID>` shows what one of them printed.

The command refuses a box that is not running, and exits with code 2. It does
not start the box. When the box stopped or exited and has a terminal, the
refusal names `min box resume --detach <BOX>`, which starts it. A box with no
terminal gets no such hint. When the box's host does not answer in time, the
refusal leaves the hint out. A box that stops before the command starts gets
the refusal `<BOX> stopped before the command started.`, with the same hint
and exit code. When something removes the box before the
command starts, such as `min box rm --force`, `min` prints
`<BOX> was removed before the command started.` and exits with code 4. A box
whose spec sets `exec_enabled = false` under `[io]` refuses the command with
exit code 5.

### `box rm`

```
min box rm [--force] <BOX>
```

Removes a stopped or exited box: its record, its events and its files. The
command refuses a running box. `--force` stops a running box at once and then
removes it.

Without `--force`, the command first checks the box for work that removing it
deletes. One kind of work is a file that differs from when the box started.
In a git repository, another is a commit made in the box that no remote has.
A commit on a branch that is not checked out or on a detached HEAD counts
too. A file or a commit that was already there when the box started does not
count, when the host recorded how the box started. A box with no record of
how it started counts the uncommitted files that were already there. It also
counts the commits that were already there and that no remote has. A box from an older
Minimal has a record of its files but not of its commits. So it counts the
commits that were already there and that no remote has.
For either box, the command then asks or refuses, as for work made in the
box. Where git cannot run, the command reads a box from an older Minimal by
its files alone. It then does not see a commit that left the files as they
were. A box whose submodules keep their git folders under `.git/modules`, and
made commits, reads as one the command cannot check. So does a box whose
submodules keep their git folders anywhere else in `.git`. A submodule with
its own `.git` folder holds its commits in files that the command compares,
so its commits show as changed files. The command removes a box with no such work. On a terminal, it asks
before it removes a box that has such work, or a box it cannot check. Off a
terminal, or with `--no-input`, it refuses that box with exit code 2. The
message lists the work that removing the box deletes, in the same lines a
terminal shows above the question, and names `--force`. It lists at most 10
files and says how many more there are, and names up to 10 of the commits by
their subject. It escapes control characters in file names and subjects. When
the only work at risk is commits that no remote has, the message says that
the box has commits not pushed to any remote. When the check fails, the
message names the path it cannot check and the failure.

### `box rename`

```
min box rename <BOX> <NEW_NAME>
```

Gives a box a new name. The box keeps its id, its state and its files. The
command refuses a name that another box on the host has, in any state, with
exit code 2. It refuses a name that breaks a box-name rule with exit code 2.
A box name is one DNS label. It must not be a reserved name (`host`, `local`,
`localhost`, `minimald` or `self`, in any case), and it must not have the form
of a box id.

### `box show`

```
min box show [-o <json|yaml>] <BOX>
min box show --network [-o json] <BOX>
```

Shows one box. The first line gives its name, or its id when it has none,
its type and its state. Aligned lines follow, then the commands that read
the box next:

```text
fail  task · exited with code 3

  Project  webapp  ~/src/webapp  (entry fail)
  Created  Dec 9 10:11
  Disk     176.0 KiB
  Network  all hosts (the default)
  ID       01a25c01-3d8d-7dd0-bf5a-bc13a802cc0c

  → min box logs fail    what it printed
  → min box spec fail    the settings it ran with
```

On a terminal the name is bold, a running box green, a box that failed red,
and any other ended box dim. An exit code of 128 plus the number of a
common signal names that signal: hangup, interrupted, quit, aborted,
killed, broken pipe or terminated, such as `exited with code 129 (hangup)`
or `exited with code 143 (terminated)`. Any other code prints as its number. `Disk` is the disk a stopped or exited
box frees when `min box rm` removes it. `Network` sums up the box's network
mode and what it can reach: `none` for a box with no network, `own IP` and
its reach for a box with an address of its own, such as `own IP · allow
list`, and the reach alone for a box on the host's address, such as `all
hosts (the default)`. A line prints only when
the box has its value. `Ports` lists the ports the box declared, then the
ports it published at runtime, marked `(runtime)`. `Parent` names the box
that created this one, and `Title` the title its terminal set. A box created
before Minimal 0.8 gets a `Spec` line that says its spec is missing. The
box's running commands follow under `Live execs`, each with its exec id and
its argv. The mode word says how the command runs: `tty` with a terminal,
`attached` to a client without a terminal, and `detached` on its own. A running box with a terminal
names `min box attach` as its first next step.

`-o json` and `-o yaml` also give the box's provider and host, and the
identity it runs under. The identity is `none` when the host is not
enrolled with a Gatehouse. `Name`, and `name_origin` in `-o json`, read
`written` for a name given with `--name` or the spec's `[box] name`. They
read `derived` for a name Minimal made from the project's name and the
entry's.

| Flag | Short | Description |
|------|-------|-------------|
| `--network` | | Show the box's effective network policy in place of the box: the ingress and egress rules in force, the ports the box published while it runs, and the names its egress refused |
| `--output <json\|yaml>` | `-o` | Write the box and its running commands in this format instead of text. With `--network`, only `json` is available |

`--network` prints the rules the box runs under. A box with no egress rules
of its own shows the default it gets, such as `deny-all (default)`. The ports
the box published while it runs follow, under
`live ingress (published at runtime)`. The names the box looked up that
its `allow_dns_hosts` does not list follow under
`refused names (looked up, not in allow_dns_hosts)`. Each row gives the
name, how many of its lookups the host refused, and the time of the last
one, in UTC. The most recent refusal comes first. A repeat of a name adds to its
count and adds no row. The host keeps up to 32 names for each box, and a
last row counts the older names it no longer keeps. A stopped box still
shows the names refused while it ran. A restart of the host daemon clears
them. With `-o json`, `--network` writes one JSON document,
`min/v1/session-policy`, in place of the text. It lists the refused names
in `refused_names`. The command refuses `-o yaml` with
`--network`, with exit code 2.

A `build boxes` block follows while a package builds for the box, with one
line for each build box and what it can reach. That reach is the build box's,
not the box's. A build box whose network ended reads `no network`. Without
`--network`, the block follows the running commands. With `--network`, the
block is in the text output only: the `min/v1/session-policy` document has
no key for it. See [build boxes](./build-specs.md#build-boxes).

### `box wait`

```
min box wait [--timeout <DURATION>] [-o json] <BOX>
min box wait --exec <EXEC_ID> [--timeout <DURATION>] <BOX>
```

Waits until the box ends, and exits with the box's exit code. A box that a
signal stopped gives 128 plus the signal, such as 143 for SIGTERM. A box
that ran past its own timeout gives 124. When the box ends, the command
copies the files the box declares as exports into the project, and prints
`copied <path>`, indented, on stderr for each export it copied. If it skips an export of
a box that exited with 0, it exits with 125. On a terminal, it ends with one
line on stderr that says how the box ended. Piped, it prints no such line,
and the exit code says it.

| Flag | Short | Description |
|------|-------|-------------|
| `--timeout <DURATION>` | | Stop waiting after this long: a number of seconds, or a number followed by `s`, `m` or `h`. The box keeps running, and the command exits with code 124 |
| `--exec <EXEC_ID>` | | Wait for one command, by the exec id that `min box exec` printed for it, and exit with that command's exit code |
| `--output json` | `-o` | When the box ends, write how it ended as one JSON object on stdout. Not available with `--exec` |

With `-o json`, the command writes one `min/v1/wait` object on one line when
the box ends. Its `boxes` array has one entry for the box, with these fields:

| Field | Value |
|-------|-------|
| `box_id` | The box's id |
| `name` | The box's name, or `null` |
| `state` | `exited` or `stopped` |
| `reason` | How the box ended, as its record keeps it, such as `exit`, `stopped` or `timeout` |
| `exit_code` | The exit code the box's record keeps, or `null` |
| `signal` | The signal that ended the box, or `null` |
| `code` | The exit code of `min box wait` for this box |

A wait that `--timeout` ends before the box ends writes no object. Under
`-o json`, a failure is one `min/v1/error` object on stderr.

### `box spec`

```
min box spec [OPTIONS] <ENTRY>
min box spec [-o <toml|json|yaml>] <BOX>
min box spec [--network <none|host_ip|own_ip>]
```

With an argument, the command reads it as an entry of the project's
`minimal.toml`. When the project has no entry of that name, it reads the
argument as a box address: an id, the start of an id, or a name, as
`min box list` prints them. It never reads the argument as a directory. To
use another project, give `--repo-dir <DIR>` (short `-C`).

`min box spec <ENTRY>` shows the spec that `min box start <ENTRY>` sends to
the host, before any box exists. For an entry that sets an action key and
whose `pty_enabled` is not `true`, it shows the spec that
`min box run <ENTRY>` sends. It shows the spec also
when that command refuses the entry, so you can see why a start or a run
refuses it. For an entry of a type that `min` creates no boxes of, it gives
the refusal and exit code 3 that `min box start` gives. Minimal renders it
from the project's `minimal.toml` each time and does not save the render. A
box keeps the spec that its creation stored, and `min box spec <BOX>` shows it.
To change the spec of the next box, edit the entry, its [`[box_types]`](./minimal-dot-toml.md#box-types)
type or `[defaults]`. [Entry tables](./minimal-dot-toml.md#entries) and
[`[sessions.<name>]`](./minimal-dot-toml.md#sessions) describe the keys. A comment or a `sources` field names the
layer that set each value. A host that a service of `network.uses` added
names the service and the table that lists it in `uses`. A secret shows only as its reference, never as its
value. When the entry declares a broker secret, the Box Egress Proxy rows
follow.

The output names the loadouts that `min box start` applies, and the spec
includes their values. A package, a variable or a lifecycle hook from a
loadout names that loadout as its layer, such as `loadout dev`. Each
variable of `env_vars` shows once, with the value that the box gets, and
names the layer that set that value. With no `--loadout` and no
`default_loadouts`, your `default` loadout file applies when you have one.
When you have no loadout, `min` writes the `default` loadout first. To stop
it, set `write_default = false` under `[loadouts]` in `config.toml`. An
entry with `loadout_mode = "sealed"` applies no loadout.

The spec holds each CA certificate of
[`trusted_cas`](./minimal-dot-toml.md#trusted_cas) as PEM text. Beside the
spec, and never in it, one row per certificate gives its subject, its
issuer, its expiry, its SHA-256 fingerprint and the place that named it: a
table of `minimal.toml` such as `[defaults]` or `[tasks.fetch-inputs]`, a
loadout such as `loadout dev`, or `client configuration`. The TOML form
prints the rows as a comment block after the spec. The JSON and YAML forms
put them under a `trusted_cas` key beside `spec`. An intermediate whose
issuer is not in the list gets a warning on stderr.

A variable whose name looks like a secret's, such as `GITHUB_TOKEN`, gets a
warning on stderr. The warning names the layer that set the variable, and
the loadout file for a variable from a loadout. Put a secret value in a
`[secrets]` entry to keep it out of the spec.

| Flag | Short | Description |
|------|-------|-------------|
| `--output <toml\|json\|yaml>` | `-o` | The format of the spec. The default is `toml` |
| `--network`, `--ingress`, `--allow-subnets`, `--allow-dns-hosts`, `--allow-service`, `--allow-protocols`, `--deny-subnets`, `--deny-all-egress` | | Overrides of the entry's `[network]` keys, as on [`session start`](#session-start) |
| `--loadout <NAME>` | | Apply the named loadout, as on [`session start`](#session-start). Repeatable |
| `--no-loadouts` | | Apply no loadouts, and not the config file's `default_loadouts` either. Cannot be combined with `--loadout` |
| `--no-hooks` | | Show the spec with no lifecycle hook, from the loadouts or from `minimal.toml`, as a box started with `--no-hooks` stores it |

`min box spec <BOX>` shows the spec that the box was created with, as its
host stores it. It takes `-o` and no override flag. An override flag with a
box gives exit code 2.

The spec of a box holds the packages that its loadouts add, and the
`env_vars` and `attachments` of every layer, the loadouts included. So
`min box spec <BOX>` shows what `min box spec <ENTRY>` shows when you pass it
the same `--loadout` or `--no-loadouts` flags that you gave `min box start`.
A box that an older `min` created has a spec without them. The host
builds the box from what `min` sends with the spec, not from these keys.

The TOML form starts with the box's name and its origin, as the box's record
holds them. The origin says whether a person wrote the name or the host
derived it from the project name and the entry. After `min box rename`, the
form shows the new name. A `[box] name` in the stored spec is the name the
entry asks each new box from it to take. The form labels it so, because
it is not the name of the box.

The spec of a box lists its
[lifecycle hooks](./loadouts.md#lifecycle_hooks),
each with the loadout or project that declared it. A box started with
`--no-hooks` lists none. To read a box and not an entry of the same name,
give the box's id.

In the TOML form of a box, a comment block above the spec, after the hook
list, lists the CA certificates the host wrote into the box's trust store, each with its
subject, its issuer, its expiry and its SHA-256 fingerprint. It lists the
box's `trusted_cas`, and then its `infrastructure_cas`, which the box's
provider added. On a box that takes the Box Egress Proxy's root
certificate, that root is one of its `infrastructure_cas`.

`min box spec` with no argument shows how the box of the project reaches
GitHub through the local Box Egress Proxy. The rows are the proxy's root
certificate fingerprint, each secret with its hosts, the steering mode, and
the UDP 443 stance. This form takes `--network` and no other override flag.
Another override flag gives exit code 2.

| Flag | Short | Description |
|------|-------|-------------|
| `--network <none\|host_ip\|own_ip>` | | The network mode of the box to show, with the same values and the same default (`host_ip`) as `min session start --network` |

The command refuses a box spec, with exit 3, where `min session start` with
the same `--network` value refuses it for the same reason. For example, on a
VM-backed host, `min box spec --network own_ip` accepts `steering = "both"`.
With no `--network` flag, it refuses that spec because a `host_ip` box has no
box DNS resolver, and `min session start` with no flag refuses it too.

### `type list` (alias: `ls`) and `type show`

```
min type list [-o json|yaml|toml]
min type show <NAME> [-o json|yaml|toml]
```

`min type list` lists the box types that the project can use. These are the
built-in types `session`, `task` and `box`, and each type of the project's
`[box_types]` in `minimal.toml`. `box` is the type of a `[boxes.<name>]` entry
that sets no `type`. `min type show box` lists one default,
`loadout_mode = "open"`, and no constraint. The table has three columns,
`NAME`, `FROM` and `ROOT`. `FROM` reads `built in` for a built-in type, and
`project, extends <type>` for a type of the project. `ROOT` names the
built-in type at the end of the type's chain. `-o json` writes the
source as `builtin` or `project`, the type it extends, and the built-in type
at the end of its chain. Outside a project, the list holds the built-in
types only, and a line on standard error says so.

`min type show <NAME>` shows one type. It shows the type that it extends,
and the chain of types from the built-in type to this type. It lists each
default and each constraint with the type that sets it and the source of
that type.

The commands read the `minimal.toml` in `--repo-dir`. Without `--repo-dir`,
they read the first one in the current directory or a parent directory.
Outside a project, they show the built-in types only.

| Flag | Short | Description |
|------|-------|-------------|
| `--output <json\|yaml\|toml>` | `-o` | Write `min/v1/type` objects in this format, in place of text. `min type list` writes a JSON array, a YAML sequence, or a TOML `[[types]]` table for each type |

| Exit code | Meaning |
|---|---|
| 3 | The project's `minimal.toml` does not load, is not valid TOML, or has a type in `[box_types]` that does not resolve |
| 4 | `min type show` names a type that does not exist |

### `net forward`

```
min net forward <BOX> <LOCAL>:<PORT>
```

Forwards a port of a box to this computer. `BOX` is the box's name, its id
or the start of its id. `LOCAL` is the port on this computer, and `PORT` is
the port in the box. The command binds `localhost:<LOCAL>` and relays each
connection it accepts over SSH to `127.0.0.1:<PORT>` inside the box.
`min net forward web 8080:3000` puts the box's port 3000 on
`localhost:8080`. A `LOCAL` of `0` picks a free port, and `min` prints the
port it picked. `PORT` is a number from 1 to 65535.

Each connection gets its own SSH channel. The daemon dials
`127.0.0.1:<PORT>` in the box's own network namespace when the box has one
(`--network none` or `--network own_ip`). A `--network host_ip` box shares
the daemon's namespace, and the daemon dials there. In every network mode,
the port reached is the one that the box's service binds.

The forward needs the box's record, not a running box, and it does not
resume a stopped or exited box. While a box with its own network namespace
is stopped or exited, each connection to the forward closes at once. For a
`--network host_ip` box the daemon dials the port in its own namespace
whatever the box's state, so the connection reaches any process that
listens on that port. `min box resume --detach <BOX>`
starts a stopped or exited box that has a terminal, and the next connection
reaches it.

The forward stays in the foreground. It ends when you press `Ctrl-C`, when
the box is removed, or when the daemon that runs the box stops. The listener
and every open relay close with it. `min host stop` ends a forward because
the daemon stops. It stops each running box and keeps its record. A later
`min net forward` reaches a box again once `min box resume` starts it.

### `finalize-install`

```
min finalize-install [--show [--script | --json]] [--undo] [--ct-mark-mask <MASK>] [--tpm]
```

The installer runs without privilege. It leaves each step on this host that
needs root to this command, which runs them in one `sudo` call. Until it runs,
the hostname proxy serves box names. The result line of a
`min session start` that does not attach names the box and its address,
`✓ Started <box>  session · <box>.min.internal`. While the proxy serves the
names, a dim line under it gives the proxy's port:

```text
✓ Started <box>  session · <box>.min.internal
  opens through the HTTP proxy at 127.0.0.1:<port>
```

Once this host resolves the zone natively, a box with its own reserved local
address opens at its name, and the result line prints alone. A box at the
`127.0.0.1` fallback gets the line
`resolves on this machine; open it through the HTTP proxy at 127.0.0.1:<port>`.
The `Box names:` line of `min ls -o wide` names the same proxy address. While any item is not
done, the line under the result line ends with
`; finish setup: min finalize-install`, or is that step alone. When the proxy
failed to bind, the cause replaces how the name opens:
`the hostname proxy is not serving: <cause>`, with the same clause after it
when it applies. A box
start never prints or runs the privileged step.

On macOS, a box opens at its name directly once `min finalize-install` has
run. A port that the box publishes, by `--ingress` at its start or by
`min net expose` inside the box, opens at `http://<box>.min.internal:<port>`
in the default profile of Safari, Chrome or Firefox. A browser profile that
resolves names through DNS over HTTPS does not resolve box names. The box then
stands at its own reserved local address, the address that its name resolves
to. Before `min finalize-install` runs, the box stands at `127.0.0.1`, and
the same URL opens through the hostname proxy at the `127.0.0.1:<port>` that
the host line names. The hostname proxy keeps serving
after the step, and it refuses a port that the box did not publish, the same
as a direct connection.

A start refuses a declared `--ingress` host port that something on this
machine already holds, and leaves no box behind. The refusal names the port
and its holder, and suggests the next port up:

```
Port 8080 is already in use on this machine by box web.
Choose another host port in --ingress (for example --ingress 8081:8080) or in [network] ingress in minimal.toml.
```

When the holder is not a box, the first line ends with
`by another program on this machine.` Before `min finalize-install` runs,
every box shares `127.0.0.1`, so two boxes cannot declare the same host port.

The script holds only what this host is missing from:

- the AppArmor profile that allows user namespaces for the sandbox
- names: the resolver link and the box-name service, plus the reserved local
  range on macOS
- the classifier tree that enforces a host-address box's egress declaration.
  The step keeps a root-owned copy of itself under `/usr/local/lib/minimal`.
  A systemd boot unit re-installs the tree after a reboot. On every start the
  daemon connects to a systemd socket unit at `/run/minimald-place.sock`, and
  the service it starts places the daemon in its leaf. An un-enrolled
  host does not need a source identity for it. The classifier translates
  nothing until an association adds the reserved addresses
- membership of the `kvm` group, for the Linux VM provider. A command that
  does not name a provider also gets it where `/dev/kvm` does not open for you
- with `--tpm`, membership of the group of the TPM device `/dev/tpmrm0`,
  on a host where the device is there and does not open for you. Without
  `--tpm`, the script never holds this item. The step reads the group from
  the device and adds you to it. After your next login, the TPM seals the
  key of an [encrypted file store](#the-encrypted-file-store-on-linux) that
  `min` makes. The exception is a TPM that has an owner password and does
  not keep a persistent storage key. A store whose key is in a file already
  keeps it there, and `--tpm` does not move it. What it gains: a copy of
  your home directory does not decrypt on another machine. What it costs:
  the group lets every program that runs as you send the TPM any command.
  A TPM can have no owner or lockout password. On such a TPM, that
  includes clearing it, which destroys other keys sealed to it, such as a
  disk-unlock binding.
  A host with no TPM device does not get this item. `--undo` takes back
  only a membership that the step added. From your next login after that, a
  store whose key the TPM sealed does not open

On macOS the step installs the box-name service's program in an app bundle,
`/Library/PrivilegedHelperTools/Minimal.app`, that root owns. The service and
the job that reserves the local range both run that program. A release signs
the bundle, so System Settings lists the two jobs under the bundle's name,
Minimal, in General, then Login Items & Extensions. A host where an older
`min` ran the step has a bare `minzoned` program in the same directory and a
script for the local range. The next `min finalize-install` replaces both
with the bundle.

After an upgrade, the box-name service on this host can be the one that an
older `min` installed. When it speaks an older protocol than the daemon, it
refuses the daemon. A box that already exists stays
reachable through the hostname proxy, and its host line ends with
`; finish setup: min finalize-install`. A new box in a VM does not start,
because the service gives it no address. The start fails with this reason:

```text
Minimal's DNS service on this machine is from an older release and does not work with this version of Minimal, so this box cannot be given an address; run `min finalize-install` to replace the service, then start the box again
```

A box on a native Linux host does not take its address from the service, so a
new box starts there. The hostname proxy opens the box, and DNS answers its
name only after `min finalize-install` replaces the service. On a host that
has the classifier, a host-address box with deny-all egress cannot start,
because its name lookups fail.

`min finalize-install --show` lists the names item as missing and gives the
reason, `the installed DNS service speaks protocol <installed>, not this daemon's <daemon>`.
The next `min finalize-install` replaces the service with the copy that this
`min` ships.

`min finalize-install` prints the summary of what is missing: one line for
each item, and under a missing item what it costs you today. `--show` also
prints what each step changes. The script prints warnings and errors, and no
progress lines. It writes the
script to a temporary file that only you can read (mode `0600`) and runs it
with `sudo sh`, so `sudo` asks for your password once. It then removes the
file and exits with the script's status. A completed run that installed
anything other than a group membership ends with
`Running boxes pick this up on their next start.`. A run that added you to
the `kvm` group ends with
`KVM group membership starts at your next login: log out and back in, or restart the daemon from a new login.`
When both apply, both lines print, the login line last. A run that added you
to the group of the TPM device prints one more line after them,
`TPM device group membership starts at your next login: log out and back in, or restart the daemon from a new login.`
When the step that
enforces deny-all egress installs while a daemon is running, on a host with
systemd, the script also prints `note: a Minimal daemon is running. If a box you start next still says this machine cannot enforce its egress yet, restart the daemon. Run min host stop local0 --provider local, which stops each running box and then the daemon. Then run min ls --provider local, which starts the daemon again.`
When `min finalize-install` runs with `--minimal-dir`, both commands in the
note carry the same `--minimal-dir`, made absolute.
A daemon from this version of `min` reads the machine again once the step
places it, so only a daemon from an older `min` needs the restart. Without
systemd no unit places a restarted daemon, so the script does not advise a restart.
On a host that needs nothing it prints
`Every part of the install is finished on this machine; there is nothing to run.`
and exits 0. It lists a fact that no script can change, such as cgroup2
mounted without `nsdelegate`, under `can't do on this machine:`. The other
items still run. When a host fact blocks every missing item, it runs
nothing and exits non-zero.

Without a terminal, it tries `sudo -n`. If `sudo -n` cannot run the script
without a prompt, it prints the summary and
`f=$(mktemp) && min finalize-install --show --script > "$f" && sudo sh "$f"`,
runs nothing, and exits 1.

The script is plain POSIX `sh`. Its header says what it configures and that
it must run as root. A comment introduces each step. Each step runs on its
own and stops at its first statement that fails. A step that fails does not
stop the steps after it. The script then exits with the status of the first
step that failed. Each step that writes into `/usr/local/lib/minimal` creates
that directory, root-owned, when it is missing. It then checks the directory
and every directory on its path before it writes any file there. The step
refuses when root does not own one of them or when group or others can write
to it, and then it writes no file there. When `min finalize-install` runs the
script itself and the script ends with an error, it prints
`min finalize-install: the install script ended with an error, shown above.`
and then one line for each item the script carried, `installed` or
`not installed`. When you run the script yourself with `sudo sh`, no such
report follows. Run `min finalize-install --show` afterwards to see which
items are installed.

| Flag | Description |
|---|---|
| `--show` | Print the summary of what this host is missing and what each step changes, with no privilege prompt, and run nothing. Exits 0 whatever the items' states. |
| `--show --script` | Print the script to stdout and the summary to stderr, without what each step changes, with no privilege prompt. Run it later with `sudo sh <file>`. Exits 0 whatever the items' states. |
| `--show --json` | Print the summary as one JSON document under the schema `min/v1/finalize-install`. Each item has a stable id and a state: `done`, `missing`, `waiting`, or `cannot`. Exits non-zero while any item is not `done`. |
| `--undo` | Remove everything the step installed on this host. It accepts only `--show --script`, which prints the removal script instead. |
| `--tpm` | On Linux, also add you to the group of the TPM device. The TPM then seals the key of an encrypted file store that `min` makes. A store whose key is in a file already keeps it there. The group lets every program that runs as you send the TPM any command. Where the owner and lockout hierarchies have no password, that includes clearing the TPM. Without `--tpm`, the command never adds that membership. Not with `--undo`. |
| `--ct-mark-mask <MASK>` | On Linux, set the two connection-mark bits that egress enforcement uses. Give two adjacent bits in hex, such as `0x0c000000`. Use it when another firewall rule already uses the default bits. The boot service keeps the value. Not with `--undo`. |

The names step points at the port the daemon's zone answerer listens on, so
it needs a running daemon that has bound its answerer. It does not start one.
With no daemon reachable, it lists the names item as `waiting on a daemon`
under the summary and runs the remaining items.

The box-name service runs as one user for the whole machine. If another user
already installed it, the command refuses before running anything, names
that user, and exits 1. `--show` still prints.

`--undo` works without a daemon, and it succeeds on a host that holds none of
the install. It removes the user-namespace profile, the classifier tree with
its units and step copy, and the `kvm` and TPM device group memberships the
step added. A profile
or a classifier tree installed another way stays, with a note. It also removes the box-name
service and its program copy, the resolver hook, and on macOS the local range
unit. On macOS the program copy is the app bundle, and `--undo` also removes
the bare program and the range script that an older `min` installed.
On macOS the local range addresses come off the loopback too, and `--undo`
removes the resolver file's directory when it holds nothing else. While a VM
is running, the addresses stay and a note says so. Nothing else that `--undo`
removes needs a VM stopped, so `min finalize-install` can follow it at once to
install the service again. To remove the addresses as well, stop every VM, then
run `--undo` again. The check counts any `minvmd` process on the host, so end
one that `min host stop` leaves behind too.
`install.sh --uninstall` points at `min finalize-install --undo` while any of
these host files remain.

When the installer finishes on a terminal and the host lacks a step, its
closing card lists the missing parts. Then it offers to run
`min finalize-install`, with yes as the default. Before that question, it
names `min finalize-install --show --script`. That command prints the script
that the step runs as root. Read the script there before sudo asks for your
password. A host that needs nothing skips the question. If you answer no, the
card names `min finalize-install` as the way to finish later. Without a
terminal, the card prints the one line that runs the script with sudo, in
place of the question. On a fresh install, box names wait for the first
`min`, and the step has no script to run yet. Then the card prints no
question and no sudo line. It names `min finalize-install` as the step to run
after your first `min`.

### `host list` (alias: `ls`)

```
min host list [-o json]
```

Lists the hosts on this computer, with each host's provider and state. The
state is `running`, `stopped` or `not responding`. On a terminal a running
host reads `● running` in green, and a stopped one `○ stopped`, dim. Each
VM that you start with `--vm <NAME>` is its own host, such as
`dev.local-minvmd0`. With no host on this computer, the command prints
`No local host on this machine yet.`
`-o json` writes one JSON array of `min/v1/host` objects, each with the
host's `name`, `provider` and `state`. The JSON `state` is `running`,
`stopped` or `unreachable`: `unreachable` is the host the text calls
`not responding`.

### `host show`

```
min host show [-o json] <HOST>
```

Shows one local host. The first line gives its name, its provider, its
state and the daemon's version. Aligned lines follow for a running host:

```text
local-minvmd0  local-minvmd · ● running · daemon 0.8.0
  Box names   <box>.min.internal, answered on 127.0.0.1:7656
  Proxy       127.0.0.1:7654 opens <box>.min.internal in a browser
  Resources   2 CPUs, 32 GiB shared by 8 boxes
  Socket      ~/.local/state/minimal/providers/local-minvmd0/ssh.sock
```

`Box names` names the address that answers `<box>.min.internal` names, or
why nothing answers them. `Proxy` names the hostname proxy's address, or
why it is not serving. `Resources` gives the CPU cores and memory the
host's boxes share. `Socket` is the socket that `min` reaches the daemon
on. A line prints only when the host gave its value.

`-o json` writes one JSON object. It holds the name, provider, state, socket
and daemon version. It also holds `hostname_proxy_port`, the port that the
host's daemon serves its hostname proxy on for its boxes. A script that sends
requests through the proxy reads the port there. It is `null` when the daemon
is not running, does not answer, or reports no port.

### `host stop`

```
min host stop [-f|--force] <HOST>
```

Stops each running box on a local host, then the host's daemon, and its VM
on a VM host. `HOST` is the host's name as `min host list` prints it, such as
`local0` or `local-minvmd0`. The boxes stay: their records, events and files
remain until `min box rm` removes them. `--force` force-stops each box, and
stops the daemon without waiting for it to shut down cleanly. On a VM host,
`--force` stops the VM from this machine, and data not yet written to disk
inside the VM can be lost.

A daemon from an older `min` on a native host cannot list its boxes, so
`min host stop` sends it the daemon stop alone. Without `--force`, that
daemon refuses to stop while boxes run on it. With `--force`, it stops and
its boxes end.

### `provider list` (alias: `ls`)

```
min provider list [--all]
```

Lists the provider that `min` uses, with its hosts. On macOS, `min` always
uses `local-minvmd`. On Linux, it chooses the provider as
[Choosing the provider on Linux](#choosing-the-provider-on-linux) describes.

`--all` lists every provider on this computer that has a host. When `min`
runs inside a box, the list also has `local-box`. When `--all` finds no
provider, the command prints `No local provider on this machine yet.`

### `auth login` (alias: `min login`)

```
min auth login [--device]
min login [--device]
```

Signs in to GitHub and keeps the sign-in in the host keychain. It opens
GitHub in your browser. With `--device`, or in a build with no browser
sign-in, it prints a code to enter at github.com. The token stays in the host
keychain. On Linux the host keychain is Secret Service, and a login session
with no Secret Service keyring keeps the token in the
[encrypted file store](#the-encrypted-file-store-on-linux). `min auth login`
then prints one line on standard error that says so, names the directory and
says how the store's key is held.

The browser sign-in ends on a page that states the outcome. After a sign-in,
`min auth login` names the accounts that have an installation of the Minimal
GitHub App. With no installation, it gives the install URL,
`https://github.com/apps/gominimal/installations/new`, where you choose the
repositories your boxes can reach. The browser page links there too. The
browser sign-in then waits up to 5 minutes for the installation, and Ctrl-C
stops the wait. `min auth login` has already saved the sign-in. If the wait ends without an
installation, `min auth login` gives the install URL again.

On Linux, only a box on `local-minvmd` gets the sign-in. When `min` uses the
native provider, `min auth login` and `min auth status` end with two more
sentences. The first says that boxes on this host do not get the sign-in.
The second says why `min` uses the native provider, and gives the step that
changes it where there is one.

`min login` is the same command as `min auth login`. It takes the same flags
and prints the same prompts.

### `auth status`

```
min auth status
```

Prints whether you are signed in to GitHub. It reads the record of the
sign-in in the host keychain and never prints the token. It takes no flags.
It prints one of these lines:

| State of the sign-in | Line |
|----------------------|------|
| No sign-in | ``Not signed in to GitHub. Run `min auth login` to sign in.`` |
| The token has not expired | `Signed in to GitHub as <account>. The token expires at <time>.` |
| The token expired, and the sign-in can still renew it | `Signed in to GitHub as <account>. The token renews at the proxy on the next request that uses it.` |
| The token expired, and the sign-in can no longer renew it | ``The GitHub sign-in for <account> expired at <time>. Run `min auth login` to sign in again.`` |

A time has the form `2026-12-03 14:05 UTC`. The command exits 0 in each
state.

When the sign-in is in the
[encrypted file store](#the-encrypted-file-store-on-linux), one more line
names that store, its directory and how its key is held, such as
`The GitHub sign-in is in the encrypted file store in <directory>, with its key sealed by the TPM.`

On Linux, the [Box Egress Proxy](../guide/glossary.md#box-egress-proxy)
creates each of its keys in the TPM, the hardware key store of the machine.
When the TPM cannot create a key, the proxy keeps that key as a software key,
in Secret Service, the keyring service of the Linux desktop, or in the
encrypted file store on a host with no Secret Service. The command prints one
more line for each software key:
`The proxy's <role> key is a software key in <store>. A program running as your user can copy it.`
The role is `sealing`, `root` or `signing`, and `<store>` names the store
that holds the key.

### `auth logout`

```
min auth logout
```

Signs out of GitHub. It deletes the sign-in from the host keychain, then asks
GitHub to revoke the token. It takes no flags. It prints
`Signed out of GitHub. Boxes created before now lose GitHub access at their next request.`
The processes in those boxes keep running. A later `min auth login` does not
restore GitHub access to those boxes.

With no sign-in, it prints `Not signed in to GitHub.` and exits 0.

Deleting the sign-in from the host keychain ends the access. If GitHub does not
confirm the revocation, the command still exits 0 and prints this on stderr:

```
GitHub did not confirm the sign-out. The sign-in is removed from this machine. To be sure GitHub revoked it, revoke the app at https://github.com/settings/apps/authorizations.
```

If the keychain still holds the token after the delete, the command fails
with `The GitHub sign-in was not removed, so you are still signed in`.

### `secret set`, `secret list` and `secret rm`

```
min secret set <ID> [--store keychain]
min secret set <ID> --authority <HOST[:PORT]>... (--header <NAME> [--prefix <TEXT>] | --basic-auth <FIELD>) [--store keychain] [--yes]
min secret list [--store keychain] [-v]
min secret rm <ID> [--store keychain] [--yes]
```

These commands keep secrets for the Box Egress Proxy in the host keychain.
The proxy reads a stored value and sends it upstream for a box. The box
itself never gets the value. `--store` names the store that holds the
secret. The one store, and the default, is `keychain`, and the commands
refuse any other store name. `min secret ls` is another name for
`min secret list`.

`min secret set` reads the value from the terminal, or from standard input
when that is not a terminal, and prints only the identifier. With
`--authority` and an injection form, it also writes the secret's rule to
`[secret-store-rules.<ID>]` in your `config.toml`. The rule names the hosts the
proxy can send the value to, and the form it sends it in. Repeat `--authority` for more than one host.
`--header` names the header that holds the value, and `--prefix` gives the
text before it, such as `"Bearer "`. `--basic-auth user` or
`--basic-auth password` sends it as that field of HTTP basic authentication.

When `<ID>` is the name of an entry of the Service Library, which `min` holds,
`min secret set <ID>` writes the rule from that entry. The rule is a copy, so
a later change to the library does not change it. Such a name takes no rule
of its own: the command refuses `--authority` with `--header` or
`--basic-auth` with exit code 3, because the library sets the rule. Store a
secret with a rule of your own under another name. As for any name,
`--authority` without `--header` or `--basic-auth` is a usage error, exit
code 2. The entries are:

| Service | Variable | Authorities | Injection |
|---|---|---|---|
| `anthropic-api-key` | `ANTHROPIC_API_KEY` | `api.anthropic.com` | `x-api-key: <value>` |
| `claude-code-oauth-token` | `CLAUDE_CODE_OAUTH_TOKEN` | `api.anthropic.com` | `Authorization: Bearer <value>` |
| `cloudflare-api-token` | `CLOUDFLARE_API_TOKEN` | `api.cloudflare.com` | `Authorization: Bearer <value>` |
| `linear-api-key` | `LINEAR_API_KEY` | `api.linear.app` | `Authorization: <value>` |
| `sentry-auth-token` | `SENTRY_AUTH_TOKEN` | `sentry.io`, `us.sentry.io`, `de.sentry.io` | `Authorization: Bearer <value>` |

`Variable` is the environment variable the provider's tools read the secret
from. It tells apart the services that send a secret the same way.

`anthropic-api-key` and `claude-code-oauth-token` are two forms of one
provider's credential, and both send it to `api.anthropic.com`. A token for a gateway that
`ANTHROPIC_BASE_URL` names has no service: write its rule with `--authority`
for the gateway's host.

The library also has `github`, whose secret is your GitHub sign-in, read from
`GH_TOKEN`, and whose hosts are those of the GitHub module. Its hosts also
include `release-assets.githubusercontent.com`, where a release download from
github.com redirects. The proxy does not send a secret to that host.
`min secret set github` refuses and names `min auth login`.

These services give hosts only. They do not hold a secret.

| Service | Hosts |
|---|---|
| `claude-code` | `api.anthropic.com`, `platform.claude.com` |
| `claude-ai-connectors` | `mcp-proxy.anthropic.com` |

`claude-code` gives the hosts that Claude Code calls in a box after `/login`
in that box, Remote Control included. `claude-ai-connectors` gives the host
through which Claude Code reaches the connectors of your claude.ai account,
such as Google Drive, Slack or Notion. Name it only for a box that must
reach that data. `min secret set` refuses both, and names `network.uses` and
`--allow-service`, which let a box reach their hosts.

A `/login` inside a box writes its credentials to
`~/.claude/.credentials.json` in the box, in plain text that any process in
the box can read. The proxy does not hold them. The
`claude-code-oauth-token` service stores the token of a Claude subscription,
and the proxy sends it to `api.anthropic.com` for the box.

A name that is not in the library is a secret of your own. Without rule flags,
`min secret set` stores its value and leaves its rule as it is. The refusals of
a library name come before the command reads the value.

When a rule for `<ID>` exists with other fields, `min secret set` shows the
current and the new fields and replaces the rule only when you answer yes.
`--yes` replaces it without asking. Without a terminal, and without `--yes`,
the command refuses and changes nothing.

When `min` cannot replace your `config.toml`, `min secret set` prints the
lines of the rule to add. When no rule for `<ID>` applies, it asks whether to
store the secret without the rule, and `--yes` stores it. No box uses the
secret until you add the rule. When a rule with other fields applies, it asks
too, because the new value goes to the hosts of that rule. Only a terminal
answers that question, and `--yes` does not.

`min secret list` prints a table of the stored secrets. It never prints a
value:

```text
NAME       SENT TO       AS                ASKS FIRST
ux-dummy   example.com   header X-Ux-Test  no
ux-dummy2  nowhere yet   -                 no
-v shows where each secret is stored.
```

`SENT TO` is the hosts in the secret's rule, its `authorities`, and
`nowhere yet`, yellow on a terminal, when no rule names the secret. `AS` is
how the proxy adds the value to a request. `ASKS FIRST` is `yes` when the
rule's `action` is `ask`, `no` for `allow` or no action, and `never sent`
for `deny`.

`min secret list -v` prints each secret with its store and its whole rule:
`sent to`, `sent as`, and `action`, the rule's `action`. `proxy access` says
whether the Box Egress Proxy reads the secret without a prompt. A secret
named for a stored-secret service gets a `service:` row. The row says
whether the rule sends the value only to the service's hosts, in the
service's form.

`min secret rm` removes the secret. When your `config.toml` holds its rule,
`rm` shows the rule and asks before it removes the secret and the rule. The
default answer is no. `--yes` removes both without asking. Without a terminal,
and without `--yes`, `rm` refuses and changes nothing. When the secret is
already gone, `rm` still removes its rule, after the same question, and says
so. A rule in the organization's `/etc/minimal/config.toml` stays. When
`min` cannot replace your `config.toml`, `rm` prints the lines of the rule to
remove and asks before it removes the secret alone. `--yes` removes the
secret without asking, and the rule stays.

On Linux the host keychain is Secret Service. In a login session with no
Secret Service keyring, `min secret set` keeps the value in the
[encrypted file store](#the-encrypted-file-store-on-linux). It then prints one
line on standard error that says so, names the directory and says where the
store keeps its key. For a secret in the encrypted file store,
`min secret list -v` shows a `kept in` row. `min secret rm` names the store that it
removed the secret from.

### The encrypted file store on Linux

On Linux, `min` and the Box Egress Proxy keep their items in Secret Service.
The items are the GitHub sign-in and the secrets of `min secret set`. They
are also the key that signs this machine's requests to the proxy, and the
proxy's own keys where no TPM holds them. Some login sessions have no Secret
Service, such as an SSH session on a headless host. There they keep each item in a file under
`$XDG_DATA_HOME/minimal/secrets`, which is `~/.local/share/minimal/secrets`
by default. No setting turns this on. macOS does not use this store.

An item goes to the file store in three cases only:

- No session bus answers.
- The session bus has no Secret Service.
- Secret Service has no default keyring to take a new item.

A locked keyring, and a Secret Service that does not answer in time, stay
errors. `min` writes nothing to a file then.

`min` reads both stores. When both hold an item, it uses the one in Secret
Service. `min auth logout` and `min secret rm` remove the item from each store
that the login session reaches. A login session that cannot reach Secret
Service leaves the copy there, so run the removal again from the desktop
session.
An item stays in the store that took it: nothing moves between the stores.

A session bus that does not answer does not prove that the host has no
keyring. You can have a desktop session whose keyring holds the proxy's keys,
and reach the same host over SSH. So when the proxy has published its keys
and finds one of them in neither store it can reach, it does not start and it
does not make a new key. Start it from the desktop session that holds the keyring.

#### After Secret Service held your secrets

The first time Secret Service takes an item for you, or shows one that it
holds, `min` writes the file `$XDG_DATA_HOME/minimal/secret-service-used`.
The file records that your keyring held secrets on this machine.

While the file exists, a login session that cannot reach Secret Service does
not use the file store. Such a login session is an SSH session on a machine
where you also have a desktop session. `min secret set`, `min secret rm`,
`min secret list`, `min auth login` and `min auth logout` fail there. The
error says that a Secret Service keyring has held your secrets and that this
login session cannot reach it. It tells you to run the command from the desktop
session. A read still returns an item that the file store itself holds.

A machine can lose its desktop keyring for good, such as one that became a
headless server. The error gives the command that removes the file,
`rm '<PATH>'` with the path filled in. After that, `min` keeps secrets in the
file store. The secrets that were in the keyring stay there, so sign in and
set them again.

The file does not apply when Secret Service answers and has no default
keyring. A write goes to the file store there.

#### The files

Each item is one file, encrypted with AES-256-GCM. The encryption covers the
label and the name of the item with its value. The directory has mode 0700
and each file 0600. `min` refuses a directory or
a file that another user owns, or that group or others can reach. It also
refuses a symbolic link in place of the directory or of a file. A file's name
is a hash of the item's name and kind.
The hash has no key, so someone who guesses the name of a secret can tell from
the file name that the store holds it.

`min` encrypts each file under one random key of 256 bits, which it makes on
the first write. Each write takes a new random nonce. `min` asks for no
passphrase, because a headless host has nobody to type one.
Where the key is kept depends on the host.

#### A host with a TPM

When your user can open the TPM 2.0 device `/dev/tpmrm0`, the TPM seals the
key. Only the sealed key is on disk, in
`$XDG_DATA_HOME/minimal/secrets-key.tpm`.

- Only that TPM unseals the key. A copy of your home directory, or a backup
  of it, decrypts nothing on another machine.
- A program that runs as your user can ask the TPM for the key, as `min`
  does. The TPM does not protect against such a program.
- When the TPM is there and does not unseal the key, the command fails and
  says so. `min` keeps the sealed key and does not make another key.
- Clearing the TPM loses the store, and so does replacing it. A firmware
  update that resets a firmware TPM does the same. Nothing can unseal the key
  after that. The error gives the two commands that remove the sealed key
  file and the directory. Then run `min auth login`, and `min secret set` for
  each secret.
- The Box Egress Proxy asks the TPM for the key once and keeps it in memory
  while it runs. It still reads the sealed key file and the item files at each
  request. `min` asks the TPM in each command.

A TPM can keep a persistent storage key at handle `0x81000001`, as one that
`systemd` or an administrator set up does. When that key is usable, the TPM
seals the key under it. `min` derives a storage key under the owner
hierarchy in three cases. The TPM does not keep a key there. The key there
is not a storage key that `min` can use. Or that key has a password. Any
other failure of the persistent key is an error. The sealed key file records which of the two sealed it.
Each unseal uses that one. Because the persistent key works without the
owner password, a TPM whose owner hierarchy has a password still seals and
unseals under it. When that key is gone from its handle, or another key is
there, the command fails, says so, and does not make another key. The store
opens again once the same key is back at the handle. A storage key made under
the owner hierarchy from the same template is the same key, unless someone
cleared the TPM since. So a key that `systemd` made at boot comes back when
its setup runs again. On a host that has that unit, run
`sudo systemctl restart systemd-tpm2-setup.service`.

With no persistent storage key, a TPM whose owner hierarchy has a password
is one that `min` cannot use. `min` has no way to take that password. A new
store on such a host keeps its key in a file, as on a host with no TPM. A
store whose key that TPM sealed under the derived key does not fall back,
and the command fails. It opens again once the owner hierarchy has no
password.

When the TPM device is there and does not open for your user,
`min finalize-install --tpm` adds you to the group of the device. Plain
`min finalize-install` does not. The membership starts at your next login.
From then on the TPM seals the key of a store that `min` makes. A copy of
your home directory then does not decrypt on another machine. The cost is
that the group lets every program that runs as you send the TPM any command.
A TPM can have no owner or lockout password. On such a TPM, that includes
clearing it, which destroys other keys sealed to it, such as a disk-unlock
binding. A store that already has its key in a file
keeps it there. `min secret set` and `min auth login` say this on the line
that names the file store.

#### A host with no TPM

With no TPM device, or one that your user cannot open, the key is in
`$XDG_DATA_HOME/minimal/secrets-key.txt`, a file of mode 0600 beside the
directory. Each command that uses the key from that file writes a warning to
its log.

- The encryption protects an item file that leaves the host without the key
  file, such as a stray copy or a backup of the directory alone.
- It does not protect against anyone who can read your home directory, or
  against a program that runs as your user. The key file is there, and it
  decrypts every item. Each line that names this store says so.

A host keeps the key where it was first made. One that gains a TPM later
keeps its key in the file.

Without the key, nothing can read the items. `min` does not make a new key
while item files remain. The error names the key files. Putting the key file
back from a backup makes the items readable again. The error also gives the
command that removes the items, which cannot be undone. After that, sign in
and set the secrets again.

`min` and the proxy share the store. Each takes a lock on
`$XDG_DATA_HOME/minimal/secrets-key.lock` while it makes the key or writes an
item, so two programs that start together make one key. The lock file is
empty and stays in place.

### `loadout list` (alias: `ls`)

```
min loadout list [--dir <DIR>]
```

Lists loadouts from the user's config directory, in both layouts:
`<name>.toml` and `<name>/loadout.toml`. `--dir` overrides the
loadouts directory (default: `<config>/minimal/loadouts`, e.g.
`~/.config/minimal/loadouts` on Linux).

The command reports each loadout that fails to load on stderr and exits
non-zero. It still prints the table of the loadouts that load. That covers
a malformed file and a name defined in both layouts at once, which is
[an error rather than a precedence rule](./loadouts.md#where-loadouts-live).

### `dirs`

```
min dirs
```

Prints important directories and file paths for debugging.

### `doctor`

```
min doctor
```

Checks that no record of the egress audit log was changed or removed. The
Box Egress Proxy writes this log, and `min doctor` reads its files on this
computer. The command exits 0 when the hash chain of the log verifies or the
log has no records. It also exits 0 when old audit files are missing and the
chain in the remaining files verifies. It then prints that files are
missing, because `min` removes old audit files itself and the check cannot
tell who removed them. When a record was changed or removed, the command
names the record and the file where the chain breaks, and exits 6. It takes
no flags of its own and starts no daemon.

### `bug`

```
min bug [-o <OUTPUT>] [--no-guest] [--guest-timeout-secs <SECONDS>] [--log-tail-bytes <BYTES>] [--upload [--context <TEXT>] [--security] [--endpoint <URL>]]
```

Collects a diagnostic bundle (logs, state, config) to send to the Minimal
team. It writes `minimal-diag-<timestamp>.tar.zst` to the current directory,
and `-o/--output` names another path. The archive holds host system facts,
log tails, redacted config and state listings. Its `manifest.json` records
each collector that failed or timed out, so a broken install still gives a
valid archive that says what is missing.

| Flag | Description |
|------|-------------|
| `--no-guest` | Collect from this computer only. The command contacts no daemon and asks none for its bundle |
| `--guest-timeout-secs <SECONDS>` | Wait this many seconds for each daemon's bundle. The default is 60 |
| `--log-tail-bytes <BYTES>` | Keep this many bytes from the end of each log file. The default is 32 MiB (33554432 bytes). The value must be at least 1 and at most 64 MiB (67108864 bytes). `min` refuses a value outside that range and collects nothing |

The bundle records the terminal that `bug` ran on, in `host/terminal.json`.
It says whether stdin, stdout and stderr are terminals, the same check that
`attach` makes, so a run under a pipe or CI shows as such. For each one that
is a terminal, it records the device and its `TIOCGWINSZ` size: rows,
columns, and the `xpixel` and `ypixel` size that emulators report. These
facts explain a garbled TUI or wrong line wrapping.

The bundle names the project it was taken in. `manifest.json` opens with the
project's name, its root, and the config file that defines it
(`minimal.toml` or `.minimal/minimal.toml`). `project/project.json` repeats
them with the directory that `bug` ran from. Two bundles taken on one host
from two checkouts differ there. Outside a project, the manifest records
that and the reason. These fields hold no configuration values. The redacted
config is collected separately, under the allowlist below.

`bug` changes no state and never starts a daemon, so it works when none
runs.

`min` redacts values that look like secrets, such as tokens, before they
enter the archive. Only a small allowlist of environment variables keep
their values: `RUST_LOG`, `HOME`, `SHELL`, `TERM`, `TERM_PROGRAM`,
`TERM_PROGRAM_VERSION`, `COLORTERM`, `PATH`, and the names that start with
`XDG_`, `MINIMAL_`, `MINVMD_` or `MINIMALD_`. A name on the allowlist keeps
its value even when the name looks sensitive. The bundle lists every other
variable by name only. It lists the files of boxes and projects by name and
size, and never copies their contents. Review the archive before
you share it.

`--upload` sends the bundle to the diag portal after `bug` writes it to
disk. A failed upload leaves the archive in place. The upload sends
nothing to identify you: it sends the bundle and the `--context` text.
`--context` is a sentence on what went wrong. The portal shows it beside
the report and gives it to the agent that reads the bundle. `--endpoint`
names another portal. It must be HTTPS, or plain HTTP to a loopback
host. The portal takes bundles up to 64 MiB.

After an upload, `bug` prints:

```
Report:  https://agents.minimal.farm/diag/<id>
The bundle is stored for the minimal team for 7 days. It is not diagnosed until someone signs in at the report URL and starts the diagnosis.
Expires: <date>
Delete:  min diag delete <id> <token>
```

The portal keeps the bundle for 7 days and then deletes it. The portal
starts a diagnosis only when someone signs in on the report page and
starts it there. The report URL does not contain the delete token, so
you can share the URL. To remove the bundle sooner, run the `Delete:`
line. See [`diag`](#diag).

`--security` sends the bundle as a security report, for a suspected
vulnerability. It needs `--upload`. Only portal owners can read the
report. The portal never makes its description public or files it on
public GitHub, and it sends the results to a private channel. `bug` prints
these lines instead:

```
Received privately as a security report. Only the minimal team's portal owners can read it.
Receipt: https://agents.minimal.farm/diag/<id>
That page only confirms receipt. It shows nothing else and will not change.
Expires: <date>
Delete:  min diag delete <id> <token>
```

### `diag`

```
min diag collect [<bug options>]
min diag upload <PATH> [--context <TEXT>] [--security] [--endpoint <URL>]
min diag delete <ID> <TOKEN> [--endpoint <URL>]
```

`diag collect` is [`bug`](#bug) under another name and takes the same
options.

`diag upload` sends a bundle that you collected earlier. Use it for a
bundle someone gave you, or for one you collected while the portal was
unreachable. It prints the same lines as `bug --upload`, and takes
`--security` the same way.

`diag delete` deletes an uploaded bundle before it expires. Give it the
id and the delete token that the upload printed. The portal deletes the
bundle and any diagnosis made from it, and the command prints
`Deleted <id>`. It fails with a plain error when the portal has no such
bundle, or when the token does not match the bundle. A bundle is missing
when nobody uploaded it, it expired, or someone already deleted it.
`--endpoint` follows the same HTTPS rule as the upload.

### `init`, `add`, `update`

```
min init [-y|--yes] [--force]
min init <ENTRY> --type <TYPE>
min init --session <NAME>
min init --task <NAME>
min add <--box|--runtime|--build|--task <TASK>> <PACKAGES>...
min update
```

`min init`, `min add` and `min update` share their names with `mip`
commands that do the same job. They are `min` commands, not passthroughs to
`mip`, and their flags can differ. See the [mip reference](./cli-mip.md) for
the `mip` commands.

`min init` reads the files in the project directory and writes a
`minimal.toml` that fits them. It shows the file and asks before it writes.
`--yes` writes without asking. Without a terminal, or with `--no-input`,
nothing can answer, so it refuses at once with exit code 2 and names
`--yes`. `min init` refuses to replace a `minimal.toml` that exists unless
you give `--force`. `--yes` does not replace it. The refusal names
`min init --session <name>`, which adds an entry to the file, and
`min init --force`, which replaces it.
With an entry name and `--type`, `min init` adds that entry to the
`minimal.toml` that exists. The type is `session`, `task`, `box`, or a
`[box_types]` type that extends one of them. For the type `box`, the entry
also gets `pty_enabled = true`. `--session <NAME>` and
`--task <NAME>` do the same for those types. A task entry gets a placeholder
`echo` as its command, and `min init` says so. Set `exec`, `bash` or `echo`
in its `[boxes.<NAME>]` table to the task's command. `min init` ends with
the next step on stderr, such as `min task run <NAME>`. An entry name is 1 to 63
characters of `a-z`, `0-9` and hyphens. It cannot start or end with a
hyphen, and some names are reserved.

When the repository's `origin` remote is on github.com, `min init` also
writes `uses = ["github"]` under `[defaults.network]`. Each box then gets
GitHub's hosts. After you run `min auth login`, new boxes that a Box Egress
Proxy serves also get the GitHub token, task boxes included. A task run asks
about the token once for the project and keeps a yes, as
[tasks](./tasks.md#networking) describes. Older boxes start without the
token. When git in one of them needs a GitHub credential, it says how a new
box gets one. See [`network.uses`](./minimal-dot-toml.md#uses).

`min add` writes the packages to one list in `minimal.toml`, and one flag
picks the list. `--box` writes them to the `packages` of
`[defaults.session]`, so each new session box has them. `--runtime` writes
them to `runtime_packages` and `--build` to `build_packages`, both in the
`[stack]` table. `--task <TASK>` writes them to the packages of that task,
which must already exist in `minimal.toml`. On the host, `min add` does not
install into a box that exists. After `--box`, it says so on stderr and
names `min add <PACKAGES>`, which you run inside a running box to add the
packages there. `--session` is the old spelling of `--box`. Release 0.9.0
and later refuse it, on the host and inside a box. See
[Old spellings](#old-spellings). With the
`local` provider, `min add` downloads the packages at once. With the
`local-minvmd` provider, the next box you start downloads them.

`min update` is not a self-update. It moves `locked_commit` in
`minimal.toml` to the head of the branch that `[upstream]` tracks, and does
the same for each sideload that names a branch. Then it refreshes the local
copies. The file stays modified in your working tree, so commit the change.
The standard library is part of the `min` binary, so its commit does not
move. With the `local` provider, `min update` downloads the new packages
before it returns. With the `local-minvmd` provider, every macOS host
included, the next box you start downloads them, which can take several
minutes, and `min update` says so. When no pin has moved,
`min update` says so and leaves `minimal.toml` unchanged. To update the
`min` binary itself, run the installer again.

### `version`

```
min version
```

Prints CLI and daemon version information.

### `completions` (alias: `completion`)

```
min completions print <SHELL>
min completions install [<SHELL>...]
```

`print` writes a shell tab-completion script to stdout. Supported shells
include `bash`, `zsh`, `elvish`, `fish`, `powershell`. Usage:
`source <(min completions print bash)`.

`install` writes that script into the shell's completion directory instead,
for the three shells with a conventional per-user completion path. With no
`SHELL` argument it installs for all three.

| Shell | Path |
|-------|------|
| `bash` | `$XDG_DATA_HOME/bash-completion/completions/min` (default `~/.local/share/...`) |
| `zsh` | `$XDG_DATA_HOME/zsh/completions/_min` (default `~/.local/share/...`) |
| `fish` | `$XDG_CONFIG_HOME/fish/completions/min.fish` (default `~/.config/...`) |

`install` writes each file to a temporary file beside it and then renames
it, so a shell never reads a half-written completion file.

`install` prints every path it wrote to stdout, one per line. The installer
records those paths, so `--uninstall` removes them.

These directories are shared, and root can own one that exists before the
install. A completion directory that exists but is not writable gives a
warning on stderr, not a failure. The other shells still install, and the
exit status is still 0. After it installs the `zsh` file, `install` deletes
a stale `compinit` dump, because zsh otherwise keeps its cached completions.

The script does not list completions. It makes the shell ask `min` for them
when you press Tab. So box arguments complete with
the boxes that exist when you press the key. `min session attach <TAB>` lists
the names of live session boxes, and `min session attach 019<TAB>` lists
their ids. The `SESSION` argument of
`session attach` completes this way, and so does the box argument of every
`min box` verb that takes one, such as `box exec`, `box show`, `box rm` and
`box rename`.

Box completion never starts a daemon. With no daemon running, there is
nothing to list, and a keystroke does not boot a VM. When the daemon does not
answer at once, completion gives up. In both cases the shell offers
nothing.

To see the candidates without a shell in the loop, or to check completion
against a non-default backend:

```
min complete-session-str [<prefix>]              # value<TAB>description per line
min --provider local-minvmd complete-session-str # honours global args
```

Shell completion ignores global flags such as `--provider`, so it lists the
boxes of the default provider. `min complete-session-str` reads global
flags, so use it to check another provider.

## The git remote helper for `min://`

The installer creates `bin/git-remote-min`, a symbolic link to `min`. When
git runs it for a `min://` URL, `min` speaks the
[gitremote-helpers](https://git-scm.com/docs/gitremote-helpers) protocol on
stdio in place of its usual commands.

This lets you add a box's workspace as a git remote and push to or fetch
from it directly:

```
git remote add box min://<box>
git push box
```

When the workspace's worktree is clean, a push to its checked-out branch also
checks out the new tip. That rewrites files under any process running in the
box. When the worktree holds uncommitted changes, the branch ref still
moves, and the push warns that it skipped the checkout. A push to any other
branch moves only that branch's ref. A push into a worktree with a detached
HEAD moves only the refs and warns that it skipped the checkout. HEAD stays
detached. The first push into an empty workspace checks out the branch that
the fresh repository's HEAD already names, if the push includes it.
Otherwise it checks out the first pushed branch.

A change inside a git repository nested in the worktree does not stop the
checkout. A push that removes a nested repository from the branch does: the
ref moves, the nested repository stays, and the push warns that it skipped
the checkout.

A push or a fetch runs none of the hooks, filters or other programs that the
box's repository names. Of the settings in the box's `.git/config` it reads
only `core.autocrlf`, `core.eol`, `core.fileMode`, `core.ignoreCase`,
`core.sparseCheckout`, `core.sparseCheckoutCone`, `core.symlinks` and
`extensions.objectFormat`. If the box's repository uses a clean or smudge
filter, such as Git LFS, files that pass through the filter can read as
uncommitted changes, and each push then skips the checkout.

A push or a fetch is refused, with the reason, when the box's `.git` is a
file or a link, when its refs are stored as reftables, and when its
`.git/config` asks for another repository format that `min` does not
support.

The helper implements only the `connect` capability. On `connect`, it opens
an exec channel to `minimald` over the Unix domain socket that the rest of
`min` uses, and relays git's pack protocol across it. It needs no `ssh` or
`socat`, and it accepts only `git-upload-pack` and `git-receive-pack`.
If the daemon is not running, the helper starts it, using default global
flags (git invokes helpers without any of `min`'s own flags).

## More reference

These pages are not in the sidebar of the docs site.

- [mip CLI](./cli-mip.md) documents the package and build CLI, which runs on
  Linux.
- [Build specs](./build-specs.md) gives the Nickel schema of a package build.
- [Stack specs](./stack-specs.md) gives the Nickel schema of a build system
  stack.
- [Build reproducibility](./reproducibility.md) shows how to make a package
  build give the same bytes each time.
- [Linux host setup](./linux-host-setup.md) lists the user namespace settings
  that `minimald` needs on a Linux host.
- [Sandbox operations](./sandbox-operations.md) documents the commands of the
  `min` helper inside a box.
- [Telemetry](./telemetry.md) describes the opt-in traces and logs of `min`,
  `minimald` and `minvmd`.
- [minimald daemon](./cli-minimald.md) shows how to run the host daemon.
- [minvmd daemon](./cli-minvmd.md) shows how to run the VM daemon.
