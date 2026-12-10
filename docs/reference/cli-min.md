---
title: min CLI
description: "Reference for the min session CLI: create, attach to, and manage sandboxed development sessions, plus the git-remote-min helper."
---

# `min` - session CLI

`min` is the Minimal session CLI. It talks to the `minimald` daemon (see
[minimald](./cli-minimald.md)) to create, attach to, and manage sandboxed
development sessions. Most commands start the daemon automatically when it
is not running, with `bug`, `host stop`, and `version` being the exceptions. On
macOS the daemon starts inside the [`minvmd`](./cli-minvmd.md) microVM host
daemon. On Linux the provider decides where it starts, as
[Choosing the provider on Linux](#choosing-the-provider-on-linux) describes.
Running bare `min` with no subcommand routes you into a session when stdin
and stdout are both a terminal: it follows the smart-resolution rules of
`min session attach` with no argument (cwd match → attach, only session →
attach, ambiguity → picker), and when no sessions exist it creates one from
the current directory and attaches. Without a terminal it instead prints a
read-only state report on stderr and exits successfully. Use `min --help` to print this
help.

Commands are spelled `min <noun> <verb>`, and every noun accepts its singular
and plural form (`session`/`sessions`, `loadout`/`loadouts`). A handful of
bare verbs (`ls`,
`init`, `add`, `update`) survive at the top level as deliberate ergonomic
exceptions, called out as such below; see
[the CLI convention](./cli.md#command-naming-convention) for the rule and the
full list of exceptions.

## Global flags

These apply to every subcommand.

| Flag | Short | Description |
|------|-------|-------------|
| `--repo-dir <PATH>` | `-C` | Use the given directory as the repository root, instead of the current working directory |
| `--minimal-dir <PATH>` | | Override the base directory for minimal's state; the session store, provider instances, and other on-disk state live under `<minimal_dir>/`. Defaults to `$XDG_STATE_HOME/minimal` on Linux (or `$HOME/.local/state/minimal`); macOS also uses `$HOME/.local/state/minimal` |
| `--config-dir <PATH>` | | Override the user config directory. Everything under `<config_dir>/minimal/` (`config.toml`, `loadouts/`, ...) resolves relative to it. Defaults to `$XDG_CONFIG_HOME` when it is an absolute path, else `$HOME/.config`. Linux and macOS use the same rule |
| `--provider <PROVIDER>` | | Daemon backend that hosts sessions: `local` (`minimald` natively on the host) or `local-minvmd` (`minimald` inside the `minvmd` microVM). Without the flag, Linux uses `MIN_PROVIDER`, then the `provider` key of `config.toml`, then `local-minvmd` where `/dev/kvm` opens for you and `local` where it does not. No effect on macOS, where `minvmd` is the only backend |
| `--no-input` | | Skip interactive prompts that need a terminal (such as the session picker); ambiguous choices error with a list of candidates instead. Implied when stdin/stdout is not a terminal |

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
`min finalize-install` offers that step. It takes effect at your next login.

Each provider keeps its own boxes. Boxes you started on the native provider
before `local-minvmd` became your default stay there: `min --provider local
ls` lists them. To keep the native provider as your default, set
`MIN_PROVIDER=local` or put `provider = "local"` in `config.toml`.

A command can reach `local-minvmd` only because `/dev/kvm` opens. If the
native provider then still has boxes or a running daemon, the command prints
a note on stderr after it ends. The note names both ways back above, and it
stops once `--provider`, `MIN_PROVIDER` or the `provider` key names the
provider.

A VM that fails to start under this default gives an error with one more
line. That line says `min` used the VM because `/dev/kvm` opens, and that
`MIN_PROVIDER=local` keeps the native provider.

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

A command or flag that release 0.8 removed exits 2 before it runs, as any
command line that `min` cannot parse does. Its error has a tip that names
the command that replaced it. [Old command names](../concepts/sessions.md#old-command-names)
lists each one with its replacement.

### `ls`

```
min ls [--json | -o json|wide]
```

The shortcut for `min box list --all`. It prints the boxes of every
project in the [`box list`](#box-list) table, with the same columns and
order: the current project's boxes first. `-o wide` adds the same columns that it adds to
`min box list`, and prints this machine's host rows above the table.
`--json`, the same as `-o json`, writes the JSON array that
`min box list --all -o json` writes, and no host rows.

The footer names the CPU cores and memory that each host's boxes share,
such as `VM: 2 CPUs, 32 GiB shared`. A native host says `host:`. A footer
longer than 80 columns puts each host's resources on a line of their own.
So does a listing with more than one VM. The footer of `-o wide` names no
command. It adds a line for where each host answers box names, such as
`Box names on VM: <box>.min.internal, answered on 127.0.0.1:5353`, and a
line for where its hostname proxy listens or why it is not serving, such
as `Proxy on VM: 127.0.0.1:8080 opens <box>.min.internal in a browser`.

When the host's own status says that box names do not resolve or open,
one line on standard error says why, above the list. It names
`min finalize-install` when that command can fix the cause. The line
appears only for a broken host. [`host show`](#host-show) gives the details
of a host.

The host rows print with `-o wide` only. When more than one VM runs, each
row names its VM.

| Row | Shows |
|-----|-------|
| `RESOURCE POOL:` | The CPU cores and memory that the daemon's boxes share |
| `HOSTNAME PROXY:` | Where the HTTP proxy for `<box>.min.internal` names listens, or why it is not serving |
| `DNS SERVICE:` | Where the DNS service for `*.min.internal` names listens, and which daemon answers them |
| `BOX NAMES:` | How a `<box>.min.internal` name opens on this machine, and the setup step that is left, if one is |
| `MIRROR PORTS:` | The ports that another program on this machine holds, so a `host_ip` box cannot open them |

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
`logs`, `stop` and `rm` find it too. A box of the type `box` is not a session
box: only `min box` and `min ls` show it. `--all` lists the session
boxes of every project. `--parent <BOX>` lists only the session boxes that
are child boxes of that box. `-o json`, `--output json` or
`--json` writes the boxes as one JSON array, and `-o wide` adds the
`ID`, `ADDRESS`, `PARENT`, `PROVIDER`, `HOST` and `LAST ACTIVITY` columns.
`min ls` lists the boxes of every type and project.

### `dash`

```text
min dash
```

Opens a full-screen TUI for browsing, inspecting, and managing sessions
across every running provider on the host (native minimald and the minvmd
microVM). The left pane lists sessions grouped by provider; the right pane
stacks the focused session's Info, networking Policy, and a read-only live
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
project path, `enter` attaches to the focused session (suspend TUI → ssh →
resume on `ctrl-]` then `d` detach) or collapses a provider group, `d` destroys
(with confirmation — also cancels an in-flight create/upload), `r`
renames, `n` creates a session through the full activate flow (project
upload, loadout compose, finalize), `q` quits. The cursor's last position
is restored on the next launch from `<state>/dash-state.json`; TUI
diagnostics go to `<state>/dash.log`.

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
| `--network <none\|host_ip\|own_ip>` | Override of the entry's `network.mode`: the box gets this network mode. Without the flag, the box takes the entry's `network.mode`, else `host_ip`. The old hyphenated spellings `no-net`, `host-net`, and `own-ip` still work for one release, with a one-line hint naming the current spelling |
| `--ingress <EXT:INT[/PROTO]>` | Override of the entry's `network.ingress`: each use adds one port mapping, `EXT:INT[/PROTO]` (PROTO = tcp or udp, default tcp). Requires `--network own_ip` |
| `--allow-subnets <CIDR>` | Destination subnet the box may reach, in CIDR form (e.g. `10.0.0.0/8`). Repeatable. Adds to the `allow_subnets` that `minimal.toml` declares. Inside a declaration, an unset flag grants nothing once the daemon resolves the policy: write allow-all out as `0.0.0.0/0` and `::/0`. Boxes have no IPv6 path yet, so `::/0` is the forward-compatible spelling and grants nothing today. The opt-out below keeps the old allow-all meaning of an unset flag. An own-address (`--network own_ip`) or host-address (`--network host_ip`) box accepts the rule flags, and only an own-address box enforces them. A host that decides egress per box refuses to create a host-address box that carries them. Any other host runs that box with the rules unenforced. A `--network none` box rejects the whole egress declaration |
| `--allow-dns-hosts <HOST>` | Destination DNS hostname the box may resolve and reach (e.g. `github.com`). Repeatable. Adds to the `allow_dns_hosts` that `minimal.toml` declares. Inside a declaration, an unset flag grants nothing once the daemon resolves the policy. The opt-out below keeps the old allow-all meaning of an unset flag |
| `--allow-service <NAME>` | Allow outbound traffic to every host of this service of the built-in Service Library, for example `github` or `claude-code`: the same as `--allow-dns-hosts` with each of the service's hosts written out. Repeatable. An unknown name is a usage error that lists the services. It adds no secret, and conflicts with `--deny-all-egress`. `min box spec` shows each host it added |
| `--allow-protocols <PROTO>` | Outbound transport protocol the box may use: `tcp`, `udp`, or `icmp`. Repeatable. Unset lets every protocol through: the flag filters the reach the two allow lists grant. Replaces the `allow_protocols` that `minimal.toml` declares |
| `--deny-subnets <CIDR>` | Destination subnet the box may not reach, in CIDR form — subtracted from what the allow flags admit. Repeatable; unset means nothing is denied. Adds to the `deny_subnets` that `minimal.toml` declares, so it never drops a range the file denies. A declaration with only deny flags admits nothing: there is no allow list to subtract from. Add `--allow-subnets 0.0.0.0/0 --allow-subnets ::/0` to deny a range out of allow-all |
| `--deny-all-egress` | Declare deny-all egress: the box reaches no external address. Drops every `allow_subnets` and `allow_dns_hosts` value that `minimal.toml` declares. The file's `allow_protocols` and `deny_subnets` stay. With no `allow_protocols` from the file or `--allow-protocols`, it writes the deny-all `egress` section, every allow list present and empty. Combines with `--deny-subnets` and `--allow-protocols`, which only narrow, and conflicts with `--allow-subnets`, `--allow-dns-hosts` and `--allow-service`. A box declared by flag reads in the record exactly like one whose `minimal.toml` carries the section. On a host-address box the host's classifier decides a declared deny-all per box. An own-address box gets deny-all by default when it does not declare egress by flag or in its `minimal.toml` (see below) |
| `--dynamic-ingress <allow\|ask\|deny>` | Override of the entry's `network.dynamic_ingress`. It sets the stance that decides the box's own requests to publish a port (`min net expose`, or a listen inside `--dynamic-range`). `allow` publishes them. `ask` asks the attached person about a `min net expose`. With nobody attached, `ask` refuses the request at once. `ask` never publishes a listen. `deny` refuses every one, the same as leaving the flag unset. Setting it declares ingress even with no `--ingress` mapping. Requires `--network own_ip`. On a VM-backed host the create registers the stance and range with the VM host daemon. That daemon admits each publish the box requests against that grant. It admits an `ask` publish only on a yes the host records. Every macOS host is VM-backed |
| `--dynamic-range <LO-HI>` | Override of the port range in the entry's `network.ingress`: the inclusive host port range, such as `8000-8443`, inside which `--dynamic-ingress allow` publishes. A port outside it gets the out-of-range refusal. Requires `--dynamic-ingress`. Setting it declares ingress even with no `--ingress` mapping. The flag refuses a range that starts below 1024, a privileged port |
| `--credentialed-upstream` | Declare a credentialed upstream for the box, so the box can reach the Box Egress Proxy. Without the flag, the box has one only when `minimal.toml` grants it a secret through the proxy |
| `--quic443 <auto\|block\|allow>` | Override of the entry's `network.quic443`: whether the box can send UDP to port 443, the traffic of HTTP/3. `block` always blocks it, `allow` always allows it, and `auto` blocks it only when the box has a credentialed upstream |
| `--vpn-network-names <NAME>` | Adds a name to the box's `network.vpn_network_names`. Repeatable. The box keeps the names, but `minimald` does not connect the box to a VPN yet |
| `--loadout <NAME>` | Apply the named loadout. Repeatable. With any `--loadout`, the config file's `default_loadouts` are not applied |
| `--no-loadouts` | Apply no loadouts, and not the config file's `default_loadouts` either. Cannot be combined with `--loadout` |
| `--no-hooks` | Run none of the box's [lifecycle hooks](./loadouts.md#lifecycle_hooks---scripts-at-session-transition-points), from the loadouts or from `minimal.toml`. The box keeps hooks off, so the choice also holds when the box is attached or detached, and when it ends |

Each override flag changes only the key it names. The other
`network.egress` keys of the entry stay as the entry declares them. With no
`--network`, the box takes the entry's `network.mode`, else `host_ip`. A
session box takes the entry's `network.ingress`, a list such as
`[{ port = 8080 }]` or `[{ external_port = 8080, internal_port = 80, proto = "tcp" }]`.
Each `--ingress` adds one mapping after the entry's mappings.
Ingress needs an `own_ip` box, so a start refuses `network.ingress` on any
other mode. The box keeps the
result: `min box show <box> --network` prints the network policy in force
for the box.

`min box start [ENTRY]` takes the same flags.

`min task run <task>` and `min box run <entry>` take these flags of the
table: `--network`, the egress flags, `--dynamic-ingress`,
`--dynamic-range`, `--credentialed-upstream`, `--quic443`,
`--vpn-network-names`, `--no-loadouts` and `--no-hooks`. Put them before the task's first argument.

Without `ENTRY`, the command starts the session entry named `default`. When
no session entry has that name, it starts the project's only session entry. A
project with no session entry and no entry named `default` gets a `default`
session entry with no settings of its own. A project with no `minimal.toml`
gets that entry too. Such a project can have exactly one entry that
[`box start`](#box-start) can start. The command then starts that entry in
place of the `default` session, and so does a bare `min`.

The command refuses these starts before it creates a box:

| Refusal | Exit code |
|---------|-----------|
| `ENTRY` names no entry in `minimal.toml` | 4 |
| `ENTRY` names an entry that is not a session entry | 4 |
| Without `ENTRY`: several session entries, and none of them is named `default` | 2 |
| Without `ENTRY`: no session entry, and an entry of another type is named `default` | 2 |
| The entry sets an action key, such as `exec` or `bash`. Or its `pty_enabled` is not `true`. The refusal names the setting and its table, and names `min box run <entry>` where that fits | 2 |
| An entry in `minimal.toml` has a type that does not resolve to a built-in type. A type does not resolve when it is neither built in nor in `[box_types]`, or when its `extends` chain forms a cycle or names a type that does not exist. A `[box_types]` type that does not resolve also refuses the start of an entry of any other `[box_types]` type. The refusal names the entry or the type and says why. The command refuses only when `ENTRY` names that entry, or when the start must count the entries to pick one | 3 |
| No terminal, and no `--detach` | 2 |
| `--no-loadouts` and `--loadout` together | 2 |
| A box on the host already has the name from `--name` or `[box] name`, in any state. Pass another `--name` to create the box | 2 |
| The name from `--name` or `[box] name` breaks a box-name rule. A box name is one DNS label. It must not be a reserved name (`host`, `local`, `localhost`, `minimald` or `self`, in any case), and it must not have the form of a box id | 3 |

An invalid `minimal.toml` ends the command with exit code 3.

#### Egress flags

Together the four `--allow-*`/`--deny-*` rule flags form the box's `egress`
declaration. Naming one of them stores it on the box, and
`min box show <box> --network` shows what the box ended up with. The flags apply to the
`network.egress` keys that `minimal.toml` declares for the box: a list flag
adds its values to the file's list, and `--allow-protocols` replaces it.
`--deny-all-egress` can only narrow, so it cannot combine with
`--allow-subnets` or `--allow-dns-hosts`.

An unset `--allow-subnets` or `--allow-dns-hosts` inside a declaration
grants nothing, whatever the box's network mode. This changes
what a declaration with no allow list does. `--allow-dns-hosts github.com`
alone reaches `github.com` and no address directly. `--deny-subnets` alone
reaches nothing. Both used to reach every address the deny left, and the
operator opt-out named below restores that earlier meaning. An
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
default, `min session start` prints one line that says so:

```
This box can reach no external address: a --network own_ip box with no egress rules gets the deny-all default. To allow outbound traffic, activate a new session with --allow-subnets or --allow-dns-hosts, for example --allow-dns-hosts github.com.
```

To give such a box reach, declare it with the allow flags, such as
`--allow-dns-hosts github.com` or `--allow-subnets 0.0.0.0/0`. To keep the earlier allow-all default for
every undeclared box on a host, the operator opts out. A native Linux host
opts out with `minimald run --egress-deny-all-opt-out`, or with
`MINIMALD_EGRESS_DENY_ALL_OPT_OUT=1` in the environment that starts
`minimald`. `min` starts the daemon without the flag when it is not running,
so export the variable to keep the opt-out after such a restart (see
[minimald](./cli-minimald.md)). A VM-backed host opts out with
`MINVMD_EGRESS_DENY_ALL_OPT_OUT=1` in the environment that starts `minvmd`
(see [minvmd](./cli-minvmd.md)). A host-address box with no section
keeps allow-all either way.

The opt-out also keeps the earlier meaning of an unset allow flag inside a
declaration. On an opted-out host, `--allow-dns-hosts github.com` alone keeps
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

Attaches to an existing session, identified by UUID, unique id prefix, or
session name. An exact session name wins over an id prefix. A prefix that
matches more than one session fails with an error that names the candidates.
When `SESSION` is omitted, `min session attach` resolves a session from the
current working directory (or the only existing session). When more than one
session can match, the command lists them and exits with code 2.

`min session attach` exits 0 when you detach or the session's shell exits.
It prints a one-line notice and exits 254 when the daemon ends the attach.
That happens when someone destroys the session, another connection attaches
to it, or the daemon shuts down. It exits 255 when the connection fails, or
when the daemon disconnects a terminal that stopped keeping up with output.

`min session attach`, `min box attach` and bare `min` exit 1 when the daemon
refuses the attach. The reason stays on screen. One example is a session
that still receives its workspace upload. Another is an `own_ip` box that
cannot get its address back. The reason then names the command that checks
the setup, such as `min finalize-install --show`.

### `session logs`, `session stop` and `session rm`

```
min session logs [-f|--follow] [--raw] <BOX>
min session stop [--force | --exec <EXEC_ID>] <BOX>
min session rm [--force] <BOX>
```

These are the [`box logs`](#box-logs), [`box stop`](#box-stop) and
[`box rm`](#box-rm) commands for session boxes only, with the same flags.
`min session logs` does not take `--exec`.

### `task run`

```
min task run [OPTIONS] <TASK> [ARGS]...
```

Runs a task that the project's `minimal.toml` declares, in a box of its own.
A task is a `[tasks.<name>]` entry, or a `[boxes.<name>]` entry whose type is
`task` or a `[box_types]` type that extends `task`. A `[boxes.<name>]` entry of
the type `box` is no task: the command refuses it with exit code 4, and names
`min box run <name>` when that command fits the entry. The command refuses an
entry with a terminal, without an action key, or whose `lifetime` is
`until_stopped` with exit code 2, as on [`box run`](#box-run). The box takes the
`packages` of the `defaults` of the entry's type and of each type it
extends. Of their `network` keys, the box applies `mode`, `egress` and
`uses`, and keeps `vpn_network_names` in its spec. Any other `network` key, such as `quic443`
or `ingress`, in the entry, in `[defaults.<type>]`, in `[defaults]` or in
the `defaults` of one of those types refuses the run with exit code 3, and
the refusal names the table that sets it. This holds for a `[tasks.<name>]`
entry too. An `ingress` that `--network none`, or a more specific
`mode = "none"`, clears does not refuse the run. A task takes its
`env_vars` and `patches` from its own entry table only. When the `defaults`
of a `[box_types]` type it extends, or `[defaults.<type>]` of that type, set
`env_vars` or `patches`, the run is refused with exit code 3, and the
refusal names the table and the entry to set them in. Put a `network` key meant only for sessions in
`[defaults.session]`. A `[box_types]` type that does not resolve refuses the run of an entry of any other
`[box_types]` type with exit code 3. The command exits with the task's exit
code. The task runs without a
terminal. Its stdin, stdout and stderr are the command's. The box takes the
name given with `--name`, else the task's `[box] name`. Without either, the
host names the box `<project>-<TASK>`, and adds `-<n>` when a box already holds
that name. The box stays when the task ends: `min box show <NAME>` shows it
and `min box rm <NAME>` removes it.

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

When the box takes a number, the command prints one line on stderr, also with
`--detach`. The line names the name that the box took and the name that it did
not get. When you can read the box that has that name, the line names that box
and its state. It also names `min box attach`, `min box restart` or
`min box logs` for that box. When the host reserves the name, or the name has
the form of a box id, the line says so. The line always names `min box prune`,
which removes stopped boxes.

| Flag | Description |
|------|-------------|
| `--name <NAME>` | Name the box. This replaces the `[box] name` in minimal.toml |
| `--detach` | Start the box, print its id and return. The task gets no input |
| `--network <none\|host_ip\|own_ip>` | The box's network mode. Without the flag, the task's `network.mode`, else `host_ip` |

The command also takes the egress flags, `--dynamic-ingress`,
`--dynamic-range`, `--credentialed-upstream`, `--quic443`,
`--vpn-network-names`, `--no-loadouts` and `--no-hooks`, as
[`session start`](#session-start) describes them. Put the flags before the
task's first argument. A task argument that has the name of a flag goes
after `--`. To run a task of another project, give `-C <DIR>`.

### `task list`, `task logs`, `task stop` and `task rm`

```
min task list [--all] [--parent <BOX>] [--json | -o|--output json|wide]
min task logs [-f|--follow] [--raw] <BOX>
min task stop [--force | --exec <EXEC_ID>] <BOX>
min task rm [--force] <BOX>
```

These are the [`box list`](#box-list), [`box logs`](#box-logs),
[`box stop`](#box-stop) and [`box rm`](#box-rm) commands for task boxes only,
with the same flags. `min task list` does not take `--type`, because the
noun sets the type. A task box is a box of the type `task` or of a
`[box_types]` type that extends `task`, and the list shows its own type. A
box of the type `box` is not a task box, even when `min box run` ran it, so
`min task list` leaves it out. `min box list` and `min ls` show it. A task that ended shows its exit code in the list, such
as `exited (exit 3)`, until `min box prune` removes it. `min task logs` does
not take `--exec`.

### `box start`

```
min box start [OPTIONS] [ENTRY]
```

Creates a box from an entry of the project's `minimal.toml` and attaches this
terminal to it. Without `ENTRY`, the command starts the entry named
`default`, whatever its type, else the project's only entry. A project with
no session entry and no entry named `default` counts a `default` session
entry too, unless exactly one of its entries can start. The command then
starts that entry.

The command starts an entry whose `pty_enabled` is `true` and that leaves out
the action keys, such as `exec` or `bash`, whatever its type. The command
refuses any other entry with exit code 2 before it creates a box. The refusal names
the setting and the table that set it, and names `min box run <entry>` where
that command fits the entry. A `[boxes.<name>]` entry without `type` has the
type `box`, which sets only `loadout_mode = "open"`, so its own settings decide.
An entry of a `[box_types]` type takes that type's `defaults`. The box
records the entry's own type, which `min box list` shows.
The command refuses an entry of the type `agent`, `service`, `build` or
`container-build`, or of a type that extends one, with exit code 3. It also
refuses an entry whose type does not resolve, as an invalid `minimal.toml`,
with exit code 3 and the reason. Both refusals come before it creates a box. A `[box_types]` type that does not resolve also refuses the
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

When the name is derived and taken, the box takes the name with `-<n>` added.
When the command does not attach this terminal, it prints one line on stderr.
The line names the name that the box took and the name that it did not get.
When you can read the box that has that name, the line names that box, its
state, and `min box attach`, `min box restart` or `min box logs` for it. A
reserved name, or a name in the form of a box id, is named as such. The line
always names `min box prune`, which removes stopped boxes. A start that
attaches this terminal prints no such line.

### `box run`

```
min box run [OPTIONS] <ENTRY> [ARGS]...
```

Creates a box from an entry of the project, runs it without a terminal, and
exits with its exit code. The entry sets an action key, such as `exec` or
`bash`, its `pty_enabled` is `false`, and its `lifetime` is `until_complete`.
The command refuses any other entry with exit code 2 before it creates a box.
The refusal names the setting and the table that set it. For an entry that
`min box start` fits, it names that command. A `[boxes.<name>]` entry without
`type` runs when it sets an action key. The command's stdin, stdout and stderr are the
box's. The box takes the name given with `--name`, else the entry's
`[box] name`. Without either, the host names the box `<project>-<ENTRY>`,
and adds `-<n>` when a box already holds that name.

A name from `--name` or the entry's `[box] name` is a written name. When a box
on the host has the written name, in any state, the command refuses with exit
code 2 and creates nothing. The refusal says that another box has the name.
When you can read the box that has the name, the refusal names that box and
its state. Where one fits, it names the command that goes back into that box,
as on [`box start`](#box-start). It also names `min box rm <name>`, or
`min box rm --force <name>` for a running box, which removes that box and
frees the name. Every refusal names `min box run <ENTRY> --name <name>`, which
starts a box from the entry under another name.

When the box takes a number, the command prints one line on stderr, also with
`--detach`. The line names the name that the box took and the name that it did
not get. When you can read the box that has that name, the line names that box
and its state. It also names `min box attach`, `min box restart` or
`min box logs` for that box. When the host reserves the name, or the name has
the form of a box id, the line says so. The line always names `min box prune`,
which removes stopped boxes.

| Flag | Description |
|------|-------------|
| `--name <NAME>` | Name the box. This replaces the `[box] name` in minimal.toml |
| `--detach` | Start the box, print its id and return. The box gets no input |
| `--network <none\|host_ip\|own_ip>` | The box's network mode, as on [`task run`](#task-run) |

The command also takes the egress flags, `--dynamic-ingress`,
`--dynamic-range`, `--credentialed-upstream`, `--quic443`,
`--vpn-network-names`, `--no-loadouts` and `--no-hooks`, as
[`session start`](#session-start) describes them. Put the flags before the
entry's first argument. An argument that has the name of a flag goes after
`--`. To run an entry of another project, give `-C <DIR>`.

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
and names the `-o wide` command. `PROJECT` is the last column, so the
table fits 80 columns unless a project's name and folder are long:

```text
NAME   TYPE     ENTRY    STATE       PROJECT
web    session  default  ● running   webapp (~/src/webapp)
tests  task     test     ○ exited 0  webapp (~/src/webapp)
fail   task     fail     ○ exited 3  webapp (~/src/webapp)

3 boxes · 1 running · min box list -o wide for ids and addresses
```

On a terminal, a running box shows green, a stopped box or one that exited
0 shows dim, and a box that failed shows red. The project's folder is dim.
Piped, the same words print without the marks and the colour. `NO_COLOR`
keeps the marks and drops the colour.

| Column | Shows |
|--------|-------|
| `NAME` | The box's name |
| `TYPE` | The box's type, such as `session` or `task` |
| `ENTRY` | The entry of `minimal.toml` the box came from |
| `STATE` | The box's state, and how a stopped or exited box ended: `exited 3`, `stopped (hangup)`, `exited (timeout)` |
| `PROJECT` | The name of the box's project, then its folder in parentheses, written from `~` under your home folder. `-` when the record names neither |

With `-o wide`, the table starts with `ID`, the box's id, and adds
`NETWORK`, `ADDRESS`, the host loopback address where the box's ports
answer, `PARENT`, the box that created this one, `PROVIDER` and `HOST`,
where the box runs, and `LAST ACTIVITY`, when the box's terminal last wrote output, or
else last read input, in local time. A value the box does not have shows
`-`. The wide footer names no command.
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
| `--output wide` | `-o` | Add the `ID`, `NETWORK`, `ADDRESS`, `PARENT`, `PROVIDER`, `HOST` and `LAST ACTIVITY` columns |
| `--json` | | The same as `--output json` |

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
exits. `min session attach` is the same command for session boxes only.

### `box resume`

```
min box resume [--detach] <BOX>
```

Starts a stopped or exited box that has a terminal again, from the spec it
was created with, and attaches this terminal to it. The command refuses a box
that is not stopped or exited. To attach to a running box, use
`min box attach`.

| Flag | Description |
|------|-------------|
| `--detach` | Start the box and return with exit code 0 once it runs, without attaching. It works without a terminal on stdin. When the box runs already, the command leaves it as it is and exits 0 |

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
until `min box rm` removes them.

| Flag | Description |
|------|-------------|
| `--force` | Kill every process in the box at once, with no grace period |
| `--exec <EXEC_ID>` | Stop only one command, by the exec id that `min box exec` printed for it. The box and its other commands keep running. Cannot be combined with `--force` |

### `box prune`

```
min box prune [--older-than <AGE>] [--parent <BOX>] [-y|--yes] [--dry-run]
```

Removes every stopped or exited box: its record, its events and its files.
The command never removes a running box. Without a terminal, it needs
`--yes`.

| Flag | Short | Description |
|------|-------|-------------|
| `--older-than <AGE>` | | Remove only the boxes that stopped or exited at least this long ago: a whole number of days, hours, minutes or seconds, such as `7d`, `12h`, `30m` or `90s` |
| `--parent <BOX>` | | Remove only the child boxes of this box |
| `--yes` | `-y` | Remove the boxes without asking first |
| `--dry-run` | | List the boxes that prune would remove and the disk each one holds, and remove nothing |

### `box logs`

```
min box logs [-f|--follow] [--raw] <BOX>
min box logs --exec <EXEC_ID> <BOX>
```

Shows what a box printed, from its start. A stopped or exited box keeps its
output until `min box rm` removes it.

| Flag | Short | Description |
|------|-------|-------------|
| `--follow` | `-f` | Show the output so far, then keep showing new output, until the box is removed or the command is interrupted |
| `--raw` | | Write the box's output byte for byte, with its terminal control codes. Without `--raw`, the codes are removed from the output of a box with a terminal when stdout is not a terminal |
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
| `--follow` | `-f` | Show the events so far, then keep showing new events, until the box is removed or the command is interrupted |

### `box audit`

```
min box audit [-o jsonl] [--follow] <BOX>
min box audit --parent <BOX> [-o jsonl] [--follow]
```

Shows what the local Box Egress Proxy recorded for a box. It records each
request it admitted or refused and each secret it minted for the box. It
also records the box's revocation. `BOX` is the box's name or id, or
`self`. A name reads the running box of that name, else the newest box
created under it. The command prints the id it read on standard error. The proxy keeps its log
apart from the box, so `min box rm` and `min box prune` leave the records,
and a removed box's records stay readable by its id. Inside a box, `self`
needs a host enrolled with a Gatehouse. On a host that is not enrolled the
command exits 1 with the code `audit_self_unsupported_unenrolled`.

Each line gives the record's kind (`decision`, `mint` or `revocation`), the
outcome (`admit` or `refuse`), the upstream host, the identifier, the
resource and the permission. A record with a marker, such as `full`, adds
it, and a record with a handle adds `jti=<id>`. Under `--parent`, each line
starts with the id of the child box it is about.

| Flag | Short | Description |
|------|-------|-------------|
| `--parent <BOX>` | | Show the records of every child box of this box together, each line naming its box |
| `--output jsonl` | `-o` | Write each record as one JSON line, as the proxy wrote it |
| `--follow` | | Show the records so far, then each new record, until you interrupt the command |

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
| `--tty` | `-t` | Give the command a terminal and connect this terminal to it. The command's exec id is printed on stderr, so stdout has only the command's output. Refused when stdin is not a terminal |
| `--detach` | | Start the command and return at once. Only the command's exec id is printed, on stdout. Cannot be combined with `--tty` |
| `--timeout <DURATION>` | | Stop the command when it runs for longer than this: a number of seconds, or a number followed by `s`, `m` or `h`, such as `30s`, `5m` or `1h`. The command then ends with exit code 124. When the box's host does not take the command within this time, `min` stops waiting and exits 124 |

`min box show <BOX>` lists the box's running commands with their exec ids.
`min box logs <BOX> --exec <ID>` shows what one of them printed.

The command refuses a box that is not running, and exits with code 2. It does
not start the box. When the box stopped or exited and has a terminal, the
refusal names `min box resume --detach <BOX>`, which starts it. When something
removes the box before the command starts, such as `min box rm --force`,
`min` prints `<BOX> was removed before the command started.` and exits with
code 4.

### `box rm`

```
min box rm [--force] <BOX>
```

Removes a stopped or exited box: its record, its events and its files. The
command refuses a running box. `--force` stops a running box at once and then
removes it.

Without `--force`, the command first checks the box's files for changes. In a
git repository, a change is an uncommitted file or a commit that no remote
has. Otherwise, it's a file that differs from when the box started. A box
with no changes is removed. On a terminal, the command asks before it removes
a box whose files changed or could not be checked. Off a terminal, or with
`--no-input`, it refuses that box with exit code 2 and names `--force`. When
the check fails, the message names the path it could not check and the
failure.

### `box rename`

```
min box rename <BOX> <NEW_NAME>
```

Gives a box a new name. The box keeps its id, its state and its files. The
command refuses a name that another box on the host has, in any state, with
exit code 2. It refuses a name that breaks a box-name rule with exit code 3.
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
box frees when `min box rm` removes it. `Network` reads as `NETWORK` in
[`box list`](#box-list), and names the default too. A line prints only when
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
| `--network` | | Show the box's effective network policy in place of the box: the ingress and egress rules in force, the ports the box published while it runs, the names its egress refused, and the VPN networks the box keeps |
| `--output <json\|yaml>` | `-o` | Write the box and its running commands in this format instead of text. With `--network`, only `json` is available |

`--network` prints the rules the box runs under. A box with no egress rules
of its own shows the default it gets, such as `deny-all (default)`. The ports
the box published while it runs follow, under
`live ingress (published at runtime)`. The names the box looked up that
its `allow_dns_hosts` does not list follow under
`refused names (looked up, not in allow_dns_hosts)`. Each row gives the
name, how many lookups of it were refused, and the time of the last one, in
UTC. The most recent refusal comes first. A repeat of a name adds to its
count and adds no row. The host keeps up to 32 names for each box, and a
last row counts the older names it no longer keeps. A stopped box still
shows the names refused while it ran. A restart of the host daemon clears
them. With `-o json`, the document lists them in `refused_names`. The VPN networks the box keeps
follow last, under `vpn networks (not connected yet)`. They are the
entry's `network.vpn_network_names`, then each `--vpn-network-names`
value. `minimald` does not connect the box to a VPN yet. With `-o json`,
`--network` writes one JSON document, `min/v1/session-policy`, in place
of the text. The document lists the names in `vpn_network_names`. The
command refuses `-o yaml` with `--network`, with exit code 2.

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
copies the files the box declares as exports into the project. If it skips
an export of a box that exited with 0, it exits with 125.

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
the host, before any box exists. For an entry that sets an action key, it
shows the spec that `min box run <ENTRY>` sends. It shows the spec also
when that command refuses the entry, so you can see why a start or a run
refuses it. For an entry of a Box Type that this release does not create
boxes of, it gives the refusal and exit code 3 that `min box start` gives.
Minimal renders it from the project's
`minimal.toml` each time and does not save the render. A box keeps the spec
that its creation stored, and `min box spec <BOX>` shows it. To change the spec of the
next box, edit the entry, its [`[box_types]`](./minimal-dot-toml.md#box-types)
type or `[defaults]`. [Entry tables](./minimal-dot-toml.md#entries) and
[`[sessions.<name>]`](./minimal-dot-toml.md#sessions) describe the keys. A comment or a `sources` field names the
layer that set each value. A secret shows only as its reference, never as its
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
| `--network`, `--ingress`, `--allow-subnets`, `--allow-dns-hosts`, `--allow-protocols`, `--deny-subnets`, `--deny-all-egress` | | Overrides of the entry's `[network]` keys, as on [`session start`](#session-start) |
| `--loadout <NAME>` | | Apply the named loadout, as on [`session start`](#session-start). Repeatable |
| `--no-loadouts` | | Apply no loadouts, and not the config file's `default_loadouts` either. Cannot be combined with `--loadout` |
| `--no-hooks` | | Show the spec with no lifecycle hook, from the loadouts or from `minimal.toml`, as a box started with `--no-hooks` stores it |

An entry that sets an action key refuses `--ingress` and `--loadout` with
exit code 2, since `min box run` takes neither.

`min box spec <BOX>` shows the spec that the box was created with, as its
host stores it. It takes `-o` and no override flag. An override flag with a
box gives exit code 2.

The spec of a box holds the packages that its loadouts add, and the
`env_vars` and `patches` of every layer, the loadouts included. So
`min box spec <BOX>` shows what `min box spec <ENTRY>` shows when you pass it
the same `--loadout` or `--no-loadouts` flags that you gave `min box start`.
A box that an earlier release created has a spec without them. The host
builds the box from what `min` sends with the spec, not from these keys.

The TOML form starts with the box's name and its origin, as the box's record
holds them. The origin says whether a person wrote the name or the host
derived it from the project name and the entry. After `min box rename`, the
form shows the new name. A `[box] name` in the stored spec is the name the
entry asks each new box from it to take. The form labels it so, because
it is not the name of the box.

The spec of a box lists its
[lifecycle hooks](./loadouts.md#lifecycle_hooks---scripts-at-session-transition-points),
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
that sets no `type`, and `min type show box` lists no default and no
constraint. The table has two columns, `NAME` and `FROM`. `FROM` reads
`built in` for a built-in type, and `project, extends <type>` for a type
of the project. `-o json` writes the source as `builtin` or `project`, the
type it extends, and the built-in type at the end of its chain. Outside a
project, the list holds the built-in types only, and a line on standard
error says so.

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
min net forward <SESSION> <LOCAL>:<PORT>
```

Forwards a port from a session's box to the laptop: binds
`localhost:<LOCAL>` and relays every accepted connection over the session's
SSH channel to `127.0.0.1:<PORT>` inside the box, so a service running in
the session answers on the laptop with nothing else installed or configured
on the remote side. `min net forward web 8080:3000` puts the box's port 3000
on `localhost:8080`. A `<LOCAL>` of `0` binds a free port the OS picks, and
the forward prints the port it bound. `<PORT>` must be 1-65535.

Each accepted connection gets its own SSH channel, and the daemon dials
`127.0.0.1:<PORT>` on the box's side of the session: inside the box's own
network namespace when it has one (`--network none`, `--network own_ip`), or
the namespace it shares with the daemon when it does not (`--network
host_ip`). Either way the port reached is the one the box's service binds,
so the command works for every network mode a session can have.

The forward follows the session, not the box's process: a session record
that outlives its box is the normal state after [`host stop`](#host-stop), which keeps
records, and a forward that refused such a session would be stranded against
every session that survived a daemon restart. Where the dial has to run
inside the box — an isolated session's own network namespace — the daemon
brings a box that isn't running up for the dial. A
`--network host_ip` box shares the daemon's namespace, so its dial needs no
box up: a session nothing has started answers with a refused connection
until something starts the box.

The forward stays in the foreground and ends on `Ctrl-C`, when the box
is removed, or when the daemon goes away; the listener and every open relay
close with it. `min host stop` does not remove a box: it ends a forward only because the
daemon's exit does, and it keeps every box record, so a later
`min net forward` reaches those sessions again.

### `finalize-install`

```
min finalize-install [--show [--script | --json]] [--undo]
```

The installer runs without privilege. Anything on this host that needs root
is left for this command, which runs it in one `sudo` call. Until it runs,
the hostname proxy serves box names. The host line that
`min session start` prints says how the box name opens. While the proxy
serves the names, the line is
`names: <box>.min.internal opens through the HTTP proxy at 127.0.0.1:<port>`.
Once this host resolves the zone natively, the line has one of two forms. The
first form is for a box with its own reserved local address:

```text
names: <box>.min.internal opens at its name on this machine; the HTTP proxy at 127.0.0.1:<port> opens it too
```

The second form is for a box at the `127.0.0.1` fallback:

```text
names: <box>.min.internal resolves on this machine; open it through the HTTP proxy at 127.0.0.1:<port>
```

The `BOX NAMES` row of `min ls` states the same words. While any item is not
done, the line ends with `; finish setup: min finalize-install`. When the proxy failed
to bind, the cause replaces the resolution and the box stays named:
`names: <box>.min.internal: the hostname proxy is not serving: <cause>`, with
the same clause after it when it applies. A session
start never prints or runs the privileged step.

On macOS, a box opens at its name directly once `min finalize-install` has
run. A port that the box publishes, by `--ingress` at activate or by
`min net expose` inside the box, opens at `http://<box>.min.internal:<port>`
in the default profile of Safari, Chrome or Firefox. A browser profile that
resolves names through DNS over HTTPS does not resolve box names. The box then
stands at its own reserved local address, the address that its name resolves
to. Before `min finalize-install` runs, the box stands at `127.0.0.1`, and
the same URL opens through the hostname proxy at the `127.0.0.1:<port>` that
the host line names. The hostname proxy keeps serving
after the step, and it refuses a port that the box did not publish, the same
as a direct connection.

An activation refuses a declared `--ingress` host port that something on this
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
Minimal, in General, then Login Items & Extensions. A host that ran the step
from an earlier release has a bare `minzoned` program in the same directory
and a script for the local range. The next `min finalize-install` replaces
both with the bundle.

After an upgrade, the box-name service on this host can be the one that an
earlier release installed. When it speaks an older protocol than this
release's daemon, it refuses the daemon. A box that already exists stays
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
The next `min finalize-install` replaces the service with this release's
copy.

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
A daemon of this release reads the machine again once the step places it, so
the restart is for a daemon started by an earlier release. Without systemd no
unit places a restarted daemon, so the script does not advise a restart.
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
the bare program and the range script that an earlier release installed.
On macOS the local range addresses come off the loopback too, and `--undo`
removes the resolver file's directory when it holds nothing else. While a VM
is running, the addresses stay and a note says so. Nothing else that `--undo`
removes needs a VM stopped, so `min finalize-install` can follow it at once to
install the service again. To remove the addresses as well, stop every VM, then
run `--undo` again. The check counts any `minvmd` process on the host, so end
one that `min host stop` leaves behind too.
`install.sh --uninstall` points at `min finalize-install --undo` while any of
these host files remain.

When the installer finishes on a terminal and the host lacks a step, it shows
the summary and asks `Finish setup now? This runs one sudo command. [Y/n]`.
The default is yes. It does not ask on a host that needs nothing. If you
decline, or there is no terminal, it prints
``run `min finalize-install` when you're ready``.

### `host list` (alias: `ls`)

```
min host list [-o json]
```

Lists the hosts on this computer, with each host's provider and state. The
state is `running`, `stopped` or `not responding`. On a terminal a running
host reads `● running` in green, and a stopped one `○ stopped`, dim. Each
VM that you start with `--vm <NAME>` is its own host, such as
`dev.local-minvmd0`.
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

A daemon of an older release on a native host cannot list its boxes, so
`min host stop` sends it the daemon stop alone. Without `--force`, that
daemon refuses to stop while boxes run on it. With `--force`, it stops and
its boxes end.

### `auth login` (alias: `min login`)

```
min auth login [--device]
min login [--device]
```

Signs in to GitHub and keeps the sign-in in the host keychain. It opens
GitHub in your browser. With `--device`, or in a build with no browser
sign-in, it prints a code to enter at github.com. The token stays in the host
keychain. On Linux the host keychain is Secret Service, and a session with no
Secret Service keyring keeps the token in the
[encrypted file store](#the-encrypted-file-store-on-linux). `min auth login`
then prints one line on standard error that says so, names the directory and
says how the store's key is held.

The browser sign-in ends on a page that states the outcome. After a sign-in,
`min auth login` names the accounts that have an installation of the Minimal
GitHub App. With no installation, it gives the install URL,
`https://github.com/apps/gominimal/installations/new`, where you choose the
repositories your boxes can reach. The browser page links there too. The
browser sign-in then waits up to 5 minutes for the installation, and Ctrl-C
stops the wait. The sign-in is already saved. If the wait ends without an
installation, `min auth login` gives the install URL again.

`min login` is the same command as `min auth login`. It takes the same flags
and prints the same prompts.

### `auth status`

```
min auth status
```

Shows whether `min` holds a GitHub sign-in, and when the token expires. It
never prints the token. When the sign-in is in the
[encrypted file store](#the-encrypted-file-store-on-linux), one more line
names that store, its directory and how its key is held. It then prints one
line for each key of the Box Egress Proxy that is a software key, and names
the store that holds the key.

### `secret set`, `secret list` and `secret rm`

```
min secret set <ID>
min secret set <ID> --authority <HOST[:PORT]>... (--header <NAME> [--prefix <TEXT>] | --basic-auth <FIELD>) [--yes]
min secret list [-v]
min secret rm <ID> [--yes]
```

These commands keep secrets for the Box Egress Proxy in the host keychain,
the one store `--store` takes. The proxy reads a stored value and sends it
upstream for a box. The box itself never gets the value.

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
so. A rule in the organization's `/etc/minimal/config.toml` stays.

On Linux the host keychain is Secret Service. In a session with no Secret
Service keyring, `min secret set` keeps the value in the
[encrypted file store](#the-encrypted-file-store-on-linux). It then prints one
line on standard error that says so, names the directory and says where the
store keeps its key. For a secret in the encrypted file store,
`min secret list -v` shows a `kept in` row. `min secret rm` names the store that it
removed the secret from.

### The encrypted file store on Linux

On Linux, `min` and the Box Egress Proxy keep their items in Secret Service.
The items are the GitHub sign-in and the secrets of `min secret set`. They
are also the key that signs this machine's requests to the proxy, and the
proxy's own keys where no TPM holds them. Some sessions have no Secret Service, such as an SSH session on a
headless host. There they keep each item in a file under
`$XDG_DATA_HOME/minimal/secrets`, which is `~/.local/share/minimal/secrets`
by default. No setting turns this on. macOS does not use this store.

An item goes to the file store in three cases only:

- No session bus answers.
- The session bus has no Secret Service.
- Secret Service has no default keyring to take a new item.

A locked keyring, and a Secret Service that does not answer in time, stay
errors. Nothing is written to a file then.

`min` reads both stores. When both hold an item, it uses the one in Secret
Service. `min auth logout` and `min secret rm` remove the item from each store
that the session reaches. A session that cannot reach Secret Service leaves
the copy there, so run the removal again from the desktop session.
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

While the file exists, a session that cannot reach Secret Service does not
use the file store. Such a session is an SSH session on a machine where you
also have a desktop session. `min secret set`, `min secret rm`,
`min secret list`, `min auth login` and `min auth logout` fail there. The
error says that a Secret Service keyring has held your secrets and that this
session cannot reach it. It tells you to run the command from the desktop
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

Lists loadouts from the user's config directory, in both layouts —
`<name>.toml` and `<name>/loadout.toml`. `--dir` overrides the
loadouts directory (default: `<config>/minimal/loadouts`, e.g.
`~/.config/minimal/loadouts` on Linux).

A loadout that fails to load is reported on stderr and makes the command exit
non-zero, leaving the table of valid loadouts intact. That covers a malformed
file and a name defined in both layouts at once, which is
[an error rather than a precedence rule](./loadouts.md#where-loadouts-live).

### `dirs`

```
min dirs
```

Prints important directories and file paths for debugging.

### `bug`

```
min bug [-o <OUTPUT>] [--upload [--context <TEXT>] [--security] [--endpoint <URL>]]
```

Collects a diagnostic bundle (logs, state, config) to send to the minimal
dev team. Writes `minimal-diag-<timestamp>.tar.zst` to the current
directory; `-o/--output` overrides the path. The archive contains host
system facts, log tails, redacted config, and state listings, plus a
`manifest.json` recording any collector that failed or timed out; a
broken install still yields a valid archive that explains what is
missing.

Because sessions are interactive, the bundle also records the terminal
`bug` itself ran on (`host/terminal.json`): whether stdin, stdout, and
stderr are ttys — the same condition `attach` gates on, so a run under a
pipe or CI is distinguishable from a real terminal — and, for each that
is, its device and its `TIOCGWINSZ` geometry (rows, columns, and the
`xpixel`/`ypixel` size emulators report), which is what makes a garbled
TUI or wrong wrapping diagnosable.

The bundle is scoped to a project, so it can be attributed to one. Every
other collector describes a machine, and a machine hosts many projects:
two bundles taken on one host from two checkouts otherwise read
identically. `manifest.json` therefore opens with the project's name,
root, and which config file defines it (`minimal.toml` or
`.minimal/minimal.toml`), repeated in `project/project.json` along with
the directory `bug` was actually run from. Run outside a project, the
manifest records that as a finding with its reason rather than falling
silent.

Only the project's identity is recorded there — its name, its root, its
config file's relative path, and where `bug` ran from. No configuration
*values*; the redacted config is collected separately, under the
allowlist policy below.

Diagnosing a wedged system must not change it: `bug` mutates no state and
never starts a daemon; it works even when none are running.

Secret-shaped values (env vars, tokens) are redacted before they enter
the archive: only a small allowlist of env names (`RUST_LOG`, `HOME`,
`SHELL`, `TERM`, `TERM_PROGRAM`, `TERM_PROGRAM_VERSION`, `COLORTERM`,
`PATH`, and the `XDG_*` / `MINIMAL_*` / `MINVMD_*` / `MINIMALD_*`
prefixes) have values captured verbatim (a sensitive-shaped
name always loses to the allowlist), and every other env var is reported
by name only. Session and project file contents are never included, only
name/size listings. Review the archive before sharing.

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
report. Its description is never public, it is never filed to public
GitHub, and the results go to a private channel. `bug` prints these
lines instead:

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
min init [-y|--yes]
min add <--box|--runtime|--build|--task <TASK>> <PACKAGES>...
min update
```

Project-configuration conveniences mirroring the corresponding `mip`
commands: initialize minimal configuration from your source tree, add a
tool or dependency, and refresh local checkouts of upstream packages and
the embedded standard library. See the [mip reference](./cli-mip.md) for
details.

When the repository's `origin` remote is on github.com, `min init` also writes
`uses = ["github"]` under `[defaults.network]`. Each box then gets GitHub's
hosts. After you run `min auth login`, new boxes that a Box Egress
Proxy serves also get the GitHub token, task boxes included. A task run asks
about the token once for the project and keeps a yes, as
[tasks](./tasks.md#networking) describes. Older boxes start without the token. When git in one of them needs a GitHub credential, it says
how a new box gets one. See [`network.uses`](./minimal-dot-toml.md).

`min update` is not a self-update. It re-pins the project's `[upstream]` link
(and any sideloads) in `minimal.toml` to the current head of each tracking
branch — rewriting `locked_commit` and leaving the file modified in your
working tree — then refreshes the local checkouts to match. The standard
library is embedded in the `min` binary and is only refreshed or verified
locally — its commit is not re-pinned. The next `min session start`
materializes the new closure, which can take several minutes on the first
start. When no pin has moved it reports that and leaves `minimal.toml`
unchanged. To update the `min` binary itself, reinstall it with the
installer.

These three are deliberate exceptions to the `min <noun> <verb>` convention:
they are passthroughs to the `mip` commands of the same name, and keeping the
spelling identical across the two CLIs is worth more than the hierarchy.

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

Each file is written atomically — a temporary sibling, then a rename — so a
half-written completion file never reaches a shell.

`install` prints every path it wrote to stdout, one per line. That is a
contract rather than a convenience: `scripts/install.sh` feeds exactly those
paths into its install record so `uninstall` can remove them, and derives no
paths of its own. The bookkeeping therefore has one implementation, reachable
by everyone rather than only by users who installed via `curl | sh`.

A completion directory that exists but is not writable — these are shared,
user-owned locations that can pre-exist root-owned — produces a warning on
stderr, not a failure: the other shells still install and the exit status is
still 0. For `zsh`, a stale `compinit` dump is dropped after a (re)install,
since it can otherwise keep trusting its cached contents after the completion
file underneath has changed.

What it emits is a short *registration* shim, not a completion table: it teaches
the shell to ask `min` itself what to offer. That indirection is what makes
session arguments completable — `min session attach <TAB>` lists live session
names, and `min session attach 019<TAB>` lists session IDs, neither of which
exists at the time a static script would be written. The `SESSION` argument of
`session attach` completes this way, and so does the box argument of every
`min box` verb that takes one, such as `box exec`, `box show`, `box rm` and
`box rename`.

Session completion is best-effort by design. It never starts a daemon — with
none running there is nothing to list, and booting a VM on a keystroke would be
a poor trade — and it gives up rather than make you wait if the daemon does not
answer promptly. In both cases the shell simply offers nothing.

To see the candidates without a shell in the loop, or to check completion
against a non-default backend:

```
min complete-session-str [<prefix>]              # value<TAB>description per line
min --provider local-minvmd complete-session-str # honours global args
```

The in-process completer cannot see global args (clap hands a value completer
only the word being typed), so it always resolves the default backend; this
hidden command is the way to check any other.

## `git push min://` - the git remote helper

Installs of `min` lay down a `bin/git-remote-min` symlink pointing at the
`min` binary. The binary dispatches on `argv[0]`: when invoked with the
basename `git-remote-min` (which is how git invokes remote helpers for
`min://` URLs), it speaks the
[gitremote-helpers](https://git-scm.com/docs/gitremote-helpers) line
protocol on stdio instead of the normal CLI.

This lets you add a session's workspace as a git remote and push to or
fetch from it directly:

```
git remote add session min://<session>
git push session
```

When the workspace's worktree is clean, a push to its checked-out branch also
checks out the new tip. That rewrites files under any process running in the
session. When the worktree holds uncommitted changes, the branch ref still
moves, and the push warns that it skipped the checkout. A push to any other
branch moves only that branch's ref. A push into a worktree with a detached
HEAD moves only the refs and warns that it skipped the checkout. HEAD stays
detached. The first push into an empty workspace checks out the branch that
the fresh repository's HEAD already names, if the push includes it.
Otherwise it checks out the first pushed branch.

Only the `connect` capability is implemented: on `connect`, the helper
opens an exec channel to `minimald` over its Unix domain socket (the same
transport the rest of the CLI uses) and bridges git's pack-protocol
conversation across it; no external `ssh` or `socat` involved. Only the
two pack services (`git-upload-pack`, `git-receive-pack`) are accepted.
If the daemon is not running, the helper starts it, using default global
flags (git invokes helpers without any of `min`'s own flags).
