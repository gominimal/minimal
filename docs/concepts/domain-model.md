---
description: What a box is, how Box Types, entries, Box Hosts and Box Providers relate to it, how min puts a box together from its sources, and which old command names min refuses.
---

# Domain model

Minimal runs your work in boxes. This page defines a box and the things
around it: the Box Type, the entry, the Box Host and the Box Provider. It
also gives the order in which `min` combines the sources of a box. The
[glossary](../guide/glossary.md) has a one-sentence definition of each term.

## Boxes

A [box](../guide/glossary.md#box) is an isolated Linux environment. It holds
the packages, files, variables and network access that its
[Box Spec](../guide/glossary.md#box-spec) names. The files, variables and
other projects on your machine are not in the box unless the project or one
of your [loadouts](../guide/glossary.md#loadout) puts them there.

Each box has an id, a name, a state, a log of events and its own files. The
[Box Host](#hosts) keeps the id, the name, the state and the events in the
box's record. The record is outside the box's files, and no process in the
box can write to it. The record and the files stay after the box stops.
`min box rm` deletes both.

Every process of a box runs in a
[sandbox](../guide/glossary.md#sandbox), the operating-system isolation made
of Linux namespaces, mounts and cgroups.
[How a box is isolated](./supply-chain-and-sandboxing.md#how-a-box-is-isolated)
says what the sandbox separates.

## Box Types: session, task and box

A [Box Type](../guide/glossary.md#box-type) is a named set of default
settings and limits for a box. It is not a different kind of box. Every box
has one type.

You start a box from an [entry](#entries-and-the-box-spec) of type `session`,
`task` or `box`, or of a project type that extends one of them. `box` is the
type of a `[boxes.<name>]` entry that sets no `type`.

| Box Type | What the box does | Command |
|---|---|---|
| `session` | Gives you a terminal that you can leave and attach to again. By default it runs until its shell exits or you stop it. With `lifetime = "until_stopped"` it keeps running after its shell exits, until you stop it. It takes your loadouts by default | [`min session start`](../reference/cli-min.md#session-start) |
| `task` | Runs one command to completion without a terminal and returns its exit code. It takes no loadouts by default | [`min task run`](../reference/cli-min.md#task-run) |
| `box` | Gives you a terminal when the entry sets `pty_enabled = true`, or runs one command when the entry sets an action key such as `bash`. It takes your loadouts by default | [`min box start`](../reference/cli-min.md#box-start), [`min box run`](../reference/cli-min.md#box-run) |

To run an LLM agent, start it in a session, as
[Run an agent](../how-to/run-an-agent.md) shows.

[`min type list`](../reference/cli-min.md#type-list-alias-ls-and-type-show)
prints the Box Types a project can use.

## Entries and the Box Spec

An [entry](../guide/glossary.md#entry) is a named table in `minimal.toml`,
such as `[sessions.default]` or `[tasks.lint]`. An entry describes a box.
You start a box by naming its entry:

```console
$ min session start
$ min task run lint
```

When the project has no `minimal.toml`, `min session start` still starts a
session. The Box Host writes a default `minimal.toml` into the box's
workspace. Run `min init` to give the project a file of its own.
[Entry tables](../reference/minimal-dot-toml.md#entries) lists the tables and
the rules for entry names.

The Box Spec is the full description of one box. `min` builds it from the
entry, the project's `[defaults]` and your loadouts, and sends it to the Box
Host. [`min box spec`](../reference/cli-min.md#box-spec) prints the Box Spec
of an entry or of a box.

One entry can start many boxes. `min session start` never reuses an existing
box. Each run creates a new box. `min session attach` goes back into an
existing box.

## How a box is put together

`min` and the Box Host combine four sources into one box, in this order:

1. **Your loadouts.** `min` reads the loadouts you selected and combines
   their packages, variables, file attachments and hooks. A file attachment copies
   files from your machine into the box. A hook is a script that runs inside
   the box. This step runs on your machine. A box whose
   [loadout mode](../guide/glossary.md#loadout-mode) is `sealed` takes no
   loadouts and skips this step. A task is `sealed` by default.
2. **The project entry.** `min` expands the entry from `minimal.toml` with
   the project's defaults and sends it to the Box Host.
3. **Stack packages.** The Box Host adds the packages that the project's
   [stack](../guide/glossary.md#stack) declares as build and runtime
   dependencies.
4. **Package contributions.** A package in the box can set environment
   variables with fixed values. The Box Host takes nothing else from a
   package. It copies no file from your machine and reads no variable from
   your environment for a package.

A loadout adds to the project and replaces none of its values. When a
loadout and the project set one variable to two different values, the start
fails and names the conflict. The Box Host records which source contributed
each package, variable, file attachment and hook.

Only `min` checks your [user policy](../guide/glossary.md#user-policy), on
your machine. The Box Host does not read `user_policy.toml`. It sends each
variable, file attachment and hook that needs a decision back to `min`, and `min`
applies your `deny`, `ignore` and `allow` rules.

`min` asks you about three things when no rule decides them:

- A variable that the project inherits from your environment.
- A file attachment from the project.
- The hooks of the project.

These pass without a question:

- A variable that the project or a package sets to a fixed value.
- A variable, a file attachment or a hook from your own loadout. Your `deny` and
  `ignore` rules still apply to the variables and file attachments.

[Approve variables and file attachments](../how-to/loadouts.md#approve-variables-and-file-attachments)
shows the prompt and the policy file. It also says what `min` does when it
cannot ask.

When you start a box with `--no-hooks`, the box runs no hooks. This covers
the hooks of your loadouts and the hooks in `minimal.toml`. Later attaches to
the box run no hooks either.

## Hosts

A [Box Host](../guide/glossary.md#box-host) is a running `minimald`. It
creates boxes, keeps their records and runs their processes. The name means
the daemon, not the machine it runs on.

`min` is a client. It finds the Box Host's Unix domain socket and connects
to the Box Host over SSH on that socket. When no Box Host runs, `min` starts
one, so you do not start `minimald` yourself.

```console
$ min host list
$ min host stop <host>
```

`min host list` prints each local Box Host with its provider and state.
[`min host stop`](../reference/cli-min.md#host-stop) stops each running box
on that Box Host and then stops `minimald`. The boxes stay. The next `min`
command that uses that Box Host starts it again. On a VM host, a command
without `--vm` uses the default VM's Box Host, and `--vm <name>` uses the
named VM's Box Host.

## Providers

A [Box Provider](../guide/glossary.md#box-provider) supplies Box Hosts. On
your machine `min` uses one of two local providers:

| Provider | Where `minimald` and the boxes run |
|---|---|
| `local` | Directly on your Linux machine |
| `local-minvmd` | Inside a Linux [micro-VM](../guide/glossary.md#micro-vm) that `minvmd` starts |

macOS always uses `local-minvmd`. On Linux, `min` uses `local-minvmd` when it
can open `/dev/kvm`, and `local` otherwise. On Linux the `--provider` flag,
the `MIN_PROVIDER` variable or the `provider` key of `config.toml` chooses
one.
[Choosing the provider on Linux](../reference/cli-min.md#choosing-the-provider-on-linux)
gives the order.

Each provider keeps its own boxes. A box that you started under `local` is
not in the list that `local-minvmd` prints.

## Box lifecycle

A box moves through these states:

| State | Meaning | How it gets there |
|---|---|---|
| created | The Box Host has a record for the box and `min` is sending its files. `min box list` shows `pending` or `materializing` | `min session start`, `min task run`, `min box start` |
| `running` | The box's processes run | The start finishes |
| `stopped` | You stopped the box. Its record, events and files stay | [`min box stop`](../reference/cli-min.md#box-stop) |
| `exited` | The box ended by itself. Its record, events and files stay | Its command or shell ends, or it runs past its `timeout` |
| removed | The record, the events and the files are gone | [`min box rm`](../reference/cli-min.md#box-rm), [`min box prune`](../reference/cli-min.md#box-prune) |

When you detach from a session with `ctrl-]` and then `d`, the box keeps
running. When you exit the shell of a session, the box ends in the `exited`
state. A session with `lifetime = "until_stopped"` keeps running after its
shell exits, so `min` asks instead whether to keep the box or delete it.
That question lists the files changed in the box and the commits in it that
no remote has. When the box holds such a commit, or its files cannot be
checked, choosing delete asks again before it deletes anything, and Enter
keeps the box. [`min box rm`](../reference/cli-min.md#box-rm) makes its own
check, and refuses a box in which it finds such commits or changed files
unless you pass `--force`.

[`min box resume`](../reference/cli-min.md#box-resume) restarts a stopped or
exited box that has a terminal and attaches this terminal to it.
`min box resume --detach` starts the box and returns without attaching. A
resumed box uses the Box Spec that it was created with. A task box runs to
completion, so run the task again to get a new box.

`min box rm` removes one box, and `--force` stops it first when it runs.
`min box prune` removes every stopped or exited box and never a running one.
Without `--parent`, it prunes every running Box Host on this machine, so it
removes the stopped and exited boxes of every project, not only the current
one.

## Names and ids

The Box Host gives each box an id when it creates the box. The id never
changes.

A box also has a name, which is unique on its Box Host. The name comes from
one of two places:

- You write it, with `--name <name>` or the entry's `[box] name`. If a box on
  the Box Host has that name in any state, the start fails with exit code 2
  and creates nothing.
- Minimal derives it from the project name and the entry name. If that name
  is taken, the box takes the name with `-<n>` added.

A box name is one DNS label. It cannot be `host`, `local`, `localhost`,
`minimald` or `self`, and it cannot have the form of a box id.
[`min box rename`](../reference/cli-min.md#box-rename) gives a box a new
name and keeps its id.

A command that takes a box accepts the id, a unique prefix of the id, or the
name. An exact name wins over an id prefix. A prefix that matches more than
one box fails with exit code 2.
[`min box list`](../reference/cli-min.md#box-list) prints the id and the name
of each box of the project.

## Old command names

`min` refuses each spelling below as an unknown command or flag, with exit
code 2, and runs nothing. The refusal names the command on the right. Use that
command in its place. [Upgrade from 0.7](../guide/upgrade-from-0-7.md) lists
the other keys and commands that changed.

| Old spelling | Use |
|--------------|---------|
| `min session activate` | `min session start --detach`. `activate` did not attach, and `min session start` attaches unless you add `--detach` |
| `min session activate --attach` | `min session start` |
| `min session destroy <box>` | `min box rm --force <box>` |
| `min session exec <box>` | `min box exec <box> -- <command>`. It runs a command only in a running box. To start a stopped or exited box that has a terminal, run `min box resume --detach <box>` first |
| `min session rename <box> <name>` | `min box rename <box> <name>` |
| `min session policy <box>` | `min box show <box> --network` |
| `min session hooks <box>` | `min box spec <box>` |
| `min session run` | `min task run <task>`, which runs a task in a box of its own |
| `min task run --path <dir>` | `min -C <dir> task run <task>` |
| `min stop` | `min host stop <host>`. `min host list` prints the host names |
| `min ls --raw` | `min ls -o json`, which writes the boxes as one JSON array |
| `min session list --raw` | `min session list --all -o json`, which writes the session boxes of every project as one JSON array |

`min` reads the provider name `local-minimald` as `local` in `--provider`.
On Linux it reads it so in `MIN_PROVIDER` and in the `provider` key of
`config.toml` too. On macOS `min` reads neither of those two. After such a
command ends, `min` prints this line on stderr:

    local-minimald is now called local.

In a machine output mode, a command that fails puts that line in the `hint`
field of its error object instead. A task whose nonzero status `min task run`
relays emits no error object, so it prints the line on stderr in every output
mode. Shell completion and the git remote helper print no line. Release 0.9
removes `local-minimald`, so use `--provider local`.
