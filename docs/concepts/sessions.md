---
description: A Minimal session, the host that creates and runs it, and how sessions compose from your project config plus loadouts.
---

# Sessions

A **session** is Minimal's isolated developer environment: a durable place to
work on a project, with exactly the tools and configuration that project
declares, and nothing else from your host leaking in unless you allow it. You
create a session for a project, attach a shell to it, and do your work inside
it; detach and the session keeps running in the background, ready to rejoin.
When you are done you tear it down.

Sessions are managed by `min`, the Minimal session CLI. This guide explains
what a session is and the host that runs it. It covers how you create and enter
a session and how your project config and loadouts compose it. It ends with how
sessions relate to sandboxes and tasks. For the exact flags of every command mentioned
here, see the [`min` command reference](../reference/cli-min.md).

## Why sessions

Working directly on your host mixes every project's tools, environment
variables, and stray state into one global namespace. Minimal instead gives
each project its own isolated environment:

- **Reproducible.** A session's tools come from Minimal packages, built or
  fetched deterministically from your project's declarative config. Two people
  who start the same project get the same environment.
- **Isolated.** Everything that runs in a session runs in a sandbox. Your
  host filesystem, host environment, and other projects are not visible inside
  it unless the project or your policy brings them in.
- **Declarative.** What a session contains is derived from files you commit
  (your `minimal.toml` and the packages it references), not from setup steps you
  run by hand and hope to remember.

Declarative does not mean one-size-fits-all: **loadouts** let you bring your
own tools — your editor, your shell configuration — into a session without
those personal choices contaminating the project's declared environment. See
the [loadouts guide](./loadouts.md).

## The host and session model

Two roles are in play whenever you use sessions:

- A **session** is the durable environment itself: a single isolated
  workspace tied to one project directory.
- A **host** is the daemon that creates and hosts sessions. The host is
  `minimald`, an SSH server that owns session lifecycle and hosts the shells
  and executions that run inside each session.

The `min` CLI is a thin client. It finds the host's socket and speaks to the
host over SSH on that UNIX domain socket. When no host daemon runs, `min`
starts one. You rarely interact with the host directly: running a `min` command is
enough, and the host comes up on demand.

A second daemon, `minvmd`, can boot a lightweight Linux microVM and run
`minimald` inside it. It bridges the connection, so `min` reaches the session
the same way. How `min` reaches a host is its provider: `local` runs
`minimald` natively, and `local-minvmd` runs it inside the microVM. macOS
always uses `local-minvmd`. On Linux, `min` uses `local-minvmd` when it can
open `/dev/kvm`, and `local` otherwise. On Linux, the `--provider` flag, the
`MIN_PROVIDER` variable or the `provider` key of the user config chooses one.
Either way, `minimald` creates and hosts the session, and `min` talks to it.

## Creating and entering a session

You create a session by **starting** a session entry of a project. From the project directory:

```console
$ min session start
```

`min session start` reads the project in the current directory. Pass `-C <dir>`
to start a session from another project directory. On a terminal, the command
attaches you to a shell in the new session once it is ready. With `--detach`,
the command prints the new session's id and returns, and leaves the session
ready in the background for you to attach to later.

A few things happen when a session starts:

1. `min` resolves the project directory. When the project has no
   `minimal.toml`, the session still starts. The host writes a default
   `minimal.toml` into the session's workspace, not into your directory. Run
   `min init` to give the project a `minimal.toml` of its own.
2. `min` uploads your project files into the session's workspace on the host
   so it can read your config.
3. The session is composed from your project config plus any loadouts (see the
   next section), and any environment values that need your approval are gated
   against your user policy.

Useful start options:

- `--name <NAME>` gives the session a stable, human-friendly name you can use
  in place of its id.
- `--detach` creates the session and returns without attaching. Off a terminal,
  the command requires `--detach`.
- `--loadout <NAME>` applies a named loadout (repeatable); `--no-loadouts`
  applies none.

The [`session start`](../reference/cli-min.md#session-start) section of the CLI
reference lists every flag.

To enter a session that already exists, **attach** to it by id or name:

```console
$ min session attach my-session
```

Attach opens an interactive shell inside the session, with your tools on `PATH`
and the session's workspace (your project files, uploaded at start) as your
working directory. That shell is bash unless a loadout asks for another one it
has installed — set `SHELL` in `[env_vars]` to be dropped into zsh, fish, nushell,
or POSIX `sh` instead ([reference](../reference/loadouts.md#session-shell)).
To detach, press `ctrl-]` and then `d`. The session keeps running in the
background, and `min session attach` rejoins it later. When you exit the shell,
the session asks what to do with it. Keep it, or delete it. When files
changed, a third choice saves them to an archive before the delete. An attach to a kept session
that stopped starts it again.

Changes you make inside stay in the session's workspace. To bring commits back
to your machine, run `git fetch min://<session>` or `git pull min://<session>`
in your checkout. A `git push min://<session>` from your checkout sends your
commits into the session.

A start never reuses a session that already exists. Without a name you
choose, the start gives the session a name. If a session already has that name,
the new session takes it with a number at the end. You choose the name with
`--name <NAME>` or with the entry's `[box] name` in `minimal.toml`. If a box on
the host already has that name, in any state, `min session start` refuses and
creates nothing. When you can read the box that has the name, the refusal names
it, its state, and the command that goes back into it. It also names
`min box rm`, which removes that box and frees the name. Attach
to the existing session when you mean to rejoin it, or pass another
`--name <NAME>` for a second session from the same entry. A `--detach` start of
a session that takes a number prints one line on stderr. The line names the
name that the session took. The line always names `min box prune`, which
removes stopped boxes. Once two sessions share a
project directory, a bare `min session attach` there cannot choose between
them. When more than one session can match, the command lists them and exits
with code 2.

## How a session is composed

A session's contents are not hand-configured. They are **composed** from
several declarative sources into one result that the host applies when it
mints your shell. The composition is a pipeline that spans the `min` client and
the host:

1. **Your loadouts, composed on the client.** A loadout is a reusable bundle of
   session contributions (environment variables, file mappings, package
   selections, and lifecycle hooks) kept in your user config. `min` composes the loadouts you
   selected, resolving values and gating them against your user policy. See the
   [loadouts guide](./loadouts.md) for how to write and select them.
2. **Your project config.** `min` expands the session entry from your
   `minimal.toml` and sends it with the request. The host adds the packages
   that the project's stack declares as build and runtime dependencies.
3. **Package contributions, collected on the host.** A package that the
   project depends on can contribute environment variables with fixed values.
   The host does not apply a file mapping or an inherited variable from a
   package.

The host sends anything that needs your approval back to `min`. That is
chiefly environment values from your own environment, and file patches. `min` gates them against your user policy and, when the policy cannot decide,
prompts you. Approved items, plus the selections that were already decided, are
assembled into the final composition. The result carries four kinds of item:

- **Variables**: environment variables set inside the session.
- **File patches**: files copied into the session's home when it is finalized.
- **Packages**: the tools and libraries that make up the environment.
- **Lifecycle hooks**: scripts from your loadouts and your project. They run
  inside the session when it activates, attaches, detaches and ends. The
  `--no-hooks` start flag turns them all off for that session.

A key principle: **your user policy is enforced only on the client.** The
host never runs your policy. It forwards the items that need a decision, and
`min` applies your allow, deny, and ignore rules, prompting you for anything
left undecided. Every surviving item keeps a record of which source contributed
it, so a session's contents can always be traced back to your loadout, your
project, or a specific package.

Environment values that carry your own environment (for example a variable your
loadout inherits from your shell) are the ones your policy gates, because they
move data from your host into the sandbox. Values a package or project hardcodes
as literals are a matter of that declaration, not of your policy, and pass
through without prompting.

## Session lifecycle

List the boxes of every project:

```console
$ min ls
```

`min ls` is the shortcut for `min box list --all`. It prints the
`min box list` table, the current project's boxes first. Each row gives a
box's name, type, entry and state, then its project and the project's
folder. A footer counts the boxes and names the CPU cores and memory they
share. `-o wide` puts each box's id first, adds its network, address,
parent, provider, host and last activity, and prints this machine's host rows first. `min host show <HOST>` gives a host's details.
`-o json` writes the boxes as one JSON array for scripts.

Rename a session:

```console
$ min box rename my-session backend-work
```

Remove a session when you are finished with it:

```console
$ min box rm --force my-session
```

`min box rm` removes one session by id or name. `--force` stops the session
first when it is still running.

Stop a host, which is the daemon that runs your sessions:

```console
$ min host list
$ min host stop <host>
```

`min host list` prints each local host with its provider and state. `min host stop <host>`
stops each running session on that host, and then stops its daemon. Pass
`--force` to force-stop each session and to stop the daemon without waiting
for a clean shutdown. Contrast this with `min box rm`, which
removes one session entirely and leaves the host running for the other sessions.
Because `min` auto-spawns a host on demand, the next `min` command after a
stop simply brings one back up.

You can inspect the network policy that a session runs under:

```console
$ min box show my-session --network
```

`min box show <box> --network` prints the ingress and egress rules in force,
defaults included, and the ports that the box published while it ran.

And list the loadouts available in your user config:

```console
$ min loadout list
```

## Sessions, sandboxes, and tasks

A session is not itself a sandbox: it is the managed, named environment the
host runs. But everything that runs *inside* a session runs in a
**sandbox**, the low-level isolation primitive built from Linux user and mount
namespaces. The first time you attach a shell, the host composes a sandbox.
Its root filesystem holds the packages your session needs, with each package's
files hardlinked into place. The host mounts the session's workspace (your
uploaded project files) into it and sets the composed environment variables.
Then it launches your shell there. Detaching leaves that sandbox running,
and a reattach joins it. The sandbox is how the session's isolation and
reproducibility are actually delivered.

**Tasks** run in sandboxes of their own. A task is a command your project
defines in its `minimal.toml`: a named, repeatable operation (a build step, a
test run, a linter) that executes in a freshly composed sandbox built from the
packages that task needs. If a needed package is not present, Minimal builds it
or fetches it from a remote cache first. By default a task takes no
loadouts, so your personal tooling does not reach it. A task entry that sets
`loadout_mode = "open"` takes your default loadouts. Running
`min task run <task>` is the non-interactive way to trigger a declared task. It
runs the task as a box of its own, with its own filesystem. Its network follows
the task's `network.mode` or the `--network` flag, and is `host_ip` by default.

In short, a **session** is the durable environment a host
runs. A **sandbox** is the isolated execution context composed from a package
closure, and a **task** is a declared command that runs in such a sandbox. Your
project config and loadouts decide what goes into all three.

## Old command names

`min` refuses each spelling below as an unknown command or flag, with exit
code 2, and runs nothing. The refusal names the command on the right. Use that
command in its place.

| Old spelling | Use |
|--------------|---------|
| `min session activate` | `min session start --detach`. `activate` did not attach, and `min session start` attaches unless you add `--detach` |
| `min session activate --attach` | `min session start` |
| `min session destroy <box>` | `min box rm --force <box>` |
| `min session exec <box>` | `min box exec <box> -- <command>` |
| `min session rename <box> <name>` | `min box rename <box> <name>` |
| `min session policy <box>` | `min box show <box> --network` |
| `min session hooks <box>` | `min box spec <box>` |
| `min session run` | `min task run <task>`, which runs a task in a box of its own |
| `min ls --raw` | `min ls -o json`, which writes the boxes as one JSON array |
| `min session list --raw` | `min session list --all -o json`, which writes the session boxes of every project as one JSON array |
| `min task run --path <dir>` | `min -C <dir> task run <task>` |
| `min stop` | `min host stop <host>`. `min host list` prints the host names |
| `min box start --new` | `min box start <entry>`, which makes a new box when Minimal derives the box name. For an entry that writes its name, add `--name <name>` |
| `min session start --new` | `min session start <entry>`, which makes a new box when Minimal derives the box name. For an entry that writes its name, add `--name <name>` |

`min` reads the provider name `local-minimald` as `local`. After such a
command ends, `min` prints a hint that names `local`. Release 0.9 removes
`local-minimald`, so use `--provider local`.

## See also

- [`min` command reference](../reference/cli-min.md) for every command and flag.
- [Loadouts](./loadouts.md) for writing and selecting reusable session
  contributions.
