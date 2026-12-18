---
title: Tasks
description: "Full task schema reference: packages, exec, bash and echo actions, state_key, env_vars, attachments, args, and the network a task gets."
---

# Tasks

A task is a command that a [`minimal.toml`](./minimal-dot-toml.md) file
declares, with the packages and environment that it runs in.
[`min task run <task>`](./cli-min.md#task-run) runs it in a box of its own.
[`mip run <task>`](./cli-mip.md#run) runs it in a sandbox on the host.

## Tasks schema

A task is a `[tasks.<task-name>]` table in `minimal.toml`. That table is a
shorter way to write a [`[boxes.<name>]` entry](./minimal-dot-toml.md#entries)
with `type = "task"`. A task can also set the entry settings, such as
[`timeout`](./minimal-dot-toml.md#timeout).

### `packages` - Packages the task's box installs

_Optional_

`packages` lists the [packages](../concepts/supply-chain-and-sandboxing.md#packages) that `min`
installs in the task's box, beside the packages of the stack.

```toml
[tasks.my-task]
packages = ["python"] # Additionally install python
```

### `exec` or `bash` - What the task should do

`exec` is the command that the task runs. Write it as one string:

```toml
[tasks.my-task]
exec = "pnpm build"
```

or as a program and its list of arguments:

```toml
[tasks.my-task]
exec = ["pnpm", "build"]
```

When `exec` names a command without an absolute path or a `./` prefix, `min`
runs `/bin/<command>` inside the sandbox. In the examples above, `pnpm` runs
as `/bin/pnpm`.

`bash` is a bash command that the task runs.

```toml
[tasks.my-task]
bash = "echo \"hello\" > hello.txt"
```

A third action, `echo`, prints a fixed string, such as a pointer or a
reminder. `min task run`, `min run` inside a box and `mip run` run it as
`/bin/echo`. The command runs with the task's packages, as any other task
does. Under `min task run` it is the first process of the task's box. Only
`min run` inside a `mip run` sandbox prints the string without a sandbox or
packages. It does this only for a task that `minimal.toml` declares, not for
a task that a stack provides.

```toml
[tasks.docs]
echo = "Docs live at https://docs.minimal.dev"
```

Each task sets exactly one action. If a task sets two, such as `exec` and
`bash`, the file fails to load with an error that names the task and both keys.

A task that sets `cmdcmd` fails to load. `min task run` then exits with code 3
before it creates a box, and the error says to set the task's command in
`exec` or `bash`.

A command reads the task's [args](#args) with Nickel's string interpolation
[syntax](https://nickel-lang.org/user-manual/syntax/#strings):

```toml
[tasks.greet]
args.name = "string"
bash = "echo \"Hello %{name}!\""
```

Minimal evaluates every command string as a Nickel string, whether or not the
task defines any args, so `%{` is significant even in a command that references no
argument. A shell format specifier that holds `%{`, such as curl's
`-w "%{http_code}"`, is otherwise read as interpolation of an undefined
variable and fails with `nickel eval failed for string`. To pass a literal `%{`
through, escape it as `%{"%"}{`:

```toml
# Fails: `%{http_code}` is read as interpolation of an undefined `http_code`.
[tasks.probe-broken]
exec = 'curl -s -o /dev/null -w "%{http_code}" https://example.com'

# Works: `%{"%"}{` yields a literal `%{`.
[tasks.probe]
exec = 'curl -s -o /dev/null -w "%{"%"}{http_code}" https://example.com'
```

Argument values are data. What reaches the program depends on the action.

Minimal splits an `exec` string into words before it fills in any value, and
no shell runs the result. Each string value lands inside the one word that
holds its reference. This holds whatever spaces, quotes, or shell syntax the
value contains. It also holds whether the reference is bare, in single quotes,
or in double quotes:

```toml
[tasks.deploy]
args.environment = "string"
exec = "runner --environment=%{environment} apply"
```

Passing `--environment "stage; rm -rf /"` runs `runner` with the two
arguments `--environment=stage; rm -rf /` and `apply`.

Minimal never pastes a string value into a `bash` script. Instead, it sets
each argument `name` in the script's environment as `MIN_ARG_<NAME>`. In that
variable name, the argument name is in upper case, and `_` replaces every
character other than a letter or digit. A reference `%{name}` to a string
argument becomes `${MIN_ARG_NAME}` in the script. The shell expands it as a
variable and never runs the value. Quote it as you quote any shell variable:

```toml
[tasks.greet]
args.name = "string"
bash = "echo \"Hello %{name}!\""  # same as: echo "Hello $MIN_ARG_NAME!"
```

- Inside double quotes, the value arrives whole.
- Outside quotes, the shell splits the value into words and expands
  wildcards in it, as it does for any unquoted variable.
- Inside single quotes, the shell prints the reference itself, such as
  `${MIN_ARG_NAME}`, not the value.

An array argument `files` sets `MIN_ARG_FILES_COUNT` to its length and
`MIN_ARG_FILES_0`, `MIN_ARG_FILES_1`, and so on to its elements. Argument
names that map to the same variable, such as `a-b` and `a_b`, are an error.

Number and boolean arguments keep their real values in `%{...}` expressions,
such as `%{std.string.from_number count}`. Minimal does not replace them with
a variable reference. Enum arguments keep their real values too, because
an enum value is always one of the values the task lists. So
`%{if profile == "release" then "--release" else ""}` takes the branch the
value selects, in `exec` and in `bash`.

Inside a `%{...}` expression, a string argument in an `exec` string or a
`bash` script is an opaque placeholder. You can place it or join it with other
text. An expression that compares or parses it does not see the value the
caller passed.

`echo` and list-form `exec` actions take each value as it is. Neither one
runs a shell.


### `description` - Describe the task

_Optional_

`description` is a free-text description of the task, shown alongside the task
name in [`mip status`](./cli-mip.md).

```toml
[tasks.my-task]
description = "Run the dev server with hot reload"
```


### `state_key` - Persist state between invocations {#state_key}

_Optional_

`state_key` controls caching of build artifacts and files between runs.

```toml
[tasks.my-task]
state_key = "dev" # Cache build artifacts under 'dev'
```

A state key is one directory name, such as `dev`. A key of `.` or `..`, or
a key that holds a `/`, fails the load with exit code 3.

A task with no `state_key` of its own takes the key of
[`[defaults.task]`](./minimal-dot-toml.md#defaults), and otherwise the
project's key under [`[defaults]`](./minimal-dot-toml.md#defaults).
`min init` writes `state_key = "dev"` under `[defaults]`, so every box of a
new project names `dev`. Set `state_key = ""` on a task to give it a `/state`
of its own.

Under `min task run`, the key backs `/state` for the task's box, and the
state outlives the box. A box with no key gets its own `/state`, which
`min task rm` removes with the box.

Every box of the project that names the same key shares that one `/state`,
sessions included, while the boxes run concurrently. The state
directories of the box's packages are in it too. Each of those boxes can read
and write it, and no box is its only writer. So one box can change what
another box reads from `/state`.

`min task run`, and `min run` inside a box, run the task in the box layout.
The working directory is the project tree at `/workbench`, and `$HOME` is the
box's home at `/home`. There, `state_key` backs only `XDG_CACHE_HOME`
(`/state/cache`). `XDG_CONFIG_HOME`, `XDG_DATA_HOME` and `XDG_STATE_HOME`
point into the box's home: `/home/.config`, `/home/.local/share` and
`/home/.local/state`. `PATH` adds `/home/.local/bin`. The locale is
`LANG=en_US.UTF-8` with no `LC_ALL`, as in an interactive box. `mip run` keeps
the host working directory, the `/state`-backed `XDG_*` directories and
`LANG`/`LC_ALL=en_US.utf8`.


### `env_vars` - Environment variables to set {#env_vars}

_Optional_

`env_vars` sets environment variables in the tasks' runtime environment. Variables
set here take precedence over any inherited from the stack.

`env_vars` is the key that sets a task's variables. `min` reads a task's older
`vars` key as its `env_vars`, and prints a hint that names the task's table
and the change. See [Legacy tables](./minimal-dot-toml.md#legacy). A name
holds only ASCII letters, digits and `_`, and does not start with a digit.

A task sets `env_vars` in its own table. For `min task run`, the task's box
also takes the `env_vars` of `[defaults]`, of `[defaults.<type>]` and of the
`defaults` of its type, by name, and the task's own value wins:

```toml
[tasks.my-task]
env_vars.CC = "gcc"
env_vars.AWS_PROJECT = "zest"
```

Environment variables can also inherit their value from the parent process. To do this,
declare the variable with the value `{ inherit = true }`:

```toml
[tasks.my-task]
env_vars.TOKEN = { inherit = true }
```

The parent process is the shell that you run `min task run` in. `min task
run` reads the value on your machine when you invoke the task. It carries the
value to the task's box. `[defaults.session.env_vars]` resolves in the same
way when a session starts. So you only have to export the variable in your shell. The
daemon's own environment never gives a value.

A variable declared `inherit` but not set in that shell is an error.
`min task run` reports it before it creates the task's box. If your policy
ignores the name, the run drops the variable and does not look it up
([below](#policy)):

```console
$ min task run deploy
error: task 'deploy' declares `env_vars.TOKEN = { inherit = true }`, but TOKEN
is not set in this shell; export it before running the task
```

This applies to `min task run`. It reads the task's declaration from the
project's `minimal.toml` on your machine. A `minimal.toml` on your machine
that does not parse refuses the run before the task's box is created.

`min task run` also reads the `env_vars` of `[defaults]`, of
`[defaults.<type>]` and of the `defaults` of its type, as a session start
reads those of its entry. It resolves them when it creates the task's
box. An `inherit` variable of one of those tables that your shell does not
set refuses the run, and the error names the variable. A variable of one of
those tables passes through your [policy](#policy) too. Put a variable
meant only for session boxes in `[defaults.session]`.

`min run <task>`, from inside a box, takes each `inherit` value from the
shell in the box that runs the command. The daemon's environment never
gives a value. A declared variable that this shell does not set refuses
the run.

### Environment variables and your policy {#policy}

Resolving on the client means reading *your* shell. A project's
`minimal.toml` naming `env_vars.AWS_SECRET_ACCESS_KEY = { inherit = true }` is
that project asking for your credential. So `min` checks every name a task
declares, inherited or literal, against the `[vars]` section of your
`user_policy.toml` before it reads the value:

- When a name matches `deny`, the run fails, and the error names the rule's
  file.
- When a name matches `ignore`, `min` drops it and the task runs without it.
  `min` removes the name from the task's declarations, so this holds for a
  literal value as much as an inherited one. An ignored variable does not
  have to be set.
- When a name matches `allow`, `min` carries it to the box.
- `min` carries no other name. At a terminal, `min` asks you once per name,
  and you can record the answer as a rule. Without a terminal, or with
  `--no-input`, the run stops and prints the rules to add.

`[defaults.session.env_vars]` passes through the same gate, with the same
order: `deny`, then `ignore`, then `allow`. A name must match `allow` so that
a project that you did not read cannot name a variable and get its value.

An `echo` task skips this gate on your machine. `min task run` reads none
of its `env_vars` from your shell, so it never prompts for one. For an
`echo` task that `minimal.toml` declares, neither `min task run` nor a
box's `min run` reads its `env_vars`, so an `inherit` variable that is not
set does not refuse the run. `mip run` still resolves the `env_vars` of the
task before it runs `/bin/echo`, so an `inherit` variable that is not set
refuses that run.

```toml
# user_policy.toml
[vars]
allow = ["ZZ_TASK_*", "RUST_*"]
deny  = ["AWS_*"]
```

A denied name:

```console
$ min task run deploy
error: task 'deploy' declares `env_vars.AWS_SECRET_ACCESS_KEY`, but
AWS_SECRET_ACCESS_KEY is denied by `[vars] deny` in
~/.config/minimal/user_policy.toml; remove the declaration, or the deny rule
if this task should see it
```

An unlisted name in CI, where there is no one to ask:

```console
$ min task run deploy
error: task 'deploy' declares 1 environment variable that your policy does not
allow, and stdin/stderr is not a terminal.

Add the following to ~/.config/minimal/user_policy.toml:

[vars]
allow = ["DEPLOY_TARGET"]

Then re-run this command.
```

### `interactive` - TUI apps and shells

A task cannot be interactive. A task that sets `interactive = true` fails
the load with exit code 3, and the error names the task. Declare a shell or a
TUI app as a [`[sessions.<name>]` entry](./minimal-dot-toml.md#entries)
instead, and start it with `min box start <name>`.


### `attachments` - Map in files/directories from the system

_Optional. `attachments` is the key. `attachment`, `patches` and `patch` are older names of it, and each still parses. A table that sets two of these names is refused._

`attachments` maps files and directories into the task's box.

```toml
[tasks.my-task]
attachments.dir."~/.claude" = "read-write"
attachments.file."~/.claude.json" = "read-write"
```

`attachments` has two optional tables, `dir` and `file`. Each one maps a path to its mode. The mode is
`"read-only"` or `"ro"` for a read-only mapping, or `"read-write"` or `"rw"` for a writable
mapping.

If a mapped file or directory does not exist on the host, a read-write mapping creates an empty
file or directory. A read-only mapping never creates its source: the path must already exist, and a
missing read-only source is an error naming the task and the attachment declaration.

A mapped path is absolute or starts with `~/`. `min` expands the `~` to the user's home
directory. An absolute path names a path on your machine, and your policy decides it (see below).

`mip run <task>` checks each entry against the `[patches]` section of your
[user policy](./user-policy.md) before it builds the sandbox, and so does a `min run <task>` from
inside that sandbox. A denied entry, or a directory that holds a path a `deny` rule names, refuses the run
with `policy denied`. An ignored entry is left out, with a warning. An entry that no rule allows
refuses the run and prints the `[patches] allow` snippet that would approve it, since `mip` does not
prompt.

For a task the daemon runs, a `~/` path expands to the box's home. `min task run <task>` and
`min box run <task>` on your machine judge each entry that is not under `~/` against the
`[patches]` section of your [user policy](./user-policy.md) before they create a box. An entry
that an `allow` rule matches, or that you approve at the prompt on a terminal, is mounted by a
native daemon at the path it names, read-only or read-write as the entry says. It is a live mount,
not a copy: a task with a read-write entry can change or delete what is there. An entry that an
`ignore` rule matches is left out, with a warning. The run is refused with exit 3, and no box is
created, for an entry that a `deny` rule matches, one that no rule decides when there is no
terminal to ask on, one you do not approve, and one that is neither under `~/` nor an absolute
path. A file entry cannot name a directory: declare it under `attachments.dir`. An entry inside a
read-write directory entry of the same task that your policy does not ignore, or at its path, is
refused before you are asked: drop the inner entry, or make the outer one read-only.

A box in a VM cannot mount a path of your machine. Where the box would run in a VM, the run is
refused with exit 3, before any box is created, for each such entry that your policy does not
ignore. On macOS every box runs in a VM. On Linux, `min --provider local task run <task>` runs
the task on the native daemon instead.

The daemon reads the task from the box's copy of `minimal.toml`, which anything in the box can
edit. When the box starts the task's command, it mounts an entry outside `~/` only as the run
approved it when it created the box. An entry that was not approved, or that the box's copy now
declares with another setting, refuses the task with exit 3. Its message names the task and the
entry, and the daemon mounts none of that task's attachments. The box stays, stopped:
`min box rm <box>` removes it. Start a new run from your machine instead. `min task run` and
`min run` inside a box attach only paths under `~/`: the daemon holds no copy of your policy, so
it refuses any other entry with exit 3.
A [loadout](./loadouts.md) copies host files in when the box starts, and your `[patches]` policy
judges them then. The box gets a copy, not a live mount, so a loadout does not stand in for a
socket, a read-write host directory or a file that changes later.

Inside a box, the in-sandbox `min run <task>` helper can run a task from a nested task
sandbox. Such a task cannot declare attachments, because `~/` there names another home than the
box's. Its refusal suggests `min task run <task>` only when every entry is under `~/`. A
`min run <task>` from the command of a task that `min task run` started attaches only paths under
`~/`, as above.

The daemon mounts a `~/` mapping inside the box's home or the project tree at the matching path
under `/home` or `/workbench`. It mounts the mapping on top of the box's read-write mounts, so a
read-only mapping stays read-only.

### `inherit_cwd` - Use parent working directory instead of repository root

_Optional, Default `false`_

`inherit_cwd = true` starts the task in the current working directory, not at the repository
root.

```toml
[tasks.my-task]
inherit_cwd = true
```

Under `min task run`, the task starts at the matching path under `/workbench`: run from
`sub/inner`, it starts at `/workbench/sub/inner`. If that directory is not in the uploaded tree, the
task starts at `/workbench` and prints a one-line notice on stderr.

### `args` - Pass arguments to tasks {#args}

_Optional_

`args` declares named arguments and their types. The task's command reads an argument as
`%{name}`.

```toml
[tasks.greeter]
args.name = "string"
args.greeting = "string"
exec = "echo %{greeting} %{name}"
```

An argument without a default is required. In the example above, `greeter` fails without its two
arguments:

```shell
$> mip run greeter
error: the following required arguments were not provided:
  --name <name>
  --greeting <greeting>

Usage: mip run greeter --name <name> --greeting <greeting>
```

`min task run` takes the same flags after the task name:

```shell
$> min task run greeter --name Alice --greeting hi
```

`min task run` reads its own options (such as `--detach` and `--help`) before the
task's. To pass a task argument with one of those names, put it after `--`, as
in `min task run deploy -- --detach prod`. The project directory is the global
`-C <dir>` option, as in `min -C ../app task run deploy`, not a positional
argument.

Each argument's datatype may be:

- a scalar: `"string"`, `"number"`, or `"boolean"` (alias `"bool"`);
- an array of a scalar type: `"Array string"`, `"Array number"`, `"Array boolean"`;
- an enum of permitted values, written either as the string `"[a, b]"` or as a
  TOML array `["a", "b"]`.

An array argument takes one value per flag. Give the flag once for each
element: `--file a.txt --file b.txt`.

You can also declare an argument as a table, not a bare type string. The table
has a `type` field. Its optional `help` field describes the argument, and its
optional `default` field makes the argument optional:

```toml
[tasks.greeter]
args.name = { type = "string", help = "who to greet", default = "world" }
exec = "echo Hello %{name}"
```

Write `default` as a TOML string for every type, such as `default = "3"`
for a number. The file fails to load when the default is not a value of
the argument's type.

## Networking {#networking}

Where the task runs sets its network mode:

- `min task run` runs the task in a box of its own. The box takes the mode
  from [`--network`](./cli-min.md#task-run), else from the task's
  `network.mode`, else `host_ip`. The command also takes `--ingress` and
  the egress flags.
- `min run <task>` inside a box runs the task beside that box. The task takes
  that box's mode.

```toml
[tasks.offline-check]
exec = ["cargo", "test", "--offline"]
network.mode = "none"
```

A task box asks for the credentials of the services in its `network.uses`, as
any box does. This includes `uses = ["github"]`, which `min init` writes
under `[defaults.network]` when the project's `origin` remote is on
github.com. At a terminal, `min task run` asks whether to give the box such
a credential. A task's box has no terminal, and each run starts a new box,
so min keeps a yes as a rule in your `user_policy.toml`. "Yes, for every box in
<project>" does the same for a session.
After a yes, later runs of the project ask nothing, with or without a
terminal. A plain no is not kept, so the next run asks again. A run with no
terminal, or with `--no-input`, cannot ask. When the credential rules give
`ask`, or no rule or `action_for_unspecified` speaks for the credential, such
a run leaves out a credential that only `network.uses` or a loadout gives. The box starts without it and keeps the service's hosts.
The run prints a note that names the lines that approve the credential for
the project. A credential that a `secrets` table of the project file
declares refuses such a run with exit 2. A rule or an `action_for_unspecified`
that denies a credential refuses the run with exit 5. When only a selected
loadout names the `github` service, a deny of your GitHub sign-in leaves the
token out instead, and the box starts without it.

`host_ip` (the default) shares the host's network namespace. The task
reaches everything the host reaches. This includes the host-side hostname
proxy, the port clients point `HTTP(S)_PROXY` at. `min ls` prints the port
in use. On a native Linux host the proxy listens on `127.0.0.1:7654` by
default, and picks a free port when 7654 is busy. On a native host only,
[`minimald run --hostname-proxy-port`](./cli-minimald.md#run) pins it.

On a host where Minimal runs in a VM (macOS), the task shares the VM's
network, not your computer's. `127.0.0.1` inside the task is the VM's
loopback. A service listening on your computer's loopback is not reachable
at that address. The VM helper assigns the proxy port there, so read it from
`min ls` rather than assuming 7654.

`own_ip` gives the task its own address on the host's switch, in its own
network namespace. `127.0.0.1` inside the task is the task's own loopback,
so a connection to it does not reach the hostname proxy on the host.
Outbound traffic goes through the switch, so a task that fetches from the
network does not need the proxy. A task that runs inside an `own_ip` box
follows the box's egress policy. When the box cannot reach a destination,
the task cannot reach it either. The task gets none of the box's ingress.

Every macOS host is a VM-backed host. On such a host, `min task run`
refuses `own_ip` for a task whose box has no written name. Give the box a
name with `--name <name>`, or set the task's `[box] name`. A task that runs
inside an `own_ip` box there takes one of the task addresses that the VM
host keeps for that box.

`none` gives the task no network. Every connection to a destination outside
the task fails. When a task needs the network, set a mode that has one in
the task's `network.mode`, or pass one to `min task run --network`. A task
that `min run` starts inside a box takes that box's mode.
