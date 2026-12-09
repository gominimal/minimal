---
description: Define a task in minimal.toml and run it with min task run. Add packages, variables, services and file exports, and read the logs of a task run.
---

# Tasks

A [task](../guide/glossary.md#task) is a command that `minimal.toml`
declares. `min task run` runs it in a [box](../guide/glossary.md#box) of its
own, on Linux and macOS. The box holds a copy of the project and the packages
the task names. Use a task for a build, a test run, a linter or a deploy. For
interactive work, start a session, as [Run an agent](./run-an-agent.md)
shows.

## Define a task

A task is a `[tasks.<name>]` table in the project's `minimal.toml`:

```toml
[tasks.lint]
packages = ["python", "ruff"]
exec = "ruff check ."

[tasks.greet]
bash = "echo Hello from $(uname -s) && date"
```

`exec` runs one command with no shell. `bash` runs a bash script, so use it
for a pipe or a `$(...)`. `echo` prints a fixed string, such as a pointer to
the docs. A task sets exactly one of `exec`, `bash` and `echo`, so a task
with only `echo` is valid. `packages` lists the tools the task gets.
The [task reference](../reference/tasks.md) describes each action.

## Run a task

Run a task by its name from the project directory:

```shell
min task run lint
```

`min` creates a box, uploads the project to `/workbench` in it and runs the
command there. The output of the task goes to your terminal. `min task run`
exits with the exit code of the task.

The task works on its own copy of the project. A file that it writes stays
in the box unless the task [exports it](#import-and-export-files).

A name that `minimal.toml` does not declare fails with exit code 4, and the
error lists the declared tasks.

## Add packages to a task

Write the package names in the task's `packages` list, or let `min add`
write them:

```shell
min add --task lint ruff
```

The command adds `ruff` to the `packages` list of `[tasks.lint]`. It does
not create a task. When `minimal.toml` has no `[tasks.lint]` table, the
command fails.

When the project declares a [stack](../guide/glossary.md#stack), every task
also gets the packages of the stack.
[Build packages](./build-packages.md) covers build and test tasks.

## Set environment variables

A task starts with a clean environment. Set each variable in the task's
`env_vars`:

```toml
[tasks.deploy]
packages = ["railway"]
exec = "railway up"
env_vars.RAILS_ENV = "production"
env_vars.AWS_PROFILE = { inherit = true }
```

A string sets a fixed value. `{ inherit = true }` copies the value from the
shell that runs `min task run`. When that shell does not set the variable,
`min` refuses the run before it creates the box. This applies to a task that
builds an environment. A declared `echo` task does not build one, so an unset
variable does not refuse it. There is one more exception.
When the `ignore` rule of your user policy matches the name, `min` drops
the variable without looking up its value, and the task runs without it.

`min` checks the name of each variable against the `[vars]` section of your
[user policy](../reference/user-policy.md) before it reads a value. When
the policy does not decide a name, `min` asks you at the terminal. Without a
terminal it stops and prints the rule to add.

Every command the task runs can read an inherited variable. Do not inherit
an API key or a token. Give the task the credential through a service in
`network.uses` or a `[secrets]` entry, as the next section explains.

## Use a service in a task

`network.uses` names [services](../guide/glossary.md#service). The
`egress` table lists the hosts that the task may reach, and `uses` adds the
hosts of each service that it names. A task with no `mode` and no `egress`
shares the network of its host and already reaches every host, so the
hosts of a service change nothing for it.

Name the service beside the `egress` table:

```toml
[tasks.api-check]
packages = ["curl", "ca-certificates"]
exec = "curl -sI https://api.anthropic.com"
network = { egress = { allow_dns_hosts = ["example.com"] }, uses = ["claude-code"] }
```

This task may reach `example.com` and the hosts of `claude-code`, which
are `api.anthropic.com` and `platform.claude.com`. `claude-code` holds no
secret.

A task with no `mode` runs in `host_ip` mode. On a VM-backed host, the VM
host enforces the egress rules of all running `host_ip` boxes together, so
the task can also reach a host that another running `host_ip` box allows.
On Linux without KVM, a `host_ip` box gets no egress rule except deny-all.
With the host classifier that `min finalize-install` installs, Minimal
refuses to create a `host_ip` box whose rules list hosts, subnets or
protocols. Without it, the task runs without its egress rules and can reach
hosts that the list does not name.
[What the network allows](../concepts/supply-chain-and-sandboxing.md#what-the-network-allows)
explains the network modes.

A service that holds a secret gives its credential to the task's box, as it
does to the box that `min session start` creates. A `[secrets]` entry in the task gives one too. At a
terminal, `min task run` asks you to approve the credential for the project
before it creates the box, as `min session start` does. A task's box ends
with its run, so `min` keeps a yes as a rule in your `user_policy.toml`.
Later runs of the project then ask nothing.
[Approve a credential for a project](./secrets-and-services.md#approve-a-credential-for-a-project)
explains the question.

A run with no terminal, or with `--no-input`, cannot ask. Until a rule
decides the credential, such a run starts the box without a credential that
only `network.uses` or a loadout gives. It prints a note that names the lines
to add. A credential that the task declares in `secrets` refuses such a run
with exit code 2.

The secret of the `github` service is your GitHub sign-in. A task holds a
grant for it from `uses = ["github"]` or from a `[secrets]` table. Where a
Box Egress Proxy serves boxes and you ran `min auth login` before you created
the box, the box gets the grant, such as `GH_TOKEN`. The variable holds a
sealed value, not your token. Without a sign-in, `uses = ["github"]` adds the
service's hosts and no grant. A grant in a `[secrets]` table then refuses the
run with exit code 3. Where no Box Egress Proxy serves boxes,
`uses = ["github"]` also adds only the hosts. A grant in a `[secrets]` table
there refuses the run, and `min task run` creates no box. On Linux without
KVM the refusal says the host has no box DNS resolver and exits with code 3.
On a VM-backed host with no proxy it exits with code 5.
[GitHub access](./github-access.md) explains the sign-in.

A task's `network` can set `mode`, the
[network mode](../guide/glossary.md#network-mode) of the box. Set
`mode = "none"` for a task that needs no network. A VM-backed host is
macOS, or Linux where `/dev/kvm` opens for your user. On a VM-backed host,
`min` refuses a task whose `mode` is `own_ip`. So check the `mode` before
you copy the `network` line of a session [entry](../guide/glossary.md#entry)
into a task. Without a `mode` key, the task shares the network of its host.

## Import and export files

`min task run` uploads the project directory to the box. The upload
leaves out every directory named `target` or `node_modules`, at any depth,
so a task cannot read a file below one. Put an input file in the project,
outside those directories, before you run the task.

A task table also has a `patches` key, which maps a file or a directory into
the box. In `min task run` it copies no file from the host. A `~/` path
in that key names the home directory of the box, not your home directory on
the host. The [tasks reference](../reference/tasks.md) describes the key.

To bring a result back, declare it in `file_exports`:

```toml
[tasks.hello]
bash = "echo hello > hello.txt"

[[tasks.hello.file_exports]]
path = "hello.txt"
```

When the task ends, `min task run` copies `/workbench/hello.txt` from the
box to `hello.txt` in the project directory. A path can name a directory,
and `min` then copies every file below it. `min` deletes no file in the
project. An export replaces the file at the same path in the project, so it
overwrites any edit that you make to that file on the host while the task
runs.

- The path is relative to the project directory. An absolute path, a path
  with `..` or a path inside a `.git` directory fails with exit code 3, and
  `min` creates no box.
- When the box holds no file at the path, `min` skips that export and
  prints one line on stderr. If the task exited with 0, the command then
  exits with 125.
- `min task run --detach` copies nothing. Run `min box wait <box>` to wait
  for the box and copy its exports. Run it in the project that created the
  box, or in a folder inside that project. Anywhere else, it copies
  nothing.

## See task runs and read logs

The box of a task stays after the task ends, with its output and its files.
`min task list` lists the task boxes of the project:

```shell
min task list
```

The command lists boxes, not the tasks that `minimal.toml` declares. Each
row shows the id, the name and the state of one box. A task that ended
shows its exit code, such as `exited (exit 3)`. `min` names the box
`<project>-<task>`, and adds `-<n>` when a box already has that name.
`--name <name>` on `min task run` sets another name.

Read the output of a box, stop it or remove it by its name or id:

```shell
min task logs <box>
min task stop <box>
min task rm <box>
```

`min task logs -f <box>` keeps showing new output. `min task rm` removes a
box that ended, and `--force` also removes a running box. `min box prune`
removes every stopped or exited box on this machine, from every project.
Without a terminal, pass `--yes` to remove them or `--dry-run` to list them.

The [tasks reference](../reference/tasks.md) gives every key of a task
table, with task arguments and network modes.
[`task run`](../reference/cli-min.md#task-run) lists the flags of the
command.
