---
description: Run Claude Code in a box, and change the box an agent runs in. Add tools, host files, environment variables and start hooks, run several agents at once, and see what an agent can reach.
---

# Run an agent

[Get started](../guide/getting-started.md) ends with a
[box](../guide/glossary.md#box) that has GitHub access. This page adds
Claude Code to that box and shows how to change the box for a project.

## Add Claude Code to the Get started box

Claude Code needs a Claude subscription token, which this page calls the
Claude token. Install [Claude Code](https://code.claude.com/docs/en/setup)
on the host, and run `claude setup-token` there to print the Claude token.
Store it under the name of its [service](../guide/glossary.md#service):

```shell
min secret set claude-code-oauth-token
```

The command asks for the Claude token at the terminal and does not show it.
[Secrets and services](./secrets-and-services.md) explains where `min`
keeps it.

Then change the `[sessions.default]` [entry](../guide/glossary.md#entry) in
`minimal.toml`. `min init` writes it, together with the `[upstream]` pin.
With no `minimal.toml`, run `min init` first, as
[Get started](../guide/getting-started.md#share-the-setup-with-your-team)
shows:

```toml
[sessions.default]
packages = ["base", "git", "gh", "claude"]
network = { mode = "own_ip", uses = ["github", "claude-code", "claude-code-oauth-token"] }
```

`packages` lists the tools in the box. A `[defaults.session]` table, when the
file has one, adds its packages to the list.
The `claude` package is Claude Code with the Minimal session plugin.

`uses` lists three services. `github` gives the box GitHub access through
your sign-in, as [GitHub access](./github-access.md) explains.
`claude-code` opens the hosts that Claude Code needs.
`claude-code-oauth-token` sets `CLAUDE_CODE_OAUTH_TOKEN` in the box to a
[sealed secret](../guide/glossary.md#sealed-secret) that stands for the
stored Claude token. The `uses` of the entry replaces the list that
`[defaults.network]` sets, so keep `github` in it. With `mode = "own_ip"`,
the box connects to the hosts of these three services and to nothing else.

`min session start` asks you to approve the Claude token for this project.
Choose `Yes, for every box in <project>`. It then creates the box and attaches your
terminal to it. Run `claude` at its prompt. Claude Code reads
`CLAUDE_CODE_OAUTH_TOKEN` to authenticate. An edit to `minimal.toml` applies
to the next box you start, not to a box that already runs.

## Add tools

Add a package name to `packages`, and every box started from the entry gets
that tool:

```toml
[sessions.default]
packages = ["base", "git", "gh", "claude", "ripgrep", "jq"]
```

To add a tool to a running box, run `min add` inside the box:

```shell
min add ripgrep
```

This installs the package in the box. It also records the package in the
box's copy of `minimal.toml`, and leaves the file on the host as it was. To
give new session boxes the tool, run this on the host:

```shell
min add --box ripgrep
```

`min add --box` writes the package to the `packages` list of
`[defaults.session]` in `minimal.toml`. It does not change a box that
already exists. To add the package to a running box, run `min add ripgrep`
inside that box.

[`add`](../reference/sandbox-operations.md#add) lists the flags of the command
inside the box.

## Bring in host files

Of the files on the host, a box gets only its copy of the project. A
[file patch](../guide/glossary.md#file-patch) copies one host file or
directory into the box. Each file patch names a `source` on the host and a
`dest` under the home directory of the box user:

```toml
[sessions.default]
packages = ["base", "git", "gh", "claude"]
patches = [
    { source = "~/.gitconfig", dest = "~/.gitconfig" },
]
```

A relative `source` resolves against the project directory. `min` refuses a
`source` that uses `..` to leave the project.

The agent, and every program it runs, can read a patched file. Do not patch
`~/.ssh`, a token file or any other file that holds a key. A credential
reaches a box through a [service](./secrets-and-services.md), and its value
never enters the box.

The copy of the project holds every file in the project directory except
directories named `target` or `node_modules`. `min` does not read
`.gitignore`, so a `.env` file or another secret in the project reaches the
box, and the agent can read it. Move such a file out of the project before
you start a box.

`min` checks each file patch against your
[user policy](../reference/user-policy.md) when it creates the box. When the
policy does not decide a file patch, `min` asks you to allow it or drop it.

## Set environment variables

A box starts with a clean environment. No variable of your host shell passes
through unless the entry names it:

```toml
[sessions.default.env_vars]
EDITOR = "nano"
AWS_PROFILE = { inherit = true }
AWS_REGION = { inherit = true, default = "us-east-1" }
```

- A string sets a fixed value.
- `{ inherit = true }` copies the value from your host environment. When
  the host does not set the variable, `min` refuses to start the box.
- A `default` beside `inherit` makes the variable optional. The box gets the
  default when the host does not set the variable.

When the host does not set an inherited variable that has no default, the
error ends with this cause:

```
cause: could not resolve pending var `AWS_PROFILE`: environment variable not found
```

A [loadout](../guide/glossary.md#loadout) treats the same case differently.
It drops the variable with a warning and starts the box.
[Where `{ inherit = true }` differs](../reference/minimal-dot-toml.md#inherit-divergence)
compares the two.

Every process in the box reads an inherited variable. Do not inherit an API
key or a token. Store it with `min secret set`, as
[Secrets and services](./secrets-and-services.md) shows.

## Start hooks

A lifecycle hook runs a script inside the box. `on_activate` runs when `min`
creates the box. This hook fetches the project's Rust dependencies:

```toml
[[sessions.default.lifecycle_hooks]]
on_activate = { type = "inline", value = "cargo fetch >/dev/null 2>&1 || true" }
```

A hook is code from the project, so it runs only when your
[user policy](../reference/user-policy.md#hooks--lifecycle-script-rules)
allows the project. When the policy does not decide, `min` asks you. When an
`on_activate` script fails, `min` does not start the box.

## Run several agents

Each `min session start` creates one box, and each box has a separate copy
of the project. Give every agent a box of its own, so that no agent edits the
files of another:

```shell
min session start --detach --name fix-login
min session start --detach --name update-deps
```

`--detach` creates the box and returns without attaching the terminal.
`--name` names the box. Attach to a box with `min session attach fix-login`,
and run the agent there. Press `ctrl-]` and then `d` to detach, and the
agent keeps running. `min dash` opens a full-screen list of your boxes with a
live view of each terminal.

The agent's edits stay in its box. To bring them to the host, have the agent
commit, then pull from the box on the host:

```shell
git pull min://fix-login
```

These steps need a project that has its own `.git` directory. A linked Git
worktree has a `.git` file that points to a path on the host. `min` leaves
that file out of the upload, so the box holds the files but no repository.
The agent cannot commit there, and `git pull` finds no commits.

[The git remote helper](../reference/cli-min.md#the-git-remote-helper-for-min)
describes fetch and push over `min://`.

## Run the agent as a task

A [task](./tasks.md) runs one command in a box of its own, with no terminal.
This task entry runs `claude -p` with a prompt that you give on the command
line:

```toml
[tasks.agent]
packages = ["base", "git", "claude"]
args.prompt = "string"
exec = "claude -p %{prompt}"
network = { uses = ["claude-code", "claude-code-oauth-token"] }
```

Run it on the host:

```shell
min task run agent --prompt "fix the failing test in src/lib.rs"
```

The box holds a copy of the project at `/workbench`, and Claude Code works
there. Claude Code writes its answer to the standard output of
`min task run`, and the command exits with the exit code of Claude Code. The
prompt reaches `claude` as one argument, whatever spaces or shell syntax it
holds. [`args`](../reference/tasks.md#args) describes task arguments.

The box stays when the task ends. `min task list` lists task boxes.
`min box show <box>` shows the box, and `min box rm <box>` removes it. With
`--detach`, `min task run` prints the box's id and returns at once. Then
`min task logs <box>` shows the output.

The task asks you to approve the Claude token as a session does. `min`
keeps a yes as a rule for the project, so the next run asks nothing. With no
terminal, or with `--no-input`, the task cannot ask. This task gets the
token from `network.uses`, so its box then starts without the token. The run
prints a note with the lines that approve it. A token that a task declares
in `secrets` is not left out: the run refuses with exit code 2.
[Approve a credential for a project](./secrets-and-services.md#approve-a-credential-for-a-project)
gives the rule to add.

Without a `mode` in its `network`, the task box uses `host_ip` and reaches
every host that the host reaches. Leave `own_ip` out of a task that uses the
Claude token. The token needs a host where Minimal runs in a VM, and on such
a host `min task run` refuses `own_ip`.
[`task run`](../reference/cli-min.md#task-run) lists the flags of the
command.

## Network rules of a box

`min box show --network <box>` prints the network rules the box runs under:

```shell
min box show --network fix-login
```

The output lists the box's [egress](../guide/glossary.md#egress) rules,
which cover outbound connections, and its ingress rules, which cover inbound
connections. A box in the `own_ip`
[network mode](../guide/glossary.md#network-mode) reaches only the hosts that
`network.egress` allows and the hosts of the services in `network.uses`.
[What the network allows](../concepts/supply-chain-and-sandboxing.md#what-the-network-allows)
explains the model.

## Other agents

The [Minimal Registry](../guide/glossary.md#minimal-registry) has packages for these agents:

| Agent | Package | Command | Minimal integration |
|---|---|---|---|
| Codex | `codex` | `codex` | Yes |
| OpenCode | `opencode` | `opencode` | Yes |
| Pi | `pi` | `pi` | Yes |
| Maki | `maki` | `maki` | Start text only |
| Qwen Code | `qwen` | `qwen` | No |
| Kilo Code | `kilo` | `kilo` | No |
| Kimi Code | `kimi` | `kimi` | No |
| Hermes Agent | `hermes-ai` | `hermes` | No |
| oh-my-pi | `omp` | `omp` | No |
| Cline | `cline` | `cline` | No |
| Letta Code | `letta-code` | `letta` | No |

Each package but `letta-code` is a bundle, as `claude` is. It holds the
agent and, where the table says so, the Minimal integration. The integration
tells the agent at the start of a run that it is in a box and how to install
a tool with `min`. When a command is not found, it tells the agent how to get
the command. Maki has no hooks, so it gets the text at the start of a run and
nothing after a failed command. When you start Maki with
`--append-system-prompt`, it gets your text and not the Minimal text. An
agent with no integration runs in a box as it runs on the host.

Add the package to `packages` as you add any tool. A project whose
`locked_commit` is older than these packages does not have them, or has an
older agent without the integration. Run
[`min update`](../reference/cli-min.md#init-add-update) first.

For an agent that uses an Anthropic API key, store the key with
`min secret set anthropic-api-key` and add `anthropic-api-key` to
`network.uses`. The [Service Library](../guide/glossary.md#service-library)
has no service for the other model providers. Store their API key with
`min secret set` and declare it in the entry, as
[Use a secret for a host outside the library](./secrets-and-services.md#use-a-secret-for-a-host-outside-the-library)
shows.
