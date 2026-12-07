---
description: Change the box an agent runs in. Add tools, host files, environment variables and start hooks, run several agents at once, and see what an agent can reach.
---

# Run an agent

[Get started](../guide/getting-started.md) ends with Claude Code running in a
[box](../guide/glossary.md#box). This page starts from that box and shows how
to change it for a project.

## Start from the Get started box

The project's `minimal.toml` has one session
[entry](../guide/glossary.md#entry) with two keys:

```toml
[sessions.default]
packages = ["base", "git", "gh", "claude"]
network = { mode = "own_ip", uses = ["github", "claude-code", "claude-code-oauth-token"] }
```

`packages` lists the tools in the box. `network` sets what the box reaches.
[GitHub access](./github-access.md) explains the `github` service, and
[Secrets and services](./secrets-and-services.md) explains the other two.

`min session start` creates the box and attaches your terminal to it. Run
`claude` at its prompt. An edit to `minimal.toml` applies to the next box you
start, not to a box that already runs.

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

This installs the package in the box and records it in the box's copy of
`minimal.toml`. The file on the host does not change. To give later boxes
the tool, run this on the host:

```shell
min add --session ripgrep
```

[`add`](../reference/sandbox-operations.md#add) lists the flags of the command
inside the box.

## Bring in host files

A box holds a copy of the project and no other file from the host. A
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
reaches a box through a [service](./secrets-and-services.md), and the box
then holds no copy of it.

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

## Run setup when the box starts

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

Each `min session start` creates one box, and each box holds its own copy of
the project. Give every agent a box of its own, so that no agent edits the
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

These steps need a project that has its own `.git` directory. When the project is a linked Git worktree has a `.git` file that points to a
path on the host. `min` leaves that file out of the upload, so the box holds
the files but no repository. The agent cannot commit there, and
`git pull` finds no commits.

[The git remote helper](../reference/cli-min.md#git-push-min---the-git-remote-helper)
describes fetch and push over `min://`.

## See what the agent can reach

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

The [Minimal Registry](../guide/glossary.md#minimal-registry) has packages for three more agents:

| Agent | Package |
|---|---|
| Codex | `codex` |
| OpenCode | `opencode` |
| Pi | `pi` |

Add the package to `packages` as you add any tool. The
[Service Library](../guide/glossary.md#service-library) has no service for
the model providers of these agents, so `network.uses` cannot name them.
Store the model provider's API key with `min secret set` and declare it in
the entry, as
[Use a secret for a host outside the library](./secrets-and-services.md#use-a-secret-for-a-host-outside-the-library)
shows.
