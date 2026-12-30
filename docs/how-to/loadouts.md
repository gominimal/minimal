---
description: Add your own tools, variables, file attachments, hooks and network access to a box with a loadout. Create one, apply it, make it a default and approve the variables and file attachments that a project asks for.
---

# Loadouts

A [loadout](../guide/glossary.md#loadout) is a file of your own under
`~/.config/minimal/loadouts`. It adds your editor, your variables, your
dotfiles and your hooks to a [box](../guide/glossary.md#box).

## How a loadout differs from project settings

The project's `[sessions.default]` table is in the repository, and every
contributor gets what it lists. [Run an agent](./run-an-agent.md) shows how
to change it. A loadout stays on the host, and it changes only the boxes
that you start.

`min` adds a loadout to what the project lists. A loadout replaces no
project value.
[How a box is put together](../concepts/domain-model.md#how-a-box-is-put-together)
gives the order in which `min` combines loadouts with the project, and the
rule for a variable that both set.

## Create a loadout

Create the directory, then write one TOML file in it. The name of the file
is the name of the loadout, so `dev.toml` defines the loadout `dev`.

The examples on this page use `~/.config`. When `XDG_CONFIG_HOME` holds an
absolute path, `min` reads `$XDG_CONFIG_HOME/minimal` in its place, so use
that directory instead.

```shell
mkdir -p ~/.config/minimal/loadouts
```

```toml
# ~/.config/minimal/loadouts/dev.toml
description = "helix and zellij with my dotfiles"
packages = ["helix", "zellij"]

attachments = [
    { dest = ".config/helix/config.toml", source = "~/dotfiles/helix/config.toml" },
    { dest = ".config/zellij/", source = "~/dotfiles/zellij/**/*.kdl" },
]

[env_vars]
EDITOR = "hx"
COLORTERM = { inherit = true }

[[lifecycle_hooks]]
on_activate = { type = "inline", value = "hx --grammar fetch >/dev/null 2>&1 || true" }
```

The example uses four kinds of settings:

- `packages` lists tools that the box gets beside the project's packages.
- `attachments` copies files from the host into the box. `source` is a
  path or a glob on the host, and `dest` is a path under the home directory
  of the box user. `min` skips a `source` that does not exist.
- `[env_vars]` sets variables. `{ inherit = true }` copies the value from
  your host environment. When the host does not set the variable, `min`
  drops it with a warning and starts the box.
- `[[lifecycle_hooks]]` runs a script inside the box. `on_activate` runs
  when `min` creates the box, and `on_attach` runs each time you attach.

To keep a loadout in a git repository,
use a directory in place of the file, such as
`~/.config/minimal/loadouts/dev/loadout.toml`. The
[loadouts reference](../reference/loadouts.md) gives every key.

## Apply a loadout

Name the loadout when you start a box:

```shell
min session start --loadout dev
```

Repeat `--loadout` to apply more than one. With `-v`, `min` prints
`Applying loadouts: dev` on stderr.

`min` reads each loadout file once, before it creates the box. A missing
file or a file that does not parse fails the start. An edit to the file
does not change a box that exists. To pick up the edit, remove the box with
`min box rm --force <box>` and start a new one.

`--no-loadouts` starts a box with no loadout.

## Apply loadouts by default

In `~/.config/minimal/config.toml`, or `$XDG_CONFIG_HOME/minimal/config.toml`
when `XDG_CONFIG_HOME` holds an absolute path, list the loadouts that every
start applies:

```toml
[loadouts]
default_loadouts = ["dev"]
```

A plain `min session start` then applies `dev`. The flags of one start
replace the list:

- `--loadout <name>` applies only the loadouts it names.
- `--no-loadouts` applies none.

When the list is empty and no flag is set, `min` applies your loadout named
`default`. When your loadouts directory holds no loadout at all, `min` first
writes a `default` loadout there with common Linux tools and the `github`
service. To stop that, set `write_default = false` under `[loadouts]` in
`config.toml`. Without a loadout named `default`, `min` applies no loadout.

## Approve variables and file attachments

Your [user policy](../guide/glossary.md#user-policy) is the file
`~/.config/minimal/user_policy.toml`. `min` checks every variable and every
file attachment of a box against it before it creates the box. The policy
matches a variable by its name and a file attachment by the host paths that it
reads.

```toml
[vars]
allow = ["MY_APP_*"]
deny = ["AWS_*"]

[patches]
allow = ["~/.config/**"]
deny = ["~/.ssh/**"]
ignore = ["**/.DS_Store"]
```

`min` applies the rules in this order:

1. `deny` fails the start.
2. `ignore` drops the variable or the file, and the box starts without it.
3. `allow` lets it into the box.

A variable or a file attachment from your own loadout needs no `allow` rule,
because you wrote it. `deny` and `ignore` still apply to it. A variable or a
file attachment from the project needs an `allow` rule. When no rule matches it,
`min` asks you at the terminal. The prompt has six choices:

| Choice | What it does |
|---|---|
| Allow once | Lets it into this box. |
| Allow permanent | Lets it in and adds an `allow` rule. |
| Ignore once | Drops it for this box. |
| Ignore permanent | Drops it and adds an `ignore` rule. |
| Abort activation | Stops the start and writes no rule. |
| Deny permanent | Stops the start and adds a `deny` rule. |

A permanent choice writes its rule to `user_policy.toml`, and `min` keeps
the earlier file as `user_policy.toml.bak`. Without a terminal, or with
`--no-input`, `min` does not ask. It stops before it creates the box and
prints the rules to add.

The policy has one more section, `[hooks]`, which decides whether the hooks
of a project run. The hooks of your loadouts run without a check. The hooks
of a project run only when the policy allows the directory of that project,
or when you say yes at the prompt. The
[user policy reference](../reference/user-policy.md) gives every section
and the glob syntax.

## Give a loadout's tools network access

A loadout can give the tools it adds the hosts and the services they need.
Its `[network]` table takes three keys and no other:

```toml
# ~/.config/minimal/loadouts/claude.toml
packages = ["claude"]

[network]
uses = ["claude-code", "claude-code-oauth-token"]
egress.allow_dns_hosts = ["registry.npmjs.org"]
egress.allow_subnets = ["10.20.0.0/16"]
```

- `uses` names services of the Service Library, as the `network.uses` key
  of an entry does.
- `egress.allow_dns_hosts` lists host names that the box can reach.
- `egress.allow_subnets` lists subnets that the box can reach.

Another key, or a name that is not a service, fails the start with exit
code 3, and the error names the loadout file.

On an open box, `min` adds the hosts and subnets to the box's egress after
the project's settings and the flags of the command. A box with the network
`none`, or a start with `--deny-all-egress`, takes none of them. A
`host_ip` box takes the subnets and not the host names.

The box takes each service whole, with its hosts and its secret, or leaves
it out whole. It leaves a service out when:

- a setting below the loadouts, such as the project's, already delivers
  the variable of the service's secret;
- the box has the network `none`, or the start has `--deny-all-egress`;
- the box is `host_ip` and its entry sets egress rules, so it can take no
  host name;
- the host cannot give the box the secret: no Box Egress Proxy serves the
  box, the host's secret store cannot be used, or the box needs a DNS
  resolver for its steering that the host does not have.

The box starts without a service it leaves out.
`min box spec <entry>` prints a `Left out` line for each one, with the
reason.

A secret that a loadout's service brings is a credential like any other.
The box holds it only in a project where you approved that credential, as
[Secrets and services](./secrets-and-services.md#approve-a-credential-for-a-project)
describes. When `min` cannot ask, a task run starts its box without that
credential and prints a note. Any other start that cannot ask stops with an
error that names the loadout, and `--no-loadouts` starts the box without it.

Your GitHub sign-in works differently when only a loadout's `github`
service asks for it. A rule that denies it, the answer `No`, or a start
that cannot ask leaves `GH_TOKEN` out. The box still starts and keeps the
service's hosts. With no terminal, `min` prints a note that starts
`This box starts without your GitHub token.`

## List your loadouts

```shell
min loadout ls
```

The command prints one row for each loadout. The `NAME` and `DESCRIPTION`
columns identify it. The `CONTRIBUTES` column counts its packages, variables
and file attachments, such as `2 pkg / 1 var / 2 attachment`.

A leading `*` marks a loadout that `default_loadouts` names. A loadout that
fails to load stays out of the table. Its error goes to stderr, and the
command exits with a code other than 0.

## When a project seals loadouts

Each [entry](../guide/glossary.md#entry) has a
[loadout mode](../guide/glossary.md#loadout-mode), the key `loadout_mode`.
An `open` box takes your loadouts, and a `sealed` box takes none. A session
entry is `open` unless the project sets `loadout_mode = "sealed"`. A task
entry is `sealed` unless it sets `loadout_mode = "open"`.

On a sealed box, `min` applies no default loadout. `--loadout` on a sealed
box is an error, and `min` creates no box. To get a tool into a sealed box,
ask a maintainer of the project to add its package to the entry.
