---
description: Store a secret on the host, let a box use it by naming a service in network.uses, and declare a secret for a host that the Service Library does not list.
---

# Secrets and services

A [box](../guide/glossary.md#box) uses an API key or a token without holding
its value. You store the value once on the host. An
[entry](../guide/glossary.md#entry) of `minimal.toml` then names a
[service](../guide/glossary.md#service), and the tools in the box work as if
they held the value. For your GitHub account, see
[GitHub access](./github-access.md).

## What you need

A box that uses a secret needs a VM-backed host, because only that host runs
the [Box Egress Proxy](../guide/glossary.md#box-egress-proxy). A VM-backed
host is one of these:

- macOS. `min` keeps secrets in the macOS Keychain.
- Linux where `/dev/kvm` opens for your user. `min` keeps secrets in Secret
  Service, the keyring service of the Linux desktop. When your login
  session has no D-Bus session bus or no Secret Service provider, such as
  GNOME Keyring, `min` keeps them in its encrypted file store in
  `~/.local/share/minimal/secrets`. `min` makes the key of that store the
  first time it stores a secret there, and `min secret set` says when it
  uses the store.

On Linux, `min` refuses to store, list or remove a secret when a Secret
Service keyring has held your secrets on this machine and your login
session cannot reach it, such as an SSH session to a desktop machine. If the
machine no longer has that keyring, the error gives the `rm` command that
lets `min` use the encrypted file store.

On Linux, every program that runs as your user on the host can read a
stored secret, in Secret Service or in the encrypted file store.

## Store a secret

Store your Claude subscription token under the name of its service:

```shell
min secret set claude-code-oauth-token
```

The command asks for the value at the terminal and does not show it. When
standard input is not a terminal, it reads the value from standard input. It
never takes the value as an argument. It prints only the identifier.

The first argument is the identifier of the secret. Make it equal to the
service name, because `network.uses` finds a stored secret by the name of its
service.

A name from the Service Library also writes the [secret rule](../guide/glossary.md#secret-rule)
to your `config.toml`. The rule names the hosts that the Box Egress Proxy
can send the value to. It also names the header that carries the value. For
`claude-code-oauth-token` the host is `api.anthropic.com`, and the header is
`Authorization: Bearer <value>`.

## Use a service in a box

Name the service in the `network.uses` key of the entry:

```toml
[sessions.default]
packages = ["base", "git", "gh", "claude"]
network = { mode = "own_ip", uses = ["github", "claude-code", "claude-code-oauth-token"] }
```

Each name does one job:

- `github` gives the box GitHub access through your GitHub sign-in.
- `claude-code` opens the hosts that Claude Code calls. It holds no secret.
- `claude-code-oauth-token` delivers the stored Claude token as
  `CLAUDE_CODE_OAUTH_TOKEN`.

For each service, `min` adds the service's hosts to the box's
[egress](../guide/glossary.md#egress). For a service that holds a secret,
`min` also gives the box a [grant](../guide/glossary.md#grant) under the
service's variable. You write no host list and no `secrets` table. A name
that is not a service fails with exit code 3, and the error lists the
services.

Start a box with `min session start`. The
[`uses` reference](../reference/minimal-dot-toml.md#uses) gives the merge
rules of the key.

## Approve a credential for a project

A box holds a secret only when a rule, a default or your answer at the
prompt approves its credential for the project. This covers each secret that `network.uses` gives the box, your GitHub
sign-in included, and each `secrets` table. When no rule or default in the
policy files decides, `min` asks at the terminal before it creates the box,
once for each credential. The question names the variable, the credential
and the project directory.
The choices are these:

- `No`
- `No, and don't ask again for <project>`
- `Yes, for this box only`
- `Yes, for every box in <project>`

`<project>` is the name of the project's folder.

The first choice is `No`, so Enter does not approve. A remembered answer is
a rule under `[credential-rules]` in your
[user policy file](../reference/user-policy.md#where-the-policy-lives). It
applies to later boxes in the same project root that hold the same
credential. In a linked git worktree, the rule names the root of the main
worktree.

Each run of a task starts a new box that ends with the run. When `min` can
remember an answer, a task's question offers no `Yes, for this box only`.
`min` remembers a yes, so the next run of the task does not ask.

When the command has no terminal, or it carries `--no-input`, it cannot
ask. It then refuses with exit code 2. When a rule can name the project
directory, the error prints the rule to add to the user policy file.
When no rule or default decides a credential that only a service gives,
through `network.uses` or a selected loadout, a task run that cannot ask
leaves that credential out instead of refusing. It keeps the service's
hosts and prints a note. A rule
that denies the credential, or the answer `No`, refuses with exit code 5.
Your GitHub sign-in is the exception when only a selected loadout names the
`github` service. A rule that denies it, the answer `No`, or any box start
that cannot ask leaves the token out, and the box starts without it. A
start that cannot ask prints a note that begins
`This box starts without your GitHub token.`
`--yes` does not answer the question. `min` ignores a `[credential-rules]`
table in `minimal.toml`, because a project cannot approve its own
credentials.

To change a remembered answer, edit or remove its rule in the user policy
file. The [credential rules reference](../reference/user-policy.md#credential-rules)
gives the keys of a rule.

## Services in the Service Library

The [Service Library](../guide/glossary.md#service-library) is the list of
services that `min` holds. The table under
[`min secret set`](../reference/cli-min.md#secret-set-secret-list-and-secret-rm)
lists each service with its variable, its hosts and the header it sends the
secret in.

`min secret set` refuses `github`, because the secret of that
service is your GitHub sign-in. Run `min auth login` for it.

`claude-code` and `claude-ai-connectors` hold no secret, so
`min secret set` refuses them too. They give hosts only. Name
`claude-ai-connectors` only for a box that must reach the connectors of
your claude.ai account, such as Google Drive, Slack or Notion.

To let one box reach the hosts of a service without changing
`minimal.toml`, start it with `--allow-service <NAME>`. The flag adds the
hosts and no secret.

## Use a secret for a host outside the library

To use a secret for a host that no service lists, do three things. The
example stores a token for `api.example.com`, which reads it from an
`Authorization: Bearer` header.

First, store the secret and write its rule yourself:

```shell
min secret set my-token --authority api.example.com --header Authorization --prefix "Bearer "
```

`--authority` names a host that the Box Egress Proxy can send the value to.
Repeat it for more than one host. `--header` names the header, and
`--prefix` gives the text before the value.

Second, declare the secret in the entry. The name of the table is the
variable the box gets:

```toml
[sessions.default.secrets.MY_TOKEN]
source = "store"
store = "keychain"
id = "my-token"
```

Third, allow the host in the box's egress. Add the `network` key to the
existing `[sessions.default]` table, because TOML allows each table header
once in a file:

```toml
[sessions.default]
network = { mode = "own_ip", egress = { allow_dns_hosts = ["api.example.com"] } }
```

`min` refuses to create a box in the `own_ip`
[network mode](../guide/glossary.md#network-mode) whose egress lacks a host
of the rule. The refusal has exit code 3 and names the hosts:

```
The secret MY_TOKEN is sent to hosts that this box's egress does not allow: api.example.com. Add them to egress.allow_dns_hosts.
```

One `network` key can set both `egress` and `uses`. The box then reaches the
hosts of both. The
[`secrets` reference](../reference/minimal-dot-toml.md#secrets) gives every
key and rule of the table.

## List, replace and remove secrets

`min secret list` prints each stored secret with its rule. The rule shows
the hosts that the Box Egress Proxy can send the value to and the header
that carries the value. The output calls the hosts
[authorities](../guide/glossary.md#authority). The command never prints a
value.

To replace a value, run `min secret set` again with the same identifier.
When the new rule differs from the stored one, the command shows both and
asks before it replaces the rule. `--yes` replaces it without asking.

`min secret rm my-token` removes the secret. When your `config.toml` holds
its rule, the command shows the rule and asks before it removes both.

A box holds no copy of the value, so a replaced value needs no change in
`minimal.toml`.

## What the box sees

The variable in the box holds a
[sealed secret](../guide/glossary.md#sealed-secret), not the value. The Box
Egress Proxy replaces the sealed secret with the value in each request to a
host of the secret's rule.
[Where secrets stay](../concepts/supply-chain-and-sandboxing.md#where-secrets-stay)
explains the mechanism.
