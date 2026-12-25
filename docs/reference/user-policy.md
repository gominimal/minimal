---
title: User policy
description: "The user_policy.toml reference: the allow, deny and ignore lists for variables, attachments and hooks, the credential rules, where the file lives, how min checks loadout and project contributions against it, and how prompts write rules back."
---

# User policy

Your user policy decides which environment variables and file attachments may
enter a box. When `min` starts a box, it gathers the variables and attachments that your
[loadouts](./loadouts.md) and the project's
[`minimal.toml`](./minimal-dot-toml.md) contribute. It checks each one
against `user_policy.toml` before the box starts. This page calls that
step activation. The policy records a decision once, so you do not choose
again on every activation. For example, it can reject every variable named
`AWS_*`, or let attachments read only under `~/.config`. The `allow` lists do not
apply to what your own loadouts contribute. The `deny` and `ignore` lists do.

Only the client enforces the policy, never the daemon (see
[Domain model](../concepts/domain-model.md#how-a-box-is-put-together)). `min` reads it, and `mip run` reads its
`[patches]` section for the task it runs. It gates three domains:

- Variables, matched by variable name.
- Attachments, matched by the source file paths an attachment enumerates on the host.
  The attachment's `dest` is never matched.
- Lifecycle hooks, matched by the root path of the project that declared
  them.

The first two stop a project from pulling your data into a box. The third
has a different reason. A [lifecycle hook](./loadouts.md#lifecycle_hooks) is
arbitrary code that the project asks to run inside your box, so the risk is
execution rather than disclosure. A hook that a project declares runs only
when a `[hooks] allow` rule or your answer at the prompt approves the
project. `min` runs the hooks of your own loadouts without a check, because
they are your own files.

The file can also hold a [`[credential-rules]`](#credential-rules) table,
which decides whether a box may hold a credential in a project.

An attachment is also execution when its `dest` is a file something reads at
startup. The [attach shell](./loadouts.md#session-shell) sources an attached
`~/.bashrc`, `~/.zshrc` or `config.fish` on every attach. If you allow a
project's attachment to such a destination, you allow that project's code to run
in your shell. Weigh the `dest` as well as the source.

Packages need little from the policy. A package cannot supply file attachments,
lifecycle hooks, or environment variables that carry host data (values
inherited from your shell). So a package cannot move host data into a box or
ask to run code. A variable that a package sets to a fixed value still goes
through the `[vars]` rules, as [Origin semantics](#origin-semantics)
describes.

## Where the policy lives

The policy is one TOML file, beside your client
[`config.toml`](./loadouts.md#client-config):

```
<config>/minimal/user_policy.toml
```

`<config>` is `$XDG_CONFIG_HOME` when it is an absolute path, else
`$HOME/.config`. Linux and macOS use the same rule. The global
[`--config-dir`](./cli-min.md#global-flags) flag overrides the base, and
`min dirs` prints the resolved config directory.

The file is optional. A missing file is an empty policy, so a fresh install
starts boxes without it. A file that exists but cannot be read (permissions)
or does not parse (bad TOML, an invalid glob) fails the activation with an
error.

## Example

```toml
[vars]
allow  = ["MY_APP_*", "RUST_*"]
deny   = ["AWS_*", "*_TOKEN"]
ignore = ["_*"]

[patches]
allow  = ["~/.config/**", "/etc/xdg/**"]
deny   = ["~/.ssh/**", "**/*.pem"]
ignore = ["**/.DS_Store"]
```

## Schema

The file has three optional sections, `[vars]`, `[patches]`, and `[hooks]`.
Each holds three optional keys, `allow`, `deny`, and `ignore`, and each key
is a list of glob patterns. Every key defaults to empty, so you can leave out
any section or key. An empty file is a valid empty policy.
The file can also hold a [`[credential-rules]`](#credential-rules) table,
which has its own keys.

Each of the nine lists accepts either a single bare string or a list of
strings:

```toml
[vars]
deny = "AWS_*"            # single pattern
[patches]
deny = ["~/.ssh/**", "**/*.pem"]   # list of patterns
```

### `[vars]` - Environment-variable rules

Patterns match against variable names and are standard globs (`*`, `?`,
`[...]`, `**`). They are compiled when the file loads, so a malformed glob
fails activation with an `invalid glob` error naming the pattern.

| Key | Matches names that… |
|-----|---------------------|
| `allow` | non-user sources (the project) may set. Loadout-origin vars auto-pass this step, as [Origin semantics](#origin-semantics) describes |
| `deny` | no source may set, regardless of origin. An unconditional reject |
| `ignore` | are silently dropped without prompting, regardless of origin |

```toml
[vars]
allow  = ["MY_APP_*", "RUST_*"]
deny   = ["AWS_*", "*_TOKEN"]
ignore = ["_*"]
```

### `[patches]` - File attachment rules

The section keeps the name `[patches]` in the policy file.

Patterns match against the source file paths an attachment enumerates on the
host, checked per file after the attachment's glob is walked. An attachment's `dest`
inside the box is never matched.

| Key | Matches source paths that… |
|-----|----------------------------|
| `allow` | the project may read from. Loadout-origin attachments auto-pass this step |
| `deny` | no attachment may read from, regardless of origin |
| `ignore` | are silently dropped without prompting, regardless of origin |

Only the project and your loadouts can contribute attachments. Packages cannot,
so this section decides project attachments and checks your loadouts' attachments
against `deny` and `ignore`.

Patterns are path globs. At activation they expand against the box's
resolved variables:

- A leading `~/` expands to the host home directory.
- `$NAME` and `${NAME}` references (including `$HOME`) resolve against the
  box's variables. A reference to an undefined name fails the activation.
- `$LOADOUT_ROOT` is not available, because a policy belongs to you and not
  to any one loadout. A reference to it fails the activation. Write the path
  out, or match with a glob.

Unlike a loadout attachment source, a policy pattern need not be absolute. It is a
matcher, not a starting point for a walk, so a bare `**/*.pem` matches any
`.pem` path at any depth. Attachment patterns are stored as written and compiled
after variable substitution. A glob that is invalid on its own but valid once
a `$VAR` is substituted is not rejected when the file loads.

When an attachment source traverses a symlink, `min` checks the resolved target
path and the link path on their own. The most restrictive outcome wins.

`mip run` applies this section to the `attachments.dir` and `attachments.file` entries of
the task it runs, reading the same file (it has no `--config-dir` flag, so the
default location). The same check applies to a task a `mip run` sandbox runs
in turn with the in-sandbox `min run <task>` helper. `min task run` and
`min box run` apply the same check to each entry of the task that is not
under `~/`, before they create a box (see
[`attachments`](./tasks.md#attachments---map-in-filesdirectories-from-the-system)).
Each entry is mounted whole, so the check decides an entry as one path: the
declared path with `~/` expanded, and the path it resolves to through a
symlink, must both pass.
When a `deny` pattern can match inside a directory (`**/*.pem` can match in
any directory, `~/.ssh/**` only under `~/.ssh`), the check reads the part of the
directory it can reach. It refuses the entry when it finds a path the rule
names, or more than 10,000 entries to check. A `deny` pattern with no glob
character names one path and covers everything under it, so `~/.ssh`,
`~/.ssh/` and `~/.ssh/**` refuse the same entries. An entry is checked as
the path it names, so a repeated or trailing `/` in it changes nothing.
The check also reads a symlink in
the directory that leads elsewhere in it under the link's name, since the
sandbox sees it there. With `~/.ssh` a link to `~/dotfiles/ssh`,
`**/.ssh/**` refuses a home with a key in it. A directory that no `deny`
pattern can reach inside is mounted without the check. A file entry cannot
name a directory. `$NAME` references expand against the environment of the
command that runs the check. An entry that an `ignore` rule matches is left
out, with a warning naming it. `mip` does not prompt: an entry that no rule
allows refuses the run, and `mip` prints the `[patches] allow` snippet that
would approve it. `min task run` and `min box run` ask about such an entry on
a terminal, and with no terminal to ask on they refuse it with the same snippet. They
also refuse an entry inside a read-write directory entry of the same task,
and a box in a VM cannot mount an entry outside `~/` at all. This check does
not cover mappings that packages declare.

```toml
[patches]
allow  = ["~/.config/**", "/etc/xdg/**"]
deny   = ["~/.ssh/**", "**/*.pem"]
ignore = ["**/.DS_Store"]
```

### `[hooks]` - Lifecycle-script rules {#hooks--lifecycle-script-rules}

Patterns match the root path of the project that declared the hook, as you
refer to that project on your own machine, not the daemon's copy of it. The
script's contents and any file it names are never matched. This section
decides whose code may run, not which code.

| Key | Matches project roots whose… |
|-----|------------------------------|
| `allow` | hooks may run |
| `deny` | hooks may never run, and whose presence fails the activation |
| `ignore` | hooks are silently dropped without prompting |

This section decides only the project's hooks. Your loadouts' hooks are your
own files and run without it. Packages cannot declare hooks, and `min` denies
any package hook that appears.

Patterns expand the same way attachment patterns do (`~/`, `$NAME`, `${NAME}`).
They are globs, so a path that contains glob metacharacters must be escaped
to match itself. The prompt escapes the path when you choose a permanent
rule. Keep a hand-written entry to a plain path.

A project that matches nothing in this section is undecided, not allowed. It
reaches the prompt. Under `--no-input` it fails the activation with a snippet
naming the project, because a hook is arbitrary code from someone else.

```toml
[hooks]
allow = ["~/work/**"]
deny  = ["/tmp/**"]
```

## How `min` decides a contribution

`min` checks every variable, every attachment source, and every project that
declares lifecycle hooks against the matching section in a fixed order:

1. `deny`: if it matches, the composition fails. `deny` takes precedence over
   every other rule, including `ignore`. An item that matches both `deny` and
   `ignore` is denied, so an ignore glob cannot hide a rejection.
2. `ignore`: if it matches, `min` drops the item from the box, with no prompt
   and no failure.
3. `allow`: depends on the item's origin, described next.

### Origin semantics

Every item carries the source that contributed it, and the allow step depends
on it:

- Items from your own [loadouts](./loadouts.md) pass the allow step without
  a match. You don't have to allow-list what you declared yourself. `deny`
  and `ignore` still apply to them.
- Every other item must match an `allow` pattern to pass. If none matches,
  the item is undecided and goes to an interactive prompt, or aborts under
  `--no-input` as described below. In practice the other contributor is the
  project, which can contribute both attachments and variables. A package
  reaches this step only with a variable set to a fixed value. `min` drops a
  package's attachments and host-inherited variables before the check.

Composing several loadouts does not compose policy. The policy is one file
about what you let other sources contribute, separate from what your
loadouts contribute.

## Prompts and writing rules back

When the policy cannot decide an item that did not come from your loadouts
(no `allow`, `deny`, or `ignore` match), `min` prompts during activation.
Each prompt offers six choices:

| Choice | Effect |
|--------|--------|
| Allow once | Accept for this activation only |
| Allow permanent | Accept and append the name/path to `[…].allow` |
| Ignore once | Drop for this activation only |
| Ignore permanent | Drop and append the name/path to `[…].ignore` |
| Abort activation | Halt, recording nothing |
| Deny permanent | Halt and append the item to `[…].deny` so future activations reject it before prompting |

The three permanent choices edit `user_policy.toml` in place. `min` copies
the previous contents to `user_policy.toml.bak`, writes the new file through a
`.tmp` sibling and renames it into place, then prints `Updated <path>`. If the
file or its directory is not writable, the prompt hides the permanent choices
and offers only the once and abort choices. A failed save prints a warning
and does not fail the activation on its own.

### Non-interactive activation

Under [`--no-input`](./cli-min.md#global-flags), or when stdin or stderr is
not a TTY (CI, pipes, agents), `min` never prompts. If any item needs a
decision, `min` aborts the activation before the box starts and prints a
`user_policy.toml` snippet that lists what to add. Add the rules and run the
command again. When the policy already decides every item, a non-interactive
activation proceeds normally.

## Credential rules

A box holds a credential from `[secrets]`, or from a service in
`network.uses`, only in a project where a rule or your answer approves it.
The `[credential-rules]` table holds those rules. `min` reads two tables:

- the one in `user_policy.toml`, which is yours;
- the one in the organization configuration, `/etc/minimal/config.toml`,
  which an administrator writes.

`min` ignores a `[credential-rules]` table in a project's `minimal.toml`
and prints a warning, because a project cannot approve its own credentials.
A table that is not valid fails the command, and the error names the file.
The exit code is 3, except for a table in `/etc/minimal/config.toml` that
does not parse.

```toml
[credential-rules]
action_for_unspecified = "ask"
rules = [
  { project = "/home/me/work/app", credential = { source = "store", store = "keychain", id = "claude-code-oauth-token" }, action = "allow" },
  { credential = { source = "client_env", name = "NPM_TOKEN" }, action = "deny" },
]
```

The first rule has the form that `Yes, for every box in <project>` writes:
the project root, the credential and `allow`.
`No, and don't ask again for <project>` writes the same rule with `deny`. In a linked git worktree, the remembered rule names the root
of the main worktree.

### Keys

| Key | Value |
|-----|-------|
| `action_for_unspecified` | `allow`, `ask` or `deny`: the action of this table when none of its rules speaks for the credential. Optional |
| `rules` | A list of rules, each a table with the keys below |

| Rule key | Value |
|----------|-------|
| `project` | The project root that the rule speaks for: one absolute path, or a path that starts with `~/`. Optional. A rule without it speaks for every project and can only `ask` or `deny` |
| `credential` | The credential, in one of the three forms below |
| `action` | `allow`, `ask` or `deny` |

`project` is one exact path, never a pattern. A relative path, or a path
that holds `*`, `?`, `[`, `{` or `\`, fails the command. `min` resolves
symbolic links in the rule's path and in the project root before it
compares them. A rule that names the root of a main worktree also speaks
for each linked worktree of that repository, at the same path below its
top. A separate clone is a different project.

| `source` | Other keys | The rule names |
|----------|------------|----------------|
| `store` | `store`, `id` | The item `id` in the secret store `store`, such as `keychain` |
| `client_env` | `name` | The variable `name`, which `min` copies from your environment |
| `broker` | `mode`, `scopes` | A grant with this `mode`, `user` or `installation`, and these scopes, in any order |

A rule matches a credential only at the breadth the box would hold. A rule
for one grant does not match a wider or narrower grant. GitHub scopes match
by the token they ask for, so upper and lower case in an owner or a
repository name makes no difference. Your whole GitHub
sign-in is `mode = "user"` with `scopes = ["github:user-token"]`.

### How the tables decide

For each credential, `min` collects the rules of both tables that speak for
it. A rule speaks when its credential matches and it names this project or
no project. Within one table, a rule that names the project root itself
sets aside a rule that covers the root only as a linked worktree. A table
whose rules all stay silent adds its `action_for_unspecified`.

`min` then takes the first of these that is present:

1. A `deny`, from a rule or from an `action_for_unspecified`.
2. An `ask` from a rule.
3. An `allow` from a rule.
4. An `ask` from an `action_for_unspecified`.
5. An `allow` from an `action_for_unspecified`.

When nothing speaks, `min` asks. A `deny` refuses the creation with exit
code 5, and the error names the rule or the table. An `ask` asks at the
terminal, as
[Secrets and services](../how-to/secrets-and-services.md#approve-a-credential-for-a-project)
describes. When the `ask` comes from a rule, `min` keeps no answer and asks
again at each creation. Without a terminal, or with `--no-input`, an `ask`
refuses the creation with exit code 2.

In two cases `min` leaves a credential out instead of refusing. The box
starts without it and keeps the service's hosts. In the first case, the
box has no terminal, as a task run's box has none, and `min` cannot ask,
because `min` itself has no terminal or runs with `--no-input`. The
tables decide `ask` for a credential that only a
service gives, through `network.uses` or a selected loadout. The command prints
a note that says why. When no rule speaks and a rule can name the project,
the note also gives the rule to add. In the second case, only a selected
loadout's service asks for your GitHub sign-in. A `deny`, the answer `No`,
or a creation that cannot ask then leaves the sign-in out. A credential
that the project declares in `secrets` never takes these exceptions, so
the rules above refuse it.

### Store rules in `config.toml`

A `[secret-store-rules.<ID>]` rule in your own client `config.toml` cannot
set `action`, and `min` refuses a file that does. Write an `ask` or a `deny`
for that item as a rule in this table that names no project, then remove
the key. Only the organization configuration keeps `action` in its
`[secret-store-rules]`.

## Interactions and notes

- The daemon never sees or runs your policy. `min` checks contributions
  before the activation request, and checks the items the daemon reports
  back during it. A `deny` match fails on the client.
- `min` reads the policy once per activation. An edit does not change boxes
  that already exist. To pick up an edit, remove the box with
  `min box rm` and start a new one.
- When two contributors set the same variable name to different values,
  composition fails. The hint is to add that name to your policy's `ignore`
  list, which drops every contributor of it. See
  [Composition, conflicts, and policy](./loadouts.md#composition-conflicts-and-policy).
- `min` support bundles include a redacted copy of the file,
  `config/user_policy.toml.redacted`.
- `min` reads all of `user_policy.toml`. `mip run` reads only its
  `[patches]` section. `minimald` and `minvmd` do not read the file. For
  `min task run` and `min box run`, `min` judges each entry outside `~/`
  before it creates the box, and the daemon mounts one only as that
  judgement recorded it. A task run from inside a box is a process of that
  box: it attaches nothing, and is refused when it declares an entry (see
  [tasks](./tasks.md#attachments---map-in-filesdirectories-from-the-system)).
