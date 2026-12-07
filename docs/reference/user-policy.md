---
title: User policy
description: "The user_policy.toml reference: the vars/patches allow-deny-ignore schema, where the file lives, how min gates loadout and project contributions against it, and how interactive prompts write rules back."
---

# User policy

Your **user policy** constrains which environment variables and file patches
may enter a session. When [`min session start`](./cli-min.md#session-start)
composes a session, it gathers the variables and patches contributed by your
[loadouts](./loadouts.md) and the project's
[`minimal.toml`](./minimal-dot-toml.md) and evaluates each against
`user_policy.toml` before the session finalizes. The policy records these
decisions once — for example, that variables named `AWS_*` are always rejected,
or that patches may originate only under `~/.config` — rather than requiring a
choice on every activation. The allow list does not apply to values specified in your
loadouts, only the ignore and deny lists do.

Only the client enforces the policy, never the daemon (see
[Domain model](../concepts/domain-model.md#how-a-box-is-put-together)). `min` reads it, and `mip run` reads its
`[patches]` section for the task it runs. It gates three domains:

- **Variables** — matched by variable **name**.
- **Patches** — matched by the **source file paths** a patch enumerates on
  the host (the patch's `dest` is never matched).
- **Lifecycle hooks** — matched by the **project root path** that declared
  them.

The first two exist to stop a project pulling *your data* into a session. The
third exists for a different reason: a [lifecycle
hook](./loadouts.md#lifecycle_hooks) is
arbitrary code the project asks to run inside your session, so the risk is
execution rather than disclosure. A project must be allow-listed before any
hook it declares will run. Hooks declared in your own loadouts are not gated —
they are your files already.

The file can also hold a [`[credential-rules]`](#credential-rules) table,
which decides whether a box may hold a credential in a project.

A patch is also execution when its `dest` is a file something reads at
startup. The [session shell](./loadouts.md#session-shell) sources a patched
`~/.bashrc` (or `~/.zshrc`, `config.fish`) on every attach, so allowing a
project's patch to such a destination allows that project's code to run in
your shell: weigh the `dest` as well as the source.

Packages are effectively out of scope. A package cannot supply file
patches, nor environment variables that carry host data (values inherited from
your shell), nor lifecycle hooks; because packages cannot transfer host data
into a session or ask to execute code, the policy's protective purpose does not
apply to them.

## Where the policy lives

A single TOML file, beside your client [`config.toml`](./loadouts.md#client-config):

```
<config>/minimal/user_policy.toml
```

`<config>` is `$XDG_CONFIG_HOME` when it is an absolute path, else
`$HOME/.config`. Linux and macOS use the same rule. The global
[`--config-dir`](./cli-min.md#global-flags) flag overrides the base, and
`min dirs` prints the resolved config directory.

The file is optional. A missing file is treated as an empty policy — a fresh
install activates fine without it. Only `NotFound` is silenced: a file that
exists but can't be read (permissions) or doesn't parse (bad TOML, an invalid
glob) fails the activation loudly.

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
Each holds three optional keys — `allow`, `deny`, and `ignore` — and each key
is a list of glob patterns. Every key defaults to empty, so any section or key
may be omitted; an empty file is a valid empty policy.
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

### `[vars]` — Environment-variable rules

Patterns match against variable **names** and are standard globs (`*`, `?`,
`[...]`, `**`). They are compiled when the file loads, so a malformed glob
fails activation immediately with an `invalid glob` error naming the pattern.

| Key | Matches names that… |
|-----|---------------------|
| `allow` | non-user sources (the project) may set. Loadout-origin vars auto-pass this step — see [Origin semantics](#origin-semantics) |
| `deny` | no source may set, regardless of origin. An unconditional reject |
| `ignore` | are silently dropped without prompting, regardless of origin |

```toml
[vars]
allow  = ["MY_APP_*", "RUST_*"]
deny   = ["AWS_*", "*_TOKEN"]
ignore = ["_*"]
```

### `[patches]` — File-patch rules

Patterns match against the **source file paths** a patch enumerates on the
host, checked per file after the patch's glob is walked. A patch's `dest`
inside the session is never matched.

| Key | Matches source paths that… |
|-----|----------------------------|
| `allow` | the project may read from. Loadout-origin patches auto-pass this step |
| `deny` | no patch may read from, regardless of origin |
| `ignore` | are silently dropped without prompting, regardless of origin |

Only the project and your loadouts can contribute patches; packages cannot, so
in practice this section arbitrates project patches against your loadouts'.

Patterns are path globs and may use two forms of expansion, resolved against
the session's already-resolved variables at activation:

- A leading `~/` expands to the host home directory.
- `$NAME` / `${NAME}` references (including `$HOME`) resolve against the
  session vars; referencing an undefined name fails the activation.
- `$LOADOUT_ROOT` is **not** available: a policy is yours, not any one
  loadout's, so there is no loadout for it to name. Referencing it fails the
  activation. Write the path out, or match with a glob.

Unlike loadout patch **sources**, a policy pattern need not be absolute — it is
a matcher, not a walk seed, so a bare `**/*.pem` matches any `.pem` path at any
depth. Patch patterns are held verbatim and compiled only at expansion time
(after variable substitution), so a glob that is invalid on its own but valid
once a `$VAR` is substituted is not rejected up front.

Both the resolved target path and, when a patch source traverses a symlink,
the link path are checked independently; the most restrictive outcome wins.

`mip run` applies this section to the `patch.dir` and `patch.file` entries of
the task it runs, reading the same file (it has no `--config-dir` flag, so the
default location). The same check applies to a task a `mip run` sandbox runs
in turn with the in-sandbox `min run <task>` helper. The sandbox mounts each
entry whole, so an entry is decided as one path: the declared path with `~/`
expanded, and the path it resolves to through a symlink, must both pass. When
a `deny` pattern can match inside a directory (`**/*.pem` can match in any
directory; `~/.ssh/**` only under `~/.ssh`), the part of the directory it can
reach is also checked for a path the rule names, and the entry is refused if
one is found, or if that part holds more than 10,000 entries to check. A
symlink in the directory that leads elsewhere in it is checked under the
link's name too, since the sandbox sees it there: with `~/.ssh` a link to
`~/dotfiles/ssh`, `**/.ssh/**` refuses a home with a key in it. A
directory no `deny` pattern can reach inside is mounted without the check.
`$NAME` references expand against the environment `mip` runs in. `mip` does
not prompt: an entry that no rule allows refuses the run, with the
`[patches] allow` snippet that would approve it. An entry an `ignore` rule matches is
left out of the sandbox, with a warning naming it. Mappings that packages
declare are not checked here.

```toml
[patches]
allow  = ["~/.config/**", "/etc/xdg/**"]
deny   = ["~/.ssh/**", "**/*.pem"]
ignore = ["**/.DS_Store"]
```

### `[hooks]` — Lifecycle-script rules

Patterns match the **project root path** that declared the hook — as you refer
to that project on your own machine, not the daemon's copy of it. The script's
own contents and any file it names are never matched: this section decides
*whose* code may run, not which code.

| Key | Matches project roots whose… |
|-----|------------------------------|
| `allow` | hooks may run |
| `deny` | hooks may never run, and whose presence fails the activation |
| `ignore` | hooks are silently dropped without prompting |

Only the project is arbitrated here. Your loadouts' hooks are your own files
and run without consulting this section; packages cannot declare hooks at all,
and any that appear are denied outright.

Patterns expand the same way patch patterns do (`~/`, `$NAME`, `${NAME}`).
They are globs, so a path containing glob metacharacters must be escaped to
match itself — the prompt does that for you when you choose a permanent rule,
which is why a hand-written entry is best kept to a plain path.

A project matching nothing in this section is **undecided**, not allowed: it
reaches the prompt, and under `--no-input` it fails the activation with a
snippet naming the project. Silence is never consent — a hook is arbitrary
code from someone else.

```toml
[hooks]
allow = ["~/work/**"]
deny  = ["/tmp/**"]
```

## How a contribution is decided

Every variable, every patch source, and every project that declares lifecycle
hooks is categorized against the relevant section in a fixed precedence:

1. **`deny`** — if it matches, the composition fails. Deny takes precedence
   over every other rule, including `ignore`: an item matched by both `deny`
   and `ignore` resolves as **denied**, so a would-be rejection cannot be
   masked by an ignore glob.
2. **`ignore`** — if it matches, the item is silently dropped from the session
   (no prompt, no failure).
3. **allow** — origin-aware, described next.

### Origin semantics

Every item carries the source that contributed it, and the allow step depends
on it:

- **User-origin** (items from your own [loadouts](./loadouts.md)) **auto-pass**
  the allow step — you don't have to allow-list what you declared yourself.
  They are still subject to `deny` and `ignore`.
- **Non-user-origin** items must match an `allow` pattern to pass cleanly. If
  none matches, the item is **undecided** and routes to an interactive prompt
  (or aborts under `--no-input`, as described below). In practice the non-user
  contributor is the **project**: it can contribute both gated patches and
  gated variables. A package can only reach this step with a static-valued
  variable — its patches and host-inherited variables are dropped before the
  gate.

Composing several loadouts does not compose policy — the policy is a single
file about what you let *other* sources contribute, kept separate from what
your loadouts themselves contribute.

## Prompts and writing rules back

When the policy can't decide a non-user-origin item (no `allow`, `deny`, or
`ignore` match), `min` prompts interactively during activation. Each prompt
offers six choices:

| Choice | Effect |
|--------|--------|
| Allow once | Accept for this activation only |
| Allow permanent | Accept and append the name/path to `[…].allow` |
| Ignore once | Drop for this activation only |
| Ignore permanent | Drop and append the name/path to `[…].ignore` |
| Abort activation | Halt, recording nothing |
| Deny permanent | Halt and append the item to `[…].deny` so future activations reject it before prompting |

The three **permanent** choices edit `user_policy.toml` in place. `min` writes
the updated file atomically (via a `.tmp` sibling) after backing up the
previous contents to `user_policy.toml.bak`, then prints `Updated <path>`. If
the file (or its directory) isn't writable, the permanent choices are hidden
and only the once/abort actions are offered; a failed save is reported as a
warning and does not, on its own, fail the activation.

### Non-interactive activation

Under [`--no-input`](./cli-min.md#global-flags), or when stdin/stderr is not a
TTY (CI, pipes, agents), `min` never prompts. If any item would have required a
decision, the activation aborts before contacting the daemon and prints a
ready-to-paste `user_policy.toml` snippet listing what to add. Add the rules
and re-run. When the policy already decides every item, a non-interactive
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

The first rule has the form that `Yes, and remember` writes: the project
root, the credential and `allow`. `No, and remember` writes the same rule
with `deny`. In a linked git worktree, the remembered rule names the root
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
for one grant does not match a wider or narrower grant. Your whole GitHub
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

### Store rules in `config.toml`

A `[secret-store-rules.<ID>]` rule in your own client `config.toml` cannot
set `action`, and `min` refuses a file that does. Write an `ask` or a `deny`
for that item as a rule in this table that names no project, then remove
the key. Only the organization configuration keeps `action` in its
`[secret-store-rules]`.

## Interactions and notes

- **Client-only enforcement.** The daemon never sees or runs your policy. `min`
  resolves and gates contributions before (and, for daemon-surfaced items,
  during) the activation round-trip; a `deny` match fails on the client.
- **Captured at activation.** The policy is read once per activation. Editing
  it does not change sessions that already exist — destroy and re-activate to
  pick up an edit.
- **Loadout conflicts.** When two contributors set the same variable name to
  different values, composition fails; the hint is to add that name to your
  policy's `ignore` list to drop all contributors of it. See
  [Composition, conflicts, and policy](./loadouts.md#composition-conflicts-and-policy).
- **Diagnostics.** `min` support bundles include a **redacted**
  `config/user_policy.toml.redacted` copy of the file.
- `min` reads all of `user_policy.toml`. `mip run` reads only its
  `[patches]` section. `minimald` and `minvmd` do not read the file, so a
  task the daemon runs may patch in only paths under `~/`, the box's own
  home, and is refused for any other entry (see
  [tasks](./tasks.md#patches---map-in-filesdirectories-from-the-system)).
