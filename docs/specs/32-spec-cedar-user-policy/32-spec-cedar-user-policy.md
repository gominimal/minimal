---
id: UPOL
title: Cedar user policy
owner: evanspearman
epic: gominimal/inbox#1231
arch: https://github.com/gominimal/arch/blob/327e1b57d16b31ae1f4249cb317e3bd5b22e98b8/architecture.md
arch_sha: "327e1b57d16b31ae1f4249cb317e3bd5b22e98b8"
updated: 2026-12-07
---

# UPOL — Cedar user policy

## Context

The user policy decides what a box can take from the user's machine and what it can run. Today it is a TOML file of global allow, deny and ignore lists. One rule can allow a sensitive file for one trusted project and so allow it for every project, with no prompt. A hook approval matches a directory only, so a `git pull` that brings in new hook scripts keeps the approval.

After this change, the user policy is a Cedar file that `min` reads on the client. A rule names a principal and the action it takes. The principal is a project, a loadout, or a package from an upstream other than gominimal/pkgs. The rule also names the item that the principal asks for. A rule can also name the box the request is for. A rule can pin a principal to a hash of its contents, so a change makes `min` ask again. The user approves lifecycle hooks one at a time, by name. A sensitive item enters a box only when every principal in that box can coexist with it. The CLI, its prompt, its headless refusal and `min task run` use the same policy. The daemon applies the client's verdicts. `min` converts an existing TOML policy on a best-effort basis, and a fresh install gets a default policy.

Release 0.8 adds network settings and credentials to what a box can carry. A box can now hold a credential. It can open egress to a host or a subnet. It can publish an ingress port and share the host network. It can also trust a CA certificate. A project, a loadout or a service can ask for each of these. The user policy decides them as it decides a host file. A request names a principal, an action and the item. Every principal in the box must be able to coexist with the item. With `@effect("ask")`, a rule makes `min` ask even when a `permit` matches the request. The approval of a credential for a project (BEP-105 to 108) is a rule in this policy. It is not a table of its own.

In this spec, an **activation** is the start of a box by any `min` command, whatever the box's Box Type. A restart and a resume of a stopped box are activations. A requirement applies to every box. None follows the Box Type, and a rule can tell boxes apart with `context.box.type`.

`min` runs **interactively** when the user passes neither `--no-prompt` nor the global `--no-input` flag, and `min` has a terminal. `--no-prompt` is a flag of every command that starts a box (UPOL-137). A prompt in this spec appears only when `min` runs interactively, and UPOL-106 to 108 state what happens otherwise.

**Success:** a rule can name one principal or one box of a project, and then decides no request from any other principal or box. This holds for every request that the policy governs, which means host files, host variables, box variables, box files, the host paths that a task mounts read-write, lifecycle hooks and packages. A pinned approval asks again when the principal's files change. A host file or host variable enters a box only when every principal in the box can coexist with it. `min task run` follows the same policy.

**First slice:** `min` reads `user_policy.cedar` and decides each host variable that a project inherits as a `readHostVariable` request, with the four outcomes, the prompt and the headless refusal. This slice follows the epic's order of work up to its first gate. The order is the file (S1), the outcomes (S2), the principals (S3) and one gate (S6).

## Users and stories

**Roles:** a developer who runs `min` on a machine that holds their own secrets. Another is a developer who reads the box spec to learn what `min` gates. A third writes a loadout or a `minimal.toml` project that other people run.

- AS A user who controls what boxes take from my machine. I WANT to write my user policy as Cedar rules in one file that `min` checks against a published schema. SO THAT `min` reports a mistake in a rule when it loads the file, and I do not discover it as a silent pass.
  <!-- Acceptance criteria, for the EARS step:
       - `min` reads `user_policy.cedar` from its config directory, `<config>/minimal/`. `min dirs` prints the path. The global `--config-dir` flag changes where `min` looks for the file, as it does for `config.toml`.
       - The schema (principals, actions, resources, their attributes and the request context, per the Vocabulary table and S3) is one file in the source tree, and `min` embeds it at build time. `docs/reference/user-policy.md` links to that file and does not copy it.
       - `HostFile` carries `path`, and `HostVariable` and `BoxVariable` carry `name`, as String attributes equal to the id. A rule such as `forbid(principal, action == Action::"readHostFile", resource) when { resource.path like "*/.DS_Store" };` validates.
       - A file that does not parse, or that does not validate against the schema, makes every activation fail. The error names the file, the line and the Cedar diagnostic.
       - An `@effect` annotation with a value other than `"ignore"` fails the load in the same way, and the error names the value.
       - `user_policy.toml` is no longer read as a policy. S19 covers what happens when it is present.
  -->
- AS A user. I WANT to mark a `forbid` rule as "ignore" so the item is left out and the activation continues. SO THAT I keep the two refusals I have today: drop this item and carry on, or stop everything.
  <!-- Acceptance criteria, for the EARS step:
       - `min` maps each Cedar answer to one outcome. Allow is Allowed. Deny where every matching `forbid` has `@effect("ignore")` is Ignored. Deny where a matching `forbid` lacks it is Denied. Deny with no matching rule is Undecided, and the user is asked.
       - An ignore rule and a deny rule that both match give Denied.
       - If any policy fails to evaluate for a request, the outcome is Denied, and the error names the policy's `@id` when it has one.
       - Unit tests cover each row of the mapping table in the design.
  -->
- AS A user writing rules. I WANT a `when` condition that names a project or a loadout and tests the contents of its definition. It also tests which of a project's boxes the request is for. SO THAT a rule applies to the principal and the box I mean and to no other.
  <!-- Acceptance criteria, for the EARS step:
       - A loadout is `Loadout::"<canonical path of its root directory>"`. A loadout in the flat layout, with `<name>.toml` beside `<name>/` rather than inside it, is addressed by the canonical path of the directory that holds `<name>.toml`, followed by `/<name>`, whether or not `<name>/` exists, as if its file were `<name>/loadout.toml`.
       - A project is `Project::"<canonical path of its root>"`. The walk that finds the project root (`crates/minimal/src/cmd/project.rs`) canonicalises the path, so a project reached through a symlink has one id.
       - The project's requests carry everything the box's expanded entry carries, including what `[defaults]` and `[defaults.<type>]` contribute.
       - The schema declares these attributes. A loadout carries `path` (its canonical root as a String), `sha256` (S4), `packages` (a `Set<String>`), `name` and an optional `description`. A project carries `path`, `sha256`, `upstream_url` and an optional `upstream_commit`.
       - The variables a loadout declares are entity tags. The tag name is the variable name. The tag value is the declared literal value, or `""` for an inherited variable. `principal.hasTag("AWS_PROFILE")` is true when the loadout declares `AWS_PROFILE`.
       - Every action declares the same context type, so every request carries `context.box`, for every principal. `context.box.name` is the box's entry name in `minimal.toml`, not the running box's name. `context.box.type` is its Box Type. `context.box.packages` is a `Set<String>` of its expanded entry's packages. `context.box.variables` is a `Set<String>` of the variable names its expanded entry declares. `context.box.spec_digest` is optional and holds the digest of its expanded Box Spec, when the expansion computes one (gominimal/inbox#731 S8).
       - A box created from the implicit `[sessions.default]` entry (spec 29 BOX-165) has `context.box.name == "default"`. That covers a project with no session entry, a project with only a legacy `[session]` table, and a project with no `minimal.toml`.
       - Every gate knows which box a request is for. `crates/minimal/src/cmd/boxes/create.rs` and `crates/minimal/src/task.rs` pass the selected entry to the gates that build the context: `compute_verdict` (`crates/minimal/src/cmd/mod.rs`), `handle_response` (`crates/boxes/src/client/handler.rs`) and `gate_task_env` (`crates/minimal/src/task.rs`). The wire does not carry the entry name, and it does not need to.
       - A test proves three things. A rule with `principal == Project::"/a"` and `when { context.box.name == "dev" }` decides requests for box `dev` of project `/a` and not for box `ci`. The same rule with no `when` decides requests for both. Neither rule decides a request from project `/b`.
  -->
- AS A user who approves a principal once. I WANT a hash of the principal's contents that I can pin a rule to. SO THAT any change to the principal withdraws an approval I pinned.
  <!-- Acceptance criteria, for the EARS step:
       - `min` first computes the git tree object id of the principal's files, the way git computes it, with git's SHA-256 object format in place of SHA-1. Blobs, tree entries, entry order and modes (`100644`, `100755`, `120000`, `40000`) follow git. `min` computes it from the files on disk and needs no git repository.
       - The content hash is SHA-256 over the header `minimal-source-hash-v1\0` followed by the 32-byte binary tree id. A change to how the hash is computed bumps the header version, so every pinned rule asks again, and the change ships as a breaking release.
       - The files are those the design's Scope rule names. Hidden files are included. `.git`, matches of the principal's own `.gitignore` files, and upload exclusions are skipped. Global gitignore, `.git/info/exclude` and `.ignore` files are not read. A symlink is hashed as its target text, as git stores it.
       - For a clean checkout of a SHA-256 git repository with no untracked files, no upload exclusions, no tracked files that match `.gitignore`, no submodules and no clean or smudge filters, the tree id equals `git rev-parse HEAD^{tree}`, and the content hash equals SHA-256 over the header and that id. A test proves it.
       - A loadout in the flat layout is hashed as if `<name>.toml` were `<name>/loadout.toml`, together with any files in `<name>/`. A flat loadout and a directory loadout with the same files give the same hash. A test proves it.
       - A rename, a move, an executable-bit change or a content change each change the hash. Tests cover each.
       - The hash is computed before the first gate that needs it. Activation computes it in the pass that reads files for upload and hook staging. The task path computes the project hash in its own pass, before its gate. An unreadable file fails the activation or the task.
       - `min policy hash <path>` prints the hash of the loadout or project whose root directory is `<path>`. For a loadout, `<path>` is the loadout directory `<name>/`, in both layouts. A path to a `.toml` file is refused, and the message names the directory to pass instead.
  -->
- AS A user. I WANT a rule to decide `readHostFile` for each host file that an attachment copies, separately for each principal. SO THAT approving a file for one principal does not approve it for every principal.
  <!-- Acceptance criteria, for the EARS step:
       - Each host file an attachment copies is a `HostFile::"<canonical path>"` request. The principal is the loadout that declares the attachment, or the project when the box's expanded entry carries it.
       - When the path is a symlink, the link and its target are two requests: `HostFile::"<absolute path of the link, not resolved>"` and `HostFile::"<canonical path of the target>"`. The file enters only when both are Allowed. If either is Denied, the activation fails. If either is Ignored, the file is left out, and the activation continues. An Undecided request asks the user, as any other request does.
       - Rules match absolute paths. They do not expand `~/` or `$NAME`, so no principal can change what a rule matches.
  -->
- AS A user. I WANT a rule to decide `writeBoxFile` for each file that an attachment places in my box, separately for each principal. SO THAT a principal cannot write a file such as `.bashrc` into my box, whatever file on my machine it comes from, without my approval.
  <!-- Acceptance criteria, for the EARS step:
       - Each file that a loadout's or a project's attachment places in the box is a `BoxFile::"<absolute path in the box>"` request. The principal is the loadout that declares the attachment, or the project when the box's expanded entry carries it. An attachment that expands to many files makes one request for each file.
       - `BoxFile` carries `path`, a String attribute equal to the id, as `HostFile` does. A rule such as `forbid(principal, action == Action::"writeBoxFile", resource) when { resource.path like "*/.bashrc" };` validates.
       - A file enters the box only when both its `readHostFile` request (S5) and its `writeBoxFile` request are Allowed. If either is Denied, the activation fails. If either is Ignored and neither is Denied, the file is left out, and the activation continues.
       - The prompt for an Undecided request shows the path in the box and the host file it comes from.
       - A Denied request fails the activation and names the principal, the path in the box and the rule's `@id`.
       - In a task, each attachment key with an absolute host path is also a `writeBoxFile` request, on the path where the task mounts the key in the box. The principal is the project, and the task is in `context.box`. The verdict names the key as allowed only when all its requests are Allowed. A key under `~/` makes no request, as S21b states.
       - A package cannot place an attachment file. It gets files in the box through `installPackage` (S9b), so it makes no `writeBoxFile` request.
  -->
- AS A user. I WANT a rule to decide `readHostVariable` for each variable that a principal inherits from my environment, separately for each principal. SO THAT a secret in my environment enters a box only for the principals I chose.
  <!-- Acceptance criteria, for the EARS step:
       - Each inherited variable that takes its value from the host is a `HostVariable::"<name>"` request. The principal is the loadout that declares the variable, or the project when the box's expanded entry carries it. A package cannot inherit a host variable: the daemon strips such variables before gating (`crates/boxes/src/daemon/composer.rs`).
       - An inherited variable that falls back to its default carries no host data and is checked as `setBoxVariable` (S7), not as `readHostVariable`.
       - Outcomes apply as S2 states. An Undecided request asks the user and names the principal and the variable.
  -->
- AS A user. I WANT a rule to decide `setBoxVariable` for each variable a principal defines in my box. SO THAT a principal cannot redefine a variable such as `PATH` or `LD_PRELOAD` without my approval.
  <!-- Acceptance criteria, for the EARS step:
       - Each literal variable, and each inherited variable that falls back to its default, is a `BoxVariable::"<name>"` request. The principal is the loadout or package that declares the variable, or the project when the box's expanded entry carries it.
       - The prompt for an Undecided request shows the value that would be set.
       - A Denied request fails the activation and names the principal, the variable and the rule's `@id`.
       - `min` gates each loadout's variables and attachments before it merges the loadouts. An Ignored item never reaches conflict detection, so `@effect("ignore")` on `EDITOR` lets two loadouts that both set it compose, with `EDITOR` left out (gominimal/inbox#763).
  -->
- AS A user. I WANT a host file or host variable to enter a box only when every principal in that box is permitted to coexist with it. SO THAT a principal I trust cannot carry my secret into a box that a principal I do not trust shares.
  <!-- Acceptance criteria, for the EARS step:
       - `min` holds the host values of loadout variables and the host files of loadout attachments until the daemon's `ContributionResponse` arrives, which names every package in the box from a non-default upstream (S9a). `min` sends the held items with its verdict, not in `ConfigureLoadout` (`crates/minimal/src/cmd/boxes/create.rs`).
       - For each host file or host variable that a `read` request allowed, `min` evaluates `coexistWithHostFile` or `coexistWithHostVariable` for every principal in the box: the project, each selected loadout, and each package from a non-default upstream.
       - The item enters only when every coexist request is Allowed. A Denied coexist request fails the activation and names the principal and the item. An Undecided one asks the user and names the principal.
       - A test builds a box that is permitted to read `AWS_PROFILE`, with a loadout that has no coexist rule, and shows that the user is asked before the variable enters.
       - A test adds a package from a non-default upstream that has no pending items, and shows that its coexist request is evaluated before a loadout's host variable leaves the client.
  -->
- AS A user who installs packages from upstreams other than gominimal/pkgs. I WANT such a package to be a principal that my rules can name, with the box variables it sets gated. SO THAT a third-party package cannot set variables in my box, or share a box with my secrets, without my approval.
  <!-- Acceptance criteria, for the EARS step:
       - A package whose upstream is not `https://github.com/gominimal/pkgs` is `Package::"<upstream url>#<package name>"`, with `branch` and `locked_commit` as attributes.
       - `ContributionResponse` (`crates/boxes/src/wire/request.rs`) carries every package in the box from a non-default upstream, with its upstream URL, branch and locked commit. Today a package's wire source is only `Package { name }` (`crates/boxes/src/core/source.rs`).
       - Each variable such a package sets is a `setBoxVariable` request (S7).
       - Packages from gominimal/pkgs are not principals and make no requests.
  -->
- AS A user. I WANT every package from an upstream other than gominimal/pkgs to need an `installPackage` decision before it enters a box. SO THAT no project, loadout or package can bring third-party code into my box without my approval.
  <!-- Acceptance criteria, for the EARS step:
       - A project whose box lists a package from a non-default upstream in its expanded entry, or a loadout that lists one, makes an `installPackage` request on `Package::"<upstream url>#<package name>"`, with the project or the loadout as principal.
       - A package from a non-default upstream whose dependency also comes from a non-default upstream makes an `installPackage` request for that dependency, with the package as principal.
       - A Denied request fails the activation and names the principal and the package. An Ignored package is left out, and the activation continues.
       - A package from gominimal/pkgs makes no `installPackage` request.
  -->
- AS A user approving hooks. I WANT every lifecycle hook to carry a name. SO THAT a rule can address one hook rather than every hook a principal declares.
  <!-- Acceptance criteria, for the EARS step:
       - A hook declaration requires `name`: `[[lifecycle_hooks]]` in a loadout, and in a project `[[defaults.session.lifecycle_hooks]]`, `[[session.lifecycle_hooks]]` and `lifecycle_hooks` in a `[boxes.<name>]` entry. A hook without it fails to parse with exit 3, and the error names the file and the hook's position. A loadout parse error exits 1 today, so this story maps it to exit 3, as arch's exit-code table states for invalid configuration.
       - Two hooks with the same name in one project or loadout fail to parse, and the error names both.
       - `docs/specs/11-spec-lifecycle-hooks`, `docs/reference/loadouts.md` and `docs/reference/minimal-dot-toml.md` show `name`. The release notes state the breaking change.
  -->
- AS A user. I WANT a rule to decide `executeLifecycleHook` for one hook name and event, or for many hooks at once. SO THAT I can approve one hook without approving the hooks that a principal adds later.
  <!-- Acceptance criteria, for the EARS step:
       - At activation, before any hook runs, `min` makes one `LifecycleHook::"<source>#<hook>:<event>"` request for each event that a hook declares. A hook that runs later, such as `on_attach` or `on_destroy`, runs under the verdict given at activation. The verdict that `min` returns to the daemon carries one entry for each hook and event, which changes `WireHookVerdict` (`crates/boxes/src/wire/policy.rs`). The principal is the loadout that declares the hook, or the project when the box's expanded entry carries it. `<source>` is the canonical path of the project or the loadout that declares the hook, so one rule on a project's hook covers every box that carries it unless the rule tests `context.box`.
       - A hook that is not Allowed does not run. Denied fails the activation. Ignored skips the hook, and the activation continues.
       - The prompt asks once per principal and lists each undecided hook by name and event. The user can approve them all or none. A permanent answer writes one rule for each listed hook, each with an `@id`, the exact principal, action and resource, and a `sha256` pin.
       - A test adds a new hook to an approved principal, and shows that the new hook is Undecided while the approved hook stays Allowed.
  -->
- AS A user. I WANT every loadout gated the same way, with trust stated by a rule. SO THAT where I saved a loadout never decides what it can take.
  <!-- Acceptance criteria, for the EARS step:
       - `min` reads loadouts only from `<config>/minimal/loadouts/`. No loadout skips a gate because of its directory.
       - A rule such as `permit(principal == Loadout::"<path>", action, resource);` permits every request from that loadout. A matching `forbid` still wins.
       - `docs/how-to/loadouts.md` and `docs/reference/user-policy.md` show the trust rule, with and without a pin.
  -->
- AS A user with no loadouts configured. I WANT the orientation banner and the shaped prompt to come with `min` itself, not from a built-in loadout. SO THAT a box with no loadouts does not make a user-policy request, also under `--no-prompt`.
  <!-- Acceptance criteria, for the EARS step:
       - `min` no longer composes a built-in `default` loadout (`BUILTIN_DEFAULT_TOML` in `crates/minimal/src/loadouts.rs`).
       - A box created with no loadouts still shows the orientation banner and the shaped prompt. They come from the session shell setup that ships with `min`, and they make no request to the user policy.
       - `MINIMAL_LOADOUTS` and the banner no longer report `default (built-in)`.
       - A loadout that sets `PS1` or `PROMPT_COMMAND` still changes the prompt, and S7 gates it.
       - With no loadouts and an empty policy file, `min` with the global `--no-input` flag creates a box for a project without variables, attachments or hooks, and does not fail.
  -->
- AS A user answering a prompt. I WANT "allow permanently", "ignore permanently" or "deny permanently" to write one narrow Cedar rule to my policy. SO THAT one keypress grants exactly the request I saw and nothing wider.
  <!-- Acceptance criteria, for the EARS step:
       - The prompt offers allow once, ignore once, abort, and permanent allow, ignore or deny, as today.
       - A permanent answer appends one rule with `@id("prompt-<date>-<n>")`, an exact principal, action and resource, and `when { principal.sha256 == "<hash>" }` for loadout and project principals. Ignore writes `@effect("ignore")`.
       - For a project's request, a permanent answer also asks for its scope, with "only this box" first. "Only this box" adds `context.box.name == "<entry name>"` to the rule's `when`, so an answer for `dev` does not decide for `ci`. "Every box in this project" adds no box condition. For a loadout or a package, there is no scope question.
       - Appending leaves every other byte of the file unchanged. A test compares the file before and after.
       - Apart from the trust prompt of S16, the prompt offers no rule wider than the request.
  -->
- AS A user asked again after a principal changes. I WANT the prompt to say that the principal changed since I approved it. SO THAT I review the change rather than approve a request that looks new.
  <!-- Acceptance criteria, for the EARS step:
       - When a rule that `min` wrote or printed (an `@id` that starts with `prompt-` or `cli-`) matches the request in all but its `sha256`, the prompt says that the principal changed since the approval and names the rule's `@id`.
       - A request that no such rule nearly matches is presented as a first request.
  -->
- AS A user who meets a loadout or project that my policy does not name, or that changed since I trusted it. I WANT the prompt to offer blanket approval, pinned or not, before it asks about each request. The approval covers that loadout, that project, or one box of that project. SO THAT a loadout or project I wrote stops prompting after one answer. I still choose request by request for principals I do not trust.
  <!-- Acceptance criteria, for the EARS step:
       - When a loadout or project makes an undecided request, the prompt first asks about the principal in two cases. In the first, no rule in the policy has `principal == <that principal>` in its scope. In the second, the only such rules are pinned rules that `min` wrote or printed (S15) whose `sha256` no longer matches, and the prompt says that the principal changed since approval (S15).
       - The prompt names the principal. For a project, it names the box the request is for and offers the scope first: every box in this project, or only this box. "Only this box" adds `context.box.name == "<entry name>"` to the rule. For a loadout, there is no scope question. The prompt then offers three choices:
  -->
- AS A user running `min` with `--no-prompt` or with no terminal. I WANT the refusal to print the Cedar rules that allow each undecided request. SO THAT I can paste them into my policy and run again.
  <!-- Acceptance criteria, for the EARS step:
       - With `--no-prompt` on a command that accepts it, the global `--no-input` flag, or no terminal, an Undecided request fails the activation. The error prints one ready-to-paste Cedar rule for each undecided request, in the form S14 writes. A rule for a project's request is limited to the box, with `context.box.name`, the narrower of S14's two scopes. Each printed rule has `@id("cli-<UTC date and time to the second>-<4 random hex digits>-<n>")`. The random part is the same for one run, and `<n>` counts the rules that run prints, so no two printed rules share an `@id`. The error names `<config>/minimal/user_policy.cedar`.
       - `min dash` refuses with a one-line error and does not prompt.
       - `crates/minimal/tests/cli.rs` pins the output.
  -->
- AS A user whose box `min` refused. I WANT the message to name the rule that refused it. SO THAT I can find and change that rule.
  <!-- Acceptance criteria, for the EARS step:
       - A Denied outcome names the `@id` of each matching `forbid` rule. A rule without `@id` is named by its position in the file.
       - This holds for requests from projects, loadouts and packages, at every gate.
  -->
- AS A user whose box is missing a file or a variable I expected. I WANT to see which items the user policy ignored for that box, and the rule that ignored each one. SO THAT I can tell a rule's decision apart from a fault after the activation output is gone.
  <!-- Acceptance criteria, for the EARS step:
       - Each verdict that `min` sends to the daemon carries the `@id` of the deciding rule. The verdict types in `crates/boxes/src/wire/policy.rs` gain the field.
       - Ignored loadout items, which `min` drops today before they reach the wire (`crates/boxes/src/client/composer.rs`), are sent as Ignored verdicts too. An Ignored item is sent without its value.
       - The box record stores each Ignored item with its principal, its resource and the rule's `@id`, for as long as the box record exists.
       - `min box show <box>` shows the Ignored items in a user-policy section, and `-o json` includes them.
       - Spec 29 BOX-159 gains the box record's Ignored items, and spec 28 BCLI-003 renders them. Both amendments land with this story.
  -->
- AS A user with an existing `user_policy.toml`. I WANT a command that writes an equivalent Cedar policy and tells me which rules it cannot convert. SO THAT my rules carry across the upgrade wherever Cedar can express them, and I review the rest before anything runs under it.
  <!-- Acceptance criteria, for the EARS step:
       - When `user_policy.toml` exists and `user_policy.cedar` does not, activation refuses. The refusal names `min policy convert`.
       - `min policy convert` writes `user_policy.cedar` from the TOML rules and leaves `user_policy.toml` in place.
       - A glob in a TOML rule becomes a `like` condition on `resource.path` or `resource.name` (S1). The TOML globs use `globset` defaults, where `*` crosses `/` as Cedar's `*` does, so `~/.ssh/**` and `*.pem` convert exactly. `~/` expands to the home directory of the user who runs the command.
       - Each rule it cannot express exactly appears in the output file as a comment with the original rule and the reason. The forms that do not convert exactly are `?`, `[...]`, `{a,b}`, a `/**/` in the middle of a path, and `$NAME`. The command prints how many rules it converted and how many it did not.
       - A `[hooks]` allow rule for an exact project root becomes `permit(principal == Project::"<root>", action == Action::"executeLifecycleHook", resource);`, which covers every box the project declares, as the TOML rule did. A root glob such as `~/work/**` becomes `permit(principal is Project, action == Action::"executeLifecycleHook", resource) when { principal.path like "/home/<user>/work/*" };`, which matches the same project roots under `globset` defaults. The `is Project` keeps it to project hooks, as the TOML `[hooks]` rules were. A deny rule becomes the same rule as a `forbid`, and an ignore rule a `forbid` with `@effect("ignore")`.
       - The converted policy validates against the schema (S1).
  -->
- AS A new user. I WANT `min` to write a default user policy when I have none. SO THAT I start from a policy that keeps well-known secrets out of every box and shows the common rules.
  <!-- Acceptance criteria, for the EARS step:
       - When neither `user_policy.cedar` nor `user_policy.toml` exists, the first activation writes `user_policy.cedar` from a template that ships with `min`.
       - The default policy validates against the schema and contains no `permit` rule.
       - It contains active `forbid` rules on every action for a `HostFile` under `~/.ssh`, `~/.aws` or `~/.gnupg`, with `~` expanded to the user's home directory when the file is written. It contains an `@effect("ignore")` rule for `.DS_Store` files.
       - It contains commented examples of a loadout trust rule, a pinned project rule, and a project rule limited to one box with `context.box.name`.
       - A test activates a box whose loadout attaches a file under `~/.ssh` with the default policy, and shows that the activation fails and names the `forbid` rule's `@id`.
  -->
- AS A user who runs a project's tasks. I WANT every way of running a task to gate the task's variables with the same Cedar policy and prompt as any other box. SO THAT a project I never read cannot take more of my environment through a task than through a session.
  <!-- Acceptance criteria, for the EARS step:
       - `min task run` gates a task's variables. Each variable in a task's `env_vars` that takes its value from the host is a `readHostVariable` request, with the project as principal and the task's box in `context.box`, whose `name` is the task's entry name. `min` decides it before it reads the value. This replaces the TOML gate in `crates/minimal/src/task.rs`.
       - Each literal task variable is a `setBoxVariable` request (S7).
       - A host variable that a read request allowed enters the task only after S8's coexist step. `min` holds the value until it knows every principal in the task's box: the project, each loadout the box carries (tasks pick up `default_loadouts` today, `crates/minimal/src/task.rs`), and each package from a non-default upstream.
       - A rule pinned to the project's `sha256` is evaluated on the task path. `min` computes the project hash before the gate (S4).
       - In-box `min run` refuses a task whose `env_vars` inherit a host value, and the message names `min task run <task>`.
       - The task path uses the S2 outcomes, the S14 prompt and permanent rules, the S16 trust prompt and the S17 headless refusal. A permanent answer writes to `user_policy.cedar`.
       - A test runs a task that inherits `AWS_PROFILE` with the global `--no-input` flag, under a policy with no rule for it, and shows that the task fails and prints the rule that would allow it.
  -->
- AS A user who runs a project's tasks. I WANT the host paths a task mounts and the third-party packages it installs to need a decision from my policy. SO THAT a task cannot mount my files or bring in third-party code that a session must ask me about.
  <!-- Acceptance criteria, for the EARS step:
       - Each attachment key a task declares with an absolute host path is a request with the project as principal and the task's box in `context.box`. A read-only `dir` or `file` key is a `readHostFile` request on `HostFile::"<declared path>"`. A read-write key is a `readHostFile` request and a `writeHostFile` request, and it needs both Allowed. A `~/` key mounts from the box's home, not the host, and makes no request.
       - `min` sends the daemon a verdict that names each allowed key with its kind and mode, and each dropped key. The daemon mounts only the allowed keys (`crates/minimald/src/exec/process.rs`). It refuses the task when the task declares attachments and no verdict came, when the task declares a key that the verdict does not name, or when a key's kind or mode differs from the verdict. This follows the design of the closed gominimal/minimal#2299.
       - In-box `min run` refuses a task that declares attachments, and the message names `min task run <task>`.
       - Each package that a task lists from a non-default upstream is an `installPackage` request (S9b), with the project as principal, decided before the daemon installs it. The verdict names the allowed packages, and the daemon installs no other package from a non-default upstream.
       - A test runs a task that declares a read-write attachment on a host directory, under a policy that permits `readHostFile` and not `writeHostFile`, and shows that the task fails before the daemon mounts anything.
  -->
- AS A developer who reads the box spec to learn what `min` does. I WANT spec 29 to describe loadout attachments and variables as gated by the Cedar user policy before `min` reads them. SO THAT the spec and this epic do not promise two different gates.
  <!-- Acceptance criteria, for the EARS step:
       - BOX-167 and BOX-182 read a loadout's config-file attachments under the user policy (`readHostFile`, S5), not under `[loadout-file-rules]`. An Undecided read with no terminal fails the expansion with exit 2, as UPOL-107 states, and the error names the file and the request.
       - BOX-183 compares only the variables that the user policy allowed, after the gate (S7). Its remedy names an `@effect("ignore")` rule in `user_policy.cedar`, not the TOML ignore list.
       - `box_entry` in `crates/minimal/src/cmd/boxes/create.rs` decides each inherited variable before it reads the value from the environment, as S6 requires.
  -->

- AS A user. I WANT to mark a `forbid` rule as "ask" so `min` asks me about a request although a `permit` rule matches it. SO THAT I can keep a standing question on an item that I otherwise approve, such as a credential.
  <!-- Acceptance criteria, for the EARS step:
       - `@effect("ask")` is a second value of the annotation that S2 introduces for "ignore". A matching `forbid` rule with it gives the request the outcome Undecided.
       - A plain `forbid` rule beats an ask rule, an ask rule beats an ignore rule, and an ignore rule beats a `permit`. The order for one request is Denied, then Undecided by ask, then Ignored, then Allowed.
       - The prompt for a request that an ask rule holds offers no permanent allow and no permanent ignore, because the ask rule would still match. The headless refusal prints no rule to paste for the same reason. It names the ask rule instead.
       - The Kani harness for the outcome mapping covers the ask mark.
  -->
- AS A user. I WANT a rule to decide whether a box can access a credential, separately for each project. SO THAT a project, a loadout or a service cannot put a credential of mine in a box whose code it controls without my approval.
  <!-- Acceptance criteria, for the EARS step:
       - A credential is a `[secrets]` entry that a box holds: a broker grant, a store reference or a `client_env` value. It is an `accessBoxCredential` request on `BoxCredential::"<id>"`. The ids are `broker:<mode>:<scopes>`, `store:<store>:<item>` and `client_env:<name>`. The scopes are sorted and joined with commas. A narrowed grant and a wider grant of one credential have different ids, so a rule for one never decides the other.
       - The principal is the project, whether the project, a loadout or a service asked for the credential. A linked worktree is a project of its own, with its own id, and asks again. `context.box` names the box's entry, as S3 states.
       - A `client_env` credential makes this request and no `readHostVariable` request.
       - The consent of a store item, which has no project, is a rule with no principal scope on the item: a `forbid` for deny, or a `forbid` with `@effect("ask")`.
       - A rule for a credential is an ordinary rule. It can name one project, match many project paths with `like`, or name no principal. No check at load limits its principal.
       - The trust rule of S16 covers credentials, as it covers every action of the project.
       - `min` mints no sealed member and sends no store reference for a credential until the request and every coexist request on it are Allowed.
       - The user holds the credential before `min` decides or asks. Otherwise `min` refuses as BEP-104 states.
       - `--yes` never answers the question about a credential, never answers a request that an ask rule holds, and does not show the trust prompt. For a credential or an ask rule the command fails with exit 2. It answers an undecided network or certificate request as allow once, with or without a rule for the principal, and writes no rule. `--no-prompt` overrides it. A denial exits 5. An undecided request with no prompt exits 2.
       - `min task run` decides the same request with the project as principal and the task in `context.box`.
       - The prompt says which project and which credential it asks about, and what an approval lets the code in the box do with the credential, at the breadth of the grant.
  -->
- AS A user. I WANT a rule to decide each host and subnet that a project, a loadout or a service opens in a box's egress. SO THAT a tool that I install cannot open a connection from the box that I did not choose.
  <!-- Acceptance criteria, for the EARS step:
       - Each host or subnet that a project or a selected loadout adds, and each host that a service of `network.uses` adds, is a `setBoxEgress` request on `BoxEgress::"host:<name>"` or `BoxEgress::"subnet:<cidr>"`. The attributes are `kind` and `value`. Egress to every address is the subnet `0.0.0.0/0`, so a rule can match it.
       - The principal is the project or the loadout that adds the item. For a service it is the project or the loadout that names the service. Spec 29 BOX-238 reports it for each value.
       - A value from a command-line flag, `[upstream]`, the defaults of a built-in Box Type or the client configuration has no principal and makes no request. A flag is the user's own act.
       - `min` decides a loadout's requests before the loadout's lists join the box's egress, as S7 states for variables.
       - An Ignored item leaves out only that host or subnet. The service's other hosts and its grant stay.
       - An undecided request prompts, and every principal in the box takes part in a coexist request on the item, as S8 states for host files.
  -->
- AS A user. I WANT a rule to decide the ports that a box publishes. SO THAT a project cannot expose a service from a box on my machine without my approval.
  <!-- Acceptance criteria, for the EARS step:
       - Each static port mapping of the project's expanded entry is a `setBoxIngress` request on `BoxIngress::"<proto>/<external port>:<internal port>"`, with kind `mapping`.
       - A dynamic range with the stance `allow` or `ask` is a request on `BoxIngress::"<proto>/<from>-<to>"`, with kind `range` and the stance in an attribute. A range with no stance, or with `deny`, makes no request.
       - A loadout cannot set ingress (BOX-239), so the principal is the project.
       - The prompt that `min` shows when a process in a running box listens on a port (NET-016) is a separate control and stays.
  -->
- AS A user. I WANT a rule to decide whether a box shares the host's network. SO THAT a project cannot reach services on my machine's loopback address or local network without my approval.
  <!-- Acceptance criteria, for the EARS step:
       - A box whose expanded network mode is `host_ip`, set by a project layer, makes a `setBoxNetworkMode` request on `BoxNetworkMode::"host_ip"`, with the project as principal. The modes `none` and `own_ip` make no request. A mode that no project layer sets has no principal and makes no request.
       - A loadout cannot set `mode` (BOX-239).
       - A coexist request goes to every principal in the box, so a loadout that holds a secret can refuse a box that shares the host network.
  -->
- AS A user. I WANT a rule to decide each CA certificate that a project or a loadout asks a box to trust. SO THAT a loadout cannot add a trust anchor to my box without my approval.
  <!-- Acceptance criteria, for the EARS step:
       - Each certificate in `trusted_cas` of a project or a selected loadout (BOX-167) is a `setBoxCertificate` request on `BoxCertificate::"<SHA-256 fingerprint>"`. The attributes are `subject` and `issuer`. The `trusted_cas` of the client configuration is the user's own act and makes no request.
       - A `file` source is also a `readHostFile` request on the file, with the same principal. A `keychain` or `pem` source makes no further request.
       - This story is not in the epic. The author confirmed it for 0.8 while this spec was written.
  -->
- AS A user who answers a prompt or reads a refusal about a credential, a host, a port, the host network or a certificate. I WANT the same outcomes, prompts and refusals as for a host file. SO THAT I learn one policy and not five.
  <!-- Acceptance criteria, for the EARS step:
       - The outcomes, the prompt, the permanent rules, the trust prompt and the headless refusal of S2, S14, S16 and S17 apply to every request in the five stories above.
       - Each of these items needs both its request and every coexist request Allowed before it takes effect in the box.
       - The verdict that `min` returns to the daemon has one entry for each egress item, ingress item, network mode and certificate, and the daemon refuses a box whose verdict has no entry for a declared one, as S9a states for attachment files. A credential has no entry, because `min` decides it before it mints, and the daemon never receives one that is not Allowed.
       - A task box gets the same requests as a session box. The policy does not treat the two Box Types differently.
  -->
- AS A user with an existing `user_policy.toml` that has a `[credential-rules]` table. I WANT `min policy convert` to convert those rules to Cedar rules. SO THAT my approved projects stay approved.
  <!-- Acceptance criteria, for the EARS step:
       - A rule that names a project becomes a rule with `principal == Project::"<root>"`. A rule that names none becomes a `forbid` with no principal scope.
       - An `allow` becomes a `permit`, a `deny` a `forbid` and an `ask` a `forbid` with `@effect("ask")`.
       - No `action_for_unspecified` default becomes a rule. Each appears as a comment that holds the suggested rule, as S19 states. A default of `ask` needs the comment because an organization's default of `allow` decides a request that no user rule matches.
       - The default policy for a new user shows commented examples of the new rules.
  -->

## Requirements

- **UPOL-001** THE SYSTEM SHALL read the user policy from `user_policy.cedar` in the config directory that `min dirs` prints, which is `<config>/minimal`.
  tier:     T0
  verify:   just test-one upol_policy_read_from_config_dir

- **UPOL-002** WHEN the user passes the global `--config-dir` flag THE SYSTEM SHALL read `user_policy.cedar` from the `minimal` directory under that path.
  tier:     T0
  verify:   just test-one upol_policy_follows_config_dir_flag

- **UPOL-003** THE SYSTEM SHALL check the user policy against the schema that `min` embeds at build time from one schema file in the source tree.
  tier:     T0
  verify:   just test-one upol_policy_validated_against_embedded_schema

- **UPOL-004** THE SYSTEM SHALL keep a link to the schema file in the user-policy reference page, with no copy of the schema in the page.
  tier:     T0
  verify:   just test-one upol_reference_links_schema

- **UPOL-005** THE SYSTEM SHALL give each `HostFile` and each `BoxFile` a `path` attribute, and each `HostVariable` and `BoxVariable` a `name` attribute, each a String equal to the entity id.
  tier:     T0
  verify:   just test-one upol_resource_string_attributes

- **UPOL-006** IF the user policy file does not parse or does not match the schema THEN THE SYSTEM SHALL stop every `min` command that starts a box with exit 3, and print an error that names the policy file and the line, and quotes the error text that Cedar reports.
  tier:     T0
  verify:   just test-one upol_invalid_policy_fails_activation

- **UPOL-007** IF a rule has an `@effect` annotation whose value is neither `"ignore"` nor `"ask"` THEN THE SYSTEM SHALL fail the load with exit 3 and a message that names the file, the line and the value.
  tier:     T0
  verify:   just test-one upol_unknown_effect_fails_load

- **UPOL-008** THE SYSTEM SHALL decide every request from `user_policy.cedar` alone, whether or not `user_policy.toml` exists.
  tier:     T0
  verify:   just test-one upol_toml_policy_not_read

- **UPOL-009** WHEN Cedar answers Allow for a request and no policy fails to evaluate THE SYSTEM SHALL give the request the outcome Allowed.
  tier:     T2
  verify:   just test-one upol_outcome_allow
  property: for every Allow answer without an evaluation error, the request gets the outcome Allowed.
  harness:  kani_outcome_mapping_is_total, exhaustive to an unwind bound of 5. This bound includes every Cedar answer with up to 4 matched rules, each with the ignore mark, the ask mark or no mark, with and without an evaluation error. The mapping must be a pure function over a summary of Cedar's response, separate from the call into Cedar.

- **UPOL-010** WHEN Cedar answers Deny, at least one `forbid` rule matches, every matching `forbid` rule carries `@effect("ignore")`, and no policy fails to evaluate THE SYSTEM SHALL give the request the outcome Ignored. IF no other request for the same item has the outcome Denied THEN THE SYSTEM SHALL leave the item out and continue the activation. Otherwise it SHALL fail the activation, as UPOL-155 states for an attached file.
  tier:     T2
  verify:   just test-one upol_outcome_ignored
  property: for every Deny with at least one matched rule, all matched rules marked ignore, and no evaluation error, the request gets the outcome Ignored.
  harness:  kani_outcome_mapping_is_total, exhaustive to an unwind bound of 5. This bound includes every Cedar answer with up to 4 matched rules, each with the ignore mark, the ask mark or no mark, with and without an evaluation error. The mapping must be a pure function over a summary of Cedar's response, separate from the call into Cedar.

- **UPOL-011** WHEN Cedar answers Deny and a matching `forbid` rule carries no `@effect` annotation THE SYSTEM SHALL give the request the outcome Denied and fail the activation with exit 5.
  tier:     T2
  verify:   just test-one upol_outcome_denied
  property: for every Deny with at least one matched rule that carries no mark, the request gets the outcome Denied.
  harness:  kani_outcome_mapping_is_total, exhaustive to an unwind bound of 5. This bound includes every Cedar answer with up to 4 matched rules, each with the ignore mark, the ask mark or no mark, with and without an evaluation error. The mapping must be a pure function over a summary of Cedar's response, separate from the call into Cedar.

- **UPOL-012** WHEN Cedar answers Deny, no rule matches the request, and no policy fails to evaluate THE SYSTEM SHALL give the request the outcome Undecided, and, while `min` runs interactively, ask the user unless another request for the same item has the outcome Ignored or Denied.
  tier:     T2
  verify:   just test-one upol_outcome_undecided
  property: for every Deny with no matched rule and no evaluation error, the request gets the outcome Undecided.
  harness:  kani_outcome_mapping_is_total, exhaustive to an unwind bound of 5. This bound includes every Cedar answer with up to 4 matched rules, each with the ignore mark, the ask mark or no mark, with and without an evaluation error. The mapping must be a pure function over a summary of Cedar's response, separate from the call into Cedar.

- **UPOL-013** IF any policy fails to evaluate for a request THEN THE SYSTEM SHALL give the request the outcome Denied, whatever the other policies answer.
  tier:     T2
  verify:   just test-one upol_evaluation_error_denies
  property: for every answer with an evaluation error, the request gets the outcome Denied, whatever else matched.
  harness:  kani_outcome_mapping_is_total, exhaustive to an unwind bound of 5. This bound includes every Cedar answer with up to 4 matched rules, each with the ignore mark, the ask mark or no mark, with and without an evaluation error. The mapping must be a pure function over a summary of Cedar's response, separate from the call into Cedar.

- **UPOL-014** IF a policy fails to evaluate for a request THEN THE SYSTEM SHALL name that policy's `@id` in the error, when the policy has one.
  tier:     T0
  verify:   just test-one upol_evaluation_error_names_id

- **UPOL-015** THE SYSTEM SHALL identify a loadout as `Loadout::"<canonical path of its root directory>"`, where UPOL-016 defines the root directory of a flat-layout loadout.
  tier:     T0
  verify:   just test-one upol_loadout_entity_id

- **UPOL-016** WHERE a loadout uses the flat layout THE SYSTEM SHALL identify it by the canonical path of the directory that holds `<name>.toml`, followed by `/<name>`, whether or not the optional directory `<name>/` exists, as if its file were `<name>/loadout.toml`.
  tier:     T0
  verify:   just test-one upol_flat_loadout_entity_id

- **UPOL-017** THE SYSTEM SHALL identify a project as `Project::"<canonical path of its root>"`, so that every path that reaches the project gives one id.
  tier:     T0
  verify:   just test-one upol_project_entity_id_canonical

- **UPOL-018** THE SYSTEM SHALL attribute to the project every item that the box's expanded entry carries, including what `[defaults]` and `[defaults.<type>]` contribute.
  tier:     T0
  verify:   just test-one upol_project_owns_expanded_entry_items

- **UPOL-019** THE SYSTEM SHALL give a loadout the attributes `path`, `sha256`, `packages`, `name` and an optional `description`.
  tier:     T0
  verify:   just test-one upol_loadout_attributes

- **UPOL-020** THE SYSTEM SHALL give a project the attributes `path`, `sha256`, `upstream_url` and an optional `upstream_commit`.
  tier:     T0
  verify:   just test-one upol_project_attributes

- **UPOL-021** THE SYSTEM SHALL give a loadout one tag for each variable it declares, whose value is the declared literal value, or `""` for an inherited variable.
  tier:     T0
  verify:   just test-one upol_loadout_variable_tags

- **UPOL-022** THE SYSTEM SHALL give every request a `context.box` that holds the box's entry name, its Box Type, the packages and variable names of its expanded entry, and the digest of its expanded Box Spec when the expansion computes one.
  tier:     T0
  verify:   just test-one upol_request_context_box

- **UPOL-023** THE SYSTEM SHALL apply a rule that tests `context.box.name` only to requests whose box has that entry name.
  tier:     T0
  verify:   just test-one upol_box_limited_rule_decides_only_its_box

- **UPOL-024** WHEN `min` creates a box from the implicit `[sessions.default]` entry THE SYSTEM SHALL set `context.box.name` to `"default"`.
  tier:     T0
  verify:   just test-one upol_implicit_entry_box_name

- **UPOL-025** THE SYSTEM SHALL compute a principal's content hash as SHA-256 over the bytes `minimal-source-hash-v1\0` followed by the 32-byte id of the git tree object of its files in git's SHA-256 object format.
  tier:     T0
  verify:   just test-one upol_content_hash_definition

- **UPOL-026** THE SYSTEM SHALL compute the content hash from the files on disk, with no git repository present.
  tier:     T0
  verify:   just test-one upol_content_hash_without_git_repo

- **UPOL-027** THE SYSTEM SHALL include in the content hash the hidden files and every file that holds the principal's definition, such as `minimal.toml` or `loadout.toml`, even when a `.gitignore` of the principal matches it. The content hash leaves out `.git`, the other paths that the principal's own `.gitignore` files match, and the paths that the upload excludes.
  tier:     T0
  verify:   just test-one upol_content_hash_file_set

- **UPOL-028** THE SYSTEM SHALL compute the content hash with no input from a global gitignore, `.git/info/exclude` or `.ignore` file.
  tier:     T0
  verify:   just test-one upol_content_hash_ignores_machine_ignore_files

- **UPOL-029** THE SYSTEM SHALL hash a symlink as its target text, not as the file it points to.
  tier:     T0
  verify:   just test-one upol_content_hash_symlink_as_target_text

- **UPOL-030** WHEN a principal's files are a clean checkout of a SHA-256 git repository without untracked files, upload exclusions, tracked files that match `.gitignore`, submodules or clean or smudge filters THE SYSTEM SHALL compute a tree id equal to `git rev-parse HEAD^{tree}`.
  tier:     T0
  verify:   just test-one upol_content_hash_matches_git_tree

- **UPOL-031** THE SYSTEM SHALL give a flat-layout loadout the content hash of a directory-layout loadout with the same files, with `<name>.toml` hashed as `<name>/loadout.toml`.
  tier:     T0
  verify:   just test-one upol_content_hash_flat_equals_directory

- **UPOL-032** WHEN a file that UPOL-027 includes in the content hash gets a new name, a new path, a new executable bit or new contents THE SYSTEM SHALL compute a different content hash.
  tier:     T0
  verify:   just test-one upol_content_hash_changes_with_files

- **UPOL-033** THE SYSTEM SHALL compute the content hash of a principal before the first gate that needs it, on every path that starts a box.
  tier:     T0
  verify:   just test-one upol_content_hash_before_first_gate

- **UPOL-170** WHEN `min` uploads or stages the files of a principal for a box THE SYSTEM SHALL stage and upload exactly the bytes that the gate hashed. `min` reads each file once into one snapshot, computes the content hash from that snapshot, and sends or stages the bytes of that same snapshot. IF `min` cannot take the snapshot THEN THE SYSTEM SHALL fail the activation. A second hash before the read does not meet this requirement, because the file can change between the hash and the read.
  tier:     T1
  verify:   just test-one upol_staged_files_match_gated_hash
  property: for every change to the files of a principal between the gate and the use, the bytes that enter the box are the bytes of the snapshot that the gate hashed, or the activation fails.

- **UPOL-178** WHEN `min` uploads or stages a symlink of a principal for a box THE SYSTEM SHALL stage the target text that UPOL-029 hashed, and not the contents of the file that the link points to.
  tier:     T0
  verify:   just test-one upol_staged_symlink_is_target_text

- **UPOL-034** IF `min` cannot read a file of a principal while it computes the content hash THEN THE SYSTEM SHALL fail the activation.
  tier:     T0
  verify:   just test-one upol_unreadable_file_fails

- **UPOL-035** WHEN `min policy hash <path>` runs on the root directory of a loadout or a project THE SYSTEM SHALL print that principal's content hash.
  tier:     T0
  verify:   just test-one upol_policy_hash_prints_hash

- **UPOL-036** WHERE the loadout uses the flat layout, WHEN `min policy hash` runs on its directory `<name>/` THE SYSTEM SHALL print the hash of that loadout.
  tier:     T0
  verify:   just test-one upol_policy_hash_flat_loadout

- **UPOL-037** IF the path that the user gives to `min policy hash` is a `.toml` file THEN THE SYSTEM SHALL refuse it with a message that names the directory to pass in its place.
  tier:     T0
  verify:   just test-one upol_policy_hash_refuses_toml_path

- **UPOL-150** IF the user policy file does not parse or does not match the schema THEN THE SYSTEM SHALL still run `min policy convert` and `min policy hash`.
  tier:     T0
  verify:   just test-one upol_policy_commands_run_with_broken_policy

- **UPOL-038** WHEN an attachment copies a host file into a box THE SYSTEM SHALL decide a `readHostFile` request on `HostFile::"<canonical path>"`, with the loadout that declares the attachment, or the project, as principal.
  tier:     T0
  verify:   just test-one upol_attachment_file_read_request

- **UPOL-039** WHEN a host file that an attachment copies is a symlink, or a directory on its path is a symlink, THE SYSTEM SHALL decide two `readHostFile` requests: one on the absolute, unresolved path of the file and one on its canonical path.
  tier:     T0
  verify:   just test-one upol_symlink_two_requests

- **UPOL-040** THE SYSTEM SHALL copy a host file that it reaches through a symlink into the box only when both of its requests have the outcome Allowed.
  tier:     T0
  verify:   just test-one upol_symlink_needs_both_allowed

- **UPOL-167** THE SYSTEM SHALL copy an attached file into the box only from the file that its `readHostFile` requests decided, or from a snapshot of it that `min` took when it decided.
  tier:     T1
  verify:   just test-one upol_attachment_copies_decided_file
  property: for every change to an attached file, its link or its target between the decision and the copy, the bytes that enter the box are the bytes of a file whose requests had the outcome Allowed.

- **UPOL-168** WHEN the target of an attached symlink changes between the decision and the copy, and `min` has no snapshot, THE SYSTEM SHALL decide again the `readHostFile` request on the unresolved path of the link and the one on the canonical path of its new target before it copies the file.
  tier:     T0
  verify:   just test-one upol_symlink_retarget_decides_again

- **UPOL-041** IF either request for a host file that `min` reaches through a symlink has the outcome Denied THEN THE SYSTEM SHALL fail the activation with exit 5.
  tier:     T0
  verify:   just test-one upol_symlink_denied_fails

- **UPOL-042** IF either request for a host file that `min` reaches through a symlink has the outcome Ignored and no request on the file has the outcome Denied, whatever its action, THEN THE SYSTEM SHALL leave the file out and continue the activation. IF any request on the file has the outcome Denied THEN THE SYSTEM SHALL fail the activation, as UPOL-041 and UPOL-155 state.
  tier:     T0
  verify:   just test-one upol_symlink_ignored_left_out

- **UPOL-043** THE SYSTEM SHALL match a rule against the absolute path that the request names, with no expansion of `~/` or `$NAME` in the rule.
  tier:     T1
  verify:   just test-one upol_rules_not_expanded
  property: for every rule and every absolute path, a `~/` or `$NAME` in a rule matches only those literal characters in a path. It never matches a home directory or an environment value.

- **UPOL-152** WHEN an attachment of a loadout or a project places a file in a box THE SYSTEM SHALL decide a `writeBoxFile` request on `BoxFile::"<absolute path in the box>"` for each file that the attachment places, with the loadout that declares the attachment, or the project, as principal.
  tier:     T0
  verify:   just test-one upol_attachment_write_box_file_request

- **UPOL-171** IF the destination of a file that an attachment places in the box, or a directory on its path, is a symlink when the daemon places the file THEN THE SYSTEM SHALL not place the file, exit 5, and print an error that says the box did not start and names the path in the box that is a symlink.
  tier:     T0
  verify:   just test-one upol_attachment_refuses_symlink_destination

- **UPOL-153** WHILE `min` runs interactively, WHEN a `writeBoxFile` request has the outcome Undecided THE SYSTEM SHALL ask the user, unless another request for the same file has the outcome Ignored or Denied, with a prompt that shows the path in the box and the host file that the box file comes from.
  tier:     T0
  verify:   just test-one upol_write_box_file_prompt_shows_path

- **UPOL-154** IF a `writeBoxFile` request has the outcome Denied THEN THE SYSTEM SHALL exit 5 and print an error that says the box did not start, names the project, loadout or package that asked, names the path in the box, and names the `@id` of the rule that refused it, or its position in the file when the rule has no `@id`.
  tier:     T0
  verify:   just test-one upol_write_box_file_denied_names

- **UPOL-155** THE SYSTEM SHALL copy an attached file into the box only when every request on it has the outcome Allowed. Those requests are its `readHostFile` request, its `writeBoxFile` request and every coexist request on it. For a symlink they include both of its `readHostFile` requests. The activation fails when any of them has the outcome Denied.
  tier:     T1
  verify:   just test-one upol_attachment_file_needs_read_and_write
  property: for every set of outcomes for the requests of an attached file, the file enters the box only when its `readHostFile` request, its `writeBoxFile` request, every coexist request on it and, for a symlink, both of its `readHostFile` requests have the outcome Allowed. The activation fails when any of them has the outcome Denied.

- **UPOL-156** IF a `writeBoxFile` request has the outcome Ignored and no request for the same file has the outcome Denied THEN THE SYSTEM SHALL leave the file out and continue the activation.
  tier:     T0
  verify:   just test-one upol_write_box_file_ignored_left_out

- **UPOL-044** WHEN a loadout or a project inherits a variable whose value comes from the host environment THE SYSTEM SHALL decide a `readHostVariable` request on `HostVariable::"<name>"`, with that loadout or the project as principal.
  tier:     T0
  verify:   just test-one upol_inherited_variable_read_request

- **UPOL-045** WHEN an inherited variable falls back to its default value THE SYSTEM SHALL decide a `setBoxVariable` request for it in place of a `readHostVariable` request.
  tier:     T0
  verify:   just test-one upol_default_fallback_is_set_request

- **UPOL-046** WHILE `min` runs interactively, WHEN a `readHostVariable` request has the outcome Undecided THE SYSTEM SHALL ask the user with a prompt that names the principal and the variable.
  tier:     T0
  verify:   just test-one upol_read_variable_prompt_names

- **UPOL-047** WHEN a loadout, a package or a project sets a literal variable in a box THE SYSTEM SHALL decide a `setBoxVariable` request on `BoxVariable::"<name>"`, with that principal.
  tier:     T0
  verify:   just test-one upol_literal_variable_set_request

- **UPOL-048** WHILE `min` runs interactively, WHEN a `setBoxVariable` request has the outcome Undecided THE SYSTEM SHALL ask the user with a prompt that shows the value that the box will get for the variable.
  tier:     T0
  verify:   just test-one upol_set_variable_prompt_shows_value

- **UPOL-049** IF a `setBoxVariable` request has the outcome Denied THEN THE SYSTEM SHALL exit 5 and print an error that says the box did not start, names the project, loadout or package that asked, names the variable, and names the `@id` of the rule that refused it, or its position in the file when the rule has no `@id`.
  tier:     T0
  verify:   just test-one upol_set_variable_denied_names

- **UPOL-050** THE SYSTEM SHALL decide each loadout's variables and attachments before it merges the loadouts.
  tier:     T0
  verify:   just test-one upol_gate_before_loadout_merge

- **UPOL-051** WHEN two loadouts set one variable to different values and a rule makes that variable Ignored THE SYSTEM SHALL compose the box with the variable left out and report no conflict.
  tier:     T0
  verify:   just test-one upol_ignored_variable_resolves_conflict

- **UPOL-052** THE SYSTEM SHALL keep the host values of the variables and the host files of the attachments that a loadout or the project declares on the client until the daemon names every package in the box from a non-default upstream and every coexist request on the item has the outcome Allowed. UPOL-054 limits what enters the box and does not replace this requirement.
  tier:     T1
  verify:   just test-one upol_loadout_host_values_held
  property: for every order in which the host values, the host files and the daemon's package list arrive, every host value and host file stays on the client until the daemon names every package and every coexist request on it has the outcome Allowed.

- **UPOL-053** WHEN a `readHostFile` or `readHostVariable` request has the outcome Allowed THE SYSTEM SHALL decide a `coexistWithHostFile` or `coexistWithHostVariable` request on that item for each principal in the box: the project, each loadout and each package from a non-default upstream.
  tier:     T1
  verify:   just test-one upol_coexist_requests_for_every_principal
  property: for every box, every item that has the outcome Allowed gets one coexist request for each principal in the box.

- **UPOL-054** THE SYSTEM SHALL put a host file or a host variable into the box only when every coexist request on it has the outcome Allowed.
  tier:     T1
  verify:   just test-one upol_coexist_all_allowed
  property: for every list of coexist outcomes, of any length, the item enters only when every request has the outcome Allowed, and the activation fails when any request has the outcome Denied.

- **UPOL-055** IF a coexist request has the outcome Denied THEN THE SYSTEM SHALL exit 5 and print an error that says the box did not start, names the project, loadout or package that asked, names the item, and names the `@id` of the rule that refused it, or its position in the file when the rule has no `@id`.
  tier:     T1
  verify:   just test-one upol_coexist_denied_fails
  property: for every list of coexist outcomes, of any length, the item enters only when every request has the outcome Allowed, and the activation fails when any request has the outcome Denied.

- **UPOL-056** WHILE `min` runs interactively, WHEN a coexist request has the outcome Undecided and no other request for the same item has the outcome Ignored or Denied, whatever its action, including a request on the unresolved or the canonical path of a file, THE SYSTEM SHALL ask the user with a prompt that names the principal.
  tier:     T0
  verify:   just test-one upol_coexist_prompt_names_principal

- **UPOL-151** WHEN a coexist request has the outcome Ignored and no request on the same item has the outcome Denied, whatever its action, THE SYSTEM SHALL leave the item out and continue the activation. IF any request on the item has the outcome Denied THEN THE SYSTEM SHALL fail the activation, as UPOL-155 states for an attached file.
  tier:     T0
  verify:   just test-one upol_coexist_ignored_leaves_item_out

- **UPOL-057** THE SYSTEM SHALL identify a package from an upstream other than `https://github.com/gominimal/pkgs` as `Package::"<upstream url>#<package name>"`, with the attributes `branch` and `locked_commit`.
  tier:     T0
  verify:   just test-one upol_package_entity

- **UPOL-058** WHEN the daemon resolves a box's contributions THE SYSTEM SHALL send `min` every package in the box from a non-default upstream, with its upstream URL, branch and locked commit.
  tier:     T0
  verify:   just test-one upol_daemon_names_non_default_packages

- **UPOL-059** THE SYSTEM SHALL not make a request with a package from `https://github.com/gominimal/pkgs` as principal or as `installPackage` resource.
  tier:     T0
  verify:   just test-one upol_default_upstream_makes_no_request

- **UPOL-060** WHEN a project's box or a loadout lists a package from a non-default upstream THE SYSTEM SHALL decide an `installPackage` request on that package, with the project or the loadout as principal.
  tier:     T0
  verify:   just test-one upol_install_package_request

- **UPOL-061** WHEN a package depends on a package from a non-default upstream THE SYSTEM SHALL decide an `installPackage` request on the dependency, with the nearest package on the dependency chain that is from a non-default upstream as principal. When no package on the chain is from a non-default upstream, the principal is the project or the loadout that lists the first package of the chain, however many default-upstream packages lie between.
  tier:     T0
  verify:   just test-one upol_install_dependency_request

- **UPOL-062** IF an `installPackage` request has the outcome Denied THEN THE SYSTEM SHALL exit 5 and print an error that says the box did not start, names the project, loadout or package that asked, names the package, and names the `@id` of the rule that refused it, or its position in the file when the rule has no `@id`.
  tier:     T0
  verify:   just test-one upol_install_denied_fails

- **UPOL-063** WHEN an `installPackage` request has the outcome Ignored and no other package in the box depends on that package THE SYSTEM SHALL leave the package out and continue the activation.
  tier:     T0
  verify:   just test-one upol_install_ignored_left_out

- **UPOL-180** IF an `installPackage` request has the outcome Ignored and another package in the box depends on that package THEN THE SYSTEM SHALL exit 5 and print an error that says the box did not start and names the dependent package, the ignored package and the rule that ignored it. The rule appears by its `@id`, or by its position in the file when it has no `@id`.
  tier:     T0
  verify:   just test-one upol_install_ignored_dependency_fails

- **UPOL-064** IF a lifecycle hook declaration in `minimal.toml` or in a loadout has no `name` THEN THE SYSTEM SHALL fail the parse with exit 3 and a message that names the file and the position of the hook.
  tier:     T0
  verify:   just test-one upol_hook_without_name_fails

- **UPOL-065** IF two lifecycle hooks in one project or one loadout have the same `name` THEN THE SYSTEM SHALL fail the parse with exit 3 and a message that names both hooks.
  tier:     T0
  verify:   just test-one upol_duplicate_hook_name_fails

- **UPOL-066** THE SYSTEM SHALL show the required `name` key in the lifecycle-hooks spec, the loadouts reference and the `minimal.toml` reference.
  tier:     T0
  verify:   just test-one upol_docs_show_hook_name

- **UPOL-067** THE SYSTEM SHALL state in the release notes of the release that adds the user policy that hook declarations require `name`.
  tier:     T0
  verify:   just test-one upol_release_notes_state_hook_name
  <!-- ubiquitous; the test reads the release notes when the release is cut, and fails the release if they lack the statement (gominimal/inbox#1231 S10) -->

- **UPOL-068** WHEN `min` activates a box THE SYSTEM SHALL decide one `executeLifecycleHook` request on `LifecycleHook::"<source>#<hook>:<event>"` for each event of each hook, before any hook runs, with the declaring loadout or the project as principal.
  tier:     T0
  verify:   just test-one upol_hook_request_per_event

- **UPOL-069** THE SYSTEM SHALL run a hook for a later event, such as `on_attach` or `on_destroy`, under the outcome decided at activation.
  tier:     T0
  verify:   just test-one upol_later_hook_events_use_activation_outcome

- **UPOL-070** THE SYSTEM SHALL deliver the outcome for each hook and event to the daemon as a separate entry.
  tier:     T0
  verify:   just test-one upol_hook_verdict_per_event

- **UPOL-071** THE SYSTEM SHALL run a hook for an event only when its request has the outcome Allowed.
  tier:     T1
  verify:   just test-one upol_hook_runs_only_when_allowed
  property: for every assignment of outcomes to the events of a hook, the hook runs for an event only when that event occurs and its request has the outcome Allowed.

- **UPOL-072** IF an `executeLifecycleHook` request has the outcome Denied THEN THE SYSTEM SHALL fail the activation with exit 5.
  tier:     T0
  verify:   just test-one upol_hook_denied_fails

- **UPOL-073** WHEN an `executeLifecycleHook` request has the outcome Ignored THE SYSTEM SHALL skip the hook for that event and continue the activation.
  tier:     T0
  verify:   just test-one upol_hook_ignored_skipped

- **UPOL-074** WHILE `min` runs interactively, WHEN a principal has one or more Undecided hook requests THE SYSTEM SHALL ask the user once for that principal, in a prompt that lists each undecided hook by name and event and takes one answer for all of them.
  tier:     T0
  verify:   just test-one upol_hook_prompt_once_per_principal

- **UPOL-075** WHEN the user answers a hook prompt with a permanent answer THE SYSTEM SHALL write one rule for each listed hook and event, each with an `@id`, the exact principal, action and resource, and a `sha256` pin.
  tier:     T0
  verify:   just test-one upol_hook_permanent_answer_rule_per_hook

- **UPOL-076** THE SYSTEM SHALL read loadouts only from `<config>/minimal/loadouts/`.
  tier:     T0
  verify:   just test-one upol_one_loadouts_directory

- **UPOL-077** THE SYSTEM SHALL decide every loadout's requests through the user policy, whatever directory the loadout is in.
  tier:     T0
  verify:   just test-one upol_no_loadout_skips_gate

- **UPOL-078** WHERE a rule permits every action for `principal == Loadout::"<path>"` THE SYSTEM SHALL allow every request from that loadout that no `forbid` rule matches and that has no policy evaluation error.
  tier:     T0
  verify:   just test-one upol_loadout_trust_rule

- **UPOL-079** THE SYSTEM SHALL show the loadout trust rule, with and without a `sha256` pin, in the loadouts concept page and the user-policy reference.
  tier:     T0
  verify:   just test-one upol_docs_show_trust_rule

- **UPOL-080** THE SYSTEM SHALL compose no built-in loadout.
  tier:     T0
  verify:   just test-one upol_no_builtin_loadout

- **UPOL-081** WHEN `min` creates a box with no loadouts THE SYSTEM SHALL show the orientation banner and the shaped prompt in its shell, with no request to the user policy.
  tier:     T0
  verify:   just test-one upol_banner_without_loadout

- **UPOL-082** THE SYSTEM SHALL leave `default (built-in)` out of `MINIMAL_LOADOUTS` and out of the banner.
  tier:     T0
  verify:   just test-one upol_no_builtin_in_loadouts_env

- **UPOL-083** WHEN a loadout sets `PS1` or `PROMPT_COMMAND` and its `setBoxVariable` request has the outcome Allowed THE SYSTEM SHALL use the loadout's value in the box shell.
  tier:     T0
  verify:   just test-one upol_loadout_prompt_override

- **UPOL-084** WHEN `min` with the global `--no-input` flag creates a box with no loadouts, under an empty policy, for a project without variables, attachments, hooks or packages from a non-default upstream, whether listed or reached as a dependency (UPOL-061), THE SYSTEM SHALL create the box and exit 0.
  tier:     T0
  verify:   just test-one upol_empty_project_no_input_succeeds

- **UPOL-085** WHEN the user policy asks the user about a request, except for a request that UPOL-184 or UPOL-235 covers and a question that UPOL-229 restricts, THE SYSTEM SHALL offer allow once, ignore once, abort, allow permanently, ignore permanently and deny permanently.
  tier:     T0
  verify:   just test-one upol_prompt_choices

- **UPOL-086** WHEN the user gives a permanent answer THE SYSTEM SHALL append one rule with `@id("prompt-<date>-<n>")` that names the exact principal, action and resource.
  tier:     T1
  verify:   just test-one upol_permanent_answer_appends_rule
  property: for every request, the rule that a permanent answer writes matches that request and no other request that differs in principal, action or resource.

- **UPOL-087** WHERE the principal of a permanent answer is a loadout or a project THE SYSTEM SHALL add `principal.sha256 == "<hash>"` to the `when` of the rule it writes.
  tier:     T0
  verify:   just test-one upol_permanent_answer_pins_hash

- **UPOL-160** WHEN `min` asks the user about a request from a package from a non-default upstream, or about an `installPackage` request on one, THE SYSTEM SHALL show the package's locked commit in the prompt.
  tier:     T0
  verify:   just test-one upol_package_prompt_shows_locked_commit

- **UPOL-161** WHERE the principal of a permanent answer is a package from a non-default upstream THE SYSTEM SHALL add `principal.locked_commit == "<commit>"` to the `when` of the rule it writes, with the commit that the prompt showed.
  tier:     T0
  verify:   just test-one upol_permanent_answer_pins_locked_commit

- **UPOL-162** WHERE the resource of a permanent answer is a package from a non-default upstream THE SYSTEM SHALL add `resource.locked_commit == "<commit>"` to the `when` of the rule it writes, with the commit that the prompt showed.
  tier:     T0
  verify:   just test-one upol_permanent_answer_pins_resource_commit

- **UPOL-088** WHEN the user answers ignore permanently THE SYSTEM SHALL write a `forbid` rule that carries `@effect("ignore")`.
  tier:     T0
  verify:   just test-one upol_ignore_permanently_rule

- **UPOL-089** WHEN the user gives a permanent answer on a project's request THE SYSTEM SHALL ask for the scope, with "only this box" offered first and "every box in this project" second.
  tier:     T0
  verify:   just test-one upol_permanent_answer_scope_question

- **UPOL-090** WHEN the user picks "only this box" THE SYSTEM SHALL add `context.box.name == "<entry name>"` to the `when` of the rule it writes.
  tier:     T0
  verify:   just test-one upol_only_this_box_rule

- **UPOL-091** WHEN `min` appends a rule to `user_policy.cedar` THE SYSTEM SHALL leave every other byte of the file unchanged.
  tier:     T1
  verify:   just test-one upol_append_preserves_file
  property: for every policy file text and every appended rule, the old text is an exact prefix of the new text.

- **UPOL-092** THE SYSTEM SHALL offer at the request prompt no rule wider than the request.
  tier:     T1
  verify:   just test-one upol_prompt_offers_no_wider_rule
  property: for every request, each rule that the prompt offers matches that request and no other request that differs in principal, action or resource.

- **UPOL-093** WHEN a rule whose `@id` starts with `prompt-` or `cli-` matches a request in all but a `sha256` or `locked_commit` condition on the principal THE SYSTEM SHALL say in the prompt that the principal changed since the user approved it, and name that rule's `@id`. WHEN such a rule differs only in a `locked_commit` condition on the resource, that is an `installPackage` request, THE SYSTEM SHALL say that the package changed since the user approved it, and name that rule's `@id`.
  tier:     T0
  verify:   just test-one upol_prompt_says_principal_changed

- **UPOL-094** WHEN no such rule nearly matches an Undecided request THE SYSTEM SHALL present the request as a first request.
  tier:     T0
  verify:   just test-one upol_prompt_first_request

- **UPOL-095** WHILE `min` runs interactively and the user did not pass `--yes`, WHEN a loadout or a project makes an Undecided request and no rule has `principal == <that principal>` in its scope THE SYSTEM SHALL ask about the principal with the trust prompt before it asks about the request.
  tier:     T0
  verify:   just test-one upol_trust_prompt_for_new_principal

- **UPOL-096** WHILE `min` runs interactively, WHEN a loadout or a project makes an Undecided request, at least one rule has `principal == <that principal>`, and every such rule has a `prompt-` or `cli-` `@id` and a `sha256` pin that no longer matches THE SYSTEM SHALL ask with the trust prompt and say that the principal changed since the user approved it.
  tier:     T0
  verify:   just test-one upol_trust_prompt_for_changed_principal

- **UPOL-097** WHEN the trust prompt asks about a project THE SYSTEM SHALL name the box the request is for and offer the scope "every box in this project" or "only this box" before the trust choices.
  tier:     T0
  verify:   just test-one upol_trust_prompt_project_scope

- **UPOL-098** WHEN the trust prompt asks about a principal THE SYSTEM SHALL offer three choices, namely trust this scope, trust this scope at its current contents, or no blanket approval.
  tier:     T0
  verify:   just test-one upol_trust_prompt_choices

- **UPOL-099** WHEN the user picks trust this scope THE SYSTEM SHALL write `permit(principal == <principal>, action, resource);` with an `@id`, and with `context.box.name == "<entry name>"` in its `when` when the scope is one box.
  tier:     T0
  verify:   just test-one upol_trust_rule_written

- **UPOL-100** WHEN the user picks trust this scope at its current contents THE SYSTEM SHALL write the same rule with `principal.sha256 == "<hash>"` in its `when`.
  tier:     T0
  verify:   just test-one upol_pinned_trust_rule_written

- **UPOL-101** WHEN the user picks no blanket approval THE SYSTEM SHALL continue with the request prompt for each Undecided request.
  tier:     T0
  verify:   just test-one upol_no_blanket_approval_continues

- **UPOL-102** WHEN the user picks a trust choice and a stale pinned trust rule exists for the principal with the same scope as the choice, that is every box or the same one box, THE SYSTEM SHALL replace that rule in place, keep its `@id`, and leave every other byte of the file unchanged. A stale rule for the principal with another scope stays as it is. When no stale rule has the chosen scope, `min` adds the new rule as UPOL-099 and UPOL-100 state.
  tier:     T1
  verify:   just test-one upol_stale_trust_rule_replaced
  property: for every policy file text that holds a stale pinned trust rule, every byte outside that rule stays the same after the replace, and the rule keeps its @id.

- **UPOL-103** THE SYSTEM SHALL ask about a package from a non-default upstream only with the request prompt, never with the trust prompt.
  tier:     T0
  verify:   just test-one upol_no_trust_prompt_for_packages

- **UPOL-104** WHEN the trust prompt offers its first two choices THE SYSTEM SHALL say that the rule permits every action for the scope, name the boxes of the project that it covers, and say that `forbid` rules still win.
  tier:     T0
  verify:   just test-one upol_trust_prompt_states_effect

- **UPOL-105** WHEN the user picks a trust choice THE SYSTEM SHALL decide that principal's requests again under the new rule, and ask only about those still Undecided.
  tier:     T0
  verify:   just test-one upol_trust_choice_redecides

- **UPOL-106** WHILE the user passes `--no-prompt` to a command that accepts it or the global `--no-input` flag, or `min` has no terminal, THE SYSTEM SHALL not show a trust prompt.
  tier:     T0
  verify:   just test-one upol_headless_no_trust_prompt

- **UPOL-107** WHILE the user passes `--no-prompt` to a command that accepts it or the global `--no-input` flag, or `min` has no terminal, IF a request has the outcome Undecided, UPOL-230 does not answer it, no `@effect("ask")` rule matches it, no other request for the same item has the outcome Ignored or Denied, and, for an `accessBoxCredential` request, the decision of UPOL-234 is `ask`, no `ask` of the organization's table holds it and BEP-108 does not leave the grant of the credential out THEN THE SYSTEM SHALL fail with exit 2 and print an error that says `min` cannot ask because it has no prompt, and says the user can run it again with a terminal or add a rule to `<config>/minimal/user_policy.cedar`.
  tier:     T0
  verify:   just test-one upol_headless_undecided_fails

- **UPOL-108** WHILE the user passes `--no-prompt` to a command that accepts it or the global `--no-input` flag, or `min` has no terminal, IF a request has the outcome Undecided, UPOL-230 does not answer it, no `@effect("ask")` rule matches it, no other request for the same item has the outcome Ignored or Denied, and, for an `accessBoxCredential` request, the decision of UPOL-234 is `ask`, no `ask` of the organization's table holds it and BEP-108 does not leave the grant of the credential out THEN THE SYSTEM SHALL print one ready-to-paste Cedar rule for each such Undecided request and name `<config>/minimal/user_policy.cedar`.
  tier:     T0
  verify:   just test-one upol_headless_prints_rules

- **UPOL-109** WHEN `min` prints a rule for a project's request THE SYSTEM SHALL limit the rule to the box with `context.box.name`.
  tier:     T0
  verify:   just test-one upol_printed_rule_box_limited

- **UPOL-181** WHEN `min` prints a rule for an `installPackage` request THE SYSTEM SHALL add `principal.locked_commit == "<commit>"` to its `when` where the principal is a package from a non-default upstream, and `resource.locked_commit == "<commit>"` for the package that the request names, with the commits of the request.
  tier:     T0
  verify:   just test-one upol_printed_install_rule_pins_commits

- **UPOL-110** WHEN `min` prints rules in one run THE SYSTEM SHALL give each one `@id("cli-<UTC date and time to the second>-<4 random hex digits>-<n>")`, with one random part for the run and `<n>` counting the rules it prints.
  tier:     T0
  verify:   just test-one upol_printed_rule_ids_unique

- **UPOL-111** IF `min dash` meets an Undecided request THEN THE SYSTEM SHALL refuse it with a one-line error and not show a prompt.
  tier:     T0
  verify:   just test-one upol_dash_refuses_undecided

- **UPOL-112** IF a request has the outcome Denied THEN THE SYSTEM SHALL name in the error the `@id` of each matching `forbid` rule, or its position in the file when it has no `@id`.
  tier:     T0
  verify:   just test-one upol_denial_names_rule

- **UPOL-113** WHEN `min` returns its verdicts to the daemon THE SYSTEM SHALL carry with each verdict what decided it. That is the `@id` of the deciding rule, or the position of that rule in the file when it has no `@id`, or a mark that the user answered allow once or ignore once at the prompt and no rule decided.
  tier:     T0
  verify:   just test-one upol_verdict_carries_rule_id

- **UPOL-114** WHEN a loadout item has the outcome Ignored THE SYSTEM SHALL send it to the daemon as an Ignored verdict, without its value.
  tier:     T0
  verify:   just test-one upol_ignored_loadout_item_sent_without_value

- **UPOL-115** THE SYSTEM SHALL keep each Ignored item in the box record, with its principal and resource and with what decided it (UPOL-113), for as long as the box record exists.
  tier:     T0
  verify:   just test-one upol_box_record_keeps_ignored_items

- **UPOL-116** WHEN `min box show <box>` runs THE SYSTEM SHALL list the box's Ignored items in a user-policy section, and include them in `-o json`.
  tier:     T0
  verify:   just test-one upol_box_show_lists_ignored_items

- **UPOL-117** THE SYSTEM SHALL describe in spec 29 BOX-159 that the box record lists the Ignored items, and in spec 28 BCLI-003 that `min box show` renders them.
  tier:     T0
  verify:   just test-one upol_specs_carry_ignored_items

- **UPOL-118** IF `user_policy.toml` exists and `user_policy.cedar` does not THEN THE SYSTEM SHALL refuse the activation with exit 3 and a message that tells the user to convert the policy file and names `min policy convert`.
  tier:     T0
  verify:   just test-one upol_toml_without_cedar_refuses

- **UPOL-119** WHEN `min policy convert` runs THE SYSTEM SHALL write `user_policy.cedar` from the rules in `user_policy.toml` and leave `user_policy.toml` in place.
  tier:     T0
  verify:   just test-one upol_convert_writes_cedar_keeps_toml

- **UPOL-169** IF `user_policy.cedar` already exists and the user does not pass `-f` or `--force` THEN THE SYSTEM SHALL make `min policy convert` exit 3 without changing the file, and print an error that says the file exists and that the user can run the command again with `--force` to replace it.
  tier:     T0
  verify:   just test-one upol_convert_refuses_to_replace

- **UPOL-120** WHEN `min policy convert` converts a glob that matches a resource THE SYSTEM SHALL write a `like` condition on `resource.path` or `resource.name`, with `~/` expanded to the home directory of the user who runs the command.
  tier:     T1
  verify:   just test-one upol_convert_glob_to_like
  property: for every glob in the convertible set and every absolute path, the glob matches the path under globset defaults exactly when the converted like pattern matches it under Cedar.

- **UPOL-121** IF `min` cannot express a TOML rule exactly in Cedar THEN THE SYSTEM SHALL write it into the output file as a comment with the original rule and the reason.
  tier:     T0
  verify:   just test-one upol_convert_unconvertible_as_comment

- **UPOL-164** WHEN `min policy convert` cannot convert at least one rule THE SYSTEM SHALL write a comment line at the top of `user_policy.cedar` that marks the file as unreviewed, and tell the user that `min` refuses to start boxes until the user reviews the commented rules and deletes that line.
  tier:     T0
  verify:   just test-one upol_convert_marks_file_unreviewed

- **UPOL-165** IF `user_policy.cedar` has the comment line that marks it as unreviewed THEN THE SYSTEM SHALL stop every `min` command that starts a box with exit 3, and print an error that names the policy file and says that it has TOML rules that were not converted. The error also tells the user to review the commented rules and delete the marker line.
  tier:     T0
  verify:   just test-one upol_unreviewed_policy_refuses

- **UPOL-122** WHEN `min policy convert` finishes THE SYSTEM SHALL print how many rules it converted and how many it did not.
  tier:     T0
  verify:   just test-one upol_convert_prints_counts

- **UPOL-123** WHEN `min policy convert` converts an allow, a deny or an ignore rule THE SYSTEM SHALL write a `permit`, a `forbid`, or a `forbid` with `@effect("ignore")`.
  tier:     T0
  verify:   just test-one upol_convert_rule_kinds

- **UPOL-124** WHEN `min policy convert` converts a `[hooks]` rule for an exact project root THE SYSTEM SHALL write it with `principal == Project::"<root>"` and `action == Action::"executeLifecycleHook"`.
  tier:     T0
  verify:   just test-one upol_convert_hooks_exact_root

- **UPOL-125** WHEN `min policy convert` converts a `[hooks]` rule with a root glob THE SYSTEM SHALL write it with `principal is Project` and `principal.path like "<expanded glob>"`.
  tier:     T1
  verify:   just test-one upol_convert_hooks_root_glob
  property: for every glob in the convertible set and every absolute path, the glob matches the path under globset defaults exactly when the converted like pattern matches it under Cedar.

- **UPOL-126** THE SYSTEM SHALL write a converted policy that matches the schema.
  tier:     T0
  verify:   just test-one upol_converted_policy_validates

- **UPOL-127** WHEN an activation starts and neither `user_policy.cedar` nor `user_policy.toml` exists THE SYSTEM SHALL write `user_policy.cedar` from the template in `min`.
  tier:     T0
  verify:   just test-one upol_default_policy_written

- **UPOL-128** THE SYSTEM SHALL include a default policy that matches the schema and has no `permit` rule.
  tier:     T0
  verify:   just test-one upol_default_policy_validates_no_permit

- **UPOL-129** THE SYSTEM SHALL write into the default policy active `forbid` rules on every action for a `HostFile` whose unresolved path is under `~/.ssh`, `~/.aws` or `~/.gnupg`, and further rules for a `HostFile` under the canonical path of each of those directories when it differs, with `~` expanded to the user's home directory and each canonical path resolved when `min` writes the policy.
  tier:     T0
  verify:   just test-one upol_default_policy_forbids_secret_dirs

- **UPOL-130** THE SYSTEM SHALL write into the default policy a `forbid` rule with `@effect("ignore")` for `.DS_Store` files.
  tier:     T0
  verify:   just test-one upol_default_policy_ignores_ds_store

- **UPOL-131** THE SYSTEM SHALL write into the default policy commented examples of a loadout trust rule, a pinned project rule and a project rule limited to one box.
  tier:     T0
  verify:   just test-one upol_default_policy_examples

- **UPOL-136** IF in-box `min run` starts a box whose entry inherits a value from the host or declares an attachment that mounts a host path THEN THE SYSTEM SHALL refuse it with exit 2 and a message that says the box reads host values or mounts host files and names the host command that starts it, such as `min task run <task>`.
  tier:     T0
  verify:   just test-one upol_in_box_run_refuses_host_items

- **UPOL-137** THE SYSTEM SHALL accept the `--no-prompt` flag on every `min` command that starts a box, `min task run` included, and give it the effect that UPOL-106 to 108 state.
  tier:     T0
  verify:   just test-one upol_every_box_command_accepts_no_prompt

- **UPOL-138** WHEN a box declares a read-only attachment that mounts an absolute host path THE SYSTEM SHALL decide a `readHostFile` request on `HostFile::"<declared path>"`, and on the canonical path when the declared path or a directory on it is a symlink, with the project as principal and the box in `context.box`, and name the attachment as allowed in the verdict only when every one of those requests has the outcome Allowed.
  tier:     T0
  verify:   just test-one upol_mounted_attachment_read_request

- **UPOL-158** WHEN a box declares a read-only attachment that mounts a host directory THE SYSTEM SHALL decide a `readHostFile` request on each file under the directory and on the canonical path of the directory when it differs, with the project as principal and the box in `context.box`, and name the attachment as allowed in the verdict only when the request on the directory and every request on a file under it have the outcome Allowed.
  tier:     T0
  verify:   just test-one upol_mounted_attachment_dir_descendant_requests

- **UPOL-159** IF a file under the directory of a read-only attachment that a box mounts has the outcome Denied THEN THE SYSTEM SHALL refuse the activation with exit 5 and print an error that names the directory, the file, the project, and the `@id` of the rule that refused it, or its position in the file when the rule has no `@id`.
  tier:     T0
  verify:   just test-one upol_mounted_attachment_dir_descendant_denied

- **UPOL-163** THE SYSTEM SHALL let a box read under the directory of a read-only attachment that it mounts only the files that the verdict allowed, including when the directory gains, replaces or links a file after `min` decided.
  tier:     T1
  verify:   just test-one upol_mounted_attachment_dir_only_allowed_files
  property: for every set of files under the directory when `min` decides and every change to the directory afterwards, every file that the box can read is a file that the verdict allowed.

- **UPOL-139** WHEN a box declares a read-write attachment that mounts an absolute host path THE SYSTEM SHALL decide a `readHostFile` request and a `writeHostFile` request on it, and on its canonical path when the declared path or a directory on it is a symlink, and mount it only when every one of those requests has the outcome Allowed.
  tier:     T0
  verify:   just test-one upol_mounted_attachment_read_write_requests

- **UPOL-172** WHEN a box declares a read-write attachment that mounts a host directory THE SYSTEM SHALL decide a `readHostFile` request and a `writeHostFile` request on each file under the directory, with the project as principal and the box in `context.box`, and name the attachment as allowed in the verdict only when the requests on the directory and every request on a file under it have the outcome Allowed.
  tier:     T0
  verify:   just test-one upol_mounted_attachment_rw_dir_descendant_requests

- **UPOL-173** THE SYSTEM SHALL let a process in a box create or replace a file beneath a read-write attachment directory that the box mounts only at a path for which a `writeHostFile` request on the host path of the file and a `writeBoxFile` request on the path where the box mounts it both have the outcome Allowed, decided before the write takes effect. The verdict cannot name a path that does not exist when `min` decides. So the daemon asks `min` for both decisions when a process first creates or replaces the path, and holds the write until `min` answers. `min` decides the two requests as it decides any request, and asks the user while it runs interactively. The daemon refuses the write when `min` does not answer or when either outcome is not Allowed. The write takes effect on that path, resolved beneath the attachment directory without following a symlink on it. IF a directory entry on the path is a symlink, or is not the directory that the decision named, when the write takes effect THEN THE SYSTEM SHALL refuse the write.
  tier:     T1
  verify:   just test-one upol_mounted_attachment_rw_dir_new_file_gated
  property: for every file that a process in the box creates or replaces beneath the directory after `min` decided, the write takes effect only at the path whose `writeHostFile` request on the host path and `writeBoxFile` request on the box path both have the outcome Allowed, and a directory entry that a process replaces after the decision never redirects the write to another path.

- **UPOL-177** THE SYSTEM SHALL let a box read under the directory of a read-write attachment that it mounts only the files for which a `readHostFile` request had the outcome Allowed when `min` decided, and the files that a process in the box itself created beneath the directory under UPOL-173. This holds when the directory gains, replaces or links a file after `min` decided.
  tier:     T1
  verify:   just test-one upol_mounted_attachment_rw_dir_only_allowed_reads
  property: for every set of files under the directory when `min` decides and every change to the directory afterwards, every file that the box can read is a file whose `readHostFile` request the verdict allowed, or a file that a process in the box created under UPOL-173.

- **UPOL-179** WHEN a box declares an attachment that mounts a host file THE SYSTEM SHALL include in the verdict the canonical path of the file that `min` decided on. The verdict includes the device and inode of that file. The daemon SHALL open the declared path once when it mounts the attachment, without following a symlink that appeared after the decision, and mount that open file only when its canonical path and its device and inode equal those in the verdict. The daemon SHALL refuse the activation when the opened file differs.
  tier:     T1
  verify:   just test-one upol_mounted_file_bound_to_verdict_path
  property: for every mounted file and every change to the path or to a directory on it between the decision and the mount, the daemon mounts the file whose canonical path, device and inode the verdict names, from the file it opened, or refuses the activation.

- **UPOL-140** WHEN a box declares an attachment that mounts a host path under `~/` THE SYSTEM SHALL not make a request for it.
  tier:     T0
  verify:   just test-one upol_mounted_home_attachment_no_request

- **UPOL-166** THE SYSTEM SHALL describe in the user-policy reference the `writeBoxFile` gate on the path where each attachment places a file in the box, and not state that no rule matches the `dest` of an attachment.
  tier:     T0
  verify:   just test-one upol_reference_describes_write_box_file

- **UPOL-157** WHEN a box declares an attachment that mounts an absolute host path THE SYSTEM SHALL decide a `writeBoxFile` request on `BoxFile::"<path where the box mounts the attachment>"`, with the project as principal and the box in `context.box`, and, when the attachment is a directory, on the path in the box of each file beneath it when `min` decides. THE SYSTEM SHALL name the attachment as allowed in the verdict only when those requests and its other requests have the outcome Allowed.
  tier:     T0
  verify:   just test-one upol_mounted_attachment_write_box_file_request

- **UPOL-174** IF the daemon activates a box without a verdict, or the verdict omits a lifecycle hook and event, a package from a non-default upstream, an attachment file or a mounted host path that the box declares, or an entry has a different kind or mode from the declared item, or a package entry names a `locked_commit` that differs from the commit that the daemon installs, THEN THE SYSTEM SHALL refuse the activation with an error, even when the package id matches. The daemon applies only the items that the verdict names as allowed.
  tier:     T2
  verify:   just test-one upol_box_verdict_fails_closed
  property: for every set of declared hook events, non-default packages, attachment files and mounted host paths, and every verdict, the daemon applies only the items that the verdict names as allowed with the same kind and mode. It refuses the activation when the verdict is missing, has no entry for a declared item, or names a package at a different `locked_commit` from the one it installs. An item that the verdict names as Ignored is left out without failing the activation, as UPOL-063, UPOL-156 and UPOL-073 state. An item that the verdict names as Denied makes the daemon refuse the activation, as UPOL-072 states for a hook.
  harness:  kani_box_verdict_fails_closed, exhaustive to an unwind bound of 4, which covers up to 3 declared items and 3 verdict entries of each kind, with every kind and mode of a mounted path. Requires the check to be a pure function over the declared items and the verdict, comparing items by exact equality, separate from the apply.

- **UPOL-176** WHEN the daemon asks `min` for a verdict on a box THE SYSTEM SHALL return one entry for each lifecycle hook and event, each package from a non-default upstream, each attachment file and each mounted host path that the daemon named, with the outcome Allowed, Ignored or Denied. An entry for a mounted host path names its kind and mode, and each dropped one. UPOL-217 adds the entries for egress, ingress, the network mode and certificates. Each package entry names the package's upstream, name and `locked_commit`.
  tier:     T0
  verify:   just test-one upol_box_verdict_covers_every_item

- **UPOL-147** WHEN an activation meets an inherited variable THE SYSTEM SHALL decide its `readHostVariable` request before it reads the value from the environment.
  tier:     T0
  verify:   just test-one upol_activation_decides_before_reading

- **UPOL-148** THE SYSTEM SHALL describe in spec 29 the reading of loadout attachments as `readHostFile` requests under the user policy (BOX-167, BOX-182), with an Undecided read and no terminal failing with exit 2, and the comparison of only allowed variables, with an `@effect("ignore")` rule as the remedy (BOX-183).
  tier:     T0
  verify:   just test-one upol_spec29_follows_policy

- **UPOL-175** THE SYSTEM SHALL amend the "User policy" section of the lifecycle-hooks spec (spec 11). The amendment states that `user_policy.cedar` decides every hook of a project or a loadout through `executeLifecycleHook` requests, with no allow-list by path and no exemption for a loadout's hooks. THE SYSTEM SHALL collect `user_policy.cedar` in the diagnostics bundle as it collected `user_policy.toml`. The bundle opens and redacts the file in the same way, and withholds it with a manifest note when it does not parse.
  tier:     T0
  verify:   just test-one upol_specs_10_11_follow_policy

- **UPOL-182** THE SYSTEM SHALL accept an `@effect("ask")` annotation on a `forbid` rule.
  tier:     T0
  verify:   just test-one upol_ask_effect_accepted

- **UPOL-183** WHEN Cedar answers Deny, at least one matching `forbid` rule carries `@effect("ask")`, no matching `forbid` rule carries no `@effect` annotation, and no policy fails to evaluate THE SYSTEM SHALL give the request the outcome Undecided, whether or not a matching `forbid` rule also carries `@effect("ignore")`.
  tier:     T2
  verify:   just test-one upol_outcome_ask_beats_ignore
  property: for every Deny with at least one matched rule that has the ask mark, no matched rule without a mark, and no evaluation error, the request gets the outcome Undecided, whatever other matched rules have the ignore mark.
  harness:  kani_outcome_mapping_is_total, exhaustive to an unwind bound of 5. This bound includes every Cedar answer with up to 4 matched rules, each with the ignore mark, the ask mark or no mark, with and without an evaluation error. The mapping must be a pure function over a summary of Cedar's response, separate from the call into Cedar.

- **UPOL-184** WHILE `min` runs interactively and the user did not pass `--yes`, WHEN a request has the outcome Undecided because a matching `forbid` rule carries `@effect("ask")`, no other request for the same item has the outcome Ignored or Denied, and, for an `accessBoxCredential` request, the decision of UPOL-234 is `ask` THE SYSTEM SHALL offer only allow once, ignore once, abort and deny permanently.
  tier:     T0
  verify:   just test-one upol_ask_rule_prompt_choices

- **UPOL-185** WHILE `min` runs interactively and the user did not pass `--yes`, WHEN a request has the outcome Undecided because a matching `forbid` rule carries `@effect("ask")`, no other request for the same item has the outcome Ignored or Denied, and, for an `accessBoxCredential` request, the decision of UPOL-234 is `ask` THE SYSTEM SHALL name in the prompt the `@id` of each such rule, or its position in the file when the rule has no `@id`.
  tier:     T0
  verify:   just test-one upol_ask_rule_prompt_names_rule

- **UPOL-186** WHILE the user passes `--no-prompt` to a command that accepts it or the global `--no-input` flag, or `min` has no terminal, IF a request has the outcome Undecided because a matching `forbid` rule carries `@effect("ask")`, no other request for the same item has the outcome Ignored or Denied, and, for an `accessBoxCredential` request, the decision of UPOL-234 is `ask` and BEP-108 does not leave the grant of the credential out THEN THE SYSTEM SHALL fail with exit 2 and print an error. The error says `min` cannot ask because it has no prompt. It names the `@id` of each such rule, or its position in the file when the rule has no `@id`. It also says the user can run the command again with a terminal, or change or remove the rule in `<config>/minimal/user_policy.cedar`.
  tier:     T0
  verify:   just test-one upol_ask_rule_headless_fails_naming_rule

- **UPOL-187** WHILE the user passes `--no-prompt` to a command that accepts it or the global `--no-input` flag, or `min` has no terminal, THE SYSTEM SHALL NOT print a ready-to-paste rule for a request that an `@effect("ask")` rule matches.
  tier:     T0
  verify:   just test-one upol_ask_rule_headless_prints_no_rule
  <!-- a `permit` rule that the user pastes would not change the outcome, because the ask rule still matches -->

- **UPOL-188** THE SYSTEM SHALL identify a credential that a box holds as `BoxCredential::"<id>"`, where the id is `broker:<mode>:<scopes>` with the scope names in sorted order joined by commas, `store:<store>:<item>`, or `client_env:<name>`, and give it the String attribute `source` equal to `broker`, `store` or `client_env`, with `mode` and `scopes` (a `Set<String>`) for a broker grant, `store` and `item` for a store reference, and `name` for a `client_env` value.
  tier:     T0
  verify:   just test-one upol_credential_entity_ids_and_attributes

- **UPOL-189** WHEN a box needs a `[secrets]` credential THE SYSTEM SHALL decide an `accessBoxCredential` request on it, with the project as principal and the box's entry in `context.box`, whether the project, a loadout or a service asked for the credential.
  tier:     T0
  verify:   just test-one upol_credential_access_request_project_principal

- **UPOL-190** THE SYSTEM SHALL decide a `client_env` credential through its `accessBoxCredential` request alone and make no `readHostVariable` request for it.
  tier:     T0
  verify:   just test-one upol_client_env_credential_no_read_host_variable

- **UPOL-191** THE SYSTEM SHALL check that the user holds the credential of a grant before it decides the `accessBoxCredential` request for it.
  tier:     T0
  verify:   just test-one upol_missing_credential_refused_before_decision
  <!-- without the order, `min` can ask the user to approve a credential and then refuse because none exists (BEP-104, BEP-108) -->

- **UPOL-192** WHEN the user passes `--yes`, no other request for the same item has the outcome Ignored or Denied, BEP-108 does not leave the grant of the credential out, and either the decision of UPOL-234 for an `accessBoxCredential` request is `ask` or a `coexistWithBoxCredential` request has the outcome Undecided THE SYSTEM SHALL NOT answer it, and SHALL fail with exit 2 as UPOL-107 states for a run with no prompt.
  tier:     T0
  verify:   just test-one upol_yes_flag_does_not_answer_credential_prompt

- **UPOL-230** WHEN the user passes `--yes` to a command that activates a box and an egress, ingress, network mode or certificate request, or a coexist request on one of them, has the outcome Undecided because no rule matches it THE SYSTEM SHALL answer it as allow once, and write no rule.
  tier:     T0
  verify:   just test-one upol_yes_flag_answers_network_prompts_once

- **UPOL-231** WHEN the user passes `--yes`, a matching `@effect("ask")` rule holds a request, no other request for the same item has the outcome Ignored or Denied, and, for an `accessBoxCredential` request, the decision of UPOL-234 is `ask`, THE SYSTEM SHALL NOT answer it, and SHALL fail with exit 2 as UPOL-186 states.
  tier:     T0
  verify:   just test-one upol_yes_flag_does_not_answer_ask_rule
  <!-- ubiquitous; the user wrote the ask rule to keep the question. A credential keeps its own rule in UPOL-192 -->

- **UPOL-232** WHEN the user passes `--yes` and UPOL-095 would ask about a principal with the trust prompt THE SYSTEM SHALL NOT show the trust prompt, and SHALL write no trust rule.
  tier:     T0
  verify:   just test-one upol_yes_flag_skips_trust_prompt
  <!-- event-driven; a trust answer writes a standing rule for every action of the principal, and `--yes` is a flag for one run. The request then goes on as UPOL-230 and UPOL-192 state: an egress, ingress, network mode or certificate request gets allow once, and a credential request, or a coexist request on a credential, fails with exit 2. The trust prompt goes for the whole run, so a host-file, variable or hook request that `--yes` does not answer is asked without the trust choice. That is intended, because a trust answer is a standing rule and `--yes` is for one run -->

- **UPOL-238** WHEN `min` restarts or resumes a box THE SYSTEM SHALL decide again every request that the box makes, under the policy as it stands, with the principals that the box record names, and apply the outcomes to that run as it does at creation. An `allow once` answer holds for that run only. A box item whose request is not Allowed in that run, a credential included, does not take effect in it, and the sealed values of an earlier run are not used for it. THE SYSTEM SHALL limit this to what a start applies: mounts, network items, credentials and start hooks. A restarted box keeps its disk, so a host file copied into it, a package installed in it and a certificate trusted in it by an earlier run stay until the user removes them.
  tier:     T0
  verify:   just test-one upol_restart_decides_requests_again
  <!-- event-driven; decided 2026-12-14 on the review of 2026-12-12. Today a restart and a resume send one RPC with no approval and no mint, so an allow once would otherwise hold for the whole life of an `until_stopped` box, and a `forbid` that the user writes later would never reach it. The box record keeps the outcomes of the creation (UPOL-115), and the content of a principal can differ at the restart, so a pinned rule is evaluated against the hash then (UPOL-025). Store consent is read again at each redemption (BEP-097) -->

- **UPOL-233** WHERE the user passes `--no-prompt` with `--yes` THE SYSTEM SHALL answer no request with `--yes`.
  tier:     T0
  verify:   just test-one upol_no_prompt_overrides_yes_flag
  <!-- optional-feature; `--no-prompt` is the stricter flag -->

- **UPOL-234** WHEN an `accessBoxCredential` request has an outcome from the user policy THE SYSTEM SHALL decide the credential with the organization's table as BEP-107 states, and give the request the effective outcome of that decision. A `deny` of the organization's table gives Denied, whatever the user outcome. An `ask` of the organization's table gives Undecided and a question, unless the user outcome is Denied or Ignored. An `allow` of the organization's table, or no table, leaves the user outcome as it is, except that an Undecided user outcome that no rule holds (no rule matched the request) gives Allowed under an organization `allow`. An Undecided outcome that a matching `@effect("ask")` rule holds stays Undecided, so the question stays, as BEP-107 states. THE SYSTEM SHALL ask the user only when the effective outcome is Undecided because the decision is `ask`.
  tier:     T0
  verify:   just test-one upol_credential_effective_outcome_consults_organization_table
  <!-- event-driven; the organization's table is out of scope here, and BEP-107 states how the two decide together: a deny of either holds against everything, then an ask of either, then an allow of either. An organization `allow` with no user rule allows with no question. A user Ignored outcome is final unless the organization's table denies. UPOL-107, 108, 184 to 186, 192, 195, 196, 198, 199, 226, 227 and 229 read this effective outcome for a credential and the user outcome for every other item -->

- **UPOL-235** WHEN `min` asks the user about an `accessBoxCredential` request because the organization's table decides `ask`, and no `@effect("ask")` rule of the user's policy matches it, THE SYSTEM SHALL offer only allow once, ignore once, abort and deny permanently.
  tier:     T0
  verify:   just test-one upol_organization_ask_prompt_choices
  <!-- event-driven; a `permit` that the user writes would not change the outcome, because the organization's `ask` still holds. This is the reason of UPOL-184 -->

- **UPOL-195** WHEN an `accessBoxCredential`, `setBoxEgress`, `setBoxIngress`, `setBoxNetworkMode` or `setBoxCertificate` request has the outcome Allowed, or for a credential the effective outcome Allowed of UPOL-234, THE SYSTEM SHALL decide the matching `coexistWithBoxCredential`, `coexistWithBoxEgress`, `coexistWithBoxIngress`, `coexistWithBoxNetworkMode` or `coexistWithBoxCertificate` request on that item for each principal in the box: the project, each loadout and each package from a non-default upstream.
  tier:     T1
  verify:   just test-one upol_network_credential_coexist_requests_for_every_principal
  property: for every box, every credential, egress item, ingress item, network mode and certificate that has the outcome Allowed gets one coexist request for each principal in the box.

- **UPOL-196** THE SYSTEM SHALL let a credential, an egress item, an ingress item, a network mode or a certificate that has a request take effect in a box only when its request and every coexist request on it have the outcome Allowed. For a credential, the outcome of its request is the effective outcome of UPOL-234.
  tier:     T1
  verify:   just test-one upol_network_credential_needs_request_and_coexist
  property: for every set of outcomes for the request and the coexist requests on an item, of any length, the item takes effect only when every outcome equals Allowed, and the activation fails when any outcome equals Denied.
  <!-- ubiquitous; a value with no request (UPOL-206, UPOL-212) needs no outcome to take effect, and it has the outcome Allowed in the verdict (UPOL-217). It has no coexist request either, because the user's own act or a default that no principal set is not a principal's setting -->

- **UPOL-197** IF a request or a coexist request on a credential, an egress item, an ingress item, a network mode or a certificate has the outcome Denied THEN THE SYSTEM SHALL exit 5 and print an error that says the box did not start, names the project, loadout or package that asked, names the item, and names the `@id` of the rule that refused it, or its position in the file when the rule has no `@id`.
  tier:     T0
  verify:   just test-one upol_network_credential_denied_names

- **UPOL-198** WHEN a request or a coexist request on a credential, an egress item, an ingress item, a network mode or a certificate has the outcome Ignored and no request on the same item has the outcome Denied, and, for a credential, the decision of UPOL-234 is not `deny`, THE SYSTEM SHALL leave the item out and continue the activation.
  tier:     T0
  verify:   just test-one upol_network_credential_ignored_left_out

- **UPOL-199** WHILE `min` runs interactively, WHEN a request or a coexist request on a credential, an egress item, an ingress item, a network mode or a certificate has the outcome Undecided and no other request on the item has the outcome Ignored or Denied and, for an `accessBoxCredential` request, the decision of UPOL-234 is `ask` THE SYSTEM SHALL ask the user with a prompt that names the item and the principal of each request that the question covers, unless the user passed `--yes` (UPOL-230, UPOL-192).
  tier:     T0
  verify:   just test-one upol_network_credential_prompt_names_principal_and_item

- **UPOL-229** WHILE `min` runs interactively, WHEN a request on a credential, an egress item, an ingress item, a network mode or a certificate has the outcome Undecided or Allowed, at least two requests among it and its coexist requests have the outcome Undecided, and no coexist request has the outcome Ignored or Denied when `min` decides it as if the request were Allowed THE SYSTEM SHALL ask one question for the item and each request that has the outcome Undecided, and apply the answer to all of them, unless the user passed `--yes` (UPOL-230). An `accessBoxCredential` request joins the question only when the decision of UPOL-234 is `ask`; a coexist request keeps its own outcome in the count and in the guard. WHERE a matching `@effect("ask")` rule or the `ask` of the organization's table holds any request that the question covers, THE SYSTEM SHALL offer only the choices of UPOL-184 and UPOL-235.
  tier:     T0
  verify:   just test-one upol_network_credential_one_prompt_per_item
  <!-- event-driven; the request and the coexist action stay separate so that a user can write a policy for each. In practice an approval of an item needs the coexist approval of each principal, so one question covers both. `min` decides the coexist requests first, as if the request were Allowed, so that a Denied or Ignored coexist request settles the item before the user answers. An allow once is for the request and for each coexist request. An allow permanently writes one `permit` for each of them. A deny permanently writes one `forbid` on the request when the request itself is Undecided and is in the question, and none on a coexist request; when the request is Allowed and only coexist requests are Undecided, it writes one `forbid` on each covered coexist request, scoped to the principal of that request, and none on the initial request. The choices of UPOL-184 and UPOL-235 apply to the whole question when an ask rule or the organization's `ask` holds any request in it, so no answer writes a permanent `permit` for that request. UPOL-085 does not apply to such a question, and UPOL-085 names the exception -->

- **UPOL-200** WHEN `min` asks the user about an `accessBoxCredential` request THE SYSTEM SHALL say in the prompt which project and which credential it asks about, and what an approval lets the code in the box do with the credential, at the breadth of the grant.
  tier:     T0
  verify:   just test-one upol_credential_prompt_states_project_credential_and_effect
  <!-- event-driven; printed text, on the terminal only. The wording is left to the implementation. A narrowed grant and a wider grant are different questions (UPOL-188) -->

- **UPOL-201** THE SYSTEM SHALL identify an egress item as `BoxEgress::"host:<name>"` or `BoxEgress::"subnet:<cidr>"`, and give it the String attributes `kind`, equal to `host` or `subnet`, and `value`, equal to the name or the CIDR prefix, so that a rule can match egress to every address as the subnet `0.0.0.0/0`.
  tier:     T0
  verify:   just test-one upol_egress_entity_ids_and_attributes

- **UPOL-202** WHEN a project or a selected loadout adds a host or a subnet to the egress of a box THE SYSTEM SHALL decide a `setBoxEgress` request on each added item, with that project or loadout as principal.
  tier:     T0
  verify:   just test-one upol_egress_item_set_request

- **UPOL-203** WHEN a service that `network.uses` of a project or of a selected loadout names adds a host to the egress of a box THE SYSTEM SHALL decide a `setBoxEgress` request on that host, with the project or the loadout that names the service as principal.
  tier:     T0
  verify:   just test-one upol_service_host_set_request

- **UPOL-204** THE SYSTEM SHALL decide each selected loadout's `setBoxEgress` requests before the box starts, and give each host and subnet that a loadout adds its own verdict.
  tier:     T0
  verify:   just test-one upol_loadout_egress_decided_before_start

- **UPOL-205** IF a `setBoxEgress` request on a host that a service added has the outcome Ignored THEN THE SYSTEM SHALL keep the host in the expanded spec, send it to the daemon as an Ignored verdict (UPOL-216), and leave out that host only. The service's other hosts and its credential stay unless their own decisions leave them out (UPOL-198, UPOL-226).
  tier:     T0
  verify:   just test-one upol_ignored_service_host_leaves_rest
  <!-- unwanted; an Ignored network item stays declared in the stored spec, and the verdict marks it, as for a hook, a package and an attachment file. The daemon leaves it out and refuses a box whose verdict has no entry for it (UPOL-218). `min box spec` then does not depend on the user's policy, and a restart decides the item again (UPOL-238) -->

- **UPOL-206** THE SYSTEM SHALL make no `setBoxEgress`, `setBoxIngress`, `setBoxNetworkMode` or `setBoxCertificate` request for a value that comes from a command-line flag, from `[upstream]`, from the defaults of a built-in Box Type or from the client configuration. A credential from any of those sources still makes an `accessBoxCredential` request and its coexist requests, for the project that the box runs in.
  tier:     T0
  verify:   just test-one upol_principal_less_values_make_no_request
  <!-- ubiquitous; a command-line flag is the user's own act, and the other three layers have no project or loadout behind them (spec 29 BOX-238). A credential is different: it is a grant that puts a secret in a box, so every source gets the request and the coexist requests for the project of the box (UPOL-227, BEP-105) -->

- **UPOL-207** THE SYSTEM SHALL identify an ingress item as `BoxIngress::"<proto>/<external port>:<internal port>"` for a static port mapping, with the String attribute `kind` equal to `mapping` and the attributes `proto`, `external_port` and `internal_port`, and as `BoxIngress::"<proto>/<from>-<to>"` for a range of ports that a process in the box can publish by listening (`dynamic_allowed_range`), with `kind` equal to `range` and the attributes `proto`, `from`, `to` and `stance`.
  tier:     T0
  verify:   just test-one upol_ingress_entity_ids_and_attributes

- **UPOL-208** WHEN the expanded entry of a project declares a static port mapping THE SYSTEM SHALL decide a `setBoxIngress` request on it, with the project as principal.
  tier:     T0
  verify:   just test-one upol_ingress_mapping_set_request

- **UPOL-209** WHEN the expanded entry of a project gives the range of ports that a listening process can publish the stance `allow` or `ask` THE SYSTEM SHALL decide a `setBoxIngress` request on the range, with the project as principal and the stance in the `stance` attribute.
  tier:     T0
  verify:   just test-one upol_ingress_dynamic_range_set_request
  <!-- event-driven; this request decides whether the project may open the range at creation. The stance `ask` keeps its own question at the time a process in the box publishes a port (`min net expose`), and that question is not a policy request. The stance `deny` opens nothing, so it makes no request -->

- **UPOL-210** THE SYSTEM SHALL identify the host network mode as `BoxNetworkMode::"host_ip"`, with the String attribute `name` equal to the id.
  tier:     T0
  verify:   just test-one upol_network_mode_entity

- **UPOL-211** WHEN a project layer sets the network mode of a box to `host_ip` THE SYSTEM SHALL decide a `setBoxNetworkMode` request on `BoxNetworkMode::"host_ip"`, with the project as principal.
  tier:     T0
  verify:   just test-one upol_host_ip_mode_set_request

- **UPOL-212** THE SYSTEM SHALL make no `setBoxNetworkMode` request for the modes `none` and `own_ip`.
  tier:     T0
  verify:   just test-one upol_narrower_modes_make_no_request

- **UPOL-213** THE SYSTEM SHALL identify a CA certificate that a box trusts as `BoxCertificate::"<SHA-256 fingerprint of the certificate, in lower-case hexadecimal>"`, with the String attributes `subject` and `issuer`.
  tier:     T0
  verify:   just test-one upol_certificate_entity_and_attributes

- **UPOL-214** WHEN a project or a selected loadout names a certificate in `trusted_cas` THE SYSTEM SHALL decide a `setBoxCertificate` request on it, with that project or loadout as principal.
  tier:     T0
  verify:   just test-one upol_trusted_ca_set_request

- **UPOL-215** WHEN a `trusted_cas` entry of a project or a loadout names a file THE SYSTEM SHALL decide a `readHostFile` request on the file, with that project or loadout as principal.
  tier:     T0
  verify:   just test-one upol_trusted_ca_file_read_request

- **UPOL-228** THE SYSTEM SHALL NOT make a request beyond the `setBoxCertificate` request for a `trusted_cas` item whose source is `keychain` or `pem`.
  tier:     T0
  verify:   just test-one upol_trusted_ca_keychain_and_pem_make_no_extra_request
  <!-- ubiquitous; a certificate is public, the expansion refuses a source that holds anything else (BOX-064), and the certificate enters the box only when its `setBoxCertificate` request has the outcome Allowed. A `file` source differs: `min` reads a file before it knows what it holds, so UPOL-215 decides the read first -->

- **UPOL-216** WHEN an egress item, an ingress item, a network mode or a certificate has the outcome Ignored THE SYSTEM SHALL send it to the daemon as an Ignored verdict, and keep it in the box record as UPOL-115 states for other Ignored items.
  tier:     T0
  verify:   just test-one upol_ignored_network_items_in_verdict_and_record

- **UPOL-217** WHEN `min` returns its verdicts to the daemon THE SYSTEM SHALL carry one entry for each egress item, ingress item, network mode and certificate that the box declares, with the outcome Allowed, Ignored or Denied. A value that makes no request (UPOL-206, UPOL-212) has the outcome Allowed.
  tier:     T0
  verify:   just test-one upol_verdict_covers_network_and_certificate_items

- **UPOL-218** IF the daemon activates a box and the verdict has no entry for an egress item, an ingress item, a network mode or a certificate that the box declares THEN THE SYSTEM SHALL refuse the activation with an error, and apply only the items that the verdict names as Allowed.
  tier:     T0
  verify:   just test-one upol_network_verdict_fails_closed

- **UPOL-219** WHEN `min policy convert` converts a `[credential-rules]` rule that names a project THE SYSTEM SHALL write a rule with `principal == Project::"<resolved root>"`, `action == Action::"accessBoxCredential"` and `resource == BoxCredential::"<id>"`, as a `permit` for an allow, a `forbid` for a deny and a `forbid` with `@effect("ask")` for an ask.
  tier:     T0
  verify:   just test-one upol_convert_credential_rule_with_project
  <!-- event-driven; the resolved root is the main root of a repository. Today a linked worktree takes the rule of its main repository. UPOL-017 identifies a project by its canonical root, so after the conversion every worktree of an approved project asks again, and an unattended one fails with exit 2 (BEP-107). UPOL-225 says so in the release notes -->

- **UPOL-220** WHEN `min policy convert` converts a `[credential-rules]` rule that does not name a project THE SYSTEM SHALL write a `forbid` rule with no principal scope, and with `@effect("ask")` for an ask.
  tier:     T0
  verify:   just test-one upol_convert_credential_rule_without_project

- **UPOL-221** WHEN `min policy convert` meets an `action_for_unspecified` of `allow`, `deny` or `ask` in `[credential-rules]` THE SYSTEM SHALL write it into the output file as a comment that holds the suggested rule, and say in the comment what the rule does and what the default did. For `ask`, the comment says that a default of `allow` in an organization's table decides a request that no rule of the user's policy matches. For `allow`, it says that the suggested rule approves every credential for every project, which is the risk that BEP-106 names. For `deny`, it says that the suggested rule refuses every credential that no rule approves.
  tier:     T0
  verify:   just test-one upol_convert_unspecified_default_writes_comment
  <!-- event-driven; a request that no rule matches is Undecided, and the user's policy has no vote for it (BEP-107). An organization's `allow` default then decides it with no question, so the user's old default of `ask` would stop working without a sign. UPOL-121 writes every default that `min policy convert` does not convert as a comment, and the user reviews it (UPOL-164). The suggested rule for `ask` is a `forbid` with `@effect("ask")` and an `unless` condition that lists each project and credential pair that has a rule of its own. A `permit` for a listed pair has no effect on a plain ask rule, so the rule must not match the pair. The other credentials of the same project keep the question. The suggested rule for `allow` is a `permit` with no principal scope, and for `deny` a `forbid` with an `unless` condition. All three defaults are legal in the user's table today. Review of this spec, 2026-12-12, asked that each be a requirement -->

- **UPOL-222** THE SYSTEM SHALL write into the default policy commented examples of a rule that approves a credential for one project, a rule that asks about a credential, a rule on an egress host or subnet, a rule on an ingress port and a rule on the `host_ip` network mode.
  tier:     T0
  verify:   just test-one upol_default_policy_network_credential_examples

- **UPOL-223** THE SYSTEM SHALL describe in the user-policy reference the `accessBoxCredential`, `setBoxEgress`, `setBoxIngress`, `setBoxNetworkMode` and `setBoxCertificate` actions with their coexist actions and the `@effect("ask")` annotation, warn that a rule on `accessBoxCredential` has no limit on its principal and can approve a credential for whatever a pattern matches later, and warn that only the fingerprint identifies a certificate, because its `subject` and `issuer` are text that the certificate's author chose, so a rule that matches on them can be met by an imitation.
  tier:     T0
  verify:   just test-one upol_reference_describes_network_credential_actions

- **UPOL-236** WHEN `min` asks the user about a `setBoxCertificate` request, a `setBoxEgress` request on a subnet that covers every address, or a `setBoxNetworkMode` request for `host_ip` THE SYSTEM SHALL say in the prompt what an approval lets the box do: that the holder of the certificate's key can pass for any site to code in the box, that the box can reach every address, or that the box shares the host's network.
  tier:     T0
  verify:   just test-one upol_prompt_states_what_certificate_subnet_and_host_ip_allow
  <!-- event-driven; UPOL-200 requires this for a credential. A SHA-256 fingerprint, or a subnet, tells the user nothing about what trusting it permits. The wording is left to the implementer -->

- **UPOL-237** THE SYSTEM SHALL describe in spec 28 the `--yes` and `--no-prompt` flags on `min box start`, `min box run` and `min session start`, and state that a command that starts a box accepts both.
  tier:     T0
  verify:   just test-one upol_spec28_describes_yes_and_no_prompt_flags
  <!-- ubiquitous; the tree has `--yes` on no command that starts a box and `--no-prompt` only on the retired `session activate`, so UPOL-137 and UPOL-230 to 232 name flags that no command accepts until spec 28 states them (gominimal/inbox#1296) -->

- **UPOL-225** THE SYSTEM SHALL state in the release notes of the release that adds these requests that a project with a credential, egress, ingress, the `host_ip` mode or a trusted certificate asks once for each item, and that a restart or a resume decides the requests again. It SHALL also say that a project or a loadout that the user trusted before the release now has these approvals, because its trust rule covers every action, that a default of `ask` in an organization's `[credential-rules]` table now holds against a rule of the user's policy that allows, so a project that was allowed with no question starts to ask at every creation, and that a linked worktree of an approved project asks again because it is its own project.
  tier:     T0
  verify:   just test-one upol_release_notes_state_network_approvals
  <!-- ubiquitous; the test reads the release notes when the release is cut, and fails the release if they lack the statement (gominimal/inbox#1231) -->

- **UPOL-226** WHEN a credential has the outcome Ignored and the decision of UPOL-234 is not `deny` THE SYSTEM SHALL leave the credential out and keep it in the box record as UPOL-115 states for other Ignored items.
  tier:     T0
  verify:   just test-one upol_ignored_credential_in_box_record

- **UPOL-227** THE SYSTEM SHALL NOT mint a sealed member or send a store reference for a credential until its `accessBoxCredential` request, at its effective outcome of UPOL-234, and every coexist request on it have the outcome Allowed.
  tier:     T1
  verify:   just test-one upol_credential_minted_only_when_allowed
  property: for every set of outcomes for the request and the coexist requests on a credential, of any length, `min` mints a member for it only when every outcome equals Allowed.
  <!-- ubiquitous; the daemon never sees a credential that was not Allowed, because `min` approves the credentials of a creation before it mints (crates/minimal/src/cmd/boxes/create.rs, crates/minimal/src/mint.rs). UPOL-217 and 218 cover the items that the daemon applies -->

## Non-goals

- A command that explains a decision or lists rules by principal. The epic lists it in its Negotiable section (gominimal/inbox#1231) and leaves the choice to the implementer. UPOL-112 already names the deciding rule.
- Gatehouse org policy: [`gatehouse-spec.md` §7](https://github.com/gominimal/arch/blob/327e1b57d16b31ae1f4249cb317e3bd5b22e98b8/specs/authn-authz/gatehouse-spec.md). It is a separate engine and schema, and this policy shares nothing with it.
- Retiring `[loadout-file-rules]` in the architecture of record, and the AT7 and AT8 wording that names it: gominimal/arch#178.
- A `name` on the hook examples in the architecture of record: gominimal/arch#179.
- `[package-file-rules]` gates the files that package programs read and write on the client at run time. No action in this policy covers it, so it stays in the architecture of record.
- `mip run` and its attachment gate. The project plans to remove `mip run`, so this spec does not move its gate to Cedar. The gate that exists today is gominimal/inbox#1128, closed with gominimal/minimal#3158.
- Package host mappings for a box that has a task: gominimal/inbox#902.
- Whether tasks pick up `default_loadouts`: gominimal/inbox#781. The requirements apply to the principals that a box's expanded entry carries, so they hold whichever way that issue ends.
- The command that replaces `min session run <box> <task>`, and its gate: gominimal/minimal#3216. Spec 28 BCLI-042 removes `min session run`.
- `@effect` values other than `"ignore"` and `"ask"`. The epic limits the annotation to `"ignore"`. This spec adds `"ask"` (UPOL-182), and UPOL-007 refuses the rest.
- Organization-level credential and consent rules. Organization policy is out of scope for this spec, and `[credential-rules]` in an organization configuration stays where it is.
- What `min` does with a permanent answer when it cannot write the policy file: [spec 33](../33-spec-client-file-writes/33-spec-client-file-writes.md) and BEP-108 state it.
- The settings `deny_subnets`, `allow_protocols` and `[network.bep]`. They narrow reach or steer traffic to the credential proxy. None of them opens a connection from the box, so none makes a request.

## Non-functional requirements

- **UPOL-149** WHEN the computation of the content hash changes THE SYSTEM SHALL use a new header version, and release the change as a breaking release.
  tier:     none
  verify:   none, no test can see a future change to the hash computation today (gominimal/inbox#1231 S4)

## Design reasoning

The epic, gominimal/inbox#1231, and the design it links decide the shape of the policy. These decisions cover Cedar, one file, the principals, the outcomes, the trust prompt and the clean break. This section records the decisions that the author took while writing the spec.

**One spec, in this repository.** Every acceptance criterion names the CLI, the daemon or specs 28 and 29, and all of them are here. A sibling spec in the Gatehouse repository was the alternative. The epic keeps the user policy apart from the org policy, so this spec did not take that alternative. The architecture of record needs two changes. Both are issues (gominimal/arch#178, #179), not a spec.

**Behaviour, not code paths.** The epic names functions, wire types and files in several criteria. The requirements state only what a test can observe. One case is that the daemon names the non-default packages in its reply. Naming the code was the alternative. This spec did not take it, because the spec then goes stale with every rename. The code paths go to the planning step.

**Documentation and spec edits are requirements.** The reference pages, the release notes and the amendments to specs 28 and 29 are requirements (UPOL-004, 066, 067, 079, 117, 148, 166). A test that reads the page checks each one. Leaving them to the plan was the alternative. This spec did not take it, because nothing then checks that they land. These tests check that the text is present, not that it is right.

**Exit codes come from the architecture of record.** A denial exits 5. An undecided request with no prompt exits 2. A policy that does not load exits 3. The epic gives one code, exit 3 for an undecided loadout attachment read with no terminal (S22). This spec uses exit 2 there, so one situation has one code (UPOL-107). The [exit-code table](https://github.com/gominimal/arch/blob/327e1b57d16b31ae1f4249cb317e3bd5b22e98b8/architecture.md#exit-codes) in the architecture of record gives them. Leaving them open was the alternative. This spec did not take it, because a script then cannot tell a denial from a missing terminal. The table had no row for two refusals. A `user_policy.toml` with no `user_policy.cedar` exits 3, because it is a configuration to fix. An in-box `min run` that must come from the host exits 2, as an operation its context does not admit. Exit 5 for all three was the alternative. This spec did not take it, because it mixes "fix your setup" with "your rule said no".

**A policy that does not load stops requests, not repairs.** UPOL-006 fails every activation. UPOL-150 keeps `min policy convert` and `min policy hash` working, because a user needs them to fix the file. Stopping every `min` command was the alternative, and it blocks that repair.

**One side of a symlink ignored, the other undecided.** `min` leaves the file out at once, with no prompt (UPOL-042). Asking first was the alternative. The answer cannot change the result, so the prompt is a question the user cannot act on. The outcome lattice already has this order. Denied comes before Ignored, and Ignored comes before undecided.

**The stories name tasks and sessions, and the requirements name boxes.** The epic's stories for tasks (S21a, S21b) and sessions say task or session, and this spec keeps their text. A requirement applies to every box that has the setting the story describes, so a way of starting a box that does not exist yet is gated as the others are, with no new requirement.

**The rule for changing the hash is a non-functional requirement.** UPOL-149 says that a change to the hash computation uses a new header version and releases as a breaking release. It is at `tier: none`, because no test can see a future change today. Dropping it was the alternative, since the test for UPOL-025 fails on any change anyway. The spec keeps it so that the intent stays written down.

**Verification tiers.** Most requirements stay at T0. The spec considers these groups for a higher tier:

- The outcome mapping (UPOL-009 to 013) is at T2. The whole gate rests on this decision. A test can run every case of a pure function over a summary of Cedar's answer. T1 and one test per row were the alternatives.
- The content hash (UPOL-030, 032) stays at T0, on hand-built trees. A property test that compares the result with `git write-tree` was the alternative. It was not taken, so a mismatch with git on an unusual tree can pass the tests.
- Coexist (UPOL-054, 055) is at T1. A property test over principal outcome lists of any length checks that the item enters only when all have the outcome Allowed. The symlink pair stays at T0, because its 16 combinations fit in one test. The existing Kani harnesses on the outcome lattice in the policy crate prove its laws.
- The hook run, the matching and rule width, the holding of host values, and the read-and-write check on an attached file (UPOL-071, 043, 086, 092, 052, 053, 155, 163, 167, 170, 173, 177, 179) are at T1. Each one states a universal over events, paths, requests or orderings, and a property test ranges over them.
- The file edits (UPOL-091, 102) are at T1. A user's own formatting is where an edit goes wrong, and fixed files do not explore it.
- The glob conversion (UPOL-120, 125) is at T1. It compares `globset` with Cedar's `like` on generated globs and paths, which makes "converts exactly" a checked claim.
- The daemon's check of a box's verdict, which covers hooks, packages, attachment files and mounted host paths (UPOL-174), is at T2. Each is a fail-closed control over a small, bounded input. T1 and one test per refusal case were the alternatives.

The entry-point requirements (UPOL-038, 044, 047, 060, 068, 152, 157) stay at T0. Each one wires one entry point to its request, so a test for each entry point is the check. UPOL-009 to 013 prove at T2 the universal that every request takes effect only when Allowed.

No requirement is at T3. This repository has no Lean project, and nobody can extract Cedar's evaluator. Kani already covers the one pure core worth a proof.

**A missing verdict is an error.** UPOL-176 requires `min` to answer for every item the daemon asked about, and UPOL-174 gives every box one fail-closed check for hooks, packages, attachment files and mounted host paths. On main, the daemon drops a hook that the verdict does not name and passes its packages through with no verdict, so a rewrite can lose either behaviour with no test to catch it. A verdict with no entry for an item means that `min` and the daemon disagree about the box. The daemon treats that as an error. It does not read the omission as a drop. Keeping the drop for hooks was the alternative. Packages from the default upstream are outside the verdict, because the user policy does not govern them.

**The daemon checks the identity of a mounted file.** UPOL-179 binds a file key to the canonical path, device and inode that `min` decided on, and the daemon checks them on the file that it opened, which is the file that it mounts. Trusting the check in `min` alone was the alternative. A path can point at a different file between the decision and the mount, which is the same gap that UPOL-163 closes for a directory. A hash of the contents was the other alternative. It refuses a box whenever a file changes legitimately before the mount, and a log file does. It also leaves a swapped file with equal contents indistinguishable from the approved one. The device and inode bind to the file, not to the text of its path. The check needs the daemon to run on the host that holds the file.

**New files in a read-write directory are decided as a process in the box creates them.** UPOL-173 has the daemon ask `min` for each new path, because the verdict cannot name a path that does not exist yet. Refusing every new file was the alternative. It makes a read-write directory useless for the output of a box's processes. A rule with a `like` condition on the directory, such as `resource.path like "<directory>/*"`, allows a whole tree and avoids a prompt for each file.

**A rule on the path of a file in the box.** UPOL-152 to 157 add the `writeBoxFile` action, which the epic's S5b states. It is the file counterpart of `setBoxVariable`, so a rule can forbid an attachment from writing a file such as `.bashrc` in the box whatever its source. An attachment never writes through a symlink in the box (UPOL-171), so the request always names the file that the daemon writes. Gating only the source of an attachment was the alternative, and it leaves the `dest` that the user-policy reference warns about without a rule. A mounted attachment uses the path where the box mounts it. UPOL-140 still leaves a key under `~/` without a request.

**`ask` is an effect of a `forbid` rule.** UPOL-182 to 187. A `forbid` rule wins over a `permit`, so a `forbid` with `@effect("ask")` gives the order that BEP-107 asks for without new machinery. A plain `forbid` beats an ask rule, and an ask rule beats an ignore rule. Silent ignoring defeats the question that the user wrote the rule to keep. Under an ask rule the prompt offers only one-time answers and a permanent deny, because a new `permit` does not change the outcome. For the same reason the headless refusal names the ask rule and does not print a rule to paste. A separate `ask` outcome in the lattice was the alternative. This spec did not take it, because Undecided already means "ask the user" at every prompt and in every refusal.

**A box accesses a credential and does not read it.** UPOL-188 to 192. A broker grant or a store reference reaches the box as a sealed handle. The proxy injects the secret, and the code in the box never reads it. The question is whether a box can access the credential. So the action is `accessBoxCredential` and the resource is `BoxCredential`. A `client_env` value is the exception, because the box gets a copy of it. It takes the same action. The principal is the project, whoever asked for the grant. BEP-105 states that a grant gives a credential to the code that runs in the box. A linked worktree is a project of its own, so it asks again. BEP-107's old rule, that a worktree takes the approval of its repository, does not carry over. The trust prompt (UPOL-095) makes the second answer cheap. The trust rule of UPOL-099 gives a trusted principal full access, and credentials are part of it. A rule for a credential has no special limit at load, because the policy does not single out one action. The alternatives were to exclude credentials from the trust rule, and to refuse a `permit` with a pattern (BEP-106). This spec did not take them. A user who wants a standing question writes an `@effect("ask")` rule. A `client_env` credential makes the credential request alone (UPOL-190). A second `readHostVariable` request will ask the user twice about one value.

**The consent of a store item is a rule with no principal.** BEP-094 and BEP-097 give an item a consent of `allow`, `ask` or `deny` that has no project. The first release of `[credential-rules]` accepts only `ask` and `deny` for it. A `forbid` rule with no principal scope on `BoxCredential::"store:<store>:<item>"` does the same in Cedar. `@effect("ask")` is the `ask`. An `allow` of the consent has no rule, because with no rule the project approval decides. A separate `StoreItem` resource was the alternative. This spec did not take it, because it asks the user two questions about one thing.

**Network settings are requests, with coexist.** UPOL-195 to 215 and 229 to 231. The settings that open a way from the box to the network, or from the network to the box, are `setBoxEgress`, `setBoxIngress` and `setBoxNetworkMode`. They follow `setBoxVariable`: the principal defines a setting in the box. Each has a coexist action, as a host file has. So a loadout that holds a secret can refuse a box that shares the host network or opens egress to a host. The coexist check on host values covers the way out of a box only indirectly, and a rule on the egress item states the intent. Egress to every address is the subnet `0.0.0.0/0` after expansion, so no separate kind exists for it. Only `host_ip` is a request, because `none` and `own_ip` are narrower. Spec 29 BOX-238 already names the principal of each value. UPOL-206 gives a value with no principal no request. A command-line flag is the user's own act, and the other layers have no project or loadout behind them. The request and the coexist action stay separate, so a user can write an elaborate policy. In practice an approval needs the coexist approvals, so one question covers both (UPOL-229). The flag `--yes` answers a network request once and never a credential or an ask rule, and it skips the trust prompt (UPOL-192, UPOL-230 to UPOL-233). One flag can therefore approve egress to every address, the `host_ip` mode and a CA certificate for any principal. The user accepted that trade-off, because the flag is the user's own act for one run and writes no rule.

**An Ignored item leaves out that item.** UPOL-205. A service adds several hosts and a credential. If the user ignores one host, the rest of the service stays in place. A user who wants none of it ignores the credential and the hosts. Dropping the whole service on one Ignored host was the alternative. This spec did not take it, because it hides the reach of a rule.

**The verdict covers the network items, and `min` gates the credentials.** UPOL-216 to 218 and 226 to 227. The daemon applies egress, ingress, the network mode and the trust store, so UPOL-174 and UPOL-176 extend to them, at T0. A credential never reaches the daemon as a value. `min` decides it before it mints a sealed member, so the enforcement is that `min` mints nothing until the credential has the outcome Allowed (UPOL-227). A daemon check on credentials was the alternative. The daemon has no policy decision for a credential today, and a check there needs a new channel. UPOL-174 has a Kani harness for its check. The same harness for these items is a later change, after the set of items settles.

**`trusted_cas` is in 0.8.** UPOL-213 to 215 and 228. A loadout can add a trust anchor (BOX-167), and no gate decides it today. The epic does not list it. The author asked for it to stay.

**An approval is for one run of what a start applies.** UPOL-238. A restart and a resume decide the requests again, so an allow once for a mount, a network item, a credential or a start hook holds for one run, and a `forbid` that the user writes later reaches those items at the box's next start. The box keeps its disk, so what an earlier run copied in, installed or trusted stays until the user removes it, and the policy does not undo it. Deciding at creation and keeping the outcomes in the box record was the alternative. It leaves an allow once in force for the life of an `until_stopped` box. The cost is that a restart needs the policy and, while `min` runs interactively, a prompt.

**An organization's default is a vote.** BEP-107 counts the `action_for_unspecified` of the organization's table wherever no rule of the table speaks. A default of `ask` then holds against a rule of the user's policy that allows, and UPOL-235 offers no permanent allow. Today a rule's allow outranks a default's ask (`crates/client-config/src/credential_rules.rs`). The change is decided, and UPOL-225 states it in the release notes. Letting a default speak only where no rule of either side does was the alternative.

**Every box is a box.** The policy does not follow the Box Type of a box, so no requirement names a session or a task. A requirement states a setting of the box, such as an attachment that mounts a host path read-write, and applies to every box that has it. UPOL-132 to 135, 141 to 146 and 193 restated for a task what other requirements state for any box, so they are retired, and UPOL-174 and 176 carry the verdict for every box. A box gets the same credential and network requests whatever its Box Type. This follows the naming rule in AGENTS.md. The settings of a box decide its behaviour. The name of its Box Type does not. A rule can still tell the boxes apart with `context.box.type`.

**Documentation and the amendments are checked as the design paragraph above says.** The user-policy reference describes the new actions, resources, ids and the ask annotation. Specs 24 and 29 carry the amendments that follow from this spec. As the design paragraph above decides, these documents are requirements: UPOL-223 states the reference page for the new actions and the warning on a credential rule, UPOL-225 states the release notes, and the amendments to specs 24 and 29 stay in the text of those specs. A test that reads the page checks each one.

**The verification tier of the new requirements.** UPOL-183 is at T2, with the outcome mapping that it extends. UPOL-195, 196 and 227 are at T1, as UPOL-053 and 054 are for host values. The entry-point requirements stay at T0, for the reason that the section above gives.

**Generality:** the gate holds for any host `min` creates a box on, because `min` decides every request before a host receives a value. The daemon side, which applies the verdicts and checks mounted paths, is the same daemon on every host. No test can use a remote host today, and no requirement here depends on one.

## Security considerations

This policy is the client-side control for trust boundary TB1 in the [threat model](https://github.com/gominimal/arch/blob/327e1b57d16b31ae1f4249cb317e3bd5b22e98b8/architecture.md#threat-model) (client host and box: loadout attachments and prompts). It mitigates AT7 (a malicious `minimal.toml`) and AT8 (a malicious or over-broad loadout). gominimal/arch#178 moves the architecture's wording for both from `[loadout-file-rules]` to this policy.

- **Invariant:** THE SYSTEM SHALL let a request that the user policy governs take effect only when the request has the outcome Allowed. It can also take effect when the user approves it at the prompt.
  enforced by: `min`, which maps Cedar's answer to an outcome before any item enters a box, and the daemon, which applies only the verdicts `min` returns and refuses an activation whose verdict is missing or does not name a declared item.
  covered by: UPOL-174, UPOL-176, UPOL-009, UPOL-010, UPOL-011, UPOL-012, UPOL-038, UPOL-044, UPOL-047, UPOL-060, UPOL-068, UPOL-071, UPOL-152, UPOL-155, UPOL-157, UPOL-167, UPOL-170

- **Invariant:** THE SYSTEM SHALL give the outcome Denied to a request for which any policy fails to evaluate.
  enforced by: the outcome mapping in `min`, which does not let a skipped `forbid` turn into a pass.
  covered by: UPOL-013

- **Invariant:** THE SYSTEM SHALL keep a host value or a host file on the client until every principal in the box can coexist with it.
  enforced by: `min`, which holds host values until it knows every principal.
  covered by: UPOL-052, UPOL-053, UPOL-054

- **Invariant:** THE SYSTEM SHALL mount in a box no host path that the verdict from `min` does not allow, with the same kind and mode.
  enforced by: the daemon, which refuses the activation when the verdict is missing or does not match.
  covered by: UPOL-174, UPOL-163, UPOL-173, UPOL-177, UPOL-179

- **Invariant:** THE SYSTEM SHALL match every rule against the path or name that the request names, with no expansion that a principal can influence.
  enforced by: rules that hold absolute paths, with no `~/` or `$NAME` expansion at evaluation time.
  covered by: UPOL-043

- **Invariant:** THE SYSTEM SHALL write from a request prompt no rule wider than the request.
  enforced by: the prompt. It writes a rule with the exact principal, action and resource. The trust prompt is the one exception. The epic accepts it as a security trade-off.
  covered by: UPOL-086, UPOL-092

- **Invariant:** THE SYSTEM SHALL apply an item in a box only when its request and every coexist request on it have the outcome Allowed, or when the user approved them at the prompt. An item is a credential, an egress item, an ingress item, a network mode or a certificate.
  enforced by: `min` decides each request before the item enters the box. It mints a credential only after the credential has the outcome Allowed. The daemon refuses a box whose verdict has no entry for a declared egress item, ingress item, network mode or certificate.
  covered by: UPOL-195, UPOL-196, UPOL-217, UPOL-218, UPOL-227

## Open questions

None.
