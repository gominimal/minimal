---
description: Install Minimal, sign in to GitHub with min auth login, start a box with min, and bring the work back to your computer.
---

# Get started

This page takes one project from no install to a running
[box](./glossary.md#box). After the install it takes two commands:
`min auth login` and `min`. The box holds a copy of the project. It reaches
GitHub through your sign-in, and it never holds the credential. The last
steps bring the commits made in the box back to your computer and remove the
box. This page calls your computer the host.

## Before you start

You need two things:

- macOS on Apple Silicon, or Linux where `/dev/kvm` opens for your user. On
  Linux where `/dev/kvm` does not open, `min` still runs boxes. The box on
  this page then starts without your GitHub token, because that host cannot
  register a box with the
  [Box Egress Proxy](./glossary.md#box-egress-proxy).
- A GitHub account.

## Install Minimal

```shell
curl --proto "=https" --tlsv1.2 -fsSL https://go.minimal.dev/preview/docs | sh
```

The installer puts `min` on your PATH. Run `min --version` in a new shell to
check the install. [Install](./install.md) has the requirements for each
platform.

## Sign in to GitHub

```shell
min auth login
```

The command opens GitHub in your browser and keeps the sign-in in the
[host keychain](./glossary.md#host-keychain). It then asks you to install
the Minimal GitHub App on your account. Open the URL it prints and choose
the repositories your boxes can reach. Include the repository of this
project.
[GitHub access](../how-to/github-access.md) covers a machine with no browser
and the errors of the sign-in.

## Start the box

Run `min` in a directory or version control project of your choice:

```shell
min
```

With no box for the directory and no other box, `min` creates a box from the
directory and attaches your terminal to it. A box you start without
`--loadout` gets the [loadout](./glossary.md#loadout) named `default` from
your loadouts directory, unless you list default loadouts in `config.toml`.
`min` writes the `default` loadout to that directory when the directory
holds no loadout. The default loadout
adds common Linux tools, `git`, `gh` and GitHub access through your sign-in.

If the directory is not the root of a version control repository and has no
`minimal.toml`, `min` asks `Upload all files from this directory?`. The
default answer is No, and a No starts the box with an empty workspace. A
directory that is empty, or is your home directory, uploads nothing.

Run `min` in a project that already has a box to attach to that box. When
you have exactly one box and it belongs to another directory, `min` attaches
to that box and names the directory it was created from. To start a second
box, run `min session start`.

Without a terminal, `min` starts no box. It prints the state of the
directory on stderr and exits 0. Use `min session start --detach` to start a
box without attaching.

The first time a box holds your GitHub sign-in in this project, `min` asks
you to approve it. Choose
`Yes, for every box in <project>`. `min` writes the answer to
your user policy file and does not ask again in this project.
[Secrets and services](../how-to/secrets-and-services.md#approve-a-credential-for-a-project)
explains the other choices.

`min` fetches or builds the packages, creates the box and attaches your
terminal to it. The box works on a copy of the project, so no command in the
box changes the files on the host. `min` names the box after the project
directory, and `min ls` on the host lists it.

## Check that it works

If you ran `min` before you signed in, the box started without a GitHub
token. `min` printed no error and did not ask you to approve your GitHub
sign-in. `min auth login` does not give the token to a box that already
exists. Running `min` again in the same directory attaches to that box. To get a box with the token, exit the
box and remove it with `min box rm`, as
[Detach, attach and remove the box](#detach-attach-and-remove-the-box) shows.
Then run `min auth login` and run `min` again.

Run this command at the box's prompt:

```shell
git ls-remote origin
```

`git ls-remote origin` lists the branches and tags of the project's remote.
For a private repository that your Minimal GitHub App installation covers,
that shows that `git` reaches the repository with your sign-in. A public
repository answers without the sign-in.

The check needs a project whose `origin` is a GitHub remote with an HTTPS URL.
The box gives your sign-in to `git` for HTTPS requests only, so an SSH `origin`
fails the check even when the sign-in is valid. A repository with no `origin`
fails it too. To change an SSH `origin` to HTTPS, run
`git remote set-url origin https://github.com/<owner>/<repo>.git`. To add an
`origin` to a repository that has none, run
`git remote add origin https://github.com/<owner>/<repo>.git`.

A linked Git worktree has a `.git` file that points to a path on the host.
So does a Git submodule checked out on its own. `min` leaves that file out of the upload, so the box holds the files but no repository.
`git ls-remote origin` then fails, and so do the commit and pull steps below.
Run the check from a regular clone of the repository.

## Bring your work back

Edits in the box stay there until you move them. In a Git project, run
`git commit` in the box. Then open a second terminal on the host and change to the project directory. Run `min ls` to
print the name of the box. Run this command with that name in place of
`<box>`:

```shell
git pull min://<box>
```

`git fetch min://<box>` downloads the commits and merges nothing.
`git push min://<box>` sends host commits into the box.
The [reference for `git` over `min://`](../reference/cli-min.md#the-git-remote-helper-for-min)
describes all three. You can also run `git push` inside the box, which sends
the commits to GitHub with your sign-in.

[`min box cp`](../reference/cli-min.md#box-cp) copies one file from the box
to the host, such as a log that you keep out of a commit. A box made from a
directory with no Git repository has no repository to commit to, so copy
each file back this way. Run it on the host:

```shell
min box cp <box>:/workbench/notes.txt .
```

The source is `<box>:<path>`. A relative `<path>` is in the home directory
of the box. A `<path>` under `/workbench` is in the copy of the project in
the box. When the destination is a directory, the file keeps its name in it.
A stopped box keeps its files, so the copy works after the box stops.

## Detach, attach and remove the box

Press `ctrl-]` and then `d` to detach. The box keeps running.
Run `min` in the project directory to attach again. `min session attach`
does the same.

When you exit the box's shell, the box ends and keeps its files. A box with
`lifetime = "until_stopped"` keeps running after its shell exits. For that
box, `min` offers to keep the box or remove it. The item that removes the
box starts with `Delete`. When files in the box
changed, `min` also offers to save them to an archive before it removes the
box.

To remove a box from the host, run this:

```shell
min box rm --force <box>
```

`min box rm` removes the box's record, its events and its files. Without
`--force` it refuses a running box, and it checks the box's files first. On a
terminal it asks before it removes a box whose files changed. Off a terminal,
or with `--no-input`, it refuses that box with exit code 2. The
[`box rm` reference](../reference/cli-min.md#box-rm) gives the full rule.

## Share the setup with your team

A `minimal.toml` in the project gives every box of the project the same
tools and settings. Run this in the root of your repository:

```shell
min init
```

`min init` detects the project's stack and shows the `minimal.toml` it
proposes. It writes the file when you accept it. In a Rust project whose
`origin` is on github.com, the file looks like this:

```toml
# Generated by `min init`

[upstream] # Source of software & tooling
repo = "https://github.com/gominimal/pkgs"
branch = "main"
locked_commit = "9d36aa3d0fec09658fe3bbc676beeae49a89c53d"

[stack]
use = "rust"

[defaults]
state_key = "dev"

[defaults.network]
uses = ["github"]

[sessions.default]
packages = ["base", "vim", "git"]
```

`[upstream]` pins the [Minimal Registry](./glossary.md#minimal-registry) to
one commit. `state_key` under `[defaults]` gives every box of the project
one shared `/state` directory. `[defaults.network]` applies to every box.
Its `uses` key names the `github` [service](./glossary.md#service), which
gives the box GitHub access through your sign-in. `min init` writes
`[defaults.network]` only when the `origin` of the repository is on
github.com. `[sessions.default]` is the session
[entry](./glossary.md#entry) that `min` and `min session start` use. Its
`packages` key lists the tools in the box. `min init` adds `git` to the list
when the project has a `.git` directory or file.

Commit `minimal.toml`, so that everyone who clones the repository starts the
same box.

## Next steps

- [Run an agent](../how-to/run-an-agent.md) shows how to run Claude Code or
  another agent in the box. It also shows how to change what the box holds
  and how to run several agents at once.
- [Secrets and services](../how-to/secrets-and-services.md) shows how to
  store an API key or a token and let a box use it.
- [GitHub access](../how-to/github-access.md) explains what the box holds in
  place of your GitHub sign-in.
- [Loadouts](../how-to/loadouts.md) shows how to add your own tools and
  settings to every box you start.
- [Tasks](../how-to/tasks.md) shows how to run one command in a box of its
  own.
- [Box types](../how-to/box-types.md) shows how to define your own kind of
  box, with the settings and limits every box of it gets.
- [Build packages](../how-to/build-packages.md) shows how to build and test
  the project through `min`.
- The [Glossary](./glossary.md) defines each term on this page.
- [Domain model](../concepts/domain-model.md) explains boxes, entries and
  hosts. [Supply chain and sandboxing](../concepts/supply-chain-and-sandboxing.md)
  explains where packages come from and how `min` isolates a box.
- The [`min` CLI reference](../reference/cli-min.md) lists every command and
  flag.
