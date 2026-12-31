---
description: Sign in to GitHub once on the host, give a box GitHub access by naming the github service, and check the access inside the box.
---

# GitHub access

A [box](../guide/glossary.md#box) uses your GitHub account without holding
your token. You sign in once on the host. An
[entry](../guide/glossary.md#entry) of `minimal.toml` then names the `github`
[service](../guide/glossary.md#service), and `git` and `gh` work inside the
box.

## What you need

GitHub access needs a VM-backed host, because only that host runs the
[Box Egress Proxy](../guide/glossary.md#box-egress-proxy). A VM-backed host
is one of these:

- macOS.
- Linux where `/dev/kvm` opens for your user. `min` then chooses the
  `local-minvmd` provider, as
  [Choosing the provider on Linux](../reference/cli-min.md#choosing-the-provider-on-linux)
  describes.

The box needs the `git` and `gh` packages to run the checks on this page.

## Sign in

Run this on the host:

```shell
min auth login
```

The command opens GitHub in your browser and keeps the sign-in in the
[host keychain](../guide/glossary.md#host-keychain). On a Linux host with
no Secret Service keyring, it keeps the sign-in in an encrypted file in
your home directory, and it says so. On a machine with no browser, run
`min auth login --device`. That form prints a code, and you enter the code
at github.com on any device.

After the sign-in, the command names the accounts that have an installation
of the Minimal GitHub App. Your boxes reach only the repositories that an
installation covers. With no installation, the command prints the install
URL:

```
https://github.com/apps/gominimal/installations/new
```

Open it and choose the repositories your boxes can reach. The browser
sign-in waits up to 5 minutes for the installation. Press Ctrl-C to stop the
wait. The command has already saved the sign-in by then.

## Give a box GitHub access

Name the `github` service in the `network.uses` key of the entry:

```toml
[sessions.default]
packages = ["base", "git", "gh"]
network = { mode = "own_ip", uses = ["github"] }
```

`uses = ["github"]` does two things for the box:

- It adds the GitHub hosts to the box's
  [egress](../guide/glossary.md#egress): `github.com`, `api.github.com`,
  `uploads.github.com`, `codeload.github.com` and
  `release-assets.githubusercontent.com`, where a release download from
  github.com redirects. The proxy does not send your sign-in to that last
  host.
- It gives the box a [grant](../guide/glossary.md#grant) for your GitHub
  sign-in, in the variable `GH_TOKEN`.

With no sign-in held, or on a host with no Box Egress Proxy, `min` leaves
the grant out. The box then starts with the GitHub hosts and no `GH_TOKEN`.

Start a box with `min session start`. The
[`uses` reference](../reference/minimal-dot-toml.md#uses) gives the merge
rules of the key.

## Check access inside the box

Run these two commands at the box's prompt, in the project directory:

```shell
gh api user --jq .login
git ls-remote origin
```

The first prints your GitHub login. The second lists the branches and tags of
the project's remote, which shows that `git` reaches the repository with your
sign-in.

This check needs an HTTPS `origin`. The box gives your sign-in to `git` for
HTTPS requests to GitHub only. A `git` command over SSH does not use it, so
`git ls-remote origin` fails on an SSH `origin` even when the sign-in is valid.
Change the remote to its HTTPS URL, for example with
`git remote set-url origin https://github.com/<owner>/<repo>.git`.

A project that is a linked Git worktree has a `.git` file that points to a
path on the host. `min` leaves that file out of the upload, so the box holds
the files but no repository. `git ls-remote origin`
then fails before it tests your sign-in. `gh api user --jq .login` still works
in that box, so use it as the check.

`git ls-remote origin` succeeds for a public repository without your sign-in,
so it proves Git authentication only for a private repository that your Minimal
GitHub App installation covers. Run it in a project whose `origin` is such a
repository.

## What the box holds

`GH_TOKEN` in the box holds a
[sealed secret](../guide/glossary.md#sealed-secret), not your token. The Box
Egress Proxy replaces the sealed secret with the real token in each request
to a GitHub host.
[Where secrets stay](../concepts/supply-chain-and-sandboxing.md#where-secrets-stay)
explains the mechanism.

## Check or remove the sign-in

`min auth status` prints whether you are signed in, the account, and when the
token expires. It never prints the token.

`min auth logout` deletes the sign-in from the host keychain and asks GitHub
to revoke the token. Boxes created before the sign-out lose GitHub access at
their next request, and a later `min auth login` does not restore it to
them. Start a new box after you sign in again.

## Troubleshooting

`min` refuses to create a box whose GitHub grant, declared in a `secrets`
table, cannot work. A box that only names `github` in `network.uses` gets
none of these errors. With `-o json`, the error carries a `code` from the
[error table](../reference/cli-min.md#errors-in-json-output).

| What you see | Cause | Fix |
|---|---|---|
| `no GitHub sign-in is held on this machine`, exit code 3, code `github_sign_in_required` | The entry declares the GitHub grant in a `secrets` table, and you are not signed in. | Run `min auth login`, then start the box again. |
| `This box declares a GitHub grant, but its egress does not allow:` and a list of hosts, exit code 3 | The entry declares the GitHub grant in a `secrets` table and lists its egress hosts by hand, and the list lacks a GitHub host. | Name `github` in `network.uses`, or add the listed hosts to `network.egress.allow_dns_hosts`. |
| `This box declares the secret GH_TOKEN but has no network`, exit code 3 | The box has `mode = "none"`. A box with no network sends no request that can carry the sign-in. | Set `mode = "own_ip"` in the entry. |
| `this host has no box DNS resolver`, exit code 3 | The entry declares the GitHub grant in a `secrets` table with the default `dns` steering, and the host is Linux on the native `local` provider, which has no box DNS resolver. | Use a host where `/dev/kvm` opens for your user. `min finalize-install` offers to add you to the `kvm` group. |
| `Cannot create the box: it declares the GitHub grant GH_TOKEN`, exit code 5, code `gatehouse_unenrolled_node` | The entry declares the GitHub grant in a `secrets` table, and no Box Egress Proxy serves boxes on this host. On Linux without KVM that is always the case. | Use a host where `/dev/kvm` opens for your user. On a VM-backed host, the message names the fix. |
| `The scopes of the GitHub secret GH_TOKEN in` a table `are refused`, exit code 3 | A scope does not have the form `github:repo:<owner>/<name>:<permission>:<ro\|rw>`, the scopes name more than one owner, or `github:user-token` is beside repository scopes. The message gives the reason. | Change the scopes as the message says. The [`minimal.toml` reference](../reference/minimal-dot-toml.md) gives the form. |
| GitHub requests from the box fail, and `min box audit` records `github_narrowing_failed` | The grant names repositories, and GitHub gave no token for them with those permissions. Causes include an owner with no installation of the App. Another cause is an installation that leaves out a repository or a permission that the scopes name. | Check the App's installation for the owner at https://github.com/apps/gominimal/installations/new. |
