---
description: One-sentence definitions of the terms the Minimal docs use, grouped by boxes, projects, hosts, packages, network and secrets, and programs.
tocMaxDepth: 2
---

# Glossary

This page defines the terms these docs use. Each term has its own anchor, so
other pages link to a term directly.

## Boxes

### Box

An isolated Linux environment that Minimal creates from a
[Box Spec](#box-spec), with the packages, files and network access the Box
Spec names.

### Box Type

A named set of default settings and limits for a box. `session`, `task` and
`box` are Box Types. `box` is the type of a `[boxes.<name>]` entry that sets no
`type`. [`min type list`](../reference/cli-min.md#type-list-alias-ls-and-type-show)
prints the Box Types a project can use, and [Box types](../how-to/box-types.md)
shows how to define one in `minimal.toml`.

### Session

The Box Type for interactive work. A session is a box with a terminal that you
can leave and attach to again. By default it runs until its shell exits or you
stop it. A session with `lifetime = "until_stopped"` keeps running after its
shell exits, until you stop it.
[`min session start`](../reference/cli-min.md#session-start) starts one.

### Task

The Box Type for one command that runs to completion without a terminal and
returns its exit code. [`min task run`](../reference/cli-min.md#task-run)
starts one. The [tasks reference](../reference/tasks.md) lists the keys of a
task.

### Box Spec

The full description of one box, which `min` sends to the
[Box Host](#box-host). `min` builds it from an [entry](#entry), the project's
defaults and your [loadouts](#loadout). It holds the box's type, packages,
files, network settings and secrets.
[`min box spec`](../reference/cli-min.md#box-spec) prints it.

### Entry

A named table in `minimal.toml`, such as `[sessions.default]` or
`[tasks.lint]`, that describes one box. `min` builds the Box Spec from it.
See
[Entry tables](../reference/minimal-dot-toml.md#entries).

### Box id

The unique identifier that Minimal gives a box when it creates the box.

### Box name

A name for a box that is unique on its [Box Host](#box-host). You choose it
with `--name`, or Minimal derives it from the project and the entry.

### Exec

A command that [`min box exec`](../reference/cli-min.md#box-exec) runs inside
a running box, under the same isolation and network rules as the box.

### State key

The name, set with `state_key`, of a durable `/state` directory that outlives
each box. Boxes of a project that name the same key share that directory.
Boxes of every type use it.

## Projects and configuration

### Project

The directory tree that one `minimal.toml` governs.

### `minimal.toml` {#minimal-toml}

The file at the project root that names the package source and declares the
project's entries. See the
[`minimal.toml` reference](../reference/minimal-dot-toml.md).

### Loadout

Your own bundle of packages, environment variables, file attachments and hooks.
You keep it under `~/.config/minimal/loadouts/`, and `min` adds it to a box
when the box's loadout mode allows it. See the
[loadouts reference](../reference/loadouts.md).

### Loadout mode

The setting of a box, `loadout_mode`, that says whether `min` may add
loadouts. A `sealed` box takes none and an `open` box takes them. Sessions and
boxes of the type `box` are `open` by default. Tasks are `sealed` by default.

### File attachment

A row of the `attachments` key in an entry or a loadout. For a session, `min`
copies the file or directory that the row names on your computer to a path
in the box.

### User policy

The file `user_policy.toml` in the `min` configuration directory, where you
allow, deny or ignore what projects and loadouts ask for. See the
[user policy reference](../reference/user-policy.md).

## Hosts and providers

### Box Host

A running `minimald` that creates and runs boxes.

### Box Provider

The program that supplies Box Hosts and lists the ones it manages. On your own
machine it is the local provider.

### Local provider

The Box Provider that `min` uses on your machine. It has two forms. `local`
runs boxes on the Linux host directly, and `local-minvmd` runs them in a
[micro-VM](#micro-vm). See
[Choosing the provider on Linux](../reference/cli-min.md#choosing-the-provider-on-linux).

### Micro-VM

The small Linux virtual machine that `minvmd` starts, on macOS and on Linux
with KVM. `minimald` and the boxes run inside it.

### Sandbox

The operating-system isolation that every box runs in. On Linux it is made of
namespaces, mounts and cgroups.

## Packages and supply chain

### Package

A built piece of software that a box can include. A hash of its build recipe
and its dependencies identifies it.

### Build spec

The recipe for a package. It gives the sources with their hashes, the packages
needed to build it and the packages needed to run it.

### Stack

A named set of tools and build commands for a language or build system. A
project chooses one in [`[stack]`](../reference/minimal-dot-toml.md#stack).

### Minimal Registry

A git repository of build specs and stacks that packages are built from. The
public one is [gominimal/pkgs](https://github.com/gominimal/pkgs).

### Registry pin

The exact registry commit that a project reads its packages from. It is the
`locked_commit` key under
[`[upstream]`](../reference/minimal-dot-toml.md#upstream).

## Network, secrets and services

### Network mode

A box's network setting, `network.mode`. `none` gives the box no network.
`host_ip` shares the host's network. `own_ip` gives the box an address of its
own and denies egress unless the entry or an
[egress flag](../reference/cli-min.md#egress-flags) allows it.

### Egress

The outbound connections a box may make, given as lists of allowed host names
and subnets.

### Secret

A credential that a box may use. An entry declares it by reference, so its
value is not written in `minimal.toml`.

### Host keychain

The credential store of your computer, where `min` keeps your GitHub sign-in
and the secrets you store. It is the macOS Keychain on macOS and Secret
Service on Linux. A Linux login session with no Secret Service keyring uses
the [encrypted file store](../reference/cli-min.md#the-encrypted-file-store-on-linux)
instead.

### Store reference

A secrets table of an entry, such as `[sessions.default.secrets.MY_TOKEN]`,
with `source = "store"`. It names a secret by identifier in the host keychain.

### Secret rule

The table in `[secret-store-rules]` of your `config.toml` that says which
hosts a stored secret may be sent to and in which header.
[`min secret set`](../reference/cli-min.md#secret-set-secret-list-and-secret-rm)
writes it.

### Authority

A host, or a host and port, that a secret rule lets a secret be sent to.

### Service

A named set of hosts for a system outside the box, such as `github`. Some
services also hold one credential. An entry lists the name in `network.uses`.
The box may then reach the service's hosts. When the service holds a
credential, the box may use that too.

### Service Library

The list of services built into `min`. For each service it gives the hosts
the service needs. For a service that holds a credential, it also gives how
the credential is sent. The
[`min secret set`](../reference/cli-min.md#secret-set-secret-list-and-secret-rm)
reference lists the services.

### Grant

Permission for one box to use one credential. An entry declares it in the
box's secrets, or `min` derives it from a service the box names.

### GitHub sign-in

The GitHub authorization that
[`min auth login`](../reference/cli-min.md#auth-login-alias-min-login) stores
in the host keychain. Boxes with a GitHub grant use it.

### Box Egress Proxy

The proxy outside the box that adds the real credential to a request to an
allowed host.

### Sealed secret

The value a box holds in place of a credential. Only the Box Egress Proxy can
exchange it for the real one.

## Programs

### `min`

The command-line client that creates, runs and manages boxes. See the
[`min` reference](../reference/cli-min.md).

### `minimald`

The daemon that hosts boxes on Linux, either on the host or inside the
micro-VM.

### `minvmd`

The daemon that starts and supervises the micro-VM that `minimald` runs in, on
macOS and on Linux with KVM.
