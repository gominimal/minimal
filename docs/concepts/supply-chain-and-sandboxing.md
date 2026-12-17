---
description: Where the software in a box comes from, how Minimal builds and caches packages, what isolates a box from your machine, what the network allows, and where secrets stay.
---

# Supply chain and sandboxing

A [box](../guide/glossary.md#box) is an isolated Linux environment that
Minimal creates for one project. Session and task are
[Box Types](../guide/glossary.md#box-type). A session is a box you work in at
a terminal, and a task is a box that runs one command. This page explains
where the software in a box comes from and what separates the box from your
machine.

## Where software comes from

Every package in a box comes from a
[Minimal Registry](../guide/glossary.md#minimal-registry), or from the
`packages/` directory of the project. Each Minimal Registry
is a git repository of [build specs](../guide/glossary.md#build-spec) and
[stacks](../guide/glossary.md#stack). The build spec of a package says how to
build it, and a stack gives the tools for a language. The
public registry is [gominimal/pkgs](https://github.com/gominimal/pkgs).

The `[upstream]` table of [`minimal.toml`](../reference/minimal-dot-toml.md#upstream)
names the registry that a project uses:

```toml
[upstream]
repo = "https://github.com/gominimal/pkgs"
branch = "main"
locked_commit = "<commit hash>"
```

`locked_commit` is the [registry pin](../guide/glossary.md#registry-pin).
Minimal reads every build spec and stack of the registry at that commit. So
the pin fixes the version of every package that the registry defines.
Everyone who starts a box from the same `minimal.toml` gets the same
registry packages. The packages in the project's own `packages/` directory
and the packages that a loadout adds are outside the pin. A change to either
one can change the packages of a box. The pin moves only when you run
[`min update`](../reference/cli-min.md#init-add-update) or
[`mip update`](../reference/cli-mip.md#update). Each command sets
`locked_commit` to the current head of `branch` and leaves the change in your
working tree for you to review and commit.

### Layers and sideloads

A registry can have an `[upstream]` of its own. An organization can keep an
internal registry with private packages and stacks, whose upstream is the
public one. Its projects then name the internal registry. Each registry in
that chain is a layer, which gets the definitions of its upstream and adds
its own. When two layers define one name, that is an error. The project is
the last layer. It can define packages in its own `packages/` directory,
beside `minimal.toml`. A
[sideload](../reference/minimal-dot-toml.md#sideload) adds the packages and
stacks of one more repository. Minimal builds them with the package versions
of your upstream.

## Packages

A [package](../guide/glossary.md#package) is one piece of built software. A
[build spec](../reference/build-specs.md) defines it, in the file
`packages/<package name>/build.ncl`. The build spec gives:

- the sources, each with the URL to fetch it from and its `sha256`
- the packages needed to build it and the packages needed to run it
- the build commands and the files that make up the result
- the version and the license

A dependency is a reference to another package. An
[entry](../guide/glossary.md#entry) is a table in `minimal.toml` that
describes one box, such as `[sessions.default]`. The entry names the packages
the box needs. Minimal adds the packages that those packages need to run.

Minimal identifies a built package by its spec hash. The spec hash covers the
package's build spec and the build specs of all its dependencies. A change to
any of them gives a new spec hash, and so a new package. One spec hash names
the same build spec and the same dependencies on every machine.

The spec hash is also the cache key. When a box needs a package, Minimal looks
in the local cache first, then fetches the built package from the remote
cache. When neither cache has it, Minimal builds it on your machine.

## Stacks

A [stack](../guide/glossary.md#stack) names a set of tools for a language or
build system, and how a project uses them. It supplies the packages needed to
build the project, the packages needed to run it, the environment variables
of the build and the build command. A project chooses a stack in
[`[stack]`](../reference/minimal-dot-toml.md#stack):

```toml
[stack]
use = "rust"
```

The project's tasks then get the stack's packages and environment variables,
and a session gets the stack's packages. `min init` reads the project's
files and writes the stack that matches them.

The [`stacks` directory of gominimal/pkgs](https://github.com/gominimal/pkgs/tree/main/stacks)
lists the stacks in the public registry. The
[stack specs reference](../reference/stack-specs.md) gives the keys of a
stack file, for when you write your own.

## Isolation of a box {#how-a-box-is-isolated}

Every box runs in a [sandbox](../guide/glossary.md#sandbox). On Linux the
sandbox consists of namespaces, mounts and cgroups. The mounts give the box a
file system of its own. It holds the box's packages and their runtime
dependencies. Every box holds a copy of the project files, at
`/workbench`. By default the box holds nothing from above the project root. A
[loadout](../how-to/loadouts.md) `attachments` entry can copy a host file from
outside the project into the box, after you approve it in your
[user policy](../reference/user-policy.md).

[`minimald`](../guide/glossary.md#minimald) is the daemon that creates the
sandbox. Where `minimald` runs depends on your machine:

- On macOS, [`minvmd`](../guide/glossary.md#minvmd) starts a
  [micro-VM](../guide/glossary.md#micro-vm), and `minimald` and the boxes run
  inside it.
- On Linux, `min` uses the micro-VM in the same way when it selects the
  `local-minvmd` provider. That needs `/dev/kvm` to open for your user, and
  `min` selects it by default only then.
- On Linux with the `local` provider, `minimald` runs on the host, and each
  box is a sandbox on the host's kernel. When no flag, `MIN_PROVIDER` or
  `provider` key names a provider, `min` selects `local` if KVM is not
  available. You can select it with `--provider local`,
  `MIN_PROVIDER=local` or `provider = "local"`.

With the micro-VM, two boundaries separate a box from your machine: the box's
sandbox and the micro-VM. This page calls a host with the micro-VM a
VM-backed host.
[Choosing the provider on Linux](../reference/cli-min.md#choosing-the-provider-on-linux)
gives the order in which `min` decides.

## Package builds

Each package build runs in a build box. A build box is a box of its own, made
for one build. It holds the package's source, its declared build inputs and
their runtime dependencies. It holds nothing of your machine and nothing of
the box that asked for the package. Minimal checks each source against the
`sha256` in the build spec.

A build has no network unless its build spec, or the build spec of one of its
runtime dependencies, asks for one with `needs.dns` or `needs.internet`. A
package from your upstream or a sideload can also reach the hosts of its
declared sources, for the fetch alone. A package that the project defines
gets the network rules of its box only when it asks for the network in this
way. A package that someone changed inside a box is the exception: it always
builds under the network rules of that box.
[Build boxes](../reference/build-specs.md#build-boxes) gives the rules in
full.

When the build ends, Minimal keeps the files that the build spec names as its
outputs. It stores them in the cache under the spec hash.

## Network modes and egress {#what-the-network-allows}

The `network.mode` key of an entry, or the `--network` flag, sets the
[network mode](../guide/glossary.md#network-mode) of the box. It has three
values:

| Mode | What the box gets |
|---|---|
| `none` | A box without a network. |
| `host_ip` | The network of the machine that `minimald` runs on. On a VM-backed host that is the micro-VM's network, not your machine's network. This is the default. |
| `own_ip` | An address and a network namespace of its own. |

An `own_ip` box reaches no external address until its entry or an egress flag
allows one.
[Egress](../guide/glossary.md#egress) rules say what it can reach.
`allow_dns_hosts` lists host names and `allow_subnets` lists address ranges:

```toml
[sessions.default.network]
mode = "own_ip"
egress = { allow_dns_hosts = ["registry.npmjs.org"] }
```

Minimal enforces the egress rules of every `own_ip` box. A `host_ip` box
shares the address of the machine that `minimald` runs on. On a VM-backed
host, the VM host enforces the egress rules of all running `host_ip` boxes
together, so a `host_ip` box can also reach a host that another running
`host_ip` box allows. On Linux with the `local` provider, a `host_ip` box
gets no egress rule except deny-all. With the host classifier that
`min finalize-install` installs, Minimal refuses to create a `host_ip` box
whose rules list hosts, subnets or protocols. Without it, the box runs and
Minimal does not enforce its egress rules. Use `own_ip` for a box that runs
an agent, because Minimal enforces its egress rules on every host.

A [service](../guide/glossary.md#service), such as `github`, is a set of
hosts with a name that an entry can allow.

The [`minimal.toml` reference](../reference/minimal-dot-toml.md#defaults)
describes how the `network` keys of an entry and of `[defaults]` combine. The
[egress flags](../reference/cli-min.md#egress-flags) of `min session start`
add to the entry's rules for one box.

## Where secrets stay

A box never holds the value of a credential that Minimal manages. The values
stay in the [host keychain](../guide/glossary.md#host-keychain). On Linux, a
login session that has no Secret Service keeps them in the
[encrypted file store](../reference/cli-min.md#the-encrypted-file-store-on-linux)
instead. A credential stays in the store that took it, because nothing moves
between the two. After Secret Service held your secrets on a machine, a
login session that cannot reach it does not fall back to the file store.
`min auth login` and `min secret set` fail in that login session.
[After Secret Service held your secrets](../reference/cli-min.md#after-secret-service-held-your-secrets)
gives the recovery steps. Your
[GitHub sign-in](../guide/glossary.md#github-sign-in) is there after
`min auth login`, and so is each secret you store with
[`min secret set`](../reference/cli-min.md#secret-set-secret-list-and-secret-rm).

A box that can use a credential gets a
[sealed secret](../guide/glossary.md#sealed-secret) in the credential's
environment variable. The sealed secret is not the credential. Tools in the
box send it as if it were. The
[Box Egress Proxy](../guide/glossary.md#box-egress-proxy) runs outside the
box and outside the micro-VM. It receives the box's request and checks that
the credential can go to the destination host. For a stored secret, your
[secret rule](../guide/glossary.md#secret-rule) names those hosts. The proxy
then replaces the sealed secret with the real credential and sends the request
on.

A sealed secret that leaves your machine is useless, because no other machine
can exchange it. The proxy cannot tell the `host_ip` boxes on one machine
apart, because they share one address. That is one more reason to use `own_ip`
for a box that runs an agent.

Only a VM-backed host has the Box Egress Proxy. That is macOS, or Linux with the
`local-minvmd` provider, which needs `/dev/kvm` to open for your user. On a
Linux host with the `local` provider, `min` refuses to create a box that uses
such a credential.
