---
description: How Minimal isolates all builds and tasks from the host system using hermetic sandboxes.
---

# Sandboxing

Sandboxing is essential to make sure all builds and tasks are insulated from the machine they run in. **In Minimal, all tasks and builds run in a sandbox**.


## Package builds

Minimal packages encapsulate all tooling and software, so it's essential they are compiled in a hermetically-sealed environment that gives the rest of the ecosystem a strong
foundation. Package builds take place in a cleanroom sandbox that shares nothing with the host machine. The one exception is network access. A build gets the network when the package or one of its dependencies declares `needs.dns` or `needs.internet`. A build of a package from the upstream or a sideload can also reach the hosts of its declared sources. That reach is for the fetch of a source alone. Neither grant reaches private, loopback or link-local addresses. A package written in the project, or patched or changed inside a box, follows the network rules of that box. When the box does not admit network access, it refuses a build that needs it.

Specifically, the cleanroom sandbox wires:

 - Files representing the build inputs and runtime dependencies of the package
 - Working directories `/build`, `/tmp`, and an empty `/state`.
 - The source of the package being built
 - Network connectivity, when the package or a dependency declares [`needs.dns` or `needs.internet`](../reference/build-specs.md#build-boxes), or for the fetch of a declared source. The rules of the box also apply to a package written in the project

At the completion of the build, artifacts are gathered based on the outputs specified in the packages' build spec, and
are cached for later consumption when needed by a task or another package build.

By default, Minimal is configured to fetch completed builds from our binary cache, to avoid a slow process building everything locally the first time it is needed.
You can force builds to run locally with the build CLI's `--no-fetch` and `--no-cache` flags.


## The task sandbox

When a task is invoked, its configuration is used to setup and launch a task sandbox. This sandbox wires:

 - Files representing the packages requested and their runtime dependencies. The packages requested for a task includes
   any that are explicitly defined on the task, and those defined by the repository stack (if set).
 - The repository's files and directories, from the repository root downward, but not above it.
 - A `/state` directory, which can be shared between tasks and task invocations by specifying a task `state_key`. Package managers
   are typically wired to cache source downloads and intermediate build artifacts in this directory.
 - Pinhole filesystem mappings, as declared by packages.
 - Network connectivity when necessary.

## The session sandbox

A [session](./sessions.md) is hosted in a sandbox of its own: the one you drop
into when you attach a shell. It holds the packages of the project's
[`[defaults.session]`](../reference/minimal-dot-toml.md#session) and session
entry, and the packages that the repository's `[stack]` declares. It also
holds what your applied [loadouts](./loadouts.md) contribute. The session
sandbox's working directory is the session's workspace, seeded with a copy of
your project files at activation.
