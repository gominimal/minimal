---
description: Build and test a project in a box. Declare a stack, declare build and test tasks, run them with min, add build and runtime dependencies, and move the registry pin.
---

# Build packages

This page shows how to build and test a project inside a
[box](../guide/glossary.md#box). A [stack](../guide/glossary.md#stack)
supplies its packages to every task. A [task](../guide/glossary.md#task)
supplies the command.

## Declare the stack

Name the stack in the `[stack]` table of the project's `minimal.toml`:

```toml
[stack]
use = "rust"
```

`min init` reads the project's files and writes the stack that matches them.
The table below lists some of the stacks in the
[public registry](../guide/glossary.md#minimal-registry). For each stack it
gives the files that select it and the command that builds such a project.
Minimal does not run that command for you. The next section declares it as a
task.

| Stack | Detected by | Build command |
|-------|-------------|---------------|
| `go` | `go.mod` and `go.sum` | `go build` |
| `rust` | `Cargo.toml` | `cargo build --release` |
| `pnpm` | `pnpm-lock.yaml` | `pnpm install && pnpm build` |
| `npm` | `package-lock.json` | `npm ci && npm run build` |
| `bun` | `bun.lock` | `bun install && bun run build` |
| `deno` | `deno.json` | `deno compile` |
| `uv` | `uv.lock`, `pyproject.toml` | `uv sync && uv build` |
| `pip` | `requirements.txt`, `setup.py` | `pip3 install --target ./build .` |
| `gradle` | `build.gradle` | `gradle build -x test` |
| `make` | `Makefile` | `./configure && make` |
| `meson` | `meson.build` | `meson setup build --buildtype=release && ninja -C build` |
| `cmake` | `CMakeLists.txt` | `cmake -B build . && cmake --build build` |
| `zig` | `build.zig` | `zig build -Doptimize=ReleaseSafe` |

The registry is the source of truth for this list. The
[`stacks` directory of gominimal/pkgs](https://github.com/gominimal/pkgs/tree/main/stacks)
holds every stack. [Stacks](../concepts/supply-chain-and-sandboxing.md#stacks)
explains what a stack contains.

## Declare a build task

`min task run` runs only a task that the project's `minimal.toml` declares.
It does not run the build command in the table above. Declare the build and
the tests as tasks:

```toml
[tasks.build]
exec = "cargo build --release"

[tasks.test]
exec = "cargo test"
```

Every task in the project gets the stack's packages and environment
variables. Both tasks can run `cargo` because the `rust` stack supplies it.
Neither task needs a `packages` key for it. The
[tasks reference](../reference/tasks.md) lists every key of a task.

## Run the build

```shell
min task run build
```

[`min task run`](../reference/cli-min.md#task-run) starts a box for the task
and runs the task's command in it. The working directory is the project tree
at `/workbench`. `min task run` exits with the task's exit code.

If `minimal.toml` does not declare the task, `min task run` exits with code 4.
The error lists the declared tasks.

## Run tests

```shell
min task run test
```

The `test` task runs in a box of its own, with the stack's packages, as the
`build` task does.

## Add build and runtime dependencies

A build dependency is a package that the build needs and the built software
does not. A runtime dependency is a package that the built software needs
wherever it runs. Add each with `min add` on the host:

```shell
min add --build protobuf
min add --runtime openssl
```

Each command edits the `[stack]` table of `minimal.toml`:

```toml
[stack]
use = "rust"
build_packages = ["protobuf"]
runtime_packages = ["openssl"]
```

You can also write the two keys by hand. The
[`packages` directory of gominimal/pkgs](https://github.com/gominimal/pkgs/tree/main/packages)
lists the packages in the public registry.

## Keep build state between runs

Without a state key, a task run starts from a clean state. A
[state key](../guide/glossary.md#state-key) keeps the task's `/state`
directory between runs. Set one key for every box of the project in
`[defaults]`:

```toml
[defaults]
state_key = "dev"
```

Boxes with the same state key share one `/state` directory, boxes of the
`session` type included. Under `min task run`, `XDG_CACHE_HOME` points at
`/state/cache`, so a tool that caches there finds its files on the next run. A task that sets its own
`state_key` uses that key in place of the default.
[`state_key`](../reference/tasks.md#state_key)
gives the rules for a key name and the full directory layout.

## Update the registry pin

The [registry pin](../guide/glossary.md#registry-pin) is the `locked_commit`
key under [`[upstream]`](../reference/minimal-dot-toml.md#upstream). It fixes
the version of every package the project uses, the stack's packages included.
Move the pin to the newest commit on the registry branch that the project
tracks:

```shell
min update
```

The command rewrites `locked_commit` under `[upstream]`. It does the same for
each [sideload](../reference/minimal-dot-toml.md#sideload) that tracks a
branch. A sideload is a second repository of packages and stacks that the
project loads on top of its registry. `min update` leaves `minimal.toml`
modified in your working tree. Review the diff and commit it. When no pin
moved, the command says so and does not change the file. `min update` does not
update the `min` binary.

The next box you start builds or downloads the packages at the new pin. The
first start after an update can take several minutes.

## Write your own packages

A project can add packages and stacks that the public registry does not have.
Three reference pages cover this:

- [Build specs](../reference/build-specs.md) gives the keys of the file that builds one package.
- [Stack specs](../reference/stack-specs.md) gives the keys of a stack file.
- The [package author reference](../reference/cli-mip.md) lists the commands that build and test a package.
