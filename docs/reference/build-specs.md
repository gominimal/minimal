---
title: Build specs
description: "Build spec schema for defining Minimal packages in Nickel: build_deps, runtime_deps, commands, outputs, tests, and metadata."
---

# Build specs

A build spec declares one [package](../concepts/supply-chain-and-sandboxing.md#packages): its sources, the packages it needs
to build and to run, the commands that build it, its outputs, its tests and its metadata.

You write a build spec in a [Nickel](https://nickel-lang.org/) file at `packages/<package name>/build.ncl`, in your project
or in any layer of your [software supply chain](../concepts/supply-chain-and-sandboxing.md). The `packages/` directory in a layer is always adjacent to
the [`minimal.toml`](./minimal-dot-toml.md) file at its base. A layer that defines no packages does not need the directory.

## Example

Here is a simplified build spec for `jq`, based on the [Minimal Public Package Registry](https://github.com/gominimal/pkgs/tree/main/packages):

```ncl
let { standaloneTest, Attrs, BuildSpec, Local, OutputBin, OutputData, OutputLib, Source, Test, .. } = import "minimal.ncl" in
let base = import "../base/build.ncl" in
let glibc = import "../glibc/build.ncl" in
let make = import "../make/build.ncl" in
let toolchain = import "../toolchain/build.ncl" in

let version = "1.8.1" in
{
  name = "jq",

  build_deps = [
    { file = "build.sh" } | Local,
    {
      url = "https://github.com/jqlang/jq/releases/download/jq-%{version}/jq-%{version}.tar.gz",
      sha256 = "2be64e7129cecb11d5906290eba10af694fb9e3e7f9fc208a311dc33ca837eb0",
      extract = true,
    } | Source,
    base,
    make,
    toolchain,
  ],

  runtime_deps = [
    glibc,
  ],

  cmd = "./build.sh",
  build_args = {
    include version,
  },

  outputs = {
    jq = { glob = "usr/bin/jq" } | OutputBin,
    libjq = { glob = "usr/lib/libjq.{so*,a}" } | OutputLib,
    mans = { glob = "usr/share/man/**" } | OutputData,
  },

  tests = {
    smoketest = standaloneTest "/bin/jq --version",

    basic =
      {
        class = 'Standalone,
        test_deps = [base],
        cmds = [
          ["/bin/bash", "-c", "echo '{\"name\":\"minimal\"}' | jq -r '.name' | grep -q minimal"],
        ],
      } | Test,
  },

  attrs =
    {
      upstream_version = version,
      license_spdx = "MIT",
      source_provenance = {
        category = 'GithubRepo,
        owner = "jqlang",
        repo = "jq",
      },
    } | Attrs,
} | BuildSpec
```

The example uses these forms:

 * The spec is a plain record with the `BuildSpec` contract applied at the end (`} | BuildSpec`). The stdlib also exports `build`, so `build { ... }` is an equivalent spelling.
 * A dependency on another package is a Nickel import of that package's `build.ncl`, used directly in the array. Source archives and adjacent files are records carrying the `Source` and `Local` contracts.
 * Outputs and tests carry their own contracts (`OutputBin`, `OutputLib`, `OutputData`, `Test`); `standaloneTest` is a shorthand that builds a `Standalone` test from a single command string.
 * Binding `version` once and forwarding it through `build_args` keeps a version bump to a single edit, since `build.sh` reads it as `$MINIMAL_ARG_VERSION`.

Each package also has a `build.sh` script adjacent to `build.ncl` that performs the actual compilation.
That script is responsible for making the build byte-reproducible; see
[build reproducibility](./reproducibility.md) for the per-toolchain determinism flags it needs.

The [Minimal Public Package Registry](https://github.com/gominimal/pkgs/tree/main/packages) holds more examples.

## Schema

The `BuildSpec` contract in
[`crates/stdlib/minimal-ncl/minimal.ncl`](https://github.com/gominimal/minimal/blob/main/crates/stdlib/minimal-ncl/minimal.ncl)
defines the types of a build spec.

| **Field name** | **Type** | **Usage** |
|---|---|---|
| `name` | String | The name of the package. It can hold lowercase ASCII letters, digits, `-`, `.` and `_`. It must be the name of the directory that holds `build.ncl`. `mip check` reports a name that breaks either rule. |
| `build_deps` | Array&lt;BuildDep> | A list of dependencies that are needed at build time. This may be:<br>- Other packages<br>- `Subset`s of other packages<br>- `Source` objects<br>- `Local` objects |
| `runtime_deps` | Array&lt;RuntimeDep> | A list of dependencies that are needed both at build time, and wherever the package is needed. These may be:<br>- Other packages<br>- Subsets of other packages |
| `cmd` | String or Array&lt;String> | The command that is invoked to build the package, either as a single string or as an array of arguments. |
| `cmds` | Array&lt;String or Array&lt;String>> | Several commands, run in order, each in either of the `cmd` forms. |
| `build_args` | Map&lt;String, String> | A list of arguments to be passed to the build command.  These are made available to the build commands as environment variables.  eg: `build_args.abc = "def"` would be available as the environment variable `MINIMAL_ARG_ABC` with the value `def`. |
| `outputs` | Map&lt;String, Output> | The named set of output files that are captured from a build. If no files match a named output, it's a build error.   |
| `attrs` | Attrs | The typed set of metadata attached to a given package. |
| `needs` | Needs | Any abstract needs declared on a given package. |
| `tests` | Map&lt;String, Test> | A list of tests that are run by [`mip check`](./cli-mip.md#check). |
| `target` | String | The target string this package supports. Defaults to the current target. |
| `prebuilt` | Bool | The package is not built. It is the unpacked files of its `Source`. Its `build_deps` must hold exactly one entry, a `Source`. A prebuilt spec cannot set the build commands (`cmd` or `cmds`) or `replace_on_cycle`. |
| `replace_on_cycle` | BuildSpec | An inline build spec that takes this package's place where its dependencies form a cycle. It is usually a `prebuilt` spec. Name it `<name> (prebuilt)`. `mip check` reports a cycle breaker with another name. |

### Development dependencies {#dev-deps}

`attrs.dev_deps` lists, by name, the packages a person needs to change this package but its build does not use. An
example is the generator of files that the source archive already ships: a Bison release holds the scanners Flex
generated, so only someone who edits a scanner needs Flex.

```ncl
attrs.dev_deps = ["flex"],
```

A development dependency is not in the build box, and a change to it never rebuilds the package. A patch that edits the
input of a generator therefore carries the regenerated files too. `mip check` reports a name that is not a package.

## Build boxes

A package build for a box runs in a build box, a box that `min` makes for
that one build. It holds the package's declared inputs and dependency outputs,
and nothing of the box it builds for. A build that
declares neither `needs.dns` nor `needs.internet`, on the package or in its
dependencies, runs its steps in an empty network namespace.

Where the package comes from decides what its build box can reach:

| Package | Reach |
|---|---|
| From an `[upstream]` or a sideload, at the pin `minimal.toml` held when `min` created the box | The hosts of its declared sources and the public internet hosts they redirect to, for the fetch alone. With `needs.dns` or `needs.internet`, on the package or in its dependencies, the public internet. The grant leaves out private, loopback, link-local and shared addresses, so this build box does not reach your local network, another box or the host. |
| Written in the project, patched, or changed inside the box | The box's own rules. A box that admits nothing refuses a build that needs the network. |

On a Linux host with no VM, `minimald` makes the network of a build box with
`/dev/net/tun` and its own network switch. Without them, a build that needs the network
fails, and so does the fetch of a source that is not in the download cache. The
message names what is missing. A build box with a declared-source grant never
falls back to the host's network.

A build box does not reach a declared source on a loopback, private or
link-local address. In a box started with `--network none`, no build box has a
network, wherever the package comes from.

A box's CPU and memory limits do not cover its package builds. Each build runs
in a build box of its own.

`min` reads the pins when it creates the box, and waits 5 seconds for them at
most. The first fetch of an upstream can take longer, and then the box's builds
follow the box's own rules. The same reach applies to a
package you add to a running box with `min add`. A change to `[upstream]` or
its pin inside a box gives that box nothing new: the builds it changes follow
the box's own rules. The next box you create reads your `minimal.toml`.

While a build box runs, [`min box list`](./cli-min.md) lists it under the box
it builds for, and `min box show` prints what it can reach. That reach is the build box's. The box's own rules do not change.
In `min box list -o json`, a build box is an entry whose `type` is `build` and
whose `id` is `null`. Its `name` is the package, and its `parent` is the id of
the box it builds for. `min session list` and `min task list` do not show build
boxes. Only `min` makes a box of type `build`. It refuses an entry in
`minimal.toml` that sets that type.
