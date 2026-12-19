# Crate map

`just crates` prints each crate with the description from its `Cargo.toml`.
The groups are the layers in [metrics/layers.toml](../metrics/layers.toml).
The domain model lives in [gominimal/arch](https://github.com/gominimal/arch).

## Leaf

- `args`: types for the argument schema of tasks and sideload parameters.
- `async-dialog`: terminal prompts over any async reader and writer.
- `client-config`: the client's `config.toml` and its secret-store rules.
- `diagnostics`: the machinery for diagnostic support bundles.
- `netcore`: the decision kernel of the host-side network gate.
- `ot`: operation tracking for progress rendering.
- `paths`: path types for host, sandbox and daemon filesystems.
- `remote-proto`: protobuf types for the Remote Execution Service.
- `stdlib`: the embedded Minimal standard library.
- `switch`: subnet, MAC, vsock and config helpers for the gvproxy switch.
- `version`: the build-time version of `min`, `mip`, `minimald` and `minvmd`.

## Shared

- `boxtypes`: the types a project file and a box share, such as the box id, the network rules and
  their checks, and the credential and service types.
- `common`: types used across the workspace, such as `SpecHash`.
- `mlog`: the JSON log format that `minimald` and `minvmd` write, and the OpenTelemetry export and spool for `min`,
  `minimald` and `minvmd`.

## Build

- `check`: the `mip check` lints.
- `checkouts`: git checkouts of upstream layers at pinned commits.
- `decode`: evaluates a Nickel layer into packages, profiles and stacks.
- `graph`: the dependency graph and the build planner.
- `lcache`: the local cache of built artifacts, keyed by `SpecHash`.
- `mfile`: finds and reads `minimal.toml`.
- `op`: builds and other operations over the graph and packages.
- `orchestrator`: runs builds behind a pluggable `Backend`.
- `rcache`: fetches and uploads build artifacts from the remote cache.
- `remote-client`: the client for the Remote Execution Service.
- `sandbox`: namespaced process launch on Linux for boxes and builds.

## Session

- `bep`: the Box Egress Proxy and the host's secret items.
- `boxes`: the box record, its store, its wire forms and its client and daemon sides, shared by `min`
  and `minimald`.
- `minimal-client`: the SSH client that `min` uses to reach `minimald`.
- `minimald-rpc`: the wire contract between `min` and `minimald`.
- `vmhost`: a VM's saved state, its locks and its lifecycle states, which `min` and `minvmd` both read.
- `zoneanswerer`: the host's name service for boxes, which `minvmd` and `minzoned` both run.

## Facade

- `mctx`: one API over configuration, decoding, the graph and the cache.

## Product

- `minimal`: the `min` CLI.
- `minimald`: the session daemon.
- `minvmd`: the daemon that boots Linux microVMs with libkrun.
- `minzoned`: the host's name service for boxes.
- `mip`: the package and build CLI.
