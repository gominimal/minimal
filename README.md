<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/public/minimal-mark-light.svg">
    <img src="docs/public/minimal-mark-dark.svg" alt="Minimal logo" width="120">
  </picture>
</p>
<h1 align="center">Minimal</h1>

<!-- vale ai-tells.ShipOveruse = NO -->
<p align="center"><strong>Run your coding agent in a Minimal box. Ship and run software with isolation on your own computer.</strong><br>
<a href="https://minimal.dev/docs">Documentation</a> · <a href="#onboard-a-project">Get started</a> · <a href="docs/architecture.md">Architecture</a> · <a href="https://github.com/gominimal/minimal/discussions">Discussions</a></p>
<!-- vale ai-tells.ShipOveruse = YES -->

<p align="center">
  <a href="https://github.com/gominimal/minimal/actions/workflows/ci.yml"><img src="https://github.com/gominimal/minimal/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="License"></a>
  <a href="https://minimal.dev/docs"><img src="https://img.shields.io/badge/docs-online-blue" alt="Docs"></a>
  <a href="https://discord.com/invite/qgX8sm6X7G"><img src="https://img.shields.io/badge/Discord-join-5865F2?logo=discord&logoColor=white" alt="Discord"></a>
  <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/built_with-Rust-dea584.svg" alt="Built with Rust"></a>
</p>

A box is an isolated environment on your computer that a coding agent works in. Minimal is the runtime that builds and runs boxes. A box holds a copy of your project, the packages that `minimal.toml` lists, and the network access and secrets that you grant. Minimal builds every package in its registry from source. A hash of a package's complete build specification identifies the package.

## Platforms

- macOS on arm64 (Apple Silicon)
- Linux on arm64 and x86_64, with kernel 5.10 or later and unprivileged user namespaces enabled. Ubuntu 24.04 and later restrict them by default. [Linux host setup](docs/reference/linux-host-setup.md) has the fix.

GitHub access and secrets need macOS, or Linux where `/dev/kvm` opens for your user.

## Install

```shell
curl --proto "=https" --tlsv1.2 -fsSL 'https://go.minimal.dev/preview/gh' | sh
```

This installs from the `preview` channel, which has the newest release line. The `stable` channel has the line before it and gets only fixes. To install from `stable`, use `go.minimal.dev/stable/gh` in place of `go.minimal.dev/preview/gh`.

The installer puts `min` on your PATH in new shells and sets up shell completions. This command removes Minimal:

```shell
curl --proto "=https" --tlsv1.2 -fsSL 'https://go.minimal.dev/preview' | sh -s -- --uninstall
```

[Uninstall](docs/guide/install.md#uninstall) lists its flags.

## For coding agents

If you are an agent setting up Minimal for your user, install the Minimal plugin and follow its `minimal-setup` skill:

```shell
claude plugin marketplace add gominimal/minimal-skills
claude plugin install minimal@gominimal
```

Stop and ask your user before pasting any credential into a box.

## Onboard a project

You need a GitHub account and `min` from [Install](#install). The installer puts `min` on your PATH in new shells. When it prints that `min` is not on your PATH in this shell yet, start a new shell or run the `export PATH` command that it prints.

### Start in two commands

```shell
min auth login
min
```

`min auth login` asks you to install the Minimal GitHub App on your account. Run `min` in the directory or version control project that you want a box for. When you have no box yet, `min` starts one for that directory and attaches your terminal to it. The box gets common Linux tools, `git`, `gh` and GitHub access through your sign-in. `min` asks you to approve your GitHub sign-in for this project. Choose `Yes, and remember`. If the directory has files, is not a version control root and has no `minimal.toml`, `min` asks whether to upload them.

When boxes exist, `min` attaches to one of them or lets you pick. If one box belongs to the directory, `min` attaches to it. If no box belongs to the directory and exactly one box exists, `min` attaches to that box. In every other case, `min` shows a picker that lists the boxes and has a row that starts a new box for the directory. Without a terminal, `min` creates nothing and prints a report. `min init` writes a `minimal.toml` that you can commit, so everyone who clones the project starts a box from the same file.

[Secrets and services](docs/how-to/secrets-and-services.md) shows how to store an API key or a token and let a box use it. [Run an agent](docs/how-to/run-an-agent.md) shows how to run Claude Code or another agent in the box.

## Documentation

- The full documentation is at [minimal.dev/docs](https://minimal.dev/docs).
- [Get started](docs/guide/getting-started.md) shows how to start your first box.
- [Install](docs/guide/install.md) has the Linux and macOS steps, and how to upgrade and uninstall.
- The [`min` CLI reference](docs/reference/cli-min.md), the [`minimal.toml` reference](docs/reference/minimal-dot-toml.md) and [Architecture](docs/architecture.md) are in this repository.

## Contributing

[CONTRIBUTING.md](CONTRIBUTING.md) covers the build, the tests, the pull request workflow and the Contributor License Agreement.
Coding agents that work in this repository read [AGENTS.md](AGENTS.md).
Report a security vulnerability as [SECURITY.md](SECURITY.md) describes, not in a public issue.

## License

The [Apache License, Version 2.0](LICENSE) covers Minimal.
