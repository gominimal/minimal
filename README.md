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
- Linux on arm64 and x86_64, with kernel 5.10 or later

GitHub access and secrets need macOS, or Linux where `/dev/kvm` opens for your user.

## Install

```shell
curl --proto "=https" --tlsv1.2 -fsSL https://go.minimal.dev/stable | sh
```

The installer puts `min` on your PATH in new shells and sets up shell completions. To remove Minimal, see [Uninstall](docs/guide/install.md#uninstall).

## For coding agents

If you are an agent setting up Minimal for your user, install the Minimal plugin and follow its `minimal-setup` skill:

```shell
claude plugin marketplace add gominimal/minimal-skills
claude plugin install minimal@gominimal
```

Stop and ask your user before pasting any credential into a box.

## Onboard a project

You need a GitHub account, [Claude Code](https://code.claude.com/docs/en/setup) on your computer and a Claude subscription token. Claude Code prints the token when you run `claude setup-token` on your computer. Paste the token when `min secret set` asks for the value. Run the commands from the root of your repository. The installer puts `min` on your PATH in new shells. When it prints that `min` is not on your PATH in this shell yet, start a new shell or run the `export PATH` command that it prints. After `min init` writes `minimal.toml`, set the two lines shown below before you run `min session start`.

### Start in five commands

```shell
curl --proto "=https" --tlsv1.2 -fsSL https://go.minimal.dev/stable | sh
min auth login
min secret set claude-code-oauth-token
min init
# set the two lines below in minimal.toml, then run:
min session start
```

Set these two lines under `[sessions.default]` in `minimal.toml`:

```toml
packages = ["base", "git", "gh", "claude"]
network = { mode = "own_ip", uses = ["github", "claude-code", "claude-code-oauth-token"] }
```

In `uses`, `github` gives the box GitHub access through your sign-in. `claude-code` opens the hosts that Claude Code needs. `claude-code-oauth-token` delivers the stored Claude token as `CLAUDE_CODE_OAUTH_TOKEN`.

`min auth login` asks you to install the Minimal GitHub App on your account. `min session start` asks you to approve your GitHub sign-in and the Claude token for this project. Choose `Yes, and remember` for each. It then creates the box and attaches your terminal to it. Run `claude` in the box to start Claude Code.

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
