# justfile — repo-wide task runner; the local twin of the frozen CI workflows
# (the CI YAML schedules, the logic lives here and in scripts/).
# OS-specific recipes carry [linux]/[macos] attributes — `just --list` shows
# only this host's. `just --list` renders ONLY the last comment line above a
# recipe, so that line must be a standalone summary (warnings included);
# rationale, CI pointers and caveats go above it, separated by a bare `#`.

scratch      := justfile_directory() / ".scratch"
arch         := arch()
musl-target  := arch + "-unknown-linux-musl"
# Flat libkrun link/runtime prefix for the DYNAMIC upstream package (Linux;
# macOS links the Homebrew install). No longer on the dev stack's path — kept
# for `just libkrun`, which still fetches it.
krun-prefix  := env('HOME') / ".krun"
# Prefix for the STATIC libkrun the dev stack links (Linux). Built from the
# vendored pin, not fetched; `just clean` removes it.
krun-static  := scratch / "libkrun-static" / musl-target
kernel       := scratch / "vmlinuz"
rootfs       := scratch / "rootfs.img"
initramfs    := scratch / "initramfs.cpio"
gvproxy      := scratch / "gvproxy"
# On Linux minvmd builds for the musl target (static libkrun — the linkage
# users receive), so it lands under target/<triple>/ rather than target/debug.
# macOS keeps the native debug dir.
minvmd-dir   := if os() == "linux" { justfile_directory() / "target" / musl-target / "debug" } else { justfile_directory() / "target/debug" }
minvmd-bin   := minvmd-dir / "minvmd"
minimald-bin := justfile_directory() / "target/debug/minimald"
# The CLI crate is `minimal`; its [[bin]] target is `min`.
min-bin      := justfile_directory() / "target/debug/min"
# State dir for the host-native minimald that `just up` runs on Linux.
native-dir   := scratch / "native-state"
# Home of the macOS `just shell`: its XDG dirs and the bin dir that leads PATH.
dev-home     := scratch / "dev-home"

# The workspace doesn't compile natively on macOS (minimald/lcache/mctx are
# Linux-only): scope to the darwin-capable crates there; `just test-cross`
# covers the rest. The Linux lanes run nextest's ci profile; macOS has none.
scope      := if os() == "macos" { "-p minvmd -p boxes -p bep" } else { "--workspace" }
# The strict gate's scope on macOS: the same crates `clippy` and `test` already
# use, because the Linux-only crates do not build there. The script reports any
# changed crate this leaves out, so the scope is never silently narrower.
strict-scope := if os() == "macos" { "-p minvmd -p boxes -p bep" } else { "" }
# Crates carrying a `fuzz/` workspace. `rcache` is Linux-only: it pulls in
# `lcache`, which uses the Linux-only `common::renameat2`.
fuzz-crates := if os() == "macos" { "args common diagnostics graph mfile paths" } else { "args common diagnostics graph mfile paths rcache" }
ci-profile := if os() == "macos" { "" } else { "--profile ci" }
e2e-env    := "E2E_VM=1 E2E_PROJECT_DIR=/tmp" + if os() == "linux" { " E2E_MINIMAL_ARGS='--provider local-minvmd'" } else { "" }

# Shared dev-stack env: target/debug on PATH so autospawn finds sibling
# binaries; MINVMD_* are inert outside the VM recipes. 150s timeouts: the
# generic guest kernel can spend 40-70s probing hardware before pid-1 starts,
# overrunning the 60s READY / 75s autospawn / 30s lifecycle defaults.
#
# minvmd-dir leads: on Linux it holds the musl build, and `min` autospawns
# `minvmd` by bare name. No LD_LIBRARY_PATH — minvmd links libkrun statically
# and dlopens nothing, so there is nothing for the loader to resolve.
export PATH := minvmd-dir + ":" + justfile_directory() / "target/debug:" + env('PATH')
export MINVMD_KERNEL_PATH := kernel
export MINVMD_ROOTFS_PATH := rootfs
export MINVMD_INITRAMFS := initramfs
export MINVMD_READY_TIMEOUT_SECS := env('MINVMD_READY_TIMEOUT_SECS', '150')
export MINIMAL_SPAWN_TIMEOUT_SECS := env('MINIMAL_SPAWN_TIMEOUT_SECS', '150')
export MINVMD_LIFECYCLE_BOOT_TIMEOUT_SECS := env('MINVMD_LIFECYCLE_BOOT_TIMEOUT_SECS', '150')

[private]
default:
    @just --list

# It installs nothing. Each failed check prints the command that fixes it.
#
# Check this host for the tools the recipes need, and print a fix for each gap.
preflight:
    @scripts/preflight.sh

# `cross` runs the host's x86_64 Linux rustup toolchain inside its x86_64
# image, and rustup refuses that toolchain on an arm64 Mac without
# --force-non-host. Checking first turns rustup's install error into the fix.
[macos]
_preflight-cross:
    @scripts/preflight.sh cross

# Linux needs no gate here: `just preflight` warns when cross is missing.
[linux]
_preflight-cross:

# ── build & fetch ────────────────────────────────────────────────────────────
#
# Prereqs — macOS: `brew install slp/krun/libkrun zstd jq`.
# Linux: a KVM host with kvm-group membership, Rust + protoc + jq + cpio + zstd.
# `just preflight` checks them. See crates/minvmd/README.md for the manual bring-up.

# Prebuilt from the public cache via the per-commit package index — nothing is
# built or materialized locally (scripts/fetch-prebuilt.sh; pkgs commit pinned
# in .minimal/minimal.toml).
#
# Fetch the prebuilt guest kernel + generic rootfs (`just clean` forces a refresh).
artifacts:
    @mkdir -p {{scratch}}
    @[ -f {{kernel}} ] || scripts/fetch-prebuilt.sh kernel {{kernel}} {{arch}}
    @[ -f {{rootfs}} ] || scripts/fetch-prebuilt.sh rootfs {{rootfs}} {{arch}}

# Not on the dev stack's path any more — see `libkrun-static`. Kept because
# nightly-tests.yml still builds against the upstream package, and this is how
# you reproduce that locally.
#
# Fetch the prebuilt DYNAMIC libkrun + libkrunfw into the link/runtime prefix.
[linux]
libkrun:
    scripts/fetch-prebuilt.sh krun {{krun-prefix}} {{arch}}

# The linkage Linux users actually receive, and what `minvmd-build` and
# `test-vm` link against. Built from the vendored pin rather than fetched.
# Skips when already built; `just clean` forces a rebuild.
#
# Build the STATIC libkrun (libkrun.a) from the vendored pin.
[linux]
libkrun-static:
    @[ -f {{krun-static}}/libkrun.a ] || scripts/build-libkrun-linux.sh {{krun-static}} {{musl-target}}

# Fetch the pinned gvproxy switch (guest egress + own-IP; missing = switchless boot).
gvproxy:
    @mkdir -p {{scratch}}
    @scripts/fetch-gvproxy.sh {{gvproxy}}

# Run one Go test on the patched gvproxy source (`just gvproxy-test TestUnexposeClosesOnlyItsOwnAcceptedConnections`).
gvproxy-test name:
    scripts/build-gvproxy.sh --test {{quote(name)}}

# Run every Go test the patches in vendor/gvproxy/patches/ add.
gvproxy-test-patches:
    scripts/build-gvproxy.sh --test-patches

# Cross-compile minimald → initramfs /init.
initramfs:
    scripts/build-initramfs.sh {{initramfs}} {{musl-target}}

# Compiles the guest minimald here, then hands the binary to
# scripts/build-initramfs.sh via MINIMALD_BIN (its prebuilt mode), so the script
# packs the cpio without compiling anything itself. That sidesteps the script's
# `cross` fallback, which is what `just initramfs` lands on when it can't prove a
# usable host toolchain — on macOS it can never prove one, because it compares a
# raw `uname -m` ("arm64") against the target triple's arch ("aarch64").
#
# REQUIREMENTS — all must already be on PATH; use `just initramfs` (Docker +
# `cross`) instead when they are not:
#   - a Rust toolchain with the `{{musl-target}}` target installed
#   - cargo-zigbuild and zig, which supply the musl linker for the cross link
#
# Build minimald → initramfs /init using the cross toolchain on PATH (no container).
initramfs-nodocker:
    cargo zigbuild -p minimald --profile initramfs --target {{musl-target}}
    MINIMALD_BIN="{{justfile_directory()}}/target/{{musl-target}}/initramfs/minimald" \
      scripts/build-initramfs.sh {{initramfs}} {{musl-target}}

# The ad-hoc (-s -) hypervisor-entitlement codesign must be the LAST touch:
# any later cargo call that relinks minvmd drops it (EINVAL from krun_start_enter).
#
# bep, the Box Egress Proxy, is built in its own cargo call beside minvmd:
# minvmd starts it from its own directory (MINVMD_BEP_BIN overrides). It is
# signed because the macOS Keychain admits its keys only to the signed
# program that made them. An ad-hoc signature changes with each rebuild, so
# set BEP_CODESIGN_IDENTITY to a stable identity to keep the keys usable.
#
# Build minvmd and bep (debug); codesign is the last touch.
[macos]
minvmd-build: bep-build
    cargo build -p minvmd --bin minvmd --locked
    codesign --entitlements crates/minvmd/minvmd.entitlements --force -s - {{minvmd-bin}}

# Build bep (debug) and sign it, ad hoc unless BEP_CODESIGN_IDENTITY is set.
[macos]
bep-build:
    cargo build -p bep --bin bep --locked
    codesign --force -s "${BEP_CODESIGN_IDENTITY:--}" {{minvmd-dir}}/bep

# The recovery when bep refuses to start or prompts for the Keychain: after
# a rebuild changes an ad-hoc-signed bep, the Keychain refuses or prompts it
# for the keys and secrets the old binary made, or a start killed mid-way
# left a role without a key. It builds bep first, so the keys belong to the
# binary minvmd starts. With no ROLES it replaces all three (sealing, root,
# signing). Then it asks again for each secret the new bep cannot read;
# `min secret set` with no rule flag keeps the secret's rule. `restart`
# reaps this checkout's VMs, which ends running boxes, and runs `just up`,
# or `just up-nodocker` when `nodocker` is given or no Docker daemon answers
# `docker info`. A full `up` rebuilds the guest minimald too, so a `min`
# rebuilt here at a newer commit does not refuse the old daemon.
# Values sealed to the old keys stop working, so boxes created before must
# be re-created.
#
# Replace the Box Egress Proxy's keys, store unreadable secrets again (`restart` also restarts the stack).
[macos]
bep-replace-keys *args: bep-build minimal-cli
    #!/usr/bin/env sh
    set -e
    roles=""
    restart=""
    up=""
    for arg in {{args}}; do
      case "$arg" in
        restart) restart=1 ;;
        nodocker) up=up-nodocker ;;
        sealing|root|signing) roles="$roles $arg" ;;
        *) echo "Unknown argument $arg. Give sealing, root, signing, restart or nodocker." >&2; exit 2 ;;
      esac
    done
    bep="{{minvmd-dir}}/bep"
    if [ -n "${MINVMD_BEP_BIN:-}" ] && [ "$MINVMD_BEP_BIN" != "$bep" ]; then
      echo "MINVMD_BEP_BIN is set to $MINVMD_BEP_BIN, so minvmd would start that proxy, not $bep. Unset MINVMD_BEP_BIN and run this again." >&2
      exit 2
    fi
    export MINVMD_BEP_BIN="$bep"
    for role in ${roles:-sealing root signing}; do
      "$bep" --replace-key "$role"
    done
    secrets=$("{{min-bin}}" secret list)
    unreadable=$(printf '%s\n' "$secrets" | awk '/^[^ ]/ { id = $1 } /proxy reads it freely: no/ { print id }')
    for id in $unreadable; do
      echo "The proxy cannot read the secret $id. Enter its value to store it again."
      "{{min-bin}}" secret set "$id"
    done
    sealed=""
    if boxes=$("{{min-bin}}" ls --json); then
      sealed=$(printf '%s\n' "$boxes" | jq -r '.[]? | select(.id != null) | select(.state == "pending" or .state == "materializing" or .state == "running" or .state == "stopped" or .state == "exited") | "\(.name // .id) (\(.id))"')
    else
      echo "Could not list the boxes, so this did not check which boxes hold values sealed to the old keys. Run \`min ls\`, then re-create each box created before this run." >&2
    fi
    if [ -n "$sealed" ]; then
      echo "These boxes, running or stopped, hold values sealed to the old keys. Re-create each one:"
      echo "$sealed" | sed 's/^/  /'
    fi
    if [ -z "$up" ]; then
      if docker info >/dev/null 2>&1; then up=up; else up=up-nodocker; fi
    fi
    if [ -n "$restart" ]; then
      "{{just_executable()}}" reap
      "{{just_executable()}}" "$up"
    else
      echo "Run \`just reap\` then \`just $up\`, so minvmd starts the proxy with the new keys."
    fi

# The same target and linkage the release ships, so the dev stack exercises
# what users run. MINVMD_REQUIRE_LIBKRUN makes a missing libkrun.a an error
# rather than a silent runtime-bailing stub.
#
# bep, the Box Egress Proxy, is built for the same musl target in its own
# cargo call, so it lands in minvmd-dir beside minvmd. minvmd starts it from
# its own directory, and the e2e's rt_bep_bin finds it there, so neither
# needs MINVMD_BEP_BIN. A separate call keeps minvmd's libkrun feature out
# of bep (cargo unifies features across the packages one build selects).
#
# Build minvmd and bep (debug, static musl; minvmd against the vendored libkrun.a).
[linux]
minvmd-build: libkrun-static
    cargo build -p bep --bin bep --locked --target {{musl-target}}
    MINVMD_REQUIRE_LIBKRUN=static LIBKRUN_PREFIX="{{krun-static}}" \
      cargo build -p minvmd --bin minvmd --locked --target {{musl-target}}

# Its own cargo invocation, never beside `-p minvmd`: cargo unifies features
# across the packages one build selects, and minvmd's default `libkrun`
# feature would stamp libkrun's load command into this root-run program.
#
# Build minzoned, the box-name service program, without libkrun.
zoned-build:
    cargo build -p minzoned --locked

# The root-installed answerer copy must resolve no library from a
# user-writable dir (a dylib reached through an rpath there is a root
# escalation): otool -L on macOS, ldd on Linux, system paths only.
#
# Check that minzoned links only system libraries.
zoned-link-check: zoned-build
    scripts/check-zoned-links.sh target/debug/minzoned

# The word patch no longer names a box's attachments; the script lists each line that says it.
#
# Check that no box code or user doc calls an attachment a patch.
attachment-names-check:
    scripts/check-attachment-names.sh

# The .icns is committed (packaging/macos/AppIcon.icns); this re-renders it
# from packaging/macos/app-icon.svg after a change to the source. Needs
# rsvg-convert (`brew install librsvg`) and iconutil.
#
# Render the macOS app icon from its SVG source.
[macos]
app-icon:
    scripts/build-app-icon.sh

# The bundle is unsigned: only the release workflow signs it. It lands under
# target/app-bundle, not beside `min`, so a debug `min` keeps installing the
# bare program until the bundle is copied beside it on purpose
# (`cp -R target/app-bundle/Minimal.app target/debug/`).
#
# Assemble the unsigned macOS app bundle minzoned ships in.
[macos]
app-bundle: zoned-build
    scripts/build-app-bundle.sh assemble target/debug/minzoned target/app-bundle/Minimal.app

# Build the `min` CLI.
minimal-cli:
    cargo build -p minimal --locked

# Build a host-native (glibc) minimald (for `just up`).
[linux]
minimald-build:
    cargo build -p minimald --locked

# `bep` links a D-Bus client for Secret Service behind its `secret-service`
# feature. `min` and the `bep` binary need it. A daemon that depends on `bep`
# with the feature on carries the client into the guest. Cargo resolves the
# Linux graph on any host, so this runs on macOS too.
#
# This reads each package's own dependency tree (`cargo tree -p <package>`).
# That is the graph of a build of that one package, which is how the shipped
# daemons are built: `scripts/dist-build.sh` and the initramfs build run one
# `cargo build -p` for each package. It proves nothing about a build of
# several packages in one cargo call. Cargo unifies features there, so a
# `minimald` from `just min` or from a workspace build links the client.
# CI: no workflow runs it. `just ci` runs it, on Linux and on macOS.
#
# Prove that `min` and `bep` link the Secret Service client and a daemon built on its own does not.
secret-service-links:
    #!/usr/bin/env bash
    set -euo pipefail
    links() {
        local tree
        # A `cargo tree` that fails says nothing about what the package links.
        tree="$(cargo tree --locked --target {{musl-target}} -e normal --prefix none -p "$1")" || {
            echo "cargo tree failed for $1, so its dependencies are not known"
            exit 2
        }
        grep -q '^secret-service v' <<<"$tree"
    }
    for package in minimald minvmd; do
        if links "$package"; then
            echo "$package links secret-service: set default-features = false on its bep dependency"
            exit 1
        fi
    done
    for package in minimal bep; do
        if ! links "$package"; then
            echo "$package does not link secret-service, and it reads Secret Service on Linux"
            exit 1
        fi
    done
    echo "secret-service: linked by minimal and bep, not by minimald or minvmd"

# THE single build entrypoint for a shippable build: the four release binaries
# for a target triple, built exactly the way release.yml's build jobs build
# them (they call this same script), plus completions from the built `min`.
# Per-package invocations (fat-LTO links serialize), FEATURES for the guest
# minimald, and the fail-loud static-libkrun requirement for minvmd live in
# scripts/dist-build.sh — read its header for the LIBKRUN_PREFIX /
# COMPLETIONS_DIR / FEATURES env knobs.
#
# Linux-only: the shippable Linux build is musl-static, and running it from a
# macOS host would skip minvmd's mandatory codesign and build minimald against
# glibc — the [linux] attribute keeps the mistake unoffered (`just test-cross`
# covers the Linux-only crates from macOS).
[linux]
dist-build target:
    scripts/dist-build.sh {{quote(target)}}

# Restage an already-shipped release under its semver so `install.sh --version`
# can find it (the one-time fix for releases staged before the semver-row
# convention, e.g. `just backfill-version-row abc12345 0.5.3`).
[linux]
backfill-version-row sha version:
    scripts/backfill-version-row.sh --sha {{quote(sha)}} --version {{quote(version)}}

# ── run & inspect ────────────────────────────────────────────────────────────

# Run the dev-built `min` CLI, args forwarded (e.g. `just min loadout list`).
min *args:
    @cargo build {{ if os() == "macos" { "-p minimal" } else { "-p minimal -p minimald" } }} --locked
    @"{{min-bin}}" {{args}}

# Print `export` lines for running the stack by hand: eval "$(just env)".
env:
    @printf 'export %s="%s"\n' \
      PATH "$PATH" \
      MINVMD_KERNEL_PATH "$MINVMD_KERNEL_PATH" MINVMD_ROOTFS_PATH "$MINVMD_ROOTFS_PATH" \
      MINVMD_INITRAMFS "$MINVMD_INITRAMFS" \
      MINVMD_GVPROXY_BIN "{{gvproxy}}" \
      MINVMD_READY_TIMEOUT_SECS "$MINVMD_READY_TIMEOUT_SECS" \
      MINIMAL_SPAWN_TIMEOUT_SECS "$MINIMAL_SPAWN_TIMEOUT_SECS"

# On macOS the shell behaves as if this checkout's debug build were the
# installed Minimal, and reads nothing of the installed one:
#
# - .scratch/dev-home/bin leads PATH. It holds a wrapper for every program
#   name the installer puts in ~/.local/bin: min, git-remote-min (the same
#   binary under another name), minvmd and bep, plus a link for gvproxy-min.
#   MINVMD_BEP_BIN and MINVMD_GVPROXY_BIN name the dev bep and gvproxy outright.
# - Each wrapper sets XDG_STATE_HOME, XDG_CONFIG_HOME and XDG_DATA_HOME before
#   it runs the dev build, so `min` dials its own minvmd socket and reads its
#   own config.toml, loadouts and install records. Only Minimal's programs see
#   them: the shell keeps its own, so fish, git and the rest keep their config
#   and history. (On macOS the cache dir is ~/Library/Caches/minimal whatever
#   XDG says; only `min dirs` prints it.)
# - The programs `min` starts on the host (git, ssh, an editor) do see the
#   dev XDG dirs, so those dirs link to every entry of the real ones except
#   minimal's own: git still finds ~/.config/git.
# - The state dir is ~/.local/state/mdev-<hash of this checkout's path>, not
#   under .scratch: minvmd's sockets live in it, and macOS limits a unix
#   socket path to 103 bytes. MINIMAL_DEV_STATE_HOME overrides it, and
#   .scratch/dev-home/xdg/state links to it.
# - Shell startup files can move ~/.local/bin back in front of the PATH they
#   inherit (fish's fish_user_paths does), so the dev dir is put back in front
#   after them: fish through -C, zsh through a ZDOTDIR that sources the user's
#   own files first, bash through --rcfile.
#
# The login keychain is shared: `min secret` reads and writes the same
# dev.minimal.secret items as the installed `min`. The macOS name-resolver
# services that `min` installs are one per machine; don't install them here.
#
# The initramfs is rebuilt each time, as `just up` does: through `cross` when
# Docker answers, else through zig (`initramfs-nodocker`). A VM already
# running keeps the guest it booted: `minvmd stop` in the shell, then any
# `min` command boots the new one. Don't use `just stop`, `just down` or
# `just status` here: they run minvmd without the wrapper's XDG dirs, so they
# reach the installed VM.
#
# Subshell where this checkout's build stands in for the installed Minimal (exit to leave).
[macos]
shell: artifacts gvproxy minvmd-build minimal-cli
    #!/usr/bin/env sh
    set -eu
    # The guest minimald must come from this build too, or `min` refuses it.
    if docker info >/dev/null 2>&1; then
      "{{just_executable()}}" initramfs
    else
      "{{just_executable()}}" initramfs-nodocker
    fi
    home="{{dev-home}}"
    hash=$(printf '%s' "{{justfile_directory()}}" | shasum | cut -c1-8)
    state="${MINIMAL_DEV_STATE_HOME:-$HOME/.local/state/mdev-$hash}"
    sock="$state/minimal/providers/local-minvmd0/guest-telemetry.sock"
    if [ "${#sock}" -gt 103 ]; then
      echo "The dev state dir $state is too long: minvmd's socket paths in it would pass the 103-byte limit macOS sets. Set MINIMAL_DEV_STATE_HOME to a shorter dir, then run \`just shell\` again." >&2
      exit 1
    fi
    config="$home/xdg/config"
    data="$home/xdg/data"
    mkdir -p "$home/bin" "$home/libexec" "$home/zsh" "$state" "$config" "$data"
    ln -sfn "$state" "$home/xdg/state"
    # Link every entry of a real XDG dir into its dev twin, except Minimal's own.
    mirror() {
      for entry in "$1"/* "$1"/.[!.]*; do
        [ -e "$entry" ] || [ -L "$entry" ] || continue
        name=$(basename "$entry")
        case "$name" in minimal|mdev-*) continue ;; esac
        ln -sfn "$entry" "$2/$name"
      done
    }
    mirror "${XDG_STATE_HOME:-$HOME/.local/state}" "$state"
    mirror "${XDG_CONFIG_HOME:-$HOME/.config}" "$config"
    mirror "${XDG_DATA_HOME:-$HOME/.local/share}" "$data"
    # git runs a helper by its name, and `min` acts as one when called by it.
    ln -sf "{{min-bin}}" "$home/libexec/git-remote-min"
    wrap() {
      printf '%s\n' '#!/bin/sh' \
        "export XDG_STATE_HOME=\"$state\" XDG_CONFIG_HOME=\"$config\" XDG_DATA_HOME=\"$data\"" \
        "exec \"$2\" \"\$@\"" > "$home/bin/$1"
      chmod +x "$home/bin/$1"
    }
    wrap min "{{min-bin}}"
    wrap git-remote-min "$home/libexec/git-remote-min"
    wrap minvmd "{{minvmd-bin}}"
    wrap bep "{{minvmd-dir}}/bep"
    ln -sf "{{gvproxy}}" "$home/bin/gvproxy-min"
    export MINVMD_BEP_BIN="{{minvmd-dir}}/bep" MINVMD_GVPROXY_BIN="{{gvproxy}}"
    dev_path="$home/bin"
    export MINIMAL_DEV_PATH="$dev_path" PATH="$dev_path:$PATH"
    echo "minimal dev shell: this checkout's min, minvmd and bep, state in $state (exit to leave)"
    sh="${SHELL:-sh}"
    case "$(basename "$sh")" in
      fish)
        exec "$sh" -C 'set -gx PATH (string split : $MINIMAL_DEV_PATH) $PATH' ;;
      zsh)
        orig="${ZDOTDIR:-$HOME}"
        printf '%s\n' \
          "[ -f \"$orig/.zshenv\" ] && . \"$orig/.zshenv\"" \
          > "$home/zsh/.zshenv"
        printf '%s\n' \
          "[ -f \"$orig/.zprofile\" ] && . \"$orig/.zprofile\"" \
          > "$home/zsh/.zprofile"
        printf '%s\n' \
          "[ -f \"$orig/.zshrc\" ] && . \"$orig/.zshrc\"" \
          'export PATH="$MINIMAL_DEV_PATH:$PATH"' \
          "ZDOTDIR=\"$orig\"" \
          > "$home/zsh/.zshrc"
        ZDOTDIR="$home/zsh" exec "$sh" ;;
      bash)
        printf '%s\n' \
          '[ -f "$HOME/.bashrc" ] && . "$HOME/.bashrc"' \
          'export PATH="$MINIMAL_DEV_PATH:$PATH"' \
          > "$home/bashrc"
        exec "$sh" --rcfile "$home/bashrc" ;;
      *)
        exec "$sh" ;;
    esac

# Subshell with the dev env loaded (exit to leave).
[linux]
shell:
    @echo "minimal dev shell: target/debug on PATH, MINVMD_* set (exit to leave)"
    @MINVMD_GVPROXY_BIN="{{gvproxy}}" "${SHELL:-sh}"

# Report the supervised minvmd lifecycle state.
status:
    @"{{minvmd-bin}}" status

# Stop the supervised minvmd (SIGTERM → SIGKILL).
stop:
    @"{{minvmd-bin}}" stop

# The built libkrun.a goes too: it is keyed to the vendored pin, so a stale one
# would silently outlive a pin bump.
#
# Remove the bring-up artifacts this justfile manages (never all of .scratch).
clean:
    rm -f {{kernel}} {{rootfs}} {{initramfs}} {{gvproxy}}
    rm -rf {{scratch}}/libkrun-static

# Kill THIS checkout's stranded VM processes (they wedge the next VM's vsock bridge).
reap:
    scripts/reap-vms.sh

# Run before landing a guest-kernel bump (the `virtio-linux` version in pkgs, or
# the `locked_commit` that pulls it in): stable-tree commits touching vsock,
# virtio and the guest console — the surface the guest control plane rides on.
# `just kernel-review --pkgs ~/code/pkgs` reads both versions from a checkout.
# Review a guest-kernel bump (`just kernel-review 6.12.43 6.12.94`). Needs `gh`.
kernel-review *args:
    scripts/kernel-bump-review.sh {{args}}

# Not a CI gate: the report queries GitHub, kernel.org and Alpine. Lag never
# fails; the checks do: duplicated pins that disagree, a pin that no longer
# resolves to exactly one value, and a vendor lock file missing from the
# inventory (`--check`, or `--check --offline` for the local-only subset,
# which `just test-shell` runs against this tree). The pin inventory is the
# PINS table in scripts/deps-freshness.sh. Needs `gh` and `jq`.
# Report non-Rust dependency pins against upstream (`just deps-freshness [--check]`).
deps-freshness *args:
    scripts/deps-freshness.sh {{args}}

# ── CI-parity gates ──────────────────────────────────────────────────────────

# Fail fast with an install hint when a required tool is missing.
_need tool hint:
    @command -v {{tool}} >/dev/null 2>&1 || { echo "'{{tool}}' not found — install with: {{hint}}" >&2; exit 1; }

_nextest: (_need "cargo-nextest" "cargo install cargo-nextest --locked")

# Apply rustfmt across the workspace (the fixer for a red `just fmt-check`).
fmt:
    cargo fmt --all

# Clippy's `--fix` can shuffle whitespace during its rewrites, so the trailing
# `cargo fmt` normalizes whatever landed. `--allow-dirty` skips the
# clean-worktree check — the usual case here is running mid-edit with
# staged/unstaged work.
#
# The strict clippy gate is not part of this loop. It ran here once, and
# three agent rounds on the NET walk then rewrote lines their task never
# named to clear it, two in conflict rounds whose only directive was the
# merge (#1737, #1730, #1727): everything else this recipe prints is
# something to fix, so a strict hit printed beside it reads the same way,
# whatever a doc says. There is no autofix for that set either — `clippy
# --fix` cannot be scoped to changed lines and would sweep legacy sites — so
# the gate lives in `just clippy-strict` and `just ci`, which is the round
# that owns the judgement.
#
# Autofix pass: fmt, clippy --fix, fmt again (runnable mid-edit).
fix:
    cargo fmt --all
    cargo clippy {{scope}} --all-targets --fix --allow-dirty -- -D warnings
    cargo fmt --all

# CI: ci.yml `fmt`.
#
# Check rustfmt across the workspace without writing (`just fmt` is the fixer).
fmt-check:
    cargo fmt --all -- --check

# CI: ci.yml `clippy` / the ci-macos.yml `unit` scope.
#
# Clippy over all targets at this host's scope, warnings denied.
clippy:
    cargo clippy {{scope}} --all-targets --locked -- -D warnings

# CI: none — this is a local gate (scripts/clippy-strict.sh).
#
# The lints below are the ones the tree is not yet clean for: CI's clippy job
# runs `-D warnings`, so they live here rather than in Cargo.toml and only the
# lines you changed are reported. Run it once your change is ready, fix what it
# reports on the lines your change introduced, and promote each lint into
# [workspace.lints.clippy] as its count reaches zero.
#
# This recipe and `just ci` are the only callers; `just fix` does not run it. A
# hit on a line the round's directive did not name is a note, not a licence to
# edit it.
#
# Strict Clippy on the lines this branch changed, scoped to the crates you touched.
clippy-strict BASE="":
    scripts/clippy-strict.sh "{{BASE}}" {{strict-scope}}

# Architectural-health measurement (metrics/README.md). The snapshot
# lands in .scratch/metrics/<mode>/; `full` compiles (clippy, coverage, module
# graphs), `static` does not. On macOS the compiling collectors take the darwin
# crate pair and the snapshot is marked darwin. Exit 2 is a failed gate, 3 an
# incomplete snapshot; neither reads as clean.
# CI: metrics.yml, dispatched alone or called by nightly-tests.yml.
#
# Install the metrics tools at their pinned versions (scripts/metrics/install-tools.sh).
metrics-tools:
    scripts/metrics/install-tools.sh

# Write a quality snapshot (`just metrics` full, `just metrics static` without compiling).
metrics MODE="full" *args:
    scripts/metrics/run.sh {{MODE}} {{strict-scope}} {{args}}

# Clippy over the crates the branch touched (scoped like `just clippy-strict`),
# the static collectors, then the report in .scratch/metrics/diff/ against the
# newest snapshot of the base ref. `just metrics-diff "" --coverage` adds
# llvm-cov over the same crates. The no-compiler form is the `quality-gate` task
# in .minimal/minimal.toml (`scripts/metrics/run.sh gate`). Exit 2 is a failing
# verdict, 3 an incomplete snapshot; neither reads as clean.
#
# Grade this branch's change against its base ref; BASE defaults to the merge-base with origin/main.
metrics-diff BASE="" *args:
    scripts/metrics/run.sh diff "{{BASE}}" {{strict-scope}} {{args}}

# Seconds, no compile: the table in metrics/layers.toml against cargo metadata.
# Part of `just ci`. Exit 2 names the forbidden edge or the unassigned crate.
#
# Check crate dependency directions against metrics/layers.toml.
metrics-layers:
    python3 scripts/metrics/layers.py --rules metrics/layers.toml

# Seconds, no compile: the daemon's networking against the box parts in metrics/parts.toml.
# Exit non-zero names the networking part, the box part and each import between them.
#
# Check that the daemon's networking imports no code that runs boxes.
metrics-networking:
    bash scripts/metrics_test.sh this_tree_keeps_networking_alone

# HISTORY is a checkout of the `metrics-data` branch: one <date>-<sha7>.json per
# nightly snapshot. The nightly job fetches origin/metrics-data into
# .scratch/metrics/history (a later change adds that script); point HISTORY at
# any other checkout. The page is one self-contained index.html, inline SVG,
# no script, nothing fetched; every chart has a table of its values below it.
#
# Render the quality dashboard from a snapshot history into .scratch/metrics/dashboard/.
metrics-dashboard HISTORY=".scratch/metrics/history":
    python3 scripts/metrics/dashboard.py {{HISTORY}} .scratch/metrics/dashboard

# Keeps every snapshot of the last ninety days and the earliest of each month
# beyond that, decided from the file names alone. `--dry-run` lists
# without deleting; `--today YYYY-MM-DD` sets the reference date (default: the
# newest snapshot's).
#
# Prune a snapshot history to daily for ninety days, then monthly.
metrics-prune HISTORY=".scratch/metrics/history" *args:
    python3 scripts/metrics/prune.py {{HISTORY}} {{args}}
# cargo-mutants over the lines this branch changed since BASE (default
# origin/main), nextest as the runner; the snapshot lands in
# .scratch/metrics/mutants/. Linux only: cargo-mutants runs the baseline
# suite first, and it is green only here. A brand-new, untracked file is
# outside the diff and listed as such. Minutes for a small change.
#
# Mutation-test this branch's changed lines (metrics/README.md, "Test quality").
[linux]
metrics-mutants BASE="":
    scripts/metrics/run.sh mutants "{{BASE}}"

# A local advisories failure may just mean newer RUSTSEC data than CI's last run.
# CI: ci.yml `cargo-deny` (advisories/bans/licenses/sources).
#
# cargo-deny's all-features check: advisories, bans, licenses, sources.
deny: (_need "cargo-deny" "cargo install cargo-deny --locked")
    cargo deny --all-features check

# The declared MSRV floor (`package.rust-version` in the root Cargo.toml, inherited
# by every crate) still type-checks. cargo-hack drives the check against the
# declared version; the toolchain the check runs under is fetched by rustup.
# CI: nightly-tests.yml `msrv` (blocking).
#
# The declared MSRV floor still type-checks (cargo-hack).
msrv: (_need "cargo-hack" "cargo install cargo-hack --locked")
    cargo hack check --rust-version --workspace --all-targets --locked

# miri on `switch`, which holds the vsock, subnet and MAC helpers. It has zero dependencies and pure
# integer/IP tests, so it compiles and
# interprets under miri in seconds. Needs the nightly toolchain + miri component:
#   rustup toolchain install nightly && rustup +nightly component add miri
# CI: nightly-tests.yml `miri` (non-blocking). Widen the set as more crates prove clean.
#
# miri over `switch`'s vsock/subnet/MAC primitives (needs nightly + the miri component).
miri:
    cargo +nightly miri test -p switch

# Kani bounded-verification harnesses over the pure security cores: the
# crates scripts/kani-harnesses.txt names (boxes, rcache, mlog, minvmd, bep,
# boxplan, boxplan-model). See scripts/kani.sh for install + the 0.68.0 pin
# rationale. #1109.
kani: (_need "cargo-kani" "cargo install --locked kani-verifier --version 0.68.0 && cargo kani setup")
    ./scripts/kani.sh

# The network kernel's default Kani set (about 12 minutes at four jobs). One
# of its three heavy harnesses: `./scripts/kani.sh netcore-heavy <harness>`.
kani-netcore: (_need "cargo-kani" "cargo install --locked kani-verifier --version 0.68.0 && cargo kani setup")
    ./scripts/kani.sh netcore

# Verus proofs of the crates scripts/verus.sh lists, with their statement
# locks, controls and the locks' self-test. Needs the pinned Verus on PATH:
# .github/workflows/ci-verus.yml shows the install (one release archive).
verus: (_need "verus" "see the install step in .github/workflows/ci-verus.yml")
    ./scripts/verus.sh

# Each `fuzz/` dir is its OWN workspace (so the nightly/sanitizer build can't
# perturb the main one), which means no workspace-wide build ever compiles
# them — they bitrot silently as the crates they target evolve. Plain `cargo
# check` on stable is enough to catch it: no nightly, no sanitizer.
#
# Type-check every cargo-fuzz target (bitrot guard). See docs/fuzzing.md.
fuzz-check:
    #!/usr/bin/env sh
    set -eu
    for c in {{fuzz-crates}}; do
        echo "== crates/$c/fuzz =="
        # No --locked: fuzz Cargo.lock files are gitignored (see fuzz/.gitignore).
        cargo check --manifest-path "crates/$c/fuzz/Cargo.toml" --all-targets
    done

# Needs nightly (libFuzzer + sanitizers). The RSS cap is load-bearing: these
# decoders can allocate from an untrusted length field, and the cap turns an
# unbounded-allocation bug into a catchable crash rather than an ambient OOM.
# Seed the corpus first for the structured targets (docs/fuzzing.md).
#
# Run one fuzz target: `just fuzz graph graph_from_bytes -max_total_time=60`.
fuzz crate target *args: (_need "cargo-fuzz" "cargo install cargo-fuzz --locked")
    #!/usr/bin/env sh
    set -eu
    cd crates/{{crate}}
    # libFuzzer never loads a dictionary on its own — it has to be passed. Any
    # target with a `fuzz/<target>.dict` gets it automatically; a dict only
    # biases mutation, so a target without one is not an error.
    dict=""
    [ -f "fuzz/{{target}}.dict" ] && dict="-dict=fuzz/{{target}}.dict"
    cargo +nightly fuzz run {{target}} -- -rss_limit_mb=2048 $dict {{args}}

# Extra arguments go to nextest positionally, so a filterset like
# `-E 'not binary(/_integration$/)'` stays one word (the macOS lane's unit step).
#
# Unit + in-process integration tests. CI: every lane's core-tests suite.
#
# Runs 2x the online CPUs as test threads, because many of the slowest tests
# sleep on a deadline rather than use a CPU, and each holds a slot while it
# waits. Set NEXTEST_TEST_THREADS to override; an explicit `--test-threads`
# argument wins over both.
[positional-arguments]
test *args: _nextest
    NEXTEST_TEST_THREADS="${NEXTEST_TEST_THREADS:-$(( $(getconf _NPROCESSORS_ONLN) * 2 ))}" \
        cargo nextest run {{scope}} {{ci-profile}} --locked --no-tests=fail "$@"

# The tight loop while writing one test. Output is shown, so a test that prints
# a measurement is readable without remembering `--no-capture`, and
# `--no-tests=fail` makes a filter that matches nothing say so rather than pass
# silently. The filter is nextest's own substring match and every argument is
# passed positionally, so no character in it needs escaping and a quoted
# argument stays one word.
#
# Run the tests whose name contains a substring (`just test-one own_ip [-p minimald]`).
#
# With no `-p`, only the packages that define a matching test are built
# (scripts/test-packages.sh), because a spec's `verify:` line names a test and no
# crate, and the whole workspace's test binaries are more than a cold build can
# hold on a 19G disk. A filter that no package defines runs against the
# recipe's usual scope.
[positional-arguments]
test-one filter *args: _nextest
    #!/usr/bin/env bash
    set -euo pipefail
    packages=""
    if [ "$#" -eq 1 ]; then
        packages="$(scripts/test-packages.sh "$1")"
        [ -n "$packages" ] || packages="{{ scope }}"
    fi
    # shellcheck disable=SC2086 # the packages are `-p name` words
    exec cargo nextest run $packages --locked --no-tests=fail --no-capture "$@"

# Doctests — nextest can't run them, so they are their own surface.
doctest:
    cargo test {{scope}} --doc --locked

# CI: the macOS unit job stages this archive for the mini's hypervisor tier, so
# the archived package set is whatever `scope` names, never a second list.
#
# Archive this host's test binaries for replay elsewhere (`just test-archive out.tar.zst`).
[positional-arguments]
test-archive file: _nextest
    cargo nextest archive {{scope}} --locked --archive-file "$1"

# Regenerate the `dash` insta snapshots after an intentional render change;
# `just test` fails until these are updated. Review the diff, then `just test` to verify.
test-snap-update:
    INSTA_UPDATE=always cargo test -p minimal --test dash_snapshots --locked

# The old `cargo test -- --include-ignored` pre-PR surface; the env-gated
# VM/netns harnesses self-skip here (`just test-vm` runs those for real).
#
# The #[ignore] tests GitHub runners can't run — NO CI lane covers these.
[linux]
test-ignored: _nextest
    cargo nextest run --workspace --locked --profile ci --run-ignored ignored-only --no-tests=fail

# The Box Egress Proxy's TPM key-store proofs, against the TPM in BEP_TPM_TCTI
# or a swtpm the script starts (needs swtpm and tpm2-tools). CI: ci-linux-native.
[linux]
test-tpm: _nextest
    scripts/bep-tpm-integration.sh

# CI: ci-linux-native, through scripts/bep-tpm-integration.sh (`just test-tpm`),
# which runs the same proofs among its own.
#
# The encrypted file store's TPM proofs, each against a swtpm of its own (needs swtpm).
[linux]
test-tpm-seal: _nextest
    scripts/bep-tpm-seal.sh

# COST: the first run compiles the workspace under emulation and can take an
# hour+; later runs are incremental. HOME=/tmp: the container has no HOME.
#
# clippy + tests for the Linux-only crates from a Mac (musl in Docker; not minvmd).
[macos]
test-cross: _preflight-cross
    DOCKER_DEFAULT_PLATFORM="${DOCKER_DEFAULT_PLATFORM:-linux/amd64}" cross clippy --workspace --exclude minvmd --all-targets --target {{musl-target}} --locked -- -D warnings
    DOCKER_DEFAULT_PLATFORM="${DOCKER_DEFAULT_PLATFORM:-linux/amd64}" CROSS_CONTAINER_OPTS="--env HOME=/tmp" cross test --workspace --exclude minvmd --target {{musl-target}} --locked

# commitlint is not replicated by `just ci`; `just hooks` installs its local
# twin as the commit-msg hook (scripts/git-hooks/commit-msg) for this clone,
# every worktree included, so an over-long line is refused before the commit
# exists instead of after the push.
#
# Point this clone's git hooks at scripts/git-hooks (commit-msg = commitlint's local twin).
hooks:
    #!/usr/bin/env sh
    set -eu
    # Repointing core.hooksPath silently disables every hook in the old
    # directory, so refuse while that directory holds live (non-.sample) hooks.
    old=$(git config --get core.hooksPath || git rev-parse --git-path hooks)
    if [ "$old" != scripts/git-hooks ] && [ -d "$old" ]; then
        live=$(find "$old" -maxdepth 1 -type f ! -name '*.sample' | sort)
        if [ -n "$live" ]; then
            echo "hooks: $old holds hooks that core.hooksPath = scripts/git-hooks would stop running:" >&2
            echo "$live" | sed 's/^/  /' >&2
            echo "hooks: remove them, or chain scripts/git-hooks/commit-msg from $old/commit-msg instead" >&2
            exit 1
        fi
    fi
    git config core.hooksPath scripts/git-hooks
    echo "hooks: core.hooksPath = scripts/git-hooks (commit-msg checks the message before each commit)"

# Not replicated: commitlint, the dogfood jobs, the installer lane (`just test-installer`).
#
# The local PR gate set, cheapest first.
[linux]
ci: fmt-check check-version clippy clippy-strict deny metrics-layers test doctest test-ignored zoned-link-check secret-service-links attachment-names-check
    @echo "ci: local PR gates green"

# The local PR gate set, cheapest first (`just test-cross` covers the Linux-only crates).
[macos]
ci: fmt-check check-version clippy clippy-strict deny metrics-layers test doctest zoned-link-check secret-service-links attachment-names-check
    @echo "ci: local PR gates green"

# Run the curl|sh installer's tests under every POSIX sh. CI: ci-shell-installer.yml.
# `case` runs one named scenario group (see the dispatch at the bottom of
# scripts/install_test.sh); empty runs them all.
test-installer case="":
    #!/usr/bin/env bash
    set -euo pipefail
    if command -v shellcheck >/dev/null 2>&1; then
        echo "== shellcheck --shell=sh =="
        shellcheck --shell=sh scripts/install.sh scripts/install_test.sh
    else
        echo "== shellcheck not found, skipping static check =="
    fi
    for sh in sh dash; do
        command -v "$sh" >/dev/null 2>&1 || { echo "== $sh not found, skipping =="; continue; }
        echo "== running install_test.sh under $sh${case:+ (case: $case)} =="
        SH="$sh" "$sh" scripts/install_test.sh {{case}}
    done

# The reviewed harness the frozen ci-shell-installer.yml can't widen to; CI runs
# the same check through crates/common/tests/shell_lint.rs (part of `just test`).
#
# Shellcheck EVERY script under scripts/ (not just the installer's two files).
lint-shell:
    bash scripts/lint-shell.sh

# Names and descriptions come from each member's Cargo.toml, so the list cannot
# drift from the workspace. Fails if any member lacks a description. It needs
# only a stdlib python3, which `just preflight` already checks for.
#
# List workspace crates with their descriptions.
crates:
    #!/usr/bin/env python3
    import json, subprocess, sys
    meta = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--offline", "--format-version", "1"],
        capture_output=True, text=True, check=True)
    packages = json.loads(meta.stdout)["packages"]
    for pkg in sorted(packages, key=lambda p: p["name"]):
        print(pkg["name"] + "\t" + (pkg.get("description") or "-"))
    missing = sorted(p["name"] for p in packages if not p.get("description"))
    if missing:
        sys.exit("missing description: " + ", ".join(missing))

# scripts/record-smoked.sh writes the smoke-provenance marker and
# scripts/verify-smoked.sh reads it back, over a stubbed `gcloud` backed by a
# directory: no network, no auth. Shellcheck runs too, when present.
#
# Run the promotion gate's test harness (stubbed `gcloud`, no network or auth).
test-promote-gate:
    #!/usr/bin/env bash
    set -euo pipefail
    if command -v shellcheck >/dev/null 2>&1; then
        echo "== shellcheck =="
        shellcheck scripts/record-smoked.sh scripts/verify-smoked.sh scripts/smoked_test.sh
    else
        echo "== shellcheck not found, skipping static check =="
    fi
    echo "== running smoked_test.sh =="
    bash scripts/smoked_test.sh

# package.version must be the declared NEXT release: strictly above the newest
# v* tag on its own X.Y line and at least what the Conventional Commits since
# the last release require (feat -> minor, else patch; no major while 0.x). The
# workspace `package_version` test (crates/common/tests/package_version.rs) runs
# the same check but self-skips on the hosted lanes' shallow, tagless checkouts,
# so this recipe (part of `just ci`) is the proof that actually runs. Needs the
# tags.
#
# Assert Cargo.toml package.version against the commits since the last v* tag (scripts/next-version.sh --check).
check-version:
    scripts/next-version.sh --check

# Run every scripts/*_test.sh harness in one go (the release and installer
# logic). No network, no credentials, no gcloud — the harnesses stub or
# fixture everything. CI runs the same set through
# crates/common/tests/shell_harnesses.rs (part of `just test`), which
# discovers them by convention so a new harness is never forgotten.
test-shell:
    #!/usr/bin/env bash
    set -euo pipefail
    if command -v shellcheck >/dev/null 2>&1; then
        echo "== shellcheck =="
        shellcheck scripts/*_test.sh
    else
        echo "== shellcheck not found, skipping static check =="
    fi
    failed=0
    for t in scripts/*_test.sh; do
        echo "== running $t =="
        bash "$t" || failed=1
    done
    exit "$failed"

# ── VM & e2e surfaces ────────────────────────────────────────────────────────

# VM recipes need writable /dev/kvm on Linux; no-op on macOS (HVF).
[macos]
_kvm:

[linux]
_kvm:
    @[ -e /dev/kvm ] && [ -w /dev/kvm ] || { echo "needs writable /dev/kvm (kvm group membership); one-off: sg kvm -c 'just <recipe>'" >&2; exit 1; }

# minvmd's VM harnesses (tests/*_integration.rs). CI: `test-kvm` / macOS `e2e`.
[macos]
test-vm: _nextest artifacts initramfs gvproxy
    #!/usr/bin/env sh
    set -eu
    export MINVMD_E2E=1 MINVMD_BIN="{{minvmd-bin}}" XDG_STATE_HOME="{{scratch}}/test-state" MINVMD_GVPROXY_BIN="{{gvproxy}}"
    # CI's archive pattern: build EVERYTHING, codesign minvmd LAST (a later
    # cargo call would relink it → entitlement lost), run from the archive.
    cargo nextest archive -p minvmd --locked --archive-file "{{scratch}}/nextest-archive.tar.zst"
    cargo build -p minvmd --bin minvmd --locked
    cargo build -p minimal --bin min --locked
    # Resolve the FFI-smoke binary from cargo itself (an mtime-sorted ls can
    # pick a stale build config), BEFORE codesign — the last cargo call allowed.
    testbin="$(cargo test -p minvmd --test krun_smoke_integration --no-run --locked --message-format=json 2>/dev/null \
      | sed -n 's/.*"executable":"\([^"]*krun_smoke_integration[^"]*\)".*/\1/p' | head -1)"
    [ -n "$testbin" ] && [ -x "$testbin" ] || { echo "krun_smoke_integration test binary not resolved via cargo" >&2; exit 1; }
    codesign --entitlements crates/minvmd/minvmd.entitlements --force -s - "{{minvmd-bin}}"
    # The FFI smoke boots libkrun IN-PROCESS from the unsigned test binary:
    # run it kernel-less and directly — never via cargo, never from the filterset.
    env -u MINVMD_KERNEL_PATH -u MINVMD_ROOTFS_PATH -u MINVMD_INITRAMFS \
      "$testbin" --include-ignored --nocapture
    cargo-nextest nextest run --archive-file "{{scratch}}/nextest-archive.tar.zst" \
      --workspace-remap "{{justfile_directory()}}" --profile vm \
      --run-ignored all --no-tests=fail \
      -E 'binary(/_integration$/) and not binary(/_root_integration$/) and not binary(krun_smoke_integration)'

# minvmd's VM harnesses (tests/*_integration.rs). CI: ci-linux-kvm.yml `test-kvm`.
[linux]
test-vm: _nextest _kvm artifacts initramfs minvmd-build gvproxy
    MINVMD_E2E=1 MINVMD_BIN="{{minvmd-bin}}" XDG_STATE_HOME="{{scratch}}/test-state" \
      MINVMD_REQUIRE_LIBKRUN=static LIBKRUN_PREFIX="{{krun-static}}" \
      MINVMD_GVPROXY_BIN="{{gvproxy}}" \
      cargo nextest run -p minvmd --profile vm --target {{musl-target}} \
      --run-ignored all --no-tests=fail \
      -E 'binary(/_integration$/) and not binary(/_root_integration$/)'

# CI: ci-linux-native.yml `minimald-root-integration`. The AppArmor policy
# can't unlock this surface — its namespaces come from hashed-path test
# binaries and /usr/bin/unshare, which a per-binary profile can't cover.
#
# minimald's netns/tap proofs (the tests sudo their own netns commands).
[linux]
test-root-integration: _nextest gvproxy
    @[ "$(sysctl -n kernel.apparmor_restrict_unprivileged_userns 2>/dev/null || echo 0)" = "0" ] || { echo "this host restricts unprivileged user namespaces, which this surface needs from hashed-path test binaries (the AppArmor policy can't cover those); leave this lane to CI, or see docs/reference/linux-host-setup.md before relaxing the restriction host-wide" >&2; exit 1; }
    MINIMALD_NETNS_TEST=1 GVPROXY_BIN="{{gvproxy}}" cargo nextest run -p minimald --profile ci --run-ignored all --no-tests=fail -E 'binary(/_root_integration$/)'

# minvmd-build is LAST so its macOS codesign is the final touch on the binary.
#
# The unified session e2e against the VM-backed daemon. CI: the session e2e steps.
e2e: _kvm artifacts gvproxy initramfs minimal-cli zoned-build minvmd-build
    {{e2e-env}} MINVMD_GVPROXY_BIN="{{gvproxy}}" ./scripts/session-e2e.sh

# CI: ci-linux-native.yml `native-daemon-e2e`.
#
# The SAME session e2e against a host-native minimald (no VM).
[linux]
e2e-native:
    cargo build -p minimald --bin minimald -p minimal --bin min --locked
    @just _userns-check
    env -u E2E_VM ./scripts/session-e2e.sh

# Boots switchless like CI's step — MINVMD_GVPROXY_BIN deliberately not set.
#
# Daemon lifecycle proof (run --detach → Running → stop → Stopped). CI: `lifecycle`.
test-lifecycle: (_need "jq" "brew install jq (or apt install jq)") _kvm artifacts initramfs minvmd-build
    XDG_STATE_HOME="{{scratch}}/test-state" ./scripts/minvmd-lifecycle.sh

# nightly-tests.yml runs 10 reps, then `just bulk-upload`. The reap between
# iterations kills THIS checkout's live dev stack — not just the soak's own VMs.
#
# Nightly soak parity: N session-e2e reps; reaps between them — WILL kill your dev stack.
soak n="10": _kvm artifacts gvproxy initramfs minimal-cli minvmd-build
    {{e2e-env}} MINVMD_GVPROXY_BIN="{{gvproxy}}" ./scripts/soak-session-e2e.sh {{n}} "{{scratch}}/soak-logs"

# Each pass uploads a 49 MiB project (~13 MB on the wire) and destroys its session.
#
# Bulk host→guest upload proof (#869): N `min session activate`s of a large, compressible project.
bulk-upload n="5": _kvm artifacts gvproxy initramfs minimal-cli minvmd-build
    {{e2e-env}} MINVMD_GVPROXY_BIN="{{gvproxy}}" ./scripts/bulk-upload-e2e.sh {{n}}

# Mints N sessions CONCURRENTLY against one daemon (vs. the soak's N-serial reps),
# then bulk-tears-down, to test the daemon's supervision under load.
#
# Concurrency stress proof. CI: a non-fatal step in nightly-tests.yml `session-e2e-soak`.
stress n="5": _kvm artifacts gvproxy initramfs minimal-cli minvmd-build
    {{e2e-env}} MINVMD_GVPROXY_BIN="{{gvproxy}}" ./scripts/stress-session-e2e.sh {{n}}

# ── stack bring-up ───────────────────────────────────────────────────────────
#
# `just up` = this host's default run mode; `just down` stops it.
#   macOS: Linux VM over Hypervisor.framework (the only macOS mode).
#   Linux: host-native minimald, no VM. `just up-kvm`: Linux + VM over KVM.
# Each backend has its own provider dir: the native daemon dials
# providers/local-minimald0/ssh.sock, the minvmd VM providers/local-minvmd0/ssh.sock
# (minvmd binds it directly, #690, so no bridge is needed). Select the VM
# backend with `--provider local-minvmd`.

# The daemon can reset the very first connect after boot/bind; retry briefly.
_smoke *args:
    #!/usr/bin/env sh
    for _ in 1 2 3 4 5; do
      MINVMD_GVPROXY_BIN="{{gvproxy}}" "{{min-bin}}" {{args}} ls && exit 0
      sleep 2
    done
    echo "min ls failed after retries" >&2; exit 1

# Bring the stack up: Linux VM over Hypervisor.framework (`min ls` autospawns minvmd).
[macos]
up: artifacts gvproxy initramfs minvmd-build minimal-cli && (_smoke)

# `just up` with the initramfs built from the cross toolchain on PATH rather than
# through `cross` — see `initramfs-nodocker` for what that requires. The iteration
# loop for a guest-minimald change: this rebuilds and repacks /init every run.
# minvmd-build stays LAST so its codesign is the final touch on the binary.
#
# Bring the stack up, building the initramfs without a container.
[macos]
up-nodocker: artifacts gvproxy initramfs-nodocker minvmd-build minimal-cli && (_smoke)

# Bring the stack up: host-native minimald, no VM (`just up-kvm` for the VM stack).
[linux]
up: minimald-build minimal-cli gvproxy && (_smoke "--provider" "local" "--minimal-dir" native-dir)
    #!/usr/bin/env sh
    set -eu
    sock="{{native-dir}}/providers/local-minimald0/ssh.sock"
    pidf="{{scratch}}/minimald.pid"
    mkdir -p "{{native-dir}}"
    # PID files survive reboots and PIDs get reused: only trust the pidfile if
    # the PID is still THIS checkout's minimald (prefix match tolerates the
    # "(deleted)" suffix a rebuilt binary leaves on /proc/<pid>/exe).
    owns() { case "$(readlink "/proc/$1/exe" 2>/dev/null)" in "{{minimald-bin}}"*) return 0 ;; *) return 1 ;; esac; }
    if [ -S "$sock" ] && [ -f "$pidf" ] && owns "$(cat "$pidf")"; then
      echo "native minimald already up: $sock"
    else
      rm -f "$sock" "$pidf"
      setsid "{{minimald-bin}}" \
        --minimal-state-dir "{{native-dir}}" --minimal-cache-dir "{{native-dir}}/cache" \
        run --instance-num 0 --gvproxy-bin "{{gvproxy}}" > "{{scratch}}/minimald.log" 2>&1 &
      echo $! > "$pidf"
      for _ in $(seq 1 50); do [ -S "$sock" ] && break; sleep 0.1; done
    fi
    [ -S "$sock" ] || { echo "minimald failed to bind $sock; see {{scratch}}/minimald.log" >&2; exit 1; }
    # Warn-only: the daemon runs without the AppArmor profile, but every
    # `activate` sandbox dies at uid_map EPERM until it's installed.
    just _userns-check || true
    echo "up: host-native minimald at $sock (pid $(cat "$pidf"))"
    echo "  own-IP demo: min --provider local --minimal-dir {{native-dir}} session start --detach --name net1 --network own_ip && min --provider local --minimal-dir {{native-dir}} session attach net1"

# Bring the stack up: native Linux + one Linux VM over KVM (stop with `just stop`).
[linux]
up-kvm: _kvm artifacts gvproxy initramfs minvmd-build minimal-cli && (_smoke "--provider" "local-minvmd")
    MINVMD_GVPROXY_BIN="{{gvproxy}}" "{{minvmd-bin}}" run --detach --timeout "$MINVMD_READY_TIMEOUT_SECS"
    @echo "up-kvm: VM booted; minimald reachable at providers/local-minvmd0/ssh.sock"

# Stop the stack `just up` started.
[macos]
down: stop

# Stop the stack `just up` started (the host-native minimald).
[linux]
down:
    #!/usr/bin/env sh
    set -eu
    pidf="{{scratch}}/minimald.pid"
    [ -f "$pidf" ] || { echo "no native minimald running"; exit 0; }
    pid="$(cat "$pidf")"
    # Never signal a reused PID: the pidfile is only trusted if the process is
    # still this checkout's minimald (see the matching check in `up`).
    case "$(readlink "/proc/$pid/exe" 2>/dev/null)" in
      "{{minimald-bin}}"*) ;;
      *) rm -f "$pidf"; echo "stale pidfile (pid $pid is not this checkout's minimald); removed"; exit 0 ;;
    esac
    kill "$pid" 2>/dev/null || true
    for _ in $(seq 1 30); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
    kill -9 "$pid" 2>/dev/null || true; rm -f "$pidf"
    echo "native minimald stopped (pid $pid)"

# Ubuntu 24.04+ gates unprivileged userns behind AppArmor. The fix is the
# installer's per-binary profile (grants userns to minimald ALONE — flipping
# the sysctl hands it to everything). Details: docs/reference/linux-host-setup.md.
[linux]
_userns-check:
    #!/usr/bin/env sh
    set -eu
    if [ "$(sysctl -n kernel.apparmor_restrict_unprivileged_userns 2>/dev/null || echo 0)" = "0" ]; then exit 0; fi
    if [ -e /etc/apparmor.d/minimald ] && grep -rqs "{{minimald-bin}}" /etc/apparmor.d/tunables 2>/dev/null; then exit 0; fi
    echo "note: this host restricts unprivileged user namespaces (Ubuntu 24.04+);" >&2
    echo "  minimald's session sandbox cannot start until its AppArmor profile is" >&2
    echo "  installed — a one-time step that needs root:" >&2
    echo "      sudo scripts/install-apparmor-profile.sh --path {{minimald-bin}}" >&2
    exit 1
