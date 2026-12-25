---
id: spec-installer
title: "feat(installer): POSIX-sh curl|bash fallback installer"
kind: spec
status: shipped
tracking-issue:
supersedes:
---

# feat(installer): POSIX-sh curl|bash fallback installer

## Context

`minimal` ships a handful of discrete binaries (`minimal`, `minimald`,
`minvmd`, …) and data files (`rootfs` etc) for macOS and Linux across
`x86_64`/`aarch64`. Users need a way to get those binaries onto a machine without
a pre-existing package manager.

The user-facing command is **`min`**: the `minimal` CLI component's manifest
`dest` is `bin/min`, so that is the name written to disk (the component and
release-artifact names keep the crate name `minimal`).

This spec describes **the fallback installer only**: a single POSIX-sh script
served for `curl … | sh`. The intended primary paths are native, platform-specific packages,
Homebrew (`brew`), Debian/Ubuntu (`apt`/`.deb`), Arch (`pacman`/AUR), and
similar, which integrate with system update tooling, signing, and uninstall.

The curl|bash installer exists to cover the gap for platforms and users those
packages do not yet reach, and to bootstrap the others. It must therefore be
maximally portable and make as few assumptions about the host as possible.

Distribution artifacts are published to a public GCS bucket. Mutable pointer
files at the bucket root (`stable`, `unstable`, …) each contain a single version
string. Each version has an immutable, self-contained manifest at
`versions/<VERSION>/components` describing every downloadable component.

## Introduction/Overview

The installer resolves a **target** (default `stable`) to a **version** via a
pointer file, fetches that version's **components manifest**, and for each
component that applies to the host's OS/arch it verifies whether the correct
file is already installed (by hashing the on-disk file) and, if not, downloads,
checksum-verifies, and atomically installs it. Reruns re-download only
components whose hash changed.

After the files are placed, the installer wires up shell integration (Unit 9):
it generates per-shell init files that put the bin dir on `PATH`, installs tab
completions for `min` by running the freshly-installed binary, and hooks the
user's login-shell rc file with an idempotent, marker-fenced block. Uninstall
(Units 7-8) undoes all of it.

The whole script targets POSIX `sh` (not bash) so it runs identically under
`dash`, macOS's frozen bash 3.2, busybox, and zsh-invoked-`sh`. It depends only
on tools present by default on every target: a downloader (`curl` **or**
`wget`), a SHA-256 tool (`sha256sum` **or** `shasum` **or** `openssl`), and
`awk`/`uname`/`mkdir`/`mv`/`chmod`.

## Goals

1. A single `curl … | sh` invocation installs the correct binaries for the
   host OS/arch into user-writable locations with no root and no pre-existing
   package manager.
2. Reruns are cheap: a component whose on-disk file already matches the manifest
   hash is skipped without downloading.
3. Runs identically across macOS (last two releases) and mainstream Linux
   distros from the last two years, using only default-present tooling.
4. A partially-completed or interrupted run never leaves a corrupt or
   half-written binary in place.
5. A malformed manifest, version string, or destination path is rejected before
   it can cause a path traversal or arbitrary-code execution.
6. After one install and one new shell, `min` is on `PATH` and tab-completes
   in bash, zsh, and fish (Unit 9).

## User Stories

- **As a developer on a fresh machine**, I run the documented `curl … | sh` line
  and get working `minimal` binaries on my `PATH`, without installing a package
  manager first.
- **As a returning user**, I re-run the installer after a release and only the
  components that actually changed are downloaded.
- **As a minimal employee**, I pass `unstable` as an argument and get the
  bleeding-edge version through the identical mechanism.
- **As a user with long-running sessions**, an upgrade tells me what is running
  and asks before it ends any of it, so I decide whether the upgrade is worth
  the work it costs; scripted upgrades pass a flag and never stop to ask.

## Demoable Units of Work

### Unit 1 - Environment probing (downloader, hasher, platform)

**R1.1**, The script selects a downloader at runtime: prefer `curl`, else
`wget`, else exit with a clear error. Both wrappers enforce HTTPS and a TLS 1.2
floor and refuse redirect downgrades:

```sh
# curl
curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL "$url" -o "$out"
# wget
wget --https-only --secure-protocol=TLSv1_2 -qO "$out" "$url"
```

**R1.2**, The script selects a SHA-256 implementation at runtime: prefer
`sha256sum`, else `shasum -a 256`, else `openssl dgst -sha256`. Each wrapper
emits the bare lowercase hex digest on stdout (no filename, no leading marker).

**R1.3**, The host platform is derived from `uname -s` (→ `linux`/`darwin`) and
`uname -m`, with arch normalized so the same CPU has one name across platforms:
`amd64|x86_64 → amd64`, `arm64|aarch64 → arm64`. An unrecognized OS or arch
exits with a clear error.

**R1.4**, Tool discovery uses `command -v`, never `which`.

### Unit 2 - Target → version → manifest resolution

**R2.1**, The script takes an optional first argument, the **target**,
defaulting to `stable`. The target is validated against `^[A-Za-z0-9._-]+$`
before use; a value containing any other character exits with an error. Install
mode's one option, `--force-stop` (R5.5), is recognized wherever it appears in
the arguments and removed from them before the target is read, so the target
stays the sole positional on either side of the flag. `--version` (R2.5) is
removed the same way, together with its value. The script also removes
`--skip-state-archive` (R5.7) and `-v`/`--verbose` (R10.2) this way.

**R2.1a**, **Help and usage errors.** `-h` or `--help` prints the options of
both modes on stdout and exits 0. It works in either mode and in any place
among the arguments, and the script fetches nothing first. It comes before
every other check of the arguments. Any other argument
that starts with `-` is a usage error when the mode lacks that option. The
script then names the option and `--help`, fetches nothing, and exits 2. A
`--uninstall` after another argument is a usage error too. Its message says
that `--uninstall` goes first. Before this rule, the target charset let
`--help` through, and the script fetched a release by that name.

**R2.2**, The script fetches `<BUCKET>/<target>` to get a version string.
The result is validated against `^[A-Za-z0-9._-]+$` (command substitution having
already stripped the trailing newline); a malformed value exits with an error.
`<BUCKET>` is hardcoded into the script, but can be overridden with an environment
variable `MINIMAL_OVERRIDE_INSTALLER_BUCKET`.

**R2.3**, The script fetches `<BUCKET>/versions/<VERSION>/components`, the
components manifest, into a temp file. A fetch failure exits with an error.

**R2.4**, The manifest's `# format:` header is read; if it names a format
version the installer does not support, it exits with an actionable error rather
than misparsing.

**R2.5**, `--version VER` (or `--version=VER`) names the version directly. It
replaces R2.1 and R2.2. The script does not fetch a pointer, and goes straight
to the manifest (R2.3). Before any fetch, the script checks the value as it
checks a target: `^[A-Za-z0-9._-]+$`, with `.` and `..` refused. The script
exits with an error for a missing value, or for one that starts with `-` in
either form. It also exits with an error for a positional target together with
`--version`. `--version` replaces `MINIMAL_INSTALL_TARGET_OVERRIDE`, because the
download endpoint injects that into every script it serves. So
`go.minimal.dev/<channel> | sh -s -- --version VER` installs `VER`. This
installs a staged version that no channel points at.

**R2.6**, Minimal 0.7 cannot read the box state that Minimal 0.8 or later
writes. When the resolved version is before 0.8 and the state on disk is from
0.8 or later, the installer shall refuse the install before it fetches the
manifest (R2.3), and exit non-zero. The state is from 0.8 or later when the
`key` in an `install.toml` in the state directory names a version from 0.8
on. When the `key` is a commit hash, the installer asks the `min` on disk
for its version. The state is then from 0.8 or later when that `min`
reports a version from 0.8 on. It is also from 0.8 or
later when `sessions/index.json` under the state directory has a
`format_version` above 0. The refusal says what it refused and why. When a
`min` is on disk, the first steps it prints stop every Minimal host before
anything moves: `min host list`, then `min host stop <host>` for each host,
with `min` named by its path when the bin directory is not on `PATH`. A
running daemon keeps its sockets and locks under the state directory, and
writes the box index into whatever is there after a move. Then the refusal
prints the `mv` command that moves the state directory aside, to a path that
does not exist yet. When an R5.7 copy of 0.7 state is beside the state
directory, the refusal also names the newest copy by modification time and
prints the command that puts it back in place. When there are more copies,
one line says how many and where. When the state directory is a symlink, the
refusal says that it is a link and names its target. The printed `mv` moves
the target, not the link, and the restore line puts the copy back at the
target, so the link stays and points at the restored 0.7 state. The refusal
looks for a copy beside the target first. When none is there, it looks beside
the link, where an installer before this rule saved it, and the restore line
copies that copy to the target with `cp -Rp`. The installer installs a version before
0.8 over 0.7 state, and over a state that the user put back. A version that
is not `X.Y` (a nightly named by its commit hash) is placed from the
`min version` output of the `min` its manifest ships, after the manifest
fetch and before any component is replaced. A version that cannot be placed
is not refused.

The state is also from 0.8 or later when the file `state-version` in the
state directory names a version from 0.8 on. After each install of 0.8 or
later, the installer writes that version into the file. The version is the
one this run placed. For a commit hash, it is the version the installed
`min` reports. The file is not in the install record, so `--uninstall` keeps
it while the state directory holds anything else. An uninstall removes
`install.toml` and `min`. On the VM provider, the box index is inside the
VM's volume. So after an uninstall, this file is the only sign of 0.8 state.
With nothing else in the state directory, the uninstall removes the file,
and R8.1 prunes the directory. An install from before this rule has no
file. When the file is missing, the uninstall reads the version from
`install.toml`. When that key does not name 0.8 or later, it asks the `min`
on disk. An upgrade that stopped after it replaced `min` can leave a key that
names 0.7. The uninstall writes the file before it stops a daemon or
removes a file. When it cannot write the file, it ends with exit 1. It names
the file and says to free space or fix the permissions of the state
directory, and it stops and removes nothing. A dry run does not write it. An R5.7 copy of 0.7 state does not keep the file. The
state can carry it when an uninstall kept it and an older installer then
put 0.7 on that state. A copy that kept it makes the installer refuse the
restore that the refusal prints.

**Proof artifacts**:

- **Test**: Passing `../evil` (or an empty string) as the target argument exits
  non-zero without performing any fetch.
- **Test**: A manifest whose `# format:` line names an unsupported version exits
  non-zero with a message naming the supported version.
- **Test**: `--version v1` installs `v1` with the pointer file absent;
  `--version ..`, `--version` with no value, `--version=` and
  `--version=--force-stop`, and a target plus `--version` exit non-zero.
- **Test** (R2.6, `case_refuses_0_7_over_0_8_state`): `--version 0.7.3` over
  an `install.toml` from 0.8.0 exits non-zero, downloads nothing, replaces
  nothing, and prints the refusal and the `mv` command. An index with
  `format_version` 1 and no `install.toml` gets the same refusal. An index
  with no `format_version` installs 0.7.3. After an upgrade from 0.7.3 to
  0.8.0, the refusal names the R5.7 copy. Its printed command runs, and then
  0.7.3 installs. When the first move target already exists, the printed
  `mv` names another path, and the state does not land inside the old one.
  With a relative `XDG_STATE_HOME`, the printed `mv` clears the refusal, and
  then 0.7.3 installs. With a 0.8 host running, the printed steps list and
  stop the hosts by the path of the `min` on disk before the `mv`. With two
  copies, the refusal names the newest one and says where the other is. A
  hash-named version whose `min` reports 0.7.3 is refused before any
  component is replaced. A hash-named version that cannot be placed installs.
  After a hash-named install whose `min` reports 0.8, the installer refuses
  0.7.3 with no box index on disk, as with the VM provider, whose index is
  inside the VM's volume. After one whose `min` reports 0.7.3, 0.7.3
  installs.
  With a symlinked state directory, the refusal names the link and its
  target, and the printed `mv` moves the target. After an upgrade from 0.7.3
  to 0.8.0, the printed restore moves the copy beside the target back, and the
  link points at the restored state. A copy beside the link is copied back to
  the target with `cp -Rp`, and the link stays.
- **Test** (R2.6, `case_refuses_0_7_after_uninstall`): an install of 0.8.0
  writes `state-version` with 0.8.0, outside the install record. With VM box
  state beside it, `--uninstall` removes `min` and `install.toml` and keeps
  the marker. Then the installer refuses `--version 0.7.3` before any
  download. The refused run installs nothing, and the box state stays as it
  was. Then 0.8.0 installs again. A hash-named install whose `min` reports
  0.8 writes the reported version, and the installer refuses 0.7.3 after
  its uninstall. With no box state, the uninstall removes the marker and
  prunes the state directory. Then 0.7.3 installs, and it does not write a
  marker.
  An uninstall of a 0.8.0 install without the marker writes it from
  `install.toml`, and of a hash-named one from the `min` on disk. With a
  key that names 0.7 and a `min` that reports 0.8, it writes the marker from
  `min`.
  0.7.3 state that carries a 0.8 marker upgrades to 0.8.0, and the saved
  copy has no marker. The installer then refuses 0.7.3, the printed restore
  runs, and 0.7.3 installs.
  When the uninstall cannot write the marker, it exits 1 and names the file.
  It keeps `min` and `install.toml`, and it stops no daemon. Once the write
  can succeed, the uninstall runs and writes the marker. The
  installer then refuses 0.7.3. A dry run does not write the marker.

### Unit 3 - Manifest format and field extraction

**R3.1**, The manifest is a flat, line-oriented table: `#`-prefixed comment
lines and blank lines are ignored; every data line is one component variant with
fields separated by runs of whitespace (so columns may be space-padded for
readability). Column order is fixed and documented in the header:

```
# component  os      arch     version  sha256   kind    dest              src
minimald     linux   x86_64   1.4.2    3a7b…    file    bin/minimald      minimald/1.4.2/minimald-linux-x86_64
minimald     darwin  arm64    1.4.2    2c26…    file    bin/minimald      minimald/1.4.2/minimald-darwin-arm64
```

- `component`, logical name (primary key with `os`/`arch`).
- `os`/`arch`, normalized platform (matches R1.3 output).
- `version`, component version (informational; the artifact identity is the
  hash).
- `sha256`, lowercase hex digest of the artifact at `src`.
- `kind`, `file` for a directly-placed file, or `symlink` for a symbolic
  link the installer creates (R5.6). The column exists so further kinds
  (e.g. archives) can be added without a format break.
- `dest`, install destination as `<prefix-token>/<subpath>` (see R4).
- `src`, download path **relative to the bucket root** (not to `stable/`).
  For `symlink` rows, `src` is instead the **link target**, a path the OS
  resolves relative to the link's own directory, and `sha256` is the
  literal placeholder `-` (there is no artifact to hash).

**R3.2**, No field ever contains whitespace; this invariant is what makes
`awk` field-splitting safe. Extraction uses exact field equality, never
substring `grep`:

```sh
# components that apply to this platform
awk -v o="$os" -v a="$arch" \
  '!/^#/ && NF && $2==o && $3==a {print $1}' "$manifest"
# a single field for one component variant (e.g. $6 = dest)
awk -v c="$comp" -v o="$os" -v a="$arch" \
  '!/^#/ && NF && $1==c && $2==o && $3==a {print $6}' "$manifest"
```

**R3.3**, Parsing uses `awk` (which splits on whitespace runs), never
`cut -d' '` (which treats each space as a delimiter and breaks on padding).

**Proof artifacts**:

- **Test**: Against a fixture manifest with padded columns and comment lines, the
  platform-filter query returns exactly the expected component names for a given
  `os`/`arch`, and the per-field query returns the expected `dest`/`src`/`sha256`.

### Unit 4 - Destination prefix resolution and path safety

**R4.1**, The `dest` prefix token is mapped to an absolute directory through a
fixed `case`, **never** shell-expanded or `eval`ed from the manifest string:

| token   | resolves to                                             |
|---------|---------------------------------------------------------|
| `bin`   | `${MINIMAL_BIN:-$HOME/.local/bin}`                      |
| `data`  | `${XDG_DATA_HOME:-$HOME/.local/share}/minimal`          |
| `state` | `${XDG_STATE_HOME:-$HOME/.local/state}/minimal`         |
| `cache` | `${XDG_CACHE_HOME:-$HOME/.cache}/minimal`               |

An unknown token exits with an error. (Note the correct XDG variable names,
`XDG_DATA_HOME`/`XDG_STATE_HOME`/`XDG_CACHE_HOME`, and that `~/.local/bin` has
no XDG variable, hence the `MINIMAL_BIN` override.)

**R4.2**, The `dest` subpath is rejected before use if it is absolute (`/…`) or
contains a `..` component, preventing a manifest from writing outside the
resolved prefix.

**R4.3**, The resolved destination directory is created with `mkdir -p` before
any write.

**Proof artifacts**:

- **Test**: A `dest` of `../../etc/x` or `/etc/x` exits non-zero and writes
  nothing.
- **Test**: With `XDG_DATA_HOME` set to a temp dir, a `data`-prefixed component
  resolves under that temp dir; with it unset, it resolves under
  `$HOME/.local/share/minimal`.

### Unit 5 - Skip-check, download, verify, atomic install

**R5.1**, For each applicable component, if the resolved destination file
already exists **and** its on-disk SHA-256 equals the manifest `sha256`, the
component is skipped with no download. The on-disk file, not any recorded
state, is the source of truth for "already installed".

A macOS `bin` file is the one exception: it is ad-hoc code-signed after download
(R5.4 / Security), which rewrites the Mach-O so its installed bytes no longer
equal the manifest `sha256`. To keep reruns cheap there, the installer also skips
a component whose on-disk hash equals the **installed hash it recorded last run
for the same manifest `sha256`** (R6.1). Keying on the manifest hash is
load-bearing: a new release changes `sha256`, so the recorded row no longer
matches the current `want` and the (now stale) signed file is re-downloaded
instead of being wrongly judged up to date, the signed bytes would otherwise
still equal the old recorded installed hash forever. The record is only ever a
positive-match optimization; a deleted or tampered file matches nothing and is
reinstalled.

**R5.2**, Otherwise the artifact is downloaded from `<BUCKET>/<src>` to a
temp sibling **in the destination directory** (`<dest>.tmp.$$`), so the final
rename is same-filesystem and atomic.

**R5.3**, The downloaded temp file's SHA-256 is compared to the manifest
`sha256`; on mismatch the temp file is removed and the run exits non-zero
naming the component. The partially-written file is never installed.

**R5.4**, For files installed to a prefix token of `bin`, the temp file is
`chmod +x`ed **before** the rename, so it appears already-executable at its
final path. The install is completed with `mv -f <dest>.tmp.$$ <dest>`
(atomic within one filesystem).

```sh
target="$(resolve_prefix "$prefix")/$subpath"
if [ -f "$target" ] && [ "$(sha256 "$target")" = "$want" ]; then
  continue                                   # up to date, no download
fi
mkdir -p "$(dirname "$target")"
fetch "$BUCKET/$src" "$target.tmp.$$"
got=$(sha256 "$target.tmp.$$")
[ "$got" = "$want" ] || { rm -f "$target.tmp.$$"; die "checksum mismatch: $comp"; }
[ "$kind" = bin ] && chmod +x "$target.tmp.$$"
mv -f "$target.tmp.$$" "$target"
```

**R5.5**, Installing a new version over a **running daemon** wedges it: the
daemon goes on serving from the old image while the newly-installed `min` speaks
to it. Before the first component file is replaced, the installer therefore stops
it with the `min` **already on disk**, which is the build that matches the daemon
it started and is the one about to be overwritten. Only `<bin>/min` is ever run,
never a `min` found on `$PATH`, which is not this installer's footprint.

The stop is **graceful first**. A `min` from a release with `min host stop`
has no bare `min stop` (BCLI-042). `min host stop <host>` ends each running box
on its host and asks nothing, so the installer makes its own running-box check
first: `<bin>/min box list --all -o json`. A box in state `running` refuses the
graceful stop. A listing that fails refuses it too. So does a listing that did
not reach a host: `min box list` then exits 0 but leaves that host's boxes out.
A listing that is not complete proves nothing, and this refusal says that the
daemon did not list its boxes. When no box runs, the installer runs
`<bin>/min host stop <host>` for each local host that `<bin>/min host list`
shows as not stopped. It never stops `local-box`, the host of the box that
`min` itself runs in.

An older `min`, without `min host stop`, gets the stop that it has:
`<bin>/min stop`, which succeeds when nothing is running and refuses while
sessions are live. The installer recognizes that refusal by the message the CLI
prints for it, not by a bare non-zero exit. The installer prints the same
message for its own running-box refusal.

A refusal is the one outcome an upgrade must not decide on the user's behalf:
it means live work is about to be destroyed. The installer then lists the
running sessions (`<bin>/min ls`), asks whether to end them, and only on an
explicit yes runs the forced stop and carries on. The forced stop is
`<bin>/min host stop --force <host>` for each host that runs, or
`<bin>/min stop --force` on an older `min`. A failed `<bin>/min host list`
names no host to stop. The installer then refuses the upgrade before the first
executable replacement, with or without consent, and names `min host list`.
A declined upgrade exits non-zero
before the first **executable** replacement, dropping the temp download and
leaving the daemon, its sessions, every installed executable, and the install
record exactly as they were. It claims no more than that: the stop is attempted
at the first `bin`/`lib` component, so a `data` component ordered ahead of it in
the manifest may already have been replaced.

The question is asked on the **controlling terminal**, never on stdin: in a
`curl … | sh` pipeline stdin is the script itself, so reading the answer there
would consume it. Where no controlling terminal can be opened (CI, any
non-interactive invocation) there is nobody to consent, so the installer exits
non-zero naming the escape hatch instead of hanging on a read or ending sessions
unasked. That escape hatch — a `--force-stop` argument, or a non-empty
`MINIMAL_INSTALL_FORCE_STOP` in the environment for a pipeline with no argv —
skips both the graceful stop and the question and force-stops outright, so
scripted upgrades never block. It is deliberately not spelled `--force`, which
already means "remove modified files too" in uninstall mode.

Every other outcome stays **best-effort and silent**, output discarded and exit
status ignored: "no `min` installed yet" (a fresh install), "no daemon running"
(`min host list` shows no host that runs, or an older `min stop` merely
connects and never autospawns, so this is a failed connect and nothing more),
"the installed `min` is too old to know `stop`", and a
transport drop on an otherwise successful stop are all just *nothing to stop*.
None of them may fail an install whose binaries are otherwise fine, and none of
them may raise the question — treating a bare failure as "sessions are live"
would make every upgrade ask one. They fall through to the force stop, which
remains unconditional for them. A host list that does not settle which
daemons run is not one of these outcomes: when `min host list` fails, or
exits 0 but leaves out named VMs it could not read, the installer cannot
find every daemon to stop, so it refuses before any executable swap or
removal, exits 1, and names `min host list` as the check to run.

This pre-swap stop is attempted **at most once per run**, and only from the
path that actually replaces a file: a rerun where every component is already up
to date, or a run that dies fetching or checksum-verifying before the first
executable is replaced, must leave a healthy daemon running.

After the swaps, the installer stops a daemon once more if that daemon is on an
older build. An attached client can autospawn a new daemon as soon as the
pre-swap stop ends. That daemon runs from the binaries that the installer is
replacing. An install can also start with no `min` on disk, so no pre-swap stop
runs. The installer runs `<bin>/min version` with the newly installed `min`. It
stops the daemon only when the daemon reports a version and that version is not
the client's. It compares the short versions, as the version gate of `min`
does, so two builds that differ only in the commit that the long version adds
match. When the versions match, or no daemon answers, it stops nothing and
prints nothing.

This **post-swap stop** never ends a session without consent. A session can
open in a respawned daemon while the run continues. The stop is graceful unless
the run already has consent: `--force-stop`, `MINIMAL_INSTALL_FORCE_STOP`, or a
yes to the pre-swap question — and that yes covers only the sessions it listed
at the time. Any session opened after it (or a failed listing of the live
sessions) makes the stop graceful again for the sessions now live, so the
installer asks again. With consent it is the forced stop. When the graceful
stop refuses because sessions are live, the installer asks on the terminal, as
the pre-swap stop does, and a yes runs the forced stop. On a no, or with no
terminal, it leaves the daemon running. It tells the user to run
`min host stop <host>` after those sessions end, or `min host stop --force <host>`
to end them now. It fills in the host when one host runs. An older `min` gets
`min stop` and `min stop --force` in this advice. The advice never says to
rerun the installer, which cannot do this stop, because a rerun replaces
nothing. The upgrade still succeeds. Any other failure of the graceful stop
never leads to the forced stop. When the graceful stop or the forced stop
fails and the daemon still reports a different build, the installer says that the
stop failed and names the forced stop command. When `min version` fails after
the stop, the installer says that it cannot tell whether the daemon still runs,
and names `min version` and the forced stop command. When the daemon no longer
answers, the stop worked, and the installer prints nothing.

The post-swap stop also runs when the run dies after the pre-swap stop, for
example on a failed download or checksum of a later component. The installer
runs it from its exit handler, so a daemon respawned from half-replaced
binaries does not outlive the failed run. The exit handler runs it once the run
replaces any executable. An up-to-date rerun and a data-only replacement
replace no executable, so they do not run it from the exit handler.

**R5.6**, A `kind = symlink` component places a symbolic link at `dest`
pointing at `src` (the link target, see R3.1). The target is validated with
the same discipline as a `dest` subpath (R4.2), never absolute, no `..`
component, so a manifest can only point a link within the tree of its own
prefix. The link itself is the skip oracle: a symlink already at `dest`
whose `readlink` equals `src` is up to date. Installation mirrors
R5.2/R5.4's atomicity: the link is created as a temp sibling (`ln -s`) and
`mv -f`ed over whatever holds the path, notably a stale regular file from
a release that shipped the component as a copy. Nothing is downloaded for a
symlink row either way. The record row (R6.1) carries `link:<target>` in
both hash columns in place of digests.

**R5.7**, When the run installs 0.8 or later and the `min` on disk reports a
0.7 version (`<bin>/min version`), the installer shall copy the state directory
to `<state directory>.<0.7 version>` beside it. A version that R2.6 cannot
place counts as 0.8 or later here. When that path exists, the copy gets a
`.<time>` suffix and the existing one is left alone. A symlinked state
directory is resolved once, to its target: the copy is a real directory
beside the target, at `<target>.<0.7 version>`, and holds the contents. The
link is left as it is. `du` measures the target, and `df -Pk` reads the
free space beside the target. An `install.toml` whose `key`
names 0.8 or later skips the question to `min`. The copy happens once, after
the R5.5 pre-swap stop and before the first executable swap, so the daemon
writes nothing during the copy. The installer first tries a copy-on-write
clone (`cp --reflink=always` on Linux, `cp -c` on macOS). Without a clone,
the installer compares the allocated size of the state (`du -sk`) with the
free space beside it (`df -Pk`). When the free space is not more than the
size, the installer shall refuse the upgrade, replace no executable, and exit
non-zero. The refusal says that the space is short, gives both sizes, and
names `--skip-state-archive`. A refusal of the copy also says that the
daemon the pre-swap stop ended stays stopped. With enough space, the copy keeps sparse files
sparse (`cp --sparse=always` on GNU). A copy that fails is removed, and the
run exits non-zero before any executable swap. That refusal prints the last
line of the `cp` error after its first sentence. The component table shows the
copy as a `box state` row. `--skip-state-archive`, or a non-empty
`MINIMAL_INSTALL_SKIP_STATE_ARCHIVE`, upgrades without the copy. The copy is
what R2.6 puts back for a return to 0.7.

**Proof artifacts**:

- **Test**: Running twice against the same fixture manifest downloads on the
  first pass and performs zero downloads on the second (assert via a
  download-count stub).
- **Test**: A manifest whose `sha256` disagrees with the served artifact exits
  non-zero and leaves no file (and no `.tmp.` file) at the destination.
- **Test** (macOS staleness): after a signed-`bin` install, a rerun against the
  *same* manifest performs zero downloads and no re-sign, but a rerun against a
  manifest whose `sha256` for that component *changed* re-downloads and re-signs
  it, the recorded installed hash does not mask a new release.
- The R5.5 tests below that name `stop` run against an older `min`, without
  `min host stop`. The `min host stop` tests follow them.
- **Test** (R5.5): a fresh install stops nothing (no `min` on disk yet) and an
  up-to-date rerun stops nothing (nothing replaced); an upgrade whose components
  are stale runs the on-disk `min` with exactly `stop`, once, however many
  components it replaces, never escalating to `--force` and never asking
  anything when the graceful stop succeeds and no daemon on an older build
  answers after the swap.
- **Test** (R5.5): a client that respawns the daemon from the binaries on disk
  after each stop leaves a daemon on the old build. After a yes to the pre-swap
  question, the run ends with exactly `stop`, `stop --force`, `stop --force`.
  The daemon it leaves runs from the newly installed `minimald`.
- **Test** (R5.5): the respawned daemon holds a session, and the run has no
  consent and no terminal. The post-swap stop is then graceful only. The session
  survives, the output names `min stop --force`, and the upgrade succeeds. With
  a yes on the terminal, the run asks and ends with `stop`, `stop`,
  `stop --force`.
- **Test** (R5.5): a checksum failure on a component after the first
  executable swap exits non-zero and still runs the post-swap stop. The daemon
  it leaves runs from the newly installed `minimald`.
- **Test** (R5.5): a reinstall with no `min` on disk over a daemon on an older
  build reports that daemon and stops it gracefully. A daemon of the same build
  is never stopped after the swap.
- **Test** (R5.5): an installed `min` whose `stop` exits non-zero and writes to
  both stdout and stderr still yields exit 0, leaks neither stream into the
  installer's output, asks nothing, and completes the upgrade.
- **Test** (R5.5): an on-disk `min` whose graceful `stop` refuses with the
  active-sessions message makes the installer list the running sessions and ask
  on the terminal (a stand-in for `/dev/tty`, since stdin is the script pipe);
  answering yes escalates to `stop --force` and completes the upgrade.
- **Test** (R5.5): answering no exits non-zero, never runs `stop --force`,
  leaves the stale component and no temp file behind, and reports that no
  executable was replaced.
- **Test** (R5.5): the refusal message the installer matches on is asserted, by
  the workspace test suite, to be the text an older `min stop` prints, and to
  be the text the installer prints for its own running-box refusal. The signal crosses a language boundary with nothing else holding the two
  ends together, and a reword on the CLI side would otherwise return every
  upgrade to an unconditional force-stop with the installer's own tests — which
  supply their own copy of the message — still green.
- **Test** (R5.5): with the same refusal and no openable terminal, the run exits
  non-zero naming the escape hatch, without prompting, force-stopping, or
  installing anything.
- **Test** (R5.5): the escape hatch, given as an argument or through the
  environment, force-stops without a graceful attempt and without asking, and
  completes the upgrade; given after the target, the target still resolves.
- **Test** (R5.5): with a `min` that has `min host stop` and no box running,
  the upgrade runs exactly `host stop local0`, asks nothing, and never stops
  `local-box`. A running box makes the installer list the sessions and ask. A
  yes runs exactly `host stop --force local0`. With no terminal it exits
  non-zero, names the escape hatch and stops nothing. `--force-stop` runs
  `host stop --force local0` and asks nothing. A host that is already stopped
  is not stopped again.
- **Test** (R5.5): `min box list` covers only the provider that `min` selects.
  A box on a running host of the other provider also makes the installer ask,
  and with no terminal nothing is stopped or installed. The boxes of a provider
  whose hosts are all stopped are not listed, because that would start a host.
  When a named VM runs and the default VM is stopped, a listing without `--vm`
  would start the default VM, so the installer lists each named VM that runs
  with `--vm`. A named VM that does not answer counts as not listed.
- **Test** (R5.5): a box listing that fails, and one that exits 0 but did not
  reach a host, both make the installer say that the daemon did not list its
  boxes. With no terminal, the upgrade exits non-zero, stops nothing and
  installs nothing.
- **Test** (R5.5): a failed `min host list` aborts the upgrade with and without
  `--force-stop`. The output names `min host list`, nothing is stopped, and no
  executable is replaced.
- **Test** (R5.5): an older `min`, without `min host stop`, gets exactly
  `stop`.
- **Test** (R5.7, `case_state_archive_on_upgrade_from_0_7`): an upgrade from
  a `min` that reports 0.7.3 to 0.8.0 leaves a copy beside the state directory
  that is byte-identical to the state before the run, and still swaps the
  binaries. A rerun within 0.8, and a `min` that reports 0.8.1, make no copy.
  `--skip-state-archive` and `MINIMAL_INSTALL_SKIP_STATE_ARCHIVE` upgrade
  without the copy. A hash-named version whose `min` reports 0.8.0, and one
  that cannot be placed, get the copy. A symlinked state directory gets a
  real directory with the target's files, beside the target, and the link
  is unchanged. An earlier copy at the same path
  is left untouched, and the new copy gets a suffix.
- **Test** (R5.7, `case_state_archive_refuses_short_space`): with a `cp` that
  refuses a clone and a `df` that reports 1 KB free, the upgrade exits
  non-zero, prints the refusal and the line about the stopped daemon,
  replaces no executable, and leaves no copy and no temp file. `--skip-state-archive` then upgrades. With enough free
  space the plain copy is made and is byte-identical. With a `cp` that fails
  every copy, the upgrade exits non-zero, prints the last `cp` error line and
  the line about the stopped daemon, replaces no executable, and leaves no
  partial copy.
- **Test** (R5.6): a `symlink` component lands as a symlink at its `dest`
  pointing at the manifest target, with no download; a rerun skips it, and a
  retargeted link is repaired on the next run, still with no download.

### Unit 6 - Install record and PATH advisory

**R6.1**, After a successful run the installer writes a record of what it
installed to `<state>/installed`, the resolved
`(component, dest, manifest-sha256, installed-sha256)` rows for this platform,
tab-delimited. `manifest-sha256` is the artifact's `sha256` from the manifest;
`installed-sha256` is the SHA-256 of the bytes actually on disk, which equals
`manifest-sha256` except for a macOS-signed `bin` file. Pairing the two is what
lets the R5.1 signed-file skip stay correct across releases (skip only while the
manifest still wants that artifact). A `symlink` row (R5.6) records
`link:<target>` in both hash columns instead of digests, the `link:` prefix
cannot collide with a hex digest and is what the uninstaller keys on (R7.3).
The record also enables uninstall (Units 7-8) and surfaces prefix drift if
`XDG_*` variables change between runs.

**R6.1a**, **Renamed-component migration.** When a component is renamed, its old
`dest` stops appearing in every subsequent manifest, so the record walk of Units
7-8 never revisits it and the file is stranded on disk forever. For a `bin`
component that is a live PATH collision, not just clutter. The installer
therefore reverses a known rename from the *prior* record, on the same
bytes-still-ours terms uninstall uses (R7.3): the old `dest` is removed only
when its SHA-256 still equals the `installed-hash` recorded for it, so a file
the user replaced is kept and reported.

The concrete case is the switch binary, installed as `gvproxy` before this
release and as `gvproxy-min` after it — the `bin` prefix is on `PATH` and
podman/crc ship their own `gvproxy` there, so the two cannot share a name.

Three rules make the migration safe:

- **Skip when the manifest still ships the old component.** Channels advance
  independently, so a post-rename installer *will* be pointed at a pre-rename
  manifest. There the file on disk is the one this very run installed, and
  deleting it would leave the host with no switch binary at all, on every run.
  The migration therefore runs only when this run's records contain no row for
  the old component name.
- **Report a refusal.** A hash mismatch means the user replaced the file; it is
  kept and named.
- **Retry a failure.** If removal fails (a read-only or root-owned `bin`), the
  row is carried into this run's record so the next run tries again — without
  it the migration gets exactly one attempt, because the record it reads is
  replaced immediately afterwards.

**R6.1b**, **Install metadata for the update check.** Beside the record the
installer writes `<state>/install.toml` with the install's `channel` (the
target the run resolved, or `pinned` for a `--version` run),
`method = "installer"`, `key` (the channel pointer the run installed, the
`VERSION` of R2), `origin` when `MINIMAL_INSTALL_ORIGIN` is set to 1 to 64
characters of the target charset (where the install command was copied from;
gominimal/webapp spec 03, `INA-057` and `INA-058`), and `bin` (the `min` it
installed), atomically, and records the file as a generated component so
uninstall removes it. The installed
`min` reads it for its daily update check (gominimal/inbox#589) only when
`bin` is the running binary: a pointer that no longer equals `key` is what
the notice reports. A package manager ships the same file read-only at
`<prefix>/share/minimal/install.toml` with its own `method`; the per-user
file wins. Every `min` the installer runs has `MINIMAL_UNDER_INSTALLER=1` in
its environment and takes no part in the check, since the closing card that
discloses the check prints after them.

**R6.2**, If the resolved `bin` directory is not on `$PATH` **in the
installing session**, the installer prints an advisory: the Unit 9 rc hook only
takes effect in new shells, so the advisory tells the user to restart their
shell or export `PATH` now. The installer never *silently* edits an rc file,
the only rc edit it makes is Unit 9's announced, marker-fenced block (R9.2).

**Proof artifacts**:

- **Test**: After a successful install into temp prefixes, `<state>/installed`
  exists and lists the installed components with their destinations and hashes.
- **Test**: With the `bin` prefix absent from `PATH`, the advisory is printed;
  with it present, it is not.
- **Test** (R6.1a): a record naming the old component at a path whose bytes
  still match the recorded hash has that file removed on the next install, the
  removal is announced, and a further rerun says nothing (the row is gone).
- **Test** (R6.1a): a record naming the old component whose file the user has
  since replaced keeps the file, byte-for-byte, and reports that it was kept.
- **Test** (R6.1a): when the manifest for *this* run still ships the old
  component, the file it just installed survives and no removal is announced —
  the case that would otherwise leave the host with no switch binary.

### Unit 9 - Shell integration: PATH, shell-init files, completions

The goal: after one install and one new shell, `min` is on `PATH` and
tab-completes, in bash, zsh, and fish. Everything this unit writes is either an
install-record row (so Units 7-8 remove it for free) or a marker-fenced rc
block (so uninstall can strip it precisely).

**R9.1**, After the component loop, the installer **generates** (never
downloads) one init file per shell family under `<data>/shell-init/`:
`bash.sh`, `zsh.sh`, and `fish.fish`. Each file:

- embeds the `bin` directory as resolved **at install time**
  (`${MINIMAL_BIN:-$HOME/.local/bin}`), and
- guards at shell startup: only if the dir exists and is not already in
  `PATH` is it prepended (`case ":$PATH:"` for POSIX shells,
  `fish_add_path --prepend` for fish), so sourcing is idempotent and becomes a
  no-op once the user manages `PATH` themselves.

`zsh.sh` also adds the zsh completions dir (R9.3) to `fpath` and runs
`compinit`, and then **self-heals a lying dump**: `compinit` trusts its cached
`.zcompdump` whenever the dump's (zsh version, completion-file count) header
matches, a check that misses real changes (one completions dir replacing
another with the same file count). If `min` is still unregistered after
`compinit` while the `_min` file exists, `zsh.sh` deletes
`${ZDOTDIR:-$HOME}/.zcompdump` and reruns `compinit`; the file-exists guard
keeps a home without generated completions from rebuilding the dump on every
startup. All three files are regenerated on every run and appended to the
install record (R6.1) with the on-disk digest in **both** hash columns (no
manifest hash exists for generated content), so reruns replace them and
uninstall removes them like any component.

**R9.2**, The installer hooks the rc file of the user's login shell
(`basename "$SHELL"`) with a block sourcing the matching init file, fenced by
the exact markers `# >>> minimal >>>` / `# <<< minimal <<<`:

| shell   | rc file(s)                                                        |
|---------|-------------------------------------------------------------------|
| `bash`  | every existing one of `~/.bashrc`, `~/.bash_profile`; neither exists → create `~/.bashrc` |
| `zsh`   | `${ZDOTDIR:-$HOME}/.zshrc`, created if missing                     |
| `fish`  | `${XDG_CONFIG_HOME:-~/.config}/fish/config.fish`, created if missing |
| other   | `~/.profile` (the POSIX login rc), with the `bash.sh` (POSIX) init |

The markers are the installer's to **own**, not merely to detect: a file whose
marker block already sources the current init file is never touched again
(reruns add nothing), but a marker block with any other content is *stale*,
notably the pre-rewrite installer's, which used the same markers around a line
sourcing `~/.minimal/shim/shell-init/…`, and is replaced (stripped via the
R9.4 filter, then re-appended), or PATH and completions silently break on every
upgraded machine. Either edit is always announced, never silent, and the result
always carries exactly one marker block. The sourced line itself is guarded
(`[ -f … ] && . …` / `if test -f …`), so an rc file that outlives an uninstall
stays harmless.

A *malformed* block, a start marker with no matching end marker, i.e. a hand
edit, is never repaired by force: stripping it would truncate everything from
the marker to end-of-file, and appending after it would set up exactly that
truncation for a later strip. The file is left byte-for-byte untouched and the
installer warns, naming the file and printing the line to add by hand.

The hook is **best-effort and non-fatal**: by the time it runs, the binaries
are already correctly installed, so an rc file that cannot be appended (or a
config dir that cannot be created) must not turn the run into a failure. The
installer prints a warning naming the file (`failed to hook minimal shell
support (… is not writable)`) plus the exact line to add by hand, continues,
and still exits 0, and the R6.2 `PATH` advisory still fires.

**R9.3**, Tab completions are generated by **running the just-installed
binary**, `<bin>/min completions <shell>`, so they always match the installed
version, and are written atomically (temp sibling + `mv`) to each shell's
user-level completion dir:

| shell  | completion file                                                        |
|--------|------------------------------------------------------------------------|
| bash   | `${XDG_DATA_HOME:-~/.local/share}/bash-completion/completions/min`     |
| zsh    | `${XDG_DATA_HOME:-~/.local/share}/zsh/completions/_min` (on `fpath` via `zsh.sh`) |
| fish   | `${XDG_CONFIG_HOME:-~/.config}/fish/completions/min.fish`              |

All three are written regardless of `$SHELL` (covers shell switching), each
recorded in the install record like the init files. The whole step is
**best-effort, warning-not-error**: the binaries are already correctly
installed, and completions regenerate on the next run. One line of the
closing card (R10.4) names the shells that are ready. The same line says what
each other shell lacks. The binary's own warnings and notes print with `-v`
only, and so do the notices below. Specifically:

- an unwritable completion dir (these are shared, user-owned locations that can
  pre-exist unwritable, e.g. a root-owned `~/.config/fish/completions`) is
  probed before generating and skipped with a warning naming the dir;
- failure to execute the binary (or empty output) warns and moves on;
- if `<bin>/min` was not part of the manifest, the step is skipped with a
  notice;
- the shell's own redirection errors are suppressed (writes run in a subshell
  with stderr nulled, a command-level `2>/dev/null` cannot catch them), so the
  user sees the installer's warning, never a raw `Permission denied` line.

Writing the zsh completion file also **drops a pre-existing
`${ZDOTDIR:-$HOME}/.zcompdump`** (announced, best-effort like the rest of the
step): the dump is a pure, regenerable cache, and its staleness check cannot
see `_min` change when the completion-file count stays equal, the upgrade
from the pre-rewrite installer hits exactly that, leaving `min` completion
dead in every new shell until an unrelated `fpath` change. Dropping the cache
forces a real rescan on the next zsh startup (the `zsh.sh` self-heal in R9.1
is the belt-and-braces for dumps that go stale later).

**R9.4**, Uninstall (Units 7-8) undoes shell integration completely:

- the generated init and completion files are ordinary record rows, removed by
  the hash-verified walk (R7.3);
- the marker-fenced block is stripped from every rc file the installer may
  have edited (all candidates from the R9.2 table are tried, `$SHELL` may have
  changed since install; a file without markers is never rewritten), via an
  awk filter to a temp sibling + atomic `mv` (`sed -i` is not portable); a file
  whose start marker lacks its end marker is kept untouched with a warning
  (the filter would otherwise drop everything from the marker to end-of-file),
  and the walk continues to the remaining candidates;
- the emptied `shell-init` and completion dirs (and their possibly
  installer-created parents) are pruned with the same `rmdir`-only discipline
  as R8.1: they are shared locations, never `rm -rf`ed;
- `${ZDOTDIR:-$HOME}/.zcompdump` is dropped (announced), but **only when the
  record shows zsh completions were installed**: the dump is the user's cache,
  and left behind it keeps a `min` registration whose function file is gone,
  so the first `min <tab>` in every new zsh fails with `function definition
  file not found`;
- `--dry-run` composes: it announces the would-be rc strip and removals and
  touches nothing.

**R9.5**, The pre-rewrite installer linked `minimal` and `minctl` in the bin
dir into `~/.minimal/shim/`. This installer places neither name, so after an
upgrade those links dangle, and typing either name fails with "No such file or
directory". An install, an upgrade and an uninstall each remove a `minimal` or
`minctl` symlink in the bin dir **only while it points into
`~/.minimal/shim/`**. Each removal shows in the component table. A link
that points anywhere else, and a file that is not a symlink, belong to the user
and stay. `~/.minimal/shim/` itself is left alone. Uninstall `--dry-run`
announces the removal and touches nothing.

The check reads a relative target from the physical path of the bin dir,
because `..` climbs from where the bin dir really is. It folds `.` and `..` out
of the target by text, so a dangling link still resolves. It matches `$HOME`
both as spelled and as its physical path. A target that only spells the shim
path and then leaves it with `..` is outside the shim. These links are in no
install record, so an uninstall with no record still removes them. That run
then says nothing else is left to uninstall.

**Proof artifacts**:

- **Test**: after an install with `SHELL=/bin/bash`, the three init files exist
  under `<data>/shell-init/`, embed the resolved bin dir, and are listed in the
  install record; sourcing `bash.sh` under plain `sh` prepends the bin dir to
  `PATH` exactly once (a second source does not duplicate it).
- **Test**: a fresh home gets `~/.bashrc` created with exactly one marker-fenced
  block; a rerun adds no second block; with both `~/.bashrc` and
  `~/.bash_profile` pre-existing, both are hooked and user content is preserved.
- **Test**: `SHELL=…/zsh` hooks (and creates) `.zshrc`; `…/fish` hooks
  `config.fish`; an unrecognized shell falls back to `~/.profile`.
- **Test**: an rc file carrying the pre-rewrite installer's marker block
  (sourcing `~/.minimal/shim/shell-init/…`) has it replaced, the run announces
  the replacement, exactly one marker block remains, it sources the current
  init file, no shim reference survives, and user content on both sides of the
  old block is preserved; a rerun then rewrites nothing. A pre-existing
  `.zcompdump` is dropped by that upgrade (announced), and the rerun, with no
  dump present, announces no drop.
- **Test**: with `minimal` linked into `~/.minimal/shim/bin` (dangling) and
  `minctl` linked elsewhere in the bin dir, an install removes `minimal`,
  announces it, and keeps `minctl`. After the link is put back, uninstall
  `--dry-run` announces it and keeps it, and uninstall removes it (R9.5).
- **Test**: an install removes a relative link into the shim and a link that
  names the physical path of a `$HOME` reached through a symlink. It keeps a
  link that leaves the shim through `..`, and a relative link in a symlinked
  bin dir whose physical `..` lands outside the shim. An uninstall with no install record
  announces and keeps the link under `--dry-run` and removes it on the real
  run (R9.5).
- **Test**: the generated `zsh.sh` carries the compinit self-heal (checks
  `_comps[min]` against the `_min` file).
- **Test**: an rc file with a start marker but no end marker is left untouched
  by both install and uninstall, each warns naming the file, appends nothing,
  preserves the content after the stray marker, and exits 0.
- **Test**: with a read-only `~/.bashrc`, the install still exits 0, prints the
  `failed to hook minimal shell support` warning and the manual line, leaves
  the rc file untouched, and still prints the R6.2 PATH advisory.
- **Test**: the bash/zsh/fish completion files exist at their R9.3 paths with
  content produced by the installed binary; a manifest without the `min`
  component skips completions non-fatally, and an unrunnable binary degrades to
  a warning with exit 0.
- **Test**: with one completion dir pre-existing unwritable, the install exits
  0, warns naming that dir, still installs the other shells' completions, and
  leaks no raw shell `Permission denied` error into the output.
- **Test**: `--uninstall` removes the generated files, strips the rc block
  while preserving the user's own rc content, prunes the emptied
  completion/shell-init dirs, and drops the `.zcompdump` cache; `--dry-run`
  announces the strip and the dump drop without editing either. A data-only
  install (no zsh completions in the record) leaves the user's `.zcompdump`
  untouched on uninstall.

### Unit 10 - Presentation

`curl … | sh` is the product's first impression, and it lands on everything
from a modern terminal to a CI log with no terminal at all. This unit fixes
what the run looks like and, more importantly, what it must **not** emit when
nobody is watching. Only R10.1 is a contract; the rest is the shape the
implementation currently takes, recorded so a rewrite does not have to
rediscover it.

**R10.1**, **Degradation.** Presentation degrades along two independent axes,
each probed once at startup:

- *attributes* (bold, dim, and the in-place row rewrite) are emitted **only**
  when stderr is a terminal, `NO_COLOR` is unset **or empty**, and `TERM` is not
  `dumb`. Empty counts as absent per the `NO_COLOR` convention
  (<https://no-color.org>): the variable suppresses only when set to a
  non-empty value;
- *glyphs* (the `▸` marker, `→` arrow, `·` separator, and the mark) are emitted
  only under a UTF-8 locale (`LC_ALL`/`LC_CTYPE`/`LANG`), with ASCII
  stand-ins otherwise. This axis is independent of the first: UTF-8 in a
  redirected log is still fine.

`MINIMAL_INSTALL_PLAIN=1` forces both off. It follows that a run whose stderr
is redirected emits **no escape sequence of any kind** — the property that
keeps CI logs and any future output parsing clean, and the one thing here
worth a regression test.

The closing card's status marks follow the CLI's output rules
(`docs/internal/cli-output.md`, rule 7). A mark prints only when stderr is a
terminal and the glyph axis is on. The marks are a green `✓`, a red `✗` and a
yellow `!`. The colour of a mark needs the attribute axis too. So `NO_COLOR`
and `TERM=dumb` keep the mark and drop the colour. A piped or redirected card
keeps the same words and drops the mark. So each line says on its own
what holds. Apart from the marks, the installer uses attributes only, like the CLI's
prompt theme (`crates/minimal/src/theme.rs`) and the website.

**R10.2**, **Component table.** With `-v`, the component loop prints one row
per component. A row holds the component name in a fixed column, a verb
(`downloading`, `installed`, `current`, `linked`, `kept`, `removed`, …), and
an optional detail (a size, a `$HOME`-relative path). The target line prints
above the table, and the path of the install record prints below it. On a
terminal the installer writes the in-progress row over itself. So a slow
download narrates itself and still leaves one line behind. Elsewhere the
two halves are consecutive lines, which suit a log. Without `-v`, a terminal
with the attribute axis on shows one progress line. The installer writes it
over itself for each component and clears it when the loop ends. A pipe or a
file skips the lines for each component. Either way the first line of the
closing card (R10.4) sums up the run. Output while a row or the progress line
is open closes that line first, so no message lands mid-line. That output is a
warning, the R5.5 prompt or a fatal error. Uninstall prints the same table,
with or without `-v`.

**R10.3**, **The mark.** A first install — no prior install record (R6.1) —
opens with the Minimal mark, character-for-character the one in the README's
session demo (`docs/public/loadout-demo.cast`). Terminal-only and never on an
upgrade: a mark in a log file, or on the fifth rerun of the week, is litter.
The two parts degrade separately along the R10.1 glyph axis: the block mark is
UTF-8 only, because in an ASCII locale it would render as mojibake, while the
wordmark line under it is ASCII-safe (its only glyph is the R10.1 separator,
which has a stand-in) and still prints. So an ASCII-locale terminal opens on
the wordmark line alone rather than on nothing.

**R10.4**, **The closing card.** Every **successful install** ends on a card
naming the first commands to run. It is the last output of the run, after every
bookkeeping note (shell integration, the R6.2 PATH advisory, the AppArmor
advisory). An installer that ends on a filesystem path leaves a new user
without a next step. The card names the version it installed. Under the
version, each line prints only when its fact holds:

- the time the run took, with the count of changed and current files
- the rc file that the run added a line to or updated (R9.2)
- the shell completions (R9.3)
- each part of the host that `min finalize-install` still has to set up,
  and the offer to run it.

When the resolved `bin` directory is off `$PATH` in this session, the card
carries the R6.2 advisory **inside**, above the commands. The rc hook takes
effect only in new shells. Those commands fail to resolve in this one, so the
advisory belongs to the next step. A first install names `min init` and
`min`. Any other run names `min ls` and `min`. The card ends with the update
check's disclosure (R6.1b). The disclosure states only what the check of the
installed version does. Only a successful install prints the card. A failed
install and uninstall mode end without one.

**R10.5**, **The card after an upgrade from 0.7.** When R5.7 finds a 0.7
`min` on disk, the closing card shall also say that Minimal keeps the boxes
from that 0.7 release. Its next commands name `min ls`, which lists them.
When R5.7 made a copy, the same line names the place of the copy. The line
prints with `--skip-state-archive` too, without a copy. Only an upgrade from
0.7 prints the line.

**Proof artifacts**:

- **Test** (R10.1): the harness captures every run to a file, so no run's
  output may contain an ESC byte; asserted on a full install.
- **Test** (R10.4): a fresh install and an up-to-date rerun both end on the
  card, it names `min`, which starts a session box and attaches to it (the
  card named the removed `min session activate --attach .` before BCLI-042),
  and it is still the parting block when the AppArmor advisory is the last
  note before it.
- **Test** (R10.4): a failed install (checksum mismatch) prints no card.
- **Test** (R10.5, `case_state_archive_on_upgrade_from_0_7`): an upgrade from
  0.7.3 says the boxes stay, with the place of the copy. It names `min ls`
  in place of `min init`, and the card is still the last block. An upgrade
  within 0.8 leaves out the line about kept boxes.
- **Test** (R10.2, R10.4, `case_install`): without `-v`, a fresh install
  prints the summary line of the card in place of the component rows and
  the record path. A pipe gets the same lines without status marks. `-v` prints the table, the
  target and the record path, and the card still closes the run.
- **Test** (R2.1a, `case_help_and_usage_errors`): `--help` and `-h` print
  the usage on stdout and exit 0 in either mode, with no fetch. They win
  after an unknown option and after `--version` too. An unknown
  option in either mode exits 2 with no fetch. A misplaced `--uninstall`
  does the same.
- **Not automated**: the harness always redirects its output, so it never
  sees the terminal-only behaviors. These are the attributes, the status
  marks and their colour, the progress line, the in-place row rewrite, and
  the mark (R10.1 to R10.3). A person checks them against a mock bucket before
  release.

## Non-Goals

- **Uninstall.** ~~The install record (R6.1) is written to enable it later; the
  uninstall command itself is out of scope.~~ Now specified below, see
  [Uninstaller](#uninstaller). The install record (R6.1) is the sole authority
  for what to remove.
- **Multi-file / archive components.** v1 handles `kind = file` single files
  and `kind = symlink` links (R5.6) only. The `kind` column reserves room for
  archive kinds without a format break.
- **Signing/verification beyond TLS + SHA-256.** See Security Considerations for
  the future `minisign` path.
- **Windows.** POSIX-sh targets macOS and Linux only.

## Design Considerations

**Why POSIX `sh`, not bash.** macOS ships bash 3.2 (frozen over GPLv3) and
Debian/Ubuntu's `/bin/sh` is `dash`; users are told to pipe to either `bash` or
`sh`. Targeting strict POSIX `sh`, single `=` in `[ ]`, `printf` over
`echo -e`, `case` over `[[ =~ ]]`, no arrays, is the only way one script runs
across all of them. Correctness is enforced in CI (see Verification).

**Why a flat table, not JSON/YAML.** The installer must parse the manifest with
tooling that is always present. `jq` is not installed by default on macOS or
minimal Linux images, so a JSON manifest creates a bootstrap problem;
grep/sed JSON parsing is fragile. A whitespace-delimited table is what `awk`
parses natively with zero dependencies. YAML has no portable CLI parser at all.

**Why not a `source`-able manifest.** Sourcing a fetched `KEY=value` file is
remote code execution, anyone who can write the bucket runs code as the
installer. The manifest is strictly *data*; prefix tokens are mapped through a
`case`, never expanded.

**On-disk hash as the skip oracle.** Comparing the manifest hash against the
actual destination file (R5.1) is more reliable than trusting a recorded state
file, which drifts when a user deletes a binary or a prior run dies mid-install.
A local SHA-256 is far cheaper than the download it avoids.

**Atomic install.** Downloading to a `.tmp` sibling in the destination directory
and `mv`-ing into place makes the swap a same-filesystem atomic rename, so an
interrupted run never leaves a truncated, executable binary. `chmod +x` precedes
the rename so executability appears atomically.

**Source vs destination are distinct columns.** `src` (bucket download path) and
`dest` (on-disk install location) are independent; conflating them into one
field loses information. `src` is bucket-root-relative to keep versioned
artifacts addressable independent of the `stable`/`unstable` pointer.

## Repository Standards

The installer is a standalone shell script (not a Rust crate) plus a small
POSIX-sh test harness. Conventional Commits scope is `installer`. No
architecture record; design rationale is captured above.

## Open Questions

- **Script location and publication.** Where the script lives in-repo and how it
  is published to the bucket root (and under what stable URL the docs cite) is a
  CI/release concern to settle when wiring publication.

## Technical Considerations

- **GCS cache headers.** Mutable pointers (`stable`, `unstable`) must be served
  `Cache-Control: no-cache` (or short max-age); immutable `versions/<V>/…`
  objects should be `public, max-age=31536000, immutable`. Otherwise a CDN/proxy
  serves a stale pointer and users get an old version.
- **Command substitution** strips trailing newlines, so `VERSION=$(fetch …)`
  handles a pointer file's trailing `\n` for free; internal whitespace is caught
  by the R2.2 charset validation.
- **`awk` portability.** Only POSIX awk features are used (`-v`, field vars,
  `NF`, pattern-action) so macOS's BWK awk and GNU gawk behave identically. No
  `gensub`/`\<`/PCRE.
- **Avoided non-portable tools.** `sed -i` (BSD requires an arg, GNU forbids it),
  `grep -P` (no macOS), `readlink -f`/`realpath` (not on older macOS), `stat`
  (incompatible BSD/GNU flags), and GNU `date -d` are not used anywhere. Plain
  flagless `readlink` (used only to verify `symlink` rows, R5.6) is fine: it is
  present on macOS/BSD, GNU coreutils, and busybox, only the `-f` canonicalize
  flag is the portability trap.
- **`mktemp` for the manifest** uses `mktemp -d 2>/dev/null || mktemp -d -t
  minimal` to bridge BSD/GNU template differences, with a `trap … EXIT` cleanup.

## Security Considerations

- **Trust anchor is HTTPS + SHA-256.** TLS (1.2 floor, no redirect downgrade)
  authenticates the bucket in transit; the manifest `sha256` protects each
  artifact against corruption or truncation. This is proportionate for a public
  installer whose bucket is the trust root.
- **Input validation at every boundary.** The target argument (R2.1), the
  fetched version string (R2.2), and every `dest` subpath (R4.2) are validated
  before being used in a URL or filesystem path, closing path-traversal vectors.
  The manifest is treated as data only, no field is ever `eval`ed or expanded.
- **No privilege escalation.** The installer never invokes `sudo` and writes only
  to user-owned directories.
- **Future hardening (out of scope).** To defend against a compromised bucket
  (beyond TLS), the manifest can be signed with `minisign`/`signify` and the
  public key embedded in the script. Deferred until it is in the threat model.

## Verification

1. **Static**: `shellcheck --shell=sh` passes on the installer with no warnings.
2. **Dash conformance**: the installer's test harness runs the script under
   `dash` (and, where available, macOS `/bin/sh`), not just `bash`, in CI.
3. **Unit tests** (Units 1-6, 9, 10) pass against fixture pointer files, manifests,
   and a stubbed bucket/downloader, asserting: downloader/hasher/platform
   selection; target and version validation; field extraction; prefix resolution
   and traversal rejection; skip-on-rerun and checksum-mismatch handling; install
   record and PATH advisory; shell-init generation, rc hooking, and completion
   installation (the `min` CLI fixture is a runnable script, so completion
   generation exercises the real execute-the-binary path); and that a redirected
   run emits no terminal escapes and ends on the closing card (Unit 10).
4. **End-to-end**: against a real (or local mock) bucket, `curl … | sh` installs
   the current `stable` binaries into temp prefixes; a second run performs zero
   downloads; corrupting one on-disk binary makes the next run re-fetch only that
   component.

---

# Uninstaller

## Context

The installer places files (R5) and, after each successful run, records exactly
what it placed: `<state>/installed` holds one **tab-delimited** row per installed
component variant, `component<TAB>dest<TAB>manifest-hash<TAB>installed-hash`, where
`dest` is the **absolute** on-disk path and `installed-hash` is the SHA-256 of the
bytes actually written there (R6.1). On macOS that hash is the *post-signing*
digest of an ad-hoc-signed `bin` file, which deliberately diverges from the
manifest `sha256` (see R5.1 and `install.sh`'s signing note). Uninstall reads only
`dest` and `installed-hash`; the `manifest-hash` column is for the installer's
rerun skip check (R5.1) and is unused here.

That record is a complete, self-contained inventory of the installer's
footprint, downloaded components and the generated shell-init/completion files
alike (Unit 9 records what it writes). An uninstaller does not need the network,
the bucket, the manifest, or even to know which version is installed: it walks
the record and undoes it, then strips the marker-fenced rc block (R9.4), the one
piece of footprint an rc file carries instead of the record. This
mirrors the installer's guiding principle, **the recorded/on-disk hash is the
oracle**, applied in reverse: only remove a file the installer wrote and that is
still byte-for-byte what it wrote.

## Introduction/Overview

Uninstall is a **mode of the same `install.sh` script**, entered with
`--uninstall` as the first argument, so there is one published URL and one script
to maintain and the two modes share environment probing (SHA-256 tool, prefix
resolution) and the path-safety discipline. It is offline: no downloader is
required or invoked.

```sh
curl --proto '=https' --tlsv1.2 -fsSL <URL>/install.sh | sh -s -- --uninstall
# or, if the script is already on disk:
sh install.sh --uninstall [--dry-run] [--force] [--purge]
```

For each recorded component the uninstaller re-hashes the file at `dest` and,
**only if it matches the recorded `installed-hash`**, removes it; a file that is
missing is counted and skipped, and a file whose bytes have changed is left in
place (the user edited or replaced it) unless `--force` is given. It then removes
the record itself and prunes now-empty `minimal`-owned directories. The operation
is idempotent: a second `--uninstall` finds no record and is a clean no-op.

## Goals

1. A single `… | sh -s -- --uninstall` removes every file the installer placed
   for this host, using only the local install record, no network, no bucket,
   no manifest.
2. It never deletes a file the installer did not write, and never a file the user
   has since modified or replaced (unless `--force`).
3. It is idempotent and safe to interrupt: a partial or repeated run never errors
   out and never removes something outside the recorded footprint.
4. `--dry-run` shows precisely what would be removed without touching anything.

## User Stories

- **As a user who wants minimal gone**, I run the documented `--uninstall` line
  and every binary and data file the installer placed is removed, with a summary
  of what went and what was kept.
- **As a user who hand-patched a binary**, I run `--uninstall` and my modified
  file is reported as *kept* (its hash no longer matches the record), not silently
  deleted.
- **As a user reclaiming disk**, I add `--purge` to also delete the `minimal`
  data/state/cache trees, not just the recorded files.

## Demoable Units of Work

### Unit 7 - Uninstall dispatch and record walk

**R7.1**, When the first argument is `--uninstall`, the script enters uninstall
mode **before** target validation (R2.1), `--uninstall` otherwise passes the
target charset and would be fetched as a bogus target. In this mode the downloader
probe (R1.1) is skipped/made lazy: an uninstall must succeed on a host with no
`curl`/`wget`. The SHA-256 tool (R1.2), platform probe (R1.3), and prefix
resolution (R4.1) are still required. `--uninstall` is mutually exclusive with a
target argument.

**R7.2**, The record is located at `<state>/installed` via the same
`resolve_prefix state` used to write it (R6.1), so an `XDG_STATE_HOME` set at
uninstall time resolves identically. If the record is absent, the uninstaller
prints "nothing to uninstall (no install record at …)" and exits **0**, absence
is success, not an error.

**R7.3**, Each record row is parsed with tab as the field separator
(`awk -F'\t'` / `read -r … <TAB>`), never default whitespace splitting, because a
`dest` under a `$HOME` containing spaces is legal. Taking `dest` and
`installed-hash` from each `(component, dest, manifest-hash, installed-hash)` row:

- `dest` **absent** → counted as *already removed*, skipped.
- `dest` is **not a regular file** (a symlink or directory now occupies the
  path) → left in place with a warning; a `file` row only ever wrote a regular
  file, so something else owns this path.
- `dest` present, a regular file, and `sha256(dest) == installed-hash` → removed.
- `dest` present but `sha256(dest) != installed-hash` → the file was modified or
  replaced since install; **left in place** with a warning by default, removed
  only under `--force`.

A row whose hash columns carry `link:<target>` (R5.6) is a symlink the
installer created, and the regular-file rules above invert for it: `dest` is
removed when it is still a symlink whose `readlink` equals `<target>` (removal
is of the link itself, never what it points at); a symlink pointing elsewhere
was retargeted by the user, kept unless `--force`; and anything that is not a
symlink is foreign and always kept.

**R7.4**, The comparison is against the recorded `installed-hash`, **not** the
manifest `sha256` (which the uninstaller does not have offline). This is what
lets a macOS ad-hoc-signed `bin` file, whose on-disk bytes diverge from the
manifest, still match and be recognized as ours.

**Proof artifacts**:

- **Test**: After an install into temp prefixes, `--uninstall` removes every
  recorded file and reports the count; the destinations no longer exist.
- **Test**: A recorded file whose bytes are altered before `--uninstall` is
  **kept** (reported as modified) and removed only when `--force` is added.
- **Test**: A record listing a `dest` that has already been deleted causes
  `--uninstall` to exit 0, counting it as already-removed, with no error.
- **Test**: A recorded symlink is removed by `--uninstall`; one retargeted
  since install is kept and removed only under `--force`; a regular file now
  occupying the recorded path is kept even with `--force`.

### Unit 8 - Record teardown, directory pruning, and purge

**R8.1**, After the walk, the record file is removed **only if the footprint is
fully gone**, every recorded file removed or already absent. If anything was
kept (a modified file under R7.3, or a foreign path), the record is **retained**
so a later `--force` or manual cleanup still has the inventory to work from;
re-running is idempotent because already-removed rows re-classify as
already-absent. Teardown happens after the walk (not before) for the same reason:
an interrupted run leaves the inventory intact for the retry. Then each
`minimal`-owned directory that the installer may have created is removed **only
if empty**, via `rmdir` (never `rm -rf`): the `data`, `state`, and `cache`
prefixes resolve to `.../minimal` subdirectories the installer owns, and the
`bin` prefix (`~/.local/bin`) is shared with other tools so it is `rmdir`ed only
when empty and otherwise left untouched. Pruning failures (a non-empty dir) are
ignored, not fatal.

**R8.2**, `--purge` also removes the `minimal`-owned trees in full,
the resolved `data`, `state`, and `cache` directories and everything under them
(build cache included), because those live at fixed `.../minimal` paths the tool
owns exclusively. `--purge` never touches the shared `bin` directory beyond the
empty-`rmdir` of R8.1, and never removes individual files outside those
`minimal`-owned roots.

The state tree holds every box and its files, so `--purge` asks first. It
asks before it stops a daemon or removes a file. It says that it deletes
every box and its files. Before the trees, it names each box that the
installed `min` lists, with its state and its project. A box without a name
shows its short id. It then lists each tree that exists. The box list comes
from `min box list --all`. That command starts the daemon of the host it
selects, and on the VM provider that boots a VM. It only probes every other
host, and a stopped other host gives the boxes its saved records hold. So
the purge lists boxes only while the host that `min` selects runs, and the
installed `min` names that host's provider. A stopped named VM or other
local host does not keep the boxes from being listed. When the selected
host is not running, one line names that host. When the installed `min`
fails to list the boxes, one line says so. On Linux, `min box list` covers
only the hosts of the provider that `min` selects, and `--purge` deletes the
boxes of the other provider too. So after the boxes, or the line that stands
for them, one line names each host of the other provider whose saved box
records hold a box, and says that `--purge` deletes its boxes too. The
installer finds those boxes in the records under the state trees that
`--purge` deletes, and starts no host and boots no VM to find them. A host
whose records hold no box gets no line. The trees follow these lines.
The purge deletes exactly the trees that it listed. It then asks on the
terminal. `--yes` answers yes and asks nothing. With no terminal and no
`--yes`, it refuses with exit 1 and names `--yes`, and removes nothing. A
"no" also removes nothing, and exits 1. The refusal and the "no" say that
nothing was removed in the same words. An answer that was not typed on a
terminal is followed by a line break, so the next line starts on a line of
its own. A real run prints each tree as it removes it. A dry run (R8.3)
asks nothing.

A plain uninstall keeps the boxes. When it has to end live sessions, it
says so before the R5.5 question, because that question reads like a
deletion. A `--purge` run does not say it.

**R8.3**, `--dry-run` (accepted in uninstall mode) prints each planned removal
and prune, prefixed to make it unmistakable, and touches nothing, no file
removed, record left intact. It composes with `--force`/`--purge` to preview
their effect.

**R8.4**, The run prints a summary: counts of *removed*, *already-absent*,
*kept (modified)*, and *kept (not a regular file)*, plus which directories were
pruned. A run that kept files because they were modified still exits **0** (it did
what was asked); only an unexpected internal failure, or an uninstall that
R8.5 aborts, is non-zero.

**R8.5**, Uninstall removes `min` only after the daemon it runs has stopped,
because with `min` gone nothing the user has left can stop that daemon. The
uninstall exits 1 and removes nothing, `min` and the install record
included, in each of these cases:
- the R5.5 stop is refused: the user answers no, no terminal can be opened,
  or `min host list` fails or leaves out named VMs;
- a forced stop fails, and a follow-up check finds the daemon still running
  or cannot tell whether it runs.

It says whether the daemon still runs, or that this run cannot tell, and it
names one next step for the cause: the stop command with `--force`,
`--force-stop`, or the check to run (`min host list`, or `min version` with
an older `min`). A follow-up check that confirms no daemon runs lets the
uninstall go on. The dry run (R8.3) says that it would stop the daemon only
when one answers, and that it cannot tell when the check does not settle it.

**Proof artifacts**:

- **Test**: After `--uninstall`, `<state>/installed` is gone and an emptied
  `data`/`state` dir is `rmdir`ed, while a `bin` dir still holding an unrelated
  file is left in place.
- **Test** (R8.5): a forced stop that fails while the daemon still answers, a
  check that fails after a failed stop, and a host list that leaves out
  named VMs each exit 1 and keep `min` and the install record. A forced stop
  that fails, followed by a check that confirms no daemon runs, lets the
  uninstall finish.
- **Test**: `--dry-run` against a populated record removes nothing and leaves the
  record; a subsequent plain `--uninstall` then removes everything.
- **Test**: With a stray build artifact under the `cache` prefix, plain
  `--uninstall` leaves the cache tree; `--purge` removes it.
- **Test** (R8.2, `case_uninstall`): with box state on disk, `--purge`
  without a terminal and without `--yes` exits 1. It names `--yes`, lists the
  state tree, and keeps `min` and the box state. A "no" on the terminal keeps
  them too. A "yes" removes the trees and prints each one. `--yes` removes
  them without a question and still lists them. The trees that a purge
  prints as removed are the trees that it listed. With every host running,
  the question names each box with its state and project, before the trees.
  A box without a name shows its short id. A stopped named VM beside a
  running selected host still lets the boxes be listed. A stopped selected
  host or a failed listing gives one line, and the trees still follow. With
  the native provider selected and a VM whose saved records hold a box, the
  boxes that `min` lists come first, then a line that names the VM host. A
  VM whose records hold no box gets no line. With the VM provider selected
  and a native box on disk, the line names the native host. The
  refusal and a "no" each say that nothing was removed in the same words.
  `--purge --dry-run` asks
  nothing. A plain uninstall over live sessions says that it keeps the
  boxes before it asks. A `--purge` run does not say it.

## Non-Goals (uninstaller)

- **Reconstructing the footprint from the manifest.** The local record is the
  only authority. If it is missing, uninstall is a no-op, the uninstaller never
  fetches a manifest and deletes by guessing which paths *would have* been
  written, which could clobber unrelated files at those paths.
- ~~Removing PATH edits.~~ Superseded by Unit 9: the installer hooks rc files
  with a marker-fenced block (R9.2), and uninstall strips exactly that block
  from every candidate rc file (R9.4). User content around the markers is never
  touched.
- **Cross-prefix drift recovery.** If `XDG_*`/`MINIMAL_BIN` differ between install
  and uninstall, the record's **absolute** `dest` paths are still removed
  correctly, but directory pruning (R8.1) targets the *currently* resolved
  prefixes; a stale, differently-resolved empty dir may remain. Surfacing that is
  out of scope.

## Design Considerations (uninstaller)

**Why a mode of `install.sh`, not a separate script.** One published URL, one
script to keep POSIX-clean and shellcheck-green, and direct reuse of
`resolve_prefix`, the SHA-256 wrapper, and the path-safety `case`s. The cost is a
small dispatch at the top of `main`; the alternative, a second script, would
duplicate all of environment probing and drift out of sync.

**Hash-verify before delete.** The symmetric counterpart to the install skip
oracle (R5.1). Removing only files whose current bytes equal what we recorded
writing means a user who replaced a binary with their own build, or whose file
was touched by another tool, never loses data to `--uninstall`. `--force` exists
for the "I know, remove it anyway" case.

**Record deleted last.** Files are removed first, the record last, so an
interrupted run can be re-run: rows already removed re-classify as
*already-absent* (R7.3) and the run completes. Deleting the record first would
strand any not-yet-removed files with no inventory to find them by.

**`rmdir`, never `rm -rf`, for shared paths.** `~/.local/bin` holds other tools'
binaries; an empty-only `rmdir` can never take them. Full-tree deletion is gated
behind explicit `--purge` and confined to the `.../minimal` roots the tool owns.

## Security Considerations (uninstaller)

- **Trust boundary is the local record.** The record lives in the user's own
  `state` dir and lists absolute paths the installer itself wrote through the
  validated `resolve_prefix` + subpath checks (R4). The uninstaller does not
  re-derive paths from any network input. As defense in depth it still refuses to
  remove a `file`-row `dest` that is not a regular file (R7.3), so a symlink
  swapped in at a recorded path is not followed into deleting something else;
  for `link:` rows, removal targets the link itself, `rm` never follows it,
  and only when it still points at the recorded target.
- **No privilege escalation.** Like the installer, uninstall runs as the user and
  writes only under user-owned prefixes; it never invokes `sudo`.
- **`--force`/`--purge` are opt-in.** The destructive behaviors (removing modified
  files; deleting whole `minimal` trees) require an explicit flag; the default is
  the conservative, hash-verified removal of the exact recorded footprint.

## Verification (uninstaller)

1. **Static/conformance**: the same `shellcheck --shell=sh` and `dash` CI gates
   cover the added uninstall path.
2. **Unit tests** (Units 7-8): dispatch and record-absent no-op; hash-verified
   removal; modified-file keep vs `--force`; already-absent idempotency;
   non-regular-file refusal; record teardown and empty-dir pruning; `--dry-run`
   removing nothing; `--purge` clearing the owned trees; rc-block stripping and
   shell-integration teardown (R9.4).
3. **End-to-end**: `install` into temp prefixes, then `--uninstall` leaves the
   prefixes free of every recorded file and removes the record; a second
   `--uninstall` is a clean no-op exiting 0.
