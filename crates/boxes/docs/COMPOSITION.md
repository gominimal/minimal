# Box composition

Composition turns the user's loadouts, the project's entry and the packages
the project uses into one `Composition`: the variables, attachments, packages and
lifecycle hooks a box starts with. The work is split between `min` and
`minimald`. The types and the gate code are in this crate: `client::` for
the client side, `daemon::` for the daemon side and `core::compose` for the
parts both share. The client drives the sequence in `start_entry`
(`crates/minimal/src/cmd/boxes/create.rs`). The daemon side is in
`crates/minimald/src/box_actor/setup.rs`, `box_manager/composables.rs` and
`rpc.rs`.

## The sequence

Code comments call these four steps Phase 1 to Phase 4.

1. The client composes the user's loadouts. `UserComposer::compose` gates
   them against the user policy and produces a `WireContribution`, which also
   carries the project entry the client expanded. The client sends
   `CreateSession`, uploads the project directory into the box's workspace
   (`WorkspaceFilesTarZst`), and sends `ConfigureLoadout` with the
   contribution.
2. The daemon reads the project file from the uploaded workspace, resolves
   the package graph, and collects the project's and the packages'
   contributions (`build_composables`). `SessionComposer::compose` returns
   `Ready` when the daemon collected no variables, attachments or hooks.
   Otherwise it returns `Pending` with a `ContributionResponse` that lists
   each of them by `PendingId`, and the daemon keeps a `PendingComposeState`
   on the box actor.
3. The client gates the pending items (`client::handler::handle_response`)
   and sends one `ContributionVerdict` with `SubmitVerdict`.
4. The daemon applies the verdict (`resume_from_verdict`) and writes the
   record as `Materializing`. The client uploads the approved attachment files
   (`WorkspaceAttachmentsTarZst`) and the hook scripts, then sends
   `FinalizeSession`. Finalize checks that the attachment upload finished when
   the composition has attachments, and that the script upload finished when a
   hook needs a staged script. It checks that every composed package
   resolves, and steps aside with a warning when that check passes its
   deadline or has no package graph to read. Then it copies the attachments
   into the box's home, runs the `on_activate` hooks and writes the record
   as `Active`.

The `Ready` path also writes `Materializing` and needs the same finalize.

## Rules the code depends on

- The daemon never runs the user policy. Every variable, attachment and hook the
  daemon collects goes to the client as a pending item. Packages have no
  verdict: they stay in the daemon's pending state and join the composition
  as they are.
- A package cannot supply an attachment, or a variable whose value comes from the
  user's environment. The daemon drops both before it builds the pending
  list (`drop_package_supplied_attachments_and_user_data_vars`). The hooks
  policy denies any hook whose source is a package.
- The daemon loads the package graph on the box's behalf. A `dir` link in
  the project must name a directory inside the workspace, and a `dir` link
  in a repository's layer must name a directory inside that repository's
  checkout. In both, `..` is resolved by name and kept inside, and no
  directory on the way may be a symlink. A `repo` that git reaches without
  the network (a path, `file://`, a remote helper) is refused. Every
  layer's `minimal.toml` is read beneath the workspace or the checkout it
  comes from. A network URL is fetched over the network even when its host
  is the daemon's own machine.
- The client resolves inherited variables against the user's environment.
  The daemon composer uses `deferring_env` and never reads its own
  environment for them.
- A loadout's bare `{ inherit = true }` that the host has not set is dropped
  with a warning. The same declaration from the project or a package fails
  the start. Users see this difference, and
  `docs/reference/minimal-dot-toml.md#inherit-divergence` documents it.
- A variable whose value is a literal, or a default that an unset
  `inherit` fell back to, has `carries_user_data == false` and is approved
  without a policy check. Only values read from the user's environment are
  gated. The bit crosses the wire on `WireResolvedVar`.
- An item from a user loadout passes the `allow` step without a rule, but
  `deny` and `ignore` still apply to it. The loadout gate therefore never
  prompts.
- Hooks are decided per project root, so a project with several hooks
  prompts once.
- A verdict names each item by `PendingId`. Items the policy decides come
  first in input order and prompted items come last, so the daemon matches
  by id, never by position. A verdict that names a variable's id twice is
  refused. An attachment whose glob matches several files has one entry for each
  file under the same id, and a verdict that repeats an id with the same
  host path is refused.
- A verdict the daemon cannot apply returns `BoxStep::Fault` and leaves the
  box resumable, because the daemon applies a clone of the pending state.
- A second `ConfigureLoadout` while a pending state exists is refused with
  `WouldBlock`, because it would invalidate the ids the client holds.
- The pending state and the composition live in memory. At start the daemon
  deletes every `Pending` and `Materializing` record
  (`reap_unresumable_records`). Finalize refuses a `Materializing` box whose
  actor holds no composition.
- Attach refuses a box that is not `Active` (`AttachError::BoxPending`).
  `FinalizeSession` on an `Active` box succeeds and does nothing, so a client
  can retry it.
- Conflicts are checked after the gate, so an `ignore` rule can drop one
  side of a conflict. Two variables with one name and different values
  conflict. Two attachments with one destination and different sources conflict,
  and so do two destinations where one is a directory prefix of the other.
  A conflict fails the composition.
- An attachment destination is relative to the box user's home. A leading `~/` is
  removed, and an absolute path or a `..` component is refused.
- Attachments are copied into the home once, at finalize. A later attach does
  not copy them again, so changes made in the box stay.

## The attachment and hook-script uploads

`unpack_tar_zst_into` in `crates/minimald/src/rpc.rs` unpacks both the
attachment upload and the hook-script upload.

- Each upload unpacks into its own staging directory,
  `<dir>.upload.<nanos>.tmp`, next to its target directory (`attachments/` or
  `hooks/`).
- An entry is refused when its path is absolute, contains `..`, equals the
  ready marker's name, or is not a regular file. An attachment entry over 1 GiB
  (`MAX_ATTACHMENT_ENTRY_BYTES`) is refused before any memory is allocated for
  it. Bodies in flight share a 1 GiB budget (`MAX_UNPACK_INFLIGHT_BYTES`).
- After a clean stream end the daemon takes that upload's lock
  (`attachments_upload_lock` or `hook_scripts_upload_lock`), swaps the staging
  tree into place with `renameat2(RENAME_EXCHANGE)`, and writes that
  upload's marker (`.attachments_ready` or `.hooks_ready`) last. An upload that
  fails before the swap leaves the target directory as it was.
  If the marker write fails after the swap, the new tree is in place
  without its marker and the upload returns an error. The lock covers only
  the swap and the marker, not the unpack.
- `renameat2` is a Linux system call. The code calls it through
  `common::renameat2`, because `nix` provides its wrapper only for glibc
  targets and the guest `minimald` is built for musl.

## Tests

- `just test` runs this crate's tests on Linux and on macOS. The client flow
  tests are `crates/boxes/tests/client_flow1.rs` and `client_flow2.rs`.
- The daemon side is tested in `minimald`, which builds only on Linux. On
  macOS, `just test-cross` runs those tests.
- `just e2e` runs the whole start sequence against a real daemon.
