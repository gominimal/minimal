#!/usr/bin/env bash
#
# check-attachment-names.sh — the word "patch" does not name a box's attachments.
#
# WHY: a box's attachments (the files and directories copied or mounted into it) were once
# called patches. The name was renamed, and an old word that comes back in new code splits one
# thing across two names. This gate fails a line in the box crates or the user docs that says
# patch where it means an attachment.
#
# Names that keep the word because they mean something else:
#   * the package patch ledger (`.patch` files, `patches[]` of a build spec, `PatchedBuild`,
#     `patched_slot`, `patched-build`)
#   * the Cargo `[patch]` table and a semver patch number
#   * the `[patches]` table of user_policy.toml
#   * the `patches` directory and `.patches_ready` marker a box's workspace keeps on disk
#   * `.minimal-patch`, the sandbox's staging mount
#   * the `patchrepo` test fixture and the `patch` package of the default loadout
#   * the old key names `patches` and `patch`, which a config still accepts as aliases
#
# Usage: scripts/check-attachment-names.sh   (run from anywhere in the checkout)
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
cd "$root"

scope=(
  crates/boxes crates/mctx crates/mip crates/mfile crates/minimald crates/minimald-rpc
  crates/minimal crates/minimal-client crates/minvmd crates/sandbox
  docs/reference docs/how-to docs/concepts docs/guide
)

# These occurrences of the word are fine. Each is removed from a line before the line is checked,
# so an allowed occurrence never hides another one on the same line.
# shellcheck disable=SC2016
kept='rename\(patches\.tmp → patches\)|[Pp]atched switch|TSI patchset|\[patches\]|\[patch[.\]]|\[patches"|patches\.(dir|file)|patch\.(dir|file)|[A-Za-z_.]*\.patch\b|patches_ready|<workspace>/patches[./A-Za-z_<>]*|patches\.(tmp|upload)[A-Za-z_.<>]*|minimal-patch|patchrepo|"patch"|[Pp]atched[- _]?(build|pkg|slot)|PatchedBuild|patched_(build|slot)|unpatched|[A-Za-z_]*[Dd]ispatch[A-Za-z_]*|patch_ledger|"patches"|"patch|alias = "patch|rename = "patches"|no patches section|dash-patched|old_patches_field|patches = \[\]|\{minor\}\.\{patch\}|, patch\)|`patches`|`patch`|patches/|\b(patches|patch) (key|table)[^.]*alias'
# A line that says what an old name is for is fine whole.
describes_old_name='older name|old name|still parses|still accepted|as aliases?'

status=0
while IFS= read -r hit; do
  line="${hit#*:*:}"
  if grep -Eq "$describes_old_name" <<<"$line"; then
    continue
  fi
  rest="$(sed -E "s#$kept##g" <<<"$line")"
  if ! grep -qi 'patch' <<<"$rest"; then
    continue
  fi
  echo "$hit"
  status=1
done < <(git grep -n -i -I -E 'patch' -- "${scope[@]}" ':!*.lock' ':!crates/mctx/testdata' ':!*/fuzz/*' ':!crates/minimal/src/default-loadout.toml' ':!crates/mfile/src/legacy.rs' ':!crates/minimald/src/build_boxes' ':!crates/minimald/src/guest.rs' ':!docs/reference/build-specs.md' || true)

if [ "$status" -ne 0 ]; then
  echo "error: the lines above say patch where a box's attachment is meant." >&2
  echo "Say attachment, or add the name to the kept list in scripts/check-attachment-names.sh." >&2
fi
exit "$status"
