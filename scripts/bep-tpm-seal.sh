#!/usr/bin/env bash
# Run the TPM proofs of Minimal's encrypted file store:
# crates/bep/tests/file_store_tpm_integration.rs.
#
# The proofs are #[ignore]. Each proof starts a userspace swtpm of its own
# and sends its commands to the swtpm's TCP port. Needs `swtpm` on PATH
# (Debian and Ubuntu: `apt-get install swtpm swtpm-tools`). Needs no
# tpm2-tools and no tpm2-tss library.
#
# The file name ends in `_tpm_integration`, so scripts/bep-tpm-integration.sh
# runs the same proofs, and the CI lane ci-linux-native with it. That script
# also needs tpm2-tools; `just test-tpm-seal` runs these proofs alone.
set -euo pipefail

cd "$(dirname "$0")/.."

if ! command -v swtpm >/dev/null; then
    echo "error: swtpm is not on PATH. On Debian and Ubuntu: sudo apt-get install swtpm swtpm-tools" >&2
    exit 1
fi

# --no-tests=fail reds the run if the filter ever matches nothing.
cargo nextest run -p bep --locked --profile ci \
    --run-ignored all --no-tests=fail -E 'binary(file_store_tpm_integration)'
