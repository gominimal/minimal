#!/usr/bin/env bash
# Run the TPM proofs of Minimal's sealed store:
# crates/bep/tests/sealed_store_tpm_integration.rs.
#
# The proofs are #[ignore] and build only with the `tpm-seal` feature of
# `bep`, which links the system's tpm2-tss libraries through `tss-esapi`.
# Each proof starts a userspace swtpm of its own and reaches it over its
# TCP TCTI. Needs `swtpm` on PATH and the tpm2-tss development files
# (Debian and Ubuntu: `apt-get install swtpm swtpm-tools libtss2-dev`).
# Needs no tpm2-tools.
#
# scripts/bep-tpm-integration.sh runs this script after its own proofs, so
# the CI lane ci-linux-native runs it; `just test-tpm-seal` runs it here.
set -euo pipefail

cd "$(dirname "$0")/.."

if ! command -v swtpm >/dev/null; then
    echo "error: swtpm is not on PATH. On Debian and Ubuntu: sudo apt-get install swtpm swtpm-tools libtss2-dev" >&2
    exit 1
fi

# --no-tests=fail reds the run if the filter ever matches nothing.
cargo nextest run -p bep --features tpm-seal --locked --profile ci \
    --run-ignored all --no-tests=fail -E 'binary(sealed_store_tpm_integration)'
