#!/usr/bin/env sh
# Check the verified crates at a tighter resource limit than the lane's, under
# six solver seeds: the check scripts/verus.sh's header says each change passes
# before it lands. A proof whose cost has drifted toward the limit, or that
# passes only at one seed, fails here before it fails the lane.
#
# Each run is scripts/verus.sh itself, at VERUS_RLIMIT=0.2 and one VERUS_SEED,
# so the version and file checks, the flags, the verified counts its `expect`
# lines pin and the locks are the lane's, kept in one place. verus.sh passes the
# seed to z3 as `--smt-option smt.random_seed=N`, the option the pinned
# release's `verus --help` names for it ("Set an SMT option (e.g.
# smt.random_seed=7)").
#
# The seeds are fixed so a result can be repeated. z3's default seed is 0, the
# one the lane runs at, so none of these repeats it.
#
# Fails closed: every seed is run, and the script fails if any run fails (another
# count, any error, or any failure verus.sh reports).

set -eu

SEEDS="1 2 3 4 5 6"
root="$(cd "$(dirname "$0")/.." && pwd)"
failed=""

for seed in $SEEDS; do
    echo "verus-seeds.sh: seed $seed, rlimit 0.2"
    if ! VERUS_RLIMIT=0.2 VERUS_SEED="$seed" "$root/scripts/verus.sh"; then
        failed="$failed $seed"
    fi
done

if [ -n "$failed" ]; then
    echo "verus-seeds.sh: FAILED at rlimit 0.2 with seed(s):$failed" >&2
    exit 1
fi
echo "verus-seeds.sh: every seed passed at rlimit 0.2 ($SEEDS)"
