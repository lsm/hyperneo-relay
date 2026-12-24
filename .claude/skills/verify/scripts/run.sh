#!/bin/sh
# Runs two-ends.ts with the ends that setup.sh built. Takes the options of two-ends.ts.
# VERIFY_OUT_E or VERIFY_OUT_P takes that end from another build. Runs can go side by side.
set -eu
: "${VERIFY_OUT:?set VERIFY_OUT to the directory setup.sh built into}"
out=$(cd "$VERIFY_OUT" && pwd)
exec env -i PATH="$PATH" HOME="$HOME" TMPDIR="${TMPDIR:-/tmp}" NODE_ENV=test \
  E_OUT="${VERIFY_OUT_E:-$out}" P_OUT="${VERIFY_OUT_P:-$out}" node "$out/run/two-ends.ts" "$@"
