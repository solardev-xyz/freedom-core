#!/bin/sh
# Cargo's runner for the iOS simulator targets (design 0018): runs a test
# binary inside a booted simulator, on the Mac's own files.
#
#   IOS_SIMULATOR=<udid, or "booted" by default>
#   CARGO_TARGET_AARCH64_APPLE_IOS_SIM_RUNNER=scripts/ios-simulator.sh
#
# A spawned process gets only the variables named SIMCTL_CHILD_*, so each one
# a test reads is passed on under that name.
set -eu
for name in $(env | sed -n 's/^\([A-Za-z_][A-Za-z0-9_]*\)=.*/\1/p'); do
  case "$name" in
    CARGO* | FREEDOM_* | RUST_* | TMPDIR | HOME | CI)
      eval "export SIMCTL_CHILD_$name=\"\${$name}\"" ;;
  esac
done
exec xcrun simctl spawn "${IOS_SIMULATOR:-booted}" "$@"
