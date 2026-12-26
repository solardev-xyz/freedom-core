#!/bin/sh
# The engine as an iOS app links it (design 0018), tested in a simulator:
# the unit tests of the crates it is made of, and the engine in a process of
# its app's (tests/embed.rs). Needs Xcode with an iOS simulator, and Rust's
# aarch64-apple-ios-sim target.
#
#   scripts/ios-tests.sh               # boots an iPhone, and leaves it so
#   IOS_SIMULATOR=<udid> scripts/ios-tests.sh
set -eu
cd "$(dirname "$0")/.."

if [ -z "${IOS_SIMULATOR:-}" ]; then
  IOS_SIMULATOR=$(xcrun simctl list devices available -j | python3 -c '
import json, re, sys
runtimes = json.load(sys.stdin)["devices"]
version = lambda name: [int(n) for n in re.findall(r"\d+", name)]
ios = sorted((n for n in runtimes if ".iOS-" in n), key=version, reverse=True)
phones = [d["udid"] for n in ios for d in runtimes[n] if d["name"].startswith("iPhone")]
sys.exit("no iPhone simulator is installed") if not phones else print(phones[0])
')
fi
export IOS_SIMULATOR
xcrun simctl bootstatus "$IOS_SIMULATOR" -b >&2

# Not here: the tests that run mkfifo, a tool the simulator doesn't have.
# They run on macOS, whose files these are.
CARGO_TARGET_AARCH64_APPLE_IOS_SIM_RUNNER="$PWD/scripts/ios-simulator.sh" \
  exec cargo test --locked --target aarch64-apple-ios-sim --all-features \
  -p fc-store -p fc-service -p freedom-cored --lib --test embed "$@" -- \
  --skip confine::dir::tests::anything_but_a_directory_is_refused \
  --skip file::tests::a_bounded_read_refuses_a_fifo_and_a_symlink \
  --skip fsx::tests::a_fifo_or_a_symlink_is_refused_without_waiting \
  --skip payments_store::tests::what_the_import_cannot_read_stays_at_the_profiles_root \
  --skip profile::preconditions::tests::a_generation_that_is_a_link_or_a_special_file_is_unknown \
  --skip profile::preconditions::tests::a_lock_is_looked_up_without_following_or_waiting
