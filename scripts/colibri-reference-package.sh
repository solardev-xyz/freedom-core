#!/usr/bin/env bash
# Builds the Colibri package vectors/colibri.json is recorded from
# (vectors/generator/colibri.js: COLIBRI_VERSION, C4W_SHA256) into
# <node_modules>/@corpus-core/colibri-stateless.
#
# No published package has this code yet: it is upstream's `dev` at
# 717b724d8 with freedom-colibrid's fork commits (solardev-xyz/
# colibri-stateless, branch freedom/colibri-3.2.5-dev-717b724), the code of
# the coming 3.2.5 release before its tag (freedom-browser #1541). It is
# built as upstream's .github/workflows/bindings-emscripten.yml builds the npm
# package, in a pinned Emscripten 4.0.3 image, always at /src (the build
# records its source path), without the native addon, and its package.json's
# version is set to 3.2.5, as that workflow sets a tag's. The build is
# reproducible: the generator checks c4w.wasm by digest. Once v3.2.5 is on
# npm, the reference installs that instead and this script goes.
#
# Usage: scripts/colibri-reference-package.sh <node_modules dir>
# Needs git, docker (linux/amd64 images) and node.
set -euo pipefail

FORK=https://github.com/solardev-xyz/colibri-stateless
COMMIT=dcb0a1e06562759a2ba4a9bffc731cf275ec086e
C4_VERSION=3.2.5-dev.717b724
PACKAGE_VERSION=3.2.5
IMAGE=emscripten/emsdk:4.0.3@sha256:8dd584d0b33bfae94f57cc000adf02d94621aaf94b848371d98a24b891b84ee5

out=${1:?usage: colibri-reference-package.sh <node_modules dir>}
work=$(mktemp -d)
# The container builds as root and opens the tree's modes when it exits,
# whatever the build's outcome, so the host can remove it; the trap keeps
# the script's own exit status.
trap 'status=$?; rm -rf "$work" 2>/dev/null || true; exit $status' EXIT

git init -q "$work/src"
git -C "$work/src" fetch -q --depth 1 "$FORK" "$COMMIT"
git -C "$work/src" checkout -q --detach FETCH_HEAD
test "$(git -C "$work/src" rev-parse HEAD)" = "$COMMIT"

docker run --rm --platform linux/amd64 -v "$work/src:/src" -w /src -e C4_VERSION="$C4_VERSION" "$IMAGE" bash -c '
  set -euo pipefail
  # What the build writes, opened to the host whatever the outcome (the
  # checkout itself belongs to the host already); never a reason to fail.
  trap "chmod -R a+rwX /src/build /src/bindings/emscripten 2>/dev/null || true" EXIT
  emcmake cmake -B build -DWASM=true -DWASM_EMBED=OFF -DCLI=false -DTEST=false -DCURL=false \
    -DCHAIN_OP=ON -DCMAKE_BUILD_TYPE=MINSIZREL -S . > /tmp/configure.log 2>&1 || { tail -50 /tmp/configure.log; exit 1; }
  cmake --build build > /tmp/build.log 2>&1 || { tail -80 /tmp/build.log; exit 1; }'

package="$out/@corpus-core/colibri-stateless"
rm -rf "$package"
mkdir -p "$out/@corpus-core"
cp -R "$work/src/build/emscripten" "$package"
rm -rf "$package/node_modules"
node -e '
  const fs = require("node:fs");
  const file = process.argv[1];
  const pkg = JSON.parse(fs.readFileSync(file, "utf8"));
  pkg.version = process.argv[2];
  fs.writeFileSync(file, JSON.stringify(pkg, null, 2) + "\n");
' "$package/package.json" "$PACKAGE_VERSION"
echo "colibri reference package: $package"
shasum -a 256 "$package/c4w.wasm" 2>/dev/null || sha256sum "$package/c4w.wasm"
