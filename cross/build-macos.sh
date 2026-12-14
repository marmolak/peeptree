#!/bin/sh
# Cross-build peeptree for macOS from Linux. Needs: rustup target
# aarch64-apple-darwin, zig, cargo-zigbuild 0.25+ (0.23 ignores
# MACOSX_DEPLOYMENT_TARGET=27.0 and links for macOS 15).
# fuser loads macFUSE's MFMount framework at run time, so nothing from
# macFUSE is needed to build.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
target=${1:-aarch64-apple-darwin}
# fuser 0.20's FSKit backend needs macOS 27 anyway.
export MACOSX_DEPLOYMENT_TARGET=${MACOSX_DEPLOYMENT_TARGET:-27.0}
cd "$here/.."
cargo zigbuild --release --target "$target"
echo "built target/$target/release/peeptree"
