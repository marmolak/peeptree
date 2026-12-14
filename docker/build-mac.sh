#!/bin/sh
# Cross-build peeptree for macOS 27+ on Apple Silicon (arm64). Runs on any
# podman host (Linux, or a Mac with podman machine): the build itself happens
# in a Linux container, with zig as the linker, so no macOS SDK is needed.
# Result: target/podman/aarch64-apple-darwin/release/peeptree
. "$(dirname "$0")/common.sh"

target=aarch64-apple-darwin
# fuser 0.20 needs the FSKit backend of macOS 27.
macos=27.0
build_image
in_container env MACOSX_DEPLOYMENT_TARGET=$macos sh -euc '
    cargo zigbuild --release --target '"$target"'
    bin=$CARGO_TARGET_DIR/'"$target"'/release/peeptree
    # cargo-zigbuild before 0.25 ignored MACOSX_DEPLOYMENT_TARGET=27.0 and
    # linked for macOS 15; such a binary would start where mounting cannot work.
    objdump=$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n "s/^host: //p")/bin/llvm-objdump
    minos=$("$objdump" --macho --private-headers "$bin" | sed -n "s/^ *minos //p")
    if [ "$minos" != "$MACOSX_DEPLOYMENT_TARGET" ]; then
        echo "minimum macOS is $minos, expected $MACOSX_DEPLOYMENT_TARGET" >&2
        exit 1
    fi
'
echo "built target/podman/$target/release/peeptree (macOS 27+, arm64)"
