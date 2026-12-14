#!/bin/sh
# Build static (musl) Linux binaries of peeptree for x86_64 and arm64. Runs on
# any podman host; the build happens in a Linux container.
#   docker/build-linux.sh                              # x86_64 and arm64
#   docker/build-linux.sh x86_64-unknown-linux-musl    # just one
# Results: target/podman/<target>/release/peeptree
. "$(dirname "$0")/common.sh"

targets=${*:-x86_64-unknown-linux-musl aarch64-unknown-linux-musl}
build_image
for target in $targets; do
    in_container cargo zigbuild --release --target "$target"
    echo "built target/podman/$target/release/peeptree"
done
