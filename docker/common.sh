# Shared by build-mac.sh and build-linux.sh; not meant to be run directly.
#
# Builds the image from docker/Containerfile (podman caches the layers, so
# this is quick after the first time) and runs a command in it with the
# repository mounted at /src. Everything the build writes stays below
# target/podman/: the Cargo target dir, the crate download cache, and the
# zig and cargo-zigbuild caches.

set -eu
repo=$(cd "$(dirname "$0")/.." && pwd)
image=localhost/peeptree-build

build_image() {
    podman build -t "$image" -f "$repo/docker/Containerfile" "$repo/docker"
}

# in_container COMMAND... : run in /src as the calling user, so the files it
# creates belong to you and not to a subordinate uid.
in_container() {
    mkdir -p "$repo/target/podman/home"
    podman run --rm \
        --userns=keep-id \
        --security-opt label=disable \
        -v "$repo:/src" \
        -w /src \
        -e HOME=/src/target/podman/home \
        -e CARGO_HOME=/src/target/podman/cargo-home \
        -e CARGO_TARGET_DIR=/src/target/podman \
        -e ZIG_GLOBAL_CACHE_DIR=/src/target/podman/zig-cache \
        "$image" "$@"
}
