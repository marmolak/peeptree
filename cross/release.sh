#!/bin/sh
# Build release tarballs into dist/: macOS arm64 and a static Linux x86_64
# binary (musl). Needs: rustup targets aarch64-apple-darwin and
# x86_64-unknown-linux-musl, zig, cargo-zigbuild.
set -eu
cd "$(dirname "$0")/.."
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1)
export MACOSX_DEPLOYMENT_TARGET=${MACOSX_DEPLOYMENT_TARGET:-27.0}
rm -rf dist
mkdir -p dist
for target in aarch64-apple-darwin x86_64-unknown-linux-musl; do
    cargo zigbuild --release --target "$target"
    name="flatmount-$version-$target"
    mkdir "dist/$name"
    cp "target/$target/release/flatmount" README.md LICENSE "dist/$name/"
    tar -C dist -czf "dist/$name.tar.gz" "$name"
    rm -r "dist/$name"
done
(cd dist && sha256sum -- *.tar.gz > SHA256SUMS)
cat dist/SHA256SUMS
