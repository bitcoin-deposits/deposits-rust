#!/usr/bin/env bash
# Build the web wallet's custody module into deposits-web/wallet/vendor, in the builder image of
# deposits-audit-wasm (clang, wasm-bindgen-cli). NO_DOCKER=1 uses the host's own tools instead.
#
# The module in the repository was built with NO_DOCKER=1 by rustc 1.99.0 (b940084d7) with its
# wasm32-unknown-unknown target, Debian's clang 16.0.6 (CC_wasm32_unknown_unknown=clang-16,
# AR_wasm32_unknown_unknown=llvm-ar-16) and wasm-bindgen-cli 0.2.114, under the Cargo.lock of the
# commit it is in. Other versions give other bytes. So does another place for the tree, though no
# path of it is in the module: with NO_DOCKER=1 the tree is named /work and cargo's home
# /usr/local/cargo in what is compiled, as they are in the image, but cargo tells the crates of the
# tree apart by where they are, and the order of what is in the module follows. The commit that
# brought the module says where it was built. Where CARGO_TARGET_DIR is changes nothing.
set -euo pipefail
cd "$(dirname "$0")/.."

IMAGE=deposits-wasm-builder
OUT=deposits-web/wallet/vendor
# The workspace's own versions of what it depends on: without them cargo takes the kaitai runtime's
# newest commit, where the package has another name, and stops.
cp Cargo.lock deposits-custody-wasm/Cargo.lock
BUILD="set -e
  cargo build --release --manifest-path deposits-custody-wasm/Cargo.toml --target wasm32-unknown-unknown
  wasm-bindgen --target web --no-typescript --out-dir $OUT \
    \$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/deposits_custody_wasm.wasm
  ls -la $OUT/deposits_custody_wasm*"

if [ -n "${NO_DOCKER:-}" ]; then
  export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target-wasm}"
  CARGO_DIR="${CARGO_HOME:-$HOME/.cargo}"
  export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$PWD=/work --remap-path-prefix=$CARGO_DIR=/usr/local/cargo"
  export CFLAGS_wasm32_unknown_unknown="${CFLAGS_wasm32_unknown_unknown:-} -ffile-prefix-map=$PWD=/work -ffile-prefix-map=$CARGO_DIR=/usr/local/cargo"
  bash -c "$BUILD"
else
  docker build -t "$IMAGE" deposits-audit-wasm/
  docker run --rm -v "$PWD":/work -w /work -v deposits-cargo-cache:/usr/local/cargo/registry \
    -e CARGO_TARGET_DIR=/work/target-wasm "$IMAGE" bash -c "$BUILD"
fi
