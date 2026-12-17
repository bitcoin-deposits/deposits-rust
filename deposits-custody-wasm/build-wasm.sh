#!/usr/bin/env bash
# Build the web wallet's custody module into deposits-web/wallet/vendor, in the builder image of
# deposits-audit-wasm (clang, wasm-bindgen-cli). NO_DOCKER=1 uses the host's own tools instead:
# clang, rustc's wasm32-unknown-unknown target and wasm-bindgen-cli 0.2.114.
set -euo pipefail
cd "$(dirname "$0")/.."

IMAGE=deposits-wasm-builder
OUT=deposits-web/wallet/vendor
# the workspace's own versions of what it depends on
cp Cargo.lock deposits-custody-wasm/Cargo.lock
BUILD="set -e
  cargo build --release --manifest-path deposits-custody-wasm/Cargo.toml --target wasm32-unknown-unknown
  wasm-bindgen --target web --no-typescript --out-dir $OUT \
    \$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/deposits_custody_wasm.wasm
  ls -la $OUT/deposits_custody_wasm*"

if [ -n "${NO_DOCKER:-}" ]; then
  export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target-wasm}"
  bash -c "$BUILD"
else
  docker build -t "$IMAGE" deposits-audit-wasm/
  docker run --rm -v "$PWD":/work -w /work -v deposits-cargo-cache:/usr/local/cargo/registry \
    -e CARGO_TARGET_DIR=/work/target-wasm "$IMAGE" bash -c "$BUILD"
fi
