#!/usr/bin/env bash
# Build the explorer audit wasm module inside the clang-equipped builder image
# and emit the wasm-bindgen `--target web` glue + .wasm into the explorer.
#
# Output: deposits-web/explorer/wasm/{deposits_audit_wasm.js,*_bg.wasm}
#
# Run from the repo root. Requires Docker (for clang to compile secp256k1's C
# to wasm). The first run builds the image (compiles wasm-bindgen-cli); reruns
# reuse it and the mounted cargo registry cache.
set -euo pipefail
cd "$(dirname "$0")/.."

IMAGE=deposits-wasm-builder
OUT=deposits-web/explorer/wasm

# The workspace's own versions: without them cargo takes the kaitai runtime's newest commit, where
# the package has another name, and stops.
cp Cargo.lock deposits-audit-wasm/Cargo.lock

# NO_DOCKER=1: with the host's own clang, rustc and wasm-bindgen. The committed module was built so
# with rustc 1.95.0, clang 16.0.6 and wasm-bindgen 0.2.114 (the bytes depend on them and on the path).
if [ "${NO_DOCKER:-}" = 1 ]; then
  export CC_wasm32_unknown_unknown="${CC_wasm32_unknown_unknown:-clang}"
  cargo build --release --manifest-path deposits-audit-wasm/Cargo.toml \
    --target wasm32-unknown-unknown
  wasm-bindgen --target web --no-typescript --out-dir "$OUT" \
    "${CARGO_TARGET_DIR:-deposits-audit-wasm/target}/wasm32-unknown-unknown/release/deposits_audit_wasm.wasm"
  exit
fi

docker build -t "$IMAGE" deposits-audit-wasm/

docker run --rm \
  -v "$PWD":/work -w /work \
  -v deposits-cargo-cache:/usr/local/cargo/registry \
  -e CARGO_TARGET_DIR=/work/target-wasm \
  "$IMAGE" bash -c "
    set -e
    # Excluded from the workspace, so build via --manifest-path (standalone).
    cargo build --release --manifest-path deposits-audit-wasm/Cargo.toml \
      --target wasm32-unknown-unknown
    wasm-bindgen --target web --no-typescript \
      --out-dir $OUT \
      target-wasm/wasm32-unknown-unknown/release/deposits_audit_wasm.wasm
    ls -la $OUT
  "
echo "wasm built into $OUT"
