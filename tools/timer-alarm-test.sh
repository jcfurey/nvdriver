#!/bin/bash
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cat > "$work/Cargo.toml" <<MANIFEST
[package]
name="nv-timer-alarm-test"
version="0.1.0"
edition="2024"
[dependencies]
nv-rs-core={path="$repo/src/nvidia"}
nv-rs-abi={path="$repo/src/common/abi"}
[[test]]
name="alarm"
path="$repo/tests/timer-alarm/owned.rs"
MANIFEST
export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$HOME/.cargo/bin:$PATH"
CARGO=${CARGO:-cargo}
"$CARGO" test --manifest-path "$work/Cargo.toml"
"$CARGO" clippy --manifest-path "$work/Cargo.toml" --all-targets -- -D warnings
