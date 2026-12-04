#!/bin/bash
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cat > "$work/Cargo.toml" <<EOF
[package]
name="nv-lsf-image-owner-test"
version="0.1.0"
edition="2024"
[features]
codegen_audit=[]
[dependencies]
nv-rs-core={path="$repo/src/nvidia"}
[[test]]
name="owner"
path="$repo/tests/lsf-image/owned.rs"
EOF
export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$HOME/.cargo/bin:$PATH"
CARGO=${CARGO:-cargo}
"$CARGO" test --features codegen_audit --manifest-path "$work/Cargo.toml"
"$CARGO" clippy --features codegen_audit --manifest-path "$work/Cargo.toml" --all-targets -- -D warnings
