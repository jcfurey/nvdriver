#!/bin/sh
set -eu
TASK_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$TASK_ROOT"
TASK_OUT="$TASK_ROOT/target/timer-state-load"
mkdir -p "$TASK_OUT"
RUSTC=${RUSTC:-$(command -v rustc || echo "$HOME/.cargo/bin/rustc")}
"$RUSTC" -D warnings --edition=2024 --crate-name nv_rs_abi --crate-type=rlib src/common/abi/src/lib.rs -o "$TASK_OUT/libnv_rs_abi.rlib"
"$RUSTC" -D warnings --edition=2024 --crate-name nv_rs_core --crate-type=rlib src/nvidia/src/lib.rs --extern nv_rs_abi="$TASK_OUT/libnv_rs_abi.rlib" -o "$TASK_OUT/libnv_rs_core.rlib"
cat > "$TASK_OUT/fixture.rs" <<RUST
#![forbid(unsafe_code)]
mod timer {
    pub use nv_rs_core::gpu::bringup::ExecutedStatus;
    pub use nv_rs_core::gpu::timer::interrupt;
    #[path="$TASK_ROOT/src/nvidia/src/gpu/timer/load.rs"]
    pub mod load;
}
RUST
"$RUSTC" -D warnings --edition=2024 --test --crate-name timer_state_load "$TASK_OUT/fixture.rs" --extern nv_rs_abi="$TASK_OUT/libnv_rs_abi.rlib" --extern nv_rs_core="$TASK_OUT/libnv_rs_core.rlib" -L dependency="$TASK_OUT" -o "$TASK_OUT/test"
"$TASK_OUT/test"
CLIPPY_DRIVER=${CLIPPY_DRIVER:-$HOME/.rustup/toolchains/1.100.0-x86_64-unknown-linux-gnu/bin/clippy-driver}
"$CLIPPY_DRIVER" -D warnings --edition=2024 --test --crate-name timer_state_load "$TASK_OUT/fixture.rs" --extern nv_rs_abi="$TASK_OUT/libnv_rs_abi.rlib" --extern nv_rs_core="$TASK_OUT/libnv_rs_core.rlib" -L dependency="$TASK_OUT" -o "$TASK_OUT/test-clippy"
