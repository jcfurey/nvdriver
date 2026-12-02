#!/bin/sh
set -eu
TASK_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
TASK_OUT="$TASK_ROOT/target/kernel-host"
mkdir -p "$TASK_OUT"
cd "$TASK_ROOT"
RUSTC=${RUSTC:-$HOME/.cargo/bin/rustc}
"$RUSTC" --edition=2024 --crate-name nv_rs_abi --crate-type=rlib -C panic=abort src/common/abi/src/lib.rs -o "$TASK_OUT/libnv_rs_abi.rlib"
"$RUSTC" --edition=2024 --crate-name nv_rs_core --crate-type=rlib -C panic=abort src/nvidia/src/lib.rs --extern nv_rs_abi="$TASK_OUT/libnv_rs_abi.rlib" -o "$TASK_OUT/libnv_rs_core.rlib"
"$RUSTC" --edition=2024 --crate-name nv_rs_kernel --crate-type=staticlib -C panic=abort --cfg 'feature="host"' src/nvidia/kernel/lib.rs --extern nv_rs_abi="$TASK_OUT/libnv_rs_abi.rlib" --extern nv_rs_core="$TASK_OUT/libnv_rs_core.rlib" -L dependency="$TASK_OUT" -o "$TASK_OUT/libnv_rs_kernel.a"
cc -std=c11 -Wall -Wextra -Werror -Wl,--gc-sections src/nvidia/kernel/host-fixtures.c "$TASK_OUT/libnv_rs_kernel.a" -lpthread -ldl -lm -o "$TASK_OUT/host-fixtures"
"$TASK_OUT/host-fixtures"
