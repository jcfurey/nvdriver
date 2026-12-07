#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
TASK_OUT=target/registry
mkdir -p "$TASK_OUT"
if [ -z "${RUSTC:-}" ]; then
    if RUSTC=$(command -v rustc 2>/dev/null); then
        :
    elif [ -n "${CARGO_HOME:-}" ] && [ -x "$CARGO_HOME/bin/rustc" ]; then
        RUSTC="$CARGO_HOME/bin/rustc"
    else
        RUSTC="$HOME/.cargo/bin/rustc"
    fi
fi
cc -std=c11 -Wall -Wextra -Werror tests/registry/adapter.c -o "$TASK_OUT/c-fixture"
"$TASK_OUT/c-fixture"
cc -fPIC -std=c11 -Wall -Wextra -Werror -c tests/registry/ffi.c -o "$TASK_OUT/registry.o"
cc -fPIC -std=c11 -Wall -Wextra -Werror -c tests/pf-software/ffi.c -o "$TASK_OUT/cpu.o"
"$RUSTC" --edition=2024 --crate-name nv_rs_abi --crate-type=rlib src/common/abi/src/lib.rs -o "$TASK_OUT/libnv_rs_abi.rlib"
"$RUSTC" --edition=2024 --crate-name nv_rs_core --crate-type=rlib src/nvidia/src/lib.rs --extern nv_rs_abi="$TASK_OUT/libnv_rs_abi.rlib" -o "$TASK_OUT/libnv_rs_core.rlib"
"$RUSTC" --edition=2024 --test --crate-name nv_registry tests/registry/owned.rs --extern nv_rs_abi="$TASK_OUT/libnv_rs_abi.rlib" --extern nv_rs_core="$TASK_OUT/libnv_rs_core.rlib" -L dependency="$TASK_OUT" -C link-arg="$TASK_OUT/registry.o" -C link-arg="$TASK_OUT/cpu.o" -o "$TASK_OUT/fixture"
"$TASK_OUT/fixture"
