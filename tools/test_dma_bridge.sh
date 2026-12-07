#!/bin/sh
set -eu
TASK_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$TASK_ROOT"
TASK_OUT="$TASK_ROOT/target/dma-bridge"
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
cc -std=c11 -Wall -Wextra -Werror -pthread -Itests/dma-mock tests/dma-mock/fixture.c -o "$TASK_OUT/c-fixture"
"$TASK_OUT/c-fixture"
cc -fPIC -std=c11 -Wall -Wextra -Werror -pthread -Itests/dma-mock -c tests/dma-mock/ffi.c -o "$TASK_OUT/c-adapter.o"
"$RUSTC" --edition=2024 --crate-name nv_rs_abi --crate-type=rlib src/common/abi/src/lib.rs -o "$TASK_OUT/libnv_rs_abi.rlib"
"$RUSTC" --edition=2024 --crate-name nv_rs_core --crate-type=rlib src/nvidia/src/lib.rs --extern nv_rs_abi="$TASK_OUT/libnv_rs_abi.rlib" -o "$TASK_OUT/libnv_rs_core.rlib"
cc -fPIC -std=c11 -Wall -Wextra -Werror -Iabi/mmu -c tests/dma-mock/page_table_oracle.c -o "$TASK_OUT/table-oracle.o"
"$RUSTC" --edition=2024 --test --crate-name nv_dma_bridge tests/dma-mock/ffi.rs --extern nv_rs_abi="$TASK_OUT/libnv_rs_abi.rlib" --extern nv_rs_core="$TASK_OUT/libnv_rs_core.rlib" -L dependency="$TASK_OUT" -C link-arg="$TASK_OUT/c-adapter.o" -C link-arg="$TASK_OUT/table-oracle.o" -C link-arg=-lpthread -o "$TASK_OUT/rust-fixture"
"$TASK_OUT/rust-fixture"
