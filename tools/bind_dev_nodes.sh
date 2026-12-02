#!/bin/bash
# Bind-mount nvidia_rs device nodes onto standard /dev/nvidia* paths so
# unmodified CUDA/NVML userspace tools (nvidia-smi, btop, llama.cpp, PyTorch)
# work system-wide without a per-process mount namespace.
#
# Refuses to run while stock nvidia.ko is loaded (safe for Dual-GPU hosts).
set -euo pipefail

MODE="${1:---bind}"

bind_one() {
    local src="$1"
    local dst="$2"
    [ -c "$src" ] || return 0
    local src_dev
    src_dev=$(stat -Lc '%t:%T' "$src")
    if [ -L "$dst" ]; then
        # Always replace symlinks with real bind mounts: nvidia-ctk cdi generate skips symlinks (#158).
        rm -f "$dst"
    fi
    if mountpoint -q "$dst" 2>/dev/null; then
        local dst_dev
        dst_dev=$(stat -Lc '%t:%T' "$dst" 2>/dev/null || true)
        if [ "$dst_dev" = "$src_dev" ]; then
            return 0
        fi
        umount "$dst"
    fi
    if [ ! -e "$dst" ]; then
        touch "$dst"
    fi
    mount --bind "$src" "$dst"
}

unbind_one() {
    local dst="$1"
    if mountpoint -q "$dst" 2>/dev/null; then
        umount "$dst"
    fi
}

case "$MODE" in
    --bind)
        if [ -d /sys/module/nvidia ]; then
            echo "ABORT: stock nvidia.ko is loaded; refusing to overwrite /dev/nvidia*." >&2
            exit 1
        fi
        if [ ! -c /dev/nvidia-rs-rmapi-ctl ]; then
            echo "ABORT: /dev/nvidia-rs-rmapi-ctl not found (is nvidia_rs loaded?)." >&2
            exit 1
        fi
        bind_one /dev/nvidia-rs-rmapi-ctl /dev/nvidiactl
        bind_one /dev/nvidia-rs-uvm /dev/nvidia-uvm
        for src in /dev/nvidia-rs-rmapi-gpu[0-9]*; do
            [ -c "$src" ] || continue
            idx="${src#/dev/nvidia-rs-rmapi-gpu}"
            bind_one "$src" "/dev/nvidia${idx}"
        done
        if [ -c /dev/nvidia-rs-modeset ] && [ ! -d /sys/module/nvidia_modeset ]; then
            bind_one /dev/nvidia-rs-modeset /dev/nvidia-modeset
        fi
        ;;
    --unbind)
        for dst in /dev/nvidiactl /dev/nvidia-uvm /dev/nvidia-modeset /dev/nvidia[0-9]*; do
            [ -e "$dst" ] || continue
            unbind_one "$dst"
        done
        ;;
    *)
        echo "Usage: $0 [--bind|--unbind]" >&2
        exit 2
        ;;
esac
