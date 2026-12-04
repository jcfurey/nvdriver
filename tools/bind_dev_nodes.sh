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
    local created_stub=0
    if [ ! -e "$dst" ]; then
        touch "$dst"
        created_stub=1
    fi
    if ! mount --bind "$src" "$dst"; then
        if [ "$created_stub" -eq 1 ]; then
            rm -f "$dst"
        fi
        return 1
    fi
}

unbind_one() {
    local dst="$1"
    if mountpoint -q "$dst" 2>/dev/null; then
        umount "$dst"
    fi
    # Clean up empty regular-file stub created by bind_one even if already unmounted
    # (never delete real char device nodes, symlinks, or non-empty files).
    if [ ! -L "$dst" ] && [ -f "$dst" ] && [ ! -s "$dst" ]; then
        rm -f "$dst"
    fi
}

case "$MODE" in
    --bind)
        if [ -d /sys/module/nvidia ] || [ -d /sys/module/nvidia_uvm ] || [ -d /sys/module/nvidia_drm ]; then
            echo "ABORT: stock NVIDIA kernel module (nvidia/nvidia_uvm/nvidia_drm) is loaded; refusing to overwrite /dev/nvidia*." >&2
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
        caps_major=$(awk '/^Character devices:/{c=1;next} /^Block devices:/{c=0} c && $2 == "nvidia-caps" { print $1; exit }' /proc/devices 2>/dev/null || true)
        if [ -n "$caps_major" ]; then
            mkdir -p -m 755 /dev/nvidia-caps
            for minor in 1 2 4323; do
                cap_node="/dev/nvidia-caps/nvidia-cap${minor}"
                if [ -L "$cap_node" ] || { [ -e "$cap_node" ] && [ ! -c "$cap_node" ]; }; then
                    rm -f "$cap_node"
                fi
                if [ -c "$cap_node" ]; then
                    cur_dev=$(stat -Lc '%t:%T' "$cap_node" 2>/dev/null || true)
                    want_dev=$(printf '%x:%x' "$caps_major" "$minor")
                    if [ "$cur_dev" != "$want_dev" ]; then
                        rm -f "$cap_node"
                    fi
                fi
                if [ ! -c "$cap_node" ]; then
                    mknod -m 444 "$cap_node" c "$caps_major" "$minor"
                fi
            done
        fi
        ;;
    --unbind)
        for dst in /dev/nvidiactl /dev/nvidia-uvm /dev/nvidia-modeset /dev/nvidia[0-9]*; do
            [ -e "$dst" ] || continue
            unbind_one "$dst"
        done
        if [ ! -d /sys/module/nvidia ] && [ -d /dev/nvidia-caps ]; then
            for cap_node in /dev/nvidia-caps/nvidia-cap1 /dev/nvidia-caps/nvidia-cap2 /dev/nvidia-caps/nvidia-cap4323; do
                [ -c "$cap_node" ] && rm -f "$cap_node"
            done
            rmdir /dev/nvidia-caps 2>/dev/null || true
        fi
        ;;
    *)
        echo "Usage: $0 [--bind|--unbind]" >&2
        exit 2
        ;;
esac
