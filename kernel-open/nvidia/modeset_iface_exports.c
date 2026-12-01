// SPDX-License-Identifier: MIT
/* Export all nv_rs_modeset_* Rust FFI entry points from nvidia_rs.ko.
 *
 * Keeping these in the nv_rs_* namespace avoids colliding with stock nvidia.ko's
 * nvidia_get_rm_ops export during host Dual-GPU Parity runs, while allowing the
 * standalone nvidia_rs_modeset_bridge.ko module to expose nvidia_get_rm_ops with
 * the exact 580.178.04 C prototype and CONFIG_MODVERSIONS CRC to stock
 * nvidia-modeset.ko and nvidia-drm.ko. */
#include <linux/module.h>
#include <linux/types.h>

extern u32 nv_rs_modeset_get_rm_ops(void *rm_ops);
extern int nv_rs_modeset_alloc_stack(void **sp);
extern void nv_rs_modeset_free_stack(void *sp);
extern u32 nv_rs_modeset_enumerate_gpus(void *gpu_info);
extern int nv_rs_modeset_open_gpu(u32 gpu_id, void *sp);
extern void nv_rs_modeset_close_gpu(u32 gpu_id, void *sp);
extern int nv_rs_modeset_open_gpu_615(u32 gpu_id, u8 reset_aware);
extern void nv_rs_modeset_close_gpu_615(u32 gpu_id, u8 reset_aware);
extern void nv_rs_modeset_op(void *sp, void *ops_cmd);
extern int nv_rs_modeset_set_callbacks(const void *cb);

EXPORT_SYMBOL(nv_rs_modeset_get_rm_ops);
EXPORT_SYMBOL(nv_rs_modeset_alloc_stack);
EXPORT_SYMBOL(nv_rs_modeset_free_stack);
EXPORT_SYMBOL(nv_rs_modeset_enumerate_gpus);
EXPORT_SYMBOL(nv_rs_modeset_open_gpu);
EXPORT_SYMBOL(nv_rs_modeset_close_gpu);
EXPORT_SYMBOL(nv_rs_modeset_open_gpu_615);
EXPORT_SYMBOL(nv_rs_modeset_close_gpu_615);
EXPORT_SYMBOL(nv_rs_modeset_op);
EXPORT_SYMBOL(nv_rs_modeset_set_callbacks);
