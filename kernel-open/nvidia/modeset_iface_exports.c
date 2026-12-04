// SPDX-License-Identifier: MIT
/* Export all nv_rs_modeset_* Rust FFI entry points from nvidia_rs.ko.
 *
 * Keeping these in the nv_rs_* namespace avoids colliding with stock nvidia.ko's
 * nvidia_get_rm_ops export during host Dual-GPU Parity runs, while allowing the
 * standalone nvidia_rs_modeset_bridge.ko module to expose nvidia_get_rm_ops with
 * the exact 580.178.04 C prototype and CONFIG_MODVERSIONS CRC to stock
 * nvidia-modeset.ko and nvidia-drm.ko. */
#include <linux/dma-mapping.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/pci.h>
#include <linux/slab.h>
#include <linux/types.h>

#include "../nvidia-modeset/nv_rs_kms_abi.h"

struct nv_rs_modeset_dma_handle {
	struct pci_dev *pdev;
	void *cpu_va;
	dma_addr_t dma_addr;
	size_t size;
};

extern u32 nv_rs_modeset_get_rm_ops(void *rm_ops);
extern u32 nv_rs_modeset_get_rm_ops_615(void *rm_ops);
extern int nv_rs_modeset_alloc_stack(void **sp);
extern void nv_rs_modeset_free_stack(void *sp);
extern u32 nv_rs_modeset_enumerate_gpus(void *gpu_info);
extern int nv_rs_modeset_open_gpu(u32 gpu_id, void *sp);
extern void nv_rs_modeset_close_gpu(u32 gpu_id, void *sp);
extern int nv_rs_modeset_open_gpu_615(u32 gpu_id, u8 reset_aware);
extern void nv_rs_modeset_close_gpu_615(u32 gpu_id, u8 reset_aware);
extern void nv_rs_modeset_op(void *sp, void *ops_cmd);
extern int nv_rs_modeset_set_callbacks(const void *cb);
extern int nv_rs_modeset_query_gpu_caps(u32 gpu_id, void *out_caps);
extern int nv_rs_modeset_register_irq_callback(u32 kind, u32 gpu_id,
                                               u32 head_or_dpy_mask,
                                               u32 rg_line_num,
                                               unsigned long callback_fn,
                                               unsigned long user_data);
extern bool nv_rs_modeset_unregister_irq_callback(u32 slot);
extern u32 nv_rs_modeset_dispatch_irq(u32 kind, u32 gpu_id, u32 head_or_dpy,
                                      u32 extra_unplug_mask);
extern int nv_rs_modeset_vram_alloc(u32 gpu_id, u64 size, u64 align, u32 flags,
                                    struct nv_rs_modeset_vram_alloc *out);
extern void nv_rs_modeset_vram_free(u32 gpu_id, u64 token);
extern int nv_rs_modeset_vram_bar1_info(u32 gpu_id, u64 vram_offset, u64 size,
                                        u64 *out_bar1_phys);
extern u32 nv_rs_modeset_gsp_register_mem(u32 gpu_id, u32 h_client,
                                          u32 h_device, u32 h_memory,
                                          u32 h_class, u64 phys_addr,
                                          u64 size, u32 pte_kind, u32 flags);
extern u32 nv_rs_modeset_gsp_alloc_ctxdma(u32 gpu_id, u32 h_client,
                                          u32 h_device, u32 h_subdevice,
                                          u32 h_ctxdma, u32 h_memory,
                                          u32 flags, u64 offset, u64 limit);
extern u32 nv_rs_modeset_gsp_bind_ctxdma(u32 gpu_id, u32 h_client,
                                         u32 h_channel, u32 h_ctxdma);
extern u32 nv_rs_nvkms_param_size_580(u32 cmd);
extern int nv_rs_nvkms_validate_alloc_device(u64 address, u32 size, u32 rm_device_id,
                                             u32 mig_device);
extern int nv_rs_nvkms_validate_event_interest(u64 address, u32 size, u32 mask);
extern int nv_rs_nvkms_validate_alloc_swap_group(u64 address, u32 size, const u32 *head_masks);
extern int nv_rs_nvkms_validate_free_device(u64 address, u32 size, u32 device_handle);
extern int nv_rs_nvkms_validate_query_disp(u64 address, u32 size, u8 device_exists,
                                           u32 disp_handle, u32 num_disps);
extern int nv_rs_nvkms_validate_query_framelock(u64 address, u32 size, u32 framelock_handle,
                                                u32 num_framelocks);
extern int nv_rs_nvkms_validate_get_next_event(u64 address, u32 size);
extern int nv_rs_nvkms_validate_free_swap_group(u64 address, u32 size, u32 device_handle,
                                                u32 swap_group_handle);
extern int nv_rs_nvkms_ownership_grab(u32 rm_device_id, u64 file_id, u32 device_handle);
extern int nv_rs_nvkms_ownership_release(u32 rm_device_id, u64 file_id, u32 device_handle);
extern u8 nv_rs_nvkms_ownership_is_owner(u32 rm_device_id, u64 file_id, u32 device_handle);
extern void nv_rs_nvkms_ownership_release_device(u64 file_id, u32 device_handle);
extern void nv_rs_nvkms_ownership_release_file(u64 file_id);
extern int nv_rs_nvkms_surface_register(u64 file_id, u32 device_handle, u32 rm_device_id,
                                        u8 use_fd, s32 plane0_fd, u64 plane0_offset,
                                        u32 plane0_pitch, u64 plane0_size, u32 width,
                                        u32 height, u32 layout, u32 format,
                                        u64 backing_token, u32 *out_surface_handle);
extern int nv_rs_nvkms_surface_unregister(u64 file_id, u32 device_handle, u32 surface_handle,
                                          u8 skip_sync);
extern int nv_rs_nvkms_surface_grant(u64 owner_file_id, u32 device_handle, u32 surface_handle,
                                     u64 grant_file_id);
extern int nv_rs_nvkms_surface_grant_rm_device(u64 grant_file_id, u32 *out_rm_device_id);
extern int nv_rs_nvkms_surface_acquire(u64 acquirer_file_id, u32 acquirer_device_handle,
                                       u32 acquirer_rm_device_id, u64 grant_file_id,
                                       u32 *out_surface_handle);
extern int nv_rs_nvkms_surface_release(u64 acquirer_file_id, u32 device_handle, u32 surface_handle);
extern void nv_rs_nvkms_surface_release_device(u64 file_id, u32 device_handle);
extern void nv_rs_nvkms_surface_release_file(u64 file_id);
extern u64 nv_rs_nvkms_surface_pop_reaped_backing(void);
extern int nv_rs_nvkms_validate_fbcon_disabled_userspace(u64 address, u32 size, u8 device_exists);
extern int nv_rs_drm_validate_gem_alloc_nvkms(u8 modeset_enabled, u16 pad0, u32 pad1,
                                              u64 memory_size, u64 page_size,
                                              u64 *out_aligned_size);
extern int nv_rs_drm_validate_gem_import_userspace(u64 address, u64 size, u64 page_size,
                                                   u64 *out_pages_count);
extern int nv_rs_drm_validate_semsurf_fence_ctx_create(u8 modeset_enabled, u32 pad,
                                                       u64 nvkms_params_ptr,
                                                       u64 nvkms_params_size);
extern int nv_rs_drm_validate_semsurf_fence_create(u8 modeset_enabled, u32 pad, u32 ctx_type);
extern int nv_rs_drm_validate_semsurf_fence_wait(u8 modeset_enabled, s32 fd, u64 pre_wait_value,
                                                 u64 post_wait_value, u32 ctx_type);
extern int nv_rs_drm_validate_semsurf_fence_attach(u8 modeset_enabled, u8 target_present,
                                                   u32 ctx_type);
extern int nv_rs_drm_validate_gem_import_nvkms(u8 modeset_enabled, u64 mem_size,
                                               u64 nvkms_params_ptr, u64 nvkms_params_size,
                                               u64 page_size, u64 *out_aligned_size);
extern int nv_rs_drm_validate_gem_export_nvkms(u8 modeset_enabled, u32 pad, u32 obj_type,
                                               u64 nvkms_params_ptr, u64 nvkms_params_size);
extern int nv_rs_drm_validate_gem_export_dmabuf(u8 modeset_enabled, u32 pad, u32 obj_type,
                                                u64 nvkms_params_ptr, u64 nvkms_params_size);
extern int nv_rs_drm_validate_prime_fence_ctx_create(u8 modeset_enabled, u32 index, u64 size,
                                                     u64 import_ptr, u64 import_size,
                                                     u64 event_ptr, u64 event_size);
extern int nv_rs_drm_validate_gem_prime_fence_attach(u8 modeset_enabled, u32 pad,
                                                     u8 target_present, u32 ctx_type);

int nv_rs_modeset_dma_alloc(u32 gpu_id, u64 size,
                            struct nv_rs_modeset_dma_buf *out);
void nv_rs_modeset_dma_free(struct nv_rs_modeset_dma_buf *buf);

int nv_rs_modeset_dma_alloc(u32 gpu_id, u64 size,
                            struct nv_rs_modeset_dma_buf *out)
{
	struct pci_dev *pdev;
	struct nv_rs_modeset_dma_handle *h;
	dma_addr_t dma_addr = 0;
	void *cpu_va;
	size_t aligned_size;

	if (!out || size == 0 || size > (64ULL << 20))
		return -EINVAL;
	memset(out, 0, sizeof(*out));

	aligned_size = (size_t)PAGE_ALIGN(size);
	if (aligned_size == 0)
		return -EINVAL;

	pdev = pci_get_domain_bus_and_slot((int)((gpu_id >> 16) & 0xffffU),
					   (gpu_id >> 8) & 0xffU,
					   PCI_DEVFN(gpu_id & 0xffU, 0));
	if (!pdev)
		return -ENODEV;

	h = kzalloc(sizeof(*h), GFP_KERNEL);
	if (!h) {
		pci_dev_put(pdev);
		return -ENOMEM;
	}

	cpu_va = dma_alloc_coherent(&pdev->dev, aligned_size, &dma_addr,
				    GFP_KERNEL | __GFP_ZERO);
	if (!cpu_va) {
		kfree(h);
		pci_dev_put(pdev);
		return -ENOMEM;
	}

	h->pdev = pdev;
	h->cpu_va = cpu_va;
	h->dma_addr = dma_addr;
	h->size = aligned_size;

	out->cpu_va = cpu_va;
	out->dma_addr = (u64)dma_addr;
	out->size = (u64)aligned_size;
	out->os_handle = h;
	return 0;
}

void nv_rs_modeset_dma_free(struct nv_rs_modeset_dma_buf *buf)
{
	struct nv_rs_modeset_dma_handle *h;

	if (!buf || !buf->os_handle)
		return;
	h = (struct nv_rs_modeset_dma_handle *)buf->os_handle;
	buf->os_handle = NULL;
	buf->cpu_va = NULL;
	buf->dma_addr = 0;
	buf->size = 0;
	if (h->pdev && h->cpu_va && h->size)
		dma_free_coherent(&h->pdev->dev, h->size, h->cpu_va,
				  h->dma_addr);
	if (h->pdev)
		pci_dev_put(h->pdev);
	kfree(h);
}

EXPORT_SYMBOL(nv_rs_modeset_get_rm_ops);
EXPORT_SYMBOL(nv_rs_modeset_get_rm_ops_615);
EXPORT_SYMBOL(nv_rs_modeset_alloc_stack);
EXPORT_SYMBOL(nv_rs_modeset_free_stack);
EXPORT_SYMBOL(nv_rs_modeset_enumerate_gpus);
EXPORT_SYMBOL(nv_rs_modeset_open_gpu);
EXPORT_SYMBOL(nv_rs_modeset_close_gpu);
EXPORT_SYMBOL(nv_rs_modeset_open_gpu_615);
EXPORT_SYMBOL(nv_rs_modeset_close_gpu_615);
EXPORT_SYMBOL(nv_rs_modeset_op);
EXPORT_SYMBOL(nv_rs_modeset_set_callbacks);
EXPORT_SYMBOL(nv_rs_modeset_query_gpu_caps);
EXPORT_SYMBOL(nv_rs_modeset_register_irq_callback);
EXPORT_SYMBOL(nv_rs_modeset_unregister_irq_callback);
EXPORT_SYMBOL(nv_rs_modeset_dispatch_irq);
EXPORT_SYMBOL(nv_rs_modeset_vram_alloc);
EXPORT_SYMBOL(nv_rs_modeset_vram_free);
EXPORT_SYMBOL(nv_rs_modeset_vram_bar1_info);
EXPORT_SYMBOL(nv_rs_modeset_dma_alloc);
EXPORT_SYMBOL(nv_rs_modeset_dma_free);
EXPORT_SYMBOL(nv_rs_modeset_gsp_register_mem);
EXPORT_SYMBOL(nv_rs_modeset_gsp_alloc_ctxdma);
EXPORT_SYMBOL(nv_rs_modeset_gsp_bind_ctxdma);
EXPORT_SYMBOL(nv_rs_nvkms_param_size_580);
EXPORT_SYMBOL(nv_rs_nvkms_validate_alloc_device);
EXPORT_SYMBOL(nv_rs_nvkms_validate_event_interest);
EXPORT_SYMBOL(nv_rs_nvkms_validate_alloc_swap_group);
EXPORT_SYMBOL(nv_rs_nvkms_validate_free_device);
EXPORT_SYMBOL(nv_rs_nvkms_validate_query_disp);
EXPORT_SYMBOL(nv_rs_nvkms_validate_query_framelock);
EXPORT_SYMBOL(nv_rs_nvkms_validate_get_next_event);
EXPORT_SYMBOL(nv_rs_nvkms_validate_free_swap_group);
EXPORT_SYMBOL(nv_rs_nvkms_ownership_grab);
EXPORT_SYMBOL(nv_rs_nvkms_ownership_release);
EXPORT_SYMBOL(nv_rs_nvkms_ownership_is_owner);
EXPORT_SYMBOL(nv_rs_nvkms_ownership_release_device);
EXPORT_SYMBOL(nv_rs_nvkms_ownership_release_file);
EXPORT_SYMBOL(nv_rs_nvkms_surface_register);
EXPORT_SYMBOL(nv_rs_nvkms_surface_unregister);
EXPORT_SYMBOL(nv_rs_nvkms_surface_grant);
EXPORT_SYMBOL(nv_rs_nvkms_surface_grant_rm_device);
EXPORT_SYMBOL(nv_rs_nvkms_surface_acquire);
EXPORT_SYMBOL(nv_rs_nvkms_surface_release);
EXPORT_SYMBOL(nv_rs_nvkms_surface_release_device);
EXPORT_SYMBOL(nv_rs_nvkms_surface_release_file);
EXPORT_SYMBOL(nv_rs_nvkms_surface_pop_reaped_backing);
EXPORT_SYMBOL(nv_rs_nvkms_validate_fbcon_disabled_userspace);
EXPORT_SYMBOL(nv_rs_drm_validate_gem_alloc_nvkms);
EXPORT_SYMBOL(nv_rs_drm_validate_gem_import_userspace);
EXPORT_SYMBOL(nv_rs_drm_validate_semsurf_fence_ctx_create);
EXPORT_SYMBOL(nv_rs_drm_validate_semsurf_fence_create);
EXPORT_SYMBOL(nv_rs_drm_validate_semsurf_fence_wait);
EXPORT_SYMBOL(nv_rs_drm_validate_semsurf_fence_attach);
EXPORT_SYMBOL(nv_rs_drm_validate_gem_import_nvkms);
EXPORT_SYMBOL(nv_rs_drm_validate_gem_export_nvkms);
EXPORT_SYMBOL(nv_rs_drm_validate_gem_export_dmabuf);
EXPORT_SYMBOL(nv_rs_drm_validate_prime_fence_ctx_create);
EXPORT_SYMBOL(nv_rs_drm_validate_gem_prime_fence_attach);
