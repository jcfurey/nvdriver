# Shared Linux kernel header compatibility probes (5.15 through 7.3+).
# Included by kernel-open/Kbuild, kernel-open/uvm_bridge/Kbuild, and tools/vm/build_guest_test.sh.
ccflags-y += -DNV_RS_KBUILD_PROBED

NV_RS_PCI_H := $(srctree)/include/linux/pci.h
ifeq ($(shell grep -A2 -E 'pci_resize_resource' $(NV_RS_PCI_H) 2>/dev/null | grep -q exclude_bars && echo y),y)
ccflags-y += -DNV_RS_PCI_RESIZE_EXCLUDE_BARS
endif

NV_RS_TIMER_H := $(srctree)/include/linux/timer.h
ifeq ($(shell grep -q 'timer_delete_sync' $(NV_RS_TIMER_H) 2>/dev/null && echo y),y)
ccflags-y += -DNV_RS_HAVE_TIMER_DELETE_SYNC
endif

NV_RS_MM_HEADERS := $(srctree)/include/linux/mm.h $(srctree)/include/linux/mm_types.h
ifeq ($(shell grep -qs 'vm_flags_set' $(NV_RS_MM_HEADERS) && echo y),y)
ccflags-y += -DNV_RS_HAVE_VM_FLAGS_SET
endif
ifeq ($(shell grep -qs 'vma_flags_set_word' $(NV_RS_MM_HEADERS) && echo y),y)
ccflags-y += -DNV_RS_HAVE_VMA_FLAGS_SET_WORD
endif
ifeq ($(shell grep -qs 'vma_start_write' $(NV_RS_MM_HEADERS) && echo y),y)
ccflags-y += -DNV_RS_HAVE_VMA_START_WRITE
endif
# pin_user_pages() lost its `vmas` argument in 6.5 (stock conftest: NV_PIN_USER_PAGES_HAS_ARGS_VMAS)
ifeq ($(shell grep -A2 'long pin_user_pages.unsigned long start' $(srctree)/include/linux/mm.h 2>/dev/null | grep -q 'vm_area_struct' && echo y),y)
ccflags-y += -DNV_RS_PIN_USER_PAGES_HAS_VMAS
endif

# video_is_primary_device() moved to <asm/video.h> in 6.9 (fb_is_primary_device() before)
ifeq ($(shell grep -qs 'video_is_primary_device' $(srctree)/arch/$(SRCARCH)/include/asm/video.h $(srctree)/include/asm-generic/video.h && echo y),y)
ccflags-y += -DNV_RS_HAVE_VIDEO_IS_PRIMARY_DEVICE
endif

NV_RS_MODULE_H := $(srctree)/include/linux/module.h
ifeq ($(shell grep -Eq 'MODULE_INFO\(import_ns,[[:space:]]*ns\)' $(NV_RS_MODULE_H) 2>/dev/null && echo y),y)
ccflags-y += -DNV_RS_HAVE_MODULE_IMPORT_NS_STR
endif

NV_RS_HRTIMER_H := $(srctree)/include/linux/hrtimer.h
ifeq ($(shell grep -q 'hrtimer_setup' $(NV_RS_HRTIMER_H) 2>/dev/null && echo y),y)
ccflags-y += -DNV_RS_HAVE_HRTIMER_SETUP
endif

NV_RS_DRM_DRV_H := $(srctree)/include/drm/drm_drv.h
ifeq ($(shell grep -Eq '(const[[:space:]]+)?char[[:space:]]+\*date;' $(NV_RS_DRM_DRV_H) 2>/dev/null && echo y),y)
ccflags-y += -DNV_RS_HAVE_DRM_DRIVER_DATE
endif

ifeq ($(shell test -f $(srctree)/include/linux/aperture.h && echo y),y)
ccflags-y += -DNV_RS_HAVE_LINUX_APERTURE_H
endif
ifeq ($(shell test -f $(srctree)/include/drm/drm_aperture.h && echo y),y)
ccflags-y += -DNV_RS_HAVE_DRM_APERTURE_H
endif
ifeq ($(shell test -f $(srctree)/include/drm/clients/drm_client_setup.h && echo y),y)
ccflags-y += -DNV_RS_HAVE_DRM_CLIENTS_CLIENT_SETUP_H
endif
ifeq ($(shell test -f $(srctree)/include/drm/drm_client_setup.h && echo y),y)
ccflags-y += -DNV_RS_HAVE_DRM_CLIENT_SETUP_H
endif
ifeq ($(shell test -f $(srctree)/include/drm/drm_fbdev_ttm.h && echo y),y)
ccflags-y += -DNV_RS_HAVE_DRM_FBDEV_TTM_H
endif
ifeq ($(shell test -f $(srctree)/include/drm/drm_fbdev_generic.h && echo y),y)
ccflags-y += -DNV_RS_HAVE_DRM_FBDEV_GENERIC_H
endif
NV_RS_DRM_MODE_CFG_H := $(srctree)/include/drm/drm_mode_config.h
ifeq ($(shell grep -A4 '\*fb_create' $(NV_RS_DRM_MODE_CFG_H) 2>/dev/null | grep -q 'drm_format_info' && echo y),y)
ccflags-y += -DNV_RS_HAVE_DRM_FB_CREATE_FORMAT_INFO
endif

NV_RS_DRM_GEM_H := $(srctree)/include/drm/drm_gem.h
ifeq ($(shell grep -q 'struct iosys_map' $(NV_RS_DRM_GEM_H) 2>/dev/null && echo y),y)
ccflags-y += -DNV_RS_HAVE_DRM_IOSYS_MAP
endif

NV_RS_DRM_EDID_H := $(srctree)/include/drm/drm_edid.h
ifeq ($(shell grep -q 'drm_edid_connector_add_modes' $(NV_RS_DRM_EDID_H) 2>/dev/null && grep -q 'drm_edid_read_custom' $(NV_RS_DRM_EDID_H) 2>/dev/null && echo y),y)
ccflags-y += -DNV_RS_HAVE_DRM_EDID_READ_CUSTOM
endif

ifeq ($(shell test -f $(srctree)/include/linux/iosys-map.h && echo y),y)
ccflags-y += -DNV_RS_HAVE_LINUX_IOSYS_MAP_H
endif

NV_RS_DMA_RESV_H := $(srctree)/include/linux/dma-resv.h
ifeq ($(shell grep -q 'dma_resv_reserve_fences' $(NV_RS_DMA_RESV_H) 2>/dev/null && echo y),y)
ccflags-y += -DNV_RS_HAVE_DMA_RESV_RESERVE_FENCES
endif
ifeq ($(shell grep -q 'dma_resv_add_fence' $(NV_RS_DMA_RESV_H) 2>/dev/null && echo y),y)
ccflags-y += -DNV_RS_HAVE_DMA_RESV_ADD_FENCE
endif

NV_RS_DMA_FENCE_H := $(srctree)/include/linux/dma-fence.h
ifeq ($(shell grep -q 'dma_fence_init64' $(NV_RS_DMA_FENCE_H) 2>/dev/null && echo y),y)
ccflags-y += -DNV_RS_HAVE_DMA_FENCE_INIT64
endif
