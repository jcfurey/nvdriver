/* SPDX-License-Identifier: MIT */
/*
 * Self-contained zero-external-dependency userspace desktop DRM/KMS/NVKMS smoke test
 * for nvdriver/nvdriver (nvidia_rs_drm.ko + nvidia_rs_modeset.ko).
 *
 * Build (dynamic):
 *   gcc -O2 -Wall -Wextra -o target/desktop-drm-smoke tools/desktop_drm_smoke.c
 * Build (static, for initramfs / QEMU guest):
 *   gcc -static -O2 -Wall -Wextra -o target/desktop-drm-smoke tools/desktop_drm_smoke.c
 *
 * Usage:
 *   desktop-drm-smoke [drm_card_path] [modeset_dev_path]
 */

#include <drm/drm.h>
#include <drm/drm_mode.h>
#include <fcntl.h>
#include <linux/ioctl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

/* =========================================================================
 * Exact 580.178.04 nvidia-drm-ioctl.h UAPI definitions
 * ========================================================================= */

#define DRM_NVIDIA_GET_CRTC_CRC32                   0x00
#define DRM_NVIDIA_GEM_IMPORT_NVKMS_MEMORY          0x01
#define DRM_NVIDIA_GEM_IMPORT_USERSPACE_MEMORY      0x02
#define DRM_NVIDIA_GET_DEV_INFO                     0x03
#define DRM_NVIDIA_FENCE_SUPPORTED                  0x04
#define DRM_NVIDIA_GET_CLIENT_CAPABILITY            0x08
#define DRM_NVIDIA_GEM_EXPORT_NVKMS_MEMORY          0x09
#define DRM_NVIDIA_GEM_MAP_OFFSET                   0x0a
#define DRM_NVIDIA_GEM_ALLOC_NVKMS_MEMORY           0x0b
#define DRM_NVIDIA_GET_CRTC_CRC32_V2                0x0c
#define DRM_NVIDIA_GEM_IDENTIFY_OBJECT              0x0e
#define DRM_NVIDIA_DMABUF_SUPPORTED                 0x0f
#define DRM_NVIDIA_GET_DPY_ID_FOR_CONNECTOR_ID      0x10
#define DRM_NVIDIA_GET_CONNECTOR_ID_FOR_DPY_ID      0x11
#define DRM_NVIDIA_SEMSURF_FENCE_CTX_CREATE         0x14
#define DRM_NVIDIA_SEMSURF_FENCE_CREATE             0x15
#define DRM_NVIDIA_SEMSURF_FENCE_WAIT               0x16
#define DRM_NVIDIA_SEMSURF_FENCE_ATTACH             0x17
#define DRM_NVIDIA_GET_DRM_FILE_UNIQUE_ID           0x18

#define NV_DRM_FORMAT_XRGB8888                      0x34325258U /* 'XR24' */

enum drm_nvidia_gem_object_type {
	NV_GEM_OBJECT_NVKMS      = 0,
	NV_GEM_OBJECT_DMABUF     = 1,
	NV_GEM_OBJECT_USERMEMORY = 2,
	NV_GEM_OBJECT_UNKNOWN    = 0x7fffffff,
};

struct drm_nvidia_gem_import_nvkms_memory_params {
	uint64_t mem_size;
	uint64_t nvkms_params_ptr;
	uint64_t nvkms_params_size;
	uint32_t handle;
	uint32_t __pad;
};

struct drm_nvidia_gem_import_userspace_memory_params {
	uint64_t size;
	uint64_t address;
	uint32_t handle;
};

struct drm_nvidia_get_dev_info_params {
	uint32_t gpu_id;
	uint32_t mig_device;
	uint32_t primary_index;
	uint32_t supports_alloc;
	uint32_t generic_page_kind;
	uint32_t page_kind_generation;
	uint32_t sector_layout;
	uint32_t supports_sync_fd;
	uint32_t supports_semsurf;
};

struct drm_nvidia_get_client_capability_params {
	uint64_t capability;
	uint64_t value;
};

struct drm_nvidia_crtc_crc32 {
	uint32_t value;
	uint8_t  supported;
	uint8_t  __pad0;
	uint16_t __pad1;
};

struct drm_nvidia_crtc_crc32_v2_out {
	struct drm_nvidia_crtc_crc32 compositorCrc32;
	struct drm_nvidia_crtc_crc32 rasterGeneratorCrc32;
	struct drm_nvidia_crtc_crc32 outputCrc32;
};

struct drm_nvidia_get_crtc_crc32_v2_params {
	uint32_t crtc_id;
	struct drm_nvidia_crtc_crc32_v2_out crc32;
};

struct drm_nvidia_get_crtc_crc32_params {
	uint32_t crtc_id;
	uint32_t crc32;
};

struct drm_nvidia_gem_export_nvkms_memory_params {
	uint32_t handle;
	uint32_t __pad;
	uint64_t nvkms_params_ptr;
	uint64_t nvkms_params_size;
};

struct drm_nvidia_gem_map_offset_params {
	uint32_t handle;
	uint32_t __pad;
	uint64_t offset;
};

struct drm_nvidia_gem_alloc_nvkms_memory_params {
	uint32_t handle;
	uint8_t  block_linear;
	uint8_t  compressible;
	uint16_t __pad0;
	uint64_t memory_size;
	uint32_t flags;
	uint32_t __pad1;
};

struct drm_nvidia_gem_identify_object_params {
	uint32_t handle;
	uint32_t object_type;
};

struct drm_nvidia_get_dpy_id_for_connector_id_params {
	uint32_t connectorId;
	uint32_t dpyId;
};

struct drm_nvidia_get_connector_id_for_dpy_id_params {
	uint32_t dpyId;
	uint32_t connectorId;
};

struct drm_nvidia_semsurf_fence_ctx_create_params {
	uint64_t index;
	uint64_t nvkms_params_ptr;
	uint64_t nvkms_params_size;
	uint32_t handle;
	uint32_t __pad;
};

struct drm_nvidia_semsurf_fence_create_params {
	uint32_t fence_context_handle;
	uint32_t timeout_value_ms;
	uint64_t wait_value;
	int32_t  fd;
	uint32_t __pad;
};

struct drm_nvidia_semsurf_fence_wait_params {
	uint32_t fence_context_handle;
	int32_t  fd;
	uint64_t pre_wait_value;
	uint64_t post_wait_value;
};

struct drm_nvidia_semsurf_fence_attach_params {
	uint32_t handle;
	uint32_t fence_context_handle;
	uint32_t timeout_value_ms;
	uint32_t shared;
	uint64_t wait_value;
};

struct drm_nvidia_get_drm_file_unique_id_params {
	uint64_t id;
};

#define DRM_IOCTL_NVIDIA_GET_CRTC_CRC32 \
	DRM_IOWR(DRM_COMMAND_BASE + DRM_NVIDIA_GET_CRTC_CRC32, \
		 struct drm_nvidia_get_crtc_crc32_params)
#define DRM_IOCTL_NVIDIA_GEM_IMPORT_NVKMS_MEMORY \
	DRM_IOWR(DRM_COMMAND_BASE + DRM_NVIDIA_GEM_IMPORT_NVKMS_MEMORY, \
		 struct drm_nvidia_gem_import_nvkms_memory_params)
#define DRM_IOCTL_NVIDIA_GEM_IMPORT_USERSPACE_MEMORY \
	DRM_IOWR(DRM_COMMAND_BASE + DRM_NVIDIA_GEM_IMPORT_USERSPACE_MEMORY, \
		 struct drm_nvidia_gem_import_userspace_memory_params)
#define DRM_IOCTL_NVIDIA_GET_DEV_INFO \
	DRM_IOWR(DRM_COMMAND_BASE + DRM_NVIDIA_GET_DEV_INFO, \
		 struct drm_nvidia_get_dev_info_params)
#define DRM_IOCTL_NVIDIA_FENCE_SUPPORTED \
	DRM_IO(DRM_COMMAND_BASE + DRM_NVIDIA_FENCE_SUPPORTED)
#define DRM_IOCTL_NVIDIA_GET_CLIENT_CAPABILITY \
	DRM_IOWR(DRM_COMMAND_BASE + DRM_NVIDIA_GET_CLIENT_CAPABILITY, \
		 struct drm_nvidia_get_client_capability_params)
#define DRM_IOCTL_NVIDIA_GEM_EXPORT_NVKMS_MEMORY \
	DRM_IOWR(DRM_COMMAND_BASE + DRM_NVIDIA_GEM_EXPORT_NVKMS_MEMORY, \
		 struct drm_nvidia_gem_export_nvkms_memory_params)
#define DRM_IOCTL_NVIDIA_GEM_MAP_OFFSET \
	DRM_IOWR(DRM_COMMAND_BASE + DRM_NVIDIA_GEM_MAP_OFFSET, \
		 struct drm_nvidia_gem_map_offset_params)
#define DRM_IOCTL_NVIDIA_GEM_ALLOC_NVKMS_MEMORY \
	DRM_IOWR(DRM_COMMAND_BASE + DRM_NVIDIA_GEM_ALLOC_NVKMS_MEMORY, \
		 struct drm_nvidia_gem_alloc_nvkms_memory_params)
#define DRM_IOCTL_NVIDIA_GET_CRTC_CRC32_V2 \
	DRM_IOWR(DRM_COMMAND_BASE + DRM_NVIDIA_GET_CRTC_CRC32_V2, \
		 struct drm_nvidia_get_crtc_crc32_v2_params)
#define DRM_IOCTL_NVIDIA_GEM_IDENTIFY_OBJECT \
	DRM_IOWR(DRM_COMMAND_BASE + DRM_NVIDIA_GEM_IDENTIFY_OBJECT, \
		 struct drm_nvidia_gem_identify_object_params)
#define DRM_IOCTL_NVIDIA_DMABUF_SUPPORTED \
	DRM_IO(DRM_COMMAND_BASE + DRM_NVIDIA_DMABUF_SUPPORTED)
#define DRM_IOCTL_NVIDIA_GET_DPY_ID_FOR_CONNECTOR_ID \
	DRM_IOWR(DRM_COMMAND_BASE + DRM_NVIDIA_GET_DPY_ID_FOR_CONNECTOR_ID, \
		 struct drm_nvidia_get_dpy_id_for_connector_id_params)
#define DRM_IOCTL_NVIDIA_GET_CONNECTOR_ID_FOR_DPY_ID \
	DRM_IOWR(DRM_COMMAND_BASE + DRM_NVIDIA_GET_CONNECTOR_ID_FOR_DPY_ID, \
		 struct drm_nvidia_get_connector_id_for_dpy_id_params)
#define DRM_IOCTL_NVIDIA_SEMSURF_FENCE_CTX_CREATE \
	DRM_IOWR(DRM_COMMAND_BASE + DRM_NVIDIA_SEMSURF_FENCE_CTX_CREATE, \
		 struct drm_nvidia_semsurf_fence_ctx_create_params)
#define DRM_IOCTL_NVIDIA_SEMSURF_FENCE_CREATE \
	DRM_IOWR(DRM_COMMAND_BASE + DRM_NVIDIA_SEMSURF_FENCE_CREATE, \
		 struct drm_nvidia_semsurf_fence_create_params)
#define DRM_IOCTL_NVIDIA_SEMSURF_FENCE_WAIT \
	DRM_IOW(DRM_COMMAND_BASE + DRM_NVIDIA_SEMSURF_FENCE_WAIT, \
		struct drm_nvidia_semsurf_fence_wait_params)
#define DRM_IOCTL_NVIDIA_SEMSURF_FENCE_ATTACH \
	DRM_IOW(DRM_COMMAND_BASE + DRM_NVIDIA_SEMSURF_FENCE_ATTACH, \
		struct drm_nvidia_semsurf_fence_attach_params)
#define DRM_IOCTL_NVIDIA_GET_DRM_FILE_UNIQUE_ID \
	DRM_IOWR(DRM_COMMAND_BASE + DRM_NVIDIA_GET_DRM_FILE_UNIQUE_ID, \
		 struct drm_nvidia_get_drm_file_unique_id_params)

/* Exact 580.178.04 /dev/nvidia-modeset ioctl wrapper (nvkms-ioctl.h). */
struct nv_rs_nvkms_ioctl_params {
	uint32_t cmd;
	uint32_t size;
	uint64_t address;
};

#define NVKMS_IOCTL_MAGIC 'm'
#define NVKMS_IOCTL_CMD   0
#define NVKMS_IOCTL_IOWR \
	_IOWR(NVKMS_IOCTL_MAGIC, NVKMS_IOCTL_CMD, struct nv_rs_nvkms_ioctl_params)

_Static_assert(sizeof(struct drm_nvidia_get_dev_info_params) == 36,
	       "drm_nvidia_get_dev_info_params must be 36 bytes");
_Static_assert(sizeof(struct nv_rs_nvkms_ioctl_params) == 16,
	       "nv_rs_nvkms_ioctl_params must be 16 bytes");

/* =========================================================================
 * Smoke Test State & Helpers
 * ========================================================================= */

struct smoke_result {
	int open_drm;
	int version;
	int client_caps;
	int resources;
	int connector;
	int dumb_fb;
	int dev_info;
	int dmabuf_fence_supported;
	int gem_nvkms;
	int prime_dmabuf;
	int gem_usermem;
	int semsurf_sync;
	int dpy_conn_roundtrip;
	int crtc_crc32;
	int unique_id;
	int modeset_ioctl;

	char driver_name[64];
	char modeset_path[64];
	uint32_t gpu_id;
	uint32_t count_crtcs;
	uint32_t count_connectors;
	uint32_t count_encoders;
	uint32_t count_modes;
	uint32_t first_crtc_id;
	uint32_t first_connector_id;
	uint32_t dpy_id;
	uint64_t unique_id_1;
	uint64_t unique_id_2;
};

static void gem_close(int fd, uint32_t handle)
{
	struct drm_gem_close req;

	if (handle == 0)
		return;
	memset(&req, 0, sizeof(req));
	req.handle = handle;
	(void)ioctl(fd, DRM_IOCTL_GEM_CLOSE, &req);
}

static void print_json_escaped(const char *s)
{
	const unsigned char *p = (const unsigned char *)s;

	putchar('"');
	while (*p) {
		if (*p == '"' || *p == '\\') {
			putchar('\\');
			putchar((int)*p);
		} else if (*p >= 0x20 && *p < 0x7f) {
			putchar((int)*p);
		} else {
			printf("\\u%04x", (unsigned int)*p);
		}
		p++;
	}
	putchar('"');
}

static int check_version(int fd, struct smoke_result *r)
{
	struct drm_version ver;
	char name[64];
	char date[64];
	char desc[128];

	memset(&ver, 0, sizeof(ver));
	memset(name, 0, sizeof(name));
	memset(date, 0, sizeof(date));
	memset(desc, 0, sizeof(desc));

	ver.name = name;
	ver.name_len = sizeof(name) - 1;
	ver.date = date;
	ver.date_len = sizeof(date) - 1;
	ver.desc = desc;
	ver.desc_len = sizeof(desc) - 1;

	if (ioctl(fd, DRM_IOCTL_VERSION, &ver) != 0)
		return 0;

	if (ver.name_len >= sizeof(name))
		name[sizeof(name) - 1] = '\0';
	else
		name[ver.name_len] = '\0';

	strncpy(r->driver_name, name, sizeof(r->driver_name) - 1);
	r->driver_name[sizeof(r->driver_name) - 1] = '\0';

	return (strcmp(name, "nvidia-drm") == 0 ||
		strcmp(name, "nvidia-rs-drm") == 0);
}

static int check_client_caps(int fd)
{
	static const uint64_t caps[2] = {
		DRM_CLIENT_CAP_UNIVERSAL_PLANES,
		DRM_CLIENT_CAP_ATOMIC,
	};
	size_t i;

	for (i = 0; i < 2; i++) {
		struct drm_set_client_cap set_p;
		struct drm_nvidia_get_client_capability_params get_p;

		memset(&set_p, 0, sizeof(set_p));
		set_p.capability = caps[i];
		set_p.value = 1;
		if (ioctl(fd, DRM_IOCTL_SET_CLIENT_CAP, &set_p) != 0)
			return 0;

		memset(&get_p, 0, sizeof(get_p));
		get_p.capability = caps[i];
		if (ioctl(fd, DRM_IOCTL_NVIDIA_GET_CLIENT_CAPABILITY, &get_p) != 0)
			return 0;
		if (get_p.value != 1)
			return 0;
	}
	return 1;
}

static int check_resources_and_connector(int fd, struct smoke_result *r)
{
	struct drm_mode_card_res res;
	uint32_t fb_ids[32];
	uint32_t crtc_ids[32];
	uint32_t conn_ids[32];
	uint32_t enc_ids[32];
	struct drm_mode_get_connector conn;
	struct drm_mode_modeinfo modes[64];
	uint32_t conn_props[32];
	uint64_t conn_prop_vals[32];
	uint32_t conn_encs[16];

	memset(&res, 0, sizeof(res));
	if (ioctl(fd, DRM_IOCTL_MODE_GETRESOURCES, &res) != 0)
		return 0;

	r->count_crtcs = res.count_crtcs;
	r->count_connectors = res.count_connectors;
	r->count_encoders = res.count_encoders;

	if (res.count_crtcs < 1 || res.count_connectors < 1 || res.count_encoders < 1)
		return 0;

	memset(fb_ids, 0, sizeof(fb_ids));
	memset(crtc_ids, 0, sizeof(crtc_ids));
	memset(conn_ids, 0, sizeof(conn_ids));
	memset(enc_ids, 0, sizeof(enc_ids));

	res.fb_id_ptr = (uint64_t)(uintptr_t)fb_ids;
	res.crtc_id_ptr = (uint64_t)(uintptr_t)crtc_ids;
	res.connector_id_ptr = (uint64_t)(uintptr_t)conn_ids;
	res.encoder_id_ptr = (uint64_t)(uintptr_t)enc_ids;
	if (res.count_fbs > 32)
		res.count_fbs = 32;
	if (res.count_crtcs > 32)
		res.count_crtcs = 32;
	if (res.count_connectors > 32)
		res.count_connectors = 32;
	if (res.count_encoders > 32)
		res.count_encoders = 32;

	if (ioctl(fd, DRM_IOCTL_MODE_GETRESOURCES, &res) != 0)
		return 0;
	if (crtc_ids[0] == 0 || conn_ids[0] == 0)
		return 0;

	r->first_crtc_id = crtc_ids[0];
	r->first_connector_id = conn_ids[0];
	r->resources = 1;

	/* Probe connector modes. */
	memset(&conn, 0, sizeof(conn));
	conn.connector_id = r->first_connector_id;
	if (ioctl(fd, DRM_IOCTL_MODE_GETCONNECTOR, &conn) != 0)
		return 0;

	r->count_modes = conn.count_modes;
	if (conn.count_modes < 1)
		return 0;

	memset(modes, 0, sizeof(modes));
	memset(conn_props, 0, sizeof(conn_props));
	memset(conn_prop_vals, 0, sizeof(conn_prop_vals));
	memset(conn_encs, 0, sizeof(conn_encs));

	conn.modes_ptr = (uint64_t)(uintptr_t)modes;
	conn.props_ptr = (uint64_t)(uintptr_t)conn_props;
	conn.prop_values_ptr = (uint64_t)(uintptr_t)conn_prop_vals;
	conn.encoders_ptr = (uint64_t)(uintptr_t)conn_encs;
	if (conn.count_modes > 64)
		conn.count_modes = 64;
	if (conn.count_props > 32)
		conn.count_props = 32;
	if (conn.count_encoders > 16)
		conn.count_encoders = 16;

	if (ioctl(fd, DRM_IOCTL_MODE_GETCONNECTOR, &conn) != 0)
		return 0;
	if (conn.count_modes < 1 || modes[0].hdisplay == 0 || modes[0].vdisplay == 0)
		return 0;

	r->connector = 1;
	return 1;
}

static int check_dumb_fb(int fd)
{
	struct drm_mode_create_dumb create;
	struct drm_mode_map_dumb map_req;
	struct drm_mode_fb_cmd2 fb;
	struct drm_mode_destroy_dumb destroy;
	void *mapped = MAP_FAILED;
	uint32_t *words;
	uint32_t fb_id = 0;
	int ok = 0;

	memset(&create, 0, sizeof(create));
	create.width = 256;
	create.height = 256;
	create.bpp = 32;
	if (ioctl(fd, DRM_IOCTL_MODE_CREATE_DUMB, &create) != 0)
		return 0;
	if (create.handle == 0 || create.pitch < 256U * 4U || create.size == 0)
		goto out_destroy;

	memset(&map_req, 0, sizeof(map_req));
	map_req.handle = create.handle;
	if (ioctl(fd, DRM_IOCTL_MODE_MAP_DUMB, &map_req) != 0)
		goto out_destroy;

	mapped = mmap(NULL, (size_t)create.size, PROT_READ | PROT_WRITE,
		      MAP_SHARED, fd, (off_t)map_req.offset);
	if (mapped == MAP_FAILED)
		goto out_destroy;

	words = (uint32_t *)mapped;
	words[0] = 0xdeadbeefU;
	words[1] = 0x12345678U;
	if (words[0] != 0xdeadbeefU || words[1] != 0x12345678U)
		goto out_unmap;

	munmap(mapped, (size_t)create.size);
	mapped = MAP_FAILED;

	memset(&fb, 0, sizeof(fb));
	fb.width = create.width;
	fb.height = create.height;
	fb.pixel_format = NV_DRM_FORMAT_XRGB8888;
	fb.handles[0] = create.handle;
	fb.pitches[0] = create.pitch;
	fb.offsets[0] = 0;
	if (ioctl(fd, DRM_IOCTL_MODE_ADDFB2, &fb) != 0 || fb.fb_id == 0)
		goto out_destroy;
	fb_id = fb.fb_id;

	if (ioctl(fd, DRM_IOCTL_MODE_RMFB, &fb_id) != 0)
		goto out_destroy;
	fb_id = 0;

	ok = 1;

out_unmap:
	if (mapped != MAP_FAILED)
		munmap(mapped, (size_t)create.size);
	if (fb_id != 0)
		(void)ioctl(fd, DRM_IOCTL_MODE_RMFB, &fb_id);
out_destroy:
	memset(&destroy, 0, sizeof(destroy));
	destroy.handle = create.handle;
	if (ioctl(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &destroy) != 0)
		ok = 0;
	return ok;
}

static int check_dev_info(int fd, struct smoke_result *r)
{
	struct drm_nvidia_get_dev_info_params info;

	memset(&info, 0, sizeof(info));
	if (ioctl(fd, DRM_IOCTL_NVIDIA_GET_DEV_INFO, &info) != 0)
		return 0;

	r->gpu_id = info.gpu_id;
	return (info.supports_alloc == 1 &&
		info.supports_sync_fd == 1 &&
		info.supports_semsurf == 1);
}

static int check_dmabuf_and_fence_supported(int fd)
{
	if (ioctl(fd, DRM_IOCTL_NVIDIA_DMABUF_SUPPORTED, 0) != 0)
		return 0;
	if (ioctl(fd, DRM_IOCTL_NVIDIA_FENCE_SUPPORTED, 0) != 0)
		return 0;
	return 1;
}

static int check_gem_nvkms_prime_and_semsurf(int fd, struct smoke_result *r)
{
	const uint64_t mem_size = 65536ULL;
	struct drm_nvidia_gem_alloc_nvkms_memory_params alloc_p;
	struct drm_nvidia_gem_map_offset_params map_p;
	struct drm_nvidia_gem_identify_object_params id_p;
	struct drm_nvidia_gem_export_nvkms_memory_params exp_p;
	struct drm_nvidia_gem_import_nvkms_memory_params imp_p;
	struct drm_prime_handle prime_exp;
	struct drm_prime_handle prime_imp;
	struct drm_nvidia_semsurf_fence_ctx_create_params ctx_p;
	struct drm_nvidia_semsurf_fence_create_params fc_p;
	struct drm_nvidia_semsurf_fence_attach_params fa_p;
	struct drm_nvidia_semsurf_fence_wait_params fw_p;
	uint64_t export_id = 0;
	uint32_t nvkms_handle = 0;
	uint32_t imp_handle = 0;
	uint32_t prime_imp_handle = 0;
	uint32_t fence_ctx_handle = 0;
	int dmabuf_fd = -1;
	int sync_fd = -1;
	void *mapped = MAP_FAILED;
	uint32_t *words;

	/* 1. GEM_ALLOC_NVKMS_MEMORY + GEM_MAP_OFFSET + mmap write/readback. */
	memset(&alloc_p, 0, sizeof(alloc_p));
	alloc_p.memory_size = mem_size;
	if (ioctl(fd, DRM_IOCTL_NVIDIA_GEM_ALLOC_NVKMS_MEMORY, &alloc_p) != 0 ||
	    alloc_p.handle == 0)
		goto cleanup;
	nvkms_handle = alloc_p.handle;

	memset(&map_p, 0, sizeof(map_p));
	map_p.handle = nvkms_handle;
	if (ioctl(fd, DRM_IOCTL_NVIDIA_GEM_MAP_OFFSET, &map_p) != 0)
		goto cleanup;

	mapped = mmap(NULL, (size_t)mem_size, PROT_READ | PROT_WRITE,
		      MAP_SHARED, fd, (off_t)map_p.offset);
	if (mapped == MAP_FAILED)
		goto cleanup;

	words = (uint32_t *)mapped;
	words[0] = 0xcafebabeU;
	words[1] = 0xdeadbeefU;
	if (words[0] != 0xcafebabeU || words[1] != 0xdeadbeefU)
		goto cleanup;
	munmap(mapped, (size_t)mem_size);
	mapped = MAP_FAILED;

	/* 2. GEM_IDENTIFY_OBJECT == NV_GEM_OBJECT_NVKMS (0). */
	memset(&id_p, 0, sizeof(id_p));
	id_p.handle = nvkms_handle;
	if (ioctl(fd, DRM_IOCTL_NVIDIA_GEM_IDENTIFY_OBJECT, &id_p) != 0 ||
	    id_p.object_type != NV_GEM_OBJECT_NVKMS)
		goto cleanup;

	/* 3. GEM_EXPORT_NVKMS_MEMORY + GEM_IMPORT_NVKMS_MEMORY round-trip. */
	memset(&exp_p, 0, sizeof(exp_p));
	exp_p.handle = nvkms_handle;
	exp_p.nvkms_params_ptr = (uint64_t)(uintptr_t)&export_id;
	exp_p.nvkms_params_size = sizeof(export_id);
	if (ioctl(fd, DRM_IOCTL_NVIDIA_GEM_EXPORT_NVKMS_MEMORY, &exp_p) != 0 ||
	    export_id == 0)
		goto cleanup;

	memset(&imp_p, 0, sizeof(imp_p));
	imp_p.mem_size = mem_size;
	imp_p.nvkms_params_ptr = (uint64_t)(uintptr_t)&export_id;
	imp_p.nvkms_params_size = sizeof(export_id);
	if (ioctl(fd, DRM_IOCTL_NVIDIA_GEM_IMPORT_NVKMS_MEMORY, &imp_p) != 0 ||
	    imp_p.handle == 0)
		goto cleanup;
	imp_handle = imp_p.handle;

	r->gem_nvkms = 1;

	/* 4. PRIME_HANDLE_TO_FD + PRIME_FD_TO_HANDLE DMA-BUF round-trip. */
	memset(&prime_exp, 0, sizeof(prime_exp));
	prime_exp.handle = nvkms_handle;
	prime_exp.flags = DRM_CLOEXEC | DRM_RDWR;
	prime_exp.fd = -1;
	if (ioctl(fd, DRM_IOCTL_PRIME_HANDLE_TO_FD, &prime_exp) != 0 ||
	    prime_exp.fd < 0)
		goto cleanup;
	dmabuf_fd = prime_exp.fd;

	memset(&prime_imp, 0, sizeof(prime_imp));
	prime_imp.fd = dmabuf_fd;
	if (ioctl(fd, DRM_IOCTL_PRIME_FD_TO_HANDLE, &prime_imp) != 0 ||
	    prime_imp.handle == 0)
		goto cleanup;
	if (prime_imp.handle != nvkms_handle)
		prime_imp_handle = prime_imp.handle;

	close(dmabuf_fd);
	dmabuf_fd = -1;
	r->prime_dmabuf = 1;

	/* 5. SEMSURF_FENCE_CTX_CREATE + FENCE_CREATE + FENCE_ATTACH + FENCE_WAIT. */
	memset(&ctx_p, 0, sizeof(ctx_p));
	ctx_p.index = 0;
	if (ioctl(fd, DRM_IOCTL_NVIDIA_SEMSURF_FENCE_CTX_CREATE, &ctx_p) != 0 ||
	    ctx_p.handle == 0)
		goto cleanup;
	fence_ctx_handle = ctx_p.handle;

	memset(&fc_p, 0, sizeof(fc_p));
	fc_p.fence_context_handle = fence_ctx_handle;
	fc_p.timeout_value_ms = 100;
	fc_p.wait_value = 0;
	fc_p.fd = -1;
	if (ioctl(fd, DRM_IOCTL_NVIDIA_SEMSURF_FENCE_CREATE, &fc_p) != 0 ||
	    fc_p.fd < 0)
		goto cleanup;
	sync_fd = fc_p.fd;

	memset(&fa_p, 0, sizeof(fa_p));
	fa_p.handle = nvkms_handle;
	fa_p.fence_context_handle = fence_ctx_handle;
	fa_p.timeout_value_ms = 100;
	fa_p.shared = 0;
	fa_p.wait_value = 0;
	if (ioctl(fd, DRM_IOCTL_NVIDIA_SEMSURF_FENCE_ATTACH, &fa_p) != 0)
		goto cleanup;

	memset(&fw_p, 0, sizeof(fw_p));
	fw_p.fence_context_handle = fence_ctx_handle;
	fw_p.fd = sync_fd;
	fw_p.pre_wait_value = 0;
	fw_p.post_wait_value = 1;
	if (ioctl(fd, DRM_IOCTL_NVIDIA_SEMSURF_FENCE_WAIT, &fw_p) != 0)
		goto cleanup;

	close(sync_fd);
	sync_fd = -1;
	r->semsurf_sync = 1;

cleanup:
	if (mapped != MAP_FAILED)
		munmap(mapped, (size_t)mem_size);
	if (sync_fd >= 0)
		close(sync_fd);
	if (dmabuf_fd >= 0)
		close(dmabuf_fd);
	gem_close(fd, fence_ctx_handle);
	gem_close(fd, prime_imp_handle);
	gem_close(fd, imp_handle);
	gem_close(fd, nvkms_handle);
	return (r->gem_nvkms && r->prime_dmabuf && r->semsurf_sync);
}

static int check_gem_usermem(int fd)
{
	long page_sz = sysconf(_SC_PAGESIZE);
	size_t buf_sz = (page_sz > 0) ? (size_t)page_sz * 4U : 16384U;
	void *ubuf;
	struct drm_nvidia_gem_import_userspace_memory_params imp;
	struct drm_nvidia_gem_identify_object_params id_p;
	int ok = 0;

	ubuf = mmap(NULL, buf_sz, PROT_READ | PROT_WRITE,
		    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (ubuf == MAP_FAILED)
		return 0;

	/* Fault in pages before pin_user_pages_fast. */
	memset(ubuf, 0x5a, buf_sz);

	memset(&imp, 0, sizeof(imp));
	imp.size = (uint64_t)buf_sz;
	imp.address = (uint64_t)(uintptr_t)ubuf;
	if (ioctl(fd, DRM_IOCTL_NVIDIA_GEM_IMPORT_USERSPACE_MEMORY, &imp) != 0 ||
	    imp.handle == 0)
		goto out_unmap;

	memset(&id_p, 0, sizeof(id_p));
	id_p.handle = imp.handle;
	if (ioctl(fd, DRM_IOCTL_NVIDIA_GEM_IDENTIFY_OBJECT, &id_p) == 0 &&
	    id_p.object_type == NV_GEM_OBJECT_USERMEMORY)
		ok = 1;

	gem_close(fd, imp.handle);
out_unmap:
	munmap(ubuf, buf_sz);
	return ok;
}

static int check_dpy_conn_roundtrip(int fd, struct smoke_result *r)
{
	struct drm_nvidia_get_dpy_id_for_connector_id_params to_dpy;
	struct drm_nvidia_get_connector_id_for_dpy_id_params to_conn;

	if (r->first_connector_id == 0)
		return 0;

	memset(&to_dpy, 0, sizeof(to_dpy));
	to_dpy.connectorId = r->first_connector_id;
	if (ioctl(fd, DRM_IOCTL_NVIDIA_GET_DPY_ID_FOR_CONNECTOR_ID, &to_dpy) != 0 ||
	    to_dpy.dpyId == 0)
		return 0;

	r->dpy_id = to_dpy.dpyId;

	memset(&to_conn, 0, sizeof(to_conn));
	to_conn.dpyId = to_dpy.dpyId;
	if (ioctl(fd, DRM_IOCTL_NVIDIA_GET_CONNECTOR_ID_FOR_DPY_ID, &to_conn) != 0)
		return 0;

	return (to_conn.connectorId == r->first_connector_id);
}

static int check_crtc_crc32(int fd, struct smoke_result *r)
{
	struct drm_nvidia_get_crtc_crc32_params v1;
	struct drm_nvidia_get_crtc_crc32_v2_params v2;

	if (r->first_crtc_id == 0)
		return 0;

	memset(&v1, 0, sizeof(v1));
	v1.crtc_id = r->first_crtc_id;
	if (ioctl(fd, DRM_IOCTL_NVIDIA_GET_CRTC_CRC32, &v1) != 0)
		return 0;

	memset(&v2, 0, sizeof(v2));
	v2.crtc_id = r->first_crtc_id;
	if (ioctl(fd, DRM_IOCTL_NVIDIA_GET_CRTC_CRC32_V2, &v2) != 0)
		return 0;

	return (v2.crc32.compositorCrc32.supported == 1 &&
		v2.crc32.rasterGeneratorCrc32.supported == 1 &&
		v2.crc32.outputCrc32.supported == 1 &&
		v2.crc32.compositorCrc32.value == v1.crc32);
}

static int check_unique_id(int fd, const char *drm_path, struct smoke_result *r)
{
	struct drm_nvidia_get_drm_file_unique_id_params p1a;
	struct drm_nvidia_get_drm_file_unique_id_params p1b;
	struct drm_nvidia_get_drm_file_unique_id_params p2;
	int fd2;

	memset(&p1a, 0, sizeof(p1a));
	memset(&p1b, 0, sizeof(p1b));
	if (ioctl(fd, DRM_IOCTL_NVIDIA_GET_DRM_FILE_UNIQUE_ID, &p1a) != 0)
		return 0;
	if (ioctl(fd, DRM_IOCTL_NVIDIA_GET_DRM_FILE_UNIQUE_ID, &p1b) != 0)
		return 0;
	if (p1a.id == 0 || p1a.id != p1b.id)
		return 0;

	fd2 = open(drm_path, O_RDWR | O_CLOEXEC);
	if (fd2 < 0)
		return 0;

	memset(&p2, 0, sizeof(p2));
	if (ioctl(fd2, DRM_IOCTL_NVIDIA_GET_DRM_FILE_UNIQUE_ID, &p2) != 0) {
		close(fd2);
		return 0;
	}
	close(fd2);

	r->unique_id_1 = p1a.id;
	r->unique_id_2 = p2.id;
	return (p2.id != 0 && p2.id != p1a.id);
}

static int check_modeset_ioctl(const char *override_path, uint32_t gpu_id,
			       struct smoke_result *r)
{
	const char *candidates[3];
	size_t n = 0;
	size_t i;
	int ms_fd = -1;
	uint8_t payload[64];
	struct nv_rs_nvkms_ioctl_params req;
	int ok = 0;

	if (override_path && override_path[0] != '\0') {
		candidates[n++] = override_path;
	} else {
		candidates[n++] = "/dev/nvidia-rs-modeset";
		candidates[n++] = "/dev/nvidia-modeset";
	}

	for (i = 0; i < n; i++) {
		ms_fd = open(candidates[i], O_RDWR | O_CLOEXEC);
		if (ms_fd >= 0) {
			strncpy(r->modeset_path, candidates[i],
				sizeof(r->modeset_path) - 1);
			r->modeset_path[sizeof(r->modeset_path) - 1] = '\0';
			break;
		}
	}
	if (ms_fd < 0)
		return 0;

	/* Real 580.178.04 NVKMS AllocDevice (cmd 0, 1512 B): versionString @ +0x00,
	 * gpu_id @ +0x28; expects status == 1 @ +0x274 and deviceHandle != 0 @ +0x278. */
	{
		uint8_t alloc_dev[1512];
		uint8_t reg_surf[152];
		uint8_t free_dev[8];
		uint32_t status_out = 0, dev_handle = 0, surf_handle = 0;

		memset(alloc_dev, 0, sizeof(alloc_dev));
		memcpy(alloc_dev, "580.178.04", 11);
		memcpy(alloc_dev + 0x28, &gpu_id, sizeof(gpu_id));

		memset(&req, 0, sizeof(req));
		req.cmd = 0;
		req.size = sizeof(alloc_dev);
		req.address = (uint64_t)(uintptr_t)alloc_dev;
		if (ioctl(ms_fd, NVKMS_IOCTL_IOWR, &req) != 0)
			goto out_close;
		memcpy(&status_out, alloc_dev + 0x274, 4);
		memcpy(&dev_handle, alloc_dev + 0x278, 4);
		if (status_out != 1 || dev_handle == 0)
			goto out_close;

		/* NVKMS RegisterSurface (cmd 17, 152 B) -> non-zero handle @ +0x90. */
		memset(reg_surf, 0, sizeof(reg_surf));
		memcpy(reg_surf, &dev_handle, 4);
		memset(&req, 0, sizeof(req));
		req.cmd = 17;
		req.size = sizeof(reg_surf);
		req.address = (uint64_t)(uintptr_t)reg_surf;
		if (ioctl(ms_fd, NVKMS_IOCTL_IOWR, &req) != 0)
			goto out_close;
		memcpy(&surf_handle, reg_surf + 0x90, 4);
		if (surf_handle == 0)
			goto out_close;

		/* NVKMS FreeDevice (cmd 1, 8 B). */
		memset(free_dev, 0, sizeof(free_dev));
		memcpy(free_dev, &dev_handle, 4);
		memset(&req, 0, sizeof(req));
		req.cmd = 1;
		req.size = sizeof(free_dev);
		req.address = (uint64_t)(uintptr_t)free_dev;
		if (ioctl(ms_fd, NVKMS_IOCTL_IOWR, &req) != 0)
			goto out_close;
	}

	/* Also keep coverage of compact payload layout. */
	memset(payload, 0, sizeof(payload));
	memcpy(payload, &gpu_id, sizeof(gpu_id));

	memset(&req, 0, sizeof(req));
	req.cmd = 0;
	req.size = sizeof(payload);
	req.address = (uint64_t)(uintptr_t)payload;
	if (ioctl(ms_fd, NVKMS_IOCTL_IOWR, &req) != 0)
		goto out_close;

	memset(&req, 0, sizeof(req));
	req.cmd = 1;
	req.size = sizeof(payload);
	req.address = (uint64_t)(uintptr_t)payload;
	if (ioctl(ms_fd, NVKMS_IOCTL_IOWR, &req) != 0)
		goto out_close;

	ok = 1;

out_close:
	close(ms_fd);
	return ok;
}

int main(int argc, char **argv)
{
	const char *drm_path = (argc > 1 && argv[1][0] != '\0')
				       ? argv[1]
				       : "/dev/dri/card0";
	const char *ms_override = (argc > 2 && argv[2][0] != '\0')
					  ? argv[2]
					  : NULL;
	struct smoke_result r;
	int fd;
	int passed;

	memset(&r, 0, sizeof(r));

	fd = open(drm_path, O_RDWR | O_CLOEXEC);
	if (fd >= 0) {
		r.open_drm = 1;
		r.version = check_version(fd, &r);
		r.client_caps = check_client_caps(fd);
		(void)check_resources_and_connector(fd, &r);
		r.dumb_fb = check_dumb_fb(fd);
		r.dev_info = check_dev_info(fd, &r);
		r.dmabuf_fence_supported = check_dmabuf_and_fence_supported(fd);
		(void)check_gem_nvkms_prime_and_semsurf(fd, &r);
		r.gem_usermem = check_gem_usermem(fd);
		r.dpy_conn_roundtrip = check_dpy_conn_roundtrip(fd, &r);
		r.crtc_crc32 = check_crtc_crc32(fd, &r);
		r.unique_id = check_unique_id(fd, drm_path, &r);
		close(fd);
	}

	r.modeset_ioctl = check_modeset_ioctl(ms_override, r.gpu_id, &r);

	passed = (r.open_drm &&
		  r.version &&
		  r.client_caps &&
		  r.resources &&
		  r.connector &&
		  r.dumb_fb &&
		  r.dev_info &&
		  r.dmabuf_fence_supported &&
		  r.gem_nvkms &&
		  r.prime_dmabuf &&
		  r.gem_usermem &&
		  r.semsurf_sync &&
		  r.dpy_conn_roundtrip &&
		  r.crtc_crc32 &&
		  r.unique_id &&
		  r.modeset_ioctl);

	printf("{\"passed\": %s, \"drm_path\": ", passed ? "true" : "false");
	print_json_escaped(drm_path);
	printf(", \"driver_name\": ");
	print_json_escaped(r.driver_name);
	printf(", \"modeset_path\": ");
	print_json_escaped(r.modeset_path);
	printf(", \"gpu_id\": %u"
	       ", \"counts\": {\"crtcs\": %u, \"connectors\": %u, \"encoders\": %u, \"modes\": %u}"
	       ", \"dpy_id\": %u"
	       ", \"unique_ids\": [%llu, %llu]"
	       ", \"checks\": {"
	       "\"open_drm\": %s, "
	       "\"version\": %s, "
	       "\"client_caps\": %s, "
	       "\"resources\": %s, "
	       "\"connector\": %s, "
	       "\"dumb_fb\": %s, "
	       "\"dev_info\": %s, "
	       "\"dmabuf_fence_supported\": %s, "
	       "\"gem_nvkms\": %s, "
	       "\"prime_dmabuf\": %s, "
	       "\"gem_usermem\": %s, "
	       "\"semsurf_sync\": %s, "
	       "\"dpy_conn_roundtrip\": %s, "
	       "\"crtc_crc32\": %s, "
	       "\"unique_id\": %s, "
	       "\"modeset_ioctl\": %s"
	       "}}\n",
	       r.gpu_id,
	       r.count_crtcs,
	       r.count_connectors,
	       r.count_encoders,
	       r.count_modes,
	       r.dpy_id,
	       (unsigned long long)r.unique_id_1,
	       (unsigned long long)r.unique_id_2,
	       r.open_drm ? "true" : "false",
	       r.version ? "true" : "false",
	       r.client_caps ? "true" : "false",
	       r.resources ? "true" : "false",
	       r.connector ? "true" : "false",
	       r.dumb_fb ? "true" : "false",
	       r.dev_info ? "true" : "false",
	       r.dmabuf_fence_supported ? "true" : "false",
	       r.gem_nvkms ? "true" : "false",
	       r.prime_dmabuf ? "true" : "false",
	       r.gem_usermem ? "true" : "false",
	       r.semsurf_sync ? "true" : "false",
	       r.dpy_conn_roundtrip ? "true" : "false",
	       r.crtc_crc32 ? "true" : "false",
	       r.unique_id ? "true" : "false",
	       r.modeset_ioctl ? "true" : "false");

	return passed ? 0 : 1;
}
