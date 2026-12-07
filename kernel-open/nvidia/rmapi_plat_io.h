/* SPDX-License-Identifier: MIT */
#ifndef NV_RS_RMAPI_PLAT_IO_H
#define NV_RS_RMAPI_PLAT_IO_H

/* Platform GPU BAR IO VMA tracking and removal-time revocation shared by
 * rmapi_node.c and host fixture tests. The includer must provide:
 *   static bool nv_rs_rmapi_plat_node_live(int gpu, unsigned int generation);
 */

struct nv_rs_plat_io_vma {
    struct kref refcount;
    struct list_head link;
    struct file *file;
    int gpu;
    unsigned int generation;
    unsigned long pgoff;
    u64 io_phys;
    u64 io_bytes;
    bool revoked;
};

static DEFINE_MUTEX(nv_rs_rmapi_plat_io_lock);
static LIST_HEAD(nv_rs_rmapi_plat_io_vmas);
/* Start well above sysmem allocation page offsets so platform IO zaps never hit RAM VMAs.
 * This global cursor advances monotonically without recycling freed ranges and returns
 * -ENOMEM if exhausted against (MAX_LFS_FILESIZE >> PAGE_SHIFT). */
static unsigned long nv_rs_rmapi_plat_io_next_pgoff = 1UL << 20;

static void nv_rs_plat_io_vma_unlink_locked(struct kref *kref)
{
    struct nv_rs_plat_io_vma *map = container_of(kref, struct nv_rs_plat_io_vma, refcount);

    list_del_init(&map->link);
}

static void nv_rs_rmapi_plat_io_vma_open(struct vm_area_struct *vma)
{
    struct nv_rs_plat_io_vma *map = vma->vm_private_data;

    if (map)
        kref_get(&map->refcount);
}

static void nv_rs_rmapi_plat_io_vma_close(struct vm_area_struct *vma)
{
    struct nv_rs_plat_io_vma *map = vma->vm_private_data;
    int released;

    if (!map)
        return;
    mutex_lock(&nv_rs_rmapi_plat_io_lock);
    released = kref_put(&map->refcount, nv_rs_plat_io_vma_unlink_locked);
    mutex_unlock(&nv_rs_rmapi_plat_io_lock);
    if (released)
        kfree(map);
}

static vm_fault_t nv_rs_rmapi_plat_io_fault(struct vm_fault *vmf)
{
    struct vm_area_struct *vma = vmf->vma;
    struct nv_rs_plat_io_vma *map = vma->vm_private_data;
    vm_fault_t result = VM_FAULT_SIGBUS;

    if (!map)
        return VM_FAULT_SIGBUS;
    mutex_lock(&nv_rs_rmapi_plat_io_lock);
    if (!map->revoked && map->gpu >= 0 && map->gpu < NV_RS_RMAPI_MAX_GPUS &&
        vmf->pgoff >= map->pgoff) {
        u64 off = (u64)(vmf->pgoff - map->pgoff) << PAGE_SHIFT;

        if (nv_rs_rmapi_plat_node_live(map->gpu, map->generation) && off < map->io_bytes)
            result = vmf_insert_pfn_prot(vma, vmf->address,
                                         (map->io_phys + off) >> PAGE_SHIFT,
                                         vma->vm_page_prot);
    }
    mutex_unlock(&nv_rs_rmapi_plat_io_lock);
    return result;
}

static const struct vm_operations_struct nv_rs_rmapi_plat_io_vm_operations = {
    .open = nv_rs_rmapi_plat_io_vma_open,
    .close = nv_rs_rmapi_plat_io_vma_close,
    .fault = nv_rs_rmapi_plat_io_fault,
};

static int nv_rs_rmapi_plat_io_mmap_setup(struct file *file, struct vm_area_struct *vma,
                                          int gpu, unsigned int generation,
                                          u64 io_phys, u64 size)
{
    u64 pages = (vma->vm_end - vma->vm_start) >> PAGE_SHIFT;
    struct nv_rs_plat_io_vma *map = kzalloc(sizeof(*map), GFP_KERNEL);

    if (!map)
        return -ENOMEM;
    mutex_lock(&nv_rs_rmapi_plat_io_lock);
    if (!nv_rs_rmapi_plat_node_live(gpu, generation)) {
        mutex_unlock(&nv_rs_rmapi_plat_io_lock);
        kfree(map);
        return -ENODEV;
    }
    if (!pages || pages > (MAX_LFS_FILESIZE >> PAGE_SHIFT) ||
        nv_rs_rmapi_plat_io_next_pgoff > (MAX_LFS_FILESIZE >> PAGE_SHIFT) - pages) {
        mutex_unlock(&nv_rs_rmapi_plat_io_lock);
        kfree(map);
        return -ENOMEM;
    }
    kref_init(&map->refcount);
    map->file = file;
    map->gpu = gpu;
    map->generation = generation;
    map->pgoff = nv_rs_rmapi_plat_io_next_pgoff;
    nv_rs_rmapi_plat_io_next_pgoff += pages;
    map->io_phys = io_phys;
    map->io_bytes = size;
    list_add_tail(&map->link, &nv_rs_rmapi_plat_io_vmas);
    mutex_unlock(&nv_rs_rmapi_plat_io_lock);
    /* Synthetic pgoff (>= 1 << 20) keeps unmap_mapping_range() aligned to this BAR VMA
     * without touching sysmem mappings; as a trade-off, /proc/<pid>/maps shows this
     * synthetic offset and ptrace/gdb access fails because .access is omitted. */
    vma->vm_pgoff = map->pgoff;
    vma->vm_private_data = map;
    vma->vm_ops = &nv_rs_rmapi_plat_io_vm_operations;
    return 0;
}

#ifdef __KERNEL__
static inline struct file *nv_rs_plat_io_try_get_file(struct file *file)
{
#if defined(NV_RS_HAVE_FILE_REF) || LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
    return file_ref_get(&file->f_ref) ? file : NULL;
#else
    return atomic_long_inc_not_zero(&file->f_count) ? file : NULL;
#endif
}
#endif

/*
 * Unlink and free any platform IO VMA records still referencing @file when it is
 * released. On kernels predating the upstream mmap_region() rework, a post-->mmap
 * failure can free the VMA without calling vm_ops->close; by the time ->release runs
 * (f_count == 0), no live VMAs remain and any concurrent revoker skips the dying file
 * via nv_rs_plat_io_try_get_file().
 */
static void nv_rs_rmapi_plat_io_release_file(struct file *file)
{
    struct nv_rs_plat_io_vma *map, *tmp;
    LIST_HEAD(orphans);

    if (!file)
        return;
    mutex_lock(&nv_rs_rmapi_plat_io_lock);
    list_for_each_entry_safe(map, tmp, &nv_rs_rmapi_plat_io_vmas, link) {
        if (map->file == file) {
            list_del_init(&map->link);
            list_add_tail(&map->link, &orphans);
        }
    }
    mutex_unlock(&nv_rs_rmapi_plat_io_lock);
    list_for_each_entry_safe(map, tmp, &orphans, link) {
        list_del_init(&map->link);
        kfree(map);
    }
}

static void nv_rs_rmapi_revoke_gpu_plat_io(int minor, unsigned int generation)
{
    for (;;) {
        struct nv_rs_plat_io_vma *map, *target = NULL;
        struct file *file = NULL;
        loff_t start = 0, len = 0;

        mutex_lock(&nv_rs_rmapi_plat_io_lock);
        list_for_each_entry(map, &nv_rs_rmapi_plat_io_vmas, link) {
            if (!map->revoked && map->gpu == minor && map->generation == generation) {
                map->revoked = true;
                file = nv_rs_plat_io_try_get_file(map->file);
                if (!file)
                    continue;
                start = (loff_t)map->pgoff << PAGE_SHIFT;
                len = (loff_t)map->io_bytes;
                target = map;
                break;
            }
        }
        mutex_unlock(&nv_rs_rmapi_plat_io_lock);
        if (!target)
            break;
        unmap_mapping_range(file->f_mapping, start, len, 1);
        fput(file);
    }
}

#endif
