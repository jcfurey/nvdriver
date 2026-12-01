// SPDX-License-Identifier: MIT
/* Linux services for the GA10x GSP-RM client (src/nvidia/kernel/ga10x_*.rs): log lines, a sleeping wait, PCI facts
 * and config space, a BAR0 fill, the CPU clocks, the caller's credentials, module parameters. No GPU logic lives here. */
#include <linux/capability.h>
#include <linux/delay.h>
#include <linux/io.h>
#include <linux/ktime.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/pci.h>
#include <linux/sched.h>
#include <linux/timekeeping.h>
#ifdef CONFIG_X86
#include <asm/tsc.h>
#endif
#include "pci_adapter.h"

void *nv_rs_pci_pdev(struct nv_rs_pci *pci);

static bool ga10x_gsp = true;
module_param(ga10x_gsp, bool, 0444);
MODULE_PARM_DESC(ga10x_gsp, "GA10x: boot GSP-RM and run the kernel-side RM in ga10x*.rs; 0 = gsp_bringup's own path (default: 1)");
static bool ga10x_events = true;
module_param(ga10x_events, bool, 0444);
MODULE_PARM_DESC(ga10x_events, "GA10x and GV100: RM events from the engines' non-stall interrupts (default: 1)");
static bool gsp_route_trace;
module_param(gsp_route_trace, bool, 0644);
MODULE_PARM_DESC(gsp_route_trace, "Log GA10x GSP-RM routing: controls, mirrored allocs and frees (default: 0)");

bool nv_rs_ga10x_gsp_enabled(void);
bool nv_rs_ga10x_gsp_enabled(void)
{
    return ga10x_gsp;
}

bool nv_rs_ga10x_events_enabled(void);
bool nv_rs_ga10x_events_enabled(void)
{
    return ga10x_events;
}

bool nv_rs_ga10x_route_trace(void);
bool nv_rs_ga10x_route_trace(void)
{
    return READ_ONCE(gsp_route_trace);
}

/* "ga10x: <what> a b c d" (hex), on the GPU's device when there is one */
void nv_rs_ga10x_note(struct nv_rs_pci *pci, const char *what, u64 a, u64 b, u64 c, u64 d);
void nv_rs_ga10x_note(struct nv_rs_pci *pci, const char *what, u64 a, u64 b, u64 c, u64 d)
{
    struct device *dev = pci ? nv_rs_pci_device(pci) : NULL;

    if (dev)
        dev_info(dev, "ga10x: %s %llx %llx %llx %llx\n", what, a, b, c, d);
    else
        pr_info("nvidia_rs: ga10x: %s %llx %llx %llx %llx\n", what, a, b, c, d);
}

void nv_rs_ga10x_error(struct nv_rs_pci *pci, const char *what, u64 a, u64 b, u64 c, u64 d);
void nv_rs_ga10x_error(struct nv_rs_pci *pci, const char *what, u64 a, u64 b, u64 c, u64 d)
{
    struct device *dev = pci ? nv_rs_pci_device(pci) : NULL;

    if (dev)
        dev_err(dev, "ga10x: %s %llx %llx %llx %llx\n", what, a, b, c, d);
    else
        pr_err("nvidia_rs: ga10x: %s %llx %llx %llx %llx\n", what, a, b, c, d);
}

/* a message with three numbers and a text from the GPU (GSP-RM's error log) */
void nv_rs_ga10x_text(struct nv_rs_pci *pci, const char *what, u32 a, u32 b, u32 c, const u8 *text, u32 len);
void nv_rs_ga10x_text(struct nv_rs_pci *pci, const char *what, u32 a, u32 b, u32 c, const u8 *text, u32 len)
{
    struct device *dev = pci ? nv_rs_pci_device(pci) : NULL;

    if (dev)
        dev_err(dev, "ga10x: %s %u %u %u: %.*s\n", what, a, b, c, (int)min_t(u32, len, 256), text);
}

/* process context only */
void nv_rs_os_sleep_us(u32 us);
void nv_rs_os_sleep_us(u32 us)
{
    if (us < 10)
        udelay(us);
    else if (us <= 20000)
        usleep_range(us, us + us / 4);
    else
        msleep(DIV_ROUND_UP(us, 1000));
}

struct nv_rs_ga10x_pci_info {
    u64 bar[6];
    u64 bar_len[6];
    u32 io_bars;
    u16 vendor, device, subsystem_vendor, subsystem_device;
    u8 revision, pad[3];
    u32 dev_id;
    u64 max_user_va;
    u64 page_size;
};

int nv_rs_ga10x_pci_info(struct nv_rs_pci *pci, struct nv_rs_ga10x_pci_info *out);
int nv_rs_ga10x_pci_info(struct nv_rs_pci *pci, struct nv_rs_ga10x_pci_info *out)
{
    struct pci_dev *pdev = pci ? nv_rs_pci_pdev(pci) : NULL;
    int i;

    if (!pdev || !out)
        return -ENODEV;
    memset(out, 0, sizeof(*out));
    for (i = 0; i < 6; i++) {
        out->bar[i] = pci_resource_start(pdev, i);
        out->bar_len[i] = pci_resource_len(pdev, i);
        if (pci_resource_flags(pdev, i) & IORESOURCE_IO)
            out->io_bars |= 1u << i;
    }
    out->vendor = pdev->vendor;
    out->device = pdev->device;
    out->subsystem_vendor = pdev->subsystem_vendor;
    out->subsystem_device = pdev->subsystem_device;
    out->revision = pdev->revision;
    out->dev_id = pci_dev_id(pdev);
    out->max_user_va = TASK_SIZE;
    out->page_size = PAGE_SIZE;
    return 0;
}

int nv_rs_ga10x_cfg_read32(struct nv_rs_pci *pci, u32 offset, u32 *value);
int nv_rs_ga10x_cfg_read32(struct nv_rs_pci *pci, u32 offset, u32 *value)
{
    struct pci_dev *pdev = pci ? nv_rs_pci_pdev(pci) : NULL;

    if (!pdev || !value || nv_rs_pci_is_removed(pci))
        return -ENODEV;
    return pcibios_err_to_errno(pci_read_config_dword(pdev, offset, value));
}

/* The first-open diagnostic has exclusive use of this driver-owned PF.
 * Stop new DMA and drain outstanding transactions before returning pages. */
int nv_rs_ga10x_drain_master(struct nv_rs_pci *pci);
int nv_rs_ga10x_drain_master(struct nv_rs_pci *pci)
{
    struct pci_dev *pdev = pci ? nv_rs_pci_pdev(pci) : NULL;
    u16 command;

    if (!pdev || nv_rs_pci_is_removed(pci))
        return -ENODEV;
    if (nv_rs_pci_bus_master(pci, false) ||
        pci_read_config_word(pdev, PCI_COMMAND, &command) ||
        (command & PCI_COMMAND_MASTER))
        return -EIO;
    return pci_wait_for_pending_transaction(pdev) ? 0 : -ETIMEDOUT;
}

int nv_rs_ga10x_cfg_write32(struct nv_rs_pci *pci, u32 offset, u32 value);
int nv_rs_ga10x_cfg_write32(struct nv_rs_pci *pci, u32 offset, u32 value)
{
    struct pci_dev *pdev = pci ? nv_rs_pci_pdev(pci) : NULL;

    if (!pdev || nv_rs_pci_is_removed(pci))
        return -ENODEV;
    return pcibios_err_to_errno(pci_write_config_dword(pdev, offset, value));
}

/* `count` dwords of `value` from BAR0 offset `offset` (zeroing video memory through the BAR0 window) */
int nv_rs_ga10x_bar0_fill32(struct nv_rs_pci *pci, u64 offset, u32 value, u32 count);
int nv_rs_ga10x_bar0_fill32(struct nv_rs_pci *pci, u64 offset, u32 value, u32 count)
{
    return nv_rs_pci_bar0_fill32(pci, offset, value, count);
}

bool nv_rs_os_capable_admin(void);
bool nv_rs_os_capable_admin(void)
{
    return capable(CAP_SYS_ADMIN);
}

u32 nv_rs_os_tgid(void);
u32 nv_rs_os_tgid(void)
{
    return task_tgid_nr(current);
}

/* CPU clocks for GPU / CPU time correlation: 1 = wall clock (us since the epoch), 2 = TSC, 3 = monotonic raw (ns) */
u64 nv_rs_os_cpu_clock(u32 which);
u64 nv_rs_os_cpu_clock(u32 which)
{
    switch (which) {
    case 1:
        return ktime_get_real_ns() / 1000;
#ifdef CONFIG_X86
    case 2:
        return rdtsc_ordered();
#endif
    case 3:
        return ktime_get_raw_ns();
    default:
        return 0;
    }
}
