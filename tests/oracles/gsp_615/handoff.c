// SPDX-License-Identifier: MIT
// Cold GA102, default heap policy. Use the release's wire types and NVKV encoder.
#include <stdio.h>
#include "nvtypes.h"
#include "nvmisc.h"
#include "nvstatus.h"
#include "gsp/gsp_fw_wpr_meta_v1.h"
#include "libos_init_args.h"
#define LIBOS_LOG_OFFLINE_DECODER 1
#include "libos_log.h"
#include "nv-firmware-chip-family-select.h"
// The release header also declares unused string/array helpers via NvPort.
#define PORT_IS_KERNEL_BUILD 0
#define PORT_IS_CHECKED_BUILD 0
#define PORT_MODULE_atomic 1
#define PORT_MODULE_memory 1
#define PORT_MODULE_string 1
#define PORT_BREAKPOINT_CHECKED() ((void)0)
#define PORT_COVERAGE_PUSH_OFF()
#define PORT_COVERAGE_POP()
#include "nvkv/nvkv.h"
#include "gmcapi/gmcapi_base.h"
#include "gmcapi/gmcapi_system_info.h"
#include "mctp_format.h"
#include "nvdm_format.h"
#include "published/ampere/ga100/dev_fb.h"

#define MIB (1ULL << 20)

static int wpr(NvU64 vgaWorkspaceSize)
{
    GspFwWprMetaV1 m = {0};
    m.magic = GSP_FW_WPR_META_MAGIC;
    m.revision = GSP_FW_WPR_META_REVISION;
    m.fbSize = 24ULL << 30;
    m.vgaWorkspaceSize = vgaWorkspaceSize;
    m.vgaWorkspaceOffset = m.fbSize - m.vgaWorkspaceSize;
    // R615 g_mem_mgr_nvoc.c selects the no-lock HAL on GA102.
    m.gspFwWprEnd = NV_ALIGN_DOWN64(m.vgaWorkspaceOffset, 0x20000);
    m.frtsSize = MIB;
    m.frtsOffset = m.gspFwWprEnd - m.frtsSize;
    m.sizeOfBootloader = 24576;
    m.sizeOfRadix3Elf = 26992640;
    m.sizeOfSignature = 4096;
    m.bootBinOffset = NV_ALIGN_DOWN64(m.frtsOffset - m.sizeOfBootloader, 4096);
    m.gspFwOffset = NV_ALIGN_DOWN64(m.bootBinOffset - m.sizeOfRadix3Elf, 65536);
    m.nonWprHeapSize = MIB;
    NvU64 maxHeap = 256 * MIB - 2 * MIB - NV_ALIGN_UP64(m.fbSize - m.gspFwOffset, MIB);
    NvU64 heap = (22 + 8 + 96) * MIB + NV_ALIGN_UP64(24ULL * (96 << 10), MIB);
    m.gspFwHeapOffset = NV_ALIGN_DOWN64(m.gspFwOffset - NV_MIN(heap, maxHeap), MIB);
    m.gspFwHeapSize = NV_ALIGN_DOWN64(m.gspFwOffset - m.gspFwHeapOffset, MIB);
    m.gspFwWprStart = m.gspFwHeapOffset - MIB;
    m.gspFwRsvdStart = m.nonWprHeapOffset = m.gspFwWprStart - MIB;
    m.sysmemAddrOfRadix3Elf = 0x1100000000ULL;
    m.sysmemAddrOfBootloader = 0x1200000000ULL;
    m.sysmemAddrOfSignature = 0x1300000000ULL;
    m.bootloaderCodeOffset = 0x1800;
    m.bootloaderDataOffset = 0x800;
    m.bootloaderManifestOffset = 0;
    m.flags = GSP_FW_FLAGS_CLOCK_BOOST;
    return fwrite(&m, sizeof(m), 1, stdout) == 1;
}

static int libos(void)
{
    LibosMemoryRegionInitArgument args[4096 / sizeof(LibosMemoryRegionInitArgument)] = {0};
    const nv_firmware_kernel_log_info_t *kernel =
        nv_firmware_kernel_log_info_for_gpu(GPU_ARCHITECTURE_AMPERE, GPU_IMPLEMENTATION_GA102);
    if (kernel == NULL || kernel->elf_section_name == NULL)
        return 0;
    const struct { const char *name; NvU64 size; } regions[] = {
        {"LOGINIT", 65536}, {"LOGINTR", 65536}, {"LOGRM", 65536}, {"LOGMNOC", 65536},
        {"LOGDBG", 65536}, {"LOGROOT", 4096}, {"LOGRMON", 4096},
        {NV_FIRMWARE_KERNEL_LOG_MEMORY_ID, 65536}, {"RMARGS", 4096}
    };
    for (size_t i = 0; i < NV_ARRAY_ELEMENTS(regions); ++i) {
        for (const char *c = regions[i].name; *c; ++c)
            args[i].id8 = (args[i].id8 << 8) | (unsigned char)*c;
        args[i].pa = 0x1800000000ULL + i * 65536;
        args[i].size = regions[i].size;
        args[i].kind = LIBOS_MEMORY_REGION_CONTIGUOUS;
        args[i].loc = LIBOS_MEMORY_REGION_LOC_SYSMEM;
    }
    return fwrite(args, sizeof(args), 1, stdout);
}

// libosExtractLog_ReadRecord walks arguments, packed metadata, and timestamp
// backwards from PUT. Put the newest record across the physical ring boundary.
static NvU64 log_meta(NvU32 words, NvU64 offset)
{
    return REF_NUM64(LIBOS_LOG_METADATA_VA, offset) |
           REF_NUM64(LIBOS_LOG_METADATA_TOTAL_ARGS, words) |
           REF_NUM64(LIBOS_LOG_METADATA_TASK_ID, LIBOS_LOG_TASK_GSP_INIT);
}

static int log_ring(void)
{
    NvU64 ring[16] = {(1ULL << 32) + 3};
    NvU64 words[] = {
        log_meta(2, 0x18), 100,
        1, 2, 3, 4, 5, log_meta(7, 0x30), 200,
        0xffffffff00000001ULL, 0, 7, 0x40, log_meta(6, 0x123456789abcULL), 300
    };
    const size_t entries = NV_ARRAY_ELEMENTS(ring) - 1;
    for (size_t i = 0; i < NV_ARRAY_ELEMENTS(words); ++i)
        ring[1 + ((ring[0] - NV_ARRAY_ELEMENTS(words) + i) % entries)] = words[i];
    return fwrite(ring, sizeof(ring), 1, stdout) == 1;
}

int main(void)
{
    // kmemsysProgramSysmemFlushBuffer_GA100, with both address fields in use.
    NvU64 aligned = 0x53abcdef1000ULL >> 8;
    NvU32 flush[] = {
        NV_PFB_NISO_FLUSH_SYSMEM_ADDR_HI, NV_PFB_NISO_FLUSH_SYSMEM_ADDR,
        FLD_SET_DRF_NUM(_PFB, _NISO_FLUSH_SYSMEM_ADDR_HI, _ADR_63_40,
                        NvU64_HI32(aligned) & NV_PFB_NISO_FLUSH_SYSMEM_ADDR_HI_MASK, 0xa5000000U),
        DRF_NUM(_PFB, _NISO_FLUSH_SYSMEM_ADDR, _ADR_39_08, NvU64_LO32(aligned)),
    };
    NvU64 words[64] = {0};
    NVKVContext kv = NVKV_BEGIN(words, 0, NV_ARRAY_ELEMENTS(words));
    nvkvSetSeq32_4U(&kv, 0, NVGMC_SI_PCI_DEVICE_ID, 0x220410de, 0x123410de, 0xa1, 0, 3);
    nvkvSetSeq64_4U(&kv, 0, NVGMC_SI_GPU_PHYS_ADDR, 1ULL<<32, 2ULL<<32, 3ULL<<32, 0);
    nvkvSetSeq64_1U(&kv, 0, NVGMC_SI_NV_DOMAIN_BUS_DEVICE_FUNC, 0x900001202ULL);
    nvkvSetImm32(&kv, 0, NVGMC_SI_HOST_ARCH, NVGMC_SI_HOST_ARCH_X86_64);
    nvkvSetImm32(&kv, 0, NVGMC_SI_HOST_OS_TYPE, NVGMC_SI_HOST_OS_TYPE_UNIX);
    nvkvSetSeq32_2U(&kv, 0, NVGMC_SI_PCI_CONFIG_MIRROR_BASE, 0x88000, 0x1000, 2);
    nvkvSetSeq64_1U(&kv, 0, NVGMC_SI_MAX_USER_VA, 1ULL<<47);
    nvkvSetImm32(&kv, 0, NVGMC_SI_HOST_PAGE_SIZE, 4096);
    nvkvSetImm32(&kv, 0, NVGMC_SI_UNSTABLE_INTERFACE_SUPPORT, 0);
    GMCAPI_HEADER cmd = {0};
    cmd.command = GMCAPI_CMD_GSP_INIT;
    cmd.sequence = 0x100000002ULL;
    cmd.size = NVKV_END(&kv) * sizeof(words[0]);
    cmd.request.max_response_size = 48 * 1024;
    NvU32 payload = sizeof(cmd) + cmd.size;
    NvU32 transport[] = {0x4d435450, 24 + payload, mctpCreateTransportHeader(1, 1, 0, 0, 0),
                         mctpCreateNvdmHeader(NVDM_TYPE_GMCAPI), payload, 0};
    return !(wpr(MIB) && wpr(0x20000) && libos() && log_ring() && fwrite(flush, sizeof(flush), 1, stdout) && fwrite(transport, sizeof(transport), 1, stdout) &&
             fwrite(&cmd, sizeof(cmd), 1, stdout) && fwrite(words, cmd.size, 1, stdout));
}
