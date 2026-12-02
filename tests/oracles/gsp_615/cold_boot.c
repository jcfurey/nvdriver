// SPDX-License-Identifier: MIT
// Run on the host against NVIDIA's 615.71.09 headers. Values follow
// _getMsgQueueParams and kgspPopulateGspRmInitArgs_IMPL for a discrete GA102.
#include <stddef.h>
#include <stdio.h>
#include <zlib.h>
#include "gpu/gsp/gsp_init_args.h"
#include "msgq/msgq_priv.h"
#include "rmRiscvUcode.h"

#define BINDATA_CONST const
#define BINDATA_INCLUDE_DATA
#include "g_bindata_kgspGetBinArchiveGspRmBoot_GA102.c"

static int unpack(const NvU64 *src, unsigned int src_size, void *dest, unsigned int dest_size)
{
    z_stream stream = {0};
    stream.next_in = (Bytef *)src;
    stream.avail_in = src_size;
    stream.next_out = dest;
    stream.avail_out = dest_size;
    if (inflateInit2(&stream, -MAX_WBITS) != Z_OK)
        return 0;
    int result = inflate(&stream, Z_FINISH);
    int finished = result == Z_STREAM_END && stream.total_out == dest_size;
    return inflateEnd(&stream) == Z_OK && finished;
}

int main(void)
{
    GSP_ARGUMENTS_CACHED args = {0};
    MESSAGE_QUEUE_INIT_ARGUMENTS *q = &args.messageQueueInitArguments;
    const NvU32 queue_bytes = 0x40000;
    NvU32 ptes = (2 * queue_bytes) / RM_PAGE_SIZE;

    ptes += (ptes * sizeof(NvU64) + RM_PAGE_SIZE - 1) / RM_PAGE_SIZE;
    args.magic = GSP_ARGUMENTS_MAGIC_VALUE;
    args.size = sizeof(args);
    args.flags = GSP_ARGUMENTS_FLAG_STACK_IN_DMEM;
    q->sharedMemPhysAddr = 0x1a00000000ULL;
    q->cmdQueueOffset = (ptes * sizeof(NvU64) + RM_PAGE_SIZE - 1) & ~(NvU64)RM_PAGE_MASK;
    q->statQueueOffset = q->cmdQueueOffset + queue_bytes;
    q->queueElementHdrSize = 24;
    q->queueElementSizeMin = RM_PAGE_SIZE;
    q->queueElementSizeMax = 16 * RM_PAGE_SIZE;
    q->queueHeaderAlign = 4;
    q->queueElementAlign = RM_PAGE_SHIFT;
    q->pageTableEntryCount = ptes;
    args.gpuInstance = 3;
    args.rmStateMonitorBufferArgs.pa = 0x1900000000ULL;
    args.rmStateMonitorBufferArgs.size = RM_PAGE_SIZE;
    args.bindataArgs.radix3 = 0x1500000000ULL;
    args.bindataArgs.size = 58215936;
    msgqTxHeader tx = {0};
    tx.versionMajor = MSGQ_VERSION_MAJOR;
    tx.versionMinor = MSGQ_VERSION_MINOR;
    tx.size = queue_bytes;
    tx.msgSize = RM_PAGE_SIZE;
    tx.entryOff = (sizeof(tx) + RM_PAGE_MASK) & ~RM_PAGE_MASK;
    tx.msgCount = (tx.size - tx.entryOff) / tx.msgSize;
    static NvU8 image[24576];
    // The GA102 v5 descriptor ends just before the multihart fields.
    RM_RISCV_UCODE_DESC desc = {0};
    if (!unpack(kgspBinArchiveGspRmBoot_GA102_BINDATA_LABEL_UCODE_IMAGE_PROD_data,
                sizeof(kgspBinArchiveGspRmBoot_GA102_BINDATA_LABEL_UCODE_IMAGE_PROD_data),
                image, sizeof(image)) ||
        !unpack(kgspBinArchiveGspRmBoot_GA102_BINDATA_LABEL_UCODE_DESC_PROD_data,
                sizeof(kgspBinArchiveGspRmBoot_GA102_BINDATA_LABEL_UCODE_DESC_PROD_data),
                &desc, offsetof(RM_RISCV_UCODE_DESC, bIsSmp)))
        return 1;
    if (desc.appVersion != 0)
        return 1;
    const NvU32 loader_fields[] = {
        desc.version, desc.monitorCodeOffset, desc.monitorDataOffset, desc.manifestOffset
    };
    return fwrite(&args, sizeof(args), 1, stdout) != 1 ||
           fwrite(&tx, sizeof(tx), 1, stdout) != 1 ||
           fwrite(loader_fields, sizeof(loader_fields), 1, stdout) != 1 ||
           fwrite(image, sizeof(image), 1, stdout) != 1;
}
