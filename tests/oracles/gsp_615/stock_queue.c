// SPDX-License-Identifier: MIT
// Execute the tagged queue library with host memory and four emulated registers.
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "swref/published/turing/tu102/dev_gsp.h"
#include "msgq/msgq.h"
#include "msgq/msgq_priv.h"

// msgq.c needs only these OS services from nvport and core.
#define _NVPORT_H_
#define __CORE_H__
#define portMemSet memset
static void *portMemCopy(void *dst, size_t capacity, const void *src, size_t size)
{
    if (size > capacity) abort();
    return memcpy(dst, src, size);
}
#define portAtomicMemoryFenceLoad() atomic_thread_fence(memory_order_acquire)
#define portAtomicMemoryFenceStore() atomic_thread_fence(memory_order_release)
#define portAtomicMemoryFenceFull() atomic_thread_fence(memory_order_seq_cst)
#include <msgq.c>

static NvU32 regs[4];
static unsigned reg_slot(NvU32 addr)
{
    switch (addr) {
    case NV_PGSP_QUEUE_HEAD(0): return 0;
    case NV_PGSP_QUEUE_TAIL(0): return 1;
    case NV_PGSP_MSGQ_HEAD(0):  return 2;
    case NV_PGSP_MSGQ_TAIL(0):  return 3;
    default: abort();
    }
}
void osGpuWriteReg032(OBJGPU *gpu, NvU32 addr, NvV32 value) { regs[reg_slot(addr)] = value; }
NvU32 osGpuReadReg032(OBJGPU *gpu, NvU32 addr) { return regs[reg_slot(addr)]; }

// One operation and argument per line. Output includes the return value and
// both host-owned registers. Offsets are relative to the combined allocation.
int main(void)
{
    enum { PAGE = 4096, BYTES = 0x40000 };
    static NvU8 shared[PAGE + 2 * BYTES];
    NvU8 *cmd = shared + PAGE, *msg = cmd + BYTES;
    msgqMetadata meta;
    msgqHandle q;
    if (msgqInit(&q, &meta) ||
        msgqTxCreate(q, cmd, BYTES, PAGE, 4, 12, NULL, NV_PGSP_QUEUE_HEAD(0), NV_PGSP_QUEUE_TAIL(0))) return 1;
    char op;
    unsigned arg;
    while (scanf(" %c %u", &op, &arg) == 2) {
        const NvU8 *slot;
        long long value = 0;
        switch (op) {
        case 'L':
            memcpy(msg, cmd, sizeof(msgqTxHeader));
            ((msgqTxHeader *)msg)->versionMajor = arg;
            value = msgqRxLink(q, msg, BYTES, PAGE, NV_PGSP_MSGQ_HEAD(0), NV_PGSP_MSGQ_TAIL(0)) == 0;
            break;
        case 'T': regs[1] = arg; break;
        case 'H': regs[2] = arg; break;
        case 'F': value = msgqTxGetFreeSpace(q); break;
        case 'A': value = msgqRxGetReadAvailable(q); break;
        case 'W':
            slot = msgqTxGetWriteBuffer(q, arg);
            value = slot ? slot - shared : -1; break;
        case 'R':
            slot = msgqRxGetReadBuffer(q, arg);
            value = slot ? slot - shared : -1; break;
        case 'S': value = msgqTxSubmitBuffers(q, arg) == 0; break;
        case 'C': value = msgqRxMarkConsumed(q, arg) == 0; break;
        default: return 1;
        }
        printf("%lld %u %u\n", value, regs[0], regs[3]);
    }
    return ferror(stdin) || ferror(stdout);
}
