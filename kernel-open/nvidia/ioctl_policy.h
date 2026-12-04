/* SPDX-License-Identifier: MIT */
#ifndef NV_RS_IOCTL_POLICY_H
#define NV_RS_IOCTL_POLICY_H
#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/ioctl.h>
typedef u32 nv_rs_u32;
typedef u64 nv_rs_u64;
#else
#include <stdint.h>
#include <sys/ioctl.h>
typedef uint32_t nv_rs_u32;
typedef uint64_t nv_rs_u64;
#endif
#define NV_RS_OUTER_MAX 16384U
#define NV_RS_XFER_CMD 211U
struct nv_rs_xfer { nv_rs_u32 command; nv_rs_u32 size; nv_rs_u64 pointer; };
struct nv_rs_request { nv_rs_u32 command; nv_rs_u32 size; nv_rs_u64 pointer; };
/* LP64 wire/ioctl policy (x86_64 and AArch64 share asm-generic/ioctl.h bitfields
 * and identical natural alignment for u32/u64). A single XFER envelope; no recursive transport nesting. */
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct nv_rs_xfer) == 16, "nv_rs_xfer must be 16 bytes (LP64 ABI)");
_Static_assert(sizeof(struct nv_rs_request) == 16, "nv_rs_request must be 16 bytes (LP64 ABI)");
_Static_assert(__builtin_offsetof(struct nv_rs_xfer, size) == 4, "nv_rs_xfer.size offset");
_Static_assert(__builtin_offsetof(struct nv_rs_xfer, pointer) == 8, "nv_rs_xfer.pointer offset");
_Static_assert(__builtin_offsetof(struct nv_rs_request, size) == 4, "nv_rs_request.size offset");
_Static_assert(__builtin_offsetof(struct nv_rs_request, pointer) == 8, "nv_rs_request.pointer offset");
#endif
static inline int nv_rs_plan(unsigned int ioctl_command, nv_rs_u64 user_pointer,
                              const struct nv_rs_xfer *xfer,
                              struct nv_rs_request *request)
{
    if (_IOC_TYPE(ioctl_command) != 'F')
        return -25; /* ENOTTY */
    if (_IOC_DIR(ioctl_command) != (_IOC_READ | _IOC_WRITE))
        return -22;
    request->command = _IOC_NR(ioctl_command);
    request->size = _IOC_SIZE(ioctl_command);
    request->pointer = user_pointer;
    if (request->command == NV_RS_XFER_CMD) {
        if (request->size != sizeof(struct nv_rs_xfer))
            return -22;
        if (!xfer)
            return 1; /* caller must copy exactly one 16-byte header */
        request->command = xfer->command;
        request->size = xfer->size;
        request->pointer = xfer->pointer;
        if (request->command == NV_RS_XFER_CMD || request->command > 255)
            return -22;
    }
    if (request->size > NV_RS_OUTER_MAX)
        return -22;
    return 0;
}
#endif
