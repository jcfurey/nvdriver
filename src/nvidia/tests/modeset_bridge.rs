// SPDX-License-Identifier: MIT
// Exercise the actual modeset entry points with host substitutes for kernel services.
#[allow(dead_code)]
#[path = "../kernel/modeset_ffi.rs"]
mod modeset_ffi;

use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, Ordering::SeqCst};
use nv_rs_abi::RmAlloc;
use nv_rs_core::gpu::display::display_channels::{NV04_DISPLAY_COMMON, NV_ERR_INVALID_ARGUMENT};

static DISPLAY_LOCK: AtomicBool = AtomicBool::new(false);
static NODE_LOCK: AtomicBool = AtomicBool::new(false);
static COUNTED: AtomicBool = AtomicBool::new(false);

#[unsafe(no_mangle)]
extern "C" fn nv_rs_rm_api_lock() {
    assert!(!DISPLAY_LOCK.swap(true, SeqCst));
}
#[unsafe(no_mangle)]
extern "C" fn nv_rs_rm_api_unlock() {
    assert!(DISPLAY_LOCK.swap(false, SeqCst));
}
#[unsafe(no_mangle)]
extern "C" fn nv_rs_rmapi_node_lock() {
    assert!(!DISPLAY_LOCK.load(SeqCst));
    assert!(!NODE_LOCK.swap(true, SeqCst));
}
#[unsafe(no_mangle)]
extern "C" fn nv_rs_rmapi_node_unlock() {
    assert!(NODE_LOCK.swap(false, SeqCst));
}
#[unsafe(no_mangle)]
extern "C" fn nv_rs_rmapi_kernel_open_gpu(_: u32, counted: bool) -> i32 {
    COUNTED.store(counted, SeqCst);
    0
}
#[unsafe(no_mangle)]
extern "C" fn nv_rs_rmapi_kernel_close_gpu(_: u32, counted: bool) {
    assert_eq!(counted, COUNTED.swap(false, SeqCst));
}

mod rmapi_node {
    pub unsafe fn execute_kernel_rmapi_op(_: *mut super::c_void) {
        assert!(super::NODE_LOCK.load(super::SeqCst));
    }
}

#[test]
fn modeset_alloc_writes_stock_nvos64_status() {
    #[repr(C)]
    struct AllocOp {
        op: u32,
        params: RmAlloc,
    }
    let mut req = AllocOp {
        op: 0x15,
        params: RmAlloc {
            h_root: 0,
            h_parent: 0,
            h_new: 0,
            class: NV04_DISPLAY_COMMON,
            params: 0,
            rights: 0xfeed_f00d,
            params_size: 0,
            flags: 0,
            status: u32::MAX,
        },
    };
    assert_eq!(core::mem::offset_of!(AllocOp, params), 8);
    unsafe {
        modeset_ffi::nv_rs_modeset_op(core::ptr::null_mut(), (&raw mut req).cast());
    }
    assert_eq!(req.params.status, NV_ERR_INVALID_ARGUMENT);
    assert_eq!(req.params.rights, 0xfeed_f00d);

    // Non-display allocations reach the shared node under its own lock.
    req.params.class = 0x41;
    unsafe {
        modeset_ffi::nv_rs_modeset_op(core::ptr::null_mut(), (&raw mut req).cast());
    }
    assert!(!NODE_LOCK.load(SeqCst));
}

#[test]
fn r615_reset_awareness_reaches_device_get_and_put() {
    for reset_aware in [0, 1, 0xff] {
        unsafe {
            assert_eq!(
                modeset_ffi::nv_rs_modeset_open_gpu_615(0x2100, reset_aware),
                0
            );
            assert_eq!(COUNTED.load(SeqCst), reset_aware == 0);
            modeset_ffi::nv_rs_modeset_close_gpu_615(0x2100, reset_aware);
        }
        assert!(!COUNTED.load(SeqCst));
    }
}
