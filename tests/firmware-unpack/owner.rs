#[path = "../../src/nvidia/kernel/firmware.rs"]
mod firmware;
use firmware::{Error, Firmware};
use nv_rs_core::gpu::firmware_unpack::{Header, Kind, Limits, Role};
use std::{
    alloc::{alloc_zeroed, dealloc, Layout},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};
static CONTEXT: AtomicBool = AtomicBool::new(true);
static FAIL_ALLOC: AtomicUsize = AtomicUsize::new(usize::MAX);
static ALLOCS: AtomicUsize = AtomicUsize::new(0);
static LIVE: AtomicUsize = AtomicUsize::new(0);
static FAIL_FREE: AtomicBool = AtomicBool::new(false);
#[unsafe(no_mangle)]
extern "C" fn nv_rs_clock_store_process_context() -> bool {
    CONTEXT.load(Ordering::Relaxed)
}
#[unsafe(no_mangle)]
unsafe extern "C" fn nv_rs_clock_store_alloc(bytes: usize) -> *mut std::ffi::c_void {
    if ALLOCS.fetch_add(1, Ordering::Relaxed) == FAIL_ALLOC.load(Ordering::Relaxed) {
        return std::ptr::null_mut();
    }
    let p = unsafe { alloc_zeroed(Layout::from_size_align(bytes + 16, 16).unwrap()) };
    if p.is_null() {
        return p.cast();
    }
    unsafe {
        p.cast::<usize>().write(bytes);
        LIVE.fetch_add(1, Ordering::Relaxed);
        p.add(16).cast()
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn nv_rs_clock_store_free(p: *mut std::ffi::c_void) -> i32 {
    if FAIL_FREE.load(Ordering::Relaxed) {
        return -11;
    }
    if !p.is_null() {
        unsafe {
            let base = p.cast::<u8>().sub(16);
            let bytes = base.cast::<usize>().read();
            dealloc(base, Layout::from_size_align(bytes + 16, 16).unwrap());
            LIVE.fetch_sub(1, Ordering::Relaxed);
        }
    }
    0
}
fn limits() -> Limits {
    Limits {
        max_output: 1024,
        max_blocks: 100,
        max_symbols: 10000,
    }
}
fn create(flags: u32, input: &[u8]) -> Result<Firmware, firmware::CreationFailure> {
    Firmware::unpack(
        Header {
            decoded_size: 1,
            flags,
        },
        Role::Primary,
        input,
        limits(),
        std::num::NonZeroUsize::new(1024).unwrap(),
    )
}
#[test]
fn real_owned_decode_and_failed_cleanup_are_retained() {
    struct MissingVram;
    use nv_rs_core::gpu::acr_image::{Request, ServiceError, VramIo};
    impl VramIo for MissingVram {
        type Allocation = ();
        type Mapping = ();
        type Unavailable = ();
        fn create(&mut self, _: Request) -> Result<(), ServiceError<()>> {
            Err(ServiceError::Unavailable(()))
        }
        fn allocate(&mut self, _: &mut ()) -> Result<(), ServiceError<()>> {
            unreachable!()
        }
        fn map_cpu(&mut self, _: &mut ()) -> Result<(), ServiceError<()>> {
            unreachable!()
        }
        fn copy(&mut self, _: &mut (), _: &[u8]) -> Result<(), ServiceError<()>> {
            unreachable!()
        }
        fn unmap_cpu(&mut self, _: &mut (), _: &mut (), _: u32) -> Result<(), ServiceError<()>> {
            unreachable!()
        }
        fn release(&mut self, _: &mut ()) -> Result<(), ServiceError<()>> {
            unreachable!()
        }
    }
    let mut owner =
        create(1, &[1, 1, 0, 254, 255, 65]).unwrap_or_else(|_| panic!("valid stored block"));
    assert_eq!(owner.bytes(), Some(&[65][..]));
    let failed = owner.package(&mut MissingVram).err().unwrap();
    assert!(failed.retained.allocation().is_none());
    assert_eq!(owner.bytes(), Some(&[65][..]));
    let policy = nv_rs_core::gpu::firmware_signature::Policy {
        debug_fuse: false,
        signature_version: 0,
        maximum_version: 0,
        signature_count: 1,
        signature_bytes: 4,
        patch_location: 0,
        patch_index: 0,
    };
    assert!(matches!(
        owner.apply_signature(&[0; 4], &[], policy),
        Err(Error::Signature(_))
    ));
    assert_eq!(owner.bytes(), Some(&[65][..]));
    assert_eq!(owner.allocation_bytes(), 256);
    assert_eq!(owner.input_consumed(), 6);
    assert_eq!(LIVE.load(Ordering::Relaxed), 1);
    FAIL_FREE.store(true, Ordering::Relaxed);
    assert_eq!(owner.close(), Err(Error::Cleanup(-11)));
    assert!(owner.bytes().is_none());
    assert_eq!(
        owner.apply_signature(&[], &[], policy),
        Err(Error::NotDecoded)
    );
    assert_eq!(LIVE.load(Ordering::Relaxed), 1);
    FAIL_FREE.store(false, Ordering::Relaxed);
    owner.close().unwrap();
    assert_eq!(LIVE.load(Ordering::Relaxed), 0);
    for offset in [0, 1] {
        FAIL_ALLOC.store(ALLOCS.load(Ordering::Relaxed) + offset, Ordering::Relaxed);
        let failure = create(0, &[42]).err().unwrap();
        assert_eq!(failure.error, Error::Allocation);
        assert!(failure.retained.bytes().is_none());
        assert_eq!(LIVE.load(Ordering::Relaxed), 0);
    }
    FAIL_ALLOC.store(usize::MAX, Ordering::Relaxed);
    let failure = create(1, &[7]).err().unwrap();
    assert!(matches!(failure.error, Error::Decode(_)));
    assert_eq!(LIVE.load(Ordering::Relaxed), 0);
    FAIL_FREE.store(true, Ordering::Relaxed);
    let mut failure = create(1, &[7]).err().unwrap();
    assert_eq!(LIVE.load(Ordering::Relaxed), 2);
    assert!(failure.retained.bytes().is_none());
    FAIL_FREE.store(false, Ordering::Relaxed);
    failure.retained.close().unwrap();
    assert_eq!(LIVE.load(Ordering::Relaxed), 0);
    let before = ALLOCS.load(Ordering::Relaxed);
    CONTEXT.store(false, Ordering::Relaxed);
    assert!(matches!(
        create(0, &[42]).err().unwrap().error,
        Error::Context
    ));
    CONTEXT.store(true, Ordering::Relaxed);
    assert_eq!(ALLOCS.load(Ordering::Relaxed), before);
    let result = Firmware::unpack(
        Header {
            decoded_size: 1,
            flags: 0,
        },
        Role::Primary,
        &[42],
        limits(),
        std::num::NonZeroUsize::new(255).unwrap(),
    );
    assert_eq!(
        result.err().unwrap().error,
        Error::Bounds(Kind::OutputBounds)
    );
    assert_eq!(ALLOCS.load(Ordering::Relaxed), before);
}
