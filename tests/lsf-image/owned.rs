#[path = "../../src/nvidia/kernel/lsf_image.rs"]
mod lsf_owner;
use nv_rs_core::gpu::{
    gr_images::{Architecture, Images},
    gr_netlist::{Limits, Netlist},
    lsf_image::{Assets, Error, Kind, Plan},
};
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

const NETLIST: &[u8] = include_bytes!("../../analysis/gr-580/gv100-netlist.bin");
fn images() -> Images<'static> {
    let catalog = Netlist::parse(
        NETLIST,
        Limits {
            max_bytes: 200000,
            max_regions: 100,
        },
    )
    .unwrap();
    Images::from_selected(&catalog, 3, Architecture::Falcon).unwrap()
}
fn assets(kind: Kind) -> Assets<'static> {
    match kind {
        Kind::Fecs => Assets {
            bootloader: include_bytes!("../../analysis/firmware-candidates/1149308.decoded"),
            metadata: include_bytes!("../../analysis/lsf-580/1149410.decoded"),
            signature: include_bytes!("../../analysis/lsf-580/1148cd8.decoded"),
        },
        Kind::Gpccs => Assets {
            bootloader: include_bytes!("../../analysis/firmware-candidates/114a478.decoded"),
            metadata: include_bytes!("../../analysis/lsf-580/114a568.decoded"),
            signature: include_bytes!("../../analysis/lsf-580/1149e90.decoded"),
        },
    }
}
fn word(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap())
}
#[test]
fn original_whole_producer_images_and_layouts_match() {
    for (kind, original, layout, id) in [
        (
            Kind::Fecs,
            &include_bytes!("../../analysis/lsf-580/fecs-original-image.bin")[..],
            &include_bytes!("../../analysis/lsf-580/fecs-original-layout.bin")[..],
            2,
        ),
        (
            Kind::Gpccs,
            &include_bytes!("../../analysis/lsf-580/gpccs-original-image.bin")[..],
            &include_bytes!("../../analysis/lsf-580/gpccs-original-layout.bin")[..],
            3,
        ),
    ] {
        let images = images();
        let plan = Plan::selected_gv100(&images, kind, assets(kind), 1, false).unwrap();
        let shape = plan.layout();
        assert_eq!(shape.bootloader_bytes, word(layout, 0x58));
        assert_eq!(shape.virtual_entry, word(layout, 0x5c));
        assert_eq!(shape.virtual_entry, word(layout, 0x60));
        assert_eq!(shape.code_bytes, word(layout, 0x7c));
        assert_eq!(shape.code_bytes, word(layout, 0x80));
        assert_eq!(shape.data_bytes, word(layout, 0x84));
        assert_eq!(shape.total_bytes as usize, original.len());
        assert_eq!(
            shape.total_bytes - shape.bootloader_bytes,
            word(layout, 0x68)
        );
        let mut output = vec![0xa5; original.len() + 19];
        plan.assemble(&mut output).unwrap();
        assert_eq!(&output[..original.len()], original);
        assert_eq!(&output[original.len()..], &[0xa5; 19]);
        assert_eq!(plan.signature().falcon_id(), id);
        assert_eq!(plan.signature().version(), 3);
        assert_eq!(plan.signature().supports_versioning(), 1);
        assert!(!nv_rs_core::gpu::lsf_image::constructed_lsfm_mode(35));
        let mut short = vec![0x63; original.len() - 1];
        assert_eq!(plan.assemble(&mut short), Err(Error::Bounds));
        assert!(short.iter().all(|x| *x == 0x63));
    }
}
#[test]
fn unsupported_mode_wrong_assets_and_metadata_are_rejected_before_output() {
    let mut images = images();
    let a = assets(Kind::Fecs);
    assert!(matches!(
        Plan::selected_gv100(&images, Kind::Fecs, a, 2, false),
        Err(Error::Architecture)
    ));
    assert!(matches!(
        Plan::selected_gv100(&images, Kind::Fecs, a, 1, true),
        Err(Error::Variant)
    ));
    images.netlist_slot = 0;
    assert!(matches!(
        Plan::selected_gv100(&images, Kind::Fecs, a, 1, false),
        Err(Error::Variant)
    ));
    images.netlist_slot = 3;
    assert!(matches!(
        Plan::selected_gv100(
            &images,
            Kind::Fecs,
            Assets {
                signature: assets(Kind::Gpccs).signature,
                ..a
            },
            1,
            false
        ),
        Err(Error::Signature)
    ));
    assert!(matches!(
        Plan::selected_gv100(
            &images,
            Kind::Fecs,
            Assets {
                bootloader: &[],
                ..a
            },
            1,
            false
        ),
        Err(Error::Bootloader)
    ));
    assert!(matches!(
        Plan::selected_gv100(&images, Kind::Fecs, Assets { metadata: &[], ..a }, 1, false),
        Err(Error::Metadata)
    ));
    let mut metadata = a.metadata.to_vec();
    metadata[..4].fill(0);
    assert!(matches!(
        Plan::selected_gv100(
            &images,
            Kind::Fecs,
            Assets {
                metadata: &metadata,
                ..a
            },
            1,
            false
        ),
        Err(Error::Entry)
    ));
    let mut signature = a.signature.to_vec();
    signature[84..88].copy_from_slice(&12u32.to_le_bytes());
    assert!(matches!(
        Plan::selected_gv100(
            &images,
            Kind::Fecs,
            Assets {
                signature: &signature,
                ..a
            },
            1,
            false
        ),
        Err(Error::Signature)
    ));
}
#[test]
fn independent_cpu_owner_retains_failed_cleanup_and_quarantines_bytes() {
    use lsf_owner::{Error, LsfImage};
    let images = images();
    let plan = Plan::selected_gv100(&images, Kind::Fecs, assets(Kind::Fecs), 1, false).unwrap();
    let original = include_bytes!("../../analysis/lsf-580/fecs-original-image.bin");
    let mut owner =
        LsfImage::prepare(&plan, 40000).unwrap_or_else(|_| panic!("valid selected inputs"));
    assert_eq!(owner.bytes().unwrap(), original);
    assert_eq!(owner.signature().unwrap(), plan.signature().bytes());
    assert_eq!(owner.layout().unwrap(), plan.layout());
    assert_eq!(LIVE.load(Ordering::Relaxed), 2);
    FAIL_FREE.store(true, Ordering::Relaxed);
    assert_eq!(owner.close(), Err(Error::Cleanup(-11)));
    assert_eq!(owner.bytes(), Err(Error::State));
    assert_eq!(owner.signature(), Err(Error::State));
    assert_eq!(LIVE.load(Ordering::Relaxed), 2);
    FAIL_FREE.store(false, Ordering::Relaxed);
    owner.close().unwrap();
    assert_eq!(LIVE.load(Ordering::Relaxed), 0);
    for index in [0, 1] {
        FAIL_ALLOC.store(ALLOCS.load(Ordering::Relaxed) + index, Ordering::Relaxed);
        let mut failure = LsfImage::prepare(&plan, 40000).err().unwrap();
        assert_eq!(failure.error, Error::Allocation);
        assert_eq!(failure.retained.bytes(), Err(Error::State));
        failure.retained.close().unwrap();
        assert_eq!(LIVE.load(Ordering::Relaxed), 0);
    }
    FAIL_ALLOC.store(ALLOCS.load(Ordering::Relaxed) + 1, Ordering::Relaxed);
    FAIL_FREE.store(true, Ordering::Relaxed);
    let mut failure = LsfImage::prepare(&plan, 40000).err().unwrap();
    assert_eq!(failure.error, Error::Allocation);
    assert_eq!(LIVE.load(Ordering::Relaxed), 1);
    assert_eq!(failure.retained.bytes(), Err(Error::State));
    FAIL_FREE.store(false, Ordering::Relaxed);
    failure.retained.close().unwrap();
    assert_eq!(LIVE.load(Ordering::Relaxed), 0);
    FAIL_ALLOC.store(usize::MAX, Ordering::Relaxed);
    let before = ALLOCS.load(Ordering::Relaxed);
    assert_eq!(
        LsfImage::prepare(&plan, 100).err().unwrap().error,
        Error::Bounds
    );
    CONTEXT.store(false, Ordering::Relaxed);
    assert_eq!(
        LsfImage::prepare(&plan, 40000).err().unwrap().error,
        Error::Context
    );
    CONTEXT.store(true, Ordering::Relaxed);
    assert_eq!(ALLOCS.load(Ordering::Relaxed), before);
}
#[path = "vectors.rs"]
mod vectors;
#[test]
fn actual_original_headers_placement_and_request_registration_match() {
    use nv_rs_core::gpu::lsf_entry::{
        initial_cursor, AllocationRequest, BootstrapOwner, Entry, Policy,
    };
    let imgs = images();
    for &(gpccs, owner, lazy, (expected_wpr, expected_lsb)) in vectors::ENTRIES {
        let kind = if gpccs { Kind::Gpccs } else { Kind::Fecs };
        let plan = Plan::selected_gv100(&imgs, kind, assets(kind), 1, false).unwrap();
        let policy = Policy {
            bootstrap_owner: match owner {
                0 => BootstrapOwner::None,
                1 => BootstrapOwner::One,
                7 => BootstrapOwner::Seven,
                _ => panic!("native owner"),
            },
            falcon_3a2: lazy,
            owner_513: false,
        };
        let entry = Entry::from_plan(&plan, policy);
        let mut wpr = [0xa5; 24];
        let mut lsb = [0xa5; 240];
        entry.write_headers(&mut wpr, &mut lsb, false).unwrap();
        assert_eq!(wpr, expected_wpr);
        assert_eq!(lsb, expected_lsb);
    }
    for &(gpccs_first, acr392, acr387, total, headers, request) in vectors::PLACEMENTS {
        let mut cursor = initial_cursor(2, 0).unwrap();
        for (index, (expected_wpr, expected_lsb)) in headers.into_iter().enumerate() {
            let kind = if gpccs_first == (index == 0) {
                Kind::Gpccs
            } else {
                Kind::Fecs
            };
            let plan = Plan::selected_gv100(&imgs, kind, assets(kind), 1, false).unwrap();
            let mut entry = Entry::from_plan(
                &plan,
                Policy {
                    bootstrap_owner: BootstrapOwner::Seven,
                    falcon_3a2: true,
                    owner_513: false,
                },
            );
            cursor = entry.place(cursor).unwrap().next_offset;
            let mut wpr = [0; 24];
            let mut lsb = [0; 240];
            entry.write_headers(&mut wpr, &mut lsb, false).unwrap();
            assert_eq!(wpr, expected_wpr);
            assert_eq!(lsb, expected_lsb);
        }
        assert_eq!((cursor + 4095) & !4095, total);
        let spec = AllocationRequest::for_lsf(total, acr392, false, acr387).unwrap();
        let mut fields = [0xa5; 48];
        spec.write_registered_fields(&mut fields).unwrap();
        assert_eq!(fields, request);
    }
}
#[test]
fn bounded_header_arithmetic_never_wraps_or_partially_overwrites_short_output() {
    use nv_rs_core::gpu::lsf_entry::*;
    let imgs = images();
    let plan = Plan::selected_gv100(&imgs, Kind::Fecs, assets(Kind::Fecs), 1, false).unwrap();
    let mut entry = Entry::from_plan(
        &plan,
        Policy {
            bootstrap_owner: BootstrapOwner::One,
            falcon_3a2: false,
            owner_513: true,
        },
    );
    assert_eq!(
        entry.place(u32::MAX),
        Err(nv_rs_core::gpu::lsf_entry::Error::Overflow)
    );
    let mut wpr = [0xa5; 24];
    let mut lsb = [0xa5; 239];
    assert_eq!(
        entry.write_headers(&mut wpr, &mut lsb, false),
        Err(nv_rs_core::gpu::lsf_entry::Error::Bounds)
    );
    assert_eq!(wpr, [0xa5; 24]);
    assert_eq!(lsb, [0xa5; 239]);
    assert_eq!(
        AllocationRequest::for_lsf(u32::MAX, false, false, false),
        Err(nv_rs_core::gpu::lsf_entry::Error::Overflow)
    );
    assert_eq!(
        AllocationRequest::for_lsf(0, true, false, false),
        Err(nv_rs_core::gpu::lsf_entry::Error::Bounds)
    );
}
#[test]
fn selected_original_boot_descriptor_bytes_and_physical_address_width_match() {
    use nv_rs_core::gpu::lsf_entry::write_boot_descriptor;
    let imgs = images();
    for &(gpccs, base, dma, expected) in vectors::BOOT_DESCRIPTORS {
        let kind = if gpccs { Kind::Gpccs } else { Kind::Fecs };
        let plan = Plan::selected_gv100(&imgs, kind, assets(kind), 1, false).unwrap();
        let mut descriptor = [0xa5; 256];
        write_boot_descriptor(&plan, base, dma, &mut descriptor).unwrap();
        assert_eq!(&descriptor[..84], &expected);
        assert_eq!(&descriptor[84..], &[0xa5; 172]);
    }
    let plan = Plan::selected_gv100(&imgs, Kind::Fecs, assets(Kind::Fecs), 1, false).unwrap();
    let mut bytes = [0xa5; 84];
    assert_eq!(
        write_boot_descriptor(&plan, 1, 0, &mut bytes),
        Err(nv_rs_core::gpu::lsf_entry::Error::Bounds)
    );
    assert_eq!(
        write_boot_descriptor(&plan, !255, 0, &mut bytes),
        Err(nv_rs_core::gpu::lsf_entry::Error::Overflow)
    );
    assert_eq!(bytes, [0xa5; 84]);
}
